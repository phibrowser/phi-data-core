//! The open Pin identity repair cases as a host reads them (M5 W4 and W5; the
//! design is the implementer's). A case blocks the commands on its rows with
//! `PinIdentityRepairRequired` until the user decides it. This read carries
//! what `RecordPinRepairDecision` and `ApplyPinRepair` bind, so that a host
//! builds both commands from the listing alone: the case, its evidence
//! digest, its scope generation, the sources with their revisions, and every
//! contribution that needs a choice. It carries no payload, no envelope and
//! no identity of the account (an owner is a group number inside its case);
//! the host shows a source by its row ID from its own Pin snapshot. It
//! decides nothing and writes nothing.
//! Rules: docs/local-transactions.md, "The repair cases as a host reads them".
use super::*;
use crate::pin_repairs;
use phi_core::ids::{Generation, LocalTabId};
use phi_core::pin_identity::resolution::{self, Contribution};
use phi_core::wire::PinOwner;
use std::collections::BTreeMap;

/// The kind of owner that a contribution's kept copy would have.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OwnerKind {
    App,
    Profile,
    Space,
}

/// One retained physical contribution of a case: the staged candidate and
/// the live source row that stands for it. Every contribution needs a choice.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CaseContribution {
    pub contribution: Contribution,
    pub owner_kind: OwnerKind,
    /// Contributions of one case with the same number have the same owner,
    /// and only those can be paired. Numbered from zero in listing order.
    pub owner_group: u32,
}

/// A row that a recorded decision allocated for a kept contribution. It does
/// not exist before the application.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PlannedRow {
    pub contribution: Contribution,
    pub row: LocalTabId,
    pub partner: Option<LocalTabId>,
}

/// The recorded decision of a case that still waits for its application.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CaseDecision {
    /// The operation of the decision, which `ApplyPinRepair` names.
    pub operation: OperationId,
    pub planned: Vec<PlannedRow>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RepairCase {
    pub case: OperationId,
    pub evidence_digest: [u8; 32],
    pub generation: Generation,
    /// False while the case depends on context that no decision can settle
    /// (an external reference, an uncertain request, another reservation or
    /// changed evidence): a decision is refused, and a later page or mount
    /// replaces or settles the case.
    pub decidable: bool,
    /// The sources that a decision restates, in row order.
    pub sources: Vec<(LocalTabId, StoreRevision)>,
    /// Every contribution, in the canonical order of a decision's choices.
    pub contributions: Vec<CaseContribution>,
    pub decision: Option<CaseDecision>,
}

/// The answer of [`Store::pin_repair_cases`]: every open case, by case ID.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RepairCases {
    pub store: StoreId,
    pub revision: StoreRevision,
    pub cases: Vec<RepairCase>,
}

fn kind(owner: &PinOwner) -> OwnerKind {
    match owner {
        PinOwner::App => OwnerKind::App,
        PinOwner::Profile(_) => OwnerKind::Profile,
        PinOwner::Space(_) => OwnerKind::Space,
    }
}

fn case(pending: &pin_repairs::Pending) -> Result<RepairCase, Error> {
    let record = &pending.record;
    let component = record.component();
    let mut owners = BTreeMap::new();
    for pin in &component.pins {
        for member in &pin.allocation.members {
            owners.insert(member.id, pin.allocation.target.owner());
        }
    }
    let mut by_contribution = BTreeMap::new();
    for binding in &component.bindings {
        let owner = *owners.get(&binding.candidate).ok_or(Error::InvalidData)?;
        for source in &binding.sources {
            let contribution = Contribution {
                candidate: binding.candidate,
                source: source.clone(),
            };
            by_contribution.insert(contribution, owner);
        }
    }
    let mut groups: Vec<&PinOwner> = Vec::new();
    let mut contributions = Vec::new();
    for (contribution, owner) in by_contribution {
        let group = match groups.iter().position(|known| *known == owner) {
            Some(group) => group,
            None => {
                groups.push(owner);
                groups.len() - 1
            }
        };
        contributions.push(CaseContribution {
            contribution,
            owner_kind: kind(owner),
            owner_group: u32::try_from(group).map_err(|_| Error::InvalidData)?,
        });
    }
    let mut sources: Vec<_> = component
        .sources
        .iter()
        .map(|source| (source.row.clone(), source.revision))
        .collect();
    sources.sort();
    Ok(RepairCase {
        case: record.case(),
        evidence_digest: record.digest(),
        generation: record.context().generation,
        decidable: !resolution::unresolved(component),
        sources,
        contributions,
        decision: pending.decision.as_ref().map(|decision| CaseDecision {
            operation: decision.plan.operation(),
            planned: decision
                .plan
                .created()
                .iter()
                .map(|new| PlannedRow {
                    contribution: new.contribution.clone(),
                    row: new.row.clone(),
                    partner: new.partner.clone(),
                })
                .collect(),
        }),
    })
}

impl Store<'_, '_> {
    /// Lists the open repair cases in one read transaction. It needs the
    /// current mount token and writes nothing. A resolved or superseded case
    /// is not listed; its history stays readable through
    /// [`Store::inspect_pin_repair`].
    pub fn pin_repair_cases(&self, token: MountToken) -> Result<RepairCases, Error> {
        self.ready(token)?;
        let transaction = self.db.unchecked_transaction()?;
        let (revision, _) = header(&transaction)?;
        let cases = pin_repairs::pending_in_view(&transaction)
            .map_err(repairs::error)?
            .iter()
            .filter(|pending| pending.is_pending())
            .map(case)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(RepairCases {
            store: token.store(),
            revision: StoreRevision::new(revision).map_err(|_| Error::InvalidData)?,
            cases,
        })
    }
}
