//! Settlement of Pin repair cases (M5, after the owner's decisions of
//! 2026-11-25: Pins are merged by their content, two Pins of one identity whose
//! content differs are both kept, automatically; sync is blocked as little as
//! possible and the user's data is kept). The design is the implementer's,
//! accepted by the coordinator for slices S1 to S3.
//!
//! The Store records and applies a decision for an open stable-scope case by
//! itself: a contribution whose content equals the account's copy is archived
//! (the arrival lands into its row by the accepted first association); a
//! differing one is kept as a new Pin at a lineage derived from the identity
//! and its content, and the account's copy lands exactly as it arrived (the
//! arrival stands). Everything that decides it is a function of the case's
//! immutable record, so a mount recomputes it (`validate_plan`).
use super::*;
use crate::pin_repairs::{self, EvidenceKind, Record, RecordError};
use phi_core::{
    ids::{LocalTabId, PinLineage, StorageSequence},
    pin_identity::{
        self, Key, Seed,
        resolution::{self, Action, Contribution, Decision},
    },
    pins::scope::{ContentSignature, VariantSignature},
    split_wire,
};
use rusqlite::types::ValueRef;
use std::collections::{BTreeMap, BTreeSet};

/// What a case's record decides about its settlement.
pub(crate) struct Derived {
    pub decision: Decision,
    /// The preferred lineage of each kept copy.
    pub preferred: BTreeMap<Contribution, PinLineage>,
    /// Each kept copy's preferred identity and content signature.
    pub kept: BTreeMap<Contribution, (Key, Vec<u8>)>,
    /// The sources whose arrival stands: those kept apart as new Pins, and
    /// (slice S4) those that only the account changed.
    pub standing: BTreeSet<LocalTabId>,
    /// The sources that only this device changed (slice S4): the arrival is
    /// the row's new baseline and the row's content stands, stamped anew so
    /// that it is published at the identity as an ordinary edit.
    pub restamp: BTreeSet<LocalTabId>,
    /// What each kept copy holds (slice S6j8); empty for the shares of a
    /// group's settlement, whose copies hold their sources' content.
    pub content: BTreeMap<Contribution, KeptContent>,
}

/// The layout as the wire can carry it: the default side by side is no value
/// locally, `""` or `"vertical"`, and `""` on the wire. Both sides of every
/// comparison and every signature pass through it (review of S1: a row of the
/// default layout must equal the account's copy of it).
fn wire_form(layout: Option<&str>) -> Option<String> {
    split_wire::local_layout(split_wire::wire_layout(layout)).map(str::to_owned)
}

/// The wire class as the settle pass compares it (M5 slice S6j7, under the
/// coordinator's ruling): `merge::row_class` of the seed with a stated empty
/// split layout taken as an absent one. Both forms are the default layout in
/// the wire's form, and the settlement compares the layout itself beside the
/// class (`wire_form`), so the class must not count that difference again.
/// A copy made by a settlement carries its source's seed, which may state no
/// layout, while its own publication states `""` (slice S6j5: a half whose
/// published partner changes states its layout); without this the copy read
/// as changed against the published copy of its own identity. Every other
/// difference of the class (a field's presence, the partner wait, unknown
/// fields) still counts. The widening's merge and option B's match keep
/// `row_class` unchanged: they join copies of different identities and must
/// not lose a stated field.
pub(crate) fn settlement_class(
    seed: Option<&Seed>,
    layout: Option<&str>,
) -> Result<Vec<u8>, Error> {
    let Some(seed) = seed.filter(|_| !RECORDED_CLASS.with(std::cell::Cell::get)) else {
        return super::scope_conversion::merge::row_class(seed, layout);
    };
    let mut entity = seed.entity().clone();
    let Some(wire::EntityKind::PinTab(pin)) = &mut entity.kind else {
        return Err(Error::InvalidData);
    };
    if pin
        .split_layout
        .as_ref()
        .is_some_and(|f| f.unknown.is_empty() && wire::value(&pin.split_layout).str().is_empty())
    {
        pin.split_layout = None;
    }
    let mut normalized = Seed::new(entity.encode()).map_err(|_| Error::InvalidData)?;
    if seed.awaiting_partner() {
        normalized = normalized
            .with_awaiting_partner()
            .map_err(|_| Error::InvalidData)?;
    }
    super::scope_conversion::merge::row_class(Some(&normalized), layout)
}

thread_local! {
    /// Set only while a mount checks a settlement recorded before slice S6j7
    /// (`recorded_class`): the class is then `row_class` unchanged.
    static RECORDED_CLASS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Runs a mount's check under the class of the builds before slice S6j7, so
/// that a settlement they recorded (its sides differing only in a stated
/// empty layout, both kept) is an honest record of that build and mounts.
fn recorded_class<T>(check: impl FnOnce() -> T) -> T {
    RECORDED_CLASS.with(|c| c.set(true));
    let out = check();
    RECORDED_CLASS.with(|c| c.set(false));
    out
}

/// The content signature of a kept copy, from which its preferred lineage is
/// derived: its title and URL, its split partner's title and URL, and the
/// layout in the form the wire carries. It names no lineage (not the copy's,
/// which differs between devices, nor the partner's), so every device that
/// keeps the same content apart from the same identity derives the same
/// lineage; the halves of a pair differ by the identity they came from.
pub(crate) fn copy_signature(
    content: (&str, &str),
    partner: Option<(&str, &str)>,
    layout: Option<&str>,
) -> Vec<u8> {
    VariantSignature {
        content: ContentSignature {
            title: content.0.into(),
            url: content.1.into(),
        },
        partner_lineage: None,
        partner_content: partner.map(|(title, url)| ContentSignature {
            title: title.into(),
            url: url.into(),
        }),
        layout: wire_form(layout),
        pane_lineages: Vec::new(),
        wire_class: Vec::new(),
    }
    .canonical_bytes()
}

/// The content signature of the copy of a member of a split of three or four
/// panes that a settlement keeps apart (M5 slice S5; the implementer's
/// design): the member's own slot, the titles and URLs of all members in pane
/// order, and the layout in the form the wire carries, under a domain of its
/// own. It names no lineage, so every device that keeps the same unit apart
/// from the same identities derives the same member lineages.
pub(crate) fn unit_copy_signature(
    slot: u8,
    members: &[(&str, &str)],
    layout: Option<&str>,
) -> Vec<u8> {
    fn part(out: &mut Vec<u8>, bytes: &[u8]) {
        out.extend((bytes.len() as u64).to_be_bytes());
        out.extend(bytes);
    }
    let mut out = b"phi-pin-kept-unit-copy-v1\0".to_vec();
    out.push(slot);
    out.extend((members.len() as u64).to_be_bytes());
    for (title, url) in members {
        part(&mut out, title.as_bytes());
        part(&mut out, url.as_bytes());
    }
    match wire_form(layout) {
        None => out.push(0),
        Some(layout) => {
            out.push(1);
            part(&mut out, layout.as_bytes());
        }
    }
    out
}

struct Source {
    title: String,
    url: String,
    layout: Option<String>,
    seed: Option<Seed>,
    /// Membership of a split of three or four panes: anchor row and slot.
    unit: Option<(String, u8)>,
}

fn source(evidence: &pin_identity::components::RowEvidence) -> Result<Option<Source>, RecordError> {
    // A member of a split of three or four panes settles only together with
    // the cases of the other members of its unit (`derive_unit`, slice S5).
    Ok(Some(read_source(evidence)?).filter(|s| s.unit.is_none()))
}

fn read_source(evidence: &pin_identity::components::RowEvidence) -> Result<Source, RecordError> {
    let bad = RecordError::InvalidImage;
    let image = crate::pin_evidence::decode_original(&evidence.original).map_err(|_| bad)?;
    let cell = |id: u32| {
        image
            .pin()
            .iter()
            .find(|c| c.id() == id)
            .map(|c| c.value())
            .ok_or(bad)
    };
    let text = |id: u32| -> Result<Option<String>, RecordError> {
        match cell(id)? {
            ValueRef::Null => Ok(None),
            ValueRef::Text(v) => Ok(Some(String::from_utf8(v.to_vec()).map_err(|_| bad)?)),
            _ => Err(bad),
        }
    };
    let unit = match (text(38)?, cell(39)?) {
        (None, ValueRef::Null) => None,
        (Some(anchor), ValueRef::Integer(slot)) => {
            Some((anchor, u8::try_from(slot).map_err(|_| bad)?))
        }
        _ => return Err(bad),
    };
    Ok(Source {
        title: text(4)?.ok_or(bad)?,
        url: text(5)?.ok_or(bad)?,
        layout: text(20)?,
        seed: match cell(36)? {
            ValueRef::Null => None,
            ValueRef::Blob(v) => Some(Seed::decode(v).map_err(|_| bad)?),
            _ => return Err(bad),
        },
        unit,
    })
}

/// The settlement of `record`, or `None` when the case is not one that the
/// Store settles by itself (it stays open): evidence other than the incoming
/// payloads and envelopes (a cursor or request context), an unresolved
/// dependency, a candidate that is not one row, a member of a wider split, an
/// arrival that names wider-split panes, several arrival identities or server
/// IDs for one candidate (aliases, a changed server association), or a
/// source that would be kept apart while the account's copy of it has not
/// arrived (a pair whose other half is on a later page: copying it would
/// leave the same content twice).
pub(crate) fn derive(record: &Record) -> Result<Option<Derived>, RecordError> {
    #[cfg(test)]
    if crate::data::tests::LITERAL_SETTLEMENT.with(std::cell::Cell::get) {
        return derive_with(record, Rule::Literal);
    }
    #[cfg(test)]
    if crate::data::tests::FORMER_KEPT_CONTENT.with(std::cell::Cell::get) {
        return derive_with(record, Rule::OneSide);
    }
    derive_with(record, Rule::PerHalf)
}

/// The rule that a build recorded its settlements under; a mount checks a
/// recorded settlement under the current rule first and then under the
/// former ones (`validate_plan`).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Rule {
    /// Slice S2: different content, both kept.
    Literal,
    /// Slices S4 to S6j7: only one side changed, one Pin with that side's
    /// version; a kept copy carries this device's content.
    OneSide,
    /// Slice S6j8: as `OneSide`, and the content of a pair that is kept
    /// apart whole is decided half by half (`kept_content`).
    PerHalf,
}

/// What a kept copy holds (slice S6j8): its title and URL and the layout in
/// the local form. Under `Rule::PerHalf` a half of a kept pair that only the
/// account changed holds the account's version, as an ordinary sync would
/// have given this device; every other kept copy holds this device's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct KeptContent {
    pub title: String,
    pub url: String,
    pub layout: Option<String>,
}

/// `derive` under `rule`.
fn derive_with(record: &Record, rule: Rule) -> Result<Option<Derived>, RecordError> {
    let refine = rule != Rule::Literal;
    let per_half = rule == Rule::PerHalf;
    let bad = RecordError::InvalidPlan;
    let component = record.component();
    // M5 slice S5b: the cursor of a Pin that this case holds without an
    // arrival (the half of a pair that an earlier page already settled and
    // associated, when the other half's copy arrives on a later page) is
    // context only: nothing of it is decided or applied here.
    let context_only = |e: &pin_repairs::Evidence| {
        e.kind == EvidenceKind::Cursor
            && component.pins.iter().any(|p| {
                p.arrivals.is_empty()
                    && p.allocation.target.encode() == e.key
                    && !component
                        .pins
                        .iter()
                        .flat_map(|q| &q.arrivals)
                        .any(|a| a.key == p.allocation.target)
            })
    };
    if resolution::unresolved(component)
        || record.evidence().iter().any(|e| {
            !matches!(
                e.kind,
                EvidenceKind::IncomingPayload | EvidenceKind::IncomingEnvelope
            ) && !context_only(e)
        })
    {
        return Ok(None);
    }
    let mut sources = BTreeMap::new();
    for evidence in &component.sources {
        let Some(read) = source(evidence)? else {
            return Ok(None);
        };
        sources.insert(evidence.row.clone(), (evidence, read));
    }
    let mut differing = BTreeSet::new();
    let mut account_only = BTreeSet::new();
    let mut local_only = BTreeSet::new();
    let mut arrived = BTreeSet::new();
    let mut source_of = BTreeMap::new();
    // Slice S6j8: each arrived candidate's account version (title, URL,
    // layout in the local form), and the candidates whose layout this device
    // changed since the seed of their identity (or that have no such seed).
    let mut account_version = BTreeMap::new();
    let mut layout_here = BTreeSet::new();
    for pin in &component.pins {
        let candidate = pin.allocation.candidate;
        let binding = component
            .bindings
            .iter()
            .find(|b| b.candidate == candidate)
            .ok_or(bad)?;
        if pin.allocation.members.len() != 1 || binding.sources.len() != 1 {
            return Ok(None);
        }
        let (evidence, local) = sources.get(&binding.sources[0]).ok_or(bad)?;
        source_of.insert(candidate, binding.sources[0].clone());
        let Some(newest) = pin.arrivals.iter().max_by_key(|a| a.version) else {
            continue;
        };
        if pin
            .arrivals
            .iter()
            .any(|a| a.key != newest.key || a.server_id != newest.server_id)
            || newest.key != pin.allocation.target
            || evidence.identity != pin.allocation.target
        {
            return Ok(None);
        }
        arrived.insert(candidate);
        let key = pin_repairs::arrival_key(newest);
        let payload = &record
            .evidence()
            .iter()
            .find(|e| e.kind == EvidenceKind::IncomingPayload && e.key == key)
            .ok_or(RecordError::MissingEvidence)?
            .bytes;
        let seed = Seed::new(payload.clone()).map_err(|_| RecordError::MissingEvidence)?;
        let Some(wire::EntityKind::PinTab(p)) = &seed.entity().kind else {
            return Err(bad);
        };
        if !split_wire::pane_lineages(&p.split_pane_uuids).is_empty() {
            return Ok(None);
        }
        let present = |field: &Option<wire::SettingValue>| {
            let text = wire::value(field).str();
            (!text.is_empty()).then(|| pin_identity::local_lineage_key(text))
        };
        let local_layout = wire_form(local.layout.as_deref());
        let incoming_layout = wire_form(Some(wire::value(&p.split_layout).str()));
        // Wire class as the widening's merge and option B compare it, but
        // only for a row that holds a synced payload: a row that was never
        // synced has none, and nothing of it is lost when it is matched.
        let class = |seed: Option<&Seed>, layout: Option<&str>| {
            settlement_class(seed, layout).map_err(|_| bad)
        };
        let (local_class, incoming_class) = match &local.seed {
            Some(own) => (
                class(Some(own), local_layout.as_deref())?,
                class(Some(&seed), incoming_layout.as_deref())?,
            ),
            None => (Vec::new(), Vec::new()),
        };
        let mine = VariantSignature {
            content: ContentSignature {
                title: local.title.clone(),
                url: local.url.clone(),
            },
            partner_lineage: evidence
                .signature
                .parts()
                .2
                .map(pin_identity::local_lineage_key),
            partner_content: None,
            layout: local_layout,
            pane_lineages: Vec::new(),
            wire_class: local_class,
        };
        let theirs = VariantSignature {
            content: ContentSignature {
                title: wire::value(&p.title).str().into(),
                url: wire::value(&p.url).str().into(),
            },
            partner_lineage: present(&p.split_partner_uuid),
            partner_content: None,
            layout: incoming_layout,
            pane_lineages: Vec::new(),
            wire_class: incoming_class,
        };
        account_version.insert(
            candidate,
            KeptContent {
                title: theirs.content.title.clone(),
                url: theirs.content.url.clone(),
                layout: split_wire::local_layout(wire::value(&p.split_layout).str())
                    .map(str::to_owned),
            },
        );
        if mine.equivalent(&theirs) {
            continue;
        }
        // Slice S4 (the owner's decision of 2026-11-25, "合成一个"; how a
        // change is read is the implementer's design): the kept row's seed is
        // the version that both sides last held. A side changed when its
        // content differs from it. Only one side changed: one Pin with that
        // side's version. Both changed, or no seed of this identity to tell:
        // both are kept.
        let baseline = local
            .seed
            .as_ref()
            .filter(|s| s.key() == &evidence.identity);
        let sides = match baseline.filter(|_| refine) {
            None => {
                layout_here.insert(candidate);
                None
            }
            Some(base) => {
                let Some(wire::EntityKind::PinTab(b)) = &base.entity().kind else {
                    return Err(bad);
                };
                if !split_wire::pane_lineages(&b.split_pane_uuids).is_empty() {
                    return Ok(None);
                }
                let base_layout = wire_form(Some(wire::value(&b.split_layout).str()));
                if mine.layout != base_layout {
                    layout_here.insert(candidate);
                }
                let was = VariantSignature {
                    content: ContentSignature {
                        title: wire::value(&b.title).str().into(),
                        url: wire::value(&b.url).str().into(),
                    },
                    partner_lineage: present(&b.split_partner_uuid),
                    partner_content: None,
                    layout: base_layout.clone(),
                    pane_lineages: Vec::new(),
                    wire_class: class(Some(base), base_layout.as_deref())?,
                };
                Some((!mine.equivalent(&was), !theirs.equivalent(&was)))
            }
        };
        match sides {
            Some((false, true)) => {
                account_only.insert(candidate);
            }
            Some((true, false)) => {
                local_only.insert(candidate);
            }
            _ => {
                differing.insert(candidate);
            }
        }
    }
    let choices = resolution::automatic_choices(component, &differing).map_err(|_| bad)?;
    let mut preferred = BTreeMap::new();
    let mut kept = BTreeMap::new();
    let mut standing = BTreeSet::new();
    let mut restamp = BTreeSet::new();
    let mut content = BTreeMap::new();
    // M5 slice S6j8 (the coordinator's ruling; the owner's rule "合成一个"
    // read per Pin): the content of a pair that is kept apart whole is
    // decided half by half by the rule that decides a single Pin, so that it
    // cannot depend on whether the halves' copies arrive in one case or one
    // after the other. A half that only the account changed holds the
    // account's version in the kept pair too (an ordinary sync would have
    // given it to this device, and a case of that half alone settles it so
    // by S4 before its pair is copied from its row, S6j6); every other half
    // holds this device's version. The kept pair's layout is this device's
    // when this device changed it since the seed, else the account's. The
    // builds before S6j8 kept this device's content in every kept copy
    // (`Rule::OneSide`).
    let kept_content = |candidate: u64, local: &Source| -> KeptContent {
        let account = account_version.get(&candidate).filter(|_| per_half);
        let (title, url) = match account.filter(|_| account_only.contains(&candidate)) {
            Some(a) => (a.title.clone(), a.url.clone()),
            None => (local.title.clone(), local.url.clone()),
        };
        let layout = match account.filter(|_| !layout_here.contains(&candidate)) {
            Some(a) => a.layout.clone(),
            None => local.layout.clone(),
        };
        KeptContent { title, url, layout }
    };
    let candidate_of: BTreeMap<&LocalTabId, u64> =
        source_of.iter().map(|(c, row)| (row, *c)).collect();
    for choice in &choices {
        if matches!(choice.action, Action::Archive) {
            let candidate = choice.contribution.candidate;
            if account_only.contains(&candidate) {
                standing.insert(choice.contribution.source.clone());
            } else if local_only.contains(&candidate) {
                restamp.insert(choice.contribution.source.clone());
            }
            continue;
        }
        let contribution = &choice.contribution;
        let pin = component
            .pins
            .iter()
            .find(|p| p.allocation.candidate == contribution.candidate)
            .ok_or(bad)?;
        let (evidence, local) = sources.get(&contribution.source).ok_or(bad)?;
        // M5 slice S6j6 (the implementer's correction under the
        // coordinator's ruling): a half that is kept apart with its pair and
        // that the case holds without an arrival (its cursor is context only,
        // S5b; for example its copy arrived alone on an earlier page and was
        // matched) is copied with its pair only when its cursor is live and
        // its account version is current (`peer_settled`). The row's content
        // is then the account's content of that identity, or (slice S6j9) a
        // change of this device that is not published; either way the copy
        // takes the row's content and decides nothing about the peer, whose
        // row and cursor stay as they are. Its copy never arrives again, so
        // the case stayed open for good before. Any other state of the peer
        // leaves the case open.
        if !arrived.contains(&contribution.candidate) {
            let mut settled = false;
            for e in record.evidence() {
                if evidence.identity == pin.allocation.target
                    && context_only(e)
                    && e.key == pin.allocation.target.encode()
                    && peer_settled(record, e, &contribution.source, &pin.allocation.target)?
                {
                    settled = true;
                }
            }
            if !settled {
                return Ok(None);
            }
        }
        // The copy's signature names the content that the copy will hold,
        // its partner's included, so that every device and every order of
        // arrival that keeps the same pair derives the same lineages.
        let own = kept_content(contribution.candidate, local);
        let partner = evidence
            .partner
            .as_ref()
            .and_then(|p| sources.get(p).map(|(_, s)| (p, s)))
            .map(|(row, s)| match candidate_of.get(row) {
                Some(c) => kept_content(*c, s),
                None => KeptContent {
                    title: s.title.clone(),
                    url: s.url.clone(),
                    layout: s.layout.clone(),
                },
            });
        let signature = copy_signature(
            (&own.title, &own.url),
            partner.as_ref().map(|p| (p.title.as_str(), p.url.as_str())),
            own.layout.as_deref(),
        );
        let target = &pin.allocation.target;
        let lineage = resolution::kept_copy_lineage(target, &signature);
        let key = Key::new(lineage.as_str().into(), target.owner().clone()).map_err(|_| bad)?;
        preferred.insert(contribution.clone(), lineage);
        kept.insert(contribution.clone(), (key, signature));
        content.insert(contribution.clone(), own);
        // Slice S6j8: a half that only this device changed is, by S4, also
        // this device's version at its identity (published there as an
        // edit); every other kept half leaves the account's version standing
        // there.
        if per_half && local_only.contains(&contribution.candidate) {
            restamp.insert(contribution.source.clone());
        } else {
            standing.insert(contribution.source.clone());
        }
    }
    let mut decision_sources: Vec<_> = component
        .sources
        .iter()
        .map(|s| (s.row.clone(), s.revision))
        .collect();
    decision_sources.sort();
    Ok(Some(Derived {
        decision: Decision {
            case: record.case(),
            evidence_digest: record.digest(),
            generation: record.context().generation,
            sources: decision_sources,
            choices,
        },
        preferred,
        kept,
        standing,
        restamp,
        content,
    }))
}

/// The mount's check of a recorded settlement's plan against its record:
/// the plan's operation is the case's derived one; its choices are the ones
/// `derive` computes, or (when another device's equal copies had already
/// landed here) the same with every kept copy archived; its new identities
/// are the preferred or the ordinary ones. Returns the rows whose arrival is
/// their reconciled payload and whether a stamp was reserved for a row's own
/// content, which `accept` checks against the recorded completion. A
/// settlement recorded under the literal rule of slice S2 (both kept where
/// only one side changed), or (slice S6j8) under the rule of the builds
/// before S6j8 (every kept copy with this device's content, a kept half that
/// only this device changed left standing at its identity), is an honest
/// record of that build and still mounts. Each rule is tried with `accept`
/// included, since a plan can be the same under two rules while the rows
/// whose arrival stands differ.
pub(crate) fn validate_plan(
    record: &Record,
    plan: &resolution::Plan,
    accept: impl Fn(&BTreeSet<LocalTabId>, bool) -> Result<(), RecordError>,
) -> Result<(), RecordError> {
    let check = || {
        let mut last = RecordError::InvalidPlan;
        for rule in [Rule::PerHalf, Rule::OneSide, Rule::Literal] {
            match validate_plan_with(record, plan, rule)
                .and_then(|(standing, restamped)| accept(&standing, restamped))
            {
                Ok(()) => return Ok(()),
                Err(e) => last = e,
            }
        }
        Err(last)
    };
    check().or_else(|_| recorded_class(check))
}
fn validate_plan_with(
    record: &Record,
    plan: &resolution::Plan,
    rule: Rule,
) -> Result<(BTreeSet<LocalTabId>, bool), RecordError> {
    let bad = RecordError::InvalidPlan;
    let derived = derive_with(record, rule)?.ok_or(bad)?;
    if plan.operation() != resolution::automatic_operation(record.case()) {
        return Err(bad);
    }
    let case = resolution::Case {
        id: record.case(),
        evidence_digest: record.digest(),
        component: record.component(),
    };
    if plan.decision() == &derived.decision {
        plan.validate_settlement_for(case, &derived.preferred)
            .map_err(|_| bad)?;
    } else {
        if derived.kept.is_empty() || plan.decision() != &all_archived(&derived.decision) {
            return Err(bad);
        }
        plan.validate_settlement_for(case, &BTreeMap::new())
            .map_err(|_| bad)?;
    }
    let restamped = !derived.restamp.is_empty();
    let mut reconciled_as_arrived = derived.standing;
    reconciled_as_arrived.extend(derived.restamp);
    Ok((reconciled_as_arrived, restamped))
}

fn all_archived(decision: &Decision) -> Decision {
    let mut archived = decision.clone();
    for choice in &mut archived.choices {
        choice.action = Action::Archive;
    }
    archived
}

/// The settlement of a split of three or four panes (M5 slice S5; the
/// coordinator's ruling on option 1, the design is the implementer's). Each
/// member of a unit is a case of its own (`data_pin_page_repairs` stages a
/// member like a solo), so a unit is decided over the group of its members'
/// cases and settles in one transaction, all members or none. A group is
/// connected by the splits on either side: the members of a split here, and
/// the members that an arrival's split names (a Pin that is a solo here and
/// a member of the account's unit joins the group of that unit).
pub(crate) struct UnitDerived {
    /// Each member's case and its share of the decision.
    pub cases: Vec<(OperationId, Derived)>,
    /// Each member's row and its split of three or four panes here (anchor
    /// row and slot); `None` for a member that is a solo here.
    pub slots: BTreeMap<LocalTabId, Option<(String, u8)>>,
    /// Whether every member's arrival stands (only the account changed the
    /// group, or this device's version is kept apart): the members then take
    /// the splits that the arrivals state, through the ordinary planner.
    pub standing: bool,
    /// Slice S6g: the Pins of the account that landed here as ordinary Pins
    /// and that the account's split names (row → identity and the account's
    /// version, which is the row's own). They take that split with the
    /// members; nothing else of them is decided.
    pub landed: BTreeMap<LocalTabId, (Key, Vec<u8>)>,
    /// Slice S6h: the halves of a pair here (row → the other half's row).
    pub pairs: BTreeMap<LocalTabId, LocalTabId>,
}

/// What groups a case with others (slice S5): its identities' lineages in the
/// native lookup form (one, or since slice S6h the two halves of a pair), its
/// split of three or four panes here (anchor row), and the lineages of the
/// splits that its arrivals state.
pub(crate) struct UnitCase {
    pub lineages: Vec<String>,
    pub anchor: Option<String>,
    pub named: Vec<String>,
}

/// The grouping of `record` when it is a case of one source that is a member
/// of a split of three or four panes here, or a solo here whose arrival
/// states such a split, or (slice S6h) the case of a pair here whose
/// arrivals state such a split; `None` otherwise (the case of one Pin or of a
/// pair, `derive`).
pub(crate) fn unit_case(record: &Record) -> Result<Option<UnitCase>, RecordError> {
    Ok(unit_members(record)?.map(|members| {
        let mut named = Vec::new();
        for m in &members {
            for lineage in split_wire::split_members(&m.incoming) {
                if !named.contains(&lineage) {
                    named.push(lineage);
                }
            }
        }
        UnitCase {
            lineages: members
                .iter()
                .map(|m| pin_identity::local_lineage_key(m.target.lineage()))
                .collect(),
            anchor: members[0]
                .local
                .unit
                .as_ref()
                .map(|(anchor, _)| anchor.clone()),
            named,
        }
    }))
}

/// The connected groups of `cases` (slice S5): two cases are joined when
/// their sources are members of one split here, or when the split that one
/// arrival states names one of the other's lineages.
pub(crate) fn unit_groups<T: Clone>(cases: &[(T, UnitCase)]) -> Vec<Vec<T>> {
    let mut group: Vec<usize> = (0..cases.len()).collect();
    fn root(group: &mut [usize], mut n: usize) -> usize {
        while group[n] != n {
            group[n] = group[group[n]];
            n = group[n];
        }
        n
    }
    for a in 0..cases.len() {
        for b in a + 1..cases.len() {
            let (x, y) = (&cases[a].1, &cases[b].1);
            if (x.anchor.is_some() && x.anchor == y.anchor)
                || y.lineages.iter().any(|l| x.named.contains(l))
                || x.lineages.iter().any(|l| y.named.contains(l))
            {
                let (ra, rb) = (root(&mut group, a), root(&mut group, b));
                group[ra] = rb;
            }
        }
    }
    let mut out: BTreeMap<usize, Vec<T>> = BTreeMap::new();
    for (n, case) in cases.iter().enumerate() {
        let r = root(&mut group, n);
        out.entry(r).or_default().push(case.0.clone());
    }
    out.into_values().collect()
}

struct UnitMember<'a> {
    record: &'a Record,
    candidate: u64,
    row: LocalTabId,
    target: Key,
    local: Source,
    incoming: wire::PinTabEntity,
    incoming_seed: Seed,
    /// Slice S6h: for a half of a pair here, the other half's row and its
    /// identity's lineage in the native lookup form.
    pair: Option<(LocalTabId, String)>,
    /// Slice S6g: the landed Pins whose context this record holds (on the
    /// record's first member only).
    landed: Vec<Landed>,
}

/// A Pin of the account that landed here as an ordinary Pin, held by a
/// unit member's record as context (slice S6g).
pub(crate) struct Landed {
    row: LocalTabId,
    key: Key,
    payload: Vec<u8>,
    incoming: wire::PinTabEntity,
}

/// Slice S6g (the implementer's design under the coordinator's rulings): the
/// landed Pin that a live cursor `evidence` of `record` describes, or `None`
/// when it is not one that a group can take as a member. It is one when the
/// cursor claims a source of the record that no binding names and no pin of
/// the record targets, the cursor owes nothing (no local change waits to be
/// published), the account's version is the reconciled one, and the row's
/// title and URL are that version's and it is in no split here: the row is
/// unchanged since it landed, so its local side is its arrival. A Pin that
/// the user changed here since it landed is not one (the group stays open).
/// A function of the record alone, so a mount decides it alike.
pub(crate) fn landed_context(
    record: &Record,
    evidence: &pin_repairs::Evidence,
) -> Result<Option<Landed>, RecordError> {
    let Some(current) = settled_current(record, evidence)? else {
        return Ok(None);
    };
    let component = record.component();
    let image = &current.image;
    if current.source.partner.is_some()
        || component
            .bindings
            .iter()
            .any(|b| b.sources.contains(&current.source.row))
        || component.pins.iter().any(|p| {
            p.allocation.target == image.key
                || p.allocation.base == image.key
                || p.arrivals.iter().any(|a| a.key == image.key)
        })
        || current.local.unit.is_some()
    {
        return Ok(None);
    }
    Ok(Some(Landed {
        row: current.image.claim,
        key: current.image.key,
        payload: current.image.server_payload,
        incoming: current.incoming,
    }))
}

/// A live cursor of a record that is settled and current (slices S6g, S6j6).
struct Current<'a> {
    image: pin_repairs::cursor::Image,
    source: &'a pin_identity::components::RowEvidence,
    local: Source,
    incoming: wire::PinTabEntity,
    reconciled: wire::PinTabEntity,
    /// Whether the row holds a change of this device that is not published:
    /// the cursor owes a publication, or the row's title or URL is not the
    /// reconciled version's.
    unpublished: bool,
}

/// The cursor `evidence` of `record` when it is settled and current: a live
/// claim of a source of the record (a recognized image has no pending
/// inbound, tombstone, deletion, rejection or request state) that owes
/// nothing (no local change waits to be published), whose account version is
/// the reconciled one, and whose row shows that version's title and URL. A
/// function of the record alone, so a mount decides it alike.
fn settled_current<'a>(
    record: &'a Record,
    evidence: &pin_repairs::Evidence,
) -> Result<Option<Current<'a>>, RecordError> {
    Ok(live_current(record, evidence)?.filter(|current| !current.unpublished))
}

/// The cursor `evidence` of `record` when it is live and its account version
/// is current (slice S6j9): as `settled_current`, but the row may hold a
/// change of this device that is not published (`Current::unpublished`).
fn live_current<'a>(
    record: &'a Record,
    evidence: &pin_repairs::Evidence,
) -> Result<Option<Current<'a>>, RecordError> {
    if evidence.kind != EvidenceKind::Cursor || !pin_repairs::cursor::recognized(&evidence.bytes) {
        return Ok(None);
    }
    let image = pin_repairs::cursor::decode_bound(record, evidence)?;
    let source = record
        .component()
        .sources
        .iter()
        .find(|s| s.row == image.claim)
        .ok_or(RecordError::InvalidImage)?;
    let entity = |bytes: &[u8]| -> Result<wire::PinTabEntity, RecordError> {
        let seed = Seed::new(bytes.to_vec()).map_err(|_| RecordError::InvalidImage)?;
        match seed.entity().kind.clone() {
            Some(wire::EntityKind::PinTab(p)) => Ok(p),
            _ => Err(RecordError::InvalidImage),
        }
    };
    let incoming = entity(&image.server_payload)?;
    let reconciled = entity(image.baseline.payload())?;
    let local = read_source(source)?;
    let content = |p: &wire::PinTabEntity| {
        (
            wire::value(&p.title).str().to_owned(),
            wire::value(&p.url).str().to_owned(),
        )
    };
    if content(&reconciled) != content(&incoming) {
        return Ok(None);
    }
    let unpublished =
        image.owes || (local.title.clone(), local.url.clone()) != content(&reconciled);
    Ok(Some(Current {
        image,
        source,
        local,
        incoming,
        reconciled,
        unpublished,
    }))
}

/// Slices S6j6 and S6j9: whether the cursor `evidence` lets the kept half
/// `row`, which the case holds without an arrival at `target`, be copied with
/// its pair: the cursor is live and its account version is current
/// (`live_current`), it is claimed by `row` at `target`, waits for no
/// partner, and the row's partner lineage is the reconciled version's.
///
/// Slice S6j9 (the coordinator's ruling on the implementer's finding): the
/// row may differ from the reconciled version in title, URL or layout, and
/// the cursor may owe a publication. That difference is a change of this
/// device that is not published, made before the case was staged (an S4
/// restamp or the user's own edit), and the half is then slice S6j8's half
/// that only this device changed: the copy takes the row's content, and the
/// row keeps it at its identity, where it is published once the case has
/// settled. It is safe to read the row for this because an open case's
/// footprint admits no command on the row and no publication of it, so the
/// row that the settlement reads is the row that it copies, and the account's
/// side is fixed by "the reconciled version is the server's". S6j6 required
/// the row to show the reconciled version and the cursor to owe nothing; the
/// publication that would have made it so is refused while the case is open,
/// so such a case never settled. `landed_context` keeps the strict test: a
/// landed Pin is taken as the account's version of a new member, while a
/// peer half is copied as this device's version of a pair it already had.
fn peer_settled(
    record: &Record,
    evidence: &pin_repairs::Evidence,
    row: &LocalTabId,
    target: &Key,
) -> Result<bool, RecordError> {
    let Some(current) = live_current(record, evidence)? else {
        return Ok(false);
    };
    let lineage = |text: &str| (!text.is_empty()).then(|| pin_identity::local_lineage_key(text));
    Ok(&current.image.claim == row
        && &current.image.key == target
        && !current.image.has_partner_wait
        && current
            .source
            .signature
            .parts()
            .2
            .map(pin_identity::local_lineage_key)
            == lineage(wire::value(&current.reconciled.split_partner_uuid).str()))
}

/// The members that `record` gives a group (slices S5, S6g and S6h), or
/// `None` when it is not a case that a group settles: one Pin that is a member
/// of a split of three or four panes here or whose arrival states such a
/// split, or (slice S6h) the two halves of a pair here, each with an arrival of
/// its own identity, when an arrival states a split of three or four panes
/// (another device grew the pair). Every other record of a pair is the case
/// of `derive`, as before.
fn unit_members(record: &Record) -> Result<Option<Vec<UnitMember<'_>>>, RecordError> {
    let bad = RecordError::InvalidPlan;
    let component = record.component();
    if resolution::unresolved(component) {
        return Ok(None);
    }
    // Slice S6g: besides the incoming payloads and envelopes, a member's
    // record may hold landed Pins as context, each a source of its own.
    let mut landed = Vec::new();
    for e in record.evidence() {
        match e.kind {
            EvidenceKind::IncomingPayload | EvidenceKind::IncomingEnvelope => {}
            EvidenceKind::Cursor => match landed_context(record, e)? {
                Some(context) => landed.push(context),
                None => return Ok(None),
            },
            _ => return Ok(None),
        }
    }
    let count = component.pins.len();
    let contexts: BTreeSet<&LocalTabId> = landed.iter().map(|l| &l.row).collect();
    if !(1..=2).contains(&count)
        || component.bindings.len() != count
        || component.sources.len() != count + landed.len()
        || contexts.len() != landed.len()
    {
        return Ok(None);
    }
    let mut members = Vec::with_capacity(count);
    let mut partners = Vec::with_capacity(count);
    for pin in &component.pins {
        let Some(binding) = component
            .bindings
            .iter()
            .find(|b| b.candidate == pin.allocation.candidate)
        else {
            return Ok(None);
        };
        let ([row], Some(evidence)) = (
            binding.sources.as_slice(),
            component
                .sources
                .iter()
                .find(|s| binding.sources.contains(&s.row)),
        ) else {
            return Ok(None);
        };
        if contexts.contains(row)
            || pin.allocation.members.len() != 1
            || binding.sources != [evidence.row.clone()]
            || (count == 1 && evidence.partner.is_some())
        {
            return Ok(None);
        }
        let local = read_source(evidence)?;
        let Some(newest) = pin.arrivals.iter().max_by_key(|a| a.version) else {
            return Ok(None);
        };
        if pin
            .arrivals
            .iter()
            .any(|a| a.key != newest.key || a.server_id != newest.server_id)
            || newest.key != pin.allocation.target
            || evidence.identity != pin.allocation.target
        {
            return Ok(None);
        }
        let key = pin_repairs::arrival_key(newest);
        let payload = &record
            .evidence()
            .iter()
            .find(|e| e.kind == EvidenceKind::IncomingPayload && e.key == key)
            .ok_or(RecordError::MissingEvidence)?
            .bytes;
        let incoming_seed = Seed::new(payload.clone()).map_err(|_| RecordError::MissingEvidence)?;
        let Some(wire::EntityKind::PinTab(incoming)) = incoming_seed.entity().kind.clone() else {
            return Err(bad);
        };
        partners.push(evidence.partner.clone());
        members.push(UnitMember {
            record,
            candidate: pin.allocation.candidate,
            row: evidence.row.clone(),
            target: pin.allocation.target.clone(),
            local,
            incoming,
            incoming_seed,
            pair: None,
            landed: Vec::new(),
        });
    }
    if let [m] = members.as_slice() {
        if m.local.unit.is_none() && split_wire::unit_members(&m.incoming).is_empty() {
            return Ok(None);
        }
    } else {
        // Slice S6h: the two halves of a pair here, linked to each other and
        // in no wider split here, an arrival of which states a split of three
        // or four panes (the account grew the pair). Such a record was never
        // settled as a pair's: `derive` leaves every arrival that names panes.
        let own: Vec<String> = members
            .iter()
            .map(|m| pin_identity::local_lineage_key(m.target.lineage()))
            .collect();
        if members[0].row == members[1].row
            || partners[0].as_ref() != Some(&members[1].row)
            || partners[1].as_ref() != Some(&members[0].row)
            || members.iter().any(|m| m.local.unit.is_some())
            || own[0] == own[1]
            || members
                .iter()
                .all(|m| split_wire::unit_members(&m.incoming).is_empty())
        {
            return Ok(None);
        }
        members[0].pair = Some((members[1].row.clone(), own[1].clone()));
        members[1].pair = Some((members[0].row.clone(), own[0].clone()));
    }
    members[0].landed = landed;
    Ok(Some(members))
}

/// The decision over one group's cases, or `None` when the group does not
/// settle (it stays open and is tried again by the next pass): a record that
/// is not one Pin with an arrival of its own identity, a split here whose
/// members are not exactly the group's members of slots `0..n` for three or
/// four members, or arrivals that do not agree with each other on the split
/// they state (every lineage that a member's arrival names is a member of the
/// group whose own arrival names the same split, its own included). The group
/// is judged whole: equal (each member's title and URL, the member list of
/// its split in pane order, the layout in the wire's form) → one version,
/// nothing kept apart; only one side changed since the members' kept seeds →
/// that side's version; both changed, or a member without a seed of its
/// identity → the account's version stands and this device's is kept apart
/// as new Pins, each split here as a new whole unit. Since slice S6g a lineage
/// that the arrivals name may also be a Pin that landed here as an ordinary
/// Pin and that a member's record holds as context (`landed_context`): it is
/// a member of the account's split whose local side is its arrival, so it
/// changed on neither side, and it joins only an account split that stands.
/// Since slice S6h a record may be the case of a pair here (both halves): the
/// pair is this device's split of the group, compared as a pair (its partner
/// link, no member list), and kept apart, when it is, as a whole pair, as
/// `derive` keeps a pair. A function of the records alone, so a mount
/// recomputes it.
pub(crate) fn derive_unit(records: &[&Record]) -> Result<Option<UnitDerived>, RecordError> {
    let bad = RecordError::InvalidPlan;
    let mut members = Vec::with_capacity(records.len());
    for record in records {
        let Some(found) = unit_members(record)? else {
            return Ok(None);
        };
        members.extend(found);
    }
    members.sort_by(|a, b| {
        (&a.local.unit, a.target.lineage()).cmp(&(&b.local.unit, b.target.lineage()))
    });
    // Slice S6g: the landed Pins that the members' records hold as context
    // follow the members in the index. Each is a member of the account's
    // split whose local side is its arrival: it changed on neither side.
    let landed: Vec<&Landed> = members.iter().flat_map(|m| &m.landed).collect();
    let count = members.len();
    let lineage = |m: &UnitMember<'_>| pin_identity::local_lineage_key(m.target.lineage());
    let lineages: Vec<String> = members
        .iter()
        .map(lineage)
        .chain(
            landed
                .iter()
                .map(|l| pin_identity::local_lineage_key(l.key.lineage())),
        )
        .collect();
    let index: BTreeMap<&str, usize> = lineages
        .iter()
        .enumerate()
        .map(|(n, l)| (l.as_str(), n))
        .collect();
    if members.is_empty() || index.len() != lineages.len() {
        return Ok(None);
    }
    // The splits here: every one complete within the group.
    let mut splits: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (n, m) in members.iter().enumerate() {
        if let Some((anchor, _)) = &m.local.unit {
            splits.entry(anchor.as_str()).or_default().push(n);
        }
    }
    for list in splits.values() {
        if !(3..=4).contains(&list.len())
            || list.iter().enumerate().any(|(slot, n)| {
                members[*n]
                    .local
                    .unit
                    .as_ref()
                    .is_none_or(|(_, s)| usize::from(*s) != slot)
            })
        {
            return Ok(None);
        }
    }
    let here = |n: usize| -> (Vec<String>, Option<String>, Option<&Vec<usize>>) {
        match &members[n].local.unit {
            Some((anchor, _)) => {
                let list = &splits[anchor.as_str()];
                (
                    list.iter().map(|m| lineages[*m].clone()).collect(),
                    wire_form(members[list[0]].local.layout.as_deref()),
                    Some(list),
                )
            }
            None => (
                Vec::new(),
                wire_form(members[n].local.layout.as_deref()),
                None,
            ),
        }
    };
    // The split each arrival states, and agreement between the arrivals.
    let stated: Vec<Vec<String>> = members
        .iter()
        .map(|m| split_wire::split_members(&m.incoming))
        .chain(
            landed
                .iter()
                .map(|l| split_wire::split_members(&l.incoming)),
        )
        .collect();
    for (n, split) in stated.iter().enumerate() {
        if split.is_empty() {
            continue;
        }
        if !split.contains(&lineages[n])
            || split.iter().any(|l| {
                index
                    .get(l.as_str())
                    .is_none_or(|&other| stated[other] != *split)
            })
        {
            return Ok(None);
        }
    }
    // The layout of a split is its anchor's (`split_wire::layout_anchor`), as
    // the landing decides it; a solo's is its own field.
    let layout_of = |entities: &dyn Fn(usize) -> Option<wire::PinTabEntity>,
                     n: usize|
     -> Result<Option<String>, RecordError> {
        let own = entities(n).ok_or(bad)?;
        let decider = match split_wire::split_members(&own).first() {
            None => Some(own),
            Some(anchor) => match index.get(anchor.as_str()) {
                Some(&a) => entities(a),
                None => Some(own),
            },
        };
        Ok(wire_form(
            decider.as_ref().map(|e| wire::value(&e.split_layout).str()),
        ))
    };
    let class =
        |seed: &Seed, layout: Option<&str>| settlement_class(Some(seed), layout).map_err(|_| bad);
    let present = |field: &Option<wire::SettingValue>| {
        let text = wire::value(field).str();
        (!text.is_empty()).then(|| pin_identity::local_lineage_key(text))
    };
    let incoming = |n: usize| {
        Some(match n.checked_sub(count) {
            None => members[n].incoming.clone(),
            Some(l) => landed[l].incoming.clone(),
        })
    };
    let seed_entity = |n: usize| {
        if let Some(l) = n.checked_sub(count) {
            return Some(landed[l].incoming.clone());
        }
        members[n]
            .local
            .seed
            .as_ref()
            .filter(|s| s.key() == &members[n].target)
            .and_then(|s| match &s.entity().kind {
                Some(wire::EntityKind::PinTab(p)) => Some(p.clone()),
                _ => None,
            })
    };
    let mut equal = true;
    let mut local_changed = false;
    let mut account_changed = false;
    let mut baseline = true;
    for (n, m) in members.iter().enumerate() {
        let (list, local_layout, _) = here(n);
        let account_layout = layout_of(&incoming, n)?;
        let (mine_class, theirs_class) = match &m.local.seed {
            Some(own) => (
                class(own, local_layout.as_deref())?,
                class(&m.incoming_seed, account_layout.as_deref())?,
            ),
            None => (Vec::new(), Vec::new()),
        };
        let mine = VariantSignature {
            content: ContentSignature {
                title: m.local.title.clone(),
                url: m.local.url.clone(),
            },
            // Slice S6h: a half of a pair here states its partner.
            partner_lineage: m.pair.as_ref().map(|(_, lineage)| lineage.clone()),
            partner_content: None,
            layout: local_layout,
            pane_lineages: list,
            wire_class: mine_class,
        };
        let theirs = VariantSignature {
            content: ContentSignature {
                title: wire::value(&m.incoming.title).str().into(),
                url: wire::value(&m.incoming.url).str().into(),
            },
            partner_lineage: present(&m.incoming.split_partner_uuid),
            partner_content: None,
            layout: account_layout,
            pane_lineages: split_wire::pane_lineages(&m.incoming.split_pane_uuids),
            wire_class: theirs_class,
        };
        equal &= mine.equivalent(&theirs);
        match (seed_entity(n), &m.local.seed) {
            (Some(was), Some(seed)) => {
                let was_layout = layout_of(&seed_entity, n)?;
                let was = VariantSignature {
                    content: ContentSignature {
                        title: wire::value(&was.title).str().into(),
                        url: wire::value(&was.url).str().into(),
                    },
                    partner_lineage: present(&was.split_partner_uuid),
                    partner_content: None,
                    layout: was_layout.clone(),
                    pane_lineages: split_wire::pane_lineages(&was.split_pane_uuids),
                    wire_class: class(seed, was_layout.as_deref())?,
                };
                local_changed |= !mine.equivalent(&was);
                account_changed |= !theirs.equivalent(&was);
            }
            _ => baseline = false,
        }
    }
    let (account_only, local_only, differing) = if equal {
        (false, false, false)
    } else if !baseline {
        (false, false, true)
    } else {
        match (local_changed, account_changed) {
            (false, true) => (true, false, false),
            (true, false) => (false, true, false),
            _ => (false, false, true),
        }
    };
    // A landed Pin joins only a split of the account that stands: when this
    // device's version would stand instead, the landed Pin would have to
    // leave the account's split, which is not decided here (stays open).
    if !(landed.is_empty() || account_only || differing) {
        return Ok(None);
    }
    let mut cases = Vec::with_capacity(records.len());
    for record in records {
        // The record's members: one, or the two halves of a pair here.
        let own: Vec<usize> = (0..count)
            .filter(|n| members[*n].record.case() == record.case())
            .collect();
        let component = record.component();
        let set: BTreeSet<u64> = if differing {
            own.iter().map(|n| members[*n].candidate).collect()
        } else {
            BTreeSet::new()
        };
        let choices = resolution::automatic_choices(component, &set).map_err(|_| bad)?;
        let mut preferred = BTreeMap::new();
        let mut kept = BTreeMap::new();
        for choice in &choices {
            if matches!(choice.action, Action::KeepNew { .. }) {
                let n = *own
                    .iter()
                    .find(|n| members[**n].candidate == choice.contribution.candidate)
                    .ok_or(bad)?;
                let m = &members[n];
                // A member of a split here is kept apart as a member of a new
                // whole unit; (slice S6h) a half of a pair here as a half of a
                // new pair, with the signature `derive` gives a pair's copy;
                // a solo here as a new solo Pin.
                let (_, layout, split) = here(n);
                let partner = match &m.pair {
                    Some((row, _)) => {
                        let other = members.iter().find(|o| &o.row == row).ok_or(bad)?;
                        Some((other.local.title.as_str(), other.local.url.as_str()))
                    }
                    None => None,
                };
                let signature = match (split, &m.local.unit) {
                    (Some(list), Some((_, slot))) => {
                        let contents: Vec<(&str, &str)> = list
                            .iter()
                            .map(|i| {
                                (
                                    members[*i].local.title.as_str(),
                                    members[*i].local.url.as_str(),
                                )
                            })
                            .collect();
                        unit_copy_signature(*slot, &contents, layout.as_deref())
                    }
                    _ => copy_signature(
                        (&m.local.title, &m.local.url),
                        partner,
                        m.local.layout.as_deref(),
                    ),
                };
                let lineage = resolution::kept_copy_lineage(&m.target, &signature);
                let key =
                    Key::new(lineage.as_str().into(), m.target.owner().clone()).map_err(|_| bad)?;
                preferred.insert(choice.contribution.clone(), lineage);
                kept.insert(choice.contribution.clone(), (key, signature));
            }
        }
        let rows: BTreeSet<LocalTabId> = own.iter().map(|n| members[*n].row.clone()).collect();
        cases.push((
            record.case(),
            Derived {
                decision: Decision {
                    case: record.case(),
                    evidence_digest: record.digest(),
                    generation: record.context().generation,
                    // Every source of the record: the member's and (slice
                    // S6g) the landed Pins' that it holds as context.
                    sources: {
                        let mut all: Vec<_> = component
                            .sources
                            .iter()
                            .map(|s| (s.row.clone(), s.revision))
                            .collect();
                        all.sort();
                        all
                    },
                    choices,
                },
                preferred,
                kept,
                standing: if account_only || differing {
                    rows.clone()
                } else {
                    BTreeSet::new()
                },
                restamp: if local_only { rows } else { BTreeSet::new() },
                content: BTreeMap::new(),
            },
        ));
    }
    Ok(Some(UnitDerived {
        cases,
        slots: members
            .iter()
            .map(|m| (m.row.clone(), m.local.unit.clone()))
            .collect(),
        standing: account_only || differing,
        landed: landed
            .iter()
            .map(|l| (l.row.clone(), (l.key.clone(), l.payload.clone())))
            .collect(),
        pairs: members
            .iter()
            .filter_map(|m| m.pair.as_ref().map(|(row, _)| (m.row.clone(), row.clone())))
            .collect(),
    }))
}

/// The mount's check of the settled cases of one unit (slice S5): the group
/// is recomputed from its records (`derive_unit`), every member's plan is
/// the one recomputed for it, or (when another device's copy of the same
/// unit had already landed here) every member's is the same with every kept
/// copy archived, and every member's completion is valid for its plan. A
/// member without its complete sibling set, or siblings that disagree, is
/// refused as a tampered settlement is.
pub(crate) fn validate_unit(
    members: &[(&Record, &resolution::Plan, &crate::pin_repairs::Resolved)],
) -> Result<(), RecordError> {
    validate_unit_with(members).or_else(|_| recorded_class(|| validate_unit_with(members)))
}
fn validate_unit_with(
    members: &[(&Record, &resolution::Plan, &crate::pin_repairs::Resolved)],
) -> Result<(), RecordError> {
    let bad = RecordError::InvalidPlan;
    let records: Vec<&Record> = members.iter().map(|m| m.0).collect();
    let unit = derive_unit(&records)?.ok_or(bad)?;
    let first = members.first().ok_or(bad)?.2;
    let archived = members.iter().any(|(record, plan, _)| {
        unit.cases.iter().any(|(case, derived)| {
            *case == record.case()
                && !derived.kept.is_empty()
                && plan.decision() == &all_archived(&derived.decision)
        })
    });
    for (record, plan, resolved) in members {
        let (_, derived) = unit
            .cases
            .iter()
            .find(|(case, _)| *case == record.case())
            .ok_or(bad)?;
        if plan.operation() != resolution::automatic_operation(record.case())
            || resolved.revision != first.revision
            || resolved.sequence != first.sequence
        {
            return Err(bad);
        }
        let case = resolution::Case {
            id: record.case(),
            evidence_digest: record.digest(),
            component: record.component(),
        };
        if archived {
            if derived.kept.is_empty() || plan.decision() != &all_archived(&derived.decision) {
                return Err(bad);
            }
            plan.validate_settlement_for(case, &BTreeMap::new())
                .map_err(|_| bad)?;
        } else {
            if plan.decision() != &derived.decision {
                return Err(bad);
            }
            plan.validate_settlement_for(case, &derived.preferred)
                .map_err(|_| bad)?;
        }
        let mut standing = derived.standing.clone();
        standing.extend(derived.restamp.iter().cloned());
        resolved.validate_settlement(record, plan, &standing, !derived.restamp.is_empty())?;
    }
    Ok(())
}

impl Store<'_, '_> {
    /// The settle pass: records and applies the Store's decision for every
    /// open case that has no host decision, one transaction per case. A case
    /// that `derive` leaves open, or whose application the current state
    /// refuses (`UnsupportedState`: a missing owner mapping, a held newer
    /// version, a footprint that meets another case), stays open and is
    /// tried again by the next pass. It runs after each committed pull page
    /// (so before a round publishes) and once after a mount.
    pub(in crate::data) fn settle_pin_repairs(&mut self) -> Result<(), Error> {
        // Slice S6k: kept rows whose identity the account deleted first, so
        // the cases below meet the rows that stay.
        self.settle_kept_deaths()?;
        #[cfg(test)]
        if tests::KEEP_PIN_REPAIR_CASES.with(std::cell::Cell::get) {
            return Ok(());
        }
        let cases: Vec<_> = pin_repairs::pending_in_view(&self.db)
            .map_err(repairs::error)?
            .into_iter()
            .filter(|p| p.is_pending() && p.decision.is_none())
            .map(|p| p.record.case())
            .collect();
        for case in cases {
            match self.settle_pin_repair(case) {
                Ok(()) | Err(Error::UnsupportedState) => {}
                Err(error) => return Err(error),
            }
        }
        // Slice S6g: a group whose account split names a Pin that landed here
        // as an ordinary Pin first takes that Pin as context.
        self.add_landed_contexts()?;
        // Slice S5: the members' cases of each group of splits of three or
        // four panes.
        let mut grouped = Vec::new();
        for pending in pin_repairs::pending_in_view(&self.db).map_err(repairs::error)? {
            if !pending.is_pending() || pending.decision.is_some() {
                continue;
            }
            if let Some(case) = unit_case(&pending.record).map_err(|_| Error::InvalidData)? {
                grouped.push((pending.record.case(), case));
            }
        }
        for cases in unit_groups(&grouped) {
            match self.settle_pin_unit(&cases) {
                Ok(()) | Err(Error::UnsupportedState) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    /// Settles one group's cases (`unit_groups`) in one transaction, all or
    /// none (slice S5). The group settles only when every split here is
    /// still exactly its recorded members in their recorded slots and every
    /// solo here is still a solo; otherwise it stays open.
    fn settle_pin_unit(&mut self, cases: &[OperationId]) -> Result<(), Error> {
        let mut pendings = Vec::with_capacity(cases.len());
        for case in cases {
            let Some(pending) = pin_repairs::read(&self.db, *case).map_err(repairs::error)? else {
                return Ok(());
            };
            if !pending.is_pending() || pending.decision.is_some() {
                return Ok(());
            }
            pendings.push(pending);
        }
        let records: Vec<&Record> = pendings.iter().map(|p| &p.record).collect();
        let Some(unit) = derive_unit(&records).map_err(|_| Error::InvalidData)? else {
            return Ok(());
        };
        let mut sizes: BTreeMap<&str, i64> = BTreeMap::new();
        for (anchor, _) in unit.slots.values().flatten() {
            *sizes.entry(anchor.as_str()).or_default() += 1;
        }
        for (row, split) in &unit.slots {
            let now: Option<(Option<String>, Option<i64>, Option<String>)> = self
                .db
                .query_row(
                    "SELECT split_anchor,split_slot,split_partner FROM tab_rows WHERE local_id=? AND row_kind=3",
                    [row.as_str()],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            let recorded = split
                .as_ref()
                .map(|(anchor, slot)| (anchor.clone(), i64::from(*slot)));
            // Slice S6h: a half of a pair here is still linked to its
            // recorded other half; every other member is in no pair.
            let partner = unit.pairs.get(row).map(LocalTabId::as_str);
            if now
                .as_ref()
                .is_none_or(|(a, s, p)| p.as_deref() != partner || a.clone().zip(*s) != recorded)
            {
                return Ok(());
            }
        }
        for (anchor, size) in sizes {
            let members: i64 = self.db.query_row(
                "SELECT count(*) FROM tab_rows WHERE row_kind=3 AND split_anchor=?",
                [anchor],
                |r| r.get(0),
            )?;
            if members != size {
                return Ok(());
            }
        }
        let (revision, sequence) = header(&self.db)?;
        // Slice S6g: a landed Pin settles with the group only while its row
        // and its cursor are exactly what the record holds.
        for pending in &pendings {
            let record = &pending.record;
            for evidence in record
                .evidence()
                .iter()
                .filter(|e| e.kind == EvidenceKind::Cursor)
            {
                if !pin_repairs::cursor::current_matches(&self.db, record, evidence)
                    .map_err(repairs::error)?
                {
                    return Ok(());
                }
            }
            let context: Vec<LocalTabId> = record
                .component()
                .sources
                .iter()
                .filter(|s| unit.landed.contains_key(&s.row))
                .map(|s| s.row.clone())
                .collect();
            if context.is_empty() {
                continue;
            }
            let images = crate::pin_evidence::capture_in_view(
                &self.db,
                record.store(),
                StoreRevision::new(revision).map_err(|_| Error::InvalidData)?,
                &context,
            )
            .map_err(|_| Error::UnsupportedState)?;
            if images.len() != context.len()
                || images.iter().any(|image| {
                    record
                        .component()
                        .sources
                        .iter()
                        .find(|s| s.row == image.row)
                        // Slice S6i: a later landing may move the row (its
                        // local place and revision); every other cell must
                        // be the recorded one (`same_but_place`, stricter
                        // than the comparable image, which also leaves out
                        // the split columns).
                        .is_none_or(|s| {
                            !crate::pin_evidence::same_but_place(&image.original, &s.original)
                        })
                })
            {
                return Ok(());
            }
        }
        let next = StoreRevision::new(revision.checked_add(1).ok_or(Error::Exhausted)?)
            .map_err(|_| Error::InvalidData)?;
        let next_sequence = StorageSequence::new(sequence.checked_add(1).ok_or(Error::Exhausted)?)
            .map_err(|_| Error::InvalidData)?;
        let mut kept = BTreeMap::new();
        for (_, derived) in &unit.cases {
            kept.extend(derived.kept.clone());
        }
        let present = pins::kept_copies_present(&self.db, &kept)?;
        // Slice S6j12: another device's copies of the same kept unit are
        // partly here, waiting for their unit; the group waits with them.
        if !present && pins::kept_members_pending(&self.db, &kept)? {
            return Ok(());
        }
        let mut planned = Vec::with_capacity(pendings.len());
        let mut restamps = false;
        // Slice S6j14: the fallback is whole for the unit too (every member's
        // case sees the same identities taken).
        let whole = match pendings.first() {
            Some(first) => whole_fallback(&pins::occupancy(&self.db, first)?.1, &kept),
            None => false,
        };
        for pending in pendings {
            let (_, derived) = unit
                .cases
                .iter()
                .find(|(case, _)| *case == pending.record.case())
                .ok_or(Error::InvalidData)?;
            let (decision, preferred) = if present {
                (all_archived(&derived.decision), BTreeMap::new())
            } else {
                (
                    derived.decision.clone(),
                    if whole {
                        BTreeMap::new()
                    } else {
                        derived.preferred.clone()
                    },
                )
            };
            let (rows, keys) = pins::occupancy(&self.db, &pending)?;
            let case = pending.record.case();
            let plan = resolution::plan_minting(
                pending.record.store(),
                resolution::automatic_operation(case),
                resolution::Case {
                    id: case,
                    evidence_digest: pending.record.digest(),
                    component: pending.record.component(),
                },
                &decision,
                &rows,
                &keys,
                &preferred,
            )
            .map_err(|_| Error::UnsupportedState)?;
            restamps |= !derived.restamp.is_empty();
            let built = pins::build_settlement(
                &self.db,
                pending,
                plan,
                (next, next_sequence),
                preferred,
                pins::Sides {
                    standing: derived.standing.clone(),
                    restamp: derived.restamp.clone(),
                    content: BTreeMap::new(),
                    unit: true,
                },
            )?;
            // Slice S6a: a group built while a scope choice is pending settles
            // in the unchanged actual scope under the fence (`physical_scope`).
            planned.push(built);
        }
        // The shares are built from the same state and placed together.
        pins::place_unit(&self.db, &mut planned)?;
        let mut rows = Vec::new();
        let mut keys = Vec::new();
        for built in &planned {
            let (r, k) = built.rows_and_keys();
            rows.extend(r);
            keys.extend(k);
        }
        let group: BTreeSet<OperationId> = cases.iter().copied().collect();
        if repairs::load_excluding(&self.db, revision, &group)?
            .footprint(&rows, &keys)
            .is_some()
        {
            return Err(Error::UnsupportedState);
        }
        let duration = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Clock)?;
        let date = LocalTimestamp::from_unix_seconds_and_nanoseconds(
            i64::try_from(duration.as_secs()).map_err(|_| Error::Clock)?,
            duration.subsec_nanos(),
        )
        .map_err(|_| Error::Clock)?;
        let stamp = if planned.iter().any(|built| built.creates()) || restamps {
            let wall = date
                .to_wire_milliseconds(MillisecondRounding::NearestTiesAwayFromZero)
                .map_err(|_| Error::Clock)?;
            let floor = pins::validate(&self.db, revision)?
                .max(repairs::load(&self.db, revision)?.high_water);
            Some(self.control.reserve(wall, floor)?)
        } else {
            None
        };
        self.commit_lifecycle_checked(
            |db| {
                // The gates once before the members' shares are applied, and
                // again once all are recorded (`apply_repair` skips them for
                // a unit's share).
                repairs::load(db, header(db)?.0)?;
                for built in &planned {
                    pins::apply_repair(db, built, stamp, date, next, |_| Ok(()))?;
                }
                pins::finish_unit(
                    db,
                    &planned,
                    &unit.slots,
                    &unit.landed,
                    unit.standing,
                    stamp,
                    date,
                    next,
                )
            },
            |db| {
                for built in &planned {
                    pins::finish_unit_member(db, built, stamp, next, next_sequence.get())?;
                }
                // The written records are read back as a mount reads them,
                // which recomputes the whole group from its records.
                for case in cases {
                    if !pin_repairs::read(db, *case)
                        .map_err(|_| Error::InvalidData)?
                        .is_some_and(|p| p.settled)
                    {
                        return Err(Error::InvalidData);
                    }
                }
                repairs::load(db, header(db)?.0)?;
                Ok(())
            },
        )
    }

    /// Slice S6g (the implementer's design under the coordinator's rulings):
    /// for each group of open unit members' cases without a host decision
    /// whose arrivals name a lineage that no member holds, the Pins of those
    /// lineages that landed here as ordinary Pins of the account enter the
    /// record of the group's first case as context (its cursor and its row's
    /// image), through a successor record in a commit of its own, so that the
    /// group can be decided from its records. A group is refreshed only when
    /// every named lineage has such a Pin, no other case holds it, and the
    /// group with the successor settles (`derive_unit`); otherwise it stays
    /// as it is. Nothing of a row changes here.
    fn add_landed_contexts(&mut self) -> Result<(), Error> {
        let mut grouped = Vec::new();
        let mut open = BTreeMap::new();
        for pending in pin_repairs::pending_in_view(&self.db).map_err(repairs::error)? {
            if !pending.is_pending() || pending.decision.is_some() {
                continue;
            }
            if let Some(case) = unit_case(&pending.record).map_err(|_| Error::InvalidData)? {
                grouped.push((pending.record.case(), case));
                open.insert(pending.record.case(), pending);
            }
        }
        for mut cases in unit_groups(&grouped) {
            cases.sort();
            let group: Vec<&pin_repairs::Pending> = cases.iter().map(|c| &open[c]).collect();
            match self.add_landed_context(&group) {
                Ok(()) | Err(Error::UnsupportedState) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    fn add_landed_context(&mut self, group: &[&pin_repairs::Pending]) -> Result<(), Error> {
        let invalid = |_| Error::InvalidData;
        let mut held = BTreeSet::new();
        let mut named = BTreeSet::new();
        let mut owner = None;
        for pending in group {
            let Some(members) = unit_members(&pending.record).map_err(invalid)? else {
                return Ok(());
            };
            for member in members {
                held.insert(pin_identity::local_lineage_key(member.target.lineage()));
                held.extend(
                    member
                        .landed
                        .iter()
                        .map(|l| pin_identity::local_lineage_key(l.key.lineage())),
                );
                named.extend(split_wire::split_members(&member.incoming));
                owner.get_or_insert_with(|| member.target.owner().clone());
            }
        }
        let (Some(owner), Some(first)) = (owner, group.first()) else {
            return Ok(());
        };
        let missing: Vec<&String> = named.difference(&held).collect();
        if missing.is_empty() {
            return Ok(());
        }
        let (view, _) = header(&self.db)?;
        let view = StoreRevision::new(view).map_err(|_| Error::InvalidData)?;
        let store = first.record.store();
        let mut contexts = Vec::with_capacity(missing.len());
        for lineage in missing {
            let Some(found) = pins::landed_source(&self.db, store, view, lineage, &owner)? else {
                return Ok(());
            };
            contexts.push(found);
        }
        let cases: BTreeSet<OperationId> = group.iter().map(|p| p.record.case()).collect();
        let rows: Vec<LocalTabId> = contexts.iter().map(|(s, _)| s.row.clone()).collect();
        let keys: Vec<Key> = contexts.iter().map(|(s, _)| s.identity.clone()).collect();
        if repairs::load_excluding(&self.db, view.get(), &cases)?
            .footprint(&rows, &keys)
            .is_some()
        {
            return Ok(());
        }
        let mut component = first.record.component().clone();
        let mut evidence = first.record.evidence().to_vec();
        let mut hash = Sha256::new();
        hash.update(b"phi-pin-unit-landed-context-case-v1\0");
        hash.update(first.record.case().as_bytes());
        hash.update(first.record.digest());
        for (source, cursor) in contexts {
            hash.update((cursor.bytes.len() as u64).to_be_bytes());
            hash.update(&cursor.bytes);
            component.sources.push(source);
            evidence.push(cursor);
        }
        let digest: [u8; 32] = hash.finalize().into();
        let case =
            OperationId::from_bytes(digest[..16].try_into().map_err(|_| Error::InvalidData)?);
        let Ok(next) = Record::new(store, case, view, component, evidence) else {
            return Ok(());
        };
        if !pin_repairs::complete_successor(&first.record, &next) {
            return Ok(());
        }
        let mut records: Vec<&Record> = group.iter().map(|p| &p.record).collect();
        records[0] = &next;
        if derive_unit(&records).map_err(invalid)?.is_none() {
            return Ok(());
        }
        if self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM pin_identity_repairs WHERE operation_uuid=?1) OR EXISTS(SELECT 1 FROM command_receipts WHERE operation_uuid=?1) OR EXISTS(SELECT 1 FROM prepared_batches WHERE batch_uuid=?1 OR request_uuid=?1) OR EXISTS(SELECT 1 FROM host_effects WHERE effect_uuid=?1 OR operation_uuid=?1)",
            [case.as_bytes().as_slice()],
            |r| r.get::<_, bool>(0),
        )? || crate::data::enrollment::contains(&self.db, case)?
        {
            return Ok(());
        }
        // The staging and the link run as a page's do: the record is current
        // (its images and cursors are captured again and compared), and it
        // becomes readable when this commit advances the header.
        let skip = |error: pin_repairs::Error| match error {
            pin_repairs::Error::StaleEvidence
            | pin_repairs::Error::CaseConflict
            | pin_repairs::Error::UnsupportedState => Error::UnsupportedState,
            other => repairs::error(other),
        };
        let old = (*first).clone();
        self.commit_lifecycle_checked(
            |db| {
                pin_repairs::stage_in_page(db, std::slice::from_ref(&next), |_, _| Ok(()))
                    .map_err(skip)?;
                pin_repairs::supersede_in_page(db, &[(old, next.clone())], |_| Ok(())).map_err(skip)
            },
            |db| {
                repairs::load(db, header(db)?.0)?;
                Ok(())
            },
        )
    }

    fn settle_pin_repair(&mut self, case: OperationId) -> Result<(), Error> {
        let Some(pending) = pin_repairs::read(&self.db, case).map_err(repairs::error)? else {
            return Ok(());
        };
        if !pending.is_pending() || pending.decision.is_some() {
            return Ok(());
        }
        let Some(derived) = derive(&pending.record).map_err(|_| Error::InvalidData)? else {
            return Ok(());
        };
        let (revision, sequence) = header(&self.db)?;
        let next = StoreRevision::new(revision.checked_add(1).ok_or(Error::Exhausted)?)
            .map_err(|_| Error::InvalidData)?;
        let next_sequence = StorageSequence::new(sequence.checked_add(1).ok_or(Error::Exhausted)?)
            .map_err(|_| Error::InvalidData)?;
        let present = pins::kept_copies_present(&self.db, &derived.kept)?;
        // Slice S6j10: one kept copy is here already as another device's
        // landed copy of the same pair, waiting for its partner's copy; the
        // case waits too (it stays open, and the pass after the page that
        // lands the partner archives against both).
        if !present && pins::kept_partner_pending(&self.db, &derived.kept)? {
            return Ok(());
        }
        let (decision, preferred) = if present {
            (all_archived(&derived.decision), BTreeMap::new())
        } else {
            (derived.decision, derived.preferred)
        };
        let (rows, keys) = pins::occupancy(&self.db, &pending)?;
        // Slice S6j14: the fallback is whole.
        let preferred = if whole_fallback(&keys, &derived.kept) {
            BTreeMap::new()
        } else {
            preferred
        };
        let plan = resolution::plan_minting(
            pending.record.store(),
            resolution::automatic_operation(case),
            resolution::Case {
                id: case,
                evidence_digest: pending.record.digest(),
                component: pending.record.component(),
            },
            &decision,
            &rows,
            &keys,
            &preferred,
        )
        .map_err(|_| Error::UnsupportedState)?;
        let restamps = !derived.restamp.is_empty();
        let planned = pins::build_settlement(
            &self.db,
            pending,
            plan,
            (next, next_sequence),
            preferred,
            pins::Sides {
                standing: derived.standing,
                restamp: derived.restamp,
                content: derived.content,
                unit: false,
            },
        )?;
        // Slice S6a: a case built while a scope choice is pending (or the
        // account's settings are held) settles in the unchanged actual scope
        // through the accepted physical-repair owner; the fence is captured
        // by `build` and rechecked before the writes and in the completion.
        let (rows, keys) = planned.rows_and_keys();
        if repairs::load_except(&self.db, revision, Some(case))?
            .footprint(&rows, &keys)
            .is_some()
        {
            return Err(Error::UnsupportedState);
        }
        let duration = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Clock)?;
        let date = LocalTimestamp::from_unix_seconds_and_nanoseconds(
            i64::try_from(duration.as_secs()).map_err(|_| Error::Clock)?,
            duration.subsec_nanos(),
        )
        .map_err(|_| Error::Clock)?;
        let stamp = if planned.creates() || restamps {
            let wall = date
                .to_wire_milliseconds(MillisecondRounding::NearestTiesAwayFromZero)
                .map_err(|_| Error::Clock)?;
            let floor = pins::validate(&self.db, revision)?
                .max(repairs::load(&self.db, revision)?.high_water);
            Some(self.control.reserve(wall, floor)?)
        } else {
            None
        };
        self.commit_lifecycle_checked(
            |db| pins::apply_repair(db, &planned, stamp, date, next, |_| Ok(())),
            |db| pins::finish_settlement(db, &planned, stamp, next, next_sequence.get()),
        )
    }
}

/// M5 slice S6j14 (the coordinator's ruling on the implementer's finding): the
/// fallback is whole. When a settlement mints its kept copies (they are not
/// present, and the case does not wait: S6j10, S6j12) and the preferred
/// identity of any one of them is taken (`occupied`, as `plan_minting` reads
/// it), every kept copy of the case (or the group) is minted at a lineage of
/// this store, none at its preferred identity. The preferred identities denote
/// the kept pair or unit as a whole on every device: once one of them holds
/// something that is not this pair's copy, a copy minted at another would meet
/// that identity's later arrival with a partner that it does not name, a case
/// that cannot settle. Minted whole at lineages of its own, this device's copy
/// meets nothing; nothing is held or lost, and the kept content may exist
/// twice. A recorded settlement still validates (`validate_plan`): a created
/// Pin is accepted at its preferred or its store-specific lineage.
fn whole_fallback(occupied: &[Key], kept: &BTreeMap<Contribution, (Key, Vec<u8>)>) -> bool {
    kept.values()
        .any(|(key, _)| occupied.iter().any(|o| pin_identity::conflicts(o, key)))
}

/// The retirement of a cleanup ends every Pin repair case that is still open
/// (M5 slice S3; the coordinator's ruling D2): status 6 with the original
/// record (and a host decision that was recorded, if any), in the
/// retirement's own transaction at its revision and sequence. No row is
/// touched: the case's sources are local rows that the retirement keeps, and
/// the account's copies that the case held stay on the service and arrive
/// again after the next setup, where they meet the kept rows and settle.
pub(in crate::data) fn end_open_cases(
    db: &Connection,
    revision: i64,
    sequence: i64,
) -> Result<(), Error> {
    end_cases(db, revision, sequence, false)
}

/// Slice S6a (the coordinator's ruling I2 on the implementer's design): ends
/// the open cases without a host decision (status 0) with status 6, the
/// envelope of a cleanup's end, so that a pending scope choice that only they
/// hold can apply. No row is touched and nothing is published; the account's
/// copies that a case held stay held. A case with a recorded host decision
/// (status 1) is left as it is.
fn end_cases(
    db: &Connection,
    revision: i64,
    sequence: i64,
    undecided_only: bool,
) -> Result<(), Error> {
    let end = pin_repairs::Ended {
        revision: StoreRevision::new(revision).map_err(|_| Error::InvalidData)?,
        sequence: StorageSequence::new(sequence).map_err(|_| Error::InvalidData)?,
    };
    for pending in pin_repairs::pending_in_view(db)
        .map_err(repairs::error)?
        .into_iter()
        .filter(pin_repairs::Pending::is_pending)
        .filter(|p| !undecided_only || p.decision.is_none())
    {
        let record = &pending.record;
        let bytes = pin_repairs::codec::encode_ended(record, pending.decision.as_ref(), &end);
        pin_repairs::codec::decode_ended(&bytes).map_err(|_| Error::InvalidData)?;
        if db.execute(
            "UPDATE pin_identity_repairs SET status=6,resolution_digest=?,resolution_operation=NULL,case_record=? WHERE operation_uuid=? AND status IN (0,1) AND evidence_digest=?",
            rusqlite::params![
                Sha256::digest(&bytes).as_slice(),
                bytes,
                record.case().as_bytes().as_slice(),
                record.digest().as_slice()
            ],
        )? != 1
        {
            return Err(Error::RecoveryRequired);
        }
    }
    Ok(())
}

impl Store<'_, '_> {
    /// Slice S6k (finding V11): the kept Pins whose identity the account
    /// deleted while this device was not syncing (`pins::kept_deaths`). One
    /// transaction for all of them; the decision is recomputed inside it and
    /// must equal the one taken outside, else nothing is written and the next
    /// pass tries again. It runs with the settle pass: after each committed
    /// pull page, after a mount (so a store of an earlier build that holds
    /// such rows heals), and before a cleanup or a replace.
    fn settle_kept_deaths(&mut self) -> Result<(), Error> {
        #[cfg(test)]
        if tests::KEEP_KEPT_DEATHS.with(std::cell::Cell::get) {
            return Ok(());
        }
        let plan = pins::kept_deaths::plan(&self.db)?;
        // 2026-12-01: the same rule for a split of three or four panes.
        let units = pins::kept_backups::plan_stable_units(&self.db)?;
        if plan.is_empty() && units.is_empty() {
            return Ok(());
        }
        let duration = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Clock)?;
        let wall = i64::try_from(duration.as_millis()).map_err(|_| Error::Clock)?;
        let (revision, _) = header(&self.db)?;
        let next = revision.checked_add(1).ok_or(Error::Exhausted)?;
        match self.commit_lifecycle_checked(
            |db| {
                if pins::kept_deaths::plan(db)? != plan
                    || pins::kept_backups::plan_stable_units(db)? != units
                {
                    return Err(Error::UnsupportedState);
                }
                pins::kept_deaths::apply(db, &plan, next, wall)?;
                pins::kept_backups::apply(db, &units, next, wall)
            },
            |db| {
                pins::validate(db, header(db)?.0)?;
                Ok(())
            },
        ) {
            Err(Error::UnsupportedState) => Ok(()),
            other => other,
        }
    }

    /// Slice S6a: the stable cases that hold a pending Pin scope choice.
    /// Every open stable case refuses `ApplyPinScope` and `CancelPinScope`
    /// (`repairs::Gates::command`), so while a choice is pending the Store
    /// first settles what it can under the fence (the settle pass), and then
    /// ends every case that is still open without a host decision (status 6,
    /// rows kept). A case with a recorded host decision stays and keeps the
    /// choice waiting (no host records one on a Mac of M5).
    pub(in crate::data) fn clear_scope_blocking_cases(&mut self) -> Result<(), Error> {
        #[cfg(test)]
        if tests::KEEP_PIN_REPAIR_CASES.with(std::cell::Cell::get) {
            return Ok(());
        }
        let open = |db: &Connection| -> Result<bool, Error> {
            Ok(db.query_row(
                "SELECT EXISTS(SELECT 1 FROM pin_identity_repairs WHERE status=0)",
                [],
                |r| r.get::<_, bool>(0),
            )?)
        };
        if !open(&self.db)?
            || crate::data::pin_scope::state(&self.db)?
                .and_then(|s| s.pending)
                .is_none()
        {
            return Ok(());
        }
        self.settle_pin_repairs()?;
        if !open(&self.db)? {
            return Ok(());
        }
        let (revision, sequence) = header(&self.db)?;
        let next = revision.checked_add(1).ok_or(Error::Exhausted)?;
        let next_sequence = sequence.checked_add(1).ok_or(Error::Exhausted)?;
        self.commit_lifecycle_checked(
            |db| end_cases(db, next, next_sequence, true),
            |db| {
                repairs::load(db, header(db)?.0)?;
                Ok(())
            },
        )
    }
}
