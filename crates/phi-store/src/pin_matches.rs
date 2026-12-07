//! Lossless matches of already materialized finite variants. The account owner
//! must bind every origin to immutable history and current runtime occupancy.
use crate::pin_repairs::{self, Evidence, RecordError};
use phi_core::{
    ids::{LocalTabId, OperationId, StoreId, StoreRevision},
    pin_identity::components,
    wire::Message,
};
use std::collections::BTreeSet;

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(crate) struct Origin {
    pub row: LocalTabId,
    pub completion: OperationId,
    pub digest: [u8; 32],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Account {
    pub birthday: String,
    pub epoch: i64,
}
/// Named provenance of an automatic ordinal-zero page match (owner policy
/// 2026-10-30, G1-F2). `rule` 1 is rule (a): the base has one candidate on the
/// page. `rule` 2 (D3, plan v3) is the page owner's rule (b): the base has
/// several candidates and the pin's final signature equals the arrival's.
/// `disclosure` is the complete captured cursor snapshot of an accepted
/// association of the same lineage, proving that the lineage was disclosed; it
/// grants no claim by itself. Both rules require it. `rule` 3 (plan v5) is the
/// page owner's rule in a merge after a cleanup of the sync setup (owner
/// decision 2026-11-25, option B; the design is the implementer's): rule (a)
/// under `OrdinalZero::Rejoin`, with an empty `disclosure`, because the cleanup
/// retired the store's own association of the lineage. That a cleanup of the
/// store had completed, that the enrollment's first replay was not complete
/// and that both copies' content was equal by the widening merge's rule are
/// planning-time gates of the page owner, bound by the label.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Zero {
    pub candidate: u64,
    pub row: LocalTabId,
    pub key: phi_core::pin_identity::Key,
    pub server_id: phi_core::ids::ServerEntityId,
    pub server_version: phi_core::ids::ServerVersion,
    pub payload_digest: [u8; 32],
    pub rule: u8,
    pub generation: phi_core::ids::Generation,
    pub disclosure: Vec<u8>,
}

/// P4 dead-partner equality (review R-g2-1b, 2026-11-04, plan v4): the
/// candidate's source awaits the split partner lineage `lineage` (its claimed
/// cursor's wait, or else its own row-cell awaiting seed), and `proof` is a
/// complete retained terminal image of that lineage, in the record's account
/// context, proving the partner's remote death (no physical row, positive
/// version, bound death). The account owner checks the image at mount and at
/// landing; the absence of any live carrier of the lineage is a planning-time
/// gate bound by the plan digest.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Awaiting {
    pub candidate: u64,
    pub lineage: String,
    pub proof: Vec<u8>,
}

/// Prefix of a form-(b) death proof (review R-g3-5, 2026-11-04): an LJ-1
/// tag-only record, framed as tag, server ID and server version (i64 BE).
pub(crate) const TAG_PROOF: &[u8] = b"phi-pin-dead-partner-tag-record-v1\0";
pub(crate) fn tag_proof(tag: &str, server: &str, version: i64) -> Vec<u8> {
    let mut out = TAG_PROOF.to_vec();
    for field in [tag.as_bytes(), server.as_bytes()] {
        out.extend((field.len() as u64).to_be_bytes());
        out.extend(field);
    }
    out.extend(version.to_be_bytes());
    out
}
/// Decode a form-(b) proof: `None` for any other proof, `Err` when malformed.
pub(crate) fn decode_tag_proof(raw: &[u8]) -> Result<Option<(String, String, i64)>, RecordError> {
    let Some(mut rest) = raw.strip_prefix(TAG_PROOF) else {
        return Ok(None);
    };
    let bad = RecordError::InvalidPlan;
    let mut field = || -> Result<String, RecordError> {
        let len = rest.get(..8).ok_or(bad)?;
        let len = usize::try_from(u64::from_be_bytes(len.try_into().map_err(|_| bad)?))
            .map_err(|_| bad)?;
        let bytes = rest
            .get(8..8usize.checked_add(len).ok_or(bad)?)
            .ok_or(bad)?;
        let text = String::from_utf8(bytes.to_vec()).map_err(|_| bad)?;
        rest = &rest[8 + len..];
        Ok(text)
    };
    let tag = field()?;
    let server = field()?;
    let version = i64::from_be_bytes(rest.try_into().map_err(|_| bad)?);
    if tag.is_empty() || server.is_empty() || version < 1 {
        return Err(bad);
    }
    let proof = (tag, server, version);
    if tag_proof(&proof.0, &proof.1, proof.2) != raw {
        return Err(bad);
    }
    Ok(Some(proof))
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Record {
    pub plan: pin_repairs::Record,
    pub origins: Vec<Origin>,
    pub account: Account,
    /// Empty for every v1 record. Nonempty with only rule-1 entries selects
    /// plan format v2; any rule-2 entry selects plan format v3; rule-3
    /// entries, which are never mixed with others, select plan format v5.
    pub zero: Vec<Zero>,
    /// Empty for every v1-v3 and v5 record; nonempty selects plan format v4.
    pub awaiting: Vec<Awaiting>,
}
impl Record {
    /// Plan and lifecycle-journal format: 5 with rule-3 entries; 4 with any
    /// awaiting entry; else 1 without named ordinal-zero entries, 2 when every
    /// entry is rule (a), otherwise 3. The encoding is unique: a record that
    /// fits v2 is never written as v3, and v1-v3 never carry awaiting entries.
    pub fn format(&self) -> u8 {
        if self.zero.iter().any(|z| z.rule == 3) {
            5
        } else if !self.awaiting.is_empty() {
            4
        } else if self.zero.is_empty() {
            1
        } else if self.zero.iter().all(|z| z.rule == 1) {
            2
        } else {
            3
        }
    }
    // One argument per independently validated record field.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        store: StoreId,
        id: OperationId,
        view: StoreRevision,
        component: components::Component,
        evidence: Vec<Evidence>,
        mut origins: Vec<Origin>,
        account: Account,
        zero: Vec<Zero>,
        awaiting: Vec<Awaiting>,
    ) -> Result<Self, RecordError> {
        let bad = RecordError::InvalidPlan;
        let plan = pin_repairs::Record::allocation_evidence(store, id, view, component, evidence)?;
        origins.sort();
        let rows: BTreeSet<_> = origins.iter().map(|o| o.row.clone()).collect();
        if account.birthday.is_empty()
            || account.epoch < 1
            || rows.len() != origins.len()
            || (rows.is_empty() && zero.is_empty())
            || zero.windows(2).any(|w| w[0].candidate >= w[1].candidate)
            || !plan
                .component()
                .pins
                .iter()
                .any(|p| p.match_arrival.is_some())
        {
            return Err(bad);
        }
        let mut positive = BTreeSet::new();
        let mut named = zero.iter();
        let mut candidates = plan
            .component()
            .pins
            .iter()
            .filter(|p| p.allocation.ordinal == 0 && p.match_arrival.is_some())
            .collect::<Vec<_>>();
        candidates.sort_by_key(|p| p.allocation.candidate);
        for pin in &plan.component().pins {
            let a = &pin.allocation;
            if a.members.len() != 1 || a.row != a.source_row || a.source_identity != a.target {
                return Err(bad);
            }
            if a.ordinal > 0 {
                positive.insert(a.row.clone());
            }
        }
        // Every ordinal-zero match is named exactly once with its arrival,
        // its rule, the plan generation and a same-lineage disclosure proof.
        // Rule (a) is proven by a group of one inside the component. Rule (b)
        // cannot recount siblings in other components, so it re-checks rule
        // (b)'s own predicates (equal final signature plus disclosure), which
        // imply rule (a)'s. The label is bound to the planning digest.
        // Rule 3 (plan v5) is rule (a) under `Rejoin`: a group of one, no
        // disclosure proof, never mixed with other rules, positive-ordinal
        // origins or awaiting entries.
        let rejoin = zero.iter().any(|z| z.rule == 3);
        if candidates.len() != zero.len()
            || (rejoin
                && (zero.iter().any(|z| z.rule != 3 || !z.disclosure.is_empty())
                    || !rows.is_empty()
                    || !awaiting.is_empty()))
        {
            return Err(bad);
        }
        for pin in candidates {
            let (a, arrival) = (&pin.allocation, pin.match_arrival.as_ref().ok_or(bad)?);
            let z = named.next().ok_or(bad)?;
            if z.rule == 3 {
                if z.candidate != a.candidate
                    || z.row != a.row
                    || z.key != arrival.key
                    || z.server_id != arrival.server_id
                    || z.server_version != arrival.version
                    || z.payload_digest != arrival.payload_digest
                    || z.generation != a.context.generation
                    || phi_core::pin_identity::allocation::group_size(
                        &plan
                            .component()
                            .pins
                            .iter()
                            .map(|p| phi_core::pin_identity::allocation::Proposal {
                                allocation: p.allocation.clone(),
                                arrivals: vec![],
                                disposition:
                                    phi_core::pin_identity::allocation::Disposition::Unclaimed,
                            })
                            .collect::<Vec<_>>(),
                        &a.base,
                    ) != 1
                {
                    return Err(bad);
                }
                continue;
            }
            let proof = pin_repairs::cursor::decode(&z.disclosure).map_err(|_| bad)?;
            if z.candidate != a.candidate
                || z.row != a.row
                || z.key != arrival.key
                || z.server_id != arrival.server_id
                || z.server_version != arrival.version
                || z.payload_digest != arrival.payload_digest
                || !match z.rule {
                    1 => true,
                    2 => pin.final_signature.equivalent(&arrival.signature),
                    _ => false,
                }
                || z.generation != a.context.generation
                || proof.claim == a.row
                || !phi_core::pin_identity::local_lineages_equal(
                    proof.key.lineage(),
                    a.target.lineage(),
                )
                || proof.context != (account.birthday.clone(), account.epoch)
                || (z.rule == 1
                    && phi_core::pin_identity::allocation::group_size(
                        &plan
                            .component()
                            .pins
                            .iter()
                            .map(|p| phi_core::pin_identity::allocation::Proposal {
                                allocation: p.allocation.clone(),
                                arrivals: vec![],
                                disposition:
                                    phi_core::pin_identity::allocation::Disposition::Unclaimed,
                            })
                            .collect::<Vec<_>>(),
                        &a.base,
                    ) != 1)
            {
                return Err(bad);
            }
        }
        if rows != positive {
            return Err(bad);
        }
        let awaited = awaiting_map(&plan, &awaiting)?;
        for pin in &plan.component().pins {
            for arrival in &pin.arrivals {
                let key = pin_repairs::arrival_key(arrival);
                let raw = &plan
                    .evidence()
                    .iter()
                    .find(|e| e.kind == pin_repairs::EvidenceKind::IncomingEnvelope && e.key == key)
                    .ok_or(bad)?
                    .bytes;
                let envelope = phi_core::wire::updates::decode_entity(raw).map_err(|_| bad)?;
                if envelope.deleted
                    || envelope.ciphertext.is_empty()
                    || envelope.id != arrival.server_id.as_str()
                    || envelope.version != arrival.version.get()
                    || envelope.tag != phi_core::merge::client_tag_hash(&arrival.key.client_tag())
                {
                    return Err(bad);
                }
            }
        }
        // v1 recomputes under `Refuse` and v2 under `SoleCandidate`, exactly
        // as before. v3 recomputes under `PageFanIn`, which equals
        // `SoleCandidate` for rule-1 entries and checks the final signature
        // for a rule-2 entry whose siblings share this component.
        use phi_core::pin_identity::allocation::OrdinalZero;
        // v4 derives its zero policy from the entries exactly as v1-v3 and
        // recomputes with the entries' awaiting map.
        crate::pin_allocations::validate_awaiting(
            &plan,
            &rows,
            if zero.is_empty() {
                OrdinalZero::Refuse
            } else if rejoin {
                // v5 recomputes under `Rejoin` (owner decision 2026-11-25).
                OrdinalZero::Rejoin
            } else if zero.iter().all(|z| z.rule == 1) {
                OrdinalZero::SoleCandidate
            } else {
                OrdinalZero::PageFanIn
            },
            &awaited,
        )?;
        let record = Self {
            plan,
            origins,
            account,
            zero,
            awaiting,
        };
        if record.encode().len() > phi_core::wire::MAX_MESSAGE_BYTES {
            return Err(bad);
        }
        Ok(record)
    }
    pub fn encode(&self) -> Vec<u8> {
        pin_repairs::codec::encode_match(self)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, RecordError> {
        pin_repairs::codec::decode_match(bytes)
    }
}

/// The source rows of the awaiting entries and the lineage each awaits, after
/// checking every entry against the plan: strictly increasing candidates of
/// pins with no physical partner, a valid nonempty lineage and proof, and the
/// source's recorded awaiting evidence (its claimed cursor's wait for the
/// lineage, or else its own row-cell awaiting seed naming it).
fn awaiting_map(
    plan: &pin_repairs::Record,
    awaiting: &[Awaiting],
) -> Result<std::collections::BTreeMap<LocalTabId, String>, RecordError> {
    let bad = RecordError::InvalidPlan;
    let mut map = std::collections::BTreeMap::new();
    if awaiting
        .windows(2)
        .any(|w| w[0].candidate >= w[1].candidate)
    {
        return Err(bad);
    }
    for entry in awaiting {
        let pin = plan
            .component()
            .pins
            .iter()
            .find(|p| p.allocation.candidate == entry.candidate)
            .ok_or(bad)?;
        let source = plan
            .component()
            .sources
            .iter()
            .find(|s| s.row == pin.allocation.source_row)
            .ok_or(bad)?;
        if entry.proof.is_empty()
            || !phi_core::pin_identity::accepts_lineage(&entry.lineage)
            || entry.lineage != phi_core::pin_identity::local_lineage_key(&entry.lineage)
            || pin.partner_candidate.is_some()
            || source.partner.is_some()
        {
            return Err(bad);
        }
        let mut recorded = None;
        for evidence in plan
            .evidence()
            .iter()
            .filter(|e| e.kind == pin_repairs::EvidenceKind::Cursor)
        {
            let cursor = pin_repairs::cursor::decode_bound(plan, evidence)?;
            if cursor.claim == source.row {
                if !cursor.has_partner_wait {
                    return Err(bad);
                }
                recorded = Some(cursor.seed);
            }
        }
        let seed = match recorded {
            Some(seed) => seed,
            None => row_seed(&source.original)?.ok_or(bad)?,
        };
        let Some(phi_core::wire::EntityKind::PinTab(p)) = &seed.entity().kind else {
            return Err(bad);
        };
        if !seed.awaiting_partner()
            || !phi_core::pin_identity::local_lineages_equal(
                phi_core::wire::value(&p.split_partner_uuid).str(),
                &entry.lineage,
            )
            || map
                .insert(source.row.clone(), entry.lineage.clone())
                .is_some()
        {
            return Err(bad);
        }
    }
    Ok(map)
}
fn row_seed(original: &[u8]) -> Result<Option<phi_core::pin_identity::Seed>, RecordError> {
    use crate::values::PinSeedValue;
    use rusqlite::types::{FromSql, ValueRef};
    let bad = RecordError::InvalidImage;
    let image = crate::pin_evidence::decode_original(original).map_err(|_| bad)?;
    match image
        .pin()
        .iter()
        .find(|c| c.id() == 36)
        .map(|c| c.value())
        .ok_or(bad)?
    {
        ValueRef::Null => Ok(None),
        v => Ok(Some(PinSeedValue::column_result(v).map_err(|_| bad)?.0)),
    }
}

pub(crate) fn project(
    record: &Record,
    source: &components::RowEvidence,
) -> Result<phi_core::pin_identity::Seed, RecordError> {
    let bad = RecordError::InvalidImage;
    let partner = source
        .partner
        .as_ref()
        .map(|id| {
            record
                .plan
                .component()
                .sources
                .iter()
                .find(|s| &s.row == id)
                .map(|s| &s.identity)
                .ok_or(bad)
        })
        .transpose()?;
    let mut baseline = None;
    for evidence in record
        .plan
        .evidence()
        .iter()
        .filter(|e| e.kind == pin_repairs::EvidenceKind::Cursor)
    {
        let cursor = pin_repairs::cursor::decode_bound(&record.plan, evidence)?;
        if cursor.claim == source.row {
            baseline = Some(cursor.seed);
        }
    }
    // An unclaimed source of a v4 awaiting entry projects its own awaiting
    // row-cell seed; a claimed one already carries the awaiting cursor seed.
    if baseline.is_none()
        && partner.is_none()
        && record.awaiting.iter().any(|entry| {
            record.plan.component().pins.iter().any(|p| {
                p.allocation.candidate == entry.candidate && p.allocation.source_row == source.row
            })
        })
    {
        return project_awaiting_image(&source.original, &source.identity);
    }
    project_image(
        &source.original,
        &source.identity,
        partner,
        baseline.as_ref(),
    )
}

/// [`project_image`] of an image whose own row-cell seed awaits a split
/// partner whose death the caller matched (P4 dead-partner equality, review
/// R-g2-1b, 2026-11-04). The seed is the baseline, so the projection keeps
/// `AwaitingLocal` with no physical partner and no fabricated unlink. Any
/// other seed is refused here; the ordinary path keeps refusing awaiting
/// row-cell seeds.
pub(crate) fn project_awaiting_image(
    original: &[u8],
    identity: &phi_core::pin_identity::Key,
) -> Result<phi_core::pin_identity::Seed, RecordError> {
    use crate::values::PinSeedValue;
    use rusqlite::types::{FromSql, ValueRef};
    let bad = RecordError::InvalidImage;
    let image = crate::pin_evidence::decode_original(original).map_err(|_| bad)?;
    let seed = match image
        .pin()
        .iter()
        .find(|c| c.id() == 36)
        .map(|c| c.value())
        .ok_or(bad)?
    {
        ValueRef::Null => return Err(bad),
        v => PinSeedValue::column_result(v).map_err(|_| bad)?.0,
    };
    if !seed.awaiting_partner() {
        return Err(bad);
    }
    project_image(original, identity, None, Some(&seed))
}

/// Project a complete physical image using an explicitly admitted wire tuple.
/// The caller owns provenance, scope mapping and claim admission; this helper
/// performs only ordinary field projection and never grants a server claim.
pub(crate) fn project_image(
    original: &[u8],
    identity: &phi_core::pin_identity::Key,
    partner: Option<&phi_core::pin_identity::Key>,
    baseline_override: Option<&phi_core::pin_identity::Seed>,
) -> Result<phi_core::pin_identity::Seed, RecordError> {
    use crate::values::{ContentIntentValue, PinSeedValue, RankValue, TimestampValue};
    use phi_core::{
        local_intent::Intents,
        pin_identity::{Seed, projection},
        rank::StoredRank,
        timestamp::MillisecondRounding,
        wire::EntityKind,
    };
    use rusqlite::types::{FromSql, ValueRef};
    let bad = RecordError::InvalidImage;
    let image = crate::pin_evidence::decode_original(original).map_err(|_| bad)?;
    let cell = |id| {
        image
            .pin()
            .iter()
            .find(|c| c.id() == id)
            .map(|c| c.value())
            .ok_or(bad)
    };
    let baseline = match baseline_override {
        Some(seed) => Some(seed.clone()),
        None => match cell(36)? {
            ValueRef::Null => None,
            v => Some(PinSeedValue::column_result(v).map_err(|_| bad)?.0),
        },
    };
    // An exact claimed cursor whose partner wait is recorded (after the
    // partner's matched remote death) projects like the stable-scope landing:
    // the baseline reference stays awaiting, with no physical partner and no
    // fabricated unlink. A row-cell seed keeps the former refusal.
    let awaiting = baseline_override.is_some_and(|s| s.awaiting_partner());
    if awaiting && partner.is_some() {
        return Err(bad);
    }
    let baseline = baseline
        .map(|seed| {
            if seed.awaiting_partner() && !awaiting {
                return Err(bad);
            }
            let mut entity = seed.entity().clone();
            let Some(EntityKind::PinTab(pin)) = &mut entity.kind else {
                return Err(bad);
            };
            pin.pin_uuid = identity.lineage().into();
            pin.owner = identity.owner().clone();
            Seed::new(entity.encode()).map_err(|_| bad)
        })
        .transpose()?;
    let rank = match cell(31)? {
        ValueRef::Null => {
            let Some(EntityKind::PinTab(pin)) =
                baseline.as_ref().and_then(|s| s.entity().kind.as_ref())
            else {
                return Err(bad);
            };
            StoredRank::from_wire(pin.rank.clone().ok_or(bad)?)
        }
        v => RankValue::column_result(v).map_err(|_| bad)?.0,
    };
    let intents = match cell(35)? {
        ValueRef::Null => Intents::default(),
        v => ContentIntentValue::column_result(v).map_err(|_| bad)?.0,
    };
    let created = TimestampValue::column_result(cell(8)?)
        .map_err(|_| bad)?
        .0
        .to_wire_milliseconds(MillisecondRounding::NearestTiesAwayFromZero)
        .map_err(|_| bad)?;
    let ValueRef::Integer(source_kind) = cell(10)? else {
        return Err(bad);
    };
    let text = |id| match cell(id)? {
        ValueRef::Text(raw) => std::str::from_utf8(raw).map_err(|_| bad),
        _ => Err(bad),
    };
    projection::project(
        identity,
        projection::Local {
            title: text(4)?,
            url: text(5)?,
            partner: if awaiting {
                projection::Partner::AwaitingLocal
            } else {
                projection::Partner::Resolved(partner)
            },
            rank: &rank,
            source: source_kind as i32,
            created_at_ms: created,
            intents: &intents,
            // A repair record projects the source's synced content; its split
            // fields re-emit the baseline (wider splits slice 6).
            panes: &[],
            layout: None,
        },
        baseline.as_ref(),
        None,
    )
    .map_err(|_| bad)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Completion {
    pub record: Record,
    pub birthday: String,
    pub epoch: i64,
    pub revision: StoreRevision,
    pub sequence: i64,
    pub wall: i64,
    pub rows: Vec<Vec<u8>>,
}
impl Completion {
    pub fn encode(&self) -> Vec<u8> {
        pin_repairs::codec::encode_match_completion(self)
    }
    pub fn decode(raw: &[u8]) -> Result<Self, RecordError> {
        pin_repairs::codec::decode_match_completion(raw)
    }
    pub fn validate(&self) -> Result<(), RecordError> {
        use phi_core::{
            pin_identity::{Seed, projection},
            rank::StoredRank,
            wire::{EntityKind, value},
        };
        use rusqlite::types::{FromSql, ValueRef};
        let bad = RecordError::InvalidPlan;
        if self.birthday.is_empty()
            || self.birthday != self.record.account.birthday
            || self.epoch != self.record.account.epoch
            || self.epoch < 1
            || self.sequence < 1
            || self.record.plan.view().get().checked_add(1) != Some(self.revision.get())
            || self.rows.len() != self.record.plan.component().sources.len()
        {
            return Err(bad);
        }
        for (source, raw) in self.record.plan.component().sources.iter().zip(&self.rows) {
            let before = crate::pin_evidence::decode_original(&source.original).map_err(|_| bad)?;
            let after = crate::pin_evidence::decode_original(raw).map_err(|_| bad)?;
            if before.row() != after.row()
                || after.revision() > self.revision
                || after.revision() < before.revision()
            {
                return Err(bad);
            }
            if before.assets().len() != after.assets().len()
                || before.assets().iter().zip(after.assets()).any(|(a, b)| {
                    a.len() != b.len()
                        || a.iter()
                            .zip(b)
                            .any(|(a, b)| a.id() != b.id() || a.value() != b.value())
                })
            {
                return Err(bad);
            }
            let pin = self
                .record
                .plan
                .component()
                .pins
                .iter()
                .find(|p| p.allocation.row == source.row)
                .ok_or(bad)?;
            let arrival = pin.arrivals.first();
            let merged = arrival
                .map(|arrival| {
                    let key = pin_repairs::arrival_key(arrival);
                    let bytes = &self
                        .record
                        .plan
                        .evidence()
                        .iter()
                        .find(|e| {
                            e.kind == pin_repairs::EvidenceKind::IncomingPayload && e.key == key
                        })
                        .ok_or(bad)?
                        .bytes;
                    let incoming = Seed::new(bytes.clone()).map_err(|_| bad)?;
                    projection::merge_arrival(&project(&self.record, source)?, &incoming)
                        .map_err(|_| bad)
                })
                .transpose()?;
            fn cell<'a>(
                image: &crate::pin_evidence::DecodedImage<'a>,
                id: u32,
            ) -> Result<ValueRef<'a>, RecordError> {
                image
                    .pin()
                    .iter()
                    .find(|c| c.id() == id)
                    .map(|c| c.value())
                    .ok_or(RecordError::InvalidImage)
            }
            let index_changed = cell(&before, 7)? != cell(&after, 7)?;
            let date =
                phi_core::timestamp::LocalTimestamp::from_unix_milliseconds(self.wall).encode();
            let date = ValueRef::Blob(&date);
            let revised = merged.is_some() || index_changed;
            if (revised && (cell(&after, 9)? != date || after.revision() != self.revision))
                || (!revised
                    && (cell(&before, 9)? != cell(&after, 9)?
                        || before.revision() != after.revision()))
            {
                return Err(bad);
            }
            let mut allowed = BTreeSet::from([7, 9, 34]);
            if let Some(merged) = &merged {
                allowed.extend([4, 5, 14, 26, 28, 31, 35]);
                let Some(EntityKind::PinTab(expected)) = &merged.reconciled.entity().kind else {
                    return Err(bad);
                };
                let cell = |id| {
                    after
                        .pin()
                        .iter()
                        .find(|c| c.id() == id)
                        .map(|c| c.value())
                        .ok_or(bad)
                };
                let changed = before
                    .pin()
                    .iter()
                    .find(|c| c.id() == 4)
                    .ok_or(bad)?
                    .value()
                    != ValueRef::Text(value(&expected.title).str().as_bytes())
                    || before
                        .pin()
                        .iter()
                        .find(|c| c.id() == 5)
                        .ok_or(bad)?
                        .value()
                        != ValueRef::Text(value(&expected.url).str().as_bytes());
                let content_date = if changed {
                    Some(crate::values::TimestampValue(
                        phi_core::timestamp::LocalTimestamp::from_unix_milliseconds(
                            value(&expected.title)
                                .updated_at_ms
                                .max(value(&expected.url).updated_at_ms),
                        ),
                    ))
                } else {
                    None
                };
                if cell(14)? != ValueRef::Integer(1)
                    || (changed
                        && crate::values::TimestampValue::column_result(cell(26)?)
                            .map_err(|_| bad)?
                            != content_date.ok_or(bad)?)
                    || (!changed
                        && cell(26)?
                            != before
                                .pin()
                                .iter()
                                .find(|c| c.id() == 26)
                                .ok_or(bad)?
                                .value())
                    || cell(4)? != ValueRef::Text(value(&expected.title).str().as_bytes())
                    || cell(5)? != ValueRef::Text(value(&expected.url).str().as_bytes())
                    || cell(28)?
                        != ValueRef::Integer(
                            value(&expected.title)
                                .updated_at_ms
                                .max(value(&expected.url).updated_at_ms),
                        )
                    || cell(35)? != ValueRef::Null
                    || crate::values::RankValue::column_result(cell(31)?)
                        .map_err(|_| bad)?
                        .0
                        != StoredRank::from_wire(expected.rank.clone().ok_or(bad)?)
                    || after.revision() != self.revision
                {
                    return Err(bad);
                }
            }
            for (old, new) in before.pin().iter().zip(after.pin()) {
                if old.id() != new.id()
                    || (!allowed.contains(&old.id()) && old.value() != new.value())
                {
                    return Err(bad);
                }
            }
        }
        if self.encode().len() > phi_core::wire::MAX_MESSAGE_BYTES {
            return Err(bad);
        }
        Ok(())
    }
    pub fn high_water(&self) -> Result<i64, RecordError> {
        Ok(pin_repairs::record_high_water(&self.record.plan)?.max(
            pin_repairs::evidence_high_water(std::iter::empty(), self.rows.iter())?,
        ))
    }
}
