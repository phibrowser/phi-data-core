//! Immutable application evidence, retained after the component gate is released.
use super::*;
use phi_core::{
    commands,
    pin_identity::{Seed, projection},
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PriorCursor {
    pub server_id: ServerEntityId,
    pub version: ServerVersion,
    pub server: Vec<u8>,
    pub reconciled: Option<Vec<u8>>,
    pub outbound: Option<Vec<u8>>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ArrivalOrigin {
    Established(PriorCursor),
    /// An explicit case decision established the first association from this
    /// account's exact held arrival. No previous server baseline existed.
    Unclaimed {
        birthday: String,
    },
}
impl ArrivalOrigin {
    pub(crate) fn prior(&self) -> Option<&PriorCursor> {
        match self {
            Self::Established(prior) => Some(prior),
            Self::Unclaimed { .. } => None,
        }
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResolvedArrival {
    pub key: Vec<u8>,
    pub row: LocalTabId,
    pub origin: ArrivalOrigin,
    /// Both absent for superseded arrivals; both present for a merged arrival.
    pub projected: Option<Vec<u8>>,
    pub reconciled: Option<Vec<u8>>,
}
impl ResolvedArrival {
    fn payloads(&self) -> impl Iterator<Item = &Vec<u8>> {
        self.origin
            .prior()
            .into_iter()
            .flat_map(|p| {
                std::iter::once(&p.server)
                    .chain(p.reconciled.iter())
                    .chain(p.outbound.iter())
            })
            .chain(self.projected.iter())
            .chain(self.reconciled.iter())
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PhysicalScopeChoice {
    pub operation: OperationId,
    pub sequence: i64,
    /// Remote kind-33 digest; local choices instead require their exact receipt.
    pub digest: Option<[u8; 32]>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PhysicalScope {
    pub actual: phi_core::pins::Scope,
    pub desired: phi_core::pins::Scope,
    pub generation: Generation,
    pub desired_revision: StoreRevision,
    pub pending: Option<PhysicalScopeChoice>,
}
impl PhysicalScope {
    pub(crate) fn validate(&self, record: &Record) -> Result<(), RecordError> {
        let scope = |key: &Key| match key.owner() {
            phi_core::wire::PinOwner::App => phi_core::pins::Scope::App,
            phi_core::wire::PinOwner::Profile(_) => phi_core::pins::Scope::Profile,
            phi_core::wire::PinOwner::Space(_) => phi_core::pins::Scope::Space,
        };
        if self.generation != record.context().generation
            || self.pending.is_some() != (self.actual != self.desired)
            || self
                .pending
                .as_ref()
                .is_some_and(|p| p.sequence < 1 || self.desired_revision.get() < 1)
            || record
                .component()
                .sources
                .iter()
                .any(|s| scope(&s.identity) != self.actual)
            || record
                .component()
                .pins
                .iter()
                .any(|p| scope(&p.allocation.target) != self.actual)
        {
            return Err(RecordError::InvalidPlan);
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Resolved {
    pub operation: OperationId,
    pub expected_revision: Option<StoreRevision>,
    pub revision: StoreRevision,
    pub sequence: StorageSequence,
    pub stamp: Option<i64>,
    /// V3 binds application in unchanged actual scope while ordinary landing is gated.
    pub physical_scope: Option<PhysicalScope>,
    pub arrivals: Vec<ResolvedArrival>,
    /// Complete after-images of every changed pin, including copied assets.
    pub rows: Vec<Vec<u8>>,
}
impl Resolved {
    pub(crate) fn high_water(&self, record: &Record) -> Result<i64, RecordError> {
        Ok(record_high_water(record)?
            .max(high_water(
                self.arrivals.iter().flat_map(ResolvedArrival::payloads),
                self.rows.iter(),
            )?)
            .max(self.stamp.unwrap_or(0)))
    }
    pub fn request(&self, record: &Record, decision: &RecordedDecision) -> commands::Request {
        commands::Request {
            operation: self.operation,
            store: record.store(),
            expected_revision: self.expected_revision,
            command: commands::Command::ApplyPinRepair(pin_identity::resolution::Apply {
                case: record.case(),
                evidence_digest: record.digest(),
                decision: decision.plan.operation(),
                generation: record.context().generation,
            }),
        }
    }
    pub fn outcome(&self, case: OperationId) -> commands::Outcome {
        commands::Outcome::PinRepairResolved {
            revision: self.revision,
            case,
        }
    }
    pub(crate) fn validate(
        &self,
        record: &Record,
        decision: &RecordedDecision,
    ) -> Result<(), RecordError> {
        if self.operation == decision.plan.operation()
            || self.revision <= decision.revision
            || self.sequence <= decision.sequence
        {
            return Err(RecordError::InvalidPlan);
        }
        let stamped = !decision.plan.created().is_empty();
        self.validate_body(record, decision.plan.created(), &BTreeSet::new(), stamped)
    }
    /// The completion of a settlement (status 5): the Store's own decision
    /// and its application in one transaction, so there is no separate
    /// decision revision and no request; the operation is the plan's derived
    /// one. An arrival whose row is in `standing` (a source kept apart as a
    /// new Pin, or one that only the account changed) lands exactly as it
    /// arrived, and so does the baseline of a row that only this device
    /// changed: its reconciled payload is the incoming payload, not a merge
    /// with the local projection. A stamp is reserved when the plan creates
    /// rows or (`restamped`) a row's own content is stamped anew.
    pub(crate) fn validate_settlement(
        &self,
        record: &Record,
        plan: &pin_identity::resolution::Plan,
        standing: &BTreeSet<LocalTabId>,
        restamped: bool,
    ) -> Result<(), RecordError> {
        // A physical scope (the fence of a settlement applied while a scope
        // choice was pending, slice S6a) is checked by `validate_body`.
        if self.operation != plan.operation()
            || self.expected_revision.is_some()
            || self.revision.get() <= record.view().get().saturating_add(1)
        {
            return Err(RecordError::InvalidPlan);
        }
        let stamped = restamped || !plan.created().is_empty();
        self.validate_body(record, plan.created(), standing, stamped)
    }
    fn validate_body(
        &self,
        record: &Record,
        created: &[pin_identity::resolution::NewPin],
        standing: &BTreeSet<LocalTabId>,
        stamped: bool,
    ) -> Result<(), RecordError> {
        let bad = RecordError::InvalidPlan;
        self.high_water(record)?;
        if let Some(scope) = &self.physical_scope {
            scope.validate(record)?;
            if scope.desired_revision >= self.revision
                || scope
                    .pending
                    .as_ref()
                    .is_some_and(|p| p.sequence >= self.sequence.get())
            {
                return Err(bad);
            }
        }
        if self.stamp.is_some() != stamped || self.stamp.is_some_and(|s| s <= 0) {
            return Err(bad);
        }
        let expected: BTreeMap<_, _> = record
            .component()
            .pins
            .iter()
            .flat_map(|p| &p.arrivals)
            .map(|a| (arrival_key(a), a))
            .collect();
        if self.arrivals.len() != expected.len()
            || self.arrivals.windows(2).any(|a| a[0].key >= a[1].key)
        {
            return Err(bad);
        }
        let mut changed = BTreeSet::new();
        for a in &self.arrivals {
            let arrival = expected.get(&a.key).ok_or(bad)?;
            let source = record
                .component()
                .sources
                .iter()
                .find(|s| s.row == a.row)
                .ok_or(bad)?;
            let prior = a.origin.prior();
            match &a.origin {
                ArrivalOrigin::Established(p) => {
                    if source.identity != arrival.key
                        || p.server_id != arrival.server_id
                        || p.version.get() == 0
                    {
                        return Err(bad);
                    }
                }
                ArrivalOrigin::Unclaimed { birthday } => {
                    if record
                        .unclaimed_source(arrival)
                        .is_none_or(|s| s.row != a.row)
                    {
                        return Err(bad);
                    }
                    let raw = &record
                        .evidence()
                        .iter()
                        .find(|e| e.kind == EvidenceKind::IncomingEnvelope && e.key == a.key)
                        .ok_or(bad)?
                        .bytes;
                    let transport = phi_core::wire::updates::decode_entity(raw).map_err(|_| bad)?;
                    if birthday.is_empty()
                        || transport.deleted
                        || transport.ciphertext.is_empty()
                        || transport.id != arrival.server_id.as_str()
                        || transport.version != arrival.version.get()
                        || transport.tag
                            != phi_core::merge::client_tag_hash(&arrival.key.client_tag())
                        || expected
                            .values()
                            .any(|b| b.key == arrival.key && b.server_id != arrival.server_id)
                    {
                        return Err(bad);
                    }
                }
            }
            for bytes in a.payloads() {
                if Seed::new(bytes.clone()).map_err(|_| bad)?.key() != &arrival.key {
                    return Err(bad);
                }
            }
            match (&a.projected, &a.reconciled) {
                (Some(local), Some(result)) => {
                    if prior.is_some_and(|p| p.version > arrival.version)
                        || !changed.insert(a.row.clone())
                    {
                        return Err(bad);
                    }
                    let bytes = &record
                        .evidence()
                        .iter()
                        .find(|e| e.kind == EvidenceKind::IncomingPayload && e.key == a.key)
                        .ok_or(bad)?
                        .bytes;
                    if standing.contains(&a.row) {
                        Seed::new(local.clone()).map_err(|_| bad)?;
                        if result != bytes {
                            return Err(bad);
                        }
                        continue;
                    }
                    let merged = projection::merge_arrival(
                        &Seed::new(local.clone()).map_err(|_| bad)?,
                        &Seed::new(bytes.clone()).map_err(|_| bad)?,
                    )
                    .map_err(|_| bad)?;
                    if merged.reconciled.payload() != result {
                        return Err(bad);
                    }
                }
                (None, None) => {
                    if prior.is_none_or(|p| p.version <= arrival.version)
                        && !expected.values().any(|b| {
                            b.key == arrival.key
                                && b.server_id == arrival.server_id
                                && b.version > arrival.version
                        })
                    {
                        return Err(bad);
                    }
                }
                _ => return Err(bad),
            }
        }
        let mut images = BTreeMap::new();
        for bytes in &self.rows {
            let image =
                pin_evidence::decode_original(bytes).map_err(|_| RecordError::InvalidImage)?;
            if image.revision() != self.revision
                || images.insert(image.row().to_owned(), image).is_some()
            {
                return Err(bad);
            }
        }
        if self.rows.windows(2).any(|r| {
            let a = pin_evidence::decode_original(&r[0]).ok();
            let b = pin_evidence::decode_original(&r[1]).ok();
            a.zip(b).is_none_or(|(a, b)| a.row() >= b.row())
        }) {
            return Err(bad);
        }
        for row in changed {
            if !images.contains_key(row.as_str()) {
                return Err(bad);
            }
        }
        for arrival in self.arrivals.iter().filter(|a| a.reconciled.is_some()) {
            let original = record
                .component()
                .sources
                .iter()
                .find(|s| s.row == arrival.row)
                .ok_or(bad)?;
            let original = pin_evidence::decode_original(&original.original).map_err(|_| bad)?;
            let applied = images.get(arrival.row.as_str()).ok_or(bad)?;
            // Applying an arrival never rewrites the original physical lineage,
            // even when the explicit association retains another wire spelling.
            if original
                .pin()
                .iter()
                .find(|c| c.id() == 23)
                .map(|c| c.value())
                != applied
                    .pin()
                    .iter()
                    .find(|c| c.id() == 23)
                    .map(|c| c.value())
            {
                return Err(bad);
            }
        }
        for pin in created {
            let image = images.get(pin.row.as_str()).ok_or(bad)?;
            if image.pin().iter().find(|c| c.id() == 23).map(|c| c.value())
                != Some(rusqlite::types::ValueRef::Blob(
                    pin.identity.lineage().as_bytes(),
                ))
            {
                return Err(bad);
            }
        }
        Ok(())
    }
}

pub(crate) fn record_high_water(record: &Record) -> Result<i64, RecordError> {
    let mut high = high_water(
        record
            .evidence()
            .iter()
            .filter(|e| e.kind == EvidenceKind::IncomingPayload)
            .map(|e| &e.bytes),
        record.component().sources.iter().map(|s| &s.original),
    )?;
    for evidence in record
        .evidence()
        .iter()
        .filter(|e| e.kind == EvidenceKind::Cursor && super::cursor::recognized(&e.bytes))
    {
        high = high.max(super::cursor::decode_bound(record, evidence)?.high_water);
    }
    Ok(high)
}
pub(crate) fn high_water<'a>(
    payloads: impl Iterator<Item = &'a Vec<u8>>,
    images: impl Iterator<Item = &'a Vec<u8>>,
) -> Result<i64, RecordError> {
    let mut high = 0;
    for bytes in payloads {
        let seed = Seed::new(bytes.clone()).map_err(|_| RecordError::InvalidPlan)?;
        phi_core::projection::validate_known_scalars(seed.entity())
            .map_err(|_| RecordError::InvalidPlan)?;
        high = high.max(phi_core::projection::logical_max(seed.entity()).unwrap_or(0));
    }
    for bytes in images {
        let image = pin_evidence::decode_original(bytes).map_err(|_| RecordError::InvalidImage)?;
        for cell in image.pin() {
            use rusqlite::types::ValueRef;
            let stamp = match (cell.id(), cell.value()) {
                (28 | 29, ValueRef::Integer(stamp)) => stamp,
                (31, ValueRef::Blob(bytes)) => phi_core::rank::StoredRank::decode(bytes)
                    .map_err(|_| RecordError::InvalidImage)?
                    .stamp(),
                (35, ValueRef::Blob(bytes)) => phi_core::local_intent::Intents::decode(bytes)
                    .map_err(|_| RecordError::InvalidImage)?
                    .max_stamp()
                    .unwrap_or(0),
                (36, ValueRef::Blob(bytes)) => phi_core::projection::logical_max(
                    Seed::decode(bytes)
                        .map_err(|_| RecordError::InvalidImage)?
                        .entity(),
                )
                .unwrap_or(0),
                _ => 0,
            };
            high = high.max(stamp);
        }
    }
    Ok(high)
}
