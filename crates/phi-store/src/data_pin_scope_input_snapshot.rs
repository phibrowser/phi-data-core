//! A complete, bounded set of still-held authenticated Pin inputs. This snapshot
//! grants no disposition by itself; the admitted page or whole-scope transaction
//! must still prove its complete plan before consuming any input.
use super::*;
use std::collections::{BTreeMap, BTreeSet};
#[derive(Clone, Default, Eq, PartialEq)]
pub(in crate::data) struct Snapshot {
    pub records: Vec<Vec<u8>>,
}
fn blocked() -> Error {
    Error::UnsupportedState
}
impl Snapshot {
    pub fn bytes(&self) -> Result<usize, Error> {
        self.records.iter().try_fold(8usize, |n, r| {
            n.checked_add(8)
                .and_then(|n| n.checked_add(r.len()))
                .filter(|n| *n <= wire::MAX_MESSAGE_BYTES)
                .ok_or_else(blocked)
        })
    }
    pub fn account(&self) -> Result<Option<(String, i64)>, Error> {
        self.records
            .first()
            .map(|raw| decode(raw).map(|r| (r.birthday, r.epoch)))
            .transpose()
    }
    pub fn pins(
        &self,
        store: StoreId,
        view: StoreRevision,
        sequence: i64,
    ) -> Result<Vec<wire::PinTabEntity>, Error> {
        self.bytes()?;
        let mut previous = None;
        let mut context = None;
        let mut envelopes = BTreeSet::new();
        let mut pins = Vec::new();
        for raw in &self.records {
            let r = decode(raw)?;
            let id = *r.id().as_bytes();
            let envelope = updates::decode_entity(&r.envelope).map_err(invalid)?;
            let source = (r.birthday.clone(), r.epoch);
            if r.store != store
                || r.revision > view.get()
                || r.sequence >= sequence
                || previous.is_some_and(|old| old >= id)
                || context.as_ref().is_some_and(|old| old != &source)
                || !envelopes.insert((envelope.tag, envelope.version))
            {
                return Err(Error::InvalidData);
            }
            previous = Some(id);
            context = Some(source);
            let Some(wire::EntityKind::PinTab(pin)) =
                wire::PhiEntity::decode(&r.plaintext).map_err(invalid)?.kind
            else {
                return Err(Error::InvalidData);
            };
            pins.push(pin);
        }
        Ok(pins)
    }
    /// The held Pin payloads of this complete set, for read-only wait
    /// classification. Every record was validated when the set was built;
    /// this grants no landing, claim or disposition authority.
    pub fn held_pins(&self) -> Result<Vec<wire::PinTabEntity>, Error> {
        self.records
            .iter()
            .map(|raw| {
                match wire::PhiEntity::decode(&decode(raw)?.plaintext)
                    .map_err(invalid)?
                    .kind
                {
                    Some(wire::EntityKind::PinTab(pin)) => Ok(pin),
                    _ => Err(Error::InvalidData),
                }
            })
            .collect()
    }
    /// Validated authenticated sources, still without disposition authority.
    pub fn sources(
        &self,
        store: StoreId,
        view: StoreRevision,
        sequence: i64,
    ) -> Result<Vec<(updates::Entity, Vec<u8>)>, Error> {
        self.pins(store, view, sequence)?;
        self.records
            .iter()
            .map(|raw| {
                let record = decode(raw)?;
                Ok((
                    updates::decode_entity(&record.envelope).map_err(invalid)?,
                    record.plaintext,
                ))
            })
            .collect()
    }
    /// The same complete set minus envelopes a whole-scope owner consumes in
    /// its own transaction. The removed records stay in the immutable proof.
    pub fn without(&self, consumed: &BTreeSet<Vec<u8>>) -> Result<Self, Error> {
        let mut found = 0;
        let mut records = Vec::new();
        for raw in &self.records {
            if consumed.contains(&decode(raw)?.envelope) {
                found += 1;
            } else {
                records.push(raw.clone());
            }
        }
        if found != consumed.len() {
            return Err(Error::InvalidData);
        }
        Ok(Self { records })
    }
    pub fn verify_sources(
        &self,
        db: &Connection,
        store: StoreId,
        view: StoreRevision,
        sequence: i64,
    ) -> Result<(), Error> {
        self.pins(store, view, sequence)?;
        for raw in &self.records {
            let r = decode(raw)?;
            let saved = load(db, r.id())?.ok_or(Error::InvalidData)?;
            if saved.encode() != *raw {
                return Err(Error::InvalidData);
            }
            bounds(
                db,
                &saved,
                View {
                    revision: view.get(),
                    sequence: sequence.checked_sub(1).ok_or(Error::InvalidData)?,
                },
            )?;
        }
        Ok(())
    }
}
/// The only complete-set constructor. Every current held Pin must have exactly
/// one accepted source in the current account epoch before a plan can proceed.
pub(in crate::data) fn complete(db: &Connection) -> Result<Snapshot, Error> {
    let size:i64 = db.query_row("SELECT COALESCE(sum(8+length(envelope)),0) FROM unreadable_arrivals WHERE inferred_kind=4 AND reason=3 AND disposition=0",[],|r|r.get(0))?;
    if size == 0 {
        return Ok(Snapshot::default());
    }
    if size < 0 || size > wire::MAX_MESSAGE_BYTES as i64 {
        return Err(blocked());
    }
    let account = sync::read_state(db)?.ok_or_else(blocked)?;
    let birthday = account.birthday.ok_or_else(blocked)?;
    if birthday.is_empty() || account.enrollment_epoch < 1 || account.reconfiguration_required {
        return Err(blocked());
    }
    let view = View::committed(db)?;
    let mut q = db.prepare("SELECT birthday,envelope FROM unreadable_arrivals WHERE inferred_kind=4 AND reason=3 AND disposition=0 ORDER BY tag_hash,server_version")?;
    let mut rows = q.query([])?;
    let mut remaining = wire::MAX_MESSAGE_BYTES - 8;
    let mut records = BTreeMap::new();
    while let Some(row) = rows.next()? {
        if row.get::<_, String>(0)? != birthday {
            return Err(blocked());
        }
        let raw: Vec<u8> = row.get(1)?;
        let envelopes = sync::arrivals::decode(&raw)?;
        if envelopes.len() != 1 {
            return Err(blocked());
        }
        let envelope = &envelopes[0].raw;
        let digest: [u8; 32] = Sha256::digest(envelope).into();
        let mut proof = db.prepare(&format!("SELECT {COLUMNS},length(evidence) FROM lifecycle_journals WHERE kind=34 AND enrollment_epoch=? AND target_identity=? ORDER BY operation_uuid"))?;
        let mut matches = proof.query(params![account.enrollment_epoch, digest.as_slice()])?;
        let mut found = None;
        while let Some(row) = matches.next()? {
            let length = usize::try_from(row.get::<_, i64>(14)?).map_err(invalid)?;
            if length > remaining.saturating_sub(8) {
                return Err(blocked());
            }
            let record = row_record(row)?;
            bounds(db, &record, view)?;
            if record.birthday != birthday || record.envelope != *envelope || found.is_some() {
                return Err(Error::InvalidData);
            }
            let bytes = record.encode();
            remaining = remaining.checked_sub(8 + bytes.len()).ok_or_else(blocked)?;
            found = Some((*record.id().as_bytes(), bytes));
        }
        let (id, bytes) = found.ok_or_else(blocked)?;
        if records.insert(id, bytes).is_some() {
            return Err(Error::InvalidData);
        }
    }
    Ok(Snapshot {
        records: records.into_values().collect(),
    })
}
