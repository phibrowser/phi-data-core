//! Atomic local allocation provenance owned by the admitted account transaction.
//!
//! This is not a host command. The command owner supplies its mutation and receipt
//! inside the savepoint. This first completion format admits lossless local
//! materialization only: incoming merges and source removal need their own proofs.
use super::*;
use crate::{pin_allocations::Record, pin_evidence, pin_repairs};
use phi_core::{
    ids::{Generation, LocalTabId},
    pin_identity::{self, Key},
};
use rusqlite::{Transaction, types::ValueRef};
use std::collections::{BTreeMap, BTreeSet};

const MAGIC: &[u8] = b"phi-pin-local-allocation-completed-v1\0";
const COLUMNS: &str = "operation_uuid,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,request_id,public_key_identity,secret_reference,evidence,decision_digest,attempt_count,outcome";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Completion {
    record: Record,
    revision: StoreRevision,
    sequence: i64,
    command_digest: [u8; 32],
    rows: Vec<Vec<u8>>,
}
impl Completion {
    pub fn record(&self) -> &Record {
        &self.record
    }
    pub fn revision(&self) -> StoreRevision {
        self.revision
    }
    pub fn sequence(&self) -> i64 {
        self.sequence
    }
    pub fn rows(&self) -> &[Vec<u8>] {
        &self.rows
    }
    fn encode(&self) -> Vec<u8> {
        let mut bytes = MAGIC.to_vec();
        field(&mut bytes, &self.record.encode());
        bytes.extend_from_slice(&self.revision.get().to_be_bytes());
        bytes.extend_from_slice(&self.sequence.to_be_bytes());
        bytes.extend_from_slice(&self.command_digest);
        bytes.extend_from_slice(&(self.rows.len() as u64).to_be_bytes());
        for row in &self.rows {
            field(&mut bytes, row);
        }
        bytes
    }
    fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > wire::MAX_MESSAGE_BYTES {
            return Err(Error::InvalidData);
        }
        let mut raw = bytes.strip_prefix(MAGIC).ok_or(Error::InvalidData)?;
        let record = Record::decode(field_bytes(&mut raw)?).map_err(|_| Error::InvalidData)?;
        let revision = StoreRevision::new(i64::from_be_bytes(take(&mut raw)?))
            .map_err(|_| Error::InvalidData)?;
        let sequence = i64::from_be_bytes(take(&mut raw)?);
        let command_digest = take(&mut raw)?;
        let count =
            usize::try_from(u64::from_be_bytes(take(&mut raw)?)).map_err(|_| Error::InvalidData)?;
        if count != record.component().pins.len() {
            return Err(Error::InvalidData);
        }
        let mut rows = Vec::new();
        for _ in 0..count {
            rows.push(field_bytes(&mut raw)?.to_vec());
        }
        if !raw.is_empty() {
            return Err(Error::InvalidData);
        }
        let completed = Self {
            record,
            revision,
            sequence,
            command_digest,
            rows,
        };
        completed.check()?;
        Ok(completed)
    }
    fn check(&self) -> Result<(), Error> {
        local_only(&self.record)?;
        if self.record.view().get().checked_add(1) != Some(self.revision.get())
            || self.sequence < 1
            || self.record.id() == self.record.context().operation
            || self.rows.len() != self.record.component().pins.len()
        {
            return Err(Error::InvalidData);
        }
        let mut outputs = BTreeMap::new();
        let mut previous = None;
        for raw in &self.rows {
            let image = pin_evidence::decode_original(raw).map_err(|_| Error::InvalidData)?;
            if previous.is_some_and(|row| row >= image.row())
                || image.revision() != self.revision
                || outputs.insert(image.row().to_owned(), image).is_some()
            {
                return Err(Error::InvalidData);
            }
            previous = Some(
                pin_evidence::decode_original(raw)
                    .map_err(|_| Error::InvalidData)?
                    .row(),
            );
        }
        for pin in &self.record.component().pins {
            let a = &pin.allocation;
            let image = outputs.get(a.row.as_str()).ok_or(Error::InvalidData)?;
            let source = self
                .record
                .component()
                .sources
                .iter()
                .find(|s| s.row == a.source_row)
                .ok_or(Error::InvalidData)?;
            let partner = pin
                .partner_candidate
                .map(|candidate| {
                    self.record
                        .component()
                        .pins
                        .iter()
                        .find(|p| p.allocation.candidate == candidate)
                        .map(|p| p.allocation.row.as_str())
                        .ok_or(Error::InvalidData)
                })
                .transpose()?;
            let lineage = match cell(image, 23)? {
                ValueRef::Blob(v) => std::str::from_utf8(v).map_err(|_| Error::InvalidData)?,
                _ => return Err(Error::InvalidData),
            };
            if image.comparable() != source.comparable
                || !pin_identity::local_lineages_equal(lineage, a.target.lineage())
                || cell(image, 32)?
                    != ValueRef::Integer(match a.target.owner() {
                        wire::PinOwner::App => 0,
                        wire::PinOwner::Profile(_) => 1,
                        wire::PinOwner::Space(_) => 2,
                    })
                || cell(image, 21)?
                    != partner.map_or(ValueRef::Null, |p| ValueRef::Text(p.as_bytes()))
            {
                return Err(Error::InvalidData);
            }
        }
        Ok(())
    }
}

fn cell<'a>(image: &pin_evidence::DecodedImage<'a>, id: u32) -> Result<ValueRef<'a>, Error> {
    image
        .pin()
        .iter()
        .find(|c| c.id() == id)
        .map(|c| c.value())
        .ok_or(Error::InvalidData)
}
fn local_only(record: &Record) -> Result<(), Error> {
    if record
        .component()
        .pins
        .iter()
        .any(|p| !p.arrivals.is_empty())
    {
        return Err(Error::UnsupportedState);
    }
    Ok(())
}
fn field(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    out.extend_from_slice(bytes);
}
fn take<const N: usize>(raw: &mut &[u8]) -> Result<[u8; N], Error> {
    let bytes = raw
        .get(..N)
        .ok_or(Error::InvalidData)?
        .try_into()
        .map_err(|_| Error::InvalidData)?;
    *raw = &raw[N..];
    Ok(bytes)
}
fn field_bytes<'a>(raw: &mut &'a [u8]) -> Result<&'a [u8], Error> {
    let count = usize::try_from(u64::from_be_bytes(take(raw)?)).map_err(|_| Error::InvalidData)?;
    let bytes = raw.get(..count).ok_or(Error::InvalidData)?;
    *raw = &raw[count..];
    Ok(bytes)
}
fn scope(db: &Connection, record: &Record) -> Result<i64, Error> {
    let (actual, desired, generation, pending): (i64, i64, i64, Option<Vec<u8>>) = db.query_row(
        "SELECT actual_pin_scope,desired_pin_scope,scope_generation,pending_scope_operation FROM data_settings WHERE singleton=1",
        [], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)))?;
    // Whole-scope execution will extend this owner with a typed scope receipt.
    if !(0..=2).contains(&actual)
        || actual != desired
        || pending.is_some()
        || generation != record.context().generation.get()
    {
        return Err(Error::UnsupportedState);
    }
    Ok(actual)
}
fn footprint(record: &Record) -> (Vec<LocalTabId>, Vec<Key>) {
    let rows: BTreeSet<_> = record
        .component()
        .sources
        .iter()
        .map(|s| s.row.clone())
        .chain(
            record
                .component()
                .pins
                .iter()
                .map(|p| p.allocation.row.clone()),
        )
        .collect();
    let keys: BTreeSet<_> = record
        .component()
        .sources
        .iter()
        .map(|s| s.identity.clone())
        .chain(
            record
                .component()
                .pins
                .iter()
                .map(|p| p.allocation.target.clone()),
        )
        .collect();
    (rows.into_iter().collect(), keys.into_iter().collect())
}
fn closed_cursors(db: &Connection, record: &Record) -> Result<(), Error> {
    let (rows, keys) = footprint(record);
    let captures: Vec<_> = record
        .evidence()
        .iter()
        .filter(|e| e.kind == pin_repairs::EvidenceKind::Cursor)
        .collect();
    for e in &captures {
        if !pin_repairs::cursor::current_matches(db, record.plan(), e).map_err(repairs::error)? {
            return Err(Error::RecoveryRequired);
        }
    }
    let mut q = db.prepare("SELECT identity,local_claim FROM entity_cursors WHERE kind=4")?;
    for row in q.query_map([], |r| {
        Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Option<String>>(1)?))
    })? {
        let (identity, claim) = row?;
        let key = Key::decode(&identity).map_err(|_| Error::InvalidData)?;
        if (keys.iter().any(|k| pin_identity::conflicts(k, &key))
            || claim
                .as_ref()
                .is_some_and(|c| rows.iter().any(|r| r.as_str() == c)))
            && !captures.iter().any(|e| e.key == identity)
        {
            return Err(Error::RecoveryRequired);
        }
    }
    let mut q = db.prepare("SELECT c.identity FROM prepared_commits c JOIN prepared_batches b ON b.batch_uuid=c.batch_uuid WHERE c.kind=4 AND b.status IN(0,1,3) UNION SELECT d.dependency_identity FROM prepared_dependencies d JOIN prepared_batches b ON b.batch_uuid=d.batch_uuid WHERE d.dependency_kind=4 AND b.status IN(0,1,3)")?;
    for raw in q.query_map([], |r| r.get::<_, Vec<u8>>(0))? {
        let key = Key::decode(&raw?).map_err(|_| Error::InvalidData)?;
        if keys.iter().any(|k| pin_identity::conflicts(k, &key)) {
            return Err(Error::RecoveryRequired);
        }
    }
    Ok(())
}
fn prepare(db: &Connection, record: &Record) -> Result<(i64, i64), Error> {
    local_only(record)?;
    let head = header(db)?;
    if head.0 != record.view().get() || head.0 == i64::MAX || head.1 == i64::MAX {
        return Err(Error::RecoveryRequired);
    }
    scope(db, record)?;
    let ids: Vec<_> = record
        .component()
        .sources
        .iter()
        .map(|s| s.row.clone())
        .collect();
    let images = pin_evidence::capture_in_view(db, record.store(), record.view(), &ids)
        .map_err(|_| Error::InvalidData)?;
    for source in &record.component().sources {
        if !images
            .iter()
            .any(|i| i.row == source.row && i.original == source.original)
        {
            return Err(Error::RecoveryRequired);
        }
    }
    pin_repairs::owner_gate::require_available(db, std::slice::from_ref(record.plan()))
        .map_err(repairs::error)?;
    let identities: BTreeMap<_, _> = pins::repair_identities(db)?.into_iter().collect();
    let choices = pins::choice_reservations::capture(db)?;
    for source in &record.component().sources {
        if identities.get(&source.row) != Some(&source.identity) {
            return Err(Error::RecoveryRequired);
        }
    }
    let source_rows: BTreeSet<_> = record
        .component()
        .sources
        .iter()
        .map(|s| s.row.as_str())
        .collect();
    // A unit of three or four panes is closed like a pair: every member link
    // to its anchor must stay inside or outside the component.
    let mut links = db.prepare("SELECT local_id,split_partner FROM tab_rows WHERE row_kind=3 AND split_partner IS NOT NULL UNION ALL SELECT local_id,split_anchor FROM tab_rows WHERE row_kind=3 AND split_anchor IS NOT NULL AND split_anchor<>local_id")?;
    for pair in links.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
        let (left, right) = pair?;
        if source_rows.contains(left.as_str()) != source_rows.contains(right.as_str()) {
            return Err(Error::RecoveryRequired);
        }
    }
    for pin in &record.component().pins {
        let a = &pin.allocation;
        if choices.blocks(&a.row, &a.target)
            || identities.iter().any(|(row, key)| {
                pin_identity::conflicts(key, &a.target) && (row != &a.row || key != &a.target)
            })
            || (db.query_row(
                "SELECT EXISTS(SELECT 1 FROM tab_rows WHERE local_id=?)",
                [a.row.as_str()],
                |r| r.get::<_, bool>(0),
            )? && !record.component().sources.iter().any(|s| s.row == a.row))
        {
            return Err(Error::RecoveryRequired);
        }
    }
    let (rows, keys) = footprint(record);
    if repairs::load(db, head.0)?.footprint(&rows, &keys).is_some() {
        return Err(Error::RecoveryRequired);
    }
    let retained = pins::expiry::retained_keys(db)?;
    for key in &keys {
        if pins::local_deletion::latest(db, key)?.is_some()
            || retained
                .iter()
                .any(|k| Key::decode(&k.identity).is_ok_and(|k| pin_identity::conflicts(key, &k)))
        {
            return Err(Error::RecoveryRequired);
        }
    }
    // A missing cursor does not make a previously used target available. Exact
    // original claims may keep their history; new allocations cannot borrow it.
    let fresh: Vec<_> = record
        .component()
        .pins
        .iter()
        .filter(|p| {
            !record.evidence().iter().any(|e| {
                e.kind == pin_repairs::EvidenceKind::Cursor && e.key == p.allocation.target.encode()
            })
        })
        .map(|p| &p.allocation.target)
        .collect();
    pins::publication::tombstones::validate_local_history(db)?;
    for sql in [
        "SELECT identity FROM prepared_commits WHERE kind=4",
        "SELECT identity FROM live_rejections WHERE kind=4",
        "SELECT target_identity FROM lifecycle_journals WHERE kind IN(24,26,27,28,29)",
    ] {
        let mut query = db.prepare(sql)?;
        for bytes in query.query_map([], |r| r.get::<_, Vec<u8>>(0))? {
            let key = Key::decode(&bytes?).map_err(|_| Error::InvalidData)?;
            if fresh
                .iter()
                .any(|target| pin_identity::conflicts(target, &key))
            {
                return Err(Error::RecoveryRequired);
            }
        }
    }
    for key in fresh {
        let tag = phi_core::merge::client_tag_hash(&key.client_tag());
        if db.query_row(
            "SELECT EXISTS(SELECT 1 FROM unmatched_tombstones WHERE tag_hash=?)",
            [tag],
            |r| r.get::<_, bool>(0),
        )? {
            return Err(Error::RecoveryRequired);
        }
    }
    // Local-only execution cannot silently consume or ignore undecided page input.
    if db.query_row("SELECT EXISTS(SELECT 1 FROM unreadable_arrivals WHERE (inferred_kind=4 OR inferred_kind IS NULL) AND disposition IN(0,3,7,8))",[],|r|r.get::<_,bool>(0))? {
        return Err(Error::RecoveryRequired);
    }
    closed_cursors(db, record)?;
    for id in [record.id(), record.context().operation] {
        if enrollment::contains(db,id)? || read_receipt(db,id)?.is_some()
            || db.query_row("SELECT EXISTS(SELECT 1 FROM prepared_batches WHERE batch_uuid=?1 OR request_uuid=?1) OR EXISTS(SELECT 1 FROM host_effects WHERE effect_uuid=?1 OR operation_uuid=?1) OR EXISTS(SELECT 1 FROM pin_identity_repairs WHERE operation_uuid=?1 OR resolution_operation=?1)",[id.as_bytes().as_slice()],|r|r.get::<_,bool>(0))?
        { return Err(Error::OperationIdConflict); }
    }
    if record.id() == record.context().operation {
        return Err(Error::OperationIdConflict);
    }
    Ok(head)
}

/// Record one lossless local allocation inside the caller's admitted write
/// transaction. The closure writes rows/assets, advances the header once and
/// inserts its Changed receipt. Any failure rolls the complete savepoint back.
/// Exact replay returns original history without invoking the closure. The caller
/// still owns COMMIT and its normal lost-response/recovery fencing.
pub fn record_local_command(
    tx: &mut Transaction<'_>,
    record: &Record,
    write: impl FnOnce(&Connection) -> Result<(), Error>,
) -> Result<Completion, Error> {
    if let Some(previous) = read(tx, record.id())? {
        return if previous.record == *record {
            Ok(previous)
        } else {
            Err(Error::OperationIdConflict)
        };
    }
    let mut save = tx.savepoint()?;
    let result = (|| {
        let (view, sequence) = prepare(&save, record)?;
        let original_scope = scope(&save, record)?;
        write(&save)?;
        if header(&save)? != (view + 1, sequence + 1) {
            return Err(Error::InvalidData);
        }
        if scope(&save, record)? != original_scope {
            return Err(Error::InvalidData);
        }
        closed_cursors(&save, record)?;
        let revision = StoreRevision::new(view + 1).map_err(|_| Error::InvalidData)?;
        let rows: Vec<_> = record
            .component()
            .pins
            .iter()
            .map(|p| p.allocation.row.clone())
            .collect();
        let original_sources: Vec<_> = record
            .component()
            .sources
            .iter()
            .filter(|s| !rows.contains(&s.row))
            .collect();
        let unchanged = pin_evidence::capture_in_view(
            &save,
            record.store(),
            revision,
            &original_sources
                .iter()
                .map(|s| s.row.clone())
                .collect::<Vec<_>>(),
        )
        .map_err(|_| Error::InvalidData)?;
        if original_sources.iter().any(|s| {
            !unchanged
                .iter()
                .any(|i| i.row == s.row && i.original == s.original)
        }) {
            return Err(Error::InvalidData);
        }
        let identities: BTreeMap<_, _> = pins::repair_identities(&save)?.into_iter().collect();
        for pin in &record.component().pins {
            if identities.get(&pin.allocation.row) != Some(&pin.allocation.target)
                || identities.iter().any(|(row, key)| {
                    row != &pin.allocation.row
                        && pin_identity::conflicts(key, &pin.allocation.target)
                })
            {
                return Err(Error::InvalidData);
            }
        }
        let rows = pin_evidence::capture_in_view(&save, record.store(), revision, &rows)
            .map_err(|_| Error::InvalidData)?
            .into_iter()
            .map(|i| i.original)
            .collect();
        let (command_digest, outcome) =
            read_receipt(&save, record.context().operation)?.ok_or(Error::InvalidData)?;
        if outcome != Outcome::Changed(revision) {
            return Err(Error::InvalidData);
        }
        let completion = Completion {
            record: record.clone(),
            revision,
            sequence: sequence + 1,
            command_digest,
            rows,
        };
        completion.check()?;
        check_receipt(&save, &completion)?;
        pins::validate(&save, revision.get())?;
        let bytes = completion.encode();
        if bytes.len() > wire::MAX_MESSAGE_BYTES {
            return Err(Error::UnsupportedState);
        }
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        save.execute("INSERT INTO lifecycle_journals(operation_uuid,kind,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,evidence,decision_digest,attempt_count,outcome) VALUES(?,30,1,1,0,0,?,?,?,?,0,1)",params![record.id().as_bytes().as_slice(),record.context().operation.as_bytes().as_slice(),revision.get(),bytes,digest.as_slice()])?;
        Ok(completion)
    })();
    match result {
        Ok(completed) => {
            save.commit()?;
            Ok(completed)
        }
        Err(error) => {
            save.rollback().map_err(|_| Error::CommitOutcomeUnknown)?;
            Err(error)
        }
    }
}

fn check_receipt(db: &Connection, completed: &Completion) -> Result<(), Error> {
    if read_receipt(db, completed.record.context().operation)?
        != Some((
            completed.command_digest,
            Outcome::Changed(completed.revision),
        ))
        || db.query_row(
            "SELECT committed_sequence FROM command_receipts WHERE operation_uuid=?",
            [completed.record.context().operation.as_bytes().as_slice()],
            |r| r.get::<_, i64>(0),
        )? != completed.sequence
    {
        return Err(Error::InvalidData);
    }
    Ok(())
}
fn decode_row(db: &Connection, row: &rusqlite::Row<'_>) -> Result<Completion, Error> {
    let bytes: Vec<u8> = row.get(10)?;
    let completed = Completion::decode(&bytes)?;
    let record = &completed.record;
    let store: Vec<u8> = db.query_row(
        "SELECT store_uuid FROM store_meta WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    let (revision, sequence) = header(db)?;
    let digest: [u8; 32] = Sha256::digest(&bytes).into();
    if store != record.store().as_bytes()
        || completed.revision.get() > revision
        || completed.sequence > sequence
        || row.get::<_, Vec<u8>>(0)? != record.id().as_bytes()
        || row.get::<_, i64>(1)? != 1
        || row.get::<_, i64>(2)? != 1
        || row.get::<_, i64>(3)? != 0
        || row.get::<_, i64>(4)? != 0
        || row.get::<_, Vec<u8>>(5)? != record.context().operation.as_bytes()
        || row.get::<_, i64>(6)? != completed.revision.get()
        || row.get::<_, Option<String>>(7)?.is_some()
        || row.get::<_, Option<Vec<u8>>>(8)?.is_some()
        || row.get::<_, Option<String>>(9)?.is_some()
        || row.get::<_, Vec<u8>>(11)? != digest
        || row.get::<_, i64>(12)? != 0
        || row.get::<_, Option<i64>>(13)? != Some(1)
    {
        return Err(Error::InvalidData);
    }
    check_receipt(db, &completed)?;
    Ok(completed)
}
/// Read immutable completion history; later ordinary row changes do not revoke it.
pub fn read(db: &Connection, id: OperationId) -> Result<Option<Completion>, Error> {
    let mut q = db.prepare(&format!(
        "SELECT {COLUMNS} FROM lifecycle_journals WHERE operation_uuid=? AND kind=30"
    ))?;
    let mut rows = q.query([id.as_bytes().as_slice()])?;
    rows.next()?.map(|row| decode_row(db, row)).transpose()
}
pub(super) fn validate(db: &Connection) -> Result<i64, Error> {
    let mut high = 0;
    let mut q = db.prepare(&format!(
        "SELECT {COLUMNS} FROM lifecycle_journals WHERE kind=30"
    ))?;
    let mut rows = q.query([])?;
    while let Some(row) = rows.next()? {
        let completed = decode_row(db, row)?;
        high = high.max(
            completed
                .record
                .high_water()
                .map_err(|_| Error::InvalidData)?,
        );
    }
    Ok(high)
}

/// Immutable origin of one positive-ordinal scope clone. This describes the
/// committed local allocation, not a live row, mapping or server claim. A page
/// owner must separately bind the current row/owner, recapture its full component
/// and occupancy, and persist a lossless match before using an incoming identity.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScopeOrigin {
    pub store: StoreId,
    pub completion: OperationId,
    pub transition: OperationId,
    pub completion_digest: [u8; 32],
    pub row: LocalTabId,
    pub source: LocalTabId,
    pub owner: phi_core::pins::Owner,
    pub base: phi_core::ids::PinLineage,
    pub target: phi_core::ids::PinLineage,
    pub ordinal: u64,
    pub rule_version: u8,
    pub revision: StoreRevision,
    pub sequence: i64,
    pub generation: Generation,
}

/// Read-only in the caller's account snapshot. Every returned origin has passed
/// whole-conversion recomputation, journal framing and both command receipts.
/// No wire owner is inferred for an offline local Profile or Space.
pub fn scope_origins(db: &Connection) -> Result<Vec<ScopeOrigin>, Error> {
    super::scope_conversion::origins(db)
}
