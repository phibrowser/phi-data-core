//! Authenticated page input retained for populated scope planning. Capturing a
//! proof never consumes an arrival or authorizes a Pin claim or scope conversion.
use super::*;
#[path = "data_pin_scope_input_snapshot.rs"]
mod snapshot;
use phi_core::{pin_identity::Key, projection, wire::updates};
pub(in crate::data) use snapshot::{Snapshot, complete};

const MAGIC: &[u8] = b"phi-pin-scope-input-v1\0";
const COLUMNS: &str = "operation_uuid,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,request_id,public_key_identity,secret_reference,evidence,decision_digest,attempt_count,outcome";
struct Record {
    store: StoreId,
    birthday: String,
    epoch: i64,
    revision: i64,
    sequence: i64,
    envelope: Vec<u8>,
    plaintext: Vec<u8>,
}
fn invalid(_: impl std::fmt::Debug) -> Error {
    Error::InvalidData
}
fn field(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend((bytes.len() as u64).to_be_bytes());
    out.extend(bytes);
}
impl Record {
    fn encode(&self) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        out.extend(self.store.as_bytes());
        field(&mut out, self.birthday.as_bytes());
        for n in [self.epoch, self.revision, self.sequence] {
            out.extend(n.to_be_bytes());
        }
        field(&mut out, &self.envelope);
        field(&mut out, &self.plaintext);
        out
    }
    fn id(&self) -> OperationId {
        let mut h = Sha256::new();
        h.update(b"phi-pin-scope-input-id-v1\0");
        h.update(self.store.as_bytes());
        h.update(self.epoch.to_be_bytes());
        for bytes in [
            self.birthday.as_bytes(),
            self.envelope.as_slice(),
            self.plaintext.as_slice(),
        ] {
            h.update((bytes.len() as u64).to_be_bytes());
            h.update(bytes);
        }
        let digest: [u8; 32] = h.finalize().into();
        OperationId::from_bytes(digest[..16].try_into().expect("fixed digest"))
    }
    fn check(&self) -> Result<Key, Error> {
        if self.birthday.is_empty() || self.epoch < 1 || self.revision < 1 || self.sequence < 1 {
            return Err(Error::InvalidData);
        }
        let entity = wire::PhiEntity::decode(&self.plaintext).map_err(invalid)?;
        let Some(wire::EntityKind::PinTab(pin)) = &entity.kind else {
            return Err(Error::InvalidData);
        };
        let key = Key::from_entity(pin).map_err(invalid)?;
        pins::validate_payload(&self.plaintext, &key)?;
        let envelope = updates::decode_entity(&self.envelope).map_err(invalid)?;
        if envelope.deleted
            || envelope.id.is_empty()
            || envelope.version < 1
            || envelope.ciphertext.is_empty()
            || envelope.tag != phi_core::merge::client_tag_hash(&key.client_tag())
        {
            return Err(Error::InvalidData);
        }
        Ok(key)
    }
    fn same_source(&self, other: &Self) -> bool {
        self.store == other.store
            && self.epoch == other.epoch
            && self.birthday == other.birthday
            && self.envelope == other.envelope
            && self.plaintext == other.plaintext
    }
}
struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let bytes = self
            .0
            .get(..N)
            .ok_or(Error::InvalidData)?
            .try_into()
            .map_err(invalid)?;
        self.0 = &self.0[N..];
        Ok(bytes)
    }
    fn int(&mut self) -> Result<i64, Error> {
        Ok(i64::from_be_bytes(self.take()?))
    }
    fn field(&mut self) -> Result<&'a [u8], Error> {
        let n = usize::try_from(u64::from_be_bytes(self.take()?)).map_err(invalid)?;
        let bytes = self.0.get(..n).ok_or(Error::InvalidData)?;
        self.0 = &self.0[n..];
        Ok(bytes)
    }
}
fn decode(raw: &[u8]) -> Result<Record, Error> {
    if raw.len() > wire::MAX_MESSAGE_BYTES {
        return Err(Error::InvalidData);
    }
    let mut r = Reader(raw.strip_prefix(MAGIC).ok_or(Error::InvalidData)?);
    let record = Record {
        store: StoreId::from_bytes(r.take()?),
        birthday: std::str::from_utf8(r.field()?).map_err(invalid)?.into(),
        epoch: r.int()?,
        revision: r.int()?,
        sequence: r.int()?,
        envelope: r.field()?.into(),
        plaintext: r.field()?.into(),
    };
    if !r.0.is_empty() || record.encode() != raw {
        return Err(Error::InvalidData);
    }
    record.check()?;
    Ok(record)
}
fn row_record(row: &rusqlite::Row<'_>) -> Result<Record, Error> {
    let length: i64 = row.get(14)?;
    if !(0..=wire::MAX_MESSAGE_BYTES as i64).contains(&length) {
        return Err(Error::InvalidData);
    }
    let raw: Vec<u8> = row.get(10)?;
    let record = decode(&raw)?;
    let envelope_digest: [u8; 32] = Sha256::digest(&record.envelope).into();
    let digest: [u8; 32] = Sha256::digest(&raw).into();
    if row.get::<_, Vec<u8>>(0)? != record.id().as_bytes()
        || row.get::<_, i64>(1)? != 1
        || row.get::<_, i64>(2)? != 1
        || row.get::<_, i64>(3)? != record.epoch
        || row.get::<_, i64>(4)? != 0
        || row.get::<_, Option<Vec<u8>>>(5)?.as_deref() != Some(envelope_digest.as_slice())
        || row.get::<_, Option<i64>>(6)? != Some(record.revision)
        || row.get::<_, Option<String>>(7)?.is_some()
        || row.get::<_, Option<Vec<u8>>>(8)?.is_some()
        || row.get::<_, Option<String>>(9)?.is_some()
        || row.get::<_, Option<Vec<u8>>>(11)?.as_deref() != Some(digest.as_slice())
        || row.get::<_, i64>(12)? != 0
        || row.get::<_, Option<i64>>(13)? != Some(1)
    {
        return Err(Error::InvalidData);
    }
    Ok(record)
}
fn bounds(db: &Connection, r: &Record, view: View) -> Result<(), Error> {
    let store: Vec<u8> = db.query_row(
        "SELECT store_uuid FROM store_meta WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    if store != r.store.as_bytes() || r.revision > view.revision || r.sequence > view.sequence {
        return Err(Error::InvalidData);
    }
    Ok(())
}
fn load(db: &Connection, id: OperationId) -> Result<Option<Record>, Error> {
    let mut q=db.prepare(&format!("SELECT {COLUMNS},length(evidence) FROM lifecycle_journals WHERE kind=34 AND operation_uuid=?"))?;
    q.query([id.as_bytes().as_slice()])?
        .next()?
        .map(row_record)
        .transpose()
}
/// Called only inside the decrypted page's serialized write transaction. Raw
/// ledger equality is checked before retaining any additional interpretation.
pub(in crate::data) fn capture(
    db: &Connection,
    input: &[pins::PageIncoming],
    account: &crate::pin_matches::Account,
    mut after: impl FnMut(usize) -> Result<(), Error>,
) -> Result<(), Error> {
    let head = header(db)?;
    let view = View::landing(db, head.0.checked_add(1).ok_or(Error::Exhausted)?)?;
    if state_in_view(db,view)?.is_none_or(|s|s.pending.is_none()) || !db.query_row("SELECT EXISTS(SELECT 1 FROM tab_rows WHERE row_kind=3) OR EXISTS(SELECT 1 FROM entity_cursors WHERE kind=4)",[],|r|r.get::<_,bool>(0))? {return Ok(())}
    let store: Vec<u8> = db.query_row(
        "SELECT store_uuid FROM store_meta WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    let store = StoreId::from_bytes(store.try_into().map_err(invalid)?);
    let mut remaining = wire::MAX_MESSAGE_BYTES;
    let mut ordinal = 0;
    for item in input {
        let size = [
            MAGIC.len(),
            16,
            24,
            24,
            account.birthday.len(),
            item.transport.raw.len(),
            item.plaintext.len(),
        ]
        .into_iter()
        .try_fold(0usize, |n, len| n.checked_add(len))
        .ok_or(Error::Exhausted)?;
        if size > wire::MAX_MESSAGE_BYTES {
            continue;
        }
        let record = Record {
            store,
            birthday: account.birthday.clone(),
            epoch: account.epoch,
            revision: view.revision,
            sequence: view.sequence,
            envelope: item.transport.raw.clone(),
            plaintext: item.plaintext.clone(),
        };
        if record.check().is_err() {
            continue;
        }
        type Raw = (i64, Vec<u8>);
        let raw:Option<Raw>=db.query_row("SELECT length(envelope),envelope FROM unreadable_arrivals WHERE birthday=? AND tag_hash=? AND server_version=? AND server_id=? AND inferred_kind=4 AND reason=3 AND disposition=0",params![account.birthday,item.transport.tag,item.transport.version,item.transport.id],|r| {
            let len:i64=r.get(0)?;
            if !(0..=wire::MAX_MESSAGE_BYTES as i64).contains(&len) {return Err(rusqlite::Error::InvalidQuery)}
            Ok((len,r.get(1)?))
        }).optional()?;
        let Some((_, raw)) = raw else { continue };
        let observed = sync::arrivals::decode(&raw)?;
        if observed.len() != 1 || observed[0].raw != record.envelope {
            return Err(Error::InvalidData);
        }
        let id = record.id();
        if let Some(old) = load(db, id)? {
            bounds(db, &old, view)?;
            if !old.same_source(&record) {
                return Err(Error::InvalidData);
            }
            continue;
        }
        if size > remaining {
            continue;
        }
        if enrollment::contains(db,id)? || read_receipt(db,id)?.is_some() || db.query_row("SELECT EXISTS(SELECT 1 FROM host_effects WHERE effect_uuid=?1 OR operation_uuid=?1) OR EXISTS(SELECT 1 FROM prepared_batches WHERE batch_uuid=?1 OR request_uuid=?1)",[id.as_bytes().as_slice()],|r|r.get::<_,bool>(0))? {return Err(Error::OperationIdConflict)}
        let bytes = record.encode();
        if bytes.len() != size {
            return Err(Error::InvalidData);
        }
        let digest: [u8; 32] = Sha256::digest(&bytes).into();
        let envelope_digest: [u8; 32] = Sha256::digest(&record.envelope).into();
        db.execute("INSERT INTO lifecycle_journals(operation_uuid,kind,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,evidence,decision_digest,attempt_count,outcome) VALUES(?,34,1,1,?,0,?,?,?,?,0,1)",params![id.as_bytes().as_slice(),record.epoch,envelope_digest.as_slice(),record.revision,bytes,digest.as_slice()])?;
        after(ordinal)?;
        ordinal += 1;
        remaining -= size;
    }
    Ok(())
}
/// Acceptor's derived ruling 2026-11-03 under the 2026-10-30 auto-merge
/// decision (M4 G2.4; the owner may override): while a scope choice is pending, a
/// strictly newer authenticated live version of the same Pin source resolves
/// that source's equal-version contradictions. The newer version must decrypt
/// under the current domain key in this page (a retried held version counts),
/// carry a guard-accepted lineage whose client tag is the transport tag, and
/// still be held raw. The contradiction rows become disposition 4 with the
/// newer version as their resolver; the newer version itself stays held as the
/// newest held update, so Apply follows the ordinary hold rule (claimed
/// sources merge it, unclaimed input lands after Apply). Claimed and unclaimed
/// sources are treated alike. Without such a version the contradiction keeps
/// blocking. Called only inside the decrypted page's write transaction.
pub(in crate::data) fn supersede_contradictions(
    db: &Connection,
    input: &[pins::PageIncoming],
    account: &crate::pin_matches::Account,
) -> Result<(), Error> {
    if input.is_empty() {
        return Ok(());
    }
    let head = header(db)?;
    let view = View::landing(db, head.0.checked_add(1).ok_or(Error::Exhausted)?)?;
    if state_in_view(db, view)?.is_none_or(|s| s.pending.is_none()) {
        return Ok(());
    }
    for item in input {
        let transport = &item.transport;
        if transport.deleted || transport.version < 1 || transport.id.is_empty() {
            continue;
        }
        let Ok(entity) = wire::PhiEntity::decode(&item.plaintext) else {
            continue;
        };
        let Some(wire::EntityKind::PinTab(pin)) = &entity.kind else {
            continue;
        };
        let Ok(key) = Key::from_entity(pin) else {
            continue;
        };
        if !phi_core::pin_identity::accepts_lineage(&pin.pin_uuid)
            || transport.tag != phi_core::merge::client_tag_hash(&key.client_tag())
            || pins::validate_payload(&item.plaintext, &key).is_err()
        {
            continue;
        }
        let held: bool = db.query_row("SELECT EXISTS(SELECT 1 FROM unreadable_arrivals WHERE birthday=? AND tag_hash=? AND server_version=? AND server_id=? AND inferred_kind=4 AND reason=3 AND disposition=0)",params![account.birthday,transport.tag,transport.version,transport.id],|r|r.get(0))?;
        if !held {
            continue;
        }
        db.execute("UPDATE unreadable_arrivals SET disposition=4,resolved_by_version=?1 WHERE birthday=?2 AND tag_hash=?3 AND reason=4 AND disposition=0 AND server_version<?1",params![transport.version,account.birthday,transport.tag])?;
    }
    Ok(())
}
pub(in crate::data) fn validate(db: &Connection) -> Result<i64, Error> {
    let view = View::committed(db)?;
    let mut q = db.prepare(&format!(
        "SELECT {COLUMNS},length(evidence) FROM lifecycle_journals WHERE kind=34"
    ))?;
    let mut rows = q.query([])?;
    let mut high = 0;
    while let Some(row) = rows.next()? {
        let record = row_record(row)?;
        bounds(db, &record, view)?;
        let entity = wire::PhiEntity::decode(&record.plaintext).map_err(invalid)?;
        high = high.max(projection::logical_max(&entity).unwrap_or(0));
    }
    Ok(high)
}
