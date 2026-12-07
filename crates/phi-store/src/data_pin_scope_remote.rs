//! Immutable remote Pin scope decisions. A received choice never fabricates a
//! local command receipt or a new setting timestamp.
use super::*;
use phi_core::{
    merge, projection,
    wire::{EntityKind, PhiEntity, SettingEntity, SettingValue, updates},
};
use std::collections::{BTreeMap, BTreeSet};
const MAGIC: &[u8] = b"phi-pin-scope-remote-decision-v1\0";
const KEY: &str = "PhiPinnedTabScope";
const COLUMNS: &str = "operation_uuid,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,request_id,public_key_identity,secret_reference,evidence,decision_digest,attempt_count,outcome";

#[derive(Clone)]
struct Record {
    store: StoreId,
    birthday: String,
    epoch: i64,
    revision: StoreRevision,
    sequence: i64,
    ordinal: i64,
    before: State,
    previous: SettingValue,
    envelope: Vec<u8>,
    plaintext: Vec<u8>,
    winner: SettingValue,
}
#[derive(Clone, Copy)]
pub(in crate::data) struct Context<'a> {
    pub birthday: &'a str,
    pub epoch: i64,
}
#[derive(Clone)]
pub(in crate::data) struct Prepared(Record);
#[derive(Clone)]
pub(in crate::data) struct Decision {
    pub pending: Pending,
    pub sequence: i64,
    pub digest: Option<[u8; 32]>,
}
fn invalid(_: impl std::fmt::Debug) -> Error {
    Error::InvalidData
}
fn field(out: &mut Vec<u8>, raw: &[u8]) {
    out.extend((raw.len() as u64).to_be_bytes());
    out.extend(raw);
}
fn encode_state(out: &mut Vec<u8>, s: &State) {
    out.push(scope_number(s.actual));
    out.push(scope_number(s.desired));
    out.extend(s.generation.get().to_be_bytes());
    out.extend(s.desired_revision.get().to_be_bytes());
    out.push(u8::from(s.pending.is_some()));
    if let Some(p) = &s.pending {
        out.extend(p.operation.as_bytes());
        field(
            out,
            &Outcome::PinScopeRequested {
                revision: p.revision,
                intent: p.intent.clone(),
            }
            .encode(),
        );
    }
}
fn encode(r: &Record) -> Vec<u8> {
    let mut out = MAGIC.to_vec();
    out.extend(r.store.as_bytes());
    field(&mut out, r.birthday.as_bytes());
    out.extend(r.epoch.to_be_bytes());
    out.extend(r.revision.get().to_be_bytes());
    out.extend(r.sequence.to_be_bytes());
    out.extend(r.ordinal.to_be_bytes());
    encode_state(&mut out, &r.before);
    field(&mut out, &r.previous.encode());
    field(&mut out, &r.envelope);
    field(&mut out, &r.plaintext);
    field(&mut out, &r.winner.encode());
    out
}
fn id(raw: &[u8]) -> OperationId {
    let mut h = Sha256::new();
    h.update(b"phi-pin-scope-remote-operation-v1\0");
    h.update(raw);
    let digest: [u8; 32] = h.finalize().into();
    OperationId::from_bytes(digest[..16].try_into().expect("fixed digest"))
}
struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let out = self
            .0
            .get(..N)
            .ok_or(Error::InvalidData)?
            .try_into()
            .map_err(invalid)?;
        self.0 = &self.0[N..];
        Ok(out)
    }
    fn int(&mut self) -> Result<i64, Error> {
        Ok(i64::from_be_bytes(self.take()?))
    }
    fn field(&mut self) -> Result<&'a [u8], Error> {
        let n = usize::try_from(u64::from_be_bytes(self.take()?)).map_err(invalid)?;
        let out = self.0.get(..n).ok_or(Error::InvalidData)?;
        self.0 = &self.0[n..];
        Ok(out)
    }
    fn state(&mut self) -> Result<State, Error> {
        let actual = scope_from_number(self.take::<1>()?[0]).ok_or(Error::InvalidData)?;
        let desired = scope_from_number(self.take::<1>()?[0]).ok_or(Error::InvalidData)?;
        let generation = Generation::new(self.int()?).map_err(invalid)?;
        let desired_revision = StoreRevision::new(self.int()?).map_err(invalid)?;
        let pending = match self.take::<1>()?[0] {
            0 => None,
            1 => {
                let operation = OperationId::from_bytes(self.take()?);
                let Outcome::PinScopeRequested { revision, intent } =
                    Outcome::decode(self.field()?).map_err(invalid)?
                else {
                    return Err(Error::InvalidData);
                };
                Some(Pending {
                    operation,
                    revision,
                    intent,
                })
            }
            _ => return Err(Error::InvalidData),
        };
        Ok(State {
            actual,
            desired,
            generation,
            desired_revision,
            pending,
        })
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
        revision: StoreRevision::new(r.int()?).map_err(invalid)?,
        sequence: r.int()?,
        ordinal: r.int()?,
        before: r.state()?,
        previous: SettingValue::decode(r.field()?).map_err(invalid)?,
        envelope: r.field()?.to_vec(),
        plaintext: r.field()?.to_vec(),
        winner: SettingValue::decode(r.field()?).map_err(invalid)?,
    };
    if !r.0.is_empty() || encode(&record) != raw {
        return Err(Error::InvalidData);
    }
    check(&record)?;
    Ok(record)
}
fn scope(value: &SettingValue) -> Result<Scope, Error> {
    if value.updated_at_ms < 0 {
        return Err(Error::InvalidData);
    }
    match &value.value {
        Some(wire::Scalar::String(s)) => {
            phi_core::settings::pin_scope::parse(s).ok_or(Error::InvalidData)
        }
        _ => Err(Error::InvalidData),
    }
}
fn merged(previous: &SettingValue, raw: &[u8]) -> Result<SettingValue, Error> {
    let remote = PhiEntity::decode(raw).map_err(invalid)?;
    let Some(EntityKind::Setting(values)) = &remote.kind else {
        return Err(Error::InvalidData);
    };
    projection::validate_settings_keys(values.values.keys().map(String::as_str))
        .map_err(invalid)?;
    let local = PhiEntity {
        kind: Some(EntityKind::Setting(SettingEntity {
            values: [(KEY.into(), previous.clone())].into(),
            unknown: vec![],
        })),
        unknown: vec![],
    };
    let carried = projection::carry_unknown(&local, Some(&remote), None).map_err(invalid)?;
    let Some(EntityKind::Setting(carried)) = carried.kind else {
        return Err(Error::InvalidData);
    };
    merge::settings(&carried, values)
        .values
        .remove(KEY)
        .ok_or(Error::InvalidData)
}
/// The winner is the LWW merge of the previous register with the received
/// one, or, for a stamp-zero previous register, the received register itself:
/// a derived seed left by a local replace yields to the account at any stamp
/// (`local_replace::seeds_yield`). The record format is unchanged; mount
/// validation additionally requires a governing replace for that second case
/// (`yielded`, R-g7-8).
fn derived(previous: &SettingValue, raw: &[u8], winner: &SettingValue) -> Result<bool, Error> {
    if merged(previous, raw)? == *winner {
        return Ok(true);
    }
    if previous.updated_at_ms != 0 {
        return Ok(false);
    }
    let remote = PhiEntity::decode(raw).map_err(invalid)?;
    let Some(EntityKind::Setting(values)) = &remote.kind else {
        return Err(Error::InvalidData);
    };
    Ok(values.values.get(KEY) == Some(winner))
}
/// Whether the record's winner holds only by the replace-seed rule, not as the
/// LWW outcome; mount then requires a governing replace (review R-g7-8).
fn yielded(r: &Record) -> Result<bool, Error> {
    Ok(merged(&r.previous, &r.plaintext)? != r.winner)
}
fn needed(before: &State, previous: &SettingValue, winner: &SettingValue) -> Result<bool, Error> {
    Ok(scope(winner)? != before.desired
        || before.pending.is_some() && previous.updated_at_ms != winner.updated_at_ms)
}
fn check(r: &Record) -> Result<(), Error> {
    let before = &r.before;
    if r.birthday.is_empty()
        || r.epoch < 1
        || r.revision.get() < 1
        || r.sequence < 1
        || !(1..=200_000).contains(&r.ordinal)
        || before.desired_revision > r.revision
        || scope(&r.previous)? != before.desired
        || !needed(before, &r.previous, &r.winner)?
        || !derived(&r.previous, &r.plaintext, &r.winner)?
    {
        return Err(Error::InvalidData);
    }
    match &before.pending {
        Some(p)
            if p.revision.get() > 0
                && p.revision == before.desired_revision
                && p.intent.source == before.actual
                && p.intent.target == before.desired
                && p.intent.generation == before.generation
                && before.actual != before.desired => {}
        None if before.actual == before.desired => {}
        _ => return Err(Error::InvalidData),
    }
    let envelope = updates::decode_entity(&r.envelope).map_err(invalid)?;
    if envelope.deleted
        || envelope.id.is_empty()
        || envelope.ciphertext.is_empty()
        || envelope.version < 1
        || envelope.tag != merge::client_tag_hash("phi-settings")
    {
        return Err(Error::InvalidData);
    }
    if scope(&r.winner)? == before.actual && before.generation.get() == i64::MAX {
        return Err(Error::Exhausted);
    }
    Ok(())
}
fn after(r: &Record, operation: OperationId) -> Result<State, Error> {
    let target = scope(&r.winner)?;
    let pending = (target != r.before.actual).then_some(Pending {
        operation,
        revision: r.revision,
        intent: ChangeScope {
            source: r.before.actual,
            target,
            generation: r.before.generation,
            preferred_profile: None,
            preferred_space: None,
        },
    });
    Ok(State {
        actual: r.before.actual,
        desired: target,
        generation: Generation::new(
            r.before
                .generation
                .get()
                .checked_add(i64::from(pending.is_none()))
                .ok_or(Error::Exhausted)?,
        )
        .map_err(invalid)?,
        desired_revision: r.revision,
        pending,
    })
}

// The exact transaction view is explicit. Mounted state always uses header(db).
// Callers must not pass a future bound from a prior transaction or an ACK.
pub(in crate::data) fn incoming(
    db: &Connection,
    context: Context<'_>,
    incoming: &updates::Entity,
    plain: &[u8],
    previous: &SettingValue,
    winner: &SettingValue,
    revision: i64,
) -> Result<Option<Prepared>, Error> {
    if updates::decode_entity(&incoming.raw).map_err(invalid)? != *incoming {
        return Err(Error::InvalidData);
    }
    let Context { birthday, epoch } = context;
    let view = View::landing(db, revision)?;
    let before = state_in_view(db, view)?.ok_or(Error::InvalidData)?;
    if !needed(&before, previous, winner)? {
        return Ok(None);
    }
    // Returning to actual scope advances generation. Settle existing physical
    // cases first; the whole Settings envelope remains held and retries later.
    if scope(winner)? == before.actual
        && crate::pin_repairs::has_pending_in_view(db).map_err(repairs::error)?
    {
        return Err(Error::UnsupportedState);
    }
    // Bound all original spans before cloning any received message.
    let size = incoming
        .raw
        .len()
        .checked_add(plain.len())
        .and_then(|n| n.checked_add(previous.encode().len()))
        .and_then(|n| n.checked_add(winner.encode().len()))
        .and_then(|n| n.checked_add(birthday.len()))
        .and_then(|n| n.checked_add(1024))
        .ok_or(Error::UnsupportedState)?;
    if size > wire::MAX_MESSAGE_BYTES {
        return Err(Error::UnsupportedState);
    }
    let store: Vec<u8> = db.query_row(
        "SELECT store_uuid FROM store_meta WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    let ordinal: i64 = db.query_row(
        "SELECT count(*)+1 FROM lifecycle_journals WHERE kind=33 AND expected_revision=?",
        [revision],
        |r| r.get(0),
    )?;
    let record = Record {
        store: StoreId::from_bytes(store.try_into().map_err(invalid)?),
        birthday: birthday.into(),
        epoch,
        revision: StoreRevision::new(revision).map_err(invalid)?,
        sequence: view.sequence,
        ordinal,
        before,
        previous: previous.clone(),
        envelope: incoming.raw.clone(),
        plaintext: plain.to_vec(),
        winner: winner.clone(),
    };
    check(&record)?;
    Ok(Some(Prepared(record)))
}

pub(in crate::data) fn apply(
    db: &Connection,
    prepared: &Prepared,
    view: View,
    mut after_row: impl FnMut(usize) -> Result<(), Error>,
) -> Result<(), Error> {
    let r = &prepared.0;
    if db.is_autocommit()
        || view.revision != r.revision.get()
        || view.sequence != r.sequence
        || state_in_view(db, view)?.as_ref() != Some(&r.before)
    {
        return Err(Error::RecoveryRequired);
    }
    let raw = encode(r);
    if raw.len() > wire::MAX_MESSAGE_BYTES {
        return Err(Error::UnsupportedState);
    }
    let operation = id(&raw);
    if enrollment::contains(db,operation)? || read_receipt(db,operation)?.is_some()
        || db.query_row("SELECT EXISTS(SELECT 1 FROM host_effects WHERE effect_uuid=?1 OR operation_uuid=?1) OR EXISTS(SELECT 1 FROM prepared_batches WHERE batch_uuid=?1 OR request_uuid=?1)",[operation.as_bytes().as_slice()],|row|row.get::<_,bool>(0))? {
        return Err(Error::OperationIdConflict)
    }
    let digest: [u8; 32] = Sha256::digest(&raw).into();
    db.execute("INSERT INTO lifecycle_journals(operation_uuid,kind,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,evidence,decision_digest,attempt_count,outcome) VALUES(?,33,1,1,?,0,?,?,?, ?,0,1)",params![operation.as_bytes().as_slice(),r.epoch,r.before.pending.as_ref().map(|p|p.operation.as_bytes().as_slice()),r.revision.get(),raw,digest.as_slice()])?;
    after_row(0)?;
    let next = after(r, operation)?;
    db.execute("UPDATE data_settings SET desired_pin_scope=?,scope_generation=?,desired_revision=?,pending_scope_operation=? WHERE singleton=1",params![scope_number(next.desired),next.generation.get(),next.desired_revision.get(),next.pending.as_ref().map(|p|p.operation.as_bytes().as_slice())])?;
    after_row(1)?;
    Ok(())
}

fn row_record(row: &rusqlite::Row<'_>) -> Result<(Record, [u8; 32]), Error> {
    let length: i64 = row.get(14)?;
    if length < 0 || length > wire::MAX_MESSAGE_BYTES as i64 {
        return Err(Error::InvalidData);
    }
    let raw: Vec<u8> = row.get(10)?;
    let r = decode(&raw)?;
    let digest: [u8; 32] = Sha256::digest(&raw).into();
    if row.get::<_, Vec<u8>>(0)? != id(&raw).as_bytes()
        || row.get::<_, i64>(1)? != 1
        || row.get::<_, i64>(2)? != 1
        || row.get::<_, i64>(3)? != r.epoch
        || row.get::<_, i64>(4)? != 0
        || row.get::<_, Option<Vec<u8>>>(5)?.as_deref()
            != r.before
                .pending
                .as_ref()
                .map(|p| p.operation.as_bytes().as_slice())
        || row.get::<_, Option<i64>>(6)? != Some(r.revision.get())
        || row.get::<_, Option<String>>(7)?.is_some()
        || row.get::<_, Option<Vec<u8>>>(8)?.is_some()
        || row.get::<_, Option<String>>(9)?.is_some()
        || row.get::<_, Option<Vec<u8>>>(11)?.as_deref() != Some(digest.as_slice())
        || row.get::<_, i64>(12)? != 0
        || row.get::<_, Option<i64>>(13)? != Some(1)
    {
        return Err(Error::InvalidData);
    }
    Ok((r, digest))
}
/// The server version of the peer's Settings envelope that a remote decision
/// adopted (review R-g3-7): its place in the account's server order. `None`
/// for a local choice, which has no envelope.
pub(in crate::data) fn decision_version(
    db: &Connection,
    operation: OperationId,
) -> Result<Option<i64>, Error> {
    let Some((r, _)) = load(db, operation)? else {
        return Ok(None);
    };
    Ok(Some(
        updates::decode_entity(&r.envelope)
            .map_err(invalid)?
            .version,
    ))
}
fn load(db: &Connection, operation: OperationId) -> Result<Option<(Record, [u8; 32])>, Error> {
    let mut q=db.prepare(&format!("SELECT {COLUMNS},length(evidence) FROM lifecycle_journals WHERE kind=33 AND operation_uuid=?"))?;
    let mut rows = q.query([operation.as_bytes().as_slice()])?;
    rows.next()?.map(row_record).transpose()
}
fn bounds(db: &Connection, r: &Record, view: View) -> Result<(), Error> {
    let store: Vec<u8> = db.query_row(
        "SELECT store_uuid FROM store_meta WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    if store != r.store.as_bytes() || r.revision.get() > view.revision || r.sequence > view.sequence
    {
        return Err(Error::InvalidData);
    }
    Ok(())
}
pub(in crate::data) fn decision(
    db: &Connection,
    operation: OperationId,
    view: View,
) -> Result<Decision, Error> {
    if let Some((_, Outcome::PinScopeRequested { revision, intent })) = read_receipt(db, operation)?
    {
        if enrollment::contains(db, operation)? {
            return Err(Error::InvalidData);
        }
        let sequence: i64 = db.query_row(
            "SELECT committed_sequence FROM command_receipts WHERE operation_uuid=?",
            [operation.as_bytes().as_slice()],
            |r| r.get(0),
        )?;
        if revision.get() < 1
            || revision.get() > view.revision
            || sequence < 1
            || sequence > view.sequence
        {
            return Err(Error::InvalidData);
        }
        return Ok(Decision {
            pending: Pending {
                operation,
                revision,
                intent,
            },
            sequence,
            digest: None,
        });
    }
    let (r, digest) = load(db, operation)?.ok_or(Error::InvalidData)?;
    bounds(db, &r, view)?;
    if read_receipt(db, operation)?.is_some() {
        return Err(Error::InvalidData);
    }
    let pending = after(&r, operation)?.pending.ok_or(Error::InvalidData)?;
    Ok(Decision {
        pending,
        sequence: r.sequence,
        digest: Some(digest),
    })
}
fn previous_link(db: &Connection, r: &Record, view: View) -> Result<(), Error> {
    if let Some(p) = &r.before.pending {
        let previous = decision(db, p.operation, view)?;
        if previous.pending != *p || previous.sequence > r.sequence {
            return Err(Error::InvalidData);
        }
        if previous.sequence == r.sequence {
            let (old, _) = load(db, p.operation)?.ok_or(Error::InvalidData)?;
            if old.ordinal >= r.ordinal
                || old.revision != r.revision
                || old.birthday != r.birthday
                || old.epoch != r.epoch
            {
                return Err(Error::InvalidData);
            }
        }
    }
    Ok(())
}
pub(in crate::data) fn validate(db: &Connection) -> Result<i64, Error> {
    let view = View::committed(db)?;
    let mut q = db.prepare(&format!(
        "SELECT {COLUMNS},length(evidence) FROM lifecycle_journals WHERE kind=33"
    ))?;
    let mut rows = q.query([])?;
    let mut high = 0;
    let mut ordinals: BTreeMap<i64, BTreeSet<i64>> = BTreeMap::new();
    while let Some(row) = rows.next()? {
        let (r, _) = row_record(row)?;
        bounds(db, &r, view)?;
        previous_link(db, &r, view)?;
        // The writer lets the received register beat a stamp-zero previous
        // register only while a replace governs; mount applies the same rule.
        if yielded(&r)? && !crate::data::local_replace::seeds_yielded_at(db, r.revision.get())? {
            return Err(Error::InvalidData);
        }
        if !ordinals.entry(r.sequence).or_default().insert(r.ordinal) {
            return Err(Error::InvalidData);
        }
        high = high
            .max(r.previous.updated_at_ms)
            .max(r.winner.updated_at_ms)
            .max(
                projection::logical_max(&PhiEntity::decode(&r.plaintext).map_err(invalid)?)
                    .unwrap_or(0),
            );
    }
    for set in ordinals.values() {
        if set.iter().copied().ne(1..=set.len() as i64) {
            return Err(Error::InvalidData);
        }
    }
    Ok(high)
}

/// Physical scope observed by each immutable decision: (revision, actual).
/// A received decision never changes actual scope, so this is a witness only.
pub(in crate::data) fn observed_actual(db: &Connection) -> Result<Vec<(i64, Scope)>, Error> {
    let mut q = db.prepare(&format!(
        "SELECT {COLUMNS},length(evidence) FROM lifecycle_journals WHERE kind=33"
    ))?;
    let mut rows = q.query([])?;
    let mut out = Vec::new();
    while let Some(row) = rows.next()? {
        let (r, _) = row_record(row)?;
        out.push((r.revision.get(), r.before.actual));
    }
    Ok(out)
}

/// The operation of the pending choice of the Pin scope, if one is pending,
/// whatever made it.
pub(in crate::data) fn pending_operation(db: &Connection) -> Result<Option<OperationId>, Error> {
    let operation: Option<Vec<u8>> = db
        .query_row(
            "SELECT pending_scope_operation FROM data_settings WHERE singleton=1",
            [],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    operation
        .map(|raw| raw.try_into().map(OperationId::from_bytes).map_err(invalid))
        .transpose()
}

/// Whether a choice of the Pin scope that a page landed is pending now and
/// was not pending when a round began (`before`, the pending operation then;
/// 2026-11-30). A landed choice is pending under the operation of its remote
/// decision (kind 33, [`apply`]); a choice of this device's own command is
/// pending under the command's operation and never counts, since its command
/// wakes the follower already. The same pending choice counts at most once:
/// the next round begins with it pending.
pub(in crate::data) fn landed_since(
    db: &Connection,
    before: Option<OperationId>,
) -> Result<bool, Error> {
    let Some(operation) = pending_operation(db)? else {
        return Ok(false);
    };
    if before == Some(operation) {
        return Ok(false);
    }
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE kind=33 AND operation_uuid=?)",
        [operation.as_bytes().as_slice()],
        |r| r.get(0),
    )?)
}

/// Same-page rows must not use a scope decision committed by this transaction.
/// The active round keeps its original scope/generation until a new round.
pub(in crate::data) fn pending_page(db: &Connection, revision: i64) -> Result<bool, Error> {
    if !db.query_row(
        "SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE kind=33 AND expected_revision>?)",
        [revision],
        |r| r.get::<_, bool>(0),
    )? {
        return Ok(false);
    }
    let view = View::landing(db, revision.checked_add(1).ok_or(Error::Exhausted)?)?;
    state_in_view(db, view)?.ok_or(Error::InvalidData)?;
    Ok(true)
}

pub(in crate::data) fn owns_current_value(
    db: &Connection,
    value: &SettingValue,
    revision: i64,
) -> Result<bool, Error> {
    let view = View::landing(db, revision)?;
    let Some(p) = state_in_view(db, view)?.and_then(|s| s.pending) else {
        return Ok(false);
    };
    let Some((r, _)) = load(db, p.operation)? else {
        return Ok(false);
    };
    bounds(db, &r, view)?;
    Ok(r.winner == *value)
}
