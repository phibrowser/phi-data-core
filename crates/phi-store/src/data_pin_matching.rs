//! Account-owned admission and completion of lossless materialized Pin matches.
use super::*;
use crate::{pin_evidence, pin_matches::Record};
use phi_core::pin_identity::Seed;
use rusqlite::types::ValueRef;

pub(super) struct Prepared {
    pub record: Record,
    pub projected: BTreeMap<Key, Seed>,
}
impl Prepared {
    /// The dead partner lineage a source of this record awaits (plan v4).
    pub fn awaited(&self, row: &LocalTabId) -> Option<&str> {
        awaited(&self.record, row)
    }
}
fn awaited<'a>(record: &'a Record, row: &LocalTabId) -> Option<&'a str> {
    record
        .awaiting
        .iter()
        .find(|entry| {
            record.plan.component().pins.iter().any(|p| {
                p.allocation.candidate == entry.candidate && p.allocation.source_row == *row
            })
        })
        .map(|entry| entry.lineage.as_str())
}

/// Kind-32 plan v4 (P4 dead-partner equality, review R-g2-1b): each awaiting
/// entry's proof is either (a) a complete retained terminal image of exactly
/// its lineage, in the record's store, view and account context, with no
/// physical row, a positive version and a bound death, or (b) an LJ-1 tag-only
/// record whose tag is the client tag of its lineage under the source's owner
/// (review R-g3-5), recomputed here from the embedded record, and whose server
/// ID and version equal the store's current LJ-1 record of that tag or the
/// identified deleted, unclaimed cursor of that key (review R-g4-4).
/// Deleted cursors a stored kind-32 v4 form-(b) proof binds (review R-g4-5):
/// (tag, server ID, version) of every tag-record proof in an existing record.
/// The Pin retention sweep keeps a cursor bound this way, so such a record
/// (legacy and test-only: no writer emits form (b)) always mounts.
pub(in crate::data) fn form_b_bindings(
    db: &Connection,
) -> Result<BTreeSet<(String, String, i64)>, Error> {
    let mut out = BTreeSet::new();
    let mut q =
        db.prepare("SELECT evidence FROM lifecycle_journals WHERE kind=32 AND format_version=4")?;
    let mut rows = q.query([])?;
    while let Some(row) = rows.next()? {
        let raw: Vec<u8> = row.get(0)?;
        let completion =
            crate::pin_matches::Completion::decode(&raw).map_err(|_| Error::InvalidData)?;
        for entry in &completion.record.awaiting {
            if let Some(binding) = crate::pin_matches::decode_tag_proof(&entry.proof)
                .map_err(|_| Error::InvalidData)?
            {
                out.insert(binding);
            }
        }
    }
    Ok(out)
}
pub(super) fn death_proofs(db: &Connection, record: &Record) -> Result<(), Error> {
    for entry in &record.awaiting {
        // Form (b), review R-g3-5: the embedded LJ-1 tag record must carry the
        // client tag computed for the entry's lineage under its source's owner.
        // Review R-g4-4 (acceptor's ruling): its server ID and version must be
        // the store's current LJ-1 record of that tag, or the identified
        // deleted, unclaimed cursor of the key the tag names.
        if let Some((tag, server, version)) =
            crate::pin_matches::decode_tag_proof(&entry.proof).map_err(|_| Error::InvalidData)?
        {
            let pin = record
                .plan
                .component()
                .pins
                .iter()
                .find(|p| p.allocation.candidate == entry.candidate)
                .ok_or(Error::InvalidData)?;
            let owner = pin.allocation.source_identity.owner();
            if !super::partner_tags(&entry.lineage, owner).contains(&tag) {
                return Err(Error::InvalidData);
            }
            let stored = super::tag_record(db, &tag)?.is_some_and(|r| r == (server.clone(), version))
                || [
                    entry.lineage.clone(),
                    pin_identity::local_lineage_key(&entry.lineage),
                ]
                .into_iter()
                .filter_map(|spelling| Key::new(spelling, owner.clone()).ok())
                .filter(|key| entity_key(key).tag().is_ok_and(|t| t == tag))
                .map(|key| {
                    db.query_row(
                        "SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=4 AND identity=? AND local_claim IS NULL AND server_id=? AND server_version=? AND deleted_at_ms IS NOT NULL AND server_payload IS NULL)",
                        params![key.encode(), server, version],
                        |r| r.get::<_, bool>(0),
                    )
                })
                .collect::<Result<Vec<_>, _>>()?
                .into_iter()
                .any(|found| found);
            if !stored {
                return Err(Error::InvalidData);
            }
            continue;
        }
        let image =
            super::super::retained::inspect(&entry.proof, record.plan.store(), record.plan.view())
                .map_err(|_| Error::InvalidData)?;
        if !pin_identity::local_lineages_equal(image.key.lineage(), &entry.lineage)
            || image.physical.is_some()
            || image.version < 1
            || image.context != (record.account.birthday.clone(), record.account.epoch)
            || super::super::retained::death_bound(&entry.proof)
                .map_err(|_| Error::InvalidData)?
                .is_none()
        {
            return Err(Error::InvalidData);
        }
    }
    Ok(())
}

/// Checks the scope origins that `record` names against `historical`, the
/// store's completed scope origins (`pin_allocation::scope_origins`). They do
/// not depend on the record, and reading them decodes and checks every
/// kind-31 record, so a caller reads them once for all its records
/// (2026-12-01: a mount read them once per kind-32 record, about 65 ms each
/// in release on the development machine for a store with three conversions).
pub(super) fn origin_links(
    record: &Record,
    historical: &[crate::data::pin_allocation::ScopeOrigin],
) -> Result<(), Error> {
    for link in &record.origins {
        let origin = historical
            .iter()
            .find(|o| {
                o.row == link.row
                    && o.completion == link.completion
                    && o.completion_digest == link.digest
            })
            .ok_or(Error::InvalidData)?;
        let pin = record
            .plan
            .component()
            .pins
            .iter()
            .find(|p| p.allocation.row == link.row)
            .ok_or(Error::InvalidData)?;
        let a = &pin.allocation;
        let source = record
            .plan
            .component()
            .sources
            .iter()
            .find(|s| s.row == link.row)
            .ok_or(Error::InvalidData)?;
        let image =
            pin_evidence::decode_original(&source.original).map_err(|_| Error::InvalidData)?;
        let (kind, owner) = origin.owner.canonical_key();
        let cell = |id| image.pin().iter().find(|c| c.id() == id).map(|c| c.value());
        if origin.store != record.plan.store()
            || origin.revision > source.revision
            || origin.revision > record.plan.view()
            || origin.generation > record.plan.context().generation
            || origin.ordinal != a.ordinal
            || origin.rule_version != a.rule_version
            || a.target.lineage() != origin.target.as_str()
            || a.base.lineage() != pin_identity::local_lineage_key(origin.base.as_str())
            || !pin_identity::local_lineages_equal(
                source.identity.lineage(),
                origin.target.as_str(),
            )
            || !matches!(
                (kind, source.identity.owner()),
                (0, PinOwner::App) | (1, PinOwner::Profile(_)) | (2, PinOwner::Space(_))
            )
            || cell(23) != Some(ValueRef::Blob(origin.target.as_str().as_bytes()))
            || cell(32) != Some(ValueRef::Integer(i64::from(kind)))
            || cell(33) != Some(ValueRef::Text(owner.as_bytes()))
        {
            return Err(Error::InvalidData);
        }
    }
    Ok(())
}

pub(super) fn prepare(
    db: &Connection,
    records: &[Record],
    rows: &[Row],
    cursors: &[cursors::Cursor],
) -> Result<Vec<Prepared>, Error> {
    if records.is_empty() {
        return Ok(vec![]);
    }
    if db.is_autocommit() {
        return Err(Error::InvalidData);
    }
    let (view, _) = header(db)?;
    let Some((scope, generation)) = page_scope(db, view)? else {
        return Ok(vec![]);
    };
    let gates = crate::data::repairs::load(db, view)?;
    let state = crate::data::sync::read_state(db)?.ok_or(Error::InvalidData)?;
    let historical = crate::data::pin_allocation::scope_origins(db)?;
    let mut result = Vec::new();
    for record in records {
        origin_links(record, &historical)?;
        death_proofs(db, record)?;
        if state.enrollment_epoch != record.account.epoch
            || state
                .birthday
                .as_ref()
                .is_some_and(|b| b != &record.account.birthday)
        {
            return Err(Error::StaleSession);
        }
        if record.plan.view().get() != view || record.plan.context().generation != generation {
            return Err(Error::StaleSession);
        }
        let component = record.plan.component();
        let ids: Vec<_> = component.sources.iter().map(|s| s.row.clone()).collect();
        let images =
            pin_evidence::capture_in_view(db, record.plan.store(), record.plan.view(), &ids)
                .map_err(|_| Error::InvalidData)?;
        if images.len() != component.sources.len()
            || images
                .iter()
                .zip(&component.sources)
                .any(|(a, b)| a.original != b.original)
        {
            return Err(Error::StaleSession);
        }
        let keys: Vec<_> = component
            .sources
            .iter()
            .map(|s| s.identity.clone())
            .collect();
        if gates.footprint(&ids, &keys).is_some() {
            continue;
        }
        let mut projected = BTreeMap::new();
        let mut usable = true;
        for source in &component.sources {
            let row = rows
                .iter()
                .find(|r| r.id == source.row)
                .ok_or(Error::InvalidData)?;
            if row.dormant
                || row.owner.scope() != scope
                || !owner_available(db, &row.owner)?
                || cursors::owner(db, &row.owner)?.as_ref() != Some(source.identity.owner())
                || !pin_identity::local_lineages_equal(
                    row.lineage.as_str(),
                    source.identity.lineage(),
                )
            {
                usable = false;
                break;
            }
            let claimed = cursors.iter().find(|c| c.claim.as_ref() == Some(&row.id));
            if claimed.is_some_and(|c| c.key != source.identity) {
                return Err(Error::StaleSession);
            }
            match crate::pin_matches::project(record, source) {
                Ok(seed) => {
                    projected.insert(source.identity.clone(), seed);
                }
                Err(_) => {
                    usable = false;
                    break;
                }
            }
        }
        if usable {
            result.push(Prepared {
                record: record.clone(),
                projected,
            });
        }
    }
    Ok(result)
}

const COLUMNS: &str = "operation_uuid,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,request_id,public_key_identity,secret_reference,evidence,decision_digest,attempt_count,outcome";

pub(in crate::data) fn finish(
    db: &Connection,
    records: &[Record],
    wall: i64,
    mut after: impl FnMut(usize) -> Result<(), Error>,
) -> Result<(), Error> {
    if records.is_empty() {
        return Ok(());
    }
    if db.is_autocommit() {
        return Err(Error::InvalidData);
    }
    let (view, sequence) = header(db)?;
    let state = crate::data::sync::read_state(db)?.ok_or(Error::InvalidData)?;
    let birthday = state.birthday.ok_or(Error::InvalidData)?;
    // The loop writes kind-32 journals only, so the origins stay as read.
    let historical = crate::data::pin_allocation::scope_origins(db)?;
    for (i, record) in records.iter().enumerate() {
        origin_links(record, &historical)?;
        death_proofs(db, record)?;
        if state.enrollment_epoch != record.account.epoch || birthday != record.account.birthday {
            return Err(Error::StaleSession);
        }
        for pin in &record.plan.component().pins {
            for arrival in &pin.arrivals {
                let source = record
                    .plan
                    .component()
                    .sources
                    .iter()
                    .find(|s| s.row == pin.allocation.row)
                    .ok_or(Error::InvalidData)?;
                let key = crate::pin_repairs::arrival_key(arrival);
                let raw = &record
                    .plan
                    .evidence()
                    .iter()
                    .find(|e| {
                        e.kind == crate::pin_repairs::EvidenceKind::IncomingPayload && e.key == key
                    })
                    .ok_or(Error::InvalidData)?
                    .bytes;
                let local =
                    crate::pin_matches::project(record, source).map_err(|_| Error::InvalidData)?;
                let merged = pin_identity::projection::merge_arrival(
                    &local,
                    &Seed::new(raw.clone()).map_err(|_| Error::InvalidData)?,
                )
                .map_err(|_| Error::InvalidData)?;
                let envelope = &record
                    .plan
                    .evidence()
                    .iter()
                    .find(|e| {
                        e.kind == crate::pin_repairs::EvidenceKind::IncomingEnvelope && e.key == key
                    })
                    .ok_or(Error::InvalidData)?
                    .bytes;
                let retained: Option<Vec<u8>> = db.query_row("SELECT envelope FROM unreadable_arrivals WHERE birthday=? AND tag_hash=? AND server_version=? AND server_id=? AND reason=3 AND inferred_kind=4 AND disposition=10", params![birthday, phi_core::merge::client_tag_hash(&arrival.key.client_tag()), arrival.version.get(), arrival.server_id.as_str()], |r|r.get(0)).optional()?;
                let retained =
                    crate::data::sync::arrivals::decode(&retained.ok_or(Error::InvalidData)?)?;
                if retained.len() != 1 || retained[0].raw != *envelope {
                    return Err(Error::InvalidData);
                }
                type Actual = (
                    String,
                    i64,
                    Vec<u8>,
                    Vec<u8>,
                    Option<Vec<u8>>,
                    String,
                    Option<Vec<u8>>,
                );
                let actual:Actual=db.query_row("SELECT server_id,server_version,server_payload,reconciled_payload,pending_outbound,local_claim,pending_partner_lineage FROM entity_cursors WHERE kind=4 AND identity=?",[arrival.key.encode()],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?)))?;
                if actual.0 != arrival.server_id.as_str()
                    || actual.1 != arrival.version.get()
                    || actual.2 != *raw
                    || actual.3 != merged.reconciled.payload()
                    || actual.4.as_deref()
                        != merged
                            .owes_publication
                            .then_some(merged.reconciled.payload())
                    || actual.5 != pin.allocation.row.as_str()
                    || awaited(record, &pin.allocation.source_row)
                        .is_some_and(|lineage| actual.6.as_deref() != Some(lineage.as_bytes()))
                {
                    return Err(Error::InvalidData);
                }
            }
        }
        let ids: Vec<_> = record
            .plan
            .component()
            .sources
            .iter()
            .map(|s| s.row.clone())
            .collect();
        let revision = StoreRevision::new(view).map_err(|_| Error::InvalidData)?;
        let rows = pin_evidence::capture_in_view(db, record.plan.store(), revision, &ids)
            .map_err(|_| Error::InvalidData)?
            .into_iter()
            .map(|i| i.original)
            .collect();
        let completion = crate::pin_matches::Completion {
            record: record.clone(),
            birthday: birthday.clone(),
            epoch: state.enrollment_epoch,
            revision,
            sequence,
            wall,
            rows,
        };
        completion.validate().map_err(|_| Error::InvalidData)?;
        let raw = completion.encode();
        let digest: [u8; 32] = Sha256::digest(&raw).into();
        let operation = record.plan.case();
        if crate::data::enrollment::contains(db, operation)?
            || read_receipt(db, operation)?.is_some()
        {
            return Err(Error::OperationIdConflict);
        }
        db.execute("INSERT INTO lifecycle_journals(operation_uuid,kind,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,evidence,decision_digest,attempt_count,outcome) VALUES(?,32,?,1,?,0,?,?,?,?,0,1)",params![operation.as_bytes().as_slice(),i64::from(record.format()),completion.epoch,record.plan.context().operation.as_bytes().as_slice(),view,raw,digest.as_slice()])?;
        after(i)?;
    }
    Ok(())
}

pub(in crate::data) fn validate(db: &Connection) -> Result<i64, Error> {
    let (view, sequence) = header(db)?;
    let store: Vec<u8> = db.query_row(
        "SELECT store_uuid FROM store_meta WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    let mut q = db.prepare(&format!(
        "SELECT {COLUMNS},length(evidence) FROM lifecycle_journals WHERE kind=32"
    ))?;
    let mut rows = q.query([])?;
    let mut high = 0;
    let mut historical = None;
    while let Some(row) = rows.next()? {
        if row.get::<_, i64>(14)? > wire::MAX_MESSAGE_BYTES as i64 {
            return Err(Error::InvalidData);
        }
        let raw: Vec<u8> = row.get(10)?;
        let completion =
            crate::pin_matches::Completion::decode(&raw).map_err(|_| Error::InvalidData)?;
        let record = &completion.record;
        let digest: [u8; 32] = Sha256::digest(&raw).into();
        if store != record.plan.store().as_bytes()
            || completion.revision.get() > view
            || completion.sequence > sequence
            || row.get::<_, Vec<u8>>(0)? != record.plan.case().as_bytes()
            || row.get::<_, i64>(1)? != i64::from(record.format())
            || row.get::<_, i64>(2)? != 1
            || row.get::<_, i64>(3)? != completion.epoch
            || row.get::<_, i64>(4)? != 0
            || row.get::<_, Option<Vec<u8>>>(5)?.as_deref()
                != Some(record.plan.context().operation.as_bytes())
            || row.get::<_, Option<i64>>(6)? != Some(completion.revision.get())
            || row.get::<_, Option<String>>(7)?.is_some()
            || row.get::<_, Option<Vec<u8>>>(8)?.is_some()
            || row.get::<_, Option<String>>(9)?.is_some()
            || row.get::<_, Option<Vec<u8>>>(11)?.as_deref() != Some(digest.as_slice())
            || row.get::<_, i64>(12)? != 0
            || row.get::<_, Option<i64>>(13)? != Some(1)
        {
            return Err(Error::InvalidData);
        }
        let historical = match &mut historical {
            Some(historical) => historical,
            None => historical.insert(crate::data::pin_allocation::scope_origins(db)?),
        };
        origin_links(record, historical)?;
        death_proofs(db, record)?;
        high = high.max(completion.high_water().map_err(|_| Error::InvalidData)?);
    }
    Ok(high)
}
