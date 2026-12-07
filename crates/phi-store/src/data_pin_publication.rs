//! Live Pin publication through the account's immutable request owner.
#[path = "data_pin_claims.rs"]
mod claims;
#[path = "data_pin_tombstones.rs"]
pub(in crate::data) mod tombstones;
use super::*;
pub(in crate::data) use claims::record as record_claims;
use phi_core::{
    pin_identity::Key,
    projection::{self, Kind},
    sync::prepared::{EntityKey, Snapshot},
    wire::{PinOwner, commits},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::data) struct ScopeContext {
    scope: Scope,
    generation: Generation,
    /// Source revival before Apply (review R-g2-1c, E2, 2026-11-04): while a
    /// scope choice is pending, only the owed revivals of claimed source Pins
    /// in the still-actual scope ([`source_revivals`]) may publish.
    revival: bool,
}
impl ScopeContext {
    /// A stable scope, in which every ordinary Pin owner may run.
    pub(in crate::data) fn stable(&self) -> bool {
        !self.revival
    }
}
pub(in crate::data) fn context(db: &Connection) -> Result<Option<ScopeContext>, Error> {
    if crate::data::pin_scope::remote::pending_page(db, header(db)?.0)? {
        return Ok(None);
    }
    if super::super::scope_conversion::publication_pending(db)? {
        return Ok(None);
    }
    if super::super::sync::arrivals::held_for_key(
        db,
        &EntityKey {
            kind: Kind::Settings,
            identity: b"phi-settings".to_vec(),
        },
    )? {
        return Ok(None);
    }
    let stable = match scope(db, header(db)?.0) {
        Ok(stable) => stable,
        Err(Error::UnsupportedState) => return revival_context(db),
        Err(error) => return Err(error),
    };
    Ok(stable.map(|(scope, generation)| ScopeContext {
        scope,
        generation,
        revival: false,
    }))
}
/// The bounded pending-choice publication exception (review R-g2-1c, E2,
/// 2026-11-04; it mirrors the 2026-10-31 pre-Apply landing exceptions). A
/// claimed source Pin whose consumed remote death left an owed revival
/// publishes that revival in the still-actual scope before Apply, so both
/// death orders end in one state. Every other Pin stays unpublished until
/// Apply or Cancel.
fn revival_context(db: &Connection) -> Result<Option<ScopeContext>, Error> {
    if !db.query_row(
        "SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=4 AND local_claim IS NOT NULL AND pending_outbound IS NOT NULL AND deleted_at_ms IS NOT NULL)",
        [],
        |r| r.get::<_, bool>(0),
    )? {
        return Ok(None);
    }
    // Unreadable pending evidence grants no publication; its owners report it.
    let state = match crate::data::pin_scope::state(db) {
        Ok(Some(state)) => state,
        Ok(None) | Err(Error::UnsupportedState | Error::InvalidData) => return Ok(None),
        Err(error) => return Err(error),
    };
    if state.pending.is_none() || source_revivals(db, state.actual)?.is_empty() {
        return Ok(None);
    }
    Ok(Some(ScopeContext {
        scope: state.actual,
        generation: state.generation,
        revival: true,
    }))
}
/// Claimed source Pins of `scope` whose cursor holds a consumed remote death
/// association plus the owed revival (`deletions::yielded`): the claim row is
/// live in `scope`, and no live rejection holds the revival. While a choice is
/// pending, the follower waits for these before Apply and [`context`] admits
/// exactly their publication (review R-g2-1c, E2).
pub(in crate::data) fn source_revivals(
    db: &Connection,
    scope: Scope,
) -> Result<BTreeSet<Key>, Error> {
    let mut q = db.prepare(
        "SELECT c.identity,t.pin_dormant,t.pin_owner_kind FROM entity_cursors c JOIN tab_rows t ON t.local_id=c.local_claim AND t.row_kind=3 WHERE c.kind=4 AND c.pending_outbound IS NOT NULL AND c.deleted_at_ms IS NOT NULL AND NOT EXISTS(SELECT 1 FROM live_rejections r WHERE r.kind=4 AND r.identity=c.identity)",
    )?;
    let mut rows = q.query([])?;
    let mut result = BTreeSet::new();
    while let Some(row) = rows.next()? {
        let key = Key::decode(&row.get::<_, Vec<u8>>(0)?).map_err(|_| Error::InvalidData)?;
        let dormant: bool = row.get(1)?;
        let in_scope = match (row.get::<_, i64>(2)?, scope) {
            (0, Scope::App) | (1, Scope::Profile) | (2, Scope::Space) => true,
            (0..=2, _) => false,
            _ => return Err(Error::InvalidData),
        };
        if !dormant && in_scope && page::deletions::yielded(db, &key)? {
            result.insert(key);
        }
    }
    Ok(result)
}
pub(in crate::data) fn current(
    db: &Connection,
    captured: Option<ScopeContext>,
) -> Result<bool, Error> {
    Ok(captured.is_some() && captured == context(db)?)
}
/// Whether a round that captured `captured` at its start leaves Pins that
/// only a further round can publish (2026-11-30): the publication context
/// changed since (a scope choice was applied, or the setting that it waited
/// for was accepted), the context now is stable, and a Pin snapshot, live or
/// a deletion, is ready under it. A round dispatches Pins only under the
/// context that it captured, so the round that publishes a scope's setting
/// never publishes the converted Pins. A round that captured the context of
/// its end owes nothing, so a further round raises no other one by itself;
/// a context that is still withheld (a pending choice, the setting not yet
/// accepted, a held settings arrival, a pending remote page) owes nothing
/// either: its own trigger moves it.
pub(in crate::data) fn owed_after(
    db: &Connection,
    captured: Option<ScopeContext>,
) -> Result<bool, Error> {
    let Some(now) = context(db)? else {
        return Ok(false);
    };
    if captured == Some(now) || !now.stable() {
        return Ok(false);
    }
    Ok(!candidates(db, None, None, true)?.identities.is_empty()
        || !candidates(db, None, None, false)?.identities.is_empty())
}
fn key(key: &EntityKey) -> Result<Key, Error> {
    if key.kind != Kind::Pin {
        return Err(Error::InvalidData);
    }
    Key::decode(&key.identity).map_err(|_| Error::InvalidData)
}
fn equivalent(a: &[u8], b: &[u8], source: i64) -> Result<bool, Error> {
    let compare = |raw, source| {
        projection::comparison(raw, Kind::Pin, projection::Encoding { source, version: 1 })
            .map_err(|_| Error::UnsupportedState)
    };
    let source = match source {
        1 => projection::Source::Mac,
        2 => projection::Source::Windows,
        3 => projection::Source::Core,
        _ => return Err(Error::UnsupportedState),
    };
    Ok(compare(a, source)? == compare(b, projection::Source::Core)?)
}

pub(in crate::data) fn snapshot(
    db: &Connection,
    entity: &EntityKey,
) -> Result<Option<Snapshot>, Error> {
    let Some(context) = context(db)? else {
        return Ok(None);
    };
    let view = View::load(db)?;
    view.snapshot(db, context, entity)
}

struct View {
    rows: Vec<Row>,
    cursors: Vec<cursors::Cursor>,
    rows_by_id: BTreeMap<LocalTabId, usize>,
    cursors_by_key: BTreeMap<Key, usize>,
    claims: BTreeMap<LocalTabId, usize>,
    gates: super::super::repairs::Gates,
    initial: claims::Index,
}
impl View {
    fn load(db: &Connection) -> Result<Self, Error> {
        page::bounded(db)?;
        let rows = read(db)?;
        let cursors = cursors::read(db)?;
        Ok(Self {
            initial: claims::index(db, &rows, &cursors)?,
            rows_by_id: rows
                .iter()
                .enumerate()
                .map(|(i, r)| (r.id.clone(), i))
                .collect(),
            cursors_by_key: cursors
                .iter()
                .enumerate()
                .map(|(i, c)| (c.key.clone(), i))
                .collect(),
            claims: cursors
                .iter()
                .enumerate()
                .filter_map(|(i, c)| c.claim.clone().map(|id| (id, i)))
                .collect(),
            rows,
            cursors,
            gates: super::super::repairs::load(db, header(db)?.0)?,
        })
    }
    fn snapshot(
        &self,
        db: &Connection,
        context: ScopeContext,
        entity: &EntityKey,
    ) -> Result<Option<Snapshot>, Error> {
        let key = key(entity)?;
        if context.revival && !source_revivals(db, context.scope)?.contains(&key) {
            return Ok(None);
        }
        if db.query_row("SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=4 AND identity=? AND pending_delete=1)", [&entity.identity], |r|r.get::<_,bool>(0))? {
            return tombstones::snapshot(db, context, entity, &self.gates);
        }
        let yielded = page::deletions::yielded(db, &key)?;
        if super::super::sync::arrivals::held_for_key(db, entity)? {
            return Ok(None);
        }
        type History = (
            Option<String>,
            i64,
            Option<Vec<u8>>,
            Option<i64>,
            bool,
            bool,
        );
        let h: Option<History> = db.query_row("SELECT server_id,server_version,server_payload,server_provenance,pending_inbound IS NOT NULL OR pending_tombstone OR pending_delete OR hidden OR refused OR purged OR (deleted_at_ms IS NOT NULL AND NOT ?2) OR deleted_before_publish,server_payload IS NULL AND reconciled_payload IS NULL FROM entity_cursors WHERE kind=4 AND identity=?1", params![entity.identity,yielded], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?))).optional()?;
        let Some((server, version, baseline, source, blocked, initial)) = h else {
            return claims::snapshot(db, self, context, entity);
        };
        if blocked
            || (server.is_some() && baseline.is_none() && !yielded)
            || self.initial.collisions.contains(&key)
        {
            return Ok(None);
        }
        let Some(c) = self.cursors_by_key.get(&key).map(|i| &self.cursors[*i]) else {
            return Ok(None);
        };
        let Some(row) = c
            .claim
            .as_ref()
            .and_then(|id| self.rows_by_id.get(id).map(|i| &self.rows[*i]))
        else {
            return Ok(None);
        };
        if initial
            && !yielded
            && (!claims::bound(db, entity, &row.id)?
                || !claims::component(db, self, context, row, &key)?)
        {
            return Ok(None);
        }
        if row.dormant
            || row.owner.scope() != context.scope
            || !owner_available(db, &row.owner)?
            || cursors::owner(db, &row.owner)?.as_ref() != Some(key.owner())
        {
            return Ok(None);
        }
        if self
            .gates
            .footprint(std::slice::from_ref(&row.id), std::slice::from_ref(&key))
            .is_some()
        {
            return Ok(None);
        }
        let partner = row
            .partner
            .as_ref()
            .map(|id| {
                if let Some(i) = self.claims.get(id) {
                    return Ok(self.cursors[*i].key.clone());
                }
                let other = self
                    .rows_by_id
                    .get(id)
                    .map(|i| &self.rows[*i])
                    .ok_or(Error::InvalidData)?;
                let lineage = other
                    .seed
                    .as_ref()
                    .map(|s| s.key().lineage().to_owned())
                    .unwrap_or_else(|| {
                        phi_core::pin_identity::local_lineage_key(other.lineage.as_str())
                    });
                repair_key(db, &lineage, &other.owner)?.ok_or(Error::UnsupportedState)
            })
            .transpose();
        let partner = match partner {
            Ok(partner) => partner,
            Err(Error::UnsupportedState) => return Ok(None),
            Err(error) => return Err(error),
        };
        let projected = match arrivals::project_resolved(db, row, c, partner.as_ref()) {
            Ok(value) => value,
            Err(Error::UnsupportedState) => return Ok(None),
            Err(error) => return Err(error),
        };
        if let Some(baseline) = &baseline {
            let Some(source) = source else {
                return Ok(None);
            };
            match equivalent(baseline, projected.payload(), source) {
                Ok(true) | Err(Error::UnsupportedState) => return Ok(None),
                Ok(false) => (),
                Err(error) => return Err(error),
            }
        }
        let dependencies = match key.owner() {
            PinOwner::App => Vec::new(),
            PinOwner::Profile(id) => vec![EntityKey {
                kind: Kind::Profile,
                identity: id.as_bytes().to_vec(),
            }],
            PinOwner::Space(id) => vec![EntityKey {
                kind: Kind::Space,
                identity: id.as_bytes().to_vec(),
            }],
        };
        // The shared publication owner confirms every dependency again at proposal
        // and dispatch. This projection cannot grant transport authority by itself.
        Ok(Some(Snapshot {
            key: entity.clone(),
            local_claim: Some(row.id.as_str().into()),
            projection: Some(projected.payload().to_vec()),
            local_revision: row.revision,
            base_server_id: server,
            base_server_version: version,
            scope_generation: Some(context.generation.get()),
            deleted: false,
            dependencies,
        }))
    }
}

pub(in crate::data) struct Candidates {
    pub identities: Vec<Vec<u8>>,
    pub fresh: BTreeMap<Vec<u8>, Snapshot>,
}
pub(in crate::data) fn candidates(
    db: &Connection,
    after: Option<&[u8]>,
    retry: Option<&BTreeSet<Vec<u8>>>,
    live: bool,
) -> Result<Candidates, Error> {
    let mut out = Candidates {
        identities: Vec::new(),
        fresh: BTreeMap::new(),
    };
    let Some(context) = context(db)? else {
        return Ok(out);
    };
    // One bounded account image per selection, with indexed physical partners.
    // Never reload all rows/cursors once for every unchanged identity.
    let view = View::load(db)?;
    let wire = |key: &Key| format!("{}:{}", key.lineage(), key.owner_key());
    let after = after
        .map(Key::decode)
        .transpose()
        .map_err(|_| Error::InvalidData)?
        .as_ref()
        .map(wire);
    let mut keys: BTreeSet<_> = view.cursors.iter().map(|c| c.key.clone()).collect();
    keys.extend(view.initial.proposals.keys().cloned());
    let mut ordered: Vec<_> = keys.iter().map(|key| (wire(key), key.encode())).collect();
    ordered.sort_by(|a, b| phi_core::text::source_order(&a.0, &b.0));
    for (wire, identity) in ordered {
        if after
            .as_ref()
            .is_some_and(|a| phi_core::text::source_order(&wire, a).is_le())
            || retry.is_some_and(|keys| !keys.contains(&identity))
        {
            continue;
        }
        let key = EntityKey {
            kind: Kind::Pin,
            identity: identity.clone(),
        };
        if let Some(snapshot) = view.snapshot(db, context, &key)? {
            if snapshot.deleted == live {
                continue;
            }
            out.identities.push(identity.clone());
            out.fresh.insert(identity, snapshot);
            // The extra identity is only a continuation signal. The dispatcher
            // still owns the 25-request/250-round budgets and byte limits.
            if out.identities.len() == 26 {
                break;
            }
        }
    }
    Ok(out)
}

pub(in crate::data) fn accepted(
    db: &Connection,
    sent: &Snapshot,
    server: &commits::ServerIdentity,
) -> Result<(), Error> {
    let key = key(&sent.key)?;
    if sent.deleted || sent.scope_generation.is_none() {
        return Err(Error::UnsupportedState);
    }
    let bytes = sent.projection.as_deref().ok_or(Error::InvalidData)?;
    cursors::payload(bytes, &key)?;
    type History = (i64, Option<String>, Option<Vec<u8>>, bool);
    let h: History = db.query_row("SELECT server_version,server_id,server_payload,pending_delete OR deleted_before_publish FROM entity_cursors WHERE kind=4 AND identity=?", [&sent.key.identity], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?)))?;
    if h.0 > server.version {
        return Ok(());
    }
    if (h.0 == server.version && (h.1.as_ref().is_some_and(|id| id != &server.id) || h.2.as_deref().is_some_and(|old| old != bytes)))
        || db.query_row("SELECT EXISTS(SELECT 1 FROM unreadable_arrivals WHERE tag_hash=? AND server_version=? AND reason IN(4,5))", params![sent.key.tag().map_err(|_| Error::InvalidData)?,server.version], |r| r.get::<_, bool>(0))? {
        return Err(Error::RecoveryRequired);
    }
    // Capture current field intent against the old effective carrier. Replacing
    // it first would make an old acknowledgement erase later local changes.
    let rows = read(db)?;
    let cursors = cursors::read(db)?;
    let c = cursors
        .iter()
        .find(|c| c.key == key)
        .ok_or(Error::InvalidData)?;
    let current = if !h.3 {
        c.claim
            .as_ref()
            .and_then(|id| rows.iter().find(|r| &r.id == id))
            .map(|row| arrivals::project(db, &rows, &cursors, row, c))
            .transpose()?
    } else {
        None
    };
    let outbound = current
        .as_ref()
        .map(|s| s.payload())
        .filter(|raw| *raw != bytes);
    db.execute("UPDATE entity_cursors SET server_id=?,server_version=?,server_payload=?,server_provenance=3,reconciled_payload=?,reconciled_provenance=3,pending_outbound=?,pending_delete=CASE WHEN deleted_before_publish THEN 1 ELSE pending_delete END,deleted_at_ms=NULL,deleted_before_publish=0,delete_rejections=0 WHERE kind=4 AND identity=?",params![server.id,server.version,bytes,bytes,outbound,sent.key.identity])?;
    Ok(())
}

pub(in crate::data) fn validate_receipt(db: &Connection) -> Result<(), Error> {
    // Settlement changes cursor history only. It must validate exact claim,
    // carrier and field/wait coherence even while desired != actual or a scope
    // operation is pending. Requiring stable scope here would deadlock a request
    // that was dispatched before conversion. New work still uses context().
    cursors::validate(db, &read(db)?, &cursors::read(db)?)?;
    tombstones::validate(db)?;
    Ok(())
}
pub(in crate::data) fn invalid(db: &Connection, sent: &Snapshot) -> Result<(), Error> {
    key(&sent.key)?;
    if sent.deleted {
        return Err(Error::UnsupportedState);
    }
    db.execute("UPDATE entity_cursors SET reconciled_payload=coalesce(reconciled_payload,server_payload),reconciled_provenance=CASE WHEN reconciled_payload IS NULL THEN server_provenance ELSE reconciled_provenance END,server_id=NULL,server_version=0,server_payload=NULL,server_provenance=NULL WHERE kind=4 AND identity=? AND server_version<=? AND server_id IS ?",params![sent.key.identity,sent.base_server_version,sent.base_server_id])?;
    Ok(())
}
pub(in crate::data) fn harvest(
    db: &Connection,
    sent: &Snapshot,
    outcome: &commits::Outcome,
) -> Result<(), Error> {
    key(&sent.key)?;
    if sent.deleted {
        return Err(Error::UnsupportedState);
    }
    let Some((server, version)) = super::super::sync::journal::conflict_pair(sent, outcome) else {
        return Ok(());
    };
    // A create conflict is not ownership proof. Keep its processed response for
    // the full P4/component owner; do not lend the observed association to this
    // unacknowledged local variant.
    if db.query_row("SELECT server_payload IS NULL AND reconciled_payload IS NULL FROM entity_cursors WHERE kind=4 AND identity=?",[&sent.key.identity],|r|r.get::<_,bool>(0))?
        && page::deletions::origin(db, &key(&sent.key)?)?.is_none() {
        return Ok(());
    }
    db.execute("UPDATE entity_cursors SET reconciled_payload=coalesce(reconciled_payload,server_payload),reconciled_provenance=CASE WHEN reconciled_payload IS NULL THEN server_provenance ELSE reconciled_provenance END,server_id=?,server_version=?,server_payload=NULL,server_provenance=NULL WHERE kind=4 AND identity=? AND (server_version<? OR (server_version=? AND (server_id IS NULL OR (server_id=? AND server_payload IS NULL))))",params![server,version,sent.key.identity,version,version,server])?;
    Ok(())
}

/// Only a processed live rejection can explain an absent comparison baseline.
/// Retained row bytes or a plausible tuple alone cannot grant this transition.
pub(super) fn detached(
    db: &Connection,
    key: &EntityKey,
    id: Option<&str>,
    version: i64,
) -> Result<bool, Error> {
    if let Some(id) = id {
        return super::super::sync::journal::has_conflict_evidence(db, key, id, version);
    }
    if version != 0 {
        return Ok(false);
    }
    let mut q = db.prepare("SELECT DISTINCT b.batch_uuid FROM prepared_batches b JOIN prepared_commits c ON c.batch_uuid=b.batch_uuid WHERE b.status=2 AND c.kind=4 AND c.identity=?")?;
    for batch in q.query_map([&key.identity], |r| r.get::<_, Vec<u8>>(0))? {
        let batch =
            phi_core::ids::BatchId::from_bytes(batch?.try_into().map_err(|_| Error::InvalidData)?);
        let j = super::super::sync::journal::read(db, batch)?.ok_or(Error::InvalidData)?;
        let outcomes = j
            .artifact
            .request()
            .decode_response(j.response.as_deref().ok_or(Error::InvalidData)?)
            .map_err(|_| Error::InvalidData)?;
        if j.artifact
            .record()
            .entries
            .iter()
            .zip(outcomes)
            .any(|(entry, outcome)| {
                entry.snapshot.key == *key
                    && !entry.snapshot.deleted
                    && matches!(
                        outcome,
                        commits::Outcome::InvalidMessage | commits::Outcome::Conflict { .. }
                    )
            })
        {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(in crate::data) fn replay_drained(db: &Connection) -> Result<(), Error> {
    let mut q = db.prepare("SELECT identity,server_id,server_version FROM entity_cursors WHERE kind=4 AND server_payload IS NULL AND server_id IS NOT NULL AND pending_inbound IS NULL AND pending_tombstone=0 AND pending_delete=0 AND hidden=0 AND refused=0 AND purged=0 AND deleted_at_ms IS NULL AND deleted_before_publish=0")?;
    let keys = q
        .query_map([], |r| {
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    for (identity, id, version) in keys {
        let key = EntityKey {
            kind: Kind::Pin,
            identity,
        };
        if !super::super::sync::arrivals::held_for_key(db, &key)?
            && detached(db, &key, Some(&id), version)?
        {
            db.execute("UPDATE entity_cursors SET server_id=NULL,server_version=0 WHERE kind=4 AND identity=?", [&key.identity])?;
        }
    }
    Ok(())
}

/// The visible Pins that the first publication would skip for want of their
/// local state (M6-4a, the import's publishability gate): a Pin without a
/// proposed identity, or whose projection (`arrivals::project_local`, the
/// code the first publication uses) refuses. Mappings are the caller's.
pub(in crate::data) fn unpublishable(db: &Connection) -> Result<u64, Error> {
    let rows = read(db)?;
    let cursors = cursors::read(db)?;
    let index = claims::index(db, &rows, &cursors)?;
    // A Pin that a cursor with a baseline claims is published: it projects
    // over its baseline, not as a create (M6-4, an imported synced store).
    let published: std::collections::BTreeSet<String> = db
        .prepare("SELECT local_claim FROM entity_cursors WHERE kind=4 AND local_claim IS NOT NULL AND (reconciled_payload IS NOT NULL OR server_payload IS NOT NULL)")?
        .query_map([], |r| r.get(0))?
        .collect::<Result<_, _>>()?;
    let mut count = 0;
    for row in &rows {
        if published.contains(row.id.as_str()) {
            continue;
        }
        let Some(key) = index.keys.get(&row.id) else {
            count += 1;
            continue;
        };
        let partner = row.partner.as_ref().and_then(|id| index.keys.get(id));
        match arrivals::project_local(db, row, key, None, partner) {
            Ok(_) => {}
            Err(Error::UnsupportedState | Error::InvalidData) => count += 1,
            Err(error) => return Err(error),
        }
    }
    Ok(count)
}
