//! Stable-scope Pin pages and deaths. All writes belong to the account page.
//! Unproved identities or physical components remain in the durable raw ledger.
use super::*;
#[path = "data_pin_cancellation.rs"]
mod cancellation;
#[path = "data_pin_deletions.rs"]
pub(super) mod deletions;
#[path = "data_pin_expiry.rs"]
pub(in crate::data) mod expiry;
#[path = "data_pin_late_sources.rs"]
mod late;
#[path = "data_pin_matching.rs"]
mod matching;
#[path = "data_pin_orphans.rs"]
pub(super) mod orphans;
#[path = "data_pin_page_repairs.rs"]
mod repair;
#[path = "data_pin_revocation.rs"]
mod revocation;
pub(in crate::data) use matching::{
    finish as finish_matches, form_b_bindings, validate as validate_matches,
};
use phi_core::{
    pin_identity::{self, Key},
    pins::{landing, materialization},
    projection,
    sync::prepared::EntityKey,
    wire::{EntityKind, PinOwner, PinTabEntity, updates, value},
};
pub(in crate::data) use repair::plan as plan_repairs;

/// Dormant Pin copies parked for another pinned-tab scope (Mac `parkedForScope`,
/// 4d6a7bf2). Under a stable scope, a held live Pin whose owner resolves locally
/// but in a scope other than the actual one is a copy for that other scope. It
/// stays raw (reason 3, disposition 0) and is replanned on every page, but it is
/// not held work: status excludes it and it is never shown to the user. The
/// classification is per-connection and per page pass, never persisted; any
/// other parking reason, a pending scope choice or an early return leaves the
/// input held. See local-transactions.md "Dormant Pin copies for another scope".
pub(in crate::data) mod dormant {
    use super::*;
    fn table(db: &Connection) -> Result<(), Error> {
        db.execute(
            "CREATE TEMP TABLE IF NOT EXISTS pin_dormant_arrivals(tag_hash TEXT PRIMARY KEY NOT NULL)",
            [],
        )?;
        Ok(())
    }
    pub(super) fn reset(db: &Connection) -> Result<(), Error> {
        table(db)?;
        db.execute("DELETE FROM temp.pin_dormant_arrivals", [])?;
        // A page pass of this connection classified held Pin input (M5 O31).
        db.execute(
            "CREATE TEMP TABLE IF NOT EXISTS pin_dormant_classified(singleton INTEGER PRIMARY KEY NOT NULL)",
            [],
        )?;
        Ok(())
    }
    /// Whether a page pass of this mount classified held Pin input. Before
    /// one, a copy parked for another scope cannot be told from held input.
    pub(in crate::data) fn classified(db: &Connection) -> Result<bool, Error> {
        Ok(db.query_row(
            "SELECT EXISTS(SELECT 1 FROM temp.sqlite_master WHERE type='table' AND name='pin_dormant_classified')",
            [],
            |r| r.get(0),
        )?)
    }
    pub(super) fn mark(db: &Connection, tag: &str) -> Result<(), Error> {
        db.execute(
            "INSERT OR IGNORE INTO temp.pin_dormant_arrivals(tag_hash) VALUES(?)",
            [tag],
        )?;
        Ok(())
    }
    /// Held raw live Pin input classified dormant by the latest page pass.
    pub(in crate::data) fn count(db: &Connection) -> Result<i64, Error> {
        table(db)?;
        Ok(db.query_row(
            "SELECT count(*) FROM unreadable_arrivals WHERE reason=3 AND inferred_kind=4 AND disposition=0 AND tag_hash IN (SELECT tag_hash FROM temp.pin_dormant_arrivals)",
            [],
            |r| r.get(0),
        )?)
    }
}
pub(in crate::data) use revocation::{apply as revoke_yielded, plan as plan_revocations};

pub(in crate::data) struct Incoming {
    pub transport: updates::Entity,
    pub plaintext: Vec<u8>,
}
#[derive(Clone, Default)]
struct History {
    id: Option<String>,
    version: i64,
    server: Option<Vec<u8>>,
    baseline: Option<Vec<u8>>,
    blocked: bool,
    pending_delete: bool,
    delete_stamp: i64,
    /// An imported legacy baseline without its server bytes: a server
    /// association, a reconciled payload of Mac provenance and no server
    /// payload, as Mac builds before `pendingServer` left a parked Pin that
    /// landed (review of Mac 3d5863f2).
    imported_without_server: bool,
}
fn pin(raw: &[u8], key: &Key) -> Result<PinTabEntity, Error> {
    let Some(EntityKind::PinTab(pin)) = cursors::payload(raw, key)?.kind else {
        return Err(Error::InvalidData);
    };
    Ok(pin)
}
fn entity_key(key: &Key) -> EntityKey {
    EntityKey {
        kind: projection::Kind::Pin,
        identity: key.encode(),
    }
}
pub(super) fn equivalent(a: &[u8], b: &[u8]) -> Result<bool, Error> {
    let compare = |raw: &[u8]| {
        projection::comparison(
            raw,
            projection::Kind::Pin,
            projection::Encoding {
                source: projection::Source::Core,
                version: 1,
            },
        )
        .map_err(|_| Error::InvalidData)
    };
    Ok(compare(a)? == compare(b)?)
}
fn owner(db: &Connection, key: &Key) -> Result<Option<Owner>, Error> {
    let candidate = match key.owner() {
        PinOwner::App => Some(Owner::App),
        PinOwner::Profile(global) => db
            .query_row(
                "SELECT local_id FROM profile_mappings WHERE global_uuid=?",
                [global.as_bytes()],
                |r| r.get::<_, String>(0),
            )
            .optional()?
            .map(|id| LocalProfileId::new(id).map(Owner::Profile))
            .transpose()
            .map_err(|_| Error::InvalidData)?,
        PinOwner::Space(global) => {
            let binding: Option<(i64, String)> = db
                .query_row(
                    "SELECT local_ref_kind,local_ref_id FROM space_mappings WHERE global_uuid=?",
                    [global.as_bytes()],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let Some((kind, id)) =
                binding.or_else(|| (global == "default-space").then(|| (0, String::new())))
            else {
                return Ok(None);
            };
            let local = if kind == 0 { "default-space" } else { &id };
            let profile: Option<String> = db
                .query_row(
                    "SELECT profile_id FROM spaces WHERE local_id=?",
                    [local],
                    |r| r.get(0),
                )
                .optional()?;
            profile
                .map(|profile| -> Result<Owner, Error> {
                    Ok(Owner::Space {
                        profile: LocalProfileId::new(profile).map_err(|_| Error::InvalidData)?,
                        space: if kind == 0 {
                            SpaceRef::Default
                        } else {
                            SpaceRef::Space(LocalSpaceId::new(id).map_err(|_| Error::InvalidData)?)
                        },
                    })
                })
                .transpose()?
        }
    };
    // Forward confirmation prevents an inverse-map coincidence from changing
    // owner kind or claiming a different local incarnation.
    if let Some(local) = candidate
        && cursors::owner(db, &local)?.as_ref() == Some(key.owner())
    {
        return Ok(Some(local));
    }
    Ok(None)
}
fn histories(db: &Connection) -> Result<BTreeMap<Key, History>, Error> {
    let mut q = db.prepare("SELECT identity,server_id,server_version,server_payload,reconciled_payload,pending_inbound IS NOT NULL OR pending_tombstone OR hidden OR refused OR purged OR deleted_before_publish OR deleted_at_ms IS NOT NULL,pending_delete,coalesce(delete_decided_at,0),server_id IS NOT NULL AND server_version>0 AND server_payload IS NULL AND reconciled_payload IS NOT NULL AND reconciled_provenance=?1 FROM entity_cursors WHERE kind=4")?;
    let mut rows = q.query([phi_core::legacy_import::sync::PROVENANCE_MAC])?;
    let mut out = BTreeMap::new();
    while let Some(r) = rows.next()? {
        let key = Key::decode(&r.get::<_, Vec<u8>>(0)?).map_err(|_| Error::InvalidData)?;
        out.insert(
            key,
            History {
                id: r.get(1)?,
                version: r.get(2)?,
                server: r.get(3)?,
                baseline: r.get(4)?,
                blocked: r.get(5)?,
                pending_delete: r.get(6)?,
                delete_stamp: r.get(7)?,
                imported_without_server: r.get(8)?,
            },
        );
    }
    Ok(out)
}
fn blocked(db: &Connection, key: &Key, version: i64, allow_unsent: bool) -> Result<bool, Error> {
    let entity = entity_key(key);
    let tag = entity.tag().map_err(|_| Error::InvalidData)?;
    let held: bool = db.query_row("SELECT EXISTS(SELECT 1 FROM unmatched_tombstones WHERE tag_hash=?1 AND server_version>=?2) OR EXISTS(SELECT 1 FROM unreadable_arrivals WHERE tag_hash=?1 AND disposition IN(0,8) AND server_version>=?2 AND (reason<>3 OR server_version>?2))",params![tag,version],|r|r.get(0))?;
    let request: bool = db.query_row("SELECT EXISTS(SELECT 1 FROM prepared_batches b JOIN prepared_commits c ON b.batch_uuid=c.batch_uuid WHERE (b.status=1 OR (b.status=0 AND NOT ?2)) AND c.kind=4 AND c.identity=?1)",params![key.encode(),allow_unsent],|r|r.get(0))?;
    Ok(held || request)
}
pub(super) fn bounded(db: &Connection) -> Result<(), Error> {
    for sql in [
        "SELECT count(*),coalesce(sum(length(identity)+coalesce(length(server_payload),0)+coalesce(length(reconciled_payload),0)+coalesce(length(pending_outbound),0)),0) FROM entity_cursors WHERE kind=4",
        "SELECT count(*),coalesce(sum(length(CAST(local_id AS BLOB))+length(pin_lineage)+length(CAST(title AS BLOB))+length(CAST(url AS BLOB))+coalesce(length(pin_projection_seed),0)+coalesce(length(content_intent),0)+coalesce(length(rank),0)),0) FROM tab_rows WHERE row_kind=3",
    ] {
        let (rows, bytes): (i64, i64) = db.query_row(sql, [], |r| Ok((r.get(0)?, r.get(1)?)))?;
        if rows > landing::MAX_ROWS as i64 || bytes > landing::MAX_INPUT_BYTES as i64 {
            return Err(Error::RecoveryRequired);
        }
    }
    Ok(())
}

/// Pin page admission. Only a stable scope (desired equals actual, no pending
/// conversion, no held settings register) admits Pin input. While a local scope
/// choice is pending, all Pin input is held raw until Apply or Cancel (owner
/// decision 2026-10-30; sync-design.md "Stable-scope Pin landing policy").
/// Repair-authority classification uses the same predicate.
pub(super) fn page_scope(db: &Connection, view: i64) -> Result<Option<(Scope, Generation)>, Error> {
    if crate::data::pin_scope::remote::pending_page(db, view)? {
        return Ok(None);
    }
    let stable = match scope(db, view) {
        Ok(Some(stable)) => stable,
        Ok(None) | Err(Error::UnsupportedState) => return Ok(None),
        Err(error) => return Err(error),
    };
    // A held account-settings envelope may contain a newer PinScope register.
    // Until the coupled scope owner consumes it, local actual scope is not an
    // account-scope decision. Preserve Pin evidence without applying old scope.
    let settings_tag = phi_core::merge::client_tag_hash("phi-settings");
    if db.query_row("SELECT EXISTS(SELECT 1 FROM unreadable_arrivals WHERE tag_hash=?1 AND disposition IN(0,8)) OR EXISTS(SELECT 1 FROM unmatched_tombstones WHERE tag_hash=?1)",[settings_tag],|r|r.get::<_,bool>(0))? {
        return Ok(None);
    }
    Ok(Some(stable))
}

pub(in crate::data) fn apply(
    db: &Connection,
    incoming: &[Incoming],
    staged_repairs: &[crate::pin_repairs::Record],
    staged_matches: &[crate::pin_matches::Record],
    wall: i64,
    after_row: impl FnMut(usize) -> Result<(), Error>,
) -> Result<Vec<crate::pin_matches::Record>, Error> {
    let (view, _) = header(db)?;
    // Every page pass reclassifies held Pin input from scratch; an early return
    // leaves no dormant copy, so its input counts as held.
    dormant::reset(db)?;
    let Some((active_scope, _generation)) = page_scope(db, view)? else {
        return Ok(vec![]);
    };
    let mut after_row = after_row;
    let matches = land(
        db,
        incoming,
        staged_repairs,
        staged_matches,
        wall,
        &mut after_row,
        active_scope,
        Mode::Page,
    )?;
    // A late update of a converted source identity merges into its converted
    // target through the recorded kind-31 provenance (M4 review fix,
    // 2026-11-04; sync-design.md "Late updates of converted Pins").
    late::merge(db, incoming, active_scope, wall, &mut after_row)?;
    // A late death of a converted source identity lands on its backup (review
    // R-g2-8); the propagation to the converted target follows the page.
    late::deaths(db, active_scope, wall, &mut after_row)?;
    Ok(matches)
}

/// The client tags a split partner of lineage `lineage` has under `owner`
/// (the waiting Pin's owner; split partners share it): the recorded spelling
/// and its native local-lineage form, when they differ.
pub(in crate::data) fn partner_tags(lineage: &str, owner: &PinOwner) -> Vec<String> {
    let mut tags = Vec::new();
    for spelling in [lineage.to_owned(), pin_identity::local_lineage_key(lineage)] {
        if let Ok(key) = Key::new(spelling, owner.clone())
            && let Ok(tag) = entity_key(&key).tag()
            && !tags.contains(&tag)
        {
            tags.push(tag);
        }
    }
    tags
}
/// An LJ-1 tag-only death record (R-g3-1) of tag `tag`: its
/// `unmatched_tombstones` row plus its reason-5, disposition-3 arrival.
/// Returns the record's server ID and version.
pub(in crate::data) fn tag_record(
    db: &Connection,
    tag: &str,
) -> Result<Option<(String, i64)>, Error> {
    Ok(db
        .query_row(
            "SELECT u.server_id,u.server_version FROM unmatched_tombstones u WHERE u.tag_hash=?1 AND u.server_id IS NOT NULL AND u.server_version>0 AND EXISTS(SELECT 1 FROM unreadable_arrivals a WHERE a.tag_hash=?1 AND a.reason=5 AND a.disposition=3 AND a.server_version=u.server_version)",
            [tag],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?)
}
/// Lineage `L`'s remote death is matched and nothing live carries `L` for a
/// Pin waiting under owner kind `waiter` (P4 dead-partner equality, review
/// R-g2-1b). The death is matched in one of two forms: (a) some Pin cursor of
/// lineage `L` (any owner) keeps a tombstone's server association and version
/// with no local claim and no live payload, or (b) an LJ-1 tag-only record
/// (R-g3-1) exists for `L`'s client tag under the waiter's owner (review
/// R-g3-5: a late joiner never held the partner).
/// No live carrier exists: no non-dormant Pin row of the waiter's scope has
/// lineage `L` (nor, therefore, its claim), no unclaimed cursor of lineage `L`
/// keeps a live payload, and no proven held Pin input has lineage `L`. Rows and
/// claims of another scope cannot satisfy the wait. The scope conversion
/// applies the same test to its captured snapshot (`Snapshot::dead_lineage`).
pub(in crate::data) fn dead_lineage(
    db: &Connection,
    lineage: &str,
    waiter: &PinOwner,
) -> Result<bool, Error> {
    if lineage.is_empty() {
        return Ok(false);
    }
    let equal = |other: &str| phi_core::pin_identity::local_lineages_equal(other, lineage);
    // Pin owner kinds number the scopes: App 0, Profile 1, Space 2.
    let actual: i64 = match waiter {
        PinOwner::App => 0,
        PinOwner::Profile(_) => 1,
        PinOwner::Space(_) => 2,
    };
    let mut dead = false;
    let mut q = db.prepare(
        "SELECT c.identity,c.server_id IS NOT NULL AND c.server_version>0 AND c.local_claim IS NULL AND (c.server_payload IS NULL OR length(c.server_payload)=0),(c.local_claim IS NULL AND coalesce(length(c.server_payload),0)>0) OR (t.local_id IS NOT NULL AND t.pin_dormant=0 AND t.pin_owner_kind=?1) OR (c.local_claim IS NOT NULL AND t.local_id IS NULL) FROM entity_cursors c LEFT JOIN tab_rows t ON t.local_id=c.local_claim AND t.row_kind=3 WHERE c.kind=4",
    )?;
    let mut rows = q.query([actual])?;
    while let Some(row) = rows.next()? {
        let key = phi_core::pin_identity::Key::decode(&row.get::<_, Vec<u8>>(0)?)
            .map_err(|_| Error::InvalidData)?;
        if !equal(key.lineage()) {
            continue;
        }
        if row.get::<_, bool>(2)? {
            return Ok(false);
        }
        dead |= row.get::<_, bool>(1)?;
    }
    // Form (b), R-g3-5 (2026-11-04): a late joiner holds the partner's death
    // as an LJ-1 tag-only record of the partner's tag under the waiter's owner.
    if !dead {
        for tag in partner_tags(lineage, waiter) {
            dead |= tag_record(db, &tag)?.is_some();
        }
    }
    if !dead {
        return Ok(false);
    }
    let mut q = db.prepare(
        "SELECT pin_lineage FROM tab_rows WHERE row_kind=3 AND pin_dormant=0 AND pin_owner_kind=?",
    )?;
    let mut rows = q.query([actual])?;
    while let Some(row) = rows.next()? {
        if equal(&String::from_utf8(row.get(0)?).map_err(|_| Error::InvalidData)?) {
            return Ok(false);
        }
    }
    let held = match crate::data::pin_scope::input::complete(db) {
        Ok(snapshot) => snapshot.held_pins()?,
        Err(Error::UnsupportedState) => vec![],
        Err(error) => return Err(error),
    };
    Ok(!held.iter().any(|pin| equal(&pin.pin_uuid)))
}

/// The one bounded exception to the pending-choice hold (owner decision
/// 2026-10-31). Called only by the scope follower immediately before it issues
/// `ApplyPinScope`: land held remote deaths whose target is a claimed source
/// Pin of the still-actual scope, through this same death transaction with its
/// survivor rules, evidence and dispositions. No update, other death, discard
/// or revocation runs. The caller owns the lifecycle commit and revision.
/// Returns whether any death landed.
pub(in crate::data) fn land_source_deaths(
    db: &Connection,
    scope: Scope,
    wall: i64,
    after_row: impl FnMut(usize) -> Result<(), Error>,
) -> Result<bool, Error> {
    let held = || -> Result<i64, Error> {
        Ok(db.query_row(
            "SELECT count(*) FROM unreadable_arrivals WHERE reason=5 AND disposition=3",
            [],
            |r| r.get(0),
        )?)
    };
    let before = held()?;
    if before == 0 {
        return Ok(false);
    }
    land(
        db,
        &[],
        &[],
        &[],
        wall,
        after_row,
        scope,
        Mode::SourceDeaths,
    )?;
    Ok(held()? != before)
}

/// Held partner input of a claimed source Pin waiting on its split partner
/// (owner decision 2026-10-31): it completes a conversion source, so it lands
/// through the ordinary stable-scope page landing in the still-actual scope
/// immediately before Apply, instead of holding the conversion until Cancel.
/// The waiting source's own held updates land with it (review R-g2-2,
/// 2026-11-04). Only exact authenticated kind-34 sources of the complete held
/// set qualify.
pub(in crate::data) fn land_source_partners(
    db: &Connection,
    scope: Scope,
    wall: i64,
    after_row: impl FnMut(usize) -> Result<(), Error>,
) -> Result<bool, Error> {
    let mut wanted = BTreeSet::new();
    let mut q = db.prepare(
        "SELECT identity,pending_partner_lineage FROM entity_cursors WHERE kind=4 AND local_claim IS NOT NULL AND pending_partner_lineage IS NOT NULL",
    )?;
    let mut rows = q.query([])?;
    while let Some(row) = rows.next()? {
        let key = Key::decode(&row.get::<_, Vec<u8>>(0)?).map_err(|_| Error::InvalidData)?;
        let lineage =
            String::from_utf8(row.get::<_, Vec<u8>>(1)?).map_err(|_| Error::InvalidData)?;
        let in_scope = match key.owner() {
            wire::PinOwner::App => scope == Scope::App,
            wire::PinOwner::Profile(_) => scope == Scope::Profile,
            wire::PinOwner::Space(_) => scope == Scope::Space,
        };
        if in_scope && let Ok(partner) = Key::new(lineage, key.owner().clone()) {
            wanted.insert(partner);
            // Review R-g2-2: the waiting source's own held update lands the
            // same way, so a survivor that still names its dead partner keeps
            // the wait exactly as the stable-scope page writes it.
            wanted.insert(key);
        }
    }
    drop(rows);
    drop(q);
    land_held_sources(db, scope, wall, after_row, wanted)
}

/// Source revival before Apply, receiving side (review R-g2-1c, E2,
/// 2026-11-04). Held input that revives a Pin of the still-actual scope whose
/// death this device matched or applied (an unclaimed cursor with a death)
/// lands through the ordinary stable-scope page landing immediately before
/// Apply, exactly as if it had arrived before the choice. The revived row is
/// then an ordinary conversion source. Only revivals the page owner admits
/// (`deletions::can_revive`) land; any other held input for those tuples
/// stays held. Only exact authenticated kind-34 sources of the complete held
/// set qualify.
pub(in crate::data) fn land_source_revivals(
    db: &Connection,
    scope: Scope,
    wall: i64,
    after_row: impl FnMut(usize) -> Result<(), Error>,
) -> Result<bool, Error> {
    let mut wanted = BTreeSet::new();
    let mut q = db.prepare(
        "SELECT identity FROM entity_cursors WHERE kind=4 AND local_claim IS NULL AND deleted_at_ms IS NOT NULL",
    )?;
    let mut rows = q.query([])?;
    while let Some(row) = rows.next()? {
        let key = Key::decode(&row.get::<_, Vec<u8>>(0)?).map_err(|_| Error::InvalidData)?;
        let in_scope = match key.owner() {
            wire::PinOwner::App => scope == Scope::App,
            wire::PinOwner::Profile(_) => scope == Scope::Profile,
            wire::PinOwner::Space(_) => scope == Scope::Space,
        };
        if in_scope {
            wanted.insert(key);
        }
    }
    drop(rows);
    drop(q);
    land_held_sources(db, scope, wall, after_row, wanted)
}

/// Held newer versions of a claimed source Pin whose local edit the service
/// rejected (review R-g2-3, acceptor's derived ruling 2026-11-04 under the
/// 2026-10-30 auto-merge decision). The rejected claim is a retained live
/// obligation, not an exact live cursor, so the in-conversion merge cannot
/// consume it. The stable-scope reference lands the newer version
/// automatically: the cursor takes it as its next CAS base, the rejected edit
/// stays owed with its gate. The same ordinary page landing runs here, in the
/// still-actual scope, immediately before Apply.
pub(in crate::data) fn land_source_rejections(
    db: &Connection,
    scope: Scope,
    wall: i64,
    after_row: impl FnMut(usize) -> Result<(), Error>,
) -> Result<bool, Error> {
    let mut wanted = BTreeSet::new();
    let mut q = db.prepare(
        "SELECT c.identity FROM entity_cursors c JOIN live_rejections r ON r.kind=4 AND r.identity=c.identity WHERE c.kind=4 AND c.local_claim IS NOT NULL",
    )?;
    let mut rows = q.query([])?;
    while let Some(row) = rows.next()? {
        let key = Key::decode(&row.get::<_, Vec<u8>>(0)?).map_err(|_| Error::InvalidData)?;
        let in_scope = match key.owner() {
            wire::PinOwner::App => scope == Scope::App,
            wire::PinOwner::Profile(_) => scope == Scope::Profile,
            wire::PinOwner::Space(_) => scope == Scope::Space,
        };
        if in_scope {
            wanted.insert(key);
        }
    }
    drop(rows);
    drop(q);
    land_held_sources(db, scope, wall, after_row, wanted)
}

/// Lands the held, authenticated kind-34 input of exactly `wanted` through the
/// ordinary stable-scope page landing. Returns whether any held row changed.
/// Review R-g3-7 (acceptor's ruling 2026-11-11: page size never changes the
/// landed outcome). A page that adopts a peer's scope decision would hold every
/// Pin entry it carries. With single-entry pages, the entries that precede the
/// decision in the account's server order (server version below the adopted
/// Settings envelope's version) land under the stable scope before the
/// decision page and convert at Apply. So, before the page captures held
/// input, those entries of this page land through the ordinary page landing in
/// the still-actual scope. Entries at or after the decision version, and every
/// entry of a later page, stay held as before. A local choice has no decision
/// version. The scope is read in this page's landing view, because the page
/// itself may have registered the choice.
pub(in crate::data) fn land_preceding(
    db: &Connection,
    incoming: &[Incoming],
    wall: i64,
    after_row: impl FnMut(usize) -> Result<(), Error>,
) -> Result<(), Error> {
    if incoming.is_empty() {
        return Ok(());
    }
    let revision = header(db)?.0.checked_add(1).ok_or(Error::Exhausted)?;
    let view = crate::data::pin_scope::View::landing(db, revision)?;
    let Some(state) = crate::data::pin_scope::state_in_view(db, view)? else {
        return Ok(());
    };
    let Some(pending) = state.pending else {
        return Ok(());
    };
    let Some(decision) = crate::data::pin_scope::remote::decision_version(db, pending.operation)?
    else {
        return Ok(());
    };
    let preceding: Vec<Incoming> = incoming
        .iter()
        .filter(|i| !i.transport.deleted && i.transport.version < decision)
        .map(|i| Incoming {
            transport: updates::Entity {
                raw: i.transport.raw.clone(),
                id: i.transport.id.clone(),
                tag: i.transport.tag.clone(),
                version: i.transport.version,
                ciphertext: i.transport.ciphertext.clone(),
                deleted: i.transport.deleted,
            },
            plaintext: i.plaintext.clone(),
        })
        .collect();
    if preceding.is_empty() {
        return Ok(());
    }
    dormant::reset(db)?;
    land(
        db,
        &preceding,
        &[],
        &[],
        wall,
        after_row,
        state.actual,
        Mode::Page,
    )?;
    Ok(())
}

fn land_held_sources(
    db: &Connection,
    scope: Scope,
    wall: i64,
    after_row: impl FnMut(usize) -> Result<(), Error>,
    wanted: BTreeSet<Key>,
) -> Result<bool, Error> {
    if wanted.is_empty() {
        return Ok(false);
    }
    let snapshot = match crate::data::pin_scope::input::complete(db) {
        Ok(snapshot) => snapshot,
        Err(Error::UnsupportedState) => return Ok(false),
        Err(error) => return Err(error),
    };
    let store: Vec<u8> = db.query_row(
        "SELECT store_uuid FROM store_meta WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    let store = StoreId::from_bytes(store.try_into().map_err(|_| Error::InvalidData)?);
    let (view, sequence) = header(db)?;
    let view = StoreRevision::new(view).map_err(|_| Error::InvalidData)?;
    let mut incoming = Vec::new();
    for (transport, plaintext) in snapshot.sources(store, view, sequence + 1)? {
        let Ok(entity) = wire::PhiEntity::decode(&plaintext) else {
            continue;
        };
        let Some(EntityKind::PinTab(pin)) = &entity.kind else {
            continue;
        };
        if Key::from_entity(pin).is_ok_and(|key| wanted.contains(&key)) {
            incoming.push(Incoming {
                transport,
                plaintext,
            });
        }
    }
    if incoming.is_empty() {
        return Ok(false);
    }
    let held = || -> Result<i64, Error> {
        Ok(db.query_row(
            "SELECT count(*) FROM unreadable_arrivals WHERE inferred_kind=4 AND reason=3 AND disposition=0",
            [],
            |r| r.get(0),
        )?)
    };
    let before = held()?;
    land(db, &incoming, &[], &[], wall, after_row, scope, Mode::Page)?;
    Ok(held()? != before)
}

/// Rule 2 of the late-update fix (M4 review fix, 2026-11-04): a held update
/// of a claimed source Pin at exactly the claim's current server association
/// (same server ID and version, and an equivalent payload when the claim
/// already holds one) is an echo; typically it is this device's own accepted
/// write after a lost response, whose stale-CAS retry harvested the version
/// without its payload. Immediately before Apply the follower
/// lands it through the ordinary stable-scope landing in the still-actual
/// scope, like held partner input, so a harvested-conflict claim closes and
/// the echo never becomes unassociated conversion input or a repair case.
/// Only exact authenticated kind-34 sources qualify, one key at a time, and
/// only when the result equals the arrival (nothing is owed for publication).
pub(in crate::data) fn land_source_echoes(
    db: &Connection,
    scope: Scope,
    wall: i64,
    mut after_row: impl FnMut(usize) -> Result<(), Error>,
) -> Result<bool, Error> {
    if !db.query_row(
        "SELECT EXISTS(SELECT 1 FROM unreadable_arrivals WHERE inferred_kind=4 AND reason=3 AND disposition=0)",
        [],
        |r| r.get::<_, bool>(0),
    )? {
        return Ok(false);
    }
    let snapshot = match crate::data::pin_scope::input::complete(db) {
        Ok(snapshot) => snapshot,
        Err(Error::UnsupportedState) => return Ok(false),
        Err(error) => return Err(error),
    };
    let store: Vec<u8> = db.query_row(
        "SELECT store_uuid FROM store_meta WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    let store = StoreId::from_bytes(store.try_into().map_err(|_| Error::InvalidData)?);
    let (view, sequence) = header(db)?;
    let view = StoreRevision::new(view).map_err(|_| Error::InvalidData)?;
    let rows = read(db)?;
    let cursors = cursors::read(db)?;
    let mut echoes = Vec::new();
    for (transport, plaintext) in snapshot.sources(store, view, sequence + 1)? {
        let Ok(entity) = wire::PhiEntity::decode(&plaintext) else {
            continue;
        };
        let Some(EntityKind::PinTab(pin)) = &entity.kind else {
            continue;
        };
        let Ok(key) = Key::from_entity(pin) else {
            continue;
        };
        let Some(row) = cursors
            .iter()
            .find(|c| c.key == key)
            .and_then(|c| c.claim.as_ref())
            .and_then(|claim| rows.iter().find(|r| &r.id == claim))
        else {
            continue;
        };
        if row.dormant || row.owner.scope() != scope {
            continue;
        }
        let current: (Option<String>, i64, Option<Vec<u8>>) = db.query_row(
            "SELECT server_id,server_version,server_payload FROM entity_cursors WHERE kind=4 AND identity=?",
            [key.encode()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )?;
        // The claim's current association. A harvested conflict knows the
        // service's version but not yet its payload; the held arrival at
        // exactly that version supplies it (the ordinary landing checks the
        // processed-rejection proof).
        let (Some(id), version, server) = current else {
            continue;
        };
        if id != transport.id
            || version != transport.version
            || server
                .map(|server| equivalent(&server, &plaintext))
                .transpose()?
                == Some(false)
        {
            continue;
        }
        echoes.push(Incoming {
            transport,
            plaintext,
        });
    }
    let held = || -> Result<i64, Error> {
        Ok(db.query_row(
            "SELECT count(*) FROM unreadable_arrivals WHERE inferred_kind=4 AND reason=3 AND disposition=0",
            [],
            |r| r.get(0),
        )?)
    };
    let before = held()?;
    for echo in &echoes {
        land(
            db,
            std::slice::from_ref(echo),
            &[],
            &[],
            wall,
            &mut after_row,
            scope,
            Mode::Exact,
        )?;
    }
    Ok(held()? != before)
}

/// What one landing pass may interpret.
#[derive(Clone, Copy)]
enum Mode {
    /// An ordinary page pass.
    Page,
    /// The follower's held source deaths only (owner decision 2026-10-31).
    SourceDeaths,
    /// Exactly the given arrivals, with no death, expiry or dormant work, and
    /// only when every admitted result equals its arrival: nothing is owed for
    /// publication. The pre-Apply echo of a source claim lands this way in the
    /// still-actual scope, and a late update lands this way on its converted
    /// source backup in that backup's own scope (M4 review fix, 2026-11-04).
    Exact,
    /// Late updates merged into converted targets. Each arrival is a late
    /// payload rewritten to a live target identity of the active scope, at that
    /// target's own accepted association. The target keeps its association
    /// and baseline history and owes the merged result as an ordinary edit.
    Targets,
}

/// LJ-1 identification by a local split reference (review R-g3-5 follow-up,
/// acceptor's ruling 2026-11-04). A claimed survivor waiting for, or a held
/// Pin naming, split partner lineage `L` under owner `O` identifies the
/// partner's identity exactly: the client tag hashes the full `Key(L, O)`. When
/// an LJ-1 tag-only record of that tag exists and nothing local holds the key,
/// the death becomes the ordinary deleted, unclaimed cursor for `Key(L, O)`
/// (the record's server ID and version, owner `O`), its reason-5 arrival is
/// consumed (disposition 7), older versions of the tag resolve (disposition 2)
/// and the `unmatched_tombstones` row goes, in this page transaction. The
/// cursor then follows wall-clock retention like the deleted cursor of every
/// replica that held the Pin. Idempotent: an identified key has a cursor.
fn identify_partner_deaths(
    db: &Connection,
    incoming: &[Incoming],
    active: Scope,
    wall: i64,
    gates: &super::super::repairs::Gates,
    after: &mut dyn FnMut() -> Result<(), Error>,
) -> Result<(), Error> {
    if !db.query_row(
        "SELECT EXISTS(SELECT 1 FROM unmatched_tombstones)",
        [],
        |r| r.get::<_, bool>(0),
    )? {
        return Ok(());
    }
    // (partner lineage spelling, owner) named by local survivors.
    let mut named: Vec<(String, PinOwner)> = Vec::new();
    let mut q = db.prepare(
        "SELECT identity,pending_partner_lineage FROM entity_cursors WHERE kind=4 AND local_claim IS NOT NULL AND pending_partner_lineage IS NOT NULL",
    )?;
    let mut rows = q.query([])?;
    while let Some(row) = rows.next()? {
        let key = Key::decode(&row.get::<_, Vec<u8>>(0)?).map_err(|_| Error::InvalidData)?;
        let lineage =
            String::from_utf8(row.get::<_, Vec<u8>>(1)?).map_err(|_| Error::InvalidData)?;
        let entry = (lineage, key.owner().clone());
        if !named.contains(&entry) {
            named.push(entry);
        }
    }
    drop(rows);
    drop(q);
    // Review R-g2-9 (2026-11-10): the split reference of a dormant copy
    // parked for another scope (a decrypted Pin of this pass whose owner
    // resolves locally outside the active scope, such as a late joiner's App
    // survivor under Profile scope) names the partner too.
    for item in incoming {
        let Ok(entity) = wire::PhiEntity::decode(&item.plaintext) else {
            continue;
        };
        let Some(EntityKind::PinTab(pin)) = entity.kind else {
            continue;
        };
        let Ok(key) = Key::from_entity(&pin) else {
            continue;
        };
        if !owner(db, &key)?.is_some_and(|local| local.scope() != active) {
            continue;
        }
        let partner = value(&pin.split_partner_uuid).str();
        let entry = (partner.to_owned(), pin.owner.clone());
        if !partner.is_empty() && !named.contains(&entry) {
            named.push(entry);
        }
    }
    match crate::data::pin_scope::input::complete(db) {
        Ok(snapshot) => {
            for pin in snapshot.held_pins()? {
                let partner = value(&pin.split_partner_uuid).str();
                let entry = (partner.to_owned(), pin.owner.clone());
                if !partner.is_empty() && !named.contains(&entry) {
                    named.push(entry);
                }
            }
        }
        Err(Error::UnsupportedState) => {}
        Err(error) => return Err(error),
    }
    for (lineage, owner) in named {
        for spelling in [lineage.clone(), pin_identity::local_lineage_key(&lineage)] {
            let Ok(key) = Key::new(spelling, owner.clone()) else {
                continue;
            };
            let tag = entity_key(&key).tag().map_err(|_| Error::InvalidData)?;
            let record: Option<(String, String, i64)> = db.query_row(
                "SELECT u.birthday,u.server_id,u.server_version FROM unmatched_tombstones u JOIN sync_state s ON s.singleton=1 AND s.birthday=u.birthday WHERE u.tag_hash=?1 AND u.server_version>0 AND EXISTS(SELECT 1 FROM unreadable_arrivals a WHERE a.birthday=u.birthday AND a.tag_hash=?1 AND a.server_version=u.server_version AND a.reason=5 AND a.disposition=3)",
                [&tag],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            ).optional()?;
            let Some((birthday, server, version)) = record else {
                continue;
            };
            if db.query_row(
                "SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=4 AND identity=?1) OR EXISTS(SELECT 1 FROM prepared_commits WHERE kind=4 AND identity=?1) OR EXISTS(SELECT 1 FROM live_rejections WHERE kind=4 AND identity=?1)",
                [key.encode()],
                |r| r.get::<_, bool>(0),
            )? || gates.footprint(&[], std::slice::from_ref(&key)).is_some()
                // A local row without a cursor that would take this identity
                // holds it too, such as a backup of another scope that a
                // change of the Pin scope left (2026-11-30): a deleted cursor
                // here would break the rule that no cursor stands at such a
                // row's identity and fail the whole page, on every round. The
                // death stays held unmatched, where the scope's application
                // can end the backup with it (slice 4c).
                || cursors::occupied_by_rows(db, &key)?
            {
                continue;
            }
            db.execute("INSERT INTO entity_cursors(kind,identity,server_id,server_version,comparison_version,owner_uuid,pending_tombstone,pending_delete,delete_rejections,rekey_rejections,deleted_at_ms,hidden,refused,purged,defer_count,deleted_before_publish) VALUES(4,?,?,?,1,?,0,0,0,0,?,0,0,0,0,0)",params![key.encode(),server,version,key.owner_key().as_bytes(),wall.max(0)])?;
            after()?;
            db.execute("UPDATE unreadable_arrivals SET disposition=7 WHERE birthday=? AND tag_hash=? AND server_version=? AND reason=5 AND disposition=3",params![birthday,tag,version])?;
            after()?;
            db.execute("UPDATE unreadable_arrivals SET disposition=2,resolved_by_version=? WHERE birthday=? AND tag_hash=? AND server_version<? AND disposition IN(0,3)",params![version,birthday,tag,version])?;
            after()?;
            db.execute("DELETE FROM unmatched_tombstones WHERE birthday=? AND tag_hash=? AND server_version<=?",params![birthday,tag,version])?;
            after()?;
            break;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn land(
    db: &Connection,
    incoming: &[Incoming],
    staged_repairs: &[crate::pin_repairs::Record],
    staged_matches: &[crate::pin_matches::Record],
    wall: i64,
    mut after_row: impl FnMut(usize) -> Result<(), Error>,
    active_scope: Scope,
    mode: Mode,
) -> Result<Vec<crate::pin_matches::Record>, Error> {
    let source_deaths_only = matches!(mode, Mode::SourceDeaths);
    let restricted = !matches!(mode, Mode::Page);
    let (view, _) = header(db)?;
    bounded(db)?;
    let mut ordinal = 0;
    if !restricted || source_deaths_only {
        // Before any snapshot below, so the whole page sees the identified
        // deaths as ordinary deleted cursors. The follower's pre-Apply landing
        // of held source deaths identifies too (review R-g2-8c, 2026-11-10):
        // a late joiner that adopts a choice before any stable page holds the
        // tag-only death of its survivor's partner, which the pending choice
        // otherwise keeps from identification until Cancel.
        let gates = super::super::repairs::load(db, view)?;
        identify_partner_deaths(db, incoming, active_scope, wall, &gates, &mut || {
            after_row(ordinal)?;
            ordinal += 1;
            Ok(())
        })?;
    }
    let rows = read(db)?;
    let cursors = cursors::read(db)?;
    let matches = matching::prepare(db, staged_matches, &rows, &cursors)?;
    let mut history = histories(db)?;
    let mut gates = super::super::repairs::load(db, view)?;
    gates.reserve_staged(staged_repairs);
    let mut after = || {
        after_row(ordinal)?;
        ordinal += 1;
        Ok(())
    };
    if !restricted {
        expiry::consume_deaths(db, &gates, &mut after)?;
    }
    let mut selected = BTreeMap::<Key, &Incoming>::new();
    let mut contradictory = BTreeSet::new();
    for item in incoming {
        let Ok(envelope) = wire::PhiEntity::decode(&item.plaintext) else {
            continue;
        };
        let Some(EntityKind::PinTab(p)) = envelope.kind else {
            continue;
        };
        let Ok(key) = Key::from_entity(&p) else {
            continue;
        };
        if cursors::payload(&item.plaintext, &key).is_err() {
            continue;
        }
        if let Some(old) = selected.get(&key) {
            if old.transport.id != item.transport.id
                || (old.transport.version == item.transport.version
                    && !equivalent(&old.plaintext, &item.plaintext)?)
            {
                contradictory.insert(key.clone());
            }
            if old.transport.version >= item.transport.version {
                continue;
            }
        }
        selected.insert(key, item);
    }
    let mut logical = landing::Input {
        local_scope: Some(active_scope),
        account_scope: None,
        ..Default::default()
    };
    let mut physical = materialization::Input {
        scope: active_scope,
        scope_blocked: false,
        rows: Vec::new(),
        owners: Vec::new(),
        baselines: BTreeMap::new(),
        pending_partners: BTreeMap::new(),
        reserved: BTreeMap::new(),
        steps: Vec::new(),
    };
    let keys: BTreeSet<_> = selected.keys().chain(history.keys()).cloned().collect();
    let dead_owners = orphans::dead_owners(db)?;
    let mut bindings = BTreeMap::new();
    for key in &keys {
        if let Some(local) = owner(db, key)? {
            bindings.entry(local.clone()).or_insert(key.owner().clone());
        }
    }
    for (local, identity) in &bindings {
        let permanently_deleted =
            matches!(identity, PinOwner::Space(space) if dead_owners.contains(space));
        logical.owners.push(landing::Owner {
            identity: identity.clone(),
            eligible: !permanently_deleted
                && local.scope() == active_scope
                && owner_available(db, local)?,
            permanently_deleted,
        });
        physical.owners.push(materialization::OwnerBinding {
            identity: identity.clone(),
            local: local.clone(),
            writable: owner_available(db, local)?,
        });
    }
    // A permanent Space cursor survives removal of its local mapping. Its
    // exact typed identity still explains fresh orphan arrivals.
    for space in dead_owners {
        let identity = PinOwner::Space(space);
        if !logical
            .owners
            .iter()
            .any(|owner| owner.identity == identity)
        {
            logical.owners.push(landing::Owner {
                identity,
                eligible: false,
                permanently_deleted: true,
            });
        }
    }
    let mut existing = BTreeSet::new();
    for row in &rows {
        if let Some(owner) = cursors::owner(db, &row.owner)? {
            existing.insert(
                Key::new(pin_identity::local_lineage_key(row.lineage.as_str()), owner)
                    .map_err(|_| Error::InvalidData)?,
            );
        }
        let cursor = cursors.iter().find(|c| c.claim.as_ref() == Some(&row.id));
        // The admitted wire tuple stays exact. Native local lookup lowercases
        // lineage, including titlecase scalars that its wire guard accepts.
        // Retained source backups keep their real SQL claim but are not active
        // materialization inputs. Feeding a dormant/old-scope claim to the
        // active planner makes every unrelated current-scope arrival conflict.
        let claim = cursor.filter(|c| {
            !row.dormant
                && row.owner.scope() == active_scope
                && pin_identity::local_lineages_equal(c.key.lineage(), row.lineage.as_str())
        });
        physical.rows.push(materialization::Row {
            identity: claim.map(|c| c.key.clone()),
            pin: pins::Row {
                id: row.id.clone(),
                lineage: row.lineage.clone(),
                owner: row.owner.clone(),
                dormant: row.dormant,
                index: row.index,
                rank: row.rank.clone(),
                split_partner: row.partner.clone(),
                split_unit: row.unit.clone(),
            },
        });
        if let Some(c) = claim {
            logical.live_identities.insert(c.key.clone());
            match arrivals::project(db, &rows, &cursors, row, c) {
                Ok(local) => {
                    logical
                        .local
                        .insert(c.key.clone(), local.payload().to_vec());
                }
                Err(Error::UnsupportedState) => {}
                Err(error) => return Err(error),
            }
            if let Some(seed) = &c.seed {
                physical
                    .baselines
                    .insert(c.key.clone(), seed.payload().to_vec());
            }
            if let Some(wait) = cursors::waiting_lineage(row, &cursors) {
                physical.pending_partners.insert(c.key.clone(), wait);
            }
        }
    }
    // Only complete account-owned P4 proofs can admit an existing unsigned row.
    // These bindings are provisional until the page and completion journal commit.
    for planned in &matches {
        for source in &planned.record.plan.component().sources {
            let physical_row = physical
                .rows
                .iter_mut()
                .find(|r| r.pin.id == source.row)
                .ok_or(Error::InvalidData)?;
            if physical_row
                .identity
                .as_ref()
                .is_some_and(|k| k != &source.identity)
            {
                return Err(Error::StaleSession);
            }
            physical_row.identity = Some(source.identity.clone());
            let seed = planned
                .projected
                .get(&source.identity)
                .ok_or(Error::InvalidData)?;
            logical.live_identities.insert(source.identity.clone());
            logical
                .local
                .insert(source.identity.clone(), seed.payload().to_vec());
            physical
                .baselines
                .insert(source.identity.clone(), seed.payload().to_vec());
            // Kind-32 v4: the matched source keeps its dead-partner wait.
            if let Some(lineage) = planned.awaited(&source.row) {
                physical
                    .pending_partners
                    .insert(source.identity.clone(), lineage.to_owned());
            }
        }
    }
    // Native existence includes unsigned rows. Hidden/unprojectable rows must
    // not become an orphan merely because no accepted claim was established.
    for key in selected.keys() {
        let local = Key::new(
            pin_identity::local_lineage_key(key.lineage()),
            key.owner().clone(),
        )
        .map_err(|_| Error::InvalidData)?;
        if existing.contains(&local) {
            logical.live_identities.insert(key.clone());
        }
    }
    for (key, h) in &history {
        if !h.blocked {
            logical.cursors.insert(
                key.clone(),
                landing::Cursor {
                    baseline: h.baseline.clone().or_else(|| h.server.clone()),
                    pending_delete: h.pending_delete,
                    delete_decided_at: h.delete_stamp,
                },
            );
        }
    }
    let deaths = if source_deaths_only {
        // Only tuples of the actual scope's owners: claimed source Pins of
        // the pending conversion, or a source Pin this device already deleted
        // (the exact echo of its own accepted delete). Every other death keeps
        // its hold.
        let mut sources = BTreeMap::new();
        for (key, h) in &history {
            if owner(db, key)?.is_some_and(|local| local.scope() == active_scope) {
                sources.insert(key.clone(), h.clone());
            }
        }
        let history = sources;
        deletions::capture(db, &mut logical, &history, &cursors, &gates)?
    } else if restricted {
        BTreeMap::new()
    } else {
        deletions::capture(db, &mut logical, &history, &cursors, &gates)?
    };
    // Capture active SQL deaths first. Retirement history has no writable cursor.
    for (key, retired) in expiry::history(db)? {
        history.entry(key).or_insert(retired);
    }
    selected.retain(|key, _| !contradictory.contains(key));
    // Slice S6j2: what a held component's arrivals restore when the page is
    // planned again without them (their local projection before admission
    // carried the arrival's unknown fields into it), and each arrival's key.
    let local_before = logical.local.clone();
    let mut arrival_keys: Vec<Key> = Vec::new();
    let mut admitted = BTreeMap::new();
    let mut absent_dead_owners = BTreeSet::new();
    for (key, next) in selected {
        let h = history.get(&key);
        // A physical owner cascade can precede handling this actual input.
        // Keep its real version/history so the later owned-cursor sweep can
        // finish; neither a missing mapping nor an unsigned row qualifies.
        let absent_dead_owner = h
            .is_some_and(|h| !h.blocked && (h.server.is_some() || h.baseline.is_some()))
            && !logical.live_identities.contains(&key)
            && cursors.iter().any(|c| c.key == key && c.claim.is_none())
            && logical
                .owners
                .iter()
                .any(|o| o.identity == *key.owner() && o.permanently_deleted);
        if let Mode::Targets = mode {
            // The synthetic arrival sits at the target's own accepted
            // association; only an idle, unblocked live target merges.
            let Some(h) = h else { continue };
            if h.blocked
                || h.pending_delete
                || h.server.is_none()
                || h.id.as_deref() != Some(next.transport.id.as_str())
                || h.version != next.transport.version
                || !logical.local.contains_key(&key)
                || blocked(db, &key, h.version, false)?
                || gates.footprint(&[], std::slice::from_ref(&key)).is_some()
            {
                continue;
            }
            if let Some(raw) = logical.local.get_mut(&key) {
                let current = wire::PhiEntity::decode(raw).map_err(|_| Error::InvalidData)?;
                let remote =
                    wire::PhiEntity::decode(&next.plaintext).map_err(|_| Error::InvalidData)?;
                *raw = projection::carry_unknown(&current, Some(&remote), None)
                    .map_err(|_| Error::InvalidData)?
                    .encode();
            }
            logical.arrivals.push(landing::Arrival {
                payload: next.plaintext.clone(),
                server_id: next.transport.id.clone(),
                version: next.transport.version,
            });
            arrival_keys.push(key.clone());
            admitted.insert(key, next);
            continue;
        }
        // Review R-g2-1c, E1 (2026-11-04): the exact echo of a cursor's
        // accepted association (same server ID and version, equivalent
        // payload) is equal state, also when the claim row is a dormant or
        // other-scope backup that the active planner does not feed. It is
        // consumed; no row, cursor or proof changes. Any other input for such
        // a claim keeps its hold (or its dormant-copy classification).
        if matches!(mode, Mode::Page)
            && let Some(h) = h
            && !logical.local.contains_key(&key)
            && !h.blocked
            && !h.pending_delete
            && h.id.as_deref() == Some(next.transport.id.as_str())
            && h.version == next.transport.version
            && cursors.iter().any(|c| c.key == key && c.claim.is_some())
            && gates.footprint(&[], std::slice::from_ref(&key)).is_none()
            && let Some(server) = &h.server
            && equivalent(server, &next.plaintext)?
        {
            let changed = db.execute(
                "UPDATE unreadable_arrivals SET disposition=10 WHERE tag_hash=? AND server_version=? AND server_id=? AND reason=3 AND inferred_kind=4 AND disposition=0",
                params![next.transport.tag, next.transport.version, next.transport.id],
            )?;
            if changed > 0 {
                after()?;
            }
            continue;
        }
        let reviving = deletions::can_revive(db, &key, &next.transport)?
            || expiry::can_revive(db, &key, &next.transport)?;
        let cancelling = cancellation::eligible(db, &key, h, &next.transport)?;
        if h.is_some_and(|h| {
            (h.blocked && !reviving)
                || (h.pending_delete && !cancelling)
                || h.version > next.transport.version
                || h.id.as_ref().is_some_and(|id| id != &next.transport.id)
        }) || blocked(
            db,
            &key,
            next.transport.version,
            cancelling || absent_dead_owner,
        )? || gates.footprint(&[], std::slice::from_ref(&key)).is_some()
        {
            continue;
        }
        if let Some(h) = h {
            // A processed rejection explains the missing server baseline. Its
            // exact journal proves the harvested/reset association; the
            // actual versioned pull, not the response, supplies the new bytes.
            // An imported legacy baseline of the same association explains it
            // too: Mac builds before `pendingServer` landed a parked Pin
            // without writing `server`. Its next arrival lands as the Mac
            // lands it, and the landing writes the arrival as `server` (Mac
            // `4600aa30`, review of Mac 3d5863f2).
            let detached = h.server.is_none()
                && h.baseline.is_some()
                && (h.imported_without_server
                    || publication::detached(db, &entity_key(&key), h.id.as_deref(), h.version)?);
            if ((h.id.is_none() || h.server.is_none()) && !detached && !reviving && !cancelling)
                || (h.server.is_some()
                    && h.version == next.transport.version
                    && !equivalent(
                        h.server.as_deref().ok_or(Error::InvalidData)?,
                        &next.plaintext,
                    )?)
                || (!logical.local.contains_key(&key)
                    && !reviving
                    && !cancelling
                    && !absent_dead_owner)
            {
                continue;
            }
        }
        if let Some(raw) = logical.local.get_mut(&key) {
            let current = wire::PhiEntity::decode(raw).map_err(|_| Error::InvalidData)?;
            let remote =
                wire::PhiEntity::decode(&next.plaintext).map_err(|_| Error::InvalidData)?;
            // Field ballots may keep a local winner. Before that ballot, bind
            // every nested extension carrier to this exact admitted arrival.
            *raw = projection::carry_unknown(&current, Some(&remote), None)
                .map_err(|_| Error::InvalidData)?
                .encode();
        }
        logical.arrivals.push(landing::Arrival {
            payload: next.plaintext.clone(),
            server_id: next.transport.id.clone(),
            version: next.transport.version,
        });
        arrival_keys.push(key.clone());
        if absent_dead_owner {
            absent_dead_owners.insert(key.clone());
        }
        admitted.insert(key, next);
    }
    if admitted.is_empty() && deaths.is_empty() {
        return Ok(vec![]);
    }
    // M5 slice S6j2 (the implementer's design under the coordinator's ruling):
    // a refusal of the planners or of the link checks holds the refused split
    // component alone, as M4's contract asks ("retain and gate the complete
    // component … while allowing unrelated work"); the rest of the page lands.
    // Until S6j2 one refused component emptied the whole page, and since held
    // copies are replayed with every page, every later page too. Each attempt
    // plans the page without the held arrivals, as if a per-key hold had kept
    // them before admission; their local projections are restored.
    let base_physical = physical.clone();
    let attempt = |held: &BTreeSet<Key>,
                   only: Option<&BTreeSet<Key>>|
     -> Result<Option<Planned<'_>>, Error> {
        let keep = |key: &Key| !held.contains(key) && only.is_none_or(|o| o.contains(key));
        let mut logical = logical.clone();
        let arrivals = std::mem::take(&mut logical.arrivals);
        for (arrival, key) in arrivals.into_iter().zip(&arrival_keys) {
            if keep(key) {
                logical.arrivals.push(arrival);
            } else if let Some(raw) = local_before.get(key) {
                logical.local.insert(key.clone(), raw.clone());
            }
        }
        let admitted: BTreeMap<Key, &Incoming> = admitted
            .iter()
            .filter(|(key, _)| keep(key))
            .map(|(key, next)| (key.clone(), *next))
            .collect();
        let mut physical = base_physical.clone();
        plan_page(
            db,
            &logical,
            admitted,
            &mut physical,
            &history,
            &rows,
            &cursors,
            &gates,
            mode,
            active_scope,
        )
        .map(|planned| {
            planned.map(
                |(admitted, plan, materialized, payloads, preserved_waits)| Planned {
                    logical,
                    admitted,
                    plan,
                    physical,
                    materialized,
                    payloads,
                    preserved_waits,
                },
            )
        })
    };
    let planned = match attempt(&BTreeSet::new(), None)? {
        Some(planned) => planned,
        None => {
            if !matches!(mode, Mode::Page) || whole_page_refused() {
                return Ok(vec![]);
            }
            let mut held = BTreeSet::new();
            for component in split_components(db, &rows, &admitted)? {
                if attempt(&BTreeSet::new(), Some(&component))?.is_none() {
                    held.extend(component);
                }
            }
            // A staged match binds rows to identities whose arrivals it
            // needs: a held component that touches one keeps today's refusal.
            let matched = matches
                .iter()
                .flat_map(|m| m.record.plan.component().sources.iter())
                .any(|source| held.contains(&source.identity));
            if held.is_empty() || matched {
                return Ok(vec![]);
            }
            match attempt(&held, None)? {
                Some(planned) => planned,
                None => return Ok(vec![]),
            }
        }
    };
    let Planned {
        logical,
        admitted,
        plan,
        physical,
        materialized,
        payloads,
        preserved_waits,
    } = planned;
    absent_dead_owners.retain(|key| admitted.contains_key(key));
    // M5 slice S6i (the implementer's design under the coordinator's ruling):
    // a row whose local place (`index`) alone changes is not a changed row
    // for the gates of a stored case; every other field of a held row stays
    // protected. A row of a case that this page stages is protected whole:
    // its record was captured before this landing and is staged after it,
    // in this transaction, against the row's exact image.
    let staged_rows: BTreeSet<&LocalTabId> = staged_repairs
        .iter()
        .flat_map(|r| r.component().sources.iter().map(|s| &s.row))
        .collect();
    let changed: Vec<_> = materialized
        .rows
        .iter()
        .filter(|row| {
            physical
                .rows
                .iter()
                .find(|old| old.pin.id == row.pin.id)
                .is_none_or(|old| {
                    !same_but_place(old, row)
                        || (old != *row && staged_rows.contains(&row.pin.id))
                        || (old != *row && place_holds())
                })
        })
        .map(|row| row.pin.id.clone())
        .collect();
    let removed: Vec<_> = physical
        .rows
        .iter()
        .filter(|row| {
            row.identity
                .as_ref()
                .is_some_and(|k| materialized.deleted.contains(k))
        })
        .map(|row| row.pin.id.clone())
        .collect();
    let keys: Vec<_> = payloads.keys().cloned().collect();
    if gates.footprint(&changed, &keys).is_some() || gates.footprint(&removed, &[]).is_some() {
        return Ok(vec![]);
    }
    let revision = view.checked_add(1).ok_or(Error::Exhausted)?;
    cancellation::apply(
        db,
        &plan,
        &materialized,
        &admitted,
        &absent_dead_owners,
        &mut after,
    )?;
    write(
        db,
        &rows,
        &physical,
        &materialized,
        &payloads,
        revision,
        wall,
        &mut after,
    )?;
    deletions::preserve_waits(db, &preserved_waits, &payloads, &mut after)?;
    deletions::finish(
        db,
        &logical,
        &plan,
        &materialized,
        &deaths,
        wall,
        &mut after,
    )?;
    orphans::finish(db, &plan, &materialized, &admitted, wall, &mut after)?;
    for (key, raw) in payloads {
        let Some(next) = admitted.get(&key) else {
            continue;
        };
        if materialized.parked.contains(&key) || plan.parked.contains_key(&key) {
            continue;
        }
        let Some(row) = materialized
            .rows
            .iter()
            .find(|r| r.identity.as_ref() == Some(&key))
        else {
            continue;
        };
        let wait = materialized
            .pending_partners
            .get(&key)
            .or_else(|| physical.pending_partners.get(&key))
            .filter(|s| !s.is_empty());
        if let Mode::Targets = mode {
            // The target keeps its own server association and baseline
            // history; it owes the merged result as an ordinary edit.
            let server: Vec<u8> = db.query_row(
                "SELECT server_payload FROM entity_cursors WHERE kind=4 AND identity=?",
                [key.encode()],
                |r| r.get(0),
            )?;
            let outbound = (!equivalent(&raw, &server)?).then_some(&raw);
            db.execute("UPDATE entity_cursors SET reconciled_payload=?,pending_outbound=?,local_claim=?,pending_partner_lineage=? WHERE kind=4 AND identity=?",params![raw,outbound,row.pin.id.as_str(),wait.map(|s|s.as_bytes()),key.encode()])?;
            after()?;
            continue;
        }
        db.execute("INSERT INTO entity_cursors(kind,identity,server_version,comparison_version,pending_tombstone,pending_delete,delete_rejections,rekey_rejections,hidden,refused,purged,defer_count,deleted_before_publish) VALUES(4,?,0,1,0,0,0,0,0,0,0,0,0) ON CONFLICT(kind,identity) DO NOTHING",[key.encode()])?;
        let outbound = (!equivalent(&raw, &next.plaintext)?).then_some(&raw);
        db.execute("UPDATE entity_cursors SET server_id=?,server_version=?,server_payload=?,reconciled_payload=?,server_provenance=3,reconciled_provenance=3,pending_outbound=?,owner_uuid=?,local_claim=?,pending_partner_lineage=?,deleted_at_ms=NULL,pending_delete=0,delete_decided_at=NULL,delete_rejections=0 WHERE kind=4 AND identity=?",params![next.transport.id,next.transport.version,next.plaintext,raw,outbound,key.owner_key().as_bytes(),row.pin.id.as_str(),wait.map(|s|s.as_bytes()),key.encode()])?;
        after()?;
        db.execute("UPDATE unreadable_arrivals SET disposition=10 WHERE tag_hash=? AND server_version<=? AND reason=3 AND inferred_kind=4 AND disposition=0",params![next.transport.tag,next.transport.version])?;
        after()?;
    }
    // A later partner can complete a previous page's wait without replacing that
    // peer's exact accepted envelope or server version.
    for (key, wait) in &materialized.pending_partners {
        db.execute(
            "UPDATE entity_cursors SET pending_partner_lineage=? WHERE kind=4 AND identity=?",
            params![(!wait.is_empty()).then_some(wait.as_bytes()), key.encode()],
        )?;
        after()?;
    }
    Ok(matches.into_iter().map(|m| m.record).collect())
}

/// What a planned page carries to its writes (M5 slice S6j2).
struct Planned<'a> {
    logical: landing::Input,
    admitted: BTreeMap<Key, &'a Incoming>,
    plan: landing::Plan,
    physical: materialization::Input,
    materialized: materialization::Plan,
    payloads: BTreeMap<Key, Vec<u8>>,
    preserved_waits: BTreeSet<Key>,
}

type PagePlan<'a> = (
    BTreeMap<Key, &'a Incoming>,
    landing::Plan,
    materialization::Plan,
    BTreeMap<Key, Vec<u8>>,
    BTreeSet<Key>,
);

/// The planners and the link checks of one landing over its admitted
/// arrivals; `None` when any of them refuses (the page's former empty
/// landing). Slice S6j2 runs it again without a refused component.
#[allow(clippy::too_many_arguments)]
fn plan_page<'a>(
    db: &Connection,
    logical: &landing::Input,
    admitted: BTreeMap<Key, &'a Incoming>,
    physical: &mut materialization::Input,
    history: &BTreeMap<Key, History>,
    rows: &[Row],
    cursors: &[cursors::Cursor],
    gates: &super::super::repairs::Gates,
    mode: Mode,
    active_scope: Scope,
) -> Result<Option<PagePlan<'a>>, Error> {
    let Ok(plan) = landing::plan(logical) else {
        return Ok(None);
    };
    if matches!(mode, Mode::Page) {
        for key in plan.parked.keys() {
            let Some(next) = admitted.get(key) else {
                continue;
            };
            if owner(db, key)?.is_some_and(|local| local.scope() != active_scope) {
                dormant::mark(db, &next.transport.tag)?;
            }
        }
    }
    physical.steps = plan.steps.clone();
    cancellation::reconstruct(logical, &plan, physical, &admitted)?;
    for step in &physical.steps {
        if matches!(step.action, landing::Action::Delete) {
            continue;
        }
        if !physical
            .rows
            .iter()
            .any(|r| r.identity.as_ref() == Some(&step.key))
        {
            let id = allocate(db, &step.key, admitted[&step.key])?;
            if db.query_row(
                "SELECT EXISTS(SELECT 1 FROM tab_rows WHERE local_id=?)",
                [id.as_str()],
                |r| r.get::<_, bool>(0),
            )? || gates.footprint(std::slice::from_ref(&id), &[]).is_some()
            {
                return Err(Error::RecoveryRequired);
            }
            physical.reserved.entry(step.key.clone()).or_insert(id);
        }
    }
    let Ok(mut materialized) = materialization::plan(physical) else {
        return Ok(None);
    };
    let mut payloads = materialized.payloads.clone();
    payloads.extend(plan.rebaselined.clone());
    for (key, next) in &admitted {
        if !payloads.contains_key(key)
            && !plan.parked.contains_key(key)
            && !materialized.parked.contains(key)
            && logical.local.contains_key(key)
        {
            payloads.insert(
                key.clone(),
                history
                    .get(key)
                    .and_then(|h| h.baseline.as_ref().or(h.server.as_ref()))
                    .unwrap_or(&next.plaintext)
                    .clone(),
            );
        }
    }
    if let Mode::Exact = mode {
        // Exact landings never create publication work: every admitted
        // arrival must land with a result equal to the arrival itself.
        for (key, next) in &admitted {
            if plan.parked.contains_key(key)
                || materialized.parked.contains(key)
                || !payloads
                    .get(key)
                    .map(|raw| equivalent(raw, &next.plaintext))
                    .transpose()?
                    .unwrap_or(false)
            {
                return Ok(None);
            }
        }
    }
    if let Mode::Targets = mode {
        // Only the admitted targets may change.
        if payloads.keys().any(|key| !admitted.contains_key(key)) {
            return Ok(None);
        }
    }
    let Some(preserved_waits) =
        deletions::waits(db, logical, physical, &mut materialized, &mut payloads)?
    else {
        return Ok(None);
    };
    // Mechanical backlinks must agree with an accepted field or pending wait.
    // A counterpart with different logical intent requires component repair;
    // physical convenience cannot manufacture a new user-edit stamp.
    if !coherent(rows, cursors, &materialized, &payloads)? {
        return Ok(None);
    }
    Ok(Some((
        admitted,
        plan,
        materialized,
        payloads,
        preserved_waits,
    )))
}

/// M5 slice S6j2: the split components of a page's admitted arrivals. Two
/// arrivals are in one component when a split that one of them states, or a
/// pair or unit that a row they name holds here, joins their lineages of one
/// owner.
fn split_components(
    db: &Connection,
    rows: &[Row],
    admitted: &BTreeMap<Key, &Incoming>,
) -> Result<Vec<BTreeSet<Key>>, Error> {
    let node = |lineage: &str, owner: &PinOwner| {
        Key::new(pin_identity::local_lineage_key(lineage), owner.clone())
            .map_err(|_| Error::InvalidData)
    };
    let mut edges: BTreeMap<Key, BTreeSet<Key>> = BTreeMap::new();
    let mut link = |a: Key, b: Key| {
        edges.entry(a.clone()).or_default().insert(b.clone());
        edges.entry(b).or_default().insert(a);
    };
    for (key, next) in admitted {
        let entity = pin(&next.plaintext, key)?;
        let own = node(key.lineage(), key.owner())?;
        let mut named = phi_core::split_wire::split_members(&entity);
        named.push(phi_core::split_wire::effective_partner(&entity));
        for lineage in named.iter().filter(|l| !l.is_empty()) {
            link(own.clone(), node(lineage, key.owner())?);
        }
        link(own.clone(), own);
    }
    for row in rows.iter().filter(|r| !r.dormant) {
        let Some(owner) = cursors::owner(db, &row.owner)? else {
            continue;
        };
        let own = node(row.lineage.as_str(), &owner)?;
        let others = row
            .partner
            .iter()
            .chain(row.unit.as_ref().map(|(anchor, _)| anchor));
        for other in others {
            if let Some(other) = rows.iter().find(|r| &r.id == other) {
                link(own.clone(), node(other.lineage.as_str(), &owner)?);
            }
        }
    }
    let mut seen = BTreeSet::new();
    let mut components = Vec::new();
    for key in admitted.keys() {
        let start = node(key.lineage(), key.owner())?;
        if seen.contains(&start) {
            continue;
        }
        let mut reached = BTreeSet::from([start.clone()]);
        let mut queue = vec![start];
        while let Some(at) = queue.pop() {
            for next in edges.get(&at).into_iter().flatten() {
                if reached.insert(next.clone()) {
                    queue.push(next.clone());
                }
            }
        }
        let mut component = BTreeSet::new();
        for other in admitted.keys() {
            if reached.contains(&node(other.lineage(), other.owner())?) {
                component.insert(other.clone());
            }
        }
        seen.extend(reached);
        components.push(component);
    }
    Ok(components)
}

/// The test switch `WHOLE_PAGE_REFUSED` (test builds only): the rule before
/// slice S6j2, one refused component empties the whole page.
fn whole_page_refused() -> bool {
    #[cfg(test)]
    if crate::data::tests::WHOLE_PAGE_REFUSED.with(std::cell::Cell::get) {
        return true;
    }
    false
}

fn allocate(db: &Connection, key: &Key, incoming: &Incoming) -> Result<LocalTabId, Error> {
    let store: Vec<u8> = db.query_row(
        "SELECT store_uuid FROM store_meta WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    remote_row(
        &store,
        key,
        &incoming.transport.id,
        incoming.transport.version,
    )
}

/// The same finite remote-row allocation is used by page and scope owners.
pub(in crate::data) fn remote_row(
    store: &[u8],
    key: &Key,
    server: &str,
    version: i64,
) -> Result<LocalTabId, Error> {
    let mut hash = Sha256::new();
    hash.update(b"phi-pin-landing-row-v1\0");
    for part in [
        store,
        key.encode().as_slice(),
        server.as_bytes(),
        version.to_be_bytes().as_slice(),
    ] {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part);
    }
    let name = format!("phi-pin-landing-{:x}", hash.finalize());
    LocalTabId::new(name).map_err(|_| Error::InvalidData)
}

fn coherent(
    initial: &[Row],
    cursors: &[cursors::Cursor],
    plan: &materialization::Plan,
    payloads: &BTreeMap<Key, Vec<u8>>,
) -> Result<bool, Error> {
    for row in &plan.rows {
        let old = initial.iter().find(|old| old.id == row.pin.id);
        let raw = row.identity.as_ref().and_then(|key| payloads.get(key));
        if raw.is_none() && old.is_some_and(|old| old.partner == row.pin.split_partner) {
            continue;
        }
        let Some(key) = &row.identity else {
            return Ok(false);
        };
        let logical = if let Some(raw) = raw {
            // Slice 6: a pair may be stated by a member list of two.
            phi_core::split_wire::effective_partner(&pin(raw, key)?)
        } else {
            let Some(old) = old else {
                return Ok(false);
            };
            if let Some(intent) = old.intent.get(Field::SplitPartner) {
                intent.str().to_owned()
            } else {
                let Some(c) = cursors.iter().find(|c| c.key == *key) else {
                    return Ok(false);
                };
                let Some(base) = &c.effective else {
                    return Ok(false);
                };
                phi_core::split_wire::effective_partner(base)
            }
        };
        let waiting = old.and_then(|r| cursors::waiting_lineage(r, cursors));
        if !coherent_link(plan, row, &logical, waiting.as_deref()) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Shared physical/logical link check for ordinary pages and whole-scope plans.
/// The caller must supply an admitted payload or the exact peer's current intent.
/// Whether `next` is `old` with at most its local place (`index`) changed
/// (M5 slice S6i). A Pin's place is data of the device, not content (the
/// owner's decision of 2026-11-19; that this lets a landing re-number a row
/// that a repair case holds is the implementer's reading of it), and case
/// evidence already treats `local_index` as mechanical (`pin_evidence`'s
/// comparable image). Identity, lineage, owner, dormancy, rank, partner and
/// unit membership with its slot must all be equal.
/// The test switch `PLACE_HOLDS` (test builds only): the rule before S6i.
fn place_holds() -> bool {
    #[cfg(test)]
    if crate::data::tests::PLACE_HOLDS.with(std::cell::Cell::get) {
        return true;
    }
    false
}

pub(in crate::data) fn same_but_place(
    old: &materialization::Row,
    next: &materialization::Row,
) -> bool {
    old.identity == next.identity
        && old.pin.id == next.pin.id
        && old.pin.lineage == next.pin.lineage
        && old.pin.owner == next.pin.owner
        && old.pin.dormant == next.pin.dormant
        && old.pin.rank == next.pin.rank
        && old.pin.split_partner == next.pin.split_partner
        && old.pin.split_unit == next.pin.split_unit
}

pub(in crate::data) fn coherent_link(
    plan: &materialization::Plan,
    row: &materialization::Row,
    logical: &str,
    waiting: Option<&str>,
) -> bool {
    let Some(key) = &row.identity else {
        return false;
    };
    let expected = match &row.pin.split_partner {
        Some(id) => {
            let Some(partner) = plan
                .rows
                .iter()
                .find(|r| r.pin.id == *id)
                .and_then(|r| r.identity.as_ref())
            else {
                return false;
            };
            pin_identity::local_lineage_key(partner.lineage())
        }
        None => plan
            .pending_partners
            .get(key)
            .cloned()
            .or_else(|| waiting.map(str::to_owned))
            .unwrap_or_default(),
    };
    pin_identity::local_lineages_equal(logical, &expected)
}

/// The membership of a settlement's rows whose arrivals stand (M5 slice S5,
/// the implementer's design under the owner's decisions of 2026-11-25): the
/// rows take exactly the split their arrivals state, as an ordinary page
/// lands a member-list change on synced rows. The arrivals are already
/// associated (their cursors claim `members`); this runs the ordinary
/// physical planner with an `Update` step per arrival and writes only what
/// it decides about links, units and layouts (no content: the payload map is
/// empty). A change outside `members`, a parked or refused step, a wait, or a
/// planner refusal is `UnsupportedState`: the caller's transaction is not
/// committed and the cases stay open.
pub(in crate::data) fn land_membership(
    db: &Connection,
    scope: Scope,
    arrived: &BTreeMap<Key, Vec<u8>>,
    members: &BTreeSet<LocalTabId>,
    revision: i64,
    wall: i64,
) -> Result<(), Error> {
    let rows = read(db)?;
    let cursors = cursors::read(db)?;
    let mut input = materialization::Input {
        scope,
        scope_blocked: false,
        rows: Vec::new(),
        owners: Vec::new(),
        baselines: BTreeMap::new(),
        pending_partners: BTreeMap::new(),
        reserved: BTreeMap::new(),
        steps: arrived
            .iter()
            .map(|(key, payload)| landing::Step {
                key: key.clone(),
                action: landing::Action::Update {
                    payload: payload.clone(),
                },
            })
            .collect(),
    };
    let mut owners = BTreeMap::new();
    for row in &rows {
        let claim = cursors.iter().find(|c| {
            c.claim.as_ref() == Some(&row.id)
                && !row.dormant
                && row.owner.scope() == scope
                && pin_identity::local_lineages_equal(c.key.lineage(), row.lineage.as_str())
        });
        input.rows.push(materialization::Row {
            identity: claim.map(|c| c.key.clone()),
            pin: pins::Row {
                id: row.id.clone(),
                lineage: row.lineage.clone(),
                owner: row.owner.clone(),
                dormant: row.dormant,
                index: row.index,
                rank: row.rank.clone(),
                split_partner: row.partner.clone(),
                split_unit: row.unit.clone(),
            },
        });
        if let Some(c) = claim {
            owners.insert(row.owner.clone(), c.key.owner().clone());
            if let Some(seed) = &c.seed {
                input
                    .baselines
                    .insert(c.key.clone(), seed.payload().to_vec());
            }
            if let Some(wait) = cursors::waiting_lineage(row, &cursors) {
                input.pending_partners.insert(c.key.clone(), wait);
            }
        }
    }
    for (local, identity) in owners {
        input.owners.push(materialization::OwnerBinding {
            identity,
            writable: owner_available(db, &local)?,
            local,
        });
    }
    let plan = materialization::plan(&input).map_err(|_| Error::UnsupportedState)?;
    let keys: BTreeSet<_> = arrived.keys().cloned().collect();
    if !plan.parked.is_empty() || !plan.deleted.is_empty() || plan.applied != keys {
        return Err(Error::UnsupportedState);
    }
    let mut changed = plan
        .rows
        .iter()
        .filter(|row| input.rows.iter().find(|old| old.pin.id == row.pin.id) != Some(*row))
        .map(|row| &row.pin.id)
        .chain(&plan.clear_layout)
        .chain(plan.set_layout.keys());
    if changed.any(|id| !members.contains(id))
        || plan.rows.len() != input.rows.len()
        || plan.pending_partners.values().any(|wait| !wait.is_empty())
    {
        return Err(Error::UnsupportedState);
    }
    write(
        db,
        &rows,
        &input,
        &plan,
        &BTreeMap::new(),
        revision,
        wall,
        &mut || Ok(()),
    )
}

#[allow(clippy::too_many_arguments)]
fn write(
    db: &Connection,
    initial: &[Row],
    input: &materialization::Input,
    plan: &materialization::Plan,
    payloads: &BTreeMap<Key, Vec<u8>>,
    revision: i64,
    wall: i64,
    after: &mut impl FnMut() -> Result<(), Error>,
) -> Result<(), Error> {
    let date = TimestampValue(LocalTimestamp::from_unix_milliseconds(wall));
    let existing: BTreeMap<_, _> = initial.iter().map(|r| (&r.id, r)).collect();
    for row in &plan.rows {
        if existing.contains_key(&row.pin.id) {
            continue;
        }
        let key = row.identity.as_ref().ok_or(Error::InvalidData)?;
        let seed = pin_identity::Seed::new(payloads.get(key).ok_or(Error::InvalidData)?.clone())
            .map_err(|_| Error::InvalidData)?;
        if seed.key() != key {
            return Err(Error::InvalidData);
        }
        let raw = crate::pin_evidence::new_remote_pin(
            &row.pin,
            &seed,
            StoreRevision::new(revision).map_err(|_| Error::InvalidData)?,
            wall,
        )
        .map_err(|_| Error::InvalidData)?;
        let image = crate::pin_evidence::decode_original(&raw).map_err(|_| Error::InvalidData)?;
        let placeholders = (1..=image.pin().len())
            .map(|n| format!("?{n}"))
            .collect::<Vec<_>>()
            .join(",");
        db.execute(
            &format!("INSERT INTO tab_rows VALUES({placeholders})"),
            rusqlite::params_from_iter(
                image
                    .pin()
                    .iter()
                    .map(|c| {
                        rusqlite::types::Value::try_from(c.value()).map_err(|_| Error::InvalidData)
                    })
                    .collect::<Result<Vec<_>, _>>()?,
            ),
        )?;
        after()?;
    }
    // Whole-unit normalization (wider splits, slice 4): every changed or
    // deleted membership is cleared first, so a partner link never meets a
    // membership and the slot index never sees two rows in one slot.
    let deleted: BTreeSet<_> = input
        .rows
        .iter()
        .filter(|r| {
            r.identity
                .as_ref()
                .is_some_and(|k| plan.deleted.contains(k))
        })
        .map(|r| &r.pin.id)
        .collect();
    for (id, old) in &existing {
        let next = plan.rows.iter().find(|r| &r.pin.id == *id);
        if old.unit.is_some()
            && (deleted.contains(id) || next.is_some_and(|r| r.pin.split_unit != old.unit))
        {
            db.execute(
                "UPDATE tab_rows SET split_anchor=NULL,split_slot=NULL WHERE local_id=?",
                [id.as_str()],
            )?;
            after()?;
        }
    }
    for row in &plan.rows {
        let p = &row.pin;
        let old = existing.get(&p.id);
        let clear = plan.clear_layout.contains(&p.id);
        if old.is_none_or(|old| {
            old.index != p.index || old.partner != p.split_partner || old.unit != p.split_unit
        }) || clear
        {
            db.execute("UPDATE tab_rows SET local_index=?,split_partner=?,split_anchor=?,split_slot=?,layout=CASE WHEN ? THEN NULL ELSE layout END,updated_at=?,revision=? WHERE local_id=?",params![p.index,p.split_partner.as_ref().map(LocalTabId::as_str),p.split_unit.as_ref().map(|(a,_)|a.as_str()),p.split_unit.as_ref().map(|(_,s)|i64::from(*s)),clear,date,revision,p.id.as_str()])?;
            if clear {
                row_icons::clear_split(db, &p.id)?;
            }
            after()?;
        }
        let Some(key) = &row.identity else {
            continue;
        };
        let Some(raw) = payloads.get(key) else {
            continue;
        };
        let content = pin(raw, key)?;
        let fields = crate::pin_evidence::content_projection(
            &content,
            old.map(|old| (old.content.title.as_str(), old.content.url.as_str())),
        )
        .map_err(|_| Error::InvalidData)?;
        let patched = old.is_some() && input.steps.iter().any(|step| step.key == *key);
        db.execute("UPDATE tab_rows SET title=?,url=?,content_stamp=?,content_intent=NULL,rank=?,content_edited_at=CASE WHEN ? THEN ? ELSE content_edited_at END,needs_metadata=CASE WHEN ? THEN 1 ELSE needs_metadata END,updated_at=CASE WHEN ? THEN ? ELSE updated_at END,revision=? WHERE local_id=?",params![fields.title,fields.url,fields.stamp,RankValue(fields.rank),fields.visible_changed,TimestampValue(LocalTimestamp::from_unix_milliseconds(fields.stamp)),patched,patched,date,revision,p.id.as_str()])?;
        after()?;
    }
    // Wider splits slice 6: the anchor's orientation, after every link, only
    // where the wire value (`""` for none and "vertical") differs. No intent
    // and no stamp: landing never manufactures an edit.
    for (id, layout) in &plan.set_layout {
        if db.execute(
            "UPDATE tab_rows SET layout=?1,updated_at=?2,revision=?3 WHERE local_id=?4 AND row_kind=3 AND (CASE WHEN layout IS NULL OR layout IN ('','vertical') THEN '' ELSE layout END)<>(CASE WHEN ?1 IS NULL OR ?1 IN ('','vertical') THEN '' ELSE ?1 END)",
            params![layout, date, revision, id.as_str()],
        )? > 0
        {
            after()?;
        }
    }
    for row in &input.rows {
        if row
            .identity
            .as_ref()
            .is_some_and(|key| plan.deleted.contains(key))
        {
            db.execute(
                "DELETE FROM tab_assets WHERE tab_id=?",
                [row.pin.id.as_str()],
            )?;
            after()?;
            db.execute(
                "DELETE FROM tab_rows WHERE local_id=? AND row_kind=3",
                [row.pin.id.as_str()],
            )?;
            after()?;
        }
    }
    Ok(())
}
