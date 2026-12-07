//! A target backup whose every copy the user deleted (M5 slice 4c). A
//! conversion keeps the rows of the scope it leaves as backups, each with its
//! live claim. When the user then deletes the Pin in every copy and the scope
//! returns, no candidate names the backup, and the M4 rule keeps the choice
//! for an explicit case. The legacy client deletes such a backup and its sync
//! tombstones the identity, so the Pin stays deleted. Before the follower
//! applies a choice, this ends such a backup as an ordinary local deletion of
//! its own wire identity (a pending tombstone with a reserved stamp), but only
//! when the store can prove that every copy is deleted, never when a copy is
//! merely unknown here.
use super::*;
use phi_core::{
    pin_identity::{self, Key},
    pins::Scope,
};

/// The backups of `target` that the pending choice from `source` ends. A
/// backup qualifies when all of these hold:
///
/// 1. It is a live, non-dormant row of the target scope, claimed by a live
///    cursor of its own wire identity. A row of a split (pair or unit) ends
///    only with every row of its split.
/// 2. No row of the source scope (dormant included) has its lineage, and no
///    cursor of that lineage under a source-scope owner is live or claimed.
/// 3. No held Pin input has its lineage.
/// 4. Every source-scope owner whose Pins the target owner gathers is mapped,
///    and the store holds the deleted identity (lineage, that owner): a cursor
///    with no claim that is deleted or pending deletion, and no arrival of its
///    tag newer than the cursor's version.
/// 5. For every owner of the source scope that the account has and this
///    device does not (a live account Profile, for a Profile source, or Space,
///    for a Space source, without a local mapping), the store holds the death
///    of the identity (lineage, that owner): its deleted identity as in 4 when
///    the death was identified, otherwise a standing tag-only death (see
///    [`standing_death`]). Without it a copy may live where this device cannot
///    see it, and the backup is not ended.
///
/// All evidence is of the current account: nothing ends on a store that is
/// not enrolled, has no birthday or has latched reconfiguration, and the
/// backup's own identity has no arrival newer than its claim.
pub(in crate::data) fn ended(
    db: &Connection,
    source: Scope,
    target: Scope,
) -> Result<Vec<LocalTabId>, Error> {
    if source == target {
        return Ok(vec![]);
    }
    // Evidence counts only in the current account: an enrolled store with a
    // birthday and no reconfiguration latched (a birthday reset latches it,
    // and only the cleanup that retires every cursor and ledger row clears
    // it).
    let Some(birthday) = sync::read_state(db)?.and_then(|state| {
        (!state.reconfiguration_required && state.enrollment_epoch >= 1)
            .then_some(state.birthday)
            .flatten()
            .filter(|birthday| !birthday.is_empty())
    }) else {
        return Ok(vec![]);
    };
    let rows = read(db)?;
    let cursors = cursors::read(db)?;
    // The account's owners of the source scope that this device does not map.
    let unmapped: Vec<wire::PinOwner> = {
        let (sql, wrap): (&str, fn(String) -> wire::PinOwner) = match source {
            Scope::App => ("", wire::PinOwner::Profile),
            Scope::Profile => (
                "SELECT c.identity FROM entity_cursors c WHERE c.kind=6 AND c.server_payload IS NOT NULL AND c.deleted_at_ms IS NULL AND NOT EXISTS(SELECT 1 FROM profile_mappings m WHERE m.global_uuid=c.identity) ORDER BY c.identity",
                wire::PinOwner::Profile,
            ),
            Scope::Space => (
                "SELECT c.identity FROM entity_cursors c WHERE c.kind=2 AND c.server_payload IS NOT NULL AND c.deleted_at_ms IS NULL AND NOT EXISTS(SELECT 1 FROM space_mappings m WHERE m.global_uuid=c.identity) ORDER BY c.identity",
                wire::PinOwner::Space,
            ),
        };
        if sql.is_empty() {
            vec![]
        } else {
            let mut q = db.prepare(sql)?;
            q.query_map([], |r| r.get::<_, Vec<u8>>(0))?
                .map(|r| {
                    String::from_utf8(r?)
                        .map(wrap)
                        .map_err(|_| Error::InvalidData)
                })
                .collect::<Result<_, Error>>()?
        }
    };
    let held = match crate::data::pin_scope::input::complete(db) {
        Ok(snapshot) => snapshot.held_pins()?,
        Err(Error::UnsupportedState) => return Ok(vec![]),
        Err(error) => return Err(error),
    };
    let mut profiles = db.prepare("SELECT local_id FROM profiles ORDER BY local_id")?;
    let profiles = profiles
        .query_map([], |r| r.get::<_, String>(0))?
        .map(|r| LocalProfileId::new(r?).map_err(|_| Error::InvalidData))
        .collect::<Result<Vec<_>, Error>>()?;
    let mut spaces = db.prepare("SELECT local_id,profile_id FROM spaces ORDER BY local_id")?;
    let spaces = spaces
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
        .map(|r| {
            let (s, p) = r?;
            Ok((
                LocalSpaceId::new(s).map_err(|_| Error::InvalidData)?,
                LocalProfileId::new(p).map_err(|_| Error::InvalidData)?,
            ))
        })
        .collect::<Result<Vec<_>, Error>>()?;
    let space_owner = |space: &LocalSpaceId, profile: &LocalProfileId| Owner::Space {
        profile: profile.clone(),
        space: if space.as_str() == "default-space" {
            SpaceRef::Default
        } else {
            SpaceRef::Space(space.clone())
        },
    };
    let profile_of = |owner: &Owner| match owner {
        Owner::App => None,
        Owner::Profile(p) | Owner::Space { profile: p, .. } => Some(p.clone()),
    };
    let mut ended = Vec::new();
    for row in &rows {
        if row.dormant || row.owner.scope() != target {
            continue;
        }
        let Some(cursor) = cursors.iter().find(|c| c.claim.as_ref() == Some(&row.id)) else {
            continue;
        };
        if cursors::owner(db, &row.owner)?.as_ref() != Some(cursor.key.owner()) {
            continue;
        }
        let lineage = cursor.key.lineage().to_owned();
        let same = |other: &str| pin_identity::local_lineages_equal(other, &lineage);
        // 2. Nothing of the lineage lives in the source scope.
        if rows
            .iter()
            .any(|r| r.owner.scope() == source && same(r.lineage.as_str()))
            || held.iter().any(|pin| same(&pin.pin_uuid))
        {
            continue;
        }
        // The source owners whose Pins this target owner gathers.
        let owners: Vec<Owner> = match (source, target) {
            (Scope::App, _) => vec![Owner::App],
            (Scope::Profile, Scope::App) => profiles.iter().cloned().map(Owner::Profile).collect(),
            (Scope::Space, Scope::App) => spaces.iter().map(|(s, p)| space_owner(s, p)).collect(),
            (Scope::Space, Scope::Profile) => spaces
                .iter()
                .filter(|(_, p)| profile_of(&row.owner).as_ref() == Some(p))
                .map(|(s, p)| space_owner(s, p))
                .collect(),
            (Scope::Profile, Scope::Space) => profile_of(&row.owner)
                .map(Owner::Profile)
                .into_iter()
                .collect(),
            _ => vec![],
        };
        if owners.is_empty() {
            continue;
        }
        // The backup's own identity has no arrival newer than its claim.
        let mut deleted = !newer(db, &birthday, &cursor.key, cursor_version(db, &cursor.key)?)?;
        let mut source_keys = Vec::new();
        for owner in &owners {
            if !deleted {
                break;
            }
            let Some(wire) = cursors::owner(db, owner)? else {
                deleted = false;
                break;
            };
            let key = Key::new(lineage.clone(), wire).map_err(|_| Error::InvalidData)?;
            deleted = deleted_identity(db, &birthday, &key)? == Some(true);
            source_keys.push(key);
        }
        // 5. The copies under the account's owners that this device does
        // not have are proven dead by their remote deaths.
        for owner in &unmapped {
            if !deleted {
                break;
            }
            let key = Key::new(lineage.clone(), owner.clone()).map_err(|_| Error::InvalidData)?;
            deleted = match deleted_identity(db, &birthday, &key)? {
                Some(dead) => dead,
                None => standing_death(db, &birthday, &key)?,
            };
        }
        // No other live cursor of the lineage under a source-scope owner.
        if !deleted
            || cursors.iter().any(|c| {
                same(c.key.lineage())
                    && c.key != cursor.key
                    && !source_keys.contains(&c.key)
                    && c.claim.is_some()
                    && rows
                        .iter()
                        .any(|r| Some(&r.id) == c.claim.as_ref() && r.owner.scope() == source)
            })
        {
            continue;
        }
        ended.push(row.id.clone());
    }
    let shapes: Vec<_> = rows
        .iter()
        .map(|r| {
            (
                r.id.clone(),
                r.partner.clone(),
                r.unit.as_ref().map(|(anchor, _)| anchor.clone()),
            )
        })
        .collect();
    whole_splits(&shapes, &mut ended);
    Ok(ended)
}

fn tag(key: &Key) -> Result<String, Error> {
    phi_core::sync::prepared::EntityKey {
        kind: phi_core::projection::Kind::Pin,
        identity: key.encode(),
    }
    .tag()
    .map_err(|_| Error::InvalidData)
}
fn cursor_version(db: &Connection, key: &Key) -> Result<i64, Error> {
    Ok(db
        .query_row(
            "SELECT server_version FROM entity_cursors WHERE kind=4 AND identity=?",
            [key.encode()],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or(0))
}
/// Whether the raw ledger of the current birthday holds any arrival of the
/// identity's tag newer than `version`, live or tombstone, readable or not,
/// whatever its disposition: a later state of the identity that this store
/// has not landed.
fn newer(db: &Connection, birthday: &str, key: &Key, version: i64) -> Result<bool, Error> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM unreadable_arrivals WHERE birthday=? AND tag_hash=? AND server_version>?)",
        params![birthday, tag(key)?, version],
        |r| r.get(0),
    )?)
}
/// The deleted identity of `key` (form (a) of a death): `None` without a
/// cursor, otherwise whether the cursor is unclaimed, owes no inbound work, is
/// deleted or pending deletion, and has no newer arrival of its tag (a
/// re-creation or a later version this store holds but has not landed).
fn deleted_identity(db: &Connection, birthday: &str, key: &Key) -> Result<Option<bool>, Error> {
    let cursor: Option<(bool, i64)> = db
        .query_row(
            "SELECT local_claim IS NULL AND pending_inbound IS NULL AND (deleted_at_ms IS NOT NULL OR pending_delete=1),server_version FROM entity_cursors WHERE kind=4 AND identity=?",
            [key.encode()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((dead, version)) = cursor else {
        return Ok(None);
    };
    Ok(Some(dead && !newer(db, birthday, key, version)?))
}
/// A standing tag-only death of `key` (form (b), the LJ-1 representation of
/// the death of an identity never seen here), with the evidence rule of the
/// landing that identifies it: the `unmatched_tombstones` row of the current
/// birthday at a published version, its own tombstone arrival of that
/// birthday and version still held unmatched (reason 5, disposition 3), and no
/// arrival of the tag at a newer version.
fn standing_death(db: &Connection, birthday: &str, key: &Key) -> Result<bool, Error> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM unmatched_tombstones u WHERE u.birthday=?1 AND u.tag_hash=?2 AND u.server_version>0 AND EXISTS(SELECT 1 FROM unreadable_arrivals a WHERE a.birthday=u.birthday AND a.tag_hash=u.tag_hash AND a.server_version=u.server_version AND a.reason=5 AND a.disposition=3) AND NOT EXISTS(SELECT 1 FROM unreadable_arrivals n WHERE n.birthday=u.birthday AND n.tag_hash=u.tag_hash AND n.server_version>u.server_version))",
        params![birthday, tag(key)?],
        |r| r.get(0),
    )?)
}
/// A split ends (or is kept) whole: each listed row whose split mates (its
/// partner, the rows naming it as partner, the members of its unit) are not
/// all listed leaves the list, until nothing changes.
pub(in crate::data) fn whole_splits(
    rows: &[(LocalTabId, Option<LocalTabId>, Option<LocalTabId>)],
    listed: &mut Vec<LocalTabId>,
) {
    loop {
        let before = listed.len();
        let set: BTreeSet<LocalTabId> = listed.iter().cloned().collect();
        listed.retain(|id| {
            let Some((_, partner, anchor)) = rows.iter().find(|(r, _, _)| r == id) else {
                return false;
            };
            rows.iter().all(|(other, other_partner, other_anchor)| {
                let mate = other != id
                    && (partner.as_ref() == Some(other)
                        || other_partner.as_ref() == Some(id)
                        || (anchor.is_some() && other_anchor == anchor)
                        || other_anchor.as_ref() == Some(id));
                !mate || set.contains(other)
            })
        });
        if listed.len() == before {
            return;
        }
    }
}

/// The highest logical stamp that the ended backups' claims have seen: the
/// floor of the deletion stamp that the caller reserves.
pub(in crate::data) fn floor(db: &Connection, ended: &[LocalTabId]) -> Result<i64, Error> {
    Ok(cursors::read(db)?
        .iter()
        .filter(|c| c.claim.as_ref().is_some_and(|id| ended.contains(id)))
        .map(|c| c.high)
        .max()
        .unwrap_or(0))
}

/// Ends `ended` as local deletions with the reserved `stamp`: each claim
/// becomes the pending deletion of its wire identity with a kind-24 record,
/// exactly as `DeletePin` leaves it, and the backup row and its images leave.
pub(in crate::data) fn end(
    db: &Connection,
    ended: &[LocalTabId],
    stamp: i64,
    date: LocalTimestamp,
) -> Result<(), Error> {
    let rows = read(db)?;
    let wall = date
        .to_wire_milliseconds(MillisecondRounding::NearestTiesAwayFromZero)
        .map_err(|_| Error::Clock)?;
    let revision = header(db)?.0.checked_add(1).ok_or(Error::Exhausted)?;
    for id in ended {
        let row = rows
            .iter()
            .find(|r| &r.id == id)
            .ok_or(Error::InvalidData)?;
        cursors::delete(db, row, stamp, wall, date, revision)?;
        db.execute("DELETE FROM tab_assets WHERE tab_id=?", [id.as_str()])?;
        db.execute(
            "DELETE FROM tab_rows WHERE local_id=? AND row_kind=3",
            [id.as_str()],
        )?;
    }
    Ok(())
}
