//! Late death propagation (review R-g2-8, acceptor's ruling 2026-11-10;
//! sync-design.md "Late deaths of converted Pins"). After a page lands a late
//! remote death on the backup of a converted source, the converted target
//! copy of the actual scope is removed by an ordinary stamped local deletion,
//! so the user's deletion is not undone when a peer adopts the scope choice.
//! Only the dead copy is removed: its split partner copy keeps its complete
//! projection and the native-parity wait (no fabricated unlink) and becomes a
//! death-matched survivor once the tombstone is accepted. A copy that owes an
//! unpublished local edit keeps that edit and is not deleted. The step runs
//! after the page in its own lifecycle commit, with a decision stamp reserved
//! from the control clock; it is idempotent because the condition is
//! recomputed from durable state.
use super::*;
use phi_core::pin_identity::{self, Key};

#[derive(Clone, Debug, Eq, PartialEq)]
pub(in crate::data) struct Candidate {
    pub target: LocalTabId,
    pub owner: Owner,
    pub floor: i64,
}

fn published(db: &Connection, claim: &LocalTabId) -> Result<Option<Key>, Error> {
    let found: Option<Vec<u8>> = db
        .query_row(
            "SELECT identity FROM entity_cursors WHERE kind=4 AND local_claim=? AND server_id IS NOT NULL AND server_version>0 AND pending_delete=0 AND pending_outbound IS NULL AND pending_inbound IS NULL AND pending_owner_uuid IS NULL AND pending_tombstone=0",
            [claim.as_str()],
            |r| r.get(0),
        )
        .optional()?;
    found
        .map(|raw| Key::decode(&raw).map_err(|_| Error::InvalidData))
        .transpose()
}
fn remotely_dead(db: &Connection, key: &Key) -> Result<bool, Error> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=4 AND identity=? AND local_claim IS NULL AND server_id IS NOT NULL AND server_version>0 AND (server_payload IS NULL OR length(server_payload)=0) AND deleted_at_ms IS NOT NULL AND pending_delete=0)",
        [key.encode()],
        |r| r.get(0),
    )?)
}
fn busy(db: &Connection, key: &Key) -> Result<bool, Error> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM prepared_commits c JOIN prepared_batches b ON b.batch_uuid=c.batch_uuid WHERE c.kind=4 AND c.identity=?1 AND b.status IN(0,1,3)) OR EXISTS(SELECT 1 FROM prepared_dependencies d JOIN prepared_batches b ON b.batch_uuid=d.batch_uuid WHERE d.dependency_kind=4 AND d.dependency_identity=?1 AND b.status IN(0,1,3))",
        [key.encode()],
        |r| r.get(0),
    )?)
}

/// Converted target copies of the stable actual scope whose every recorded
/// source identity has since died remotely (its backup retired by the death
/// transaction). A copy with an owed local edit, a request in flight, an
/// unpublished association, or a partner with pending split intent is left
/// alone.
/// Review R-g2-12 (acceptor's ruling 2026-11-10): the edit-wins reference is
/// this replica's latest received version of the source, the newest
/// decryptable live arrival of the source's tag below its death version in
/// the raw ledger (merged into the copy or still held). Raw arrival rows are
/// kept until sync retirement (cleanup or reset) deletes the ledger; `None`
/// when no such row exists or none opens under the current domain key (for
/// example this replica's own accepted write, which leaves no arrival row),
/// and the caller then falls back to the conversion-time stamps.
fn received_reference(
    db: &Connection,
    key: &phi_core::keys::SymmetricKey,
    source: &Key,
) -> Result<Option<i64>, Error> {
    let death: Option<i64> = db
        .query_row(
            "SELECT server_version FROM entity_cursors WHERE kind=4 AND identity=?",
            [source.encode()],
            |r| r.get(0),
        )
        .optional()?;
    let Some(death) = death else {
        return Ok(None);
    };
    let tag = phi_core::sync::prepared::EntityKey {
        kind: phi_core::projection::Kind::Pin,
        identity: source.encode(),
    }
    .tag()
    .map_err(|_| Error::InvalidData)?;
    let mut q = db.prepare(
        "SELECT envelope FROM unreadable_arrivals WHERE tag_hash=? AND reason=3 AND server_version<? ORDER BY server_version DESC",
    )?;
    let mut rows = q.query(params![tag, death])?;
    while let Some(row) = rows.next()? {
        for entry in crate::data::sync::arrivals::decode(&row.get::<_, Vec<u8>>(0)?)? {
            if entry.deleted {
                continue;
            }
            let Ok(plain) = phi_core::keys::open_symmetric(&entry.ciphertext, key) else {
                continue;
            };
            let Ok(entity) = wire::PhiEntity::decode(plain.expose()) else {
                continue;
            };
            let Some(wire::EntityKind::PinTab(pin)) = &entity.kind else {
                continue;
            };
            if Key::from_entity(pin).is_ok_and(|k| &k == source) {
                return Ok(Some(crate::data::scope_conversion::field_floor(&entity)));
            }
        }
    }
    Ok(None)
}

pub(in crate::data) fn candidates(
    db: &Connection,
    domain: &phi_core::keys::SymmetricKey,
) -> Result<Vec<Candidate>, Error> {
    let (view, _) = header(db)?;
    let Some((active, _)) = page::page_scope(db, view)? else {
        return Ok(vec![]);
    };
    if !db.query_row(
        "SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE kind=31)",
        [],
        |r| r.get::<_, bool>(0),
    )? {
        return Ok(vec![]);
    }
    let rows = read(db)?;
    let links = crate::data::scope_conversion::links(db)?;
    let identities = crate::data::scope_conversion::source_identities(db)?;
    let floor = rows
        .iter()
        .flat_map(|r| {
            [
                r.stamp,
                r.intent.max_stamp().unwrap_or(0),
                r.rank.as_ref().map_or(0, |v| v.stamp()),
            ]
        })
        .chain(cursors::read(db)?.iter().map(|c| c.high))
        .max()
        .unwrap_or(0);
    let mut out = Vec::new();
    for (target, sources) in &links {
        let Some(row) = rows.iter().find(|r| &r.id == target) else {
            continue;
        };
        if row.dormant || row.owner.scope() != active || !row.intent.is_empty() {
            continue;
        }
        if sources.is_empty() || out.iter().any(|c: &Candidate| &c.target == target) {
            continue;
        }
        let mut dead = true;
        let mut converted_floor = 0;
        for source in sources {
            if rows.iter().any(|r| &r.id == source) {
                dead = false;
                break;
            }
            match identities.get(source) {
                Some((key, floor)) if remotely_dead(db, key)? => {
                    let reference = received_reference(db, domain, key)?.unwrap_or(*floor);
                    converted_floor = converted_floor.max(reference);
                }
                _ => {
                    dead = false;
                    break;
                }
            }
        }
        if !dead {
            continue;
        }
        let Some(key) = published(db, target)? else {
            continue;
        };
        // Only an edit of the copy strictly newer than every source version
        // this replica received before the death wins; a peer's edit of the
        // source merged into the copy as a late update does not (R-g2-12).
        let cursors = cursors::read(db)?;
        let Some(cursor) = cursors.iter().find(|c| c.key == key) else {
            continue;
        };
        let current = match arrivals::project(db, &rows, &cursors, row, cursor) {
            Ok(seed) => crate::data::scope_conversion::field_floor(seed.entity()),
            Err(Error::UnsupportedState) => continue,
            Err(error) => return Err(error),
        };
        if current > converted_floor {
            continue;
        }
        if busy(db, &key)? {
            continue;
        }
        if let Some(partner) = &row.partner {
            let Some(p) = rows.iter().find(|r| &r.id == partner) else {
                continue;
            };
            if p.intent
                .get(phi_core::local_intent::Field::SplitPartner)
                .is_some()
            {
                continue;
            }
            let Some(pkey) = published(db, partner)? else {
                continue;
            };
            if busy(db, &pkey)? {
                continue;
            }
        }
        out.push(Candidate {
            target: target.clone(),
            owner: row.owner.clone(),
            floor,
        });
    }
    Ok(out)
}

/// Removes exactly the candidate's copy inside the caller's transaction.
/// Returns false (writing nothing) when it is no longer a candidate.
pub(in crate::data) fn apply(
    db: &Connection,
    candidate: &Candidate,
    domain: &phi_core::keys::SymmetricKey,
    stamp: i64,
    date: LocalTimestamp,
    revision: i64,
) -> Result<bool, Error> {
    if !candidates(db, domain)?
        .iter()
        .any(|c| c.target == candidate.target)
    {
        return Ok(false);
    }
    let rows = read(db)?;
    let cursors = cursors::read(db)?;
    let row = rows
        .iter()
        .find(|r| r.id == candidate.target)
        .ok_or(Error::InvalidData)?;
    // Wider splits (slice 4): the dead copy leaves its split of three or four
    // panes first and the rest re-forms exactly as landing re-forms it
    // (`pins::reform_unit`): three stay a unit, two or one become solos with
    // their layout cleared. Membership is local under the local-only wire, so
    // no split intent is written; the copy is then deleted as a solo.
    if let Some((anchor, _)) = &row.unit {
        let mut members: Vec<_> = rows
            .iter()
            .filter(|r| r.unit.as_ref().is_some_and(|(a, _)| a == anchor))
            .collect();
        members.sort_by_key(|r| r.unit.as_ref().map(|(_, slot)| *slot));
        let ids: Vec<_> = members.iter().map(|r| r.id.clone()).collect();
        let reformed = pins::reform_unit(&ids, |id| id == &row.id);
        for member in &members {
            let next = reformed
                .iter()
                .find(|(id, _)| id == &member.id)
                .and_then(|(_, unit)| unit.clone());
            if member.unit != next {
                db.execute(
                    "UPDATE tab_rows SET split_anchor=NULL,split_slot=NULL WHERE local_id=?",
                    [member.id.as_str()],
                )?;
            }
        }
        for (id, unit) in &reformed {
            let old = members
                .iter()
                .find(|r| &r.id == id)
                .and_then(|r| r.unit.clone());
            if old != *unit {
                db.execute(
                    "UPDATE tab_rows SET split_anchor=?,split_slot=?,layout=CASE WHEN ? THEN NULL ELSE layout END,revision=? WHERE local_id=?",
                    params![
                        unit.as_ref().map(|(a, _)| a.as_str()),
                        unit.as_ref().map(|(_, s)| i64::from(*s)),
                        unit.is_none(),
                        revision,
                        id.as_str()
                    ],
                )?;
                if unit.is_none() {
                    row_icons::clear_split(db, id)?;
                }
            }
        }
    }
    let target_key = cursors
        .iter()
        .find(|c| c.claim.as_ref() == Some(&row.id))
        .map(|c| c.key.clone())
        .ok_or(Error::InvalidData)?;
    if let Some(partner) = &row.partner {
        // The survivor keeps its complete current projection (still naming
        // the removed copy) and replaces the physical link with the wait, as
        // the remote-death transaction does; no unlink register is authored.
        let p = rows
            .iter()
            .find(|r| &r.id == partner)
            .ok_or(Error::InvalidData)?;
        let cursor = cursors
            .iter()
            .find(|c| c.claim.as_ref() == Some(partner))
            .ok_or(Error::InvalidData)?;
        let projected = arrivals::project(db, &rows, &cursors, p, cursor)?;
        let Some(wire::EntityKind::PinTab(pin)) = &projected.entity().kind else {
            return Err(Error::InvalidData);
        };
        let lineage = pin_identity::local_lineage_key(wire::value(&pin.split_partner_uuid).str());
        if !pin_identity::local_lineages_equal(&lineage, target_key.lineage()) {
            return Ok(false);
        }
        let server: Option<Vec<u8>> = db.query_row(
            "SELECT server_payload FROM entity_cursors WHERE kind=4 AND identity=?",
            [cursor.key.encode()],
            |r| r.get(0),
        )?;
        let raw = projected.payload();
        let outbound = server
            .as_ref()
            .map(|s| page::equivalent(s, raw))
            .transpose()?
            .is_none_or(|same| !same)
            .then_some(raw);
        db.execute("UPDATE entity_cursors SET reconciled_payload=?,reconciled_provenance=3,pending_outbound=?,pending_partner_lineage=? WHERE kind=4 AND identity=?",params![raw,outbound,lineage.as_bytes(),cursor.key.encode()])?;
        db.execute(
            "UPDATE tab_rows SET split_partner=NULL,layout=NULL,revision=? WHERE local_id=?",
            params![revision, partner.as_str()],
        )?;
        row_icons::clear_split(db, partner)?;
    }
    let rows = read(db)?;
    let actual = row.owner.scope();
    let geometry: Vec<_> = rows
        .iter()
        .map(|r| pins::Row {
            id: r.id.clone(),
            lineage: r.lineage.clone(),
            owner: r.owner.clone(),
            dormant: r.dormant,
            index: r.index,
            split_partner: r.partner.clone(),
            split_unit: r.unit.clone(),
            rank: r.rank.clone(),
        })
        .collect();
    let snapshot = pins::Snapshot::new(&geometry, actual).map_err(|_| Error::InvalidData)?;
    let plan = pins::plan_delete_single(&snapshot, &candidate.owner, &candidate.target)
        .map_err(|_| Error::InvalidData)?;
    apply_delete(db, &plan, stamp, date, revision, |_| Ok(()))?;
    Ok(true)
}

impl Store<'_, '_> {
    /// Runs the late death propagation for every current candidate, each in
    /// its own lifecycle commit after a rolled-back recheck, with a decision
    /// stamp reserved above the overwritten floor. Returns how many copies
    /// were removed.
    pub(in crate::data) fn propagate_late_deaths(
        &mut self,
        date: LocalTimestamp,
        domain: &phi_core::keys::SymmetricKey,
    ) -> Result<usize, Error> {
        let wall = date
            .to_wire_milliseconds(phi_core::timestamp::MillisecondRounding::NearestTiesAwayFromZero)
            .map_err(|_| Error::Clock)?;
        let mut removed = 0;
        #[cfg(test)]
        let failure = self.failure;
        for candidate in candidates(&self.db, domain)? {
            let stamp = self.control.reserve(wall, candidate.floor)?;
            let mut applied = false;
            // A death of a converted source reaches its converted copy.
            self.commit_lifecycle_as(
                read::PIN_LANDING,
                |db| {
                    let revision = header(db)?.0.checked_add(1).ok_or(Error::Exhausted)?;
                    applied = apply(db, &candidate, domain, stamp, date, revision)?;
                    #[cfg(test)]
                    crate::data::tests::fail(
                        failure,
                        crate::data::tests::Failure::LateDeathPropagation,
                    )?;
                    if !applied {
                        return Err(Error::Busy);
                    }
                    Ok(())
                },
                |_| Ok(()),
            )
            .or_else(|e| {
                if !applied && e == Error::Busy {
                    Ok(())
                } else {
                    Err(e)
                }
            })?;
            removed += usize::from(applied);
        }
        Ok(removed)
    }
}
