//! Kept backups of another scope (2026-11-30). The rule is the implementer's
//! design under the coordinator's rulings on the owner's decisions of
//! 2026-11-25 (option B: what a device kept after a cleanup is matched to the
//! account's copies by itself; Pins are merged by their content; "合成一个";
//! first block sync as little as possible, then keep the user's data).
//!
//! A cleanup keeps each claimed Pin row with its last synced projection as
//! the row's seed and drops its cursor (`retain_cleanup_seeds`), in every
//! scope. So the backups that an earlier change of the Pin scope left become
//! rows of another scope without a sync identity, and after a merge the
//! account's copies of those identities are held as raw input of another
//! scope. When a choice into that scope is pending, the conversion cannot
//! represent a backup without a cursor at the identity of a held copy: it
//! waited on `LocalRecovery` until a Cancel or a replace.
//!
//! Before the follower applies such a choice, each kept backup of the target
//! scope (a live row of that scope with no cursor) meets the newest held live
//! copy of its identity (the seed's key, else its own lineage):
//!
//! - equal content by the widening merge's comparison (slice S4: title and
//!   URL, the split partner's lineage, the layout, the row class; data of the
//!   device is not compared): the backup claims the account's identity, as
//!   option B's match does in the active scope, and the copy is consumed;
//! - only the account changed since the seed (the backup equals its seed):
//!   the backup goes, and the account's copy lands after the choice applies;
//! - otherwise (the backup changed here, or has no seed): both are kept; the
//!   backup becomes a Pin of its own at `kept_copy_lineage`, as slice S6k
//!   keeps a changed row, and the copy lands at its identity.
//!
//! A split pair is judged whole: both halves must be such backups with held
//! copies, and the group takes one fate. A held death at the identity of a
//! solo or a pair half is slice S6k's rule (`kept_deaths::plan_scoped`).
//!
//! A split of three or four panes (2026-12-01) is judged whole as well: every
//! member must be such a backup that meets either a held live copy or a held
//! death of its identity. The comparison adds the member list (the members'
//! identities in pane order against the list that a copy or a seed states)
//! and takes a split's layout from its first member, as the landing does.
//! Equal: only when every member meets an equal copy, all claim. Unchanged
//! since their seeds: the members go, a death becomes the ordinary deleted
//! cursor (S6k's rule for a unit) and a copy lands after the choice applies.
//! Otherwise the unit is kept at new lineages (`kept_copy_lineage`) and
//! states its new member list (`SplitPanes`) and layout as intents, and a
//! death becomes the deleted cursor.
//!
//! Rows a repair case's gate meets and identities that a cursor, a request
//! or a rejection holds are left as they are.
use super::kept_deaths::{
    Death, KeptFate, differs, differs_split, held_death, kept_fate, land_death, occupied_locally,
};
use super::*;
use phi_core::{
    ids::StoreId,
    pin_identity::{self, Key, Seed},
    pins::Scope,
    split_wire,
    wire::{self, EntityKind},
};

/// The newest held live copy of an identity and the older held versions of
/// its tag.
#[derive(Clone, Debug, Eq, PartialEq)]
struct Copy {
    birthday: String,
    tag: String,
    server: String,
    version: i64,
    plaintext: Vec<u8>,
    older: Vec<(String, i64)>,
}

/// What a backup's identity meets: the account's held live copy, or (only
/// for a member of a split of three or four panes) its held death.
#[derive(Clone, Debug, Eq, PartialEq)]
enum Meets {
    Copy(Copy),
    Death(Death),
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Member {
    row: LocalTabId,
    key: Key,
    meets: Meets,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum Fate {
    /// Equal content: the backups claim the account's copies.
    Claimed,
    /// Only the account changed: the backups go, the copies land later.
    Removed,
    /// The content that the backups would keep already stands here.
    AlreadyThere,
    /// Both kept: each backup's new lineage and intents.
    Kept(Vec<(PinLineage, Intents)>),
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Group {
    members: Vec<Member>,
    fate: Fate,
}

/// What the owner would decide now, a function of the stored state alone.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(in crate::data) struct Plan {
    groups: Vec<Group>,
}

impl Plan {
    pub(in crate::data) fn is_empty(&self) -> bool {
        self.groups.is_empty()
    }
}

/// The held live copies by identity: the newest held version of each, with
/// the older held versions of its tag. A copy whose tag has a newer raw
/// entry (a death, an unreadable or contradictory version) is left out.
fn held_copies(db: &Connection) -> Result<BTreeMap<Key, Copy>, Error> {
    let snapshot = match crate::data::pin_scope::input::complete(db) {
        Ok(snapshot) => snapshot,
        Err(Error::UnsupportedState) => return Ok(BTreeMap::new()),
        Err(error) => return Err(error),
    };
    let Some((birthday, _)) = snapshot.account()? else {
        return Ok(BTreeMap::new());
    };
    let (revision, sequence) = header(db)?;
    let store = store_id(db)?;
    let view = StoreRevision::new(revision).map_err(|_| Error::InvalidData)?;
    let next = sequence.checked_add(1).ok_or(Error::Exhausted)?;
    let mut out: BTreeMap<Key, Copy> = BTreeMap::new();
    for (incoming, plaintext) in snapshot.sources(store, view, next)? {
        let seed = Seed::new(plaintext.clone()).map_err(|_| Error::InvalidData)?;
        let key = seed.key().clone();
        match out.get_mut(&key) {
            Some(copy) if copy.version > incoming.version => {
                copy.older.push((incoming.id, incoming.version));
            }
            Some(copy) => {
                let old = (copy.server.clone(), copy.version);
                copy.older.push(old);
                copy.server = incoming.id;
                copy.version = incoming.version;
                copy.plaintext = plaintext;
                copy.tag = incoming.tag;
            }
            None => {
                out.insert(
                    key,
                    Copy {
                        birthday: birthday.clone(),
                        tag: incoming.tag,
                        server: incoming.id,
                        version: incoming.version,
                        plaintext,
                        older: Vec::new(),
                    },
                );
            }
        }
    }
    let mut kept = BTreeMap::new();
    for (key, copy) in out {
        let newer: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM unreadable_arrivals WHERE birthday=? AND tag_hash=? AND server_version>?)",
            params![copy.birthday, copy.tag, copy.version],
            |r| r.get(0),
        )?;
        if !newer {
            kept.insert(key, copy);
        }
    }
    Ok(kept)
}

fn copy_pin(copy: &Copy) -> Result<wire::PinTabEntity, Error> {
    match wire::PhiEntity::decode(&copy.plaintext)
        .map_err(|_| Error::InvalidData)?
        .kind
    {
        Some(EntityKind::PinTab(pin)) => Ok(pin),
        _ => Err(Error::InvalidData),
    }
}

/// The decision for every kept backup of `target` that a held live copy of
/// its identity meets.
pub(in crate::data) fn plan(db: &Connection, target: Scope) -> Result<Plan, Error> {
    if !db.query_row(
        "SELECT EXISTS(SELECT 1 FROM unreadable_arrivals WHERE inferred_kind=4 AND reason=3 AND disposition=0) OR EXISTS(SELECT 1 FROM unmatched_tombstones)",
        [],
        |r| r.get::<_, bool>(0),
    )? {
        return Ok(Plan::default());
    }
    let copies = held_copies(db)?;
    let (revision, _) = header(db)?;
    let rows = read(db)?;
    let cursors = cursors::read(db)?;
    let gates = crate::data::repairs::load(db, revision)?;
    let mut candidates: BTreeMap<LocalTabId, Member> = BTreeMap::new();
    for row in &rows {
        if row.dormant
            || row.owner.scope() != target
            || row.unit.is_some()
            || !owner_available(db, &row.owner)?
        {
            continue;
        }
        if let Some(seed) = &row.seed
            && !split_wire::pane_lineages(&kept_deaths::seed_pin(seed)?.split_pane_uuids).is_empty()
        {
            continue;
        }
        let Some(own) = cursors::unclaimed_key(db, &rows, &cursors, row)? else {
            continue;
        };
        let Some((key, copy)) = copies.iter().find(|(key, _)| cursors::occupies(key, &own)) else {
            continue;
        };
        if occupied_locally(db, key)?
            || gates
                .footprint(std::slice::from_ref(&row.id), std::slice::from_ref(key))
                .is_some()
        {
            continue;
        }
        candidates.insert(
            row.id.clone(),
            Member {
                row: row.id.clone(),
                key: key.clone(),
                meets: Meets::Copy(copy.clone()),
            },
        );
    }
    let by_id: BTreeMap<_, _> = rows.iter().map(|r| (&r.id, r)).collect();
    let store = store_id(db)?;
    let mut done = BTreeSet::new();
    let mut groups = Vec::new();
    for (id, first) in &candidates {
        if done.contains(id) {
            continue;
        }
        let row = by_id.get(id).ok_or(Error::InvalidData)?;
        let mut members = vec![first.clone()];
        if let Some(partner) = &row.partner {
            // A pair is judged whole: its other half must be a candidate too.
            let Some(other) = candidates.get(partner) else {
                continue;
            };
            let back = by_id.get(partner).ok_or(Error::InvalidData)?;
            if back.partner.as_ref() != Some(id) {
                continue;
            }
            members.push(other.clone());
        }
        for member in &members {
            done.insert(member.row.clone());
        }
        let partner_lineage = |member: &Member| -> Option<String> {
            let row = by_id.get(&member.row)?;
            let partner = row.partner.as_ref()?;
            members
                .iter()
                .find(|m| &m.row == partner)
                .map(|p| pin_identity::local_lineage_key(p.key.lineage()))
        };
        let mut equal = true;
        let mut changed_here = false;
        for member in &members {
            let row = by_id.get(&member.row).ok_or(Error::InvalidData)?;
            let partner = partner_lineage(member);
            let Meets::Copy(copy) = &member.meets else {
                return Err(Error::InvalidData);
            };
            equal &= !differs(db, row, partner.clone(), &copy_pin(copy)?)?;
            changed_here |= match &row.seed {
                Some(seed) => differs(db, row, partner, kept_deaths::seed_pin(seed)?)?,
                None => true,
            };
        }
        let fate = if equal {
            Fate::Claimed
        } else if !changed_here {
            Fate::Removed
        } else {
            let pairs: Vec<(LocalTabId, Key)> = members
                .iter()
                .map(|m| (m.row.clone(), m.key.clone()))
                .collect();
            match kept_fate(db, &rows, &cursors, store, &pairs, false)? {
                Some(KeptFate::AlreadyThere) => Fate::AlreadyThere,
                Some(KeptFate::Kept(kept)) => Fate::Kept(kept),
                None => continue,
            }
        };
        groups.push(Group { members, fate });
    }
    for group in units(db, target, &rows, &cursors, &copies, &gates, store)? {
        groups.push(group);
    }
    Ok(Plan { groups })
}

/// Slice S6k's rule for a split of three or four panes in the stable scope
/// (2026-12-01): the splits of the actual scope whose members have no sync
/// identity and meet held deaths (or held copies) of their identities, as a
/// cleanup and a merge leave them, judged whole as before a choice applies.
/// Empty while a choice is pending.
pub(in crate::data) fn plan_stable_units(db: &Connection) -> Result<Plan, Error> {
    if !db.query_row(
        "SELECT EXISTS(SELECT 1 FROM unmatched_tombstones)",
        [],
        |r| r.get::<_, bool>(0),
    )? {
        return Ok(Plan::default());
    }
    let (revision, _) = header(db)?;
    let active = match scope(db, revision) {
        Ok(Some((stable, _))) => stable,
        Ok(None) | Err(Error::UnsupportedState) => return Ok(Plan::default()),
        Err(error) => return Err(error),
    };
    let copies = held_copies(db)?;
    let rows = read(db)?;
    let cursors = cursors::read(db)?;
    let gates = crate::data::repairs::load(db, revision)?;
    Ok(Plan {
        groups: units(db, active, &rows, &cursors, &copies, &gates, store_id(db)?)?,
    })
}

fn store_id(db: &Connection) -> Result<StoreId, Error> {
    let store: Vec<u8> = db.query_row(
        "SELECT store_uuid FROM store_meta WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    Ok(StoreId::from_bytes(
        store.try_into().map_err(|_| Error::InvalidData)?,
    ))
}

/// The decision for every split of three or four panes of `target` whose
/// members are all kept backups that meet a held copy or a held death.
fn units(
    db: &Connection,
    target: Scope,
    rows: &[Row],
    cursors: &[cursors::Cursor],
    copies: &BTreeMap<Key, Copy>,
    gates: &crate::data::repairs::Gates,
    store: StoreId,
) -> Result<Vec<Group>, Error> {
    let mut units: BTreeMap<&LocalTabId, Vec<(u8, &Row)>> = BTreeMap::new();
    for row in rows {
        if let Some((anchor, slot)) = &row.unit {
            units.entry(anchor).or_default().push((*slot, row));
        }
    }
    let mut groups = Vec::new();
    'units: for (_, mut slots) in units {
        slots.sort_by_key(|(slot, _)| *slot);
        let mut members = Vec::new();
        for (_, row) in &slots {
            if row.dormant || row.owner.scope() != target || !owner_available(db, &row.owner)? {
                continue 'units;
            }
            let Some(own) = cursors::unclaimed_key(db, rows, cursors, row)? else {
                continue 'units;
            };
            let meets = match copies.iter().find(|(key, _)| cursors::occupies(key, &own)) {
                Some((key, copy)) => (key.clone(), Meets::Copy(copy.clone())),
                None => match held_death(db, &own)? {
                    Some(death) => (own, Meets::Death(death)),
                    None => continue 'units,
                },
            };
            if occupied_locally(db, &meets.0)? {
                continue 'units;
            }
            members.push(Member {
                row: row.id.clone(),
                key: meets.0,
                meets: meets.1,
            });
        }
        let ids: Vec<_> = members.iter().map(|m| m.row.clone()).collect();
        let keys: Vec<_> = members.iter().map(|m| m.key.clone()).collect();
        if gates.footprint(&ids, &keys).is_some() {
            continue;
        }
        let lineages: Vec<String> = keys
            .iter()
            .map(|k| pin_identity::local_lineage_key(k.lineage()))
            .collect();
        // A split's layout is its first member's, as the landing decides it.
        let first = slots[0].1;
        let mine = (
            kept_deaths::wire_form(kept_deaths::layout(db, &first.id)?.as_deref()),
            lineages.clone(),
        );
        let stated = |pins: &[Option<&wire::PinTabEntity>], n: usize| {
            let own = pins[n]?;
            let decider = split_wire::split_members(own)
                .first()
                .and_then(|anchor| lineages.iter().position(|l| l == anchor))
                .and_then(|a| pins[a])
                .unwrap_or(own);
            Some((
                kept_deaths::wire_form(Some(wire::value(&decider.split_layout).str())),
                split_wire::pane_lineages(&own.split_pane_uuids),
            ))
        };
        let copy_pins: Vec<Option<wire::PinTabEntity>> = members
            .iter()
            .map(|m| match &m.meets {
                Meets::Copy(copy) => copy_pin(copy).map(Some),
                Meets::Death(_) => Ok(None),
            })
            .collect::<Result<_, _>>()?;
        let copy_refs: Vec<Option<&wire::PinTabEntity>> =
            copy_pins.iter().map(Option::as_ref).collect();
        let seed_refs: Vec<Option<&wire::PinTabEntity>> = slots
            .iter()
            .map(|(_, row)| row.seed.as_ref().map(kept_deaths::seed_pin).transpose())
            .collect::<Result<_, _>>()?;
        let mut equal = true;
        let mut changed_here = false;
        for (n, (_, row)) in slots.iter().enumerate() {
            equal &= match (copy_refs[n], stated(&copy_refs, n)) {
                (Some(copy), Some(theirs)) => {
                    !differs_split(row, None, mine.clone(), copy, theirs)?
                }
                _ => false,
            };
            changed_here |= match (seed_refs[n], stated(&seed_refs, n)) {
                (Some(seed), Some(was)) => differs_split(row, None, mine.clone(), seed, was)?,
                _ => true,
            };
        }
        let fate = if equal {
            Fate::Claimed
        } else if !changed_here {
            Fate::Removed
        } else {
            let pairs: Vec<(LocalTabId, Key)> = members
                .iter()
                .map(|m| (m.row.clone(), m.key.clone()))
                .collect();
            match kept_fate(db, rows, cursors, store, &pairs, true)? {
                Some(KeptFate::AlreadyThere) => Fate::AlreadyThere,
                Some(KeptFate::Kept(kept)) => Fate::Kept(kept),
                None => continue,
            }
        };
        groups.push(Group { members, fate });
    }
    Ok(groups)
}

/// Applies `plan` in the caller's transaction at `revision`; `wall` dates
/// the deleted cursors of held deaths.
pub(in crate::data) fn apply(
    db: &Connection,
    plan: &Plan,
    revision: i64,
    wall: i64,
) -> Result<(), Error> {
    for group in &plan.groups {
        match &group.fate {
            Fate::Claimed => {
                for member in &group.members {
                    let Meets::Copy(copy) = &member.meets else {
                        return Err(Error::InvalidData);
                    };
                    let key = &member.key;
                    db.execute("INSERT INTO entity_cursors(kind,identity,server_id,server_version,server_payload,reconciled_payload,server_provenance,reconciled_provenance,comparison_version,pending_outbound,owner_uuid,local_claim,pending_partner_lineage,pending_tombstone,pending_delete,delete_rejections,rekey_rejections,hidden,refused,purged,defer_count,deleted_before_publish) VALUES(4,?,?,?,?,?,3,3,1,NULL,?,?,NULL,0,0,0,0,0,0,0,0,0)",params![key.encode(),copy.server,copy.version,copy.plaintext,copy.plaintext,key.owner_key().as_bytes(),member.row.as_str()])?;
                    if db.execute("UPDATE unreadable_arrivals SET disposition=10 WHERE birthday=? AND tag_hash=? AND server_version=? AND server_id=? AND reason=3 AND inferred_kind=4 AND disposition=0",params![copy.birthday,copy.tag,copy.version,copy.server])? != 1 {
                        return Err(Error::InvalidData);
                    }
                    for (server, version) in &copy.older {
                        db.execute("UPDATE unreadable_arrivals SET disposition=4,resolved_by_version=? WHERE birthday=? AND tag_hash=? AND server_version=? AND server_id=? AND reason=3 AND inferred_kind=4 AND disposition=0",params![copy.version,copy.birthday,copy.tag,version,server])?;
                    }
                }
            }
            Fate::Removed | Fate::AlreadyThere => {
                // A split's anchor goes last: the members name it.
                for member in group.members.iter().rev() {
                    db.execute(
                        "DELETE FROM tab_assets WHERE tab_id=?",
                        [member.row.as_str()],
                    )?;
                    if db.execute(
                        "DELETE FROM tab_rows WHERE local_id=? AND row_kind=3",
                        [member.row.as_str()],
                    )? != 1
                    {
                        return Err(Error::InvalidData);
                    }
                }
            }
            Fate::Kept(kept) => {
                for (member, (lineage, intents)) in group.members.iter().zip(kept) {
                    if db.execute(
                        "UPDATE tab_rows SET pin_lineage=?,pin_projection_seed=NULL,content_intent=?,revision=? WHERE local_id=? AND row_kind=3",
                        params![
                            lineage.as_bytes(),
                            ContentIntentValue(intents.clone()),
                            revision,
                            member.row.as_str()
                        ],
                    )? != 1
                    {
                        return Err(Error::InvalidData);
                    }
                }
            }
        }
        // A held death of a member becomes the ordinary deleted cursor of its
        // identity in every fate (the account deleted that copy); a held copy
        // that was not claimed stays held and lands when the choice applies.
        for member in &group.members {
            if let Meets::Death(death) = &member.meets {
                land_death(db, &member.key, death, wall)?;
            }
        }
    }
    Ok(())
}
