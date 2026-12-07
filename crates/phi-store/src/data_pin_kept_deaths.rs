//! Kept Pins whose identity the account deleted (M5 slice S6k, finding V11 of
//! the run in the virtual machine). The design is the implementer's, under the
//! coordinator's ruling on the owner's decisions of 2026-11-25 (after a cleanup
//! the data a device kept is matched to the account's copies; "合成一个": when
//! only one side changed since they were last the same, the result is that
//! side's version; first block sync as little as possible, then keep the
//! user's data).
//!
//! A cleanup keeps each claimed Pin row with its last synced projection as the
//! row's seed and drops its cursor. When the account deleted that identity
//! while the device was not syncing, the death arrives with no cursor to land
//! on: it stays held as an unmatched tombstone (reason 5, disposition 3), and
//! the held tag keeps the row from being proposed for publication
//! (`claims::eligible`). Nothing changes it in any later round.
//!
//! This owner decides such a row by its seed, its current content and the
//! held death alone (no stamps, no clocks):
//!
//! - unchanged since its seed: only the account changed, so the deletion
//!   stands; the row goes, as the death landing removes it on a paired
//!   device, and the death becomes the ordinary deleted, unclaimed cursor of
//!   the identity (as `identify_partner_deaths` records a death that nothing
//!   local holds);
//! - changed here since its seed, or no seed: the row stays and becomes a
//!   Pin of its own at the lineage that `kept_copy_lineage` derives from the
//!   dead identity and its content, so every device that kept the same edit
//!   derives the same identity; its seed is dropped (it was never synced at
//!   the new identity) and every synced field becomes an intent with the
//!   seed's value and stamp, so the ordinary first publication sends it. The
//!   death is consumed as above.
//!
//! A split pair is judged whole: it is removed only when both halves' deaths
//! are held and both are unchanged, and kept whole (both rebound) when either
//! half changed. A pair of which the account deleted only one half, a member
//! of a split of three or four panes, and a row whose seed names a split of
//! three or four panes are left as they are.
use super::*;
use phi_core::{
    ids::{OperationId, StoreId},
    pin_identity::{self, Key, Seed, resolution},
    pins::scope::{ContentSignature, VariantSignature},
    projection, split_wire,
    sync::prepared::EntityKey,
    wire::{self, EntityKind, PinOwner, Scalar, SettingValue},
};

/// The held death of an identity: the raw ledger's birthday, tag, server ID
/// and version.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct Death {
    birthday: String,
    tag: String,
    server: String,
    version: i64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Member {
    row: LocalTabId,
    /// The dead identity, in the spelling of the account's death.
    key: Key,
    death: Death,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum Fate {
    /// Only the account changed: the rows go.
    Removed,
    /// A copy with this content already stands here at the preferred
    /// identity of every member (another device kept the same edit and its
    /// copy landed): the rows go, their content lives on in that copy.
    AlreadyThere,
    /// The rows stay as Pins of their own: each member's new lineage and
    /// intents.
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

fn entity(key: &Key) -> EntityKey {
    EntityKey {
        kind: projection::Kind::Pin,
        identity: key.encode(),
    }
}

/// The held death of `key` at the current birthday, when it is the newest
/// raw entry of its tag and nothing local holds the identity.
pub(super) fn held_death(db: &Connection, key: &Key) -> Result<Option<Death>, Error> {
    let tag = entity(key).tag().map_err(|_| Error::InvalidData)?;
    let found: Option<(String, String, i64)> = db
        .query_row(
            "SELECT u.birthday,u.server_id,u.server_version FROM unmatched_tombstones u JOIN sync_state s ON s.singleton=1 AND s.birthday=u.birthday WHERE u.tag_hash=?1 AND u.server_version>0 AND EXISTS(SELECT 1 FROM unreadable_arrivals a WHERE a.birthday=u.birthday AND a.tag_hash=?1 AND a.server_version=u.server_version AND a.server_id=u.server_id AND a.reason=5 AND a.disposition=3) AND NOT EXISTS(SELECT 1 FROM unreadable_arrivals a WHERE a.birthday=u.birthday AND a.tag_hash=?1 AND a.server_version>u.server_version)",
            [&tag],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let Some((birthday, server, version)) = found else {
        return Ok(None);
    };
    if occupied_locally(db, key)? {
        return Ok(None);
    }
    Ok(Some(Death {
        birthday,
        tag,
        server,
        version,
    }))
}

/// A cursor, a request or a rejection of the identity: an owner of its own
/// decides it.
pub(super) fn occupied_locally(db: &Connection, key: &Key) -> Result<bool, Error> {
    Ok(db.query_row(
        "SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=4 AND identity=?1) OR EXISTS(SELECT 1 FROM prepared_commits WHERE kind=4 AND identity=?1) OR EXISTS(SELECT 1 FROM live_rejections WHERE kind=4 AND identity=?1)",
        [key.encode()],
        |r| r.get(0),
    )?)
}

/// Whether a new lineage is free for a row of this store: no row, cursor,
/// request, rejection or raw entry names its identity.
fn free(db: &Connection, rows: &[Row], key: &Key) -> Result<bool, Error> {
    if rows.iter().any(|r| {
        pin_identity::local_lineages_equal(r.lineage.as_str(), key.lineage())
            || r.seed.as_ref().is_some_and(|s| {
                pin_identity::local_lineages_equal(s.key().lineage(), key.lineage())
            })
    }) || occupied_locally(db, key)?
    {
        return Ok(false);
    }
    let tag = entity(key).tag().map_err(|_| Error::InvalidData)?;
    Ok(!db.query_row(
        "SELECT EXISTS(SELECT 1 FROM unreadable_arrivals WHERE tag_hash=?1) OR EXISTS(SELECT 1 FROM unmatched_tombstones WHERE tag_hash=?1)",
        [&tag],
        |r| r.get::<_, bool>(0),
    )?)
}

pub(super) fn layout(db: &Connection, id: &LocalTabId) -> Result<Option<String>, Error> {
    Ok(db.query_row(
        "SELECT layout FROM tab_rows WHERE local_id=? AND row_kind=3",
        [id.as_str()],
        |r| r.get(0),
    )?)
}

/// The layout as the wire can carry it (the default is no value).
pub(super) fn wire_form(layout: Option<&str>) -> Option<String> {
    split_wire::local_layout(split_wire::wire_layout(layout)).map(str::to_owned)
}

pub(super) fn seed_pin(seed: &Seed) -> Result<&wire::PinTabEntity, Error> {
    match &seed.entity().kind {
        Some(EntityKind::PinTab(pin)) => Ok(pin),
        _ => Err(Error::InvalidData),
    }
}

/// The identity of an unclaimed row as the initial publication proposes it,
/// in each spelling that a death of the account could carry.
fn spellings(row: &Row, owner: &PinOwner) -> Result<Vec<Key>, Error> {
    if let Some(seed) = &row.seed {
        return Ok(vec![seed.key().clone()]);
    }
    let mut out = Vec::new();
    for lineage in [
        row.lineage.as_str().to_owned(),
        pin_identity::local_lineage_key(row.lineage.as_str()),
    ] {
        let key = Key::new(lineage, owner.clone()).map_err(|_| Error::InvalidData)?;
        if !out.contains(&key) {
            out.push(key);
        }
    }
    Ok(out)
}

/// Whether the row changed here since its seed, by the comparison of slice
/// S4: title and URL, the split partner's lineage, the layout in the wire's
/// form and the row class. Data of the device (place, override title, dates)
/// is not compared. A row without a seed was never synced and cannot be told.
fn changed(db: &Connection, row: &Row, partner_lineage: Option<String>) -> Result<bool, Error> {
    let Some(seed) = &row.seed else {
        return Ok(true);
    };
    differs(db, row, partner_lineage, seed_pin(seed)?)
}

/// Whether the row's content differs from the Pin `base` by the comparison of
/// slice S4 ([`changed`] compares with the row's seed). Data of the device is
/// not compared.
pub(super) fn differs(
    db: &Connection,
    row: &Row,
    partner_lineage: Option<String>,
    base: &wire::PinTabEntity,
) -> Result<bool, Error> {
    let mine_layout = wire_form(layout(db, &row.id)?.as_deref());
    let base_layout = wire_form(Some(wire::value(&base.split_layout).str()));
    differs_split(
        row,
        partner_lineage,
        (mine_layout, Vec::new()),
        base,
        (base_layout, Vec::new()),
    )
}

/// As [`differs`] with each side's split given: its layout in the wire's form
/// (a split's is its first member's) and the member lineages of a split of
/// three or four panes in pane order (empty for a solo and a pair).
pub(super) fn differs_split(
    row: &Row,
    partner_lineage: Option<String>,
    (mine_layout, mine_panes): (Option<String>, Vec<String>),
    base: &wire::PinTabEntity,
    (base_layout, base_panes): (Option<String>, Vec<String>),
) -> Result<bool, Error> {
    let seed = row.seed.as_ref();
    let present = |field: &Option<SettingValue>| {
        let text = wire::value(field).str();
        (!text.is_empty()).then(|| pin_identity::local_lineage_key(text))
    };
    let class = |layout: Option<&str>| crate::data::pin_settlement::settlement_class(seed, layout);
    // A seed that awaits a partner which died earlier states that partner
    // until the wait ends; the row itself has none.
    let partner_lineage = partner_lineage.or_else(|| {
        seed.filter(|seed| seed.awaiting_partner())
            .and_then(|_| present(&base.split_partner_uuid))
    });
    let mine = VariantSignature {
        content: ContentSignature {
            title: row.content.title.clone(),
            url: row.content.url.clone(),
        },
        partner_lineage,
        partner_content: None,
        layout: mine_layout.clone(),
        pane_lineages: mine_panes,
        wire_class: class(mine_layout.as_deref())?,
    };
    let was = VariantSignature {
        content: ContentSignature {
            title: wire::value(&base.title).str().into(),
            url: wire::value(&base.url).str().into(),
        },
        partner_lineage: present(&base.split_partner_uuid),
        partner_content: None,
        layout: base_layout.clone(),
        pane_lineages: base_panes,
        wire_class: class(base_layout.as_deref())?,
    };
    Ok(!mine.equivalent(&was))
}

/// The intents that let a row without a seed publish its current content:
/// every synced field it already states keeps its intent; every other one
/// takes the seed's value and stamp. The split partner names `partner` (the
/// partner's new lineage, or none).
fn intents(
    row: &Row,
    partner: Option<&str>,
    layout: Option<&str>,
    panes: Option<&str>,
) -> Result<Intents, Error> {
    let mut out = row.intent.clone();
    let base = row.seed.as_ref().map(seed_pin).transpose()?;
    let stamp = |field: &Option<SettingValue>| field.as_ref().map(|v| v.updated_at_ms);
    let fallback = base
        .and_then(|b| stamp(&b.title).or(stamp(&b.url)))
        .or(row.intent.max_stamp())
        .unwrap_or(0);
    let carry =
        |out: &mut Intents, field: Field, value: &str, from: Option<&Option<SettingValue>>| {
            let mut next = out
                .get(field)
                .cloned()
                .or_else(|| from.and_then(Clone::clone))
                .unwrap_or_else(|| SettingValue::string("", fallback));
            next.value = Some(Scalar::String(value.into()));
            out.carry(field, &next).map_err(|_| Error::InvalidData)
        };
    if out.get(Field::Title).is_none() {
        carry(
            &mut out,
            Field::Title,
            &row.content.title,
            base.map(|b| &b.title),
        )?;
    }
    if out.get(Field::Url).is_none() {
        carry(&mut out, Field::Url, &row.content.url, base.map(|b| &b.url))?;
    }
    carry(
        &mut out,
        Field::SplitPartner,
        partner.unwrap_or(""),
        base.map(|b| &b.split_partner_uuid),
    )?;
    if let Some(list) = panes {
        carry(
            &mut out,
            Field::SplitPanes,
            list,
            base.map(|b| &b.split_pane_uuids),
        )?;
    }
    if (partner.is_some() || panes.is_some()) && out.get(Field::SplitLayout).is_none() {
        let current = split_wire::wire_layout(layout);
        if let Some(value) = base
            .and_then(|b| b.split_layout.as_ref())
            .filter(|v| v.str() == current)
        {
            out.carry(Field::SplitLayout, value)
                .map_err(|_| Error::InvalidData)?;
        } else if !current.is_empty() {
            carry(&mut out, Field::SplitLayout, current, None)?;
        }
    }
    Ok(out)
}

/// The decision for every kept row whose identity the account deleted.
pub(in crate::data) fn plan(db: &Connection) -> Result<Plan, Error> {
    plan_scoped(db, None)
}

/// As [`plan`] for the rows of `target`, the scope of a pending choice: the
/// kept backups of that scope (2026-11-30, `pins::kept_backups`), decided
/// before the choice applies. `None` is the actual stable scope.
pub(in crate::data) fn plan_scoped(db: &Connection, target: Option<Scope>) -> Result<Plan, Error> {
    if !db.query_row(
        "SELECT EXISTS(SELECT 1 FROM unmatched_tombstones)",
        [],
        |r| r.get::<_, bool>(0),
    )? {
        return Ok(Plan::default());
    }
    let (revision, _) = header(db)?;
    // Only in a stable scope: a pending Pin scope choice leaves these rows to
    // the scope's owners until it applies or is cancelled. The backups of the
    // choice's target scope are decided by its follower before it applies.
    let active = match target {
        Some(target) => target,
        None => match scope(db, revision) {
            Ok(Some((stable, _))) => stable,
            Ok(None) | Err(Error::UnsupportedState) => return Ok(Plan::default()),
            Err(error) => return Err(error),
        },
    };
    let rows = read(db)?;
    let cursors = cursors::read(db)?;
    let gates = crate::data::repairs::load(db, revision)?;
    let claimed: BTreeSet<_> = cursors.iter().filter_map(|c| c.claim.clone()).collect();
    // Every candidate: an unclaimed live row of the actual scope, in no split
    // of three or four panes, whose proposed identity has a held death.
    let mut candidates: BTreeMap<LocalTabId, Member> = BTreeMap::new();
    for row in &rows {
        if row.dormant
            || row.owner.scope() != active
            || claimed.contains(&row.id)
            || row.unit.is_some()
            || !owner_available(db, &row.owner)?
        {
            continue;
        }
        let Some(owner) = cursors::owner(db, &row.owner)? else {
            continue;
        };
        if let Some(seed) = &row.seed
            && (seed.key().owner() != &owner
                || !pin_identity::local_lineages_equal(seed.key().lineage(), row.lineage.as_str())
                || !split_wire::pane_lineages(&seed_pin(seed)?.split_pane_uuids).is_empty())
        {
            continue;
        }
        for key in spellings(row, &owner)? {
            if let Some(death) = held_death(db, &key)? {
                if gates
                    .footprint(std::slice::from_ref(&row.id), std::slice::from_ref(&key))
                    .is_none()
                {
                    candidates.insert(
                        row.id.clone(),
                        Member {
                            row: row.id.clone(),
                            key,
                            death,
                        },
                    );
                }
                break;
            }
        }
    }
    let by_id: BTreeMap<_, _> = rows.iter().map(|r| (&r.id, r)).collect();
    // The proposed lineage of every row, as the initial publication names it.
    let lineage_of = |row: &Row| {
        row.seed
            .as_ref()
            .map(|s| s.key().lineage().to_owned())
            .unwrap_or_else(|| row.lineage.as_str().to_owned())
    };
    let store: Vec<u8> = db.query_row(
        "SELECT store_uuid FROM store_meta WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    let store = StoreId::from_bytes(store.try_into().map_err(|_| Error::InvalidData)?);
    let mut done = BTreeSet::new();
    let mut groups = Vec::new();
    'candidates: for (id, first) in &candidates {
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
        // A half whose seed names a partner that is now a row of another
        // fate (the account kept it, or it is held elsewhere) is a pair the
        // account changed in part: left as it is. The partner is the row of
        // that lineage under the same owner: a row of another owner with the
        // lineage (a backup that a change of the Pin scope kept, or a copy
        // parked for another scope) is another identity (finding V11 on the
        // device: the first run of S6k left the pair because the backups of
        // an earlier scope change carried its lineages).
        for member in &members {
            let row = by_id.get(&member.row).ok_or(Error::InvalidData)?;
            let Some(seed) = &row.seed else { continue };
            let named = wire::value(&seed_pin(seed)?.split_partner_uuid)
                .str()
                .to_owned();
            if named.is_empty() || seed.awaiting_partner() {
                continue;
            }
            if rows.iter().any(|other| {
                other.owner == row.owner
                    && pin_identity::local_lineages_equal(&lineage_of(other), &named)
                    && !members.iter().any(|m| m.row == other.id)
            }) {
                continue 'candidates;
            }
        }
        let partner_of = |member: &Member| -> Option<&Member> {
            members.iter().find(|m| {
                by_id
                    .get(&member.row)
                    .is_some_and(|r| r.partner.as_ref() == Some(&m.row))
            })
        };
        let mut any_changed = false;
        for member in &members {
            let row = by_id.get(&member.row).ok_or(Error::InvalidData)?;
            let partner =
                partner_of(member).map(|p| pin_identity::local_lineage_key(p.key.lineage()));
            any_changed |= changed(db, row, partner)?;
        }
        for member in &members {
            done.insert(member.row.clone());
        }
        if !any_changed {
            groups.push(Group {
                members,
                fate: Fate::Removed,
            });
            continue;
        }
        let pairs: Vec<(LocalTabId, Key)> = members
            .iter()
            .map(|m| (m.row.clone(), m.key.clone()))
            .collect();
        let fate = match kept_fate(db, &rows, &cursors, store, &pairs, false)? {
            Some(KeptFate::AlreadyThere) => Fate::AlreadyThere,
            Some(KeptFate::Kept(kept)) => Fate::Kept(kept),
            None => continue 'candidates,
        };
        groups.push(Group { members, fate });
    }
    Ok(Plan { groups })
}

/// How a group of kept rows stays apart (S6k): `AlreadyThere` when every
/// member's preferred identity is already a live claimed row here with that
/// content, else each member's new lineage and intents.
pub(super) enum KeptFate {
    AlreadyThere,
    Kept(Vec<(PinLineage, Intents)>),
}

/// The rows of `members` (each with the identity it met) stay as Pins of
/// their own: each member's preferred lineage from that identity and the
/// content it keeps (with its partner's content), as a kept copy of slice S2
/// derives it; a lineage of this store when one is taken. `None` when that is
/// taken too: the group is left as it is.
pub(super) fn kept_fate(
    db: &Connection,
    rows: &[Row],
    cursors: &[cursors::Cursor],
    store: StoreId,
    members: &[(LocalTabId, Key)],
    unit: bool,
) -> Result<Option<KeptFate>, Error> {
    let by_id: BTreeMap<_, _> = rows.iter().map(|r| (&r.id, r)).collect();
    let partner_of = |id: &LocalTabId| -> Option<usize> {
        let row = by_id.get(id)?;
        members
            .iter()
            .position(|(other, _)| row.partner.as_ref() == Some(other))
    };
    let mut preferred = Vec::new();
    for (id, key) in members {
        let row = by_id.get(id).ok_or(Error::InvalidData)?;
        let partner = partner_of(id)
            .and_then(|i| by_id.get(&members[i].0))
            .map(|p| (p.content.title.as_str(), p.content.url.as_str()));
        let signature = crate::data::pin_settlement::copy_signature(
            (&row.content.title, &row.content.url),
            partner,
            layout(db, &row.id)?.as_deref(),
        );
        preferred.push((resolution::kept_copy_lineage(key, &signature), signature));
    }
    let owner = members[0].1.owner().clone();
    let keys: Vec<Key> = preferred
        .iter()
        .map(|(lineage, _)| Key::new(lineage.as_str().into(), owner.clone()))
        .collect::<Result<_, _>>()
        .map_err(|_| Error::InvalidData)?;
    let mut lineages = Vec::new();
    let mut all_free = true;
    for key in &keys {
        all_free &= free(db, rows, key)?;
    }
    if all_free {
        lineages.extend(preferred.iter().map(|(l, _)| l.clone()));
    } else if already_there(db, rows, cursors, &keys, &preferred)? {
        return Ok(Some(KeptFate::AlreadyThere));
    } else {
        // Taken by something else: a lineage of this store, derived from the
        // identity and the content, one step, no search.
        for ((_, key), (_, signature)) in members.iter().zip(&preferred) {
            let mut hash = Sha256::new();
            hash.update(b"phi-pin-kept-death-v1\0");
            for part in [key.encode().as_slice(), signature.as_slice()] {
                hash.update((part.len() as u64).to_be_bytes());
                hash.update(part);
            }
            let digest = hash.finalize();
            let mut operation = [0u8; 16];
            operation.copy_from_slice(&digest[..16]);
            let lineage =
                phi_core::ids::generate_pin_lineage(store, OperationId::from_bytes(operation), 0);
            let key =
                Key::new(lineage.as_str().into(), owner.clone()).map_err(|_| Error::InvalidData)?;
            if !free(db, rows, &key)? {
                return Ok(None);
            }
            lineages.push(lineage);
        }
    }
    let panes = unit.then(|| {
        split_wire::encode_pane_lineages(
            &lineages
                .iter()
                .map(|l| pin_identity::local_lineage_key(l.as_str()))
                .collect::<Vec<_>>(),
        )
    });
    let mut kept = Vec::new();
    for (index, (id, _)) in members.iter().enumerate() {
        let row = by_id.get(id).ok_or(Error::InvalidData)?;
        let partner = partner_of(id).map(|i| lineages[i].as_str());
        let intents = intents(
            row,
            partner,
            layout(db, &row.id)?.as_deref(),
            panes.as_deref(),
        )?;
        kept.push((lineages[index].clone(), intents));
    }
    Ok(Some(KeptFate::Kept(kept)))
}

/// Whether every member's preferred identity is already a live row here with
/// the content that the member would keep (another device kept the same edit
/// apart first and its copy landed).
fn already_there(
    db: &Connection,
    rows: &[Row],
    cursors: &[cursors::Cursor],
    keys: &[Key],
    preferred: &[(PinLineage, Vec<u8>)],
) -> Result<bool, Error> {
    for (key, (_, signature)) in keys.iter().zip(preferred) {
        let Some(row) = rows.iter().find(|r| {
            !r.dormant
                && cursors.iter().any(|c| {
                    c.claim.as_ref() == Some(&r.id) && pin_identity::conflicts(&c.key, key)
                })
        }) else {
            return Ok(false);
        };
        let partner = row
            .partner
            .as_ref()
            .and_then(|p| rows.iter().find(|r| &r.id == p))
            .map(|p| (p.content.title.as_str(), p.content.url.as_str()));
        let theirs = crate::data::pin_settlement::copy_signature(
            (&row.content.title, &row.content.url),
            partner,
            layout(db, &row.id)?.as_deref(),
        );
        if &theirs != signature {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Applies `plan` in the caller's transaction at `revision`.
pub(in crate::data) fn apply(
    db: &Connection,
    plan: &Plan,
    revision: i64,
    wall: i64,
) -> Result<(), Error> {
    for group in &plan.groups {
        match &group.fate {
            Fate::Removed | Fate::AlreadyThere => {
                for member in &group.members {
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
        // The account's death becomes the ordinary deleted, unclaimed cursor
        // of the identity, as for a death that nothing local holds.
        for member in &group.members {
            land_death(db, &member.key, &member.death, wall)?;
        }
    }
    Ok(())
}

/// Records the held death `death` of `key` as the ordinary deleted, unclaimed
/// cursor of the identity and resolves its raw entries.
pub(super) fn land_death(
    db: &Connection,
    key: &Key,
    death: &Death,
    wall: i64,
) -> Result<(), Error> {
    let Death {
        birthday,
        tag,
        server,
        version,
    } = death;
    db.execute("INSERT INTO entity_cursors(kind,identity,server_id,server_version,comparison_version,owner_uuid,pending_tombstone,pending_delete,delete_rejections,rekey_rejections,deleted_at_ms,hidden,refused,purged,defer_count,deleted_before_publish) VALUES(4,?,?,?,1,?,0,0,0,0,?,0,0,0,0,0)",params![key.encode(),server,version,key.owner_key().as_bytes(),wall.max(0)])?;
    db.execute("UPDATE unreadable_arrivals SET disposition=7 WHERE birthday=? AND tag_hash=? AND server_version=? AND reason=5 AND disposition=3",params![birthday,tag,version])?;
    db.execute("UPDATE unreadable_arrivals SET disposition=2,resolved_by_version=? WHERE birthday=? AND tag_hash=? AND server_version<? AND disposition IN(0,3)",params![version,birthday,tag,version])?;
    db.execute(
        "DELETE FROM unmatched_tombstones WHERE birthday=? AND tag_hash=? AND server_version<=?",
        params![birthday, tag, version],
    )?;
    Ok(())
}
