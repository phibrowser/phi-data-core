//! Top-down one-to-one Bookmark identity adoption. Only unsigned local rows may
//! pair; published lookalikes are never collapsed. All stamps are supplied by
//! the transaction owner from accepted intent or attributable legacy conversion.
use crate::{
    ids::{BookmarkUuid, LocalSpaceId, LocalTabId, SpaceUuid},
    merge, projection, text,
    wire::{self, BookmarkEntity, EntityKind, Message, PhiEntity, SettingValue, value},
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use unicode_normalization::UnicodeNormalization;

pub const MAX_ROWS: usize = 200_000;
pub const MAX_INPUT_BYTES: usize = wire::MAX_MESSAGE_BYTES;
const MAX_WORK: usize = 2_000_000;
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Local {
    pub id: LocalTabId,
    pub identity: Option<BookmarkUuid>,
    /// Positive legacy-import admission supplied by the serialized Store owner.
    /// An unsigned identity or matching content is not evidence of legacy origin.
    pub adoptable: bool,
    pub space: LocalSpaceId,
    /// None attaches this candidate to its Space root. Exclude physical root
    /// rows themselves from the candidate snapshot.
    pub parent: Option<LocalTabId>,
    pub index: i64,
    pub folder: bool,
    pub title: String,
    pub url: String,
    pub secondary_url: Option<String>,
    pub secondary_title: Option<String>,
    pub source: i32,
    pub created_at_ms: i64,
    /// None preserves an unsigned row whose content intent is unattributable;
    /// it cannot be merged by guessing a timestamp from the current wall clock.
    pub content_stamp: Option<i64>,
}
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Input {
    pub locals: Vec<Local>,
    /// One selected current payload per identity. The owner combines held/new
    /// arrivals before calling; this layer must not elect a transport version.
    pub arrivals: Vec<Vec<u8>>,
    pub owners: BTreeMap<LocalSpaceId, SpaceUuid>,
    /// Kept separate to represent an incomplete captured mapping. A missing
    /// forward projection invalidates a merge even if reverse lookup succeeded.
    pub local_spaces: BTreeMap<SpaceUuid, LocalSpaceId>,
}
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Plan {
    pub pairs: BTreeMap<BookmarkUuid, LocalTabId>,
    pub merges: BTreeMap<BookmarkUuid, Vec<u8>>,
    pub field_writes: BTreeSet<BookmarkUuid>,
    pub must_republish: BTreeSet<BookmarkUuid>,
    pub unmatched_folders: usize,
    pub unmergeable_pairs: usize,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Limit,
    InvalidContext,
    InvalidProjection,
    IdentityAlias,
    ConflictingIdentity,
}
#[derive(Default)]
struct Bounds {
    bytes: usize,
    work: usize,
    names: BTreeMap<(u8, String), String>,
}
impl Bounds {
    fn bytes(&mut self, n: usize) -> Result<(), Error> {
        self.bytes = self.bytes.checked_add(n).ok_or(Error::Limit)?;
        if self.bytes > MAX_INPUT_BYTES {
            return Err(Error::Limit);
        }
        Ok(())
    }
    fn name(&mut self, kind: u8, name: &str) -> Result<(), Error> {
        self.bytes(name.len())?;
        if let Some(old) = self.names.insert((kind, name.nfc().collect()), name.into())
            && old != name
        {
            return Err(Error::IdentityAlias);
        }
        Ok(())
    }
    fn step(&mut self) -> Result<(), Error> {
        self.work += 1;
        if self.work > MAX_WORK {
            return Err(Error::Limit);
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct Level {
    remote: Option<BookmarkUuid>,
    local: Option<LocalTabId>,
    space: LocalSpaceId,
}
fn enqueue(level: Level, seen: &mut BTreeSet<Level>, queue: &mut VecDeque<Level>) {
    if seen.insert(level.clone()) {
        queue.push_back(level);
    }
}
fn entity(envelope: &PhiEntity) -> &BookmarkEntity {
    let Some(EntityKind::Bookmark(e)) = &envelope.kind else {
        unreachable!()
    };
    e
}
fn optional_id(s: &str) -> Result<Option<BookmarkUuid>, Error> {
    if s.is_empty() {
        Ok(None)
    } else {
        BookmarkUuid::new(s.into())
            .map(Some)
            .map_err(|_| Error::InvalidProjection)
    }
}

/// The result grants neither owner eligibility nor a physical identity write.
/// The same serialized owner must feed it to the landing/forest planners, check
/// current gates, and commit only actually materialized claims and their evidence.
pub fn plan(input: &Input) -> Result<Plan, Error> {
    if [
        input.locals.len(),
        input.arrivals.len(),
        input.owners.len(),
        input.local_spaces.len(),
    ]
    .iter()
    .any(|n| *n > MAX_ROWS)
    {
        return Err(Error::Limit);
    }
    let mut bounds = Bounds::default();
    let mut rows = BTreeMap::new();
    let mut claims = BTreeMap::new();
    let mut children: BTreeMap<(LocalSpaceId, Option<LocalTabId>), Vec<&Local>> = BTreeMap::new();
    for row in &input.locals {
        bounds.name(0, row.id.as_str())?;
        bounds.name(1, row.space.as_str())?;
        if let Some(parent) = &row.parent {
            bounds.name(0, parent.as_str())?;
        }
        if rows.insert(row.id.clone(), row).is_some() {
            return Err(Error::InvalidContext);
        }
        if let Some(id) = &row.identity {
            bounds.name(2, id.as_str())?;
            if claims.insert(id.clone(), row).is_some() {
                return Err(Error::ConflictingIdentity);
            }
        } else if row.adoptable {
            children
                .entry((row.space.clone(), row.parent.clone()))
                .or_default()
                .push(row);
        }
        for s in [
            Some(row.title.as_str()),
            Some(row.url.as_str()),
            row.secondary_url.as_deref(),
            row.secondary_title.as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            bounds.bytes(s.len())?;
        }
    }
    // Initial local graph is independent of remote claims. Reject missing/leaf
    // parents, cross-Space edges and cycles without recursion or per-leaf walks.
    for row in &input.locals {
        if let Some(parent) = &row.parent {
            let p = rows.get(parent).ok_or(Error::InvalidContext)?;
            if !p.folder || p.space != row.space {
                return Err(Error::InvalidContext);
            }
        }
    }
    let mut complete = BTreeSet::new();
    for row in &input.locals {
        let mut path = BTreeSet::new();
        let mut cursor = Some(&row.id);
        while let Some(id) = cursor {
            bounds.step()?;
            if complete.contains(id) {
                break;
            }
            if !path.insert(id.clone()) {
                return Err(Error::InvalidContext);
            }
            cursor = rows[id].parent.as_ref();
        }
        complete.extend(path);
    }
    let mut mapped = BTreeSet::new();
    for (local, account) in &input.owners {
        bounds.name(1, local.as_str())?;
        bounds.name(3, account.as_str())?;
        if !mapped.insert(account) || input.local_spaces.get(account).is_some_and(|v| v != local) {
            return Err(Error::InvalidContext);
        }
    }
    let mut reverse_locals = BTreeSet::new();
    for (account, local) in &input.local_spaces {
        bounds.name(3, account.as_str())?;
        bounds.name(1, local.as_str())?;
        if !reverse_locals.insert(local) || input.owners.get(local).is_some_and(|v| v != account) {
            return Err(Error::InvalidContext);
        }
    }
    let mut remote = Vec::new();
    let mut ids = BTreeSet::new();
    for raw in &input.arrivals {
        bounds.bytes(raw.len())?;
        let envelope = PhiEntity::decode(raw).map_err(|_| Error::InvalidProjection)?;
        projection::validate_known_scalars(&envelope).map_err(|_| Error::InvalidProjection)?;
        let Some(EntityKind::Bookmark(e)) = &envelope.kind else {
            return Err(Error::InvalidProjection);
        };
        let id =
            BookmarkUuid::new(e.bookmark_uuid.clone()).map_err(|_| Error::InvalidProjection)?;
        bounds.name(2, id.as_str())?;
        bounds.name(2, value(&e.parent_uuid).str())?;
        bounds.name(3, value(&e.space_uuid).str())?;
        if !ids.insert(id) {
            return Err(Error::ConflictingIdentity);
        }
        remote.push(envelope);
    }
    let mut by_parent: BTreeMap<BookmarkUuid, Vec<usize>> = BTreeMap::new();
    let mut by_root: BTreeMap<LocalSpaceId, Vec<usize>> = BTreeMap::new();
    let mut seen = BTreeSet::new();
    let mut queue = VecDeque::new();
    for (position, envelope) in remote.iter().enumerate() {
        let e = entity(envelope);
        if let Some(parent) = optional_id(value(&e.parent_uuid).str())? {
            by_parent.entry(parent.clone()).or_default().push(position);
        } else if let Ok(owner) = SpaceUuid::new(value(&e.space_uuid).str().into())
            && let Some(space) = input.local_spaces.get(&owner)
        {
            by_root.entry(space.clone()).or_default().push(position);
            enqueue(
                Level {
                    remote: None,
                    local: None,
                    space: space.clone(),
                },
                &mut seen,
                &mut queue,
            );
        }
    }
    for envelope in &remote {
        if let Some(parent) = optional_id(value(&entity(envelope).parent_uuid).str())?
            && let Some(row) = claims.get(&parent)
        {
            enqueue(
                Level {
                    remote: Some(parent),
                    local: Some(row.id.clone()),
                    space: row.space.clone(),
                },
                &mut seen,
                &mut queue,
            );
        }
    }
    let mut out = Plan::default();
    let mut paired = BTreeSet::new();
    let mut output_bytes = 0usize;
    while let Some(level) = queue.pop_front() {
        bounds.step()?;
        let candidates = if let Some(parent) = &level.remote {
            by_parent.get(parent)
        } else {
            by_root.get(&level.space)
        };
        let mut remote_groups: BTreeMap<(bool, String), Vec<usize>> = BTreeMap::new();
        for index in candidates.into_iter().flatten() {
            bounds.step()?;
            let e = entity(&remote[*index]);
            let id =
                BookmarkUuid::new(e.bookmark_uuid.clone()).map_err(|_| Error::InvalidProjection)?;
            if let Some(row) = claims.get(&id) {
                if e.is_folder {
                    enqueue(
                        Level {
                            remote: Some(id),
                            local: Some(row.id.clone()),
                            space: row.space.clone(),
                        },
                        &mut seen,
                        &mut queue,
                    );
                }
                continue;
            }
            let key = if e.is_folder {
                value(&e.title).str()
            } else {
                value(&e.url).str()
            };
            remote_groups
                .entry((e.is_folder, key.nfc().collect()))
                .or_default()
                .push(*index);
        }
        let mut local_groups: BTreeMap<(bool, String), Vec<&Local>> = BTreeMap::new();
        for row in children
            .get(&(level.space.clone(), level.local.clone()))
            .into_iter()
            .flatten()
        {
            bounds.step()?;
            let key = if row.folder { &row.title } else { &row.url };
            local_groups
                .entry((row.folder, key.nfc().collect()))
                .or_default()
                .push(row);
        }
        for ((folder, key), mut remotes) in remote_groups {
            remotes.sort_by(|a, b| {
                let a = entity(&remote[*a]);
                let b = entity(&remote[*b]);
                text::source_order(value(&a.rank).str(), value(&b.rank).str())
                    .then_with(|| text::source_order(&a.bookmark_uuid, &b.bookmark_uuid))
            });
            let mut locals = local_groups.remove(&(folder, key)).unwrap_or_default();
            locals.sort_by(|a, b| {
                a.index
                    .cmp(&b.index)
                    .then_with(|| text::source_order(a.id.as_str(), b.id.as_str()))
            });
            if folder {
                out.unmatched_folders += remotes.len().saturating_sub(locals.len());
            }
            for (remote_index, row) in remotes.into_iter().zip(locals) {
                bounds.step()?;
                let envelope = &remote[remote_index];
                let e = entity(envelope);
                let id = BookmarkUuid::new(e.bookmark_uuid.clone())
                    .map_err(|_| Error::InvalidProjection)?;
                let Some(owner) = input.owners.get(&row.space) else {
                    out.unmergeable_pairs += 1;
                    continue;
                };
                let Some(stamp) = row.content_stamp else {
                    out.unmergeable_pairs += 1;
                    continue;
                };
                if !paired.insert(row.id.clone()) || out.pairs.contains_key(&id) {
                    return Err(Error::ConflictingIdentity);
                }
                let field = |v: &str, stamp| Some(SettingValue::string(v, stamp));
                let local = BookmarkEntity {
                    bookmark_uuid: String::new(),
                    is_folder: row.folder,
                    space_uuid: field(owner.as_str(), 0),
                    parent_uuid: field(value(&e.parent_uuid).str(), 0),
                    rank: field("", 0),
                    title: field(&row.title, stamp),
                    url: field(&row.url, stamp),
                    secondary_url: field(row.secondary_url.as_deref().unwrap_or(""), stamp),
                    secondary_title: field(row.secondary_title.as_deref().unwrap_or(""), stamp),
                    source: row.source,
                    created_at_ms: row.created_at_ms,
                    // Adoption pairs rows of the legacy import, which hold no
                    // pane after the second and no synced layout (M6 owns the
                    // import of V14 panes): the remote's fields stand.
                    split_extra_panes: None,
                    split_layout: None,
                    unknown: vec![],
                };
                let merged = merge::bookmark(&local, e);
                if merged != *e {
                    out.must_republish.insert(id.clone());
                }
                if merge::bookmark_content_signature(&merged)
                    != merge::bookmark_content_signature(&local)
                {
                    out.field_writes.insert(id.clone());
                }
                let bytes = PhiEntity {
                    kind: Some(EntityKind::Bookmark(merged)),
                    unknown: envelope.unknown.clone(),
                }
                .encode();
                output_bytes = output_bytes.checked_add(bytes.len()).ok_or(Error::Limit)?;
                if output_bytes > MAX_INPUT_BYTES {
                    return Err(Error::Limit);
                }
                out.pairs.insert(id.clone(), row.id.clone());
                out.merges.insert(id.clone(), bytes);
                if folder {
                    enqueue(
                        Level {
                            remote: Some(id),
                            local: Some(row.id.clone()),
                            space: row.space.clone(),
                        },
                        &mut seen,
                        &mut queue,
                    );
                }
            }
        }
    }
    Ok(out)
}
