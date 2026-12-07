//! Bounded, transient account preview. It never writes a marker, mapping or
//! enrollment flag. Its output is UI evidence, not account/device authority.
use super::{
    identities,
    preview_counts::{ItemCounts, Ledger},
    spaces::Remote,
};
use crate::{
    ids::{ProfileUuid, SpaceUuid},
    keys::{SymmetricKey, open_symmetric},
    merge::{client_tag_hash, space_refuses},
    projection::validate_known_scalars,
    wire::{self, EntityKind, Message, PhiEntity, ProfileEntity, SpaceEntity, updates, value},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

pub const DEADLINE_MS: u64 = 120_000;
const MAX_BYTES: usize = 64 * 1024 * 1024;
const MAX_ENTITIES: u64 = 200_000;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    pub pages: u16,
    pub bytes: usize,
    pub entities: u64,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            pages: 400,
            bytes: MAX_BYTES,
            entities: MAX_ENTITIES,
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidLimits,
    Retired,
    Busy,
    StaleRequest,
    TimedOut,
    Truncated,
    ReconfigurationRequired,
    AmbiguousIdentity,
    Protocol(updates::Error),
}
impl From<updates::Error> for Error {
    fn from(error: updates::Error) -> Self {
        match error {
            updates::Error::ReconfigurationRequired => Self::ReconfigurationRequired,
            e => Self::Protocol(e),
        }
    }
}

#[derive(Debug)]
pub struct Request {
    owner: Arc<()>,
    sequence: u16,
    body: Vec<u8>,
}
impl Request {
    pub fn body(&self) -> &[u8] {
        &self.body
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Preview {
    spaces: Vec<Remote>,
    names: BTreeMap<String, String>,
    tombstones: BTreeSet<String>,
    skipped: u64,
    birthday: String,
    items: Option<ItemCounts>,
}
impl Preview {
    pub fn spaces(&self) -> &[Remote] {
        &self.spaces
    }
    pub fn profile_names(&self) -> &BTreeMap<String, String> {
        &self.names
    }
    pub fn tombstones(&self) -> &BTreeSet<String> {
        &self.tombstones
    }
    pub fn skipped_entities(&self) -> u64 {
        self.skipped
    }
    pub fn birthday(&self) -> &str {
        &self.birthday
    }
    /// Account bookmarks, pinned tabs and URL rules that would land after a
    /// replace; None when any latest entity was unreadable, so every item kind
    /// is unknown together. Display evidence only, never pairing authority.
    pub fn item_counts(&self) -> Option<ItemCounts> {
        self.items
    }
    /// Equal pairing evidence: everything except the item counts. Exhaustive,
    /// so a new field has to be classified here.
    pub fn same_choices(&self, other: &Self) -> bool {
        let Self {
            spaces,
            names,
            tombstones,
            skipped,
            birthday,
            items: _,
        } = self;
        *spaces == other.spaces
            && *names == other.names
            && *tombstones == other.tombstones
            && *skipped == other.skipped
            && *birthday == other.birthday
    }
}

pub struct Scan {
    owner: Arc<()>,
    retired: bool,
    started: u64,
    limits: Limits,
    pending: bool,
    pages: u16,
    bytes: usize,
    entities: u64,
    skipped: u64,
    marker: Vec<u8>,
    birthday: String,
    stored: String,
    spaces: BTreeMap<String, (i64, SpaceEntity)>,
    profiles: BTreeMap<String, (i64, ProfileEntity)>,
    tombstones: BTreeSet<String>,
    blocked: BTreeSet<String>,
    items: Ledger,
}
impl Scan {
    /// `now_ms` is a monotonic host clock, never the server or logical edit clock.
    /// No key is retained between calls. The account owner supplies a freshly
    /// authorized domain key when accepting each page and fences security changes.
    pub fn new(stored: String, now_ms: u64, limits: Limits) -> Result<Self, Error> {
        if limits.pages == 0
            || limits.pages > 400
            || limits.bytes == 0
            || limits.bytes > MAX_BYTES
            || limits.entities == 0
            || limits.entities > MAX_ENTITIES
            || stored.len() > wire::MAX_MESSAGE_BYTES
        {
            return Err(Error::InvalidLimits);
        }
        Ok(Self {
            owner: Arc::new(()),
            retired: false,
            started: now_ms,
            limits,
            pending: false,
            pages: 0,
            bytes: 0,
            entities: 0,
            skipped: 0,
            marker: Vec::new(),
            birthday: String::new(),
            stored,
            spaces: BTreeMap::new(),
            profiles: BTreeMap::new(),
            tombstones: BTreeSet::new(),
            blocked: BTreeSet::new(),
            items: Ledger::default(),
        })
    }
    /// Cancellation/HTTP/auth failure retires all partial evidence.
    /// Restart with a fresh owner-authorized scan; never resume partial choices.
    pub fn cancel(&mut self) {
        self.retired = true;
        self.pending = false;
        self.spaces.clear();
        self.profiles.clear();
        self.tombstones.clear();
        self.blocked.clear();
        self.items.clear();
        self.marker.clear();
        self.birthday.clear();
    }
    fn check_time(&mut self, now_ms: u64) -> Result<(), Error> {
        if self.retired {
            return Err(Error::Retired);
        }
        if now_ms
            .checked_sub(self.started)
            .is_none_or(|elapsed| elapsed >= DEADLINE_MS)
        {
            self.cancel();
            return Err(Error::TimedOut);
        }
        Ok(())
    }
    pub fn request(&mut self, now_ms: u64) -> Result<Request, Error> {
        self.check_time(now_ms)?;
        if self.pending {
            return Err(Error::Busy);
        }
        let body = match updates::request(&self.marker, &self.birthday) {
            Ok(body) => body,
            Err(error) => {
                self.cancel();
                return Err(error.into());
            }
        };
        self.pending = true;
        Ok(Request {
            owner: Arc::clone(&self.owner),
            sequence: self.pages,
            body,
        })
    }
    /// Consume exactly the outstanding response. A terminal error exposes no
    /// partial result; a late final response also has to meet the deadline.
    pub fn accept(
        &mut self,
        request: Request,
        bytes: &[u8],
        now_ms: u64,
        key: &SymmetricKey,
    ) -> Result<Option<Preview>, Error> {
        if self.retired {
            return Err(Error::Retired);
        }
        if !Arc::ptr_eq(&request.owner, &self.owner)
            || !self.pending
            || request.sequence != self.pages
        {
            return Err(Error::StaleRequest);
        }
        self.check_time(now_ms)?;
        self.pending = false;
        let result = self.page(bytes, key);
        if result.is_err() || matches!(result, Ok(Some(_))) {
            self.cancel();
        }
        result
    }
    fn page(&mut self, bytes: &[u8], key: &SymmetricKey) -> Result<Option<Preview>, Error> {
        self.bytes = self
            .bytes
            .checked_add(bytes.len())
            .filter(|n| *n <= self.limits.bytes)
            .ok_or(Error::Truncated)?;
        let page = updates::decode_response(bytes, &self.marker)?;
        if (!self.stored.is_empty() && self.stored != page.birthday)
            || (!self.birthday.is_empty() && self.birthday != page.birthday)
        {
            return Err(Error::ReconfigurationRequired);
        }
        self.entities = self
            .entities
            .checked_add(page.entries.len() as u64)
            .filter(|n| *n <= self.limits.entities)
            .ok_or(Error::Truncated)?;
        self.pages += 1;
        for entry in page.entries {
            self.entity(entry, key);
        }
        self.marker = page.marker;
        self.birthday = page.birthday;
        if page.more {
            if self.pages >= self.limits.pages {
                return Err(Error::Truncated);
            }
            return Ok(None);
        }
        self.finish().map(Some)
    }
    fn skip(&mut self, tag: String) {
        self.skipped += 1;
        self.blocked.insert(tag);
    }
    fn entity(&mut self, entry: updates::Entity, key: &SymmetricKey) {
        if entry.tag == client_tag_hash("phi-settings") {
            // Only the item counts read it, for the Pin scope it names
            // (finding V10); it is no pairing evidence, as before.
            let scope = (!entry.deleted)
                .then(|| open_symmetric(&entry.ciphertext, key).ok())
                .flatten()
                .and_then(|plain| PhiEntity::decode(plain.expose()).ok())
                .and_then(|entity| match entity.kind {
                    Some(EntityKind::Setting(settings)) => {
                        super::preview_counts::named_pin_scope(&settings)
                    }
                    _ => None,
                });
            self.items.settings(entry.version, scope);
            return;
        }
        if entry.tag.is_empty() || entry.version < 0 {
            self.items.malformed();
            self.skip(entry.tag);
            return;
        }
        if entry.deleted {
            self.items.deleted(&entry.tag, entry.version);
            self.tombstones.insert(entry.tag);
            return;
        }
        let decoded = open_symmetric(&entry.ciphertext, key)
            .ok()
            .and_then(|plain| {
                PhiEntity::decode(plain.expose())
                    .ok()
                    .map(|entity| (plain, entity))
            });
        let Some((plain, decoded)) = decoded else {
            self.items
                .unreadable(&entry.tag, entry.version, &entry.ciphertext);
            self.skip(entry.tag);
            return;
        };
        let valid = validate_known_scalars(&decoded).is_ok();
        self.items
            .decoded(&entry.tag, entry.version, plain.expose(), &decoded, valid);
        drop(plain);
        if !valid {
            self.skip(entry.tag);
            return;
        }
        match decoded.kind {
            Some(EntityKind::Space(space)) => {
                if space.space_uuid.is_empty()
                    || client_tag_hash(&format!("phi-space:{}", space.space_uuid)) != entry.tag
                {
                    self.skip(entry.tag);
                    return;
                }
                if space_refuses(&space) {
                    self.skip(entry.tag);
                    return;
                }
                if space.space_uuid == super::spaces::DEFAULT_UUID {
                    return;
                }
                if super::spaces::reserved_remote(&space.space_uuid)
                    || value(&space.profile_uuid).str().is_empty()
                {
                    self.skip(entry.tag);
                    return;
                }
                if let Some((version, old)) = self.spaces.get(&space.space_uuid) {
                    if *version == entry.version && old != &space {
                        self.skip(entry.tag);
                        return;
                    }
                    if *version >= entry.version {
                        return;
                    }
                }
                self.spaces
                    .insert(space.space_uuid.clone(), (entry.version, space));
            }
            Some(EntityKind::Profile(profile)) => {
                if profile.profile_uuid.is_empty()
                    || client_tag_hash(&format!("phi-profile:{}", profile.profile_uuid))
                        != entry.tag
                {
                    self.skip(entry.tag);
                    return;
                }
                if let Some((version, old)) = self.profiles.get(&profile.profile_uuid) {
                    if *version == entry.version && old != &profile {
                        self.skip(entry.tag);
                        return;
                    }
                    if *version >= entry.version {
                        return;
                    }
                }
                self.profiles
                    .insert(profile.profile_uuid.clone(), (entry.version, profile));
            }
            None => self.skip(entry.tag),
            _ => {}
        }
    }
    fn finish(&mut self) -> Result<Preview, Error> {
        // A pure post-pass over what the scan already holds; the choices
        // below do not read it.
        let items = self.items.counts();
        // A tombstone plus a live candidate in one scan cannot prove absence,
        // irrespective of arrival order. Suppress the choice and retain the
        // incompleteness signal, including tombstone-before-live schedules.
        self.skipped += self
            .spaces
            .keys()
            .filter(|id| {
                self.tombstones
                    .contains(&client_tag_hash(&format!("phi-space:{id}")))
            })
            .count() as u64;
        self.skipped += self
            .profiles
            .keys()
            .filter(|id| {
                self.tombstones
                    .contains(&client_tag_hash(&format!("phi-profile:{id}")))
            })
            .count() as u64;
        let excluded = |tag: &str| self.blocked.contains(tag) || self.tombstones.contains(tag);
        self.spaces
            .retain(|id, _| !excluded(&client_tag_hash(&format!("phi-space:{id}"))));
        self.profiles
            .retain(|id, _| !excluded(&client_tag_hash(&format!("phi-profile:{id}"))));
        identities(self.spaces.keys().map(String::as_str)).map_err(|_| Error::AmbiguousIdentity)?;
        identities(
            self.profiles.keys().map(String::as_str).chain(
                self.spaces
                    .values()
                    .map(|(_, s)| value(&s.profile_uuid).str()),
            ),
        )
        .map_err(|_| Error::AmbiguousIdentity)?;
        let mut spaces = std::mem::take(&mut self.spaces)
            .into_values()
            .map(|(_, s)| {
                Ok(Remote {
                    id: SpaceUuid::new(s.space_uuid).map_err(|_| Error::AmbiguousIdentity)?,
                    profile: ProfileUuid::new(value(&s.profile_uuid).str().into())
                        .map_err(|_| Error::AmbiguousIdentity)?,
                    is_default: false,
                    name: value(&s.name).str().into(),
                    color: value(&s.color_hex).str().into(),
                    icon: value(&s.icon_name).str().into(),
                    theme: value(&s.theme_id).str().into(),
                    light: value(&s.overlay_opacity_light).integer(),
                    dark: value(&s.overlay_opacity_dark).integer(),
                })
            })
            .collect::<Result<Vec<_>, Error>>()?;
        spaces.sort_by(|a, b| crate::text::source_order(a.id.as_str(), b.id.as_str()));
        let names = std::mem::take(&mut self.profiles)
            .into_iter()
            .map(|(id, (_, p))| (id, value(&p.name).str().into()))
            .collect();
        Ok(Preview {
            spaces,
            names,
            tombstones: std::mem::take(&mut self.tombstones),
            skipped: self.skipped,
            birthday: self.birthday.clone(),
            items,
        })
    }
}
