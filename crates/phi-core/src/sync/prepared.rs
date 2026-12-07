//! Immutable publication evidence. Validation restores bytes and bindings, never
//! dispatch authority. The Store owns admission, dependency satisfaction, request
//! attempts, receipt transactions, and reconciliation of current local rows.
use crate::{
    ids::{BatchId, OperationId, StoreId},
    keys::{self, SymmetricKey},
    merge::client_tag_hash,
    pin_identity,
    projection::{self, Encoding, Kind, Source},
    wire::{EntityKind, MAX_MESSAGE_BYTES, Message, PhiEntity, commits},
};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Invalid,
    TooLarge,
    Codec(commits::Error),
    Encryption,
}
impl From<commits::Error> for Error {
    fn from(error: commits::Error) -> Self {
        Self::Codec(error)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EntityKey {
    pub kind: Kind,
    /// Exact opaque name, or versioned pin tuple. Never infer a pin owner kind
    /// by splitting the legacy concatenated client tag.
    pub identity: Vec<u8>,
}
impl EntityKey {
    pub fn tag(&self) -> Result<String, Error> {
        let tag = if self.kind == Kind::Pin {
            let key = pin_identity::Key::decode(&self.identity).map_err(|_| Error::Invalid)?;
            if !pin_identity::accepts_lineage(key.lineage()) {
                return Err(Error::Invalid);
            }
            key.client_tag()
        } else {
            let name = std::str::from_utf8(&self.identity).map_err(|_| Error::Invalid)?;
            if name.is_empty()
                || (matches!(self.kind, Kind::Bookmark | Kind::Rule)
                    && !pin_identity::accepts_owned_id(name))
            {
                return Err(Error::Invalid);
            }
            match self.kind {
                Kind::Settings if name == "phi-settings" => name.to_owned(),
                Kind::Settings => return Err(Error::Invalid),
                kind => format!("{}:{name}", wire_kind(kind).name()),
            }
        };
        Ok(client_tag_hash(&tag))
    }
    pub fn from_payload(bytes: &[u8]) -> Result<Self, Error> {
        let entity = PhiEntity::decode(bytes).map_err(|_| Error::Invalid)?;
        let kind = Kind::of(&entity).map_err(|_| Error::Invalid)?;
        let identity = match entity.kind.ok_or(Error::Invalid)? {
            EntityKind::Setting(_) => b"phi-settings".to_vec(),
            EntityKind::Space(v) => v.space_uuid.into_bytes(),
            EntityKind::Bookmark(v) => v.bookmark_uuid.into_bytes(),
            EntityKind::PinTab(v) => pin_identity::Key::from_entity(&v)
                .map_err(|_| Error::Invalid)?
                .encode(),
            EntityKind::UrlRule(v) => v.rule_uuid.into_bytes(),
            EntityKind::Profile(v) => v.profile_uuid.into_bytes(),
        };
        let key = Self { kind, identity };
        key.tag()?;
        Ok(key)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Context {
    pub store: StoreId,
    pub batch: BatchId,
    pub request: OperationId,
    /// Immutable split lineage. Only subset construction creates children.
    pub parent: Option<BatchId>,
    pub security_generation: i64,
    pub enrollment_epoch: i64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Snapshot {
    pub key: EntityKey,
    pub local_claim: Option<String>,
    pub projection: Option<Vec<u8>>,
    pub local_revision: i64,
    pub base_server_id: Option<String>,
    pub base_server_version: i64,
    pub scope_generation: Option<i64>,
    pub deleted: bool,
    /// Canonical order by (kind number, exact identity). Presence records the
    /// barrier; only the owning Store can prove it satisfied before dispatch.
    pub dependencies: Vec<EntityKey>,
}
impl Snapshot {
    /// Stable semantic intent identity without encryption or allocating a
    /// request. Used to withhold one blocked entity while other work progresses.
    pub fn intent_digest(&self) -> Result<[u8; 32], Error> {
        let comparison = validate_snapshot(self)?;
        Ok(intent_digest(&self.key, self.deleted, &comparison))
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EntryRecord {
    pub snapshot: Snapshot,
    pub specifics: Option<Vec<u8>>,
    pub comparison: Vec<u8>,
    pub intent_digest: [u8; 32],
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Record {
    pub context: Context,
    pub exact_request: Vec<u8>,
    /// Versioned hash of every immutable field, not just the HTTP request body.
    pub request_digest: [u8; 32],
    pub entries: Vec<EntryRecord>,
}

#[derive(Debug)]
pub struct Artifact {
    record: Record,
    request: commits::Request,
}
impl Artifact {
    pub fn prepare(
        context: Context,
        snapshots: Vec<Snapshot>,
        birthday: &str,
        device: &str,
        key: &SymmetricKey,
    ) -> Result<Self, Error> {
        validate_context(context)?;
        if context.parent.is_some() {
            return Err(Error::Invalid);
        }
        if snapshots.is_empty() || snapshots.len() > commits::MAX_ENTRIES {
            return Err(Error::Invalid);
        }
        // Validate and bound all metadata before performing any encryption.
        let mut entries = Vec::new();
        let mut size = birthday
            .len()
            .checked_add(device.len())
            .ok_or(Error::TooLarge)?;
        for mut snapshot in snapshots {
            snapshot
                .dependencies
                .sort_by(|a, b| (a.kind as u8, &a.identity).cmp(&(b.kind as u8, &b.identity)));
            let comparison = validate_snapshot(&snapshot)?;
            add_size(&mut size, snapshot_size(&snapshot)?)?;
            add_size(&mut size, comparison.len())?;
            let intent_digest = intent_digest(&snapshot.key, snapshot.deleted, &comparison);
            entries.push(EntryRecord {
                snapshot,
                specifics: None,
                comparison,
                intent_digest,
            });
        }
        for entry in &mut entries {
            if let Some(plain) = &entry.snapshot.projection {
                let sealed = keys::seal_symmetric(plain, key).map_err(|_| Error::Encryption)?;
                entry.specifics = Some(commits::specifics(&sealed)?);
            }
        }
        let tags = entries
            .iter()
            .map(|e| e.snapshot.key.tag())
            .collect::<Result<Vec<_>, _>>()?;
        let wire = entries
            .iter()
            .zip(&tags)
            .map(|(entry, tag)| commits::Entry {
                kind: wire_kind(entry.snapshot.key.kind),
                tag,
                server_id: entry.snapshot.base_server_id.as_deref(),
                base_version: entry.snapshot.base_server_version,
                specifics: entry.specifics.as_deref(),
                deleted: entry.snapshot.deleted,
            })
            .collect::<Vec<_>>();
        let request = commits::Request::new(&wire, birthday, device)?;
        let mut record = Record {
            context,
            exact_request: request.body().to_vec(),
            request_digest: [0; 32],
            entries,
        };
        record.request_digest = digest(&record);
        Self::restore(record)
    }
    pub fn restore(record: Record) -> Result<Self, Error> {
        validate_context(record.context)?;
        if record.entries.is_empty() || record.entries.len() > commits::MAX_ENTRIES {
            return Err(Error::Invalid);
        }
        let mut size = 0;
        add_size(&mut size, record.exact_request.len())?;
        for entry in &record.entries {
            add_size(&mut size, snapshot_size(&entry.snapshot)?)?;
            add_size(&mut size, entry.comparison.len())?;
            add_size(&mut size, entry.specifics.as_ref().map_or(0, Vec::len))?;
        }
        if digest(&record) != record.request_digest {
            return Err(Error::Invalid);
        }
        let request = commits::Request::restore(&record.exact_request)?;
        if request.entries().len() != record.entries.len() {
            return Err(Error::Invalid);
        }
        for (entry, wire) in record.entries.iter().zip(request.entries()) {
            let snapshot = &entry.snapshot;
            if validate_snapshot(snapshot)? != entry.comparison
                || intent_digest(&snapshot.key, snapshot.deleted, &entry.comparison)
                    != entry.intent_digest
                || wire.kind != wire_kind(snapshot.key.kind)
                || wire.tag != snapshot.key.tag()?
                || wire.server_id != snapshot.base_server_id
                || wire.base_version != snapshot.base_server_version
                || wire.deleted != snapshot.deleted
                || wire.specifics != entry.specifics
            {
                return Err(Error::Invalid);
            }
        }
        Ok(Self { record, request })
    }
    pub fn record(&self) -> &Record {
        &self.record
    }
    /// Reframe a strict contiguous subset without encrypting again or changing
    /// any entry. This supplies no permission to abandon an uncertain parent:
    /// the Store must durably prove rejection and retain the complete split tree.
    pub fn subset(
        &self,
        mut context: Context,
        range: std::ops::Range<usize>,
    ) -> Result<Self, Error> {
        let old = self.record.context;
        if context.store != old.store
            || context.security_generation != old.security_generation
            || context.enrollment_epoch != old.enrollment_epoch
            || context.batch == old.batch
            || context.request == old.request
            || range.start >= range.end
            || range.end > self.record.entries.len()
            || range.len() == self.record.entries.len()
        {
            return Err(Error::Invalid);
        }
        context.parent = Some(old.batch);
        let entries = self.record.entries[range.clone()].to_vec();
        let wire = self.request.entries()[range]
            .iter()
            .map(commits::RetainedEntry::borrowed)
            .collect::<Vec<_>>();
        let request =
            commits::Request::new(&wire, self.request.birthday(), self.request.cache_guid())?;
        let mut record = Record {
            context,
            exact_request: request.body().to_vec(),
            request_digest: [0; 32],
            entries,
        };
        record.request_digest = digest(&record);
        Self::restore(record)
    }
    pub fn into_record(self) -> Record {
        self.record
    }
    pub fn request(&self) -> &commits::Request {
        &self.request
    }
    /// Restoration is not proof that today's unlocked key can send these bytes.
    pub fn verify_key(&self, key: &SymmetricKey) -> Result<(), Error> {
        for entry in &self.record.entries {
            if let Some(specifics) = &entry.specifics {
                let plain = keys::open_symmetric(commits::encrypted_payload(specifics)?, key)
                    .map_err(|_| Error::Encryption)?;
                if Some(plain.expose()) != entry.snapshot.projection.as_deref() {
                    return Err(Error::Invalid);
                }
            }
        }
        Ok(())
    }
}

fn validate_context(context: Context) -> Result<(), Error> {
    if context.security_generation < 0
        || context.enrollment_epoch < 1
        || context.parent == Some(context.batch)
    {
        return Err(Error::Invalid);
    }
    Ok(())
}
fn validate_snapshot(s: &Snapshot) -> Result<Vec<u8>, Error> {
    let own_tag = s.key.tag()?;
    if s.local_revision < 0
        || s.base_server_version < 0
        || s.local_claim.as_deref().is_some_and(str::is_empty)
        || s.base_server_id.as_deref().is_some_and(str::is_empty)
        || (s.base_server_version > 0 && s.base_server_id.is_none())
        || (s.deleted && (s.base_server_version == 0 || s.projection.is_some()))
        || (s.key.kind == Kind::Pin) != s.scope_generation.is_some()
        || s.scope_generation.is_some_and(|v| v < 0)
    {
        return Err(Error::Invalid);
    }
    let mut previous = None;
    let mut tags = BTreeSet::new();
    for dependency in &s.dependencies {
        let order = (dependency.kind as u8, &dependency.identity);
        let tag = dependency.tag()?;
        if previous.is_some_and(|p| p >= order)
            || dependency == &s.key
            || tag == own_tag
            || !tags.insert(tag)
        {
            return Err(Error::Invalid);
        }
        previous = Some(order);
    }
    if s.deleted {
        return Ok(Vec::new());
    }
    let bytes = s.projection.as_deref().ok_or(Error::Invalid)?;
    if EntityKey::from_payload(bytes)? != s.key {
        return Err(Error::Invalid);
    }
    projection::comparison(
        bytes,
        s.key.kind,
        Encoding {
            source: Source::Core,
            version: 1,
        },
    )
    .map(|c| c.bytes().to_vec())
    .map_err(|_| Error::Invalid)
}
fn wire_kind(kind: Kind) -> commits::Kind {
    match kind {
        Kind::Settings => commits::Kind::Settings,
        Kind::Space => commits::Kind::Space,
        Kind::Bookmark => commits::Kind::Bookmark,
        Kind::Pin => commits::Kind::Pin,
        Kind::Rule => commits::Kind::UrlRule,
        Kind::Profile => commits::Kind::Profile,
    }
}
fn add_size(size: &mut usize, n: usize) -> Result<(), Error> {
    *size = size.checked_add(n).ok_or(Error::TooLarge)?;
    if *size > MAX_MESSAGE_BYTES {
        return Err(Error::TooLarge);
    }
    Ok(())
}
fn snapshot_size(s: &Snapshot) -> Result<usize, Error> {
    let mut n = 128;
    for len in [
        s.key.identity.len(),
        s.local_claim.as_ref().map_or(0, String::len),
        s.projection.as_ref().map_or(0, Vec::len),
        s.base_server_id.as_ref().map_or(0, String::len),
    ] {
        add_size(&mut n, len)?;
    }
    for d in &s.dependencies {
        add_size(&mut n, d.identity.len())?;
        add_size(&mut n, 16)?;
    }
    Ok(n)
}
fn bytes(hash: &mut Sha256, value: &[u8]) {
    hash.update((value.len() as u64).to_be_bytes());
    hash.update(value);
}
fn optional(hash: &mut Sha256, value: Option<&[u8]>) {
    hash.update([u8::from(value.is_some())]);
    if let Some(value) = value {
        bytes(hash, value);
    }
}
fn key_hash(hash: &mut Sha256, key: &EntityKey) {
    hash.update([key.kind as u8]);
    bytes(hash, &key.identity);
}
fn intent_digest(key: &EntityKey, deleted: bool, comparison: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"phi-publication-intent-v1\0");
    key_hash(&mut hash, key);
    hash.update([u8::from(deleted)]);
    bytes(&mut hash, comparison);
    hash.finalize().into()
}
fn digest(record: &Record) -> [u8; 32] {
    let mut hash = Sha256::new();
    if let Some(parent) = record.context.parent {
        hash.update(b"phi-prepared-batch-child-v1\0");
        hash.update(parent.as_bytes());
    } else {
        hash.update(b"phi-prepared-batch-v1\0");
    }
    hash.update(record.context.store.as_bytes());
    hash.update(record.context.batch.as_bytes());
    hash.update(record.context.request.as_bytes());
    hash.update(record.context.security_generation.to_be_bytes());
    hash.update(record.context.enrollment_epoch.to_be_bytes());
    bytes(&mut hash, &record.exact_request);
    hash.update((record.entries.len() as u64).to_be_bytes());
    for e in &record.entries {
        let s = &e.snapshot;
        key_hash(&mut hash, &s.key);
        optional(&mut hash, s.local_claim.as_deref().map(str::as_bytes));
        optional(&mut hash, s.projection.as_deref());
        optional(&mut hash, e.specifics.as_deref());
        bytes(&mut hash, &e.comparison);
        hash.update(e.intent_digest);
        hash.update(s.local_revision.to_be_bytes());
        optional(&mut hash, s.base_server_id.as_deref().map(str::as_bytes));
        hash.update(s.base_server_version.to_be_bytes());
        optional(
            &mut hash,
            s.scope_generation
                .map(i64::to_be_bytes)
                .as_ref()
                .map(<[u8; 8]>::as_slice),
        );
        hash.update([u8::from(s.deleted)]);
        hash.update((s.dependencies.len() as u64).to_be_bytes());
        for d in &s.dependencies {
            key_hash(&mut hash, d);
        }
    }
    hash.finalize().into()
}
