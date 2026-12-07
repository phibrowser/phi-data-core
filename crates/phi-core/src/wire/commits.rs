//! Bounded Phi commit framing. Construct once and retain `Request::body()` before
//! transport. Parsing a response yields evidence, never permission to acknowledge
//! a local row: the store must reconcile the retained sent projection atomically.
use super::{DecodeError, MAX_MESSAGE_BYTES, Reader, put_bytes, put_int};
use std::collections::BTreeSet;

pub const MAX_ENTRIES: usize = 25;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Decode(DecodeError),
    InvalidRequest,
    MalformedResponse,
    ReconfigurationRequired,
    Server(i32),
}
impl From<DecodeError> for Error {
    fn from(error: DecodeError) -> Self {
        Self::Decode(error)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    Settings,
    Space,
    Bookmark,
    Pin,
    UrlRule,
    Profile,
}
impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Self::Settings => "phi-settings",
            Self::Space => "phi-space",
            Self::Bookmark => "phi-bookmark",
            Self::Pin => "phi-pin",
            Self::UrlRule => "phi-urlrule",
            Self::Profile => "phi-profile",
        }
    }
}

pub struct Entry<'a> {
    pub kind: Kind,
    pub tag: &'a str,
    pub server_id: Option<&'a str>,
    pub base_version: i64,
    /// Exact serialized EntitySpecifics, including unknown fields and their order.
    /// Live commits require Phi ciphertext; tombstones omit this field entirely.
    pub specifics: Option<&'a [u8]>,
    pub deleted: bool,
}

/// Wrap freshly encrypted bytes. Retried/imported specifics must be retained,
/// not reconstructed with this helper. This is a codec bound, not a server limit.
pub fn specifics(ciphertext: &[u8]) -> Result<Vec<u8>, Error> {
    if ciphertext.is_empty() {
        return Err(Error::InvalidRequest);
    }
    if ciphertext.len() > MAX_MESSAGE_BYTES - 16 {
        return Err(DecodeError::TooLarge.into());
    }
    let mut phi = Vec::new();
    put_bytes(&mut phi, 1, ciphertext);
    let mut out = Vec::new();
    put_bytes(&mut out, 2000, &phi);
    Ok(out)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RetainedEntry {
    pub kind: Kind,
    pub tag: String,
    pub server_id: Option<String>,
    pub base_version: i64,
    pub specifics: Option<Vec<u8>>,
    pub deleted: bool,
}
impl RetainedEntry {
    pub fn borrowed(&self) -> Entry<'_> {
        Entry {
            kind: self.kind,
            tag: &self.tag,
            server_id: self.server_id.as_deref(),
            base_version: self.base_version,
            specifics: self.specifics.as_deref(),
            deleted: self.deleted,
        }
    }
}

/// Immutable batch bytes and the positional identity/version bindings needed to
/// validate a response. No mutable host-built response array is accepted.
#[derive(Debug)]
pub struct Request {
    body: Vec<u8>,
    birthday: String,
    cache_guid: String,
    entries: Vec<RetainedEntry>,
}
impl Request {
    pub fn new(entries: &[Entry<'_>], birthday: &str, cache_guid: &str) -> Result<Self, Error> {
        if entries.is_empty()
            || entries.len() > MAX_ENTRIES
            || birthday.is_empty()
            || cache_guid.is_empty()
        {
            return Err(Error::InvalidRequest);
        }
        // Bound allocations before copying untrusted inputs. The allowance covers
        // every protobuf tag/length/default field even at maximum scalar width.
        let mut bound = birthday
            .len()
            .checked_add(cache_guid.len())
            .and_then(|n| n.checked_add(64))
            .ok_or(DecodeError::TooLarge)?;
        let mut tags = BTreeSet::new();
        let mut ids = BTreeSet::new();
        for entry in entries {
            if entry.tag.is_empty()
                || !tags.insert(entry.tag)
                || entry.base_version < 0
                || entry.server_id.is_some_and(str::is_empty)
                || (entry.base_version > 0 && entry.server_id.is_none())
                || entry.server_id.is_some_and(|id| !ids.insert(id))
                || (entry.deleted && (entry.base_version == 0 || entry.specifics.is_some()))
                || (!entry.deleted && entry.specifics.is_none())
            {
                return Err(Error::InvalidRequest);
            }
            for size in [
                entry.tag.len(),
                entry.server_id.map_or(0, str::len),
                entry.specifics.map_or(0, <[u8]>::len),
                128,
            ] {
                bound = bound.checked_add(size).ok_or(DecodeError::TooLarge)?;
            }
            if bound > MAX_MESSAGE_BYTES {
                return Err(DecodeError::TooLarge.into());
            }
            if let Some(bytes) = entry.specifics {
                encrypted_payload(bytes)?;
            }
        }
        let mut commit = Vec::new();
        let mut retained = Vec::new();
        for entry in entries {
            let mut wire = Vec::new();
            if let Some(id) = entry.server_id {
                put_bytes(&mut wire, 1, id.as_bytes());
            }
            put_int(&mut wire, 4, entry.base_version as u64);
            put_bytes(&mut wire, 7, entry.kind.name().as_bytes());
            if entry.deleted {
                put_int(&mut wire, 18, 1);
            }
            if let Some(bytes) = entry.specifics {
                put_bytes(&mut wire, 21, bytes);
            }
            put_bytes(&mut wire, 23, entry.tag.as_bytes());
            put_bytes(&mut commit, 1, &wire);
            retained.push(RetainedEntry {
                kind: entry.kind,
                tag: entry.tag.to_owned(),
                server_id: entry.server_id.map(str::to_owned),
                base_version: entry.base_version,
                specifics: entry.specifics.map(<[u8]>::to_vec),
                deleted: entry.deleted,
            });
        }
        put_bytes(&mut commit, 2, cache_guid.as_bytes());
        let mut body = Vec::new();
        put_bytes(&mut body, 1, b"");
        put_int(&mut body, 2, 99);
        put_int(&mut body, 3, 1);
        put_bytes(&mut body, 4, &commit);
        put_bytes(&mut body, 7, birthday.as_bytes());
        Ok(Self {
            body,
            birthday: birthday.to_owned(),
            cache_guid: cache_guid.to_owned(),
            entries: retained,
        })
    }

    pub fn body(&self) -> &[u8] {
        &self.body
    }

    pub fn birthday(&self) -> &str {
        &self.birthday
    }
    pub fn cache_guid(&self) -> &str {
        &self.cache_guid
    }
    pub fn entries(&self) -> &[RetainedEntry] {
        &self.entries
    }

    /// Restore this codec's retained request format, including exact opaque
    /// EntitySpecifics. A valid protobuf with noncanonical outer framing is not
    /// a valid Core journal: reject it rather than silently rewriting a retry.
    /// This restores evidence only; it grants no dispatch authority.
    pub fn restore(bytes: &[u8]) -> Result<Self, Error> {
        let mut reader = Reader::new(bytes)?;
        let (mut birthday, mut commit) = (None, None);
        while let Some(field) = reader.next()? {
            match (field.number, field.kind) {
                (4, 2) => unique(&mut commit, field.bytes()?)?,
                (7, 2) => unique(&mut birthday, field.string()?)?,
                _ => {}
            }
        }
        let mut reader = Reader::new(commit.ok_or(Error::InvalidRequest)?)?;
        let mut entries = Vec::new();
        let mut cache_guid = None;
        while let Some(field) = reader.next()? {
            match (field.number, field.kind) {
                (1, 2) => {
                    if entries.len() == MAX_ENTRIES {
                        return Err(Error::InvalidRequest);
                    }
                    entries.push(restore_entry(field.bytes()?)?);
                }
                (2, 2) => unique(&mut cache_guid, field.string()?)?,
                _ => {}
            }
        }
        let request = Self::new(
            &entries
                .iter()
                .map(RetainedEntry::borrowed)
                .collect::<Vec<_>>(),
            &birthday.ok_or(Error::InvalidRequest)?,
            &cache_guid.ok_or(Error::InvalidRequest)?,
        )?;
        if request.body() != bytes {
            return Err(Error::InvalidRequest);
        }
        Ok(request)
    }

    /// Validate the entire batch before returning any per-entry success. Any
    /// error preserves outcome uncertainty; it is not proof of server rollback.
    pub fn decode_response(&self, bytes: &[u8]) -> Result<Vec<Outcome>, Error> {
        let mut reader = Reader::new(bytes)?;
        let mut commit = None;
        let mut birthday = None;
        let mut code = None;
        let mut nested = None;
        while let Some(f) = reader.next()? {
            match f.number {
                1 => unique(&mut commit, f.bytes()?)?,
                4 => unique(&mut code, f.integer()? as i32)?,
                6 => unique(&mut birthday, f.string()?)?,
                13 => {
                    let mut error = Reader::new(f.bytes()?)?;
                    let mut kind = None;
                    while let Some(f) = error.next()? {
                        if f.number == 1 {
                            unique(&mut kind, f.integer()? as i32)?;
                        }
                    }
                    unique(&mut nested, kind.unwrap_or(100))?;
                }
                _ => {}
            }
        }
        for code in [code, nested].into_iter().flatten() {
            match code {
                0 => {}
                2 => return Err(Error::ReconfigurationRequired),
                n => return Err(Error::Server(n)),
            }
        }
        let birthday = birthday
            .filter(|v| !v.is_empty())
            .ok_or(Error::MalformedResponse)?;
        if birthday != self.birthday {
            return Err(Error::ReconfigurationRequired);
        }
        let mut reader = Reader::new(commit.ok_or(Error::MalformedResponse)?)?;
        let mut replies = Vec::new();
        let mut returned_ids = BTreeSet::new();
        while let Some(f) = reader.next()? {
            if f.number != 1 {
                continue;
            }
            let index = replies.len();
            let base = self.entries.get(index).ok_or(Error::MalformedResponse)?;
            let reply = read_reply(f.group()?, base)?;
            if let Some(id) = reply.id()
                && (!returned_ids.insert(id.to_owned())
                    || self
                        .entries
                        .iter()
                        .enumerate()
                        .any(|(i, other)| i != index && other.server_id.as_deref() == Some(id)))
            {
                return Err(Error::MalformedResponse);
            }
            replies.push(reply);
        }
        if replies.len() != self.entries.len() {
            return Err(Error::MalformedResponse);
        }
        Ok(replies)
    }
}

fn restore_entry(bytes: &[u8]) -> Result<RetainedEntry, Error> {
    let mut reader = Reader::new(bytes)?;
    let (mut id, mut version, mut name, mut deleted, mut specifics, mut tag) =
        (None, None, None, None, None, None);
    while let Some(field) = reader.next()? {
        match (field.number, field.kind) {
            (1, 2) => unique(&mut id, field.string()?.to_owned())?,
            (4, 0) => unique(&mut version, field.integer()? as i64)?,
            (7, 2) => unique(&mut name, field.string()?)?,
            (18, 0) => unique(&mut deleted, field.integer()? == 1)?,
            (21, 2) => unique(&mut specifics, field.bytes()?.to_vec())?,
            (23, 2) => unique(&mut tag, field.string()?.to_owned())?,
            _ => {}
        }
    }
    let kind = match name.as_deref().ok_or(Error::InvalidRequest)? {
        "phi-settings" => Kind::Settings,
        "phi-space" => Kind::Space,
        "phi-bookmark" => Kind::Bookmark,
        "phi-pin" => Kind::Pin,
        "phi-urlrule" => Kind::UrlRule,
        "phi-profile" => Kind::Profile,
        _ => return Err(Error::InvalidRequest),
    };
    Ok(RetainedEntry {
        kind,
        tag: tag.ok_or(Error::InvalidRequest)?,
        server_id: id,
        base_version: version.ok_or(Error::InvalidRequest)?,
        specifics,
        deleted: deleted.unwrap_or(false),
    })
}

fn unique<T>(slot: &mut Option<T>, value: T) -> Result<(), Error> {
    if slot.replace(value).is_some() {
        return Err(Error::MalformedResponse);
    }
    Ok(())
}

/// Inspect retained specifics without rebuilding their wrapper. This exposes
/// ciphertext only; today's domain key must still verify the sent projection.
pub fn encrypted_payload(bytes: &[u8]) -> Result<&[u8], Error> {
    let mut reader = Reader::new(bytes)?;
    let mut ciphertext = &[][..];
    while let Some(f) = reader.next()? {
        if (f.number, f.kind) == (2000, 2) {
            let mut phi = Reader::new(f.bytes()?)?;
            while let Some(f) = phi.next()? {
                if (f.number, f.kind) == (1, 2) {
                    ciphertext = f.bytes()?;
                }
            }
        }
    }
    if ciphertext.is_empty() {
        return Err(Error::InvalidRequest);
    }
    Ok(ciphertext)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServerIdentity {
    pub id: String,
    pub version: i64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Outcome {
    Accepted(ServerIdentity),
    /// Partial conflict evidence must survive, but cannot by itself form a new
    /// cursor pair. The Store must reconcile it with the retained base and pull.
    Conflict {
        id: Option<String>,
        version: Option<i64>,
    },
    Retry,
    InvalidMessage,
    OverQuota,
    TransientError,
}
impl Outcome {
    fn id(&self) -> Option<&str> {
        match self {
            Self::Accepted(value) => Some(&value.id),
            Self::Conflict { id, .. } => id.as_deref(),
            _ => None,
        }
    }
}

fn read_reply(bytes: &[u8], base: &RetainedEntry) -> Result<Outcome, Error> {
    let mut reader = Reader::new(bytes)?;
    let (mut code, mut id, mut version) = (None, None, None);
    while let Some(f) = reader.next()? {
        match f.number {
            2 => unique(&mut code, f.integer()?)?,
            3 => unique(&mut id, f.string()?)?,
            6 => unique(&mut version, f.integer()? as i64)?,
            _ => {}
        }
    }
    let id = id.filter(|id| !id.is_empty());
    let version = version.filter(|version| *version > 0 && *version >= base.base_version);
    Ok(match code {
        Some(1) => Outcome::Accepted(ServerIdentity {
            id: id.ok_or(Error::MalformedResponse)?,
            version: version.ok_or(Error::MalformedResponse)?,
        }),
        Some(2) => Outcome::Conflict { id, version },
        Some(3) => Outcome::Retry,
        Some(4) => Outcome::InvalidMessage,
        Some(5) => Outcome::OverQuota,
        Some(6) => Outcome::TransientError,
        _ => return Err(Error::MalformedResponse),
    })
}
