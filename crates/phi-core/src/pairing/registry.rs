//! Read-only Profile registry projection. HTTP DTO metadata does not supply key
//! or mapping authority; only an authenticated, installable envelope is readable.
use super::{identities, profiles::Remote};
use crate::{
    ids::ProfileUuid,
    keys::{SymmetricKey, profiles::Payload},
    merge::client_tag_hash,
    wire::MAX_MESSAGE_BYTES,
};
use base64::Engine;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_PROFILES: usize = 200_000;
pub const MAX_ENVELOPE_BYTES: usize = 4096;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    TooLarge,
    Malformed,
    AmbiguousIdentity,
    WrongIdentity,
}
#[derive(Deserialize)]
struct Summary {
    profile_uuid: String,
}
#[derive(Deserialize)]
struct Envelope {
    profile_uuid: String,
    profile_key_envelope: String,
}

pub fn decode_list(bytes: &[u8]) -> Result<Vec<ProfileUuid>, Error> {
    if bytes.len() > MAX_MESSAGE_BYTES {
        return Err(Error::TooLarge);
    }
    let summaries: Vec<Summary> = serde_json::from_slice(bytes).map_err(|_| Error::Malformed)?;
    if summaries.len() > MAX_PROFILES {
        return Err(Error::TooLarge);
    }
    identities(summaries.iter().map(|s| s.profile_uuid.as_str()))
        .map_err(|_| Error::AmbiguousIdentity)?;
    let mut seen = BTreeSet::new();
    summaries
        .into_iter()
        .map(|s| {
            let id = ProfileUuid::new(s.profile_uuid).map_err(|_| Error::Malformed)?;
            if !seen.insert(id.clone()) {
                return Err(Error::AmbiguousIdentity);
            }
            Ok(id)
        })
        .collect()
}
pub fn decode_envelope(expected: &ProfileUuid, bytes: &[u8]) -> Result<Vec<u8>, Error> {
    if bytes.len() > 16 * 1024 {
        return Err(Error::TooLarge);
    }
    let envelope: Envelope = serde_json::from_slice(bytes).map_err(|_| Error::Malformed)?;
    if envelope.profile_uuid != expected.as_str() {
        return Err(Error::WrongIdentity);
    }
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(envelope.profile_key_envelope)
        .map_err(|_| Error::Malformed)?;
    if bytes.len() > MAX_ENVELOPE_BYTES {
        return Err(Error::TooLarge);
    }
    Ok(bytes)
}
pub fn describe(id: &ProfileUuid, envelope: Option<&[u8]>, ark: &SymmetricKey) -> Remote {
    let payload = envelope.and_then(|bytes| Payload::open(bytes, ark).ok());
    Remote {
        id: id.clone(),
        name: payload.as_ref().map(|p| p.name().into()),
        is_default: payload.as_ref().and_then(Payload::is_default),
    }
}
pub fn visible(
    remotes: &[Remote],
    names: &BTreeMap<String, String>,
    tombstones: &BTreeSet<String>,
) -> Result<Vec<Remote>, Error> {
    identities(
        remotes
            .iter()
            .map(|r| r.id.as_str())
            .chain(names.keys().map(String::as_str)),
    )
    .map_err(|_| Error::AmbiguousIdentity)?;
    Ok(remotes
        .iter()
        .filter(|r| {
            !tombstones.contains(&client_tag_hash(&format!("phi-profile:{}", r.id.as_str())))
        })
        .map(|r| {
            let mut out = r.clone();
            // A readable domain name cannot make an unreadable Profile key eligible.
            if out.name.is_some()
                && let Some(name) = names.get(r.id.as_str())
            {
                out.name = Some(name.clone());
            }
            out
        })
        .collect())
}
/// Profile identities from registry rows and Space ownership share one exact
/// namespace even when no live Profile entity supplied a display name.
pub fn validate_owners(remotes: &[Remote], spaces: &[super::spaces::Remote]) -> Result<(), Error> {
    identities(
        remotes
            .iter()
            .map(|r| r.id.as_str())
            .chain(spaces.iter().map(|s| s.profile.as_str())),
    )
    .map_err(|_| Error::AmbiguousIdentity)
}
/// Encode the exact opaque ID as one URL path component, including slash/NUL.
pub fn profile_path(id: &ProfileUuid) -> String {
    const HEX: &[u8] = b"0123456789ABCDEF";
    let mut out = String::from("/keys/v1/profiles/");
    for b in id.as_str().bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(HEX[(b >> 4) as usize]));
            out.push(char::from(HEX[(b & 15) as usize]));
        }
    }
    out
}
