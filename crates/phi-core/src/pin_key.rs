//! Versioned internal pin tuple. This is not the legacy concatenated wire key.
use crate::wire::{MAX_MESSAGE_BYTES, PinOwner, PinTabEntity};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Version,
    Malformed,
    Empty,
    TooLarge,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "invalid pin tuple: {self:?}")
    }
}
impl std::error::Error for Error {}

/// Exact lineage, explicit owner kind and exact owner bytes. Construction only
/// validates representation; native guards, mapping and claim admission follow.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Key {
    lineage: String,
    owner: PinOwner,
}
// This is exact component order for internal maps, not wire tag, canonical
// Unicode, native visual or encoded-length order. Equality retains owner kind.
impl Ord for Key {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        fn owner(value: &PinOwner) -> (u8, &str) {
            match value {
                PinOwner::App => (0, ""),
                PinOwner::Profile(name) => (1, name),
                PinOwner::Space(name) => (2, name),
            }
        }
        self.lineage
            .cmp(&other.lineage)
            .then_with(|| owner(&self.owner).cmp(&owner(&other.owner)))
    }
}
impl PartialOrd for Key {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Key {
    pub fn new(lineage: String, owner: PinOwner) -> Result<Self, Error> {
        let name = match &owner {
            PinOwner::App => None,
            PinOwner::Profile(name) | PinOwner::Space(name) => Some(name),
        };
        if lineage.is_empty() || name.is_some_and(|s| s.is_empty()) {
            return Err(Error::Empty);
        }
        let size = lineage
            .len()
            .checked_add(6)
            .and_then(|n| name.map_or(Some(n), |s| n.checked_add(4)?.checked_add(s.len())));
        if size.is_none_or(|n| n > MAX_MESSAGE_BYTES) {
            return Err(Error::TooLarge);
        }
        Ok(Self { lineage, owner })
    }
    pub fn from_entity(entity: &PinTabEntity) -> Result<Self, Error> {
        Self::new(entity.pin_uuid.clone(), entity.owner.clone())
    }
    pub fn lineage(&self) -> &str {
        &self.lineage
    }
    pub fn owner(&self) -> &PinOwner {
        &self.owner
    }
    pub fn owner_key(&self) -> &str {
        match &self.owner {
            PinOwner::App => "app",
            PinOwner::Profile(name) | PinOwner::Space(name) => name,
        }
    }
    pub fn client_tag(&self) -> String {
        format!("phi-pin:{}:{}", self.lineage, self.owner_key())
    }
    pub fn encode(&self) -> Vec<u8> {
        fn name(out: &mut Vec<u8>, value: &str) {
            out.extend_from_slice(&(value.len() as u32).to_be_bytes());
            out.extend_from_slice(value.as_bytes());
        }
        let mut out = vec![1];
        name(&mut out, &self.lineage);
        match &self.owner {
            PinOwner::App => out.push(0),
            PinOwner::Profile(value) => {
                out.push(1);
                name(&mut out, value);
            }
            PinOwner::Space(value) => {
                out.push(2);
                name(&mut out, value);
            }
        }
        out
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_MESSAGE_BYTES {
            return Err(Error::TooLarge);
        }
        let Some((&version, mut rest)) = bytes.split_first() else {
            return Err(Error::Malformed);
        };
        if version != 1 {
            return Err(Error::Version);
        }
        fn name(rest: &mut &[u8]) -> Result<String, Error> {
            let length = u32::from_be_bytes(
                rest.get(..4)
                    .ok_or(Error::Malformed)?
                    .try_into()
                    .map_err(|_| Error::Malformed)?,
            ) as usize;
            *rest = &rest[4..];
            let value = std::str::from_utf8(rest.get(..length).ok_or(Error::Malformed)?)
                .map_err(|_| Error::Malformed)?
                .to_owned();
            *rest = &rest[length..];
            Ok(value)
        }
        let lineage = name(&mut rest)?;
        let (&kind, after) = rest.split_first().ok_or(Error::Malformed)?;
        rest = after;
        let owner = match kind {
            0 => PinOwner::App,
            1 => PinOwner::Profile(name(&mut rest)?),
            2 => PinOwner::Space(name(&mut rest)?),
            _ => return Err(Error::Malformed),
        };
        if !rest.is_empty() {
            return Err(Error::Malformed);
        }
        Self::new(lineage, owner)
    }
}
