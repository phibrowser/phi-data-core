//! Retained field provenance, never a current mapping or server association.
use super::{Error, Kind};
use crate::wire::{self, EntityKind, Message, PhiEntity};

const HEADER_BYTES: usize = 6;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Seed {
    kind: Kind,
    payload: Vec<u8>,
    entity: PhiEntity,
}
impl Seed {
    pub fn from_payload(payload: &[u8]) -> Result<Self, Error> {
        // The internal wrapper must not reduce the accepted wire boundary.
        if payload.len() > wire::MAX_MESSAGE_BYTES {
            return Err(Error::TooLarge);
        }
        let entity = PhiEntity::decode(payload).map_err(|_| Error::Malformed)?;
        let kind = match &entity.kind {
            Some(EntityKind::Profile(p)) if !p.profile_uuid.is_empty() => Kind::Profile,
            Some(EntityKind::Space(s)) if !s.space_uuid.is_empty() => Kind::Space,
            _ => return Err(Error::Kind),
        };
        crate::projection::validate_known_scalars(&entity).map_err(|_| Error::InvalidValue)?;
        Ok(Self {
            kind,
            payload: payload.into(),
            entity,
        })
    }
    pub fn kind(&self) -> Kind {
        self.kind
    }
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }
    pub fn entity(&self) -> &PhiEntity {
        &self.entity
    }
    pub fn max_stamp(&self) -> i64 {
        crate::projection::logical_max(&self.entity).unwrap_or(0)
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = vec![1, self.kind as u8];
        bytes.extend((self.payload.len() as u32).to_be_bytes());
        bytes.extend(&self.payload);
        bytes
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > wire::MAX_MESSAGE_BYTES + HEADER_BYTES {
            return Err(Error::TooLarge);
        }
        if bytes.first() != Some(&1) {
            return Err(Error::Version);
        }
        let header = bytes.get(..6).ok_or(Error::Malformed)?;
        let n = u32::from_be_bytes(header[2..6].try_into().map_err(|_| Error::Malformed)?) as usize;
        if n != bytes.len() - 6 {
            return Err(Error::Malformed);
        }
        let result = Self::from_payload(&bytes[6..])?;
        if result.kind as u8 != header[1] {
            return Err(Error::Kind);
        }
        Ok(result)
    }
}
