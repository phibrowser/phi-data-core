//! Retained source projection, including an explicitly unmaterialized split.
//! A seed is never a server association or authority to attach a physical row.
use super::{Key, KeyError};
use crate::wire::{self, Message};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Seed {
    raw: Vec<u8>,
    key: Key,
    entity: wire::PhiEntity,
    awaiting_partner: bool,
}
impl Seed {
    pub fn new(raw: Vec<u8>) -> Result<Self, KeyError> {
        if raw.len() > wire::MAX_MESSAGE_BYTES {
            return Err(KeyError::TooLarge);
        }
        let entity = wire::PhiEntity::decode(&raw).map_err(|_| KeyError::Malformed)?;
        let Some(wire::EntityKind::PinTab(pin)) = &entity.kind else {
            return Err(KeyError::Malformed);
        };
        let key = Key::from_entity(pin)?;
        Ok(Self {
            raw,
            key,
            entity,
            awaiting_partner: false,
        })
    }
    pub fn key(&self) -> &Key {
        &self.key
    }
    pub fn payload(&self) -> &[u8] {
        &self.raw
    }
    pub fn entity(&self) -> &wire::PhiEntity {
        &self.entity
    }
    pub fn awaiting_partner(&self) -> bool {
        self.awaiting_partner
    }
    /// Retain source projection semantics for one already planned finite variant.
    /// The caller must prove allocation provenance, occupancy and the whole
    /// reference component. This transforms a seed; it grants no server claim.
    /// Original transport bytes remain with the source and its durable evidence.
    ///
    /// An awaiting seed (a survivor whose split partner's remote death is
    /// matched, P4 dead-partner equality, review R-g2-1b) derives an awaiting
    /// seed: the variant awaits the same partner reference.
    pub fn for_derived_lineage(
        &self,
        base: &crate::ids::PinLineage,
        ordinal: u64,
    ) -> Result<Self, KeyError> {
        if ordinal == 0 || !super::local_lineages_equal(self.key.lineage(), base.as_str()) {
            return Err(KeyError::Malformed);
        }
        let target = super::derived_lineage(&super::local_lineage_key(base.as_str()), ordinal);
        let mut entity = self.entity.clone();
        let Some(wire::EntityKind::PinTab(pin)) = &mut entity.kind else {
            return Err(KeyError::Malformed);
        };
        pin.pin_uuid = target.as_str().into();
        let derived = Self::new(entity.encode())?;
        if self.awaiting_partner {
            derived.with_awaiting_partner()
        } else {
            Ok(derived)
        }
    }
    /// Persist an already admitted physical wait. The caller proves physical
    /// absence and no accepted split edit; payload shape alone proves neither.
    /// The original partner spelling, stamps and unknowns remain untouched.
    pub fn with_awaiting_partner(mut self) -> Result<Self, KeyError> {
        let Some(wire::EntityKind::PinTab(pin)) = &self.entity.kind else {
            return Err(KeyError::Malformed);
        };
        let partner = super::local_lineage_key(wire::value(&pin.split_partner_uuid).str());
        if !super::accepts_lineage(&partner)
            || partner == super::local_lineage_key(self.key.lineage())
        {
            return Err(KeyError::Malformed);
        }
        self.awaiting_partner = true;
        Ok(self)
    }
    /// Called only with an explicit unlink/replacement or a proved resolution.
    /// Clearing this local flag never rewrites the retained wire projection.
    pub fn without_awaiting_partner(mut self) -> Self {
        self.awaiting_partner = false;
        self
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(1 + self.raw.len());
        bytes.push(if self.awaiting_partner { 2 } else { 1 });
        bytes.extend_from_slice(&self.raw);
        bytes
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, KeyError> {
        // The local version byte must not shrink the wire payload's limit.
        if bytes.len() > wire::MAX_MESSAGE_BYTES + 1 {
            return Err(KeyError::TooLarge);
        }
        let Some((&version, raw)) = bytes.split_first() else {
            return Err(KeyError::Malformed);
        };
        match version {
            1 => Self::new(raw.to_vec()),
            2 => Self::new(raw.to_vec())?.with_awaiting_partner(),
            _ => Err(KeyError::Version),
        }
    }
}
