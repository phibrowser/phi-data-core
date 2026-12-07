//! Accepted local metadata edits precede account enrollment and mappings.
//! A local Profile binding is deliberately not a wire Profile UUID; only the
//! Store's current mapping owner may translate it when building a projection.
use crate::{
    ids::{OperationId, StoreRevision},
    wire::{self, Message, Scalar, SettingValue},
};
use std::collections::BTreeMap;

#[path = "metadata_seed.rs"]
mod seed;
pub use seed::Seed;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Kind {
    Profile = 1,
    Space = 2,
}

/// Local format tags, independent of protobuf tags and the sync kind numbers.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
#[repr(u8)]
pub enum Field {
    Name = 1,
    LocalProfile = 2,
    Color = 3,
    Icon = 4,
    Rank = 5,
    Theme = 6,
    OpacityLight = 7,
    OpacityDark = 8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Version,
    Kind,
    Field,
    Malformed,
    InvalidValue,
    TooLarge,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "invalid local metadata intent: {self:?}")
    }
}
impl std::error::Error for Error {}

/// Provenance for a completed Existing-Space choice awaiting account replay.
/// The Store must validate its exact parent, receipt and mapping on every mount.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReviewedFields {
    operation: OperationId,
    revision: StoreRevision,
    mask: u8,
}
impl ReviewedFields {
    pub fn operation(self) -> OperationId {
        self.operation
    }
    pub fn revision(self) -> StoreRevision {
        self.revision
    }
    pub fn contains(self, field: Field) -> bool {
        self.mask & (1 << (field as u8 - 1)) != 0
    }
}
const REVIEWED_FIELDS: u8 = 0xed; // Name, Color, Icon, Theme, Light, Dark.

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Intents {
    kind: Kind,
    values: BTreeMap<Field, SettingValue>,
    reviewed: Option<ReviewedFields>,
    native_name: Option<String>,
}
impl Intents {
    pub fn new(kind: Kind) -> Self {
        Self {
            kind,
            values: BTreeMap::new(),
            reviewed: None,
            native_name: None,
        }
    }
    pub fn kind(&self) -> Kind {
        self.kind
    }
    /// Actual native counterpart of the completed local Profile name edit.
    /// It is local evidence, never a replacement for the authored wire value.
    pub fn native_name(&self) -> Option<&str> {
        self.native_name.as_deref()
    }
    pub fn set_native_name(&mut self, name: &str) -> Result<(), Error> {
        if self.kind != Kind::Profile {
            return Err(Error::Kind);
        }
        if name.is_empty() || !self.values.contains_key(&Field::Name) {
            return Err(Error::InvalidValue);
        }
        if name.len() > wire::MAX_MESSAGE_BYTES / 4 {
            return Err(Error::TooLarge);
        }
        let mut candidate = self.clone();
        candidate.native_name = Some(name.into());
        candidate.encode()?;
        *self = candidate;
        Ok(())
    }
    pub fn get(&self, field: Field) -> Option<&SettingValue> {
        if self.awaiting_reviewed_field(field) {
            None
        } else {
            self.values.get(&field)
        }
    }
    pub fn pending_review(&self) -> Option<ReviewedFields> {
        self.reviewed
    }
    pub fn awaiting_reviewed_field(&self, field: Field) -> bool {
        self.reviewed.is_some_and(|r| r.contains(field))
    }
    /// Retain old bytes while transferring these fields' next application to
    /// the account replay. This pure transition is not proof of user consent.
    pub fn await_reviewed_fields(
        &mut self,
        operation: OperationId,
        revision: StoreRevision,
    ) -> Result<(), Error> {
        if self.kind != Kind::Space || revision.get() == 0 || self.reviewed.is_some() {
            return Err(Error::InvalidValue);
        }
        let mut candidate = self.clone();
        candidate.reviewed = Some(ReviewedFields {
            operation,
            revision,
            mask: REVIEWED_FIELDS,
        });
        candidate.encode()?;
        *self = candidate;
        Ok(())
    }
    /// An applied account arrival consumes only the still-retired fields.
    pub fn land_reviewed_fields(&mut self) {
        if let Some(reviewed) = self.reviewed.take() {
            self.values.retain(|field, _| !reviewed.contains(*field));
        }
    }
    /// Account cleanup abandons the old target; raw local values remain valid.
    pub fn cancel_reviewed_fields(&mut self) {
        self.reviewed = None;
    }
    pub fn iter(&self) -> impl Iterator<Item = (Field, &SettingValue)> {
        self.values
            .iter()
            .filter(|(f, _)| !self.awaiting_reviewed_field(**f))
            .map(|(f, v)| (*f, v))
    }
    /// Includes retired values for storage/model validation, never for merging.
    pub fn retained_iter(&self) -> impl Iterator<Item = (Field, &SettingValue)> {
        self.values.iter().map(|(f, v)| (*f, v))
    }
    pub fn is_empty(&self) -> bool {
        self.values.is_empty() && self.reviewed.is_none()
    }
    pub fn max_stamp(&self) -> Option<i64> {
        self.values.values().map(|v| v.updated_at_ms).max()
    }

    /// Preserve untouched fields and the latest field's unknown carrier. The
    /// executor reserves time before the data transaction; this has no clock.
    pub fn edit(
        &mut self,
        field: Field,
        value: Scalar,
        stamp: i64,
        carrier: Option<&SettingValue>,
    ) -> Result<(), Error> {
        if self
            .values
            .get(&field)
            .into_iter()
            .chain(carrier)
            .any(|v| stamp < v.updated_at_ms || (stamp == v.updated_at_ms && stamp != i64::MAX))
        {
            return Err(Error::InvalidValue);
        }
        let mut next = carrier
            .or(self.values.get(&field))
            .cloned()
            .unwrap_or_default();
        next.value = Some(value);
        next.updated_at_ms = stamp;
        validate(self.kind, field, &next)?;
        let mut candidate = self.clone();
        candidate.values.insert(field, next);
        if self.kind == Kind::Profile {
            candidate.native_name = None;
        }
        if let Some(reviewed) = &mut candidate.reviewed {
            reviewed.mask &= !(1 << (field as u8 - 1));
            if reviewed.mask == 0 {
                candidate.reviewed = None;
            }
        }
        candidate.encode()?;
        *self = candidate;
        Ok(())
    }

    /// Only after the exact prepared request's ACK and mapping checks. `sent`
    /// is the original LOCAL value (including a local Profile ID), not an
    /// unverified wire value. Revision equality protects saturated-clock ABA.
    pub fn acknowledge(
        &mut self,
        field: Field,
        sent: &SettingValue,
        sent_revision: StoreRevision,
        current_revision: StoreRevision,
    ) -> bool {
        if sent_revision != current_revision || self.get(field) != Some(sent) {
            return false;
        }
        self.values.remove(&field);
        if self.kind == Kind::Profile {
            self.native_name = None;
        }
        true
    }
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = vec![
            if self.native_name.is_some() {
                3
            } else if self.reviewed.is_some() {
                2
            } else {
                1
            },
            self.kind as u8,
            self.values.len() as u8,
        ];
        if let Some(name) = &self.native_name {
            if self.kind != Kind::Profile
                || self.reviewed.is_some()
                || name.is_empty()
                || !self.values.contains_key(&Field::Name)
            {
                return Err(Error::InvalidValue);
            }
            if name.len() > wire::MAX_MESSAGE_BYTES / 4 {
                return Err(Error::TooLarge);
            }
            out.extend((name.len() as u32).to_be_bytes());
            out.extend(name.as_bytes());
        }
        if let Some(reviewed) = self.reviewed {
            out.extend(reviewed.operation.as_bytes());
            out.extend(reviewed.revision.get().to_be_bytes());
            out.push(reviewed.mask);
        }
        let limit = wire::MAX_MESSAGE_BYTES + if self.reviewed.is_some() { 25 } else { 0 };
        for (field, value) in &self.values {
            validate(self.kind, *field, value)?;
            let bytes = value.encode();
            let n = u32::try_from(bytes.len()).map_err(|_| Error::TooLarge)?;
            if out
                .len()
                .checked_add(5)
                .and_then(|n| n.checked_add(bytes.len()))
                .is_none_or(|n| n > limit)
            {
                return Err(Error::TooLarge);
            }
            out.push(*field as u8);
            out.extend(n.to_be_bytes());
            out.extend(bytes);
        }
        Ok(out)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let limit = wire::MAX_MESSAGE_BYTES + if bytes.first() == Some(&2) { 25 } else { 0 };
        if bytes.len() > limit {
            return Err(Error::TooLarge);
        }
        if !matches!(bytes.first(), Some(1..=3)) {
            return Err(Error::Version);
        }
        let kind = match bytes.get(1) {
            Some(1) => Kind::Profile,
            Some(2) => Kind::Space,
            _ => return Err(Error::Kind),
        };
        let count = *bytes.get(2).ok_or(Error::Malformed)?;
        if count > 8 {
            return Err(Error::Field);
        }
        let mut result = Self::new(kind);
        let mut input = if bytes[0] == 2 {
            if kind != Kind::Space {
                return Err(Error::Kind);
            }
            let header = bytes.get(..28).ok_or(Error::Malformed)?;
            let revision =
                i64::from_be_bytes(header[19..27].try_into().map_err(|_| Error::Malformed)?);
            let mask = header[27];
            if revision <= 0 || mask == 0 || mask & !REVIEWED_FIELDS != 0 {
                return Err(Error::InvalidValue);
            }
            result.reviewed = Some(ReviewedFields {
                operation: OperationId::from_bytes(
                    header[3..19].try_into().map_err(|_| Error::Malformed)?,
                ),
                revision: StoreRevision::new(revision).map_err(|_| Error::InvalidValue)?,
                mask,
            });
            &bytes[28..]
        } else if bytes[0] == 3 {
            if kind != Kind::Profile {
                return Err(Error::Kind);
            }
            let n = u32::from_be_bytes(
                bytes
                    .get(3..7)
                    .ok_or(Error::Malformed)?
                    .try_into()
                    .map_err(|_| Error::Malformed)?,
            ) as usize;
            if n == 0 || count != 1 {
                return Err(Error::InvalidValue);
            }
            if n > wire::MAX_MESSAGE_BYTES / 4 {
                return Err(Error::TooLarge);
            }
            let raw = bytes.get(7..7 + n).ok_or(Error::Malformed)?;
            result.native_name = Some(
                std::str::from_utf8(raw)
                    .map_err(|_| Error::Malformed)?
                    .into(),
            );
            &bytes[7 + n..]
        } else {
            &bytes[3..]
        };
        let mut previous = 0;
        for _ in 0..count {
            let header = input.get(..5).ok_or(Error::Malformed)?;
            let field = match header[0] {
                1 => Field::Name,
                2 => Field::LocalProfile,
                3 => Field::Color,
                4 => Field::Icon,
                5 => Field::Rank,
                6 => Field::Theme,
                7 => Field::OpacityLight,
                8 => Field::OpacityDark,
                _ => return Err(Error::Field),
            };
            if header[0] <= previous {
                return Err(Error::Malformed);
            }
            previous = header[0];
            let n =
                u32::from_be_bytes(header[1..5].try_into().map_err(|_| Error::Malformed)?) as usize;
            input = &input[5..];
            let raw = input.get(..n).ok_or(Error::Malformed)?;
            let value = SettingValue::decode(raw).map_err(|_| Error::Malformed)?;
            validate(kind, field, &value)?;
            if value.encode() != raw {
                return Err(Error::Malformed);
            }
            result.values.insert(field, value);
            input = &input[n..];
        }
        if !input.is_empty() {
            return Err(Error::Malformed);
        }
        Ok(result)
    }
}
fn validate(kind: Kind, field: Field, value: &SettingValue) -> Result<(), Error> {
    if kind == Kind::Profile && field != Field::Name {
        return Err(Error::Field);
    }
    if value.updated_at_ms <= 0 {
        return Err(Error::InvalidValue);
    }
    match (field, &value.value) {
        (Field::OpacityLight | Field::OpacityDark, Some(Scalar::Int(_))) => {}
        (Field::OpacityLight | Field::OpacityDark, _) => return Err(Error::InvalidValue),
        (Field::LocalProfile, Some(Scalar::String(s))) if !s.is_empty() => {}
        (Field::LocalProfile, _) => return Err(Error::InvalidValue),
        (Field::Rank, Some(Scalar::String(s))) if crate::rank::is_legal(s) => {}
        (Field::Rank, _) => return Err(Error::InvalidValue),
        (_, Some(Scalar::String(_))) => {}
        _ => return Err(Error::InvalidValue),
    }
    let bytes = value.encode();
    if bytes.len() > wire::MAX_MESSAGE_BYTES {
        return Err(Error::TooLarge);
    }
    // The carrier may contain unknown protobuf fields, never smuggled known
    // fields that change the typed value when decoded.
    if SettingValue::decode(&bytes).map_err(|_| Error::Malformed)? != *value {
        return Err(Error::InvalidValue);
    }
    Ok(())
}
