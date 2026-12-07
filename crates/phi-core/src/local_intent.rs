//! Per-field local edits exist before a publication identity or owner mapping.
//! Values and command-time stamps survive independent edits and late ACKs.
use crate::wire::{self, Message, Scalar, SettingValue};
use std::collections::BTreeMap;

/// Local format tags, deliberately independent of protobuf field numbers.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
#[repr(u8)]
pub enum Field {
    Title = 1,
    Url = 2,
    SecondaryUrl = 3,
    SecondaryTitle = 4,
    SplitPartner = 5,
    /// A Pin's member list of a split of three or four panes
    /// (`split_pane_uuids`, Mac `461fd42d`; wider splits slice 6).
    SplitPanes = 6,
    /// A Pin's split orientation (`split_layout`; slice 6).
    SplitLayout = 7,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Version,
    Field,
    Malformed,
    InvalidValue,
    TooLarge,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "invalid local field intent: {self:?}")
    }
}
impl std::error::Error for Error {}
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Intents(BTreeMap<Field, SettingValue>);
impl Intents {
    pub fn get(&self, field: Field) -> Option<&SettingValue> {
        self.0.get(&field)
    }
    pub fn iter(&self) -> impl Iterator<Item = (Field, &SettingValue)> {
        self.0.iter().map(|(field, value)| (*field, value))
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub fn max_stamp(&self) -> Option<i64> {
        self.0.values().map(|v| v.updated_at_ms).max()
    }
    /// The executor supplies a reserved stamp and the most recent retained
    /// field as unknown carrier, which takes precedence over earlier intent's
    /// unknowns. Without a carrier the existing intent retains its unknowns.
    /// Other field values/stamps are never reconstructed or changed here.
    pub fn edit(
        &mut self,
        field: Field,
        value: String,
        stamp: i64,
        carrier: Option<&SettingValue>,
    ) -> Result<(), Error> {
        let floor = self
            .get(field)
            .into_iter()
            .chain(carrier)
            .map(|v| v.updated_at_ms)
            .max();
        if floor.is_some_and(|floor| stamp < floor || (stamp == floor && stamp != i64::MAX)) {
            return Err(Error::InvalidValue);
        }
        let mut next = carrier.or(self.get(field)).cloned().unwrap_or_default();
        next.value = Some(Scalar::String(value));
        next.updated_at_ms = stamp;
        validate(&next)?;
        // Bound the complete encoded record before changing any state.
        let mut candidate = self.clone();
        candidate.0.insert(field, next);
        candidate.encode()?;
        *self = candidate;
        Ok(())
    }
    /// Carries an existing field value with its own stamp and unknown fields
    /// (a widening that merges copies keeps the latest one per field, kind-31
    /// v23). Unlike [`Self::edit`] it reserves no stamp: the value is evidence
    /// that some copy already holds, so it must not be older than the field's
    /// existing intent here.
    pub fn carry(&mut self, field: Field, value: &SettingValue) -> Result<(), Error> {
        if self
            .get(field)
            .is_some_and(|old| old.updated_at_ms > value.updated_at_ms)
        {
            return Err(Error::InvalidValue);
        }
        validate(value)?;
        let mut candidate = self.clone();
        candidate.0.insert(field, value.clone());
        candidate.encode()?;
        *self = candidate;
        Ok(())
    }
    /// Drops a field's intent (slice 6: a Pin that leaves its split no longer
    /// states an orientation, as the Mac re-emits the baseline's for it).
    pub fn remove(&mut self, field: Field) {
        self.0.remove(&field);
    }
    /// Call only after the executor validates the exact sent request's ACK.
    /// The row revision must still match the prepared request, including when
    /// the logical clock saturated. An unrelated row edit conservatively keeps
    /// intent for a later reconciliation; it never changes the stored stamp.
    pub fn acknowledge(
        &mut self,
        field: Field,
        sent: &SettingValue,
        sent_revision: crate::ids::StoreRevision,
        current_revision: crate::ids::StoreRevision,
    ) -> bool {
        if sent_revision != current_revision || self.get(field) != Some(sent) {
            return false;
        }
        self.0.remove(&field);
        true
    }
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = vec![1, self.0.len() as u8];
        for (field, value) in &self.0 {
            validate(value)?;
            let bytes = value.encode();
            let length = u32::try_from(bytes.len()).map_err(|_| Error::TooLarge)?;
            let size = out
                .len()
                .checked_add(5)
                .and_then(|n| n.checked_add(bytes.len()));
            if size.is_none_or(|n| n > wire::MAX_MESSAGE_BYTES) {
                return Err(Error::TooLarge);
            }
            out.push(*field as u8);
            out.extend(length.to_be_bytes());
            out.extend(bytes);
        }
        Ok(out)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > wire::MAX_MESSAGE_BYTES {
            return Err(Error::TooLarge);
        }
        if bytes.first() != Some(&1) {
            return Err(Error::Version);
        }
        let (&count, mut remaining) = bytes
            .get(1..)
            .and_then(|b| b.split_first())
            .ok_or(Error::Malformed)?;
        if count > 7 {
            return Err(Error::Field);
        }
        let mut values = BTreeMap::new();
        let mut previous = 0;
        for _ in 0..count {
            let header = remaining.get(..5).ok_or(Error::Malformed)?;
            let field = match header[0] {
                1 => Field::Title,
                2 => Field::Url,
                3 => Field::SecondaryUrl,
                4 => Field::SecondaryTitle,
                5 => Field::SplitPartner,
                6 => Field::SplitPanes,
                7 => Field::SplitLayout,
                _ => return Err(Error::Field),
            };
            if header[0] <= previous {
                return Err(Error::Malformed);
            }
            previous = header[0];
            let length =
                u32::from_be_bytes(header[1..5].try_into().map_err(|_| Error::Malformed)?) as usize;
            remaining = &remaining[5..];
            let raw = remaining.get(..length).ok_or(Error::Malformed)?;
            let value = SettingValue::decode(raw).map_err(|_| Error::Malformed)?;
            validate(&value)?;
            // This record contains core-authored values, not an imported raw
            // envelope. Refuse noncanonical framing rather than rewrite evidence.
            if value.encode() != raw {
                return Err(Error::Malformed);
            }
            values.insert(field, value);
            remaining = &remaining[length..];
        }
        if !remaining.is_empty() {
            return Err(Error::Malformed);
        }
        Ok(Self(values))
    }
}
fn validate(value: &SettingValue) -> Result<(), Error> {
    if value.updated_at_ms <= 0 || !matches!(value.value, Some(Scalar::String(_))) {
        return Err(Error::InvalidValue);
    }
    // Unknown carrier bytes are retained, but they must be valid protobuf.
    // Known fields smuggled into the unknown carrier cannot change semantics.
    let bytes = value.encode();
    if bytes.len() > wire::MAX_MESSAGE_BYTES {
        return Err(Error::TooLarge);
    }
    if SettingValue::decode(&bytes).map_err(|_| Error::Malformed)? != *value {
        return Err(Error::InvalidValue);
    }
    Ok(())
}
