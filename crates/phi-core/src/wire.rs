//! Phi protobuf compatibility codec. Field presence and unknown bytes are data.
//!
//! Decoding is bounded and atomic: a failure never returns a partly decoded value.
//! The initial 16 MiB payload bound must be checked against server/host limits before
//! production integration; it is not a claim about the server's acceptance limit.

use std::{collections::BTreeMap, fmt};

pub mod commits;
pub mod updates;

pub const MAX_MESSAGE_BYTES: usize = 16 * 1024 * 1024;
const MAX_GROUP_DEPTH: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    TooLarge,
    Truncated,
    VarintOverflow,
    InvalidTag,
    WrongWireType,
    InvalidUtf8,
    InvalidGroup,
    GroupDepth,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid Phi protobuf: {self:?}")
    }
}
impl std::error::Error for DecodeError {}

pub trait Message: Default + Sized {
    fn decode(bytes: &[u8]) -> Result<Self, DecodeError>;
    fn encode(&self) -> Vec<u8>;
}

trait MergeMessage: Message {
    fn merge_from(&mut self, bytes: &[u8]) -> Result<(), DecodeError>;
}

fn decode<T: MergeMessage>(bytes: &[u8]) -> Result<T, DecodeError> {
    let mut value = T::default();
    value.merge_from(bytes)?;
    Ok(value)
}

#[derive(Clone, Copy)]
enum Payload<'a> {
    Varint(u64),
    Bytes(&'a [u8]),
    Group(&'a [u8]),
    Other,
}

struct Field<'a> {
    number: u32,
    kind: u8,
    payload: Payload<'a>,
    raw: &'a [u8],
}

impl<'a> Field<'a> {
    fn integer(&self) -> Result<u64, DecodeError> {
        if let Payload::Varint(v) = self.payload {
            Ok(v)
        } else {
            Err(DecodeError::WrongWireType)
        }
    }
    fn bytes(&self) -> Result<&'a [u8], DecodeError> {
        if let Payload::Bytes(v) = self.payload {
            Ok(v)
        } else {
            Err(DecodeError::WrongWireType)
        }
    }
    fn string(&self) -> Result<String, DecodeError> {
        std::str::from_utf8(self.bytes()?)
            .map(str::to_owned)
            .map_err(|_| DecodeError::InvalidUtf8)
    }
    fn group(&self) -> Result<&'a [u8], DecodeError> {
        if let Payload::Group(v) = self.payload {
            Ok(v)
        } else {
            Err(DecodeError::WrongWireType)
        }
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Result<Self, DecodeError> {
        if bytes.len() > MAX_MESSAGE_BYTES {
            return Err(DecodeError::TooLarge);
        }
        Ok(Self { bytes, pos: 0 })
    }
    fn take(&mut self, len: usize) -> Result<&'a [u8], DecodeError> {
        if len > self.bytes.len() - self.pos {
            return Err(DecodeError::Truncated);
        }
        let out = &self.bytes[self.pos..self.pos + len];
        self.pos += len;
        Ok(out)
    }
    fn varint(&mut self) -> Result<u64, DecodeError> {
        let mut result = 0;
        for i in 0..10 {
            let byte = self.take(1)?[0];
            if i == 9 && byte > 1 {
                return Err(DecodeError::VarintOverflow);
            }
            result |= u64::from(byte & 0x7f) << (i * 7);
            if byte < 0x80 {
                return Ok(result);
            }
        }
        Err(DecodeError::VarintOverflow)
    }
    fn tag(&mut self) -> Result<(u32, u8), DecodeError> {
        let tag = self.varint()?;
        let number = tag >> 3;
        let kind = (tag & 7) as u8;
        if number == 0 || number > 0x1fff_ffff || kind > 5 {
            return Err(DecodeError::InvalidTag);
        }
        Ok((number as u32, kind))
    }
    fn payload(&mut self, number: u32, kind: u8, depth: usize) -> Result<Payload<'a>, DecodeError> {
        match kind {
            0 => Ok(Payload::Varint(self.varint()?)),
            1 => {
                self.take(8)?;
                Ok(Payload::Other)
            }
            2 => {
                let len = usize::try_from(self.varint()?).map_err(|_| DecodeError::TooLarge)?;
                Ok(Payload::Bytes(self.take(len)?))
            }
            3 => {
                if depth >= MAX_GROUP_DEPTH {
                    return Err(DecodeError::GroupDepth);
                }
                let start = self.pos;
                loop {
                    let end = self.pos;
                    let (inner, kind) = self.tag()?;
                    if kind == 4 {
                        if inner != number {
                            return Err(DecodeError::InvalidGroup);
                        }
                        return Ok(Payload::Group(&self.bytes[start..end]));
                    }
                    self.payload(inner, kind, depth + 1)?;
                }
            }
            4 => Err(DecodeError::InvalidGroup),
            5 => {
                self.take(4)?;
                Ok(Payload::Other)
            }
            _ => Err(DecodeError::InvalidTag),
        }
    }
    fn next(&mut self) -> Result<Option<Field<'a>>, DecodeError> {
        if self.pos == self.bytes.len() {
            return Ok(None);
        }
        let start = self.pos;
        let (number, kind) = self.tag()?;
        let payload = self.payload(number, kind, 0)?;
        Ok(Some(Field {
            number,
            kind,
            payload,
            raw: &self.bytes[start..self.pos],
        }))
    }
}

fn put_varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push((value as u8 & 0x7f) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}
fn put_int(out: &mut Vec<u8>, field: u32, value: u64) {
    put_varint(out, u64::from(field) << 3);
    put_varint(out, value);
}
fn put_bytes(out: &mut Vec<u8>, field: u32, bytes: &[u8]) {
    put_varint(out, (u64::from(field) << 3) | 2);
    put_varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Scalar {
    Bool(bool),
    String(String),
    Int(i64),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SettingValue {
    pub updated_at_ms: i64,
    pub value: Option<Scalar>,
    pub unknown: Vec<u8>,
}

impl SettingValue {
    pub fn string(value: impl Into<String>, stamp: i64) -> Self {
        Self {
            value: Some(Scalar::String(value.into())),
            updated_at_ms: stamp,
            ..Self::default()
        }
    }
    pub fn str(&self) -> &str {
        match &self.value {
            Some(Scalar::String(s)) => s,
            _ => "",
        }
    }
    pub fn flag(&self) -> bool {
        matches!(self.value, Some(Scalar::Bool(true)))
    }
    pub fn integer(&self) -> i64 {
        match self.value {
            Some(Scalar::Int(i)) => i,
            _ => 0,
        }
    }
}

/// Protobuf's default-valued getter does not change message presence.
pub fn value(field: &Option<SettingValue>) -> &SettingValue {
    static DEFAULT: SettingValue = SettingValue {
        updated_at_ms: 0,
        value: None,
        unknown: Vec::new(),
    };
    field.as_ref().unwrap_or(&DEFAULT)
}

impl MergeMessage for SettingValue {
    fn merge_from(&mut self, bytes: &[u8]) -> Result<(), DecodeError> {
        let mut reader = Reader::new(bytes)?;
        while let Some(f) = reader.next()? {
            match f.number {
                1 if f.kind == 0 => self.updated_at_ms = f.integer()? as i64,
                2 if f.kind == 0 => self.value = Some(Scalar::Bool(f.integer()? != 0)),
                3 if f.kind == 2 => self.value = Some(Scalar::String(f.string()?)),
                4 if f.kind == 0 => self.value = Some(Scalar::Int(f.integer()? as i64)),
                _ => self.unknown.extend_from_slice(f.raw),
            }
        }
        Ok(())
    }
}
impl Message for SettingValue {
    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        decode(bytes)
    }
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.updated_at_ms.write(1, &mut out);
        match &self.value {
            Some(Scalar::Bool(b)) => put_int(&mut out, 2, u64::from(*b)),
            Some(Scalar::String(s)) => put_bytes(&mut out, 3, s.as_bytes()),
            Some(Scalar::Int(i)) => put_int(&mut out, 4, *i as u64),
            None => {}
        }
        out.extend_from_slice(&self.unknown);
        out
    }
}

trait FieldCodec {
    const WIRE_TYPE: u8;
    fn read(&mut self, field: &Field<'_>) -> Result<(), DecodeError>;
    fn write(&self, field: u32, out: &mut Vec<u8>);
}
impl FieldCodec for String {
    const WIRE_TYPE: u8 = 2;
    fn read(&mut self, f: &Field<'_>) -> Result<(), DecodeError> {
        *self = f.string()?;
        Ok(())
    }
    fn write(&self, f: u32, out: &mut Vec<u8>) {
        if !self.is_empty() {
            put_bytes(out, f, self.as_bytes());
        }
    }
}
impl FieldCodec for i64 {
    const WIRE_TYPE: u8 = 0;
    fn read(&mut self, f: &Field<'_>) -> Result<(), DecodeError> {
        *self = f.integer()? as i64;
        Ok(())
    }
    fn write(&self, f: u32, out: &mut Vec<u8>) {
        if *self != 0 {
            put_int(out, f, *self as u64);
        }
    }
}
impl FieldCodec for i32 {
    const WIRE_TYPE: u8 = 0;
    fn read(&mut self, f: &Field<'_>) -> Result<(), DecodeError> {
        *self = f.integer()? as i32;
        Ok(())
    }
    fn write(&self, f: u32, out: &mut Vec<u8>) {
        if *self != 0 {
            put_int(out, f, i64::from(*self) as u64);
        }
    }
}
impl FieldCodec for bool {
    const WIRE_TYPE: u8 = 0;
    fn read(&mut self, f: &Field<'_>) -> Result<(), DecodeError> {
        *self = f.integer()? != 0;
        Ok(())
    }
    fn write(&self, f: u32, out: &mut Vec<u8>) {
        if *self {
            put_int(out, f, 1);
        }
    }
}
impl FieldCodec for Option<SettingValue> {
    const WIRE_TYPE: u8 = 2;
    fn read(&mut self, f: &Field<'_>) -> Result<(), DecodeError> {
        self.get_or_insert_default().merge_from(f.bytes()?)
    }
    fn write(&self, f: u32, out: &mut Vec<u8>) {
        if let Some(value) = self {
            put_bytes(out, f, &value.encode());
        }
    }
}

macro_rules! entity {
    ($name:ident { $( $field:ident : $type:ty = $number:literal ),* $(,)? }) => {
        #[derive(Clone, Debug, Default, PartialEq, Eq)]
        pub struct $name { $(pub $field: $type,)* pub unknown: Vec<u8> }
        impl MergeMessage for $name {
            fn merge_from(&mut self, bytes: &[u8]) -> Result<(), DecodeError> {
                let mut reader = Reader::new(bytes)?;
                while let Some(f) = reader.next()? {
                    match f.number {
                        $( $number if f.kind == <$type as FieldCodec>::WIRE_TYPE => self.$field.read(&f)?, )*
                        _ => self.unknown.extend_from_slice(f.raw),
                    }
                }
                Ok(())
            }
        }
        impl Message for $name {
            fn decode(bytes: &[u8]) -> Result<Self, DecodeError> { decode(bytes) }
            fn encode(&self) -> Vec<u8> {
                let mut out = Vec::new();
                $( self.$field.write($number, &mut out); )*
                out.extend_from_slice(&self.unknown);
                out
            }
        }
    }
}

entity!(SpaceEntity {
    space_uuid: String = 1, name: Option<SettingValue> = 2, icon_name: Option<SettingValue> = 3,
    color_hex: Option<SettingValue> = 4, rank: Option<SettingValue> = 5,
    profile_uuid: Option<SettingValue> = 6, theme_id: Option<SettingValue> = 7,
    overlay_opacity_light: Option<SettingValue> = 8, overlay_opacity_dark: Option<SettingValue> = 9,
    created_at_ms: i64 = 10,
});
entity!(BookmarkEntity {
    bookmark_uuid: String = 1, space_uuid: Option<SettingValue> = 2,
    parent_uuid: Option<SettingValue> = 3, rank: Option<SettingValue> = 4,
    is_folder: bool = 5, title: Option<SettingValue> = 6, url: Option<SettingValue> = 7,
    secondary_url: Option<SettingValue> = 8, secondary_title: Option<SettingValue> = 9,
    source: i32 = 10, created_at_ms: i64 = 11,
    // Mac 461fd42d (wider splits): absent until first used, "" once cleared.
    split_extra_panes: Option<SettingValue> = 16, split_layout: Option<SettingValue> = 17,
});
entity!(UrlRuleEntity {
    rule_uuid: String = 1, host: Option<SettingValue> = 2, path_prefix: Option<SettingValue> = 3,
    ask: Option<SettingValue> = 4, target_space_uuid: Option<SettingValue> = 5,
    rank: Option<SettingValue> = 6, created_at_ms: i64 = 7, source: i32 = 8,
});
entity!(ProfileEntity {
    profile_uuid: String = 1, name: Option<SettingValue> = 2, created_at_ms: i64 = 3,
});

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SettingEntity {
    pub values: BTreeMap<String, SettingValue>,
    pub unknown: Vec<u8>,
}
impl MergeMessage for SettingEntity {
    fn merge_from(&mut self, bytes: &[u8]) -> Result<(), DecodeError> {
        let mut reader = Reader::new(bytes)?;
        while let Some(f) = reader.next()? {
            if f.number != 1 || f.kind != 2 {
                self.unknown.extend_from_slice(f.raw);
                continue;
            }
            let mut entry = Reader::new(f.bytes()?)?;
            let mut key = String::new();
            let mut value = SettingValue::default();
            while let Some(e) = entry.next()? {
                match e.number {
                    1 if e.kind == 2 => key = e.string()?,
                    2 if e.kind == 2 => value.merge_from(e.bytes()?)?,
                    _ => {} // Map-entry unknowns are discarded by the legacy codec.
                }
            }
            self.values.insert(key, value);
        }
        Ok(())
    }
}
impl Message for SettingEntity {
    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        decode(bytes)
    }
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for (key, value) in &self.values {
            let mut entry = Vec::new();
            put_bytes(&mut entry, 1, key.as_bytes());
            put_bytes(&mut entry, 2, &value.encode());
            put_bytes(&mut out, 1, &entry);
        }
        out.extend_from_slice(&self.unknown);
        out
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum PinOwner {
    #[default]
    App,
    Space(String),
    Profile(String),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PinTabEntity {
    pub pin_uuid: String,
    pub owner: PinOwner,
    pub rank: Option<SettingValue>,
    pub title: Option<SettingValue>,
    pub url: Option<SettingValue>,
    pub split_partner_uuid: Option<SettingValue>,
    pub source: i32,
    pub created_at_ms: i64,
    /// Mac 461fd42d (wider splits): the member lineages of a split of three or
    /// four Pins as JSON, absent until first used and `""` once cleared.
    pub split_pane_uuids: Option<SettingValue>,
    /// Mac 461fd42d: the orientation of the split the Pin belongs to.
    pub split_layout: Option<SettingValue>,
    pub unknown: Vec<u8>,
}
impl MergeMessage for PinTabEntity {
    fn merge_from(&mut self, bytes: &[u8]) -> Result<(), DecodeError> {
        let mut reader = Reader::new(bytes)?;
        while let Some(f) = reader.next()? {
            match f.number {
                1 if f.kind == 2 => self.pin_uuid.read(&f)?,
                2 if f.kind == 2 => self.owner = PinOwner::Space(f.string()?),
                3 if f.kind == 2 => self.owner = PinOwner::Profile(f.string()?),
                4 if f.kind == 2 => self.rank.read(&f)?,
                5 if f.kind == 2 => self.title.read(&f)?,
                6 if f.kind == 2 => self.url.read(&f)?,
                7 if f.kind == 2 => self.split_partner_uuid.read(&f)?,
                8 if f.kind == 0 => self.source.read(&f)?,
                9 if f.kind == 0 => self.created_at_ms.read(&f)?,
                14 if f.kind == 2 => self.split_pane_uuids.read(&f)?,
                15 if f.kind == 2 => self.split_layout.read(&f)?,
                _ => self.unknown.extend_from_slice(f.raw),
            }
        }
        Ok(())
    }
}
impl Message for PinTabEntity {
    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        decode(bytes)
    }
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.pin_uuid.write(1, &mut out);
        match &self.owner {
            PinOwner::App => {}
            PinOwner::Space(s) => put_bytes(&mut out, 2, s.as_bytes()),
            PinOwner::Profile(s) => put_bytes(&mut out, 3, s.as_bytes()),
        }
        self.rank.write(4, &mut out);
        self.title.write(5, &mut out);
        self.url.write(6, &mut out);
        self.split_partner_uuid.write(7, &mut out);
        self.source.write(8, &mut out);
        self.created_at_ms.write(9, &mut out);
        self.split_pane_uuids.write(14, &mut out);
        self.split_layout.write(15, &mut out);
        out.extend_from_slice(&self.unknown);
        out
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EntityKind {
    Setting(SettingEntity),
    Space(SpaceEntity),
    Bookmark(BookmarkEntity),
    PinTab(PinTabEntity),
    UrlRule(UrlRuleEntity),
    Profile(ProfileEntity),
}
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PhiEntity {
    pub kind: Option<EntityKind>,
    pub unknown: Vec<u8>,
}

impl MergeMessage for PhiEntity {
    fn merge_from(&mut self, bytes: &[u8]) -> Result<(), DecodeError> {
        let mut reader = Reader::new(bytes)?;
        while let Some(f) = reader.next()? {
            macro_rules! merge_kind {
                ($variant:ident, $type:ty) => {
                    if let Some(EntityKind::$variant(v)) = &mut self.kind {
                        v.merge_from(f.bytes()?)?;
                    } else {
                        self.kind = Some(EntityKind::$variant(<$type>::decode(f.bytes()?)?));
                    }
                };
            }
            match f.number {
                1 if f.kind == 2 => {
                    merge_kind!(Setting, SettingEntity);
                }
                2 if f.kind == 2 => {
                    merge_kind!(Space, SpaceEntity);
                }
                3 if f.kind == 2 => {
                    merge_kind!(Bookmark, BookmarkEntity);
                }
                4 if f.kind == 2 => {
                    merge_kind!(PinTab, PinTabEntity);
                }
                5 if f.kind == 2 => {
                    merge_kind!(UrlRule, UrlRuleEntity);
                }
                6 if f.kind == 2 => {
                    merge_kind!(Profile, ProfileEntity);
                }
                _ => self.unknown.extend_from_slice(f.raw),
            }
        }
        Ok(())
    }
}
impl Message for PhiEntity {
    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        decode(bytes)
    }
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match &self.kind {
            Some(EntityKind::Setting(v)) => put_bytes(&mut out, 1, &v.encode()),
            Some(EntityKind::Space(v)) => put_bytes(&mut out, 2, &v.encode()),
            Some(EntityKind::Bookmark(v)) => put_bytes(&mut out, 3, &v.encode()),
            Some(EntityKind::PinTab(v)) => put_bytes(&mut out, 4, &v.encode()),
            Some(EntityKind::UrlRule(v)) => put_bytes(&mut out, 5, &v.encode()),
            Some(EntityKind::Profile(v)) => put_bytes(&mut out, 6, &v.encode()),
            None => {}
        }
        out.extend_from_slice(&self.unknown);
        out
    }
}
