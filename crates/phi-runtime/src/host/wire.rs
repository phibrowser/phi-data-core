//! Bounded, strict protobuf primitives for the host schema.
//!
//! A client and the core are built from one pinned schema revision, so this
//! codec is not forward compatible on purpose. It refuses an unknown field, an
//! unknown enum value, a wire type the schema does not use and a value outside
//! its declared range. A failed decode never returns a partly decoded value.
//! Encoding writes fields in field-number order and omits implicit defaults,
//! which is the byte form the reference generators produce.

/// Largest host message accepted or produced. A measured limit is an M5
/// acceptance gate; this is the wire codec's bound until then.
pub const MAX_MESSAGE_BYTES: usize = 16 * 1024 * 1024;
/// The schema nests far less; a deeper message is refused, not recursed into.
const MAX_DEPTH: usize = 16;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DecodeError {
    TooLarge,
    Truncated,
    VarintOverflow,
    InvalidTag,
    WrongWireType,
    InvalidUtf8,
    InvalidValue,
    UnknownField,
    UnknownEnum,
    Depth,
}

pub trait Enumeration: Copy {
    fn number(self) -> u64;
    fn from_number(number: u64) -> Option<Self>;
}

pub trait Message: Default + Sized {
    fn encode_into(&self, out: &mut Vec<u8>);
    fn merge_field(&mut self, field: Field<'_>, depth: usize) -> Result<(), DecodeError>;

    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_into(&mut out);
        out
    }
    fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        if bytes.len() > MAX_MESSAGE_BYTES {
            return Err(DecodeError::TooLarge);
        }
        decode_at(bytes, 0)
    }
}

impl<T: Message> Message for Box<T> {
    fn encode_into(&self, out: &mut Vec<u8>) {
        (**self).encode_into(out);
    }
    fn merge_field(&mut self, field: Field<'_>, depth: usize) -> Result<(), DecodeError> {
        (**self).merge_field(field, depth)
    }
}

fn decode_at<T: Message>(bytes: &[u8], depth: usize) -> Result<T, DecodeError> {
    if depth > MAX_DEPTH {
        return Err(DecodeError::Depth);
    }
    let mut value = T::default();
    let mut position = 0;
    while position < bytes.len() {
        let tag = varint(bytes, &mut position)?;
        let number = tag >> 3;
        if number == 0 || number > 0x1fff_ffff {
            return Err(DecodeError::InvalidTag);
        }
        let payload = match tag & 7 {
            0 => Payload::Varint(varint(bytes, &mut position)?),
            2 => {
                let length = usize::try_from(varint(bytes, &mut position)?)
                    .map_err(|_| DecodeError::Truncated)?;
                let end = position
                    .checked_add(length)
                    .filter(|end| *end <= bytes.len())
                    .ok_or(DecodeError::Truncated)?;
                let slice = &bytes[position..end];
                position = end;
                Payload::Bytes(slice)
            }
            // Eight little-endian bytes: the schema's only fixed-width type
            // is `double`.
            1 => {
                let end = position
                    .checked_add(8)
                    .filter(|end| *end <= bytes.len())
                    .ok_or(DecodeError::Truncated)?;
                let mut raw = [0; 8];
                raw.copy_from_slice(&bytes[position..end]);
                position = end;
                Payload::Fixed64(u64::from_le_bytes(raw))
            }
            // 32-bit fields and groups do not occur in this schema.
            3..=5 => return Err(DecodeError::WrongWireType),
            _ => return Err(DecodeError::InvalidTag),
        };
        value.merge_field(
            Field {
                number: number as u32,
                payload,
            },
            depth,
        )?;
    }
    Ok(value)
}

fn varint(bytes: &[u8], position: &mut usize) -> Result<u64, DecodeError> {
    let mut result = 0;
    for index in 0..10 {
        let byte = *bytes.get(*position).ok_or(DecodeError::Truncated)?;
        *position += 1;
        if index == 9 && byte > 1 {
            return Err(DecodeError::VarintOverflow);
        }
        result |= u64::from(byte & 0x7f) << (index * 7);
        if byte < 0x80 {
            return Ok(result);
        }
    }
    Err(DecodeError::VarintOverflow)
}

#[derive(Clone, Copy)]
enum Payload<'a> {
    Varint(u64),
    Fixed64(u64),
    Bytes(&'a [u8]),
}

/// A `double` as its exact binary64 bits. Decoding and encoding never pass
/// through a float operation, so every value, including a signed zero and
/// every NaN payload, keeps its bytes. Conversion decides what is admitted.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Double(u64);

impl Double {
    pub fn new(value: f64) -> Self {
        Self(value.to_bits())
    }
    pub fn get(self) -> f64 {
        f64::from_bits(self.0)
    }
}

#[derive(Clone, Copy)]
pub struct Field<'a> {
    number: u32,
    payload: Payload<'a>,
}

impl Field<'_> {
    pub fn number(&self) -> u32 {
        self.number
    }
    fn integer(&self) -> Result<u64, DecodeError> {
        match self.payload {
            Payload::Varint(value) => Ok(value),
            Payload::Bytes(_) | Payload::Fixed64(_) => Err(DecodeError::WrongWireType),
        }
    }
    fn slice(&self) -> Result<&[u8], DecodeError> {
        match self.payload {
            Payload::Bytes(value) => Ok(value),
            Payload::Varint(_) | Payload::Fixed64(_) => Err(DecodeError::WrongWireType),
        }
    }
    pub fn double(&self) -> Result<Double, DecodeError> {
        match self.payload {
            Payload::Fixed64(bits) => Ok(Double(bits)),
            Payload::Varint(_) | Payload::Bytes(_) => Err(DecodeError::WrongWireType),
        }
    }
    pub fn boolean(&self) -> Result<bool, DecodeError> {
        match self.integer()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(DecodeError::InvalidValue),
        }
    }
    pub fn u32(&self) -> Result<u32, DecodeError> {
        u32::try_from(self.integer()?).map_err(|_| DecodeError::InvalidValue)
    }
    pub fn u64(&self) -> Result<u64, DecodeError> {
        self.integer()
    }
    pub fn i64(&self) -> Result<i64, DecodeError> {
        Ok(self.integer()? as i64)
    }
    pub fn enumeration<E: Enumeration>(&self) -> Result<E, DecodeError> {
        E::from_number(self.integer()?).ok_or(DecodeError::UnknownEnum)
    }
    pub fn string(&self) -> Result<String, DecodeError> {
        std::str::from_utf8(self.slice()?)
            .map(str::to_owned)
            .map_err(|_| DecodeError::InvalidUtf8)
    }
    pub fn bytes(&self) -> Result<Vec<u8>, DecodeError> {
        Ok(self.slice()?.to_vec())
    }
    pub fn message<T: Message>(&self, depth: usize) -> Result<T, DecodeError> {
        decode_at(self.slice()?, depth + 1)
    }
    /// Appends the elements of a packed repeated `uint32`: one
    /// length-delimited record of varints, the form that proto3 and the
    /// reference generators write. A field written in several records is
    /// their concatenation. The unpacked form (one varint per element) is a
    /// wire type the reference generators never write for this schema, and
    /// is refused.
    pub fn packed_u32(&self, into: &mut Vec<u32>) -> Result<(), DecodeError> {
        let bytes = self.slice()?;
        let mut position = 0;
        while position < bytes.len() {
            let value = varint(bytes, &mut position)?;
            into.push(u32::try_from(value).map_err(|_| DecodeError::InvalidValue)?);
        }
        Ok(())
    }
}

fn put_varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push((value as u8 & 0x7f) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}
fn put_integer(out: &mut Vec<u8>, number: u32, value: u64) {
    put_varint(out, u64::from(number) << 3);
    put_varint(out, value);
}
fn put_delimited(out: &mut Vec<u8>, number: u32, value: &[u8]) {
    put_varint(out, (u64::from(number) << 3) | 2);
    put_varint(out, value.len() as u64);
    out.extend_from_slice(value);
}

// The plain writers serve fields with implicit presence and omit the default.
// The `_always` writers serve `optional`, oneof and repeated members.

pub fn put_bool(out: &mut Vec<u8>, number: u32, value: &bool) {
    if *value {
        put_bool_always(out, number, value);
    }
}
pub fn put_bool_always(out: &mut Vec<u8>, number: u32, value: &bool) {
    put_integer(out, number, u64::from(*value));
}
pub fn put_u32(out: &mut Vec<u8>, number: u32, value: &u32) {
    if *value != 0 {
        put_u32_always(out, number, value);
    }
}
pub fn put_u32_always(out: &mut Vec<u8>, number: u32, value: &u32) {
    put_integer(out, number, u64::from(*value));
}
pub fn put_u64(out: &mut Vec<u8>, number: u32, value: &u64) {
    if *value != 0 {
        put_u64_always(out, number, value);
    }
}
pub fn put_u64_always(out: &mut Vec<u8>, number: u32, value: &u64) {
    put_integer(out, number, *value);
}
pub fn put_i64(out: &mut Vec<u8>, number: u32, value: &i64) {
    if *value != 0 {
        put_i64_always(out, number, value);
    }
}
pub fn put_i64_always(out: &mut Vec<u8>, number: u32, value: &i64) {
    put_integer(out, number, *value as u64);
}
/// Implicit presence follows protoc: only positive zero is the default, so a
/// negative zero is written.
pub fn put_double(out: &mut Vec<u8>, number: u32, value: &Double) {
    if value.0 != 0 {
        put_double_always(out, number, value);
    }
}
pub fn put_double_always(out: &mut Vec<u8>, number: u32, value: &Double) {
    put_varint(out, u64::from(number) << 3 | 1);
    out.extend_from_slice(&value.0.to_le_bytes());
}
pub fn put_enum<E: Enumeration>(out: &mut Vec<u8>, number: u32, value: &E) {
    if value.number() != 0 {
        put_enum_always(out, number, value);
    }
}
pub fn put_enum_always<E: Enumeration>(out: &mut Vec<u8>, number: u32, value: &E) {
    put_integer(out, number, value.number());
}
pub fn put_string(out: &mut Vec<u8>, number: u32, value: &str) {
    if !value.is_empty() {
        put_string_always(out, number, value);
    }
}
pub fn put_string_always(out: &mut Vec<u8>, number: u32, value: &str) {
    put_delimited(out, number, value.as_bytes());
}
pub fn put_bytes(out: &mut Vec<u8>, number: u32, value: &[u8]) {
    if !value.is_empty() {
        put_bytes_always(out, number, value);
    }
}
pub fn put_bytes_always(out: &mut Vec<u8>, number: u32, value: &[u8]) {
    put_delimited(out, number, value);
}
/// A packed repeated `uint32` is one record of varints, omitted when empty,
/// as protoc writes it.
pub fn put_packed_u32(out: &mut Vec<u8>, number: u32, values: &[u32]) {
    if values.is_empty() {
        return;
    }
    let mut packed = Vec::new();
    for value in values {
        put_varint(&mut packed, u64::from(*value));
    }
    put_delimited(out, number, &packed);
}
/// A message member has presence: it is written whenever it is set.
pub fn put_message<M: Message>(out: &mut Vec<u8>, number: u32, value: &M) {
    put_delimited(out, number, &value.encode());
}
