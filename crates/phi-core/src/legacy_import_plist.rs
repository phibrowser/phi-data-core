//! A strict decoder of binary property lists (`bplist00`), for the account
//! defaults values that the legacy import reads (M6-3).
//!
//! It accepts the object kinds those values use: dictionaries with string
//! keys, arrays, ASCII and UTF-16 strings, integers of one to eight bytes,
//! reals of four or eight bytes, booleans and data. Anything else (dates,
//! UIDs, sets, null, fill, sixteen-byte integers) is `Unsupported`; a
//! structural fault is `Malformed`. Every offset, length and reference is
//! bounds-checked, the nesting is bounded by [`MAX_DEPTH`] and the number of
//! decoded objects by [`MAX_NODES`], so a shared or cyclic reference cannot
//! recurse or multiply without bound. Errors carry no content.

/// The deepest nesting accepted: the values the import reads nest two deep.
pub const MAX_DEPTH: usize = 8;
/// The most objects one value may decode to, counting a shared object once
/// per reference.
pub const MAX_NODES: usize = 1 << 16;

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    /// In the order of the key references; keys are unique.
    Dict(Vec<(String, Value)>),
    Array(Vec<Value>),
    String(String),
    Integer(i64),
    /// The bits of an eight-byte real.
    Real64(u64),
    /// The bits of a four-byte real.
    Real32(u32),
    Bool(bool),
    Data(Vec<u8>),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Malformed,
    Unsupported,
    /// Deeper than [`MAX_DEPTH`] or more than [`MAX_NODES`] objects.
    Bounds,
}

const HEADER: &[u8] = b"bplist00";
const TRAILER: usize = 32;

pub fn decode(bytes: &[u8]) -> Result<Value, Error> {
    if bytes.len() < HEADER.len() + 1 + TRAILER || !bytes.starts_with(HEADER) {
        return Err(Error::Malformed);
    }
    let trailer = &bytes[bytes.len() - TRAILER..];
    let offset_size = usize::from(trailer[6]);
    let ref_size = usize::from(trailer[7]);
    let count = be(&trailer[8..16]);
    let top = be(&trailer[16..24]);
    let table = be(&trailer[24..32]);
    if !(1..=8).contains(&offset_size) || !(1..=8).contains(&ref_size) || count == 0 || top >= count
    {
        return Err(Error::Malformed);
    }
    let count = usize::try_from(count).map_err(|_| Error::Malformed)?;
    let table = usize::try_from(table).map_err(|_| Error::Malformed)?;
    let end = count
        .checked_mul(offset_size)
        .and_then(|size| size.checked_add(table))
        .ok_or(Error::Malformed)?;
    if table < HEADER.len() || end > bytes.len() - TRAILER {
        return Err(Error::Malformed);
    }
    let mut offsets = Vec::with_capacity(count);
    for index in 0..count {
        let at = table + index * offset_size;
        let offset =
            usize::try_from(be(&bytes[at..at + offset_size])).map_err(|_| Error::Malformed)?;
        if offset < HEADER.len() || offset >= table {
            return Err(Error::Malformed);
        }
        offsets.push(offset);
    }
    let mut reader = Reader {
        objects: &bytes[..table],
        offsets,
        ref_size,
        nodes: 0,
    };
    reader.object(top as usize, 0)
}

fn be(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0, |acc, b| (acc << 8) | u64::from(*b))
}

struct Reader<'a> {
    /// The object area: everything before the offset table.
    objects: &'a [u8],
    offsets: Vec<usize>,
    ref_size: usize,
    nodes: usize,
}

impl Reader<'_> {
    fn slice(&self, at: usize, len: usize) -> Result<&[u8], Error> {
        let end = at.checked_add(len).ok_or(Error::Malformed)?;
        self.objects.get(at..end).ok_or(Error::Malformed)
    }

    /// The count of a variable-size object whose marker is at `at`, and the
    /// offset of its first byte after the count.
    fn count(&self, at: usize, low: u8) -> Result<(usize, usize), Error> {
        if low != 0x0f {
            return Ok((usize::from(low), at + 1));
        }
        let marker = *self.slice(at + 1, 1)?.first().ok_or(Error::Malformed)?;
        if marker >> 4 != 0x1 || marker & 0x0f > 3 {
            return Err(Error::Malformed);
        }
        let size = 1usize << (marker & 0x0f);
        let value = be(self.slice(at + 2, size)?);
        let value = usize::try_from(value).map_err(|_| Error::Malformed)?;
        Ok((value, at + 2 + size))
    }

    fn reference(&self, at: usize) -> Result<usize, Error> {
        let value = be(self.slice(at, self.ref_size)?);
        let index = usize::try_from(value).map_err(|_| Error::Malformed)?;
        if index >= self.offsets.len() {
            return Err(Error::Malformed);
        }
        Ok(index)
    }

    fn object(&mut self, index: usize, depth: usize) -> Result<Value, Error> {
        self.nodes += 1;
        if depth > MAX_DEPTH || self.nodes > MAX_NODES {
            return Err(Error::Bounds);
        }
        let at = self.offsets[index];
        let marker = *self.slice(at, 1)?.first().ok_or(Error::Malformed)?;
        let low = marker & 0x0f;
        match marker >> 4 {
            0x0 => match marker {
                0x08 => Ok(Value::Bool(false)),
                0x09 => Ok(Value::Bool(true)),
                _ => Err(Error::Unsupported),
            },
            0x1 => {
                if low > 3 {
                    return Err(Error::Unsupported);
                }
                let size = 1usize << low;
                let raw = be(self.slice(at + 1, size)?);
                // One to four bytes are unsigned; eight are two's complement.
                Ok(Value::Integer(raw as i64))
            }
            0x2 => match low {
                2 => Ok(Value::Real32(be(self.slice(at + 1, 4)?) as u32)),
                3 => Ok(Value::Real64(be(self.slice(at + 1, 8)?))),
                _ => Err(Error::Malformed),
            },
            0x3 | 0x8 | 0xc => Err(Error::Unsupported),
            0x4 => {
                let (len, from) = self.count(at, low)?;
                Ok(Value::Data(self.slice(from, len)?.to_vec()))
            }
            0x5 => {
                let (len, from) = self.count(at, low)?;
                let bytes = self.slice(from, len)?;
                if !bytes.is_ascii() {
                    return Err(Error::Malformed);
                }
                Ok(Value::String(
                    String::from_utf8(bytes.to_vec()).map_err(|_| Error::Malformed)?,
                ))
            }
            0x6 => {
                let (units, from) = self.count(at, low)?;
                let bytes = self.slice(from, units.checked_mul(2).ok_or(Error::Malformed)?)?;
                let units: Vec<u16> = bytes
                    .chunks_exact(2)
                    .map(|pair| u16::from_be_bytes([pair[0], pair[1]]))
                    .collect();
                Ok(Value::String(
                    String::from_utf16(&units).map_err(|_| Error::Malformed)?,
                ))
            }
            0xa => {
                let (len, from) = self.count(at, low)?;
                let size = len.checked_mul(self.ref_size).ok_or(Error::Malformed)?;
                self.slice(from, size)?;
                let mut items = Vec::with_capacity(len.min(MAX_NODES));
                for item in 0..len {
                    let child = self.reference(from + item * self.ref_size)?;
                    items.push(self.object(child, depth + 1)?);
                }
                Ok(Value::Array(items))
            }
            0xd => {
                let (len, from) = self.count(at, low)?;
                let size = len
                    .checked_mul(self.ref_size)
                    .and_then(|s| s.checked_mul(2))
                    .ok_or(Error::Malformed)?;
                self.slice(from, size)?;
                let mut entries: Vec<(String, Value)> = Vec::with_capacity(len.min(MAX_NODES));
                for entry in 0..len {
                    let key = self.reference(from + entry * self.ref_size)?;
                    let Value::String(key) = self.object(key, depth + 1)? else {
                        return Err(Error::Malformed);
                    };
                    if entries.iter().any(|(k, _)| *k == key) {
                        return Err(Error::Malformed);
                    }
                    let value = self.reference(from + (len + entry) * self.ref_size)?;
                    entries.push((key, self.object(value, depth + 1)?));
                }
                Ok(Value::Dict(entries))
            }
            _ => Err(Error::Malformed),
        }
    }
}
