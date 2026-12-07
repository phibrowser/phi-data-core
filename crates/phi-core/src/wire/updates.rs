//! Read-only GetUpdates framing. The host transports bytes; it does not decide
//! completeness, protocol errors or which encrypted entities belong to Phi.
//! This projection must never be used to reconstruct outbound entity bytes.
use super::{DecodeError, MAX_MESSAGE_BYTES, Reader, put_bytes, put_int};

pub const DATA_TYPE: u64 = 2000;
pub const COMMAND_PATH: &str = "/chromium-sync/phi/command/";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Decode(DecodeError),
    Malformed,
    ReconfigurationRequired,
    Server(i32),
}
impl From<DecodeError> for Error {
    fn from(error: DecodeError) -> Self {
        Self::Decode(error)
    }
}

/// The explicitly present proto2 defaults are part of the native request bytes.
pub fn request(marker: &[u8], birthday: &str) -> Result<Vec<u8>, Error> {
    if marker
        .len()
        .checked_add(birthday.len())
        .and_then(|n| n.checked_add(64))
        .is_none_or(|n| n > MAX_MESSAGE_BYTES)
    {
        return Err(DecodeError::TooLarge.into());
    }
    let mut progress = Vec::new();
    put_int(&mut progress, 1, DATA_TYPE);
    put_bytes(&mut progress, 2, marker);
    let mut updates = Vec::new();
    put_bytes(&mut updates, 6, &progress);
    put_int(&mut updates, 9, 4);
    let mut out = Vec::new();
    put_bytes(&mut out, 1, b"");
    put_int(&mut out, 2, 99);
    put_int(&mut out, 3, 2);
    put_bytes(&mut out, 5, &updates);
    put_bytes(&mut out, 7, birthday.as_bytes());
    Ok(out)
}

#[derive(Debug, Default, Eq, PartialEq)]
pub struct Entity {
    /// Original SyncEntity bytes, including all unknown fields and embedded
    /// specifics fragments. Persist this evidence for unsupported/unreadable
    /// arrivals; the read-only fields below cannot reconstruct the envelope.
    pub raw: Vec<u8>,
    pub id: String,
    pub tag: String,
    pub version: i64,
    pub ciphertext: Vec<u8>,
    pub deleted: bool,
}
#[derive(Debug, Eq, PartialEq)]
pub struct Page {
    pub entries: Vec<Entity>,
    pub marker: Vec<u8>,
    pub birthday: String,
    pub more: bool,
}

/// Missing GetUpdates/birthday is not evidence of an empty account. Unknown
/// fields are parsed structurally but discarded only in this read-only view.
pub fn decode_response(bytes: &[u8], sent_marker: &[u8]) -> Result<Page, Error> {
    if sent_marker.len() > MAX_MESSAGE_BYTES {
        return Err(DecodeError::TooLarge.into());
    }
    let mut out = Page {
        entries: Vec::new(),
        marker: sent_marker.to_vec(),
        birthday: String::new(),
        more: false,
    };
    let mut reader = Reader::new(bytes)?;
    let mut present = false;
    let mut seen_marker = false;
    let mut code = None;
    let mut nested_code = None;
    while let Some(f) = reader.next()? {
        match (f.number, f.kind) {
            (2, 2) => {
                present = true;
                read_updates(f.bytes()?, &mut out, &mut seen_marker)?;
            }
            (4, 0) => code = Some(f.integer()? as i32),
            (6, 2) => out.birthday = f.string()?,
            (13, 2) => {
                // A present proto2 Error with no recognized error_type has the
                // UNKNOWN default; it is not a successful empty response.
                nested_code.get_or_insert(100);
                let mut error = Reader::new(f.bytes()?)?;
                while let Some(f) = error.next()? {
                    if (f.number, f.kind) == (1, 0) {
                        nested_code = Some(f.integer()? as i32);
                    }
                }
            }
            _ => {}
        }
    }
    for code in [code, nested_code].into_iter().flatten() {
        match code {
            0 => {}
            2 => return Err(Error::ReconfigurationRequired),
            n => return Err(Error::Server(n)),
        }
    }
    if !present || out.birthday.is_empty() {
        return Err(Error::Malformed);
    }
    Ok(out)
}

fn read_updates(bytes: &[u8], out: &mut Page, seen_marker: &mut bool) -> Result<(), Error> {
    let mut reader = Reader::new(bytes)?;
    while let Some(f) = reader.next()? {
        match (f.number, f.kind) {
            (1, 2) => {
                // Count before allocating: a 16 MiB message of empty embedded
                // entries could otherwise allocate millions of Rust structs.
                if out.entries.len() >= 200_000 {
                    return Err(DecodeError::TooLarge.into());
                }
                out.entries.push(decode_entity(f.bytes()?)?);
            }
            (4, 0) => {
                let remaining = f.integer()? as i64;
                if remaining < 0 {
                    return Err(Error::Malformed);
                }
                out.more = remaining > 0;
            }
            (5, 2) => {
                let mut marker = Reader::new(f.bytes()?)?;
                let mut datatype = 0;
                let mut token = Vec::new();
                let mut reset = false;
                while let Some(f) = marker.next()? {
                    match (f.number, f.kind) {
                        (1, 0) => datatype = f.integer()? as i32,
                        (2, 2) => token = f.bytes()?.to_vec(),
                        (6, 2) => {
                            let mut directive = Reader::new(f.bytes()?)?;
                            while let Some(f) = directive.next()? {
                                if (f.number, f.kind) == (2, 0) {
                                    reset = true;
                                }
                            }
                        }
                        _ => {}
                    }
                }
                if datatype == DATA_TYPE as i32 {
                    if reset {
                        return Err(Error::ReconfigurationRequired);
                    }
                    if *seen_marker {
                        return Err(Error::Malformed);
                    }
                    *seen_marker = true;
                    out.marker = token;
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// Decode one retained SyncEntity without reconstructing its original bytes.
pub fn decode_entity(bytes: &[u8]) -> Result<Entity, Error> {
    let mut out = Entity {
        raw: bytes.to_vec(),
        ..Entity::default()
    };
    let mut reader = Reader::new(bytes)?;
    while let Some(f) = reader.next()? {
        match (f.number, f.kind) {
            (1, 2) => out.id = f.string()?,
            (4, 0) => out.version = f.integer()? as i64,
            (18, 0) => out.deleted = f.integer()? != 0,
            (21, 2) => {
                let mut specifics = Reader::new(f.bytes()?)?;
                while let Some(f) = specifics.next()? {
                    if (f.number, f.kind) == (DATA_TYPE as u32, 2) {
                        let mut phi = Reader::new(f.bytes()?)?;
                        while let Some(f) = phi.next()? {
                            if (f.number, f.kind) == (1, 2) {
                                out.ciphertext = f.bytes()?.to_vec();
                            }
                        }
                    }
                }
            }
            (23, 2) => out.tag = f.string()?,
            _ => {}
        }
    }
    Ok(out)
}
