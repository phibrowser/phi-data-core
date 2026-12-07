//! Profile/domain payloads under the ARK. Decryption is not mapping authority.
use super::*;
use base64::{
    Engine, alphabet,
    engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig},
};
use serde::de::{Deserialize, Deserializer, MapAccess, Visitor};
use serde_json::value::RawValue;

/// Retains authenticated plaintext for lossless metadata edits. No serialization,
/// cloning or plaintext Debug; the owned plaintext and decoded key wipe on drop.
pub struct Payload {
    plain: SecretBytes,
    key: SymmetricKey,
    name: String,
    is_default: Option<bool>,
}
impl fmt::Debug for Payload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ProfilePayload([REDACTED])")
    }
}
impl Payload {
    pub fn open(envelope: &[u8], ark: &SymmetricKey) -> Result<Self, Error> {
        let plain = open_symmetric(envelope, ark)?;
        let fields = fields(plain.expose())?;
        if flag(fields.get("v")) != Some(true) {
            return Err(Error::BadFormat);
        }
        let encoded = encoded_key(fields.get("key").ok_or(Error::BadFormat)?)?;
        let key = decode_key(std::str::from_utf8(&encoded).map_err(|_| Error::BadFormat)?)?;
        let name = string(fields.get("name")).unwrap_or_default();
        let is_default = flag(fields.get("default"));
        Ok(Self {
            plain,
            key,
            name,
            is_default,
        })
    }
    pub fn key(&self) -> &SymmetricKey {
        &self.key
    }
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn is_default(&self) -> Option<bool> {
        self.is_default
    }

    /// Preserve the key/name and every other raw JSON value. True is monotonic:
    /// an ordinary Profile cannot demote an account Default. Return None for a
    /// no-op; the caller must CAS against the exact envelope opened above.
    fn backfill_default(
        &self,
        desired: bool,
        ark: &SymmetricKey,
    ) -> Result<Option<Vec<u8>>, Error> {
        if self.is_default == Some(true) || self.is_default == Some(desired) {
            return Ok(None);
        }
        let fields = fields(self.plain.expose())?;
        // Canonical JSON keys cannot require more bytes than their retained
        // spelling. Reserve before copying any secret, including a new default.
        let capacity = self
            .plain
            .expose()
            .len()
            .checked_add(17)
            .ok_or(Error::InputTooLarge)?;
        let mut plain = Zeroizing::new(Vec::with_capacity(capacity));
        plain.push(b'{');
        let mut replaced = false;
        for (index, (key, value)) in fields.0.iter().enumerate() {
            if index != 0 {
                plain.push(b',');
            }
            write_string(&mut plain, key)?;
            plain.push(b':');
            if key == "default" && !replaced {
                plain.extend_from_slice(if desired { b"true" } else { b"false" });
                replaced = true;
            } else {
                plain.extend_from_slice(value.get().as_bytes());
            }
        }
        if !replaced {
            if !fields.0.is_empty() {
                plain.push(b',');
            }
            plain.extend_from_slice(b"\"default\":");
            plain.extend_from_slice(if desired { b"true" } else { b"false" });
        }
        plain.push(b'}');
        Ok(Some(seal_symmetric(&plain, ark)?))
    }
}

/// Produce a default-flag CAS candidate under the same ARK that authenticates
/// the source. The caller must retain both exact ciphertexts across retries.
pub fn backfill_default(
    envelope: &[u8],
    desired: bool,
    ark: &SymmetricKey,
) -> Result<Option<Vec<u8>>, Error> {
    Payload::open(envelope, ark)?.backfill_default(desired, ark)
}

/// New registrations always pass Some(default); None is the legacy/domain shape.
/// Generate a Profile key once, retain its ciphertext in the operation journal,
/// and retry that exact ciphertext rather than generating a new key on retry.
pub fn seal(
    key: &SymmetricKey,
    name: &str,
    is_default: Option<bool>,
    ark: &SymmetricKey,
) -> Result<Vec<u8>, Error> {
    if name.len() > crate::wire::MAX_MESSAGE_BYTES {
        return Err(Error::InputTooLarge);
    }
    let encoded = Zeroizing::new(base64::engine::general_purpose::STANDARD.encode(key.expose()));
    let capacity = 13
        + 46
        + 8
        + json_string_size(name)?
        + match is_default {
            Some(true) => 15,
            Some(false) => 16,
            None => 0,
        }
        + 1;
    if capacity > crate::wire::MAX_MESSAGE_BYTES {
        return Err(Error::InputTooLarge);
    }
    let mut plain = Zeroizing::new(Vec::with_capacity(capacity));
    plain.extend_from_slice(b"{\"v\":1,\"key\":");
    write_string(&mut plain, encoded.as_str())?;
    plain.extend_from_slice(b",\"name\":");
    write_string(&mut plain, name)?;
    if let Some(value) = is_default {
        plain.extend_from_slice(if value {
            b",\"default\":true"
        } else {
            b",\"default\":false"
        });
    }
    plain.push(b'}');
    seal_symmetric(&plain, ark)
}

fn write_string(output: &mut Vec<u8>, value: &str) -> Result<(), Error> {
    struct Bounded<'a>(&'a mut Vec<u8>);
    impl std::io::Write for Bounded<'_> {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if bytes.len() > crate::wire::MAX_MESSAGE_BYTES.saturating_sub(self.0.len())
                || bytes.len() > self.0.capacity().saturating_sub(self.0.len())
            {
                return Err(std::io::ErrorKind::FileTooLarge.into());
            }
            self.0.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    serde_json::to_writer(Bounded(output), value).map_err(|_| Error::InputTooLarge)
}

fn decode_key(value: &str) -> Result<SymmetricKey, Error> {
    // Foundation accepts extra trailing padding and ignores nonzero pad bits.
    // A partial quartet without enough padding is still malformed.
    let content = value.trim_end_matches('=');
    if value.len() < content.len().div_ceil(4) * 4 {
        return Err(Error::BadFormat);
    }
    let engine = GeneralPurpose::new(
        &alphabet::STANDARD,
        GeneralPurposeConfig::new()
            .with_decode_allow_trailing_bits(true)
            .with_decode_padding_mode(DecodePaddingMode::RequireNone),
    );
    // Allocate the wiping output before decoding; even partial malformed output
    // must not be dropped in an ordinary Vec on the error path.
    let mut bytes = Zeroizing::new(vec![0; content.len().div_ceil(4) * 3]);
    let len = engine
        .decode_slice(content, bytes.as_mut_slice())
        .map_err(|_| Error::BadFormat)?;
    SymmetricKey::from_bytes(&bytes[..len])
}

// A base64 key is ASCII. Decode its validated RawValue directly into wiping
// storage, including Foundation's escaped slash, without Serde's string scratch.
// Non-ASCII JSON strings cannot be valid base64 and are rejected here.
fn encoded_key(value: &RawValue) -> Result<Zeroizing<Vec<u8>>, Error> {
    let raw = value.get().as_bytes();
    let mut input = raw
        .strip_prefix(b"\"")
        .and_then(|b| b.strip_suffix(b"\""))
        .ok_or(Error::BadFormat)?;
    let mut output = Zeroizing::new(Vec::with_capacity(input.len()));
    while let Some((&byte, rest)) = input.split_first() {
        input = rest;
        let byte = if byte == b'\\' {
            let (&escape, rest) = input.split_first().ok_or(Error::BadFormat)?;
            input = rest;
            match escape {
                b'/' | b'\\' | b'"' => escape,
                b'u' => {
                    let digits = input.get(..4).ok_or(Error::BadFormat)?;
                    let mut code = 0u32;
                    for &digit in digits {
                        code =
                            code * 16 + char::from(digit).to_digit(16).ok_or(Error::BadFormat)?;
                    }
                    input = &input[4..];
                    if code > 127 {
                        return Err(Error::BadFormat);
                    }
                    code as u8
                }
                // These valid JSON escapes are never part of base64.
                _ => return Err(Error::BadFormat),
            }
        } else {
            byte
        };
        if !byte.is_ascii() {
            return Err(Error::BadFormat);
        }
        output.push(byte);
    }
    Ok(output)
}
fn string(value: Option<&RawValue>) -> Option<String> {
    serde_json::from_str(value?.get()).ok()
}
fn flag(value: Option<&RawValue>) -> Option<bool> {
    let raw = value?.get();
    match raw {
        "true" => Some(true),
        "false" => Some(false),
        _ => match serde_json::from_str::<serde_json::Number>(raw)
            .ok()?
            .as_f64()?
        {
            0.0 => Some(false),
            1.0 => Some(true),
            _ => None,
        },
    }
}

// Borrow values from the wiping plaintext buffer. Parsing through Value would
// allocate non-wiping copies of keys and round unknown numeric values. Preserve
// field order and native first-occurrence semantics for duplicate JSON keys.
struct Fields<'a>(Vec<(String, &'a RawValue)>);
impl Fields<'_> {
    fn get(&self, name: &str) -> Option<&RawValue> {
        self.0.iter().find(|(k, _)| k == name).map(|(_, v)| *v)
    }
}
impl<'de> Deserialize<'de> for Fields<'de> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct FieldsVisitor;
        impl<'de> Visitor<'de> for FieldsVisitor {
            type Value = Fields<'de>;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a Profile payload object")
            }
            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
                let mut fields = Vec::new();
                while let Some(field) = map.next_entry()? {
                    fields.push(field);
                }
                Ok(Fields(fields))
            }
        }
        d.deserialize_map(FieldsVisitor)
    }
}
fn fields(bytes: &[u8]) -> Result<Fields<'_>, Error> {
    serde_json::from_slice(bytes).map_err(|_| Error::BadFormat)
}

fn json_string_size(value: &str) -> Result<usize, Error> {
    struct Count(usize);
    impl std::io::Write for Count {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0 = self
                .0
                .checked_add(b.len())
                .filter(|n| *n <= crate::wire::MAX_MESSAGE_BYTES)
                .ok_or(std::io::ErrorKind::FileTooLarge)?;
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut count = Count(0);
    serde_json::to_writer(&mut count, value).map_err(|_| Error::InputTooLarge)?;
    Ok(count.0)
}
