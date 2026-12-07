//! Native recovery-code representation, including its accepted noncanonical input.
use super::*;
use zeroize::Zeroize;
pub(super) const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

pub fn derive_key(entropy: &RecoveryEntropy, salt: &[u8]) -> Result<SymmetricKey, Error> {
    if salt.len() > crate::wire::MAX_MESSAGE_BYTES {
        return Err(Error::InputTooLarge);
    }
    let mut bytes = Zeroizing::new([0; 32]);
    let (mut prk, derivation) = hkdf::Hkdf::<Sha256>::extract(Some(salt), entropy.expose());
    prk.as_mut_slice().zeroize();
    derivation
        .expand(b"phibrowser-sync-recovery-v1", bytes.as_mut())
        .map_err(|_| Error::InvalidKeyLength)?;
    Ok(SymmetricKey(bytes))
}

pub fn encode(entropy: &RecoveryEntropy) -> SecretText {
    let mut output = Zeroizing::new(String::with_capacity(32));
    let mut value = Zeroizing::new(0u16);
    let mut bits = 0;
    let mut count = 0;
    let mut append = |byte: u8| {
        if count > 0 && count % 5 == 0 {
            output.push('-');
        }
        output.push(char::from(byte));
        count += 1;
    };
    for byte in entropy.expose() {
        *value = (*value << 8) | u16::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            append(ALPHABET[usize::from((*value >> bits) & 31)]);
        }
        *value &= (1 << bits) - 1;
    }
    if bits > 0 {
        append(ALPHABET[usize::from((*value << (5 - bits)) & 31)]);
    }
    append(checksum(entropy));
    SecretText(output)
}

// Frozen from all Unicode scalars using the pinned Swift uppercasing/normalizer
// and Character equality in its alphabet lookup (including canonical Kelvin K).
// A non-ASCII scalar not listed here cannot produce accepted ASCII code symbols.
fn symbols(c: char) -> Option<&'static [u8]> {
    Some(match c {
        'ß' => b"SS",
        'ı' => b"1",
        'ſ' => b"S",
        'K' => b"K",
        'ﬀ' => b"FF",
        'ﬁ' | 'ﬂ' => b"F1",
        'ﬃ' | 'ﬄ' => b"FF1",
        'ﬅ' | 'ﬆ' => b"ST",
        _ => return None,
    })
}

pub fn decode(input: &str) -> Result<RecoveryEntropy, Error> {
    let mut normalized = Zeroizing::new([0u8; 27]);
    let mut count = 0;
    let mut push = |byte| {
        if count == 27 {
            return Err(Error::InvalidRecoveryCode);
        }
        normalized[count] = byte;
        count += 1;
        Ok(())
    };
    for c in input.chars() {
        if c.is_ascii() {
            let byte = (c as u8).to_ascii_uppercase();
            match byte {
                b'-' | b' ' | b'U' => {}
                b'O' => push(b'0')?,
                b'I' | b'L' => push(b'1')?,
                _ if ALPHABET.contains(&byte) => push(byte)?,
                _ => return Err(Error::InvalidRecoveryCode),
            }
        } else {
            for byte in symbols(c).ok_or(Error::InvalidRecoveryCode)? {
                push(*byte)?;
            }
        }
    }
    if count != 27 {
        return Err(Error::InvalidRecoveryCode);
    }
    let mut entropy = RecoveryEntropy(Zeroizing::new([0; 16]));
    let mut value = Zeroizing::new(0u16);
    let mut bits = 0;
    let mut index = 0;
    for byte in &normalized[..26] {
        let digit = ALPHABET
            .iter()
            .position(|x| x == byte)
            .ok_or(Error::InvalidRecoveryCode)?;
        *value = (*value << 5) | digit as u16;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            entropy.0[index] = (*value >> bits) as u8;
            index += 1;
        }
        *value &= (1 << bits) - 1;
    }
    // The original decoder intentionally ignores the two remaining padding bits.
    if normalized[26] != checksum(&entropy) {
        return Err(Error::InvalidRecoveryCode);
    }
    Ok(entropy)
}

fn checksum(entropy: &RecoveryEntropy) -> u8 {
    let digest = Zeroizing::new(<[u8; 32]>::from(Sha256::digest(entropy.expose())));
    ALPHABET[usize::from(digest[0] & 31)]
}

#[cfg(test)]
pub(super) fn unicode_symbols(c: char) -> Option<&'static [u8]> {
    symbols(c)
}
