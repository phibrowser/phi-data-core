//! Transient key material and pinned native envelope formats. No persistence or
//! enrollment authority is provided by successful decryption.
pub mod approval;
pub mod bootstrap;
pub mod devices;
mod envelope;
pub mod http;
pub mod join;
pub mod key_state;
pub mod profiles;
pub mod recovery;
pub mod registration;
pub mod reset;
pub mod reset_request;
pub mod revoke;
use sha2_crypto::{Digest, Sha256};
use std::fmt;
use zeroize::Zeroizing;

pub use envelope::{
    open_device, open_device_key, open_symmetric, open_symmetric_key, seal_device, seal_symmetric,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    BadFormat,
    BadVersion,
    DecryptFailed,
    EncryptFailed,
    InvalidKeyLength,
    InvalidRecoveryCode,
    RandomUnavailable,
    InputTooLarge,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Error {}

macro_rules! secret {
    ($name:ident, $size:literal) => {
        pub struct $name(Zeroizing<[u8; $size]>);
        impl $name {
            /// Import an explicitly supplied secret. The caller owns and must
            /// protect any source copy; this container only wipes its own bytes.
            pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
                if bytes.len() != $size {
                    return Err(Error::InvalidKeyLength);
                }
                let mut value = Zeroizing::new([0; $size]);
                value.copy_from_slice(bytes);
                Ok(Self(value))
            }
            pub fn generate() -> Result<Self, Error> {
                Ok(Self(random()?))
            }
            /// Explicit secret boundary. Never pass these bytes to general
            /// logging, receipts, SQLite or migration exports.
            pub fn expose(&self) -> &[u8; $size] {
                &self.0
            }
        }
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "([REDACTED])"))
            }
        }
    };
}
secret!(SymmetricKey, 32);
secret!(DevicePrivateKey, 32);
secret!(RecoveryEntropy, 16);

/// Plaintext returned by authenticated decryption; no Debug/Display of content.
pub struct SecretBytes(Zeroizing<Vec<u8>>);
impl SecretBytes {
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}
impl fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretBytes([REDACTED])")
    }
}
/// Overwrite a copy of secret bytes before its memory is given back. The
/// write is not removed by the optimizer.
pub fn wipe(bytes: &mut [u8]) {
    use zeroize::Zeroize;
    bytes.zeroize();
}

/// Recovery display or Chromium passphrase; caller copies are outside its wipe.
pub struct SecretText(Zeroizing<String>);
impl SecretText {
    /// Take over secret text that a host supplied, such as a recovery code
    /// that a user typed. The caller owns and must protect any source copy;
    /// this container only wipes its own bytes.
    pub fn from_utf8(bytes: &[u8]) -> Result<Self, Error> {
        let text = std::str::from_utf8(bytes).map_err(|_| Error::BadFormat)?;
        // The exact capacity: the text is never moved to a larger buffer
        // that would leave an unwiped copy behind.
        let mut owned = Zeroizing::new(String::with_capacity(text.len()));
        owned.push_str(text);
        Ok(Self(owned))
    }
    /// The lowercase hexadecimal form of secret bytes, as a secret: the new
    /// device private key that the core hands to the host (ABI 1.43). The
    /// text is written into its own wiped buffer, never through a copy.
    pub fn hex_of(bytes: &[u8]) -> Self {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let mut owned = Zeroizing::new(String::with_capacity(bytes.len() * 2));
        for byte in bytes {
            owned.push(char::from(DIGITS[usize::from(byte >> 4)]));
            owned.push(char::from(DIGITS[usize::from(byte & 15)]));
        }
        Self(owned)
    }
    pub fn expose(&self) -> &str {
        &self.0
    }
}
impl fmt::Debug for SecretText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretText([REDACTED])")
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DevicePublicKey([u8; 32]);
impl DevicePublicKey {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        Ok(Self(bytes.try_into().map_err(|_| Error::InvalidKeyLength)?))
    }
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
    pub fn id(&self) -> String {
        use base64::Engine;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&Sha256::digest(self.0)[..16])
    }
    /// A short human comparison code, never an identity or authorization token.
    pub fn verification_code(&self) -> String {
        let digest = Sha256::digest(self.0);
        let mut value = digest[..5]
            .iter()
            .fold(0u64, |v, b| (v << 8) | u64::from(*b));
        let mut code = [b'0'; 8];
        for index in (0..8).rev() {
            code[index] = recovery::ALPHABET[(value & 31) as usize];
            value >>= 5;
        }
        let mut output = String::with_capacity(9);
        for (i, c) in code.into_iter().enumerate() {
            if i == 4 {
                output.push('-');
            }
            output.push(char::from(c));
        }
        output
    }
}
impl SymmetricKey {
    /// Only a separately authorized runtime effect may expose this to Chromium.
    pub fn chromium_passphrase(&self) -> SecretText {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut output = Zeroizing::new(String::with_capacity(64));
        for byte in self.expose() {
            output.push(char::from(HEX[(byte >> 4) as usize]));
            output.push(char::from(HEX[(byte & 15) as usize]));
        }
        SecretText(output)
    }
}

fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>, Error> {
    random_with(|out| getrandom::fill(out).map_err(|_| Error::RandomUnavailable))
}
fn random_with<const N: usize>(
    fill: impl FnOnce(&mut [u8]) -> Result<(), Error>,
) -> Result<Zeroizing<[u8; N]>, Error> {
    let mut bytes = Zeroizing::new([0; N]);
    fill(bytes.as_mut())?;
    Ok(bytes)
}

#[cfg(test)]
mod tests;
