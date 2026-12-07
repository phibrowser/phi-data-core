use super::*;
use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit},
};
use hpke::{Deserializable, Kem as _, OpModeR, OpModeS, Serializable};
use rand_core::SeedableRng;

type Kem = hpke::kem::X25519HkdfSha256;
type Private = <Kem as hpke::Kem>::PrivateKey;
type Public = <Kem as hpke::Kem>::PublicKey;
type Encap = <Kem as hpke::Kem>::EncappedKey;
type AeadSuite = hpke::aead::ChaCha20Poly1305;
type Kdf = hpke::kdf::HkdfSha256;
const INFO: &[u8] = b"phibrowser-sync-hpke-v1";
const MAX: usize = crate::wire::MAX_MESSAGE_BYTES;

impl DevicePrivateKey {
    pub fn public_key(&self) -> Result<DevicePublicKey, Error> {
        let private = Private::from_bytes(self.expose()).map_err(|_| Error::InvalidKeyLength)?;
        DevicePublicKey::from_bytes(&Kem::sk_to_pk(&private).to_bytes())
    }
}

pub fn seal_device(plain: &[u8], recipient: &DevicePublicKey) -> Result<Vec<u8>, Error> {
    seal_device_with(plain, recipient, random::<32>)
}
fn seal_device_with(
    plain: &[u8],
    recipient: &DevicePublicKey,
    entropy: impl FnOnce() -> Result<Zeroizing<[u8; 32]>, Error>,
) -> Result<Vec<u8>, Error> {
    if plain.len() > MAX {
        return Err(Error::InputTooLarge);
    }
    // Fallible OS entropy is acquired before entering HPKE's infallible RNG API.
    // The short-lived established ChaCha20 RNG and its buffer wipe on drop.
    let seed = entropy()?;
    let mut rng = chacha20::ChaCha20Rng::from_seed(*seed);
    let public = Public::from_bytes(recipient.as_bytes()).map_err(|_| Error::InvalidKeyLength)?;
    let (encap, mut sender) =
        hpke::setup_sender_with_rng::<AeadSuite, Kdf, Kem>(&OpModeS::Base, &public, INFO, &mut rng)
            .map_err(|_| Error::EncryptFailed)?;
    let sealed = sender.seal(plain, b"").map_err(|_| Error::EncryptFailed)?;
    let mut output = Vec::with_capacity(1 + 32 + sealed.len());
    output.push(1);
    output.extend_from_slice(&encap.to_bytes());
    output.extend(sealed);
    Ok(output)
}

pub fn open_device(envelope: &[u8], key: &DevicePrivateKey) -> Result<SecretBytes, Error> {
    if envelope.len() <= 33 {
        return Err(Error::BadFormat);
    }
    if envelope[0] != 1 {
        return Err(Error::BadVersion);
    }
    if envelope.len() > MAX + 49 {
        return Err(Error::InputTooLarge);
    }
    let private = Private::from_bytes(key.expose()).map_err(|_| Error::InvalidKeyLength)?;
    let encap = Encap::from_bytes(&envelope[1..33]).map_err(|_| Error::DecryptFailed)?;
    let mut receiver =
        hpke::setup_receiver::<AeadSuite, Kdf, Kem>(&OpModeR::Base, &private, &encap, INFO)
            .map_err(|_| Error::DecryptFailed)?;
    let plain = receiver
        .open(&envelope[33..], b"")
        .map_err(|_| Error::DecryptFailed)?;
    Ok(SecretBytes(Zeroizing::new(plain)))
}

pub fn seal_symmetric(plain: &[u8], key: &SymmetricKey) -> Result<Vec<u8>, Error> {
    seal_symmetric_with(plain, key, random::<12>)
}
fn seal_symmetric_with(
    plain: &[u8],
    key: &SymmetricKey,
    entropy: impl FnOnce() -> Result<Zeroizing<[u8; 12]>, Error>,
) -> Result<Vec<u8>, Error> {
    if plain.len() > MAX {
        return Err(Error::InputTooLarge);
    }
    let nonce = entropy()?;
    let cipher = Aes256Gcm::new_from_slice(key.expose()).map_err(|_| Error::InvalidKeyLength)?;
    let sealed = cipher
        .encrypt(&Nonce::from(*nonce), plain)
        .map_err(|_| Error::EncryptFailed)?;
    let mut output = Vec::with_capacity(1 + 12 + sealed.len());
    output.push(1);
    output.extend_from_slice(nonce.as_ref());
    output.extend(sealed);
    Ok(output)
}

pub fn open_symmetric(envelope: &[u8], key: &SymmetricKey) -> Result<SecretBytes, Error> {
    if envelope.len() <= 1 {
        return Err(Error::BadFormat);
    }
    if envelope[0] != 1 {
        return Err(Error::BadVersion);
    }
    if envelope.len() < 29 {
        return Err(Error::DecryptFailed);
    }
    if envelope.len() > MAX + 29 {
        return Err(Error::InputTooLarge);
    }
    let nonce: [u8; 12] = envelope[1..13]
        .try_into()
        .map_err(|_| Error::DecryptFailed)?;
    let cipher = Aes256Gcm::new_from_slice(key.expose()).map_err(|_| Error::InvalidKeyLength)?;
    let plain = cipher
        .decrypt(&Nonce::from(nonce), &envelope[13..])
        .map_err(|_| Error::DecryptFailed)?;
    Ok(SecretBytes(Zeroizing::new(plain)))
}

/// Key installation must use these checked helpers, not assume any authenticated
/// plaintext has the required ARK/domain/Profile key length.
pub fn open_device_key(envelope: &[u8], key: &DevicePrivateKey) -> Result<SymmetricKey, Error> {
    SymmetricKey::from_bytes(open_device(envelope, key)?.expose())
}
pub fn open_symmetric_key(envelope: &[u8], key: &SymmetricKey) -> Result<SymmetricKey, Error> {
    SymmetricKey::from_bytes(open_symmetric(envelope, key)?.expose())
}

#[cfg(test)]
pub(super) fn entropy_failure(plain: &[u8], private: &DevicePrivateKey, key: &SymmetricKey) {
    assert!(matches!(
        seal_device_with(plain, &private.public_key().unwrap(), || Err(
            Error::RandomUnavailable
        )),
        Err(Error::RandomUnavailable)
    ));
    assert!(matches!(
        seal_symmetric_with(plain, key, || Err(Error::RandomUnavailable)),
        Err(Error::RandomUnavailable)
    ));
}
