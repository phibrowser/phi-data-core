//! Persistable device registration ciphertext; never a device authorization proof.
use super::bootstrap::{AccountEnvelope, KDF_VERSION};
use super::*;
use subtle::ConstantTimeEq;

const RECOVERY_MAGIC: &[u8] = b"phi-recovered-device-v1\0";

/// Public recovery evidence plus one retained registration ciphertext. Construct
/// only after a fresh account response and explicit code entry at the owner.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveredDevice {
    account: AccountEnvelope,
    payload: DeviceEnvelope,
}
impl RecoveredDevice {
    pub fn validate_account(account: &AccountEnvelope) -> Result<(), Error> {
        if account.kdf_version != KDF_VERSION {
            return Err(Error::BadVersion);
        }
        if account.salt.len() > crate::wire::MAX_MESSAGE_BYTES - 256 {
            return Err(Error::InputTooLarge);
        }
        if account.recovery_envelope.len() != 61 {
            return Err(Error::InvalidKeyLength);
        }
        if account.recovery_envelope[0] != 1 {
            return Err(Error::BadVersion);
        }
        Ok(())
    }
    pub fn prepare(
        account: &AccountEnvelope,
        code: &str,
        device: &DevicePublicKey,
    ) -> Result<Self, Error> {
        let ark = Self::recover(account, code)?;
        Ok(Self {
            account: account.clone(),
            payload: DeviceEnvelope::seal(&ark, device)?,
        })
    }
    fn recover(account: &AccountEnvelope, code: &str) -> Result<SymmetricKey, Error> {
        Self::validate_account(account)?;
        let entropy = recovery::decode(code)?;
        let key = recovery::derive_key(&entropy, &account.salt)?;
        open_symmetric_key(&account.recovery_envelope, &key)
    }
    pub fn confirm(
        &self,
        account: &AccountEnvelope,
        code: &str,
        private: &DevicePrivateKey,
    ) -> Result<(), Error> {
        if &self.account != account || private.public_key()? != *self.payload.device() {
            return Err(Error::DecryptFailed);
        }
        let ark = Self::recover(account, code)?;
        let local = open_device_key(self.payload.envelope(), private)?;
        if !bool::from(ark.expose().ct_eq(local.expose())) {
            return Err(Error::DecryptFailed);
        }
        Ok(())
    }
    pub fn payload(&self) -> &DeviceEnvelope {
        &self.payload
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut out = RECOVERY_MAGIC.to_vec();
        out.extend_from_slice(self.payload.device().as_bytes());
        out.extend_from_slice(&(self.account.salt.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.account.salt);
        out.extend_from_slice(&self.account.recovery_envelope);
        out.extend_from_slice(self.payload.envelope());
        out
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > crate::wire::MAX_MESSAGE_BYTES {
            return Err(Error::InputTooLarge);
        }
        let body = bytes.strip_prefix(RECOVERY_MAGIC).ok_or(Error::BadFormat)?;
        if body.len() < 178 {
            return Err(Error::BadFormat);
        }
        let salt_len =
            u32::from_be_bytes(body[32..36].try_into().map_err(|_| Error::BadFormat)?) as usize;
        if salt_len != body.len() - 178 {
            return Err(Error::BadFormat);
        }
        let account = AccountEnvelope {
            kdf_version: KDF_VERSION.into(),
            salt: body[36..36 + salt_len].to_vec(),
            recovery_envelope: body[36 + salt_len..97 + salt_len].to_vec(),
        };
        Self::validate_account(&account)?;
        let payload = DeviceEnvelope::decode(
            DevicePublicKey::from_bytes(&body[..32])?,
            &body[97 + salt_len..],
        )?;
        Ok(Self { account, payload })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceEnvelope {
    device: DevicePublicKey,
    envelope: [u8; 81],
}
impl DeviceEnvelope {
    pub fn seal(key: &SymmetricKey, device: &DevicePublicKey) -> Result<Self, Error> {
        Self::decode(device.clone(), &seal_device(key.expose(), device)?)
    }
    /// Structural decoding only. Key equivalence still requires actual decryption.
    pub fn decode(device: DevicePublicKey, bytes: &[u8]) -> Result<Self, Error> {
        let envelope: [u8; 81] = bytes.try_into().map_err(|_| Error::BadFormat)?;
        if envelope[0] != 1 {
            return Err(Error::BadVersion);
        }
        Ok(Self { device, envelope })
    }
    pub fn device(&self) -> &DevicePublicKey {
        &self.device
    }
    pub fn envelope(&self) -> &[u8; 81] {
        &self.envelope
    }
}

/// Opens a device envelope that the service holds for `device` with this
/// device's private key, when no earlier copy of the envelope is kept to
/// compare it with (the first unlock of an enrollment imported from a legacy
/// client, M6-4). The private key must be the device's.
pub fn open_device_envelope(
    envelope: &[u8],
    device: &DevicePublicKey,
    private: &DevicePrivateKey,
) -> Result<SymmetricKey, Error> {
    if private.public_key()? != *device {
        return Err(Error::DecryptFailed);
    }
    DeviceEnvelope::decode(device.clone(), envelope)?;
    open_device_key(envelope, private)
}

pub fn open_matching_device_key(
    envelope: &[u8],
    expected: &[u8],
    device: &DevicePublicKey,
    private: &DevicePrivateKey,
) -> Result<SymmetricKey, Error> {
    if private.public_key()? != *device {
        return Err(Error::DecryptFailed);
    }
    let actual = open_device_key(envelope, private)?;
    let expected = open_device_key(expected, private)?;
    if !bool::from(actual.expose().ct_eq(expected.expose())) {
        return Err(Error::DecryptFailed);
    }
    Ok(actual)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovered_device_preserves_native_salts_and_rejects_legacy_unsafe_admission() {
        let reference: serde_json::Value = serde_json::from_str(include_str!(
            "../../../../compatibility/recovery-registration.json"
        ))
        .unwrap();
        let rows = reference["cases"].as_array().unwrap();
        for name in [
            "valid",
            "empty_salt",
            "long_salt",
            "short_ark",
            "long_ark",
            "future_kdf",
            "revoked_once",
            "cancel_after_get",
        ] {
            assert_eq!(
                rows.iter().find(|r| r["case"] == name).unwrap()["result"],
                "joined"
            );
        }
        let entropy = RecoveryEntropy::from_bytes(&[31; 16]).unwrap();
        let code = recovery::encode(&entropy);
        let private = DevicePrivateKey::from_bytes(&[11; 32]).unwrap();
        for salt_len in [0, 16, 41] {
            for ark_len in [31, 32, 33] {
                let salt = vec![13; salt_len];
                let key = recovery::derive_key(&entropy, &salt).unwrap();
                let account = AccountEnvelope {
                    kdf_version: KDF_VERSION.into(),
                    salt,
                    recovery_envelope: seal_symmetric(&vec![83; ark_len], &key).unwrap(),
                };
                let result = RecoveredDevice::prepare(
                    &account,
                    code.expose(),
                    &private.public_key().unwrap(),
                );
                if ark_len != 32 {
                    assert!(result.is_err());
                    continue;
                }
                let value = result.unwrap();
                assert_eq!(
                    open_device_key(value.payload().envelope(), &private)
                        .unwrap()
                        .expose(),
                    &[83; 32]
                );
                let loaded = RecoveredDevice::decode(&value.encode()).unwrap();
                loaded.confirm(&account, code.expose(), &private).unwrap();
                let mut unknown = account.clone();
                unknown.kdf_version = "future".into();
                assert!(
                    RecoveredDevice::prepare(
                        &unknown,
                        code.expose(),
                        &private.public_key().unwrap()
                    )
                    .is_err()
                );
                unknown = account.clone();
                unknown.recovery_envelope[60] ^= 1;
                assert!(loaded.confirm(&unknown, code.expose(), &private).is_err());
                assert!(
                    loaded
                        .confirm(
                            &account,
                            code.expose(),
                            &DevicePrivateKey::from_bytes(&[12; 32]).unwrap()
                        )
                        .is_err()
                );
                for i in 0..value.encode().len() {
                    assert!(RecoveredDevice::decode(&value.encode()[..i]).is_err());
                }
                let mut malformed = value.encode();
                malformed.push(0);
                assert!(RecoveredDevice::decode(&malformed).is_err());
            }
        }
    }

    #[test]
    fn a_device_envelope_opens_only_with_the_device_key_it_names() {
        let private = DevicePrivateKey::from_bytes(&[21; 32]).unwrap();
        let device = private.public_key().unwrap();
        let other = DevicePrivateKey::from_bytes(&[22; 32]).unwrap();
        let ark = SymmetricKey::from_bytes(&[23; 32]).unwrap();
        let sealed = DeviceEnvelope::seal(&ark, &device).unwrap();
        let opened = open_device_envelope(sealed.envelope(), &device, &private).unwrap();
        assert_eq!(opened.expose(), ark.expose());
        // Another device's private key, or an envelope named for another
        // device, does not open it.
        assert!(open_device_envelope(sealed.envelope(), &device, &other).is_err());
        let foreign = other.public_key().unwrap();
        assert!(open_device_envelope(sealed.envelope(), &foreign, &other).is_err());
        // A malformed envelope is refused before any decryption.
        assert!(open_device_envelope(&sealed.envelope()[..80], &device, &private).is_err());
        let mut tampered = *sealed.envelope();
        tampered[80] ^= 1;
        assert!(open_device_envelope(&tampered, &device, &private).is_err());
    }
}
