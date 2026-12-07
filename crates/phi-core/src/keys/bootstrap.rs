//! Public bootstrap evidence. Successful recovery is not enrollment authority.
use super::*;
use subtle::ConstantTimeEq;

const MAGIC: &[u8] = b"phi-bootstrap-v1\0";
pub const KDF_VERSION: &str = "hkdf-sha256-v1";

/// Only ciphertext and public parameters are persistable. A generated draft
/// uses one ARK in both envelopes; recovery checks that invariant after reload.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Draft {
    device: DevicePublicKey,
    salt: [u8; 16],
    recovery_envelope: [u8; 61],
    device_envelope: [u8; 81],
}
impl Draft {
    pub fn generate(device: DevicePublicKey) -> Result<(Self, SecretText), Error> {
        let ark = SymmetricKey::generate()?;
        let entropy = RecoveryEntropy::generate()?;
        let salt = *random::<16>()?;
        let recovery_key = recovery::derive_key(&entropy, &salt)?;
        let recovery_envelope = seal_symmetric(ark.expose(), &recovery_key)?
            .try_into()
            .map_err(|_| Error::BadFormat)?;
        let device_envelope = seal_device(ark.expose(), &device)?
            .try_into()
            .map_err(|_| Error::BadFormat)?;
        Ok((
            Self {
                device,
                salt,
                recovery_envelope,
                device_envelope,
            },
            recovery::encode(&entropy),
        ))
    }
    pub fn device(&self) -> &DevicePublicKey {
        &self.device
    }
    pub fn salt(&self) -> &[u8; 16] {
        &self.salt
    }
    pub fn recovery_envelope(&self) -> &[u8; 61] {
        &self.recovery_envelope
    }
    pub fn device_envelope(&self) -> &[u8; 81] {
        &self.device_envelope
    }
    /// Verify a fresh server device envelope against this operation's retained
    /// account key. This decrypts material; runtime authorization is separate.
    pub fn open_registered_envelope(
        &self,
        envelope: &[u8],
        device: &DevicePrivateKey,
    ) -> Result<SymmetricKey, Error> {
        registration::open_matching_device_key(
            envelope,
            &self.device_envelope,
            &self.device,
            device,
        )
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(MAGIC.len() + 190);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(self.device.as_bytes());
        out.extend_from_slice(&self.salt);
        out.extend_from_slice(&self.recovery_envelope);
        out.extend_from_slice(&self.device_envelope);
        out
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let body = bytes.strip_prefix(MAGIC).ok_or(Error::BadFormat)?;
        if body.len() != 190 {
            return Err(Error::BadFormat);
        }
        let draft = Self {
            device: DevicePublicKey::from_bytes(&body[..32])?,
            salt: body[32..48].try_into().map_err(|_| Error::BadFormat)?,
            recovery_envelope: body[48..109].try_into().map_err(|_| Error::BadFormat)?,
            device_envelope: body[109..].try_into().map_err(|_| Error::BadFormat)?,
        };
        if draft.recovery_envelope[0] != 1 || draft.device_envelope[0] != 1 {
            return Err(Error::BadVersion);
        }
        Ok(draft)
    }
    pub fn digest(&self) -> [u8; 32] {
        Sha256::digest(self.encode()).into()
    }
    /// The code must decrypt the retained account envelope to the same 32-byte
    /// ARK as this device's envelope. Neither a checksum nor a cached ARK suffices.
    pub fn recover(&self, code: &str, device: &DevicePrivateKey) -> Result<SymmetricKey, Error> {
        if device.public_key()? != self.device {
            return Err(Error::DecryptFailed);
        }
        let entropy = recovery::decode(code)?;
        let key = recovery::derive_key(&entropy, &self.salt)?;
        let ark = open_symmetric_key(&self.recovery_envelope, &key)?;
        let local = open_device_key(&self.device_envelope, device)?;
        if !bool::from(ark.expose().ct_eq(local.expose())) {
            return Err(Error::DecryptFailed);
        }
        Ok(ark)
    }
    pub fn matches(&self, account: &AccountEnvelope) -> bool {
        account.kdf_version == KDF_VERSION
            && account.salt == self.salt
            && account.recovery_envelope == self.recovery_envelope
    }
}

/// Public response fields from the account-scoped authenticated GET. Unknown
/// KDF versions or different bytes cannot confirm the current bootstrap.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountEnvelope {
    pub kdf_version: String,
    pub salt: Vec<u8>,
    pub recovery_envelope: Vec<u8>,
}

/// Legacy record interpretation only. Fresh device authorization, unlocked
/// keys and mapping readiness are separate runtime gates even when true.
pub fn legacy_is_paired(
    version: i64,
    device: &str,
    paired: bool,
    pending: bool,
    verified: &str,
) -> bool {
    !verified.is_empty() && version == 1 && device == verified && paired && !pending
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_enrollment_records_remain_fail_closed() {
        let reference: serde_json::Value =
            serde_json::from_str(include_str!("../../../../compatibility/enrollment.json"))
                .unwrap();
        for row in reference["records"].as_array().unwrap() {
            assert_eq!(
                legacy_is_paired(
                    row["version"].as_i64().unwrap(),
                    row["device"].as_str().unwrap(),
                    row["paired"].as_bool().unwrap(),
                    row["pending"].as_bool().unwrap_or(false),
                    "device-a"
                ),
                row["eligible"].as_bool().unwrap()
            );
        }
        assert!(!legacy_is_paired(1, "", true, false, ""));
    }
    #[test]
    fn draft_roundtrip_recovery_rejects_mismatched_ciphertexts_and_device() {
        let private = DevicePrivateKey::from_bytes(&[7; 32]).unwrap();
        let (draft, code) = Draft::generate(private.public_key().unwrap()).unwrap();
        let decoded = Draft::decode(&draft.encode()).unwrap();
        assert_eq!(decoded, draft);
        assert_eq!(
            decoded
                .recover(code.expose(), &private)
                .unwrap()
                .expose()
                .len(),
            32
        );
        assert!(
            decoded
                .recover(
                    code.expose(),
                    &DevicePrivateKey::from_bytes(&[8; 32]).unwrap()
                )
                .is_err()
        );
        let (other, _) = Draft::generate(private.public_key().unwrap()).unwrap();
        let mut mismatch = draft.clone();
        mismatch.device_envelope = other.device_envelope;
        assert!(mismatch.recover(code.expose(), &private).is_err());
        for length in 0..draft.encode().len() {
            assert!(Draft::decode(&draft.encode()[..length]).is_err());
        }
        let mut trailing = draft.encode();
        trailing.push(0);
        assert!(Draft::decode(&trailing).is_err());
        assert!(!String::from_utf8_lossy(&draft.encode()).contains(code.expose()));
    }
}
