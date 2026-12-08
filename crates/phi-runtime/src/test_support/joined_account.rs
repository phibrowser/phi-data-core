//! Test support, included by path from the tests of `phi-runtime` and of
//! `phi-ffi`: an account that joined sync, and what a synthetic key service
//! holds for it. It is no module of the library.
//!
//! The join uses the Store's own calls on a store that the runtime activated
//! and gave its first rows: bootstrap, registration, authorization, the
//! domain key and a completed pairing, as a driver of the first-time setup
//! will. That driver does not exist yet.
use base64::Engine;
use phi_core::{
    ids::{LocalProfileId, OperationId, ProfileUuid},
    keys::{DevicePrivateKey, SymmetricKey, bootstrap::Draft, devices::Device, profiles},
};
use phi_store::{
    control::{ControlStore, Identity},
    data::{
        Store,
        enrollment::CreateResult,
        key_effects::{self, Intent},
        pairing_preview::{self, HttpResponse},
        pairing_review::{self, InventoryResult, NativeProfile},
        registration::{DeviceAuthorization, EnvelopeResult, StatusResult},
        sync::startup::Enrollment,
    },
    locking::AccountLock,
};
use std::path::Path;

const BOOTSTRAP: [u8; 16] = [190; 16];
const REGISTRATION: [u8; 16] = [191; 16];
const DOMAIN: [u8; 16] = [21; 16];
const PAIRING: [u8; 16] = [229; 16];
/// The private key of the synthetic device.
pub const DEVICE_KEY: [u8; 32] = [101; 32];
/// The account's Phi data key, which seals every entity of the account. The
/// reviewed pages of `compatibility/pairing-preview.json` are sealed with it.
pub const DOMAIN_KEY: [u8; 32] = [34; 32];
/// The one Profile of the account, which the native Profile `Default` is
/// mapped to.
pub const PROFILE: &str = "account-default";
/// The native Profile of the joined device and its display name.
pub const NATIVE_PROFILE: (&str, &str) = ("Default", "Person 1");

fn id(bytes: [u8; 16]) -> OperationId {
    OperationId::from_bytes(bytes)
}

fn encoded(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn natives() -> Vec<NativeProfile> {
    vec![NativeProfile {
        id: LocalProfileId::new(NATIVE_PROFILE.0.into()).unwrap(),
        name: NATIVE_PROFILE.1.into(),
        device_only: false,
    }]
}

/// One account preview of the pairing: the Profile registry with its keys
/// and one page of the account, from the reviewed reference.
fn preview(
    store: &mut Store<'_, '_>,
    proof: &DeviceAuthorization,
    private: &DevicePrivateKey,
    rows: &[(ProfileUuid, Vec<u8>)],
    now: u64,
) -> pairing_preview::Handle {
    let token = store.token();
    let handle = store
        .start_pairing_preview(token, id(DOMAIN), proof, now)
        .unwrap();
    let attempt = store
        .issue_pairing_profile_list(token, &handle, now)
        .unwrap();
    let list: Vec<_> = rows
        .iter()
        .map(|(id, _)| serde_json::json!({"profile_uuid": id.as_str()}))
        .collect();
    store
        .finish_pairing_profile_list(
            attempt,
            HttpResponse {
                status: 200,
                body: &serde_json::to_vec(&list).unwrap(),
            },
            now,
        )
        .unwrap();
    for (index, (id, cipher)) in rows.iter().enumerate() {
        let attempt = store
            .issue_pairing_profile_key(token, &handle, index, now)
            .unwrap();
        let body = serde_json::to_vec(&serde_json::json!({
            "profile_uuid": id.as_str(),
            "profile_key_envelope": encoded(cipher),
        }))
        .unwrap();
        store
            .finish_pairing_profile_key(
                attempt,
                HttpResponse {
                    status: 200,
                    body: &body,
                },
                private,
                now,
            )
            .unwrap();
    }
    let reference: serde_json::Value = serde_json::from_str(include_str!(
        "../../../../compatibility/pairing-preview.json"
    ))
    .unwrap();
    let page: Vec<u8> = reference["cases"][0]["responses"][0]
        .as_str()
        .unwrap()
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect();
    let attempt = store.issue_pairing_page(token, &handle, now).unwrap();
    store
        .finish_pairing_page(
            attempt,
            HttpResponse {
                status: 200,
                body: &page,
            },
            private,
            now,
        )
        .unwrap();
    handle
}

/// What the synthetic service holds for an account that this device joined.
pub struct Joined {
    draft: Draft,
    /// The sealed domain key that the service holds.
    pub domain_envelope: Vec<u8>,
    /// The sealed key of the account's Profile that the service holds.
    pub profile_envelope: Vec<u8>,
}
impl Joined {
    pub fn device_id(&self) -> String {
        self.draft.device().id()
    }
    /// The body of the device list, with this device in `status`.
    pub fn devices(&self, status: &str) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!([{
            "device_key_id": self.device_id(),
            "public_key": encoded(self.draft.device().as_bytes()),
            "status": status,
        }]))
        .unwrap()
    }
    /// The body of this device's envelope.
    pub fn device_envelope(&self) -> Vec<u8> {
        serde_json::to_vec(
            &serde_json::json!({"ark_envelope": encoded(self.draft.device_envelope())}),
        )
        .unwrap()
    }
    /// The body of a domain key answer with `envelope`.
    pub fn domain_key_body(envelope: &[u8]) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({"domain_key_envelope": encoded(envelope)})).unwrap()
    }
    /// The body of the domain key that the service holds.
    pub fn domain_key(&self) -> Vec<u8> {
        Self::domain_key_body(&self.domain_envelope)
    }
    /// The body of the account's Profile list.
    pub fn profile_list(&self) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!([{"profile_uuid": PROFILE}])).unwrap()
    }
    /// The body of the key of the account's Profile.
    pub fn profile_key(&self) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "profile_uuid": PROFILE,
            "profile_key_envelope": encoded(&self.profile_envelope),
        }))
        .unwrap()
    }
}

/// Joins the account's sync on the closed store in `directory`, as a device
/// with this private key. Two stores that join with different keys are two
/// devices with the same Phi data key and the same account Profile; each has
/// its own synthetic key service.
pub fn join_as(directory: &Path, identity: &Identity, device_key: [u8; 32]) -> Joined {
    let mut lock = AccountLock::acquire(directory).unwrap();
    let mut control = ControlStore::open(&mut lock, identity).unwrap();
    let mut store = Store::open(&mut control, &directory.join("data.sqlite")).unwrap();
    let token = store.token();
    let private = DevicePrivateKey::from_bytes(&device_key).unwrap();
    let (draft, code) = Draft::generate(private.public_key().unwrap()).unwrap();
    store.stage_bootstrap(token, id(BOOTSTRAP), &draft).unwrap();
    let create = store.issue_bootstrap_create(token, id(BOOTSTRAP)).unwrap();
    store
        .finish_bootstrap_create(create, CreateResult::Created)
        .unwrap();
    store
        .stage_bootstrap_registration(
            token,
            id(REGISTRATION),
            id(BOOTSTRAP),
            "Synthetic device",
            "mac",
        )
        .unwrap();
    store
        .confirm_bootstrap_recovery(token, id(BOOTSTRAP), code.expose(), &private)
        .unwrap();
    let attempt = store.issue_device_status(token, id(REGISTRATION)).unwrap();
    let devices = [Device {
        id: draft.device().id(),
        public_key: draft.device().as_bytes().to_vec(),
        status: "active".into(),
    }];
    store
        .finish_device_status(attempt, StatusResult::Devices(&devices))
        .unwrap();
    let attempt = store
        .issue_device_envelope(token, id(REGISTRATION))
        .unwrap();
    let (proof, ark) = store
        .finish_device_envelope(
            attempt,
            EnvelopeResult::Envelope(draft.device_envelope()),
            &private,
        )
        .unwrap()
        .unwrap();
    store
        .stage_key_operation(token, id(DOMAIN), &proof, &Intent::PhiDomain, &private)
        .unwrap();
    let domain_envelope = profiles::seal(
        &SymmetricKey::from_bytes(&DOMAIN_KEY).unwrap(),
        "phi",
        None,
        &ark,
    )
    .unwrap();
    let read = store.issue_key_read(token, id(DOMAIN), &proof).unwrap();
    store
        .finish_key_read(
            read,
            key_effects::ReadResult::Envelope(&domain_envelope),
            &private,
        )
        .unwrap();

    let profile_key = profiles::seal(
        &SymmetricKey::from_bytes(&[39; 32]).unwrap(),
        "Account",
        Some(true),
        &ark,
    )
    .unwrap();
    let rows = vec![(
        ProfileUuid::new(PROFILE.into()).unwrap(),
        profile_key.clone(),
    )];
    let handle = preview(&mut store, &proof, &private, &rows, 0);
    let attempt = store.issue_pairing_review(token, &handle, 0).unwrap();
    let handle = store
        .finish_pairing_review(attempt, InventoryResult::Observed(natives()), 0)
        .unwrap();
    let choice = store
        .choose_pairing(token, &handle, pairing_review::Choices::default(), 0)
        .unwrap();
    let handle = preview(&mut store, &proof, &private, &rows, 1);
    let attempt = store
        .issue_pairing_confirmation(token, &choice, &handle, 1)
        .unwrap();
    let confirmation = store
        .finish_pairing_confirmation(attempt, InventoryResult::Observed(natives()), 1)
        .unwrap();
    let parent = store
        .begin_pairing_keys(token, id(PAIRING), &confirmation, &private, 2)
        .unwrap();
    let read = store
        .issue_key_read(token, parent.profile_step(0).unwrap().key_operation, &proof)
        .unwrap();
    store
        .finish_key_read(
            read,
            key_effects::ReadResult::Envelope(&profile_key),
            &private,
        )
        .unwrap();
    store
        .complete_pairing(token, id(PAIRING), &private)
        .unwrap();
    assert_eq!(
        store.unlockable_enrollment(token).unwrap(),
        Some(Enrollment {
            registration: id(REGISTRATION),
            domain: Some(id(DOMAIN)),
        })
    );
    Joined {
        draft,
        domain_envelope,
        profile_envelope: profile_key,
    }
}
