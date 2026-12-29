//! Domain identity types never implicitly interchange local, wire and operation IDs.
//!
//! ```compile_fail
//! use phi_core::ids::{ProfileUuid, BookmarkUuid};
//! fn bookmark(_: BookmarkUuid) {}
//! bookmark(ProfileUuid::from_uuid_bytes([0; 16]));
//! ```
use sha2::{Digest, Sha256};
use std::fmt;

/// Deterministic new local ID, domain-separated from sync and operation IDs.
/// This is allocation, not an authorization token or a secret. The store checks
/// collisions and commits the result in the original operation's receipt.
pub fn generate_local_tab_id(store: StoreId, operation: OperationId, ordinal: u64) -> LocalTabId {
    LocalTabId(format_uuid(
        &allocated_uuid(b"phi-local-tab-id-v1\0", store, operation, ordinal),
        true,
    ))
}

/// A local Space handle is independent of its eventual account identity.
pub fn generate_local_space_id(
    store: StoreId,
    operation: OperationId,
    ordinal: u64,
) -> LocalSpaceId {
    LocalSpaceId(format_uuid(
        &allocated_uuid(b"phi-local-space-id-v1\0", store, operation, ordinal),
        true,
    ))
}

/// The Phi Profile metadata GUID of a native Profile that a store takes in
/// (`docs/m5-plan.md`, open point 21): from the store, the view revision of
/// the take-in and the Profile's place in it. A view revision is written once
/// in a store, so two take-ins never share a GUID.
pub fn generate_taken_in_profile_guid(store: StoreId, revision: i64, ordinal: u64) -> String {
    let mut operation = [0u8; 16];
    operation[8..].copy_from_slice(&revision.to_be_bytes());
    format_uuid(
        &allocated_uuid(
            b"phi-taken-in-profile-guid-v1\0",
            store,
            OperationId::from_bytes(operation),
            ordinal,
        ),
        true,
    )
}

/// New Phi Profile metadata GUID, independent of native and account IDs.
pub fn generate_local_profile_guid(store: StoreId, operation: OperationId, ordinal: u64) -> String {
    format_uuid(
        &allocated_uuid(b"phi-local-profile-guid-v1\0", store, operation, ordinal),
        true,
    )
}

/// New pin lineage, independent of its physical row and eventual wire owner.
pub fn generate_pin_lineage(store: StoreId, operation: OperationId, ordinal: u64) -> PinLineage {
    PinLineage::from_uuid_bytes(allocated_uuid(
        b"phi-pin-lineage-v1\0",
        store,
        operation,
        ordinal,
    ))
}

/// The lineage of a Pin copy that a settlement of a Pin conflict keeps apart
/// from the account's copy (M5, after the owner's decisions of 2026-11-25;
/// the design is the implementer's). It is derived from the identity where
/// the two copies met and the kept copy's content, not from the store, so
/// every device that keeps the same content at the same identity derives the
/// same lineage and the copies meet there as equal content. `identity` and
/// `content` are canonical encodings supplied by the caller; the domain is
/// distinct from `phi-pin-lineage-v1` and from derived ordinals.
pub fn generate_kept_copy_lineage(identity: &[u8], content: &[u8]) -> PinLineage {
    let mut hash = Sha256::new();
    hash.update(b"phi-pin-kept-copy-lineage-v1\0");
    hash.update((identity.len() as u64).to_be_bytes());
    hash.update(identity);
    hash.update((content.len() as u64).to_be_bytes());
    hash.update(content);
    let digest = hash.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x80;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    PinLineage::from_uuid_bytes(bytes)
}

/// Stable new account Space identity for one retained mapping operation.
/// The caller checks collisions and commits the operation/identity together.
pub fn generate_space_uuid(store: StoreId, operation: OperationId, ordinal: u64) -> SpaceUuid {
    SpaceUuid::from_uuid_bytes(allocated_uuid(
        b"phi-space-sync-id-v1\0",
        store,
        operation,
        ordinal,
    ))
}

/// Proposed Bookmark identity for one prepared-request operation. Allocation
/// grants no claim: the Store reserves the row, cursor and exact request in one
/// transaction after collision and current dependency checks.
pub fn generate_bookmark_uuid(
    store: StoreId,
    operation: OperationId,
    ordinal: u64,
) -> BookmarkUuid {
    BookmarkUuid::from_uuid_bytes(allocated_uuid(
        b"phi-bookmark-sync-id-v1\0",
        store,
        operation,
        ordinal,
    ))
}

/// Account identity for one local Space in one enrollment. The Store validates
/// the epoch, checks collisions and commits the mapping with its projection.
pub fn generate_runtime_space_uuid(store: StoreId, epoch: u64, local: &LocalSpaceId) -> SpaceUuid {
    let mut hash = Sha256::new();
    hash.update(b"phi-runtime-space-sync-id-v1\0");
    hash.update(store.as_bytes());
    hash.update(epoch.to_be_bytes());
    hash.update((local.as_str().len() as u64).to_be_bytes());
    hash.update(local.as_str().as_bytes());
    let digest = hash.finalize();
    let mut bytes = [0; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x80;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    SpaceUuid::from_uuid_bytes(bytes)
}

/// Stable account Profile identity for a journaled create-only key operation.
pub fn generate_profile_uuid(store: StoreId, operation: OperationId) -> ProfileUuid {
    ProfileUuid::from_uuid_bytes(allocated_uuid(
        b"phi-profile-key-id-v1\0",
        store,
        operation,
        0,
    ))
}

/// Stable child identities in a retained pairing plan. Allocation alone does
/// not reserve an operation/effect or authorize dispatch; its owner checks for
/// collisions before creating the corresponding durable journal.
pub fn generate_pairing_key_operation(
    store: StoreId,
    operation: OperationId,
    ordinal: u64,
) -> OperationId {
    OperationId::from_bytes(allocated_uuid(
        b"phi-pairing-key-operation-v1\0",
        store,
        operation,
        ordinal,
    ))
}
pub fn generate_pairing_profile_effect(
    store: StoreId,
    operation: OperationId,
    ordinal: u64,
) -> EffectId {
    EffectId::from_bytes(allocated_uuid(
        b"phi-pairing-profile-effect-v1\0",
        store,
        operation,
        ordinal,
    ))
}

/// The operation of one part of a guest transfer (`docs/guest-transfer.md`):
/// from the account's store, the transfer ID and the part's ordinal alone, so
/// that no part can be mistaken for a command of a host. The parts' new IDs
/// are the planned IDs of these operations.
pub fn generate_guest_transfer_operation(
    store: StoreId,
    transfer: OperationId,
    ordinal: u64,
) -> OperationId {
    OperationId::from_bytes(allocated_uuid(
        b"phi-guest-transfer-operation-v1\0",
        store,
        transfer,
        ordinal,
    ))
}

/// Runtime claim children use separate domains from setup pairing. The caller
/// must reserve both with their parent before either can be used.
pub fn generate_runtime_profile_key_operation(
    store: StoreId,
    operation: OperationId,
) -> OperationId {
    OperationId::from_bytes(allocated_uuid(
        b"phi-runtime-profile-key-v1\0",
        store,
        operation,
        0,
    ))
}
pub fn generate_runtime_profile_effect(store: StoreId, operation: OperationId) -> EffectId {
    EffectId::from_bytes(allocated_uuid(
        b"phi-runtime-profile-effect-v1\0",
        store,
        operation,
        0,
    ))
}

/// Runtime local registration is independent of remote-claim adoption.
pub fn generate_runtime_registration_key_operation(
    store: StoreId,
    operation: OperationId,
) -> OperationId {
    OperationId::from_bytes(allocated_uuid(
        b"phi-runtime-registration-key-v1\0",
        store,
        operation,
        0,
    ))
}

/// Rule local handles and sync identities have independent allocation domains.
/// Both are committed atomically; a same-operation retry recovers their receipt.
pub fn generate_rule_ids(
    store: StoreId,
    operation: OperationId,
    ordinal: u64,
) -> (LocalRuleId, RuleUuid) {
    (
        LocalRuleId(format_uuid(
            &allocated_uuid(b"phi-local-rule-id-v1\0", store, operation, ordinal),
            true,
        )),
        RuleUuid::from_uuid_bytes(allocated_uuid(
            b"phi-rule-sync-id-v1\0",
            store,
            operation,
            ordinal,
        )),
    )
}

fn allocated_uuid(domain: &[u8], store: StoreId, operation: OperationId, ordinal: u64) -> [u8; 16] {
    let mut hash = Sha256::new();
    hash.update(domain);
    hash.update(store.as_bytes());
    hash.update(operation.as_bytes());
    hash.update(ordinal.to_be_bytes());
    let digest = hash.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x80;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    bytes
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Empty,
    Uuid,
    Negative,
    Exhausted,
    Encoding,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid identity or counter: {self:?}")
    }
}
impl std::error::Error for Error {}

macro_rules! local_ids {
    ($($name:ident),+ $(,)?)=>{$(
        #[derive(Clone,Debug,Eq,PartialEq,Ord,PartialOrd,Hash)]
        pub struct $name(String);
        impl $name {
            pub fn new(value:String)->Result<Self,Error> {
                if value.is_empty() {Err(Error::Empty)}else{Ok(Self(value))}
            }
            pub fn as_str(&self)->&str {&self.0}
        }
    )+};
}
local_ids!(
    LocalProfileId,
    LocalSpaceId,
    LocalTabId,
    LocalRuleId,
    ServerEntityId
);

macro_rules! uuid_ids {
    ($($name:ident),+ $(,)?)=>{$(
        #[derive(Clone,Copy,Debug,Eq,PartialEq,Ord,PartialOrd,Hash)]
        pub struct $name([u8;16]);
        impl $name {
            pub const fn from_bytes(bytes:[u8;16])->Self {Self(bytes)}
            pub const fn as_bytes(&self)->&[u8;16] {&self.0}
            pub fn parse(value:&str)->Result<Self,Error> {parse_uuid(value).map(Self)}
            pub fn to_lowercase(self)->String {format_uuid(&self.0,false)}
            pub fn to_uppercase(self)->String {format_uuid(&self.0,true)}
        }
    )+};
}
uuid_ids!(StoreId, OperationId, MigrationId, EffectId, BatchId);

// Native account fields named "uuid" also accept opaque names. Representation
// preserves bytes; per-kind validation and ownership are separate boundaries.
// Only the explicit allocation constructor renders new 16-byte UUID material.
macro_rules! account_ids {
    ($($name:ident),+ $(,)?)=>{$(
        #[derive(Clone,Debug,Eq,PartialEq,Ord,PartialOrd,Hash)]
        pub struct $name(String);
        impl $name {
            pub fn new(value:String)->Result<Self,Error> {
                if value.is_empty() {Err(Error::Empty)}else{Ok(Self(value))}
            }
            pub fn from_utf8(bytes:&[u8])->Result<Self,Error> {
                Self::new(std::str::from_utf8(bytes).map_err(|_|Error::Encoding)?.to_owned())
            }
            pub fn from_uuid_bytes(bytes:[u8;16])->Self {Self(format_uuid(&bytes,false))}
            pub fn as_str(&self)->&str {&self.0}
            pub fn as_bytes(&self)->&[u8] {self.0.as_bytes()}
        }
    )+};
}
account_ids!(
    AccountName,
    ProfileUuid,
    SpaceUuid,
    BookmarkUuid,
    RuleUuid,
    PinLineage
);

macro_rules! counters {
    ($($name:ident),+ $(,)?)=>{$(
        #[derive(Clone,Copy,Debug,Eq,PartialEq,Ord,PartialOrd,Hash)]
        pub struct $name(i64);
        impl $name {
            pub const fn new(value:i64)->Result<Self,Error> {if value<0 {Err(Error::Negative)}else{Ok(Self(value))}}
            pub const fn get(self)->i64 {self.0}
            pub fn next(self)->Result<Self,Error> {self.0.checked_add(1).map(Self).ok_or(Error::Exhausted)}
        }
    )+};
}
counters!(StoreRevision, StorageSequence, Generation, ServerVersion);

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct EditStamp(i64);
impl EditStamp {
    pub const fn new(value: i64) -> Self {
        Self(value)
    }
    pub const fn get(self) -> i64 {
        self.0
    }
}

fn nibble(value: u8) -> Result<u8, Error> {
    match value {
        b'0'..=b'9' => Ok(value - b'0'),
        b'a'..=b'f' => Ok(value - b'a' + 10),
        b'A'..=b'F' => Ok(value - b'A' + 10),
        _ => Err(Error::Uuid),
    }
}
pub(crate) fn parse_uuid(value: &str) -> Result<[u8; 16], Error> {
    let input = value.as_bytes();
    if input.len() != 36 {
        return Err(Error::Uuid);
    }
    for index in [8, 13, 18, 23] {
        if input[index] != b'-' {
            return Err(Error::Uuid);
        }
    }
    let mut bytes = [0; 16];
    let mut position = 0;
    for byte in &mut bytes {
        if matches!(position, 8 | 13 | 18 | 23) {
            position += 1;
        }
        *byte = (nibble(input[position])? << 4) | nibble(input[position + 1])?;
        position += 2;
    }
    Ok(bytes)
}
fn format_uuid(bytes: &[u8; 16], uppercase: bool) -> String {
    let hex = if uppercase {
        b"0123456789ABCDEF"
    } else {
        b"0123456789abcdef"
    };
    let mut result = String::with_capacity(36);
    for (index, byte) in bytes.iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            result.push('-');
        }
        result.push(char::from(hex[usize::from(byte >> 4)]));
        result.push(char::from(hex[usize::from(byte & 15)]));
    }
    result
}
