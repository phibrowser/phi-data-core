//! Account runtime. One worker thread per mounted account owns that account's
//! OS lock, control store and data store for its whole life. Callers hold a
//! generation-tagged handle and exchange owned values with the worker.
//!
//! No call here waits for the worker except [`Runtime::poll`] and
//! [`Runtime::join_close`], which take an explicit wait and belong on a host
//! background thread. Stop and cancel requests are flags, not mailbox entries,
//! so a full mailbox cannot block retirement.
//!
//! Work that needs the host is an effect: the worker emits it with a token,
//! serves other work meanwhile and continues when the host answers through
//! [`Runtime::complete_effect`]. No store transaction is open while an effect
//! waits. Effect families: the local deletion of a Space, and the unlock of
//! the account's sync with the reading half of its Profile resolution (device
//! key, device status, device envelope, domain key, the native Profile list,
//! the account's Profile list and Profile keys), and the rounds (the native
//! Profile list, the pages of the account's changes, the windows of a Space
//! that another device deleted, and the commits of the local changes), and
//! the creation of the account's keys (the device key, the read and the
//! create of the account's keys) with the registration of the device (the
//! device list, the registration, the device envelope, the read and the
//! create of the domain key) and the pairing (the account's Profile list
//! and Profile keys, the pages of its Spaces, the native Profile list, the
//! read and the create of the key of each Profile of the device, and the
//! names and the making of a native Profile for a Profile of the account).
//! The startup is not work of one ticket: it
//! runs with the mount, retries on its own timers and reports a replaceable
//! status. While it is ready, the rounds run on the Store's schedule and
//! after a local edit: they pull the account's changes and publish what this
//! device changed.
//!
//! Four secrets cross this runtime besides the device private key that the
//! host hands in, each apart from every ordinary value: the recovery code of
//! new account keys, the Chromium passphrase of a Profile
//! ([`Work::ChromiumPassphrase`]) and the new device private key of a
//! removal or a reset ([`Effect::DeviceKeyRotation`], ABI 1.43) leave
//! through [`Runtime::take_secret`], and the code that the user typed enters
//! inside [`Work::ConfirmRecovery`] or [`Work::JoinWithRecovery`]. No
//! event holds any of them.
#![forbid(unsafe_code)]

pub mod host;
mod worker;

#[cfg(test)]
mod tests;

use phi_core::{
    commands::{NativeProfileName, Outcome, Request},
    ids::{
        EffectId, LocalProfileId, LocalSpaceId, OperationId, ProfileUuid, SpaceUuid, StoreId,
        StoreRevision,
    },
    keys::{DevicePrivateKey, DevicePublicKey, SecretText, http},
};
use phi_store::{
    activation::{self, NoLegacySource},
    control::{self, Identity},
    data::{
        self,
        profile_deletion::NativeResult,
        read::{Family, Snapshot},
        space_deletion,
    },
    locking, migration, snapshot,
};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    path::PathBuf,
    sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// Names one mount of one account in this process. A handle of a joined mount
/// never becomes valid again, even when its slot is reused.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct Handle {
    index: u32,
    generation: u32,
}
impl Handle {
    /// The boundary form. It is never zero, so a host may use zero for "none".
    pub fn to_bits(self) -> u64 {
        (u64::from(self.generation) << 32) | (u64::from(self.index) + 1)
    }
    /// Any bit pattern gives a handle; one that names no mount is refused by
    /// every call. Zero maps to a slot index that is never allocated.
    pub fn from_bits(bits: u64) -> Self {
        Self {
            index: (bits as u32).wrapping_sub(1),
            generation: (bits >> 32) as u32,
        }
    }
}

/// Names one accepted submission. Acceptance is not a result.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct Ticket(u64);
impl Ticket {
    pub fn get(self) -> u64 {
        self.0
    }
    /// The boundary form. A number that names no accepted work is harmless:
    /// it cancels nothing.
    pub fn from_bits(bits: u64) -> Self {
        Self(bits)
    }
}

/// Host verification policy R-44 and the mailbox bound.
#[derive(Clone, Copy, Debug)]
pub struct Policy {
    /// Monotonic deadline of one mount verification attempt.
    pub verification_deadline: Duration,
    /// Waits before the automatic retries of a transient verification failure.
    pub retry_delays: [Duration; 2],
    /// Deadline of the close checkpoint when `begin_close` names none.
    pub close_deadline: Duration,
    /// Accepted submissions whose completion `poll` has not taken yet. A host
    /// that stops polling is refused new work instead of growing a queue.
    pub mailbox: usize,
    /// The host's service has the routes of a request to start sync over
    /// (ABI 1.61), and the host offers what they serve. Without it the core
    /// sends none of their requests, and the account's join requests are
    /// listed, approved and denied as before.
    pub start_over_requests: bool,
}
impl Default for Policy {
    fn default() -> Self {
        Self {
            verification_deadline: Duration::from_secs(120),
            retry_delays: [Duration::from_secs(1), Duration::from_secs(5)],
            close_deadline: Duration::from_secs(120),
            mailbox: 256,
            start_over_requests: false,
        }
    }
}

pub struct Config {
    pub identity: Identity,
    /// The host's private, stable control directory of this account.
    pub directory: PathBuf,
    /// Name of the data file directly inside `directory`.
    pub data_file: String,
    /// Present only when host discovery found no legacy source. It permits the
    /// empty-account activation; an already active account ignores it.
    pub no_legacy_source: Option<NoLegacySource>,
    /// Open a migration session instead of a mount (M6-1, ABI 1.53): the
    /// worker takes the account lock, opens no store, announces
    /// [`MountStatus::Migration`] and takes only [`Work::Migration`] until
    /// close. Never together with `no_legacy_source`.
    pub migration: bool,
    /// The store is a guest's (ABI 1.73), so it is never the target of
    /// [`Work::TransferGuest`]. Nothing else depends on it.
    pub guest: bool,
    pub policy: Policy,
    pub(crate) probe: Probe,
}
impl Config {
    pub fn new(identity: Identity, directory: PathBuf, data_file: String) -> Self {
        Self {
            identity,
            directory,
            data_file,
            no_legacy_source: None,
            migration: false,
            guest: false,
            policy: Policy::default(),
            probe: Probe::default(),
        }
    }
}

/// Test instrumentation of the worker; empty and inert outside tests.
#[derive(Default)]
pub(crate) struct Probe {
    #[cfg(test)]
    pub(crate) hook: Option<tests::Hook>,
    /// A clock for the worker, in milliseconds, in place of the monotonic
    /// one, so that a test reaches a deadline without waiting for it.
    #[cfg(test)]
    pub(crate) clock: Option<Arc<std::sync::atomic::AtomicU64>>,
    /// The wall-clock time, in milliseconds since 1970, at which every
    /// answer of the host counts as received, in place of the time of the
    /// call.
    #[cfg(test)]
    pub(crate) wall: Option<Arc<std::sync::atomic::AtomicI64>>,
    /// Counts the namings of this device's key state.
    #[cfg(test)]
    pub(crate) key_state_named: Option<Arc<std::sync::atomic::AtomicU32>>,
    /// The deadline of a scan of a guest's store, in place of the policy's.
    #[cfg(test)]
    pub(crate) guest_scan: Option<Duration>,
}
impl Probe {
    /// How long a scan of a guest's store may take.
    pub(crate) fn guest_scan(&self, policy: Duration) -> Duration {
        #[cfg(test)]
        {
            if let Some(deadline) = self.guest_scan {
                return deadline;
            }
        }
        policy
    }

    /// Runs on the worker thread just before accepted work starts.
    pub(crate) fn before(&self, _work: &Work) {
        #[cfg(test)]
        {
            if let Some(hook) = &self.hook {
                hook(_work);
            }
        }
    }

    /// The time of the test clock, if a test set one.
    pub(crate) fn clock_ms(&self) -> Option<u64> {
        #[cfg(test)]
        {
            if let Some(clock) = &self.clock {
                return Some(clock.load(std::sync::atomic::Ordering::SeqCst));
            }
        }
        None
    }

    /// This device's key state was named: the notice on which the shared
    /// device item will write itself again. A test counts it.
    pub(crate) fn key_state_named(&self) {
        #[cfg(test)]
        {
            if let Some(named) = &self.key_state_named {
                named.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        }
    }

    /// The wall-clock time of the test, if a test set one.
    pub(crate) fn wall_ms(&self) -> Option<i64> {
        #[cfg(test)]
        {
            if let Some(wall) = &self.wall {
                return Some(wall.load(std::sync::atomic::Ordering::SeqCst));
            }
        }
        None
    }
}

/// The wall-clock time in milliseconds since 1970. A clock before 1970
/// reads as zero.
fn wall_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| i64::try_from(elapsed.as_millis()).ok())
        .unwrap_or(0)
}

#[derive(Debug)]
pub enum Work {
    Execute(Box<Request>),
    Receipt(OperationId),
    /// One family of the read model, as one read transaction sees it.
    Read(Family),
    /// Delete a Space with what it owns. It is not a command: the host
    /// observes the Space and takes every window off it (two effects) before
    /// the rows go, and the store keeps its own record under `operation`.
    DeleteSpace {
        operation: OperationId,
        store: StoreId,
        space: LocalSpaceId,
    },
    /// Unlock the account's sync, or ask a running unlock for another pass
    /// now. The answer says whether an unlock runs; what it reaches arrives
    /// as [`Event::Sync`].
    Unlock {
        store: StoreId,
    },
    /// Ask for a round of the account's sync now. The answer says whether
    /// the request was taken; the round reports nothing but what it changed.
    Sync {
        store: StoreId,
        demand: SyncDemand,
    },
    /// Begin to create the keys of the account from this device, or say
    /// where an earlier beginning stands. The answer is [`AccountKeys`].
    /// Over an enrollment of this store that ended (the setup's stage is
    /// JoinRequired or Revoked) the account is read first: with keys the
    /// answer is [`AccountKeys::JoinRequired`] and nothing changes; without
    /// keys the reconfiguration of the sync setup runs first, as
    /// [`CleanupMode::Reconfigure`] does (no request to the service), and
    /// the keys follow (open point 63). No code is handed out for keys that
    /// the store would not keep; the work fails before any code instead.
    CreateAccountKeys {
        store: StoreId,
    },
    /// The recovery code that the user typed again. With a code that opens
    /// the new keys, the keys are created with the service and the
    /// confirmation is recorded. The answer is [`Recovery`]. The code is
    /// wiped when the work ends.
    ConfirmRecovery {
        store: StoreId,
        code: SecretText,
    },
    /// Register this device with the account whose keys it created or
    /// which it joined, check it afresh with the service, and read the
    /// account's Phi data key, which is created when the account has none.
    /// The answer is [`DeviceRegistration`]. `name` and `platform` are what
    /// the service keeps for the device; a registration that an earlier
    /// work staged, and that of a join, keep the ones that they were staged
    /// with.
    RegisterDevice {
        store: StoreId,
        name: String,
        platform: String,
    },
    /// The account's list of devices (ABI 1.42): one HTTP effect
    /// (`GET /keys/v1/devices`), read as the reviewed Mac client reads it,
    /// with the device that this store registered or staged last marked.
    /// It writes nothing, changes nothing at the service and needs no
    /// device key. It is a step of the setup and waits for no other one.
    /// The answer is [`AccountDevices`].
    ListDevices {
        store: StoreId,
    },
    /// One of the three flows that end this store's sync setup (ABI 1.43):
    /// the removal of this device ([`CleanupMode::RemoveThisDevice`]), the
    /// deletion of the account's sync data at the service with this device
    /// ([`CleanupMode::ResetAccountSyncData`]) or the reconfiguration
    /// ([`CleanupMode::Reconfigure`]). The Store's cleanup journal owns each
    /// step; the same work resumes a journaled operation of its flow. The
    /// answer is [`SyncCleanup`]. The flow stops the unlock before it asks
    /// the service; when the service refuses it (the enrollment stands), the
    /// unlock that the host had asked for in this mount starts again by
    /// itself. A new flow is refused before anything is staged or sent, and
    /// while the unlock goes on, when its local step would wait for work
    /// that is still open: the answer is `Failed` with
    /// `CleanupPendingNativeEffects` or `CleanupPendingKeyOperation`
    /// (finding V8, 2026-11-24). An open Pin identity repair case no longer
    /// refuses (slice S3 of the settlement of Pin conflicts, 2026-11-25), nor
    /// does a Pin scope repair case (slice S6c): the local step ends them and
    /// keeps their rows, and a pending Pin scope choice stays pending. The
    /// code `CleanupPendingRepair` is no longer given. A journaled flow
    /// resumes as before, and its local step can still wait for such work.
    SyncCleanup {
        store: StoreId,
        mode: CleanupMode,
    },
    /// The deletion of this device's data of an account that was deleted
    /// at the service (ABI 1.50): the seal of the store, the removal of the
    /// account's device-key items with a lookup that proves their absence
    /// ([`Effect::DeviceKeyRemoval`]), and the host's removal of the data
    /// root ([`Effect::RemoveAccountData`]). The host's account deletion
    /// owns the service side and the binding to the signed-in subject; the
    /// core asks the service nothing. A step of the setup; the same work
    /// resumes the journaled deletion. The answer is
    /// [`AccountDataDeletion`].
    DeleteAccountData {
        store: StoreId,
    },
    /// Read what the account holds and review it against this device: the
    /// first step of the pairing. It follows a [`Work::RegisterDevice`] of
    /// this mount and writes nothing. The answer is [`PairingReview`].
    ReviewPairing {
        store: StoreId,
    },
    /// The user's consent to what the last review of this mount answered:
    /// pair this device with the account. `choices` are the user's, in the
    /// terms of the [`PairingView`] of the review; without them the
    /// proposal of the review is confirmed. The answer is [`Pairing`].
    ConfirmPairing {
        store: StoreId,
        choices: Option<PairingChoices>,
    },
    /// Join an account that has keys, with the recovery code that the user
    /// typed: the way in for a device that did not create the account's
    /// keys, and for one whose registration with the account ended. With a
    /// code that opens the keys, the registration of this
    /// device is staged, and [`Work::RegisterDevice`] follows. `name` and
    /// `platform` are what the service will keep for the device. The answer
    /// is [`Join`]. The code is wiped when the work ends.
    JoinWithRecovery {
        store: StoreId,
        name: String,
        platform: String,
        code: SecretText,
    },
    /// Cancel the pairing of this store that was staged and has not
    /// completed, and forget a review that waits: the way out of a pairing
    /// that cannot go on, and the way to other choices. It asks nothing of
    /// the host. The answer is [`PairingCancellation`].
    CancelPairing {
        store: StoreId,
    },
    /// Say what choices mean for the review that waits, without confirming
    /// them: what the pairing model takes for each Profile and each Space,
    /// what each one can be changed to, which Space of the account it
    /// suggests for a Space of the device, what the chosen Spaces of the
    /// account overwrite, and whether the choices are a plan. It asks nothing
    /// of the host and writes nothing. The answer is [`PairingEvaluation`].
    EvaluatePairing {
        store: StoreId,
        choices: PairingChoices,
    },
    /// Say what a replace of the device's data by the account's would do,
    /// for the review that waits: whether it is offered, which Profiles of
    /// the device it removes, and what the device and the account hold in
    /// numbers. It asks nothing of the host and writes nothing. The answer
    /// is [`ReplacePreview`].
    PreviewReplace {
        store: StoreId,
    },
    /// "Use your account's data": remove the Phi data of this device, so
    /// that the pairing lands the account's instead of merging the two. It
    /// follows a review of this mount and comes before the confirmation. The
    /// host first stops imports and closes the windows of the Spaces and
    /// Profiles of the device. The core then asks the host to observe and to
    /// delete the native Profiles that it removes ([`Effect::ObserveProfile`],
    /// [`Effect::DeleteProfile`], ABI 1.44), and answers after those
    /// deletions; afterwards the host reviews again.
    /// `profiles` are the Profiles that the user was shown as removed:
    /// `removed_profiles` of the preview. The core removes the Profiles of
    /// its own reckoning, and when those are others it changes nothing.
    /// `operation` names the replace: the same operation with the same
    /// Profiles again changes no data again and resumes the removal of the
    /// native Profiles, so a host keeps both until the answer is `Replaced`,
    /// and asks again when it was interrupted. The answer is
    /// [`LocalReplacement`].
    ReplaceLocalData {
        store: StoreId,
        operation: OperationId,
        profiles: BTreeSet<LocalProfileId>,
    },
    /// Say where the setup of this store stands, and with it the work that
    /// goes on: for a host that starts again, or that opens its setup anew.
    /// It reads what the store holds and what this mount keeps in memory; it
    /// asks nothing of the host and changes nothing, also while another step
    /// waits. The answer is [`SetupState`].
    InspectSetup {
        store: StoreId,
    },
    /// Cancel the join that [`Work::JoinWithRecovery`] staged and that has
    /// not ended: the way out of a setup before the pairing. A pairing that
    /// is staged is cancelled first. It asks nothing of the host and sends
    /// nothing: a registration that reached the service stays there.
    /// Afterwards the device joins anew. A join by approval that has not
    /// ended is cancelled in the store and withdrawn at the service (ABI
    /// 1.59). The answer is [`JoinCancellation`].
    CancelJoin {
        store: StoreId,
    },
    /// Join an account that has keys by the approval of a device that it
    /// already holds (ABI 1.59): the request under an operation of this
    /// store, after the cleanup that a join over an enrollment that ended
    /// runs first. A request that the store holds goes on. The answer is
    /// [`JoinApproval`].
    JoinByApproval {
        store: StoreId,
        name: String,
        platform: String,
    },
    /// Read the request of [`Work::JoinByApproval`] once; an approved one is
    /// opened and the registration of this device staged (ABI 1.59). The
    /// answer is [`JoinApproval`].
    CheckJoinApproval {
        store: StoreId,
    },
    /// List the requests of other devices that wait for an approval (ABI
    /// 1.60). The answer is [`JoinRequests`].
    ListJoinRequests {
        store: StoreId,
    },
    /// Approve the request `request_id` of another device after the user
    /// compared `code` with the asking device's (ABI 1.60). The answer is
    /// [`JoinRequestDecision`].
    ApproveJoinRequest {
        store: StoreId,
        request_id: String,
        code: String,
    },
    /// Deny the request `request_id` of another device (ABI 1.60). The
    /// answer is [`JoinRequestDecision`].
    DenyJoinRequest {
        store: StoreId,
        request_id: String,
    },
    /// Ask the service to delete the account's synced data so that this
    /// device can start sync over (ABI 1.64), where the host offers it; a
    /// request that the store holds goes on. The answer is
    /// [`StartOverState`].
    StartOver {
        store: StoreId,
        name: String,
        platform: String,
    },
    /// Read where the request of [`Work::StartOver`] stands, or find this
    /// device's own pending request (ABI 1.64). The answer is
    /// [`StartOverState`].
    ReadStartOver {
        store: StoreId,
    },
    /// Withdraw the request of [`Work::StartOver`] (ABI 1.64). The answer is
    /// [`StartOverState`].
    CancelStartOver {
        store: StoreId,
    },
    /// The user's Continue: read the request, and have the data deleted
    /// only when it waits and its date has come (ABI 1.64). Never sent by
    /// the host by itself. The answer is [`StartOverState`].
    FinishStartOver {
        store: StoreId,
    },
    /// Make a new Profile of this device: the host makes a native Profile,
    /// and the store gets its row. It is not a command: the host says
    /// whether its creation takes the name, makes the Profile and lists its
    /// Profiles (three effects), and the store keeps its own record under
    /// `operation`. The same operation with the same name again answers
    /// from that record, or asks the host what became of the creation; it
    /// never makes a second Profile. The Profile is no Profile of the
    /// account yet. The answer is [`ProfileAddition`].
    AddProfile {
        operation: OperationId,
        store: StoreId,
        name: String,
    },
    /// List the creations of [`Work::AddProfile`] that are not finished,
    /// for a host that starts again: it sends each one again, with its
    /// operation and its name. It asks nothing of the host. The answer is
    /// [`PendingProfileAdditions`].
    PendingProfileAdditions {
        store: StoreId,
    },
    /// Rename a Profile of this device at the user's request. It is not a
    /// command: the host says whether the native Profile is there and which
    /// physical Profile it is, whether it would refuse the name, and renames
    /// it bound to that physical Profile (three effects), and the store
    /// keeps its own record under `operation`. The same operation with the
    /// same Profile and name again joins a rename under way, or answers from
    /// that record; it never renames twice. The core takes a rename that is
    /// not finished forward by itself. The answer is [`LocalProfileRename`].
    RenameLocalProfile {
        operation: OperationId,
        store: StoreId,
        profile: LocalProfileId,
        name: String,
    },
    /// What the user's deletion of a Profile of this device would remove,
    /// for the app's one confirmation (ABI 1.45): the Profile's live Spaces
    /// with what each holds, its own Pins, why the deletion cannot run now
    /// if it cannot, and its open deletion. It reads and asks nothing. The
    /// answer is [`Completion::ProfileDeletionPreview`].
    PreviewProfileDeletion {
        store: StoreId,
        profile: LocalProfileId,
    },
    /// The user's deletion of a Profile of this device (ABI 1.45; owner
    /// decision of 2026-11-19 on open point 43): after one confirmation the
    /// core deletes the Profile's Spaces through the accepted Space deletion
    /// and then the Profile through the accepted Profile deletion, each step
    /// durable and resumable under the same operation. `spaces` are the
    /// Spaces that the user confirmed. The answer is
    /// [`LocalProfileDeletion`].
    DeleteLocalProfile {
        operation: OperationId,
        store: StoreId,
        profile: LocalProfileId,
        spaces: Vec<LocalSpaceId>,
    },
    /// The user gives up a prepared deletion of a Profile (ABI 1.52): the
    /// Store's accepted cancel of a `Prepared` record, which makes the
    /// Profile available again; the Spaces that the deletion removed stay
    /// deleted. Nothing is asked of the host. The answer is
    /// [`LocalProfileDeletion`]: `NotDeleted` once cancelled, and for an
    /// operation without a record of a Profile deletion (`Refused` with
    /// `DeletionOpen` when another operation holds the Profile's deletion);
    /// `Unresolved`, with
    /// nothing changed, while the operation's deletion is under way or
    /// dispatched; the record's answer when it had ended.
    CancelLocalProfileDeletion {
        operation: OperationId,
        store: StoreId,
        profile: LocalProfileId,
    },
    /// Makes a Profile of this device device-only (ABI 1.71): the Store's
    /// `make_profile_device_only`, which marks a Profile that is not in the
    /// account and, with `remove_from_account`, takes one that is in the
    /// account out of it. Nothing is asked of the host. The answer is
    /// [`Completion::ProfileDeviceOnly`].
    MakeProfileDeviceOnly {
        store: StoreId,
        profile: LocalProfileId,
        remove_from_account: bool,
    },
    /// Moves a guest's closed store into this one, in one transaction with a
    /// durable record (ABI 1.73; `docs/guest-transfer.md`). It needs no sync
    /// setup and asks nothing of the host. The answer is
    /// [`Completion::GuestTransferred`].
    TransferGuest {
        store: StoreId,
        transfer: Box<phi_store::data::guest_transfer::Transfer>,
    },
    /// The record of a transfer (ABI 1.73). The answer is
    /// [`Completion::GuestTransferState`].
    GuestTransferStatus {
        store: StoreId,
        transfer: OperationId,
    },
    /// A page of the ID mappings of a transfer (ABI 1.73), from `offset`; a
    /// `limit` of 0 is none. The answer is
    /// [`Completion::GuestTransferMappings`].
    GuestTransferMappings {
        store: StoreId,
        transfer: OperationId,
        offset: u64,
        limit: u32,
    },
    /// Retires the guest's store of a transfer and drops the mappings
    /// (ABI 1.73). The answer is [`Completion::GuestTransferFinished`].
    FinishGuestTransfer {
        store: StoreId,
        transfer: OperationId,
    },
    /// The user's deletions of Profiles that are not finished (ABI 1.45).
    /// The answer is [`Completion::ProfileDeletions`].
    ListProfileDeletions {
        store: StoreId,
    },
    /// How much input the store holds, per family and reason, inbound and
    /// outbound (ABI 1.47): counts only, at one view revision. It writes
    /// nothing. The answer is [`Completion::HeldInput`].
    ReadHeldInput {
        store: StoreId,
    },
    /// The open Pin identity repair cases (ABI 1.51): what the user must
    /// decide before the Pins of a case take commands again, with everything
    /// that `RecordPinRepairDecision` and `ApplyPinRepair` bind. One view
    /// revision; it writes nothing. The answer is
    /// [`Completion::PinRepairCases`].
    ReadPinRepairCases {
        store: StoreId,
    },
    /// What `DeleteBookmarks` with this request would remove now, before the
    /// user confirms it (ABI 1.48): counts only, or the deletion's rejection.
    /// It writes nothing. The answer is
    /// [`Completion::BookmarkDeletionPreview`].
    PreviewBookmarkDeletion {
        store: StoreId,
        request: phi_core::bookmarks::deletion::DeleteRequest,
    },
    /// The deletions of bookmarks that the account carried out with
    /// descendants it rejected (ABI 1.48): one page of at most 100 attempted
    /// requests, from `after`. The answer is
    /// [`Completion::BookmarkDeletionWarnings`].
    ReadBookmarkDeletionWarnings {
        store: StoreId,
        after: Option<phi_store::data::sync::BookmarkDeletionWarningCursor>,
    },
    /// The user opened a bookmark or a Pin on this device at `seen_ms`, wall
    /// time in milliseconds since 1970. Device-local: the store keeps the
    /// later of the stored time and this one, never publishes it and keeps
    /// no receipt. A mark that changed the row moves the view revision and
    /// names its family in the change, as a local-only edit of the row does.
    /// The answer is [`RowSeen`].
    MarkRowSeen {
        store: StoreId,
        row: phi_core::ids::LocalTabId,
        seen_ms: i64,
    },
    /// Sets the custom icon of a Pin on this device, `None` to reset it (ABI
    /// 1.37): the host's storage value of the icon picker, at most
    /// `phi_store::data::pin_icon::MAX_PIN_ICON_BYTES`. Device-local: it is
    /// never published, keeps no receipt and takes no operation. A value
    /// equal to the stored one changes and tells nothing; a change moves the
    /// view revision and names the Pins family, as a local-only edit of the
    /// row does. The answer is [`PinIconSet`].
    SetPinIcon {
        store: StoreId,
        pin: phi_core::ids::LocalTabId,
        icon: Option<String>,
    },
    /// Sets every custom icon of a folder or a bookmark on this device, or the
    /// icon of the split that a Pin is in (ABI 1.74). Device-local and told as
    /// [`Work::SetPinIcon`] is; the change names the Bookmarks or the Pins
    /// family. The answer is [`RowIconsSet`].
    SetRowIcons {
        store: StoreId,
        row: phi_core::ids::LocalTabId,
        icons: phi_store::data::row_icons::Icons,
    },
    /// Writes device-local images of rows' panes, 1 to
    /// `phi_store::data::images::MAX_IMAGE_WRITES` writes, each with its own
    /// outcome. The writes that change something move the changed rows'
    /// revisions and the view once, and the change names each touched family
    /// once, as a local-only edit of a row does; a batch that changes nothing
    /// tells nothing. Nothing is published and no receipt is kept. The
    /// answer is `Completion::RowImagesWritten`.
    SetRowImages {
        store: StoreId,
        writes: Vec<phi_store::data::images::ImageWrite>,
    },
    /// Reads the images of 1 to `phi_store::data::images::MAX_IMAGE_ROWS`
    /// rows; the answer is `Completion::RowImages`, bounded to fit one
    /// message.
    ReadRowImages {
        store: StoreId,
        rows: Vec<phi_core::ids::LocalTabId>,
    },
    /// The Pin IDs that one completed scope conversion changed, per owner of
    /// the new scope: the operation of an `ApplyPinScope` command, or the
    /// operation that [`Event::PinScopeApplied`] named. It reads the
    /// conversion's durable record and writes nothing. The answer is
    /// `Completion::PinIdChanges`, `None` when no conversion completed under
    /// the operation.
    PinIdChanges(OperationId),
    /// The operation of the store's last completed Pin scope conversion (the
    /// newest kind-31 record), for a host that missed the
    /// [`Event::PinScopeApplied`] of an earlier mount: [`Work::PinIdChanges`]
    /// with it answers the IDs that changed. It reads and writes nothing
    /// else. The answer is `Completion::LastPinScopeConversion`, `None`
    /// when no conversion completed in this store (ABI 1.36).
    LastPinScopeConversion {
        store: StoreId,
    },
    /// Have the store follow the device's native Profiles now: the host is
    /// asked for its list (`ObserveProfiles`) and the Store reconciles it,
    /// as at the mount. For the moment the host's list becomes ready, and
    /// after a native change that the host knows of. It ends a wait of the
    /// mount's lane for a held reconciliation. The core sets no deadline for
    /// the list, as for the mount's. The answer is [`NativeProfilesFollowed`]
    /// (ABI 1.36).
    FollowNativeProfiles {
        store: StoreId,
    },
    /// The Chromium sync passphrase of a Profile of this device (ABI 1.39):
    /// the Profile key of its Profile of the account, as 64 lowercase
    /// hexadecimal characters. It is handed out only while the unlock is
    /// `Ready`, for a mapped Profile that the Store's maintenance holds the
    /// key of, and only through [`Runtime::take_secret`] with the ticket of
    /// this work, once. It asks nothing of the host and writes nothing. The
    /// answer is [`ChromiumPassphrase`].
    ChromiumPassphrase {
        store: StoreId,
        profile: LocalProfileId,
    },
    /// Bytes of the body of the invalidation stream that the effect `stream`
    /// opened, at most `phi_core::sync::invalidation::MAX_CHUNK_BYTES`. The answer is
    /// [`StreamDelivery`].
    StreamBytes {
        store: StoreId,
        stream: EffectToken,
        data: Vec<u8>,
    },
    /// The body of that stream ended, or its connection failed. The answer
    /// is [`StreamDelivery`].
    StreamEnded {
        store: StoreId,
        stream: EffectToken,
    },
    /// A step of the migration journal (M6-1, ABI 1.53). Taken only by a
    /// migration session (`Config::migration`); a mount answers
    /// `Failed(StaleSession)`. The answer is [`Completion::Migration`].
    Migration(MigrationWork),
}

/// The steps of the migration journal that a migration session takes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MigrationWork {
    /// Begin attempt `migration` for `source`, or answer it when it is
    /// recorded for the same source.
    Begin {
        migration: [u8; 16],
        source: migration::Source,
    },
    /// The account's migration status; writes nothing.
    Status,
    /// Abandon attempt `migration` before activation, and remove its staged
    /// export.
    Abort { migration: [u8; 16] },
    /// Stage the sealed manifest of attempt `migration` and seal it (M6-2).
    /// `manifest` is the bytes of a `LegacyExportManifest`.
    SubmitManifest {
        migration: [u8; 16],
        manifest: Vec<u8>,
    },
    /// Stage chunk `index` of the export that sealed attempt `migration`.
    /// `chunk` is the bytes of a `LegacyExportChunk`.
    ImportChunk {
        migration: [u8; 16],
        export_digest: [u8; 32],
        index: u32,
        chunk: Vec<u8>,
    },
    /// Build the target of attempt `migration` from its complete staged
    /// export, sealed with `export_digest` (M6-3); the worker draws the
    /// target's UUID.
    BuildTarget {
        migration: [u8; 16],
        export_digest: [u8; 32],
    },
    /// Verify the complete target of attempt `migration` against its staged
    /// export, sealed with `export_digest` (M6-5).
    VerifyTarget {
        migration: [u8; 16],
        export_digest: [u8; 32],
    },
    /// Activate the verified target of attempt `migration`, verified with
    /// `verification_digest`, and retain the import's evidence (M6-5).
    ActivateTarget {
        migration: [u8; 16],
        verification_digest: [u8; 32],
    },
}

/// Why a guest's transfer or its finish did nothing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GuestRefusal {
    /// The Store's reason.
    Store(phi_store::data::guest_transfer::Refusal),
    /// The host opened the mounted store as a guest's ([`Config::guest`]).
    TargetIsGuest,
    /// The named guest is the mounted store itself.
    GuestIsTarget,
    /// A migration session mounts no store.
    MigrationSession,
}
/// The answer to [`Work::TransferGuest`]; see
/// [`phi_store::data::guest_transfer::Outcome`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GuestTransferred {
    Committed(phi_store::data::guest_transfer::Report),
    AlreadyTransferred(phi_store::data::guest_transfer::Report),
    NothingToTransfer(phi_store::data::guest_transfer::Report),
    Refused(GuestRefusal),
}
/// The answer to [`Work::GuestTransferMappings`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GuestMappings {
    /// Whether this store has a record of the transfer.
    pub found: bool,
    pub offset: u64,
    /// How many mappings the record holds; none after the finish.
    pub total: u64,
    pub mappings: Vec<phi_store::data::guest_transfer::Mapping>,
}
/// The answer to [`Work::FinishGuestTransfer`]; see
/// [`phi_store::data::guest_transfer::Finish`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GuestTransferFinish {
    Retired,
    SourceChanged,
    Unknown,
    Refused(GuestRefusal),
}

/// The answer to [`Work::Migration`]: what the step did, and the status
/// after it (read again after a refusal; absent when it cannot be read).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MigrationAnswer {
    pub outcome: MigrationOutcome,
    pub status: Option<migration::Status>,
    /// With `VerificationFailed`: each field that the target does not hold
    /// as the export has it, by entity, property and count (M6-5).
    pub mismatches: Vec<phi_core::legacy_verify::Mismatch>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MigrationOutcome {
    /// The step was done, or it had been done (a repeated begin or abort).
    Done,
    Refused(migration::Refusal),
    /// A migration UUID of zeros, or a source that names nothing.
    Invalid,
    /// Core files exist that no control database explains.
    RecoveryRequired,
    /// The manifest or chunk is not a valid export of format 1, or disagrees
    /// with its manifest. Nothing changed.
    InvalidExport(phi_core::legacy_export::Invalid),
    /// A staged file of the export is missing or changed.
    StagingCorrupt,
    /// The target's file could not be written; the attempt stays `Building`
    /// and the next build starts the target again (M6-3).
    TargetFailed,
    /// The target does not hold the export as the import's contract says;
    /// the answer's `mismatches` name the fields (M6-5).
    VerificationFailed,
    /// The target would not pass the mount's domain validation (M6-5).
    TargetNotMountable(migration::MountRefusal),
    /// The control database could not be read or written.
    Failed,
}

/// Hints of the account's invalidation stream for Chromium's own sync, as
/// the Store's window coalesced them. Hints of Phi's own data are the
/// core's and are not among them, nor are hints of a namespace whose segment
/// is not a UUID (another product of the account; `Hint::profile`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ChromiumInvalidation {
    /// Every Profile of the account may have changed: the stream became
    /// ready, the app came to the foreground, the hints were more than the
    /// Store keeps, or the user asked for sync (`user_initiated`, when
    /// Chromium also skips its backoff).
    CatchUp { user_initiated: bool },
    /// These Profiles of the account changed, in the order of their
    /// namespaces.
    Profiles(Vec<ProfileInvalidation>),
}

/// The hint of one Profile of the account.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProfileInvalidation {
    /// The ID of the Profile of the account, as its namespace names it.
    pub profile: String,
    /// Chromium's data types that changed, by their numbers.
    pub data_types: Vec<u32>,
    /// The client whose commit the hints come from, which Chromium need not
    /// tell again; empty when merged hints came from several clients.
    pub excluding_client: String,
}

/// What became of bytes or the end of an invalidation stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StreamDelivery {
    /// The stream is the current one, and the core took them.
    Taken,
    /// The stream is not the current one: nothing was taken. The host closes
    /// it.
    NotCurrent,
}

/// Where the keys of the account stand for this device: the answer to
/// [`Work::CreateAccountKeys`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccountKeys {
    /// New keys wait in memory, and their recovery code waits under the
    /// ticket of this work: take it with [`Runtime::take_secret`], show it,
    /// and send what the user types again as [`Work::ConfirmRecovery`].
    /// Nothing of the keys was written or sent (over an enrollment that
    /// ended, the reconfiguration ran before them). The same work
    /// again, in this mount, answers with the same code.
    RecoveryCode,
    /// This device began to create the account's keys with a code that the
    /// user typed once already. The user types it again.
    ConfirmRecovery,
    /// The account's keys exist and their recovery code is confirmed.
    Confirmed,
    /// The account has keys that another device created. This device joins
    /// the account; it creates nothing.
    JoinRequired,
    /// The service refused the account's token.
    NotSignedIn,
    /// No answer of the service says whether the account has keys. Send the
    /// work again.
    Unavailable,
    /// The host has no private key for this device and created none.
    DeviceKeyMissing,
    /// The host could not read or write its secret store now (ABI 1.67).
    /// No key was created and nothing was sent; no keys wait in memory.
    DeviceKeyUnavailable,
    /// Another step of the setup waits for the host. This one did nothing.
    Busy,
    /// The store holds this device's request to start sync over (ABI
    /// 1.64): [`Work::ReadStartOver`] says where it stands.
    StartOverPending,
}

/// Which flow a [`Work::SyncCleanup`] runs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CleanupMode {
    /// Clear this store's sync setup; ask the service nothing.
    Reconfigure,
    /// Revoke this device at the service, then clear and replace its key.
    RemoveThisDevice,
    /// Delete every sync record of the account at the service (only as its
    /// last active device), then as `RemoveThisDevice`.
    ResetAccountSyncData,
}

/// How a [`Work::SyncCleanup`] ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CleanupOutcome {
    DeviceRemoved,
    AccountSyncDataDeleted,
    Reconfigured,
    /// The removal was refused: this is the account's last active device.
    LastActiveDevice,
    /// The reset was refused: another device is active.
    NotLastDevice,
    /// The service does not know this device (as an active device of a
    /// live account, for a reset).
    DeviceNotFound,
    /// The service bound the removal's operation to another device.
    OperationConflict,
    /// The store holds no registration that the flow can take.
    NotRegistered,
    /// The service refused the account's token; the operation stays.
    NotSignedIn,
    /// Nothing settled the step; the operation stays and the same work
    /// resumes it.
    Pending,
    /// A cleanup of another flow waits; its mode is the answer's.
    OtherPending,
    /// Another step of the setup waits for the host.
    Busy,
}

/// The answer to [`Work::SyncCleanup`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SyncCleanup {
    /// The flow asked for, or with [`CleanupOutcome::OtherPending`] the one
    /// whose journal waits.
    pub mode: CleanupMode,
    pub outcome: CleanupOutcome,
}

/// The logical sync artifacts of a host, version 1 (the Store's allowlist).
pub use phi_store::data::cleanup::Artifact as SyncArtifact;

/// How a [`Work::DeleteAccountData`] ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccountDataDeletion {
    /// The store is sealed, every device-key item of the account is proved
    /// absent, and the host accepted the removal of the data root: it closes
    /// the mount and removes the root.
    Deleted,
    /// A step settled nothing; the deletion stays journaled and the same
    /// work resumes it, also in a later mount.
    Pending,
    /// Another step of the setup waits for the host.
    Busy,
}

/// What a [`Effect::DeviceKeyRemoval`] asks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeviceKeyRemovalStep {
    /// Changes nothing; says which items are absent.
    Lookup,
    /// Deletes every item that is present.
    Remove,
}

/// The host's answer to [`Effect::DeviceKeyRemoval`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceKeyRemovalState {
    pub reference: String,
    /// The account-scoped device-key item is absent.
    pub account_item_absent: bool,
    /// The effect's rotation references under which no item is present.
    pub absent_references: Vec<String>,
}

/// What the host removes of a deleted account, version 1: a closed
/// allowlist of logical items, never a path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccountDataItem {
    /// The account's data root: the directory that the host opened this
    /// store in, with the store and every other file of the account.
    DataRoot,
}

impl AccountDataItem {
    pub const ALL: [Self; 1] = [Self::DataRoot];
}

/// What a [`Effect::SyncArtifacts`] asks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArtifactStep {
    Lookup,
    Remove,
}

/// The host's answer to [`Effect::SyncArtifacts`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SyncArtifactsState {
    pub reference: String,
    pub epoch: i64,
    pub retired_revision: i64,
    pub manifest_version: u16,
    /// The barrier of [`Effect::QuiesceSync`] still holds.
    pub barrier_intact: bool,
    /// The host's receipt of the whole removal exists.
    pub receipt: bool,
    pub removed: Vec<SyncArtifact>,
}

/// What a [`Effect::DeviceKeyRotation`] asks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RotationStep {
    Lookup,
    Stage,
    Activate,
    Retire,
}

/// The host's answer to [`Effect::DeviceKeyRotation`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RotationState {
    /// The host cannot read its key storage now.
    Unavailable,
    /// No candidate under the reference; `current` is the active key, or
    /// `None` when the host holds none.
    Absent { current: Option<DevicePublicKey> },
    /// A candidate under the reference.
    Present {
        reference: String,
        expected_old: DevicePublicKey,
        candidate: DevicePublicKey,
        current: Option<DevicePublicKey>,
        old_retired: bool,
    },
}

/// The status of a device of the account, from the service's word.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccountDeviceStatus {
    /// `active`.
    Active,
    /// `revoked`.
    Revoked,
    /// Another word.
    Other,
}

/// One device of the account's list.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountDevice {
    /// The service's identity of the device, never empty.
    pub id: String,
    pub name: String,
    pub platform: String,
    pub status: AccountDeviceStatus,
    /// The service's creation time, in milliseconds since 1970 (UTC).
    pub created_ms: i64,
    /// The service's revocation time, when it names one.
    pub revoked_ms: Option<i64>,
    /// The device that this store registered or staged last, by its
    /// identity. At most one device of a list is marked.
    pub this_device: bool,
}

/// The answer to [`Work::ListDevices`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AccountDevices {
    /// The devices in the service's order, revoked ones included.
    Listed(Vec<AccountDevice>),
    /// The service refused the account's token.
    NotSignedIn,
    /// No answer, another status, or a list that cannot be read. Send the
    /// work again.
    Unavailable,
    /// Another step of the setup waits for the host. This one did nothing.
    Busy,
}

/// How the registration of this device ended: the answer to
/// [`Work::RegisterDevice`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeviceRegistration {
    /// The service holds this device as active with its envelope of the
    /// account key, this work has checked both afresh, and it has read the
    /// account's Phi data key. The same work again checks again and
    /// registers nothing.
    Registered,
    /// This device created no keys of the account. Start with
    /// [`Work::CreateAccountKeys`].
    NothingToRegister,
    /// The account's keys are not created yet, or their recovery code is
    /// not confirmed. Send [`Work::ConfirmRecovery`] first.
    ConfirmRecovery,
    /// The service does not know this device any more, holds another key
    /// under its name, or refused its registration. Nothing is registered
    /// again by itself: the device joins the account anew.
    JoinRequired,
    /// The service holds this device as revoked.
    Revoked,
    /// The service refused the account's token.
    NotSignedIn,
    /// No answer of the service settled it. Send the work again.
    Unavailable,
    /// The host has no private key for this device.
    DeviceKeyMissing,
    /// The host could not read its secret store now (ABI 1.67). Nothing
    /// was sent or written.
    DeviceKeyUnavailable,
    /// The host's private key is not the one that the account's keys were
    /// made for.
    DeviceKeyChanged,
    /// Another step of the setup waits for the host. This one did nothing.
    Busy,
}

/// What the user chooses for a Profile of the device: the Profile of the
/// account that it stands for, or that it becomes a new one.
pub use phi_core::pairing::profiles::Choice as ProfileChoice;
/// What the user chooses for a Space of the device: the Space of the account
/// that it stands for, or that it becomes a new one.
pub use phi_core::pairing::spaces::Assignment as SpaceChoice;

/// The user's choices for a pairing, in the terms of the [`PairingView`]
/// that the review answered.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PairingChoices {
    /// For a Profile of the device: the Profile of the account that it
    /// stands for, or that it becomes a new Profile of the account. A
    /// Profile without an entry becomes a new Profile of the account; the
    /// one that the view shows as fixed keeps its Profile of the account.
    pub profiles: BTreeMap<LocalProfileId, ProfileChoice>,
    /// For a Profile of the account that no Profile of the device stands
    /// for by `profiles`: the Profile of the device that adopts it.
    pub account_profiles: BTreeMap<ProfileUuid, LocalProfileId>,
    /// For a Space of the device that the view lists: the Space of the
    /// account that it stands for, whose content then replaces its own, or
    /// that it becomes a new Space of the account. Each one needs an entry.
    pub spaces: BTreeMap<LocalSpaceId, SpaceChoice>,
    /// The Profiles of the account for which a new native Profile is made on
    /// this device: those that the view shows as creatable and that no
    /// Profile of the device stands for. The core asks the host to create
    /// each one ([`Effect::CreateProfile`]).
    pub create: BTreeSet<ProfileUuid>,
    /// The name of a new native Profile whose Profile of the account has a
    /// blank name, in the user's language. It is needed with `create`.
    pub new_profile_name: String,
}

/// What a review found: the Profiles and the Spaces of the device and of the
/// account, as the pairing sees them.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PairingView {
    /// The Profiles of the device, in the order of the host's list.
    pub profiles: Vec<PairingLocalProfile>,
    /// The Profiles of the account.
    pub account_profiles: Vec<PairingAccountProfile>,
    /// The Spaces of the device that need a choice: every one but the
    /// default Space, which follows its Profile.
    pub spaces: Vec<PairingLocalSpace>,
    /// The Spaces of the account, without the default Space of each of its
    /// Profiles, which is no choice.
    pub account_spaces: Vec<PairingAccountSpace>,
    /// The entities of the account that the reading could not read. With a
    /// number other than zero, a Profile or a Space that the view does not
    /// show is not proven absent.
    pub skipped_entities: u64,
}

/// A Profile of the device in a [`PairingView`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PairingLocalProfile {
    pub id: LocalProfileId,
    pub name: String,
    pub is_default: bool,
    /// What the review proposes for it, and what a confirmation without
    /// choices confirms.
    pub proposal: ProfileChoice,
    /// No choice changes the proposal: the default Profile of the device
    /// stands for the default Profile of the account.
    pub fixed: bool,
}

/// A Profile of the account in a [`PairingView`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PairingAccountProfile {
    pub id: ProfileUuid,
    /// Absent: this device cannot read the Profile's name, and no Profile
    /// of the device can stand for it.
    pub name: Option<String>,
    /// Absent with the name.
    pub is_default: Option<bool>,
    /// A new native Profile can be made for it on this device
    /// ([`PairingChoices::create`]): this device can read it, and it is not
    /// the default Profile that the default Profile of the device stands
    /// for.
    pub creatable: bool,
}

/// A Space of the device in a [`PairingView`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PairingLocalSpace {
    pub id: LocalSpaceId,
    pub profile: LocalProfileId,
    pub name: String,
    pub color_hex: String,
    pub icon_name: String,
}

/// A Space of the account in a [`PairingView`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PairingAccountSpace {
    pub id: SpaceUuid,
    pub profile: ProfileUuid,
    /// The name of its Profile, when this device can tell it.
    pub profile_name: Option<String>,
    pub name: String,
    pub color_hex: String,
    pub icon_name: String,
    pub theme: String,
    pub overlay_opacity_light: i64,
    pub overlay_opacity_dark: i64,
}

/// What the review of a pairing found: the answer to
/// [`Work::ReviewPairing`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PairingReview {
    /// The account holds no Profile and no Space but what this pairing
    /// itself made. Every Profile of the device becomes a Profile of the
    /// account and every Space of the device a Space of the account, and
    /// nothing is to choose. The review waits for
    /// [`Work::ConfirmPairing`]; a new review replaces it.
    NothingToChoose,
    /// The account holds Profiles or Spaces, or its reading is incomplete.
    /// The view shows them beside those of the device, with a proposal for
    /// each Profile of the device. The review waits for
    /// [`Work::ConfirmPairing`] with the user's choices; a new review
    /// replaces it.
    ChoicesRequired(Box<PairingView>),
    /// The device is paired with the account already.
    Paired,
    /// This mount has not checked the device with the service, or what it
    /// checked no longer stands. Send [`Work::RegisterDevice`] first.
    RegisterDevice,
    /// The host cannot list its native Profiles.
    ProfilesUnavailable,
    /// The service refused the account's token.
    NotSignedIn,
    /// An answer of the service was missing. Send the work again.
    Unavailable,
    /// The host has no private key for this device.
    DeviceKeyMissing,
    /// The host could not read its secret store now (ABI 1.67). Nothing
    /// was read or written.
    DeviceKeyUnavailable,
    /// The host's private key is not the one that the account's keys were
    /// made for.
    DeviceKeyChanged,
    /// Another step of the setup waits for the host. This one did nothing.
    Busy,
    /// A pairing of this store asked the host for a native Profile, and the
    /// host cannot say whether it made one. Review again: the core asks the
    /// host again first.
    ProfileUnresolved,
    /// A pairing of this store asked the host for a native Profile, and the
    /// host says for good that it made none. That pairing cannot go on.
    ProfileNotCreated,
}

/// How the pairing ended: the answer to [`Work::ConfirmPairing`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Pairing {
    /// The device is paired with the account: every Profile of the device
    /// is a Profile of the account with its own key. Sync has something to
    /// unlock now: send [`Work::Unlock`].
    Paired,
    /// No review of this mount waits for a confirmation. Send
    /// [`Work::ReviewPairing`] first.
    NothingReviewed,
    /// What the review showed no longer holds: the account or the device
    /// holds Profiles or Spaces that it did not hold then, or holds them
    /// otherwise. No review waits. Review again.
    ChoicesRequired,
    /// A choice is missing: a Profile of the account that this device can
    /// read has no Profile of the device that stands for it, or a Space of
    /// the device that the view lists has no choice. Nothing was written,
    /// and the review still waits: confirm again with the choices
    /// completed.
    ChoicesIncomplete,
    /// A choice names a Profile or a Space that the view does not show,
    /// names one twice, or pairs two that cannot stand for each other.
    /// Nothing was written, and the review still waits.
    ChoicesRefused,
    /// The host cannot say whether it made a native Profile that the
    /// pairing asked for. What the pairing created stays. Review and confirm
    /// again: the core asks the host again first.
    ProfileUnresolved,
    /// The host says for good that it made no native Profile for a Profile
    /// of the account that the user chose to have on this device. The
    /// pairing cannot go on with these choices: cancel it
    /// ([`Work::CancelPairing`]) and review again.
    ProfileNotCreated,
    /// A pairing of this store is staged with other choices than these, or
    /// the account changed since it was staged. It goes on only with the
    /// choices that it was staged with: review and confirm those, or cancel
    /// it ([`Work::CancelPairing`]) and review again. No review waits.
    ChoicesDiffer,
    /// What this mount checked of the device no longer stands. Send
    /// [`Work::RegisterDevice`] and review again.
    RegisterDevice,
    /// The host cannot list its native Profiles.
    ProfilesUnavailable,
    /// The service refused the account's token.
    NotSignedIn,
    /// An answer of the service was missing. What the pairing created
    /// stays; review and confirm again, and the pairing goes on from there.
    Unavailable,
    /// The host has no private key for this device.
    DeviceKeyMissing,
    /// The host could not read its secret store now (ABI 1.67). Nothing
    /// was written; what the pairing created stays.
    DeviceKeyUnavailable,
    /// The host's private key is not the one that the account's keys were
    /// made for.
    DeviceKeyChanged,
    /// Another step of the setup waits for the host. This one did nothing.
    Busy,
}

/// What a replace would do: the answer to [`Work::PreviewReplace`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReplacePreview {
    Previewed(Box<ReplacePlan>),
    /// No review of this mount waits, or what it showed no longer holds.
    /// Send [`Work::ReviewPairing`] first.
    NothingReviewed,
    /// Another step of the setup waits for the host. This one did nothing.
    Busy,
}

/// What a replace of the device's data by the account's would do.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReplacePlan {
    pub admission: ReplaceAdmission,
    /// The Profiles of the device that the replace removes: those that
    /// would become new Profiles of the account in a pairing. The default
    /// Profile and a Profile that the account has a namesake for stay.
    pub removed_profiles: Vec<LocalProfileId>,
    /// What the device holds: the replace removes it.
    pub device: ReplaceDeviceCounts,
    /// What the account holds: the first sync brings it.
    pub account: ReplaceAccountCounts,
}

/// Whether the review that waits admits a replace.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReplaceAdmission {
    Replaceable,
    /// The account holds nothing to replace the device's data with.
    AccountEmpty,
    /// The account has Profiles and none is a default Profile that this
    /// device can read: the emptied device would have no Profile to stand
    /// for it.
    DefaultUnavailable,
}

/// What the device holds in numbers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReplaceDeviceCounts {
    /// Profiles, the default one included.
    pub profiles: u64,
    /// Spaces, the default one included.
    pub spaces: u64,
    pub bookmarks: u64,
    /// Bookmark folders other than the roots.
    pub folders: u64,
    pub pins: u64,
    pub rules: u64,
    /// The device holds more than a new installation does.
    pub holds_data: bool,
}

/// What the account holds in numbers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReplaceAccountCounts {
    /// Profiles, also those that this device cannot read.
    pub profiles: u64,
    /// Spaces, the default one included.
    pub spaces: u64,
    /// Absent when an entity of the account cannot be read: the counts are
    /// not known then.
    pub items: Option<ReplaceItemCounts>,
}

/// The bookmarks, Pins and URL rules of the account in numbers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReplaceItemCounts {
    pub bookmarks: u64,
    pub pins: u64,
    pub rules: u64,
}

/// How a replace ended: the answer to [`Work::ReplaceLocalData`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LocalReplacement {
    /// The Phi data of the device is replaced: every bookmark, Pin and URL
    /// rule, every Space but the agent Spaces of the Profiles that stay, and
    /// these Profiles are removed, and one fresh default Space stands. The
    /// native Profiles of the list are removed too: the core deleted them
    /// through `DeleteProfile` effects (ABI 1.44), or nothing of them is left.
    /// The host reviews again. No review waits.
    Replaced { profiles: Vec<LocalProfileId> },
    /// The Phi data of the device is replaced, as for `Replaced`, and these
    /// native Profiles of it are not removed yet: the host could not observe
    /// one, did not delete one, or its answer said nothing (ABI 1.44). The
    /// core holds them out of the store. Send the same work again: it resumes
    /// their removal.
    ProfilesRemain { profiles: Vec<LocalProfileId> },
    /// No review of this mount waits, or what it showed no longer holds.
    NothingReviewed,
    /// The account holds nothing to replace the device's data with.
    AccountEmpty,
    /// The account has no default Profile that this device can read.
    DefaultUnavailable,
    /// The replace would remove other Profiles than the work names: the
    /// device or the account is not as the preview showed it. Nothing
    /// changed. Preview again, and show the user what it says.
    PlanChanged,
    /// The store holds what a replace does not admit: a pairing that was
    /// begun, also one that was cancelled, or data of a sync. Nothing
    /// changed. The way on is to remove the device from the account and to
    /// join again.
    History,
    /// Work of the store is unfinished: an import, a repair of Pins, or an
    /// effect that waits for the host. Nothing changed.
    PendingWork,
    /// The store holds imported data of the earlier client, which a replace
    /// does not remove. Nothing changed.
    ImportedData,
    /// The store cannot remove a Profile that the replace would remove: it
    /// is being deleted already, or the store does not hold it. Nothing
    /// changed.
    ProfileNotDeletable,
    /// The operation names other work of this store, or a replace of other
    /// Profiles. Nothing changed.
    OperationReused,
    /// The device is paired. Its data is not replaced.
    Paired,
    /// Another step of the setup waits for the host. This one did nothing.
    Busy,
}

/// What choices mean for a review: the answer to [`Work::EvaluatePairing`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PairingEvaluation {
    Evaluated(Box<PairingOptions>),
    /// The pairing model takes none of these choices: they name one Profile
    /// or one Space in two spellings, or two Profiles of the device for one
    /// of the account. Nothing changed, and the review still waits.
    ChoicesRefused,
    /// No review of this mount waits, or what it showed no longer holds.
    /// Send [`Work::ReviewPairing`] first.
    NothingReviewed,
    /// Another step of the setup waits for the host. This one did nothing.
    Busy,
}

/// The rows of a pairing wizard under the user's choices.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PairingOptions {
    /// Every Profile of the device, in the order of the view.
    pub profiles: Vec<PairingProfileOptions>,
    /// The Profiles of the account that this device can read and that no
    /// Profile of the device stands for by its own selection.
    pub account_profiles: Vec<PairingAccountProfileOptions>,
    /// Every Space of the device that the view lists.
    pub spaces: Vec<PairingSpaceOptions>,
    /// The Spaces of the account that no Space of the device stands for.
    /// They come to the device with the first sync.
    pub unassigned_account_spaces: Vec<SpaceUuid>,
    /// What the chosen Spaces of the account overwrite on the device.
    pub overwrites: Vec<PairingSpaceOverwrite>,
    /// The choices are a plan: a confirmation with them is not
    /// [`Pairing::ChoicesIncomplete`].
    pub complete: bool,
}

/// A Profile of the device under the user's choices.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PairingProfileOptions {
    pub id: LocalProfileId,
    /// What the pairing model takes for it. It is not the user's choice when
    /// the model sets that one aside.
    pub selection: ProfileChoice,
    /// No choice changes the selection.
    pub fixed: bool,
    /// The Profiles of the account that it can stand for, besides becoming
    /// a new one.
    pub options: Vec<ProfileUuid>,
}

/// A Profile of the account that waits for a choice of its own.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PairingAccountProfileOptions {
    pub id: ProfileUuid,
    /// What the pairing model takes for it, if anything.
    pub choice: Option<AccountProfileChoice>,
    /// The Profiles of the device that can adopt it.
    pub adopters: Vec<LocalProfileId>,
    /// A new native Profile can be made for it on this device.
    pub creatable: bool,
}

/// What is chosen for a Profile of the account that no Profile of the
/// device stands for by its own selection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AccountProfileChoice {
    /// This Profile of the device adopts it.
    AdoptedBy(LocalProfileId),
    /// A new native Profile is made for it.
    Create,
}

/// A Space of the device under the user's choices.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PairingSpaceOptions {
    pub id: LocalSpaceId,
    /// What the pairing model takes for it, if anything.
    pub assignment: Option<SpaceChoice>,
    /// The Spaces of the account that it can stand for, besides becoming a
    /// new one.
    pub options: Vec<SpaceUuid>,
    /// For a Space without a choice: the one Space of the account that has
    /// its name and belongs to the Profile of the account which its own
    /// Profile stands for.
    pub suggestion: Option<SpaceUuid>,
}

/// What a Space of the account overwrites on the Space of the device that
/// stands for it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PairingSpaceOverwrite {
    pub space: LocalSpaceId,
    /// The name and the icon of the Space of the device, to show it.
    pub name: String,
    pub icon_name: String,
    /// The fields that differ, each with the device's value and the
    /// account's. A theme is named by its identifier.
    pub changes: Vec<PairingSpaceChange>,
}

/// One field of a Space that the account's Space overwrites, the field and
/// its two values.
pub use phi_core::pairing::spaces::{
    Change as PairingSpaceChange, Field as PairingSpaceField, Value as PairingSpaceValue,
};

/// How the creation of a Profile ended: the answer to [`Work::AddProfile`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProfileAddition {
    /// The native Profile exists, and the store holds its row under the
    /// name that the host gave it.
    Added { local: LocalProfileId, name: String },
    /// The host's creation would refuse the name. Nothing was made; another
    /// name takes a new operation.
    NameTaken,
    /// The host made no Profile for this creation and will make none. The
    /// operation is finished.
    NotCreated,
    /// The Profile that this creation made exists no more. The operation is
    /// finished.
    Gone,
    /// The host cannot say what became of the creation, cannot list its
    /// Profiles, or the mount closed before it answered. The creation stays
    /// open: send the same operation again.
    Unresolved,
    /// The host could not say whether its creation takes the name. Nothing
    /// was written.
    Unavailable,
    /// A pairing is in progress, or the device is being taken out of the
    /// account. Nothing was written.
    NotNow,
    /// The operation names other work of this store, or a creation with
    /// another name. Nothing changed.
    OperationReused,
}

/// The answer to an `ImportBookmarks` command: its outcome, and with
/// `Created` or `Unchanged` what became of each listed row. The rows follow
/// from the request and the outcome alone, so a repeated operation, which the
/// receipt answers, answers the same.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BookmarksImported {
    pub outcome: Outcome,
    pub rows: Vec<ImportedRowAnswer>,
}

/// One listed row of an import: its ID, absent when it was skipped, and its
/// fate.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ImportedRowAnswer {
    pub id: Option<phi_core::ids::LocalTabId>,
    pub fate: phi_core::bookmarks::import::RowFate,
}

impl BookmarksImported {
    /// The answer to `command` from its outcome: the written rows' IDs of a
    /// `Created` outcome go to the rows that are not skipped, in order.
    pub fn of(command: &phi_core::bookmarks::import::ImportBookmarks, outcome: Outcome) -> Self {
        let fates = command.fates();
        let rows = match &outcome {
            Outcome::Created { ids, .. }
                if ids.len() == fates.iter().filter(|f| !f.skipped).count() =>
            {
                let mut written = ids.iter();
                fates
                    .into_iter()
                    .map(|fate| ImportedRowAnswer {
                        id: if fate.skipped {
                            None
                        } else {
                            written.next().cloned()
                        },
                        fate,
                    })
                    .collect()
            }
            Outcome::Unchanged(_) if fates.iter().all(|f| f.skipped) => fates
                .into_iter()
                .map(|fate| ImportedRowAnswer { id: None, fate })
                .collect(),
            _ => Vec::new(),
        };
        Self { outcome, rows }
    }
}

/// The answer to an `ImportPins` command: its outcome, and with `Created` or
/// `Unchanged` what became of each entry: skipped, or for each listed owner
/// the IDs of its copy, the first page and the second when it was written.
/// The entries follow from the request and the outcome alone, so a repeated
/// operation, which the receipt answers, answers the same.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PinsImported {
    pub outcome: Outcome,
    pub entries: Vec<ImportedPinAnswer>,
}

/// One entry of a Pin import: its fate and, unless it was skipped, one copy
/// for each listed owner.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ImportedPinAnswer {
    pub fate: phi_core::bookmarks::import::RowFate,
    pub copies: Vec<(phi_core::ids::LocalTabId, Option<phi_core::ids::LocalTabId>)>,
}

impl PinsImported {
    /// The answer to `command` from its outcome: the written Pins' IDs of a
    /// `Created` outcome, which follow the entries, the owners and the pages,
    /// go to the entries that are not skipped.
    pub fn of(command: &phi_core::pins::import::ImportPins, outcome: Outcome) -> Self {
        let fates = command.fates();
        let owners = command.owners.len();
        let written: usize = command
            .entries
            .iter()
            .zip(&fates)
            .filter(|(_, fate)| !fate.skipped)
            .map(|(entry, fate)| {
                owners * (1 + usize::from(entry.second.is_some() && !fate.second_pane_dropped))
            })
            .sum();
        let entries = match &outcome {
            Outcome::Created { ids, .. } if ids.len() == written => {
                let mut ids = ids.iter().cloned();
                command
                    .entries
                    .iter()
                    .zip(fates)
                    .map(|(entry, fate)| ImportedPinAnswer {
                        copies: if fate.skipped {
                            Vec::new()
                        } else {
                            (0..owners)
                                .filter_map(|_| {
                                    let first = ids.next()?;
                                    let second = (entry.second.is_some()
                                        && !fate.second_pane_dropped)
                                        .then(|| ids.next())
                                        .flatten();
                                    Some((first, second))
                                })
                                .collect()
                        },
                        fate,
                    })
                    .collect()
            }
            Outcome::Unchanged(_) if fates.iter().all(|f| f.skipped) => fates
                .into_iter()
                .map(|fate| ImportedPinAnswer {
                    fate,
                    copies: Vec::new(),
                })
                .collect(),
            _ => Vec::new(),
        };
        Self { outcome, entries }
    }
}

/// What [`Work::FollowNativeProfiles`] did (ABI 1.36).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NativeProfilesFollowed {
    /// The store follows the list now: one transaction took in the native
    /// Profiles that it did not know, marked absent the rows that the list
    /// does not hold, and made available again the absent rows that it
    /// holds. The Profiles and the Spaces were announced.
    Changed {
        taken_in: Vec<LocalProfileId>,
        absent: Vec<LocalProfileId>,
        returned: Vec<LocalProfileId>,
    },
    /// The store's rows already follow the list. Nothing was written.
    Unchanged,
    /// The list differs and the store wrote nothing, for the reason given.
    /// The mount's lane asks again later.
    Held(phi_store::data::profile_reconcile::Hold),
    /// The host could not read its list. Nothing was written; the mount's
    /// lane asks again later.
    Unavailable,
}

/// What [`Work::SetRowIcons`] did (ABI 1.74).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RowIconsSet {
    /// The view after the write.
    Set(StoreRevision),
    /// The row has those icons already.
    Unchanged(StoreRevision),
    Refused(StoreRevision, phi_core::commands::Rejection),
}

/// What [`Work::SetPinIcon`] did (ABI 1.37).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PinIconSet {
    /// The Pin has the new icon (or none); the view is at this revision.
    Set(StoreRevision),
    /// The Pin has that icon already. Nothing was written.
    Unchanged(StoreRevision),
    /// Nothing was written: no Pin of that ID, or a gate of the Pins refused
    /// it.
    Refused(StoreRevision, phi_core::commands::Rejection),
}

/// What a mark of [`Work::MarkRowSeen`] did.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RowSeen {
    /// The row has the new time; the view is at this revision.
    Marked(StoreRevision),
    /// The stored time is the same or later. Nothing was written.
    Unchanged(StoreRevision),
    /// Nothing was written: no bookmark or Pin of that ID (a folder is none,
    /// nor a deleted row), or a gate of the row's family refused it.
    Refused(StoreRevision, phi_core::commands::Rejection),
}

/// How the user's deletion of a Profile ended: the answer to
/// [`Work::DeleteLocalProfile`] (ABI 1.45) and to
/// [`Work::CancelLocalProfileDeletion`] (ABI 1.52).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LocalProfileDeletion {
    /// The Profile, its Spaces and what they held are deleted, at this view
    /// revision; the next round publishes the deletion.
    Deleted(StoreRevision),
    /// The deletion cannot run now. This step changed nothing; Spaces that
    /// earlier steps deleted stay deleted.
    Refused(phi_store::data::profile_deletion::user::Refusal),
    /// The host declined an effect: the windows did not leave `space`, or,
    /// without a Space, the native Profile was not deleted; or, without a
    /// Space, the user gave the prepared deletion up.
    NotDeleted { space: Option<LocalSpaceId> },
    /// An effect has no answer, or the mount closed: the deletion is open,
    /// and the same operation takes it forward.
    Unresolved,
    /// The host could not observe the Profile or a Space; this step wrote
    /// nothing.
    Unavailable,
    /// The operation names other work, or this operation's deletion of
    /// another Profile.
    OperationReused,
}

/// How the user's rename of a Profile ended: the answer to
/// [`Work::RenameLocalProfile`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum LocalProfileRename {
    /// The native Profile was renamed, and the store holds the name that it
    /// has, which can carry a suffix of the host. The next round publishes
    /// it.
    Renamed { name: String },
    /// The Profile has that name already. Nothing changed; the operation is
    /// finished.
    Unchanged,
    /// The host would refuse the name for this Profile. Nothing was renamed.
    NameTaken,
    /// The host did not rename the Profile and will not, also because the
    /// native Profile was no longer the physical Profile that was observed.
    /// The operation is finished.
    NotRenamed,
    /// The host says that the native Profile is not there. Nothing was
    /// renamed.
    Gone,
    /// The host could not observe the Profile or check the name, or did not
    /// answer in time. Nothing was renamed.
    Unavailable,
    /// The host cannot say what the rename did, did not answer in time, or
    /// the mount closed before it answered. The rename stays open: the core
    /// asks the host about it after the next mount and when a round starts,
    /// and the same operation again joins it.
    Unresolved,
    /// A pairing or a cleanup is in progress, or another rename of this
    /// Profile waits for the host. Nothing was renamed.
    NotNow,
    /// The operation names other work of this store, or a rename of another
    /// Profile or to another name. Nothing changed.
    OperationReused,
}

/// The creations that are not finished: the answer to
/// [`Work::PendingProfileAdditions`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PendingProfileAdditions {
    pub additions: Vec<PendingProfileAddition>,
    /// There are more than these: ask again when these are finished.
    pub more: bool,
}

/// A creation that is not finished.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PendingProfileAddition {
    pub operation: OperationId,
    pub name: String,
}

/// Where the setup of a store stands: the answer to [`Work::InspectSetup`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SetupState {
    pub stage: SetupStage,
    /// A step of the setup waits for the host. A work that begins another
    /// step answers `Busy` until it ended.
    pub busy: bool,
    /// A review of the pairing waits in this mount, so
    /// [`Work::EvaluatePairing`], [`Work::PreviewReplace`] and
    /// [`Work::ConfirmPairing`] have something to work on. It can have
    /// stopped holding; those say so.
    pub review_waits: bool,
    /// With [`SetupStage::AwaitingApproval`]: the request's verification
    /// code (ABI 1.59).
    pub verification_code: Option<String>,
}

/// Where a setup stands, and with it the work that goes on.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SetupStage {
    /// The device neither created keys of the account nor joined it.
    /// [`Work::CreateAccountKeys`] says whether the account has keys.
    NotBegun,
    /// New keys of this device's making wait in memory with their recovery
    /// code. Nothing is written or sent, and they end with the mount.
    /// [`Work::CreateAccountKeys`] hands the same code out again, and
    /// [`Work::ConfirmRecovery`] takes what the user types.
    RecoveryCode,
    /// This device began to create the account's keys with a code that the
    /// user typed once. The user types it again: [`Work::ConfirmRecovery`].
    ConfirmRecovery,
    /// The account's keys are of this device's making and their code is
    /// confirmed. [`Work::RegisterDevice`] follows, then the pairing.
    KeysConfirmed,
    /// The device joined the account with its recovery code.
    /// [`Work::RegisterDevice`] follows, then the pairing;
    /// [`Work::CancelJoin`] leaves.
    Joined,
    /// The account has keys of another device, or a join of this device was
    /// cancelled or ended. The device joins: [`Work::JoinWithRecovery`].
    JoinRequired,
    /// The service revoked this device. It joins again.
    Revoked,
    /// A pairing is staged and has not completed. After
    /// [`Work::RegisterDevice`] and [`Work::ReviewPairing`],
    /// [`Work::ConfirmPairing`] goes on with it; [`Work::CancelPairing`]
    /// leaves it.
    PairingStaged,
    /// The device is paired. Nothing is to set up; [`Work::Unlock`] starts
    /// the sync.
    Paired,
    /// A join by approval waits for another device (ABI 1.59).
    /// [`Work::CheckJoinApproval`] reads it; [`Work::CancelJoin`] withdraws
    /// it.
    AwaitingApproval,
    /// This device's request to start sync over goes on (ABI 1.64).
    /// [`Work::ReadStartOver`] says where it stands; [`Work::CancelStartOver`]
    /// withdraws it.
    StartOverPending,
}

/// How the cancellation of a join ended: the answer to
/// [`Work::CancelJoin`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JoinCancellation {
    /// The join is cancelled. A review that waited is forgotten, and the
    /// check of the device no longer stands. The device joins anew to come
    /// into the account. With `registered` the service held this device
    /// when the store last checked it, so it stays in the account's list of
    /// devices. Without it the service can hold the device all the same,
    /// when a registration was sent and its answer never came.
    Cancelled { registered: bool },
    /// No join is staged: the device did not join, or its join ended.
    NothingStaged,
    /// A pairing is staged. Send [`Work::CancelPairing`] first. Nothing
    /// changed.
    PairingStaged,
    /// The device is paired. Nothing changed.
    Paired,
    /// Another step of the setup waits for the host. This one did nothing.
    Busy,
    /// A join by approval is cancelled in the store and is never opened;
    /// its withdrawal at the service went unanswered (ABI 1.59). Send
    /// [`Work::CancelJoin`] again.
    Unavailable,
}

/// Where a join by approval stands: the answer to [`Work::JoinByApproval`]
/// and [`Work::CheckJoinApproval`] (ABI 1.59).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum JoinApproval {
    /// The request waits for another device: the verification code that the
    /// user compares there, and when the request stops waiting, in
    /// milliseconds since 1970 (`None`: not known yet).
    Waiting {
        code: String,
        expires_ms: Option<i64>,
    },
    /// Another device approved, and the store holds the registration of this
    /// device. Send [`Work::RegisterDevice`].
    Approved,
    Denied,
    Expired,
    /// The request was withdrawn.
    Cancelled,
    /// Too many requests of the account wait. Nothing is known of this one.
    TooManyPending,
    /// The store cannot join now.
    NotJoinable,
    NotSignedIn,
    Unavailable,
    DeviceKeyMissing,
    /// The host could not read or write its secret store now (ABI 1.67):
    /// nothing was created, staged or sent.
    DeviceKeyUnavailable,
    DeviceKeyChanged,
    Busy,
    /// [`Work::CheckJoinApproval`]: no request waits.
    NothingStaged,
    /// The service bound the operation to other input.
    Refused,
}

/// A request of another device that waits for an approval (ABI 1.60).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PendingJoinRequest {
    pub request_id: String,
    pub name: String,
    pub platform: String,
    /// From the request's full public key; the user compares it with the
    /// asking device's.
    pub verification_code: String,
    pub created_ms: i64,
    pub expires_ms: i64,
}

/// The account's pending request to start sync over (ABI 1.61): a device
/// that is not set up asked the service to delete the account's synced data.
/// Its join request is not among the ordinary ones.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StartOverRequest {
    /// The request's join request: approving it lets the asking device join
    /// instead, and nothing is deleted; denying it declines the request.
    pub join_request_id: String,
    /// The name and the platform that the asking device sent.
    pub name: String,
    pub platform: String,
    /// From the asking device's full public key, as for a join request;
    /// empty when the key is no device key.
    pub verification_code: String,
    /// When it was made, and from when the asking device may have the data
    /// deleted, as the service said, in milliseconds since 1970.
    pub created_ms: i64,
    pub execute_after_ms: i64,
    /// Whether it can still be approved: its join request waits, its key is
    /// another device's, and its date has not come by this device's clock.
    /// Otherwise it can only be declined.
    pub approvable: bool,
}

/// The answer to [`Work::ListJoinRequests`] (ABI 1.60).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum JoinRequests {
    Listed {
        requests: Vec<PendingJoinRequest>,
        /// The account's pending request to start over (ABI 1.61), only
        /// where the host offers the feature.
        start_over: Option<StartOverRequest>,
    },
    NotSignedIn,
    Unavailable,
    Busy,
}

/// The answer to [`Work::ApproveJoinRequest`] and
/// [`Work::DenyJoinRequest`] (ABI 1.60).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JoinRequestDecision {
    Approved,
    Denied,
    /// The request to start over is declined, as this device's answer
    /// (ABI 1.61): somebody else may have signed in to the account.
    DeclinedStartOver,
    /// Another device approved or denied it, or it was withdrawn.
    AlreadyResolved,
    Expired,
    /// Not what the user compared: its code differs, or its key is no
    /// device key or this device's own. Nothing was sealed or sent.
    Changed,
    /// The sync of this mount is not ready. Nothing was sent.
    NotReady,
    /// The service does not take this device as an approver.
    NotEnrolled,
    NotSignedIn,
    /// Nothing is known of the decision: send it again.
    Unavailable,
    Busy,
}

/// Where this device's request to start sync over stands: the answer to
/// [`Work::StartOver`], [`Work::ReadStartOver`], [`Work::CancelStartOver`]
/// and [`Work::FinishStartOver`] (ABI 1.64). Dates are the service's, in
/// milliseconds since 1970.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StartOverState {
    /// The request waits for its date, with this device's verification
    /// code.
    Pending {
        execute_after_ms: i64,
        code: String,
    },
    /// The request waits and its date has come by this device's clock: the
    /// user may continue ([`Work::FinishStartOver`]).
    Ready {
        execute_after_ms: i64,
        code: String,
    },
    /// Another device let this one join instead: the store holds a join by
    /// approval of the request's join request ([`Work::CheckJoinApproval`]).
    Approved,
    /// A device of the account declined it.
    Denied,
    /// The service refused the deletion for activity since the request.
    Blocked {
        last_active_ms: Option<i64>,
        device_name: Option<String>,
    },
    /// It ran out unanswered.
    Expired,
    /// The account's synced data was deleted: [`Work::CreateAccountKeys`].
    Executed,
    /// The store holds no request.
    None,
    /// The service refused the request for recent activity.
    DevicesActive {
        last_active_ms: Option<i64>,
        device_name: Option<String>,
    },
    /// Another request of the account waits.
    RequestExists {
        execute_after_ms: Option<i64>,
    },
    /// The service takes the request only after a recent sign-in.
    StaleAuthentication,
    /// The account has no keys.
    AccountEmpty,
    /// The account knows this device's key.
    DeviceKnown,
    /// The service holds the operation with other input.
    Conflict,
    /// [`Work::FinishStartOver`] before the date.
    TooEarly {
        execute_after_ms: Option<i64>,
    },
    /// The host does not offer the feature, or the service has no routes.
    NotOffered,
    /// The store cannot ask now.
    NotJoinable,
    NotSignedIn,
    Unavailable,
    DeviceKeyMissing,
    /// The host could not read or write its secret store now (ABI 1.67):
    /// nothing was created, journaled or sent.
    DeviceKeyUnavailable,
    Busy,
}

/// How the cancellation of a pairing ended: the answer to
/// [`Work::CancelPairing`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PairingCancellation {
    /// The pairing that was staged is cancelled, and no review waits. What
    /// it made stays: the keys of the Profiles that it registered with the
    /// account, and the native Profiles that the host made for it. A new
    /// review shows them, and a new pairing can use them.
    Cancelled,
    /// No pairing was staged. A review that waited is forgotten.
    NothingStaged,
    /// The device is paired. A pairing that completed is not cancelled.
    Paired,
    /// Another step of the setup waits for the host. This one did nothing.
    Busy,
}

/// How a join with the recovery code ended: the answer to
/// [`Work::JoinWithRecovery`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Join {
    /// The code opens the account's keys, and the store holds the
    /// registration of this device for the account. Nothing was sent that
    /// changes the account. Send [`Work::RegisterDevice`].
    Joined,
    /// The code does not open the account's keys. Nothing was written.
    WrongCode,
    /// The account has no keys. Create them with
    /// [`Work::CreateAccountKeys`].
    NoAccountKeys,
    /// This store cannot join: it is paired, or it holds a way into the
    /// account that has not ended, such as keys of its own making.
    NotJoinable,
    /// The service refused the account's token.
    NotSignedIn,
    /// No answer of the service brought the account's keys. Send the work
    /// again.
    Unavailable,
    /// The host has no private key for this device and created none.
    DeviceKeyMissing,
    /// The host could not read or write its secret store now (ABI 1.67).
    /// No key was created and nothing was staged or sent.
    DeviceKeyUnavailable,
    /// The host's private key is not the one that a join of this store was
    /// staged for.
    DeviceKeyChanged,
    /// Another step of the setup waits for the host. This one did nothing.
    Busy,
}

/// How the confirmation of a recovery code ended: the answer to
/// [`Work::ConfirmRecovery`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Recovery {
    /// The account's keys exist with the service, the code opens them, and
    /// the confirmation is recorded.
    Confirmed,
    /// The code does not open the keys. This attempt sent and wrote nothing.
    WrongCode,
    /// No keys wait for a code. Start with [`Work::CreateAccountKeys`].
    NothingToConfirm,
    /// The account has keys that another device created. The code of this
    /// device opens nothing; the device joins the account.
    JoinRequired,
    /// The service refused the account's token.
    NotSignedIn,
    /// The code opens the keys, but no answer of the service says that the
    /// account has them. Send the same code again.
    Unavailable,
    /// The host has no private key for this device.
    DeviceKeyMissing,
    /// The host could not read its secret store now (ABI 1.67). This
    /// attempt sent and wrote nothing; keys that wait in memory still wait.
    DeviceKeyUnavailable,
    /// The host's private key is not the one that the keys were made for.
    /// New keys that only waited in memory are dropped.
    DeviceKeyChanged,
    /// Another step of the setup waits for the host. This one did nothing.
    Busy,
}

/// The reduced status of the account's sync (ABI 1.40): what a host shows
/// beside [`SyncStatus`]. It counts no kind and names no held input.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SyncReport {
    /// The host's wall time, in milliseconds since 1970, at which the last
    /// round of this mount ended with everything published. `None` before
    /// the first such round of this mount: the Store records no time.
    pub last_success_ms: Option<i64>,
    /// A round runs now.
    pub round_running: bool,
    /// The current problem, if any.
    pub problem: Option<SyncProblem>,
    /// Consecutive rounds of this mount that ended without publishing
    /// everything; a round that publishes everything resets it.
    pub failed_rounds: u32,
    /// The device must be set up again: the account was reset elsewhere, or
    /// the service does not know this device or revoked it.
    pub setup_required: bool,
}

/// What a user is told is wrong with the account's sync (ABI 1.40). Each
/// category is one that the runtime can tell from what it saw.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SyncProblem {
    /// The last request of a round or of the unlock got no answer: no
    /// connection, a timeout, or no token to send it with.
    Offline,
    /// The service answered with 403, 408, 429 or a 5xx status.
    ServiceError,
    /// The service refused the account's token.
    NotSignedIn,
    /// The service does not know this device or revoked it.
    DeviceRemoved,
    /// The host has no private key for this device.
    DeviceKeyMissing,
    /// The host could not read its secret store, so whether this device
    /// has a private key is not known (ABI 1.67).
    DeviceKeyUnavailable,
    /// The account was reset elsewhere: this store must be set up again.
    ResetRequired,
    /// A round or a pass of the unlock failed for a reason that this device
    /// cannot name: the core could not take an answer that the service gave,
    /// the publication stopped early, the native Profile list could not be
    /// read, or the host did not answer an effect in time.
    UnnamedFailure,
    /// The publication cannot send an item of this device for want of local
    /// state that no round can supply (M6-4a): the item stays on the device
    /// and the account does not get it until the store is repaired or
    /// imported again. ABI 1.57.
    LocalStateMissing,
}

/// The answer to [`Work::ChromiumPassphrase`]. Only `Ready` announces a
/// secret; every other answer hands out nothing, and the host withdraws a
/// passphrase that it holds for the Profile.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ChromiumPassphrase {
    /// The passphrase waits under the ticket of this answer, once: take it
    /// with [`Runtime::take_secret`]. `profile` is the Profile of the
    /// account that Chromium's sync of this Profile belongs to.
    Ready { profile: ProfileUuid },
    /// The account's sync is not unlocked to `Ready` in this mount, or the
    /// store must be set up again: no Profile key is held.
    Locked,
    /// The core withdrew every passphrase while the mapping of the Profiles
    /// is paused; a [`Event::ChromiumKeysChanged`] follows its end.
    Withdrawn,
    /// The Profile has no Profile of the account on this device.
    Unmapped,
    /// The Profile has one, but it is absent natively or being deleted, its
    /// mapping changed, or its key was not read and opened in this unlock.
    NotEligible,
}

/// Why the host asks for a round.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SyncDemand {
    /// The user asked for it.
    User,
    /// The app came to the foreground. A startup that waits for a retry, or
    /// whose token the service refused, also tries again now.
    Foreground,
}

/// What became of a request for a round.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SyncRequest {
    /// The rounds run, and the next one starts as soon as the Store's
    /// scheduler allows.
    Requested,
    /// The startup is not ready, so no round can run. The request is not
    /// kept.
    NotReady,
}

/// Whether an unlock runs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnlockStart {
    Started,
    /// The store has nothing to unlock: this device has not finished joining
    /// the account's sync, or it must join again.
    NotEnrolled,
}

/// Where the unlock of the account's sync stands. It is replaceable: a host
/// gets the latest one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SyncStatus {
    /// The device key is read, and the device and its keys are checked with
    /// the service.
    Unlocking,
    /// The keys are unlocked and the Profiles are resolved.
    Resolving,
    /// The startup ended and the rounds run; a Profile whose mapping was
    /// not repaired stays held by its own gate.
    Ready,
    /// A pass failed. The unlock tries again by itself.
    Waiting,
    /// The service does not know this device, or revoked it. The device
    /// must join again; nothing is retried.
    NeedsJoin,
    /// The service refused the account's token.
    NotSignedIn,
    /// The host has no private key for this device. Nothing is retried.
    DeviceKeyMissing,
    /// The host could not read its secret store now (ABI 1.67). The unlock
    /// ended with nothing of the key created, changed or sent; nothing is
    /// retried until a new request.
    DeviceKeyUnavailable,
    /// The unlock ended without a result: the store's enrollment changed
    /// under it. Nothing is retried; a new request decides anew.
    Stopped,
}

/// The two header fields of an answer that a host reports.
pub(crate) const DATE: &str = "Date";
/// The header field that says what an invalidation stream carries.
pub(crate) const CONTENT_TYPE: &str = "Content-Type";
pub(crate) const RETRY_AFTER: &str = "Retry-After";

/// What came back for an HTTP request, as a host reports it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HttpAnswer {
    Response {
        status: u16,
        body: Vec<u8>,
        /// Every `Date` header field of the answer, one value for each.
        date: Vec<String>,
        /// Every `Retry-After` header field of the answer, one value for
        /// each.
        retry_after: Vec<String>,
    },
    /// Nothing came back: no connection, a timeout, or no token to send the
    /// request with.
    NoResponse,
}
impl HttpAnswer {
    pub(crate) fn as_answer(&self) -> http::Answer<'_> {
        match self {
            Self::Response { status, body, .. } => http::Answer::Response {
                status: *status,
                body,
            },
            Self::NoResponse => http::Answer::NoResponse,
        }
    }
}

/// Names one effect of one mount. The mount part is the store's mount
/// generation, so a token of an earlier mount never names an effect of this
/// one; the serial is never used twice in a mount.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EffectToken {
    pub mount: u64,
    pub serial: u64,
}

/// Work that only the host can do. The host answers each effect once.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Effect {
    /// Say whether the Space is a window target now, and whether an import
    /// runs. Answer: [`EffectResult::SpaceObserved`].
    ObserveSpace { space: LocalSpaceId },
    /// Take every window off the Space. With `lookup`, an earlier effect of
    /// this operation has no answer: say whether it took the windows off.
    /// Answer: [`EffectResult::SpaceHidden`].
    HideSpace {
        operation: OperationId,
        space: LocalSpaceId,
        profile: LocalProfileId,
        lookup: bool,
    },
    /// Read the private key of this account's device from the platform's
    /// secret store. The key itself is answered through
    /// [`Runtime::complete_effect_with_key`], never as an ordinary result;
    /// its absence is [`EffectResult::DeviceKeyMissing`], and a secret store
    /// that cannot be read now is [`EffectResult::DeviceKeyUnavailable`].
    ReadDeviceKey,
    /// Send one request to the sync service with the account's token.
    /// Answer: [`EffectResult::Http`].
    Http(http::Request),
    /// List the native Profiles that a user can be assigned, completely.
    /// Answer: [`EffectResult::Profiles`].
    ObserveProfiles,
    /// Read the private key of this account's device as `ReadDeviceKey`
    /// does, and when the platform's secret store has none, create one and
    /// keep it there first. The answers are those of `ReadDeviceKey`;
    /// [`EffectResult::DeviceKeyMissing`] says that no key could be kept,
    /// and [`EffectResult::DeviceKeyUnavailable`] that the store could not
    /// be read or written now and nothing was created.
    CreateDeviceKey,
    /// Say which of these names the host's creation of a native Profile
    /// would refuse, with each of the `reserved` names counted as taken, and
    /// list the native Profiles as for `ObserveProfiles`. The core chooses
    /// the first candidate that is free. Answer:
    /// [`EffectResult::ProfileNames`]. With `excluding`, a round asks
    /// whether the rename of that native Profile would refuse the one
    /// candidate, and the Profile's own name is not taken.
    CheckProfileNames {
        candidates: Vec<String>,
        reserved: Vec<String>,
        excluding: Option<LocalProfileId>,
    },
    /// Make one native Profile with this name for this creation, and keep
    /// with it which creation of which store it was made for, so that a
    /// later question finds it. One creation makes one Profile at most,
    /// whatever happens to the answer. With `lookup`, make nothing: say what
    /// became of the creation. Answer: [`EffectResult::ProfileCreation`].
    CreateProfile {
        creation: EffectId,
        name: String,
        lookup: bool,
    },
    /// Say for each of `names` whether the platform takes it for the same
    /// Profile name as `name`, and list the native Profiles as for
    /// `ObserveProfiles`. The host compares strings and chooses nothing.
    /// Answer: [`EffectResult::ProfileNamesCompared`].
    CompareProfileNames { name: String, names: Vec<String> },
    /// Rename the native Profile `profile` to `name`, and keep before it
    /// which rename of which store ran, so that a later question finds it.
    /// When the platform refuses the name, the host renames the Profile to
    /// a name with a suffix of its own. With `lookup`, rename nothing: say
    /// what this rename did. With `incarnation` (the user's rename), rename
    /// the Profile only while it is that physical Profile, keep the
    /// incarnation with the record, and answer that it did not rename
    /// otherwise; a rename of a round has none. Answer:
    /// [`EffectResult::ProfileRenamed`].
    RenameProfile {
        operation: OperationId,
        profile: LocalProfileId,
        name: String,
        lookup: bool,
        incarnation: Option<[u8; 32]>,
    },
    /// Say whether the native Profile is there, with its incarnation, and
    /// whether an import into one of its Spaces runs. Answer:
    /// [`EffectResult::ProfileObserved`].
    ObserveProfile { profile: LocalProfileId },
    /// Delete the native Profile, only while it is the physical Profile of
    /// `incarnation`, and keep before it which deletion of which store ran.
    /// With `lookup`, delete nothing: say what this deletion did. Answer:
    /// [`EffectResult::ProfileDeleted`].
    DeleteProfile {
        operation: OperationId,
        profile: LocalProfileId,
        incarnation: [u8; 32],
        lookup: bool,
    },
    /// Open the account's invalidation stream: a `GET` of `path` (with its
    /// query) with the account's token and `Accept: text/event-stream`, no
    /// cookies and no redirect. Answer: [`EffectResult::StreamOpened`] with
    /// the head; the body follows as [`Work::StreamBytes`] and
    /// [`Work::StreamEnded`] under this effect's token.
    OpenInvalidationStream { path: String },
    /// Durably stop and fence every sync writer and key use of the old
    /// enrollment `epoch` that the host owns, and keep that barrier under
    /// `reference` (ABI 1.43). Answer: [`EffectResult::SyncQuiesced`].
    QuiesceSync { reference: String, epoch: i64 },
    /// Look up or remove the host's sync artifacts of the old enrollment:
    /// `artifacts` is the whole version-1 allowlist, never a path (ABI
    /// 1.43). Answer: [`EffectResult::SyncArtifacts`].
    SyncArtifacts {
        step: ArtifactStep,
        reference: String,
        epoch: i64,
        retired_revision: i64,
        manifest_version: u16,
        artifacts: Vec<SyncArtifact>,
    },
    /// A step of the replacement of the device key (ABI 1.43). With
    /// [`RotationStep::Stage`], `secret_ticket` names the new private key
    /// that waits for [`Runtime::take_secret`], once. Answer:
    /// [`EffectResult::DeviceKeyRotation`].
    DeviceKeyRotation {
        step: RotationStep,
        reference: String,
        expected_old: DevicePublicKey,
        candidate: Option<DevicePublicKey>,
        secret_ticket: Option<Ticket>,
    },
    /// Look up or remove the device-key items of an account whose data this
    /// device deletes: the account-scoped item and a candidate under each of
    /// `rotation_references` (ABI 1.50). No key is named. Answer:
    /// [`EffectResult::DeviceKeyRemoval`].
    DeviceKeyRemoval {
        step: DeviceKeyRemovalStep,
        reference: String,
        rotation_references: Vec<String>,
    },
    /// Remove these items of the deleted account once the mount is closed
    /// (ABI 1.50): the whole version-1 allowlist, never a path. Answer:
    /// [`EffectResult::AccountDataRemoval`].
    RemoveAccountData {
        reference: String,
        items: Vec<AccountDataItem>,
    },
}

/// The head of the answer that opened an invalidation stream.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StreamHead {
    pub status: u16,
    /// Every `Content-Type`, `Date` and `Retry-After` header field, one
    /// value for each.
    pub content_type: Vec<String>,
    pub date: Vec<String>,
    pub retry_after: Vec<String>,
}

/// What the host observed of a native Profile: its answer to
/// [`Effect::ObserveProfile`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProfileObservation {
    /// The Profile is there. `incarnation` names this one physical Profile
    /// for as long as it lives; `importing` says that an import into one of
    /// its Spaces runs; `agent` (ABI 1.45) that an agent, running or
    /// persistent, works in the Profile. Only the user's deletion of a
    /// Profile reads `agent` (the coordinator's choice Q8); the round's
    /// review of the account's deletion reads the agent Spaces from the
    /// store's rows, as before.
    Present {
        profile: LocalProfileId,
        incarnation: [u8; 32],
        importing: bool,
        agent: bool,
    },
    /// The host kept the incarnation of the Profile, and no Profile of that
    /// incarnation exists any more.
    Absent {
        profile: LocalProfileId,
        incarnation: [u8; 32],
    },
    /// The host cannot observe the Profile.
    Unavailable,
}

/// What a rename of a native Profile did: the host's answer to
/// [`Effect::RenameProfile`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProfileRename {
    /// The rename ran, and the Profile has this name now.
    Renamed {
        profile: LocalProfileId,
        name: String,
    },
    /// The rename did not run and will not run: the host keeps that, so
    /// that a late run of the rename renames nothing.
    NotRenamed,
    /// The host cannot say. This settles nothing.
    Unresolved,
}

/// The host's answer to [`Effect::CompareProfileNames`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProfileNamesCompared {
    /// The complete native Profile list.
    pub native: Vec<NativeProfileName>,
    /// The names of the effect that the platform takes for the same Profile
    /// name as the effect's `name`.
    pub same: Vec<String>,
}

/// The host's answer to [`Effect::CheckProfileNames`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ProfileNames {
    /// The complete native Profile list.
    pub native: Vec<NativeProfileName>,
    /// The candidates that the creation would refuse.
    pub refused: Vec<String>,
}

/// What became of the creation of a native Profile: the host's answer to
/// [`Effect::CreateProfile`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProfileCreation {
    /// The native Profile that this creation made exists. `incarnation`
    /// names that one physical Profile for as long as it lives: a Profile
    /// that is deleted and made again under the same ID has another one.
    Created {
        local: LocalProfileId,
        incarnation: [u8; 32],
    },
    /// The native Profile that this creation made exists no more, and the
    /// host's record of the creation proves it. It ends a creation of
    /// [`Work::AddProfile`]; for a Profile of a pairing it settles nothing.
    Gone {
        local: LocalProfileId,
        incarnation: [u8; 32],
    },
    /// This creation made no Profile and will make none: the host keeps
    /// that, so that a late run of the creation makes nothing either.
    NotCreated,
    /// The host cannot say. A missing record and a Profile of a fitting
    /// name are no answer.
    Unresolved,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EffectResult {
    SpaceObserved(space_deletion::Observation),
    SpaceHidden(space_deletion::Outcome),
    DeviceKeyMissing,
    /// The host's secret store cannot be read (or written) now: whether a
    /// key exists is not known, and nothing was created (ABI 1.67). Never
    /// taken for [`EffectResult::DeviceKeyMissing`].
    DeviceKeyUnavailable,
    Http(HttpAnswer),
    /// The complete native Profile list, or `None` when the host cannot
    /// read it. A list that cannot be read is never an empty list.
    Profiles(Option<Vec<NativeProfileName>>),
    /// `None` when the host cannot answer.
    ProfileNames(Option<ProfileNames>),
    ProfileCreation(ProfileCreation),
    /// `None` when the host cannot answer.
    ProfileNamesCompared(Option<ProfileNamesCompared>),
    ProfileRenamed(ProfileRename),
    ProfileObserved(ProfileObservation),
    /// What a deletion of a native Profile did.
    ProfileDeleted(NativeResult),
    /// The head of the stream's answer, or `None` when nothing came back.
    StreamOpened(Option<StreamHead>),
    /// The barrier holds under this reference, or `None` when the host
    /// cannot hold it now.
    SyncQuiesced(Option<String>),
    /// `None` when the host cannot say, or refused a value it does not know.
    SyncArtifacts(Option<SyncArtifactsState>),
    DeviceKeyRotation(RotationState),
    /// `None` when the host cannot read or change its key storage now.
    DeviceKeyRemoval(Option<DeviceKeyRemovalState>),
    /// The reference of the removal that the host accepted, or `None` when
    /// it cannot take it now.
    AccountDataRemoval(Option<String>),
}

/// An answer on its way to the worker. A private key is kept apart from the
/// ordinary results, which can be copied, compared and printed.
enum Answer {
    Result(EffectResult),
    DeviceKey(DevicePrivateKey),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EffectKind {
    ObserveSpace,
    HideSpace,
    DeviceKey,
    Http,
    Profiles,
    ProfileNames,
    ProfileCreation,
    ProfileComparison,
    ProfileRename,
    ProfileObservation,
    ProfileDeletion,
    Stream,
    Quiescence,
    Artifacts,
    Rotation,
    KeyRemoval,
    DataRemoval,
}
impl Effect {
    fn kind(&self) -> EffectKind {
        match self {
            Self::ObserveSpace { .. } => EffectKind::ObserveSpace,
            Self::HideSpace { .. } => EffectKind::HideSpace,
            Self::ReadDeviceKey | Self::CreateDeviceKey => EffectKind::DeviceKey,
            Self::Http(_) => EffectKind::Http,
            Self::ObserveProfiles => EffectKind::Profiles,
            Self::CheckProfileNames { .. } => EffectKind::ProfileNames,
            Self::CreateProfile { .. } => EffectKind::ProfileCreation,
            Self::CompareProfileNames { .. } => EffectKind::ProfileComparison,
            Self::RenameProfile { .. } => EffectKind::ProfileRename,
            Self::ObserveProfile { .. } => EffectKind::ProfileObservation,
            Self::DeleteProfile { .. } => EffectKind::ProfileDeletion,
            Self::OpenInvalidationStream { .. } => EffectKind::Stream,
            Self::QuiesceSync { .. } => EffectKind::Quiescence,
            Self::SyncArtifacts { .. } => EffectKind::Artifacts,
            Self::DeviceKeyRotation { .. } => EffectKind::Rotation,
            Self::DeviceKeyRemoval { .. } => EffectKind::KeyRemoval,
            Self::RemoveAccountData { .. } => EffectKind::DataRemoval,
        }
    }
}
impl EffectResult {
    fn kind(&self) -> EffectKind {
        match self {
            Self::SpaceObserved(_) => EffectKind::ObserveSpace,
            Self::SpaceHidden(_) => EffectKind::HideSpace,
            Self::DeviceKeyMissing | Self::DeviceKeyUnavailable => EffectKind::DeviceKey,
            Self::Http(_) => EffectKind::Http,
            Self::Profiles(_) => EffectKind::Profiles,
            Self::ProfileNames(_) => EffectKind::ProfileNames,
            Self::ProfileCreation(_) => EffectKind::ProfileCreation,
            Self::ProfileNamesCompared(_) => EffectKind::ProfileComparison,
            Self::ProfileRenamed(_) => EffectKind::ProfileRename,
            Self::ProfileObserved(_) => EffectKind::ProfileObservation,
            Self::ProfileDeleted(_) => EffectKind::ProfileDeletion,
            Self::StreamOpened(_) => EffectKind::Stream,
            Self::SyncQuiesced(_) => EffectKind::Quiescence,
            Self::SyncArtifacts(_) => EffectKind::Artifacts,
            Self::DeviceKeyRotation(_) => EffectKind::Rotation,
            Self::DeviceKeyRemoval(_) => EffectKind::KeyRemoval,
            Self::AccountDataRemoval(_) => EffectKind::DataRemoval,
        }
    }
}

/// How the deletion of a Space ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SpaceDeletion {
    /// The Space and what it owned are gone at this view revision.
    Deleted(StoreRevision),
    /// The host did not take the windows off the Space. Nothing was deleted,
    /// and this operation is finished: a new deletion needs a new operation.
    NotDeleted,
    /// An import runs. Nothing was written; the same operation can be sent
    /// again.
    Importing,
    /// It is the last Space of a user. Nothing was written.
    LastSpace,
    /// The host does not know whether the windows left the Space, or the
    /// mount closed before it answered. The deletion stays open and fences
    /// writes to the Space: send the same operation again to resolve it.
    Unknown,
}

#[derive(Debug)]
pub enum Event {
    Mount(MountStatus),
    /// Replaceable: only the latest progress of an attempt is kept.
    Verification {
        attempt: u8,
        progress: snapshot::Progress,
    },
    /// Never dropped. A writer advanced the view to `revision` and can have
    /// changed these families. For a command it precedes the completion of
    /// that command; a round announces what it landed without a ticket. A
    /// step of the startup of sync names no family: it tells the revision
    /// that the host's next command is checked against. One such event waits
    /// at most; a later one takes the place of one that no poll has taken.
    Changed {
        revision: StoreRevision,
        families: Vec<Family>,
    },
    /// Never dropped. Every accepted ticket gets exactly one.
    Completed {
        ticket: Ticket,
        completion: Completion,
    },
    /// Never dropped. Work of the host, answered through `complete_effect`
    /// with this token.
    Effect {
        token: EffectToken,
        effect: Effect,
    },
    /// Replaceable: only the latest status of the unlock is kept. It is
    /// delivered when no ordered event is queued.
    Sync(SyncStatus),
    /// The core closed the invalidation stream that the effect `stream`
    /// opened: the host closes its connection. A close of a stream whose
    /// effect no poll has taken removes that effect instead, so these
    /// events never add up.
    StreamClosed {
        stream: EffectToken,
    },
    /// Hints of the invalidation stream for Chromium's own sync. One waits at
    /// most: the core takes the next hints from the Store when a poll has
    /// taken this one, and the Store keeps them meanwhile within its bounds.
    ChromiumInvalidation(ChromiumInvalidation),
    /// Replaceable (ABI 1.39): the Chromium passphrases that the host may
    /// hold changed. It names no Profile and no secret. The host asks again
    /// with [`Work::ChromiumPassphrase`] for each Profile that it keeps one
    /// of, and drops one that is refused. A notice can come when nothing
    /// changed. It is delivered when no ordered event is queued, after the
    /// status of the unlock.
    ChromiumKeysChanged,
    /// Replaceable (ABI 1.62), only where the host offers starting over
    /// (`Policy::start_over_requests`): the invalidation stream told that a
    /// request to start sync over was made or ended, or it connected anew
    /// (the service keeps no log of such events). The host lists the join
    /// requests again ([`Work::ListJoinRequests`]) when it shows them or
    /// asks the user about such a request. It is delivered when no ordered
    /// event is queued, after the notice of the Chromium passphrases.
    StartOverNotice,
    /// Replaceable (ABI 1.40): the reduced status of the account's sync
    /// changed. Only the latest one that no poll took is kept; it is
    /// delivered after the status of the unlock.
    SyncReport(SyncReport),
    /// Never dropped. The Pin scope follower applied a requested scope under
    /// `operation`, at `revision`: it follows the change that names the Pins
    /// family, as a command's change precedes its completion. One for each
    /// application; [`Work::PinIdChanges`] with `operation` answers the IDs
    /// that the conversion changed.
    PinScopeApplied {
        operation: OperationId,
        revision: StoreRevision,
    },
    /// Replaceable progress of the close checkpoint.
    Closing(snapshot::Progress),
    /// The worker ended. No event follows.
    Closed {
        report: CloseReport,
        error: Option<data::Error>,
    },
}

#[derive(Debug)]
pub enum MountStatus {
    Ready {
        store: StoreId,
        revision: StoreRevision,
    },
    /// A transient verification failure; the worker tries again after `delay`.
    Retrying {
        attempt: u8,
        delay: Duration,
        cause: snapshot::Incomplete,
    },
    /// Terminal for this handle. Nothing was admitted.
    Unavailable(MountError),
    /// A migration session holds the account lock and takes
    /// [`Work::Migration`] (M6-1, ABI 1.53). The status is the account's as
    /// the session began.
    Migration(Box<migration::Status>),
}

#[derive(Debug)]
pub enum MountError {
    Lock(locking::Error),
    /// No control exists and the host did not attest an empty account.
    NotActivated,
    /// Control records a legacy source; only the import may activate it.
    /// With the journal's status when it can be read (M6-1, ABI 1.53).
    MigrationRequired(Option<Box<migration::Status>>),
    /// A migration session could not read the account's control database.
    Migration(migration::Error),
    Activation(activation::Error),
    Control(control::Error),
    Store(data::Error),
    Entropy,
    /// Close was requested before the mount finished.
    Closed,
    /// The caller cancelled the mount. It is never retried automatically.
    Cancelled,
}

#[derive(Debug)]
pub enum Completion {
    Outcome(Outcome),
    Receipt(Option<Outcome>),
    Snapshot(Box<Snapshot>),
    SpaceDeletion(SpaceDeletion),
    Unlock(UnlockStart),
    Sync(SyncRequest),
    AccountKeys(AccountKeys),
    Recovery(Recovery),
    DeviceRegistration(DeviceRegistration),
    /// The answer to [`Work::ListDevices`].
    AccountDevices(AccountDevices),
    /// The answer to [`Work::SyncCleanup`].
    SyncCleanup(SyncCleanup),
    /// The answer to [`Work::DeleteAccountData`].
    AccountDataDeletion(AccountDataDeletion),
    PairingReview(PairingReview),
    Pairing(Pairing),
    Join(Join),
    PairingCancellation(PairingCancellation),
    PairingEvaluation(PairingEvaluation),
    ReplacePreview(ReplacePreview),
    LocalReplacement(LocalReplacement),
    SetupState(SetupState),
    JoinCancellation(JoinCancellation),
    JoinApproval(JoinApproval),
    JoinRequests(JoinRequests),
    JoinRequestDecision(JoinRequestDecision),
    /// The answer to the works of a request to start over (ABI 1.64).
    StartOver(StartOverState),
    ProfileAddition(ProfileAddition),
    PendingProfileAdditions(PendingProfileAdditions),
    LocalProfileRename(LocalProfileRename),
    /// The answer to [`Work::PreviewProfileDeletion`].
    ProfileDeletionPreview(Box<phi_store::data::profile_deletion::user::Preflight>),
    /// The answer to [`Work::DeleteLocalProfile`] and to
    /// [`Work::CancelLocalProfileDeletion`].
    LocalProfileDeletion(LocalProfileDeletion),
    /// The answer to [`Work::MakeProfileDeviceOnly`].
    ProfileDeviceOnly(phi_store::data::profile_deletion::removal::Outcome),
    /// The answer to [`Work::TransferGuest`].
    GuestTransferred(GuestTransferred),
    /// The answer to [`Work::GuestTransferStatus`]; `None` when the transfer
    /// did not commit.
    GuestTransferState(Option<phi_store::data::guest_transfer::Report>),
    /// The answer to [`Work::GuestTransferMappings`].
    GuestTransferMappings(GuestMappings),
    /// The answer to [`Work::FinishGuestTransfer`].
    GuestTransferFinished(GuestTransferFinish),
    /// The answer to [`Work::ListProfileDeletions`].
    ProfileDeletions(Vec<phi_store::data::profile_deletion::user::OpenDeletion>),
    /// The answer to [`Work::ReadHeldInput`].
    HeldInput(Box<phi_store::data::held_input::HeldInput>),
    /// The answer to [`Work::ReadPinRepairCases`].
    PinRepairCases(Box<phi_store::data::pin_repair_cases::RepairCases>),
    /// The answer to [`Work::PreviewBookmarkDeletion`].
    BookmarkDeletionPreview(
        Box<phi_store::data::bookmark_deletion_preview::BookmarkDeletionPreview>,
    ),
    /// The answer to [`Work::ReadBookmarkDeletionWarnings`].
    BookmarkDeletionWarnings(Box<phi_store::data::sync::BookmarkDeletionWarnings>),
    RowSeen(RowSeen),
    /// The answer to [`Work::SetRowImages`].
    RowImagesWritten(phi_store::data::images::ImagesWritten),
    /// The answer to [`Work::ReadRowImages`].
    RowImages(phi_store::data::images::ImagesRead),
    /// The answer to [`Work::PinIdChanges`].
    PinIdChanges(Option<Vec<phi_core::pins::scope::IdChanges>>),
    /// The answer to [`Work::SetPinIcon`].
    PinIconSet(PinIconSet),
    /// The answer to [`Work::SetRowIcons`].
    RowIconsSet(RowIconsSet),
    /// The answer to [`Work::LastPinScopeConversion`].
    LastPinScopeConversion(Option<OperationId>),
    /// The answer to [`Work::ChromiumPassphrase`].
    ChromiumPassphrase(ChromiumPassphrase),
    /// The answer to [`Work::FollowNativeProfiles`].
    NativeProfilesFollowed(NativeProfilesFollowed),
    /// The answer to [`Work::Execute`] of `ImportBookmarks`.
    BookmarksImported(BookmarksImported),
    /// The answer to [`Work::Execute`] of `ImportPins`.
    PinsImported(PinsImported),
    Stream(StreamDelivery),
    /// The answer to [`Work::Migration`].
    Migration(MigrationAnswer),
    Failed(data::Error),
    /// Removed before it started, or the mount closed while the work waited
    /// for the host before it wrote anything. Nothing was written.
    Cancelled,
    /// The runtime was poisoned while this ran. The outcome is unknown: query
    /// the receipt of the same operation after a new mount, never reissue it
    /// under a new operation ID.
    Interrupted,
    /// Never started because the runtime was poisoned first.
    Retired,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CloseReport {
    /// The close checkpoint was saved.
    Clean,
    /// The store was mounted but no close checkpoint was saved.
    Unclean,
    /// The mount never became ready.
    NotMounted,
    /// A panic ended the worker; the store was dropped without a checkpoint.
    Poisoned,
}

#[derive(Debug)]
pub struct Closed {
    pub report: CloseReport,
    /// Events that no `poll` had taken. They are handed over, never dropped.
    pub undelivered: Vec<Event>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Unknown, joined or forged handle.
    InvalidHandle,
    /// The mount is not ready yet.
    NotMounted,
    /// The mailbox is full. Nothing was accepted.
    Busy,
    /// Close was requested or the worker has ended.
    Retired,
    /// A panic poisoned this account runtime. Join it and mount again.
    Poisoned,
    /// No slot or thread could be allocated.
    Exhausted,
    /// The token names no effect that waits for an answer: it was answered
    /// already, it belongs to another mount, or it never existed. Nothing
    /// reached the store.
    UnknownEffect,
    /// The answer is of another kind than the effect asks for. The effect
    /// still waits.
    WrongEffectResult,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Mounting,
    Ready,
    Closing,
    Finished,
    Poisoned,
}

struct Shared {
    phase: Phase,
    capacity: usize,
    queue: VecDeque<(Ticket, Work)>,
    /// Accepted tickets whose completion event has not been taken.
    outstanding: usize,
    running: Option<Ticket>,
    next_ticket: u64,
    events: VecDeque<Event>,
    progress: Option<Event>,
    /// The latest status of the unlock that no `poll` has taken.
    status: Option<SyncStatus>,
    /// The latest reduced status that no `poll` has taken.
    sync_report: Option<SyncReport>,
    /// Close was requested. Set once; never cleared.
    stopping: bool,
    /// The caller cancelled the mount. Set once; never cleared.
    mount_cancelled: bool,
    /// The caller's deadline for the close checkpoint, if it named one.
    close_deadline: Option<Duration>,
    /// The scan in flight, kept so that close and cancel can interrupt it.
    scan: Option<snapshot::Control>,
    report: Option<CloseReport>,
    /// The mount generation of the mounted store, zero before the mount is
    /// ready. It is the mount part of every effect token.
    effect_mount: u64,
    next_effect: u64,
    /// Effects that the host has not answered, by serial.
    effects: BTreeMap<u64, EffectKind>,
    /// Answers that the worker has not taken, each with the wall-clock time
    /// at which the host handed it over. Each ends one effect that waited,
    /// so the effects bound their number and no answer is ever refused for
    /// a full mailbox.
    answers: VecDeque<(u64, Answer, i64)>,
    /// Tickets of work that waits for the host. A panic interrupts them.
    suspended: BTreeSet<u64>,
    /// The secrets that the host has not taken (a recovery code, Chromium
    /// passphrases, a new device key), each with its ticket and kind, oldest
    /// first. One recovery code waits at most: a later one replaces it. One
    /// device key waits at most, under the ticket that its stage effect
    /// names, and only while that effect waits: its answer, its withdrawal
    /// and the end of the worker wipe it. A mount holds [`SECRETS_WAITING`]
    /// at most: a later secret replaces the oldest one that is no device
    /// key. A replaced secret is wiped.
    secrets: VecDeque<(u64, SecretKind, SecretText)>,
    /// A poll took the hints for Chromium that waited: the worker takes the
    /// next ones from the Store.
    chromium_taken: bool,
    /// The Chromium passphrases that the host may hold changed, and no poll
    /// has taken the notice yet.
    keys_changed: bool,
    /// A request to start over may be new or have ended, and no poll has
    /// taken the notice yet (ABI 1.62).
    start_over_notice: bool,
    /// The families that `Changed` events named since the witness of the
    /// worker's step last looked (tests only).
    #[cfg(test)]
    told: phi_store::data::read::Families,
}

/// How many secrets wait for the host at most in one mount. A host takes
/// each one right after the answer that announced it; the bound keeps
/// concurrent asks for passphrases apart without letting secrets pile up.
const SECRETS_WAITING: usize = 4;

/// What a secret that waits for the host is.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SecretKind {
    RecoveryCode,
    Passphrase,
    /// The new private key of a device-key replacement (ABI 1.43).
    DeviceKey,
}

struct Mount {
    shared: Mutex<Shared>,
    /// Wakes the worker: new work, stop.
    worker: Condvar,
    /// Wakes pollers and joiners: new event, end of the worker.
    poller: Condvar,
    thread: Mutex<Option<thread::JoinHandle<()>>>,
}
impl Mount {
    fn guard(&self) -> MutexGuard<'_, Shared> {
        // No code panics while holding this lock; a poisoned flag carries no
        // broken invariant, so later callers must not panic on it.
        self.shared.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

struct Slot {
    generation: u32,
    mount: Option<Arc<Mount>>,
    /// Its generations are used up; it is never handed out again.
    spent: bool,
}

/// The process-wide registry of mounts. Handles are validated against it; no
/// caller ever holds or dereferences a runtime object. Dropping the registry
/// closes nothing: every handle needs `begin_close` and `join_close`.
#[derive(Default)]
pub struct Runtime {
    slots: Mutex<Vec<Slot>>,
}

impl Runtime {
    pub fn new() -> Self {
        Self::default()
    }

    fn slots(&self) -> MutexGuard<'_, Vec<Slot>> {
        self.slots.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn mount(&self, handle: Handle) -> Result<Arc<Mount>, Error> {
        self.slots()
            .get(handle.index as usize)
            .filter(|slot| slot.generation == handle.generation)
            .and_then(|slot| slot.mount.clone())
            .ok_or(Error::InvalidHandle)
    }

    /// Start mounting an account and return at once. The mount status arrives
    /// through `poll`. A failed mount still needs `join_close`.
    pub fn open(&self, config: Config) -> Result<Handle, Error> {
        let mount = Arc::new(Mount {
            shared: Mutex::new(Shared {
                phase: Phase::Mounting,
                capacity: config.policy.mailbox,
                queue: VecDeque::new(),
                outstanding: 0,
                running: None,
                next_ticket: 1,
                events: VecDeque::new(),
                progress: None,
                status: None,
                sync_report: None,
                stopping: false,
                mount_cancelled: false,
                close_deadline: None,
                scan: None,
                report: None,
                effect_mount: 0,
                next_effect: 1,
                effects: BTreeMap::new(),
                answers: VecDeque::new(),
                suspended: BTreeSet::new(),
                secrets: VecDeque::new(),
                chromium_taken: false,
                keys_changed: false,
                start_over_notice: false,
                #[cfg(test)]
                told: phi_store::data::read::Families::NONE,
            }),
            worker: Condvar::new(),
            poller: Condvar::new(),
            thread: Mutex::new(None),
        });
        let mut slots = self.slots();
        let index = match slots
            .iter()
            .position(|slot| slot.mount.is_none() && !slot.spent)
        {
            Some(index) => index,
            None => {
                if slots.len() >= u32::MAX as usize {
                    return Err(Error::Exhausted);
                }
                slots.push(Slot {
                    generation: 0,
                    mount: None,
                    spent: false,
                });
                slots.len() - 1
            }
        };
        let worker = Arc::clone(&mount);
        let thread = thread::Builder::new()
            .name("phi-account".into())
            .spawn(move || worker::run(&worker, config))
            .map_err(|_| Error::Exhausted)?;
        *mount.thread.lock().unwrap_or_else(PoisonError::into_inner) = Some(thread);
        slots[index].mount = Some(mount);
        Ok(Handle {
            index: index as u32,
            generation: slots[index].generation,
        })
    }

    /// Accept work into the bounded mailbox. The result arrives as one
    /// `Completed` event. Nothing is accepted before the mount is ready or after
    /// close was requested.
    pub fn submit(&self, handle: Handle, work: Work) -> Result<Ticket, Error> {
        let mount = self.mount(handle)?;
        let mut shared = mount.guard();
        match shared.phase {
            Phase::Mounting => return Err(Error::NotMounted),
            Phase::Closing | Phase::Finished => return Err(Error::Retired),
            Phase::Poisoned => return Err(Error::Poisoned),
            Phase::Ready => {}
        }
        if shared.stopping {
            return Err(Error::Retired);
        }
        if shared.outstanding >= shared.capacity {
            return Err(Error::Busy);
        }
        let ticket = Ticket(shared.next_ticket);
        shared.next_ticket = shared.next_ticket.checked_add(1).ok_or(Error::Exhausted)?;
        shared.queue.push_back((ticket, work));
        shared.outstanding += 1;
        drop(shared);
        mount.worker.notify_all();
        Ok(ticket)
    }

    /// Answer an effect. The answer is taken before any other accepted work.
    /// A token that names no waiting effect and an answer of the wrong kind
    /// are refused here and never reach the store.
    pub fn complete_effect(
        &self,
        handle: Handle,
        token: EffectToken,
        result: EffectResult,
    ) -> Result<(), Error> {
        let mount = self.mount(handle)?;
        let mut shared = mount.guard();
        if token.mount != shared.effect_mount {
            return Err(Error::UnknownEffect);
        }
        match shared.effects.get(&token.serial) {
            None => return Err(Error::UnknownEffect),
            Some(kind) if *kind != result.kind() => return Err(Error::WrongEffectResult),
            Some(_) => {}
        }
        shared.effects.remove(&token.serial);
        shared
            .answers
            .push_back((token.serial, Answer::Result(result), wall_ms()));
        drop(shared);
        mount.worker.notify_all();
        Ok(())
    }

    /// Answer a `ReadDeviceKey` effect with the key. The key is moved to the
    /// worker and wiped when the mount no longer needs it. The token rules
    /// are those of `complete_effect`; a refused answer drops the key.
    pub fn complete_effect_with_key(
        &self,
        handle: Handle,
        token: EffectToken,
        key: DevicePrivateKey,
    ) -> Result<(), Error> {
        let mount = self.mount(handle)?;
        let mut shared = mount.guard();
        if token.mount != shared.effect_mount {
            return Err(Error::UnknownEffect);
        }
        match shared.effects.get(&token.serial) {
            None => return Err(Error::UnknownEffect),
            Some(EffectKind::DeviceKey) => {}
            Some(_) => return Err(Error::WrongEffectResult),
        }
        shared.effects.remove(&token.serial);
        shared
            .answers
            .push_back((token.serial, Answer::DeviceKey(key), wall_ms()));
        drop(shared);
        mount.worker.notify_all();
        Ok(())
    }

    /// Take the secret that the completion of `ticket` announced: the
    /// recovery code of new account keys, or the Chromium passphrase of a
    /// Profile. It is handed over once; `None` when the ticket names no
    /// secret that waits (taken already, replaced by later ones, or the
    /// worker ended). The caller owns the copy from here on.
    pub fn take_secret(&self, handle: Handle, ticket: Ticket) -> Result<Option<SecretText>, Error> {
        let mount = self.mount(handle)?;
        let mut shared = mount.guard();
        let position = shared
            .secrets
            .iter()
            .position(|(owner, _, _)| *owner == ticket.get());
        Ok(position
            .and_then(|position| shared.secrets.remove(position))
            .map(|(_, _, secret)| secret))
    }

    /// Remove accepted work that has not started. `true` means it will never
    /// run and its `Cancelled` completion is queued; `false` means it already
    /// started or finished, and its own completion reports what happened.
    pub fn cancel(&self, handle: Handle, ticket: Ticket) -> Result<bool, Error> {
        let mount = self.mount(handle)?;
        let mut shared = mount.guard();
        let Some(position) = shared
            .queue
            .iter()
            .position(|(queued, _)| *queued == ticket)
        else {
            return Ok(false);
        };
        shared.queue.remove(position);
        shared.events.push_back(Event::Completed {
            ticket,
            completion: Completion::Cancelled,
        });
        drop(shared);
        mount.poller.notify_all();
        Ok(true)
    }

    /// Cancel a mount that is not ready yet: the verification in flight stops
    /// and no retry follows. No effect once the mount is ready.
    pub fn cancel_mount(&self, handle: Handle) -> Result<(), Error> {
        let mount = self.mount(handle)?;
        let mut shared = mount.guard();
        if shared.phase == Phase::Mounting {
            shared.mount_cancelled = true;
            if let Some(scan) = &shared.scan {
                scan.cancel();
            }
        }
        drop(shared);
        mount.worker.notify_all();
        Ok(())
    }

    /// Take the next event in order, waiting at most `wait`. Progress is
    /// delivered only when no other event is queued. `None` means nothing
    /// arrived in time, or the worker has ended and everything was taken.
    pub fn poll(&self, handle: Handle, wait: Option<Duration>) -> Result<Option<Event>, Error> {
        let mount = self.mount(handle)?;
        let deadline = wait.and_then(|wait| Instant::now().checked_add(wait));
        let mut shared = mount.guard();
        loop {
            if let Some(event) = shared.events.pop_front() {
                if matches!(event, Event::Completed { .. }) {
                    shared.outstanding = shared.outstanding.saturating_sub(1);
                }
                if matches!(event, Event::ChromiumInvalidation(_)) {
                    shared.chromium_taken = true;
                    drop(shared);
                    mount.worker.notify_all();
                }
                return Ok(Some(event));
            }
            if let Some(status) = shared.status.take() {
                return Ok(Some(Event::Sync(status)));
            }
            if let Some(report) = shared.sync_report.take() {
                return Ok(Some(Event::SyncReport(report)));
            }
            if std::mem::take(&mut shared.keys_changed) {
                return Ok(Some(Event::ChromiumKeysChanged));
            }
            if std::mem::take(&mut shared.start_over_notice) {
                return Ok(Some(Event::StartOverNotice));
            }
            if let Some(progress) = shared.progress.take() {
                return Ok(Some(progress));
            }
            if matches!(shared.phase, Phase::Finished | Phase::Poisoned) {
                return Ok(None);
            }
            let Some(remaining) =
                deadline.and_then(|deadline| deadline.checked_duration_since(Instant::now()))
            else {
                return Ok(None);
            };
            if remaining.is_zero() {
                return Ok(None);
            }
            shared = mount
                .poller
                .wait_timeout(shared, remaining)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// Request retirement and return at once. New submissions fail from now
    /// on; accepted work still runs, then the close checkpoint is taken within
    /// `deadline` or the policy's close deadline. A mount or retry wait in
    /// flight is interrupted.
    pub fn begin_close(&self, handle: Handle, deadline: Option<Duration>) -> Result<(), Error> {
        let mount = self.mount(handle)?;
        let mut shared = mount.guard();
        if !shared.stopping {
            shared.stopping = true;
            shared.close_deadline = deadline;
            if shared.phase == Phase::Mounting
                && let Some(scan) = &shared.scan
            {
                scan.cancel();
            }
        }
        drop(shared);
        mount.worker.notify_all();
        Ok(())
    }

    /// Wait at most `wait` for the worker to end, then retire the handle and
    /// hand over the close report with every event not yet taken. `None`
    /// means the worker is still running and the handle stays valid.
    pub fn join_close(
        &self,
        handle: Handle,
        wait: Option<Duration>,
    ) -> Result<Option<Closed>, Error> {
        let mount = self.mount(handle)?;
        let deadline = wait.and_then(|wait| Instant::now().checked_add(wait));
        let mut shared = mount.guard();
        let report = loop {
            if let Some(report) = shared.report {
                break report;
            }
            let Some(remaining) =
                deadline.and_then(|deadline| deadline.checked_duration_since(Instant::now()))
            else {
                return Ok(None);
            };
            if remaining.is_zero() {
                return Ok(None);
            }
            shared = mount
                .poller
                .wait_timeout(shared, remaining)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        };
        // The worker's end queued the latest status and report before
        // `Closed` and emptied every slot, so the ordered queue holds all.
        let undelivered: Vec<Event> = shared.events.drain(..).collect();
        drop(shared);
        // Retire the handle before joining, so a concurrent caller sees one
        // answer. Only the caller that clears the slot joins the thread.
        {
            let mut slots = self.slots();
            let slot = slots
                .get_mut(handle.index as usize)
                .filter(|slot| slot.generation == handle.generation && slot.mount.is_some())
                .ok_or(Error::InvalidHandle)?;
            slot.mount = None;
            match slot.generation.checked_add(1) {
                Some(next) => slot.generation = next,
                None => slot.spent = true,
            }
        }
        let thread = mount
            .thread
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(thread) = thread {
            // The worker catches its own panics and has already reported.
            let _ = thread.join();
        }
        Ok(Some(Closed {
            report,
            undelivered,
        }))
    }
}
