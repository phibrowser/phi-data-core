//! Sync round policy. These components are called by the serialized Store owner,
//! not exposed as host capabilities. In-memory page completion is conditional on
//! the Store successfully committing the complete page transaction first.
pub mod http;
pub mod invalidation;
pub mod owned_queue;
pub mod owned_retention;
pub mod prepared;
pub mod profile_deletion;
pub mod profile_evidence;
pub mod profile_names;
pub mod profile_pause;
pub mod profile_registration;
pub mod profiles;
pub mod round;
pub mod schedule;
pub mod space_deletion;
pub mod unlock_retry;

/// Inbound acceptance version of this build (`docs/sync-design.md`, "Inbound
/// acceptance version"), the equivalent of the Mac's
/// `PhiSpaceSyncTable.currentInboundAcceptanceVersion` (1 at 48d4c4a6, 2 at the
/// development line reviewed at 3d5863f2) and of the Windows
/// `inboundAcceptanceVersion` (cfc90d6). The numbers share one sequence: an
/// import stores the legacy table's value as it is, and a stored value is never
/// lowered, so a store imported from a Mac at 2 does not replay for a bump of
/// this constant to 2. A bump of this core takes a number above every Mac
/// version (3 at least); see the history.
///
/// A legacy client that refused an inbound entity recorded nothing, and the
/// shared type-2000 marker walked past it, so a relaxed refusal never lands such
/// an entity unless the data type is replayed from a nil marker. Each account
/// Store keeps the version of the build that last armed that replay in
/// `sync_state.inbound_acceptance_version`; a stored value below this constant
/// arms the existing replay once at round entry, in one transaction with the
/// nil marker and the replay flags, and latches this value. A build with a lower
/// constant never lowers the stored value. A fresh `sync_state` row starts at
/// this value: its first pull is already a full replay from a nil marker.
///
/// Bump rule: raise this constant whenever an inbound refusal of any kind is
/// relaxed in a way that could matter for input that was never held raw, that
/// is, input that a legacy client refused before the cutover. A refusal of this
/// core keeps the refused entity raw and replans it on every page (and the
/// build discriminator `phi-sync-landing-vN` retries held input on a build
/// change), so relaxing a predicate of this core alone needs no bump. Every bump
/// costs one full type-2000 download per account per device.
///
/// History:
/// - 1 (Mac 48d4c4a6, 2026-10): URL-rule hosts of the `app:<bundle id>` form
///   (App rules).
/// - 2 (Mac only, 81abea43, 2026-12; not taken here): Mac owned cursors whose
///   parked payload landed, or is still parked, without the remote bytes for
///   `server`. This core keeps the raw arrival as `server` when it admits it,
///   and an import replays every row from a nil marker anyway, so it needs no
///   replay for it (review of Mac 3d5863f2, `compatibility/README.md`).
pub const INBOUND_ACCEPTANCE_VERSION: u32 = 1;
