//! The host boundary exposes no held-input surface and no status of a sync
//! round; since ABI 1.4 it reports the status of the unlock (see the last
//! paragraph of this review). Dormant
//! Pin copies parked for another pinned-tab scope (Mac `parkedForScope`)
//! therefore cannot reach a host through this crate; the only status count is
//! the Store's `Progress::Drained::held_arrivals`, which excludes them
//! (crates/phi-store, local-transactions.md "Dormant Pin copies for another
//! scope"). A new exported function must revisit this rule.
//!
//! Revisited for the last-device reset (docs/reset-flows.md): the three
//! `phi_core_reset_operation_*_v1` helpers build a request path/body and
//! classify one HTTP answer. They are stateless, open no store and expose no
//! status, held input or Pin listing, so the rule above still holds.
//!
//! Revisited for the account runtime (M5, 2026-11-12): eight calls mount a
//! store and carry the messages of `include/phi_host.proto`, version 1. That
//! version has no sync status, no held-input count and no Pin listing: its
//! events are mount status, scan progress, command results and receipts. The
//! boundary now does open a store, but the rule about held input and Pin
//! listings still holds. The message list is pinned below, so a new host
//! message must revisit it as well.
//!
//! Revisited for the Pins family of the read model (M5, 2026-11-12): the
//! boundary now has one Pin listing, the `PinsSnapshot` message. It is built
//! from rows only (`Store::read`, `data_read.rs`): held sync input never
//! materializes, so a copy parked for another scope cannot appear, and among
//! the rows a dormant Pin and a backup whose owner kind is not the actual
//! scope are left out. `data_sync_pin_dormant_tests.rs` reads the Pins family
//! while two raw copies are held and finds no Pin. The rule that parked copies
//! are never shown therefore holds; the earlier statement that no Pin listing
//! exists does not, and the header says so.
//!
//! Revisited for the Settings family of the read model (M5, 2026-11-13): a
//! `SettingRow` is a key and the account's value of an ordinary setting. It
//! does not say whether an edit waits for publication, which value is held,
//! or which display stands in for it, so the family is no sync status and no
//! held-input surface. The Pin scope and the default Space role are not rows
//! of it.
//!
//! Revisited for the planned IDs (ABI 1.2, 2026-11-13): `phi_core_planned_ids_v1`
//! answers the local IDs that a command creates when it is accepted. It is
//! stateless: it names no handle, opens no store and reads no row, and its
//! answer follows from the bytes of the submission alone. It exposes no
//! status, no held input and no listing.
//!
//! Revisited for effects (ABI 1.3, 2026-11-13): an `Effect` event asks the
//! host for work that only it can do, and `phi_core_complete_effect_v1` takes
//! the answer. The two effects of this revision belong to the local deletion
//! of a Space: they name a Space, its Profile and the operation of the
//! deletion, which the host itself asked for. They carry no sync status and
//! no held input, and a token that names no waiting effect never reaches the
//! store. An effect of sync must revisit this rule when it is added.
//!
//! Revisited for the unlock of sync (ABI 1.4, 2026-11-15). This revision
//! narrows the rule. Until now no message reported any sync status. The
//! `SyncStatusChanged` event now reports where the unlock stands: unlocking,
//! resolving, ready, waiting for a retry, needs a join, not signed in, device
//! key missing, stopped. That is account-level state which the host must show
//! and act on, and it is derived from the device, the keys and the token
//! alone. It names no row, counts nothing and says nothing about a round:
//! what waits for publication, what arrived and is held, and which Pin copy
//! is parked for another scope stay inside the core, so the reason for the
//! rule (a dormant Pin copy must not reach a host) is untouched. The two new
//! effects carry a request to the key service (a method, a path and for the
//! create of the domain key its sealed envelope) and the request for the
//! device private key. The key enters through
//! `phi_core_complete_effect_secret_v1` and never leaves: no message has a
//! member for a key, and `no_message_carries_a_secret` below pins that. A
//! status of a round, a held-input count or a pending flag must revisit this
//! rule again.
//!
//! Revisited for the native Profile list (2026-11-15): the `observe_profiles`
//! effect asks the host for the IDs and display names of its native Profiles,
//! and `NativeProfileList` answers. The same names already travel in
//! `InitializeAccount`. They are the host's own data, not sync status, not
//! held input and no secret. No call was added.
//!
//! Revisited for the pulling half of a round (ABI 1.5, 2026-11-15): no call
//! and no message was added. The `http` effect now also carries a command of
//! the sync protocol: the GetUpdates message with the Store's cursor, and as
//! its answer a page of the account's entities. Both are what the service
//! itself sees: every entity is sealed with the domain key, which no message
//! carries, so a page shows a host no more than the service knows, and a copy
//! that the core then holds or parks stays inside the core. The answer also
//! names the values of two header fields, `Date` and `Retry-After`, which
//! are the service's clock and its request for time. A round reports no
//! status: what it lands arrives as the `Changed` event of the read model,
//! which names families and a revision as it does for a command, and says
//! nothing about a phase, a count, a page or held input. The rule holds as
//! narrowed for the unlock.
//!
//! Revisited for the publication of a round (2026-11-16): no call, no
//! message and no member was added. The same `http` effect now also carries
//! a Commit: the entities that this device changed, each sealed with the
//! domain key as the service will hold it, with the version that the
//! service gave it. The answer names what the service took. A host sees no
//! more than the service does, and nothing says what still waits for
//! publication or what a commit left held: the answer to a commit is
//! followed by the same `Changed` event. The rule holds.
//!
//! Revisited for the host's request for a round and for the Space hide of a
//! round (ABI 1.6, 2026-11-16). `RequestSync` asks for a round, and its
//! answer `SyncRequested` says only whether the request was taken: that the
//! rounds run, which the status `READY` already says, or that the unlock is
//! not ready. It reports no round, no phase and no count. A round now also
//! uses the two Space effects of ABI 1.3 for a Space that another device
//! deleted: they name a Space of the read model and its Profile, as they do
//! for a deletion that the host sent. No call was added, and the rule holds.
//!
//! Revisited for the creation of the account's keys (ABI 1.7, 2026-11-16).
//! Three calls were added, and two secrets now cross the boundary besides
//! the device private key: the recovery code of new account keys leaves the
//! core once through `phi_core_take_secret_v1`, into a `PhiSecretBuffer`
//! that `phi_core_secret_buffer_free_v1` wipes, and the code that the user
//! typed enters through `phi_core_submit_secret_v1`. Neither is in a message:
//! `ConfirmRecovery` names the store and nothing else, and the answers
//! `AccountKeys` and `RecoveryConfirmation` are one enumeration each, which
//! says where the keys stand and counts nothing. Two members are named after
//! the confirmation of a recovery code, `Submission.confirm_recovery` and
//! `Completed.recovery`; `no_message_carries_a_secret` pins the two messages
//! that they hold, member by member. The new effect asks the host to create
//! the device key; its answers are those of the read. No status of a round,
//! no held input and no Pin listing was added, so the rule holds.
//!
//! Revisited for the registration of the device (ABI 1.8, 2026-11-16).
//! `RegisterDevice` names the store and the name and the platform that the
//! service keeps for the device; its answer `DeviceRegistration` is one
//! enumeration, which says whether the device is registered and counts
//! nothing. The requests go through the `http` effect: the list of the
//! devices, the registration with the device's public key and its sealed
//! envelope of the account key, the read of that envelope, and the read and
//! the create of the sealed Phi data key. No key crosses in the clear. No
//! call was added, and the rule holds.
//!
//! Revisited for the pairing (ABI 1.9, 2026-11-16). `ReviewPairing` and
//! `ConfirmPairing` name the store. Their answers `PairingReview` and
//! `Pairing` are one enumeration each: whether anything is to choose, and
//! whether the device is paired. They list no Profile and no Space of the
//! account or of the device, and they count nothing; a host that must show
//! the account's Profiles for a choice needs a message that does not exist
//! yet, and that message must revisit this rule. The requests go through
//! the `http` effect: the account's Profile list, sealed Profile keys, and
//! the commands of the sync protocol that read the account's Spaces. No call
//! was added, and the rule holds.
//!
//! Revisited for the join with the recovery code (ABI 1.10, 2026-11-16).
//! `JoinWithRecovery` names the store and the name and the platform of the
//! device; the code travels beside it through `phi_core_submit_secret_v1`,
//! as the code of a confirmation does, and is in no message. Its answer
//! `Join` is one enumeration. The one request is the read of the account's
//! sealed keys. A third member is named after the recovery,
//! `Submission.join_with_recovery`; its message is pinned below with the
//! other two. No call was added, and the rule holds.
//!
//! Revisited for the view and the choices of a pairing (ABI 1.11,
//! 2026-11-16). `PairingReview` gains the view of what the account and the
//! device hold: Profile and Space names, identifiers and appearance, which
//! the read model and the sync protocol show already, and no key. The name
//! of a Profile of the account that this device cannot read is absent, not
//! sealed bytes. `ConfirmPairing` gains the user's choices, which name
//! Profiles and Spaces of that view. Nine messages were added, none with a
//! `bytes` member. No call was added, and the rule holds.
//!
//! Revisited for the native Profiles of a pairing (ABI 1.12, 2026-11-16).
//! Two effects and their answers were added. `CheckProfileNames` carries
//! candidate names, which the core made from the name of a Profile of the
//! account, and its answer the native Profile list and the refused names.
//! `CreateProfile` carries the identity of a creation, 16 bytes that the
//! core derives from the store and the pairing, and a name; its answer
//! carries a native Profile ID and an incarnation, 32 bytes that the host
//! chooses to name one physical Profile. Neither is key material, and no
//! key decides them. Six messages and two `bytes` members were added. No
//! call was added, and the rule holds.
//!
//! Revisited for the cancellation of a staged pairing (ABI 1.13,
//! 2026-11-16). `CancelPairing` names the mounted store and nothing else, and
//! its answer is one enumeration. Two messages and one `bytes` member, the
//! store, were added. No call was added, and the rule holds.
//!
//! Revisited for the evaluation of pairing choices (ABI 1.14, 2026-11-16).
//! `EvaluatePairing` carries the choices that `ConfirmPairing` carries, and
//! its answer the rows of a wizard: identifiers of the view, and the names,
//! icons, colors, themes and opacities of Spaces that the view and the read
//! model show already. Nine messages and one `bytes` member, the store, were
//! added. No call was added, and the rule holds.
//!
//! Revisited for the replace of the device's data (ABI 1.15, 2026-11-16).
//! `PreviewReplace` names the store; its answer carries counts and native
//! Profile IDs. `ReplaceLocalData` names the store, an operation of the
//! host's choosing and the native Profile IDs that the user was shown; its
//! answer carries native Profile IDs. Eight messages and three `bytes`
//! members, two stores and the operation, were added. No call was added,
//! and the rule holds.
//!
//! Revisited for the state of a setup and the cancellation of a join (ABI
//! 1.16, 2026-11-16). `InspectSetup` and `CancelJoin` name the store. The
//! state carries a stage and two flags, the cancellation an outcome and one
//! flag: neither says anything of a key or a code. Four messages and two
//! `bytes` members, the two stores, were added. No call was added, and the
//! rule holds.
//!
//! Revisited for the join by approval, the asking side (ABI 1.59,
//! 2026-12-04). `JoinByApproval` names the store, the name and the platform;
//! `CheckJoinApproval` the store. `JoinApproval` carries an outcome, the
//! verification code and the request's expiry; `SetupState` gains the
//! verification code. The code is derived from the device's public key and
//! is shown to the user by design; it is no secret and opens nothing. The
//! sealed account key of an approval stays in the core and is opened only
//! with the device key inside it. Three messages and two `bytes` members,
//! the two stores, were added. No call was added, and the rule holds.
//!
//! Revisited for device-only Profiles (ABI 1.63, 2026-12-07; data schema
//! 13). `NativeProfile` gains `device_only`, the host's mark of a Profile
//! that it keeps on this device, and `ProfileRow` shows whether the store
//! keeps a Profile so. `CoreInfo.data_schema` moved from 12 to 13. A mark
//! that the store refuses (on a Profile in the account, on "Default") is
//! counted inside the Store only and reaches the host as nothing: no status,
//! name or identifier. No message, `bytes` member or call was added, and the
//! rule holds.
//!
//! Revisited for asking to start sync over (ABI 1.64, 2026-12-08).
//! `StartOver` names the store, the name and the platform; `ReadStartOver`,
//! `CancelStartOver` and `FinishStartOver` the store. `StartOverState`
//! carries an outcome, the service's date, this device's verification code,
//! and with a refusal for activity the time and the name of the device that
//! the service names; `AccountKeysState` and `SetupStage` gain a value. The
//! code is derived from the device's public key and is shown to the user by
//! design; the device's key stays with the host, and nothing of a key or of
//! the account's data crosses. Five messages and four `bytes` members, the
//! four stores, were added. No call was added, and the rule holds.
//!
//! Revisited for the answer to a request to start sync over (ABI 1.61,
//! 2026-12-07). `OpenRequest` says whether the host's service has the
//! routes; `JoinRequests` carries the account's pending request to start
//! over (its join request, name, platform, code, two times and whether it can
//! still be approved), and the decisions answer a decline of it. No account
//! key and nothing of the account's data crosses; the request's public key
//! stays inside the core, as a join request's does. One message and no
//! `bytes` member were added. No call was added, and the rule holds.
//!
//! Revisited for the join by approval, the approving side (ABI 1.60,
//! 2026-12-04). `ListJoinRequests`, `ApproveJoinRequest` and
//! `DenyJoinRequest` name the store; the two decisions name the request, and
//! the approve the verification code that the user compared. The answers
//! carry requests (ID, name, platform, code, times) and an outcome. The
//! account key is opened, sealed for the asking device and wiped inside the
//! core; only the sealed envelope leaves, in the body of an HTTP effect, as
//! a registration's envelope does. Six messages and three `bytes` members,
//! the three stores, were added. No call was added, and the rule holds.
//!
//! Revisited for the creation of a Profile (ABI 1.17, 2026-11-16).
//! `AddProfile` names an operation of the host's choosing, the store and the
//! name of the Profile; its answer carries a native Profile ID and a name.
//! `ListProfileAdditions` names the store; its answer carries operations and
//! names. Five messages and four `bytes` members, two stores and two
//! operations, were added. No call was added, and the rule holds.
//!
//! Revisited for the revision that the startup tells (ABI 1.18, 2026-11-16).
//! No message, member or call was added: a `Changed` event can name no
//! family. It carries a revision and nothing of the unlock, and the rule
//! holds.
//!
//! Revisited for the comparison of Profile names (ABI 1.19, 2026-11-16).
//! `CompareProfileNames` carries the name of a Profile of the account and
//! names of Profiles of the device; its answer carries the native Profile
//! list and the names that are the same. Three messages and no `bytes` member
//! were added. No call was added, and the rule holds.
//!
//! Revisited for the HTTP method PATCH (ABI 1.20, 2026-11-16). One value of
//! the enumeration `HttpMethod` was added, for the replacement of a Profile
//! key envelope. No message, member or call was added, and the rule holds.
//!
//! Revisited for the Profile names of a round (ABI 1.21, 2026-11-16).
//! `RenameProfile` asks the host to rename a native Profile under an
//! operation of the core, and its answer `ProfileRenamed` carries the name
//! that the Profile has. `CheckProfileNames` gained `excluding`, the native
//! ID of a Profile whose own name does not count. Three messages and one
//! `bytes` member (`RenameProfile.operation`, an identifier) were added. No
//! call was added, and the rule holds: nothing reports a round.
//!
//! Revisited for the deletion of a native Profile in a round (ABI 1.22,
//! 2026-11-17). `ObserveProfile` asks whether a native Profile is there,
//! and its answer `ProfileObserved` carries `ProfilePresent` or
//! `ProfileAbsent`; `DeleteProfile` asks for its deletion under an
//! operation of the core, and its answer `ProfileDeleted` carries one value
//! of the new enumeration `ProfileDeletionOutcome`. Six messages and four
//! `bytes` members were added: an identifier (`DeleteProfile.operation`)
//! and three incarnations, which name a physical Profile and carry no
//! secret. No call was added, and the rule holds: nothing reports a round.
//!
//! Revisited for the invalidation stream (ABI 1.23, 2026-11-17).
//! `OpenInvalidationStream` asks the host to open the stream with a path and
//! its query; its answer `StreamOpened` carries `StreamHead` (a status and
//! three kinds of header field) or no response. The body arrives as the
//! submissions `StreamBytes` and `StreamEnded`, answered with
//! `StreamDelivery`, and the event `StreamClosed` tells the host to close a
//! stream. Seven messages, one enumeration and three `bytes` members (the
//! store of each submission, and `StreamBytes.data`, the bytes of the
//! stream, which carry routing hints and no secret) were added. No call was
//! added. The rule holds: the stream's health and the hints are reported to
//! nobody; they only move the Store's schedule.
//!
//! Revisited for the routing of the stream's hints to Chromium (ABI 1.24,
//! 2026-11-17). The event `ChromiumInvalidation` hands Chromium's own sync a
//! catch-up (`ChromiumCatchUp`, with whether the user asked for it) or the
//! hints of Profiles of the account (`ChromiumProfileHints`,
//! `ChromiumProfileHint`, `ChromiumDataType`). Five messages were added, no
//! enumeration, no `bytes` member and no call. The rule holds: the event
//! tells Chromium what may have changed and reports nothing about a round,
//! about the stream's health or about what waits for publication.
//!
//! Revisited for the user's rename of a Profile (ABI 1.25, 2026-11-17). The
//! submission `RenameLocalProfile` names an operation of the host's
//! choosing, the store, a native Profile and a name; its answer
//! `LocalProfileRename` carries one value of the new enumeration
//! `LocalProfileRenameOutcome` and the name that the Profile has.
//! `RenameProfile` gained `incarnation`, which binds the user's rename to a
//! physical Profile. Two messages and three `bytes` members were added: two
//! identifiers (`RenameLocalProfile.operation` and `.store`) and an
//! incarnation, which names a physical Profile and carries no secret. No
//! call was added. The rule holds: the answer says how one rename ended and
//! reports nothing about a round, and the core's own settling of open
//! renames reports nothing at all.
//!
//! Revisited for the device-local last seen (ABI 1.26, 2026-11-17). The
//! submission `MarkRowSeen` names the store, a bookmark or a Pin and a wall
//! time; its answer `RowSeen` carries one value of the new enumeration
//! `RowSeenOutcome`, the view revision and a rejection. `PinRow` and
//! `BookmarkRow` gained `last_seen_ms`. Two messages and one `bytes` member
//! (`MarkRowSeen.store`, an identifier) were added. No call was added. The
//! rule holds: the time is the device's own and reports nothing about a
//! round.
//!
//! Revisited for the wider splits, the source and dates of the rows and the
//! Pin ID changes of a scope conversion (ABI 1.35, 2026-11-19). Ten messages
//! were added: `ExtraPane`, `ExtraPanes`, `ExtraPanesPatch` and `PinPanes`
//! (members of the bookmark and Pin commands), `ExtraPaneRow` (panes 3 and 4
//! of a bookmark row), the submission `ReadPinIdChanges` with its answer
//! `PinIdChanges` (`OwnerPinIdChanges`, `PinIdChange`), and the event
//! `PinScopeApplied`. Two `bytes` members were added, both operation IDs
//! (`ReadPinIdChanges.operation`, `PinScopeApplied.operation`). No call and
//! no enumeration was added. `PinRow` gained `panes` and two dates,
//! `BookmarkRow` panes 3 and 4, `source` and two dates. The rule holds: the
//! new event says that the core applied a scope choice of this device's
//! store, which the Pins family already shows; it names no held input, no
//! parked Pin copy and nothing about a round. The ID changes are recomputed
//! from the conversion's own kind-31 record (`scope_conversion::id_changes`:
//! each row of the record's after-images with the source rows it came from);
//! they name rows of the local conversion and never held sync input, and the
//! Pins family still leaves a parked copy out. The dates are the rows' own
//! and report nothing about a round.
//!
//! Revisited for verification and activation (ABI 1.56, 2026-12-02; M6-5;
//! the design is the implementer's). Three messages were added: the steps
//! `VerifyTarget` and `ActivateTarget` and the answer's `MigrationMismatch`,
//! with the enumeration `MigrationMountRefusal`. Five `bytes` members were
//! added: the two steps' migration UUIDs, the verification's export digest,
//! the activation's verification digest, and the attempt's verification
//! digest, the target's logical digest that the core computes. None is a key,
//! a token or a payload. No call was added. A mismatch names an inventory
//! entity or a table, a property or column and a count, never a value or a
//! path; the mount's refusal is a class. The status counts no held input,
//! names no Pin and says nothing about a round.
//!
//! Revisited for the build of the import's target (ABI 1.55, 2026-12-02;
//! M6-3; the design is the implementer's). Three messages were added: the step
//! `BuildTarget`, the status's `MigrationBuild` and the attempt's
//! `MigrationRefusalCount`, with the enumeration `MigrationRefusalClass`.
//! Four `bytes` members were added: the build's migration UUID and export
//! digest, and the target store's UUID (in the attempt and in the build),
//! which the core draws. None is a key, a token or a payload. No call was
//! added. A refusal names a class and a count, never a record's content or a
//! path; the status names the target and whether it is complete: it counts no
//! held input, names no Pin and says nothing about a round.
//!
//! Revisited for the legacy export (ABI 1.54, 2026-12-02; M6-2; the design
//! is the implementer's). Eighteen messages were added: the steps
//! `SubmitSealedManifest` and `ImportChunk`, the status's `MigrationExport`,
//! and the export's own format: `LegacyExportManifest` (with
//! `LegacyExportChunkEntry`, `LegacyExportCount`, `LegacyExportFile` and
//! `LegacyExportDefault`), `LegacyExportChunk` with `LegacyExportRecord`,
//! `LegacyExportExtension`, the five Mac records, `LegacyFilePart` and
//! `LegacyDefaultValue`. The new `bytes` members are UUIDs, digests, the
//! export's own bytes (the manifest, a chunk), record handles and their
//! references, a favicon, an extension's value, a `sync/` file's content
//! and a defaults value. None is a key, a token, a recovery code or a
//! passphrase: the Mac records have no such member, the files are the closed
//! list of the `sync/` directory, which holds none, the defaults entries are
//! a closed list of keys per domain (`phi_core::legacy_export::default_listed`),
//! and a defaults key of the parked device registration (the account root key
//! sealed to the device) is refused on its own
//! (`phi_core::legacy_export::SECRET_KEY_PREFIXES`). No
//! call was added. The
//! status adds the bound export digest and the indexes of the staged chunks:
//! it counts no held input, names no Pin and says nothing about a round.
//!
//! Revisited for the migration journal (ABI 1.53, 2026-12-02; M6-1; the
//! design is the implementer's). Seven messages were added: the step
//! `MigrationRequest` (with `BeginMigration`, `AbortMigration` and
//! `MigrationSource`) of a migration session that `OpenRequest.migration`
//! opens, its answer `MigrationAnswer`, and `MigrationStatus` with
//! `MigrationAttempt`, which also travel as the event `MigrationSession` and
//! beside `MOUNT_FAILURE_MIGRATION_REQUIRED`. Four `bytes` members were added:
//! the attempt's UUID (in the begin, the abort and an attempt) and the
//! source's digest, which the host computes over what it discovered and the
//! core only records and compares; neither is a key, a token or a payload.
//! No call was added. The status names the authority, whether a legacy source
//! is recorded and the latest attempt's stage: it counts no held input, names
//! no Pin and says nothing about a round.
//!
//! Revisited for the cancel of a prepared Profile deletion (ABI 1.52,
//! 2026-11-23; open point 43; the design is the implementer's). One message
//! was added, the submission `CancelLocalProfileDeletion`, with two bytes
//! members that name its operation and its store; its answer is the existing
//! `LocalProfileDeletion`, with no new member or value. It runs the Store's
//! accepted cancel of a `Prepared` record and asks nothing of the host. The
//! answer names how the deletion under that operation stands and nothing
//! else: no held input, no parked Pin copy and nothing about a round.
//!
//! Revisited for the Pin repair cases (ABI 1.51, 2026-11-22; M5 W4 and W5;
//! the design is the implementer's). Twelve messages were added: the two
//! commands `RecordPinRepairDecision` and `ApplyPinRepair` (with
//! `PinRepairContribution`, `PinRepairSource`, `PinRepairKeep` and
//! `PinRepairChoice`), which carry the Store's accepted commands and nothing
//! new, and the read `ReadPinRepairCases` with its answer `PinRepairCases`
//! (`PinRepairCase`, `PinRepairCaseContribution`, `PinRepairCaseDecision`,
//! `PinRepairPlannedRow`), with one enumeration, the kind of an owner. Ten
//! `bytes` members were added, all identifiers and digests: the case and its
//! evidence digest (in both commands and in a listed case), the decision's
//! operation (`ApplyPinRepair.decision`, `PinRepairCaseDecision.operation`)
//! and the store (`ReadPinRepairCases.store`, `PinRepairCases.store`). No
//! call was added. The rule holds: a listed case names row IDs of this
//! device and what the two commands bind; it carries no payload, envelope,
//! lineage or identity of the account (an owner is a group number inside its
//! case), it counts no held input, and a dormant Pin copy parked for another
//! scope is not a case (`data_pin_repair_cases.rs`).
//!
//! Revisited for the error and UI mapping (ABI 1.49, 2026-11-22; I-46, M5
//! obligation O33; the design is the implementer's). Four messages were
//! added, `PresentationMap` with `RejectionPresentation`,
//! `StoreErrorPresentation` and `MountFailurePresentation`, with the
//! enumeration `Presentation`. The core sends none of them: they are the form
//! of the reference table that each client's mapping is tested against. No
//! `bytes` member and no call were added; the rule holds.
//!
//! Revisited for bookmark deletion warnings (ABI 1.48, 2026-11-22; M5
//! obligation O32; the design is the implementer's). Six messages were
//! added: the submissions `PreviewBookmarkDeletion` and
//! `ReadBookmarkDeletionWarnings`, the cursor `BookmarkDeletionWarningCursor`,
//! and the answers `BookmarkDeletionPreview`, `BookmarkDeletionWarnings` and
//! `BookmarkDeletionWarning`. Five `bytes` members were added: three store
//! identifiers and two batch identifiers (`BookmarkDeletionWarningCursor.batch`,
//! `BookmarkDeletionWarning.batch`), opaque references of a request this
//! device sent. No call was added. The rule holds: the preview counts rows of
//! one planned local deletion and how many of them the account holds, and
//! the warnings expose the Store's accepted diagnostic (`bookmark_deletion_warnings`:
//! batch IDs and rejected-descendant counts, no local ID, title, URL or
//! account identity); neither counts held input nor names a parked copy.
//!
//! Revisited for held input by reason (ABI 1.47, 2026-11-22; M5 obligation
//! O31; the design is the implementer's). This revision changes the rule:
//! the host can now read counts of held input. Four messages were added: the
//! submission `ReadHeldInput` and its answer `HeldInput` with
//! `InboundHeldCount` and `OutboundHeldCount`, with two enumerations, the
//! inbound and the outbound reasons. Two `bytes` members were added, both the
//! store's identifier (`ReadHeldInput.store`, `HeldInput.store`). No call was
//! added. What still holds: the answer carries counts per family and reason
//! and nothing else (no item, identity, envelope or secret); a dormant Pin
//! copy parked for another scope is never counted, by the same rule as
//! `Progress::Drained::held_arrivals`, and before a page of the mount has
//! classified held Pin input that input is left out and flagged
//! (`data_held_input.rs`, `data_sync_pin_dormant_tests.rs`). The reasons and
//! the members are pinned below, so a new reason or member must revisit this
//! paragraph.
//!
//! Revisited for the inbound acceptance version (ABI 1.46, 2026-11-22; M5
//! W8). No message, member, enumeration or call was added: only the value of
//! `CoreInfo.data_schema` moved from 11 to 12, because `sync_state` gained
//! `inbound_acceptance_version`. The host sees neither that column nor the
//! replay that it arms; the replay is an ordinary drain of the round, and
//! publication waits for it as before. The rule holds: no count per kind and
//! no held-input message.
//!
//! Revisited for the user's deletion of a Profile (ABI 1.45, 2026-11-22;
//! the owner's decision of 2026-11-19 on open point 43). Eight messages were
//! added: the submissions `PreviewProfileDeletion`, `DeleteLocalProfile` and
//! `ListProfileDeletions`, and the answers `ProfileDeletionPreview` (with
//! `SpaceRemoval`), `LocalProfileDeletion` and `ProfileDeletions` (with
//! `OpenProfileDeletion`), with three enumerations (the outcome, the
//! refusal and the stage of an open deletion). `ProfilePresent` gained
//! `agent`. Five `bytes` members were added: identifiers
//! (`PreviewProfileDeletion.store`, `DeleteLocalProfile.operation` and
//! `.store`, `ListProfileDeletions.store`) and the operation of an open
//! Profile deletion (`OpenProfileDeletion.operation`). No call was added.
//! The rule holds: the preview counts what one Profile's Spaces hold on this
//! device (its rows and rules), never what waits for a round; the answers
//! say how one deletion ended or stands, and the refusal `SYNC_PENDING`
//! says only that the Store's accepted checks refuse for sync work, without
//! counting or naming any held input.
//!
//! Revisited for the account's list of devices (ABI 1.42, 2026-11-22; the
//! owner's decision of 2026-11-22 in `AGENTS.md`: the list of the account's
//! devices). Three messages were added: the submission `ListAccountDevices`
//! and its answer `AccountDevices` with `AccountDevice`. A device carries
//! what the key service lists for it (its identity, name, platform, status
//! and two times) and whether it is this device. It counts no kind of data,
//! names no row and no held input; no `bytes` member and no call were added.
//! Its members are pinned below.
//!
//! Revisited for the eleventh synced setting (ABI 1.41, 2026-11-22): a new
//! setting key, `SETTING_KEY_NEW_TABS_AT_TOP`; no status, count or report member
//! changes.
//!
//! Revisited for the reduced status (ABI 1.40, 2026-11-22; the owner's
//! decision of 2026-11-22 in `AGENTS.md`: a reduced sync status). This
//! revision narrows the rule again. The event `sync_report` carries
//! `SyncReport`: the host's wall time of the last round of this mount that
//! published everything, whether a round runs, the category of the current
//! problem (`SyncProblem`), how many rounds failed in a row, and whether the
//! device must be set up again. That is a status of the rounds, which the
//! owner asked for. It still counts no kind of data, names no row and no held
//! input, and says nothing about what waits for publication or which Pin
//! copy is parked for another scope, so the reason for the rule stands. No
//! `bytes` member and no call were added; the members and the categories are
//! pinned below.
//!
//! Revisited for the Chromium passphrase of a Profile (ABI 1.39,
//! 2026-11-22; the owner's decision of 2026-11-22 in `AGENTS.md`). Two
//! messages were added: the submission `ReadChromiumPassphrase` and its
//! answer `ChromiumPassphrase` (with the enumeration
//! `ChromiumPassphraseOutcome`), and the event `chromium_keys_changed`,
//! an `Empty`. One `bytes` member was added, a store identifier
//! (`ReadChromiumPassphrase.store`). No call was added: the passphrase is a
//! fourth secret and leaves through `phi_core_take_secret_v1` only, never in
//! a message; `no_message_carries_a_secret` pins the answer member by
//! member (an outcome and the account Profile's UUID). The rule about rounds
//! and held input holds: the answer says whether a key is held for one
//! Profile, which the status of the unlock and the Profiles family already
//! imply, and the notice names nothing.
//!
//! Revisited for the custom icon of a Pin (ABI 1.37, 2026-11-19). The
//! submission \`SetPinIcon\` and its answer \`PinIconSet\` (with the
//! enumeration \`PinIconOutcome\`) were added, and \`PinRow\` gained \`icon\`.
//! One \`bytes\` member was added, a store identifier (\`SetPinIcon.store\`).
//! No call was added. The rule holds: the icon is the device's own, never
//! syncs, and reports nothing about a round.
//!
//! Revisited for the Profile follow-ups (ABI 1.36, 2026-11-19). Four
//! messages were added: the submissions `ReadLastPinScopeConversion` and
//! `FollowNativeProfiles` with their answers `LastPinScopeConversion` and
//! `NativeProfilesFollowed`, and the enumerations `NativeProfilesOutcome`
//! and `NativeProfilesHold`. Three `bytes` members were added, two store
//! identifiers (`ReadLastPinScopeConversion.store`,
//! `FollowNativeProfiles.store`) and one operation ID
//! (`LastPinScopeConversion.operation`). No call was added. The rule holds:
//! the last conversion is read from the store's own kind-31 record and names
//! no held input; the follow answers what the store did with the device's
//! native list (the native IDs that it took in, marked absent or returned,
//! and why it wrote nothing), which the Profiles family already shows. Its
//! hold `SYNC` says that a round or a Profile pass is in progress, as the
//! unlock status says that rounds run; it counts and names nothing that a
//! round holds.
//!
//! Revisited for the import of another browser's Pins (ABI 1.32,
//! 2026-11-17). The command `ImportPins` lists `ImportedPin`s (with
//! `SecondPage`) and `CopyOwner`s and creates one copy of every entry for
//! every owner; its answer `PinsImported` carries the existing `Outcome` and
//! one `ImportedPinResult` (with `ImportedPinCopy`s) for each entry. Seven
//! messages and no `bytes` member were added, and no call. The rule holds:
//! the command is local and reports nothing about a round.
//!
//! Revisited for the import of a browser's bookmarks (ABI 1.31,
//! 2026-11-17). The command `ImportBookmarks` lists `ImportedRow`s (with
//! `ImportedBookmark`) and creates them; its answer `BookmarksImported`
//! carries the existing `Outcome` and one `ImportedRowResult` for each listed
//! row. Five messages and no `bytes` member were added, and no call. The rule
//! holds: the command is local and reports nothing about a round.
//!
//! Revisited for the device-local images (ABI 1.30, 2026-11-17). The
//! submissions `SetRowImages` (with `RowImageWrite`) and `ReadRowImages`
//! name the store, rows, panes and images; their answers `RowImagesWritten`
//! (with `RowImageResult` and the new enumeration `RowImageOutcome`) and
//! `RowImages` (with `RowImagesRow` and `PaneImage`) carry outcomes, row
//! revisions and image bytes. `PinRow` and `BookmarkRow` gained the
//! presence of each pane's image and the row revision. Eight messages and
//! two `bytes` members (`SetRowImages.store` and `ReadRowImages.store`,
//! identifiers) were added; the image bytes are `LocalAsset`'s, already
//! listed. No call was added. The rule holds: images are the device's own
//! and report nothing about a round.
//!
//! Revisited for the copy of bookmark rows (ABI 1.29, 2026-11-17). The
//! command `CloneBookmarks` lists `ClonedRow`s and creates their copies; its
//! answer is the existing `Created`. Two messages and no `bytes` member were
//! added, and no call. The rule holds: the command is local and reports
//! nothing about a round.
//!
//! Revisited for the conversions between bookmarks and Pins (ABI 1.28,
//! 2026-11-17). The commands `ConvertBookmarksToPins` (with its
//! `ConvertedBookmark` list) and `ConvertPinToBookmark` each make a creation
//! in one family and a deletion in the other; their answer is the existing
//! `Created`. Three messages and no `bytes` member were added, and no call.
//! The rule holds: the commands are local and report nothing about a round.
//!
//! Revisited for the folder with its bookmarks (ABI 1.27, 2026-11-17). The
//! command `CreateFolderWithBookmarks` creates a folder and its bookmarks in
//! one transaction; each bookmark is a `FolderBookmark`, the members of
//! `CreateBookmark` without its destination and index. Its answer is the
//! existing `Created`. Two messages and no `bytes` member were added, and no
//! call. The rule holds: the command is local and reports nothing about a
//! round.
//!
//! Revisited for the public key of a device key (ABI 1.68, 2026-12-11):
//! `phi_core_device_public_key_v1` takes a device private key, 32 bytes, and
//! writes its X25519 public key, 32 bytes. It is stateless: it names no
//! handle, opens no store, reads no row and keeps nothing; its copy of the key
//! wipes itself before the call returns, and only the public key, which is no
//! secret, leaves in the PhiBuffer. It exposes no status, no held input and no
//! listing, so the rule holds.
//!
//! Revisited for the detail of a refused build (ABI 1.69, 2026-12-13; the
//! design is the implementer's). One message was added, the attempt's
//! `MigrationRefusalDetail`, with the enumerations `MigrationRefusalReason`
//! and `MigrationRecordKind`, and no `bytes` member and no call. A detail
//! names a class, a rule, a record kind and a count, never a record's
//! content, an identity or a path; it is answered once, with the status of
//! the build that refused, and not stored. It counts no held input, names no
//! Pin and says nothing about a round, so the rule holds.
//!
//! Revisited for the dispositions of a build (ABI 1.70, 2026-12-15; the
//! design is the implementer's). Three messages were added, the attempt's
//! `MigrationDisposition`, with the enumeration `MigrationDispositionAction`,
//! and `MigrationShownComparison` with `MigrationShownDifference`, which
//! counts differences by a surface and a kind and is answered once, with the
//! status of the verification; no `bytes` member and no call was added. A disposition names a rule, a record
//! kind, an action and a count, never a record's content, an identity or a
//! path; it is answered once, with the status of the build, and not stored.
//! It counts no held input, names no Pin and says nothing about a round, so
//! the rule holds.
//!
//! Revisited for the command that makes a Profile device-only (ABI 1.71,
//! 2026-12-25). Two messages were added, the request
//! `MakeProfileDeviceOnly` with one `bytes` member (its store) and the answer
//! `ProfileDeviceOnly`, with the enumerations `ProfileDeviceOnlyOutcome` and
//! `ProfileDeviceOnlyRefusal`, and two booleans of `ProfileRow`; no call was
//! added. The answer is one outcome, one reason and a view revision, the
//! booleans say whether a Profile is in the account and whether it is
//! leaving it; none counts held input, names a Pin or says anything about a
//! round, so the rule holds.
//!
//! Revisited for the transfer of a guest's data into an account (ABI 1.73,
//! 2026-12-28; `docs/guest-transfer.md`). Fourteen messages were added: the
//! requests `TransferGuest` (with the `GuestStore` that it names),
//! `GuestTransferStatus`, `ReadGuestTransferMappings` and
//! `FinishGuestTransfer`, whose `bytes` members are the store and the ID of
//! the transfer, and their answers, whose `bytes` members are the ID of the
//! transfer and the UUID of the guest's store; `OpenRequest` says whether
//! the store is a guest's, and `StoreError` carries the rejection of a
//! transfer; no call was added. The answers count what one transfer the host
//! asked for did with the guest's rows, by kind and by what became of them,
//! and map the IDs of those rows, Pins among them, to the rows of the
//! account. They count no held input and say nothing about a round, and the
//! mapping lists what one transfer wrote and is no listing of the account's
//! Pins, so the rule holds.
//!
//! Revisited for the custom icons of folders, bookmarks and splits (ABI 1.74,
//! 2026-12-30). `SetRowIcons` names the store and one row and carries the
//! icons in `FolderIcons`, `BookmarkIcons` or `PinSplitIcon`; `RowIconsSet`
//! answers with an outcome, a revision and a rejection. `PinRow` and
//! `BookmarkRow` show the icons. They are device-local values of the host's
//! icon picker. Five messages and one `bytes` member, the store, were added.
//! No call was added, and the rule holds.

const EXPORTED: [&str; 21] = [
    "phi_core_abi_version",
    "phi_core_merge_v1",
    "phi_core_buffer_free_v1",
    "phi_core_secret_buffer_free_v1",
    "phi_core_reset_operation_path_v1",
    "phi_core_reset_operation_body_v1",
    "phi_core_reset_operation_classify_v1",
    "phi_core_info_v1",
    "phi_core_planned_ids_v1",
    "phi_core_device_public_key_v1",
    "phi_core_open_v1",
    "phi_core_submit_v1",
    "phi_core_submit_secret_v1",
    "phi_core_take_secret_v1",
    "phi_core_complete_effect_v1",
    "phi_core_complete_effect_secret_v1",
    "phi_core_poll_v1",
    "phi_core_cancel_v1",
    "phi_core_cancel_mount_v1",
    "phi_core_begin_close_v1",
    "phi_core_join_close_v1",
];

/// Every message of host schema version 1. One reports a sync status, the
/// status of the unlock (`SyncStatusChanged`); none reports a round or held
/// input, and none carries a secret. The read model has six families: Profiles, Spaces, Pins, Bookmarks,
/// Rules and Settings. The Pins family lists materialized Pins of the actual
/// scope only.
const HOST_MESSAGES: [&str; 363] = [
    "CoreInfo",
    "OpenRequest",
    "Submission",
    "ReadPinIdChanges",
    "ReadLastPinScopeConversion",
    "FollowNativeProfiles",
    "ReadChromiumPassphrase",
    "ListAccountDevices",
    "RemoveThisDevice",
    "ResetAccountSyncData",
    "ReconfigureSync",
    "DeleteAccountData",
    "JoinWithRecovery",
    "CancelPairing",
    "EvaluatePairing",
    "PreviewReplace",
    "ReplaceLocalData",
    "InspectSetup",
    "JoinByApproval",
    "CheckJoinApproval",
    "ListJoinRequests",
    "ApproveJoinRequest",
    "DenyJoinRequest",
    "StartOver",
    "ReadStartOver",
    "CancelStartOver",
    "FinishStartOver",
    "CancelJoin",
    "AddProfile",
    "MarkRowSeen",
    "SetPinIcon",
    "SetRowIcons",
    "FolderIcons",
    "BookmarkIcons",
    "PinSplitIcon",
    "RowImageWrite",
    "SetRowImages",
    "ReadRowImages",
    "RenameLocalProfile",
    "PreviewProfileDeletion",
    "DeleteLocalProfile",
    "CancelLocalProfileDeletion",
    "MakeProfileDeviceOnly",
    "TransferGuest",
    "GuestStore",
    "GuestTransferStatus",
    "ReadGuestTransferMappings",
    "FinishGuestTransfer",
    "ListProfileDeletions",
    "ReadHeldInput",
    "ReadPinRepairCases",
    "PreviewBookmarkDeletion",
    "ReadBookmarkDeletionWarnings",
    "BookmarkDeletionWarningCursor",
    "ListProfileAdditions",
    "ReviewPairing",
    "ConfirmPairing",
    "PairingChoices",
    "PairingProfileChoice",
    "PairingAccountProfileChoice",
    "PairingSpaceChoice",
    "CreateAccountKeys",
    "ConfirmRecovery",
    "RegisterDevice",
    "RequestSync",
    "StreamBytes",
    "StreamEnded",
    "UnlockSync",
    "ReadSnapshot",
    "ExecuteCommand",
    "ReceiptQuery",
    "DeleteSpace",
    "Command",
    "SetDefaultSpace",
    "InitializeAccount",
    "NativeProfile",
    "EditSpace",
    "CreateSpace",
    "RebindSpace",
    "ReorderSpaces",
    "SetSpaceTheme",
    "PinnedTheme",
    "EditSpaceOpacity",
    "OpacityPatch",
    "SetSpacePresentation",
    "ThemePalette",
    "EditSetting",
    "SpaceRef",
    "SpaceOwner",
    "BookmarkDestination",
    "RenameBookmark",
    "MoveBookmarks",
    "MoveBookmarkSelection",
    "DeleteBookmarks",
    "CreateFolder",
    "UrlInput",
    "LocalAsset",
    "BgraImage",
    "SecondaryBookmark",
    "ExtraPane",
    "CreateBookmark",
    "FolderBookmark",
    "CreateFolderWithBookmarks",
    "ClonedRow",
    "CloneBookmarks",
    "ImportedBookmark",
    "ImportedRow",
    "ImportBookmarks",
    "TextPatch",
    "UrlPatch",
    "AssetPatch",
    "ExtraPanes",
    "ExtraPanesPatch",
    "EditBookmark",
    "RuleContent",
    "RuleTarget",
    "RuleEdit",
    "RuleCreate",
    "EditRules",
    "PinOwner",
    "EditPin",
    "NewPin",
    "CreatePins",
    "SecondPage",
    "ImportedPin",
    "CopyOwner",
    "ImportPins",
    "DeletePin",
    "ConvertedBookmark",
    "ConvertBookmarksToPins",
    "ConvertPinToBookmark",
    "TransferPin",
    "PinPanes",
    "SetPinSplit",
    "ChangePinScope",
    "CancelPinScope",
    "ApplyPinScope",
    "PinRepairContribution",
    "PinRepairSource",
    "PinRepairKeep",
    "PinRepairChoice",
    "RecordPinRepairDecision",
    "ApplyPinRepair",
    "Event",
    "SyncReport",
    "PinScopeApplied",
    "SyncStatusChanged",
    "Changed",
    "ChangedFamily",
    "Effect",
    "QuiesceSync",
    "SyncArtifacts",
    "SyncArtifactEntry",
    "DeviceKeyRotation",
    "DeviceKeyRemoval",
    "RemoveAccountData",
    "AccountDataEntry",
    "HttpRequest",
    "EffectToken",
    "ObserveSpace",
    "HideSpace",
    "CheckProfileNames",
    "CreateProfile",
    "CompareProfileNames",
    "RenameProfile",
    "ObserveProfile",
    "DeleteProfile",
    "EffectCompletion",
    "SyncQuiesced",
    "SyncArtifactsState",
    "DeviceKeyRemovalState",
    "AccountDataRemoval",
    "DeviceKeyRotationState",
    "NativeProfileList",
    "NativeProfiles",
    "ProfileNamesChecked",
    "ProfileNameAnswers",
    "ProfileCreation",
    "ProfileCreated",
    "ProfileNamesCompared",
    "ProfileNameComparison",
    "ProfileRenamed",
    "ProfileName",
    "OpenInvalidationStream",
    "StreamOpened",
    "StreamHead",
    "StreamDelivery",
    "StreamClosed",
    "ChromiumInvalidation",
    "ChromiumCatchUp",
    "ChromiumProfileHints",
    "ChromiumProfileHint",
    "ChromiumDataType",
    "ProfileObserved",
    "ProfilePresent",
    "ProfileAbsent",
    "ProfileDeleted",
    "HttpAnswer",
    "HttpResponse",
    "SpaceObserved",
    "SpacePresent",
    "SpaceHidden",
    "MountReady",
    "MountRetrying",
    "MountUnavailable",
    "MigrationRequest",
    "BeginMigration",
    "AbortMigration",
    "SubmitSealedManifest",
    "VerifyTarget",
    "ActivateTarget",
    "BuildTarget",
    "ImportChunk",
    "MigrationSource",
    "MigrationStatus",
    "MigrationBuild",
    "MigrationExport",
    "MigrationAttempt",
    "MigrationRefusalCount",
    "MigrationRefusalDetail",
    "MigrationDisposition",
    "MigrationShownComparison",
    "MigrationShownDifference",
    "MigrationAnswer",
    "MigrationMismatch",
    "LegacyExportManifest",
    "LegacyExportChunkEntry",
    "LegacyExportCount",
    "LegacyExportFile",
    "LegacyExportDefault",
    "LegacyExportChunk",
    "LegacyExportRecord",
    "LegacyExportExtension",
    "LegacyMacProfile",
    "LegacyMacSpace",
    "LegacyMacTab",
    "LegacyMacUrlRule",
    "LegacyMacDataSettings",
    "LegacyFilePart",
    "LegacyDefaultValue",
    "ScanProgress",
    "Empty",
    "Completed",
    "PinRepairCaseContribution",
    "PinRepairPlannedRow",
    "PinRepairCaseDecision",
    "PinRepairCase",
    "PinRepairCases",
    "SyncCleanup",
    "AccountDataDeletion",
    "AccountDevices",
    "AccountDevice",
    "ChromiumPassphrase",
    "LastPinScopeConversion",
    "NativeProfilesFollowed",
    "PinIdChanges",
    "OwnerPinIdChanges",
    "PinIdChange",
    "Join",
    "PairingCancellation",
    "ProfileAddition",
    "PinIconSet",
    "RowIconsSet",
    "RowSeen",
    "BookmarksImported",
    "ImportedRowResult",
    "PinsImported",
    "ImportedPinResult",
    "ImportedPinCopy",
    "RowImagesWritten",
    "RowImageResult",
    "RowImages",
    "RowImagesRow",
    "PaneImage",
    "ProfileDeletionPreview",
    "SpaceRemoval",
    "LocalProfileDeletion",
    "GuestTransferred",
    "GuestTransferReport",
    "GuestTransferCount",
    "GuestTransferState",
    "GuestTransferMappings",
    "GuestTransferMapping",
    "LocalIdMapping",
    "GuestPinMapping",
    "GuestTransferFinished",
    "ProfileDeviceOnly",
    "HeldInput",
    "BookmarkDeletionPreview",
    "BookmarkDeletionWarnings",
    "BookmarkDeletionWarning",
    "InboundHeldCount",
    "OutboundHeldCount",
    "ProfileDeletions",
    "OpenProfileDeletion",
    "LocalProfileRename",
    "ProfileAdditions",
    "PendingProfileAddition",
    "SetupState",
    "JoinApproval",
    "JoinRequests",
    "StartOverState",
    "StartOverRequest",
    "PendingJoinRequest",
    "JoinRequestDecision",
    "JoinCancellation",
    "ReplacePreview",
    "ReplacePlan",
    "ReplaceDeviceCounts",
    "ReplaceAccountCounts",
    "ReplaceItemCounts",
    "LocalReplacement",
    "PairingEvaluation",
    "PairingOptions",
    "PairingProfileOptions",
    "PairingAccountProfileOptions",
    "PairingSpaceOptions",
    "PairingSpaceOverwrite",
    "PairingSpaceChange",
    "PairingSpaceValue",
    "PairingReview",
    "PairingView",
    "PairingLocalProfile",
    "PairingAccountProfile",
    "PairingLocalSpace",
    "PairingAccountSpace",
    "Pairing",
    "DeviceRegistration",
    "AccountKeys",
    "RecoveryConfirmation",
    "SyncRequested",
    "SyncUnlock",
    "SpaceDeletion",
    "Snapshot",
    "PinsSnapshot",
    "PendingPinScope",
    "PinRow",
    "BookmarksSnapshot",
    "BookmarkRow",
    "ExtraPaneRow",
    "RulesSnapshot",
    "RuleRow",
    "SettingsSnapshot",
    "SettingRow",
    "ProfilesSnapshot",
    "ProfileRow",
    "SpacesSnapshot",
    "SpaceRow",
    "SpaceAppearance",
    "Receipt",
    "PinScopeIntent",
    "SpaceCreated",
    "LocalIds",
    "PlannedIds",
    "Rejection",
    "Outcome",
    "StoreError",
    "PresentationMap",
    "RejectionPresentation",
    "StoreErrorPresentation",
    "MountFailurePresentation",
    "Closed",
    "JoinResult",
];

#[test]
fn the_host_schema_has_one_unlock_status_one_reviewed_held_input_read_and_one_reviewed_pin_listing()
{
    let schema = include_str!("../../../include/phi_host.proto");
    let declared: Vec<&str> = schema
        .lines()
        .filter_map(|line| line.strip_prefix("message "))
        .map(|rest| rest.split([' ', '{']).next().unwrap())
        .collect();
    assert_eq!(declared, HOST_MESSAGES);
    // The one status is the status of the unlock, and these are all of its
    // values: none counts or names what a round holds.
    let values: Vec<&str> = schema
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("SYNC_STATUS_"))
        .map(|line| line.split(' ').next().unwrap())
        .collect();
    assert_eq!(
        values,
        [
            "SYNC_STATUS_UNSPECIFIED",
            "SYNC_STATUS_UNLOCKING",
            "SYNC_STATUS_RESOLVING",
            "SYNC_STATUS_READY",
            "SYNC_STATUS_WAITING",
            "SYNC_STATUS_NEEDS_JOIN",
            "SYNC_STATUS_NOT_SIGNED_IN",
            "SYNC_STATUS_DEVICE_KEY_MISSING",
            "SYNC_STATUS_STOPPED",
            "SYNC_STATUS_DEVICE_KEY_UNAVAILABLE",
        ]
    );
    // ABI 1.40: the reduced report and every category of its problem. None
    // counts a kind or names held input.
    let problems: Vec<&str> = schema
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("SYNC_PROBLEM_"))
        .map(|line| line.split(' ').next().unwrap())
        .collect();
    assert_eq!(
        problems,
        [
            "SYNC_PROBLEM_UNSPECIFIED",
            "SYNC_PROBLEM_NONE",
            "SYNC_PROBLEM_OFFLINE",
            "SYNC_PROBLEM_SERVICE_ERROR",
            "SYNC_PROBLEM_NOT_SIGNED_IN",
            "SYNC_PROBLEM_DEVICE_REMOVED",
            "SYNC_PROBLEM_DEVICE_KEY_MISSING",
            "SYNC_PROBLEM_RESET_REQUIRED",
            "SYNC_PROBLEM_UNNAMED_FAILURE",
            "SYNC_PROBLEM_LOCAL_STATE_MISSING",
            "SYNC_PROBLEM_DEVICE_KEY_UNAVAILABLE",
        ]
    );
    let report = schema
        .split("message SyncReport {")
        .nth(1)
        .unwrap()
        .split('}')
        .next()
        .unwrap();
    let members: Vec<&str> = report
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with("//") && line.ends_with(';'))
        .collect();
    assert_eq!(
        members,
        [
            "optional int64 last_success_ms = 1;",
            "bool round_running = 2;",
            "SyncProblem problem = 3;",
            "uint32 failed_rounds = 4;",
            "bool setup_required = 5;",
        ]
    );
    // ABI 1.42: a device of the account's list, member by member.
    let device = schema
        .split("message AccountDevice {")
        .nth(1)
        .unwrap()
        .split('}')
        .next()
        .unwrap();
    let members: Vec<&str> = device
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with("//") && line.ends_with(';'))
        .collect();
    assert_eq!(
        members,
        [
            "string id = 1;",
            "string name = 2;",
            "string platform = 3;",
            "AccountDeviceStatus status = 4;",
            "int64 created_ms = 5;",
            "optional int64 revoked_ms = 6;",
            "bool this_device = 7;",
        ]
    );
    // ABI 1.47: held input by reason, counts only, member by member and
    // reason by reason.
    let members = |name: &str| -> Vec<String> {
        schema
            .split(&format!("message {name} {{"))
            .nth(1)
            .unwrap()
            .split('}')
            .next()
            .unwrap()
            .lines()
            .map(str::trim)
            .filter(|line| !line.starts_with("//") && line.ends_with(';'))
            .map(str::to_owned)
            .collect()
    };
    assert_eq!(
        members("HeldInput"),
        [
            "bytes store = 1;",
            "int64 revision = 2;",
            "bool pin_input_unclassified = 3;",
            "repeated InboundHeldCount inbound = 4;",
            "repeated OutboundHeldCount outbound = 5;",
        ]
    );
    assert_eq!(
        members("InboundHeldCount"),
        [
            "optional Family family = 1;",
            "InboundHold reason = 2;",
            "uint64 count = 3;",
        ]
    );
    assert_eq!(
        members("OutboundHeldCount"),
        [
            "Family family = 1;",
            "OutboundHold reason = 2;",
            "uint64 count = 3;",
        ]
    );
    let values = |prefix: &str| -> Vec<&str> {
        schema
            .lines()
            .map(str::trim)
            .filter(|line| line.starts_with(prefix))
            .map(|line| line.split(' ').next().unwrap())
            .collect()
    };
    assert_eq!(
        values("INBOUND_HOLD_"),
        [
            "INBOUND_HOLD_UNSPECIFIED",
            "INBOUND_HOLD_UNREADABLE",
            "INBOUND_HOLD_UNKNOWN_KIND",
            "INBOUND_HOLD_AWAITING_LANDING",
            "INBOUND_HOLD_CONTRADICTORY",
            "INBOUND_HOLD_INVALID_PIN_IDENTITY",
            "INBOUND_HOLD_DELETION_DEFERRED",
            "INBOUND_HOLD_AWAITING_PROFILE",
            "INBOUND_HOLD_AWAITING_PARTNER",
            "INBOUND_HOLD_PARKED",
            "INBOUND_HOLD_PIN_REPAIR",
            "INBOUND_HOLD_UNSUPPORTED_VALUE",
        ]
    );
    assert_eq!(
        values("OUTBOUND_HOLD_"),
        [
            "OUTBOUND_HOLD_UNSPECIFIED",
            "OUTBOUND_HOLD_STOPPED",
            "OUTBOUND_HOLD_REJECTED",
            "OUTBOUND_HOLD_OVERSIZED",
            "OUTBOUND_HOLD_OUTCOME_UNKNOWN",
            "OUTBOUND_HOLD_DELETION_WAITING",
            "OUTBOUND_HOLD_EDIT_WAITING",
        ]
    );
}

/// Every `bytes` member of the schema. Each was reviewed: an identifier, an
/// image, an opaque repair or transition reference, or the body of a request
/// to the key service and of its answer, which hold sealed envelopes and
/// public keys. None is a key, a recovery code or a token.
const BYTES_MEMBERS: [&str; 150] = [
    "ReadPinIdChanges.operation",
    "ReadLastPinScopeConversion.store",
    "FollowNativeProfiles.store",
    "ReadChromiumPassphrase.store",
    "ListAccountDevices.store",
    "RemoveThisDevice.store",
    "ResetAccountSyncData.store",
    "ReconfigureSync.store",
    "DeleteAccountData.store",
    "JoinWithRecovery.store",
    "CancelPairing.store",
    "EvaluatePairing.store",
    "PreviewReplace.store",
    "ReplaceLocalData.store",
    "ReplaceLocalData.operation",
    "InspectSetup.store",
    "JoinByApproval.store",
    "CheckJoinApproval.store",
    "ListJoinRequests.store",
    "ApproveJoinRequest.store",
    "DenyJoinRequest.store",
    "StartOver.store",
    "ReadStartOver.store",
    "CancelStartOver.store",
    "FinishStartOver.store",
    "CancelJoin.store",
    "AddProfile.operation",
    "AddProfile.store",
    "MarkRowSeen.store",
    "SetPinIcon.store",
    "SetRowIcons.store",
    "SetRowImages.store",
    "ReadRowImages.store",
    "RenameLocalProfile.operation",
    "RenameLocalProfile.store",
    "PreviewProfileDeletion.store",
    "DeleteLocalProfile.operation",
    "DeleteLocalProfile.store",
    "CancelLocalProfileDeletion.operation",
    "CancelLocalProfileDeletion.store",
    "MakeProfileDeviceOnly.store",
    "TransferGuest.store",
    "TransferGuest.transfer",
    "GuestTransferStatus.store",
    "GuestTransferStatus.transfer",
    "ReadGuestTransferMappings.store",
    "ReadGuestTransferMappings.transfer",
    "FinishGuestTransfer.store",
    "FinishGuestTransfer.transfer",
    "ListProfileDeletions.store",
    "ReadHeldInput.store",
    "ReadPinRepairCases.store",
    "PreviewBookmarkDeletion.store",
    "ReadBookmarkDeletionWarnings.store",
    "BookmarkDeletionWarningCursor.batch",
    "ListProfileAdditions.store",
    "ReviewPairing.store",
    "ConfirmPairing.store",
    "CreateAccountKeys.store",
    "ConfirmRecovery.store",
    "RegisterDevice.store",
    "RequestSync.store",
    "StreamBytes.store",
    "StreamBytes.data",
    "StreamEnded.store",
    "UnlockSync.store",
    "ExecuteCommand.operation",
    "ExecuteCommand.store",
    "ReceiptQuery.operation",
    "DeleteSpace.operation",
    "DeleteSpace.store",
    "LocalAsset.encoded",
    "BgraImage.pixels",
    "CancelPinScope.transition",
    "ApplyPinScope.transition",
    "RecordPinRepairDecision.repair_case",
    "RecordPinRepairDecision.evidence_digest",
    "ApplyPinRepair.repair_case",
    "ApplyPinRepair.evidence_digest",
    "ApplyPinRepair.decision",
    "PinScopeApplied.operation",
    "DeviceKeyRotation.expected_old",
    "DeviceKeyRotation.candidate",
    "HttpRequest.body",
    "HideSpace.operation",
    "CreateProfile.creation",
    "RenameProfile.operation",
    "RenameProfile.incarnation",
    "DeleteProfile.operation",
    "DeleteProfile.incarnation",
    "DeviceKeyRotationState.current",
    "DeviceKeyRotationState.expected_old",
    "DeviceKeyRotationState.candidate",
    "ProfileCreated.incarnation",
    "ProfilePresent.incarnation",
    "ProfileAbsent.incarnation",
    "HttpResponse.body",
    "MountReady.store",
    "BeginMigration.migration",
    "AbortMigration.migration",
    "SubmitSealedManifest.migration",
    "SubmitSealedManifest.manifest",
    "VerifyTarget.migration",
    "VerifyTarget.export_digest",
    "ActivateTarget.migration",
    "ActivateTarget.verification_digest",
    "BuildTarget.migration",
    "BuildTarget.export_digest",
    "ImportChunk.migration",
    "ImportChunk.export_digest",
    "ImportChunk.chunk",
    "MigrationSource.digest",
    "MigrationBuild.target",
    "MigrationAttempt.migration",
    "MigrationAttempt.export_digest",
    "MigrationAttempt.target_uuid",
    "MigrationAttempt.verification_digest",
    "LegacyExportManifest.migration",
    "LegacyExportChunkEntry.digest",
    "LegacyExportFile.digest",
    "LegacyExportDefault.digest",
    "LegacyExportChunk.migration",
    "LegacyExportRecord.handle",
    "LegacyExportExtension.value",
    "LegacyMacProfile.tabs",
    "LegacyMacProfile.bookmark_root",
    "LegacyMacSpace.bookmark_root",
    "LegacyMacTab.favicon",
    "LegacyMacTab.parent",
    "LegacyMacTab.children",
    "LegacyMacTab.profile",
    "LegacyFilePart.content",
    "LegacyDefaultValue.value",
    "PinRepairCaseDecision.operation",
    "PinRepairCase.repair_case",
    "PinRepairCase.evidence_digest",
    "PinRepairCases.store",
    "LastPinScopeConversion.operation",
    "GuestTransferReport.transfer",
    "GuestTransferReport.guest_store",
    "HeldInput.store",
    "BookmarkDeletionPreview.store",
    "BookmarkDeletionWarning.batch",
    "OpenProfileDeletion.operation",
    "PendingProfileAddition.operation",
    "Snapshot.store",
    "PendingPinScope.transition",
    "Rejection.repair_case",
    "Outcome.pin_repair_resolved",
    "Outcome.pin_repair_decision_recorded",
];

#[test]
fn no_message_carries_a_secret() {
    let schema = include_str!("../../../include/phi_host.proto");
    let mut message = "";
    let mut bytes = Vec::new();
    // The members of the two messages that are named after the confirmation
    // of a recovery code.
    let mut confirmation = Vec::new();
    // The members of the two messages of the Chromium passphrase (ABI 1.39):
    // the passphrase itself is in none of them.
    let mut passphrase = Vec::new();
    for line in schema.lines() {
        if let Some(rest) = line.strip_prefix("message ") {
            message = rest.split([' ', '{']).next().unwrap();
            continue;
        }
        let line = line.trim();
        if line.starts_with("//") || !line.ends_with(';') || !line.contains(" = ") {
            continue;
        }
        // `[optional|repeated] type name = number;`. An enum value has no
        // type.
        let words: Vec<&str> = line.split(' ').collect();
        if words.len() < 4 {
            continue;
        }
        let name = words[words.len() - 3];
        let kind = words[words.len() - 4];
        if kind == "bytes" {
            bytes.push(format!("{message}.{name}"));
        }
        if [
            "JoinWithRecovery",
            "ConfirmRecovery",
            "RecoveryConfirmation",
        ]
        .contains(&message)
        {
            confirmation.push(format!("{message}: {kind} {name}"));
        }
        if ["ReadChromiumPassphrase", "ChromiumPassphrase"].contains(&message) {
            passphrase.push(format!("{message}: {kind} {name}"));
        }
        // A member is never named after key material. `token` is the token
        // of an effect, a message of two serial numbers.
        for word in [
            "private",
            "secret",
            "password",
            "bearer",
            "credential",
            "ark",
        ] {
            assert!(
                !name.split('_').any(|part| part == word),
                "{message}.{name}"
            );
        }
        if name.split('_').any(|part| part == "token") {
            assert_eq!(kind, "EffectToken", "{message}.{name}");
        }
        // A member named after the passphrase holds the ask or its answer,
        // never a passphrase: the two messages are pinned below.
        if name.split('_').any(|part| part == "passphrase") {
            assert!(
                [
                    ("Submission", "ReadChromiumPassphrase"),
                    ("Completed", "ChromiumPassphrase")
                ]
                .contains(&(message, kind)),
                "{message}.{name}"
            );
        }
        // A member named after the recovery holds the work of confirming a
        // code or its answer, never a code: the two messages are pinned
        // below.
        if name.split('_').any(|part| part == "recovery") {
            assert!(
                [
                    ("Submission", "JoinWithRecovery"),
                    ("Submission", "ConfirmRecovery"),
                    ("Completed", "RecoveryConfirmation")
                ]
                .contains(&(message, kind)),
                "{message}.{name}"
            );
        }
    }
    assert_eq!(bytes, BYTES_MEMBERS);
    assert_eq!(
        confirmation,
        [
            "JoinWithRecovery: bytes store",
            "JoinWithRecovery: string name",
            "JoinWithRecovery: string platform",
            "ConfirmRecovery: bytes store",
            "RecoveryConfirmation: RecoveryOutcome outcome",
        ]
    );
    assert_eq!(
        passphrase,
        [
            "ReadChromiumPassphrase: bytes store",
            "ReadChromiumPassphrase: string profile",
            "ChromiumPassphrase: ChromiumPassphraseOutcome outcome",
            "ChromiumPassphrase: string account_profile",
        ]
    );
}

#[test]
fn the_c_header_names_exactly_the_reviewed_calls() {
    let header = include_str!("../../../include/phi_core.h");
    let mut declared: Vec<&str> = header
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|word| word.starts_with("phi_core_"))
        .collect();
    declared.sort_unstable();
    // The comments name some calls again; the set of names is what counts.
    declared.dedup();
    let mut expected = EXPORTED;
    expected.sort_unstable();
    assert_eq!(declared, expected);
    assert!(header.contains("It does not open a store"));
    assert!(header.contains("they open no store"));
    assert!(header.contains("has one sync status, the SyncStatus of the\n// unlock"));
    // ABI 1.40: the reduced report stands beside the status; still no count
    // per kind and no held input.
    assert!(header.contains("a reduced report stands beside it (SyncReport:"));
    assert!(header.contains("no count per kind and no held-input message"));
    // The secrets cross through calls of their own, and the keys of the
    // account never cross. Since ABI 1.39 the Chromium passphrase of a
    // Profile is the fourth, and the only form of a Profile key that leaves;
    // since ABI 1.43 the new device private key of a removal or a reset is
    // the fifth.
    assert!(header.contains("five cross this boundary, each through a call of its own and\n// never in a message, an event or a PhiBuffer"));
    assert!(
        header
            .contains("Since ABI 1.43 the new device private key of a removal of this\n// device")
    );
    assert!(header.contains(
        "No key of the account or of the Phi data, no other form of a\n// Profile key and no token crosses at all"
    ));
    // ABI 1.68: a device private key may also enter the stateless call that
    // answers its public key, which keeps nothing.
    assert!(header.contains(
        "Since ABI 1.68 a device private key also enters\n// phi_core_device_public_key_v1"
    ));
    // A secret leaves in a buffer of its own type, which is wiped.
    assert!(header.contains("phi_core_take_secret_v1(uint64_t handle, uint64_t ticket,\n                                 PhiSecretBuffer* out);"));
    assert!(header.contains("void phi_core_secret_buffer_free_v1(PhiSecretBuffer* buffer);"));
    assert!(header.contains("shows materialized Pins of the actual\n// scope only"));
}

#[test]
fn the_rust_boundary_exports_exactly_the_reviewed_calls() {
    let exported: Vec<&str> = [
        include_str!("../src/lib.rs"),
        include_str!("../src/reset.rs"),
        include_str!("../src/runtime.rs"),
    ]
    .into_iter()
    .flat_map(str::lines)
    .filter(|line| line.contains("extern \"C\" fn"))
    .map(|line| {
        let name = line.split("fn ").nth(1).unwrap();
        name.split('(').next().unwrap().trim()
    })
    .collect();
    assert_eq!(exported, EXPORTED);
}
