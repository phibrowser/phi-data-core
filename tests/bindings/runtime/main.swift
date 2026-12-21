// ABI probe of the account runtime calls from Swift, with the message types
// that the pinned generator makes from include/phi_host.proto.
//
// Argument 1 is the directory of the reference cases (compatibility/host/v1).
import CryptoKit
import Foundation
import PhiCore
import SwiftProtobuf

let waitMs: UInt32 = 120_000

/// Copy a returned buffer and free it through the library.
func take(_ buffer: inout PhiBuffer) -> Data {
    defer {
        phi_core_buffer_free_v1(&buffer)
        precondition(buffer.data == nil && buffer.len == 0)
    }
    guard let data = buffer.data else { return Data() }
    return Data(bytes: data, count: buffer.len)
}

func bytes<M: SwiftProtobuf.Message>(_ message: M) -> [UInt8] {
    [UInt8](try! message.serializedData())
}

// 1. The generated Swift types read protoc's reference bytes and write the same
//    bytes again, for every reference case.
let cases = URL(fileURLWithPath: CommandLine.arguments[1])
var checked = 0
for text in try! FileManager.default.contentsOfDirectory(atPath: cases.path).sorted()
where text.hasSuffix(".txt") {
    let header = try! String(contentsOf: cases.appendingPathComponent(text), encoding: .utf8)
        .split(separator: "\n")[0]
    let reference = try! Data(
        contentsOf: cases.appendingPathComponent(text.replacingOccurrences(of: ".txt", with: ".bin")))
    let written: Data
    switch header {
    case "# message: phi.host.v1.CoreInfo":
        written = try! Phi_Host_V1_CoreInfo(serializedBytes: reference).serializedData()
    case "# message: phi.host.v1.OpenRequest":
        written = try! Phi_Host_V1_OpenRequest(serializedBytes: reference).serializedData()
    case "# message: phi.host.v1.Submission":
        written = try! Phi_Host_V1_Submission(serializedBytes: reference).serializedData()
    case "# message: phi.host.v1.Event":
        written = try! Phi_Host_V1_Event(serializedBytes: reference).serializedData()
    case "# message: phi.host.v1.JoinResult":
        written = try! Phi_Host_V1_JoinResult(serializedBytes: reference).serializedData()
    case "# message: phi.host.v1.PlannedIds":
        written = try! Phi_Host_V1_PlannedIds(serializedBytes: reference).serializedData()
    case "# message: phi.host.v1.EffectCompletion":
        written = try! Phi_Host_V1_EffectCompletion(serializedBytes: reference).serializedData()
    case "# message: phi.host.v1.PresentationMap":
        written = try! Phi_Host_V1_PresentationMap(serializedBytes: reference).serializedData()
    case "# message: phi.host.v1.LegacyExportManifest":
        written = try! Phi_Host_V1_LegacyExportManifest(serializedBytes: reference).serializedData()
    case "# message: phi.host.v1.LegacyExportChunk":
        written = try! Phi_Host_V1_LegacyExportChunk(serializedBytes: reference).serializedData()
    default:
        fatalError("unknown reference message in \(text)")
    }
    precondition(written == reference, "Swift bytes differ for \(text)")
    checked += 1
}
precondition(checked == 564, "expected 564 reference cases, read \(checked)")

// The detail of a refused build (ABI 1.69) reads through the generated
// types; the same build without it (an older core) reads as no detail.
let detailed = try! Phi_Host_V1_Event(serializedBytes: try! Data(
    contentsOf: cases.appendingPathComponent("event_completed_migration_refused_build_detail.bin")))
let refusedAttempt = detailed.completed.migration.status.attempt
precondition(refusedAttempt.refusals.map(\.count) == [2, 1])
precondition(refusedAttempt.refusalDetails.map(\.reason)
    == [.tabParentDangling, .splitPartnerMissing, .bookmarkUnrooted])
precondition(refusedAttempt.refusalDetails.map(\.record) == [.bookmark, .pinnedTab, .folder])
precondition(refusedAttempt.refusalDetails.map { $0.`class` }
    == [.danglingReference, .danglingReference, .unplaced])
precondition(refusedAttempt.refusalDetails.allSatisfy { $0.count == 1 })
let undetailed = try! Phi_Host_V1_Event(serializedBytes: try! Data(
    contentsOf: cases.appendingPathComponent("event_completed_migration_refused_build.bin")))
precondition(undetailed.completed.migration.status.attempt.refusalDetails.isEmpty)

// The dispositions of a build (ABI 1.70) read through the generated types;
// the same build without them (an older core) reads as none.
let disposed = try! Phi_Host_V1_Event(serializedBytes: try! Data(
    contentsOf: cases.appendingPathComponent("event_completed_migration_build_dispositions.bin")))
let builtAttempt = disposed.completed.migration.status.attempt
precondition(builtAttempt.dispositions.map(\.reason)
    == [.tabParentDangling, .ruleSpaceMissing, .splitMembersInconsistent])
precondition(builtAttempt.dispositions.map(\.record) == [.bookmark, .urlRule, .pinnedTab])
precondition(builtAttempt.dispositions.map(\.action)
    == [.repaired, .droppedAlthoughShown, .repaired])
precondition(builtAttempt.dispositions.map(\.count) == [2, 1, 3])
let undisposed = try! Phi_Host_V1_Event(serializedBytes: try! Data(
    contentsOf: cases.appendingPathComponent("event_completed_migration_building.bin")))
precondition(undisposed.completed.migration.status.attempt.dispositions.isEmpty)

// 2. The core information call.
var infoBuffer = PhiBuffer(data: nil, len: 0)
precondition(phi_core_info_v1(&infoBuffer) == PHI_CORE_OK)
let info = try! Phi_Host_V1_CoreInfo(serializedBytes: take(&infoBuffer))
precondition(info.abiMajor == 1 && info.abiMinor == 70 && info.hostSchema == 1)
precondition(info.maxMessageBytes == 16 * 1024 * 1024)

// The public key of a device key (ABI 1.68): a stateless call, no mount.
// RFC 7748, section 6.1: Bob's private and public keys; CryptoKit derives the
// same public key, as a Mac host does today.
func hexBytes(_ text: String) -> [UInt8] {
    var bytes: [UInt8] = []
    var index = text.startIndex
    while index < text.endIndex {
        let next = text.index(index, offsetBy: 2)
        bytes.append(UInt8(text[index..<next], radix: 16)!)
        index = next
    }
    return bytes
}
let bob = hexBytes("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb")
let bobPublic = hexBytes("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f")
var publicBuffer = PhiBuffer(data: nil, len: 0)
precondition(phi_core_device_public_key_v1(bob, 31, &publicBuffer) == PHI_CORE_INVALID_ARGUMENT)
precondition(phi_core_device_public_key_v1(nil, 32, &publicBuffer) == PHI_CORE_INVALID_ARGUMENT)
precondition(publicBuffer.data == nil && publicBuffer.len == 0)
precondition(phi_core_device_public_key_v1(bob, bob.count, &publicBuffer) == PHI_CORE_OK)
precondition([UInt8](take(&publicBuffer)) == bobPublic)
precondition(
    [UInt8](try! Curve25519.KeyAgreement.PrivateKey(rawRepresentation: bob)
        .publicKey.rawRepresentation) == bobPublic)

func temporaryAccount() -> URL {
    // The account lock refuses symbolic-link components, so resolve the base.
    // Foundation's own resolution drops the /private prefix; realpath keeps it.
    let resolved = realpath(NSTemporaryDirectory(), nil)!
    defer { free(resolved) }
    let base = URL(fileURLWithPath: String(cString: resolved))
    let directory = base.appendingPathComponent("phi-runtime-probe-\(UUID().uuidString)")
    try! FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
    return directory
}

func open(_ directory: URL, noLegacySource: Bool) -> UInt64 {
    var request = Phi_Host_V1_OpenRequest()
    request.backendIdentity = "backend"
    request.accountStorageID = "account"
    request.controlDirectory = directory.path
    request.dataFile = "data.sqlite"
    request.noLegacySource = noLegacySource
    let message = bytes(request)
    var handle: UInt64 = 0
    precondition(phi_core_open_v1(message, message.count, &handle) == PHI_CORE_OK)
    precondition(handle != 0)
    return handle
}

/// How many mounts asked for the native Profile list as their first effect.
/// This probe leaves each such list unanswered, as a host whose list is not
/// loaded yet (ABI 1.34).
var mountLists = 0

/// The next event that is not replaceable progress, without the native list
/// that a mount asks for first.
func next(_ handle: UInt64) -> Phi_Host_V1_Event.OneOf_Kind {
    while true {
        var out = PhiBuffer(data: nil, len: 0)
        precondition(phi_core_poll_v1(handle, waitMs, &out) == PHI_CORE_OK)
        let data = take(&out)
        precondition(!data.isEmpty, "no event arrived")
        switch try! Phi_Host_V1_Event(serializedBytes: data).kind! {
        case .verification, .closing: continue
        case .effect(let effect)
        where effect.token.serial == 1 && effect.kind == .observeProfiles(Phi_Host_V1_Empty()):
            mountLists += 1
            continue
        case let kind: return kind
        }
    }
}

func submit(_ handle: UInt64, _ submission: Phi_Host_V1_Submission) -> (UInt32, UInt64) {
    let message = bytes(submission)
    var ticket: UInt64 = 0
    let status = phi_core_submit_v1(handle, message, message.count, &ticket)
    return (status, ticket)
}

func receiptQuery(_ byte: UInt8) -> Phi_Host_V1_Submission {
    var submission = Phi_Host_V1_Submission()
    submission.receipt.operation = Data(repeating: byte, count: 16)
    return submission
}

func join(_ handle: UInt64) -> Phi_Host_V1_JoinResult {
    var out = PhiBuffer(data: nil, len: 0)
    precondition(phi_core_join_close_v1(handle, waitMs, &out) == PHI_CORE_OK)
    let data = take(&out)
    precondition(!data.isEmpty, "the worker did not end")
    return try! Phi_Host_V1_JoinResult(serializedBytes: data)
}

// 3. Mount an empty account, run work in order, close it cleanly.
let account = temporaryAccount()
let handle = open(account, noLegacySource: true)
let mounted = next(handle)
guard case .mountReady(let ready) = mounted else { fatalError("mount not ready: \(mounted)") }
precondition(ready.store.count == 16 && ready.revision == 0)

var execute = Phi_Host_V1_Submission()
execute.execute.operation = Data(repeating: 1, count: 16)
execute.execute.store = ready.store
execute.execute.command.setDefaultSpace.space = "missing"
let (firstStatus, first) = submit(handle, receiptQuery(1))
let (secondStatus, second) = submit(handle, execute)
let (thirdStatus, third) = submit(handle, receiptQuery(1))
precondition(firstStatus == PHI_CORE_OK && secondStatus == PHI_CORE_OK && thirdStatus == PHI_CORE_OK)
precondition(first < second && second < third)

guard case .completed(let noReceipt) = next(handle), noReceipt.ticket == first,
    case .receipt(let absent)? = noReceipt.result, !absent.hasOutcome
else { fatalError("expected no receipt first") }
guard case .completed(let answered) = next(handle), answered.ticket == second,
    case .outcome(let outcome)? = answered.result
else { fatalError("expected the command outcome") }
guard case .completed(let stored) = next(handle), stored.ticket == third,
    case .receipt(let receipt)? = stored.result, receipt.hasOutcome, receipt.outcome == outcome
else { fatalError("expected the receipt to equal the outcome") }
// The mount asked for the native list first and served the work meanwhile.
precondition(mountLists == 1)

var cancelled: UInt32 = 7
precondition(phi_core_cancel_v1(handle, 99, &cancelled) == PHI_CORE_OK && cancelled == 0)
var idle = PhiBuffer(data: nil, len: 0)
precondition(phi_core_poll_v1(handle, 0, &idle) == PHI_CORE_OK && idle.data == nil && idle.len == 0)

precondition(phi_core_begin_close_v1(handle, 0) == PHI_CORE_OK)
precondition(submit(handle, receiptQuery(2)).0 == PHI_CORE_RETIRED)
let joined = join(handle)
precondition(joined.report == .clean && joined.undelivered.count == 1)
guard case .closed(let closed)? = joined.undelivered[0].kind, closed.report == .clean,
    !closed.hasError
else { fatalError("expected only the clean close event") }

// The joined handle and zero are dead for every call.
for stale in [handle, 0] {
    var out = PhiBuffer(data: nil, len: 0)
    precondition(submit(stale, receiptQuery(1)).0 == PHI_CORE_INVALID_HANDLE)
    precondition(phi_core_poll_v1(stale, 0, &out) == PHI_CORE_INVALID_HANDLE)
    precondition(phi_core_join_close_v1(stale, 0, &out) == PHI_CORE_INVALID_HANDLE)
    precondition(phi_core_cancel_mount_v1(stale) == PHI_CORE_INVALID_HANDLE)
    precondition(phi_core_begin_close_v1(stale, 0) == PHI_CORE_INVALID_HANDLE)
    precondition(out.data == nil && out.len == 0)
}

// 4. The same store mounts again without the attestation and kept the receipt.
let again = open(account, noLegacySource: false)
guard case .mountReady(let remounted) = next(again), remounted.store == ready.store else {
    fatalError("the store did not mount again")
}
let (_, lookup) = submit(again, receiptQuery(1))
guard case .completed(let kept) = next(again), kept.ticket == lookup,
    case .receipt(let durable)? = kept.result, durable.outcome == outcome
else { fatalError("the receipt did not survive the remount") }

// 4a. The first rows of the empty account, then a command that needs them.
// The host side of the change feed: the families to read again, and the view
// revision of the last command answer.
var staleFamilies = Set<Phi_Host_V1_Family>()
var announcedRevision: Int64 = 0
var answeredRevision: Int64 = 0
// The local IDs that a command creates when it is accepted: a stateless call.
func planned(_ submission: Phi_Host_V1_Submission) -> (UInt32, Phi_Host_V1_PlannedIds?) {
    let message = bytes(submission)
    var out = PhiBuffer(data: nil, len: 0)
    let status = phi_core_planned_ids_v1(message, message.count, &out)
    guard status == PHI_CORE_OK else {
        precondition(out.data == nil && out.len == 0)
        return (status, nil)
    }
    return (status, try! Phi_Host_V1_PlannedIds(serializedBytes: take(&out)))
}
func answer(_ handle: UInt64, _ submission: Phi_Host_V1_Submission) -> Phi_Host_V1_Outcome {
    // Every command of this probe is planned first, without the mount.
    let (plannedStatus, plan) = planned(submission)
    precondition(plannedStatus == PHI_CORE_OK)
    let (status, ticket) = submit(handle, submission)
    precondition(status == PHI_CORE_OK)
    while true {
        switch next(handle) {
        case .changed(let change):
            // A change event comes before the completion of its command.
            precondition(change.revision > announcedRevision && !change.families.isEmpty)
            announcedRevision = change.revision
            for family in change.families { staleFamilies.insert(family.family) }
        case .completed(let done):
            guard done.ticket == ticket, case .outcome(let outcome)? = done.result else {
                fatalError("expected a command outcome")
            }
            answeredRevision = outcome.revision
            precondition(announcedRevision <= answeredRevision)
            // An answer that names created objects names the planned IDs.
            switch outcome.kind {
            case .spaceCreated(let made)?:
                precondition(plan!.kind == .spaceCreated(made))
            case .rulesCreated(let made)?:
                precondition(plan!.kind == .rulesCreated(made))
            case .created(let made)?:
                if case .transferPin? = submission.execute.command.kind {
                    // The rows of a transfer to another owner depend on the store.
                    precondition(plan!.kind == nil)
                } else {
                    precondition(plan!.kind == .created(made))
                }
            case .changed?:
                precondition(plan!.kind == nil)
            default:
                break
            }
            return outcome
        default:
            fatalError("unexpected event while a command ran")
        }
    }
}
func read(_ handle: UInt64, _ family: Phi_Host_V1_Family) -> Phi_Host_V1_Snapshot {
    var submission = Phi_Host_V1_Submission()
    submission.read.family = family
    let (status, ticket) = submit(handle, submission)
    precondition(status == PHI_CORE_OK)
    guard case .completed(let done) = next(handle), done.ticket == ticket,
        case .snapshot(let snapshot)? = done.result
    else { fatalError("expected a snapshot") }
    staleFamilies.remove(family)
    return snapshot
}
func role(_ byte: UInt8) -> Phi_Host_V1_Submission {
    var submission = Phi_Host_V1_Submission()
    submission.execute.operation = Data(repeating: byte, count: 16)
    submission.execute.store = ready.store
    submission.execute.command.setDefaultSpace.space = "default-space"
    return submission
}
guard case .rejected? = answer(again, role(3)).kind else {
    fatalError("an empty store has no default Space to take the role")
}
// Only a command plans IDs: a receipt query and a read are refused.
precondition(planned(receiptQuery(3)).0 == PHI_CORE_INVALID_ARGUMENT)
var reading = Phi_Host_V1_Submission()
reading.read.family = .spaces
precondition(planned(reading).0 == PHI_CORE_INVALID_ARGUMENT)
var firstRows = Phi_Host_V1_Submission()
firstRows.execute.operation = Data(repeating: 4, count: 16)
firstRows.execute.store = ready.store
var native = Phi_Host_V1_NativeProfile()
native.id = "Default"
native.name = "Person 1"
firstRows.execute.command.initializeAccount.profiles = [native]
firstRows.execute.command.initializeAccount.owner = "Default"
firstRows.execute.command.initializeAccount.rootTitle = "Bookmarks"
// The host's capture of the ten ordinary settings: its current values.
func captured(
    _ key: Phi_Host_V1_SettingKey, _ fill: (inout Phi_Host_V1_EditSetting) -> Void
) -> Phi_Host_V1_EditSetting {
    var setting = Phi_Host_V1_EditSetting()
    setting.key = key
    fill(&setting)
    return setting
}
firstRows.execute.command.initializeAccount.preferences = [
    captured(.openNewTabPageOnCmdT) { $0.boolean = true },
    captured(.alwaysShowURLPath) { $0.boolean = false },
    captured(.alwaysShowBookmarkBar) { $0.boolean = false },
    captured(.showBookmarkBarOnNewTabPage) { $0.boolean = true },
    captured(.suppressCloseIncognitoSpaceWarning) { $0.boolean = false },
    captured(.layoutMode) { $0.text = "balanced" },
    captured(.autoPictureInPictureMode) { $0.text = "normal" },
    captured(.appearance) { $0.integer = 0 },
    captured(.theme) { $0.text = "default" },
    captured(.selectionTint) { $0.boolean = true },
    captured(.newTabsAtTop) { $0.boolean = false },
]
// A capture that lacks a setting is no command: refused before the mailbox,
// and nothing is written.
var partial = firstRows
partial.execute.command.initializeAccount.preferences.removeLast()
precondition(submit(again, partial).0 == PHI_CORE_INVALID_ARGUMENT)
var owned = firstRows
owned.execute.command.initializeAccount.preferences.append(captured(.pinScope) { $0.text = "app" })
precondition(submit(again, owned).0 == PHI_CORE_INVALID_ARGUMENT)
let initialized = answer(again, firstRows)
guard case .changed? = initialized.kind, initialized.revision == 1 else {
    fatalError("the first rows were not written: \(initialized)")
}
if case .rejected? = answer(again, role(5)).kind {
    fatalError("the default Space exists now and must take the role")
}
// A second first-rows command finds rows and is rejected with INVALID_STATE.
firstRows.execute.operation = Data(repeating: 6, count: 16)
guard case .rejected(let twice)? = answer(again, firstRows).kind, twice.code == .invalidState else {
    fatalError("a store with rows must refuse the first rows")
}
// An identifier that cannot name a Profile is refused before the mailbox.
var unnamed = firstRows
unnamed.execute.command.initializeAccount.owner = ""
precondition(submit(again, unnamed).0 == PHI_CORE_INVALID_ARGUMENT)

// 4b. Space and setting commands on the new rows.
func command(_ byte: UInt8, _ fill: (inout Phi_Host_V1_Command) -> Void) -> Phi_Host_V1_Submission {
    var submission = Phi_Host_V1_Submission()
    submission.execute.operation = Data(repeating: byte, count: 16)
    submission.execute.store = ready.store
    fill(&submission.execute.command)
    return submission
}
let created = answer(again, command(7) {
    $0.createSpace.profile = "Default"
    $0.createSpace.name = "Work"
    $0.createSpace.colorHex = "#123456"
    $0.createSpace.iconName = "phi:work"
    $0.createSpace.rootTitle = "Bookmarks"
    $0.createSpace.after = "default-space"
})
guard case .spaceCreated(let work)? = created.kind, !work.id.isEmpty, !work.root.isEmpty,
    work.id != work.root
else { fatalError("the Space was not created: \(created)") }
for (byte, fill): (UInt8, (inout Phi_Host_V1_Command) -> Void) in [
    (8, { $0.editSpace.space = "default-space"; $0.editSpace.name = "Home" }),
    (9, { $0.reorderSpaces.spaces = [work.id, "default-space"] }),
    (10, { $0.editSpaceOpacity.space = work.id; $0.editSpaceOpacity.light.set = 0.5 }),
    (11, { $0.setSpacePresentation.space = work.id; $0.setSpacePresentation.pureThemeSlider = 40 }),
    (12, { $0.setSpaceTheme.space = work.id; $0.setSpaceTheme.pinned.theme = "ocean"
           $0.setSpaceTheme.pinned.resolvedColorHex = "#0A84FF" }),
] {
    let outcome = answer(again, command(byte, fill))
    guard case .changed? = outcome.kind else {
        fatalError("command \(byte) did not change the store: \(String(describing: outcome.kind))")
    }
}
// The first rows made a register for every ordinary setting, so an edit lands.
guard case .changed? = answer(again, command(13) {
    $0.editSetting.key = .alwaysShowURLPath
    $0.editSetting.boolean = true
}).kind
else { fatalError("the setting edit did not land") }
// A value that the key does not accept is the Store's rejection.
guard case .rejected(let unfit)? = answer(again, command(16) {
    $0.editSetting.key = .layoutMode
    $0.editSetting.text = "wide"
}).kind, unfit.code == .invalidSetting
else { fatalError("expected INVALID_SETTING for a value outside the key's set") }
// The role key has its own command, so the Store rejects it here.
guard case .rejected(let roleKey)? = answer(again, command(14) {
    $0.editSetting.key = .defaultSpaceRole
    $0.editSetting.text = "default-space"
}).kind, roleKey.code == .invalidState
else { fatalError("the role key must be rejected for EditSetting") }
// A number that is not finite is refused before the mailbox.
precondition(submit(again, command(15) {
    $0.setSpacePresentation.space = work.id
    $0.setSpacePresentation.overlayDarkSaturation = .nan
}).0 == PHI_CORE_INVALID_ARGUMENT)

// 4c. Bookmark commands under the default root of the first rows.
var defaultOwner = Phi_Host_V1_SpaceOwner()
defaultOwner.profile = "Default"
defaultOwner.space.defaultSpace = Phi_Host_V1_Empty()
var intoRoot = Phi_Host_V1_BookmarkDestination()
intoRoot.owner = defaultOwner
intoRoot.useRoot = Phi_Host_V1_Empty()
func createdID(_ outcome: Phi_Host_V1_Outcome) -> String {
    guard case .created(let ids)? = outcome.kind, ids.ids.count == 1 else {
        fatalError("expected one created row: \(String(describing: outcome.kind))")
    }
    return ids.ids[0]
}
let folder = createdID(answer(again, command(20) {
    $0.createFolder.title = "Reading"
    $0.createFolder.destination = intoRoot
}))
var intoFolder = intoRoot
intoFolder.folder = folder
let bookmark = createdID(answer(again, command(21) {
    $0.createBookmark.url.userText = "example.com"
    $0.createBookmark.emptyTitle = .useURL
    $0.createBookmark.destination = intoFolder
}))
precondition(bookmark != folder)
for (byte, fill): (UInt8, (inout Phi_Host_V1_Command) -> Void) in [
    (22, { $0.renameBookmark.id = bookmark; $0.renameBookmark.owner = defaultOwner
           $0.renameBookmark.title = "Example"; $0.renameBookmark.emptyTitle = .preserve }),
    (23, { $0.editBookmark.id = bookmark; $0.editBookmark.owner = defaultOwner
           $0.editBookmark.url.serialized = "https://example.org/"
           $0.editBookmark.emptyTitle = .preserve }),
    (24, { $0.moveBookmarks.ids = [bookmark]; $0.moveBookmarks.source = defaultOwner
           $0.moveBookmarks.destination = intoRoot; $0.moveBookmarks.index = 0 }),
    (25, { $0.moveBookmarkSelection.gesture = .selection; $0.moveBookmarkSelection.ids = [bookmark]
           $0.moveBookmarkSelection.sourceProfile = "Default"
           $0.moveBookmarkSelection.sourceSpace.defaultSpace = Phi_Host_V1_Empty()
           $0.moveBookmarkSelection.destination = intoFolder }),
    (26, { $0.deleteBookmarks.ids = [folder]; $0.deleteBookmarks.owner = defaultOwner }),
] {
    let outcome = answer(again, command(byte, fill))
    guard case .changed? = outcome.kind else {
        fatalError("bookmark command \(byte) did not change the store: \(String(describing: outcome.kind))")
    }
}
// The deleted folder took the bookmark with it, so a rename finds no row.
guard case .rejected(let gone)? = answer(again, command(27) {
    $0.renameBookmark.id = bookmark; $0.renameBookmark.owner = defaultOwner
    $0.renameBookmark.title = "Late"; $0.renameBookmark.emptyTitle = .preserve
}).kind, gone.code == .notFound
else { fatalError("the bookmark of a deleted folder must be gone") }
// A destination without a stated parent is refused; it is never the root.
var unstated = Phi_Host_V1_BookmarkDestination()
unstated.owner = defaultOwner
precondition(submit(again, command(28) {
    $0.createFolder.title = "Nowhere"
    $0.createFolder.destination = unstated
}).0 == PHI_CORE_INVALID_ARGUMENT)

// 4d. URL rules, Pins and the Pin scope. A store without a scope register is
// in the native default scope, Profile, at generation zero.
func changed(_ byte: UInt8, _ fill: (inout Phi_Host_V1_Command) -> Void) {
    let outcome = answer(again, command(byte, fill))
    guard case .changed? = outcome.kind else {
        fatalError("command \(byte) did not change the store: \(String(describing: outcome.kind))")
    }
}
guard case .rulesCreated(let rules)? = answer(again, command(30) {
    var create = Phi_Host_V1_RuleCreate()
    create.content.host = "example.com"
    create.target.defaultSpace = Phi_Host_V1_Empty()
    $0.editRules.creates = [create]
}).kind, rules.ids.count == 1
else { fatalError("the rule was not created") }
changed(31) {
    var edit = Phi_Host_V1_RuleEdit()
    edit.id = rules.ids[0]
    edit.target.kiosk = Phi_Host_V1_Empty()
    $0.editRules.edits = [edit]
}
changed(32) { $0.editRules.deletes = [rules.ids[0]] }

var inProfile = Phi_Host_V1_PinOwner()
inProfile.profile = "Default"
var inApp = Phi_Host_V1_PinOwner()
inApp.app = Phi_Host_V1_Empty()
func pair(_ owner: Phi_Host_V1_PinOwner) -> (inout Phi_Host_V1_Command) -> Void {
    return {
        var first = Phi_Host_V1_NewPin()
        first.title = "A"; first.url.userText = "a.test"; first.partner = 1
        var second = Phi_Host_V1_NewPin()
        second.title = "B"; second.url.userText = "b.test"; second.partner = 0
        $0.createPins.owner = owner
        $0.createPins.entries = [first, second]
    }
}
// The scope is Profile, so the App is not an owner now.
guard case .rejected(let foreign)? = answer(again, command(33, pair(inApp))).kind,
    foreign.code == .wrongOwner
else { fatalError("an App Pin must be refused under the Profile scope") }
guard case .created(let pins)? = answer(again, command(34, pair(inProfile))).kind,
    pins.ids.count == 2
else { fatalError("the split pair was not created") }
changed(35) {
    $0.editPin.id = pins.ids[0]; $0.editPin.owner = inProfile; $0.editPin.title = "Renamed"
}
changed(36) {
    $0.setPinSplit.id = pins.ids[0]; $0.setPinSplit.owner = inProfile
    $0.setPinSplit.unsplit = Phi_Host_V1_Empty()
}
changed(37) {
    $0.transferPin.id = pins.ids[0]; $0.transferPin.source = inProfile
    $0.transferPin.target = inProfile; $0.transferPin.index = 2
    $0.transferPin.indexIncludesSource = true
}
changed(38) { $0.deletePin.id = pins.ids[1]; $0.deletePin.owner = inProfile }
// A split that is not stated is refused; it never unlinks a Pin.
precondition(submit(again, command(39) {
    $0.setPinSplit.id = pins.ids[0]; $0.setPinSplit.owner = inProfile
}).0 == PHI_CORE_INVALID_ARGUMENT)
// A scope request from a scope that is not the current one is stale.
guard case .rejected(let stale)? = answer(again, command(40) {
    $0.changePinScope.source = .app; $0.changePinScope.target = .space
}).kind, stale.code == .staleScope
else { fatalError("a request from another scope must be stale") }
let requested = answer(again, command(41) {
    $0.changePinScope.source = .profile; $0.changePinScope.target = .space
})
guard case .pinScopeRequested(let intent)? = requested.kind, intent.source == .profile,
    intent.target == .space
else { fatalError("the scope was not requested: \(String(describing: requested.kind))") }
precondition(intent.generation == 0)
// The Pin scope follower applies a desired choice at the next turn of the
// worker when nothing holds it back, as here (a store that does not sync);
// the host is told the Pins family. A choice that stays pending, its read
// and its cancellation are shown by the runtime witness
// `a_choice_stays_pending_while_a_pin_commit_waits_and_can_be_cancelled`
// (a Pin commit that waits for the service holds it back), which this probe
// cannot set up.
// Since ABI 1.35 the change is followed by the operation of the application,
// under which the host reads the Pin IDs that the conversion changed.
@discardableResult
func followed() -> Data {
    switch next(again) {
    case .changed(let change):
        precondition(change.revision > announcedRevision)
        precondition(change.families.map(\.family) == [.pins])
        announcedRevision = change.revision
        staleFamilies.insert(.pins)
    default:
        fatalError("the follower did not apply the choice")
    }
    guard case .pinScopeApplied(let applied) = next(again),
        applied.revision == announcedRevision, applied.operation.count == 16
    else { fatalError("the follower did not name its application") }
    return applied.operation
}
func idChanges(_ operation: Data) -> Phi_Host_V1_PinIdChanges {
    var submission = Phi_Host_V1_Submission()
    submission.readPinIDChanges.operation = operation
    let (status, ticket) = submit(again, submission)
    precondition(status == PHI_CORE_OK)
    guard case .completed(let done) = next(again), done.ticket == ticket,
        case .pinIDChanges(let changes)? = done.result
    else { fatalError("expected the Pin ID changes") }
    return changes
}
let narrowing = followed()
// A Pin command of the scope and generation before is stale.
guard case .rejected(let before)? = answer(again, command(42) {
    $0.deletePin.id = pins.ids[0]; $0.deletePin.owner = inProfile
}).kind, before.code == .staleScope
else { fatalError("a Pin command of the scope before must be stale") }
// A cancellation of a choice that the follower applied is stale: only the
// current pending choice can be cancelled.
guard case .rejected(let late)? = answer(again, command(43) {
    $0.cancelPinScope.transition = Data(repeating: 41, count: 16)
    $0.cancelPinScope.desiredRevision = requested.revision
}).kind, late.code == .staleRevision
else { fatalError("a cancellation of an applied choice must be stale") }
// The applied choice advanced the scope generation. No answer reports it: a
// host reads it from the read model (plan W5). A choice back to the Profile
// scope under that generation is taken and applied too.
var converted = read(again, .pins)
precondition(converted.pins.scope == .space && converted.pins.scopeGeneration == 1)
// The Profile's Pin is in each of its two Spaces now.
precondition(!converted.pins.hasPending && converted.pins.pins.count == 2)
// A narrowing: the one old ID has one new ID in each Space.
let narrowed = idChanges(narrowing)
precondition(narrowed.converted && narrowed.owners.count == 2)
precondition(narrowed.owners.allSatisfy { $0.changes.count == 1 && $0.changes[0].oldID == pins.ids[0] })
precondition(Set(narrowed.owners.map { $0.changes[0].newID }) == Set(converted.pins.pins.map(\.id)))
// The command that requested the scope converted nothing under its own
// operation.
precondition(!idChanges(Data(repeating: 41, count: 16)).converted)
guard case .pinScopeRequested? = answer(again, command(44) {
    $0.changePinScope.source = .space; $0.changePinScope.target = .profile
    $0.changePinScope.generation = 1
}).kind else { fatalError("the scope back was not requested") }
let widening = followed()
let copies = converted.pins.pins.map(\.id)
converted = read(again, .pins)
precondition(converted.pins.scope == .profile && converted.pins.scopeGeneration == 2)
precondition(converted.pins.pins.count == 1 && converted.pins.pins[0].owner == inProfile)
// A widening: the two copies' IDs map to the one new ID.
let widened = idChanges(widening)
precondition(widened.converted && widened.owners.count == 1 && widened.owners[0].owner == inProfile)
precondition(widened.owners[0].changes.map(\.oldID).sorted() == copies.sorted())
precondition(widened.owners[0].changes.allSatisfy { $0.newID == converted.pins.pins[0].id })
changed(45) {
    $0.deletePin.id = converted.pins.pins[0].id; $0.deletePin.owner = inProfile
    $0.deletePin.scopeGeneration = 2
}

// 4e. The read model. The commands above named both families; the snapshots
// are the cache of a host and carry the revision of the last answer.
precondition(staleFamilies == [.profiles, .spaces, .pins, .bookmarks, .rules, .settings])
// The Settings family: the eleven captured values in key order, with the edit
// of 4b. The Pin scope and the default Space role are not rows of it.
let settingsNow = read(again, .settings)
precondition(settingsNow.revision == answeredRevision)
precondition(settingsNow.settings.settings.map(\.key) == [
    .openNewTabPageOnCmdT, .alwaysShowURLPath, .alwaysShowBookmarkBar,
    .showBookmarkBarOnNewTabPage, .suppressCloseIncognitoSpaceWarning, .layoutMode,
    .autoPictureInPictureMode, .appearance, .theme, .selectionTint, .newTabsAtTop,
])
precondition(settingsNow.settings.settings[1].value == .boolean(true))
precondition(settingsNow.settings.settings[5].value == .text("balanced"))
precondition(settingsNow.settings.settings[7].value == .integer(0))
let profilesNow = read(again, .profiles)
precondition(profilesNow.store == ready.store && profilesNow.revision == answeredRevision)
precondition(profilesNow.profiles.profiles.map(\.id) == ["Default"])
precondition(profilesNow.profiles.profiles[0].displayName == "Person 1")
precondition(profilesNow.profiles.profiles[0].available)
// The Pins family reports the scope and the generation that 4d left behind,
// which no command answer carried.
var pinsNow = read(again, .pins)
precondition(pinsNow.pins.scope == .profile && pinsNow.pins.scopeGeneration == 2)
precondition(!pinsNow.pins.hasPending && pinsNow.pins.pins.isEmpty)
var strip = read(again, .spaces)
precondition(strip.revision == answeredRevision && staleFamilies == [.bookmarks, .rules])
// The bookmark trees: the two roots that the first rows and the new Space
// made. Section 4c deleted its folder with the bookmark inside.
var shelf = read(again, .bookmarks)
precondition(shelf.bookmarks.bookmarks.count == 2)
precondition(shelf.bookmarks.bookmarks.allSatisfy { $0.folder && !$0.hasParent })
precondition(shelf.bookmarks.bookmarks[0].owner == defaultOwner)
precondition(shelf.bookmarks.bookmarks[1].owner.space.space == work.id)
// The rule of 4d was deleted, and a deleted rule is never listed.
precondition(read(again, .rules).rules.rules.isEmpty && staleFamilies.isEmpty)
precondition(strip.spaces.spaces.map(\.name) == ["Work", "Home"])
precondition(strip.spaces.spaces.map(\.id) == [work.id, "default-space"])
precondition(strip.spaces.spaces.allSatisfy { $0.profile == "Default" && $0.profileAvailable })
precondition(strip.spaces.defaultSpace == "default-space")
// The appearance that the opacity, slider and theme commands of 4b stored.
let look = strip.spaces.spaces[0].appearance
precondition(strip.spaces.spaces[0].hasAppearance && !strip.spaces.spaces[1].hasAppearance)
precondition(look.theme == "ocean" && strip.spaces.spaces[0].colorHex == "#0A84FF")
precondition(look.opacityLight == 0.5 && !look.hasOpacityDark)
precondition(look.pureThemeSlider == 40 && !look.hasOverlayLightSaturation && !look.hasPalette)
// A bookmark command names the Bookmarks family only, and the cache follows.
let later = createdID(answer(again, command(60) {
    $0.createFolder.title = "Later"
    $0.createFolder.destination = intoRoot
}))
precondition(staleFamilies == [.bookmarks])
shelf = read(again, .bookmarks)
precondition(shelf.revision == answeredRevision)
precondition(shelf.bookmarks.bookmarks.map(\.title) == ["Bookmarks", "Later", "Bookmarks"])
precondition(shelf.bookmarks.bookmarks[1].id == later)
precondition(shelf.bookmarks.bookmarks[1].parent == shelf.bookmarks.bookmarks[0].id)
// A rule batch names the Rules family, and the list shows the live rule.
guard case .rulesCreated(let kept)? = answer(again, command(65) {
    var create = Phi_Host_V1_RuleCreate()
    create.content.host = "example.org"
    create.content.ask = true
    create.target.space = work.id
    $0.editRules.creates = [create]
}).kind else { fatalError("the rule was not created") }
precondition(staleFamilies == [.rules])
let routing = read(again, .rules)
precondition(routing.rules.rules.map(\.id) == kept.ids)
precondition(routing.rules.rules[0].host == "example.org" && routing.rules.rules[0].ask)
precondition(routing.rules.rules[0].target.space == work.id)
// A Space edit names the Spaces family only, and the cache follows.
changed(61) { $0.editSpace.space = work.id; $0.editSpace.name = "Office" }
precondition(staleFamilies == [.spaces] && announcedRevision == answeredRevision)
strip = read(again, .spaces)
precondition(strip.revision == answeredRevision)
precondition(strip.spaces.spaces.map(\.name) == ["Office", "Home"])
changed(62) { $0.setDefaultSpace.space = work.id }
precondition(read(again, .spaces).spaces.defaultSpace == work.id)
// The generation that the Pins family reported admits a new split pair.
guard case .created(let twins)? = answer(again, command(63) {
    pair(inProfile)(&$0)
    $0.createPins.scopeGeneration = pinsNow.pins.scopeGeneration
}).kind, twins.ids.count == 2
else { fatalError("the pair was not created under the read generation") }
precondition(staleFamilies == [.pins])
pinsNow = read(again, .pins)
precondition(pinsNow.revision == answeredRevision)
precondition(pinsNow.pins.pins.map(\.id) == twins.ids)
precondition(pinsNow.pins.pins.map(\.title) == ["A", "B"])
precondition(pinsNow.pins.pins[0].partner == twins.ids[1] && pinsNow.pins.pins[1].partner == twins.ids[0])
precondition(pinsNow.pins.pins.allSatisfy { $0.owner.profile == "Default" })
// A scope request under the generation that the Pins family reported is
// taken, and the follower applies it: the pair moves to a Space, and no
// choice is left pending. (A pending choice in the read model, with what
// Apply and Cancel must name, is shown by the runtime witness named in 4d.)
let asked = answer(again, command(64) {
    $0.changePinScope.source = .profile; $0.changePinScope.target = .space
    $0.changePinScope.generation = pinsNow.pins.scopeGeneration
})
guard case .pinScopeRequested? = asked.kind else { fatalError("the scope was not requested") }
followed()
pinsNow = read(again, .pins)
precondition(pinsNow.pins.scope == .space && pinsNow.pins.scopeGeneration == 3)
// Each of the Profile's two Spaces holds a copy of the pair.
precondition(!pinsNow.pins.hasPending && pinsNow.pins.pins.map(\.title) == ["A", "B", "A", "B"])
precondition(pinsNow.pins.pins.allSatisfy {
    if case .space(let owner)? = $0.owner.kind { return owner.profile == "Default" }
    return false
})
// A read without a family is refused before the mailbox.
var unspecified = Phi_Host_V1_Submission()
unspecified.read = Phi_Host_V1_ReadSnapshot()
precondition(submit(again, unspecified).0 == PHI_CORE_INVALID_ARGUMENT)

// 4f. The deletion of a Space: two effects of the host, then the rows go.
func completeEffect(_ handle: UInt64, _ completion: Phi_Host_V1_EffectCompletion) -> UInt32 {
    let message = bytes(completion)
    return phi_core_complete_effect_v1(handle, message, message.count)
}
func nextEffect(_ handle: UInt64) -> Phi_Host_V1_Effect {
    while true {
        switch next(handle) {
        case .changed(let change):
            precondition(change.revision > announcedRevision)
            announcedRevision = change.revision
            for family in change.families { staleFamilies.insert(family.family) }
        case .effect(let effect):
            return effect
        default:
            fatalError("expected an effect")
        }
    }
}
var removal = Phi_Host_V1_Submission()
removal.deleteSpace.operation = Data(repeating: 70, count: 16)
removal.deleteSpace.store = ready.store
removal.deleteSpace.space = work.id
// A deletion plans no IDs: it is not a command.
precondition(planned(removal).0 == PHI_CORE_INVALID_ARGUMENT)
let (removalStatus, removalTicket) = submit(again, removal)
precondition(removalStatus == PHI_CORE_OK)
let observeEffect = nextEffect(again)
precondition(observeEffect.observeSpace.space == work.id && observeEffect.token.serial > 0)
var presentAnswer = Phi_Host_V1_EffectCompletion()
presentAnswer.token = observeEffect.token
presentAnswer.spaceObserved.present.space = work.id
// An answer of another kind leaves the effect waiting; a token of another
// mount names nothing; an effect is answered once.
var wrongKindAnswer = Phi_Host_V1_EffectCompletion()
wrongKindAnswer.token = observeEffect.token
wrongKindAnswer.spaceHidden.outcome = .hidden
precondition(completeEffect(again, wrongKindAnswer) == PHI_CORE_INVALID_ARGUMENT)
// Neither an answer of the unlock, a native Profile list nor a device key
// answers it.
var httpAnswer = Phi_Host_V1_EffectCompletion()
httpAnswer.token = observeEffect.token
httpAnswer.http.noResponse = Phi_Host_V1_Empty()
precondition(completeEffect(again, httpAnswer) == PHI_CORE_INVALID_ARGUMENT)
var listAnswer = Phi_Host_V1_EffectCompletion()
listAnswer.token = observeEffect.token
listAnswer.profiles.observed = Phi_Host_V1_NativeProfiles()
precondition(completeEffect(again, listAnswer) == PHI_CORE_INVALID_ARGUMENT)
let probeKey = [UInt8](repeating: 7, count: 32)
precondition(
    phi_core_complete_effect_secret_v1(
        again, observeEffect.token.mount, observeEffect.token.serial, probeKey, probeKey.count)
        == PHI_CORE_INVALID_ARGUMENT)
precondition(
    phi_core_complete_effect_secret_v1(
        again, observeEffect.token.mount, observeEffect.token.serial + 100, probeKey, probeKey.count)
        == PHI_CORE_UNKNOWN_EFFECT)
precondition(
    phi_core_complete_effect_secret_v1(
        again, observeEffect.token.mount, observeEffect.token.serial, probeKey, 31)
        == PHI_CORE_INVALID_ARGUMENT)
var foreignAnswer = presentAnswer
foreignAnswer.token.mount += 1
precondition(completeEffect(again, foreignAnswer) == PHI_CORE_UNKNOWN_EFFECT)
precondition(completeEffect(again, presentAnswer) == PHI_CORE_OK)
precondition(completeEffect(again, presentAnswer) == PHI_CORE_UNKNOWN_EFFECT)
let hideEffect = nextEffect(again)
precondition(hideEffect.hideSpace.space == work.id && hideEffect.hideSpace.profile == "Default")
precondition(hideEffect.hideSpace.operation == removal.deleteSpace.operation && !hideEffect.hideSpace.lookup)
// Nothing is deleted before the host answers.
precondition(read(again, .spaces).spaces.spaces.map(\.id) == [work.id, "default-space"])
staleFamilies.removeAll()
var hiddenAnswer = Phi_Host_V1_EffectCompletion()
hiddenAnswer.token = hideEffect.token
hiddenAnswer.spaceHidden.outcome = .hidden
precondition(completeEffect(again, hiddenAnswer) == PHI_CORE_OK)
var spaceRemoval: Phi_Host_V1_SpaceDeletion?
while spaceRemoval == nil {
    switch next(again) {
    case .changed(let change):
        announcedRevision = change.revision
        for family in change.families { staleFamilies.insert(family.family) }
    case .completed(let done):
        guard done.ticket == removalTicket, case .spaceDeletion(let ended)? = done.result else {
            fatalError("expected the end of the deletion")
        }
        spaceRemoval = ended
    default:
        fatalError("unexpected event while a Space was deleted")
    }
}
precondition(spaceRemoval!.state == .deleted && spaceRemoval!.revision == announcedRevision)
precondition(staleFamilies.isSuperset(of: [.spaces, .bookmarks]))
precondition(read(again, .spaces).spaces.spaces.map(\.id) == ["default-space"])
// The tree of the Space left with it.
precondition(read(again, .bookmarks).bookmarks.bookmarks.allSatisfy { $0.owner.space.space != work.id })
// A handle of zero and a dead token are refused before anything is read.
precondition(completeEffect(0, hiddenAnswer) == PHI_CORE_INVALID_HANDLE)
precondition(completeEffect(again, hiddenAnswer) == PHI_CORE_UNKNOWN_EFFECT)

// 4g. The unlock of sync on an account that never joined: no unlock runs, and
// nothing is asked of the host.
var unlock = Phi_Host_V1_Submission()
unlock.unlockSync.store = ready.store
precondition(planned(unlock).0 == PHI_CORE_INVALID_ARGUMENT)
let (unlockStatus, unlockTicket) = submit(again, unlock)
precondition(unlockStatus == PHI_CORE_OK)
guard case .completed(let unlocked) = next(again), unlocked.ticket == unlockTicket,
    case .syncUnlock(let unlockAnswer)? = unlocked.result, unlockAnswer.start == .notEnrolled
else { fatalError("expected that nothing is enrolled") }
var foreignStore = unlock
foreignStore.unlockSync.store = Data(repeating: 9, count: 15)
precondition(submit(again, foreignStore).0 == PHI_CORE_INVALID_ARGUMENT)

// 4h. A request for a round on the same account: no unlock is ready, so it is
// not kept. A request that does not say why the host asks is refused.
var round = Phi_Host_V1_Submission()
round.requestSync.store = ready.store
precondition(submit(again, round).0 == PHI_CORE_INVALID_ARGUMENT)
round.requestSync.demand = .user
precondition(planned(round).0 == PHI_CORE_INVALID_ARGUMENT)
let (roundStatus, roundTicket) = submit(again, round)
precondition(roundStatus == PHI_CORE_OK)
guard case .completed(let requested) = next(again), requested.ticket == roundTicket,
    case .syncRequested(let roundAnswer)? = requested.result, roundAnswer.outcome == .notReady
else { fatalError("expected that no round can run") }

// 4i. The confirmation of a recovery code on the same account. It is no work
// without its code; with a code and no keys that wait it confirms nothing,
// and no secret waits under its ticket. Only this kind travels with a secret.
var confirmation = Phi_Host_V1_Submission()
confirmation.confirmRecovery.store = ready.store
precondition(submit(again, confirmation).0 == PHI_CORE_INVALID_ARGUMENT)
precondition(planned(confirmation).0 == PHI_CORE_INVALID_ARGUMENT)
let typed = Array("ABCDE-FGHJK".utf8)
let confirmationBytes = bytes(confirmation)
var confirmationTicket: UInt64 = 0
precondition(
    phi_core_submit_secret_v1(
        again, confirmationBytes, confirmationBytes.count, typed, typed.count, &confirmationTicket)
        == PHI_CORE_OK)
guard case .completed(let unconfirmed) = next(again), unconfirmed.ticket == confirmationTicket,
    case .recovery(let recoveryAnswer)? = unconfirmed.result,
    recoveryAnswer.outcome == .nothingToConfirm
else { fatalError("expected that no keys wait for a code") }
var secret = PhiSecretBuffer(data: nil, len: 0)
precondition(phi_core_take_secret_v1(again, confirmationTicket, &secret) == PHI_CORE_OK)
precondition(secret.data == nil && secret.len == 0)
phi_core_secret_buffer_free_v1(&secret)
let unlockBytes = bytes(unlock)
var refusedTicket: UInt64 = 0
precondition(
    phi_core_submit_secret_v1(
        again, unlockBytes, unlockBytes.count, typed, typed.count, &refusedTicket)
        == PHI_CORE_INVALID_ARGUMENT)
precondition(refusedTicket == 0)

// 4j. The registration of the device on the same account: the device created
// no keys of the account, so it has nothing to register. A name with a NUL
// is refused at the call.
var registration = Phi_Host_V1_Submission()
registration.registerDevice.store = ready.store
registration.registerDevice.name = "M\u{0}c"
registration.registerDevice.platform = "macos"
precondition(submit(again, registration).0 == PHI_CORE_INVALID_ARGUMENT)
registration.registerDevice.name = "Synthetic Mac"
precondition(planned(registration).0 == PHI_CORE_INVALID_ARGUMENT)
let (registrationStatus, registrationTicket) = submit(again, registration)
precondition(registrationStatus == PHI_CORE_OK)
guard case .completed(let unregistered) = next(again), unregistered.ticket == registrationTicket,
    case .deviceRegistration(let registrationAnswer)? = unregistered.result,
    registrationAnswer.outcome == .nothingToRegister
else { fatalError("expected that the device has nothing to register") }

// 4k. The review of a pairing on the same account: this mount has not
// checked the device, so the review asks for the registration first.
var pairingReview = Phi_Host_V1_Submission()
pairingReview.reviewPairing.store = ready.store
precondition(planned(pairingReview).0 == PHI_CORE_INVALID_ARGUMENT)
let (reviewStatus, reviewTicket) = submit(again, pairingReview)
precondition(reviewStatus == PHI_CORE_OK)
guard case .completed(let unchecked) = next(again), unchecked.ticket == reviewTicket,
    case .pairingReview(let reviewAnswer)? = unchecked.result,
    reviewAnswer.state == .registerDevice
else { fatalError("expected that the pairing asks for the registration of the device") }

// 4l. A join with the recovery code on the same account. It is no work
// without its code. With one, the core asks the host to read or create the
// device key; a host that keeps none ends the join.
var joining = Phi_Host_V1_Submission()
joining.joinWithRecovery.store = ready.store
joining.joinWithRecovery.name = "Synthetic Mac"
joining.joinWithRecovery.platform = "macos"
precondition(submit(again, joining).0 == PHI_CORE_INVALID_ARGUMENT)
precondition(planned(joining).0 == PHI_CORE_INVALID_ARGUMENT)
let joiningBytes = bytes(joining)
var joiningTicket: UInt64 = 0
precondition(
    phi_core_submit_secret_v1(
        again, joiningBytes, joiningBytes.count, typed, typed.count, &joiningTicket)
        == PHI_CORE_OK)
let keyEffect = nextEffect(again)
guard case .createDeviceKey? = keyEffect.kind else {
    fatalError("expected the request for a device key")
}
var noKey = Phi_Host_V1_EffectCompletion()
noKey.token = keyEffect.token
noKey.deviceKeyMissing = Phi_Host_V1_Empty()
precondition(completeEffect(again, noKey) == PHI_CORE_OK)
guard case .completed(let unjoined) = next(again), unjoined.ticket == joiningTicket,
    case .join(let joinAnswer)? = unjoined.result, joinAnswer.outcome == .deviceKeyMissing
else { fatalError("expected that a host without a device key cannot join") }
// A host whose secret store cannot be read now (ABI 1.67) has its own answer.
var lockedTicket: UInt64 = 0
precondition(
    phi_core_submit_secret_v1(
        again, joiningBytes, joiningBytes.count, typed, typed.count, &lockedTicket)
        == PHI_CORE_OK)
let lockedEffect = nextEffect(again)
guard case .createDeviceKey? = lockedEffect.kind else {
    fatalError("expected the request for a device key")
}
var locked = Phi_Host_V1_EffectCompletion()
locked.token = lockedEffect.token
locked.deviceKeyUnavailable = Phi_Host_V1_Empty()
precondition(completeEffect(again, locked) == PHI_CORE_OK)
guard case .completed(let lockedOut) = next(again), lockedOut.ticket == lockedTicket,
    case .join(let lockedAnswer)? = lockedOut.result,
    lockedAnswer.outcome == .deviceKeyUnavailable
else { fatalError("expected that a host whose secret store is locked cannot join now") }

precondition(phi_core_begin_close_v1(again, 0) == PHI_CORE_OK)
precondition(join(again).report == .clean)
precondition(completeEffect(again, hiddenAnswer) == PHI_CORE_INVALID_HANDLE)
try! FileManager.default.removeItem(at: account)

// 5. A mount that is not admitted says why.
let empty = temporaryAccount()
let refused = open(empty, noLegacySource: false)
guard case .mountUnavailable(let unavailable) = next(refused),
    unavailable.failure == .notActivated, !unavailable.hasStore
else { fatalError("expected a mount that is not activated") }
guard case .closed(let ended) = next(refused), ended.report == .notMounted else {
    fatalError("expected the not-mounted close")
}
precondition(join(refused).report == .notMounted)
try! FileManager.default.removeItem(at: empty)

// 6. Malformed and incomplete messages are refused with distinct statuses.
var unused: UInt64 = 0
// Field 2047, which no message of the host schema has.
let unknownField: [UInt8] = [0xF8, 0x7F, 0x01]
precondition(phi_core_open_v1(unknownField, unknownField.count, &unused) == PHI_CORE_INVALID_PAYLOAD)
precondition(phi_core_open_v1(nil, 0, &unused) == PHI_CORE_INVALID_ARGUMENT)
precondition(unused == 0)

print(
    "Swift runtime ABI: 564 reference cases through generated types, the detail of a refused build, the dispositions of a build, mount, ordered work, receipts, clean close, remount, planned IDs equal to the answers, a Space deleted through two effects, the unlock of an account that never joined, a request for a round that is not kept, the refusals of the secret call, a recovery code that confirms nothing, a device that has nothing to register, a pairing that asks for the registration a join that a host without a device key cannot begin and one that a host with a locked secret store cannot begin now, first rows of an empty account with its setting registers, Space, setting, bookmark, rule, Pin and Pin-scope commands with the follower's applications and their Pin ID changes, the change feed with Profile, Space, Pin, bookmark, rule and setting snapshots, refused mount and argument errors passed"
)
