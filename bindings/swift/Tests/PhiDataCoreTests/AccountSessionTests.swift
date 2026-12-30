import CryptoKit
import Foundation
import XCTest

@testable import PhiDataCore

/// Synthetic accounts in temporary directories only. No user data, no network.
/// The effects that a handler saw, in order.
private final class Effects: @unchecked Sendable {
    private let lock = NSLock()
    private var seen: [Phi_Host_V1_Effect] = []
    func add(_ effect: Phi_Host_V1_Effect) {
        lock.withLock { seen.append(effect) }
    }
    var all: [Phi_Host_V1_Effect] {
        lock.withLock { seen }
    }
}

/// A synthetic key service for one account: it keeps what the core's creates
/// and its registration gave it, and answers reads from that. It creates each
/// thing once.
private final class KeyService: @unchecked Sendable {
    private let lock = NSLock()
    private var held: [String: Data] = [:]
    private var device: [String: Any]?
    private var profiles: [String] = []
    private var log: [String] = []

    /// The Profiles of the account, in the order of their creation.
    var profileIDs: [String] { lock.withLock { profiles } }

    /// The answer of the sync service to the first pull of an account that
    /// holds nothing: no entity, no more pages, an empty marker for the Phi
    /// data type, and the store's birthday.
    private static let emptyPull = Data(
        [0x12, 0x09, 0x20, 0x00, 0x2a, 0x05, 0x08, 0xd0, 0x0f, 0x12, 0x00, 0x32, 0x08]
            + Array("birthday".utf8))

    var requests: [String] { lock.withLock { log } }
    var account: Data? { lock.withLock { held["/keys/v1/account"] } }
    var deviceID: String? { lock.withLock { device?["device_key_id"] as? String } }
    var deviceName: String? { lock.withLock { device?["name"] as? String } }

    func answer(_ request: Phi_Host_V1_HttpRequest) -> (Int, Data) {
        lock.withLock {
            let method = request.method == .get ? "GET" : request.method == .put ? "PUT" : "POST"
            log.append("\(method) \(request.path)")
            let missing = (404, Data("{}".utf8))
            let profilePrefix = "/keys/v1/profiles/"
            switch (request.method, request.path) {
            case (.post, let path) where path.hasPrefix("/chromium-sync/"):
                return (200, Self.emptyPull)
            case (.get, "/keys/v1/profiles"):
                let list = profiles.map { ["profile_uuid": $0] }
                return (200, try! JSONSerialization.data(withJSONObject: list))
            case (.get, let path) where path.hasPrefix(profilePrefix):
                guard let body = held[path],
                    let sent = (try? JSONSerialization.jsonObject(with: body)) as? [String: Any],
                    let envelope = sent["profile_key_envelope"]
                else { return missing }
                let answer: [String: Any] = [
                    "profile_uuid": String(path.dropFirst(profilePrefix.count)),
                    "profile_key_envelope": envelope,
                ]
                return (200, try! JSONSerialization.data(withJSONObject: answer))
            case (.put, let path) where path.hasPrefix(profilePrefix):
                guard held[path] == nil else { return (409, Data("{}".utf8)) }
                held[path] = request.body
                profiles.append(String(path.dropFirst(profilePrefix.count)))
                return (204, Data())
            case (.put, let path):
                // Create once: a second create is refused.
                guard held[path] == nil else { return (409, Data("{}".utf8)) }
                held[path] = request.body
                return (204, Data())
            case (.post, "/keys/v1/devices"):
                device = (try? JSONSerialization.jsonObject(with: request.body)) as? [String: Any]
                return (204, Data())
            case (.get, "/keys/v1/devices"):
                var list: [[String: Any]] = []
                if let device {
                    list.append([
                        "device_key_id": device["device_key_id"]!,
                        "public_key": device["public_key"]!,
                        "name": device["name"]!,
                        "platform": device["platform"]!,
                        "status": "active",
                        "created_at": "2026-01-02T03:04:05Z",
                    ])
                }
                return (200, try! JSONSerialization.data(withJSONObject: list))
            case (.get, let path) where path.hasSuffix("/envelope"):
                guard let envelope = device?["ark_envelope"] else { return missing }
                return (200, try! JSONSerialization.data(withJSONObject: ["ark_envelope": envelope]))
            case (.get, let path):
                guard let body = held[path] else { return missing }
                return (200, body)
            default:
                return (500, Data())
            }
        }
    }
}

final class AccountSessionTests: XCTestCase {
    private var directories: [URL] = []

    override func tearDown() {
        for directory in directories {
            try? FileManager.default.removeItem(at: directory)
        }
        directories = []
    }

    private func account() throws -> URL {
        let base = URL(fileURLWithPath: try CoreClient.resolvedPath(FileManager.default.temporaryDirectory))
        let directory = base.appendingPathComponent("phi-swift-binding-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
        directories.append(directory)
        return directory
    }

    private func request(_ directory: URL, empty: Bool) -> Phi_Host_V1_OpenRequest {
        var request = Phi_Host_V1_OpenRequest()
        request.backendIdentity = "backend"
        request.accountStorageID = "account"
        request.controlDirectory = directory.path
        request.dataFile = "data.sqlite"
        request.noLegacySource = empty
        return request
    }

    private func firstRows(_ session: AccountSession) async throws -> Phi_Host_V1_Outcome {
        try await session.execute(operation: UUID()) {
            var profile = Phi_Host_V1_NativeProfile()
            profile.id = "Default"
            profile.name = "Person 1"
            $0.initializeAccount.profiles = [profile]
            $0.initializeAccount.owner = "Default"
            $0.initializeAccount.rootTitle = "Bookmarks"
            $0.initializeAccount.preferences = Self.capturedPreferences
        }
    }

    /// The capture of the ten ordinary settings that a host sends with the
    /// first rows: its current value of each.
    private static var capturedPreferences: [Phi_Host_V1_EditSetting] {
        func captured(
            _ key: Phi_Host_V1_SettingKey, _ fill: (inout Phi_Host_V1_EditSetting) -> Void
        ) -> Phi_Host_V1_EditSetting {
            var setting = Phi_Host_V1_EditSetting()
            setting.key = key
            fill(&setting)
            return setting
        }
        return [
            captured(.openNewTabPageOnCmdT) { $0.boolean = true },
            captured(.alwaysShowURLPath) { $0.boolean = false },
            captured(.alwaysShowBookmarkBar) { $0.boolean = false },
            captured(.showBookmarkBarOnNewTabPage) { $0.boolean = true },
            captured(.suppressCloseIncognitoSpaceWarning) { $0.boolean = false },
            captured(.layoutMode) { $0.text = "comfortable" },
            captured(.autoPictureInPictureMode) { $0.text = "normal" },
            captured(.appearance) { $0.integer = 0 },
            captured(.theme) { $0.text = "default" },
            captured(.selectionTint) { $0.boolean = true },
            captured(.newTabsAtTop) { $0.boolean = false },
        ]
    }

    func testTheLibraryReportsTheVersionsOfThisBinding() throws {
        let info = try CoreClient.info()
        XCTAssertEqual(info.abiMajor, 1)
        XCTAssertEqual(info.abiMinor, 74)
        XCTAssertEqual(info.hostSchema, 1)
        XCTAssertEqual(info.dataSchema, 13)
        XCTAssertEqual(info.maxMessageBytes, 16 * 1024 * 1024)
    }

    /// The public key of a device key (ABI 1.68) needs no mount and is the
    /// key that CryptoKit derives, as a Mac host does today: RFC 7748,
    /// section 6.1, Alice's key, which is not clamped, and random keys.
    func testThePublicKeyOfADeviceKeyIsTheOneCryptoKitDerives() throws {
        func bytes(_ text: String) -> [UInt8] {
            stride(from: 0, to: text.count, by: 2).map { at in
                let start = text.index(text.startIndex, offsetBy: at)
                return UInt8(text[start..<text.index(start, offsetBy: 2)], radix: 16)!
            }
        }
        let alice = bytes("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        let alicePublic = try alice.withUnsafeBytes { try CoreClient.devicePublicKey(privateKey: $0) }
        XCTAssertEqual(
            [UInt8](alicePublic),
            bytes("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"))
        for _ in 0..<8 {
            let key = Curve25519.KeyAgreement.PrivateKey()
            let raw = [UInt8](key.rawRepresentation)
            let derived = try raw.withUnsafeBytes { try CoreClient.devicePublicKey(privateKey: $0) }
            XCTAssertEqual(derived, key.publicKey.rawRepresentation)
        }
        let short = [UInt8](repeating: 7, count: 31)
        XCTAssertThrowsError(try short.withUnsafeBytes { try CoreClient.devicePublicKey(privateKey: $0) }) {
            XCTAssertEqual($0 as? CoreStatusError, .invalidArgument)
        }
    }

    func testAnEmptyAccountGetsItsFirstRowsAndTheCacheFollowsTheChangeFeed() async throws {
        let directory = try account()
        let session = try await AccountSession.open(request(directory, empty: true))
        XCTAssertEqual(session.mounted.store.count, 16)
        XCTAssertEqual(session.mounted.revision, 0)
        XCTAssertNil(session.cached(.spaces))

        // Nothing to show before the first rows.
        let before = try await session.refresh(.spaces)
        XCTAssertEqual(before.revision, 0)
        XCTAssertTrue(before.spaces.spaces.isEmpty)

        let changes = Changes()
        session.onChange { families, revision in changes.add(families, revision) }
        let first = try await firstRows(session)
        guard case .changed? = first.kind else { return XCTFail("first rows: \(first)") }
        XCTAssertEqual(first.revision, 1)
        // The change event came before the answer and named the four families.
        XCTAssertEqual(changes.all.count, 1)
        XCTAssertEqual(changes.all.first?.0, [.profiles, .spaces, .bookmarks, .settings])
        XCTAssertEqual(changes.all.first?.1, 1)
        XCTAssertEqual(session.staleFamilies, [.profiles, .spaces, .bookmarks, .settings])
        XCTAssertEqual(session.announcedRevision, 1)
        // The cache still holds the old snapshot until the family is read again.
        XCTAssertEqual(session.cached(.spaces)?.revision, 0)

        let strip = try await session.refresh(.spaces)
        XCTAssertEqual(strip.revision, 1)
        XCTAssertEqual(strip.store, session.mounted.store)
        XCTAssertEqual(strip.spaces.spaces.map(\.id), ["default-space"])
        XCTAssertEqual(strip.spaces.spaces.map(\.name), ["Default"])
        XCTAssertEqual(strip.spaces.defaultSpace, "default-space")
        XCTAssertEqual(session.cached(.spaces), strip)
        XCTAssertEqual(session.staleFamilies, [.profiles, .bookmarks, .settings])

        // The captured values are the account's settings, and an edit shows.
        let seeded = try await session.refresh(.settings)
        XCTAssertEqual(seeded.settings.settings.count, 11)
        let layout = seeded.settings.settings.first { $0.key == .layoutMode }
        XCTAssertEqual(layout?.value, .text("comfortable"))
        let edited = try await session.execute(operation: UUID()) {
            $0.editSetting.key = .layoutMode
            $0.editSetting.text = "balanced"
        }
        guard case .changed? = edited.kind else { return XCTFail("setting edit: \(edited)") }
        XCTAssertTrue(session.staleFamilies.contains(.settings))
        let current = try await session.refresh(.settings)
        XCTAssertEqual(
            current.settings.settings.first { $0.key == .layoutMode }?.value, .text("balanced"))

        // A new Space: its IDs are known before the command is sent, the
        // answer names the same IDs, and the feed names its families.
        let creation = UUID()
        let newSpace: (inout Phi_Host_V1_Command) -> Void = {
            $0.createSpace.profile = "Default"
            $0.createSpace.name = "Work"
            $0.createSpace.colorHex = "#123456"
            $0.createSpace.iconName = "phi:work"
            $0.createSpace.rootTitle = "Bookmarks"
            $0.createSpace.after = "default-space"
        }
        let planned = try session.plannedIDs(operation: creation, newSpace)
        guard case .spaceCreated(let expected)? = planned.kind else {
            return XCTFail("planned: \(planned)")
        }
        XCTAssertNil(session.cached(.spaces)?.spaces.spaces.first { $0.id == expected.id })
        let created = try await session.execute(operation: creation, newSpace)
        guard case .spaceCreated(let work)? = created.kind else { return XCTFail("\(created)") }
        XCTAssertEqual(work, expected)
        // Another operation plans other IDs, and a command that creates nothing plans none.
        let other = try session.plannedIDs(operation: UUID(), newSpace)
        XCTAssertNotEqual(other.kind, planned.kind)
        let nothing = try session.plannedIDs(operation: UUID()) {
            $0.editSpace.space = work.id
            $0.editSpace.name = "Office"
        }
        XCTAssertNil(nothing.kind)
        XCTAssertTrue(session.staleFamilies.isSuperset(of: [.spaces, .bookmarks]))
        let grown = try await session.refresh(.spaces)
        XCTAssertEqual(grown.spaces.spaces.map(\.id), ["default-space", work.id])
        let pins = try await session.refresh(.pins)
        XCTAssertEqual(pins.pins.scope, .profile)
        XCTAssertEqual(pins.pins.scopeGeneration, 0)

        // A deletion without an effect handler is declined at once: the app
        // cannot observe the Space, and nothing is written.
        do {
            _ = try await session.deleteSpace(operation: UUID(), space: work.id)
            XCTFail("a deletion without a handler ended")
        } catch AccountSessionError.failed(let error) {
            XCTAssertEqual(error.code, .recoveryRequired)
        }
        // With a handler the app observes the Space and takes its windows
        // off; the handler answers from another thread.
        let effects = Effects()
        session.onEffect { effect in
            effects.add(effect)
            DispatchQueue.global().async {
                switch effect.kind {
                case .observeSpace?:
                    try? session.completeEffect(effect.spacePresent(importing: false))
                case .hideSpace?:
                    try? session.completeEffect(effect.spaceHidden(.hidden))
                case .readDeviceKey?, .createDeviceKey?, .http?, .observeProfiles?,
                    .checkProfileNames?, .createProfile?, .compareProfileNames?,
                    .renameProfile?, .observeProfile?, .deleteProfile?,
                    .openInvalidationStream?, .quiesceSync?, .syncArtifacts?,
                    .deviceKeyRotation?, .deviceKeyRemoval?, .removeAccountData?, nil:
                    break
                }
            }
        }
        let scratch = try await session.execute(operation: UUID()) {
            $0.createSpace.profile = "Default"
            $0.createSpace.name = "Scratch"
            $0.createSpace.colorHex = "#654321"
            $0.createSpace.iconName = "phi:scratch"
            $0.createSpace.rootTitle = "Bookmarks"
        }
        guard case .spaceCreated(let doomed)? = scratch.kind else { return XCTFail("\(scratch)") }
        let removal = UUID()
        let deleted = try await session.deleteSpace(operation: removal, space: doomed.id)
        XCTAssertEqual(deleted.state, .deleted)
        XCTAssertEqual(effects.all.count, 2)
        XCTAssertEqual(effects.all.first?.observeSpace.space, doomed.id)
        XCTAssertEqual(effects.all.last?.hideSpace.space, doomed.id)
        XCTAssertEqual(effects.all.last?.hideSpace.profile, "Default")
        XCTAssertFalse(effects.all.last?.hideSpace.lookup ?? true)
        XCTAssertTrue(session.staleFamilies.contains(.spaces))
        let shrunk = try await session.refresh(.spaces)
        XCTAssertEqual(shrunk.spaces.spaces.map(\.id), ["default-space", work.id])
        XCTAssertEqual(shrunk.revision, deleted.revision)
        // The same operation again answers from its record, without an effect.
        let repeated = try await session.deleteSpace(operation: removal, space: doomed.id)
        XCTAssertEqual(repeated, deleted)
        XCTAssertEqual(effects.all.count, 2)
        // An effect is answered once.
        XCTAssertThrowsError(try session.completeEffect(effects.all[1].spaceHidden(.hidden))) {
            XCTAssertEqual($0 as? CoreStatusError, .unknownEffect)
        }

        // The same operation again answers from its receipt.
        let operation = UUID()
        let rename: (inout Phi_Host_V1_Command) -> Void = {
            $0.editSpace.space = work.id
            $0.editSpace.name = "Office"
        }
        let renamed = try await session.execute(operation: operation, rename)
        let again = try await session.execute(operation: operation, rename)
        XCTAssertEqual(renamed, again)
        let stored = try await session.receipt(operation: operation)
        XCTAssertEqual(stored, renamed)
        let absent = try await session.receipt(operation: UUID())
        XCTAssertNil(absent)

        let report = try await session.close()
        XCTAssertEqual(report, .clean)
        // A session closes once.
        do {
            _ = try await session.close()
            XCTFail("a session closed twice")
        } catch AccountSessionError.closed {}
        // Work after the close is refused by the core.
        do {
            _ = try await session.refresh(.spaces)
            XCTFail("a closed session accepted work")
        } catch let error as CoreStatusError {
            XCTAssertEqual(error, .invalidHandle)
        }

        // The rows are durable: a new mount without the attestation shows them.
        let reopened = try await AccountSession.open(request(directory, empty: false))
        XCTAssertEqual(reopened.mounted.store, session.mounted.store)
        XCTAssertEqual(reopened.mounted.revision, renamed.revision)
        let kept = try await reopened.refresh(.spaces)
        XCTAssertEqual(kept.spaces.spaces.map(\.name), ["Default", "Office"])
        let closed = try await reopened.close()
        XCTAssertEqual(closed, .clean)
    }

    func testAnAccountDeletedAtTheServiceLosesItsKeyItemsAndThenItsDataRoot() async throws {
        let directory = try account()
        let session = try await AccountSession.open(request(directory, empty: true))
        _ = try await firstRows(session)
        // A synthetic app: its key storage holds the account's device key
        // until the removal, and it accepts the removal of the data root.
        let seen = Effects()
        final class Storage: @unchecked Sendable {
            let lock = NSLock()
            var accountItem = true
        }
        let storage = Storage()
        session.onEffect { effect in
            seen.add(effect)
            switch effect.kind {
            case .deviceKeyRemoval(let removal)?:
                let absent = storage.lock.withLock { () -> Bool in
                    if removal.step == .remove { storage.accountItem = false }
                    return !storage.accountItem
                }
                try? session.completeEffect(effect.deviceKeyRemovalState(
                    accountItemAbsent: absent, absentReferences: removal.rotationReferences))
            case .removeAccountData?:
                XCTAssertEqual(try? effect.requestedAccountData(), [.dataRoot])
                try? session.completeEffect(effect.accountDataRemovalAccepted())
            default:
                try? session.completeEffect(effect.declined())
            }
        }
        let deleted = try await session.deleteAccountData()
        XCTAssertEqual(deleted, .deleted)
        let asked = seen.all.compactMap { effect -> String? in
            switch effect.kind {
            case .deviceKeyRemoval(let removal)?: return "keys \(removal.step)"
            case .removeAccountData?: return "data root"
            default: return nil
            }
        }
        XCTAssertEqual(asked, ["keys lookup", "keys remove", "keys lookup", "data root"])
        // Sent again, it finds the keys removed and asks for the root again.
        let again = try await session.deleteAccountData()
        XCTAssertEqual(again, .deleted)
        XCTAssertEqual(seen.all.count, 5)
        // The answers of an app that cannot do it now, and the allowlist.
        var keys = Phi_Host_V1_Effect()
        keys.deviceKeyRemoval.reference = "phi.account.deletion.v1/x"
        XCTAssertEqual(keys.declined(), keys.deviceKeyRemovalUnavailable())
        XCTAssertFalse(keys.declined().deviceKeyRemoval.available)
        var root = Phi_Host_V1_Effect()
        root.removeAccountData.reference = "phi.account.deletion.v1/x"
        XCTAssertEqual(root.accountDataRemovalAccepted().accountDataRemoval.reference, "phi.account.deletion.v1/x")
        XCTAssertEqual(root.declined(), root.accountDataRemovalUnavailable())
        var unknown = Phi_Host_V1_AccountDataEntry()
        unknown.item = .UNRECOGNIZED(2)
        root.removeAccountData.items = [unknown]
        XCTAssertThrowsError(try root.requestedAccountData())
        let closed = try await session.close()
        XCTAssertEqual(closed, .clean)
    }

    func testAnAccountThatHasNotJoinedHasNothingToUnlockAndAKeyAnswersOnlyItsEffect() async throws {
        let directory = try account()
        let session = try await AccountSession.open(request(directory, empty: true))
        _ = try await firstRows(session)
        let statuses = Effects()
        session.onEffect { statuses.add($0) }
        // The account never joined sync: no unlock runs, nothing is asked of
        // the app and no status arrives.
        let start = try await session.unlockSync()
        XCTAssertEqual(start, .notEnrolled)
        XCTAssertNil(session.syncStatus)
        // ABI 1.40: no unlock ran, so no reduced status either.
        XCTAssertNil(session.syncReport)
        XCTAssertTrue(statuses.all.isEmpty)
        // A request for a round is not kept: no unlock is ready.
        let user = try await session.requestSync(.user)
        XCTAssertEqual(user, .notReady)
        let foreground = try await session.requestSync(.foreground)
        XCTAssertEqual(foreground, .notReady)
        XCTAssertTrue(statuses.all.isEmpty)
        // ABI 1.39: no unlock holds a key, so no Chromium passphrase is
        // handed out and `use` is never called.
        var used = 0
        let passphrase = try await session.chromiumPassphrase(profile: "Default") { _ in used += 1 }
        XCTAssertEqual(passphrase.outcome, .locked)
        XCTAssertEqual(passphrase.accountProfile, "")
        XCTAssertEqual(used, 0)
        XCTAssertTrue(statuses.all.isEmpty)
        // ABI 1.43: a store that never registered has nothing to remove,
        // reset or clear, and the app is asked nothing.
        let removal = try await session.removeThisDevice()
        XCTAssertEqual(removal.mode, .removeThisDevice)
        XCTAssertEqual(removal.outcome, .notRegistered)
        let reset = try await session.resetAccountSyncData()
        XCTAssertEqual(reset.mode, .resetAccountSyncData)
        XCTAssertEqual(reset.outcome, .notRegistered)
        let reconfigured = try await session.reconfigureSync()
        XCTAssertEqual(reconfigured.outcome, .notRegistered)
        XCTAssertTrue(statuses.all.isEmpty)
        // ABI 1.64: this mount does not offer starting sync over, so asking
        // sends nothing, no request is held, and the app is asked nothing.
        let noticed = Effects()
        session.onStartOverNotice { noticed.add(Phi_Host_V1_Effect()) }
        let asked = try await session.startOver(name: "Mac", platform: "macos")
        XCTAssertEqual(asked.outcome, .notOffered)
        XCTAssertEqual(asked.executeAfterMs, 0)
        XCTAssertEqual(asked.verificationCode, "")
        let read = try await session.readStartOver()
        XCTAssertEqual(read.outcome, .none)
        let withdrawn = try await session.cancelStartOver()
        XCTAssertEqual(withdrawn.outcome, .none)
        let finished = try await session.finishStartOver()
        XCTAssertEqual(finished.outcome, .none)
        XCTAssertTrue(statuses.all.isEmpty)
        XCTAssertTrue(noticed.all.isEmpty)
        // The answers to the cleanup's effects: the allowlist only, and a
        // key that is taken once.
        var artifacts = Phi_Host_V1_Effect()
        artifacts.token.mount = 1
        artifacts.token.serial = 3
        artifacts.syncArtifacts.reference = "phi.sync.cleanup.v1/x"
        artifacts.syncArtifacts.artifacts = [Phi_Host_V1_SyncArtifact.enrollment, .legacyMarker].map {
            var entry = Phi_Host_V1_SyncArtifactEntry()
            entry.artifact = $0
            return entry
        }
        XCTAssertEqual(try artifacts.requestedSyncArtifacts(), [.enrollment, .legacyMarker])
        let state = artifacts.syncArtifactsState(removed: [.enrollment], barrierIntact: true, receipt: false)
        XCTAssertEqual(state.syncArtifacts.reference, "phi.sync.cleanup.v1/x")
        XCTAssertEqual(state.syncArtifacts.removed.map(\.artifact), [.enrollment])
        var unknown = Phi_Host_V1_SyncArtifactEntry()
        unknown.artifact = .UNRECOGNIZED(12)
        artifacts.syncArtifacts.artifacts.append(unknown)
        XCTAssertThrowsError(try artifacts.requestedSyncArtifacts())
        XCTAssertEqual(artifacts.declined(), artifacts.syncArtifactsUnavailable())
        var stage = Phi_Host_V1_Effect()
        stage.token.mount = 1
        stage.token.serial = 4
        stage.deviceKeyRotation.step = .stage
        stage.deviceKeyRotation.handoverTicket = 99_999
        var kept = 0
        XCTAssertFalse(try session.takeDeviceKey(for: stage) { _ in kept += 1 })
        XCTAssertEqual(kept, 0)
        XCTAssertEqual(stage.declined().deviceKeyRotation.result, .unavailable)
        var quiesce = Phi_Host_V1_Effect()
        quiesce.quiesceSync.reference = "phi.sync.cleanup.v1/y"
        XCTAssertEqual(quiesce.syncQuiesced().syncQuiesced.reference, "phi.sync.cleanup.v1/y")
        XCTAssertFalse(quiesce.declined().syncQuiesced.quiesced)

        // The secret call. A key is 32 bytes; a token that names no waiting
        // effect is unknown; a key answers no effect of a deletion.
        let key = [UInt8](repeating: 7, count: 32)
        var nothing = Phi_Host_V1_EffectToken()
        nothing.mount = 1
        nothing.serial = 99
        XCTAssertThrowsError(
            try key.withUnsafeBytes { try session.client.completeEffect(nothing, deviceKey: $0) }
        ) {
            XCTAssertEqual($0 as? CoreStatusError, .unknownEffect)
        }
        XCTAssertThrowsError(
            try key.prefix(31).withUnsafeBytes {
                try session.client.completeEffect(nothing, deviceKey: $0)
            }
        ) {
            XCTAssertEqual($0 as? CoreStatusError, .invalidArgument)
        }
        let created = try await session.execute(operation: UUID()) {
            $0.createSpace.profile = "Default"
            $0.createSpace.name = "Work"
            $0.createSpace.colorHex = "#123456"
            $0.createSpace.iconName = "phi:work"
            $0.createSpace.rootTitle = "Bookmarks"
        }
        guard case .spaceCreated(let work)? = created.kind else { return XCTFail("\(created)") }
        let deletion = Task { try await session.deleteSpace(operation: UUID(), space: work.id) }
        while statuses.all.isEmpty {
            try await Task.sleep(nanoseconds: 5_000_000)
        }
        let observe = statuses.all[0]
        XCTAssertEqual(observe.observeSpace.space, work.id)
        XCTAssertThrowsError(
            try key.withUnsafeBytes { try session.completeEffect(observe, deviceKey: $0) }
        ) {
            XCTAssertEqual($0 as? CoreStatusError, .invalidArgument)
        }
        // The effect still waits: its own answer is accepted.
        try session.completeEffect(observe.spaceUnavailable())
        do {
            _ = try await deletion.value
            XCTFail("a deletion that the app cannot observe ended")
        } catch AccountSessionError.failed(let error) {
            XCTAssertEqual(error.code, .recoveryRequired)
        }

        // The answers that an app builds for the effects of the unlock.
        var effect = Phi_Host_V1_Effect()
        effect.token.mount = 5
        effect.token.serial = 2
        effect.http.method = .get
        effect.http.path = "/keys/v1/devices"
        let response = effect.httpResponse(status: 200, body: Data("[]".utf8))
        XCTAssertEqual(response.http.response.date, [])
        XCTAssertEqual(response.http.response.retryAfter, [])
        // The two header fields that the core reads, as they came.
        let held = effect.httpResponse(
            status: 503, body: Data(),
            date: "Tue, 14 Nov 2023 22:13:20 GMT", retryAfter: "5")
        XCTAssertEqual(held.token, effect.token)
        XCTAssertEqual(held.http.response.status, 503)
        XCTAssertEqual(held.http.response.date, ["Tue, 14 Nov 2023 22:13:20 GMT"])
        XCTAssertEqual(held.http.response.retryAfter, ["5"])
        XCTAssertEqual(response.token, effect.token)
        XCTAssertEqual(response.http.response.status, 200)
        XCTAssertEqual(response.http.response.body, Data("[]".utf8))
        XCTAssertEqual(effect.declined(), effect.httpNoResponse())
        XCTAssertEqual(effect.httpNoResponse().http.kind, .noResponse(Phi_Host_V1_Empty()))
        // An app that did not read its secret store cannot say that it holds
        // no key: the default answer is that the store cannot be read now.
        effect.readDeviceKey = Phi_Host_V1_Empty()
        XCTAssertEqual(effect.declined(), effect.deviceKeyUnavailable())
        effect.createDeviceKey = Phi_Host_V1_Empty()
        XCTAssertEqual(effect.declined(), effect.deviceKeyUnavailable())
        XCTAssertEqual(effect.deviceKeyMissing().result, .deviceKeyMissing(Phi_Host_V1_Empty()))
        // A secret store that cannot be read now has its own answer (ABI 1.67).
        XCTAssertEqual(effect.deviceKeyUnavailable().token, effect.token)
        XCTAssertEqual(
            effect.deviceKeyUnavailable().result, .deviceKeyUnavailable(Phi_Host_V1_Empty()))
        XCTAssertNotEqual(effect.deviceKeyUnavailable(), effect.deviceKeyMissing())
        effect.observeProfiles = Phi_Host_V1_Empty()
        XCTAssertEqual(effect.declined(), effect.profilesUnavailable())
        let listed = effect.profilesObserved([(id: "Default", name: "Person 1"), (id: "Profile 1", name: "")])
        XCTAssertEqual(listed.token, effect.token)
        XCTAssertEqual(listed.profiles.observed.profiles.map(\.id), ["Default", "Profile 1"])
        XCTAssertEqual(listed.profiles.observed.profiles.map(\.name), ["Person 1", ""])
        // A list that was read and is empty is not a list that cannot be read.
        let none = effect.profilesObserved([])
        XCTAssertEqual(none.profiles.kind, .observed(Phi_Host_V1_NativeProfiles()))
        XCTAssertNotEqual(none, effect.profilesUnavailable())

        let report = try await session.close()
        XCTAssertEqual(report, .clean)
    }

    /// A session that declines the device-key effects, as one without a
    /// handler does, cannot have its key taken as gone: the key check of a
    /// removal of this device or a reset of the account's sync data ends
    /// `PENDING`, nothing is sent to the service and the app is asked for no
    /// rotation (the owner's decision of 2026-12-11). With "no key" as the
    /// default answer, the removal went on and replaced the key.
    func testADeclinedDeviceKeyLeavesARemovalOrResetPendingAndRemovesNothing() async throws {
        let directory = try account()
        let session = try await AccountSession.open(request(directory, empty: true))
        _ = try await firstRows(session)
        // A registered device of an account whose keys exist, as an app with
        // a device key and the synthetic key service leaves it.
        let key = [UInt8](repeating: 111, count: 32)
        let service = KeyService()
        session.onEffect { effect in
            switch effect.kind {
            case .createDeviceKey?, .readDeviceKey?:
                try? key.withUnsafeBytes { try session.completeEffect(effect, deviceKey: $0) }
            case .http(let request)?:
                let (status, body) = service.answer(request)
                try? session.completeEffect(effect.httpResponse(status: status, body: body))
            default:
                try? session.completeEffect(effect.declined())
            }
        }
        var code: [UInt8] = []
        let begun = try await session.createAccountKeys { code = Array($0) }
        XCTAssertEqual(begun, .recoveryCode)
        let confirmed = try await session.confirmRecovery(code: code)
        XCTAssertEqual(confirmed, .confirmed)
        let registered = try await session.registerDevice(name: "Synthetic Mac", platform: "macos")
        XCTAssertEqual(registered, .registered)
        let requests = service.requests

        // From here every effect gets the default answer of a session
        // without a handler; the app only records what it is asked.
        let seen = Effects()
        session.onEffect { effect in
            seen.add(effect)
            try? session.completeEffect(effect.declined())
        }
        let removal = try await session.removeThisDevice()
        XCTAssertEqual(removal.outcome, .pending)
        let reset = try await session.resetAccountSyncData()
        XCTAssertEqual(reset.outcome, .pending)
        // Each work asked for the device key and for nothing else.
        XCTAssertEqual(
            seen.all.map(\.kind),
            [.readDeviceKey(Phi_Host_V1_Empty()), .readDeviceKey(Phi_Host_V1_Empty())])
        XCTAssertEqual(service.requests, requests)
        let report = try await session.close()
        XCTAssertEqual(report, .clean)

        // The same without any handler: the session itself declines.
        let again = try await AccountSession.open(request(directory, empty: true))
        let unhandled = try await again.removeThisDevice()
        XCTAssertEqual(unhandled.outcome, .pending)
        XCTAssertEqual(service.requests, requests)
        let closed = try await again.close()
        XCTAssertEqual(closed, .clean)
    }

    /// The review of 2026-12-11: an answer of the service over the core's
    /// message limit is refused (`tooLarge`), and the refused completion
    /// answers nothing, so an app that ignores the error leaves the step of
    /// the setup waiting and every later setup `BUSY` until the mount closes.
    /// `completeHTTP` answers such an effect `httpNoResponse()`: the step
    /// ends `UNAVAILABLE`, and the next one is not busy.
    func testAnAnswerOverTheMessageLimitIsAnsweredAsNoResponseAndTheSetupEnds() async throws {
        let directory = try account()
        let session = try await AccountSession.open(request(directory, empty: true))
        _ = try await firstRows(session)
        let key = [UInt8](repeating: 111, count: 32)
        let service = KeyService()
        let oversized = Data(count: 16 * 1024 * 1024 + 1)
        let refusals = Effects()
        session.onEffect { effect in
            switch effect.kind {
            case .createDeviceKey?, .readDeviceKey?:
                try? key.withUnsafeBytes { try session.completeEffect(effect, deviceKey: $0) }
            case .http?:
                // The plain call is refused, and the effect still waits.
                do {
                    try session.completeEffect(effect.httpResponse(status: 200, body: oversized))
                } catch let error as CoreStatusError where error == .tooLarge {
                    refusals.add(effect)
                } catch {}
                try? session.completeHTTP(effect, status: 200, body: oversized)
            default:
                try? session.completeEffect(effect.declined())
            }
        }
        let refused = try await session.createAccountKeys { _ in XCTFail("no code was made") }
        XCTAssertEqual(refused, .unavailable)
        XCTAssertFalse(refusals.all.isEmpty)
        XCTAssertTrue(service.requests.isEmpty)

        session.onEffect { effect in
            switch effect.kind {
            case .createDeviceKey?, .readDeviceKey?:
                try? key.withUnsafeBytes { try session.completeEffect(effect, deviceKey: $0) }
            case .http(let request)?:
                let (status, body) = service.answer(request)
                try? session.completeHTTP(effect, status: status, body: body)
            default:
                try? session.completeEffect(effect.declined())
            }
        }
        var code: [UInt8] = []
        let begun = try await session.createAccountKeys { code = Array($0) }
        XCTAssertEqual(begun, .recoveryCode)
        XCTAssertEqual(code.isEmpty, false)
        let report = try await session.close()
        XCTAssertEqual(report, .clean)
    }

    func testTheKeysOfANewAccountAreCreatedAndTheCodeCrossesApartFromEveryMessage() async throws {
        let directory = try account()
        let session = try await AccountSession.open(request(directory, empty: true))
        _ = try await firstRows(session)
        // A synthetic app: it has a device key, and its key service keeps
        // what the core's creates and its registration gave it.
        let key = [UInt8](repeating: 111, count: 32)
        let seen = Effects()
        let service = KeyService()
        session.onEffect { effect in
            seen.add(effect)
            switch effect.kind {
            case .createDeviceKey?, .readDeviceKey?:
                try? key.withUnsafeBytes { try session.completeEffect(effect, deviceKey: $0) }
            case .http(let request)?:
                let (status, body) = service.answer(request)
                try? session.completeEffect(effect.httpResponse(status: status, body: body))
            case .observeProfiles?:
                try? session.completeEffect(
                    effect.profilesObserved([(id: "Default", name: "Person 1")]))
            default:
                try? session.completeEffect(effect.declined())
            }
        }
        // No keys wait yet: a code confirms nothing, a device has nothing
        // to register, and the app is not asked.
        let nothing = try await session.confirmRecovery("ABCDE-FGHJK")
        XCTAssertEqual(nothing, .nothingToConfirm)
        let unregistered = try await session.registerDevice(name: "Synthetic Mac", platform: "macos")
        XCTAssertEqual(unregistered, .nothingToRegister)
        XCTAssertTrue(seen.all.isEmpty)

        var code: [UInt8] = []
        let begun = try await session.createAccountKeys { code = Array($0) }
        XCTAssertEqual(begun, .recoveryCode)
        XCTAssertFalse(code.isEmpty)
        XCTAssertNotNil(String(bytes: code, encoding: .utf8))
        // The account was asked, and the app was asked to create its key.
        XCTAssertEqual(seen.all.count, 2)
        XCTAssertEqual(seen.all[1].kind, .createDeviceKey(Phi_Host_V1_Empty()))
        XCTAssertEqual(service.requests, ["GET /keys/v1/account"])
        // The same work again hands out the same code and asks nothing.
        var again: [UInt8] = []
        let repeated = try await session.createAccountKeys { again = Array($0) }
        XCTAssertEqual(repeated, .recoveryCode)
        XCTAssertEqual(again, code)
        XCTAssertEqual(seen.all.count, 2)
        // The code was handed over: the ticket names no secret any more.
        XCTAssertNil(try session.client.takeSecret(ticket: 1) { Array($0) })
        // The setup stands at the code that waits, and the app was not asked.
        let waitingCode = try await session.inspectSetup()
        XCTAssertEqual(waitingCode.stage, .recoveryCode)
        XCTAssertFalse(waitingCode.busy || waitingCode.reviewWaits)
        XCTAssertEqual(seen.all.count, 2)

        // A code that opens nothing sends nothing.
        let wrong = try await session.confirmRecovery("not the code")
        XCTAssertEqual(wrong, .wrongCode)
        XCTAssertEqual(service.requests, ["GET /keys/v1/account"])
        // Only the confirmation travels with a secret.
        var unlock = Phi_Host_V1_Submission()
        unlock.unlockSync.store = session.mounted.store
        XCTAssertThrowsError(
            try code.withUnsafeBytes { try session.client.submit(unlock, secret: $0) }
        ) {
            XCTAssertEqual($0 as? CoreStatusError, .invalidArgument)
        }
        var confirm = Phi_Host_V1_Submission()
        confirm.confirmRecovery.store = session.mounted.store
        XCTAssertThrowsError(try session.client.submit(confirm)) {
            XCTAssertEqual($0 as? CoreStatusError, .invalidArgument)
        }

        // The code that the app showed creates the account's keys.
        let confirmed = try await session.confirmRecovery(code: code)
        XCTAssertEqual(confirmed, .confirmed)
        // The create's answer names no key state, so the core reads the
        // account back and finds the recovery envelope that it sent.
        XCTAssertEqual(
            service.requests,
            ["GET /keys/v1/account", "PUT /keys/v1/account", "GET /keys/v1/account"])
        let created = try XCTUnwrap(service.account)
        XCTAssertNil(created.range(of: Data(code)))
        XCTAssertNil(created.range(of: Data(key)))
        // The keys stand confirmed, and no code is handed out any more.
        var later: [UInt8] = []
        let standing = try await session.createAccountKeys { later = Array($0) }
        XCTAssertEqual(standing, .confirmed)
        XCTAssertTrue(later.isEmpty)
        let checked = try await session.confirmRecovery(String(decoding: code, as: UTF8.self))
        XCTAssertEqual(checked, .confirmed)
        let keysStand = try await session.inspectSetup()
        XCTAssertEqual(keysStand.stage, .keysConfirmed)
        // A device that created the account's keys has no join to cancel.
        let noJoin = try await session.cancelJoin()
        XCTAssertEqual(noJoin.outcome, .nothingStaged)

        // The device is registered, checked and given the account's data
        // key: the service's requests in the order that the core asks.
        let registered = try await session.registerDevice(name: "Synthetic Mac", platform: "macos")
        XCTAssertEqual(registered, .registered)
        let device = try XCTUnwrap(service.deviceID)
        XCTAssertEqual(
            Array(service.requests.dropFirst(3)),
            [
                "GET /keys/v1/devices", "POST /keys/v1/devices", "GET /keys/v1/devices",
                "GET /keys/v1/devices/\(device)/envelope", "GET /keys/v1/domains/phi",
                "PUT /keys/v1/domains/phi", "GET /keys/v1/domains/phi",
            ])
        XCTAssertEqual(service.deviceName, "Synthetic Mac")
        // The same call again checks the device again and writes nothing.
        let count = service.requests.count
        let still = try await session.registerDevice(name: "Synthetic Mac", platform: "macos")
        XCTAssertEqual(still, .registered)
        XCTAssertEqual(
            Array(service.requests.dropFirst(count)),
            [
                "GET /keys/v1/devices", "GET /keys/v1/devices/\(device)/envelope",
                "GET /keys/v1/domains/phi",
            ])
        // ABI 1.42: the account's list of devices, with this device marked.
        // It asks for the list only and needs no device key.
        let listedFrom = service.requests.count
        let devices = try await session.listDevices()
        XCTAssertEqual(devices.outcome, .listed)
        XCTAssertEqual(devices.devices.map(\.id), [device])
        XCTAssertEqual(devices.devices.map(\.name), ["Synthetic Mac"])
        XCTAssertEqual(devices.devices.map(\.platform), ["macos"])
        XCTAssertEqual(devices.devices.map(\.status), [.active])
        XCTAssertEqual(devices.devices.map(\.createdMs), [1_767_323_045_000])
        XCTAssertEqual(devices.devices.map(\.hasRevokedMs), [false])
        XCTAssertEqual(devices.devices.map(\.thisDevice), [true])
        XCTAssertEqual(Array(service.requests.dropFirst(listedFrom)), ["GET /keys/v1/devices"])
        // A text that the Store would refuse is refused at the call.
        do {
            _ = try await session.registerDevice(name: "M\u{0}c", platform: "macos")
            XCTFail("a name with a NUL was accepted")
        } catch {
            XCTAssertEqual(error as? CoreStatusError, .invalidArgument)
        }
        // Nothing is paired, so there is nothing to unlock yet.
        let start = try await session.unlockSync()
        XCTAssertEqual(start, .notEnrolled)

        // The pairing. A confirmation needs a review of this mount; the
        // review finds an account that holds nothing, and the confirmation
        // makes the Profile of the device a Profile of the account.
        let unreviewed = try await session.confirmPairing()
        XCTAssertEqual(unreviewed, .nothingReviewed)
        let unevaluated = try await session.evaluatePairing()
        XCTAssertEqual(unevaluated.state, .nothingReviewed)
        XCTAssertFalse(unevaluated.hasOptions)
        let unpreviewed = try await session.previewReplace()
        XCTAssertEqual(unpreviewed.state, .nothingReviewed)
        let unreplaced = try await session.replaceLocalData(operation: UUID(), removing: [])
        XCTAssertEqual(unreplaced.outcome, .nothingReviewed)
        let reviewed = try await session.reviewPairing()
        XCTAssertEqual(reviewed.state, .nothingToChoose)
        XCTAssertFalse(reviewed.hasView)
        let reviewWaits = try await session.inspectSetup()
        XCTAssertEqual(reviewWaits.stage, .keysConfirmed)
        XCTAssertTrue(reviewWaits.reviewWaits)
        XCTAssertFalse(reviewWaits.busy)
        // A cancellation forgets the review that waits. Nothing was staged.
        let nothingStaged = try await session.cancelPairing()
        XCTAssertEqual(nothingStaged, .nothingStaged)
        let forgotten = try await session.confirmPairing()
        XCTAssertEqual(forgotten, .nothingReviewed)
        let reviewedAgain = try await session.reviewPairing()
        XCTAssertEqual(reviewedAgain.state, .nothingToChoose)
        XCTAssertTrue(service.profileIDs.isEmpty)
        let paired = try await session.confirmPairing()
        XCTAssertEqual(paired, .paired)
        XCTAssertEqual(service.profileIDs.count, 1)
        let already = try await session.reviewPairing()
        XCTAssertEqual(already.state, .paired)
        // A pairing that completed is not cancelled.
        let completed = try await session.cancelPairing()
        XCTAssertEqual(completed, .paired)
        let pairedState = try await session.inspectSetup()
        XCTAssertEqual(pairedState.stage, .paired)
        XCTAssertFalse(pairedState.reviewWaits)
        let pairedJoin = try await session.cancelJoin()
        XCTAssertEqual(pairedJoin.outcome, .paired)
        // The device that created the account's keys does not join them.
        let own = try await session.joinWithRecovery(
            String(decoding: code, as: UTF8.self), name: "Synthetic Mac", platform: "macos")
        XCTAssertEqual(own, .notJoinable)

        let report = try await session.close()
        XCTAssertEqual(report, .clean)

        // A second device of the account, with a store and a key of its
        // own and the same key service, joins with the recovery code.
        let other = try await AccountSession.open(request(try account(), empty: true))
        _ = try await firstRows(other)
        let otherKey = [UInt8](repeating: 112, count: 32)
        other.onEffect { effect in
            switch effect.kind {
            case .createDeviceKey?, .readDeviceKey?:
                try? otherKey.withUnsafeBytes { try other.completeEffect(effect, deviceKey: $0) }
            case .http(let request)?:
                let (status, body) = service.answer(request)
                try? other.completeEffect(effect.httpResponse(status: status, body: body))
            case .observeProfiles?:
                try? other.completeEffect(
                    effect.profilesObserved([(id: "Default", name: "Person 1")]))
            default:
                try? other.completeEffect(effect.declined())
            }
        }
        let wrongJoin = try await other.joinWithRecovery(
            "not the code", name: "Second Mac", platform: "macos")
        XCTAssertEqual(wrongJoin, .wrongCode)
        let unjoined = try await other.registerDevice(name: "Second Mac", platform: "macos")
        XCTAssertEqual(unjoined, .nothingToRegister)
        let notBegun = try await other.inspectSetup()
        XCTAssertEqual(notBegun.stage, .notBegun)
        let joined = try await other.joinWithRecovery(
            code: code, name: "Second Mac", platform: "macos")
        XCTAssertEqual(joined, .joined)
        // The join is cancelled before it sent anything, and begun anew.
        let joinedState = try await other.inspectSetup()
        XCTAssertEqual(joinedState.stage, .joined)
        let left = try await other.cancelJoin()
        XCTAssertEqual(left.outcome, .cancelled)
        XCTAssertFalse(left.deviceRegistered)
        let leftState = try await other.inspectSetup()
        XCTAssertEqual(leftState.stage, .joinRequired)
        let joinedAnew = try await other.joinWithRecovery(
            code: code, name: "Second Mac", platform: "macos")
        XCTAssertEqual(joinedAnew, .joined)
        // The joined device registers under the name of the join.
        let second = try await other.registerDevice(name: "Another name", platform: "another")
        XCTAssertEqual(second, .registered)
        XCTAssertEqual(service.deviceName, "Second Mac")
        XCTAssertNotEqual(service.deviceID, device)

        // The pairing of the second device. The account holds the Profile
        // of the first, so the review comes with a view: the default
        // Profile of this device stands for the account's, and no choice
        // changes that.
        let accountProfile = try XCTUnwrap(service.profileIDs.first)
        let shown = try await other.reviewPairing()
        XCTAssertEqual(shown.state, .choicesRequired)
        XCTAssertEqual(shown.view.profiles.count, 1)
        XCTAssertEqual(shown.view.profiles[0].id, "Default")
        XCTAssertEqual(shown.view.profiles[0].accountProfile, accountProfile)
        XCTAssertTrue(shown.view.profiles[0].fixed)
        XCTAssertEqual(shown.view.accountProfiles.count, 1)
        XCTAssertEqual(shown.view.accountProfiles[0].id, accountProfile)
        XCTAssertEqual(shown.view.accountProfiles[0].name, "Person 1")
        XCTAssertTrue(shown.view.accountProfiles[0].isDefault)
        XCTAssertTrue(shown.view.spaces.isEmpty)
        XCTAssertEqual(shown.view.skippedEntities, 0)
        // The rows of a wizard under no choices: the default Profile stands
        // for the account's, which is its one option, and that is a plan.
        let rows = try await other.evaluatePairing()
        XCTAssertEqual(rows.state, .evaluated)
        XCTAssertEqual(rows.options.profiles.count, 1)
        XCTAssertEqual(rows.options.profiles[0].profile, "Default")
        XCTAssertEqual(rows.options.profiles[0].accountProfile, accountProfile)
        XCTAssertTrue(rows.options.profiles[0].fixed)
        XCTAssertEqual(rows.options.profiles[0].options, [accountProfile])
        XCTAssertTrue(rows.options.accountProfiles.isEmpty)
        XCTAssertTrue(rows.options.complete)
        // "Use your account's data" for this device, which holds nothing of
        // its own: it is offered, removes no Profile, and the account holds
        // one Profile. A replace that names a Profile that the preview did
        // not show changes nothing. The replace then removes the device's
        // rows, the same operation again answers the same, and the next
        // review pairs.
        let preview = try await other.previewReplace()
        XCTAssertEqual(preview.state, .previewed)
        XCTAssertEqual(preview.plan.admission, .replaceable)
        XCTAssertTrue(preview.plan.removedProfiles.isEmpty)
        XCTAssertFalse(preview.plan.device.holdsData)
        XCTAssertEqual(preview.plan.account.profiles, 1)
        let replaceOperation = UUID()
        let unseen = try await other.replaceLocalData(
            operation: replaceOperation, removing: ["Profile 9"])
        XCTAssertEqual(unseen.outcome, .planChanged)
        let replaced = try await other.replaceLocalData(
            operation: replaceOperation, removing: preview.plan.removedProfiles)
        XCTAssertEqual(replaced.outcome, .replaced)
        XCTAssertTrue(replaced.profiles.isEmpty)
        let replacedAgain = try await other.replaceLocalData(
            operation: replaceOperation, removing: [])
        XCTAssertEqual(replacedAgain, replaced)
        let afterReplace = try await other.reviewPairing()
        XCTAssertEqual(afterReplace.state, .choicesRequired)
        // A choice without a target is no choice: the call refuses it.
        var noTarget = Phi_Host_V1_PairingChoices()
        var entry = Phi_Host_V1_PairingProfileChoice()
        entry.profile = "Default"
        noTarget.profiles = [entry]
        do {
            _ = try await other.confirmPairing(choices: noTarget)
            XCTFail("a choice without a target was accepted")
        } catch {
            XCTAssertEqual(error as? CoreStatusError, .invalidArgument)
        }
        // A choice against the fixed proposal is refused by the pairing,
        // and the review still waits.
        var against = Phi_Host_V1_PairingChoices()
        entry.registerNew = Phi_Host_V1_Empty()
        against.profiles = [entry]
        let refused = try await other.confirmPairing(choices: against)
        XCTAssertEqual(refused, .choicesRefused)
        // The proposal, sent as the user's choice, pairs the device. The
        // account keeps its one Profile.
        var chosen = Phi_Host_V1_PairingChoices()
        entry.accountProfile = accountProfile
        chosen.profiles = [entry]
        let secondPaired = try await other.confirmPairing(choices: chosen)
        XCTAssertEqual(secondPaired, .paired)
        XCTAssertEqual(service.profileIDs, [accountProfile])
        let secondAlready = try await other.reviewPairing()
        XCTAssertEqual(secondAlready.state, .paired)
        let otherReport = try await other.close()
        XCTAssertEqual(otherReport, .clean)
    }

    func testANewProfileIsMadeByTheAppAndBecomesARowOfTheStore() async throws {
        let session = try await AccountSession.open(request(try account(), empty: true))
        _ = try await firstRows(session)
        // A synthetic app: it lists its Profiles, refuses a name that one of
        // them has, and makes one Profile for a creation, which it keeps.
        let app = NativeProfiles()
        let seen = Effects()
        session.onEffect { effect in
            seen.add(effect)
            switch effect.kind {
            case .checkProfileNames(let check)?:
                try? session.completeEffect(
                    effect.profileNamesChecked(
                        profiles: app.list, refused: app.refused(check.candidates)))
            case .createProfile(let create)?:
                let (profile, incarnation) = app.make(create.creation, name: create.name)
                try? session.completeEffect(
                    effect.profileCreated(profile: profile, incarnation: incarnation))
            case .observeProfiles?:
                try? session.completeEffect(effect.profilesObserved(app.list))
            default:
                try? session.completeEffect(effect.declined())
            }
        }
        let none = try await session.pendingProfileAdditions()
        XCTAssertTrue(none.additions.isEmpty)
        XCTAssertFalse(none.more)

        let operation = UUID()
        let added = try await session.addProfile(operation: operation, name: "  Work ")
        XCTAssertEqual(added.outcome, .added)
        XCTAssertEqual(added.profile, "Profile 1")
        XCTAssertEqual(added.name, "Work")
        // The app was asked about the one trimmed name, to make the Profile
        // for the operation, and for its list.
        XCTAssertEqual(seen.all.count, 3)
        XCTAssertEqual(seen.all[0].checkProfileNames.candidates, ["Work"])
        XCTAssertTrue(seen.all[0].checkProfileNames.reserved.isEmpty)
        XCTAssertEqual(
            seen.all[1].createProfile.creation, withUnsafeBytes(of: operation.uuid) { Data($0) })
        XCTAssertEqual(seen.all[1].createProfile.name, "Work")
        XCTAssertFalse(seen.all[1].createProfile.lookup)
        XCTAssertEqual(seen.all[2].kind, .observeProfiles(Phi_Host_V1_Empty()))
        XCTAssertEqual(app.list.map(\.id), ["Default", "Profile 1"])

        // The same operation again answers the same and asks nothing; with
        // another name it is another creation.
        let again = try await session.addProfile(operation: operation, name: "Work")
        XCTAssertEqual(again, added)
        let other = try await session.addProfile(operation: operation, name: "Play")
        XCTAssertEqual(other.outcome, .operationReused)
        XCTAssertEqual(seen.all.count, 3)
        // A name that a Profile has makes nothing.
        let taken = try await session.addProfile(operation: UUID(), name: "work")
        XCTAssertEqual(taken.outcome, .nameTaken)
        XCTAssertEqual(seen.all.count, 4)
        XCTAssertEqual(app.list.count, 2)
        let pending = try await session.pendingProfileAdditions()
        XCTAssertTrue(pending.additions.isEmpty)

        let report = try await session.close()
        XCTAssertEqual(report, .clean)
    }

    /// ABI 1.45: the user's deletion of a Profile. The preview names the
    /// Profile's Space and refuses the default Profile; an agent that the app
    /// observes refuses the deletion with nothing changed; then the core
    /// deletes the Space and the Profile through the app's effects, and
    /// nothing is left open.
    func testAProfileIsDeletedWithItsSpaceAfterItsPreview() async throws {
        let session = try await AccountSession.open(request(try account(), empty: true))
        _ = try await firstRows(session)
        let app = NativeProfiles()
        let agent = AgentFlag()
        let seen = Effects()
        session.onEffect { effect in
            seen.add(effect)
            switch effect.kind {
            case .checkProfileNames(let check)?:
                try? session.completeEffect(
                    effect.profileNamesChecked(
                        profiles: app.list, refused: app.refused(check.candidates)))
            case .createProfile(let create)?:
                let (profile, incarnation) = app.make(create.creation, name: create.name)
                try? session.completeEffect(
                    effect.profileCreated(profile: profile, incarnation: incarnation))
            case .observeProfiles?:
                try? session.completeEffect(effect.profilesObserved(app.list))
            case .observeProfile(let observe)?:
                try? session.completeEffect(
                    effect.profilePresent(
                        profile: observe.profile, incarnation: Data(repeating: 1, count: 32),
                        importing: false, agent: agent.on))
            case .observeSpace?:
                try? session.completeEffect(effect.spacePresent(importing: false))
            case .hideSpace?:
                try? session.completeEffect(effect.spaceHidden(.hidden))
            case .deleteProfile?:
                try? session.completeEffect(effect.profileDeleted(.deleted))
            default:
                try? session.completeEffect(effect.declined())
            }
        }
        let added = try await session.addProfile(operation: UUID(), name: "Work")
        XCTAssertEqual(added.profile, "Profile 1")
        let made = try await session.execute(operation: UUID()) { command in
            command.createSpace.profile = "Profile 1"
            command.createSpace.name = "Desk"
            command.createSpace.colorHex = "#3A6FF8"
            command.createSpace.iconName = "phi:phi-icon-view-grid-add"
            command.createSpace.rootTitle = "Bookmarks"
        }
        guard case .spaceCreated(let desk)? = made.kind else { return XCTFail("\(made)") }

        let refused = try await session.previewProfileDeletion(profile: "Default")
        XCTAssertEqual(refused.refusal, .defaultProfile)

        // Making a Profile device-only answers through the session: the
        // default Profile and an unknown one are refused with nothing changed.
        let kept = try await session.makeProfileDeviceOnly(
            profile: "Default", removeFromAccount: false)
        XCTAssertEqual(kept.outcome, .refused)
        XCTAssertEqual(kept.refusal, .defaultProfile)
        let unknown = try await session.makeProfileDeviceOnly(
            profile: "Profile 99", removeFromAccount: false)
        XCTAssertEqual(unknown.outcome, .refused)
        XCTAssertEqual(unknown.refusal, .notFound)

        let preview = try await session.previewProfileDeletion(profile: "Profile 1")
        XCTAssertEqual(preview.refusal, .unspecified)
        XCTAssertEqual(preview.spaces.map(\.space), [desk.id])
        XCTAssertEqual(preview.spaces.map(\.name), ["Desk"])
        XCTAssertFalse(preview.hasOpen)
        let confirmed = preview.spaces.map(\.space)

        agent.on = true
        let asked = seen.all.count
        let busy = try await session.deleteLocalProfile(
            operation: UUID(), profile: "Profile 1", spaces: confirmed)
        XCTAssertEqual(busy.outcome, .refused)
        XCTAssertEqual(busy.refusal, .agentRunning)
        XCTAssertEqual(seen.all.count, asked + 1)
        agent.on = false

        // A cancel under an operation without a deletion changes nothing
        // and asks nothing of the app.
        let nothing = try await session.cancelLocalProfileDeletion(
            operation: UUID(), profile: "Profile 1")
        XCTAssertEqual(nothing.outcome, .notDeleted)
        XCTAssertEqual(seen.all.count, asked + 1)

        let deleted = try await session.deleteLocalProfile(
            operation: UUID(), profile: "Profile 1", spaces: confirmed)
        XCTAssertEqual(deleted.outcome, .deleted)
        XCTAssertGreaterThan(deleted.revision, 0)
        let kinds = seen.all[(asked + 1)...].compactMap { effect -> String? in
            switch effect.kind {
            case .observeProfile?: return "observeProfile"
            case .observeSpace?: return "observeSpace"
            case .hideSpace?: return "hideSpace"
            case .deleteProfile?: return "deleteProfile"
            default: return nil
            }
        }
        XCTAssertEqual(
            kinds,
            ["observeProfile", "observeSpace", "hideSpace", "observeProfile", "observeProfile",
             "deleteProfile"])
        let open = try await session.listProfileDeletions()
        XCTAssertTrue(open.isEmpty)
        let rows = try await session.refresh(.profiles).profiles.profiles
        XCTAssertEqual(rows.map(\.id), ["Default"])
        let report = try await session.close()
        XCTAssertEqual(report, .clean)
    }

    /// ABI 1.36: the effect handler passed to `open` is in place before the
    /// session takes its first event, so the mount's native Profile list is
    /// answered at the first ask and the store follows the device at once.
    /// (A handler set after `open` saw that list declined, and the store
    /// followed only when the core asked again about ten seconds later.) The
    /// app then has the store follow its list on demand.
    func testTheMountsNativeListIsAnsweredAtTheFirstAsk() async throws {
        let directory = try account()
        let first = try await AccountSession.open(request(directory, empty: true))
        _ = try await firstRows(first)
        let none = try await first.lastPinScopeConversion()
        XCTAssertFalse(none.converted)
        XCTAssertTrue(none.operation.isEmpty)
        _ = try await first.close()

        let seen = Effects()
        let session = try await AccountSession.open(
            request(directory, empty: false), onEffect: { seen.add($0) })
        let changes = Changes()
        session.onChange { families, revision in changes.add(families, revision) }
        // The handler saw the mount's question for the list: it was not
        // declined. The app answers it a moment later.
        var waited = 0
        while seen.all.isEmpty && waited < 100 {
            try await Task.sleep(nanoseconds: 10_000_000)
            waited += 1
        }
        XCTAssertEqual(seen.all.count, 1)
        let asked = seen.all[0]
        XCTAssertEqual(asked.kind, .observeProfiles(Phi_Host_V1_Empty()))
        try session.completeEffect(
            asked.profilesObserved([(id: "Default", name: "Person 1"), (id: "Outside", name: "Made outside")]))
        // The store follows it at once: well within a second, not ten.
        waited = 0
        while changes.all.isEmpty && waited < 100 {
            try await Task.sleep(nanoseconds: 10_000_000)
            waited += 1
        }
        XCTAssertEqual(changes.all.first?.0, [.profiles, .spaces])
        let rows = try await session.refresh(.profiles).profiles.profiles
        XCTAssertEqual(rows.map(\.id), ["Default", "Outside"])
        XCTAssertEqual(rows.map(\.available), [true, true])

        // The app has the store follow its list now: Outside left the device.
        let follow = Task { try await session.followNativeProfiles() }
        waited = 0
        while seen.all.count < 2 && waited < 100 {
            try await Task.sleep(nanoseconds: 10_000_000)
            waited += 1
        }
        XCTAssertEqual(seen.all.count, 2)
        try session.completeEffect(
            seen.all[1].profilesObserved([(id: "Default", name: "Person 1")]))
        let followed = try await follow.value
        XCTAssertEqual(followed.outcome, .changed)
        XCTAssertEqual(followed.absent, ["Outside"])
        XCTAssertTrue(followed.takenIn.isEmpty)
        XCTAssertTrue(followed.returned.isEmpty)
        let after = try await session.refresh(.profiles).profiles.profiles
        XCTAssertEqual(after.map(\.available), [true, false])
        let report = try await session.close()
        XCTAssertEqual(report, .clean)
    }

    func testTheAnswersToTheNativeProfileEffectsNameTheirEffect() throws {
        var names = Phi_Host_V1_Effect()
        names.token.mount = 5
        names.token.serial = 11
        names.checkProfileNames.candidates = ["Work", "Work (2)"]
        let checked = names.profileNamesChecked(
            profiles: [(id: "Default", name: "Person 1")], refused: ["Work"])
        XCTAssertEqual(checked.token, names.token)
        XCTAssertEqual(checked.profileNames.checked.profiles.map(\.id), ["Default"])
        XCTAssertEqual(checked.profileNames.checked.profiles.map(\.name), ["Person 1"])
        XCTAssertEqual(checked.profileNames.checked.refused, ["Work"])
        XCTAssertEqual(names.declined(), names.profileNamesUnavailable())
        guard case .unavailable? = names.declined().profileNames.kind else {
            return XCTFail("an app that cannot answer says so")
        }

        var create = Phi_Host_V1_Effect()
        create.token.mount = 5
        create.token.serial = 12
        create.createProfile.creation = Data(repeating: 3, count: 16)
        create.createProfile.name = "Work (2)"
        let incarnation = Data(repeating: 7, count: 32)
        let created = create.profileCreated(profile: "Profile 3", incarnation: incarnation)
        XCTAssertEqual(created.token, create.token)
        XCTAssertEqual(created.profileCreation.created.profile, "Profile 3")
        XCTAssertEqual(created.profileCreation.created.incarnation, incarnation)
        guard case .notCreated? = create.profileNotCreated().profileCreation.kind else {
            return XCTFail("a creation that made nothing says so")
        }
        let gone = create.profileGone(profile: "Profile 3", incarnation: incarnation)
        XCTAssertEqual(gone.token, create.token)
        XCTAssertEqual(gone.profileCreation.gone.profile, "Profile 3")
        XCTAssertEqual(gone.profileCreation.gone.incarnation, incarnation)
        // An app that cannot do the work promises nothing about the Profile.
        XCTAssertEqual(create.declined(), create.profileCreationUnresolved())
        guard case .unresolved? = create.declined().profileCreation.kind else {
            return XCTFail("an app that cannot say makes no promise")
        }
    }

    func testAMountThatIsNotAdmittedThrowsAndLeavesNothingMounted() async throws {
        let directory = try account()
        do {
            _ = try await AccountSession.open(request(directory, empty: false))
            XCTFail("an account that was never activated mounted")
        } catch AccountSessionError.unavailable(let unavailable) {
            XCTAssertEqual(unavailable.failure, .notActivated)
        }
        // The directory still mounts as an empty account afterwards.
        let session = try await AccountSession.open(request(directory, empty: true))
        let report = try await session.close()
        XCTAssertEqual(report, .clean)
    }

    func testConcurrentCommandsEachGetTheirOwnAnswer() async throws {
        let directory = try account()
        let session = try await AccountSession.open(request(directory, empty: true))
        _ = try await firstRows(session)
        let count = 24
        let answers = try await withThrowingTaskGroup(of: (Int, Phi_Host_V1_Outcome).self) { group in
            for index in 0..<count {
                group.addTask {
                    let outcome = try await session.execute(operation: UUID()) {
                        $0.createFolder.title = "Folder \(index)"
                        $0.createFolder.destination.owner.profile = "Default"
                        $0.createFolder.destination.owner.space.defaultSpace = Phi_Host_V1_Empty()
                        $0.createFolder.destination.useRoot = Phi_Host_V1_Empty()
                    }
                    return (index, outcome)
                }
            }
            var all: [(Int, Phi_Host_V1_Outcome)] = []
            for try await answer in group {
                all.append(answer)
            }
            return all
        }
        XCTAssertEqual(answers.count, count)
        var created = Set<String>()
        var revisions = Set<Int64>()
        for (_, outcome) in answers {
            guard case .created(let ids)? = outcome.kind, ids.ids.count == 1 else {
                return XCTFail("\(outcome)")
            }
            created.insert(ids.ids[0])
            revisions.insert(outcome.revision)
        }
        // Every command made its own row at its own revision.
        XCTAssertEqual(created.count, count)
        XCTAssertEqual(revisions, Set((2...Int64(count + 1))))
        let shelf = try await session.refresh(.bookmarks)
        XCTAssertEqual(shelf.revision, Int64(count + 1))
        XCTAssertEqual(Set(shelf.bookmarks.bookmarks.dropFirst().map(\.id)), created)
        let report = try await session.close()
        XCTAssertEqual(report, .clean)
    }

    /// The planned ID of a Space creation depends on the store and the
    /// operation only (ABI 1.33): a host reserves an operation, plans the ID
    /// before it knows the content and creates the Space under it later.
    func testASpaceIsPlannedBeforeItsContentIsKnownAndCreatedUnderThatIDOnce() async throws {
        let directory = try account()
        let session = try await AccountSession.open(request(directory, empty: true))
        _ = try await firstRows(session)
        let reserved = UUID()
        func creation(_ name: String, after: String?) -> (inout Phi_Host_V1_Command) -> Void {
            { command in
                command.createSpace.profile = "Default"
                command.createSpace.name = name
                command.createSpace.colorHex = name.isEmpty ? "" : "#5856D6"
                command.createSpace.iconName = name.isEmpty ? "" : "emoji:1F916"
                command.createSpace.rootTitle = name.isEmpty ? "" : "Bookmarks"
                if let after { command.createSpace.after = after }
            }
        }
        // Through phi_core_planned_ids_v1 directly: other content, other anchor,
        // another expected revision, the same IDs.
        func submission(_ operation: UUID, _ store: Data, _ revision: Int64?,
                        _ fill: (inout Phi_Host_V1_Command) -> Void) -> Phi_Host_V1_Submission {
            var submission = Phi_Host_V1_Submission()
            submission.execute.operation = withUnsafeBytes(of: operation.uuid) { Data($0) }
            submission.execute.store = store
            if let revision { submission.execute.expectedRevision = revision }
            fill(&submission.execute.command)
            return submission
        }
        let store = session.mounted.store
        let early = try CoreClient.plannedIDs(submission(reserved, store, nil, creation("", after: nil)))
        let late = try CoreClient.plannedIDs(
            submission(reserved, store, 9, creation("R1", after: "default-space")))
        guard case .spaceCreated(let planned)? = early.kind else { return XCTFail("\(early)") }
        XCTAssertEqual(late, early)
        let other = try CoreClient.plannedIDs(submission(UUID(), store, nil, creation("", after: nil)))
        XCTAssertNotEqual(other, early)
        var otherStore = store
        otherStore[otherStore.startIndex] ^= 0xFF
        let elsewhere = try CoreClient.plannedIDs(submission(reserved, otherStore, nil, creation("", after: nil)))
        XCTAssertNotEqual(elsewhere, early)
        // The Space created under the reserved operation has the planned ID.
        let made = try await session.execute(operation: reserved, creation("R1", after: nil))
        guard case .spaceCreated(let space)? = made.kind else { return XCTFail("\(made)") }
        XCTAssertEqual(space, planned)
        // The operation creates one Space: a repeat with other content fails,
        // a repeat with the same content answers from the receipt.
        do {
            _ = try await session.execute(operation: reserved, creation("R2", after: nil))
            XCTFail("a repeat with other content was accepted")
        } catch AccountSessionError.failed(let error) {
            XCTAssertEqual(error.code, .operationIDConflict)
        }
        let again = try await session.execute(operation: reserved, creation("R1", after: nil))
        XCTAssertEqual(again, made)
        let strip = try await session.refresh(.spaces)
        XCTAssertEqual(strip.spaces.spaces.map(\.id), ["default-space", planned.id])
        let report = try await session.close()
        XCTAssertEqual(report, .clean)
    }

    func testAFolderWithItsBookmarksIsNamedBeforeItIsSentAndShowsAfterOneChange() async throws {
        let directory = try account()
        let session = try await AccountSession.open(request(directory, empty: true))
        _ = try await firstRows(session)
        let changes = Changes()
        session.onChange { families, revision in changes.add(families, revision) }
        var destination = Phi_Host_V1_BookmarkDestination()
        destination.owner.profile = "Default"
        destination.owner.space.defaultSpace = Phi_Host_V1_Empty()
        destination.useRoot = Phi_Host_V1_Empty()
        let bookmarks = ["a.test", "b.test", "c.test"].map { text -> Phi_Host_V1_FolderBookmark in
            var bookmark = Phi_Host_V1_FolderBookmark()
            bookmark.url.userText = text
            bookmark.emptyTitle = .useURL
            return bookmark
        }
        let fill = AccountSession.folderWithBookmarks(
            title: "Saved tabs", destination: destination, bookmarks: bookmarks)
        let operation = UUID()
        let planned = try session.plannedIDs(operation: operation, fill)
        guard case .created(let names)? = planned.kind else { return XCTFail("\(planned)") }
        XCTAssertEqual(names.ids.count, 4)
        let created = try await session.execute(operation: operation, fill)
        guard case .created(let ids)? = created.kind else { return XCTFail("\(created)") }
        XCTAssertEqual(ids, names)
        // One change for the folder and its three bookmarks.
        XCTAssertEqual(changes.all.count, 1)
        XCTAssertEqual(changes.all.first?.0, [.bookmarks])
        let shelf = try await session.refresh(.bookmarks)
        let folder = shelf.bookmarks.bookmarks.first { $0.id == names.ids[0] }
        XCTAssertEqual(folder?.folder, true)
        XCTAssertEqual(folder?.title, "Saved tabs")
        let children = shelf.bookmarks.bookmarks.filter { $0.parent == names.ids[0] }
        XCTAssertEqual(children.map(\.id), Array(names.ids.dropFirst()))
        XCTAssertEqual(children.map(\.url), ["https://a.test", "https://b.test", "https://c.test"])
        let report = try await session.close()
        XCTAssertEqual(report, .clean)
    }

    func testBookmarksBecomePinsAndBackInOneChangeOfBothFamilies() async throws {
        let directory = try account()
        let session = try await AccountSession.open(request(directory, empty: true))
        _ = try await firstRows(session)
        var destination = Phi_Host_V1_BookmarkDestination()
        destination.owner.profile = "Default"
        destination.owner.space.defaultSpace = Phi_Host_V1_Empty()
        destination.useRoot = Phi_Host_V1_Empty()
        let made = try await session.execute(operation: UUID()) {
            $0.createBookmark.url.serialized = "https://split.test/"
            $0.createBookmark.title = "Split"
            $0.createBookmark.emptyTitle = .preserve
            $0.createBookmark.secondary.url.serialized = "https://split-b.test/"
            $0.createBookmark.destination = destination
        }
        guard case .created(let bookmark)? = made.kind else { return XCTFail("\(made)") }
        let changes = Changes()
        session.onChange { families, revision in changes.add(families, revision) }
        var target = Phi_Host_V1_PinOwner()
        target.profile = "Default"
        let toPins = AccountSession.bookmarksToPins(
            [(id: bookmark.ids[0], split: true)], source: destination.owner, target: target,
            scopeGeneration: 0)
        let operation = UUID()
        let planned = try session.plannedIDs(operation: operation, toPins)
        guard case .created(let pins)? = planned.kind else { return XCTFail("\(planned)") }
        XCTAssertEqual(pins.ids.count, 2)
        let converted = try await session.execute(operation: operation, toPins)
        guard case .created(let ids)? = converted.kind else { return XCTFail("\(converted)") }
        XCTAssertEqual(ids, pins)
        XCTAssertEqual(changes.all.count, 1)
        XCTAssertEqual(changes.all.first?.0, [.pins, .bookmarks])
        let shown = try await session.refresh(.pins)
        XCTAssertEqual(shown.pins.pins.map(\.id), pins.ids)
        XCTAssertEqual(shown.pins.pins.map(\.url), ["https://split.test/", "https://split-b.test/"])

        let back = AccountSession.pinToBookmark(
            pins.ids[1], owner: target, scopeGeneration: 0, destination: destination, index: 0)
        let named = try session.plannedIDs(operation: UUID(), back)
        guard case .created(let one)? = named.kind else { return XCTFail("\(named)") }
        XCTAssertEqual(one.ids.count, 1)
        let restored = try await session.execute(operation: UUID(), back)
        guard case .created? = restored.kind else { return XCTFail("\(restored)") }
        XCTAssertEqual(changes.all.count, 2)
        let shelf = try await session.refresh(.bookmarks)
        let row = shelf.bookmarks.bookmarks.first { $0.title == "Split" }
        XCTAssertEqual(row?.secondaryURL, "https://split-b.test/")
        let left = try await session.refresh(.pins)
        XCTAssertTrue(left.pins.pins.isEmpty)
        let report = try await session.close()
        XCTAssertEqual(report, .clean)
    }

    func testACopyIsNamedBeforeItIsSentAndShowsAfterOneChange() async throws {
        let directory = try account()
        let session = try await AccountSession.open(request(directory, empty: true))
        _ = try await firstRows(session)
        var destination = Phi_Host_V1_BookmarkDestination()
        destination.owner.profile = "Default"
        destination.owner.space.defaultSpace = Phi_Host_V1_Empty()
        destination.useRoot = Phi_Host_V1_Empty()
        let folder = try await session.execute(operation: UUID()) {
            $0.createFolder.title = "Reading"
            $0.createFolder.destination = destination
        }
        guard case .created(let folderIDs)? = folder.kind else { return XCTFail("\(folder)") }
        let made = try await session.execute(operation: UUID()) {
            $0.createBookmark.url.serialized = "https://read.test/"
            $0.createBookmark.title = "Read"
            $0.createBookmark.emptyTitle = .preserve
            $0.createBookmark.destination.owner = destination.owner
            $0.createBookmark.destination.folder = folderIDs.ids[0]
        }
        guard case .created(let bookmarkIDs)? = made.kind else { return XCTFail("\(made)") }
        let changes = Changes()
        session.onChange { families, revision in changes.add(families, revision) }
        let fill = AccountSession.copyBookmarks(
            [(id: folderIDs.ids[0], whole: true), (id: bookmarkIDs.ids[0], whole: false)],
            source: destination.owner, destination: destination)
        let operation = UUID()
        let planned = try session.plannedIDs(operation: operation, fill)
        guard case .created(let copies)? = planned.kind else { return XCTFail("\(planned)") }
        XCTAssertEqual(copies.ids.count, 2)
        let copied = try await session.execute(operation: operation, fill)
        guard case .created(let ids)? = copied.kind else { return XCTFail("\(copied)") }
        XCTAssertEqual(ids, copies)
        XCTAssertEqual(changes.all.count, 1)
        XCTAssertEqual(changes.all.first?.0, [.bookmarks])
        let shelf = try await session.refresh(.bookmarks)
        let child = shelf.bookmarks.bookmarks.first { $0.id == copies.ids[1] }
        XCTAssertEqual(child?.parent, copies.ids[0])
        XCTAssertEqual(child?.title, "Read")
        let report = try await session.close()
        XCTAssertEqual(report, .clean)
    }

    func testImagesAreWrittenInOneBatchAndReadBackUnderTheRowRevision() async throws {
        let directory = try account()
        let session = try await AccountSession.open(request(directory, empty: true))
        _ = try await firstRows(session)
        let made = try await session.execute(operation: UUID()) {
            $0.createBookmark.url.serialized = "https://read.test/"
            $0.createBookmark.title = "Read"
            $0.createBookmark.emptyTitle = .preserve
            $0.createBookmark.destination.owner.profile = "Default"
            $0.createBookmark.destination.owner.space.defaultSpace = Phi_Host_V1_Empty()
            $0.createBookmark.destination.useRoot = Phi_Host_V1_Empty()
        }
        guard case .created(let ids)? = made.kind else { return XCTFail("\(made)") }
        let row = ids.ids[0]
        let before = try await session.refresh(.bookmarks)
        let shown = before.bookmarks.bookmarks.first { $0.id == row }
        XCTAssertEqual(shown?.imagePrimary, false)
        let changes = Changes()
        session.onChange { families, revision in changes.add(families, revision) }
        let written = try await session.setRowImages([
            AccountSession.rowImageWrite(row: row, encoded: Data([1, 2, 3])),
            AccountSession.rowImageWrite(
                row: row, pane: 1, encoded: Data([4]), expectedURL: "https://other.test/"),
            AccountSession.rowImageWrite(row: row, pane: 2, encoded: Data([5])),
        ])
        XCTAssertEqual(written.results.map(\.outcome), [.changed, .urlMismatch, .refused])
        XCTAssertEqual(written.results[2].rejection.code, .invalidState)
        XCTAssertEqual(written.revision, before.revision + 1)
        XCTAssertEqual(changes.all.count, 1)
        XCTAssertEqual(changes.all.first?.0, [.bookmarks])
        // The same image again changes nothing and tells nothing.
        let again = try await session.setRowImages([
            AccountSession.rowImageWrite(row: row, encoded: Data([1, 2, 3]))
        ])
        XCTAssertEqual(again.results.map(\.outcome), [.unchanged])
        XCTAssertEqual(changes.all.count, 1)
        let after = try await session.refresh(.bookmarks)
        let tagged = after.bookmarks.bookmarks.first { $0.id == row }
        XCTAssertEqual(tagged?.imagePrimary, true)
        XCTAssertEqual(tagged?.imageSecondary, false)
        XCTAssertEqual(tagged?.revision, written.revision)
        let read = try await session.readRowImages([row, "missing"])
        XCTAssertTrue(read.complete)
        XCTAssertEqual(read.rows.map(\.found), [true, false])
        XCTAssertEqual(read.rows[0].revision, tagged?.revision)
        XCTAssertEqual(read.rows[0].primary.image.encoded, Data([1, 2, 3]))
        XCTAssertFalse(read.rows[0].hasSecondary)
        let report = try await session.close()
        XCTAssertEqual(report, .clean)
    }

    func testAnImportedChunkAnswersEachRowAndARepeatAnswersFromItsReceipt() async throws {
        let directory = try account()
        let session = try await AccountSession.open(request(directory, empty: true))
        _ = try await firstRows(session)
        var destination = Phi_Host_V1_BookmarkDestination()
        destination.owner.profile = "Default"
        destination.owner.space.defaultSpace = Phi_Host_V1_Empty()
        destination.useRoot = Phi_Host_V1_Empty()
        func row(_ parent: UInt32?, folder: String? = nil, url: String? = nil,
                 second: String? = nil) -> Phi_Host_V1_ImportedRow {
            var row = Phi_Host_V1_ImportedRow()
            if let parent { row.parent = parent }
            if let folder { row.folder = folder }
            if let url {
                row.bookmark.url.serialized = url
                row.bookmark.emptyTitle = .useURL
                if let second { row.bookmark.secondary.url.serialized = second }
            }
            row.source = 3
            return row
        }
        let fill = AccountSession.importBookmarks(
            [row(nil, folder: "Imported From Arc"), row(0, url: "https://one.test/"),
             row(0, url: "https://a/a b"), row(0, url: "https://two.test/", second: "https://a/a b")],
            destination: destination)
        let operation = UUID()
        let planned = try session.plannedIDs(operation: operation, fill)
        guard case .created(let ids)? = planned.kind else { return XCTFail("\(planned)") }
        XCTAssertEqual(ids.ids.count, 4)
        let changes = Changes()
        session.onChange { families, revision in changes.add(families, revision) }
        let answer = try await session.importBookmarks(operation: operation, fill)
        guard case .created(let written)? = answer.outcome.kind else { return XCTFail("\(answer)") }
        XCTAssertEqual(written.ids, [ids.ids[0], ids.ids[1], ids.ids[3]])
        XCTAssertEqual(answer.rows.map(\.id), [ids.ids[0], ids.ids[1], "", ids.ids[3]])
        XCTAssertEqual(answer.rows.map(\.skipped), [false, false, true, false])
        XCTAssertEqual(answer.rows.map(\.secondPaneDropped), [false, false, false, true])
        XCTAssertEqual(changes.all.count, 1)
        XCTAssertEqual(changes.all.first?.0, [.bookmarks])
        // The same chunk again answers the same and announces nothing.
        let again = try await session.importBookmarks(operation: operation, fill)
        XCTAssertEqual(again, answer)
        XCTAssertEqual(changes.all.count, 1)
        // The next chunk goes under the planned folder.
        var inside = destination
        inside.folder = ids.ids[0]
        let next = try await session.importBookmarks(
            operation: UUID(),
            AccountSession.importBookmarks([row(nil, url: "https://three.test/")], destination: inside))
        guard case .created? = next.outcome.kind else { return XCTFail("\(next)") }
        let shelf = try await session.refresh(.bookmarks)
        let children = shelf.bookmarks.bookmarks.filter { $0.parent == ids.ids[0] }.map(\.url)
        XCTAssertEqual(children, ["https://one.test/", "https://two.test/", "https://three.test/"])
        let report = try await session.close()
        XCTAssertEqual(report, .clean)
    }

    func testImportedPinsAnswerEachEntryAndARepeatAnswersFromItsReceipt() async throws {
        let directory = try account()
        let session = try await AccountSession.open(request(directory, empty: true))
        _ = try await firstRows(session)
        let shelf = try await session.refresh(.pins)
        func entry(_ title: String, _ url: String, second: String? = nil) -> Phi_Host_V1_ImportedPin {
            var pin = Phi_Host_V1_ImportedPin()
            pin.title = title
            pin.url.serialized = url
            if let second {
                pin.second.title = title + " second"
                pin.second.url.serialized = second
                pin.layout = "vertical"
            }
            return pin
        }
        var owner = Phi_Host_V1_CopyOwner()
        owner.owner.profile = "Default"
        owner.scopeGeneration = shelf.pins.scopeGeneration
        let fill = AccountSession.importPins(
            [entry("B", "https://b.test/", second: "https://b-two.test/"),
             entry("Bad", "https://a/a b"), entry("C", "https://c.test/", second: "https://a/a b")],
            owners: [owner])
        let operation = UUID()
        let planned = try session.plannedIDs(operation: operation, fill)
        guard case .created(let ids)? = planned.kind else { return XCTFail("\(planned)") }
        XCTAssertEqual(ids.ids.count, 5)
        let changes = Changes()
        session.onChange { families, revision in changes.add(families, revision) }
        let answer = try await session.importPins(operation: operation, fill)
        guard case .created(let written)? = answer.outcome.kind else { return XCTFail("\(answer)") }
        XCTAssertEqual(written.ids, [ids.ids[0], ids.ids[1], ids.ids[3]])
        XCTAssertEqual(answer.entries.map(\.skipped), [false, true, false])
        XCTAssertEqual(answer.entries.map(\.secondPageDropped), [false, false, true])
        XCTAssertEqual(answer.entries[0].copies.map(\.secondID), [ids.ids[1]])
        XCTAssertEqual(answer.entries[2].copies.map(\.id), [ids.ids[3]])
        XCTAssertEqual(changes.all.count, 1)
        XCTAssertEqual(changes.all.first?.0, [.pins])
        let again = try await session.importPins(operation: operation, fill)
        XCTAssertEqual(again, answer)
        XCTAssertEqual(changes.all.count, 1)
        let pins = try await session.refresh(.pins)
        XCTAssertEqual(pins.pins.pins.map(\.title), ["B", "B second", "C"])
        let report = try await session.close()
        XCTAssertEqual(report, .clean)
    }

    func testSplitsOfThreeAndFourPanesTravelThroughTheBinding() async throws {
        let directory = try account()
        let session = try await AccountSession.open(request(directory, empty: true))
        _ = try await firstRows(session)
        var owner = Phi_Host_V1_PinOwner()
        owner.profile = "Default"
        let generation = try await session.refresh(.pins).pins.scopeGeneration
        func url(_ text: String) -> Phi_Host_V1_UrlInput {
            var input = Phi_Host_V1_UrlInput()
            input.serialized = text
            return input
        }
        // One Pin alone, then a split of three in pane order C, A, B.
        var solo = Phi_Host_V1_NewPin()
        solo.title = "Solo"
        solo.url = url("https://solo.test/")
        let split = AccountSession.splitPins(
            [(title: "C", url: url("https://c.test/")), (title: "A", url: url("https://a.test/")),
             (title: "B", url: url("https://b.test/"))],
            layout: "grid", first: 1)
        XCTAssertEqual(split.map(\.panes), [[1, 2, 3], [1, 2, 3], [1, 2, 3]])
        let create: (inout Phi_Host_V1_Command) -> Void = {
            $0.createPins.owner = owner
            $0.createPins.scopeGeneration = generation
            $0.createPins.entries = [solo] + split
        }
        let operation = UUID()
        let planned = try session.plannedIDs(operation: operation, create)
        guard case .created(let ids)? = planned.kind else { return XCTFail("\(planned)") }
        let made = try await session.execute(operation: operation, create)
        guard case .created(let created)? = made.kind else { return XCTFail("\(made)") }
        XCTAssertEqual(created, ids)
        let (c, a, b) = (ids.ids[1], ids.ids[2], ids.ids[3])
        var shown = try await session.refresh(.pins).pins
        let row = { (id: String) in shown.pins.first { $0.id == id }! }
        XCTAssertEqual(row(a).panes, [c, a, b])
        XCTAssertEqual(row(a).paneIndex, 1)
        XCTAssertNil(row(ids.ids[0]).paneIndex)
        XCTAssertEqual(row(c).layout, "grid")
        XCTAssertNotNil(row(c).created)
        XCTAssertEqual(row(c).createdMs, row(c).updatedMs)
        // Grid order is the order of the rows, not the order of the panes.
        XCTAssertEqual(shown.gridUnit(of: a), [c, a, b])
        XCTAssertEqual(shown.gridUnit(of: ids.ids[0]), [ids.ids[0]])
        // Reorder the panes; then close one pane: three leave a pair.
        let reordered = try await session.execute(
            operation: UUID(),
            AccountSession.setPinPanes(
                a, panes: [a, b, c], owner: owner, scopeGeneration: generation))
        guard case .changed? = reordered.kind else { return XCTFail("\(reordered)") }
        shown = try await session.refresh(.pins).pins
        XCTAssertEqual(row(c).panes, [a, b, c])
        let closed = try await session.execute(
            operation: UUID(),
            AccountSession.deletePin(b, owner: owner, scopeGeneration: generation, onlyThisPane: true))
        guard case .changed? = closed.kind else { return XCTFail("\(closed)") }
        shown = try await session.refresh(.pins).pins
        XCTAssertEqual(shown.pins.map(\.id).sorted(), [ids.ids[0], c, a].sorted())
        XCTAssertTrue(row(a).panes.isEmpty)
        XCTAssertEqual(row(a).partner, c)
        // A list of two is refused: a pair is the partner form.
        let two = try await session.execute(
            operation: UUID(),
            AccountSession.setPinPanes(a, panes: [a, c], owner: owner, scopeGeneration: generation))
        guard case .rejected(let refused)? = two.kind else { return XCTFail("\(two)") }
        XCTAssertEqual(refused.code, .invalidState)

        // A bookmark of four panes, read back, converted by its statement.
        var destination = Phi_Host_V1_BookmarkDestination()
        destination.owner.profile = "Default"
        destination.owner.space.defaultSpace = Phi_Host_V1_Empty()
        destination.useRoot = Phi_Host_V1_Empty()
        let bookmark = try await session.execute(operation: UUID()) {
            $0.createBookmark.url = url("https://one.test/")
            $0.createBookmark.title = "Four"
            $0.createBookmark.emptyTitle = .preserve
            $0.createBookmark.secondary.url = url("https://two.test/")
            $0.createBookmark.extraPanes = [
                AccountSession.extraPane(url: url("https://three.test/"), title: "Three"),
                AccountSession.extraPane(url: url("https://four.test/")),
            ]
            $0.createBookmark.destination = destination
        }
        guard case .created(let made4)? = bookmark.kind else { return XCTFail("\(bookmark)") }
        let shelf = try await session.refresh(.bookmarks)
        let four = shelf.bookmarks.bookmarks.first { $0.id == made4.ids[0] }!
        XCTAssertEqual(four.extraPanes.map(\.url), ["https://three.test/", "https://four.test/"])
        XCTAssertEqual(four.extraPanes.map(\.hasTitle), [true, false])
        XCTAssertEqual(four.source, 0)
        XCTAssertNotNil(four.created)
        XCTAssertTrue(four.conversionStatement == (id: four.id, split: true, extraPanes: 2))
        // Clearing the panes is a patch of its own; setting them again too.
        let cleared = try await session.execute(operation: UUID()) {
            $0.editBookmark.id = four.id
            $0.editBookmark.owner = destination.owner
            $0.editBookmark.emptyTitle = .preserve
            $0.editBookmark.extraPanes = .clearing
        }
        guard case .changed? = cleared.kind else { return XCTFail("\(cleared)") }
        let set = try await session.execute(operation: UUID()) {
            $0.editBookmark.id = four.id
            $0.editBookmark.owner = destination.owner
            $0.editBookmark.emptyTitle = .preserve
            $0.editBookmark.extraPanes = .setting([
                AccountSession.extraPane(url: url("https://three.test/"), title: "Three"),
                AccountSession.extraPane(url: url("https://four.test/")),
            ])
        }
        guard case .changed? = set.kind else { return XCTFail("\(set)") }
        let statement = try await session.refresh(.bookmarks).bookmarks.bookmarks
            .first { $0.id == four.id }!.conversionStatement
        let toPins = AccountSession.bookmarksToPins(
            [statement], source: destination.owner, target: owner, scopeGeneration: generation)
        let pinsOperation = UUID()
        let named = try session.plannedIDs(operation: pinsOperation, toPins)
        guard case .created(let pinIDs)? = named.kind else { return XCTFail("\(named)") }
        XCTAssertEqual(pinIDs.ids.count, 4)
        let converted = try await session.execute(operation: pinsOperation, toPins)
        guard case .created(let convertedIDs)? = converted.kind else { return XCTFail("\(converted)") }
        XCTAssertEqual(convertedIDs, pinIDs)
        shown = try await session.refresh(.pins).pins
        XCTAssertEqual(row(pinIDs.ids[0]).panes, pinIDs.ids)
        XCTAssertEqual(
            pinIDs.ids.map { row($0).url },
            ["https://one.test/", "https://two.test/", "https://three.test/", "https://four.test/"])
        let report = try await session.close()
        XCTAssertEqual(report, .clean)
    }

    func testTheCoresOwnScopeApplicationNamesTheOperationOfItsIDChanges() async throws {
        let directory = try account()
        let session = try await AccountSession.open(request(directory, empty: true))
        _ = try await firstRows(session)
        let applied = ScopeApplications()
        session.onPinScopeApplied { applied.add($0) }
        var owner = Phi_Host_V1_PinOwner()
        owner.profile = "Default"
        let generation = try await session.refresh(.pins).pins.scopeGeneration
        let made = try await session.execute(operation: UUID()) {
            $0.createPins.owner = owner
            $0.createPins.scopeGeneration = generation
            var pin = Phi_Host_V1_NewPin()
            pin.title = "A"
            pin.url.serialized = "https://a.test/"
            $0.createPins.entries = [pin]
        }
        guard case .created(let before)? = made.kind else { return XCTFail("\(made)") }
        let requested = try await session.execute(operation: UUID()) {
            $0.changePinScope.source = .profile
            $0.changePinScope.target = .space
            $0.changePinScope.generation = generation
        }
        guard case .pinScopeRequested? = requested.kind else { return XCTFail("\(requested)") }
        // The core applies the choice by itself and announces it once.
        var waited = 0
        while applied.all.isEmpty && waited < 100 {
            try await Task.sleep(nanoseconds: 50_000_000)
            waited += 1
        }
        XCTAssertEqual(applied.all.count, 1)
        let event = applied.all[0]
        XCTAssertEqual(event.operation.count, 16)
        let shown = try await session.refresh(.pins).pins
        XCTAssertEqual(shown.scope, .space)
        XCTAssertGreaterThanOrEqual(session.announcedRevision, event.revision)
        let changes = try await session.pinIDChanges(operation: event.operation)
        XCTAssertTrue(changes.converted)
        // A host that missed the event reads the last conversion (ABI 1.36).
        let last = try await session.lastPinScopeConversion()
        XCTAssertTrue(last.converted)
        XCTAssertEqual(last.operation, event.operation)
        var space = Phi_Host_V1_PinOwner()
        space.space.profile = "Default"
        space.space.space.defaultSpace = Phi_Host_V1_Empty()
        XCTAssertEqual(changes.newIDs(for: space), [before.ids[0]: shown.pins[0].id])
        XCTAssertEqual(changes.newIDs(for: owner), [:])
        // An operation of no conversion converted nothing.
        let none = try await session.pinIDChanges(operation: UUID())
        XCTAssertFalse(none.converted)
        XCTAssertTrue(none.owners.isEmpty)
        let report = try await session.close()
        XCTAssertEqual(report, .clean)
    }

    /// ABI 1.74: the icons of a bookmark and a folder, the icon of a pinned
    /// split that a conversion carries over, a refusal and an invalid value.
    func testTheCustomIconsOfFoldersBookmarksAndSplits() async throws {
        let session = try await AccountSession.open(request(try account(), empty: true))
        _ = try await firstRows(session)
        var tree = Phi_Host_V1_SpaceOwner()
        tree.profile = "Default"
        tree.space.defaultSpace = Phi_Host_V1_Empty()
        var destination = Phi_Host_V1_BookmarkDestination()
        destination.owner = tree
        destination.useRoot = Phi_Host_V1_Empty()
        let createdFolder = try await session.execute(operation: UUID()) {
            $0.createFolder.title = "F"
            $0.createFolder.destination = destination
        }
        let createdMark = try await session.execute(operation: UUID()) {
            $0.createBookmark.url.serialized = "https://a.test/"
            $0.createBookmark.title = "A"
            $0.createBookmark.emptyTitle = .preserve
            $0.createBookmark.secondary.url.serialized = "https://b.test/"
            $0.createBookmark.destination = destination
        }
        guard case .created(let folders)? = createdFolder.kind,
            case .created(let marks)? = createdMark.kind
        else { return XCTFail("\(createdFolder) \(createdMark)") }
        let folder = folders.ids[0]
        let mark = marks.ids[0]
        func row(_ id: String) async throws -> Phi_Host_V1_BookmarkRow {
            let rows = try await session.refresh(.bookmarks).bookmarks.bookmarks
            return try XCTUnwrap(rows.first { $0.id == id })
        }
        let changes = Changes()
        session.onChange { families, revision in changes.add(families, revision) }

        let colored = try await session.setRowIcons(
            row: folder, .folder(icon: nil, color: "#A1B2C3"))
        XCTAssertEqual(colored.outcome, .set)
        XCTAssertEqual(changes.all.last?.0, [.bookmarks])
        let folderRow = try await row(folder)
        XCTAssertEqual(folderRow.folderColor, "#A1B2C3")
        XCTAssertEqual(folderRow.customIcons.panes, [])

        let icons = Phi_Host_V1_SetRowIcons.OneOf_Icons.bookmark(
            panes: [nil, "emoji:1F680"], split: "phi:star")
        let set = try await session.setRowIcons(row: mark, icons)
        XCTAssertEqual(set.outcome, .set)
        let again = try await session.setRowIcons(row: mark, icons)
        XCTAssertEqual(again.outcome, .unchanged)
        let markRow = try await row(mark)
        XCTAssertEqual(markRow.customIcons.panes, [nil, "emoji:1F680"])
        XCTAssertEqual(markRow.customIcons.split, "phi:star")

        let refused = try await session.setRowIcons(
            row: mark, .bookmark(panes: [nil, nil, "phi:star"], split: nil))
        XCTAssertEqual(refused.outcome, .refused)
        XCTAssertEqual(refused.rejection.code, .invalidState)
        do {
            _ = try await session.setRowIcons(row: folder, .folder(icon: nil, color: "red"))
            XCTFail("a name is no color")
        } catch {
            XCTAssertEqual(error as? CoreStatusError, .invalidArgument)
        }

        var owner = Phi_Host_V1_PinOwner()
        owner.profile = "Default"
        let generation = try await session.refresh(.pins).pins.scopeGeneration
        let converted = try await session.execute(operation: UUID()) {
            var bookmark = Phi_Host_V1_ConvertedBookmark()
            bookmark.id = mark
            bookmark.split = true
            $0.convertBookmarksToPins.bookmarks = [bookmark]
            $0.convertBookmarksToPins.source = tree
            $0.convertBookmarksToPins.target = owner
            $0.convertBookmarksToPins.scopeGeneration = generation
        }
        guard case .created(let ids)? = converted.kind else { return XCTFail("\(converted)") }
        let pins = try await session.refresh(.pins).pins.pins
        XCTAssertEqual(pins.map(\.id), ids.ids)
        XCTAssertEqual(pins.map(\.customIcon), [nil, "emoji:1F680"])
        XCTAssertEqual(pins.map(\.customSplitIcon), ["phi:star", "phi:star"])
        let reset = try await session.setRowIcons(row: ids.ids[1], .pinSplit(icon: nil))
        XCTAssertEqual(reset.outcome, .set)
        XCTAssertEqual(changes.all.last?.0, [.pins])
        let plain = try await session.refresh(.pins).pins.pins
        XCTAssertEqual(plain.map(\.customSplitIcon), [nil, nil])
        let report = try await session.close()
        XCTAssertEqual(report, .clean)
    }

    /// ABI 1.37: a Pin's custom icon is set, read back, unchanged when the same
    /// again, reset, refused for a row that is no Pin, and an invalid value is
    /// refused before the store.
    func testAPinsCustomIconIsSetReadAndReset() async throws {
        let session = try await AccountSession.open(request(try account(), empty: true))
        _ = try await firstRows(session)
        var owner = Phi_Host_V1_PinOwner()
        owner.profile = "Default"
        let generation = try await session.refresh(.pins).pins.scopeGeneration
        let made = try await session.execute(operation: UUID()) {
            $0.createPins.owner = owner
            $0.createPins.scopeGeneration = generation
            var pin = Phi_Host_V1_NewPin()
            pin.title = "A"
            pin.url.serialized = "https://a.test/"
            $0.createPins.entries = [pin]
        }
        guard case .created(let ids)? = made.kind else { return XCTFail("\(made)") }
        let pin = ids.ids[0]
        let plain = try await session.refresh(.pins).pins.pins[0]
        XCTAssertNil(plain.customIcon)
        let changes = Changes()
        session.onChange { families, revision in changes.add(families, revision) }

        let set = try await session.setPinIcon(pin: pin, icon: "emoji:1F680")
        XCTAssertEqual(set.outcome, .set)
        XCTAssertEqual(changes.all.last?.0, [.pins])
        let shown = try await session.refresh(.pins).pins.pins[0]
        XCTAssertEqual(shown.customIcon, "emoji:1F680")
        XCTAssertEqual(shown.revision, set.revision)
        let again = try await session.setPinIcon(pin: pin, icon: "emoji:1F680")
        XCTAssertEqual(again.outcome, .unchanged)
        XCTAssertEqual(again.revision, set.revision)
        let reset = try await session.setPinIcon(pin: pin, icon: nil)
        XCTAssertEqual(reset.outcome, .set)
        let cleared = try await session.refresh(.pins).pins.pins[0]
        XCTAssertNil(cleared.customIcon)
        let missing = try await session.setPinIcon(pin: "no-such-pin", icon: "phi:star")
        XCTAssertEqual(missing.outcome, .refused)
        XCTAssertEqual(missing.rejection.code, .notFound)
        do {
            _ = try await session.setPinIcon(pin: pin, icon: "default")
            XCTFail("the no-icon marker is no icon value")
        } catch {
            XCTAssertEqual(error as? CoreStatusError, .invalidArgument)
        }
        let report = try await session.close()
        XCTAssertEqual(report, .clean)
    }

    /// ABI 1.47: the held-input read of a store that never synced holds
    /// nothing, names the mounted store and the current revision, and a
    /// command changes the revision it reports but no count.
    func testTheHeldInputOfALocalStoreIsEmptyAtTheCurrentRevision() async throws {
        let session = try await AccountSession.open(request(try account(), empty: true))
        let first = try await firstRows(session)
        let held = try await session.readHeldInput()
        XCTAssertEqual(held.store.count, 16)
        XCTAssertEqual(held.revision, first.revision)
        XCTAssertTrue(held.inbound.isEmpty)
        XCTAssertTrue(held.outbound.isEmpty)
        XCTAssertFalse(held.pinInputUnclassified)
        let made = try await session.execute(operation: UUID()) {
            $0.createFolder.title = "Held"
            $0.createFolder.destination.owner.profile = "Default"
            $0.createFolder.destination.owner.space.defaultSpace = Phi_Host_V1_Empty()
            $0.createFolder.destination.useRoot = Phi_Host_V1_Empty()
        }
        let after = try await session.readHeldInput()
        XCTAssertEqual(after.revision, made.revision)
        XCTAssertTrue(after.inbound.isEmpty && after.outbound.isEmpty)
        let report = try await session.close()
        XCTAssertEqual(report, .clean)
    }

    /// ABI 1.51: a store without a Pin identity repair case lists none at the
    /// current revision; the decision and the application built from a
    /// listed case carry exactly what the case states, and a case that the
    /// store does not hold is answered `notFound`.
    func testThePinRepairCommandsAreBuiltFromAListedCase() async throws {
        let session = try await AccountSession.open(request(try account(), empty: true))
        let first = try await firstRows(session)
        let listed = try await session.pinRepairCases()
        XCTAssertEqual(listed.store.count, 16)
        XCTAssertEqual(listed.revision, first.revision)
        XCTAssertTrue(listed.cases.isEmpty)

        var repairCase = Phi_Host_V1_PinRepairCase()
        repairCase.repairCase = Data(repeating: 17, count: 16)
        repairCase.evidenceDigest = Data(repeating: 18, count: 32)
        repairCase.generation = 4
        repairCase.decidable = true
        for (candidate, row) in [(UInt64(1), "pin-a"), (2, "pin-b"), (3, "pin-c")] {
            var source = Phi_Host_V1_PinRepairSource()
            source.row = row
            source.revision = Int64(candidate) + 10
            repairCase.sources.append(source)
            var contribution = Phi_Host_V1_PinRepairCaseContribution()
            contribution.contribution.candidate = candidate
            contribution.contribution.source = row
            contribution.ownerKind = .app
            repairCase.contributions.append(contribution)
        }
        XCTAssertNil(AccountSession.pinRepairApplication(for: repairCase))
        var asked: [UInt64] = []
        let fill = AccountSession.pinRepairDecision(for: repairCase) { listed in
            asked.append(listed.contribution.candidate)
            switch listed.contribution.candidate {
            case 1: return .archive
            case 2: return .keepPaired(partner: repairCase.contributions[2].contribution)
            default: return .keepPaired(partner: repairCase.contributions[1].contribution)
            }
        }
        XCTAssertEqual(asked, [1, 2, 3])
        var command = Phi_Host_V1_Command()
        fill(&command)
        let decision = command.recordPinRepairDecision
        XCTAssertEqual(decision.repairCase, repairCase.repairCase)
        XCTAssertEqual(decision.evidenceDigest, repairCase.evidenceDigest)
        XCTAssertEqual(decision.generation, 4)
        XCTAssertEqual(decision.sources, repairCase.sources)
        XCTAssertEqual(decision.choices.map(\.contribution), repairCase.contributions.map(\.contribution))
        guard case .archive? = decision.choices[0].action else { return XCTFail("\(decision.choices[0])") }
        XCTAssertEqual(decision.choices[1].keep.partner, repairCase.contributions[2].contribution)
        XCTAssertEqual(decision.choices[2].keep.partner, repairCase.contributions[1].contribution)

        // The store holds no such case: the command is answered, not sent
        // around the Store's check.
        let refused = try await session.execute(operation: UUID(), fill)
        XCTAssertEqual(refused.rejected.code, .notFound)

        repairCase.decision.operation = Data(repeating: 61, count: 16)
        let apply = try XCTUnwrap(AccountSession.pinRepairApplication(for: repairCase))
        var application = Phi_Host_V1_Command()
        apply(&application)
        XCTAssertEqual(application.applyPinRepair.repairCase, repairCase.repairCase)
        XCTAssertEqual(application.applyPinRepair.evidenceDigest, repairCase.evidenceDigest)
        XCTAssertEqual(application.applyPinRepair.decision, repairCase.decision.operation)
        XCTAssertEqual(application.applyPinRepair.generation, 4)
        let missing = try await session.execute(operation: UUID(), apply)
        XCTAssertEqual(missing.rejected.code, .notFound)

        let after = try await session.pinRepairCases()
        XCTAssertTrue(after.cases.isEmpty)
        let report = try await session.close()
        XCTAssertEqual(report, .clean)
    }

    /// ABI 1.48: the preview of a bookmark deletion counts a folder with its
    /// content, writes nothing, and the deletion sent at its revision removes
    /// what it counted; a protected root is refused; a local store has no
    /// deletion warnings.
    func testABookmarkDeletionIsPreviewedThenDeletedAtThePreviewsRevision() async throws {
        let session = try await AccountSession.open(request(try account(), empty: true))
        _ = try await firstRows(session)
        var owner = Phi_Host_V1_SpaceOwner()
        owner.profile = "Default"
        owner.space.defaultSpace = Phi_Host_V1_Empty()
        let folder = try await session.execute(operation: UUID()) {
            $0.createFolder.title = "Trip"
            $0.createFolder.destination.owner = owner
            $0.createFolder.destination.useRoot = Phi_Host_V1_Empty()
        }
        guard case .created(let folderIDs)? = folder.kind else { return XCTFail("\(folder)") }
        let made = try await session.execute(operation: UUID()) {
            $0.createBookmark.title = "Inside"
            $0.createBookmark.url.serialized = "https://inside.test/"
            $0.createBookmark.emptyTitle = .preserve
            $0.createBookmark.destination.owner = owner
            $0.createBookmark.destination.folder = folderIDs.ids[0]
        }
        guard case .created? = made.kind else { return XCTFail("\(made)") }
        let preview = try await session.previewBookmarkDeletion(ids: folderIDs.ids, owner: owner)
        XCTAssertFalse(preview.hasRejected)
        XCTAssertEqual(preview.revision, made.revision)
        XCTAssertEqual(
            [preview.roots, preview.folderRoots, preview.bookmarks, preview.folders,
             preview.splits, preview.onAccount],
            [1, 1, 1, 1, 0, 0])
        let root = try await session.refresh(.bookmarks).bookmarks.bookmarks
            .first { !$0.hasParent }?.id ?? ""
        let refused = try await session.previewBookmarkDeletion(ids: [root], owner: owner)
        XCTAssertEqual(refused.rejected.code, .protectedRoot)
        let deleted = try await session.execute(
            operation: UUID(), expectedRevision: preview.revision
        ) {
            $0.deleteBookmarks.ids = folderIDs.ids
            $0.deleteBookmarks.owner = owner
        }
        guard case .changed? = deleted.kind else { return XCTFail("\(deleted)") }
        let rows = try await session.refresh(.bookmarks).bookmarks.bookmarks
        XCTAssertFalse(rows.contains { folderIDs.ids.contains($0.id) })
        let warnings = try await session.bookmarkDeletionWarnings()
        XCTAssertTrue(warnings.warnings.isEmpty)
        XCTAssertFalse(warnings.more)
        let report = try await session.close()
        XCTAssertEqual(report, .clean)
    }

    /// ABI 1.49 (I-46): the binding's presentation of every rejection, store
    /// error, mount failure and code-less result is the reference table that
    /// the core's own mapping is tested against, entry by entry; every code
    /// but the unspecified zero is listed.
    func testThePresentationOfEveryCodeIsTheReferenceTable() throws {
        let root = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent()
        let table = try Phi_Host_V1_PresentationMap(
            serializedBytes: try Data(
                contentsOf: root.appendingPathComponent(
                    "compatibility/host/v1/presentation_map.bin")))
        XCTAssertEqual(
            table.rejections.map(\.code),
            Phi_Host_V1_RejectionCode.allCases.filter { $0 != .unspecified })
        for entry in table.rejections {
            XCTAssertEqual(PhiPresentation.of(entry.code), entry.presentation, "\(entry.code)")
        }
        XCTAssertEqual(
            table.storeErrors.map(\.code),
            Phi_Host_V1_StoreErrorCode.allCases.filter { $0 != .unspecified })
        for entry in table.storeErrors {
            XCTAssertEqual(PhiPresentation.of(entry.code), entry.presentation, "\(entry.code)")
        }
        XCTAssertEqual(
            table.mountFailures.map(\.failure),
            Phi_Host_V1_MountFailure.allCases.filter { $0 != .unspecified && $0 != .store })
        for entry in table.mountFailures {
            XCTAssertEqual(PhiPresentation.of(entry.failure), entry.presentation, "\(entry.failure)")
        }
        XCTAssertNil(PhiPresentation.of(Phi_Host_V1_MountFailure.store))
        XCTAssertEqual(PhiPresentation.cancelled, table.cancelled)
        XCTAssertEqual(PhiPresentation.interrupted, table.interrupted)
        XCTAssertEqual(PhiPresentation.retired, table.retired)
    }

    /// A list of mappings that changes while it is read is an error, and never
    /// a shorter list.
    func testTheMappingsOfATransferAreReadWholeOrNotAtAll() async throws {
        func page(_ rows: Int, of total: UInt64, found: Bool = true)
            -> Phi_Host_V1_GuestTransferMappings
        {
            var page = Phi_Host_V1_GuestTransferMappings()
            page.found = found
            page.total = total
            page.mappings = Array(repeating: Phi_Host_V1_GuestTransferMapping(), count: rows)
            return page
        }
        func read(_ pages: [Phi_Host_V1_GuestTransferMappings]) async throws -> Int? {
            var asked: [UInt64] = []
            let all = try await AccountSession.wholeGuestTransferMappings { offset in
                asked.append(offset)
                return pages[asked.count - 1]
            }
            XCTAssertEqual(asked.count, pages.count)
            return all?.count
        }
        let whole = try await read([page(2, of: 5), page(2, of: 5), page(1, of: 5)])
        XCTAssertEqual(whole, 5)
        let none = try await read([page(0, of: 0)])
        XCTAssertEqual(none, 0)
        let unknown = try await read([page(0, of: 0, found: false)])
        XCTAssertNil(unknown)
        for changed in [
            [page(2, of: 5), page(0, of: 0)],
            [page(2, of: 5), page(0, of: 5)],
            [page(2, of: 5), page(2, of: 4)],
            [page(2, of: 5), page(0, of: 0, found: false)],
            [page(2, of: 5), page(4, of: 5)],
            [page(2, of: 1)],
        ] {
            do {
                let count = try await read(changed)
                XCTFail("a list of \(String(describing: count))")
            } catch AccountSessionError.unexpectedAnswer {}
        }
    }

    /// ABI 1.73: a sign-in from Guest Mode. The guest's data moves into the
    /// account's mounted store, its mappings are read in pages, and the
    /// guest's store is retired and opens never again.
    func testAGuestMovesIntoTheAccountAndIsRetired() async throws {
        var guestRequest = request(try account(), empty: true)
        guestRequest.backendIdentity = "local"
        guestRequest.accountStorageID = "guest"
        guestRequest.guest = true
        let named = AccountSession.guestStore(guestRequest)
        let guest = try await AccountSession.open(guestRequest)
        _ = try await firstRows(guest)
        var owner = Phi_Host_V1_SpaceOwner()
        owner.profile = "Default"
        owner.space.defaultSpace = Phi_Host_V1_Empty()
        for name in ["a", "b", "c"] {
            let made = try await guest.execute(operation: UUID()) {
                $0.createBookmark.title = name
                $0.createBookmark.url.serialized = "https://\(name).test/"
                $0.createBookmark.emptyTitle = .preserve
                $0.createBookmark.destination.owner = owner
                $0.createBookmark.destination.useRoot = Phi_Host_V1_Empty()
            }
            guard case .created? = made.kind else { return XCTFail("\(made)") }
        }
        // The root counts as a row: it maps to the import's folder.
        let kept = Set(
            try await guest.refresh(.bookmarks).bookmarks.bookmarks.map(\.id))
        XCTAssertEqual(kept.count, 4)

        let session = try await AccountSession.open(request(try account(), empty: true))
        _ = try await firstRows(session)
        let changes = Changes()
        session.onChange { changes.add($0, $1) }
        let transfer = UUID()
        // The guest's mount is still open; and it is never the target.
        let busy = try await session.transferGuest(
            transfer: transfer, from: named, folderTitle: "Guest")
        XCTAssertEqual(busy.outcome, .refused)
        XCTAssertEqual(busy.refusal, .guestBusy)
        let intoGuest = try await guest.transferGuest(
            transfer: transfer, from: AccountSession.guestStore(request(try account(), empty: true)),
            folderTitle: "Guest")
        XCTAssertEqual(intoGuest.refusal, .targetIsGuest)
        _ = try await guest.close()
        let nothing = try await session.guestTransferStatus(transfer: transfer)
        XCTAssertNil(nothing)

        let answer = try await session.transferGuest(
            transfer: transfer, from: named, folderTitle: "Guest")
        XCTAssertEqual(answer.outcome, .committed)
        XCTAssertTrue(answer.report.moved)
        XCTAssertFalse(answer.report.finished)
        XCTAssertTrue(
            answer.report.counts.contains {
                $0.kind == .bookmark && $0.fate == .moved && $0.rows == 3
            })
        XCTAssertEqual(changes.all.map(\.0), [[.spaces, .pins, .bookmarks, .rules]])
        let rows = try await session.refresh(.bookmarks).bookmarks.bookmarks
            .filter(\.hasParent)
        XCTAssertEqual(rows.map(\.title).sorted(), ["Guest", "a", "b", "c"])

        // The mappings, whole and in pages of two.
        let read = try await session.allGuestTransferMappings(transfer: transfer)
        let mappings = try XCTUnwrap(read)
        XCTAssertEqual(UInt64(mappings.count), answer.report.mappings)
        var paged: [Phi_Host_V1_GuestTransferMapping] = []
        while paged.count < mappings.count {
            let page = try await session.guestTransferMappings(
                transfer: answer.report.transfer, offset: UInt64(paged.count), limit: 2)
            XCTAssertTrue(page.found)
            XCTAssertLessThanOrEqual(page.mappings.count, 2)
            if page.mappings.isEmpty { return XCTFail("an empty page") }
            paged += page.mappings
        }
        XCTAssertEqual(paged, mappings)
        let bookmarks = mappings.compactMap { mapping in
            if case .bookmark(let ids)? = mapping.kind { ids } else { nil }
        }
        XCTAssertEqual(Set(bookmarks.map(\.from)), kept)
        XCTAssertTrue(Set(bookmarks.map(\.to)).isSubset(of: Set(rows.map(\.id))))

        // Another ID names the recorded transfer.
        let again = try await session.transferGuest(
            transfer: UUID(), from: named, folderTitle: "Guest")
        XCTAssertEqual(again.outcome, .alreadyTransferred)
        XCTAssertEqual(again.report, answer.report)

        let unknown = try await session.finishGuestTransfer(transfer: UUID())
        XCTAssertEqual(unknown.outcome, .unknown)
        let missing = try await session.allGuestTransferMappings(transfer: UUID())
        XCTAssertNil(missing)
        let finished = try await session.finishGuestTransfer(transfer: again.report.transfer)
        XCTAssertEqual(finished.outcome, .retired)
        let state = try await session.guestTransferStatus(transfer: transfer)
        XCTAssertEqual(state?.finished, true)
        do {
            _ = try await AccountSession.open(guestRequest)
            XCTFail("a retired guest was opened")
        } catch AccountSessionError.unavailable(let unavailable) {
            XCTAssertEqual(unavailable.failure, .store)
            XCTAssertEqual(unavailable.store.code, .guestRetired)
        }
        let report = try await session.close()
        XCTAssertEqual(report, .clean)
    }

    func testAMalformedCommandIsRefusedBeforeTheMailbox() async throws {
        let directory = try account()
        let session = try await AccountSession.open(request(directory, empty: true))
        do {
            // A destination without a stated parent is never the root.
            _ = try await session.execute(operation: UUID()) {
                $0.createFolder.title = "Nowhere"
                $0.createFolder.destination.owner.profile = "Default"
                $0.createFolder.destination.owner.space.defaultSpace = Phi_Host_V1_Empty()
            }
            XCTFail("a destination without a parent was accepted")
        } catch let error as CoreStatusError {
            XCTAssertEqual(error, .invalidArgument)
        }
        let report = try await session.close()
        XCTAssertEqual(report, .clean)
    }

    /// The session's own close: the end is told once, after the close joined
    /// the mount, as the host's close; a handler set later hears the same
    /// before `onEnded` returns.
    func testAClosedSessionTellsItsEndAsTheHostsCloseAlsoToALateHandler() async throws {
        let directory = try account()
        let session = try await AccountSession.open(request(directory, empty: true))
        let ends = Ends()
        let told = expectation(description: "the end")
        session.onEnded { end in
            ends.add(end, late: false)
            told.fulfill()
        }
        let report = try await session.close()
        XCTAssertEqual(report, .clean)
        await fulfillment(of: [told], timeout: 10)
        XCTAssertEqual(ends.all.map(\.0), [.closedByHost(.clean)])
        // Work after the end fails; the first handler is not called again.
        do {
            _ = try await session.refresh(.spaces)
            XCTFail("work after the end was answered")
        } catch {}
        // A late handler is called at once: before `onEnded` returns.
        session.onEnded { ends.add($0, late: true) }
        XCTAssertEqual(ends.all.map(\.0), [.closedByHost(.clean), .closedByHost(.clean)])
        XCTAssertEqual(ends.all.map(\.1), [false, true])
    }

    /// A close that the host asks of the session's client, not of the
    /// session: the event loop fails what waits and tells the end itself, and
    /// the host joins the handle.
    func testACloseThroughTheClientIsTheHostsCloseAndTheLoopTellsIt() async throws {
        let directory = try account()
        let session = try await AccountSession.open(request(directory, empty: true))
        let ends = Ends()
        let told = expectation(description: "the end")
        session.onEnded { end in
            ends.add(end, late: false)
            told.fulfill()
        }
        try session.client.beginClose()
        await fulfillment(of: [told], timeout: 10)
        XCTAssertEqual(ends.all.map(\.0), [.closedByHost(.clean)])
        var joined: Phi_Host_V1_JoinResult?
        while joined == nil {
            joined = try session.client.joinClose(waitMs: 500)
        }
        XCTAssertEqual(joined?.report, .clean)
    }

    /// The ends that no package test can bring about: the shipped library
    /// has no way to panic its worker, and a handle does not die while its
    /// session polls it. The rule that tells them apart, on the reports that
    /// the core sends (`a_panic_poisons_the_runtime_and_the_account_mounts_again`
    /// in phi-runtime shows the `Closed` event of a poisoned runtime).
    func testAPoisonedRuntimeOrADeadHandleEndsWithoutTheHostsClose() {
        XCTAssertEqual(AccountSession.ending(report: .poisoned, closeBegun: false), .withoutClose(.poisoned))
        XCTAssertEqual(AccountSession.ending(report: .poisoned, closeBegun: true), .withoutClose(.poisoned))
        XCTAssertEqual(AccountSession.ending(report: nil, closeBegun: false), .withoutClose(nil))
        XCTAssertEqual(AccountSession.ending(report: nil, closeBegun: true), .withoutClose(nil))
        XCTAssertEqual(AccountSession.ending(report: .clean, closeBegun: false), .withoutClose(.clean))
        for report in [Phi_Host_V1_CloseReport.clean, .unclean, .notMounted] {
            XCTAssertEqual(AccountSession.ending(report: report, closeBegun: true), .closedByHost(report))
        }
    }
}

/// Collects the ends that a session told, with whether the handler was set
/// after the end.
private final class Ends: @unchecked Sendable {
    private let lock = NSLock()
    private var ends: [(AccountSessionEnd, Bool)] = []

    func add(_ end: AccountSessionEnd, late: Bool) {
        lock.withLock { ends.append((end, late)) }
    }

    var all: [(AccountSessionEnd, Bool)] {
        lock.withLock { ends }
    }
}

/// Collects change events from the event thread.
/// The native Profiles of a synthetic app. It makes one Profile for a
/// creation and keeps which creation each Profile was made for.
private final class NativeProfiles: @unchecked Sendable {
    private let lock = NSLock()
    private var profiles: [(id: String, name: String)] = [(id: "Default", name: "Person 1")]
    private var made: [Data: (String, Data)] = [:]

    var list: [(id: String, name: String)] { lock.withLock { profiles } }

    /// The candidates that a Profile already has, without regard to case.
    func refused(_ candidates: [String]) -> [String] {
        lock.withLock {
            candidates.filter { candidate in
                profiles.contains { $0.name.caseInsensitiveCompare(candidate) == .orderedSame }
            }
        }
    }

    func make(_ creation: Data, name: String) -> (String, Data) {
        lock.withLock {
            if let known = made[creation] { return known }
            let ordinal = profiles.count
            let known = ("Profile \(ordinal)", Data(repeating: UInt8(ordinal), count: 32))
            profiles.append((id: known.0, name: name))
            made[creation] = known
            return known
        }
    }
}

/// Whether the synthetic app has an agent working in its Profiles.
private final class AgentFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var value = false
    var on: Bool {
        get { lock.withLock { value } }
        set { lock.withLock { value = newValue } }
    }
}

/// Collects the core's own Pin scope applications from the event thread.
private final class ScopeApplications: @unchecked Sendable {
    private let lock = NSLock()
    private var events: [Phi_Host_V1_PinScopeApplied] = []

    func add(_ event: Phi_Host_V1_PinScopeApplied) {
        lock.withLock { events.append(event) }
    }

    var all: [Phi_Host_V1_PinScopeApplied] {
        lock.withLock { events }
    }
}

private final class Changes: @unchecked Sendable {
    private let lock = NSLock()
    private var events: [(Set<Phi_Host_V1_Family>, Int64)] = []

    func add(_ families: Set<Phi_Host_V1_Family>, _ revision: Int64) {
        lock.withLock { events.append((families, revision)) }
    }

    var all: [(Set<Phi_Host_V1_Family>, Int64)] {
        lock.withLock { events }
    }
}
