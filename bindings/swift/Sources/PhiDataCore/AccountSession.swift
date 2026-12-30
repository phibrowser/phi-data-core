import Foundation
import SwiftProtobuf

/// Why work of an `AccountSession` did not give its ordinary answer.
public enum AccountSessionError: Error {
    /// The mount ended without becoming ready.
    case unavailable(Phi_Host_V1_MountUnavailable)
    /// The store failed the work. Nothing is known to be written.
    case failed(Phi_Host_V1_StoreError)
    /// The work was removed before it started. Nothing was written.
    case cancelled
    /// The runtime was poisoned while the work ran. The outcome is unknown:
    /// ask for the receipt of the same operation after a new mount, and never
    /// send the command again under another operation.
    case interrupted
    /// The work never started.
    case retired
    /// The session ended before the work was answered.
    case closed
    /// The core sent an answer of another kind than the work asks for.
    case unexpectedAnswer
}

/// How the event loop of an `AccountSession` ended (`onEnded(_:)`).
public enum AccountSessionEnd: Sendable, Equatable {
    /// The worker ended after the host asked it to close (`close(deadlineMs:)`,
    /// or `beginClose` on the session's client), with the report of its
    /// `Closed` event: `clean`, `unclean` or `notMounted`.
    case closedByHost(Phi_Host_V1_CloseReport)
    /// The worker ended without such a request, or the session could no
    /// longer read its events. `poisoned`: a panic poisoned the account
    /// runtime; every work in flight reported `interrupted`. `nil`: the handle
    /// died or an event could not be read. The store is not mounted any more:
    /// call `close(deadlineMs:)` to release the handle, then mount the account
    /// again. Another report than `poisoned` here means a close that the host
    /// did not ask for through this session or its client.
    case withoutClose(Phi_Host_V1_CloseReport?)
}

/// One mounted account. A background thread takes the events of the mount in
/// order; work is awaited, and the latest snapshot of each family that was read
/// is kept as an immutable cache for synchronous readers.
///
/// The session never reads the database. A change event marks a family stale;
/// `refresh` reads it again.
public final class AccountSession: @unchecked Sendable {
    public typealias Family = Phi_Host_V1_Family

    public let client: CoreClient
    /// The store and the view revision at the time the mount became ready.
    public let mounted: Phi_Host_V1_MountReady

    private let lock = NSLock()
    private var waiters: [UInt64: (Result<Phi_Host_V1_Completed, AccountSessionError>) -> Void] = [:]
    private var early: [UInt64: Phi_Host_V1_Completed] = [:]
    private var snapshots: [Family: Phi_Host_V1_Snapshot] = [:]
    private var stale: Set<Family> = []
    private var announced: Int64
    private var ended = false
    private var closing = false
    private var observer: (@Sendable (Set<Family>, Int64) -> Void)?
    private var effectHandler: (@Sendable (Phi_Host_V1_Effect) -> Void)?
    private var syncObserver: (@Sendable (Phi_Host_V1_SyncStatus) -> Void)?
    private var streamCloser: (@Sendable (Phi_Host_V1_EffectToken) -> Void)?
    private var chromiumInvalidator: (@Sendable (Phi_Host_V1_ChromiumInvalidation) -> Void)?
    private var scopeApplied: (@Sendable (Phi_Host_V1_PinScopeApplied) -> Void)?
    private var keysChanged: (@Sendable () -> Void)?
    private var startOverNoticed: (@Sendable () -> Void)?
    private var reportObserver: (@Sendable (Phi_Host_V1_SyncReport) -> Void)?
    private var latestSync: Phi_Host_V1_SyncStatus?
    private var latestReport: Phi_Host_V1_SyncReport?
    private let loopEnded = DispatchSemaphore(value: 0)
    /// The session's own close joins the mount: the event loop waits for it
    /// before it reports the end.
    private var joining = false
    private let joined = DispatchSemaphore(value: 0)
    private var sessionEnd: AccountSessionEnd?
    private var endHandler: (@Sendable (AccountSessionEnd) -> Void)?

    /// Mounts the account and waits until the mount is ready. A mount that is
    /// not admitted throws `unavailable` after it was joined.
    ///
    /// `onEffect` is the effect handler (see `onEffect(_:)`), in place before
    /// the session takes its first event. Pass it whenever the app answers
    /// effects: the first effect of every mount follows `Ready` at once (the
    /// native Profile list, `observeProfiles`), and a session without a
    /// handler declines it, so that the store would follow the device only
    /// when the core asks again about ten seconds later. Without it the
    /// session behaves as before ABI 1.36: `onEffect(_:)` sets the handler
    /// later, and each effect before that is declined.
    public static func open(
        _ request: Phi_Host_V1_OpenRequest,
        onEffect handler: (@Sendable (Phi_Host_V1_Effect) -> Void)? = nil
    ) async throws -> AccountSession {
        let client = try CoreClient(request)
        // The mount status is the first event that is not replaceable progress.
        let ready: Phi_Host_V1_MountReady = try await withCheckedThrowingContinuation { continuation in
            Thread.detachNewThread {
                do {
                    while true {
                        guard let event = try client.poll(waitMs: 500) else { continue }
                        switch event.kind {
                        case .mountReady(let ready):
                            continuation.resume(returning: ready)
                            return
                        case .mountUnavailable(let unavailable):
                            while try client.joinClose(waitMs: 500) == nil {}
                            continuation.resume(throwing: AccountSessionError.unavailable(unavailable))
                            return
                        default:
                            continue
                        }
                    }
                } catch {
                    continuation.resume(throwing: error)
                }
            }
        }
        return AccountSession(client: client, mounted: ready, effectHandler: handler)
    }

    private init(
        client: CoreClient, mounted: Phi_Host_V1_MountReady,
        effectHandler: (@Sendable (Phi_Host_V1_Effect) -> Void)?
    ) {
        self.client = client
        self.mounted = mounted
        self.announced = mounted.revision
        // The handler is in place before the event thread takes the mount's
        // first effect.
        self.effectHandler = effectHandler
        Thread.detachNewThread { [self] in loop() }
    }

    /// Called on the event thread with the families that a command or a
    /// round of sync can have changed and the revision it reached. A round
    /// names every family. A step of the startup of sync names none: it
    /// changes nothing to read again and advances the revision, which
    /// `announcedRevision` then holds. Set it before sending commands and
    /// before `unlockSync`.
    public func onChange(_ observer: @escaping @Sendable (Set<Family>, Int64) -> Void) {
        lock.withLock { self.observer = observer }
    }

    /// Called on the event thread with each effect: work that only the app
    /// can do. The handler must not block the thread; it answers once through
    /// `completeEffect`, from any thread and at any later time, with one of
    /// the answers that the effect builds (`spacePresent`, `spaceHidden`, ...).
    /// Set it before sending work that needs the app. Without a handler the
    /// session declines each effect at once, so that no work waits for ever.
    /// Since ABI 1.34 the first effect of every mount follows `Ready` at
    /// once: the mount asks for the native Profile list (`observeProfiles`),
    /// which the store follows. This session can take it before `open`
    /// returns; without a handler it is declined as a list that cannot be
    /// read, and the core asks again about ten seconds later. Pass the
    /// handler to `open(_:onEffect:)` instead, so that it answers that list
    /// at the first ask; this call replaces it later.
    public func onEffect(_ handler: @escaping @Sendable (Phi_Host_V1_Effect) -> Void) {
        lock.withLock { effectHandler = handler }
    }

    /// Sends the answer of the app to one effect. It throws
    /// `CoreStatusError.unknownEffect` when the effect was answered before or
    /// the mount has closed. When it throws `CoreStatusError.tooLarge`, the
    /// answer was refused and the effect is still unanswered: answer it again,
    /// or the step that asked waits until the mount closes. For an `http`
    /// effect, `completeHTTP(_:status:body:date:retryAfter:)` does this.
    public func completeEffect(_ completion: Phi_Host_V1_EffectCompletion) throws {
        try client.completeEffect(completion)
    }

    /// Answers an `http` effect with what came back from the sync service
    /// (see `Phi_Host_V1_Effect.httpResponse`), or with `httpNoResponse()`
    /// when nothing came back (`status` is `nil`). An answer that the core
    /// refuses as too large (a body near or over `CoreInfo.maxMessageBytes`,
    /// 16 MiB) is answered `httpNoResponse()` instead, so that the effect never
    /// stays unanswered. It throws what `completeEffect(_:)` throws otherwise.
    public func completeHTTP(
        _ effect: Phi_Host_V1_Effect, status: Int?, body: Data = Data(),
        date: String? = nil, retryAfter: String? = nil
    ) throws {
        guard let status else {
            return try completeEffect(effect.httpNoResponse())
        }
        do {
            try completeEffect(
                effect.httpResponse(status: status, body: body, date: date, retryAfter: retryAfter))
        } catch let error as CoreStatusError where error == .tooLarge {
            try completeEffect(effect.httpNoResponse())
        }
    }

    /// Answers a `readDeviceKey` or `createDeviceKey` effect with the device
    /// private key, 32 bytes. The core copies and later wipes them; the
    /// caller wipes its own copy after the call. See
    /// `CoreClient.completeEffect(_:deviceKey:)`.
    public func completeEffect(
        _ effect: Phi_Host_V1_Effect, deviceKey: UnsafeRawBufferPointer
    ) throws {
        try client.completeEffect(effect.token, deviceKey: deviceKey)
    }

    /// Called on the event thread with each status of the unlock that the
    /// session takes. A status is replaceable: the core keeps only the latest
    /// one that was not taken, so a status in between can be skipped.
    public func onSyncStatus(_ observer: @escaping @Sendable (Phi_Host_V1_SyncStatus) -> Void) {
        lock.withLock { syncObserver = observer }
    }

    /// Called on the event thread when the core closed the invalidation
    /// stream that the `openInvalidationStream` effect with this token
    /// opened: the app closes that connection and sends nothing more for it.
    /// When the mount closes, no call comes: the app closes the stream
    /// itself.
    public func onStreamClosed(_ handler: @escaping @Sendable (Phi_Host_V1_EffectToken) -> Void) {
        lock.withLock { streamCloser = handler }
    }

    /// Called on the event thread with the stream's hints for Chromium's own
    /// sync, which the app passes on to Chromium: a catch-up of every Profile
    /// of the account (with `userInitiated` when the user asked for sync), or
    /// the hints of some Profiles of the account, each with its data types
    /// and the client that Chromium need not tell again. Hints of Phi's own
    /// data are the core's and never come here. Without a handler the hints
    /// are dropped.
    public func onChromiumInvalidation(
        _ handler: @escaping @Sendable (Phi_Host_V1_ChromiumInvalidation) -> Void
    ) {
        lock.withLock { chromiumInvalidator = handler }
    }

    /// Called on the event thread when the core applied a requested Pin
    /// scope by itself (ABI 1.35): after the mount, after the command that
    /// requested the scope, at the start of a round, or when a retry was due.
    /// The call follows the `onChange` call that names the Pins family at the
    /// same revision, once for each application; nothing folds or drops it.
    /// The conversion gave Pins new IDs. An app that keeps live tabs bound to
    /// Pins reads which with `pinIDChanges(operation:)` and the event's
    /// `operation`, and rebinds each tab before it shows the new Pins family;
    /// the answer stays readable later and after another mount. An
    /// `applyPinScope` command that the app sent itself is not announced
    /// here: read the changes with that command's own operation. When the
    /// core applied the choice first, the app's `applyPinScope` no longer
    /// names a pending choice and converts nothing (its operation reads
    /// `converted == false`); the operation of this event names the
    /// conversion. An app without live tabs bound to Pins can leave the
    /// handler unset.
    public func onPinScopeApplied(
        _ handler: @escaping @Sendable (Phi_Host_V1_PinScopeApplied) -> Void
    ) {
        lock.withLock { scopeApplied = handler }
    }

    /// Called on the event thread when the Chromium passphrases that the app
    /// may hold changed (ABI 1.39): a Profile's key was read or its mapping
    /// changed, a Profile was deleted, or the unlock reached or left ready.
    /// The call names no Profile and no secret, and it can come when nothing
    /// changed. The app asks `chromiumPassphrase(profile:use:)` again for
    /// each Profile whose passphrase it holds, and drops one that is
    /// refused.
    public func onChromiumKeysChanged(_ handler: @escaping @Sendable () -> Void) {
        lock.withLock { keysChanged = handler }
    }

    /// Called on the event thread when the service told this device that a
    /// request to start sync over was made or ended in the account (ABI
    /// 1.62; only where `OpenRequest.start_over_requests` is set). The call
    /// names nothing and can come when nothing changed for this device: a
    /// device that is set up reads `listJoinRequests()` again, and a device
    /// that asked reads `readStartOver()` again.
    public func onStartOverNotice(_ handler: @escaping @Sendable () -> Void) {
        lock.withLock { startOverNoticed = handler }
    }

    /// Called once when the session's event loop has ended, after every work
    /// that still waited was failed with `closed`: with `closedByHost` when
    /// the host had asked the mount to close, with `withoutClose` when it
    /// ended without that (a poisoned runtime, a dead handle). The call comes
    /// on the event thread; after the session's own `close(deadlineMs:)` it
    /// comes once that close has joined the mount and handed over what was
    /// not taken. A handler set before the end replaces an earlier one, and
    /// only the last is called. A handler set after the end is called at
    /// once on the caller's thread with the same value, so a host that
    /// registers late does not miss it. No event follows the call.
    public func onEnded(_ handler: @escaping @Sendable (AccountSessionEnd) -> Void) {
        let ended = lock.withLock { () -> AccountSessionEnd? in
            if let sessionEnd { return sessionEnd }
            endHandler = handler
            return nil
        }
        if let ended {
            handler(ended)
        }
    }

    /// Called on the event thread with each reduced status of the account's
    /// sync that the session takes (ABI 1.40): the time of the last round of
    /// this mount that published everything (`hasLastSuccessMs`), whether a
    /// round runs, the category of the current problem, the failed rounds in
    /// a row and whether the device must be set up again. It is replaceable
    /// like the status of the unlock, so a value in between can be skipped.
    public func onSyncReport(_ observer: @escaping @Sendable (Phi_Host_V1_SyncReport) -> Void) {
        lock.withLock { reportObserver = observer }
    }

    /// The latest reduced status that the session took; `nil` before the
    /// first one.
    public var syncReport: Phi_Host_V1_SyncReport? {
        lock.withLock { latestReport }
    }

    /// The Chromium sync passphrase of the Profile `profile` of this device
    /// (ABI 1.39): the key of its Profile of the account as 64 lowercase
    /// hexadecimal characters, which Chromium's own sync of that Profile is
    /// unlocked with. With `.ready`, `use` is called once before this
    /// returns, with the passphrase as UTF-8 text; the bytes are wiped when
    /// `use` returns, and a copy that the app keeps to hand to Chromium is its
    /// own to hold in memory only. `accountProfile` of the answer is the
    /// Profile of the account that the passphrase belongs to. With every
    /// other answer `use` is not called, and the app withdraws a passphrase
    /// that it holds for the Profile. The core asks the app nothing and
    /// changes nothing.
    @discardableResult
    public func chromiumPassphrase(
        profile: String, use: (UnsafeRawBufferPointer) throws -> Void
    ) async throws -> Phi_Host_V1_ChromiumPassphrase {
        var submission = Phi_Host_V1_Submission()
        submission.readChromiumPassphrase.store = mounted.store
        submission.readChromiumPassphrase.profile = profile
        let completed = try await complete(submission)
        guard case .chromiumPassphrase(let answer)? = completed.result else {
            throw AccountSessionError.unexpectedAnswer
        }
        if answer.outcome == .ready {
            _ = try client.takeSecret(ticket: completed.ticket, use)
        }
        return answer
    }

    /// The Pin IDs that one completed Pin scope conversion changed (ABI
    /// 1.35): `operation` is the operation of an `applyPinScope` command that
    /// the app sent. `converted` is false when no conversion completed under
    /// it. For each owner of the new scope, `changes` maps a Pin ID before the
    /// conversion to the ID of the Pin that took its place in that owner
    /// (`newIDs(for:)` makes a dictionary of it). A narrowing (App to Profile,
    /// Profile to Space) copies one Pin into several owners: one old ID has
    /// one new ID in each owner, so bind a live tab to the new ID of the
    /// owner whose window shows it. A widening merges equal copies: several
    /// old IDs map to one new ID. The members of a split stay one split under
    /// their new IDs. The core reads its durable record and changes nothing.
    public func pinIDChanges(operation: UUID) async throws -> Phi_Host_V1_PinIdChanges {
        try await pinIDChanges(operation: Self.bytes(operation))
    }

    /// `pinIDChanges(operation:)` with the 16 bytes of an operation, as
    /// `Phi_Host_V1_PinScopeApplied.operation` carries them.
    public func pinIDChanges(operation: Data) async throws -> Phi_Host_V1_PinIdChanges {
        var submission = Phi_Host_V1_Submission()
        submission.readPinIDChanges.operation = operation
        guard case .pinIDChanges(let changes)? = try await complete(submission).result else {
            throw AccountSessionError.unexpectedAnswer
        }
        return changes
    }

    /// The last Pin scope conversion that completed in this store (ABI
    /// 1.36), for an app that keeps Pin IDs across launches and missed the
    /// `onPinScopeApplied` call of the mount that applied it, or never learned
    /// the answer of its own `applyPinScope`. `converted` is false when no
    /// conversion completed in this store. Otherwise `operation` names it:
    /// when the app has not rebound its live tabs for that operation yet,
    /// `pinIDChanges(operation:)` with it gives the IDs that changed. The core
    /// reads its durable record and changes nothing.
    public func lastPinScopeConversion() async throws -> Phi_Host_V1_LastPinScopeConversion {
        var submission = Phi_Host_V1_Submission()
        submission.readLastPinScopeConversion.store = mounted.store
        guard case .lastPinScopeConversion(let last)? = try await complete(submission).result
        else {
            throw AccountSessionError.unexpectedAnswer
        }
        return last
    }

    /// Has the store follow the device's native Profiles now (ABI 1.36):
    /// call it when the app's Profile list becomes ready, and after a native
    /// Profile was created, deleted or restored outside the core. The core
    /// asks for the list (`observeProfiles`) and the store follows it as at
    /// the mount: a native Profile that it does not know is taken in, a row
    /// whose native Profile is not listed is marked absent (its Spaces show
    /// as unavailable; nothing is deleted or published), and an absent row
    /// that is listed again is available again. A change is announced with
    /// the Profiles and the Spaces before the answer. `.held` says why the
    /// store wrote nothing (`hold`), and `.unavailable` that the app could
    /// not read its list; the core asks again later in both cases.
    public func followNativeProfiles() async throws -> Phi_Host_V1_NativeProfilesFollowed {
        var submission = Phi_Host_V1_Submission()
        submission.followNativeProfiles.store = mounted.store
        guard case .nativeProfilesFollowed(let followed)? = try await complete(submission).result
        else {
            throw AccountSessionError.unexpectedAnswer
        }
        return followed
    }

    /// Hands bytes of the invalidation stream that `stream` opened to the
    /// core, in the order in which the app read them. A read larger than
    /// 65536 bytes is sent in parts of at most that size. `.notCurrent`:
    /// the stream is not the current one, and the app closes it.
    public func streamBytes(
        stream: Phi_Host_V1_EffectToken, data: Data
    ) async throws -> Phi_Host_V1_StreamDeliveryOutcome {
        var outcome = Phi_Host_V1_StreamDeliveryOutcome.taken
        var offset = data.startIndex
        while offset < data.endIndex {
            let end = data.index(offset, offsetBy: 65536, limitedBy: data.endIndex) ?? data.endIndex
            var submission = Phi_Host_V1_Submission()
            submission.streamBytes.store = mounted.store
            submission.streamBytes.stream = stream
            submission.streamBytes.data = data.subdata(in: offset..<end)
            guard case .stream(let delivery)? = try await complete(submission).result else {
                throw AccountSessionError.unexpectedAnswer
            }
            outcome = delivery.outcome
            if outcome != .taken { break }
            offset = end
        }
        return outcome
    }

    /// Tells the core that the body of the stream that `stream` opened
    /// ended, or that its connection failed.
    public func streamEnded(
        stream: Phi_Host_V1_EffectToken
    ) async throws -> Phi_Host_V1_StreamDeliveryOutcome {
        var submission = Phi_Host_V1_Submission()
        submission.streamEnded.store = mounted.store
        submission.streamEnded.stream = stream
        guard case .stream(let delivery)? = try await complete(submission).result else {
            throw AccountSessionError.unexpectedAnswer
        }
        return delivery.outcome
    }

    /// The latest status of the unlock that the session took; `nil` before
    /// the first one.
    public var syncStatus: Phi_Host_V1_SyncStatus? {
        lock.withLock { latestSync }
    }

    /// Unlocks the account's sync, or asks a running unlock for another pass
    /// now. The answer only says whether an unlock runs; what it reaches
    /// arrives through `onSyncStatus`. The unlock is no work of this call: it
    /// runs with the mount and asks the app through effects for the device
    /// key (`readDeviceKey`), for requests to the sync service (`http`) and
    /// for the native Profile list (`observeProfiles`). Once the status is
    /// `ready`, the core syncs in rounds through the same effects: it pulls
    /// the account's changes and publishes what the app wrote with its
    /// commands, and `onChange` names the families to read again. A round
    /// also has the app rename a native Profile (`renameProfile`), asks
    /// whether a name is free for one (`checkProfileNames` with
    /// `excluding`), observes and deletes a native Profile that another
    /// device deleted (`observeProfile`, `deleteProfile`), and opens the
    /// account's invalidation stream (`openInvalidationStream`, then
    /// `streamBytes` and `streamEnded`, and `onStreamClosed`), whose hints
    /// for Chromium come to `onChromiumInvalidation`. Set
    /// the effect handler first: without one the session answers that the
    /// app cannot read its secret store now (`deviceKeyUnavailable()`), and
    /// the unlock ends with `deviceKeyUnavailable`.
    public func unlockSync() async throws -> Phi_Host_V1_SyncUnlockStart {
        var submission = Phi_Host_V1_Submission()
        submission.unlockSync.store = mounted.store
        guard case .syncUnlock(let unlock)? = try await complete(submission).result else {
            throw AccountSessionError.unexpectedAnswer
        }
        return unlock.start
    }

    /// Asks for a round of sync now: because the user asked (`.user`), or
    /// because the app came to the foreground (`.foreground`, which also
    /// lets an unlock that waits try again at once). The answer only says
    /// whether the request was taken: `.requested` when the rounds run,
    /// `.notReady` when the unlock is not ready. The round itself reports
    /// nothing but `onChange`.
    public func requestSync(
        _ demand: Phi_Host_V1_SyncDemand
    ) async throws -> Phi_Host_V1_SyncRequestOutcome {
        var submission = Phi_Host_V1_Submission()
        submission.requestSync.store = mounted.store
        submission.requestSync.demand = demand
        guard case .syncRequested(let requested)? = try await complete(submission).result else {
            throw AccountSessionError.unexpectedAnswer
        }
        return requested.outcome
    }

    /// Begins to create the keys of the account from this device, or says
    /// where an earlier beginning stands. For an account without keys the
    /// core asks the app whether the account has keys (`http`) and for the
    /// device key, which the app creates when it has none
    /// (`createDeviceKey`), and makes new keys in memory. With
    /// `.recoveryCode`, `show` is called once before this returns, with the
    /// recovery code as UTF-8 text: the bytes are wiped when `show` returns,
    /// and what the app keeps to display is its own to protect. Nothing was
    /// written and nothing of the keys was sent: `confirmRecovery` with what
    /// the user typed again creates the keys. With every other answer `show`
    /// is not called.
    public func createAccountKeys(
        show: (UnsafeRawBufferPointer) throws -> Void
    ) async throws -> Phi_Host_V1_AccountKeysState {
        var submission = Phi_Host_V1_Submission()
        submission.createAccountKeys.store = mounted.store
        let completed = try await complete(submission)
        guard case .accountKeys(let keys)? = completed.result else {
            throw AccountSessionError.unexpectedAnswer
        }
        if keys.state == .recoveryCode {
            _ = try client.takeSecret(ticket: completed.ticket, show)
        }
        return keys.state
    }

    /// Sends the recovery code that the user typed again, as UTF-8 text.
    /// With a code that opens the keys, the core reads the device key
    /// (`readDeviceKey`), creates the account's keys with the service
    /// (`http`) and records the confirmation. `.wrongCode` sent and wrote
    /// nothing; after `.unavailable` the same code is sent again. The core
    /// copies the code before this call first waits, and wipes its copy
    /// when the work ends; `code` stays the caller's to wipe.
    public func confirmRecovery<Code: ContiguousBytes>(
        code: Code
    ) async throws -> Phi_Host_V1_RecoveryOutcome {
        var submission = Phi_Host_V1_Submission()
        submission.confirmRecovery.store = mounted.store
        let ticket = try code.withUnsafeBytes { try client.submit(submission, secret: $0) }
        guard case .recovery(let recovery)? = try await complete(ticket: ticket).result else {
            throw AccountSessionError.unexpectedAnswer
        }
        return recovery.outcome
    }

    /// `confirmRecovery(code:)` for the text of an input field. The copy
    /// that this call makes is wiped; the `String` itself stays the app's.
    public func confirmRecovery(_ code: String) async throws -> Phi_Host_V1_RecoveryOutcome {
        var bytes = Array(code.utf8)
        defer {
            for index in bytes.indices {
                bytes[index] = 0
            }
        }
        return try await confirmRecovery(code: bytes)
    }

    /// Joins an account that has keys, with the recovery code that the user
    /// typed as UTF-8 text: the way in for a device that did not create the
    /// account's keys, and for one whose registration with the account
    /// ended. The core asks the app to read or create the device
    /// key (`createDeviceKey`) and reads the account's keys (`http`). With
    /// `.joined` the registration of this device is staged and nothing of
    /// the account changed: `registerDevice` follows. `name` and `platform`
    /// are what the service will keep for the device. The core copies the
    /// code before this call first waits and wipes its copy when the work
    /// ends; `code` stays the caller's to wipe.
    public func joinWithRecovery<Code: ContiguousBytes>(
        code: Code, name: String, platform: String
    ) async throws -> Phi_Host_V1_JoinOutcome {
        var submission = Phi_Host_V1_Submission()
        submission.joinWithRecovery.store = mounted.store
        submission.joinWithRecovery.name = name
        submission.joinWithRecovery.platform = platform
        let ticket = try code.withUnsafeBytes { try client.submit(submission, secret: $0) }
        guard case .join(let join)? = try await complete(ticket: ticket).result else {
            throw AccountSessionError.unexpectedAnswer
        }
        return join.outcome
    }

    /// `joinWithRecovery(code:name:platform:)` for the text of an input
    /// field. The copy that this call makes is wiped; the `String` itself
    /// stays the app's.
    public func joinWithRecovery(
        _ code: String, name: String, platform: String
    ) async throws -> Phi_Host_V1_JoinOutcome {
        var bytes = Array(code.utf8)
        defer {
            for index in bytes.indices {
                bytes[index] = 0
            }
        }
        return try await joinWithRecovery(code: bytes, name: name, platform: platform)
    }

    /// Registers this device with the account whose keys it created or which
    /// it joined, checks it afresh with the service and reads the account's
    /// Phi data key, which is created when the account has none. It follows
    /// a confirmed recovery code, or a join. The core reads the device key (`readDeviceKey`) and sends its
    /// requests through `http`. `name` and `platform` are what the service
    /// keeps for the device, at most 4096 bytes each; a registration that an
    /// earlier call staged keeps its own. `.registered` says what the service
    /// held when this call checked it: the same call again checks again, and
    /// a device that is registered is only checked. After `.unavailable` the
    /// call is sent again.
    public func registerDevice(
        name: String, platform: String
    ) async throws -> Phi_Host_V1_DeviceRegistrationOutcome {
        var submission = Phi_Host_V1_Submission()
        submission.registerDevice.store = mounted.store
        submission.registerDevice.name = name
        submission.registerDevice.platform = platform
        guard case .deviceRegistration(let registration)? = try await complete(submission).result
        else {
            throw AccountSessionError.unexpectedAnswer
        }
        return registration.outcome
    }

    /// The account's list of devices (ABI 1.42), read through one `http`
    /// effect (`GET /keys/v1/devices`). With `.listed`, `devices` holds every
    /// device in the service's order, revoked ones included, each with its
    /// two times in milliseconds since 1970 and `thisDevice` for the device
    /// that this store registered or staged last. The call changes nothing
    /// and needs no device key. `.busy` means that another step of the setup
    /// waits; after `.unavailable` the call is sent again.
    /// Removes this device from the account (ABI 1.43): the service
    /// revokes it, then the core asks the app for its barrier
    /// (`quiesceSync`), its sync artifacts (`syncArtifacts`) and the
    /// replacement of the device key (`deviceKeyRotation`), and clears this
    /// store's sync state. Browsing data stays. `.pending` keeps the
    /// operation: the same call resumes it. `.lastActiveDevice` changed
    /// nothing; the app may offer `resetAccountSyncData()`.
    public func removeThisDevice() async throws -> Phi_Host_V1_SyncCleanup {
        var submission = Phi_Host_V1_Submission()
        submission.removeThisDevice.store = mounted.store
        return try await syncCleanup(submission)
    }

    /// Deletes every sync record of the account at the service and removes
    /// this device (ABI 1.43). The service does it only when this device is
    /// the account's last active one; it cannot be undone, so the app shows
    /// its own confirmation first. `.notLastDevice` and `.deviceNotFound`
    /// deleted nothing. Locally as `removeThisDevice()`.
    public func resetAccountSyncData() async throws -> Phi_Host_V1_SyncCleanup {
        var submission = Phi_Host_V1_Submission()
        submission.resetAccountSyncData.store = mounted.store
        return try await syncCleanup(submission)
    }

    /// Clears this store's sync setup without asking the service anything
    /// (ABI 1.43): the device stays in the account's list and keeps its key.
    public func reconfigureSync() async throws -> Phi_Host_V1_SyncCleanup {
        var submission = Phi_Host_V1_Submission()
        submission.reconfigureSync.store = mounted.store
        return try await syncCleanup(submission)
    }

    /// Deletes this device's data of an account that the app deleted at the
    /// service (ABI 1.50). The app's account deletion purges the account
    /// there and binds the deletion to the signed-in subject; the core asks
    /// the service nothing. It seals the store for good, has the app remove
    /// the account's device-key items and prove their absence
    /// (`deviceKeyRemoval`: a lookup, a removal, a lookup again), and then
    /// asks the app once to remove the account's data root
    /// (`removeAccountData`). With `.deleted` the app closes this session and
    /// removes the root as it accepted. `.pending` keeps the deletion
    /// journaled: the same call resumes it, also after a restart. No secret
    /// crosses.
    public func deleteAccountData() async throws -> Phi_Host_V1_AccountDataDeletionOutcome {
        var submission = Phi_Host_V1_Submission()
        submission.deleteAccountData.store = mounted.store
        guard case .accountDataDeletion(let answer)? = try await complete(submission).result else {
            throw AccountSessionError.unexpectedAnswer
        }
        return answer.outcome
    }

    private func syncCleanup(
        _ submission: Phi_Host_V1_Submission
    ) async throws -> Phi_Host_V1_SyncCleanup {
        guard case .syncCleanup(let answer)? = try await complete(submission).result else {
            throw AccountSessionError.unexpectedAnswer
        }
        return answer
    }

    /// The `deviceKeyRotation` effect with the step `.stage` (ABI 1.43): the
    /// new device private key that the core generated. `keep` is called once,
    /// with the 64 lowercase hexadecimal characters of its 32 bytes, before
    /// this returns; the bytes are wiped when `keep` returns. `keep` stores
    /// the key as the staged candidate under the effect's `reference` in the
    /// app's secret storage, unless one is staged there already (the first
    /// one stays), and keeps no other copy. Returns false, without a call of
    /// `keep`, when no key waits (it was taken, or the effect was answered);
    /// the app then answers the effect with `deviceKeyRotationUnavailable()`.
    public func takeDeviceKey(
        for effect: Phi_Host_V1_Effect, _ keep: (UnsafeRawBufferPointer) throws -> Void
    ) throws -> Bool {
        guard case .deviceKeyRotation(let rotation)? = effect.kind, rotation.step == .stage else {
            throw AccountSessionError.unexpectedAnswer
        }
        return try client.takeSecret(ticket: rotation.handoverTicket, keep) != nil
    }

    public func listDevices() async throws -> Phi_Host_V1_AccountDevices {
        var submission = Phi_Host_V1_Submission()
        submission.listAccountDevices.store = mounted.store
        guard case .accountDevices(let devices)? = try await complete(submission).result else {
            throw AccountSessionError.unexpectedAnswer
        }
        return devices
    }

    /// Reads what the account holds and reviews it against this device: the
    /// first step of the pairing. It follows `registerDevice` in this mount
    /// and writes nothing. The core reads the device key (`readDeviceKey`),
    /// the account's Profile list, Profile keys and Spaces (`http`) and the
    /// native Profile list (`observeProfiles`). The state `.nothingToChoose`
    /// says that the account holds nothing of another device: every Profile
    /// and every Space of the device becomes one of the account, and
    /// `confirmPairing()` pairs. The state `.choicesRequired` comes with
    /// `view`: the Profiles and the Spaces of the device and of the account,
    /// with a proposal for each Profile of the device. The app shows it,
    /// and `confirmPairing(choices:)` takes what the user chose.
    public func reviewPairing() async throws -> Phi_Host_V1_PairingReview {
        var submission = Phi_Host_V1_Submission()
        submission.reviewPairing.store = mounted.store
        guard case .pairingReview(let review)? = try await complete(submission).result else {
            throw AccountSessionError.unexpectedAnswer
        }
        return review
    }

    /// The user's consent to what the last `reviewPairing` of this mount
    /// answered: pairs this device with the account. `choices` are the
    /// user's, in the terms of the view of that review: what each Profile
    /// and each Space of the device becomes. Without them the proposal of
    /// the review is confirmed. `.choicesIncomplete` and `.choicesRefused`
    /// say that the choices are no plan; the review still waits, and the
    /// app confirms again. The core asks for the same effects as the
    /// review, several times over. For each Profile of the account in
    /// `choices.create` it also asks which names a new native Profile
    /// cannot have (`checkProfileNames`) and has the app make one
    /// (`createProfile`), and later asks what became of each creation
    /// (`createProfile` with `lookup`). After `.paired`, `unlockSync` has
    /// something to unlock. After `.unavailable` what was created stays:
    /// review and confirm again.
    public func confirmPairing(
        choices: Phi_Host_V1_PairingChoices? = nil
    ) async throws -> Phi_Host_V1_PairingOutcome {
        var submission = Phi_Host_V1_Submission()
        submission.confirmPairing.store = mounted.store
        if let choices {
            submission.confirmPairing.choices = choices
        }
        guard case .pairing(let pairing)? = try await complete(submission).result else {
            throw AccountSessionError.unexpectedAnswer
        }
        return pairing.outcome
    }

    /// Says what choices mean for the review that waits, without confirming
    /// them: the rows of a pairing wizard. For each Profile and each Space of
    /// the device, `options` holds what the pairing model takes under these
    /// choices and what the row can be changed to; for a Space without a
    /// choice, the Space of the account that the model suggests; what the
    /// chosen Spaces of the account overwrite; and whether the choices are a
    /// plan. The core asks nothing of the app and writes nothing: call it as
    /// often as the user changes a choice.
    public func evaluatePairing(
        choices: Phi_Host_V1_PairingChoices = Phi_Host_V1_PairingChoices()
    ) async throws -> Phi_Host_V1_PairingEvaluation {
        var submission = Phi_Host_V1_Submission()
        submission.evaluatePairing.store = mounted.store
        submission.evaluatePairing.choices = choices
        guard case .pairingEvaluation(let evaluation)? = try await complete(submission).result
        else {
            throw AccountSessionError.unexpectedAnswer
        }
        return evaluation
    }

    /// Makes a new Profile of this device: the app makes a native Profile,
    /// and the store gets its row. Every new Profile is made this way. The
    /// core asks the app whether its creation takes the name
    /// (`checkProfileNames` with the one name), to make the Profile
    /// (`createProfile`, whose creation is this operation) and for its
    /// Profile list (`observeProfiles`), which the app answers before it runs
    /// other work on its Profiles. Keep `operation` until the answer is
    /// `.added`, `.notCreated` or `.gone`: the same operation with the same
    /// name again answers from the store's record or asks the app what became
    /// of the creation, and never makes a second Profile. The Profile is no
    /// Profile of the account yet.
    public func addProfile(
        operation: UUID, name: String
    ) async throws -> Phi_Host_V1_ProfileAddition {
        var submission = Phi_Host_V1_Submission()
        submission.addProfile.operation = Self.bytes(operation)
        submission.addProfile.store = mounted.store
        submission.addProfile.name = name
        guard case .profileAddition(let addition)? = try await complete(submission).result else {
            throw AccountSessionError.unexpectedAnswer
        }
        return addition
    }

    /// Renames a Profile of this device at the user's request. The core asks
    /// the app whether the native Profile `profile` is there and which
    /// physical Profile it is (`observeProfile`), whether the app would refuse
    /// the name for it (`checkProfileNames` with the Profile as `excluding`),
    /// and to rename it (`renameProfile` with `incarnation`: see
    /// `profileRenamed`). Keep `operation` until the answer is `.renamed`,
    /// `.unchanged` or `.notRenamed`: the same operation with the same Profile
    /// and name again joins a rename under way or answers from the store's
    /// record, and never renames twice. The core also takes a rename that is
    /// not finished forward by itself, after a mount and when a round starts;
    /// an app that lost its operation learns the outcome from the Profiles
    /// family. The next round publishes the new name.
    public func renameLocalProfile(
        operation: UUID, profile: String, name: String
    ) async throws -> Phi_Host_V1_LocalProfileRename {
        var submission = Phi_Host_V1_Submission()
        submission.renameLocalProfile.operation = Self.bytes(operation)
        submission.renameLocalProfile.store = mounted.store
        submission.renameLocalProfile.profile = profile
        submission.renameLocalProfile.name = name
        guard case .localProfileRename(let rename)? = try await complete(submission).result
        else {
            throw AccountSessionError.unexpectedAnswer
        }
        return rename
    }

    /// The user opened the bookmark or the Pin `row` on this device at
    /// `seenAt`. The store keeps the later of the stored time and this one;
    /// it is device-local: it never syncs, keeps no receipt and takes no
    /// operation, so the same mark again changes nothing. A mark that changed
    /// the row moves the view revision and `onChange` names the Bookmarks or
    /// the Pins family, as for a local-only edit of the row; a command sent
    /// with an expected revision from before it is refused as stale. The
    /// time is read back as `lastSeenMs` of the row's snapshot.
    public func markRowSeen(row: String, seenAt: Date) async throws -> Phi_Host_V1_RowSeen {
        var submission = Phi_Host_V1_Submission()
        submission.markRowSeen.store = mounted.store
        submission.markRowSeen.row = row
        submission.markRowSeen.seenMs = Int64((seenAt.timeIntervalSince1970 * 1000).rounded())
        guard case .rowSeen(let seen)? = try await complete(submission).result else {
            throw AccountSessionError.unexpectedAnswer
        }
        return seen
    }

    /// Sets the custom icon of the Pin `pin` on this device, or resets it when
    /// `icon` is nil (ABI 1.37). `icon` is the icon picker's storage value
    /// (`IconPickerSelection.storageValue`, for example "emoji:1F680"); the
    /// core keeps it as text: 1 to 256 UTF-8 bytes, no control character, not
    /// "default" (the stored value of no icon, which nil writes). It is
    /// device-local: it never syncs, keeps no receipt and takes no operation,
    /// so the same icon again changes nothing (`.unchanged`). A change moves
    /// the view revision and `onChange` names the Pins family, as for a
    /// local-only edit of the row; a command sent with an expected revision
    /// from before it is refused as stale. The icon is read back as
    /// `customIcon` of the Pin's row. Each Pin has its own icon, also a member
    /// of a split. `.refused` with `rejection`: no such Pin, a pending scope
    /// choice, a Pin not shown in the actual scope, an unavailable owner, or
    /// a pending Pin repair. An invalid value throws
    /// `CoreStatusError.invalidArgument`.
    public func setPinIcon(pin: String, icon: String?) async throws -> Phi_Host_V1_PinIconSet {
        var submission = Phi_Host_V1_Submission()
        submission.setPinIcon.store = mounted.store
        submission.setPinIcon.pin = pin
        if let icon { submission.setPinIcon.icon = icon }
        guard case .pinIconSet(let set)? = try await complete(submission).result else {
            throw AccountSessionError.unexpectedAnswer
        }
        return set
    }

    /// Sets every custom icon of a folder or a bookmark on this device, or the
    /// icon of the split that a Pin is in (ABI 1.74); what `icons` leaves out
    /// is removed. An icon is a value as `setPinIcon` takes it, a color is
    /// "#RRGGBB". Device-local and without an operation, as `setPinIcon`; a
    /// change names the Bookmarks family, or the Pins family for a split. The
    /// icons are read back as `customIcons` and `folderColor` of a bookmark's
    /// row and `customSplitIcon` of a Pin's. `.refused` with `rejection`: no
    /// such row of that kind, the root, more icons than pages, a split icon
    /// without a split, or as `setPinIcon` is. An invalid value throws
    /// `CoreStatusError.invalidArgument`.
    public func setRowIcons(
        row: String, _ icons: Phi_Host_V1_SetRowIcons.OneOf_Icons
    ) async throws -> Phi_Host_V1_RowIconsSet {
        var submission = Phi_Host_V1_Submission()
        submission.setRowIcons.store = mounted.store
        submission.setRowIcons.row = row
        submission.setRowIcons.icons = icons
        guard case .rowIconsSet(let set)? = try await complete(submission).result else {
            throw AccountSessionError.unexpectedAnswer
        }
        return set
    }

    /// A write of `setRowImages`: the encoded image `encoded` into pane
    /// `pane` (0 the primary, 1 a bookmark's second) of the bookmark or the
    /// Pin `row`, or a clear of that pane when `encoded` is nil. With
    /// `onlyIfMissing` it writes only into a pane that holds no image; with
    /// `expectedURL` only while the row's URL is exactly that one, as the app
    /// read it from the row's snapshot.
    public static func rowImageWrite(
        row: String, pane: UInt32 = 0, encoded: Data?, onlyIfMissing: Bool = false,
        expectedURL: String? = nil
    ) -> Phi_Host_V1_RowImageWrite {
        var write = Phi_Host_V1_RowImageWrite()
        write.row = row
        write.pane = pane
        if let encoded {
            write.image.encoded = encoded
        } else {
            write.clear = Phi_Host_V1_Empty()
        }
        write.onlyIfMissing = onlyIfMissing
        if let expectedURL {
            write.expectedURL = expectedURL
        }
        return write
    }

    /// Writes the device-local images of rows' panes: 1 to 100 writes, each
    /// with its own result in `results`, in order. A refused or mismatched
    /// write does not undo the others, and a later write sees the earlier
    /// ones. An image is at most 262144 bytes. Images never sync, keep no
    /// receipt and take no operation. The writes that change something move
    /// each changed row's `revision` (its image tag) and the view revision
    /// once, and `onChange` names each touched family once; a batch that
    /// changes nothing tells nothing. A command sent with an expected revision
    /// from before a changing batch is refused as stale. The whole
    /// submission must fit one host message.
    public func setRowImages(
        _ writes: [Phi_Host_V1_RowImageWrite]
    ) async throws -> Phi_Host_V1_RowImagesWritten {
        var submission = Phi_Host_V1_Submission()
        submission.setRowImages.store = mounted.store
        submission.setRowImages.writes = writes
        guard case .rowImagesWritten(let written)? = try await complete(submission).result
        else {
            throw AccountSessionError.unexpectedAnswer
        }
        return written
    }

    /// The images of 1 to 100 bookmarks or Pins, in the order of `rows`. The
    /// answer holds the longest prefix of `rows` whose images total at most
    /// 8 MiB, never none; when `complete` is false the app asks again for the
    /// rest. An image over 1 MiB is answered as `tooLarge`, without bytes.
    /// Each row's `revision` is the tag that its snapshot row also carries:
    /// the app keeps the images it read under that tag and reads a row again
    /// when its snapshot shows another one.
    public func readRowImages(_ rows: [String]) async throws -> Phi_Host_V1_RowImages {
        var submission = Phi_Host_V1_Submission()
        submission.readRowImages.store = mounted.store
        submission.readRowImages.rows = rows
        guard case .rowImages(let images)? = try await complete(submission).result else {
            throw AccountSessionError.unexpectedAnswer
        }
        return images
    }

    /// What the user's deletion of the Profile `profile` of this device would
    /// remove, for the app's one confirmation (ABI 1.45): the Profile's live
    /// Spaces with what each holds, its own Pins, why the deletion cannot
    /// run now if it cannot (`refusal`), and its open deletion (`open`). It
    /// reads the store and asks the app nothing. Whether an import or an
    /// agent runs is the app's to say when the deletion starts.
    public func previewProfileDeletion(
        profile: String
    ) async throws -> Phi_Host_V1_ProfileDeletionPreview {
        var submission = Phi_Host_V1_Submission()
        submission.previewProfileDeletion.store = mounted.store
        submission.previewProfileDeletion.profile = profile
        guard case .profileDeletionPreview(let preview)? = try await complete(submission).result
        else {
            throw AccountSessionError.unexpectedAnswer
        }
        return preview
    }

    /// Deletes a Profile of this device at the user's request (ABI 1.45),
    /// after the one confirmation of `previewProfileDeletion`; `spaces` are
    /// the Spaces that the user confirmed (the preview's). The core observes
    /// the Profile (`observeProfile`: answer `profilePresent` with `agent`),
    /// deletes each Space as `deleteSpace` does (`observeSpace`,
    /// `hideSpace`), then observes the Profile twice more and asks for its
    /// deletion (`deleteProfile`). Keep `operation` until the answer is
    /// `.deleted`, `.refused` or `.notDeleted`: the same operation again joins
    /// a deletion under way or goes on from the store's records, also after a
    /// new mount, and never asks for an effect twice. `listProfileDeletions`
    /// lists the open ones for an app that starts again. The next round
    /// publishes the deletion.
    public func deleteLocalProfile(
        operation: UUID, profile: String, spaces: [String]
    ) async throws -> Phi_Host_V1_LocalProfileDeletion {
        var submission = Phi_Host_V1_Submission()
        submission.deleteLocalProfile.operation = Self.bytes(operation)
        submission.deleteLocalProfile.store = mounted.store
        submission.deleteLocalProfile.profile = profile
        submission.deleteLocalProfile.spaces = spaces
        guard case .localProfileDeletion(let deletion)? = try await complete(submission).result
        else {
            throw AccountSessionError.unexpectedAnswer
        }
        return deletion
    }

    /// Makes a Profile of this device device-only (ABI 1.71): kept on this
    /// device and out of the account. The core asks nothing of the app. A
    /// Profile that is not in the account (`ProfileRow.inAccount` false)
    /// answers `.marked`. A Profile in the account answers `.refused` with
    /// `.inAccount` unless `removeFromAccount` is set, which the app sets
    /// only after the user confirmed that the Profile leaves the account and
    /// that every other device deletes its copy; then the answer is
    /// `.removed` and the next round publishes the removal. `.already` means
    /// that nothing changed. After `.marked`, `.removed` or `.already` the app
    /// marks the Profile in its own record first and follows the native
    /// Profiles after that (`followNativeProfiles`), so that no native list
    /// without the mark reaches the core in between. A refusal changes
    /// nothing; `.syncPending` and `.setupOpen` mean "try again later".
    public func makeProfileDeviceOnly(
        profile: String, removeFromAccount: Bool
    ) async throws -> Phi_Host_V1_ProfileDeviceOnly {
        var submission = Phi_Host_V1_Submission()
        submission.makeProfileDeviceOnly.store = mounted.store
        submission.makeProfileDeviceOnly.profile = profile
        submission.makeProfileDeviceOnly.removeFromAccount = removeFromAccount
        guard case .profileDeviceOnly(let answer)? = try await complete(submission).result
        else {
            throw AccountSessionError.unexpectedAnswer
        }
        return answer
    }

    /// Gives up the deletion of a Profile that is prepared (ABI 1.52): one
    /// that `listProfileDeletions` shows as `.prepared`, for example after a
    /// check that an import or an agent refused. The Profile takes commands
    /// again; the Spaces that the deletion removed stay deleted. The core
    /// asks nothing of the app. The answer is `.notDeleted` once cancelled
    /// (and for an operation under which no deletion of a Profile is
    /// recorded; `.refused` with `.deletionOpen` when another operation
    /// holds the Profile's deletion), `.unresolved` with nothing changed
    /// while the deletion is
    /// under way or the native deletion has no answer, and `.deleted` when
    /// it had completed.
    public func cancelLocalProfileDeletion(
        operation: UUID, profile: String
    ) async throws -> Phi_Host_V1_LocalProfileDeletion {
        var submission = Phi_Host_V1_Submission()
        submission.cancelLocalProfileDeletion.operation = Self.bytes(operation)
        submission.cancelLocalProfileDeletion.store = mounted.store
        submission.cancelLocalProfileDeletion.profile = profile
        guard case .localProfileDeletion(let deletion)? = try await complete(submission).result
        else {
            throw AccountSessionError.unexpectedAnswer
        }
        return deletion
    }

    /// The user's deletions of Profiles that are not finished (ABI 1.45),
    /// for an app that starts again: it calls `deleteLocalProfile` for each,
    /// with the listed operation, or with any operation while Spaces are
    /// being deleted. The core asks nothing of the app.
    public func listProfileDeletions() async throws -> [Phi_Host_V1_OpenProfileDeletion] {
        var submission = Phi_Host_V1_Submission()
        submission.listProfileDeletions.store = mounted.store
        guard case .profileDeletions(let open)? = try await complete(submission).result else {
            throw AccountSessionError.unexpectedAnswer
        }
        return open.deletions
    }

    /// How much input the store holds and why (ABI 1.47): per family and
    /// reason, what it received and has not landed (`inbound`) and what this
    /// device changed and the account has not accepted (`outbound`). Counts
    /// only, at the answer's `revision`; it writes nothing and no change
    /// event names it, so read it again when the counts are shown, for
    /// example after a sync report. When `pinInputUnclassified` is set, held
    /// Pin input that waits for landing is left out until the next round's
    /// pull.
    public func readHeldInput() async throws -> Phi_Host_V1_HeldInput {
        var submission = Phi_Host_V1_Submission()
        submission.readHeldInput.store = mounted.store
        guard case .heldInput(let held)? = try await complete(submission).result else {
            throw AccountSessionError.unexpectedAnswer
        }
        return held
    }

    /// What a deletion of these bookmark rows would remove now, before the
    /// user confirms it (ABI 1.48): roots, folders and bookmarks with their
    /// content, splits, and how many rows the account holds so that the
    /// deletion reaches the other devices; or the rejection the deletion
    /// would get. It writes nothing. Send the confirmed `deleteBookmarks`
    /// with `expectedRevision: preview.revision`: it deletes exactly what was
    /// counted or is refused as stale.
    public func previewBookmarkDeletion(
        ids: [String], owner: Phi_Host_V1_SpaceOwner
    ) async throws -> Phi_Host_V1_BookmarkDeletionPreview {
        var submission = Phi_Host_V1_Submission()
        submission.previewBookmarkDeletion.store = mounted.store
        submission.previewBookmarkDeletion.deletion.ids = ids
        submission.previewBookmarkDeletion.deletion.owner = owner
        guard case .bookmarkDeletionPreview(let preview)? = try await complete(submission).result
        else {
            throw AccountSessionError.unexpectedAnswer
        }
        return preview
    }

    /// One page of the bookmark deletions that the account carried out while
    /// it kept rejected descendants (ABI 1.48). Pass the previous page's
    /// `after` to continue while `more` is set; a page cursor is refused as
    /// stale once a write moved the view: start again with nil.
    public func bookmarkDeletionWarnings(
        after: Phi_Host_V1_BookmarkDeletionWarningCursor? = nil
    ) async throws -> Phi_Host_V1_BookmarkDeletionWarnings {
        var submission = Phi_Host_V1_Submission()
        submission.readBookmarkDeletionWarnings.store = mounted.store
        if let after { submission.readBookmarkDeletionWarnings.after = after }
        guard case .bookmarkDeletionWarnings(let page)? = try await complete(submission).result
        else {
            throw AccountSessionError.unexpectedAnswer
        }
        return page
    }

    /// The creations of `addProfile` that are not finished, for an app that
    /// starts again: it calls `addProfile` for each, with its operation and
    /// its name. The core asks nothing of the app.
    public func pendingProfileAdditions() async throws -> Phi_Host_V1_ProfileAdditions {
        var submission = Phi_Host_V1_Submission()
        submission.listProfileAdditions.store = mounted.store
        guard case .profileAdditions(let additions)? = try await complete(submission).result
        else {
            throw AccountSessionError.unexpectedAnswer
        }
        return additions
    }

    /// Says where the setup of this account stands, and with it what goes
    /// on: `stage` names the step, `busy` says that a step waits for the app,
    /// and `reviewWaits` that a review of the pairing waits in this session.
    /// For an app that starts again, or that opens its setup anew. The core
    /// asks nothing of the app and changes nothing.
    public func inspectSetup() async throws -> Phi_Host_V1_SetupState {
        var submission = Phi_Host_V1_Submission()
        submission.inspectSetup.store = mounted.store
        guard case .setupState(let state)? = try await complete(submission).result else {
            throw AccountSessionError.unexpectedAnswer
        }
        return state
    }

    /// Cancels the join with the recovery code that was staged and has not
    /// ended: the way out of a setup before the pairing. A pairing that is
    /// staged is cancelled first (`cancelPairing()`). Nothing is sent: with
    /// `deviceRegistered` the service held this device when the core last
    /// checked it, and it stays in the account's list of devices. Without it
    /// the service can hold the device all the same, when a registration was
    /// sent and its answer never came. Afterwards the device joins anew.
    public func cancelJoin() async throws -> Phi_Host_V1_JoinCancellation {
        var submission = Phi_Host_V1_Submission()
        submission.cancelJoin.store = mounted.store
        guard case .joinCancellation(let cancellation)? = try await complete(submission).result
        else {
            throw AccountSessionError.unexpectedAnswer
        }
        return cancellation
    }

    /// Asks another device of the account to approve this one (ABI 1.59), or
    /// goes on with the request that the core holds. The core asks for the
    /// device key (`createDeviceKey`) and sends the request (`http`). With
    /// `.waiting` the answer carries the verification code that the user
    /// compares on the approving device and the request's expiry; send
    /// `checkJoinApproval()` every 3 seconds while the page waits. With
    /// `.approved`, `registerDevice` follows as after a join with the code.
    public func joinByApproval(name: String, platform: String) async throws
        -> Phi_Host_V1_JoinApproval
    {
        var submission = Phi_Host_V1_Submission()
        submission.joinByApproval.store = mounted.store
        submission.joinByApproval.name = name
        submission.joinByApproval.platform = platform
        guard case .joinApproval(let approval)? = try await complete(submission).result else {
            throw AccountSessionError.unexpectedAnswer
        }
        return approval
    }

    /// Reads the request of `joinByApproval` once (ABI 1.59); an approved one
    /// is opened and the registration of this device staged (`.approved`).
    public func checkJoinApproval() async throws -> Phi_Host_V1_JoinApproval {
        var submission = Phi_Host_V1_Submission()
        submission.checkJoinApproval.store = mounted.store
        guard case .joinApproval(let approval)? = try await complete(submission).result else {
            throw AccountSessionError.unexpectedAnswer
        }
        return approval
    }

    /// Asks the service to delete the account's synced data and set sync up
    /// anew from this device, which is not set up (ABI 1.64; only where
    /// `OpenRequest.start_over_requests` is set, otherwise `.notOffered`).
    /// Have the user sign in again interactively before it. Nothing is
    /// deleted before the answer's `executeAfterMs`, and then only by
    /// `finishStartOver()`. With `.pending` show that date and the
    /// `verificationCode`, and send `readStartOver()` while the page waits.
    /// After `.staleAuthentication` have the user sign in again and send it
    /// once more, never in a loop.
    public func startOver(name: String, platform: String) async throws
        -> Phi_Host_V1_StartOverState
    {
        var submission = Phi_Host_V1_Submission()
        submission.startOver.store = mounted.store
        submission.startOver.name = name
        submission.startOver.platform = platform
        guard case .startOver(let state)? = try await complete(submission).result else {
            throw AccountSessionError.unexpectedAnswer
        }
        return state
    }

    /// Reads where the request of `startOver` stands (ABI 1.64). It never
    /// deletes anything: `.ready` once the date has come (offer Continue),
    /// `.approved` when another device let this one join instead
    /// (`checkJoinApproval()` follows), `.denied`, `.expired`, `.blocked`, or
    /// `.none`.
    public func readStartOver() async throws -> Phi_Host_V1_StartOverState {
        var submission = Phi_Host_V1_Submission()
        submission.readStartOver.store = mounted.store
        guard case .startOver(let state)? = try await complete(submission).result else {
            throw AccountSessionError.unexpectedAnswer
        }
        return state
    }

    /// Withdraws the request of `startOver` (ABI 1.64). Nothing is deleted.
    public func cancelStartOver() async throws -> Phi_Host_V1_StartOverState {
        var submission = Phi_Host_V1_Submission()
        submission.cancelStartOver.store = mounted.store
        guard case .startOver(let state)? = try await complete(submission).result else {
            throw AccountSessionError.unexpectedAnswer
        }
        return state
    }

    /// Deletes the account's synced data once the request's date has come
    /// (ABI 1.64). Send it only on the user's Continue, once for each press,
    /// and never again after any answer or a thrown error: `readStartOver()`
    /// says what became of it. After `.executed`, `createAccountKeys()` makes
    /// the account's new keys on this device.
    public func finishStartOver() async throws -> Phi_Host_V1_StartOverState {
        var submission = Phi_Host_V1_Submission()
        submission.finishStartOver.store = mounted.store
        guard case .startOver(let state)? = try await complete(submission).result else {
            throw AccountSessionError.unexpectedAnswer
        }
        return state
    }

    /// The requests of other devices that wait for an approval (ABI 1.60),
    /// each with the verification code that the user compares. Send it every
    /// 3 seconds while the sync settings are open.
    public func listJoinRequests() async throws -> Phi_Host_V1_JoinRequests {
        var submission = Phi_Host_V1_Submission()
        submission.listJoinRequests.store = mounted.store
        guard case .joinRequests(let requests)? = try await complete(submission).result else {
            throw AccountSessionError.unexpectedAnswer
        }
        return requests
    }

    /// Approves a request after the user compared `verificationCode` with the
    /// asking device's (ABI 1.60). The account key never leaves the core.
    public func approveJoinRequest(_ requestID: String, verificationCode: String) async throws
        -> Phi_Host_V1_JoinRequestDecisionOutcome
    {
        var submission = Phi_Host_V1_Submission()
        submission.approveJoinRequest.store = mounted.store
        submission.approveJoinRequest.requestID = requestID
        submission.approveJoinRequest.verificationCode = verificationCode
        guard case .joinRequestDecision(let decision)? = try await complete(submission).result
        else {
            throw AccountSessionError.unexpectedAnswer
        }
        return decision.outcome
    }

    /// Denies a request (ABI 1.60).
    public func denyJoinRequest(_ requestID: String) async throws
        -> Phi_Host_V1_JoinRequestDecisionOutcome
    {
        var submission = Phi_Host_V1_Submission()
        submission.denyJoinRequest.store = mounted.store
        submission.denyJoinRequest.requestID = requestID
        guard case .joinRequestDecision(let decision)? = try await complete(submission).result
        else {
            throw AccountSessionError.unexpectedAnswer
        }
        return decision.outcome
    }

    /// Says what "use your account's data" would do, for the review that
    /// waits: whether it is offered (`plan.admission`), which Profiles of the
    /// device it removes, and what the device and the account hold in
    /// numbers. The core asks nothing of the app and writes nothing.
    public func previewReplace() async throws -> Phi_Host_V1_ReplacePreview {
        var submission = Phi_Host_V1_Submission()
        submission.previewReplace.store = mounted.store
        guard case .replacePreview(let preview)? = try await complete(submission).result else {
            throw AccountSessionError.unexpectedAnswer
        }
        return preview
    }

    /// "Use your account's data": removes the Phi data of this device, so
    /// that the pairing lands the account's instead of merging the two. It
    /// follows `reviewPairing` and comes before `confirmPairing`. `removing`
    /// are the Profiles that the user was shown as removed:
    /// `plan.removedProfiles` of `previewReplace`. The core removes the
    /// Profiles of its own reckoning, and when those are others it answers
    /// `.planChanged` and changes nothing. The app first stops imports and
    /// closes the windows of the device's Spaces and Profiles. The device keeps
    /// one fresh default Space and the agent Spaces of the Profiles that stay.
    /// The core then asks the app, through `observeProfile` and
    /// `deleteProfile` effects, to delete the native Profiles that it removed,
    /// and answers after those deletions (ABI 1.44): the app deletes no Profile
    /// by the answer. With `.replaced` it reviews again; with
    /// `.profilesRemain` those native Profiles are not removed yet. Keep
    /// `operation` and `removing` until the answer is `.replaced`: the same two
    /// again change no data again and resume the removal, also after a
    /// restart.
    public func replaceLocalData(
        operation: UUID, removing profiles: [String]
    ) async throws -> Phi_Host_V1_LocalReplacement {
        var submission = Phi_Host_V1_Submission()
        submission.replaceLocalData.store = mounted.store
        submission.replaceLocalData.operation = Self.bytes(operation)
        submission.replaceLocalData.profiles = profiles
        guard case .localReplacement(let replacement)? = try await complete(submission).result
        else {
            throw AccountSessionError.unexpectedAnswer
        }
        return replacement
    }

    /// Names a guest's store for `transferGuest` as the request that opened it
    /// named it.
    public static func guestStore(_ request: Phi_Host_V1_OpenRequest) -> Phi_Host_V1_GuestStore {
        var guest = Phi_Host_V1_GuestStore()
        guest.backendIdentity = request.backendIdentity
        guest.accountStorageID = request.accountStorageID
        guest.controlDirectory = request.controlDirectory
        guest.dataFile = request.dataFile
        return guest
    }

    /// Moves a guest's data into the account of this mount (ABI 1.73), at a
    /// sign-in from Guest Mode. The app first closes the guest's mount (else
    /// `.refused` with `.guestBusy`), then opens the account's, and calls this
    /// before anything of the setup of sync, whether or not the account
    /// syncs. `folderTitle` is the localized title of the one folder that
    /// takes the bookmarks of the guest's default Space.
    ///
    /// The app keeps `transfer` before it calls this, and sends the same one
    /// after a lost answer: a transfer moves the data once.
    /// `.alreadyTransferred` names the ID to go on with in
    /// `report.transfer`. After `.committed`, `.alreadyTransferred` and
    /// `.nothingToTransfer` the app moves its own data that names rows with
    /// the pages of `guestTransferMappings`, and then calls
    /// `finishGuestTransfer`. The change event of the moved rows arrives
    /// before the answer.
    public func transferGuest(
        transfer: UUID, from guest: Phi_Host_V1_GuestStore, folderTitle: String
    ) async throws -> Phi_Host_V1_GuestTransferred {
        var submission = Phi_Host_V1_Submission()
        submission.transferGuest.store = mounted.store
        submission.transferGuest.transfer = Self.bytes(transfer)
        submission.transferGuest.guest = guest
        submission.transferGuest.folderTitle = folderTitle
        guard case .guestTransferred(let answer)? = try await complete(submission).result else {
            throw AccountSessionError.unexpectedAnswer
        }
        return answer
    }

    /// What the account's store recorded of a transfer (ABI 1.73), or `nil`
    /// when it recorded none under this ID: nothing was moved by it then.
    public func guestTransferStatus(transfer: UUID) async throws
        -> Phi_Host_V1_GuestTransferReport?
    {
        try await guestTransferStatus(transfer: Self.bytes(transfer))
    }

    /// The same for the 16 bytes that a report carries.
    public func guestTransferStatus(transfer: Data) async throws
        -> Phi_Host_V1_GuestTransferReport?
    {
        var submission = Phi_Host_V1_Submission()
        submission.guestTransferStatus.store = mounted.store
        submission.guestTransferStatus.transfer = transfer
        guard case .guestTransferState(let state)? = try await complete(submission).result else {
            throw AccountSessionError.unexpectedAnswer
        }
        return state.hasReport ? state.report : nil
    }

    /// One page of the mappings from the guest's local IDs to the account's
    /// (ABI 1.73), from `offset` on. The core bounds a page by its size, so a
    /// page can hold fewer mappings than `limit` (0 sets no limit), and never
    /// none before the end: go on at `offset + mappings.count` until it is
    /// `total`. `found` is false for a transfer that is not recorded. The
    /// mappings are kept until the finish.
    public func guestTransferMappings(
        transfer: Data, offset: UInt64 = 0, limit: UInt32 = 0
    ) async throws -> Phi_Host_V1_GuestTransferMappings {
        var submission = Phi_Host_V1_Submission()
        submission.readGuestTransferMappings.store = mounted.store
        submission.readGuestTransferMappings.transfer = transfer
        submission.readGuestTransferMappings.offset = offset
        submission.readGuestTransferMappings.limit = limit
        guard case .guestTransferMappings(let page)? = try await complete(submission).result
        else {
            throw AccountSessionError.unexpectedAnswer
        }
        return page
    }

    /// Every mapping of a transfer, page after page, or `nil` when it is not
    /// recorded (ABI 1.73). Throws `unexpectedAnswer` when the list changed
    /// while it was read (a finish discards it): read again.
    public func allGuestTransferMappings(transfer: UUID) async throws
        -> [Phi_Host_V1_GuestTransferMapping]?
    {
        try await allGuestTransferMappings(transfer: Self.bytes(transfer))
    }

    /// The same for the 16 bytes that a report carries.
    public func allGuestTransferMappings(transfer: Data) async throws
        -> [Phi_Host_V1_GuestTransferMapping]?
    {
        try await Self.wholeGuestTransferMappings { offset in
            try await guestTransferMappings(transfer: transfer, offset: offset)
        }
    }

    /// Reads `page` until the first page's total is there. A list that changed
    /// in between, as at a finish that runs beside the read, is an error and
    /// never a shorter list.
    static func wholeGuestTransferMappings(
        page: (UInt64) async throws -> Phi_Host_V1_GuestTransferMappings
    ) async throws -> [Phi_Host_V1_GuestTransferMapping]? {
        let first = try await page(0)
        guard first.found else { return nil }
        var mappings = first.mappings
        while UInt64(mappings.count) < first.total {
            let next = try await page(UInt64(mappings.count))
            guard next.found, next.total == first.total, !next.mappings.isEmpty else {
                throw AccountSessionError.unexpectedAnswer
            }
            mappings += next.mappings
        }
        guard UInt64(mappings.count) == first.total else {
            throw AccountSessionError.unexpectedAnswer
        }
        return mappings
    }

    /// Retires the guest's store of a transfer (ABI 1.73), after the app moved
    /// its own data that names rows. `.retired`: the app deletes the guest's
    /// whole directory; the same call again answers the same, also after the
    /// deletion. `.sourceChanged`: the guest was used after the transfer, and
    /// nothing is retired. `.unknown`: no such transfer is recorded.
    /// `.refused`: `refusal` says why, and the call can be sent again.
    public func finishGuestTransfer(transfer: UUID) async throws
        -> Phi_Host_V1_GuestTransferFinished
    {
        try await finishGuestTransfer(transfer: Self.bytes(transfer))
    }

    /// The same for the 16 bytes that a report carries.
    public func finishGuestTransfer(transfer: Data) async throws
        -> Phi_Host_V1_GuestTransferFinished
    {
        var submission = Phi_Host_V1_Submission()
        submission.finishGuestTransfer.store = mounted.store
        submission.finishGuestTransfer.transfer = transfer
        guard case .guestTransferFinished(let finished)? = try await complete(submission).result
        else {
            throw AccountSessionError.unexpectedAnswer
        }
        return finished
    }

    /// Cancels the pairing of this account that was staged and has not
    /// completed, and forgets a review that waits: the way out of a pairing
    /// that cannot go on (`.profileNotCreated`, `.choicesDiffer`), and the
    /// way to other choices. The core asks nothing of the app. What the
    /// pairing made stays: a new review shows it, and a new pairing can use
    /// it.
    public func cancelPairing() async throws -> Phi_Host_V1_PairingCancellationOutcome {
        var submission = Phi_Host_V1_Submission()
        submission.cancelPairing.store = mounted.store
        guard case .pairingCancellation(let cancellation)? = try await complete(submission).result
        else {
            throw AccountSessionError.unexpectedAnswer
        }
        return cancellation.outcome
    }

    /// Deletes a Space with what it owns. The core asks the app through two
    /// effects to observe the Space and to take every window off it; the rows
    /// go only after the app answered that the windows left. `operation` is
    /// the identity of the deletion: when the answer is `unknown`, or the
    /// work was interrupted, send the same operation again to resolve it.
    public func deleteSpace(operation: UUID, space: String) async throws -> Phi_Host_V1_SpaceDeletion {
        var submission = Phi_Host_V1_Submission()
        submission.deleteSpace.operation = Self.bytes(operation)
        submission.deleteSpace.store = mounted.store
        submission.deleteSpace.space = space
        guard case .spaceDeletion(let deletion)? = try await complete(submission).result else {
            throw AccountSessionError.unexpectedAnswer
        }
        return deletion
    }

    /// The latest snapshot that `refresh` read, for synchronous readers. It can
    /// be older than the store while its family is stale.
    public func cached(_ family: Family) -> Phi_Host_V1_Snapshot? {
        lock.withLock { snapshots[family] }
    }

    /// The families that changed after their snapshot was read.
    public var staleFamilies: Set<Family> {
        lock.withLock { stale }
    }

    /// The highest view revision that a change event named: the revision
    /// that a command is checked against when it names one. A change event
    /// that names no family moves it too.
    public var announcedRevision: Int64 {
        lock.withLock { announced }
    }

    /// Runs one command and returns its durable answer. The operation is the
    /// identity of the command: the same operation with the same content
    /// returns the first answer and writes nothing.
    public func execute(
        operation: UUID,
        expectedRevision: Int64? = nil,
        _ fill: (inout Phi_Host_V1_Command) -> Void
    ) async throws -> Phi_Host_V1_Outcome {
        let submission = command(operation, expectedRevision, fill)
        guard case .outcome(let outcome)? = try await complete(submission).result else {
            throw AccountSessionError.unexpectedAnswer
        }
        return outcome
    }

    /// Sends a chunk of a browser's imported bookmarks (ABI 1.31), made with
    /// `importBookmarks(_:destination:index:)`, and answers its outcome with
    /// one result for each listed row: the row's ID, or `skipped` for a
    /// bookmark whose URL the creation check refuses (no row is written), and
    /// `secondPaneDropped` for a bookmark kept without the second pane whose
    /// URL the check refuses. Both follow from the request alone. A chunk is
    /// all or nothing otherwise, and a chunk whose every row is skipped is
    /// `unchanged` and announces nothing. Derive each chunk's `operation` from
    /// the import and the chunk number, and keep it: after a crash, sending the
    /// same chunk again answers the same from its receipt and writes nothing,
    /// and `plannedIDs` names every row of a chunk before it is sent, so the
    /// next chunk can name a folder of an earlier one as its destination. The
    /// rows carry no images; backfill them with `setRowImages` and
    /// `onlyIfMissing`.
    public func importBookmarks(
        operation: UUID,
        expectedRevision: Int64? = nil,
        _ fill: (inout Phi_Host_V1_Command) -> Void
    ) async throws -> Phi_Host_V1_BookmarksImported {
        let submission = command(operation, expectedRevision, fill)
        guard case .bookmarksImported(let answer)? = try await complete(submission).result else {
            throw AccountSessionError.unexpectedAnswer
        }
        return answer
    }

    /// The command of one chunk of an import (ABI 1.31), for
    /// `importBookmarks(operation:_:)` and `plannedIDs`. List the rows in
    /// pre-order, each naming the ordinal of an earlier folder of the chunk as
    /// its `parent`, or none to stand at `destination`, where the rows follow
    /// each other from `index` (nil appends); a folder's rows are appended in
    /// list order. Each row carries the browser it came from as `source`: 1
    /// Chromium, 2 Safari, 3 Arc. At most 1000 rows.
    public static func importBookmarks(
        _ rows: [Phi_Host_V1_ImportedRow],
        destination: Phi_Host_V1_BookmarkDestination,
        index: Int64? = nil
    ) -> (inout Phi_Host_V1_Command) -> Void {
        { command in
            command.importBookmarks.rows = rows
            command.importBookmarks.destination = destination
            if let index {
                command.importBookmarks.index = index
            }
        }
    }

    /// Sends another browser's pinned entries (ABI 1.32), made with
    /// `importPins(_:owners:)`, and answers its outcome with one result for
    /// each entry: `skipped` for an entry whose URL the creation check
    /// refuses (no Pin is written for any owner), `secondPageDropped` for a
    /// split entry kept without the second page whose URL the check refuses,
    /// and otherwise one copy for each listed owner with its first and second
    /// page's IDs. Both follow from the request alone. The command is all or
    /// nothing otherwise, and one whose every entry is skipped is `unchanged`
    /// and announces nothing. The same operation again answers the same from
    /// its receipt. The Pins carry no images; set them with `setRowImages`.
    public func importPins(
        operation: UUID,
        expectedRevision: Int64? = nil,
        _ fill: (inout Phi_Host_V1_Command) -> Void
    ) async throws -> Phi_Host_V1_PinsImported {
        let submission = command(operation, expectedRevision, fill)
        guard case .pinsImported(let answer)? = try await complete(submission).result else {
            throw AccountSessionError.unexpectedAnswer
        }
        return answer
    }

    /// The command that imports pinned entries (ABI 1.32), for
    /// `importPins(operation:_:)` and `plannedIDs`. Every owner in `owners`
    /// gets one copy of every entry, in entry order, as `CreatePins` creates
    /// it for that owner: list one owner at App or Profile scope, and one for
    /// each Space at Space scope, each with the scope generation that the
    /// Pins family shows. The core mints every identity; the copies of an
    /// entry share a lineage, so a later widening of the scope merges them
    /// as it merges the copies of one Pin, when they stand at the same place
    /// with the same members. At most 1000 rows: entries times owners times
    /// two. `plannedIDs` names, for each entry and owner, the first page and,
    /// when the entry has one, the second.
    public static func importPins(
        _ entries: [Phi_Host_V1_ImportedPin],
        owners: [Phi_Host_V1_CopyOwner]
    ) -> (inout Phi_Host_V1_Command) -> Void {
        { command in
            command.importPins.entries = entries
            command.importPins.owners = owners
        }
    }

    /// The open Pin identity repair cases (ABI 1.51): what the user must
    /// decide before the Pins of a case take commands again. A command on
    /// such a Pin is rejected with `pinIdentityRepairRequired` and the case.
    /// Every case carries what the two repair commands bind, so build them
    /// with `pinRepairDecision(for:choices:)` and `pinRepairApplication(for:)`.
    /// One view revision; it writes nothing and no change event names it, so
    /// read it again after a rejection that names a case, when `readHeldInput`
    /// counts a Pin repair, and after each repair command.
    public func pinRepairCases() async throws -> Phi_Host_V1_PinRepairCases {
        var submission = Phi_Host_V1_Submission()
        submission.readPinRepairCases.store = mounted.store
        guard case .pinRepairCases(let cases)? = try await complete(submission).result else {
            throw AccountSessionError.unexpectedAnswer
        }
        return cases
    }

    /// What the user chose for one contribution of a repair case.
    public enum PinRepairAction: Sendable {
        /// Keep the original Pin and its evidence; nothing is deleted.
        case archive
        /// Make a new Pin of the contribution, not in a split.
        case keep
        /// Make a new Pin, split with the new Pin of `partner`. Partners
        /// name each other and have the same `ownerGroup`.
        case keepPaired(partner: Phi_Host_V1_PinRepairContribution)
    }

    /// The command that records the user's decision of a repair case (ABI
    /// 1.51), for `execute`. `choose` is asked once for every contribution
    /// of the case, in the case's order, so the decision is complete by
    /// construction. The answer is `pinRepairDecisionRecorded`; the case
    /// stays open, listed with the decision, until its application. A case
    /// that changed since it was read is `staleRepairEvidence`: read the
    /// cases again.
    public static func pinRepairDecision(
        for repairCase: Phi_Host_V1_PinRepairCase,
        choose: (Phi_Host_V1_PinRepairCaseContribution) -> PinRepairAction
    ) -> (inout Phi_Host_V1_Command) -> Void {
        let choices = repairCase.contributions.map { listed in
            var choice = Phi_Host_V1_PinRepairChoice()
            choice.contribution = listed.contribution
            switch choose(listed) {
            case .archive:
                choice.archive = Phi_Host_V1_Empty()
            case .keep:
                choice.keep = Phi_Host_V1_PinRepairKeep()
            case .keepPaired(let partner):
                choice.keep.partner = partner
            }
            return choice
        }
        return { command in
            command.recordPinRepairDecision.repairCase = repairCase.repairCase
            command.recordPinRepairDecision.evidenceDigest = repairCase.evidenceDigest
            command.recordPinRepairDecision.generation = repairCase.generation
            command.recordPinRepairDecision.sources = repairCase.sources
            command.recordPinRepairDecision.choices = choices
        }
    }

    /// The command that applies the recorded decision of a repair case (ABI
    /// 1.51), for `execute`; nil while the case has no decision. The answer
    /// is `pinRepairResolved`, after which the case leaves the listing and
    /// its Pins take commands again. `repairApplicationBlocked` changes
    /// nothing: the case waits (a pending scope choice, an arrival that is
    /// not settled), and the same command can be sent again later.
    public static func pinRepairApplication(
        for repairCase: Phi_Host_V1_PinRepairCase
    ) -> ((inout Phi_Host_V1_Command) -> Void)? {
        guard repairCase.hasDecision else { return nil }
        return { command in
            command.applyPinRepair.repairCase = repairCase.repairCase
            command.applyPinRepair.evidenceDigest = repairCase.evidenceDigest
            command.applyPinRepair.decision = repairCase.decision.operation
            command.applyPinRepair.generation = repairCase.generation
        }
    }

    /// The local IDs that a command creates when the Store accepts it under
    /// `operation`. Nothing is sent. `execute` with the same operation and the
    /// same content answers with exactly these IDs or with a rejection, so a
    /// caller can name a new object before the answer arrives. Since ABI 1.33,
    /// for `createSpace` only, the IDs depend on the store and the operation
    /// alone: a caller can reserve an operation, plan the new Space's ID before
    /// it knows the content, and send the creation under that operation later.
    /// A repeat of an operation with other content fails with
    /// `operationIDConflict`, so one operation creates at most one Space.
    public func plannedIDs(
        operation: UUID,
        _ fill: (inout Phi_Host_V1_Command) -> Void
    ) throws -> Phi_Host_V1_PlannedIds {
        try CoreClient.plannedIDs(command(operation, nil, fill))
    }

    /// The command that creates a folder and its bookmarks in one transaction,
    /// all or nothing (ABI 1.27), for `execute` and `plannedIDs`. The folder
    /// goes to `destination` at `index` (nil appends) as `createFolder` puts
    /// it, and each bookmark, in order, as the `createBookmark` that appends it
    /// to the folder. A bookmark carries the members of `createBookmark`
    /// without destination and index. Anything that one of those commands
    /// would refuse refuses the whole command and nothing is written; an empty
    /// list makes an empty folder. `plannedIDs` with the same operation names
    /// the folder first and then each bookmark in order, so an app can bind
    /// live tabs to them before it sends the command; the `created` answer
    /// names exactly those IDs.
    public static func folderWithBookmarks(
        title: String,
        destination: Phi_Host_V1_BookmarkDestination,
        index: Int64? = nil,
        bookmarks: [Phi_Host_V1_FolderBookmark]
    ) -> (inout Phi_Host_V1_Command) -> Void {
        { command in
            command.createFolderWithBookmarks.title = title
            command.createFolderWithBookmarks.destination = destination
            if let index {
                command.createFolderWithBookmarks.index = index
            }
            command.createFolderWithBookmarks.bookmarks = bookmarks
        }
    }

    /// The command that turns bookmarks of `source` into Pins of `target` in
    /// one transaction, all or nothing (ABI 1.28), for `execute` and
    /// `plannedIDs`. Each bookmark names whether it has a second pane, as the
    /// app's read model shows: a split bookmark becomes two Pins, so the
    /// command alone fixes their IDs, and a bookmark whose second pane is not
    /// as stated is refused. The Pins are created as `createPins` creates them
    /// at `index` (nil appends), the bookmarks deleted as `deleteBookmarks`
    /// deletes them, and the change event names both families. The primary
    /// favicon of each bookmark goes to its first Pin. `plannedIDs` names the
    /// Pins in order, the primary pane before the second; the `created` answer
    /// names exactly those IDs.
    public static func bookmarksToPins(
        _ bookmarks: [(id: String, split: Bool)],
        source: Phi_Host_V1_SpaceOwner,
        target: Phi_Host_V1_PinOwner,
        scopeGeneration: Int64,
        index: Int64? = nil
    ) -> (inout Phi_Host_V1_Command) -> Void {
        bookmarksToPins(
            bookmarks.map { (id: $0.id, split: $0.split, extraPanes: UInt32(0)) },
            source: source, target: target, scopeGeneration: scopeGeneration, index: index)
    }

    /// `bookmarksToPins` for bookmarks of three or four panes (ABI 1.35):
    /// each bookmark also states how many panes after the second it has, 0
    /// to 2, as its row shows (`Phi_Host_V1_BookmarkRow.conversionStatement`
    /// states all three members). Such a bookmark becomes a split of three or
    /// four Pins in pane order (primary, second, pane 3, pane 4), each titled
    /// by its pane or else by the bookmark, each with the bookmark's layout;
    /// `plannedIDs` and the `created` answer name each bookmark's Pins in that
    /// order. Panes not as stated are `invalidState`. A statement with 0
    /// panes after the second is the request of ABI 1.34, with its digest. At
    /// most 1000 bookmarks and at most 2000 new Pins (the sum of 1 + split +
    /// panes after the second): more is `invalidState` before anything is
    /// read; split a larger conversion into several commands.
    public static func bookmarksToPins(
        _ bookmarks: [(id: String, split: Bool, extraPanes: UInt32)],
        source: Phi_Host_V1_SpaceOwner,
        target: Phi_Host_V1_PinOwner,
        scopeGeneration: Int64,
        index: Int64? = nil
    ) -> (inout Phi_Host_V1_Command) -> Void {
        { command in
            command.convertBookmarksToPins.bookmarks = bookmarks.map { bookmark in
                var converted = Phi_Host_V1_ConvertedBookmark()
                converted.id = bookmark.id
                converted.split = bookmark.split
                converted.extraPanes = bookmark.extraPanes
                return converted
            }
            command.convertBookmarksToPins.source = source
            command.convertBookmarksToPins.target = target
            command.convertBookmarksToPins.scopeGeneration = scopeGeneration
            if let index {
                command.convertBookmarksToPins.index = index
            }
        }
    }

    /// The command that turns the Pin `pin`, with its split partner, into one
    /// bookmark at `destination` and `index` (nil appends) in one transaction,
    /// all or nothing (ABI 1.28). The bookmark is made from the Pin with the
    /// lower index, the other as its second pane, as `createBookmark` would
    /// make it, and the Pins are deleted as `deletePin` deletes the pair; the
    /// change event names both families. `plannedIDs` names the bookmark.
    /// Since ABI 1.35 a split of three or four Pins becomes one bookmark of
    /// three or four panes, whichever member is named: its Pins in grid order
    /// (`Phi_Host_V1_PinsSnapshot.gridUnit(of:)`, not pane order) are the
    /// primary pane, the second pane and panes 3 and 4.
    public static func pinToBookmark(
        _ pin: String,
        owner: Phi_Host_V1_PinOwner,
        scopeGeneration: Int64,
        destination: Phi_Host_V1_BookmarkDestination,
        index: Int64? = nil
    ) -> (inout Phi_Host_V1_Command) -> Void {
        { command in
            command.convertPinToBookmark.pin = pin
            command.convertPinToBookmark.owner = owner
            command.convertPinToBookmark.scopeGeneration = scopeGeneration
            command.convertPinToBookmark.destination = destination
            if let index {
                command.convertPinToBookmark.index = index
            }
        }
    }

    /// The command that copies bookmark rows of `source` to `destination` in
    /// one transaction, all or nothing (ABI 1.29), for `execute` and
    /// `plannedIDs`. List the rows in the source tree's pre-order (children by
    /// index). A folder marked `whole` is copied with every live descendant,
    /// which the list must then all hold, as the read model shows them; a
    /// folder not marked `whole` is copied as a shell that holds only its
    /// listed descendants. A row's copy goes under the copy of its nearest
    /// listed ancestor, or to `destination` at `index` (nil appends). Each copy
    /// is what `createFolder` or `createBookmark` makes for the row and keeps
    /// the row's local members. `plannedIDs` names one copy for each listed
    /// row, in order, which maps each source row to its copy; the `created`
    /// answer names exactly those IDs.
    public static func copyBookmarks(
        _ rows: [(id: String, whole: Bool)],
        source: Phi_Host_V1_SpaceOwner,
        destination: Phi_Host_V1_BookmarkDestination,
        index: Int64? = nil
    ) -> (inout Phi_Host_V1_Command) -> Void {
        { command in
            command.cloneBookmarks.rows = rows.map { row in
                var cloned = Phi_Host_V1_ClonedRow()
                cloned.id = row.id
                cloned.whole = row.whole
                return cloned
            }
            command.cloneBookmarks.source = source
            command.cloneBookmarks.destination = destination
            if let index {
                command.cloneBookmarks.index = index
            }
        }
    }

    // MARK: - Wider splits (ABI 1.35)
    //
    // A Pin is alone, one of a pair, or a member of a split of three or four
    // panes. A pair is always the `partner` form (`NewPin.partner`,
    // `SetPinSplit.partner`, `PinRow.partner`); a list of panes always has
    // three or four members, and a list of one or two is refused. An app that
    // shows only pairs can ignore every member below: an absent member keeps
    // each command, its answer and its digest as they were before ABI 1.35.
    // Pane order is the order in which a split shows its panes; grid order
    // is the order of the rows in the Pins family (by index, then by ID).

    /// The entries of `createPins` for one split of three or four panes, to
    /// append to the batch: `panes` in pane order, which start at batch
    /// position `first` (the number of entries before them). Every member
    /// states the same positions and `layout`, as the core requires. A pair
    /// is two entries that name each other as `partner`, never this.
    public static func splitPins(
        _ panes: [(title: String, url: Phi_Host_V1_UrlInput)],
        layout: String? = nil,
        first: UInt32
    ) -> [Phi_Host_V1_NewPin] {
        let positions = (0..<UInt32(panes.count)).map { first + $0 }
        return panes.map { pane in
            var pin = Phi_Host_V1_NewPin()
            pin.title = pane.title
            pin.url = pane.url
            if let layout {
                pin.layout = layout
            }
            pin.panes = positions
            return pin
        }
    }

    /// The command that makes the Pins `panes` (three or four IDs in pane
    /// order, `id` among them) one split (ABI 1.35), for `execute`. The core
    /// dissolves the current units of every named Pin first, so widening a
    /// pair, shrinking a split, adding or removing a pane and reordering the
    /// panes are all this command; a former member that the new list leaves
    /// out becomes a Pin alone with its layout cleared. `layout` nil keeps
    /// the layout of `id` on every member. Use `partner` for a pair and
    /// `unsplit` to take the Pin out of every split.
    public static func setPinPanes(
        _ id: String,
        panes: [String],
        owner: Phi_Host_V1_PinOwner,
        scopeGeneration: Int64,
        layout: Phi_Host_V1_TextPatch? = nil
    ) -> (inout Phi_Host_V1_Command) -> Void {
        { command in
            command.setPinSplit.id = id
            command.setPinSplit.owner = owner
            command.setPinSplit.scopeGeneration = scopeGeneration
            command.setPinSplit.panes.ids = panes
            if let layout {
                command.setPinSplit.layout = layout
            }
        }
    }

    /// The command that deletes the Pin `id` with its whole unit: the Pin,
    /// the Pin and its partner, or every member of its split of three or four
    /// panes. With `onlyThisPane` (ABI 1.35) only this pane goes and the rest
    /// stays in the same transaction: four panes leave a split of three in
    /// pane order, three leave a pair of the other two, a pair leaves the
    /// other Pin alone.
    public static func deletePin(
        _ id: String,
        owner: Phi_Host_V1_PinOwner,
        scopeGeneration: Int64,
        onlyThisPane: Bool = false
    ) -> (inout Phi_Host_V1_Command) -> Void {
        { command in
            command.deletePin.id = id
            command.deletePin.owner = owner
            command.deletePin.scopeGeneration = scopeGeneration
            command.deletePin.onlyThisPane = onlyThisPane
        }
    }

    /// Pane 3 or 4 of a split bookmark (ABI 1.35), for
    /// `createBookmark.extraPanes`, `FolderBookmark.extraPanes` and
    /// `ExtraPanesPatch.setting(_:)`. The URL is taken as the second pane's
    /// is; an absent or empty title is none. Panes 3 and 4 need a second
    /// pane, and a bookmark has at most two of them. They sync with the
    /// bookmark and have no image.
    public static func extraPane(
        url: Phi_Host_V1_UrlInput, title: String? = nil
    ) -> Phi_Host_V1_ExtraPane {
        var pane = Phi_Host_V1_ExtraPane()
        pane.url = url
        if let title {
            pane.title = title
        }
        return pane
    }

    private func command(
        _ operation: UUID,
        _ expectedRevision: Int64?,
        _ fill: (inout Phi_Host_V1_Command) -> Void
    ) -> Phi_Host_V1_Submission {
        var submission = Phi_Host_V1_Submission()
        submission.execute.operation = Self.bytes(operation)
        submission.execute.store = mounted.store
        if let expectedRevision {
            submission.execute.expectedRevision = expectedRevision
        }
        fill(&submission.execute.command)
        return submission
    }

    /// The durable answer of an operation, or `nil` when it has no receipt.
    public func receipt(operation: UUID) async throws -> Phi_Host_V1_Outcome? {
        var submission = Phi_Host_V1_Submission()
        submission.receipt.operation = Self.bytes(operation)
        guard case .receipt(let receipt)? = try await complete(submission).result else {
            throw AccountSessionError.unexpectedAnswer
        }
        return receipt.hasOutcome ? receipt.outcome : nil
    }

    /// Reads one family, stores it as the cached snapshot and returns it.
    @discardableResult
    public func refresh(_ family: Family) async throws -> Phi_Host_V1_Snapshot {
        var submission = Phi_Host_V1_Submission()
        submission.read.family = family
        // A change that arrives after this point is newer than the read.
        lock.withLock { _ = stale.remove(family) }
        guard case .snapshot(let snapshot)? = try await complete(submission).result else {
            throw AccountSessionError.unexpectedAnswer
        }
        lock.withLock { snapshots[family] = snapshot }
        return snapshot
    }

    /// Closes the mount: accepted work still runs, then the core takes its
    /// close checkpoint. Returns the close report. A session closes once; a
    /// second call throws `closed`.
    @discardableResult
    public func close(deadlineMs: UInt32 = 0) async throws -> Phi_Host_V1_CloseReport {
        let first = lock.withLock { () -> Bool in
            defer { closing = true }
            if closing { return false }
            joining = true
            return true
        }
        guard first else { throw AccountSessionError.closed }
        do {
            try client.beginClose(deadlineMs: deadlineMs)
        } catch {
            // No join follows: an event loop that ends later reports its end
            // without waiting for one.
            lock.withLock { joining = false }
            joined.signal()
            throw error
        }
        return try await withCheckedThrowingContinuation { continuation in
            Thread.detachNewThread { [self] in
                // The event thread ends when it has taken the closed event.
                loopEnded.wait()
                do {
                    var result: Phi_Host_V1_JoinResult?
                    while result == nil {
                        result = try client.joinClose(waitMs: 500)
                    }
                    for event in result!.undelivered {
                        handle(event)
                    }
                    finish()
                    joined.signal()
                    continuation.resume(returning: result!.report)
                } catch {
                    finish()
                    joined.signal()
                    continuation.resume(throwing: error)
                }
            }
        }
    }

    // MARK: - Event thread

    private func loop() {
        // The report of the worker's `Closed` event; nil when the handle is
        // dead or the bytes are not an event, after which nothing more can
        // arrive.
        var report: Phi_Host_V1_CloseReport?
        while true {
            let event: Phi_Host_V1_Event?
            do {
                event = try client.poll(waitMs: 500)
            } catch {
                break
            }
            guard let event else { continue }
            if case .closed(let closed) = event.kind {
                report = closed.report
                break
            }
            handle(event)
        }
        let joining = lock.withLock { self.joining }
        loopEnded.signal()
        // The session's own close joins the mount, hands over what was not
        // taken and fails what still waits; the end is reported after it.
        if joining {
            joined.wait()
        }
        finish()
        let end = Self.ending(report: report, closeBegun: client.closeBegun)
        let handler = lock.withLock { () -> (@Sendable (AccountSessionEnd) -> Void)? in
            sessionEnd = end
            return endHandler
        }
        handler?(end)
    }

    /// How a loop that ended with `report` (nil: no `Closed` event) ended:
    /// the worker ends after a close that the host asked for or after a
    /// panic, never by itself.
    static func ending(report: Phi_Host_V1_CloseReport?, closeBegun: Bool) -> AccountSessionEnd {
        switch report {
        case .clean?, .unclean?, .notMounted?:
            return closeBegun ? .closedByHost(report!) : .withoutClose(report)
        default:
            return .withoutClose(report)
        }
    }

    private func handle(_ event: Phi_Host_V1_Event) {
        switch event.kind {
        case .changed(let change):
            let families = Set(change.families.map(\.family))
            let observer: (@Sendable (Set<Family>, Int64) -> Void)? = lock.withLock {
                stale.formUnion(families)
                announced = max(announced, change.revision)
                return self.observer
            }
            observer?(families, change.revision)
        case .completed(let completed):
            let waiter = lock.withLock { () -> ((Result<Phi_Host_V1_Completed, AccountSessionError>) -> Void)? in
                if let waiter = waiters.removeValue(forKey: completed.ticket) {
                    return waiter
                }
                // The completion arrived before `complete` stored its waiter.
                early[completed.ticket] = completed
                return nil
            }
            waiter?(.success(completed))
        case .sync(let changed):
            let observer: (@Sendable (Phi_Host_V1_SyncStatus) -> Void)? = lock.withLock {
                latestSync = changed.status
                return syncObserver
            }
            observer?(changed.status)
        case .streamClosed(let closed):
            if let handler = lock.withLock({ streamCloser }) {
                handler(closed.stream)
            }
        case .chromiumInvalidation(let invalidation):
            if let handler = lock.withLock({ chromiumInvalidator }) {
                handler(invalidation)
            }
        case .pinScopeApplied(let applied):
            if let handler = lock.withLock({ scopeApplied }) {
                handler(applied)
            }
        case .chromiumKeysChanged:
            if let handler = lock.withLock({ keysChanged }) {
                handler()
            }
        case .startOverNotice:
            if let handler = lock.withLock({ startOverNoticed }) {
                handler()
            }
        case .syncReport(let report):
            let observer: (@Sendable (Phi_Host_V1_SyncReport) -> Void)? = lock.withLock {
                latestReport = report
                return reportObserver
            }
            observer?(report)
        case .effect(let effect):
            if let handler = lock.withLock({ effectHandler }) {
                handler(effect)
            } else {
                // Nobody can do the work: say so, and the work ends.
                try? client.completeEffect(effect.declined())
            }
        default:
            // Mount status, scan progress and the close event need no action here.
            break
        }
    }

    /// Fails every work that still waits. Nothing arrives after this.
    private func finish() {
        let waiting = lock.withLock { () -> [(Result<Phi_Host_V1_Completed, AccountSessionError>) -> Void] in
            ended = true
            let all = Array(waiters.values)
            waiters.removeAll()
            return all
        }
        for waiter in waiting {
            waiter(.failure(.closed))
        }
    }

    // MARK: - Work

    private func complete(_ submission: Phi_Host_V1_Submission) async throws -> Phi_Host_V1_Completed {
        try await complete(ticket: try client.submit(submission))
    }

    /// Waits for the answer of accepted work.
    private func complete(ticket: UInt64) async throws -> Phi_Host_V1_Completed {
        let completed: Phi_Host_V1_Completed = try await withCheckedThrowingContinuation { continuation in
            let arrived = lock.withLock { () -> Result<Phi_Host_V1_Completed, AccountSessionError>? in
                if let completed = early.removeValue(forKey: ticket) {
                    return .success(completed)
                }
                if ended {
                    return .failure(.closed)
                }
                waiters[ticket] = { continuation.resume(with: $0) }
                return nil
            }
            if let arrived {
                continuation.resume(with: arrived)
            }
        }
        switch completed.result {
        case .failed(let error):
            throw AccountSessionError.failed(error)
        case .cancelled:
            throw AccountSessionError.cancelled
        case .interrupted:
            throw AccountSessionError.interrupted
        case .retired:
            throw AccountSessionError.retired
        default:
            return completed
        }
    }

    private static func bytes(_ uuid: UUID) -> Data {
        withUnsafeBytes(of: uuid.uuid) { Data($0) }
    }
}

/// The answers that an app gives to an effect. Each carries the token of the
/// effect; an answer of another kind than the effect asks for is refused by
/// the core.
extension Phi_Host_V1_Effect {
    /// `ObserveSpace`: the Space is a window target; `importing` when an
    /// import into the account runs.
    public func spacePresent(importing: Bool) -> Phi_Host_V1_EffectCompletion {
        var completion = Phi_Host_V1_EffectCompletion()
        completion.token = token
        completion.spaceObserved.present.space = observeSpace.space
        completion.spaceObserved.present.importing = importing
        return completion
    }

    /// `ObserveSpace`: the app cannot observe the Space. The deletion fails.
    public func spaceUnavailable() -> Phi_Host_V1_EffectCompletion {
        var completion = Phi_Host_V1_EffectCompletion()
        completion.token = token
        completion.spaceObserved.unavailable = Phi_Host_V1_Empty()
        return completion
    }

    /// `HideSpace`: whether every window left the Space.
    public func spaceHidden(_ outcome: Phi_Host_V1_SpaceHideOutcome) -> Phi_Host_V1_EffectCompletion {
        var completion = Phi_Host_V1_EffectCompletion()
        completion.token = token
        completion.spaceHidden.outcome = outcome
        return completion
    }

    /// `openInvalidationStream`: the head of the answer. With a status of
    /// 200 the app keeps the connection open and hands the body to
    /// `streamBytes` and its end to `streamEnded`, under this effect's
    /// token. Pass every `Content-Type`, `Date` and `Retry-After` header
    /// field as it came, one value for each.
    public func streamOpened(
        status: Int, contentType: [String], date: [String], retryAfter: [String]
    ) -> Phi_Host_V1_EffectCompletion {
        var completion = Phi_Host_V1_EffectCompletion()
        completion.token = token
        completion.streamOpened.head.status = UInt32(clamping: status)
        completion.streamOpened.head.contentType = contentType
        completion.streamOpened.head.date = date
        completion.streamOpened.head.retryAfter = retryAfter
        return completion
    }

    /// `openInvalidationStream`: nothing came back. No stream is open.
    public func streamNoResponse() -> Phi_Host_V1_EffectCompletion {
        var completion = Phi_Host_V1_EffectCompletion()
        completion.token = token
        completion.streamOpened.noResponse = Phi_Host_V1_Empty()
        return completion
    }

    /// `observeProfile`: the native Profile is there. `incarnation` is the
    /// 32 bytes that the app keeps for this one physical Profile for as
    /// long as it lives, also for a Profile that the core did not make;
    /// `importing` says that an import into one of its Spaces runs; `agent`
    /// (ABI 1.45) that an agent, running or persistent, works in the
    /// Profile, which refuses the user's deletion of the Profile.
    public func profilePresent(
        profile: String, incarnation: Data, importing: Bool, agent: Bool = false
    ) -> Phi_Host_V1_EffectCompletion {
        var completion = Phi_Host_V1_EffectCompletion()
        completion.token = token
        completion.profileObserved.present.profile = profile
        completion.profileObserved.present.incarnation = incarnation
        completion.profileObserved.present.importing = importing
        completion.profileObserved.present.agent = agent
        return completion
    }

    /// `observeProfile`: the app kept the incarnation of this Profile, and
    /// no Profile of that incarnation exists any more. A Profile that the
    /// app cannot find is no such answer.
    public func profileAbsent(profile: String, incarnation: Data) -> Phi_Host_V1_EffectCompletion {
        var completion = Phi_Host_V1_EffectCompletion()
        completion.token = token
        completion.profileObserved.absent.profile = profile
        completion.profileObserved.absent.incarnation = incarnation
        return completion
    }

    /// `observeProfile`: the app cannot observe the Profile.
    public func profileNotObserved() -> Phi_Host_V1_EffectCompletion {
        var completion = Phi_Host_V1_EffectCompletion()
        completion.token = token
        completion.profileObserved.unavailable = Phi_Host_V1_Empty()
        return completion
    }

    /// `deleteProfile`: what this deletion did. Answer `.deleted` and
    /// `.notDeleted` only from what the app kept about the deletion before it
    /// ran; `.notDeleted` is a promise that a late run deletes nothing.
    public func profileDeleted(
        _ outcome: Phi_Host_V1_ProfileDeletionOutcome
    ) -> Phi_Host_V1_EffectCompletion {
        var completion = Phi_Host_V1_EffectCompletion()
        completion.token = token
        completion.profileDeleted.outcome = outcome
        return completion
    }

    /// `readDeviceKey`: the app read its secret store and it holds no
    /// private key for this device. The unlock ends. `createDeviceKey`: the
    /// app has no key and could keep none. Answer this only when the store
    /// was read: a store that cannot be read now answers
    /// `deviceKeyUnavailable()`. The key itself is never an answer of this
    /// kind: it goes through `AccountSession.completeEffect(_:deviceKey:)`.
    public func deviceKeyMissing() -> Phi_Host_V1_EffectCompletion {
        var completion = Phi_Host_V1_EffectCompletion()
        completion.token = token
        completion.deviceKeyMissing = Phi_Host_V1_Empty()
        return completion
    }

    /// `readDeviceKey` or `createDeviceKey` (ABI 1.67): the app cannot read
    /// (for `createDeviceKey`: read and write) its secret store now, for
    /// example because it is locked, so whether a key exists is not known,
    /// and nothing was created. The core never takes this for a missing
    /// key: it creates, replaces and sends nothing on it, and the step ends
    /// with its own `deviceKeyUnavailable` answer (an unlock with
    /// `SYNC_STATUS_DEVICE_KEY_UNAVAILABLE`); the app sends the work again
    /// when the store can be read. Send it only to a core whose
    /// `CoreClient.info().abiMinor` is 67 or more.
    public func deviceKeyUnavailable() -> Phi_Host_V1_EffectCompletion {
        var completion = Phi_Host_V1_EffectCompletion()
        completion.token = token
        completion.deviceKeyUnavailable = Phi_Host_V1_Empty()
        return completion
    }

    /// `http`: the status and the body as they came from the sync service,
    /// with the values of its `Date` and `Retry-After` header fields
    /// (`HTTPURLResponse.value(forHTTPHeaderField:)`; `nil` when the answer
    /// has no such field). The app reads none of them; the core decides what
    /// they mean. Call it as soon as the answer arrived: the core takes the
    /// time of the call as the time of the answer. The core refuses an answer
    /// over 16 MiB in all; `AccountSession.completeHTTP` then answers
    /// `httpNoResponse()`.
    public func httpResponse(
        status: Int, body: Data, date: String? = nil, retryAfter: String? = nil
    ) -> Phi_Host_V1_EffectCompletion {
        var completion = Phi_Host_V1_EffectCompletion()
        completion.token = token
        completion.http.response.status = UInt32(clamping: status)
        completion.http.response.body = body
        if let date {
            completion.http.response.date = [date]
        }
        if let retryAfter {
            completion.http.response.retryAfter = [retryAfter]
        }
        return completion
    }

    /// `quiesceSync` (ABI 1.43): the app holds the barrier under the
    /// effect's reference.
    public func syncQuiesced() -> Phi_Host_V1_EffectCompletion {
        var completion = Phi_Host_V1_EffectCompletion()
        completion.token = token
        completion.syncQuiesced.quiesced = true
        completion.syncQuiesced.reference = quiesceSync.reference
        return completion
    }

    /// `quiesceSync`: the app cannot hold the barrier now.
    public func syncNotQuiesced() -> Phi_Host_V1_EffectCompletion {
        var completion = Phi_Host_V1_EffectCompletion()
        completion.token = token
        completion.syncQuiesced = Phi_Host_V1_SyncQuiesced()
        return completion
    }

    /// The artifacts that a `syncArtifacts` effect names. It throws for a
    /// value outside the version-1 allowlist: the app knows no storage for
    /// it and answers `syncArtifactsUnavailable()` instead.
    public func requestedSyncArtifacts() throws -> [Phi_Host_V1_SyncArtifact] {
        let artifacts = syncArtifacts.artifacts.map(\.artifact)
        for artifact in artifacts {
            switch artifact {
            case .enrollment, .resolvedKeys, .registrationEnvelopes, .mappings, .ownedCursors,
                .engineState, .settingSidecars, .defaultSpaceMirror, .spaceState,
                .profileDeletionIntents, .legacyMarker:
                continue
            case .unspecified, .UNRECOGNIZED:
                throw AccountSessionError.unexpectedAnswer
            }
        }
        return artifacts
    }

    /// `syncArtifacts` (ABI 1.43): which of the named artifacts are removed,
    /// whether the barrier of `quiesceSync` still holds and whether the
    /// app's receipt of the whole removal exists under the reference.
    public func syncArtifactsState(
        removed: [Phi_Host_V1_SyncArtifact], barrierIntact: Bool, receipt: Bool
    ) -> Phi_Host_V1_EffectCompletion {
        var completion = Phi_Host_V1_EffectCompletion()
        completion.token = token
        completion.syncArtifacts.available = true
        completion.syncArtifacts.reference = syncArtifacts.reference
        completion.syncArtifacts.enrollmentEpoch = syncArtifacts.enrollmentEpoch
        completion.syncArtifacts.retiredRevision = syncArtifacts.retiredRevision
        completion.syncArtifacts.manifestVersion = syncArtifacts.manifestVersion
        completion.syncArtifacts.barrierIntact = barrierIntact
        completion.syncArtifacts.receipt = receipt
        completion.syncArtifacts.removed = removed.map {
            var entry = Phi_Host_V1_SyncArtifactEntry()
            entry.artifact = $0
            return entry
        }
        return completion
    }

    /// `syncArtifacts`: the app cannot say, or the effect named a value
    /// that it does not know.
    public func syncArtifactsUnavailable() -> Phi_Host_V1_EffectCompletion {
        var completion = Phi_Host_V1_EffectCompletion()
        completion.token = token
        completion.syncArtifacts = Phi_Host_V1_SyncArtifactsState()
        return completion
    }

    /// `deviceKeyRotation` (ABI 1.43): what the app's key storage holds for
    /// the effect's reference: `current` is the public key of the active
    /// device key (`nil` when it has none), `candidate` that of the staged
    /// candidate (`nil` when none is staged), and whether the old key is
    /// deleted.
    public func deviceKeyRotationState(
        current: Data?, candidate: Data?, oldRetired: Bool
    ) -> Phi_Host_V1_EffectCompletion {
        var completion = Phi_Host_V1_EffectCompletion()
        completion.token = token
        if let current {
            completion.deviceKeyRotation.hasCurrent_p = true
            completion.deviceKeyRotation.current = current
        }
        if let candidate {
            completion.deviceKeyRotation.result = .present
            completion.deviceKeyRotation.reference = deviceKeyRotation.reference
            completion.deviceKeyRotation.expectedOld = deviceKeyRotation.expectedOld
            completion.deviceKeyRotation.candidate = candidate
            completion.deviceKeyRotation.oldRetired = oldRetired
        } else {
            completion.deviceKeyRotation.result = .absent
        }
        return completion
    }

    /// `deviceKeyRotation`: the app cannot read or write its key storage
    /// now, or could not keep a staged key. The old key stays the device's.
    public func deviceKeyRotationUnavailable() -> Phi_Host_V1_EffectCompletion {
        var completion = Phi_Host_V1_EffectCompletion()
        completion.token = token
        completion.deviceKeyRotation.result = .unavailable
        return completion
    }

    /// `deviceKeyRemoval` (ABI 1.50): what the app's key storage holds of
    /// the deleted account after a lookup, or after the removal of every
    /// item that the effect names: whether the account-scoped device key is
    /// absent, and the effect's rotation references under which no candidate
    /// is staged. The legacy shared item is never one of them.
    public func deviceKeyRemovalState(
        accountItemAbsent: Bool, absentReferences: [String]
    ) -> Phi_Host_V1_EffectCompletion {
        var completion = Phi_Host_V1_EffectCompletion()
        completion.token = token
        completion.deviceKeyRemoval.available = true
        completion.deviceKeyRemoval.reference = deviceKeyRemoval.reference
        completion.deviceKeyRemoval.accountItemAbsent = accountItemAbsent
        completion.deviceKeyRemoval.absentReferences = absentReferences
        return completion
    }

    /// `deviceKeyRemoval`: the app cannot read or change its key storage now.
    public func deviceKeyRemovalUnavailable() -> Phi_Host_V1_EffectCompletion {
        var completion = Phi_Host_V1_EffectCompletion()
        completion.token = token
        completion.deviceKeyRemoval = Phi_Host_V1_DeviceKeyRemovalState()
        return completion
    }

    /// The items that a `removeAccountData` effect names. It throws for a
    /// value outside the version-1 allowlist: the app knows no storage for
    /// it and answers `accountDataRemovalUnavailable()` instead.
    public func requestedAccountData() throws -> [Phi_Host_V1_AccountDataItem] {
        let items = removeAccountData.items.map(\.item)
        for item in items {
            switch item {
            case .dataRoot:
                continue
            case .unspecified, .UNRECOGNIZED:
                throw AccountSessionError.unexpectedAnswer
            }
        }
        return items
    }

    /// `removeAccountData` (ABI 1.50): the app recorded durably that it
    /// removes the named items of the deleted account, and removes them
    /// when the deletion answered `.deleted` and the session is closed.
    public func accountDataRemovalAccepted() -> Phi_Host_V1_EffectCompletion {
        var completion = Phi_Host_V1_EffectCompletion()
        completion.token = token
        completion.accountDataRemoval.accepted = true
        completion.accountDataRemoval.reference = removeAccountData.reference
        return completion
    }

    /// `removeAccountData`: the app cannot take the removal now.
    public func accountDataRemovalUnavailable() -> Phi_Host_V1_EffectCompletion {
        var completion = Phi_Host_V1_EffectCompletion()
        completion.token = token
        completion.accountDataRemoval = Phi_Host_V1_AccountDataRemoval()
        return completion
    }

    /// `http`: nothing came back. No connection, a timeout, or no token to
    /// send the request with.
    public func httpNoResponse() -> Phi_Host_V1_EffectCompletion {
        var completion = Phi_Host_V1_EffectCompletion()
        completion.token = token
        completion.http.noResponse = Phi_Host_V1_Empty()
        return completion
    }

    /// `observeProfiles`: every native Profile that a user can be assigned,
    /// with its ID and display name. An empty list is a list: it says that
    /// the app has no such Profile. Answer when the native list is loaded.
    public func profilesObserved(
        _ profiles: [(id: String, name: String)]
    ) -> Phi_Host_V1_EffectCompletion {
        var completion = Phi_Host_V1_EffectCompletion()
        completion.token = token
        completion.profiles.observed.profiles = profiles.map {
            var profile = Phi_Host_V1_NativeProfile()
            profile.id = $0.id
            profile.name = $0.name
            return profile
        }
        return completion
    }

    /// `observeProfiles`: the app cannot read its native Profile list.
    public func profilesUnavailable() -> Phi_Host_V1_EffectCompletion {
        var completion = Phi_Host_V1_EffectCompletion()
        completion.token = token
        completion.profiles.unavailable = Phi_Host_V1_Empty()
        return completion
    }

    /// `checkProfileNames`: the complete native Profile list, as for
    /// `observeProfiles`, and the candidates that the app's creation of a
    /// Profile would refuse, exactly as the core sent them. A reserved name
    /// of the request counts as taken. With `excluding`, a round asks
    /// whether the rename of that native Profile would refuse the candidate:
    /// the Profile's own name is not taken, and the app compares names as
    /// its rename of a Profile does. The app chooses no name.
    public func profileNamesChecked(
        profiles: [(id: String, name: String)], refused: [String]
    ) -> Phi_Host_V1_EffectCompletion {
        var completion = Phi_Host_V1_EffectCompletion()
        completion.token = token
        completion.profileNames.checked.profiles = profiles.map {
            var profile = Phi_Host_V1_NativeProfile()
            profile.id = $0.id
            profile.name = $0.name
            return profile
        }
        completion.profileNames.checked.refused = refused
        return completion
    }

    /// `checkProfileNames`: the app cannot answer.
    public func profileNamesUnavailable() -> Phi_Host_V1_EffectCompletion {
        var completion = Phi_Host_V1_EffectCompletion()
        completion.token = token
        completion.profileNames.unavailable = Phi_Host_V1_Empty()
        return completion
    }

    /// `compareProfileNames`: the complete native Profile list, as for
    /// `observeProfiles`, and the names of the request that the platform
    /// takes for the same Profile name as the request's `name`, exactly as
    /// the core sent them. The app compares the strings as it compares the
    /// names of its Profiles, and chooses nothing.
    public func profileNamesCompared(
        profiles: [(id: String, name: String)], same: [String]
    ) -> Phi_Host_V1_EffectCompletion {
        var completion = Phi_Host_V1_EffectCompletion()
        completion.token = token
        completion.profileNamesCompared.compared.profiles = profiles.map {
            var profile = Phi_Host_V1_NativeProfile()
            profile.id = $0.id
            profile.name = $0.name
            return profile
        }
        completion.profileNamesCompared.compared.same = same
        return completion
    }

    /// `compareProfileNames`: the app cannot answer.
    public func profileNamesNotCompared() -> Phi_Host_V1_EffectCompletion {
        var completion = Phi_Host_V1_EffectCompletion()
        completion.token = token
        completion.profileNamesCompared.unavailable = Phi_Host_V1_Empty()
        return completion
    }

    /// `renameProfile`: this rename ran, and the native Profile `profile`
    /// has the name `name` now. When the platform refused the requested
    /// name, the app renamed the Profile to a name with a suffix of its own
    /// and answers that name. Keep, before the rename, which rename of which
    /// store ran, so that a lookup is answered from that record and never
    /// from a fitting name.
    ///
    /// A rename with a 32-byte `incarnation` (the user's rename,
    /// `renameLocalProfile`) is bound to that physical Profile. Rename only
    /// while the native Profile with the ID is the Profile of that
    /// incarnation; a Profile that was deleted and made again under the same
    /// ID is another one, and the answer is then `profileNotRenamed()`.
    /// Keep the incarnation with the record of the rename, so that a lookup
    /// answers `profileRenamed` only for a rename of that physical Profile.
    /// An `incarnation` of another length than 0 or 32 bytes is malformed:
    /// rename nothing and answer `profileNotRenamed()`. A rename of a round
    /// has no incarnation.
    public func profileRenamed(profile: String, name: String) -> Phi_Host_V1_EffectCompletion {
        var completion = Phi_Host_V1_EffectCompletion()
        completion.token = token
        completion.profileRenamed.renamed.profile = profile
        completion.profileRenamed.renamed.name = name
        return completion
    }

    /// `renameProfile`: this rename did not run and will not run. The app
    /// keeps that, so that a late run of the rename renames nothing.
    public func profileNotRenamed() -> Phi_Host_V1_EffectCompletion {
        var completion = Phi_Host_V1_EffectCompletion()
        completion.token = token
        completion.profileRenamed.notRenamed = Phi_Host_V1_Empty()
        return completion
    }

    /// `renameProfile`: the app cannot say what the rename did. This
    /// settles nothing: the core asks again with `lookup`.
    public func profileRenameUnresolved() -> Phi_Host_V1_EffectCompletion {
        var completion = Phi_Host_V1_EffectCompletion()
        completion.token = token
        completion.profileRenamed.unresolved = Phi_Host_V1_Empty()
        return completion
    }

    /// `createProfile`: the native Profile that this creation made exists.
    /// `incarnation` is 32 bytes that name this one physical Profile for as
    /// long as it lives. Answer this only from what the app kept with the
    /// Profile about the creation, never from a fitting name.
    public func profileCreated(
        profile: String, incarnation: Data
    ) -> Phi_Host_V1_EffectCompletion {
        var completion = Phi_Host_V1_EffectCompletion()
        completion.token = token
        completion.profileCreation.created.profile = profile
        completion.profileCreation.created.incarnation = incarnation
        return completion
    }

    /// `createProfile`: the native Profile that this creation made exists no
    /// more. Answer this only from what the app kept about the creation: the
    /// Profile that it names and its incarnation. It ends a creation of
    /// `addProfile`; for a Profile of a pairing it settles nothing.
    public func profileGone(
        profile: String, incarnation: Data
    ) -> Phi_Host_V1_EffectCompletion {
        var completion = Phi_Host_V1_EffectCompletion()
        completion.token = token
        completion.profileCreation.gone.profile = profile
        completion.profileCreation.gone.incarnation = incarnation
        return completion
    }

    /// `createProfile`: this creation made no Profile and will make none.
    /// The app keeps that, so that a late run makes nothing either.
    public func profileNotCreated() -> Phi_Host_V1_EffectCompletion {
        var completion = Phi_Host_V1_EffectCompletion()
        completion.token = token
        completion.profileCreation.notCreated = Phi_Host_V1_Empty()
        return completion
    }

    /// `createProfile`: the app cannot say what became of the creation.
    public func profileCreationUnresolved() -> Phi_Host_V1_EffectCompletion {
        var completion = Phi_Host_V1_EffectCompletion()
        completion.token = token
        completion.profileCreation.unresolved = Phi_Host_V1_Empty()
        return completion
    }

    /// The answer of an app that cannot do the work: it cannot observe the
    /// Space, cannot tell whether the windows left, cannot read its secret
    /// store, cannot send the request or open the stream, cannot read its Profile list, cannot say
    /// which names a new Profile cannot have, cannot compare the names of
    /// Profiles, cannot observe a Profile, or cannot say what became of the
    /// creation, the rename or the deletion of a Profile. For
    /// `createProfile`, `renameProfile` and `deleteProfile` that is no
    /// promise that nothing was done: an app that must not make, rename or
    /// delete the Profile answers `profileNotCreated()`,
    /// `profileNotRenamed()` or `profileDeleted(.notDeleted)` and keeps to
    /// it.
    public func declined() -> Phi_Host_V1_EffectCompletion {
        switch kind {
        case .checkProfileNames?:
            return profileNamesUnavailable()
        case .compareProfileNames?:
            return profileNamesNotCompared()
        case .createProfile?:
            return profileCreationUnresolved()
        case .renameProfile?:
            return profileRenameUnresolved()
        case .observeProfile?:
            return profileNotObserved()
        case .deleteProfile?:
            return profileDeleted(.unknown)
        case .openInvalidationStream?:
            return streamNoResponse()
        case .quiesceSync?:
            return syncNotQuiesced()
        case .syncArtifacts?:
            return syncArtifactsUnavailable()
        case .deviceKeyRotation?:
            return deviceKeyRotationUnavailable()
        case .deviceKeyRemoval?:
            return deviceKeyRemovalUnavailable()
        case .removeAccountData?:
            return accountDataRemovalUnavailable()
        case .hideSpace?:
            return spaceHidden(.unknown)
        case .readDeviceKey?, .createDeviceKey?:
            // The app did not read its secret store, so it cannot say that
            // the store holds no key: `deviceKeyMissing()` would be taken as
            // proof that the key is gone, and the key check of a removal or
            // a reset would make a new key active over one that exists. The
            // binding ships with a core of its own ABI (1.67 or more), so
            // this answer needs no version check (the owner's decision of
            // 2026-12-11).
            return deviceKeyUnavailable()
        case .http?:
            return httpNoResponse()
        case .observeProfiles?:
            return profilesUnavailable()
        case .observeSpace?, nil:
            return spaceUnavailable()
        }
    }
}

/// The patch of panes 3 and 4 of `editBookmark` (ABI 1.35). An absent patch
/// keeps them, and an app that knows only two panes leaves it absent.
extension Phi_Host_V1_ExtraPanesPatch {
    /// Replaces panes 3 and 4 with one or two panes, in pane order. The
    /// bookmark needs a second pane after the edit; an empty list is
    /// `invalidState` (use `clearing`). An edit of these panes, also alone,
    /// syncs as an edit of the second pane does: it takes an edit stamp and
    /// publishes the panes with the bookmark.
    public static func setting(_ panes: [Phi_Host_V1_ExtraPane]) -> Self {
        var patch = Self()
        patch.set.panes = panes
        return patch
    }

    /// Removes panes 3 and 4. Clearing the second URL removes them too.
    public static var clearing: Self {
        var patch = Self()
        patch.clear = Phi_Host_V1_Empty()
        return patch
    }
}

extension Phi_Host_V1_SetRowIcons.OneOf_Icons {
    /// A folder's icon and color; nil for none.
    public static func folder(icon: String?, color: String?) -> Self {
        var icons = Phi_Host_V1_FolderIcons()
        if let icon { icons.icon = icon }
        if let color { icons.color = color }
        return .folder(icons)
    }

    /// The icon of each page of a bookmark in pane order, and the one shown
    /// for the whole split; nil for none.
    public static func bookmark(panes: [String?], split: String?) -> Self {
        var icons = Phi_Host_V1_BookmarkIcons()
        icons.panes = panes.map { $0 ?? "" }
        if let split { icons.split = split }
        return .bookmark(icons)
    }

    /// The icon shown for a whole pinned split; nil for none.
    public static func pinSplit(icon: String?) -> Self {
        var icons = Phi_Host_V1_PinSplitIcon()
        if let icon { icons.icon = icon }
        return .pinSplit(icons)
    }
}

extension Phi_Host_V1_PinRow {
    /// The icon of the Pin's whole split, or nil when this member has none
    /// (ABI 1.74). A host shows the first member's that has one.
    public var customSplitIcon: String? {
        hasSplitIcon ? splitIcon : nil
    }

    /// The Pin's custom icon, the icon picker's storage value, or nil when it
    /// has none and shows its favicon (ABI 1.37).
    public var customIcon: String? {
        hasIcon ? icon : nil
    }

    /// The place of this Pin in its split of three or four panes (0 is the
    /// left pane), or nil for a Pin alone and for a pair (ABI 1.35). The
    /// members' rows come in grid order; `panes` lists them in pane order.
    public var paneIndex: Int? {
        panes.firstIndex(of: id)
    }

    /// When the Pin was created, or nil when none is known (ABI 1.35).
    public var created: Date? {
        createdMs == 0 ? nil : Date(timeIntervalSince1970: Double(createdMs) / 1000)
    }

    /// When this device last wrote the row, seen marks and images included
    /// (ABI 1.35). It never syncs.
    public var updated: Date {
        Date(timeIntervalSince1970: Double(updatedMs) / 1000)
    }
}

extension Phi_Host_V1_BookmarkRow {
    /// The custom icon of the folder, or of each page of the bookmark in pane
    /// order without the empty end, and of the whole split (ABI 1.74).
    public var customIcons: (panes: [String?], split: String?) {
        var panes = ([icon == "default" ? "" : icon] + paneIcons).map { $0.isEmpty ? nil : $0 }
        while let last = panes.last, last == nil { panes.removeLast() }
        return (panes, hasSplitIcon ? splitIcon : nil)
    }

    /// What `bookmarksToPins` states for this bookmark (ABI 1.35): whether it
    /// has a second pane and how many panes after the second.
    public var conversionStatement: (id: String, split: Bool, extraPanes: UInt32) {
        (id: id, split: hasSecondaryURL, extraPanes: UInt32(extraPanes.count))
    }

    /// When the row was created, or nil when none is known (ABI 1.35): the
    /// Netscape export's ADD_DATE.
    public var created: Date? {
        createdMs == 0 ? nil : Date(timeIntervalSince1970: Double(createdMs) / 1000)
    }

    /// When this device last wrote the row, seen marks and images included
    /// (ABI 1.35). It never syncs. A folder takes neither, so the Netscape
    /// export writes a folder's as LAST_MODIFIED and no entry's.
    public var updated: Date {
        Date(timeIntervalSince1970: Double(updatedMs) / 1000)
    }
}

extension Phi_Host_V1_PinsSnapshot {
    /// The unit of the Pin `id` in grid order (ABI 1.35): the Pin alone, the
    /// Pin and its partner, or every member of its split of three or four,
    /// in the order of the rows of this snapshot (by index, then by ID).
    /// A `transferPin` to another owner answers `created` with one new ID for
    /// each member in exactly this order, so the n-th ID of the unit read
    /// before the transfer became the n-th created ID:
    /// `Dictionary(uniqueKeysWithValues: zip(unit, created.ids))`.
    public func gridUnit(of id: String) -> [String] {
        guard let row = pins.first(where: { $0.id == id }) else { return [] }
        let members: Set<String> =
            !row.panes.isEmpty
            ? Set(row.panes)
            : Set([id] + (row.hasPartner ? [row.partner] : []))
        return pins.filter { members.contains($0.id) && $0.owner == row.owner }.map(\.id)
    }
}

extension Phi_Host_V1_PinIdChanges {
    /// The new ID of each Pin of `owner` that the conversion changed, keyed
    /// by the old ID (ABI 1.35). In a widening several old IDs map to one new
    /// ID; in a narrowing an old ID has a new ID in each owner, so look it up
    /// under the owner whose window shows the tab. Empty for an owner without
    /// changes and when nothing was converted.
    public func newIDs(for owner: Phi_Host_V1_PinOwner) -> [String: String] {
        var map: [String: String] = [:]
        for changed in owners where changed.owner == owner {
            for change in changed.changes {
                map[change.oldID] = change.newID
            }
        }
        return map
    }
}
