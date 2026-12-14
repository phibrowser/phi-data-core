import Foundation
import PhiCore
import SwiftProtobuf

/// A status of the C ABI other than OK.
public struct CoreStatusError: Error, Equatable, CustomStringConvertible {
    public let status: UInt32

    public static let invalidArgument = CoreStatusError(status: PHI_CORE_INVALID_ARGUMENT)
    public static let invalidPayload = CoreStatusError(status: PHI_CORE_INVALID_PAYLOAD)
    public static let invalidHandle = CoreStatusError(status: PHI_CORE_INVALID_HANDLE)
    public static let notMounted = CoreStatusError(status: PHI_CORE_NOT_MOUNTED)
    public static let busy = CoreStatusError(status: PHI_CORE_BUSY)
    public static let retired = CoreStatusError(status: PHI_CORE_RETIRED)
    public static let poisoned = CoreStatusError(status: PHI_CORE_POISONED)
    /// The token names no effect that waits for an answer.
    public static let unknownEffect = CoreStatusError(status: PHI_CORE_UNKNOWN_EFFECT)
    /// The message is over the core's limit (`CoreInfo.maxMessageBytes`,
    /// 16 MiB). Nothing of it reached the core: a refused completion
    /// answered no effect, and the effect still waits for an answer.
    public static let tooLarge = CoreStatusError(status: PHI_CORE_TOO_LARGE)

    public var description: String { "Phi core status \(status)" }
}

/// One mount of one account through the C ABI. Every call is thread-safe and
/// returns at once, except `poll` and `joinClose`, which wait at most the given
/// time and belong on a background thread.
///
/// The handle is dead for every call after `joinClose` has returned a result.
public final class CoreClient: @unchecked Sendable {
    public let handle: UInt64

    /// The versions of the linked library.
    public static func info() throws -> Phi_Host_V1_CoreInfo {
        var out = PhiBuffer(data: nil, len: 0)
        try check(phi_core_info_v1(&out))
        return try Phi_Host_V1_CoreInfo(serializedBytes: take(&out))
    }

    /// The local IDs that the command of an execute submission creates when the
    /// Store accepts it. The answer of the accepted command names exactly
    /// these IDs. The call is stateless: it needs no mount and reads nothing.
    public static func plannedIDs(
        _ submission: Phi_Host_V1_Submission
    ) throws -> Phi_Host_V1_PlannedIds {
        let message = [UInt8](try submission.serializedData())
        var out = PhiBuffer(data: nil, len: 0)
        try check(phi_core_planned_ids_v1(message, message.count, &out))
        return try Phi_Host_V1_PlannedIds(serializedBytes: take(&out))
    }

    /// The public key of a device private key (ABI 1.68): the 32 bytes of its
    /// X25519 public key, the form of the public-key fields of
    /// `deviceKeyRotation`. `privateKey` is the 32 bytes that `readDeviceKey`
    /// is answered with; the caller owns it and wipes it after the call, and
    /// the core wipes its own copy before the call returns. The call is
    /// stateless: it needs no mount. `invalidArgument` for a key of another
    /// length. The binding ships with a core of its own ABI, so it needs no
    /// version check; deriving the key with CryptoKit
    /// (`Curve25519.KeyAgreement`) gives the same bytes and stays valid.
    public static func devicePublicKey(privateKey: UnsafeRawBufferPointer) throws -> Data {
        var out = PhiBuffer(data: nil, len: 0)
        try check(
            phi_core_device_public_key_v1(
                privateKey.bindMemory(to: UInt8.self).baseAddress, privateKey.count, &out))
        return take(&out)
    }

    /// A directory path with every symbolic link resolved. The account lock
    /// refuses a symbolic-link component, and Foundation's own resolution drops
    /// the `/private` prefix, so this uses `realpath`.
    public static func resolvedPath(_ directory: URL) throws -> String {
        guard let resolved = realpath(directory.path, nil) else {
            throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .ENOENT)
        }
        defer { free(resolved) }
        return String(cString: resolved)
    }

    /// Starts mounting. The mount status arrives through `poll`. A mount that
    /// fails still needs `joinClose`.
    public init(_ request: Phi_Host_V1_OpenRequest) throws {
        let message = [UInt8](try request.serializedData())
        var handle: UInt64 = 0
        try Self.check(phi_core_open_v1(message, message.count, &handle))
        self.handle = handle
    }

    /// Accepts work into the mailbox and returns its ticket. Acceptance is not
    /// a result: the result is exactly one `Completed` event.
    public func submit(_ submission: Phi_Host_V1_Submission) throws -> UInt64 {
        let message = [UInt8](try submission.serializedData())
        var ticket: UInt64 = 0
        try Self.check(phi_core_submit_v1(handle, message, message.count, &ticket))
        return ticket
    }

    /// Accepts work that travels with a secret and returns its ticket: the
    /// confirmation of a recovery code, with the code that the user typed as
    /// UTF-8 text. The core copies the bytes into memory that it wipes when
    /// the work ends; they are never part of a message. The caller owns
    /// `secret` and wipes it after the call. `invalidArgument` for work of
    /// another kind and for a secret that is no UTF-8 text.
    public func submit(
        _ submission: Phi_Host_V1_Submission, secret: UnsafeRawBufferPointer
    ) throws -> UInt64 {
        let message = [UInt8](try submission.serializedData())
        var ticket: UInt64 = 0
        try Self.check(
            phi_core_submit_secret_v1(
                handle, message, message.count,
                secret.bindMemory(to: UInt8.self).baseAddress, secret.count, &ticket))
        return ticket
    }

    /// Takes the secret that the completion of `ticket` announced: the
    /// recovery code of new account keys, as UTF-8 text. `body` reads the
    /// bytes, which the library wipes and frees when `body` returns; a copy
    /// that `body` makes is the caller's to protect. The secret is handed
    /// over once: `nil`, without a call of `body`, when the ticket names no
    /// secret that waits.
    public func takeSecret<Result>(
        ticket: UInt64, _ body: (UnsafeRawBufferPointer) throws -> Result
    ) throws -> Result? {
        var out = PhiSecretBuffer(data: nil, len: 0)
        try Self.check(phi_core_take_secret_v1(handle, ticket, &out))
        guard let data = out.data else { return nil }
        defer { phi_core_secret_buffer_free_v1(&out) }
        return try body(UnsafeRawBufferPointer(start: data, count: out.len))
    }

    /// Answers one effect of this mount. `unknownEffect` when the token names
    /// no effect that waits; `invalidArgument` when the answer is of another
    /// kind than the effect asks for, and the effect then still waits.
    public func completeEffect(_ completion: Phi_Host_V1_EffectCompletion) throws {
        let message = [UInt8](try completion.serializedData())
        try Self.check(phi_core_complete_effect_v1(handle, message, message.count))
    }

    /// Answers the `readDeviceKey` or `createDeviceKey` effect named by
    /// `token` with the device private key: 32 bytes from the platform's
    /// secret store. The core copies the bytes into memory that it wipes when
    /// the unlock or the step of the setup ends; they are
    /// never part of a message. The caller owns `deviceKey` and wipes it after
    /// the call. `invalidArgument` for a key of another length and for an
    /// effect that asks for something else, which then still waits;
    /// `unknownEffect` when the token names no effect that waits.
    public func completeEffect(
        _ token: Phi_Host_V1_EffectToken, deviceKey: UnsafeRawBufferPointer
    ) throws {
        try Self.check(
            phi_core_complete_effect_secret_v1(
                handle, token.mount, token.serial,
                deviceKey.bindMemory(to: UInt8.self).baseAddress, deviceKey.count))
    }

    /// The next event in order, or `nil` when nothing arrived within `waitMs`
    /// or the worker has ended and every event was taken.
    public func poll(waitMs: UInt32) throws -> Phi_Host_V1_Event? {
        var out = PhiBuffer(data: nil, len: 0)
        try Self.check(phi_core_poll_v1(handle, waitMs, &out))
        let data = Self.take(&out)
        return data.isEmpty ? nil : try Phi_Host_V1_Event(serializedBytes: data)
    }

    /// Removes accepted work that has not started. True when it will never run.
    public func cancel(ticket: UInt64) throws -> Bool {
        var cancelled: UInt32 = 0
        try Self.check(phi_core_cancel_v1(handle, ticket, &cancelled))
        return cancelled == 1
    }

    /// Cancels a mount that is not ready yet.
    public func cancelMount() throws {
        try Self.check(phi_core_cancel_mount_v1(handle))
    }

    /// Requests retirement. Accepted work still runs; new work is refused.
    /// A deadline of zero is the core's default.
    public func beginClose(deadlineMs: UInt32 = 0) throws {
        closeLock.withLock { closeAsked = true }
        try Self.check(phi_core_begin_close_v1(handle, deadlineMs))
    }

    private let closeLock = NSLock()
    private var closeAsked = false

    /// Whether the host asked this handle to close (`beginClose`), whether or
    /// not the call succeeded. `AccountSession` reads it to tell its end
    /// apart from one that came without a close.
    var closeBegun: Bool {
        closeLock.withLock { closeAsked }
    }

    /// Waits at most `waitMs` for the worker to end. `nil` means that it still
    /// runs and the handle stays valid.
    public func joinClose(waitMs: UInt32) throws -> Phi_Host_V1_JoinResult? {
        var out = PhiBuffer(data: nil, len: 0)
        try Self.check(phi_core_join_close_v1(handle, waitMs, &out))
        let data = Self.take(&out)
        return data.isEmpty ? nil : try Phi_Host_V1_JoinResult(serializedBytes: data)
    }

    private static func check(_ status: UInt32) throws {
        if status != PHI_CORE_OK {
            throw CoreStatusError(status: status)
        }
    }

    /// Copies a returned buffer and frees it through the library.
    private static func take(_ buffer: inout PhiBuffer) -> Data {
        defer { phi_core_buffer_free_v1(&buffer) }
        guard let data = buffer.data else { return Data() }
        return Data(bytes: data, count: buffer.len)
    }
}
