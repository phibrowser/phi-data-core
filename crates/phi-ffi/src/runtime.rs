//! Account runtime calls, ABI 1.69. Messages are `include/phi_host.proto`
//! version 1. This file only validates pointers and moves bytes; the runtime
//! and the message conversion are safe code in `phi-runtime`.
//!
//! Every call is thread-safe and returns at once, except `phi_core_poll_v1`
//! and `phi_core_join_close_v1`, which wait at most the given time and belong
//! on a host background thread. Inputs are copied before the call returns.
//! A panic becomes INTERNAL_ERROR and never unwinds into the host.
use super::{
    BUSY, EXHAUSTED, INTERNAL_ERROR, INVALID_ARGUMENT, INVALID_HANDLE, INVALID_PAYLOAD,
    NOT_MOUNTED, OK, POISONED, PhiBuffer, PhiSecretBuffer, RETIRED, TOO_LARGE, UNKNOWN_EFFECT,
    reset::{borrowed, emit, zero},
};
use phi_core::keys::DevicePrivateKey;
use phi_runtime::{
    EffectToken, Error, Handle, Runtime, Ticket,
    host::{
        convert::{self, Refusal},
        wire::MAX_MESSAGE_BYTES,
    },
};
use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    sync::OnceLock,
    time::Duration,
};

#[cfg(test)]
#[path = "runtime_tests.rs"]
mod tests;

/// One registry for the process. It is never dropped: a mount ends only
/// through `phi_core_begin_close_v1` and `phi_core_join_close_v1`.
fn runtime() -> &'static Runtime {
    static RUNTIME: OnceLock<Runtime> = OnceLock::new();
    RUNTIME.get_or_init(Runtime::new)
}

fn status(error: Error) -> u32 {
    match error {
        Error::InvalidHandle => INVALID_HANDLE,
        Error::NotMounted => NOT_MOUNTED,
        Error::Busy => BUSY,
        Error::Retired => RETIRED,
        Error::Poisoned => POISONED,
        Error::Exhausted => EXHAUSTED,
        Error::UnknownEffect => UNKNOWN_EFFECT,
        // The message decodes, but it does not answer what the effect asks.
        Error::WrongEffectResult => INVALID_ARGUMENT,
    }
}

fn refusal(refusal: Refusal) -> u32 {
    match refusal {
        Refusal::Malformed(_) => INVALID_PAYLOAD,
        Refusal::Invalid => INVALID_ARGUMENT,
    }
}

fn guarded(call: impl FnOnce() -> u32) -> u32 {
    catch_unwind(AssertUnwindSafe(call)).unwrap_or(INTERNAL_ERROR)
}

fn milliseconds(value: u32) -> Option<Duration> {
    Some(Duration::from_millis(u64::from(value)))
}

/// Check an input message range before it is borrowed.
fn input(data: *const u8, len: usize) -> Result<(), u32> {
    if data.is_null() && len != 0 {
        Err(INVALID_ARGUMENT)
    } else if len > MAX_MESSAGE_BYTES {
        Err(TOO_LARGE)
    } else {
        Ok(())
    }
}

/// Write a `CoreInfo` message.
///
/// # Safety
/// `out` follows the `phi_core_merge_v1` output contract: aligned, writable,
/// exclusive, initialized to zero, freed with `phi_core_buffer_free_v1`.
/// Errors leave it unchanged.
// SAFETY: the symbol is reserved by this crate; ABI matches include/phi_core.h.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn phi_core_info_v1(out: *mut PhiBuffer) -> u32 {
    // SAFETY: a non-null `out` is readable per the caller contract.
    if out.is_null() || unsafe { !zero(out) } {
        return INVALID_ARGUMENT;
    }
    guarded(|| {
        // SAFETY: `out` is the caller's exclusive zero descriptor.
        unsafe { emit(convert::core_info(), out) };
        OK
    })
}

/// Write the `PlannedIds` of an execute `Submission`: the local IDs that its
/// command creates when the Store accepts it. The call is stateless: it names
/// no handle, opens no store and reads no row.
///
/// # Safety
/// `submission` is readable for `len` bytes and immutable until return; null
/// only with zero length. `out` follows the `phi_core_merge_v1` output
/// contract. Errors leave it unchanged.
// SAFETY: the symbol is reserved by this crate; ABI matches include/phi_core.h.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn phi_core_planned_ids_v1(
    submission: *const u8,
    len: usize,
    out: *mut PhiBuffer,
) -> u32 {
    // SAFETY: a non-null `out` is readable per the caller contract.
    if out.is_null() || unsafe { !zero(out) } {
        return INVALID_ARGUMENT;
    }
    if let Err(status) = input(submission, len) {
        return status;
    }
    guarded(|| {
        // SAFETY: checked non-null for a nonempty range; the caller keeps it
        // readable and immutable for this call.
        let bytes = unsafe { borrowed(submission, len) };
        match convert::planned_ids(bytes) {
            Ok(planned) => {
                // SAFETY: `out` is the caller's exclusive zero descriptor.
                unsafe { emit(planned, out) };
                OK
            }
            Err(error) => refusal(error),
        }
    })
}

/// Write the public key of a device private key (ABI 1.68): the 32 bytes of
/// its X25519 public key, the form of the public-key fields of
/// `device_key_rotation` (`expected_old`, `candidate`) and of
/// `DeviceKeyRotationState`. The key is the 32 bytes that `read_device_key`
/// is answered with; a scalar that is not clamped gives the public key of its
/// clamped form, as RFC 7748 says. The call is stateless: it names no handle,
/// needs no mount and keeps nothing. The core's copy of the key wipes itself
/// before the call returns; the host keeps and wipes its own. A host may still
/// derive the public key itself.
/// INVALID_ARGUMENT for a null key, a key that is not 32 bytes, and the
/// output rules of `phi_core_merge_v1`.
///
/// # Safety
/// `private_key` is readable for `len` bytes and immutable until return.
/// `out` follows the `phi_core_merge_v1` output contract. Errors leave it
/// unchanged.
// SAFETY: the symbol is reserved by this crate; ABI matches include/phi_core.h.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn phi_core_device_public_key_v1(
    private_key: *const u8,
    len: usize,
    out: *mut PhiBuffer,
) -> u32 {
    // SAFETY: a non-null `out` is readable per the caller contract.
    if out.is_null() || unsafe { !zero(out) } {
        return INVALID_ARGUMENT;
    }
    // The length is checked before the range is borrowed.
    if private_key.is_null() || len != 32 {
        return INVALID_ARGUMENT;
    }
    guarded(|| {
        // SAFETY: checked non-null for 32 bytes; the caller keeps the range
        // readable and immutable for this call.
        let bytes = unsafe { borrowed(private_key, len) };
        // The copy wipes itself when it is dropped, at the end of this call.
        let Ok(key) = DevicePrivateKey::from_bytes(bytes) else {
            return INVALID_ARGUMENT;
        };
        match key.public_key() {
            Ok(public) => {
                // SAFETY: `out` is the caller's exclusive zero descriptor.
                unsafe { emit(public.as_bytes().to_vec(), out) };
                OK
            }
            Err(_) => INVALID_ARGUMENT,
        }
    })
}

/// Start mounting the account of an `OpenRequest` and write its handle. The
/// mount status arrives through `phi_core_poll_v1`; a mount that fails still
/// needs `phi_core_join_close_v1`. A handle is never zero.
///
/// # Safety
/// `request` is readable for `len` bytes and immutable until return; null only
/// with zero length. `handle` is aligned and writable. Errors leave it unchanged.
// SAFETY: the symbol is reserved by this crate; ABI matches include/phi_core.h.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn phi_core_open_v1(request: *const u8, len: usize, handle: *mut u64) -> u32 {
    if handle.is_null() {
        return INVALID_ARGUMENT;
    }
    if let Err(status) = input(request, len) {
        return status;
    }
    guarded(|| {
        // SAFETY: checked non-null for a nonempty range; the caller keeps it
        // readable and immutable for this call.
        let bytes = unsafe { borrowed(request, len) };
        let config = match convert::open_request(bytes) {
            Ok(config) => config,
            Err(error) => return refusal(error),
        };
        match runtime().open(config) {
            Ok(opened) => {
                // SAFETY: `handle` is the caller's writable storage.
                unsafe { handle.write(opened.to_bits()) };
                OK
            }
            Err(error) => status(error),
        }
    })
}

/// Accept a `Submission` into the mount's bounded mailbox and write its ticket.
/// Acceptance is not a result: the result is one `Completed` event.
///
/// # Safety
/// `submission` is readable for `len` bytes and immutable until return; null
/// only with zero length. `ticket` is aligned and writable. Errors leave it
/// unchanged and accept nothing.
// SAFETY: the symbol is reserved by this crate; ABI matches include/phi_core.h.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn phi_core_submit_v1(
    handle: u64,
    submission: *const u8,
    len: usize,
    ticket: *mut u64,
) -> u32 {
    if ticket.is_null() {
        return INVALID_ARGUMENT;
    }
    if let Err(status) = input(submission, len) {
        return status;
    }
    guarded(|| {
        // SAFETY: checked non-null for a nonempty range; the caller keeps it
        // readable and immutable for this call.
        let bytes = unsafe { borrowed(submission, len) };
        let work = match convert::submission(bytes) {
            Ok(work) => work,
            Err(error) => return refusal(error),
        };
        match runtime().submit(Handle::from_bits(handle), work) {
            Ok(accepted) => {
                // SAFETY: `ticket` is the caller's writable storage.
                unsafe { ticket.write(accepted.get()) };
                OK
            }
            Err(error) => status(error),
        }
    })
}

/// Accept a `Submission` that travels with a secret and write its ticket:
/// `confirm_recovery` or `join_with_recovery`, with the recovery code that
/// the user typed as UTF-8 text. The secret is copied into memory that the core wipes when the work
/// ends; it is never part of a message, an event, a log or a file. The host
/// keeps and wipes its own copy. INVALID_ARGUMENT when the submission is of
/// another kind or the secret is no UTF-8 text; nothing is accepted then.
///
/// # Safety
/// `submission` is readable for `len` bytes and `secret` for `secret_len`
/// bytes, both immutable until return; each is null only with zero length.
/// `ticket` is aligned and writable. Errors leave it unchanged and accept
/// nothing.
// SAFETY: the symbol is reserved by this crate; ABI matches include/phi_core.h.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn phi_core_submit_secret_v1(
    handle: u64,
    submission: *const u8,
    len: usize,
    secret: *const u8,
    secret_len: usize,
    ticket: *mut u64,
) -> u32 {
    if ticket.is_null() {
        return INVALID_ARGUMENT;
    }
    if let Err(status) = input(submission, len).and_then(|()| input(secret, secret_len)) {
        return status;
    }
    guarded(|| {
        // SAFETY: each range is checked non-null when nonempty; the caller
        // keeps both readable and immutable for this call.
        let (bytes, secret) = unsafe { (borrowed(submission, len), borrowed(secret, secret_len)) };
        // The copy of the secret wipes itself when it is dropped, also when
        // the submission is refused.
        let work = match convert::secret_submission(bytes, secret) {
            Ok(work) => work,
            Err(error) => return refusal(error),
        };
        match runtime().submit(Handle::from_bits(handle), work) {
            Ok(accepted) => {
                // SAFETY: `ticket` is the caller's writable storage.
                unsafe { ticket.write(accepted.get()) };
                OK
            }
            Err(error) => status(error),
        }
    })
}

/// Take the secret that the `Completed` event of `ticket` announced: the
/// recovery code of new account keys, or the Chromium passphrase of a
/// Profile (ABI 1.39), or the new device private key that a
/// DeviceKeyRotation effect stages under its handover ticket (ABI 1.43), as
/// UTF-8 text. It is handed over once. OK with `out`
/// still zero means that the ticket names no secret that waits: it was taken
/// already, later ones replaced it, or the worker has ended.
///
/// # Safety
/// `out` is aligned, writable, exclusive and initialized to zero. The result
/// is freed exactly once with `phi_core_secret_buffer_free_v1`. Errors leave
/// `out` unchanged.
// SAFETY: the symbol is reserved by this crate; ABI matches include/phi_core.h.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn phi_core_take_secret_v1(
    handle: u64,
    ticket: u64,
    out: *mut PhiSecretBuffer,
) -> u32 {
    // SAFETY: a non-null `out` is readable per the caller contract.
    if out.is_null() || unsafe { !(*out).data.is_null() || (*out).len != 0 } {
        return INVALID_ARGUMENT;
    }
    guarded(
        || match runtime().take_secret(Handle::from_bits(handle), Ticket::from_bits(ticket)) {
            Ok(Some(secret)) => {
                // One allocation of the exact length: no larger buffer is
                // left behind unwiped. The core's own copy wipes itself.
                let boxed: Box<[u8]> = secret.expose().as_bytes().into();
                if !boxed.is_empty() {
                    let len = boxed.len();
                    let data = Box::into_raw(boxed).cast::<u8>();
                    // SAFETY: `out` is the caller's exclusive zero descriptor.
                    unsafe { out.write(PhiSecretBuffer { data, len }) };
                }
                OK
            }
            Ok(None) => OK,
            Err(error) => status(error),
        },
    )
}

/// Answer one effect of a mount with an `EffectCompletion`. The answer is
/// taken before any other accepted work. A token that names no waiting effect
/// is UNKNOWN_EFFECT and an answer of another kind than the effect asks for is
/// INVALID_ARGUMENT; neither reaches the store, and the second leaves the
/// effect waiting.
///
/// # Safety
/// `completion` is readable for `len` bytes and immutable until return; null
/// only with zero length.
// SAFETY: the symbol is reserved by this crate; ABI matches include/phi_core.h.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn phi_core_complete_effect_v1(
    handle: u64,
    completion: *const u8,
    len: usize,
) -> u32 {
    if let Err(status) = input(completion, len) {
        return status;
    }
    guarded(|| {
        // SAFETY: checked non-null for a nonempty range; the caller keeps it
        // readable and immutable for this call.
        let bytes = unsafe { borrowed(completion, len) };
        let (token, result) = match convert::effect_completion(bytes) {
            Ok(answer) => answer,
            Err(error) => return refusal(error),
        };
        match runtime().complete_effect(Handle::from_bits(handle), token, result) {
            Ok(()) => OK,
            Err(error) => status(error),
        }
    })
}

/// Answer the `read_device_key` or `create_device_key` effect of a mount with
/// the device private key: 32 bytes. The token is the `mount` and `serial` of
/// the effect. The key is copied into memory that the core wipes when the
/// unlock or the step of the setup ends; it is never part of a message, a log
/// or a file. The host keeps and wipes its own copy.
/// UNKNOWN_EFFECT when the token names no effect that waits; INVALID_ARGUMENT
/// when the key is not 32 bytes, when the token has no mount or serial, or
/// when the effect asks for something else, and the effect then still waits.
///
/// # Safety
/// `key` is readable for `len` bytes and immutable until return; null only
/// with zero length.
// SAFETY: the symbol is reserved by this crate; ABI matches include/phi_core.h.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn phi_core_complete_effect_secret_v1(
    handle: u64,
    mount: u64,
    serial: u64,
    key: *const u8,
    len: usize,
) -> u32 {
    if key.is_null() || mount == 0 || serial == 0 {
        return INVALID_ARGUMENT;
    }
    guarded(|| {
        // SAFETY: checked non-null; the caller keeps the range readable and
        // immutable for this call.
        let bytes = unsafe { borrowed(key, len) };
        // The copy wipes itself when it is dropped, also when it is refused.
        let Ok(key) = DevicePrivateKey::from_bytes(bytes) else {
            return INVALID_ARGUMENT;
        };
        let token = EffectToken { mount, serial };
        match runtime().complete_effect_with_key(Handle::from_bits(handle), token, key) {
            Ok(()) => OK,
            Err(error) => status(error),
        }
    })
}

/// Take the next `Event` of a mount, waiting at most `wait_ms`. OK with `out`
/// still zero means that nothing arrived, or that the worker has ended and
/// every event was taken.
///
/// # Safety
/// `out` follows the `phi_core_merge_v1` output contract. Errors leave it
/// unchanged.
// SAFETY: the symbol is reserved by this crate; ABI matches include/phi_core.h.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn phi_core_poll_v1(handle: u64, wait_ms: u32, out: *mut PhiBuffer) -> u32 {
    // SAFETY: a non-null `out` is readable per the caller contract.
    if out.is_null() || unsafe { !zero(out) } {
        return INVALID_ARGUMENT;
    }
    guarded(
        || match runtime().poll(Handle::from_bits(handle), milliseconds(wait_ms)) {
            Ok(Some(event)) => {
                // SAFETY: `out` is the caller's exclusive zero descriptor.
                unsafe { emit(convert::event(event), out) };
                OK
            }
            Ok(None) => OK,
            Err(error) => status(error),
        },
    )
}

/// Remove accepted work that has not started. Writes 1 when it will never run
/// (its `Completed` event says cancelled) and 0 when it already started or
/// finished, or when the ticket names nothing.
///
/// # Safety
/// `cancelled` is aligned and writable. Errors leave it unchanged.
// SAFETY: the symbol is reserved by this crate; ABI matches include/phi_core.h.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn phi_core_cancel_v1(handle: u64, ticket: u64, cancelled: *mut u32) -> u32 {
    if cancelled.is_null() {
        return INVALID_ARGUMENT;
    }
    guarded(
        || match runtime().cancel(Handle::from_bits(handle), Ticket::from_bits(ticket)) {
            Ok(removed) => {
                // SAFETY: `cancelled` is the caller's writable storage.
                unsafe { cancelled.write(u32::from(removed)) };
                OK
            }
            Err(error) => status(error),
        },
    )
}

/// Cancel a mount that is not ready yet. It is never retried automatically.
// SAFETY: the symbol is reserved by this crate; ABI matches include/phi_core.h.
#[unsafe(no_mangle)]
pub extern "C" fn phi_core_cancel_mount_v1(handle: u64) -> u32 {
    guarded(|| match runtime().cancel_mount(Handle::from_bits(handle)) {
        Ok(()) => OK,
        Err(error) => status(error),
    })
}

/// Request retirement and return at once. New submissions fail from now on;
/// accepted work still runs, then the close checkpoint is taken within
/// `deadline_ms`, or within the default deadline when it is zero.
// SAFETY: the symbol is reserved by this crate; ABI matches include/phi_core.h.
#[unsafe(no_mangle)]
pub extern "C" fn phi_core_begin_close_v1(handle: u64, deadline_ms: u32) -> u32 {
    guarded(|| {
        let deadline = (deadline_ms != 0)
            .then(|| milliseconds(deadline_ms))
            .flatten();
        match runtime().begin_close(Handle::from_bits(handle), deadline) {
            Ok(()) => OK,
            Err(error) => status(error),
        }
    })
}

/// Wait at most `wait_ms` for the worker to end. When it has ended, write a
/// `JoinResult` with every event that was not taken and retire the handle. OK
/// with `out` still zero means that the worker is still running and the handle
/// stays valid.
///
/// # Safety
/// `out` follows the `phi_core_merge_v1` output contract. Errors leave it
/// unchanged.
// SAFETY: the symbol is reserved by this crate; ABI matches include/phi_core.h.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn phi_core_join_close_v1(
    handle: u64,
    wait_ms: u32,
    out: *mut PhiBuffer,
) -> u32 {
    // SAFETY: a non-null `out` is readable per the caller contract.
    if out.is_null() || unsafe { !zero(out) } {
        return INVALID_ARGUMENT;
    }
    guarded(
        || match runtime().join_close(Handle::from_bits(handle), milliseconds(wait_ms)) {
            Ok(Some(closed)) => {
                // SAFETY: `out` is the caller's exclusive zero descriptor.
                unsafe { emit(convert::join_result(closed), out) };
                OK
            }
            Ok(None) => OK,
            Err(error) => status(error),
        },
    )
}
