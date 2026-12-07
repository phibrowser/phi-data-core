//! Last-device account reset (`PUT /keys/v1/reset-operations/{operation_uuid}`).
//! Stateless request/response classification only: the durable reset journal is
//! the Store's cleanup owner, whose native transport remains an M5 deliverable.
use super::{INTERNAL_ERROR, INVALID_ARGUMENT, OK, PhiBuffer, TOO_LARGE};
use phi_core::{
    ids::OperationId,
    keys::reset::{self, Response},
};
use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    slice,
};

pub const RESET_OUTCOME_RESET: u32 = 1;
pub const RESET_OUTCOME_NOT_LAST_DEVICE: u32 = 2;
pub const RESET_OUTCOME_DEVICE_NOT_FOUND: u32 = 3;
pub const RESET_OUTCOME_UNAUTHORIZED: u32 = 4;
pub const RESET_OUTCOME_UNKNOWN: u32 = 5;
/// Largest accepted response body. The service's answers are a few hundred bytes.
pub const MAX_RESET_BODY: usize = 64 * 1024;
/// Largest device key ID the service accepts (`^[A-Za-z0-9_-]{8,64}$`).
const MAX_DEVICE_ID: usize = 64;

/// Borrow a caller byte range; empty input never constructs a slice from null.
///
/// # Safety
/// A nonempty range must be readable for `len` bytes, alive and immutable for the
/// borrow, and `len <= isize::MAX`.
pub(crate) unsafe fn borrowed<'a>(data: *const u8, len: usize) -> &'a [u8] {
    if len == 0 {
        &[]
    } else {
        // SAFETY: forwarded caller contract: readable, immutable, bounded length.
        unsafe { slice::from_raw_parts(data, len) }
    }
}

/// # Safety
/// `operation` points to 16 readable bytes that stay immutable until return.
unsafe fn operation_id(operation: *const u8) -> OperationId {
    let mut id = [0; 16];
    // SAFETY: forwarded caller contract: 16 readable bytes.
    id.copy_from_slice(unsafe { borrowed(operation, 16) });
    OperationId::from_bytes(id)
}

/// # Safety
/// `out` is non-null, aligned and readable.
pub(crate) unsafe fn zero(out: *const PhiBuffer) -> bool {
    // SAFETY: forwarded caller contract.
    unsafe { (*out).data.is_null() && (*out).len == 0 }
}

/// Move bytes into a new library-owned buffer and write it to `out`.
///
/// # Safety
/// `out` is aligned, writable, exclusive and holds a zero descriptor.
pub(crate) unsafe fn emit(bytes: Vec<u8>, out: *mut PhiBuffer) {
    let boxed = bytes.into_boxed_slice();
    let len = boxed.len();
    let data = Box::into_raw(boxed).cast::<u8>();
    // SAFETY: caller-provided exclusive output storage.
    unsafe { out.write(PhiBuffer { data, len }) };
}

/// Write the canonical lowercase request path for a 16-byte operation UUID.
///
/// # Safety
/// `operation` points to 16 readable bytes that stay immutable until return.
/// `out` follows the `phi_core_merge_v1` output contract and is freed with
/// `phi_core_buffer_free_v1`. Errors leave `out` unchanged.
// SAFETY: the symbol is reserved by this crate; ABI matches include/phi_core.h.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn phi_core_reset_operation_path_v1(
    operation: *const u8,
    out: *mut PhiBuffer,
) -> u32 {
    // SAFETY: a non-null out is caller-initialized storage.
    if operation.is_null() || out.is_null() || unsafe { !zero(out) } {
        return INVALID_ARGUMENT;
    }
    catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: caller guarantees 16 readable bytes at `operation`.
        let path = reset::path(unsafe { operation_id(operation) });
        // SAFETY: out was validated as a zero, exclusive descriptor above.
        unsafe { emit(path.into_bytes(), out) };
        OK
    }))
    .unwrap_or(INTERNAL_ERROR)
}

/// Write the exact JSON body for a UTF-8 device key ID. An ID the service would
/// refuse as malformed returns INVALID_ARGUMENT: such a request proves nothing.
///
/// # Safety
/// `device` is readable for `device_len` bytes (NULL only at zero length) and
/// immutable until return. `out` follows the `phi_core_merge_v1` output contract.
// SAFETY: the symbol is reserved by this crate; ABI matches include/phi_core.h.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn phi_core_reset_operation_body_v1(
    device: *const u8,
    device_len: usize,
    out: *mut PhiBuffer,
) -> u32 {
    if out.is_null() || (device.is_null() && device_len != 0) {
        return INVALID_ARGUMENT;
    }
    // SAFETY: out is non-null caller-initialized storage.
    if unsafe { !zero(out) } || device_len > MAX_DEVICE_ID {
        return INVALID_ARGUMENT;
    }
    catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: caller guarantees a readable range; the length is bounded above.
        let device = unsafe { borrowed(device, device_len) };
        let Some(body) = std::str::from_utf8(device).ok().and_then(reset::body) else {
            return INVALID_ARGUMENT;
        };
        // SAFETY: out was validated as a zero, exclusive descriptor above.
        unsafe { emit(body, out) };
        OK
    }))
    .unwrap_or(INTERNAL_ERROR)
}

/// Classify one HTTP answer to the exact request (`operation`, `device`) into a
/// `RESET_OUTCOME_*` value. Refusals come only from the error body's `code`; a
/// success echoing another operation or device is UNKNOWN. Pass status 0 for a
/// transport failure.
///
/// # Safety
/// `body` (NULL only at zero length, at most 64 KiB) and `device` (UTF-8, NULL
/// only at zero length, at most 64 bytes) are readable for their lengths and
/// immutable until return. `operation` points to 16 readable bytes. `outcome`
/// is aligned and writable; it is written only on OK.
// SAFETY: the symbol is reserved by this crate; ABI matches include/phi_core.h.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn phi_core_reset_operation_classify_v1(
    status: u32,
    body: *const u8,
    body_len: usize,
    operation: *const u8,
    device: *const u8,
    device_len: usize,
    outcome: *mut u32,
) -> u32 {
    if outcome.is_null()
        || operation.is_null()
        || (body.is_null() && body_len != 0)
        || (device.is_null() && device_len != 0)
        || device_len > MAX_DEVICE_ID
    {
        return INVALID_ARGUMENT;
    }
    if body_len > MAX_RESET_BODY {
        return TOO_LARGE;
    }
    let result = catch_unwind(AssertUnwindSafe(|| -> Result<u32, u32> {
        // SAFETY: caller guarantees each readable range; lengths are bounded.
        let (body, device) = unsafe { (borrowed(body, body_len), borrowed(device, device_len)) };
        let device = std::str::from_utf8(device).map_err(|_| INVALID_ARGUMENT)?;
        // SAFETY: caller guarantees 16 readable bytes at `operation`.
        let id = unsafe { operation_id(operation) };
        let status = u16::try_from(status).unwrap_or(0);
        Ok(match reset::classify_exact(status, body, id, device) {
            Response::Reset { .. } => RESET_OUTCOME_RESET,
            Response::NotLastDevice => RESET_OUTCOME_NOT_LAST_DEVICE,
            Response::DeviceNotFound => RESET_OUTCOME_DEVICE_NOT_FOUND,
            Response::Unauthorized => RESET_OUTCOME_UNAUTHORIZED,
            Response::Unknown => RESET_OUTCOME_UNKNOWN,
        })
    }));
    match result {
        Ok(Ok(value)) => {
            // SAFETY: caller-provided aligned, writable outcome storage.
            unsafe { outcome.write(value) };
            OK
        }
        Ok(Err(status)) => status,
        Err(_) => INTERNAL_ERROR,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::phi_core_buffer_free_v1;
    use std::ptr;

    const OP: [u8; 16] = [
        0x5b, 0x0c, 0x5f, 0x2e, 0x7e, 0x0f, 0x4c, 0x4f, 0x9d, 0x43, 0x3f, 0x0d, 0x3c, 0x1a, 0x2b,
        0x7e,
    ];
    const OK_BODY: &[u8] = br#"{"operation_id":"5b0c5f2e-7e0f-4c4f-9d43-3f0d3c1a2b7e","device_key_id":"first-device","outcome":"reset"}"#;

    fn take(buffer: &mut PhiBuffer) -> Vec<u8> {
        // SAFETY: the buffer was produced by this library and is freed once below.
        let bytes = unsafe { slice::from_raw_parts(buffer.data, buffer.len) }.to_vec();
        // SAFETY: exact descriptor from this library, no readers left.
        unsafe { phi_core_buffer_free_v1(buffer) };
        bytes
    }
    fn classify(status: u32, body: &[u8], device: &[u8]) -> (u32, u32) {
        let mut outcome = 0;
        // SAFETY: all ranges are live local values; outcome is a local u32.
        let code = unsafe {
            phi_core_reset_operation_classify_v1(
                status,
                body.as_ptr(),
                body.len(),
                OP.as_ptr(),
                device.as_ptr(),
                device.len(),
                &mut outcome,
            )
        };
        (code, outcome)
    }

    #[test]
    fn reset_path_and_body_are_canonical_and_refuse_unprovable_requests() {
        let mut out = PhiBuffer::default();
        // SAFETY: OP is 16 readable bytes; out is a zero local descriptor.
        let status = unsafe { phi_core_reset_operation_path_v1(OP.as_ptr(), &mut out) };
        assert_eq!(status, OK);
        assert_eq!(
            take(&mut out),
            b"/keys/v1/reset-operations/5b0c5f2e-7e0f-4c4f-9d43-3f0d3c1a2b7e"
        );
        let device = b"first-device";
        // SAFETY: live local ranges; out is zero again after the free above.
        let status =
            unsafe { phi_core_reset_operation_body_v1(device.as_ptr(), device.len(), &mut out) };
        assert_eq!(status, OK);
        assert_eq!(take(&mut out), br#"{"device_key_id":"first-device"}"#);
        // SAFETY: live local ranges and descriptors, or null where refused.
        unsafe {
            for bad in [&b"bad id!!"[..], b"short", &[0xff; 9][..], &[b'a'; 65][..]] {
                assert_eq!(
                    phi_core_reset_operation_body_v1(bad.as_ptr(), bad.len(), &mut out),
                    INVALID_ARGUMENT
                );
            }
            assert_eq!(
                phi_core_reset_operation_body_v1(ptr::null(), 1, &mut out),
                INVALID_ARGUMENT
            );
            assert_eq!(
                phi_core_reset_operation_path_v1(ptr::null(), &mut out),
                INVALID_ARGUMENT
            );
            assert_eq!(
                phi_core_reset_operation_path_v1(OP.as_ptr(), ptr::null_mut()),
                INVALID_ARGUMENT
            );
        }
        assert!(out.data.is_null() && out.len == 0);
        // An owned descriptor is never overwritten.
        // SAFETY: as above.
        unsafe {
            assert_eq!(phi_core_reset_operation_path_v1(OP.as_ptr(), &mut out), OK);
            let owned = out.data;
            assert_eq!(
                phi_core_reset_operation_path_v1(OP.as_ptr(), &mut out),
                INVALID_ARGUMENT
            );
            assert_eq!(
                phi_core_reset_operation_body_v1(device.as_ptr(), device.len(), &mut out),
                INVALID_ARGUMENT
            );
            assert_eq!(out.data, owned);
        }
        take(&mut out);
    }

    #[test]
    fn reset_answers_classify_to_typed_outcomes_for_the_exact_request() {
        let device = b"first-device";
        assert_eq!(classify(200, OK_BODY, device), (OK, RESET_OUTCOME_RESET));
        assert_eq!(
            classify(200, OK_BODY, b"other-device"),
            (OK, RESET_OUTCOME_UNKNOWN)
        );
        assert_eq!(
            classify(409, br#"{"code":"not_last_device"}"#, device),
            (OK, RESET_OUTCOME_NOT_LAST_DEVICE)
        );
        assert_eq!(
            classify(404, br#"{"code":"device_not_found"}"#, device),
            (OK, RESET_OUTCOME_DEVICE_NOT_FOUND)
        );
        assert_eq!(
            classify(409, br#"{"code":"last_device"}"#, device),
            (OK, RESET_OUTCOME_UNKNOWN)
        );
        assert_eq!(classify(401, b"", device), (OK, RESET_OUTCOME_UNAUTHORIZED));
        assert_eq!(classify(0, b"", device), (OK, RESET_OUTCOME_UNKNOWN));
        // A status outside u16 is not a service answer.
        assert_eq!(
            classify(65_736, OK_BODY, device),
            (OK, RESET_OUTCOME_UNKNOWN)
        );
        let mut outcome = 7;
        // SAFETY: invalid arguments are refused before any read.
        unsafe {
            assert_eq!(
                phi_core_reset_operation_classify_v1(
                    200,
                    ptr::null(),
                    1,
                    OP.as_ptr(),
                    ptr::null(),
                    0,
                    &mut outcome
                ),
                INVALID_ARGUMENT
            );
            assert_eq!(
                phi_core_reset_operation_classify_v1(
                    200,
                    ptr::null(),
                    0,
                    ptr::null(),
                    ptr::null(),
                    0,
                    &mut outcome
                ),
                INVALID_ARGUMENT
            );
            assert_eq!(
                phi_core_reset_operation_classify_v1(
                    200,
                    OK_BODY.as_ptr(),
                    MAX_RESET_BODY + 1,
                    OP.as_ptr(),
                    ptr::null(),
                    0,
                    &mut outcome
                ),
                TOO_LARGE
            );
            let invalid = [0xff_u8, 0xfe];
            assert_eq!(
                phi_core_reset_operation_classify_v1(
                    200,
                    OK_BODY.as_ptr(),
                    OK_BODY.len(),
                    OP.as_ptr(),
                    invalid.as_ptr(),
                    invalid.len(),
                    &mut outcome
                ),
                INVALID_ARGUMENT
            );
            assert_eq!(
                phi_core_reset_operation_classify_v1(
                    200,
                    OK_BODY.as_ptr(),
                    OK_BODY.len(),
                    OP.as_ptr(),
                    device.as_ptr(),
                    device.len(),
                    ptr::null_mut()
                ),
                INVALID_ARGUMENT
            );
        }
        assert_eq!(outcome, 7, "errors leave the outcome unwritten");
    }
}
