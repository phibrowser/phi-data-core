//! Versioned, stateless C ABI. Business logic stays in the safe core.
//! See include/phi_core.h for the caller's ownership and lifetime contract.

use phi_core::{
    merge,
    wire::{MAX_MESSAGE_BYTES, Message, PhiEntity},
};
use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    ptr, slice,
};

#[repr(C)]
pub struct PhiBuffer {
    pub data: *mut u8,
    pub len: usize,
}
impl Default for PhiBuffer {
    fn default() -> Self {
        Self {
            data: ptr::null_mut(),
            len: 0,
        }
    }
}

/// A secret that the core hands to the host. It has the layout of
/// `PhiBuffer` and its own type, so that it is freed with
/// `phi_core_secret_buffer_free_v1` only, which wipes it first.
#[repr(C)]
pub struct PhiSecretBuffer {
    pub data: *mut u8,
    pub len: usize,
}
impl Default for PhiSecretBuffer {
    fn default() -> Self {
        Self {
            data: ptr::null_mut(),
            len: 0,
        }
    }
}

#[cfg(any(windows, test))]
mod windows_import;
#[cfg(windows)]
pub use windows_import::*;
mod reset;
pub use reset::*;
mod runtime;
pub use runtime::*;

pub const OK: u32 = 0;
pub const INVALID_ARGUMENT: u32 = 1;
pub const INVALID_PAYLOAD: u32 = 2;
pub const INCOMPATIBLE_ENTITY: u32 = 3;
pub const INTERNAL_ERROR: u32 = 4;
pub const TOO_LARGE: u32 = 5;
pub const INVALID_HANDLE: u32 = 6;
pub const NOT_MOUNTED: u32 = 7;
pub const BUSY: u32 = 8;
pub const RETIRED: u32 = 9;
pub const POISONED: u32 = 10;
pub const EXHAUSTED: u32 = 11;
pub const UNKNOWN_EFFECT: u32 = 12;

// SAFETY: globally unique, versioned export names are reserved by this library.
#[unsafe(no_mangle)]
pub extern "C" fn phi_core_abi_version() -> u32 {
    1
}

/// Merge two envelopes into a newly allocated result. Errors leave `out` unchanged.
///
/// # Safety
/// Each nonempty input is a readable allocation for its length, remains alive and
/// immutable until return, and has length <= isize::MAX. `out` points to an aligned,
/// writable, initialized zero buffer, disjoint from inputs. No concurrent access
/// may mutate inputs or access `out`. The result must be freed exactly once using
/// phi_core_buffer_free_v1. Arbitrary dangling pointers cannot be validated here.
// SAFETY: the symbol is reserved by this crate; ABI matches include/phi_core.h.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn phi_core_merge_v1(
    local: *const u8,
    local_len: usize,
    remote: *const u8,
    remote_len: usize,
    out: *mut PhiBuffer,
) -> u32 {
    if out.is_null() || (local.is_null() && local_len != 0) || (remote.is_null() && remote_len != 0)
    {
        return INVALID_ARGUMENT;
    }
    if local_len > MAX_MESSAGE_BYTES || remote_len > MAX_MESSAGE_BYTES {
        return TOO_LARGE;
    }
    // SAFETY: caller promises initialized, aligned, exclusive out storage.
    if unsafe { !(*out).data.is_null() || (*out).len != 0 } {
        return INVALID_ARGUMENT;
    }
    let result = catch_unwind(AssertUnwindSafe(|| -> Result<PhiBuffer, u32> {
        // SAFETY: the documented input lifetimes and allocation lengths are the
        // caller's obligation. Empty input never constructs a slice from null.
        let local = if local_len == 0 {
            &[]
        } else {
            // SAFETY: caller guarantees a readable allocation for local_len bytes.
            unsafe { slice::from_raw_parts(local, local_len) }
        };
        // SAFETY: same input contract; the checked size bound also fits isize.
        let remote = if remote_len == 0 {
            &[]
        } else {
            // SAFETY: caller guarantees a readable allocation for remote_len bytes.
            unsafe { slice::from_raw_parts(remote, remote_len) }
        };
        let l = PhiEntity::decode(local).map_err(|_| INVALID_PAYLOAD)?;
        let r = PhiEntity::decode(remote).map_err(|_| INVALID_PAYLOAD)?;
        let encoded = merge::envelope(&l, &r)
            .map_err(|_| INCOMPATIBLE_ENTITY)?
            .encode();
        if encoded.len() > MAX_MESSAGE_BYTES {
            return Err(TOO_LARGE);
        }
        if encoded.is_empty() {
            return Ok(PhiBuffer::default());
        }
        let boxed = encoded.into_boxed_slice();
        let len = boxed.len();
        let data = Box::into_raw(boxed).cast::<u8>();
        Ok(PhiBuffer { data, len })
    }));
    match result {
        Ok(Ok(buffer)) => {
            // SAFETY: out is caller-provided writable, exclusive buffer storage.
            unsafe { out.write(buffer) };
            OK
        }
        Ok(Err(status)) => status,
        Err(_) => INTERNAL_ERROR,
    }
}

/// Free a result and reset its descriptor. Null or an already zero descriptor is a no-op.
///
/// # Safety
/// A non-null descriptor must be aligned, writable, exclusively accessible and
/// contain either zero or the exact unmodified allocation/length returned by this
/// library. It must not have been copied and freed elsewhere. No readers may still
/// reference its data. Do not pass allocations from a host allocator or another DLL.
// SAFETY: this symbol and its documented ABI are reserved by this crate.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn phi_core_buffer_free_v1(buffer: *mut PhiBuffer) {
    if buffer.is_null() {
        return;
    }
    // SAFETY: caller supplies exclusive initialized storage; replacing zeroes the
    // original descriptor before reclaiming its uniquely owned allocation.
    let owned = unsafe { ptr::replace(buffer, PhiBuffer::default()) };
    if !owned.data.is_null() {
        // SAFETY: pointer and length are exactly those of this library's Box<[u8]>,
        // uniquely owned and with no remaining readers, per the caller contract.
        unsafe {
            drop(Box::from_raw(ptr::slice_from_raw_parts_mut(
                owned.data, owned.len,
            )))
        };
    }
}

/// Wipe and free a secret and reset its descriptor. Null or an already zero
/// descriptor is a no-op. The bytes are overwritten with zeros before the
/// allocation is released ([`wipe_then_free`]).
///
/// # Safety
/// A non-null descriptor must be aligned, writable, exclusively accessible and
/// contain either zero or the exact unmodified allocation/length returned by
/// `phi_core_take_secret_v1`. It must not have been copied and freed
/// elsewhere. No readers may still reference its data.
// SAFETY: this symbol and its documented ABI are reserved by this crate.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn phi_core_secret_buffer_free_v1(buffer: *mut PhiSecretBuffer) {
    if buffer.is_null() {
        return;
    }
    // SAFETY: caller supplies exclusive initialized storage; replacing zeroes the
    // original descriptor before reclaiming its uniquely owned allocation.
    let owned = unsafe { ptr::replace(buffer, PhiSecretBuffer::default()) };
    if !owned.data.is_null() {
        // SAFETY: pointer and length are exactly those of this library's Box<[u8]>,
        // uniquely owned and with no remaining readers, per the caller contract.
        let secret = unsafe { Box::from_raw(ptr::slice_from_raw_parts_mut(owned.data, owned.len)) };
        wipe_then_free(secret, drop);
    }
}

/// The only way a secret of this library is released: its bytes are wiped,
/// then the allocation goes to `free`. `phi_core_secret_buffer_free_v1`
/// passes `drop`; a test passes a `free` that reads the bytes first, which is
/// the witness that the overwrite precedes the release. Safe code: it owns
/// the allocation and reads nothing that was freed.
fn wipe_then_free(mut secret: Box<[u8]>, free: impl FnOnce(Box<[u8]>)) {
    phi_core::keys::wipe(&mut secret);
    free(secret);
}

#[cfg(test)]
mod secret_tests {
    use super::*;

    #[test]
    fn a_secret_is_overwritten_before_its_allocation_is_released() {
        for len in [1, 32, 4096] {
            let secret: Box<[u8]> = (0..len).map(|i| (i % 251 + 1) as u8).collect();
            let mut released = None;
            wipe_then_free(secret, |bytes| released = Some(bytes.to_vec()));
            assert_eq!(released, Some(vec![0; len]), "{len} bytes");
        }
        // An empty secret is released as it is.
        let mut released = None;
        wipe_then_free(Box::default(), |bytes| released = Some(bytes.len()));
        assert_eq!(released, Some(0));
    }
}
