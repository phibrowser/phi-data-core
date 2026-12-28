//! Windows import extension v1, separate from the host wire ABI.
use crate::{INVALID_ARGUMENT, INTERNAL_ERROR, OK, TOO_LARGE, BUSY};
use phi_store::{control::Identity, locking::AccountLock, migration::{Stage, AuthorityKind}, windows_account::AccountExport};
use std::{path::Path, panic::{catch_unwind, AssertUnwindSafe}};
#[repr(C)]
#[derive(Clone, Copy)]
pub struct PhiWindowsTextV1 { pub data: *const u8, pub len: usize }
#[repr(C)]
pub struct PhiWindowsImportRequestV1 {
    pub action: u32,
    pub backend: PhiWindowsTextV1,
    pub account: PhiWindowsTextV1,
    pub backup_payload: PhiWindowsTextV1,
    pub control_directory: PhiWindowsTextV1,
    pub attempt: [u8;16],
    pub target: [u8;16],
    pub verification: [u8;32],
    pub wall_ms: i64,
}
#[repr(C)]
#[derive(Default, PartialEq, Eq, Debug)]
pub struct PhiWindowsImportResultV1 {
    pub authority: u32,
    pub stage: u32,
    pub target: [u8;16],
    pub verification: [u8;32],
}
// SAFETY: versioned extension export, negotiated separately from phi_core_info.
#[unsafe(no_mangle)]
pub extern "C" fn phi_windows_import_abi_version_v1() -> u32 { 1 }
unsafe fn text(value: PhiWindowsTextV1) -> Result<String,u32> {
    if value.len > 32768 { return Err(TOO_LARGE); }
    if value.len == 0 || value.data.is_null() { return Err(INVALID_ARGUMENT); }
    // SAFETY: caller guarantees immutable readable text for the duration.
    let bytes = unsafe { std::slice::from_raw_parts(value.data,value.len) };
    if bytes.contains(&0) { return Err(INVALID_ARGUMENT); }
    std::str::from_utf8(bytes).map(str::to_owned).map_err(|_| INVALID_ARGUMENT)
}
/// Offline, blocking import. Hold the user-data writer fence and verified backup
/// throughout. The account lock is acquired internally; no runtime handle may
/// be mounted concurrently. No network, tokens or secret calls are involved.
///
/// # Safety
/// Request and output are aligned and valid, and do not overlap. All input text
/// points to immutable readable allocations. Output is exclusive and zeroed.
/// On any error the output remains unchanged; durable work may have progressed,
/// so resume with the SAME backup, account and attempt. Never fall back to legacy.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn phi_windows_import_v1(request: *const PhiWindowsImportRequestV1,
    out: *mut PhiWindowsImportResultV1) -> u32 {
    if request.is_null() || out.is_null() { return INVALID_ARGUMENT; }
    // SAFETY: valid initialized input/output promised by the caller.
    if unsafe { *out != PhiWindowsImportResultV1::default() } { return INVALID_ARGUMENT; }
    let result = catch_unwind(AssertUnwindSafe(|| -> Result<PhiWindowsImportResultV1,u32> {
        // SAFETY: request remains readable until this call returns.
        let r = unsafe { &*request };
        if !matches!(r.action,1|2|3) || r.attempt == [0;16] || r.target == [0;16] || r.wall_ms <= 0
            || (r.action != 2 && r.verification != [0;32])
            || (r.action == 2 && r.verification == [0;32]) { return Err(INVALID_ARGUMENT); }
        // SAFETY: each text field has the documented allocation/lifetime.
        let (backend,account,backup,directory) = unsafe {
            (text(r.backend)?,text(r.account)?,text(r.backup_payload)?,text(r.control_directory)?)
        };
        let identity = Identity::new(backend,account.clone()).map_err(|_| INVALID_ARGUMENT)?;
        let directory = Path::new(&directory);
        let data = directory.join("data.sqlite");
        let mut lock = AccountLock::acquire(directory).map_err(|e| match e {
            phi_store::locking::Error::Busy => BUSY, _ => INVALID_ARGUMENT
        })?;
        let captured = AccountExport::capture_user_data(Path::new(&backup), &account).map_err(|_| INVALID_ARGUMENT)?;
        let mut status = if r.action == 3 {
            // Inspection must never begin/rebuild migration or reserve a clock.
            // An active store may contain edits or a newer security generation.
            let export = directory.join("windows-export-v1.sqlite");
            let digest = captured.verified_seal_digest(&export,&account,r.attempt)
                .map_err(|_| INVALID_ARGUMENT)?;
            let status = phi_store::migration::status(&mut lock,&identity,&data)
                .map_err(|_| INTERNAL_ERROR)?;
            let attempt = status.attempt.as_ref().ok_or(INVALID_ARGUMENT)?;
            if attempt.migration != r.attempt || attempt.abandoned ||
                attempt.source.kind != phi_store::migration::SourceKind::Windows ||
                attempt.source.digest != digest || attempt.export_digest != Some(digest) {
                return Err(INVALID_ARGUMENT);
            }
            status
        } else {
            captured.prepare_kernel(&mut lock,&identity,&data,r.attempt,r.target,r.wall_ms)
                .map_err(|_| INTERNAL_ERROR)?
        };
        if r.action == 2 {
            if status.attempt.as_ref().and_then(|a| a.verification_digest) != Some(r.verification) {
                return Err(INVALID_ARGUMENT);
            }
            status = phi_store::migration_activate::activate(&mut lock,&identity,&data,r.attempt,
                r.verification,&phi_store::snapshot::Control::default()).map_err(|_| INTERNAL_ERROR)?;
            {
                // Complete the first offline open under kernel authority.
                // Both sides of guest preflight must be fully active before ChromeMain.
                let mut control = phi_store::control::ControlStore::open(&mut lock, &identity)
                    .map_err(|_| INTERNAL_ERROR)?;
                let store = phi_store::data::Store::open(&mut control, &data)
                    .map_err(|_| INTERNAL_ERROR)?;
                store.close(&phi_store::snapshot::Control::default(), |_| {})
                    .map_err(|_| INTERNAL_ERROR)?;
            }
        }
        let attempt = status.attempt.ok_or(INTERNAL_ERROR)?;
        Ok(PhiWindowsImportResultV1 {
            authority: match status.authority { Some(AuthorityKind::Legacy)=>1,Some(AuthorityKind::Core)=>2,_=>return Err(INTERNAL_ERROR) },
            stage: match attempt.stage { Stage::Verified=>4,Stage::CoreActive=>6,Stage::Retained=>7,_=>return Err(INTERNAL_ERROR) },
            target: attempt.target_uuid.ok_or(INTERNAL_ERROR)?,
            verification: attempt.verification_digest.ok_or(INTERNAL_ERROR)?,
        })
    }));
    match result {
        Ok(Ok(value)) => { // SAFETY: caller owns this writable output exclusively.
            unsafe { *out = value; } OK
        },
        Ok(Err(status)) => status,
        Err(_) => INTERNAL_ERROR,
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn windows_bridge_rejects_invalid_calls_without_writing_output() {
        assert_eq!(phi_windows_import_abi_version_v1(),1);
        let empty=PhiWindowsTextV1{data:std::ptr::null(),len:0};
        let r=PhiWindowsImportRequestV1{action:99,backend:empty,account:empty,backup_payload:empty,control_directory:empty,attempt:[1;16],target:[2;16],verification:[0;32],wall_ms:1000};
        let mut out=PhiWindowsImportResultV1::default();
        // SAFETY: valid test storage; invalid inputs must be rejected before use.
        unsafe {
            assert_eq!(phi_windows_import_v1(std::ptr::null(),&mut out),INVALID_ARGUMENT);
            assert_eq!(phi_windows_import_v1(&r,&mut out),INVALID_ARGUMENT);
        }
        assert_eq!(out,PhiWindowsImportResultV1::default());
    }
}

#[path = "windows_guest.rs"]
mod guest;
pub use guest::*;
