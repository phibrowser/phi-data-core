//! Offline guest transfer for compatible mounted identities. No guest cleanup or activation.
use super::*;
use phi_core::ids::StoreRevision;
use phi_store::windows_guest::{Error, GuestMergeSession};

#[repr(C)]
#[derive(Default, Clone, Copy, PartialEq, Eq)]
pub struct PhiGuestPlanV1 {
    pub source: [u8; 32],
    pub destination: [u8; 32],
    pub target_store: [u8; 16],
    pub folder: [u8; 32],
    pub initial_revision: i64,
    pub count: u32,
}

#[repr(C)]
pub struct PhiGuestRequestV1 {
    pub action: u32,
    pub backend: PhiWindowsTextV1,
    pub account: PhiWindowsTextV1,
    pub guest_dir: PhiWindowsTextV1,
    pub target_dir: PhiWindowsTextV1,
    pub title: PhiWindowsTextV1,
    pub plan: PhiGuestPlanV1,
}

#[repr(C)]
#[derive(Default, PartialEq, Eq)]
pub struct PhiGuestResultV1 {
    pub plan: PhiGuestPlanV1,
    pub committed: u32,
}

#[unsafe(no_mangle)]
pub extern "C" fn phi_windows_guest_merge_abi_version_v1() -> u32 {
    1
}

fn status(e: Error) -> u32 {
    match e {
        Error::Lock(phi_store::locking::Error::Busy) => BUSY,
        Error::Identity | Error::Changed | Error::Unsupported => INVALID_ARGUMENT,
        _ => INTERNAL_ERROR,
    }
}

/// # Safety
/// Hold the device writer fence, stop all runtimes and retain verified
/// backups. Input must remain readable, aligned, immutable and disjoint
/// from exclusive initialized zero output for the duration of the call.
/// Persist the inspected plan and all strings before commit. On uncertain
/// outcome, use action 3 with those original inputs. Never delete the guest.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn phi_windows_guest_merge_v1(
    request: *const PhiGuestRequestV1,
    out: *mut PhiGuestResultV1,
) -> u32 {
    // SAFETY: the same request/output contract applies with no visitor.
    unsafe { phi_windows_guest_visit_v1(request, out, None, std::ptr::null_mut()) }
}

type Visitor = extern "C" fn(*mut std::ffi::c_void, PhiWindowsTextV1, PhiWindowsTextV1) -> u32;
/// # Safety
/// Same as phi_windows_guest_merge_v1. The visitor is synchronous, must
/// never unwind or reenter, and may only borrow the two strings until return.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn phi_windows_guest_visit_v1(
    request: *const PhiGuestRequestV1,
    out: *mut PhiGuestResultV1,
    visitor: Option<Visitor>,
    context: *mut std::ffi::c_void,
) -> u32 {
    if request.is_null() || out.is_null() {
        return INVALID_ARGUMENT;
    }
    // SAFETY: initialized output is required by the caller contract.
    if unsafe { *out != PhiGuestResultV1::default() } {
        return INVALID_ARGUMENT;
    }
    let result = catch_unwind(AssertUnwindSafe(|| -> Result<PhiGuestResultV1, u32> {
        // SAFETY: caller guarantees readable request and text allocations.
        let r = unsafe { &*request };
        if !matches!(r.action, 1..=3) || (r.action == 1) != (r.plan == PhiGuestPlanV1::default()) {
            return Err(INVALID_ARGUMENT);
        }
        // SAFETY: bounded lengths are checked by text before reading.
        let (backend, account, guest, target, title) = unsafe {
            (
                text(r.backend)?,
                text(r.account)?,
                text(r.guest_dir)?,
                text(r.target_dir)?,
                text(r.title)?,
            )
        };
        let session =
            GuestMergeSession::acquire(Path::new(&guest), Path::new(&target), &backend, &account)
                .map_err(status)?;
        let (mut requests, bindings) = session.mapped_plan(&title).map_err(status)?;
        let [source, destination] = session.snapshots();
        let revision = destination.view_revision();
        let mut plan = PhiGuestPlanV1 {
            source: source.digest(),
            destination: destination.digest(),
            target_store: destination.store_uuid(),
            initial_revision: revision,
            count: u32::try_from(requests.len()).map_err(|_| TOO_LARGE)?,
            folder: requests.first().ok_or(INVALID_ARGUMENT)?.digest(),
        };
        if r.action == 1 {
            return Ok(PhiGuestResultV1 { plan, committed: 0 });
        }
        if r.action == 3 {
            // Recovery may follow other committed target edits. Reconstruct
            // exactly the original commands and only read their receipts.
            if r.plan.initial_revision > revision {
                return Err(INVALID_ARGUMENT);
            }
            let mut rev =
                StoreRevision::new(r.plan.initial_revision).map_err(|_| INVALID_ARGUMENT)?;
            for command in &mut requests {
                command.expected_revision = Some(rev);
                rev = rev.next().map_err(|_| INVALID_ARGUMENT)?;
            }
            plan.initial_revision = r.plan.initial_revision;
            plan.destination = r.plan.destination;
            plan.folder = requests[0].digest();
        }
        if plan != r.plan {
            return Err(INVALID_ARGUMENT);
        }
        let committed = if r.action == 2 {
            session.commit(&title,&requests).map_err(status)?;
            true
        } else {
            session.resolve(&requests).map_err(status)?.is_some()
        };
        if r.action == 3
            && committed
            && let Some(visit) = visitor
        {
            let text = |s: &str| PhiWindowsTextV1 {
                data: s.as_ptr(),
                len: s.len(),
            };
            for (old, new) in bindings {
                if visit(context, text(&old), text(&new)) != 0 {
                    return Err(INTERNAL_ERROR);
                }
            }
        }
        Ok(PhiGuestResultV1 {
            plan,
            committed: u32::from(committed),
        })
    }));
    match result {
        Ok(Ok(value)) => {
            // SAFETY: caller provides exclusive initialized output.
            unsafe {
                *out = value;
            }
            OK
        }
        Ok(Err(code)) => code,
        Err(_) => INTERNAL_ERROR,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn windows_guest_requires_valid_plan_and_zero_output() {
        let empty = PhiWindowsTextV1 {
            data: std::ptr::null(),
            len: 0,
        };
        let mut r = PhiGuestRequestV1 {
            action: 2,
            backend: empty,
            account: empty,
            guest_dir: empty,
            target_dir: empty,
            title: empty,
            plan: Default::default(),
        };
        let mut out = PhiGuestResultV1::default();
        // SAFETY: valid structs, empty text must not be dereferenced.
        unsafe {
            assert_eq!(phi_windows_guest_merge_v1(&r, &mut out), INVALID_ARGUMENT);
            r.action = 1;
            assert_eq!(phi_windows_guest_merge_v1(&r, &mut out), INVALID_ARGUMENT);
            assert!(out == PhiGuestResultV1::default());
            out.committed = 7;
            assert_eq!(phi_windows_guest_merge_v1(&r, &mut out), INVALID_ARGUMENT);
            assert_eq!(out.committed, 7);
        }
    }
}
