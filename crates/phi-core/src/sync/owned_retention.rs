//! Retention of owned cursors after their containing Space is purged. Elapsed
//! time or missing local rows alone never override a parked inbound retarget.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Action<'a> {
    Keep,
    Drop,
    Rehome(&'a str),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TimeError {
    InvalidTime,
}

/// Cursor completion age is independent of the physical row's deletion Date.
/// This predicate alone grants no mutation; retained requests and parked data
/// still need their Store-owned admission and atomic evidence checks.
pub fn tombstone_expired(deleted_ms: Option<i64>, now_ms: i64) -> Result<bool, TimeError> {
    if now_ms < 0 || deleted_ms.is_some_and(|t| t < 0) {
        return Err(TimeError::InvalidTime);
    }
    Ok(deleted_ms.is_some_and(|t| now_ms - t > super::space_deletion::RETENTION_MS))
}
pub fn cascade<'a>(
    owner: Option<&str>,
    space_purged: bool,
    pending_apply: bool,
    live_claim: bool,
    resolved_owner: Option<&'a str>,
) -> Action<'a> {
    if owner.is_none() || !space_purged || pending_apply {
        Action::Keep
    } else if !live_claim {
        Action::Drop
    } else if let Some(current) = resolved_owner
        && owner != Some(current)
    {
        Action::Rehome(current)
    } else {
        Action::Keep
    }
}
