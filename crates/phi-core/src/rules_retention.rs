//! Rule row retention uses its native deletion Date, independently of cursor
//! completion or logical edit time. The Store supplies a serialized snapshot.
use crate::timestamp::LocalTimestamp;

pub const RETENTION_MS: i64 = 30 * 24 * 60 * 60 * 1000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidWallTime,
}

pub fn expired(
    identified: bool,
    deleted: Option<LocalTimestamp>,
    wall_ms: i64,
) -> Result<bool, Error> {
    if wall_ms < 0 {
        return Err(Error::InvalidWallTime);
    }
    // The native engine subtracts integer milliseconds before constructing Date.
    // Compare Date projections, not rounded wire milliseconds or encoded bytes.
    let cutoff = LocalTimestamp::from_unix_milliseconds(wall_ms - RETENTION_MS);
    Ok(identified && deleted.is_some_and(|date| date.native_date() < cutoff.native_date()))
}
