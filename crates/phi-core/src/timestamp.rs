//! Lossless local dates, distinct from logical edit stamps and wire milliseconds.
//!
//! Imported values retain their original representation. Equality compares that
//! representation, including signed zero; no ordering is provided because byte
//! order is not chronological order. The storage format is specified in
//! docs/storage-types.md. This type never reads a clock or mints an edit stamp.

use std::fmt;

const FORMAT_VERSION: u8 = 1;
const APPLE_TO_UNIX_SECONDS: f64 = 978_307_200.0;
/// Foundation's finite year-0001 sentinel, used only by reviewed native policies.
pub(crate) const NATIVE_DISTANT_PAST: f64 = -63_114_076_800.0;
const I64_LOWER_F64: f64 = -9_223_372_036_854_775_808.0;
const I64_UPPER_EXCLUSIVE_F64: f64 = 9_223_372_036_854_775_808.0;

/// A view of a validated timestamp. Construct `LocalTimestamp` through its checked
/// constructors, not by binding these parts directly to the store.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum Parts {
    UnixMilliseconds(i64),
    AppleReferenceSecondsBits(u64),
    /// Floor seconds since Unix epoch plus 0..1_000_000_000 nanoseconds.
    UnixSecondsAndNanoseconds {
        seconds: i64,
        nanoseconds: u32,
    },
}

/// No default timestamp: absence is `Option<LocalTimestamp>`, never a fabricated
/// epoch or current time. Private representation prevents invalid values at bind.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct LocalTimestamp(Parts);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MillisecondRounding {
    /// Pinned Mac bookmark/pin/URL-rule date conversion.
    NearestTiesAwayFromZero,
    /// Pinned Mac Space/Profile creation-date conversion.
    TowardZero,
}

/// Errors contain no source values or record identifiers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Length,
    Version(u8),
    Kind(u8),
    NonFinite,
    Nanoseconds,
    WireRange,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid local timestamp: {self:?}")
    }
}
impl std::error::Error for Error {}

impl LocalTimestamp {
    pub const fn from_unix_milliseconds(milliseconds: i64) -> Self {
        Self(Parts::UnixMilliseconds(milliseconds))
    }

    pub fn from_apple_reference_bits(bits: u64) -> Result<Self, Error> {
        if !f64::from_bits(bits).is_finite() {
            return Err(Error::NonFinite);
        }
        Ok(Self(Parts::AppleReferenceSecondsBits(bits)))
    }

    pub fn from_unix_seconds_and_nanoseconds(
        seconds: i64,
        nanoseconds: u32,
    ) -> Result<Self, Error> {
        if nanoseconds >= 1_000_000_000 {
            return Err(Error::Nanoseconds);
        }
        Ok(Self(Parts::UnixSecondsAndNanoseconds {
            seconds,
            nanoseconds,
        }))
    }

    pub const fn parts(self) -> Parts {
        self.0
    }

    /// The pinned Foundation Date comparison representation. This is a native
    /// projection, never an ordering of the stored bytes or a logical HLC stamp.
    /// Keep the original representation for persistence and wire provenance.
    pub(crate) fn native_date(self) -> f64 {
        match self.0 {
            Parts::AppleReferenceSecondsBits(bits) => f64::from_bits(bits),
            Parts::UnixMilliseconds(ms) => (ms as f64 / 1000.0) - APPLE_TO_UNIX_SECONDS,
            Parts::UnixSecondsAndNanoseconds {
                seconds,
                nanoseconds,
            } => {
                ((seconds as f64) + f64::from(nanoseconds) / 1_000_000_000.0)
                    - APPLE_TO_UNIX_SECONDS
            }
        }
    }

    /// Version, variant, then exact big-endian payload. These bytes are stored as
    /// BLOB, never SQL REAL/TEXT or JSON numbers. SQL NULL represents absence.
    pub fn encode(self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(14);
        bytes.push(FORMAT_VERSION);
        match self.0 {
            Parts::UnixMilliseconds(value) => {
                bytes.push(1);
                bytes.extend_from_slice(&value.to_be_bytes());
            }
            Parts::AppleReferenceSecondsBits(bits) => {
                bytes.push(2);
                bytes.extend_from_slice(&bits.to_be_bytes());
            }
            Parts::UnixSecondsAndNanoseconds {
                seconds,
                nanoseconds,
            } => {
                bytes.push(3);
                bytes.extend_from_slice(&seconds.to_be_bytes());
                bytes.extend_from_slice(&nanoseconds.to_be_bytes());
            }
        }
        bytes
    }

    /// Reject unknown versions/tags, truncation, trailing bytes and invalid dates.
    /// No malformed input is repaired, rounded, clamped or mapped to absence.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let version = *bytes.first().ok_or(Error::Length)?;
        if version != FORMAT_VERSION {
            return Err(Error::Version(version));
        }
        let kind = *bytes.get(1).ok_or(Error::Length)?;
        let expected = match kind {
            1 | 2 => 10,
            3 => 14,
            _ => return Err(Error::Kind(kind)),
        };
        if bytes.len() != expected {
            return Err(Error::Length);
        }
        let raw = bytes[2..10].try_into().map_err(|_| Error::Length)?;
        match kind {
            1 => Ok(Self::from_unix_milliseconds(i64::from_be_bytes(raw))),
            2 => Self::from_apple_reference_bits(u64::from_be_bytes(raw)),
            3 => Self::from_unix_seconds_and_nanoseconds(
                i64::from_be_bytes(raw),
                u32::from_be_bytes(bytes[10..14].try_into().map_err(|_| Error::Length)?),
            ),
            _ => unreachable!("validated variant"),
        }
    }

    /// Field-specific wire projection, not a replacement for the stored date.
    /// Range failures are explicit: Rust's saturating float cast must not turn an
    /// unsupported legacy date into a different valid timestamp. HLC correction,
    /// baseline floors and missing-date fallbacks belong to the projection layer.
    pub fn to_wire_milliseconds(self, rounding: MillisecondRounding) -> Result<i64, Error> {
        match self.0 {
            Parts::UnixMilliseconds(value) => Ok(value),
            Parts::AppleReferenceSecondsBits(bits) => {
                // Preserve the pinned Foundation evaluation order: add the epoch
                // offset, then multiply, then round/truncate. Do not use FMA or
                // an integer/decimal approximation to "improve" legacy results.
                let unix_seconds = f64::from_bits(bits) + APPLE_TO_UNIX_SECONDS;
                let milliseconds = unix_seconds * 1000.0;
                let rounded = match rounding {
                    MillisecondRounding::NearestTiesAwayFromZero => milliseconds.round(),
                    MillisecondRounding::TowardZero => milliseconds.trunc(),
                };
                // i64::MAX as f64 is 2^63, so an inclusive upper check is wrong.
                if !(I64_LOWER_F64..I64_UPPER_EXCLUSIVE_F64).contains(&rounded) {
                    return Err(Error::WireRange);
                }
                Ok(rounded as i64)
            }
            Parts::UnixSecondsAndNanoseconds {
                seconds,
                nanoseconds,
            } => {
                // This i128 range covers every i64 second plus valid nanos.
                let total = i128::from(seconds) * 1_000_000_000 + i128::from(nanoseconds);
                let mut milliseconds = total / 1_000_000;
                if rounding == MillisecondRounding::NearestTiesAwayFromZero
                    && (total % 1_000_000).abs() >= 500_000
                {
                    milliseconds += total.signum();
                }
                i64::try_from(milliseconds).map_err(|_| Error::WireRange)
            }
        }
    }
}
