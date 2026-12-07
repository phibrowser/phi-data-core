//! Separate exact source numbers from validated operational REAL values.
use std::fmt;

/// Preservation only. A NaN payload is evidence, never an applicable preference.
/// Equality compares representation; it is not numeric comparison or ordering.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum RawNumber {
    Integer(i64),
    Binary64(u64),
    Binary32(u32),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Encoding,
    NonFinite,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Encoding => "invalid raw numeric encoding",
            Self::NonFinite => "non-finite operational value",
        })
    }
}
impl std::error::Error for Error {}

impl RawNumber {
    pub fn encode(self) -> Vec<u8> {
        let mut bytes = vec![1];
        match self {
            Self::Integer(value) => {
                bytes.push(1);
                bytes.extend_from_slice(&value.to_be_bytes());
            }
            Self::Binary64(bits) => {
                bytes.push(2);
                bytes.extend_from_slice(&bits.to_be_bytes());
            }
            Self::Binary32(bits) => {
                bytes.push(3);
                bytes.extend_from_slice(&bits.to_be_bytes());
            }
        }
        bytes
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        match bytes {
            [1, 1, a, b, c, d, e, f, g, h] => Ok(Self::Integer(i64::from_be_bytes([
                *a, *b, *c, *d, *e, *f, *g, *h,
            ]))),
            [1, 2, a, b, c, d, e, f, g, h] => Ok(Self::Binary64(u64::from_be_bytes([
                *a, *b, *c, *d, *e, *f, *g, *h,
            ]))),
            [1, 3, a, b, c, d] => Ok(Self::Binary32(u32::from_be_bytes([*a, *b, *c, *d]))),
            _ => Err(Error::Encoding),
        }
    }
}

/// Finite binary64, with signed zero normalized before binding to SQL REAL.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct FiniteReal(u64);

impl FiniteReal {
    pub fn new(value: f64) -> Result<Self, Error> {
        if !value.is_finite() {
            return Err(Error::NonFinite);
        }
        Ok(Self(if value == 0.0 { 0 } else { value.to_bits() }))
    }

    pub fn get(self) -> f64 {
        f64::from_bits(self.0)
    }
}
