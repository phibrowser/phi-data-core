//! Effective account dates for URL-rule content and target, independently.
//! This read-only lookup does not authorize landing, recover malformed evidence,
//! manufacture a logical edit stamp, or replace either original baseline.
use crate::{
    timestamp::LocalTimestamp,
    wire::{self, EntityKind, Message, PhiEntity},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Landed {
    pub content: LocalTimestamp,
    pub target: LocalTimestamp,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Origin {
    /// The caller retains this page's original landing/projection stamp proof.
    Landed,
    Rebaselined {
        wire_stamp: i64,
    },
    Reconciled {
        wire_stamp: i64,
    },
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Stamp {
    /// Native Date mirror, for native-compatible policy comparison only.
    pub date: LocalTimestamp,
    /// Exact logical wire stamp provenance, independent of Date precision.
    pub origin: Origin,
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Effective {
    pub content: Option<Stamp>,
    pub target: Option<Stamp>,
}

fn mirror(value: LocalTimestamp) -> LocalTimestamp {
    LocalTimestamp::from_apple_reference_bits(value.native_date().to_bits())
        .expect("validated finite native Date")
}
fn landed(value: LocalTimestamp) -> Option<Stamp> {
    // Native suppressingEpoch compares the Date's Unix seconds to zero. The
    // stored representation alone cannot establish this (e.g. Apple bits).
    (value.native_date() + 978_307_200.0 != 0.0).then(|| Stamp {
        date: mirror(value),
        origin: Origin::Landed,
    })
}
fn baseline(ms: i64, rebased: bool) -> Option<Stamp> {
    (ms != 0).then(|| Stamp {
        date: mirror(LocalTimestamp::from_unix_milliseconds(ms)),
        origin: if rebased {
            Origin::Rebaselined { wire_stamp: ms }
        } else {
            Origin::Reconciled { wire_stamp: ms }
        },
    })
}

/// Landed units override individually after Unix-epoch suppression. Missing
/// units read the rebaselined envelope, falling back to reconciled only when the
/// former is absent. A present malformed/wrong-kind/empty new envelope must not
/// resurrect an older unit. Decode failure here means no effective stamp; the
/// Store still retains/disposes the original evidence under its separate rules.
pub fn effective(
    current: Option<&Landed>,
    rebaselined: Option<&[u8]>,
    reconciled: Option<&[u8]>,
) -> Effective {
    let mut result = Effective {
        content: current.and_then(|v| landed(v.content)),
        target: current.and_then(|v| landed(v.target)),
    };
    if result.content.is_some() && result.target.is_some() {
        return result;
    }
    if let Some(bytes) = rebaselined.or(reconciled)
        && let Ok(envelope) = PhiEntity::decode(bytes)
        && let Some(EntityKind::UrlRule(rule)) = envelope.kind
    {
        if result.content.is_none() {
            result.content = baseline(wire::value(&rule.host).updated_at_ms, rebaselined.is_some());
        }
        if result.target.is_none() {
            result.target = baseline(
                wire::value(&rule.target_space_uuid).updated_at_ms,
                rebaselined.is_some(),
            );
        }
    }
    result
}
