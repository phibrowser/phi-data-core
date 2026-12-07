//! Per-unit rule-transfer decisions, made after landing updates and before
//! source deletion. This is not proof of partner eligibility, source stability,
//! deletion authority, or a new logical timestamp.
use crate::timestamp::{LocalTimestamp, NATIVE_DISTANT_PAST};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Unit {
    pub source: Option<LocalTimestamp>,
    pub row: Option<LocalTimestamp>,
    pub account: Option<LocalTimestamp>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Decision {
    pub content: bool,
    pub target: bool,
}
impl Decision {
    pub fn written(self) -> u8 {
        u8::from(self.content) + u8::from(self.target)
    }
    pub fn content_superseded(self) -> bool {
        !self.content
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    /// Native's finite distantPast can make absence win against two older
    /// present dates. That cannot prove a source edit. Park the entire transfer
    /// and linked deletion with its evidence; never write an unstamped unit.
    MissingWinningStamp,
}

fn native(value: Option<LocalTimestamp>) -> f64 {
    value
        .map(|v| v.native_date())
        .unwrap_or(NATIVE_DISTANT_PAST)
}
fn wins(unit: Unit) -> Result<bool, Error> {
    let wins = native(unit.source) > native(unit.row).max(native(unit.account));
    if wins && unit.source.is_none() {
        return Err(Error::MissingWinningStamp);
    }
    Ok(wins)
}

/// Strictly newer units win; ties do not. Both the current row and effective
/// account date protect the target, including earlier same-page transfers.
/// None `target` means its local destination did not resolve and skips that
/// entire unit. Rank is never compared or transferred. The executor sets pending
/// intent only after a positive actual write count, using the retained source
/// stamp rather than wall-clock now.
/// Either missing-winning-stamp error refuses both units before any mutation.
pub fn decide(content: Unit, target: Option<Unit>) -> Result<Decision, Error> {
    Ok(Decision {
        content: wins(content)?,
        target: target.map(wins).transpose()?.unwrap_or(false),
    })
}
