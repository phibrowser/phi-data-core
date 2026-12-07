//! Source-stability and acknowledged-projection comparisons. These are pure
//! gates, not permission to clear a flag or delete a row after another await.
use super::{Content, convergence::MAX_INPUT_BYTES};
use crate::{
    ids::LocalSpaceId,
    text,
    timestamp::{LocalTimestamp, MillisecondRounding},
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Row {
    pub content: Content,
    pub target: LocalSpaceId,
    pub content_date: Option<LocalTimestamp>,
    pub target_date: Option<LocalTimestamp>,
    pub order: i64,
    pub deleted: bool,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Projection {
    pub content: Content,
    pub target: Option<LocalSpaceId>,
    pub content_date: Option<LocalTimestamp>,
    pub target_date: Option<LocalTimestamp>,
    pub order: Option<i64>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Limit,
    DateRange,
    TargetAlias,
}

fn size(content: &Content, target: Option<&LocalSpaceId>) -> Result<(), Error> {
    let bytes = content
        .host
        .len()
        .checked_add(content.path.as_ref().map_or(0, String::len))
        .and_then(|n| n.checked_add(target.map_or(0, |s| s.as_str().len())))
        .ok_or(Error::Limit)?;
    if bytes > MAX_INPUT_BYTES {
        Err(Error::Limit)
    } else {
        Ok(())
    }
}
fn native(date: LocalTimestamp) -> LocalTimestamp {
    LocalTimestamp::from_apple_reference_bits(date.native_date().to_bits())
        .expect("validated finite date")
}
fn millis(date: Option<LocalTimestamp>) -> Result<Option<i64>, Error> {
    date.map(|d| {
        native(d)
            .to_wire_milliseconds(MillisecondRounding::NearestTiesAwayFromZero)
            .map_err(|_| Error::DateRange)
    })
    .transpose()
}
fn content_equal(a: &Content, b: &Content) -> bool {
    text::content_equal(&a.host, &b.host)
        && a.ask == b.ask
        && match (&a.path, &b.path) {
            (None, None) => true,
            (Some(a), Some(b)) => text::content_equal(a, b),
            _ => false,
        }
}
fn target_equal(a: Option<&LocalSpaceId>, b: Option<&LocalSpaceId>) -> Result<bool, Error> {
    match (a, b) {
        (Some(a), Some(b)) if a != b && text::content_equal(a.as_str(), b.as_str()) => {
            Err(Error::TargetAlias)
        }
        (Some(a), Some(b)) => Ok(a == b),
        _ => Ok(false),
    }
}

/// Native-normalized read-only comparison projection. Date mirrors are never
/// replacements for the original stored representation or logical edit stamp.
pub fn clearing_projection(row: &Row) -> Result<Projection, Error> {
    size(&row.content, Some(&row.target))?;
    let content = row.content.normalized();
    size(&content, Some(&row.target))?;
    Ok(Projection {
        content,
        target: Some(row.target.clone()),
        content_date: row.content_date.map(native),
        target_date: row.target_date.map(native),
        order: Some(row.order),
    })
}

/// The confirmed target and order must both be known. Compare every current
/// unit at native millisecond precision, preserving absence. This helper does
/// not establish a live ACK, row liveness, exact receipt identity or transaction.
pub fn clearing_matches(row: &Projection, confirmed: &Projection) -> Result<bool, Error> {
    size(&row.content, row.target.as_ref())?;
    size(&confirmed.content, confirmed.target.as_ref())?;
    if !content_equal(&row.content, &confirmed.content)
        || millis(row.content_date)? != millis(confirmed.content_date)?
    {
        return Ok(false);
    }
    if !target_equal(row.target.as_ref(), confirmed.target.as_ref())?
        || millis(row.target_date)? != millis(confirmed.target_date)?
    {
        return Ok(false);
    }
    Ok(confirmed.order.is_some() && row.order == confirmed.order)
}

fn not_newer(row: Option<LocalTimestamp>, source: Option<LocalTimestamp>) -> Result<bool, Error> {
    let Some(row) = millis(row)? else {
        return Ok(true);
    };
    // Native compares an absent source with Int64.min. A real row stamp at
    // that exact floor must not prove that an undated capture stayed unchanged.
    let Some(source) = millis(source)? else {
        return Ok(false);
    };
    Ok(row <= source)
}

/// Reread immediately before transfer/deletion. Missing/deleted/changed source
/// means park both operations. A range/identity error grants no destructive
/// authority either. The caller retains all original evidence for recovery.
pub fn source_unchanged(row: Option<&Row>, source: &Projection) -> Result<bool, Error> {
    let Some(row) = row.filter(|r| !r.deleted) else {
        return Ok(false);
    };
    size(&row.content, Some(&row.target))?;
    size(&source.content, source.target.as_ref())?;
    let a = row.content.normalized();
    let b = source.content.normalized();
    size(&a, Some(&row.target))?;
    size(&b, source.target.as_ref())?;
    if !content_equal(&a, &b) || !target_equal(Some(&row.target), source.target.as_ref())? {
        return Ok(false);
    }
    Ok(not_newer(row.content_date, source.content_date)?
        && not_newer(row.target_date, source.target_date)?)
}
