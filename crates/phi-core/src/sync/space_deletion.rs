//! Frozen Space deletion policy. Plans do not grant host effects: Store binds
//! hide receipts, current mappings and exact publication responses separately.
use std::collections::BTreeSet;

pub const RETENTION_MS: i64 = 30 * 24 * 60 * 60 * 1000;
pub const COMMIT_REFUSAL_LIMIT: u64 = 3;
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Cursor {
    pub id: Option<String>,
    pub version: i64,
    pub server: Option<Vec<u8>>,
    pub reconciled: Option<Vec<u8>>,
    pub pending_apply: Option<Vec<u8>>,
    pub pending_projection: Option<Vec<u8>>,
    pub held_global: Option<String>,
    pub held_local: Option<String>,
    pub pending_delete: bool,
    pub pending_tombstone: bool,
    pub delete_rejections: u64,
    pub hidden: bool,
    pub deleted: Option<i64>,
    pub purged: Option<i64>,
    pub refused: Option<i64>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Tombstone {
    /// Empty only for legacy parked work that had no harvested association.
    /// New network arrivals require nonempty identities in the protocol layer.
    pub id: String,
    pub version: i64,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Local {
    Unmapped,
    /// A mapped row exists, but import/window eligibility has not been observed.
    Unobserved,
    Present {
        importing: bool,
        last_default: bool,
    },
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    Ignore,
    AlreadyDeleted,
    Defer,
    Hide,
    Finalize,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Plan {
    pub cursor: Cursor,
    pub action: Action,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HideResult {
    Hidden,
    NotHidden,
    /// Uncertainty never grants soft-delete completion or another dispatch.
    Unknown,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidInput,
    Exhausted,
}
fn valid(c: &Cursor, now: i64) -> Result<(), Error> {
    if now < 0
        || c.version < 0
        || c.id.as_ref().is_some_and(String::is_empty)
        || c.deleted.is_some_and(|v| v < 0)
        || c.purged.is_some_and(|v| v < 0)
        || c.refused.is_some_and(|v| v < 0)
    {
        return Err(Error::InvalidInput);
    }
    Ok(())
}
fn finalize(mut c: Cursor, incoming: &Tombstone, now: i64) -> Plan {
    c.hidden = true;
    c.deleted = Some(now);
    c.pending_tombstone = false;
    c.pending_delete = false;
    c.delete_rejections = 0;
    c.pending_apply = None;
    c.pending_projection = None;
    c.held_global = None;
    c.held_local = None;
    if !incoming.id.is_empty() {
        c.id = Some(incoming.id.clone());
    }
    c.version = c.version.max(incoming.version);
    Plan {
        cursor: c,
        action: Action::Finalize,
    }
}
/// Decide before host work. Deferred native policy deliberately does not harvest
/// the incoming server association. Store must retain the exact raw tombstone
/// independently, including a first-arrival tombstone with no live baseline.
pub fn tombstone(
    mut c: Cursor,
    incoming: &Tombstone,
    local: Local,
    now: i64,
) -> Result<Plan, Error> {
    valid(&c, now)?;
    if incoming.version < 0 {
        return Err(Error::InvalidInput);
    }
    let action = if c.id.is_some()
        && c.deleted.is_none()
        && c.purged.is_none()
        && c.version > incoming.version
    {
        Action::Ignore
    } else if c.deleted.is_some() {
        c.pending_tombstone = false;
        Action::AlreadyDeleted
    } else {
        match local {
            Local::Unmapped => return Ok(finalize(c, incoming, now)),
            Local::Unobserved
            | Local::Present {
                importing: true, ..
            }
            | Local::Present {
                last_default: true, ..
            } => {
                c.pending_tombstone = true;
                Action::Defer
            }
            Local::Present { .. } => Action::Hide,
        }
    };
    Ok(Plan { cursor: c, action })
}
/// Only an exact receipt may select Hidden. An uncertain transport callback is
/// Unknown and must remain owned by the original durable effect.
pub fn finish_hide(
    mut c: Cursor,
    incoming: &Tombstone,
    outcome: HideResult,
    now: i64,
) -> Result<Plan, Error> {
    valid(&c, now)?;
    if incoming.version < 0 {
        return Err(Error::InvalidInput);
    }
    let plan = tombstone(c.clone(), incoming, Local::Unmapped, now)?;
    if plan.action != Action::Finalize {
        return Ok(plan);
    }
    match outcome {
        HideResult::Hidden => Ok(plan),
        HideResult::NotHidden | HideResult::Unknown => {
            c.pending_tombstone = true;
            Ok(Plan {
                cursor: c,
                action: Action::Defer,
            })
        }
    }
}
/// Mark an existing published Space's local intent. Row/cascade ownership,
/// unpublished deletion and physical window work are Store responsibilities.
pub fn record_local(c: &mut Cursor) -> Result<bool, Error> {
    valid(c, 0)?;
    if c.id.is_some() && c.deleted.is_none() && !c.hidden && !c.pending_delete {
        c.pending_delete = true;
        Ok(true)
    } else {
        Ok(false)
    }
}
pub struct LiveArrival<'a> {
    pub id: &'a str,
    pub version: i64,
    pub body: &'a [u8],
    pub locally_deleting: bool,
    pub from_server: bool,
    pub refused: bool,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LivePlan {
    pub cursor: Cursor,
    pub handled: bool,
    pub clear_unreadable: bool,
}
/// The pinned applySpaces early-return arm. An in-flight local cascade harvests
/// identity/version and parks server bytes for a possible failed cascade; a
/// committed deletion never rematerializes them. The accepted baseline survives.
pub fn live(mut c: Cursor, incoming: LiveArrival<'_>, now: i64) -> Result<LivePlan, Error> {
    valid(&c, now)?;
    if incoming.version < 0 {
        return Err(Error::InvalidInput);
    }
    let mut clear_unreadable = false;
    let handled = if incoming.refused {
        c.refused = Some(now);
        c.pending_apply = None;
        true
    } else if c.deleted.is_some() {
        c.pending_apply = None;
        true
    } else if c.pending_delete || incoming.locally_deleting {
        if !incoming.id.is_empty() {
            c.id = Some(incoming.id.into());
        }
        c.version = c.version.max(incoming.version);
        c.pending_apply = (incoming.locally_deleting && !c.pending_delete && incoming.from_server)
            .then(|| incoming.body.to_vec());
        clear_unreadable = true;
        true
    } else {
        false
    };
    Ok(LivePlan {
        cursor: c,
        handled,
        clear_unreadable,
    })
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Commit {
    Accepted { id: String, version: i64 },
    Conflict,
    Invalid,
    Rejected,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommitPlan {
    pub cursor: Cursor,
    pub tombstoned: bool,
}
fn complete_commit(c: &mut Cursor, now: i64) {
    c.pending_delete = false;
    c.reconciled = None;
    c.server = None;
    c.pending_projection = None;
    c.deleted = Some(now);
    c.hidden = true;
}
/// One validated immutable response. Store must prevent duplicated counting and
/// reconcile newer local changes against the sent snapshot for live responses.
pub fn commit(
    mut c: Cursor,
    outcome: Commit,
    deleted: bool,
    outgoing: Option<Vec<u8>>,
    now: i64,
) -> Result<CommitPlan, Error> {
    valid(&c, now)?;
    let mut tombstoned = false;
    match outcome {
        Commit::Accepted { id, version } => {
            if version < 0 {
                return Err(Error::InvalidInput);
            }
            if !id.is_empty() {
                c.id = Some(id)
            }
            c.version = version;
            if deleted {
                c.delete_rejections = 0;
                complete_commit(&mut c, now);
                tombstoned = true;
            } else if let Some(body) = outgoing {
                c.reconciled = Some(body.clone());
                c.server = Some(body);
                c.pending_projection = None;
                c.delete_rejections = 0;
            }
        }
        Commit::Invalid if deleted => {
            c.delete_rejections = c.delete_rejections.checked_add(1).ok_or(Error::Exhausted)?;
            if c.delete_rejections >= COMMIT_REFUSAL_LIMIT {
                complete_commit(&mut c, now);
                tombstoned = true;
            }
        }
        Commit::Invalid => {
            c.id = None;
            c.version = 0;
            c.server = None;
        }
        Commit::Conflict | Commit::Rejected => {}
    }
    Ok(CommitPlan {
        cursor: c,
        tombstoned,
    })
}
pub fn purge(c: Cursor, now: i64) -> Result<Option<Cursor>, Error> {
    valid(&c, now)?;
    let Some(deleted) = c.deleted else {
        return Ok(None);
    };
    if c.purged.is_some() || now.saturating_sub(deleted) <= RETENTION_MS {
        return Ok(None);
    }
    Ok(Some(Cursor {
        id: c.id,
        version: c.version,
        hidden: true,
        deleted: Some(deleted),
        purged: Some(now),
        ..Default::default()
    }))
}
pub fn retention_cascade(
    expired: &BTreeSet<String>,
    purged: &BTreeSet<String>,
    mapped: &BTreeSet<String>,
) -> Vec<String> {
    expired
        .union(&purged.intersection(mapped).cloned().collect())
        .cloned()
        .collect()
}
/// Timestamp protection is only an additional retry guard; it never proves
/// ownership of a row or authorizes deletion of a newer mapped incarnation.
pub fn retry_cascade(c: &Cursor, created: Option<i64>) -> Result<bool, Error> {
    valid(c, 0)?;
    if created.is_some_and(|v| v < 0) {
        return Err(Error::InvalidInput);
    }
    let deleted = c.deleted.ok_or(Error::InvalidInput)?;
    if c.purged.is_none() {
        return Err(Error::InvalidInput);
    }
    Ok(created.is_none_or(|v| v <= deleted))
}
