//! Profile tombstone decisions, independent of native execution and persistence.
//! These values are plans, never host-effect permissions. Store must bind each
//! native result to its durable deletion intent, exact incarnation and receipt.

pub const DEFER_LIMIT_MS: i64 = 2 * 60 * 60 * 1000;
pub const NATIVE_REFUSAL_LIMIT: u64 = 3;
pub const COMMIT_REFUSAL_LIMIT: u64 = 3;
pub const RETENTION_MS: i64 = 30 * 24 * 60 * 60 * 1000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Space {
    Unmapped,
    Unknown,
    Live,
    PendingDeletion,
    Hidden,
}
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Blockers {
    pub is_default: bool,
    pub persistent_agent: bool,
    pub running_agent: bool,
    pub importing: bool,
    pub spaces: Vec<Space>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Local {
    Unmapped,
    /// A complete fresh native observation proved the bound incarnation absent.
    Absent,
    Present(Blockers),
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LocalIntent {
    None,
    /// Includes unknown native outcomes, not only a running transport callback.
    InFlight,
    /// Requires confirmed native deletion. A saved intent alone is insufficient.
    Completed,
}
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Cursor {
    pub id: Option<String>,
    pub version: i64,
    pub server: bool,
    pub pending_apply: bool,
    pub pending_projection: bool,
    pub deleted: Option<i64>,
    pub purged: Option<i64>,
    pub first_deferred: Option<i64>,
    pub deleted_before_publish: Option<bool>,
    pub pending_delete: bool,
    pub pending_tombstone: bool,
    pub delete_rejections: u64,
    pub defer_rounds: u64,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    Ignore,
    Defer,
    Undelete,
    Delete,
    Finalize { cleanup: bool, finish_intent: bool },
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Plan {
    pub cursor: Cursor,
    pub action: Action,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeResult {
    Deleted,
    NotDeleted,
    Unknown,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidInput,
    Exhausted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LocalPresence {
    /// Includes in-flight deletion and failed/abandoned native enumeration.
    Unknown,
    Present,
    /// The owner must establish absence of the bound physical incarnation.
    Absent,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocalPlan {
    pub cursor: Cursor,
    pub cleanup: bool,
    pub finish: bool,
    pub write: bool,
}
/// Reconcile an existing local deletion intent. The Store must compose cleanup,
/// cursor persistence and the terminal receipt atomically; this grants no native
/// dispatch or authority from a previously saved completion.
pub fn reconcile_local(
    mut cursor: Cursor,
    presence: LocalPresence,
    drained_full_replay: bool,
    now: i64,
) -> Result<LocalPlan, Error> {
    valid(&cursor, now)?;
    let mut finish = false;
    let mut write = false;
    if presence == LocalPresence::Present {
        finish = true;
    } else if presence == LocalPresence::Absent {
        if cursor.deleted.is_some() || cursor.purged.is_some() {
            finish = true;
        } else if cursor.pending_tombstone {
            cursor.pending_tombstone = false;
            cursor.first_deferred = None;
            cursor.deleted = Some(now);
            write = true;
            finish = true;
        } else if cursor.id.is_some() && cursor.version > 0 {
            if !cursor.pending_delete {
                cursor.pending_delete = true;
                cursor.pending_apply = false;
                cursor.pending_projection = false;
                cursor.pending_tombstone = false;
                write = true;
            }
        } else if drained_full_replay {
            cursor.deleted = Some(now);
            cursor.deleted_before_publish = Some(true);
            write = true;
            finish = true;
        }
    }
    Ok(LocalPlan {
        cursor,
        cleanup: presence == LocalPresence::Absent,
        finish,
        write,
    })
}

/// Legacy survivor policy. Physical deletion still requires the Store's current
/// incarnation/receipt checks; timestamps alone never authorize a native effect.
pub fn retry_surviving_local(
    mut cursor: Cursor,
    mapped_present: bool,
    created_at_ms: Option<i64>,
) -> Result<Option<Cursor>, Error> {
    valid(&cursor, 0)?;
    if created_at_ms.is_some_and(|v| v < 0) {
        return Err(Error::InvalidInput);
    }
    let Some(deleted) = cursor.deleted else {
        return Ok(None);
    };
    if !mapped_present
        || cursor.purged.is_some()
        || cursor.pending_tombstone
        || cursor.deleted_before_publish == Some(true)
        || created_at_ms.is_some_and(|t| t > 0 && t >= deleted)
    {
        return Ok(None);
    }
    cursor.deleted = None;
    cursor.pending_tombstone = true;
    cursor.defer_rounds = 0;
    cursor.first_deferred = None;
    Ok(Some(cursor))
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DeleteCommit {
    Accepted { id: String, version: i64 },
    Invalid,
    Conflict,
    Rejected,
}
/// Apply an already validated exact tombstone response. Receipt ownership,
/// response freshness and once-only counting belong to the Store transaction.
pub fn delete_commit(mut cursor: Cursor, result: DeleteCommit, now: i64) -> Result<Cursor, Error> {
    valid(&cursor, now)?;
    match result {
        DeleteCommit::Accepted { id, version } => {
            if version < 0 {
                return Err(Error::InvalidInput);
            }
            if !id.is_empty() {
                cursor.id = Some(id);
            }
            cursor.version = version;
            cursor.pending_delete = false;
            cursor.delete_rejections = 0;
            cursor.pending_projection = false;
            cursor.deleted_before_publish = None;
            cursor.deleted = Some(now);
        }
        DeleteCommit::Invalid => {
            cursor.delete_rejections = cursor
                .delete_rejections
                .checked_add(1)
                .ok_or(Error::Exhausted)?;
            if cursor.delete_rejections >= COMMIT_REFUSAL_LIMIT {
                cursor.pending_delete = false;
                cursor.pending_projection = false;
                cursor.deleted = Some(now);
            }
        }
        DeleteCommit::Conflict | DeleteCommit::Rejected => {}
    }
    Ok(cursor)
}

/// Keep the server identity and deletion-before-publication guard after strict
/// 30-day retention. Pending deletion/decision never purges by elapsed time.
pub fn purge_deleted(cursor: Cursor, now: i64) -> Result<Option<Cursor>, Error> {
    valid(&cursor, now)?;
    let Some(deleted) = cursor.deleted else {
        return Ok(None);
    };
    if cursor.purged.is_some()
        || cursor.pending_delete
        || cursor.pending_tombstone
        || now.saturating_sub(deleted) <= RETENTION_MS
    {
        return Ok(None);
    }
    Ok(Some(Cursor {
        id: cursor.id,
        version: cursor.version,
        deleted: Some(deleted),
        deleted_before_publish: cursor.deleted_before_publish,
        purged: Some(now),
        ..Default::default()
    }))
}
fn valid(cursor: &Cursor, now: i64) -> Result<(), Error> {
    if cursor.version < 0
        || now < 0
        || [cursor.deleted, cursor.purged, cursor.first_deferred]
            .into_iter()
            .flatten()
            .any(|t| t < 0)
    {
        return Err(Error::InvalidInput);
    }
    Ok(())
}
fn decision(blockers: &Blockers) -> Action {
    if blockers.is_default || blockers.persistent_agent {
        return Action::Undelete;
    }
    let mut defer = blockers.running_agent || blockers.importing;
    for space in &blockers.spaces {
        match space {
            Space::Unmapped | Space::Unknown | Space::Live => return Action::Undelete,
            Space::PendingDeletion => defer = true,
            Space::Hidden => {}
        }
    }
    if defer { Action::Defer } else { Action::Delete }
}
fn undelete(mut cursor: Cursor) -> Plan {
    cursor.first_deferred = None;
    cursor.server = false;
    cursor.deleted_before_publish = None;
    cursor.deleted = None;
    cursor.purged = None;
    cursor.pending_delete = false;
    cursor.delete_rejections = 0;
    cursor.pending_tombstone = false;
    cursor.defer_rounds = 0;
    Plan {
        cursor,
        action: Action::Undelete,
    }
}
fn finalize(mut cursor: Cursor, cleanup: bool, finish_intent: bool, now: i64) -> Plan {
    cursor.deleted.get_or_insert(now);
    cursor.first_deferred = None;
    cursor.pending_delete = false;
    cursor.delete_rejections = 0;
    cursor.pending_tombstone = false;
    cursor.defer_rounds = 0;
    cursor.pending_projection = false;
    Plan {
        cursor,
        action: Action::Finalize {
            cleanup,
            finish_intent,
        },
    }
}
pub fn tombstone(
    mut cursor: Cursor,
    id: &str,
    version: i64,
    local: Local,
    intent: LocalIntent,
    now: i64,
) -> Result<Plan, Error> {
    valid(&cursor, now)?;
    if version < 0 {
        return Err(Error::InvalidInput);
    }
    if cursor.id.is_some()
        && cursor.deleted.is_none()
        && cursor.purged.is_none()
        && cursor.version > version
    {
        return Ok(Plan {
            cursor,
            action: Action::Ignore,
        });
    }
    if !id.is_empty() {
        cursor.id = Some(id.to_owned());
    }
    cursor.version = cursor.version.max(version);
    cursor.pending_apply = false;
    if intent == LocalIntent::InFlight {
        cursor.pending_tombstone = true;
        return Ok(Plan {
            cursor,
            action: Action::Defer,
        });
    }
    if cursor.deleted.is_some() || intent == LocalIntent::Completed {
        return Ok(finalize(
            cursor,
            false,
            intent == LocalIntent::Completed,
            now,
        ));
    }
    let blockers = match local {
        Local::Unmapped => return Ok(finalize(cursor, false, false, now)),
        Local::Absent => return Ok(finalize(cursor, true, false, now)),
        Local::Present(b) => b,
    };
    match decision(&blockers) {
        Action::Undelete => Ok(undelete(cursor)),
        Action::Defer => {
            let first = *cursor.first_deferred.get_or_insert(now);
            // Nonnegative validated timestamps make subtraction safe. A wall
            // clock regression preserves the original deferral start.
            if now >= first && now - first >= DEFER_LIMIT_MS {
                return Ok(undelete(cursor));
            }
            cursor.pending_tombstone = true;
            Ok(Plan {
                cursor,
                action: Action::Defer,
            })
        }
        _ => Ok(Plan {
            cursor,
            action: Action::Delete,
        }),
    }
}
pub fn native_result(mut cursor: Cursor, result: NativeResult, now: i64) -> Result<Plan, Error> {
    valid(&cursor, now)?;
    match result {
        NativeResult::Deleted => Ok(finalize(cursor, true, false, now)),
        NativeResult::NotDeleted => {
            cursor.defer_rounds = cursor.defer_rounds.checked_add(1).ok_or(Error::Exhausted)?;
            if cursor.defer_rounds >= NATIVE_REFUSAL_LIMIT {
                Ok(undelete(cursor))
            } else {
                cursor.pending_tombstone = true;
                Ok(Plan {
                    cursor,
                    action: Action::Defer,
                })
            }
        }
        NativeResult::Unknown => {
            cursor.pending_tombstone = true;
            Ok(Plan {
                cursor,
                action: Action::Defer,
            })
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LiveAction {
    /// Harvest the association; a local deletion dominates rename or create.
    LocalDeletion,
    Ignore,
    Merge,
    /// Only a strictly newer live version crosses a terminal deletion. The
    /// Store must disposition any old mapping/incarnation before materializing.
    NewIncarnation,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LivePlan {
    pub cursor: Cursor,
    pub action: LiveAction,
}
/// The pinned live-arrival deletion prelude. Equal-version contradictions and
/// incoming identity validation belong to the caller, before invoking this plan.
pub fn live(
    mut cursor: Cursor,
    id: &str,
    version: i64,
    local_intent: bool,
) -> Result<LivePlan, Error> {
    valid(&cursor, 0)?;
    if version < 0 {
        return Err(Error::InvalidInput);
    }
    if cursor.pending_delete || local_intent || cursor.deleted_before_publish == Some(true) {
        if !id.is_empty() {
            cursor.id = Some(id.to_owned());
        }
        cursor.version = cursor.version.max(version);
        cursor.pending_apply = false;
        if !local_intent && cursor.deleted_before_publish == Some(true) {
            cursor.pending_delete = true;
        }
        return Ok(LivePlan {
            cursor,
            action: LiveAction::LocalDeletion,
        });
    }
    if cursor.pending_tombstone {
        if version <= cursor.version {
            cursor.pending_apply = false;
            return Ok(LivePlan {
                cursor,
                action: LiveAction::Ignore,
            });
        }
        cursor.pending_tombstone = false;
        cursor.defer_rounds = 0;
    }
    if cursor.deleted.is_some() || cursor.purged.is_some() {
        if version <= cursor.version {
            cursor.pending_apply = false;
            return Ok(LivePlan {
                cursor,
                action: LiveAction::Ignore,
            });
        }
        return Ok(LivePlan {
            cursor: Cursor::default(),
            action: LiveAction::NewIncarnation,
        });
    }
    Ok(LivePlan {
        cursor,
        action: LiveAction::Merge,
    })
}
