//! Durable desired scope and conditional cancellation. Local receipts and remote
//! decision records retain intent; physical conversion has its own transaction.
use super::*;
use phi_core::{
    ids::Generation,
    pins::{
        Scope,
        scope::{CancelScope, ChangeScope, scope_from_number, scope_number},
    },
};

#[path = "data_pin_scope_follower.rs"]
pub mod follower;
pub use super::scope_conversion::repair::decision::Recorded as RecordedRepairDecision;
pub use super::scope_conversion::repair::{
    Completed as RepairCompletion, Inspection as RepairInspection,
};

#[path = "data_pin_scope_input.rs"]
pub(super) mod input;
#[path = "data_pin_scope_unknown_kind.rs"]
pub(super) mod unknown_kind;

#[path = "data_pin_repair_scope.rs"]
pub(crate) mod physical_repair;
#[path = "data_pin_scope_remote.rs"]
pub(super) mod remote;

/// SQL: a hidden Space still holds a Pin row, live or dormant. Such a Space
/// holds the conversion, because converting would copy hidden data into
/// another scope; its purge removes the rows and ends the hold. A hidden Space
/// without a Pin row (every Space that this device deleted, whose deletion
/// removed its rows, and a Space hidden by an account tombstone that held no
/// Pin) holds nothing: the conversion leaves it out of its inventory, as it
/// will after the purge. The gate and the wait category share this text.
pub(super) const HIDDEN_SPACE_WITH_PINS: &str = "EXISTS(SELECT 1 FROM spaces s JOIN tab_rows t ON t.row_kind=3 AND t.pin_owner_kind=2 AND t.pin_owner_id=s.local_id WHERE s.visibility<>0)";

#[derive(Clone, Copy)]
pub(super) struct View {
    revision: i64,
    sequence: i64,
}
impl View {
    pub(super) fn committed(db: &Connection) -> Result<Self, Error> {
        let (revision, sequence) = header(db)?;
        Ok(Self { revision, sequence })
    }
    pub(super) fn landing(db: &Connection, revision: i64) -> Result<Self, Error> {
        let head = Self::committed(db)?;
        if revision == head.revision {
            return Ok(head);
        }
        if db.is_autocommit() || head.revision.checked_add(1) != Some(revision) {
            return Err(Error::InvalidData);
        }
        Ok(Self {
            revision,
            sequence: head.sequence.checked_add(1).ok_or(Error::Exhausted)?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Pending {
    pub operation: OperationId,
    pub revision: StoreRevision,
    pub intent: ChangeScope,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct State {
    pub actual: Scope,
    pub desired: Scope,
    pub generation: Generation,
    pub desired_revision: StoreRevision,
    pub pending: Option<Pending>,
}
impl Store<'_, '_> {
    pub fn inspect_pin_scope(&self, token: MountToken) -> Result<Option<State>, Error> {
        self.ready(token)?;
        let tx = self.db.unchecked_transaction()?;
        let state = state(&tx)?;
        tx.commit()?;
        Ok(state)
    }
}
pub(super) fn state(db: &Connection) -> Result<Option<State>, Error> {
    state_in_view(db, View::committed(db)?)
}
pub(super) fn state_in_view(db: &Connection, view: View) -> Result<Option<State>, Error> {
    type Fields = (i64, i64, i64, i64, Option<Vec<u8>>);
    let row:Option<Fields>=db.query_row("SELECT actual_pin_scope,desired_pin_scope,scope_generation,desired_revision,pending_scope_operation FROM data_settings WHERE singleton=1",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?))).optional()?;
    let Some((actual, desired, generation, revision, operation)) = row else {
        return Ok(None);
    };
    let decode = |v| {
        u8::try_from(v)
            .ok()
            .and_then(scope_from_number)
            .ok_or(Error::InvalidData)
    };
    let actual = decode(actual)?;
    let desired = decode(desired)?;
    let generation = Generation::new(generation).map_err(|_| Error::InvalidData)?;
    let desired_revision = StoreRevision::new(revision).map_err(|_| Error::InvalidData)?;
    if revision > view.revision {
        return Err(Error::InvalidData);
    }
    let pending = if let Some(operation) = operation {
        let operation =
            OperationId::from_bytes(operation.try_into().map_err(|_| Error::InvalidData)?);
        let decision = remote::decision(db, operation, view)?;
        let Pending {
            revision, intent, ..
        } = decision.pending;
        if revision.get() < 1
            || revision != desired_revision
            || intent.source != actual
            || intent.target != desired
            || intent.generation != generation
            || actual == desired
        {
            return Err(Error::InvalidData);
        }
        Some(Pending {
            operation,
            revision,
            intent,
        })
    } else {
        if actual != desired {
            return Err(Error::UnsupportedState);
        }
        None
    };
    Ok(Some(State {
        actual,
        desired,
        generation,
        desired_revision,
        pending,
    }))
}
/// The stored scope state, or the native default of a store without a
/// register: Profile scope at generation zero.
pub(super) fn current(db: &Connection) -> Result<State, Error> {
    Ok(state(db)?.unwrap_or(State {
        actual: Scope::Profile,
        desired: Scope::Profile,
        generation: Generation::new(0).map_err(|_| Error::InvalidData)?,
        desired_revision: StoreRevision::new(0).map_err(|_| Error::InvalidData)?,
        pending: None,
    }))
}
pub(super) struct Plan {
    before: State,
    pub intent: ChangeScope,
    value: wire::SettingValue,
}
fn planned(
    db: &Connection,
    before: State,
    intent: ChangeScope,
) -> Result<Result<Option<Planned>, Rejection>, Error> {
    if intent.target == before.actual
        && before.pending.is_some()
        && before.generation.get() == i64::MAX
    {
        return Err(Error::Exhausted);
    }
    let value = settings::pin_scope::value(db, intent.target)?;
    let floor = value.updated_at_ms;
    Ok(Ok(Some(Planned {
        mutation: Mutation::ChangePinScope(Box::new(Plan {
            before,
            intent,
            value,
        })),
        overwritten: Some(floor),
    })))
}
pub(super) fn plan_change(
    db: &Connection,
    intent: &ChangeScope,
) -> Result<Result<Option<Planned>, Rejection>, Error> {
    let before = current(db)?;
    if intent.source != before.actual || intent.generation != before.generation {
        return Ok(Err(Rejection::StaleScope));
    }
    if intent.target == before.desired
        && before.pending.as_ref().is_none_or(|p| p.intent == *intent)
    {
        return Ok(Ok(None));
    }
    for (table, id) in [
        (
            "profiles",
            intent
                .preferred_profile
                .as_ref()
                .map(LocalProfileId::as_str),
        ),
        (
            "spaces",
            intent.preferred_space.as_ref().map(LocalSpaceId::as_str),
        ),
    ] {
        if let Some(id) = id
            && !db.query_row(
                &format!("SELECT EXISTS(SELECT 1 FROM {table} WHERE local_id=?)"),
                [id],
                |r| r.get::<_, bool>(0),
            )?
        {
            return Ok(Err(Rejection::NotFound));
        }
    }
    if let Some(profile) = &intent.preferred_profile
        && !db.query_row(
            "SELECT EXISTS(SELECT 1 FROM profiles WHERE local_id=? AND availability=0)",
            [profile.as_str()],
            |r| r.get::<_, bool>(0),
        )?
    {
        return Ok(Err(Rejection::UnavailableOwner));
    }
    if let Some(space) = &intent.preferred_space
        && !space_deletion::writable(db, space.as_str())?
    {
        return Ok(Err(Rejection::UnavailableOwner));
    }
    planned(db, before, intent.clone())
}
pub(super) fn plan_cancel(
    db: &Connection,
    cancel: &CancelScope,
) -> Result<Result<Option<Planned>, Rejection>, Error> {
    let before = current(db)?;
    if before
        .pending
        .as_ref()
        .is_none_or(|p| p.operation != cancel.transition || p.revision != cancel.desired_revision)
    {
        return Ok(Err(Rejection::StaleRevision));
    }
    let intent = ChangeScope {
        source: before.actual,
        target: before.actual,
        generation: before.generation,
        preferred_profile: None,
        preferred_space: None,
    };
    planned(db, before, intent)
}
pub(super) fn apply(
    db: &Connection,
    plan: &Plan,
    request: &Request,
    stamp: Option<i64>,
    revision: i64,
) -> Result<(), Error> {
    if current(db)? != plan.before {
        return Err(Error::RecoveryRequired);
    }
    let pending = plan.intent.source != plan.intent.target;
    let generation = plan
        .before
        .generation
        .get()
        .checked_add(i64::from(!pending))
        .ok_or(Error::Exhausted)?;
    let mut value = plan.value.clone();
    value.updated_at_ms = stamp.filter(|v| *v > 0).ok_or(Error::InvalidData)?;
    settings::pin_scope::write(db, &value, revision)?;
    db.execute("INSERT INTO data_settings(singleton,actual_pin_scope,desired_pin_scope,scope_generation,desired_revision,pending_scope_operation) VALUES(1,?,?,?,?,?) ON CONFLICT(singleton) DO UPDATE SET desired_pin_scope=excluded.desired_pin_scope,scope_generation=excluded.scope_generation,desired_revision=excluded.desired_revision,pending_scope_operation=excluded.pending_scope_operation",params![scope_number(plan.intent.source),scope_number(plan.intent.target),generation,revision,pending.then_some(request.operation.as_bytes().as_slice())])?;
    Ok(())
}
/// M5 slice S6c (the implementer's design, the coordinator's ruling I6): a
/// local replace ("use the account's data") drops this device's pending Pin
/// scope choice locally, in the replace's transaction. The register returns to
/// the actual scope with the next generation, as a cancellation leaves it, but
/// no setting is stamped and nothing is published: the Pin scope setting
/// becomes a derived seed of the actual scope, and the account's register
/// arrives with the account's data. Returns whether a choice was pending.
pub(super) fn drop_pending_for_replace(db: &Connection, revision: i64) -> Result<bool, Error> {
    let Some(before) = state(db)? else {
        return Ok(false);
    };
    if before.pending.is_none() {
        return Ok(false);
    }
    let generation = before
        .generation
        .get()
        .checked_add(1)
        .ok_or(Error::Exhausted)?;
    if db.execute("UPDATE data_settings SET desired_pin_scope=actual_pin_scope,scope_generation=?,desired_revision=?,pending_scope_operation=NULL WHERE singleton=1 AND pending_scope_operation IS NOT NULL",params![generation,revision])? != 1 {
        return Err(Error::RecoveryRequired);
    }
    settings::pin_scope::reseed(db, before.actual, revision)?;
    Ok(true)
}
