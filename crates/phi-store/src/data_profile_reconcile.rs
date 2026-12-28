//! A store follows the native Profiles of its device (owner decision of
//! 2026-11-19, `docs/m5-plan.md` open point 21). A complete, successful native
//! list is compared with the store's Profile rows in one transaction:
//!
//! - a native Profile that the store does not know is taken in as an
//!   ordinary row of this device that is not mapped yet; on a syncing store it
//!   enters the account by the existing rules for such a Profile, registration
//!   or pairing;
//! - an available row whose native Profile is not listed is marked absent
//!   (`availability=2`): its Spaces show as unavailable, and nothing is
//!   deleted, published or unmapped;
//! - an absent row whose native Profile is listed again is available again.
//!
//! The store also follows whether the host keeps a Profile on this device
//! only (`device_only` of the list; `docs/sync-design.md`, "Device-only
//! Profiles"), as the row's `scope`:
//!
//! - a listed device-only Profile that is taken in gets a device-only row;
//! - a listed row that is not in the account becomes device-only when the
//!   list marks it, and ordinary when the list no longer does;
//! - a mark on a row in the account (mapped) or on the `Default` Profile is
//!   refused: the row stays as it is, and the refusal is counted in
//!   [`Reconciled::refused`] only, with no status for the host. A follow
//!   never unmaps a Profile, and the `Default` Profile owns the default Space.
//!   The one place where the core unmaps a Profile that stays on the device
//!   is the user's command that takes it out of the account
//!   (`profile_deletion::removal`, ABI 1.71); the host marks the Profile after
//!   that command;
//! - a row that is leaving the account stays device-only while its tombstone
//!   is not settled, even when the list no longer marks it: the change waits,
//!   as a mark waits for an open registration. After that, a list without
//!   the mark makes it ordinary, and a syncing store registers it as a new
//!   account Profile.
//!
//! A mark waits, as the other changes do, while a Profile claim or
//! registration of sync is reserved and not finished: such a row may be about
//! to enter the account.
//!
//! A row under a deletion (`availability=1`) belongs to the deletion flow and
//! is left alone either way. A native Profile that a creation of the core has
//! made and not yet given its row is never taken in: the creation writes it.
//! The same basename is the same Profile (coordinator's choice, 2026-11-19);
//! the native list carries no incarnation.
//!
//! A native Profile that a replace of the device's data removed is not taken
//! in again, so nothing registers it, until the store has seen a complete
//! native list without its ID (the coordinator's choice of 2026-11-22, not the
//! owner's; `local_replace::native`). Such a list ends the hold in the same
//! transaction.
//!
//! The reconciliation writes nothing, and says why, while a pending cleanup,
//! an open pairing, a creation whose dispatch has no answer, or a round or a
//! Profile pass of sync holds the store's Profile set. A round or a pass
//! reconciles at its boundary, never between its steps.
use super::*;
use phi_core::ids::generate_taken_in_profile_guid;
use std::collections::{BTreeMap, BTreeSet};

/// What a reconciliation did.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Reconciled {
    /// Native Profiles that got a row, in local ID order.
    pub taken_in: Vec<LocalProfileId>,
    /// Rows marked absent, in local ID order.
    pub absent: Vec<LocalProfileId>,
    /// Absent rows that are available again, in local ID order.
    pub returned: Vec<LocalProfileId>,
    /// Native Profiles that a replace removed and that the list no longer
    /// names: their hold ended, and a later Profile of the same ID is taken
    /// in. In local ID order. No row changes for them.
    pub released: Vec<LocalProfileId>,
    /// Rows that became device-only, in local ID order. A device-only row
    /// that was taken in is listed in `taken_in` only.
    pub marked: Vec<LocalProfileId>,
    /// Device-only rows that became ordinary, in local ID order.
    pub unmarked: Vec<LocalProfileId>,
    /// How many listed device-only marks were refused: on a row in the
    /// account or on the `Default` Profile. Nothing is written for them.
    pub refused: usize,
}
impl Reconciled {
    pub fn is_empty(&self) -> bool {
        self.taken_in.is_empty()
            && self.absent.is_empty()
            && self.returned.is_empty()
            && self.released.is_empty()
            && self.marked.is_empty()
            && self.unmarked.is_empty()
    }
    /// Whether a Profile row changed.
    pub fn rows_changed(&self) -> bool {
        !(self.taken_in.is_empty()
            && self.absent.is_empty()
            && self.returned.is_empty()
            && self.marked.is_empty()
            && self.unmarked.is_empty())
    }
}

/// Whether a listed Profile is device-only by the list's mark, as the store
/// follows it: the mark counts unless it is refused (`refused`). A Profile
/// that is leaving the account (`profile_deletion::removal`) stays
/// device-only whatever the list says, until its tombstone is settled.
fn target(db: &Connection, profile: &pairing_review::NativeProfile) -> Result<bool, Error> {
    Ok((profile.device_only && !refused(db, &profile.id)?)
        || profile_deletion::removal::leaving(db)?.contains(profile.id.as_str()))
}

/// A mark that the store does not follow: on the `Default` Profile, which
/// owns the default Space, or on a row in the account.
fn refused(db: &Connection, id: &LocalProfileId) -> Result<bool, Error> {
    Ok(id.as_str() == "Default"
        || db.query_row(
            "SELECT EXISTS(SELECT 1 FROM profile_mappings WHERE local_id=?)",
            [id.as_str()],
            |r| r.get(0),
        )?)
}

/// Whether the list moves a device-only Profile: one that the store would
/// take in, or a device-only row that it would mark absent or available
/// again. A round's admission follows such a list first, as it follows a list
/// that names another set of the account's Profiles; the account's view alone
/// does not show these changes.
pub(in crate::data) fn moves_device_only(
    db: &Connection,
    native: &[pairing_review::NativeProfile],
) -> Result<bool, Error> {
    let planned = plan(db, native)?;
    if native
        .iter()
        .any(|p| p.device_only && planned.taken_in.contains(&p.id))
    {
        return Ok(true);
    }
    for id in planned.absent.iter().chain(&planned.returned) {
        if db.query_row(
            "SELECT scope=1 FROM profiles WHERE local_id=?",
            [id.as_str()],
            |r| r.get::<_, bool>(0),
        )? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The native Profiles of a list that take part in the account: the list
/// without the device-only ones, each as an ordinary entry. `None` when the
/// rows do not follow the list's marks yet: a reconciliation has to run
/// first. Every step of sync and pairing reads a native list through this.
pub(in crate::data) fn account_view(
    db: &Connection,
    native: &[pairing_review::NativeProfile],
) -> Result<Option<Vec<pairing_review::NativeProfile>>, Error> {
    let mut view = Vec::with_capacity(native.len());
    for profile in native {
        let device_only = target(db, profile)?;
        let scope: Option<i64> = db
            .query_row(
                "SELECT scope FROM profiles WHERE local_id=? AND availability<>1",
                [profile.id.as_str()],
                |r| r.get(0),
            )
            .optional()?;
        if scope.is_some_and(|scope| (scope == 1) != device_only) {
            return Ok(None);
        }
        if !device_only {
            view.push(pairing_review::NativeProfile {
                device_only: false,
                ..profile.clone()
            });
        }
    }
    Ok(Some(view))
}

/// Why a reconciliation wrote nothing although the list differs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Hold {
    /// The list is empty. A device always has a native Profile, and a failed
    /// enumeration is never an empty success (M4), so an empty list is never
    /// followed: the step that holds it pauses or fails as before.
    EmptyList,
    /// The store has no Profile row yet: its first rows (`InitializeAccount`)
    /// list the native Profiles and must find the store empty, so nothing is
    /// taken in before them.
    NoFirstRows,
    /// A cleanup of the store is pending.
    Cleanup,
    /// A pairing is open.
    Pairing,
    /// A creation of a native Profile was dispatched and has no answer yet:
    /// the Profile that it made, if any, is not known.
    Creation,
    /// A round or a Profile pass of sync is in progress.
    Sync,
}

/// The result of [`Store::reconcile_native_profiles`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Reconciliation {
    /// The rows already follow the list. Nothing was written.
    Unchanged,
    /// One transaction wrote the change, at this view revision.
    Changed {
        revision: StoreRevision,
        changed: Reconciled,
    },
    /// The list differs, and nothing was written.
    Held(Hold),
}

/// The plan of a reconciliation, read from the rows.
fn plan(db: &Connection, native: &[pairing_review::NativeProfile]) -> Result<Reconciled, Error> {
    if native.len() > phi_core::pairing::registry::MAX_PROFILES {
        return Err(Error::InvalidData);
    }
    // The same validation as every native enumeration: no duplicate, no
    // alias, bounded names.
    phi_core::sync::profiles::Locals {
        assignable: native
            .iter()
            .map(|p| phi_core::pairing::profiles::Local {
                id: p.id.clone(),
                name: p.name.clone(),
                is_default: p.id.as_str() == "Default",
            })
            .collect(),
        mappings: BTreeMap::new(),
        pending: BTreeMap::new(),
    }
    .validate()
    .map_err(Error::SyncProfiles)?;
    let limit = wire::MAX_MESSAGE_BYTES / 4;
    if native.iter().any(|p| p.id.as_str().len() > limit) {
        return Err(Error::InvalidData);
    }
    let listed: BTreeSet<&str> = native.iter().map(|p| p.id.as_str()).collect();
    let mut rows = BTreeMap::new();
    let mut q = db.prepare("SELECT local_id,availability,scope FROM profiles ORDER BY local_id")?;
    let mut r = q.query([])?;
    while let Some(row) = r.next()? {
        let id: String = row.get(0)?;
        let availability: i64 = row.get(1)?;
        let scope: i64 = row.get(2)?;
        rows.insert(id, (availability, scope));
    }
    // A native Profile that a creation of the core made and that has no row
    // yet is the creation's to write.
    let mut created: BTreeSet<LocalProfileId> =
        profile_creation::unmaterialized(db)?.into_iter().collect();
    created.extend(
        pairing::native_profiles::unmaterialized(db)?
            .into_iter()
            .filter_map(|e| e.local),
    );
    created.extend(sync::profiles::claims::native::unmaterialized_locals(db)?);
    // A native Profile that a replace removed stays out while it is listed.
    let held = local_replace::native::held(db)?;
    let mut out = Reconciled::default();
    for p in native {
        let device_only = target(db, p)?;
        if p.device_only && !device_only {
            out.refused += 1;
        }
        match rows.get(p.id.as_str()) {
            None if !created.contains(&p.id) && !held.contains(p.id.as_str()) => {
                out.taken_in.push(p.id.clone())
            }
            Some((availability, scope)) => {
                if *availability == 2 {
                    out.returned.push(p.id.clone());
                }
                if *availability != 1 && (*scope == 1) != device_only {
                    if device_only {
                        out.marked.push(p.id.clone());
                    } else {
                        out.unmarked.push(p.id.clone());
                    }
                }
            }
            None => {}
        }
    }
    for (id, (availability, _)) in &rows {
        if *availability == 0 && !listed.contains(id.as_str()) {
            out.absent
                .push(LocalProfileId::new(id.clone()).map_err(|_| Error::InvalidData)?);
        }
    }
    out.released = local_replace::native::releasable(db, &listed)?;
    out.taken_in.sort();
    out.returned.sort();
    out.marked.sort();
    out.unmarked.sort();
    Ok(out)
}

/// What holds the store's Profile set, from its durable rows. A mark also
/// waits for a Profile claim or registration of sync that is reserved and not
/// finished.
fn held(db: &Connection, marking: bool) -> Result<Option<Hold>, Error> {
    if marking
        && db.query_row(
            "SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE kind IN (11,12) AND stage=1)",
            [],
            |r| r.get::<_, bool>(0),
        )?
    {
        return Ok(Some(Hold::Sync));
    }
    if cleanup::require_no_pending(db).is_err() {
        return Ok(Some(Hold::Cleanup));
    }
    if db.query_row(
        "SELECT EXISTS(SELECT 1 FROM lifecycle_journals WHERE kind=7 AND outcome IS NULL)",
        [],
        |r| r.get::<_, bool>(0),
    )? {
        return Ok(Some(Hold::Pairing));
    }
    if profile_creation::dispatch_unresolved(db)?
        || pairing::native_profiles::dispatch_unresolved(db)?
        || sync::profiles::claims::native::dispatch_unresolved(db)?
    {
        return Ok(Some(Hold::Creation));
    }
    Ok(None)
}

/// Writes a plan inside the caller's transaction.
fn apply(
    db: &Connection,
    store: StoreId,
    native: &[pairing_review::NativeProfile],
    plan: &Reconciled,
    revision: i64,
    date: LocalTimestamp,
) -> Result<(), Error> {
    for (ordinal, local) in plan.taken_in.iter().enumerate() {
        let listed = native
            .iter()
            .find(|p| &p.id == local)
            .ok_or(Error::StaleSession)?;
        let scope = i64::from(target(db, listed)?);
        let ordinal = u64::try_from(ordinal).map_err(|_| Error::Exhausted)?;
        // The native name stands: no stored override, as for a first row
        // whose trimmed name is empty.
        if db.execute(
            "INSERT INTO profiles(local_id,guid,display_name,sync_uuid,created_at,availability,revision,scope) VALUES(?,?,NULL,NULL,?,0,?,?) ON CONFLICT(local_id) DO NOTHING",
            params![
                local.as_str(),
                generate_taken_in_profile_guid(store, revision, ordinal),
                TimestampValue(date),
                revision,
                scope
            ],
        )? != 1
        {
            return Err(Error::StaleSession);
        }
    }
    for (rows, from, to) in [(&plan.absent, 0, 2), (&plan.returned, 2, 0)] {
        for local in rows {
            if db.execute(
                "UPDATE profiles SET availability=?,revision=? WHERE local_id=? AND availability=?",
                params![to, revision, local.as_str(), from],
            )? != 1
            {
                return Err(Error::StaleSession);
            }
        }
    }
    // A row in the account is never marked: the write repeats the refusal.
    for (rows, from, to) in [(&plan.marked, 0, 1), (&plan.unmarked, 1, 0)] {
        for local in rows {
            if db.execute(
                "UPDATE profiles SET scope=?,revision=? WHERE local_id=? AND scope=? AND availability<>1 AND (?=0 OR (local_id<>'Default' AND NOT EXISTS(SELECT 1 FROM profile_mappings m WHERE m.local_id=profiles.local_id)))",
                params![to, revision, local.as_str(), from, to],
            )? != 1
            {
                return Err(Error::StaleSession);
            }
        }
    }
    local_replace::native::release(db, &plan.released)
}

impl Store<'_, '_> {
    /// Follows a complete, successful native Profile list; see the module.
    /// The caller passes the list as the host answered it. A list that the
    /// host could not read is never passed: it proves nothing.
    pub fn reconcile_native_profiles(
        &mut self,
        token: MountToken,
        native: &[pairing_review::NativeProfile],
    ) -> Result<Reconciliation, Error> {
        self.ready(token)?;
        self.reconcile_profiles(native)
    }

    /// The reconciliation of a step that holds a complete native list: the
    /// creation and the rename of a Profile, a round's admission, a pass.
    pub(in crate::data) fn reconcile_profiles(
        &mut self,
        native: &[pairing_review::NativeProfile],
    ) -> Result<Reconciliation, Error> {
        if native.is_empty() {
            return Ok(Reconciliation::Held(Hold::EmptyList));
        }
        if !self
            .db
            .query_row("SELECT EXISTS(SELECT 1 FROM profiles)", [], |r| {
                r.get::<_, bool>(0)
            })?
        {
            return Ok(Reconciliation::Held(Hold::NoFirstRows));
        }
        let planned = plan(&self.db, native)?;
        if planned.is_empty() {
            return Ok(Reconciliation::Unchanged);
        }
        if let Some(hold) = held(&self.db, !planned.marked.is_empty())? {
            return Ok(Reconciliation::Held(hold));
        }
        if self.sync_session.profile_set_held() {
            return Ok(Reconciliation::Held(Hold::Sync));
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Clock)?;
        let date = LocalTimestamp::from_unix_seconds_and_nanoseconds(
            i64::try_from(now.as_secs()).map_err(|_| Error::Clock)?,
            now.subsec_nanos(),
        )
        .map_err(|_| Error::Clock)?;
        let store = self.token.store;
        let revision = header(&self.db)?.0.checked_add(1).ok_or(Error::Exhausted)?;
        self.commit_lifecycle_as(
            read::PROFILE_RECONCILE,
            |db| {
                // The plan and the holds are read again inside the write.
                if held(db, !planned.marked.is_empty())?.is_some() || plan(db, native)? != planned {
                    return Err(Error::StaleSession);
                }
                apply(db, store, native, &planned, revision, date)
            },
            |db| {
                validate_local_subset(db)?;
                Ok(())
            },
        )?;
        Ok(Reconciliation::Changed {
            revision: StoreRevision::new(revision).map_err(|_| Error::InvalidData)?,
            changed: planned,
        })
    }
}
