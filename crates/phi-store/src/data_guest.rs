//! Destination transaction for an already mapped, complete guest plan.
//! It is not a source enumerator. Only additive commands may enter here.
use super::*;

pub(crate) struct GuestLocal {
    pub id: String,
    pub override_title: Option<String>,
    pub source: i64,
    pub icon: String,
    pub last_seen: rusqlite::types::Value,
}

impl Store<'_, '_> {
    /// Bind every child receipt to the source snapshot, ordered operations,
    /// destination and initial revision. A different plan cannot reuse even
    /// one operation. No partial plan may be resumed from command receipts.
    pub fn apply_guest_plan(
        &mut self,
        token: MountToken,
        source_digest: [u8; 32],
        requests: &[Request],
    ) -> Result<Vec<Outcome>, Error> {
        self.apply_guest_with_locals(token, source_digest, requests, &[])
    }

    pub(crate) fn apply_guest_with_locals(
        &mut self,
        token: MountToken,
        source_digest: [u8; 32],
        requests: &[Request],
        locals: &[GuestLocal],
    ) -> Result<Vec<Outcome>, Error> {
        self.ready(token)?;
        self.a23_dispatch_guard()?;
        let digest = plan_digest(token, source_digest, requests)?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Clock)?;
        let date = LocalTimestamp::from_unix_seconds_and_nanoseconds(
            i64::try_from(now.as_secs()).map_err(|_| Error::Clock)?,
            now.subsec_nanos(),
        )
        .map_err(|_| Error::Clock)?;
        self.db.execute_batch("BEGIN IMMEDIATE")?;
        let result = (|| {
            if let Some(done) = lookup(&self.db, digest, requests)? {
                return Ok(done);
            }
            let mut outcomes = Vec::with_capacity(requests.len());
            for r in requests {
                let outcome = self.execute_one(token, r, date, Some(digest))?;
                if !matches!(
                    outcome,
                    Outcome::Created { .. }
                        | Outcome::SpaceCreated { .. }
                        | Outcome::RulesCreated { .. }
                ) {
                    return Err(Error::UnsupportedState);
                }
                outcomes.push(outcome);
            }
            // Local fields follow the same policy as bookmark cloning.
            // Bind to newly generated IDs and commit with all child receipts.
            for row in locals {
                if self.db.execute("UPDATE tab_rows SET override_title=?,source=?,icon=?,last_seen=? WHERE local_id=?",
                    rusqlite::params![row.override_title,row.source,row.icon,row.last_seen,row.id])? != 1 {
                    return Err(Error::UnsupportedState);
                }
            }
            Ok(outcomes)
        })();
        let finish = if result.is_ok() { "COMMIT" } else { "ROLLBACK" };
        if self.db.execute_batch(finish).is_err() {
            self.fenced = true;
            return Err(Error::CommitOutcomeUnknown);
        }
        result
    }

    /// Recovery after an uncertain commit must never issue another command.
    pub fn lookup_guest_plan(
        &self,
        token: MountToken,
        source_digest: [u8; 32],
        requests: &[Request],
    ) -> Result<Option<Vec<Outcome>>, Error> {
        self.ready(token)?;
        self.a23_dispatch_guard()?;
        lookup(
            &self.db,
            plan_digest(token, source_digest, requests)?,
            requests,
        )
    }
}

fn plan_digest(
    token: MountToken,
    source_digest: [u8; 32],
    requests: &[Request],
) -> Result<[u8; 32], Error> {
    if requests.is_empty() || requests.len() > 100_000 || source_digest == [0; 32] {
        return Err(Error::UnsupportedState);
    }
    let mut operations = std::collections::BTreeSet::new();
    let mut hash = Sha256::new();
    hash.update(b"phi-guest-plan-v1\0");
    hash.update(source_digest);
    let mut revision = requests[0].expected_revision.ok_or(Error::StaleSession)?;
    for r in requests {
        let allowed = match &r.command {
            Command::CreateFolder(_)
            | Command::CreateBookmark(_)
            | Command::CreateSpace(_)
            | Command::CreatePins(_) => true,
            Command::EditRules(rules) => {
                rules.edits.is_empty() && rules.deletes.is_empty() && !rules.creates.is_empty()
            }
            _ => false,
        };
        if !allowed
            || r.store != token.store
            || r.expected_revision != Some(revision)
            || !operations.insert(*r.operation.as_bytes())
        {
            return Err(Error::UnsupportedState);
        }
        hash.update(r.operation.as_bytes());
        hash.update(r.digest());
        revision = revision.next().map_err(|_| Error::Exhausted)?;
    }
    Ok(hash.finalize().into())
}

fn lookup(
    db: &Connection,
    digest: [u8; 32],
    requests: &[Request],
) -> Result<Option<Vec<Outcome>>, Error> {
    let mut outcomes = Vec::with_capacity(requests.len());
    for r in requests {
        if let Some((saved, outcome)) = read_receipt(db, r.operation)? {
            if saved != digest {
                return Err(Error::OperationIdConflict);
            }
            if !matches!(
                outcome,
                Outcome::Created { .. }
                    | Outcome::SpaceCreated { .. }
                    | Outcome::RulesCreated { .. }
            ) || r.expected_revision.and_then(|v| v.next().ok()) != Some(outcome.revision())
            {
                return Err(Error::RecoveryRequired);
            }
            outcomes.push(outcome);
        }
    }
    if !outcomes.is_empty() {
        if outcomes.len() != requests.len() {
            return Err(Error::RecoveryRequired);
        }
        return Ok(Some(outcomes));
    }
    Ok(None)
}
