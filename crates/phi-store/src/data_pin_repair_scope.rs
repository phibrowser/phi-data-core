//! Admission for already staged repairs in unchanged physical scope. This owner
//! grants no ordinary landing, scope conversion, Settings or publication authority.
use super::*;
use crate::pin_repairs::{self, PhysicalScope, PhysicalScopeChoice, Record};

#[derive(Clone, Eq, PartialEq)]
pub(in crate::data) struct Guard {
    pub scope: PhysicalScope,
    settings: [u8; 32],
}

fn scope_in_view(db: &Connection, view: View) -> Result<PhysicalScope, Error> {
    let state = state_in_view(db, view)?.ok_or(Error::UnsupportedState)?;
    let pending = state
        .pending
        .as_ref()
        .map(|p| {
            let decision = remote::decision(db, p.operation, view)?;
            Ok::<_, Error>(PhysicalScopeChoice {
                operation: p.operation,
                sequence: decision.sequence,
                digest: decision.digest,
            })
        })
        .transpose()?;
    Ok(PhysicalScope {
        actual: state.actual,
        desired: state.desired,
        generation: state.generation,
        desired_revision: state.desired_revision,
        pending,
    })
}

/// Stream an exact digest of Settings state instead of allocating held payloads.
/// This is a transaction guard, not persisted authority to interpret those bytes.
fn settings(db: &Connection) -> Result<[u8; 32], Error> {
    use rusqlite::types::ValueRef;
    let tag = phi_core::merge::client_tag_hash("phi-settings");
    let mut hash = Sha256::new();
    hash.update(b"phi-pin-repair-settings-guard-v1\0");
    for sql in [
        "SELECT * FROM unreadable_arrivals WHERE tag_hash=?1 ORDER BY birthday,tag_hash,server_version",
        "SELECT * FROM unmatched_tombstones WHERE tag_hash=?1 ORDER BY birthday,tag_hash",
        "SELECT * FROM entity_cursors WHERE kind=1 AND ?1 IS NOT NULL ORDER BY kind,identity",
        "SELECT * FROM setting_values WHERE ?1 IS NOT NULL ORDER BY key",
    ] {
        hash.update(sql.as_bytes());
        let mut q = db.prepare(sql)?;
        let count = q.column_count();
        let mut rows = q.query([&tag])?;
        while let Some(row) = rows.next()? {
            hash.update([255]);
            for index in 0..count {
                match row.get_ref(index)? {
                    ValueRef::Null => hash.update([0]),
                    ValueRef::Integer(v) => {
                        hash.update([1]);
                        hash.update(v.to_be_bytes());
                    }
                    ValueRef::Real(v) => {
                        hash.update([2]);
                        hash.update(v.to_bits().to_be_bytes());
                    }
                    ValueRef::Text(v) | ValueRef::Blob(v) => {
                        hash.update([if matches!(row.get_ref(index)?, ValueRef::Text(_)) {
                            3
                        } else {
                            4
                        }]);
                        hash.update((v.len() as u64).to_be_bytes());
                        hash.update(v);
                    }
                }
            }
        }
    }
    Ok(hash.finalize().into())
}

pub(in crate::data) fn capture(db: &Connection, record: &Record) -> Result<Guard, Error> {
    let pending = pin_repairs::read(db, record.case())
        .map_err(repairs::error)?
        .ok_or(Error::UnsupportedState)?;
    if !pending.is_pending() || pending.record != *record {
        return Err(Error::UnsupportedState);
    }
    let scope = scope_in_view(db, View::committed(db)?)?;
    if scope.generation != record.context().generation {
        return Err(Error::RecoveryRequired);
    }
    scope
        .validate(record)
        .map_err(|_| Error::UnsupportedState)?;
    Ok(Guard {
        scope,
        settings: settings(db)?,
    })
}

impl Guard {
    pub fn unchanged(&self, db: &Connection) -> Result<(), Error> {
        if self.scope != scope_in_view(db, View::committed(db)?)? || self.settings != settings(db)?
        {
            return Err(Error::RecoveryRequired);
        }
        Ok(())
    }
}

/// Page refresh may only replace existing complete cases. The caller must reject
/// automatic matches and new unrelated cases when ordinary page scope is gated.
pub(in crate::data) fn refresh(
    db: &Connection,
    revision: i64,
) -> Result<Option<(Scope, Generation)>, Error> {
    let pending = pin_repairs::pending_in_view(db).map_err(repairs::error)?;
    if !pending.iter().any(|p| p.is_pending()) {
        return Ok(None);
    }
    let view = if remote::pending_page(db, revision)? {
        View::landing(db, revision.checked_add(1).ok_or(Error::Exhausted)?)?
    } else {
        View::committed(db)?
    };
    let scope = scope_in_view(db, view)?;
    let mut any = false;
    for p in pending.iter().filter(|p| p.is_pending()) {
        if scope.validate(&p.record).is_err() {
            return Ok(None);
        }
        any = true;
    }
    Ok(any.then_some((scope.actual, scope.generation)))
}

/// Historical dependencies are checked without following arbitrary command
/// receipts: a corrupt repair-to-repair link must not recurse through itself.
pub(crate) fn validate(db: &Connection, proof: &PhysicalScope) -> Result<(), Error> {
    if let Some(choice) = &proof.pending {
        let raw: Option<Vec<u8>> = db
            .query_row(
                "SELECT result FROM command_receipts WHERE operation_uuid=?",
                [choice.operation.as_bytes().as_slice()],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(raw) = raw
            && !matches!(Outcome::decode(&raw), Ok(Outcome::PinScopeRequested { .. }))
        {
            return Err(Error::InvalidData);
        }
        let decision = remote::decision(db, choice.operation, View::committed(db)?)?;
        let p = decision.pending;
        if decision.sequence != choice.sequence
            || decision.digest != choice.digest
            || p.revision != proof.desired_revision
            || p.intent.source != proof.actual
            || p.intent.target != proof.desired
            || p.intent.generation != proof.generation
        {
            return Err(Error::InvalidData);
        }
    }
    Ok(())
}
