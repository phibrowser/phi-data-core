//! Fresh physical absence has its own proof and never invents a dispatch.
use super::*;
pub(super) const MAGIC: &[u8] = b"phi-profile-absence-v7\0";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub(super) enum Origin {
    /// The host proved the Profile absent when the review observed it.
    Initial = 1,
    Prepared = 2,
    Unknown = 3,
    /// The Profile was absent on this device when the review of an account
    /// tombstone ran (`availability=2`, M5 slice K3): the store's following of
    /// the device's native list is the proof, no host effect ran, and the
    /// record's incarnation is [`NO_INCARNATION`].
    Followed = 4,
}
/// The incarnation of a `Followed` record: no physical Profile was observed.
pub(super) const NO_INCARNATION: [u8; 32] = [0; 32];
/// A review that completes in its own transaction, at its reservation
/// revision, without a native dispatch: `Initial` and `Followed`.
pub(super) fn immediate(r: &Record) -> bool {
    matches!(r.e.absence, Some(Origin::Initial | Origin::Followed))
}
pub(super) fn decode(mut input: &[u8]) -> Result<Evidence, Error> {
    let size =
        usize::try_from(u64::from_be_bytes(take(&mut input)?)).map_err(|_| Error::InvalidData)?;
    let base = input.get(..size).ok_or(Error::InvalidData)?;
    if base.starts_with(MAGIC) {
        return Err(Error::InvalidData);
    }
    let mut result = Evidence::decode(base)?;
    input = &input[size..];
    result.absence = Some(match take::<1>(&mut input)?[0] {
        1 => Origin::Initial,
        2 => Origin::Prepared,
        3 => Origin::Unknown,
        4 => Origin::Followed,
        _ => return Err(Error::UnsupportedState),
    });
    if !input.is_empty() {
        return Err(Error::InvalidData);
    }
    Ok(result)
}
pub(super) fn encode(base: &[u8], origin: Origin) -> Vec<u8> {
    let mut out = MAGIC.to_vec();
    out.extend((base.len() as u64).to_be_bytes());
    out.extend(base);
    out.push(origin as u8);
    out
}
pub(super) fn attempts(r: &Record) -> i64 {
    match r.e.absence {
        Some(Origin::Initial | Origin::Prepared | Origin::Followed) => 0,
        _ => i64::from(matches!(
            r.stage,
            Stage::Unknown | Stage::Completed | Stage::Refused
        )),
    }
}
pub(super) fn validate(r: &Record) -> Result<(), Error> {
    if r.e.absence.is_some()
        && (r.stage != Stage::Completed
            || r.e.local == "Default"
            || (r.e.absence == Some(Origin::Prepared) && r.e.remote.is_some())
            || (r.e.absence == Some(Origin::Followed)
                && (r.e.remote.is_none() || r.e.incarnation != NO_INCARNATION)))
    {
        return Err(Error::InvalidData);
    }
    Ok(())
}
pub(super) fn check_initial(db: &Connection, r: &Record, revision: i64) -> Result<(), Error> {
    // The row is available for a host's proof of absence and absent for the
    // store's own (`Followed`).
    let availability = match r.e.absence {
        Some(Origin::Initial) => 0,
        Some(Origin::Followed) => 2,
        _ => return Err(Error::InvalidData),
    };
    if r.stage != Stage::Completed
        || r.e.reservation_revision != header(db)?.0.checked_add(1).ok_or(Error::Exhausted)?
    {
        return Err(Error::InvalidData);
    }
    unused_operation(db, OperationId::from_bytes(r.e.operation))?;
    require_initial_history(db)?;
    if cascade::capture(db, &r.e.local)? != (r.e.cascade, r.e.spaces.clone())
        || mapped::binding(db, &r.e.local)? != r.e.mapping
        || !db.query_row("SELECT EXISTS(SELECT 1 FROM profiles WHERE local_id=? AND guid=? AND revision=? AND availability=?)",params![r.e.local,r.e.guid,revision,availability],|r|r.get::<_,bool>(0))?
    {
        return Err(Error::StaleSession);
    }
    Ok(())
}

impl Store<'_, '_> {
    /// Reconcile an exact Prepared or Unknown incarnation. This capability only
    /// observes; it grants no native dispatch and cannot substitute a new object.
    pub fn finish_profile_deletion_absence(
        &mut self,
        work: Work,
        observation: Observation,
        now: u64,
        wall_ms: i64,
    ) -> Result<Operation, Error> {
        let (owner, request, stage, origin) = match work {
            Work::Observe(a) => (a.owner, a.request, Stage::Prepared, Origin::Prepared),
            Work::Lookup(a) => (a.owner, a.request, Stage::Unknown, Origin::Unknown),
            Work::Done(_) => return Err(Error::InvalidData),
        };
        self.consume_deletion_owner(&owner, now)?;
        if wall_ms < 0 {
            return Err(Error::InvalidData);
        }
        let Observation::Absent {
            local,
            guid,
            incarnation,
        } = observation
        else {
            return Err(Error::RecoveryRequired);
        };
        let mut r = read(&self.db, owner.operation)?.ok_or(Error::InvalidData)?;
        if r.stage != stage
            || r.public()?.request != request
            || local != request.local
            || guid != request.guid
            || incarnation != request.incarnation
        {
            return Err(Error::StaleSession);
        }
        check_row(&self.db, &r)?;
        r.e.absence = Some(origin);
        r.stage = Stage::Completed;
        self.complete_profile_deletion_record(&mut r, wall_ms, None)?;
        r.public()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_absence_wrapper_rejects_truncation_unknown_origins_and_recursive_layouts() {
        let r = Record {
            e: Evidence {
                store: [1; 16],
                operation: [2; 16],
                local: "Ordinary".into(),
                guid: "guid".into(),
                incarnation: [3; 32],
                reservation_revision: 4,
                completed_revision: Some(4),
                completed_sequence: Some(5),
                mapping: None,
                successor: None,
                remote: None,
                cascade: None,
                spaces: None,
                absence: None,
            },
            stage: Stage::Completed,
            mount: 1,
            security: 1,
            epoch: 0,
        };
        let base = r.evidence().unwrap();
        for origin in [
            Origin::Initial,
            Origin::Prepared,
            Origin::Unknown,
            Origin::Followed,
        ] {
            let encoded = encode(&base, origin);
            assert_eq!(Evidence::decode(&encoded).unwrap().absence, Some(origin));
            for end in 0..encoded.len() {
                assert!(
                    Evidence::decode(&encoded[..end]).is_err(),
                    "truncation {end}"
                );
            }
            let mut trailing = encoded.clone();
            trailing.push(0);
            assert!(Evidence::decode(&trailing).is_err());
            assert!(Evidence::decode(&encode(&encoded, origin)).is_err());
            for magic in [CASCADE_MAGIC, SPACE_MAGIC] {
                let mut reversed = magic.to_vec();
                reversed.extend((encoded.len() as u64).to_be_bytes());
                reversed.extend(&encoded);
                reversed.extend([0; 32]);
                assert!(Evidence::decode(&reversed).is_err());
            }
            let mut bomb = encoded.clone();
            bomb[MAGIC.len()..MAGIC.len() + 8].copy_from_slice(&u64::MAX.to_be_bytes());
            assert!(Evidence::decode(&bomb).is_err());
            let last = encoded.len() - 1;
            for bad in [0, 5, 255] {
                let mut changed = encoded.clone();
                changed[last] = bad;
                assert!(Evidence::decode(&changed).is_err());
            }
        }
    }
}
