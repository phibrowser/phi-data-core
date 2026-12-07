//! Export reservations through their original owners. Completion is checked
//! separately from the acyclic source catalog and grants no server association.
use super::*;
use phi_core::{pin_identity::Key, pins::scope::repair::LocalIdentity};

pub(in crate::data) struct Allocation {
    pub row: LocalTabId,
    pub identity: LocalIdentity,
    pub key: Option<Key>,
    pub completed: Option<StoreRevision>,
}

pub(in crate::data) fn read(db: &Connection) -> Result<Vec<Allocation>, Error> {
    let records = read_all(db)?;
    let references = choice_history::catalog(db, &records)?;
    let records: BTreeMap<_, _> = records.iter().map(|r| (r.id(), r)).collect();
    let mut remaining = wire::MAX_MESSAGE_BYTES;
    let mut result = Vec::new();
    for reference in references {
        budget::spend(&mut remaining, reference.bytes()?)?;
        let record = records.get(&reference.source).ok_or(Error::InvalidData)?;
        completion::check_record(db, record)?;
        result.extend(reference.pins.into_iter().map(|pin| Allocation {
            row: pin.row,
            identity: pin.identity,
            key: pin.key,
            completed: record.completed.as_ref().map(|c| c.revision),
        }));
    }
    Ok(result)
}
