//! Completed scope obligations and choices reserve original and mapped identities.
//! Only their proven completed physical row can retain its own tuple. All other
//! command, publication, arrival and ownership gates remain independent.
use super::*;
use phi_core::pin_identity::{self, Key};

struct Entry {
    row: LocalTabId,
    keys: BTreeSet<Key>,
    retained: bool,
}
#[derive(Default)]
pub(in crate::data) struct Index {
    entries: Vec<Entry>,
    terminals: BTreeSet<Key>,
    terminal_index: pin_identity::ConflictIndex,
    terminal_claims: BTreeMap<LocalTabId, BTreeSet<Key>>,
    rows: BTreeMap<LocalTabId, Vec<usize>>,
    keys: pin_identity::ConflictMap<usize>,
    locals: BTreeSet<(u8, String, String)>,
}
impl Index {
    pub fn rows(&self) -> impl Iterator<Item = &LocalTabId> {
        self.entries.iter().map(|r| &r.row)
    }
    pub fn keys(&self) -> impl Iterator<Item = &Key> {
        self.entries
            .iter()
            .flat_map(|r| &r.keys)
            .chain(&self.terminals)
    }
    pub fn reserves_local(&self, row: &LocalTabId, owner: &Owner, lineage: &PinLineage) -> bool {
        self.rows.contains_key(row)
            || self.locals.contains(
                &phi_core::pins::scope::repair::LocalIdentity {
                    owner: owner.clone(),
                    lineage: lineage.clone(),
                }
                .canonical_key(),
            )
    }
    pub fn blocks(&self, row: &LocalTabId, key: &Key) -> bool {
        (self.terminal_index.conflicts(key)
            && !self
                .terminal_claims
                .get(row)
                .is_some_and(|keys| keys.contains(key)))
            || self.rows.get(row).into_iter().flatten().any(|i| {
                let r = &self.entries[*i];
                !r.retained || !r.keys.iter().any(|k| pin_identity::conflicts(k, key))
            })
            || self.keys.conflicting(key).any(|i| {
                let r = &self.entries[*i];
                !r.retained || r.row != *row
            })
    }
}
pub(in crate::data) fn capture(db: &Connection) -> Result<Index, Error> {
    let allocations = super::super::scope_conversion::repair::reservations::read(db)?;
    let (reservations, local_reservations) =
        crate::data::scope_conversion::runtime_catalog(db, None)?;
    if allocations.is_empty() && reservations.is_empty() {
        return Ok(Index::default());
    }
    let rows = read(db)?;
    let rows: BTreeMap<_, _> = rows.iter().map(|r| (&r.id, r)).collect();
    let mut remaining = wire::MAX_MESSAGE_BYTES;
    let mut terminals = BTreeSet::new();
    let mut terminal_index = pin_identity::ConflictIndex::default();
    for reference in reservations {
        remaining = remaining
            .checked_sub(reference.bytes())
            .ok_or(Error::UnsupportedState)?;
        terminal_index.insert(&reference.key);
        terminals.insert(reference.key);
    }
    let mut terminal_claims: BTreeMap<_, BTreeSet<_>> = BTreeMap::new();
    for key in &terminals {
        if let Some(row) = crate::pin_repairs::cursor::established_claim(db, key)
            .map_err(|_| Error::InvalidData)?
        {
            terminal_claims.entry(row).or_default().insert(key.clone());
        }
    }
    for original in local_reservations {
        if rows.get(&original.row).is_some_and(|row| {
            row.revision >= original.revision.get()
                && row.owner == original.owner
                && pin_identity::local_lineages_equal(
                    row.lineage.as_str(),
                    original.lineage.as_str(),
                )
        }) {
            terminal_claims
                .entry(original.row)
                .or_default()
                .insert(original.key);
        }
    }
    let mut entries = Vec::new();
    let mut locals = BTreeSet::new();
    for pin in allocations {
        locals.insert(pin.identity.canonical_key());
        let retained = pin.completed.is_some_and(|revision| {
            rows.get(&pin.row).is_some_and(|row| {
                row.revision >= revision.get()
                    && row.owner == pin.identity.owner
                    && pin_identity::local_lineages_equal(
                        row.lineage.as_str(),
                        pin.identity.lineage.as_str(),
                    )
            })
        });
        let mut keys = BTreeSet::new();
        keys.extend(pin.key);
        keys.extend(repair_key(
            db,
            &pin_identity::local_lineage_key(pin.identity.lineage.as_str()),
            &pin.identity.owner,
        )?);
        let size =
            64 + pin.row.as_str().len() + keys.iter().map(|k| 8 + k.encode().len()).sum::<usize>();
        remaining = remaining.checked_sub(size).ok_or(Error::UnsupportedState)?;
        entries.push(Entry {
            row: pin.row,
            keys,
            retained,
        });
    }
    let mut rows: BTreeMap<_, Vec<_>> = BTreeMap::new();
    let mut keys = pin_identity::ConflictMap::default();
    for (i, entry) in entries.iter().enumerate() {
        rows.entry(entry.row.clone()).or_default().push(i);
        for key in &entry.keys {
            keys.insert(key, i);
        }
    }
    Ok(Index {
        entries,
        terminals,
        terminal_index,
        terminal_claims,
        rows,
        keys,
        locals,
    })
}
