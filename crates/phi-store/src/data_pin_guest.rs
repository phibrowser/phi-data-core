//! The Pins of a guest's transfer (`docs/guest-transfer.md`, section 3): the
//! units of the guest, the match with the units that an owner of the account
//! holds already, and the creation of the others.
//!
//! "Equal" has one meaning in the Store: the content signature of a kept copy
//! (`pin_settlement::copy_signature`, `unit_copy_signature`): title and URL,
//! the split's other panes, and the split layout as the wire carries it. The
//! place, the override title, the icon, the stored images and the last-seen
//! time are the device's and make no difference.
use super::*;
use crate::data::pin_settlement::{copy_signature, unit_copy_signature};
use phi_core::{bookmarks::creation::UrlInput, pins::guest::Inventory};

/// One Pin of a guest.
#[derive(Clone, Debug)]
pub(in crate::data) struct Member {
    pub id: LocalTabId,
    /// The lineage as its owners compare it.
    pub lineage: String,
    /// Its place in the grid of its owner.
    pub index: i64,
    pub title: String,
    pub url: String,
}
/// A Pin alone, or every pane of a split in pane order.
#[derive(Clone, Debug)]
pub(in crate::data) struct Unit {
    pub owner: Owner,
    pub dormant: bool,
    /// The first place that one of its members has in the grid of the owner.
    pub index: i64,
    pub layout: Option<String>,
    pub members: Vec<Member>,
}

/// The units of `rows`: a pair by its partner link, which may be stored on
/// one side only, a split of three or four panes by its anchor and slots. The
/// layout of a split is the one that its first linked member states.
fn grouped<'a>(
    rows: &'a [Row],
    layouts: &BTreeMap<String, String>,
) -> Vec<(Vec<&'a Row>, Option<String>)> {
    let by_id: BTreeMap<_, _> = rows.iter().map(|row| (&row.id, row)).collect();
    let mut wide: BTreeMap<&LocalTabId, Vec<&Row>> = BTreeMap::new();
    let mut linked: BTreeMap<&LocalTabId, &LocalTabId> = BTreeMap::new();
    for row in rows {
        if let Some((anchor, _)) = &row.unit {
            wide.entry(anchor).or_default().push(row);
        } else if let Some(partner) = &row.partner {
            linked.insert(&row.id, partner);
            linked.entry(partner).or_insert(&row.id);
        }
    }
    let mut taken = BTreeSet::new();
    let mut order: Vec<_> = rows.iter().collect();
    order.sort_by(|a, b| (a.index, &a.id).cmp(&(b.index, &b.id)));
    let mut units = Vec::new();
    for row in order {
        if !taken.insert(&row.id) {
            continue;
        }
        let members = if let Some((anchor, _)) = &row.unit {
            let mut members = wide.remove(anchor).unwrap_or_default();
            members.sort_by_key(|member| member.unit.as_ref().map(|(_, slot)| *slot));
            members
        } else if let Some(partner) = linked.get(&row.id).and_then(|id| by_id.get(id)) {
            vec![row, *partner]
        } else {
            vec![row]
        };
        taken.extend(members.iter().map(|member| &member.id));
        units.push(members);
    }
    units
        .into_iter()
        .map(|members| {
            let layout = members
                .iter()
                .find(|row| row.unit.is_some() || row.partner.is_some())
                .and_then(|row| layouts.get(row.id.as_str()).cloned());
            (members, layout)
        })
        .collect()
}

/// The stored split layouts by row.
fn layouts(db: &Connection) -> Result<BTreeMap<String, String>, Error> {
    let mut query =
        db.prepare("SELECT local_id,layout FROM tab_rows WHERE row_kind=3 AND layout IS NOT NULL")?;
    let rows = query.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
    rows.collect::<Result<_, _>>().map_err(Into::into)
}

/// Every Pin of a store as units, in the order of their owners' grids.
pub(in crate::data) fn units(db: &Connection) -> Result<Vec<Unit>, Error> {
    let rows = read(db)?;
    Ok(grouped(&rows, &layouts(db)?)
        .into_iter()
        .map(|(members, layout)| Unit {
            owner: members[0].owner.clone(),
            dormant: members[0].dormant,
            // Where the grid first shows it, whichever pane that is.
            index: members
                .iter()
                .map(|row| row.index)
                .min()
                .unwrap_or_default(),
            layout,
            members: members
                .into_iter()
                .map(|row| Member {
                    id: row.id.clone(),
                    lineage: phi_core::pin_identity::local_lineage_key(row.lineage.as_str()),
                    index: row.index,
                    title: row.content.title.clone(),
                    url: row.content.url.clone(),
                })
                .collect(),
        })
        .collect())
}

/// The signature of each member in pane order.
fn signatures(members: &[(&str, &str)], layout: Option<&str>) -> Vec<Vec<u8>> {
    match members {
        // A layout means nothing without a second pane.
        [solo] => vec![copy_signature(*solo, None, None)],
        [a, b] => vec![
            copy_signature(*a, Some(*b), layout),
            copy_signature(*b, Some(*a), layout),
        ],
        members => (0..members.len())
            .map(|slot| unit_copy_signature(slot as u8, members, layout))
            .collect(),
    }
}
/// What two equal units have in common. The panes of a pair have no order of
/// their own: which one is first is a matter of the place.
fn key(signatures: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut key = signatures.to_vec();
    if key.len() == 2 {
        key.sort();
    }
    key
}

/// A unit that an owner of the account holds: before the transfer, or planned
/// by it.
struct Held {
    signatures: Vec<Vec<u8>>,
    ids: Vec<LocalTabId>,
}
#[derive(Default)]
struct Collection {
    held: Vec<Held>,
    by_key: BTreeMap<Vec<Vec<u8>>, usize>,
    lineages: BTreeSet<String>,
}
impl Collection {
    fn add(&mut self, signatures: Vec<Vec<u8>>, ids: Vec<LocalTabId>) {
        self.by_key
            .entry(key(&signatures))
            .or_insert(self.held.len());
        self.held.push(Held { signatures, ids });
    }
}

/// Where one pane of a guest's unit is in one owner.
pub(in crate::data) struct Placed {
    pub from: LocalTabId,
    pub to: LocalTabId,
    pub owner: Owner,
    pub merged: bool,
    pub dormant: bool,
    pub panes: Vec<LocalTabId>,
}

/// One unit to create.
struct New<'a> {
    unit: &'a Unit,
    lineages: Vec<PinLineage>,
    ids: Vec<LocalTabId>,
}

/// Plans the Pins of a transfer against the state after its Spaces were
/// made. The new rows are written by [`Batch::plan`], one batch at a time.
pub(in crate::data) struct Planner<'a> {
    pub inventory: Inventory,
    collections: BTreeMap<(Owner, bool), Collection>,
    /// The new lineage of a guest's lineage. Equal in every owner, so that
    /// the copies of one Pin stay copies of one Pin; the n-th of them where
    /// different Pins of one lineage meet in one owner.
    lineages: BTreeMap<(String, usize), PinLineage>,
    new: BTreeMap<(Owner, bool), Vec<New<'a>>>,
    store: StoreId,
    /// The operations that give the lineages and the row IDs.
    lineage_operation: OperationId,
    row_operation: OperationId,
    rows: u64,
    pub placed: Vec<Placed>,
}
/// The creation of at most `limit` rows in one owner.
pub(in crate::data) struct Batch {
    pub plan: pins::CreatePlan,
    pub dormant: bool,
    pub floor: i64,
    /// Each new row with the guest's row that gives its device data.
    pub rows: Vec<(LocalTabId, LocalTabId)>,
}

impl<'a> Planner<'a> {
    pub fn new(
        db: &Connection,
        store: StoreId,
        inventory: Inventory,
        lineage_operation: OperationId,
        row_operation: OperationId,
    ) -> Result<Self, Error> {
        let (scope, _) = super::scope(db, header(db)?.0)?.ok_or(Error::UnsupportedState)?;
        let rows = read(db)?;
        let mut collections: BTreeMap<(Owner, bool), Collection> = BTreeMap::new();
        for (members, layout) in grouped(&rows, &layouts(db)?) {
            let (owner, dormant) = (members[0].owner.clone(), members[0].dormant);
            // A backup of another scope is no Pin that the owner holds.
            if !dormant && owner.scope() != scope {
                continue;
            }
            let content: Vec<_> = members
                .iter()
                .map(|row| (row.content.title.as_str(), row.content.url.as_str()))
                .collect();
            collections.entry((owner, dormant)).or_default().add(
                signatures(&content, layout.as_deref()),
                members.iter().map(|row| row.id.clone()).collect(),
            );
        }
        Ok(Self {
            inventory,
            collections,
            lineages: BTreeMap::new(),
            new: BTreeMap::new(),
            store,
            lineage_operation,
            row_operation,
            rows: 0,
            placed: Vec::new(),
        })
    }

    /// Puts one unit of the guest into one owner: the equal unit that the
    /// owner holds takes it, or it becomes a new one there.
    pub fn place(&mut self, unit: &'a Unit, owner: Owner, dormant: bool) {
        let at = (owner.clone(), dormant);
        let content: Vec<_> = unit
            .members
            .iter()
            .map(|m| (m.title.as_str(), m.url.as_str()))
            .collect();
        let signatures = signatures(&content, unit.layout.as_deref());
        let collection = self.collections.entry(at.clone()).or_default();
        let merged = collection.by_key.get(&key(&signatures)).copied();
        let (targets, panes) = if let Some(held) = merged.map(|i| &collection.held[i]) {
            // The panes of a pair may be stored the other way round.
            let swapped = held.signatures != signatures;
            let mut targets = held.ids.clone();
            if swapped {
                targets.reverse();
            }
            (targets, held.ids.clone())
        } else {
            let mut ids = Vec::with_capacity(unit.members.len());
            let mut lineages = Vec::with_capacity(unit.members.len());
            for member in &unit.members {
                ids.push(phi_core::ids::generate_local_tab_id(
                    self.store,
                    self.row_operation,
                    self.rows,
                ));
                self.rows += 1;
                let mut n = 0;
                loop {
                    let next = self.lineages.len() as u64;
                    let lineage = self
                        .lineages
                        .entry((member.lineage.clone(), n))
                        .or_insert_with(|| {
                            phi_core::ids::generate_pin_lineage(
                                self.store,
                                self.lineage_operation,
                                next,
                            )
                        })
                        .clone();
                    if collection.lineages.insert(lineage.as_str().to_owned()) {
                        lineages.push(lineage);
                        break;
                    }
                    n += 1;
                }
            }
            collection.add(signatures, ids.clone());
            self.new.entry(at).or_default().push(New {
                unit,
                lineages,
                ids: ids.clone(),
            });
            (ids.clone(), ids)
        };
        for (member, to) in unit.members.iter().zip(targets) {
            self.placed.push(Placed {
                from: member.id.clone(),
                to,
                owner: owner.clone(),
                merged: merged.is_some(),
                dormant,
                panes: if panes.len() > 1 {
                    panes.clone()
                } else {
                    vec![]
                },
            });
        }
    }

    /// The next creation of at most `limit` rows, planned against the store
    /// as the one before it left it. No split is divided.
    pub fn next(&mut self, db: &Connection, limit: usize) -> Result<Option<Batch>, Error> {
        let Some(mut entry) = self.new.first_entry() else {
            return Ok(None);
        };
        let (owner, dormant) = entry.key().clone();
        let waiting = entry.get_mut();
        let mut rows = 0;
        let count = waiting
            .iter()
            .take_while(|new| {
                rows += new.ids.len();
                rows <= limit
            })
            .count()
            .max(1);
        let batch: Vec<_> = waiting.drain(..count).collect();
        if waiting.is_empty() {
            entry.remove();
        }

        let stored = read(db)?;
        let floor = stored
            .iter()
            .flat_map(|r| {
                [
                    r.stamp,
                    r.intent.max_stamp().unwrap_or(0),
                    r.rank.as_ref().map_or(0, |v| v.stamp()),
                ]
            })
            .max()
            .unwrap_or(0);
        // A dormant collection is placed like a live one of its own.
        let geometry: Vec<_> = stored
            .into_iter()
            .filter(|r| r.owner == owner && r.dormant == dormant)
            .map(|r| pins::Row {
                id: r.id,
                lineage: r.lineage,
                owner: r.owner,
                dormant: false,
                index: r.index,
                split_partner: r.partner,
                split_unit: r.unit,
                rank: r.rank,
            })
            .collect();
        let snapshot =
            pins::Snapshot::new(&geometry, owner.scope()).map_err(|_| Error::InvalidData)?;
        let choices = choice_reservations::capture(db)?;
        let mut entries = Vec::with_capacity(rows);
        let mut allocated = Vec::with_capacity(rows);
        let mut sources = Vec::with_capacity(rows);
        for new in batch {
            let first = entries.len();
            let members = &new.unit.members;
            let count = members.len();
            // The rows are made in the order of the guest's grid, which shows
            // the members of a split by their places and not by their panes.
            let mut grid: Vec<usize> = (0..count).collect();
            grid.sort_by_key(|&slot| (members[slot].index, slot));
            let mut entry_of = vec![0; count];
            for (at, &slot) in grid.iter().enumerate() {
                entry_of[slot] = first + at;
            }
            for &slot in &grid {
                entries.push(pins::NewPin {
                    title: members[slot].title.clone(),
                    url: UrlInput::Serialized(members[slot].url.clone()),
                    partner: (count == 2).then(|| entry_of[1 - slot]),
                    layout: new.unit.layout.clone().filter(|_| count > 1),
                    panes: if count > 2 { entry_of.clone() } else { vec![] },
                });
            }
            for &slot in &grid {
                let (id, lineage) = (new.ids[slot].clone(), new.lineages[slot].clone());
                let member = &members[slot];
                // The reservations that `CreatePins` checks for its rows.
                if db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM tab_rows WHERE local_id=?)",
                    [id.as_str()],
                    |r| r.get::<_, bool>(0),
                )? || cursors::reserved(db, lineage.as_str(), &owner)?
                    || choices.reserves_local(&id, &owner, &lineage)
                    || repair_key(
                        db,
                        &phi_core::pin_identity::local_lineage_key(lineage.as_str()),
                        &owner,
                    )?
                    .is_some_and(|key| choices.blocks(&id, &key))
                {
                    return Err(Error::OperationIdConflict);
                }
                sources.push((id.clone(), member.id.clone()));
                allocated.push((id, lineage));
            }
        }
        let plan = pins::plan_create_retained(
            &snapshot,
            &pins::Create {
                owner,
                scope_generation: Generation::new(0).map_err(|_| Error::InvalidData)?,
                entries,
                index: None,
            },
            &allocated,
        )
        .map_err(|error| {
            Error::GuestTransferRejected(match error {
                pins::Error::InvalidRank => Rejection::InvalidRank,
                _ => Rejection::InvalidState,
            })
        })?;
        Ok(Some(Batch {
            plan,
            dormant,
            floor,
            rows: sources,
        }))
    }
}
