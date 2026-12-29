//! The placement of bookmark rows that a transfer adds to folders it made
//! itself (`docs/guest-transfer.md`, section 4). The transfer knows all the
//! children of such a folder before it writes the first one, so their ranks
//! are allocated for the whole group at once (`rank::spread`) and stay short
//! however many there are; the plan stays linear, also over several commands.
use super::{creation::CreationPlan, movement::Owner};
use crate::{commands::Rejection, ids::LocalTabId, rank};

/// A folder that only the transfer adds rows to, with the places of its
/// children that are not taken yet.
#[derive(Clone, Debug)]
pub struct Parent {
    id: LocalTabId,
    owner: Owner,
    ranks: std::vec::IntoIter<String>,
    count: i64,
}
impl Parent {
    /// An empty folder that gets at most `children` rows.
    pub fn new(id: LocalTabId, owner: Owner, children: usize) -> Self {
        Self {
            id,
            owner,
            ranks: rank::spread(children).into_iter(),
            count: 0,
        }
    }
    pub fn owner(&self) -> &Owner {
        &self.owner
    }
    /// The row that comes next, after the ones before it: the place and the
    /// order of the single command that appends it, with a rank of the group.
    pub fn append(&mut self, id: LocalTabId, title: String) -> Result<CreationPlan, Rejection> {
        let rank = self.ranks.next().ok_or(Rejection::InvalidState)?;
        let index = self.count;
        self.count = index.checked_add(1).ok_or(Rejection::InvalidState)?;
        Ok(CreationPlan {
            id,
            title,
            parent: self.id.clone(),
            owner: self.owner.clone(),
            index,
            rank,
            neighbors: vec![],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        bookmarks::{
            creation::{CreateFolder, plan_folder},
            movement::{Destination, Parent as At, TreeRoot, TreeRow},
        },
        commands::SpaceRef,
        ids::LocalProfileId,
        rank::StoredRank,
    };

    fn id(value: String) -> LocalTabId {
        LocalTabId::new(value).unwrap()
    }

    /// Each row is placed as the single command that appends it to the whole
    /// tree places it, but for the rank, which is the group's and in order.
    #[test]
    fn an_append_is_the_single_commands_append() {
        let owner = Owner {
            profile: LocalProfileId::new("a".into()).unwrap(),
            space: SpaceRef::Default,
        };
        let root = id("root".into());
        let roots = [TreeRoot {
            id: root.clone(),
            owner: owner.clone(),
        }];
        let mut rows = vec![TreeRow {
            id: root.clone(),
            parent: None,
            folder: true,
            owner: owner.clone(),
            index: 0,
            rank: None,
        }];
        let mut parent = Parent::new(root.clone(), owner.clone(), 80);
        for n in 0..80 {
            // Descending IDs: the placement does not lean on their order.
            let row = id(format!("row-{:03}", 200 - n));
            let single = plan_folder(
                &rows,
                &roots,
                &CreateFolder {
                    title: "t".into(),
                    destination: Destination {
                        owner: owner.clone(),
                        parent: At::Explicit(root.clone()),
                    },
                    index: None,
                },
                row.clone(),
            )
            .unwrap();
            let appended = parent.append(row.clone(), "t".into()).unwrap();
            let last = rows.last().and_then(|row| row.rank.as_ref());
            assert!(last.is_none_or(|last| last.legal_value().unwrap() < appended.rank.as_str()));
            assert!(appended.rank.len() <= 3);
            assert_eq!(
                appended,
                CreationPlan {
                    rank: appended.rank.clone(),
                    ..single
                }
            );
            rows.push(TreeRow {
                id: row,
                parent: Some(root.clone()),
                folder: true,
                owner: owner.clone(),
                index: appended.index,
                rank: Some(StoredRank::new(appended.rank, 0).unwrap()),
            });
        }
        // No more than the group that was announced.
        assert!(parent.append(id("more".into()), "t".into()).is_err());
    }
}
