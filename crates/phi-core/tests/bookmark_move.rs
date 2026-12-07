use phi_core::{
    bookmarks::movement::*,
    commands::{Rejection, SpaceRef},
    ids::{LocalProfileId, LocalTabId},
    rank::StoredRank,
};
fn id(value: &str) -> LocalTabId {
    LocalTabId::new(value.into()).unwrap()
}
fn owner(value: &str) -> Owner {
    Owner {
        profile: LocalProfileId::new(value.into()).unwrap(),
        space: SpaceRef::Default,
    }
}
fn fixture() -> (Vec<TreeRow>, Vec<TreeRoot>) {
    let rows = [
        ("ra", None, true, "A", 0, None),
        ("f", Some("ra"), true, "A", 0, Some("V")),
        ("c", Some("f"), false, "A", 0, Some("V")),
        ("b", Some("ra"), false, "A", 1, Some("k")),
        ("z", Some("ra"), false, "A", 2, Some("s")),
        ("rb", None, true, "B", 0, None),
        ("q", Some("rb"), false, "B", 0, Some("V")),
    ]
    .into_iter()
    .map(|(name, parent, folder, profile, index, rank)| TreeRow {
        id: id(name),
        parent: parent.map(id),
        folder,
        owner: owner(profile),
        index,
        rank: rank.map(|r| StoredRank::new(r.into(), 7).unwrap()),
    })
    .collect();
    (
        rows,
        vec![
            TreeRoot {
                id: id("ra"),
                owner: owner("A"),
            },
            TreeRoot {
                id: id("rb"),
                owner: owner("B"),
            },
        ],
    )
}
fn request(ids: &[&str], target: &str, index: Option<i64>) -> MoveRequest {
    MoveRequest {
        selection: Selection::new(ids.iter().map(|v| id(v)).collect()).unwrap(),
        source: owner("A"),
        destination: Destination {
            owner: owner(target),
            parent: Parent::UseRoot,
        },
        index,
    }
}
#[test]
fn ancestor_selection_moves_whole_subtree_once_and_only_root_gets_location_edit() {
    let (rows, roots) = fixture();
    let kept = rows.clone();
    let changes = plan_move(&rows, &roots, &request(&["c", "f", "f"], "B", Some(0))).unwrap();
    assert_eq!(rows, kept);
    let folder = changes.iter().find(|c| c.id == id("f")).unwrap();
    assert_eq!(folder.parent, id("rb"));
    assert_eq!(folder.owner, owner("B"));
    assert!(folder.location_changed);
    assert!(folder.owner_changed);
    assert!(folder.rank_changed);
    assert_eq!(folder.rank.as_deref(), Some("F"));
    let child = changes.iter().find(|c| c.id == id("c")).unwrap();
    assert_eq!(child.parent, id("f"));
    assert_eq!(child.owner, owner("B"));
    assert!(!child.location_changed);
    assert!(!child.rank_changed);
    assert_eq!(changes.iter().filter(|c| c.id == id("f")).count(), 1);
    assert_eq!(changes.iter().find(|c| c.id == id("b")).unwrap().index, 0);
    assert_eq!(changes.iter().find(|c| c.id == id("q")).unwrap().index, 1);
}
#[test]
fn same_parent_reorder_has_no_location_edit_and_original_index_accounts_for_removed_items() {
    let (rows, roots) = fixture();
    assert!(
        plan_move(&rows, &roots, &request(&["b"], "A", Some(2)))
            .unwrap()
            .is_empty()
    );
    let changes = plan_move(&rows, &roots, &request(&["b"], "A", Some(0))).unwrap();
    assert!(
        changes
            .iter()
            .all(|c| !c.location_changed && !c.owner_changed)
    );
    let moved = changes.iter().find(|c| c.id == id("b")).unwrap();
    assert_eq!(moved.index, 0);
    assert!(moved.rank_changed);
    assert_eq!(moved.rank.as_deref(), Some("F"));
    assert!(
        plan_move(&rows, &roots, &request(&["z"], "A", Some(i64::MAX)))
            .unwrap()
            .is_empty()
    );
}
#[test]
fn invalid_parent_cycle_owner_root_or_missing_item_rejects_whole_batch() {
    let (rows, roots) = fixture();
    assert_eq!(
        plan_move(&rows, &roots, &request(&["b", "missing"], "B", None)),
        Err(Rejection::NotFound)
    );
    assert_eq!(
        plan_move(&rows, &roots, &request(&["b", "q"], "B", None)),
        Err(Rejection::WrongOwner)
    );
    assert_eq!(
        plan_move(&rows, &roots, &request(&["b", "ra"], "B", None)),
        Err(Rejection::ProtectedRoot)
    );
    let mut command = request(&["b"], "A", None);
    command.destination.parent = Parent::Explicit(id("missing"));
    assert_eq!(
        plan_move(&rows, &roots, &command),
        Err(Rejection::InvalidParent)
    );
    command.destination.parent = Parent::Explicit(id("z"));
    assert_eq!(
        plan_move(&rows, &roots, &command),
        Err(Rejection::InvalidParent)
    );
    command = request(&["f"], "A", None);
    command.destination.parent = Parent::Explicit(id("f"));
    assert_eq!(
        plan_move(&rows, &roots, &command),
        Err(Rejection::WouldCycle)
    );
    let mut rows = rows;
    rows.iter_mut().find(|r| r.id == id("c")).unwrap().folder = true;
    command.destination.parent = Parent::Explicit(id("c"));
    assert_eq!(
        plan_move(&rows, &roots, &command),
        Err(Rejection::WouldCycle)
    );
    assert!(Selection::new(vec![]).is_err());
}
#[test]
fn malformed_forests_and_noncanonical_ranks_need_explicit_repair() {
    let (mut rows, roots) = fixture();
    rows.iter_mut().find(|r| r.id == id("f")).unwrap().parent = Some(id("c"));
    assert_eq!(
        plan_move(&rows, &roots, &request(&["b"], "B", None)),
        Err(Rejection::InvalidTree)
    );
    let (mut rows, roots) = fixture();
    rows.iter_mut().find(|r| r.id == id("q")).unwrap().rank = Some(StoredRank::from_wire(
        phi_core::wire::SettingValue::string("a0", 9),
    ));
    assert_eq!(
        plan_move(&rows, &roots, &request(&["b"], "B", None)),
        Err(Rejection::InvalidRank)
    );
}

#[test]
fn plan_is_independent_of_storage_enumeration_order_and_preserves_all_ids() {
    let (mut rows, mut roots) = fixture();
    let command = request(&["f", "b"], "B", Some(0));
    let expected = plan_move(&rows, &roots, &command).unwrap();
    rows.reverse();
    roots.reverse();
    assert_eq!(plan_move(&rows, &roots, &command).unwrap(), expected);
    let ids: std::collections::BTreeSet<_> = rows.iter().map(|r| r.id.clone()).collect();
    for change in expected {
        let row = rows.iter_mut().find(|r| r.id == change.id).unwrap();
        row.parent = Some(change.parent);
        row.owner = change.owner;
        row.index = change.index;
        if change.rank_changed {
            row.rank = Some(StoredRank::new(change.rank.unwrap(), 20).unwrap());
        }
    }
    assert_eq!(
        rows.iter()
            .map(|r| r.id.clone())
            .collect::<std::collections::BTreeSet<_>>(),
        ids
    );
    // A second identical move is a no-op after the original-position index rule.
    assert!(
        plan_move(
            &rows,
            &roots,
            &MoveRequest {
                source: owner("B"),
                ..command
            }
        )
        .unwrap()
        .is_empty()
    );
}

#[test]
fn untouched_unranked_neighbours_are_derived_not_user_edits() {
    let (mut rows, roots) = fixture();
    for row in &mut rows {
        if row.owner == owner("B") {
            row.rank = None;
        }
    }
    let changes = plan_move(&rows, &roots, &request(&["b"], "B", None)).unwrap();
    let neighbour = changes.iter().find(|r| r.id == id("q")).unwrap();
    assert!(neighbour.rank_changed && neighbour.rank_derived && !neighbour.moved);
    assert!(
        !changes
            .iter()
            .find(|r| r.id == id("b"))
            .unwrap()
            .rank_derived
    );
}
