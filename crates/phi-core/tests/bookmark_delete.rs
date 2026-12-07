use phi_core::{
    bookmarks::{
        deletion::{self, DeleteRequest},
        movement::*,
    },
    commands::{Rejection, SpaceRef},
    ids::{LocalProfileId, LocalTabId},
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
        ("root", None, true, 0),
        ("f", Some("root"), true, 0),
        ("c", Some("f"), true, 0),
        ("g", Some("c"), false, 0),
        ("a", Some("root"), false, 1),
        ("z", Some("root"), false, 2),
    ]
    .into_iter()
    .map(|(name, parent, folder, index)| TreeRow {
        id: id(name),
        parent: parent.map(id),
        folder,
        owner: owner("A"),
        index,
        rank: None,
    })
    .collect();
    (
        rows,
        vec![TreeRoot {
            id: id("root"),
            owner: owner("A"),
        }],
    )
}
fn request(ids: &[&str]) -> DeleteRequest {
    DeleteRequest {
        selection: Selection::new(ids.iter().map(|i| id(i)).collect()).unwrap(),
        owner: owner("A"),
    }
}
#[test]
fn nested_duplicate_selection_deletes_each_descendant_once_and_only_reindexes_survivors() {
    let (mut rows, roots) = fixture();
    let plan = deletion::plan_delete(&rows, &roots, &request(&["c", "f", "f"])).unwrap();
    assert_eq!(plan.deleted, vec![id("g"), id("c"), id("f")]);
    assert_eq!(plan.reindexed, vec![(id("a"), 0), (id("z"), 1)]);
    rows.reverse();
    assert_eq!(
        deletion::plan_delete(&rows, &roots, &request(&["f", "c"])).unwrap(),
        plan
    );
    rows.retain(|r| !plan.deleted.contains(&r.id));
    for (id, index) in plan.reindexed {
        rows.iter_mut().find(|r| r.id == id).unwrap().index = index;
    }
    assert_eq!(
        deletion::plan_delete(&rows, &roots, &request(&["f"])),
        Err(Rejection::NotFound)
    );
}
#[test]
fn every_invalid_member_rejects_the_batch_and_corrupt_owner_or_cycle_is_never_repaired() {
    let (rows, roots) = fixture();
    for (selection, error) in [
        (&["f", "missing"][..], Rejection::NotFound),
        (&["f", "root"][..], Rejection::ProtectedRoot),
    ] {
        assert_eq!(
            deletion::plan_delete(&rows, &roots, &request(selection)),
            Err(error)
        );
    }
    let mut command = request(&["f"]);
    command.owner = owner("B");
    assert_eq!(
        deletion::plan_delete(&rows, &roots, &command),
        Err(Rejection::WrongOwner)
    );
    let mut corrupt = rows.clone();
    corrupt[2].owner = owner("B");
    assert_eq!(
        deletion::plan_delete(&corrupt, &roots, &request(&["f"])),
        Err(Rejection::InvalidTree)
    );
    corrupt = rows;
    corrupt[1].parent = Some(id("c"));
    assert_eq!(
        deletion::plan_delete(&corrupt, &roots, &request(&["f"])),
        Err(Rejection::InvalidTree)
    );
}
#[test]
fn deep_subtree_deletion_is_iterative() {
    let rows: Vec<_> = (0..20_000)
        .map(|n| TreeRow {
            id: id(&format!("n{n:05}")),
            parent: (n > 0).then(|| id(&format!("n{:05}", n - 1))),
            folder: true,
            owner: owner("A"),
            index: 0,
            rank: None,
        })
        .collect();
    let roots = [TreeRoot {
        id: rows[0].id.clone(),
        owner: owner("A"),
    }];
    let plan = deletion::plan_delete(&rows, &roots, &request(&["n00001"])).unwrap();
    assert_eq!(plan.deleted.len(), 19_999);
    assert_eq!(plan.deleted[0], id("n19999"));
    assert_eq!(plan.deleted.last(), Some(&id("n00001")));
    assert!(plan.reindexed.is_empty());
}
