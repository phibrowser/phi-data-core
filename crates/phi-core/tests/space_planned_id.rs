//! The planned ID of a Space creation is a function of the store and the
//! operation only (ABI 1.33, docs/architecture.md): a host may plan it before
//! it knows the command's content.

use phi_core::{
    commands::{Command, CreateSpace, PlannedIds, Request},
    ids::{
        LocalProfileId, LocalSpaceId, OperationId, StoreId, StoreRevision, generate_local_space_id,
        generate_local_tab_id,
    },
};

fn creation(
    operation: u8,
    store: u8,
    profile: &str,
    name: &str,
    after: Option<&str>,
    revision: Option<i64>,
) -> Request {
    Request {
        operation: OperationId::from_bytes([operation; 16]),
        store: StoreId::from_bytes([store; 16]),
        expected_revision: revision.map(|r| StoreRevision::new(r).unwrap()),
        command: Command::CreateSpace(CreateSpace {
            profile: LocalProfileId::new(profile.into()).unwrap(),
            name: name.into(),
            color_hex: format!("#{name}"),
            icon_name: format!("icon-{name}"),
            root_title: format!("root-{name}"),
            after: after.map(|a| LocalSpaceId::new(a.into()).unwrap()),
        }),
    }
}

#[test]
fn a_space_creation_plans_its_ids_from_the_store_and_the_operation_only() {
    let planned = creation(7, 5, "Default", "Work", None, None).planned_ids();
    assert_eq!(
        planned,
        PlannedIds::Space {
            id: generate_local_space_id(
                StoreId::from_bytes([5; 16]),
                OperationId::from_bytes([7; 16]),
                0
            ),
            root: generate_local_tab_id(
                StoreId::from_bytes([5; 16]),
                OperationId::from_bytes([7; 16]),
                0
            ),
        }
    );
    let others = [
        creation(7, 5, "Other", "Play", Some("default-space"), Some(3)),
        creation(7, 5, "Default", "", None, None),
        creation(7, 5, "Profile 1", "R1", Some("unknown"), None),
    ];
    for other in &others {
        // The same IDs whatever the content: a host can plan them first.
        assert_eq!(other.planned_ids(), planned);
        // The content is part of the command's digest, so a repeat of the
        // operation with other content is refused by the Store.
        assert_ne!(
            other.digest(),
            creation(7, 5, "Default", "Work", None, None).digest()
        );
    }
    // Another operation or another store plans other IDs.
    assert_ne!(
        creation(8, 5, "Default", "Work", None, None).planned_ids(),
        planned
    );
    assert_ne!(
        creation(7, 6, "Default", "Work", None, None).planned_ids(),
        planned
    );
}
