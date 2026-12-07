use phi_core::{
    bookmarks::{creation::*, movement::*},
    commands::{EmptyTitle, Rejection, SpaceRef},
    ids::*,
};
fn id(s: &str) -> LocalTabId {
    LocalTabId::new(s.into()).unwrap()
}
fn owner() -> Owner {
    Owner {
        profile: LocalProfileId::new("Default".into()).unwrap(),
        space: SpaceRef::Default,
    }
}
#[test]
fn folder_creation_checks_destination_assigns_rank_and_preserves_root() {
    let rows = [TreeRow {
        id: id("root"),
        parent: None,
        folder: true,
        owner: owner(),
        index: 0,
        rank: None,
    }];
    let roots = [TreeRoot {
        id: id("root"),
        owner: owner(),
    }];
    let command = CreateFolder {
        title: "x\0y".into(),
        destination: Destination {
            owner: owner(),
            parent: Parent::UseRoot,
        },
        index: None,
    };
    let plan = plan_folder(&rows, &roots, &command, id("new")).unwrap();
    assert_eq!(plan.id, id("new"));
    assert_eq!(plan.title, "x\0y");
    assert_eq!(plan.rank, "V");
    assert_eq!(plan.index, 0);
    assert!(plan.neighbors.is_empty());
    assert_eq!(
        plan_folder(&rows, &roots, &command, id("root")),
        Err(Rejection::InvalidState)
    );
    let mut invalid = command;
    invalid.destination.parent = Parent::Explicit(id("missing"));
    assert_eq!(
        plan_folder(&rows, &roots, &invalid, id("new")),
        Err(Rejection::InvalidParent)
    );
}
#[test]
fn generated_local_ids_are_stable_distinct_from_operation_ids_and_domain_scoped() {
    let store = StoreId::from_bytes([1; 16]);
    let op = OperationId::from_bytes([2; 16]);
    let a = generate_local_tab_id(store, op, 0);
    assert_eq!(a, generate_local_tab_id(store, op, 0));
    assert_ne!(a.as_str(), op.to_uppercase());
    assert_ne!(a, generate_local_tab_id(store, op, 1));
    assert_ne!(
        a,
        generate_local_tab_id(StoreId::from_bytes([3; 16]), op, 0)
    );
    assert_ne!(
        a,
        generate_local_tab_id(store, OperationId::from_bytes([3; 16]), 0)
    );
    assert_eq!(a.as_str(), "FFA60931-F875-8C83-B776-360A33ACEF5F");
}

#[test]
fn bookmark_creation_distinguishes_input_text_serialized_bytes_and_empty_titles() {
    let rows = [TreeRow {
        id: id("root"),
        parent: None,
        folder: true,
        owner: owner(),
        index: 0,
        rank: None,
    }];
    let roots = [TreeRoot {
        id: id("root"),
        owner: owner(),
    }];
    let mut command = CreateBookmark {
        extra_panes: Vec::new(),
        url: UrlInput::UserText(" example.test/a b ".into()),
        title: None,
        empty_title: EmptyTitle::Preserve,
        secondary: None,
        assets: [None, None],
        destination: Destination {
            owner: owner(),
            parent: Parent::UseRoot,
        },
        index: Some(-1),
    };
    let plan = plan_bookmark(&rows, &roots, &command, id("new")).unwrap();
    assert_eq!(plan.url, "https://example.test/a%20b");
    assert_eq!(plan.node.title, plan.url);
    assert_eq!((plan.node.index, plan.node.rank.as_str()), (0, "V"));
    command.title = Some(String::new());
    assert_eq!(
        plan_bookmark(&rows, &roots, &command, id("new"))
            .unwrap()
            .node
            .title,
        ""
    );
    command.empty_title = EmptyTitle::UseUrl;
    assert_eq!(
        plan_bookmark(&rows, &roots, &command, id("new"))
            .unwrap()
            .node
            .title,
        plan.url
    );
    for invalid in ["", "https://a/%GG", "https://é.test/", "https://a/a b"] {
        command.url = UrlInput::Serialized(invalid.into());
        assert_eq!(
            plan_bookmark(&rows, &roots, &command, id("new")),
            Err(Rejection::InvalidUrl)
        );
    }
    for reference in ["relative/path", "../parent", "/local/path", "#fragment"] {
        command.url = UrlInput::Serialized(reference.into());
        assert_eq!(
            plan_bookmark(&rows, &roots, &command, id("new"))
                .unwrap()
                .url,
            reference
        );
    }
    let exact = "HTTP://EXAMPLE.test:80/a/../b?x=%2f";
    command.url = UrlInput::Serialized(exact.into());
    assert_eq!(
        plan_bookmark(&rows, &roots, &command, id("new"))
            .unwrap()
            .url,
        exact
    );
    command.secondary = Some(SecondaryBookmark {
        url: UrlInput::UserText("second.test".into()),
        title: Some(String::new()),
        layout: Some("future-layout\0".into()),
    });
    command.assets = [
        Some(LocalAsset::Encoded(vec![0, 255])),
        Some(LocalAsset::Bgra {
            bytes: vec![0, 255, 0, 255],
            width: 1,
            height: 1,
        }),
    ];
    let plan = plan_bookmark(&rows, &roots, &command, id("new")).unwrap();
    assert_eq!(plan.secondary_url.as_deref(), Some("https://second.test"));
    assert_eq!(plan.secondary_title, None);
    assert_eq!(plan.layout.as_deref(), Some("future-layout\0"));
    assert_eq!(plan.assets, command.assets);
    command.secondary.as_mut().unwrap().url = UrlInput::UserText("1a:bad".into());
    assert_eq!(
        plan_bookmark(&rows, &roots, &command, id("new")),
        Err(Rejection::InvalidUrl)
    );
    command.secondary = None;
    assert_eq!(
        plan_bookmark(&rows, &roots, &command, id("new")),
        Err(Rejection::InvalidAsset)
    );
}

#[test]
fn bgra_dimensions_cannot_overflow_or_disagree_with_asset_bytes() {
    for asset in [
        LocalAsset::Bgra {
            bytes: vec![0; 3],
            width: 1,
            height: 1,
        },
        LocalAsset::Bgra {
            bytes: vec![],
            width: u32::MAX,
            height: u32::MAX,
        },
    ] {
        assert_eq!(asset.validate(), Err(Rejection::InvalidAsset));
    }
    assert!(LocalAsset::Encoded(vec![0, 255, 0]).validate().is_ok());
}

/// Wider splits (slice 5): panes 3 and 4 resolve as the second pane's URL
/// does, an empty title is none, and they exist only with a second pane, at
/// most two.
#[test]
fn panes_three_and_four_resolve_as_the_second_pane_and_need_it() {
    let rows = [TreeRow {
        id: id("root"),
        parent: None,
        folder: true,
        owner: owner(),
        index: 0,
        rank: None,
    }];
    let roots = [TreeRoot {
        id: id("root"),
        owner: owner(),
    }];
    let pane = |url: UrlInput, title: Option<&str>| ExtraPane {
        url,
        title: title.map(str::to_owned),
    };
    let mut command = CreateBookmark {
        extra_panes: vec![
            pane(UrlInput::UserText(" c.test/a b ".into()), Some("C")),
            pane(UrlInput::Serialized("https://d.test/".into()), Some("")),
        ],
        url: UrlInput::Serialized("https://a.test/".into()),
        title: Some("A".into()),
        empty_title: EmptyTitle::Preserve,
        secondary: Some(SecondaryBookmark {
            url: UrlInput::Serialized("https://b.test/".into()),
            title: None,
            layout: None,
        }),
        assets: [None, None],
        destination: Destination {
            owner: owner(),
            parent: Parent::UseRoot,
        },
        index: None,
    };
    let plan = plan_bookmark(&rows, &roots, &command, id("new")).unwrap();
    assert_eq!(
        plan.extra_panes,
        [
            StoredPane {
                url: "https://c.test/a%20b".into(),
                title: Some("C".into())
            },
            StoredPane {
                url: "https://d.test/".into(),
                title: None
            },
        ]
    );
    // Without panes 3 and 4 the plan is otherwise the same.
    let mut pair = command.clone();
    pair.extra_panes.clear();
    assert_eq!(
        plan_bookmark(&rows, &roots, &pair, id("new")).unwrap(),
        BookmarkPlan {
            extra_panes: Vec::new(),
            ..plan.clone()
        }
    );
    // A URL that the creation check refuses refuses the command.
    for invalid in [
        UrlInput::UserText("   ".into()),
        UrlInput::Serialized("https://a/a b".into()),
    ] {
        let mut bad = command.clone();
        bad.extra_panes[1].url = invalid;
        assert_eq!(
            plan_bookmark(&rows, &roots, &bad, id("new")),
            Err(Rejection::InvalidUrl)
        );
    }
    // More than two, or any without a second pane, is `InvalidState`.
    let mut three = command.clone();
    three
        .extra_panes
        .push(pane(UrlInput::Serialized("https://e.test/".into()), None));
    assert_eq!(
        plan_bookmark(&rows, &roots, &three, id("new")),
        Err(Rejection::InvalidState)
    );
    command.secondary = None;
    assert_eq!(
        plan_bookmark(&rows, &roots, &command, id("new")),
        Err(Rejection::InvalidState)
    );
    command.extra_panes.truncate(1);
    assert_eq!(
        plan_bookmark(&rows, &roots, &command, id("new")),
        Err(Rejection::InvalidState)
    );
}
