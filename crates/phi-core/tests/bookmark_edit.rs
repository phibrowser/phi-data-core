use phi_core::{
    bookmarks::{
        creation::{ExtraPane, LocalAsset, StoredPane, UrlInput},
        editing::*,
        movement::Owner,
    },
    commands::{EmptyTitle, Rejection, SpaceRef},
    ids::{LocalProfileId, LocalSpaceId, LocalTabId},
};
use serde_json::Value;

fn owner() -> Owner {
    Owner {
        profile: LocalProfileId::new("A".into()).unwrap(),
        space: SpaceRef::Space(LocalSpaceId::new("work".into()).unwrap()),
    }
}
/// Panes 3 and 4 as a wider-splits case records them (a frozen case has none).
fn stored_panes(value: &Value) -> Vec<StoredPane> {
    value["extra_panes"]
        .as_array()
        .map_or_else(Vec::new, |panes| {
            panes
                .iter()
                .map(|pane| StoredPane {
                    url: pane["url"].as_str().unwrap().into(),
                    title: pane["title"].as_str().map(str::to_owned),
                })
                .collect()
        })
}
fn content(value: &Value) -> Content {
    Content {
        extra_panes: stored_panes(value),
        title: value["title"].as_str().unwrap().into(),
        url: value["url"].as_str().unwrap().into(),
        secondary_url: value["secondary_url"].as_str().map(str::to_owned),
        secondary_title: value["secondary_title"].as_str().map(str::to_owned),
        layout: value["layout"].as_str().map(str::to_owned),
        icon: value["icon"].as_str().unwrap().into(),
        assets: [None, None],
    }
}
fn patch(value: &Value, key: &str) -> Patch<String> {
    match value.get(key) {
        None => Patch::Keep,
        Some(Value::Null) => Patch::Clear,
        Some(s) => Patch::Set(s.as_str().unwrap().into()),
    }
}
fn request() -> EditBookmark {
    EditBookmark {
        extra_panes: phi_core::bookmarks::editing::Patch::Keep,
        id: LocalTabId::new("node".into()).unwrap(),
        owner: owner(),
        title: None,
        url: None,
        empty_title: EmptyTitle::Preserve,
        secondary_url: Patch::Keep,
        secondary_title: Patch::Keep,
        layout: Patch::Keep,
        icon: None,
        assets: [Patch::Keep, Patch::Keep],
    }
}
#[test]
fn independent_mac_edit_body_matches_content_without_copying_legacy_noop_dates() {
    let fixture: Value = serde_json::from_str(include_str!("fixtures/bookmark_edit.json")).unwrap();
    assert_eq!(
        fixture["source_revision"],
        // The reviewed Mac revision (`compatibility/baseline.json`, `sources.mac.reviewed`).
        "461fd42daf4496597c0fad5d9dc03ecda4678685"
    );
    let cases = fixture["cases"].as_array().unwrap();
    // 768 frozen random cases, then 13 labelled wider-splits cases (slice 5).
    assert_eq!(cases.len(), 781);
    let mut rejected = 0;
    let mut noops = 0;
    let mut local_only = 0;
    // Wider-splits cases where the Mac moves `contentUpdatedDate` and the
    // core makes a local-only change (target A: panes 3 and 4 are local).
    let mut local_where_legacy_stamps = Vec::new();
    for (index, case) in cases.iter().enumerate() {
        let before = content(&case["before"]);
        let expected = content(&case["after"]);
        let input = &case["patch"];
        let mut command = request();
        command.title = input["title"].as_str().map(str::to_owned);
        command.url = input["url"].as_str().map(|s| UrlInput::UserText(s.into()));
        command.empty_title = if input["preserve_empty"].as_bool().unwrap() {
            EmptyTitle::Preserve
        } else {
            EmptyTitle::UseUrl
        };
        command.secondary_url = match patch(input, "secondary_url") {
            Patch::Keep => Patch::Keep,
            Patch::Clear => Patch::Clear,
            Patch::Set(s) if s.is_empty() => Patch::Clear,
            Patch::Set(s) => Patch::Set(UrlInput::UserText(s)),
        };
        command.secondary_title = patch(input, "secondary_title");
        command.icon = input["icon"].as_str().map(str::to_owned);
        // The Mac's `splitExtraPanes`: nil keeps, `[]` clears, a list sets.
        command.extra_panes = match input.get("extra_panes").and_then(Value::as_array) {
            None => Patch::Keep,
            Some(panes) if panes.is_empty() => Patch::Clear,
            Some(panes) => Patch::Set(
                panes
                    .iter()
                    .map(|pane| ExtraPane {
                        url: UrlInput::UserText(pane["url"].as_str().unwrap().into()),
                        title: pane["title"].as_str().map(str::to_owned),
                    })
                    .collect(),
            ),
        };
        let planned = plan_edit(
            &command,
            Target {
                owner: &owner(),
                folder: case["before"]["folder"].as_bool().unwrap(),
                protected_root: false,
                content: &before,
            },
        );
        let label = case["label"].as_str();
        assert_eq!(label.is_some(), index >= 768, "{index}");
        match label {
            // Differences on purpose (implementer's design): the Mac drops
            // panes set on a bookmark without a second pane and stores a
            // fifth pane; the core refuses both, as it refuses a layout
            // without a second pane.
            Some("set-without-second-pane") => {
                assert!(case["error"].is_null());
                assert_eq!(expected, before);
                assert_eq!(planned, Err(Rejection::InvalidState));
                continue;
            }
            Some("three-panes") => {
                assert!(case["error"].is_null());
                assert_eq!(expected.extra_panes.len(), 3);
                assert_eq!(planned, Err(Rejection::InvalidState));
                continue;
            }
            Some(label) => {
                if let Ok(Some(plan)) = &planned
                    && !plan.sync_changes.content()
                    && case["legacy_content_changed"] == true
                {
                    local_where_legacy_stamps.push(label);
                }
            }
            None => {}
        }
        if case["error"].as_str() == Some("invalid_url") {
            assert_eq!(planned, Err(Rejection::InvalidUrl), "{index}");
            assert_eq!(before, expected);
            rejected += 1;
        } else {
            assert!(case["error"].is_null(), "unexpected oracle error");
            let planned = planned.unwrap();
            if let Some(plan) = &planned {
                // Slice 6: the layout alone is stamped but, as on the Mac, no
                // content edit; content changes stay those the Mac dates.
                if plan.sync_changes.content() {
                    assert_eq!(case["legacy_content_changed"], true);
                } else {
                    local_only += 1;
                }
            } else {
                noops += 1;
            }
            assert_eq!(
                planned.map_or(before, |p| p.content),
                expected,
                "case {index}: {input}"
            );
        }
    }
    assert!(rejected > 100 && noops > 20 && local_only > 20);
    // Slice 6 (was, under target A: `set`, `change`, `clear` and
    // `empty-title-is-nil` were local-only changes of the core while the Mac
    // moved its content edit date): an edit of panes 3 and 4 is a synced
    // content change now, so no case differs.
    assert!(
        local_where_legacy_stamps.is_empty(),
        "{local_where_legacy_stamps:?}"
    );
}

#[test]
fn local_only_changes_and_redundant_pane_cleanup_do_not_request_sync_stamps() {
    let mut old = Content {
        extra_panes: Vec::new(),
        title: "é".into(),
        url: "https://a/".into(),
        secondary_url: None,
        secondary_title: Some(String::new()),
        layout: Some("vertical".into()),
        icon: "default".into(),
        assets: [None, Some(LocalAsset::Encoded(vec![0, 255]))],
    };
    let mut command = request();
    command.secondary_url = Patch::Clear;
    command.secondary_title = Patch::Set("ignored".into());
    command.assets[1] = Patch::Set(LocalAsset::Bgra {
        bytes: vec![],
        width: 1,
        height: 1,
    });
    let plan = plan_edit(
        &command,
        Target {
            owner: &owner(),
            folder: false,
            protected_root: false,
            content: &old,
        },
    )
    .unwrap()
    .unwrap();
    assert!(!plan.sync_changes.any());
    assert_eq!(plan.assets_changed, [false, true]);
    assert_eq!(
        (
            plan.content.secondary_title,
            plan.content.layout,
            plan.content.assets[1].clone()
        ),
        (None, None, None)
    );
    command = request();
    command.icon = Some("custom".into());
    assert_eq!(
        plan_edit(
            &command,
            Target {
                owner: &owner(),
                folder: false,
                protected_root: false,
                content: &old
            }
        )
        .unwrap(),
        None
    );
    assert!(
        !plan_edit(
            &command,
            Target {
                owner: &owner(),
                folder: true,
                protected_root: false,
                content: &old
            }
        )
        .unwrap()
        .unwrap()
        .sync_changes
        .any()
    );
    old.secondary_url = Some("https://s/".into());
    command = request();
    command.layout = Patch::Set("horizontal".into());
    // Slice 6 (was: a layout-only change was local, the accepted M4 rule):
    // the layout is the synced `split_layout`, stamped but no content edit.
    assert_eq!(
        plan_edit(
            &command,
            Target {
                owner: &owner(),
                folder: false,
                protected_root: false,
                content: &old
            }
        )
        .unwrap()
        .unwrap()
        .sync_changes,
        SyncChanges {
            layout: true,
            ..SyncChanges::default()
        }
    );
    // Side by side again is the wire's default: `vertical` and none agree.
    old.layout = Some("vertical".into());
    command.layout = Patch::Clear;
    assert!(
        !plan_edit(
            &command,
            Target {
                owner: &owner(),
                folder: false,
                protected_root: false,
                content: &old
            }
        )
        .unwrap()
        .unwrap()
        .sync_changes
        .any()
    );
    command = request();
    command.assets[0] = Patch::Set(LocalAsset::Encoded(vec![1, 2]));
    assert!(
        !plan_edit(
            &command,
            Target {
                owner: &owner(),
                folder: false,
                protected_root: false,
                content: &old
            }
        )
        .unwrap()
        .unwrap()
        .sync_changes
        .any()
    );
}

#[test]
fn edit_validates_whole_intent_and_preserves_untouched_legacy_bytes() {
    let old = Content {
        extra_panes: Vec::new(),
        title: "é".into(),
        url: "legacy invalid % URL\0".into(),
        secondary_url: None,
        secondary_title: None,
        layout: None,
        icon: "default".into(),
        assets: [None, None],
    };
    let old_owner = owner();
    let target = || Target {
        owner: &old_owner,
        folder: false,
        protected_root: false,
        content: &old,
    };
    let mut command = request();
    command.title = Some("New".into());
    let plan = plan_edit(&command, target()).unwrap().unwrap();
    assert_eq!(plan.content.url, old.url);
    assert!(plan.sync_changes.title);
    assert!(!plan.sync_changes.url);
    command.secondary_url = Patch::Set(UrlInput::UserText("1a:bad".into()));
    assert_eq!(plan_edit(&command, target()), Err(Rejection::InvalidUrl));
    command = request();
    command.title = Some("e\u{301}".into());
    assert_eq!(plan_edit(&command, target()).unwrap(), None);
    command.assets[1] = Patch::Set(LocalAsset::Encoded(vec![1]));
    assert_eq!(plan_edit(&command, target()), Err(Rejection::InvalidAsset));
    command = request();
    command.layout = Patch::Set("vertical".into());
    assert_eq!(plan_edit(&command, target()), Err(Rejection::InvalidState));
    command = request();
    assert_eq!(
        plan_edit(
            &command,
            Target {
                protected_root: true,
                ..target()
            }
        ),
        Err(Rejection::ProtectedRoot)
    );
    command.owner.profile = LocalProfileId::new("B".into()).unwrap();
    assert_eq!(plan_edit(&command, target()), Err(Rejection::WrongOwner));
}

/// Wider splits (slice 5): the panes 3 and 4 patch. `Set` names one or two
/// panes (none is `Clear`, more than two is refused), needs a second pane
/// after the patch, and is a local-only change; `Clear` of the second pane
/// clears them and dominates a `Set`.
#[test]
fn the_panes_patch_is_local_needs_a_second_pane_and_yields_to_its_clear() {
    let pane = |url: &str, title: Option<&str>| ExtraPane {
        url: UrlInput::Serialized(url.into()),
        title: title.map(str::to_owned),
    };
    let stored = |url: &str, title: Option<&str>| StoredPane {
        url: url.into(),
        title: title.map(str::to_owned),
    };
    let old = Content {
        extra_panes: vec![stored("https://c.test/", Some("C"))],
        title: "T".into(),
        url: "https://a.test/".into(),
        secondary_url: Some("https://b.test/".into()),
        secondary_title: None,
        layout: Some("vertical".into()),
        icon: "default".into(),
        assets: [None, None],
    };
    let target = |content| Target {
        owner: &OWNER,
        folder: false,
        protected_root: false,
        content,
    };
    static OWNER: std::sync::LazyLock<Owner> = std::sync::LazyLock::new(owner);
    let mut command = request();
    command.extra_panes = Patch::Set(vec![
        pane("https://c.test/", Some("C")),
        pane("https://d.test/", Some("")),
    ]);
    let plan = plan_edit(&command, target(&old)).unwrap().unwrap();
    // Slice 6 (was: a local-only change): the panes are synced content.
    assert_eq!(
        plan.sync_changes,
        SyncChanges {
            extra_panes: true,
            ..SyncChanges::default()
        }
    );
    assert_eq!(
        plan.content.extra_panes,
        [
            stored("https://c.test/", Some("C")),
            stored("https://d.test/", None)
        ]
    );
    // The same panes again change nothing.
    command.extra_panes = Patch::Set(vec![pane("https://c.test/", Some("C"))]);
    assert_eq!(plan_edit(&command, target(&old)), Ok(None));
    command.extra_panes = Patch::Clear;
    let plan = plan_edit(&command, target(&old)).unwrap().unwrap();
    assert!(plan.sync_changes.extra_panes && plan.content.extra_panes.is_empty());
    for refused in [
        Vec::new(),
        vec![
            pane("https://c.test/", None),
            pane("https://d.test/", None),
            pane("https://e.test/", None),
        ],
    ] {
        command.extra_panes = Patch::Set(refused);
        assert_eq!(
            plan_edit(&command, target(&old)),
            Err(Rejection::InvalidState)
        );
    }
    command.extra_panes = Patch::Set(vec![pane("https://a/a b", None)]);
    assert_eq!(
        plan_edit(&command, target(&old)),
        Err(Rejection::InvalidUrl)
    );
    // Clearing the second pane clears panes 3 and 4 and dominates a set.
    command.extra_panes = Patch::Set(vec![pane("https://d.test/", None)]);
    command.secondary_url = Patch::Clear;
    let plan = plan_edit(&command, target(&old)).unwrap().unwrap();
    assert!(plan.content.extra_panes.is_empty() && plan.sync_changes.secondary_url);
    // A set needs a second pane after the patch: refused on a single
    // bookmark, applied when the same patch sets the second pane.
    let single = Content {
        extra_panes: Vec::new(),
        secondary_url: None,
        layout: None,
        ..old.clone()
    };
    command.secondary_url = Patch::Keep;
    assert_eq!(
        plan_edit(&command, target(&single)),
        Err(Rejection::InvalidState)
    );
    command.secondary_url = Patch::Set(UrlInput::Serialized("https://b.test/".into()));
    let plan = plan_edit(&command, target(&single)).unwrap().unwrap();
    assert_eq!(plan.content.extra_panes, [stored("https://d.test/", None)]);
    // Clearing panes that a single bookmark does not have is a no-op.
    command = request();
    command.extra_panes = Patch::Clear;
    assert_eq!(plan_edit(&command, target(&single)), Ok(None));
}
