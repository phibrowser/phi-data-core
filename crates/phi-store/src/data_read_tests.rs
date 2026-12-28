use super::first_rows::{Empty, STORE, initialize, native};
use super::*;
use crate::data::read::{
    self, Appearance, Content, Family, Number, Palette, PendingScope, Profile, Snapshot, Space,
};
use phi_core::{
    bookmarks::editing::Patch,
    bookmarks::{
        creation::{CreateBookmark, CreateFolder, UrlInput},
        deletion::DeleteRequest,
        movement::{Destination, MoveRequest, Owner, Parent, Selection},
    },
    commands::{
        CreateSpace, EditSpace, EditSpaceOpacity, EmptyTitle, InitializeAccount, PaletteHarmony,
        PlannedIds, RebindSpace, RenameBookmark, SetSpacePresentation, SetSpaceTheme,
        SpacePresentation, SpaceTheme, ThemePalette,
    },
    ids::{Generation, LocalSpaceId, LocalTabId},
    numeric::FiniteReal,
    pins::{self, Scope},
    rules,
    settings::{ALL, Key, Ownership},
    wire::Scalar,
};

fn profile(id: &str) -> LocalProfileId {
    LocalProfileId::new(id.into()).unwrap()
}
fn space(id: &str) -> LocalSpaceId {
    LocalSpaceId::new(id.into()).unwrap()
}
fn request(op: u8, command: Command) -> Request {
    Request {
        operation: OperationId::from_bytes([op; 16]),
        store: StoreId::from_bytes(STORE),
        expected_revision: None,
        command,
    }
}
fn all(store: &Store<'_, '_>) -> Vec<Snapshot> {
    Family::ALL
        .into_iter()
        .map(|family| store.read(store.token(), family).unwrap())
        .collect()
}
/// Runs one command and checks two rules. The change feed: a family whose
/// content changed is a family that the command names. The planned IDs: an
/// answer that names created objects names exactly the IDs that the request
/// plans without the store.
fn run(store: &mut Store<'_, '_>, op: u8, command: Command) -> Outcome {
    let before = all(store);
    let named = read::families(&command);
    let sent = request(op, command);
    let outcome = store.execute_at(store.token(), &sent, date()).unwrap();
    match (&outcome, sent.planned_ids()) {
        (
            Outcome::SpaceCreated { id, root, .. },
            PlannedIds::Space {
                id: space,
                root: folder,
            },
        ) => {
            assert_eq!((id, root), (&space, &folder), "operation {op}")
        }
        (Outcome::Created { ids, .. }, PlannedIds::Rows(rows)) => {
            assert_eq!(ids, &rows, "operation {op}")
        }
        (Outcome::RulesCreated { ids, .. }, PlannedIds::Rules(rules)) => {
            assert_eq!(ids, &rules, "operation {op}")
        }
        // The rows of a transfer to another owner depend on the store.
        (Outcome::Created { .. }, PlannedIds::None) => {
            assert!(
                matches!(sent.command, Command::TransferPin(_)),
                "operation {op}"
            )
        }
        (
            Outcome::SpaceCreated { .. } | Outcome::Created { .. } | Outcome::RulesCreated { .. },
            planned,
        ) => panic!("operation {op}: {outcome:?} against {planned:?}"),
        // An accepted creation always answers with its IDs.
        (Outcome::Changed(_), planned) => {
            assert_eq!(planned, PlannedIds::None, "operation {op}")
        }
        _ => {}
    }
    for (old, new) in before.iter().zip(all(store)) {
        assert_eq!(new.revision, outcome.revision(), "operation {op}");
        assert_eq!(new.store, StoreId::from_bytes(STORE));
        if old.content != new.content {
            assert!(
                named.contains(&new.content.family()),
                "operation {op} changed {:?} without naming it",
                new.content.family()
            );
        }
    }
    outcome
}
fn strip(store: &Store<'_, '_>) -> (Vec<Space>, LocalSpaceId) {
    match store.read(store.token(), Family::Spaces).unwrap().content {
        Content::Spaces {
            strip,
            default_space,
        } => (strip, default_space),
        other => panic!("{other:?}"),
    }
}
fn names(store: &Store<'_, '_>) -> Vec<String> {
    strip(store).0.into_iter().map(|space| space.name).collect()
}

#[test]
fn snapshots_follow_the_commands_and_every_change_is_a_named_family() {
    let e = Empty::new();
    let mut lock = locking::AccountLock::acquire(&e.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &e.identity).unwrap();
    let mut store = Store::open(&mut control, &e.path).unwrap();
    // An empty account: no Profile, no Space, and the reserved holder.
    let empty = all(&store);
    assert_eq!(empty[0].content, Content::Profiles(vec![]));
    assert_eq!(
        empty[1].content,
        Content::Spaces {
            strip: vec![],
            default_space: space("default-space"),
        }
    );
    assert!(empty.iter().all(|s| s.revision.get() == 0));

    let first = initialize(
        1,
        vec![native("Default", "Person 1"), native("Profile 1", "")],
        "Default",
        "Bookmarks",
    );
    let outcome = run(&mut store, 1, first.command);
    assert_eq!(outcome, Outcome::Changed(StoreRevision::new(1).unwrap()));
    let snapshot = store.read(store.token(), Family::Profiles).unwrap();
    assert_eq!(snapshot.revision.get(), 1);
    assert_eq!(
        snapshot.content,
        Content::Profiles(vec![
            Profile {
                id: profile("Default"),
                display_name: Some("Person 1".into()),
                available: true,
                device_only: false,
                in_account: false,
                leaving_account: false,
            },
            Profile {
                id: profile("Profile 1"),
                display_name: None,
                available: true,
                device_only: false,
                in_account: false,
                leaving_account: false,
            },
        ])
    );
    let default = Space {
        id: space("default-space"),
        profile: profile("Default"),
        name: InitializeAccount::SPACE_NAME.into(),
        color_hex: InitializeAccount::SPACE_COLOR_HEX.into(),
        icon_name: InitializeAccount::SPACE_ICON_NAME.into(),
        profile_available: true,
        appearance: Appearance::default(),
    };
    assert_eq!(strip(&store), (vec![default], space("default-space")));

    let Outcome::SpaceCreated { id: work, .. } = run(
        &mut store,
        2,
        Command::CreateSpace(CreateSpace {
            profile: profile("Default"),
            name: "Work".into(),
            color_hex: "#123456".into(),
            icon_name: "phi:work".into(),
            root_title: "Bookmarks".into(),
            after: Some(space("default-space")),
        }),
    ) else {
        panic!()
    };
    assert_eq!(names(&store), ["Default", "Work"]);
    run(
        &mut store,
        3,
        Command::ReorderSpaces(vec![work.clone(), space("default-space")]),
    );
    assert_eq!(names(&store), ["Work", "Default"]);
    run(
        &mut store,
        4,
        Command::EditSpace(EditSpace {
            id: space("default-space"),
            name: Some("Home".into()),
            color_hex: None,
            icon_name: None,
        }),
    );
    assert_eq!(names(&store), ["Work", "Home"]);
    run(&mut store, 5, Command::SetDefaultSpace(work.clone()));
    assert_eq!(strip(&store).1, work);
    run(
        &mut store,
        6,
        Command::RebindSpace(RebindSpace {
            id: work.clone(),
            profile: profile("Profile 1"),
        }),
    );
    assert_eq!(strip(&store).0[0].profile, profile("Profile 1"));

    let after = all(&store);
    // A rejected command changes no revision and no snapshot.
    let rejected = run(&mut store, 10, Command::SetDefaultSpace(space("missing")));
    assert!(matches!(rejected, Outcome::Rejected { .. }));
    assert_eq!(all(&store), after);
}

#[test]
fn the_strip_leaves_out_hidden_and_incognito_rows_and_marks_unavailable_owners() {
    let e = Empty::new();
    let mut lock = locking::AccountLock::acquire(&e.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &e.identity).unwrap();
    let mut store = Store::open(&mut control, &e.path).unwrap();
    let first = initialize(
        1,
        vec![native("Default", "Person 1"), native("Profile 1", "Work")],
        "Default",
        "Bookmarks",
    );
    store.execute_at(store.token(), &first, date()).unwrap();
    for (op, name, owner) in [(2, "Hidden", "Default"), (3, "Other", "Profile 1")] {
        let outcome = store
            .execute_at(
                store.token(),
                &request(
                    op,
                    Command::CreateSpace(CreateSpace {
                        profile: profile(owner),
                        name: name.into(),
                        color_hex: "#123456".into(),
                        icon_name: "phi:x".into(),
                        root_title: "Bookmarks".into(),
                        after: None,
                    }),
                ),
                date(),
            )
            .unwrap();
        assert!(matches!(outcome, Outcome::SpaceCreated { .. }));
    }
    assert_eq!(names(&store), ["Default", "Hidden", "Other"]);
    // Synthetic row states that only other owners write: a Space that a
    // deletion hid, a runtime Incognito row, and a Profile that is not
    // available. Nothing is committed through a command here.
    store
        .db
        .execute_batch(
            "UPDATE spaces SET visibility=1 WHERE name='Hidden';
             INSERT INTO spaces SELECT 'space.incognito.1',profile_id,'Private',color_hex,icon_name,9,9,created_at,updated_at,0,revision FROM spaces WHERE local_id='default-space';
             INSERT INTO spaces SELECT 'incognito-space',profile_id,'Legacy private',color_hex,icon_name,8,8,created_at,updated_at,0,revision FROM spaces WHERE local_id='default-space';
             UPDATE profiles SET availability=1 WHERE local_id='Profile 1';",
        )
        .unwrap();
    let (strip, _) = strip(&store);
    assert_eq!(
        strip
            .iter()
            .map(|space| (space.name.as_str(), space.profile_available))
            .collect::<Vec<_>>(),
        [("Default", true), ("Other", false)]
    );
    match store.read(store.token(), Family::Profiles).unwrap().content {
        Content::Profiles(profiles) => assert_eq!(
            profiles
                .iter()
                .map(|p| (p.id.as_str(), p.available))
                .collect::<Vec<_>>(),
            [("Default", true), ("Profile 1", false)]
        ),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_read_needs_the_current_mount_and_writes_nothing() {
    let e = Empty::new();
    let mut lock = locking::AccountLock::acquire(&e.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &e.identity).unwrap();
    let mut store = Store::open(&mut control, &e.path).unwrap();
    store
        .execute_at(
            store.token(),
            &initialize(
                1,
                vec![native("Default", "Person 1")],
                "Default",
                "Bookmarks",
            ),
            date(),
        )
        .unwrap();
    let token = store.token();
    let digest = |store: &Store<'_, '_>| {
        store
            .db
            .query_row(
                "SELECT view_revision,storage_commit_sequence FROM store_meta",
                [],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
            )
            .unwrap()
    };
    let before = digest(&store);
    for family in Family::ALL {
        let first = store.read(token, family).unwrap();
        assert_eq!(store.read(token, family).unwrap(), first);
        assert_eq!(first.content.family(), family);
    }
    assert_eq!(digest(&store), before);
    assert!(store.db.is_autocommit(), "the read transaction ended");
    store.close(&snapshot::Control::default(), |_| {}).unwrap();
    let after = e.scan();
    // A token of an earlier mount reads nothing.
    let store = Store::open(&mut control, &e.path).unwrap();
    assert_eq!(
        store.read(token, Family::Spaces).unwrap_err(),
        Error::StaleSession
    );
    assert!(store.read(store.token(), Family::Spaces).is_ok());
    drop(store);
    assert_eq!(e.scan(), after);
}

#[test]
fn the_appearance_follows_theme_opacity_and_presentation_commands() {
    let e = Empty::new();
    let mut lock = locking::AccountLock::acquire(&e.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &e.identity).unwrap();
    let mut store = Store::open(&mut control, &e.path).unwrap();
    let first = initialize(
        1,
        vec![native("Default", "Person 1")],
        "Default",
        "Bookmarks",
    );
    run(&mut store, 1, first.command);
    let Outcome::SpaceCreated { id: work, .. } = run(
        &mut store,
        2,
        Command::CreateSpace(CreateSpace {
            profile: profile("Default"),
            name: "Work".into(),
            color_hex: "#123456".into(),
            icon_name: "phi:work".into(),
            root_title: "Bookmarks".into(),
            after: None,
        }),
    ) else {
        panic!()
    };
    let of = |store: &Store<'_, '_>, id: &LocalSpaceId| {
        strip(store)
            .0
            .into_iter()
            .find(|space| &space.id == id)
            .unwrap()
    };
    // A new Space and the first-launch default Space have no override.
    assert_eq!(of(&store, &work).appearance, Appearance::default());
    assert_eq!(
        of(&store, &space("default-space")).appearance,
        Appearance::default()
    );
    let real = |value: f64| FiniteReal::new(value).unwrap();
    let number = |value: f64| Some(Number::new(value));

    // A pinned theme writes the theme and the Space's colour in one command.
    let changed = |outcome: Outcome| assert!(matches!(outcome, Outcome::Changed(_)), "{outcome:?}");
    changed(run(
        &mut store,
        3,
        Command::SetSpaceTheme(SetSpaceTheme {
            id: work.clone(),
            theme: SpaceTheme::Pinned {
                theme: "ocean".into(),
                resolved_color_hex: "#0A84FF".into(),
            },
            keep_palette: false,
        }),
    ));
    let row = of(&store, &work);
    assert_eq!(row.appearance.theme.as_deref(), Some("ocean"));
    assert_eq!(row.color_hex, "#0A84FF");

    changed(run(
        &mut store,
        4,
        Command::EditSpaceOpacity(EditSpaceOpacity {
            id: work.clone(),
            light: Patch::Set(real(0.25)),
            dark: Patch::Set(real(0.75)),
        }),
    ));
    changed(run(
        &mut store,
        5,
        Command::EditSpaceOpacity(EditSpaceOpacity {
            id: work.clone(),
            light: Patch::Keep,
            dark: Patch::Clear,
        }),
    ));
    let row = of(&store, &work);
    assert_eq!(row.appearance.opacity_light, number(0.25));
    assert_eq!(row.appearance.opacity_dark, None);

    for (op, value) in [
        (6, SpacePresentation::PureThemeSlider(real(40.0))),
        (7, SpacePresentation::OverlayLightSaturation(real(0.3))),
        (8, SpacePresentation::OverlayDarkSaturation(real(0.6))),
    ] {
        changed(run(
            &mut store,
            op,
            Command::SetSpacePresentation(SetSpacePresentation {
                id: work.clone(),
                value,
            }),
        ));
    }
    let row = of(&store, &work);
    assert_eq!(row.appearance.pure_theme_slider, number(40.0));
    assert_eq!(row.appearance.overlay_light_saturation, number(0.3));
    // Dark saturation writes the overlay role and the window background role.
    assert_eq!(row.appearance.overlay_dark_saturation, number(0.6));
    assert_eq!(
        row.appearance.window_background_dark_saturation,
        number(0.6)
    );
    assert_eq!(row.appearance.palette, None);

    changed(run(
        &mut store,
        9,
        Command::SetSpacePresentation(SetSpacePresentation {
            id: work.clone(),
            value: SpacePresentation::ThemePalette(ThemePalette {
                hue: real(0.75),
                saturation: real(0.5),
                brightness: real(1.0),
                harmony: PaletteHarmony::Analogous,
            }),
        }),
    ));
    assert_eq!(
        of(&store, &work).appearance.palette,
        Some(Palette {
            hue: Number::new(0.75),
            saturation: Number::new(0.5),
            brightness: Number::new(1.0),
            harmony: PaletteHarmony::Analogous,
        })
    );
    // The other Space keeps no override, and the values survive a remount.
    assert_eq!(
        of(&store, &space("default-space")).appearance,
        Appearance::default()
    );
    let before = strip(&store);
    store.close(&snapshot::Control::default(), |_| {}).unwrap();
    let store = Store::open(&mut control, &e.path).unwrap();
    assert_eq!(strip(&store), before);
}

/// The Pins family as scope, generation, pending request and `(owner, title,
/// partner title, layout)` rows.
type PinView = (
    Scope,
    i64,
    Option<PendingScope>,
    Vec<(pins::Owner, String, Option<String>, Option<String>)>,
);
fn pin_view(store: &Store<'_, '_>) -> PinView {
    match store.read(store.token(), Family::Pins).unwrap().content {
        Content::Pins {
            scope,
            generation,
            pending,
            pins,
        } => {
            let title = |id: &LocalTabId| pins.iter().find(|p| &p.id == id).unwrap().title.clone();
            let rows = pins
                .iter()
                .map(|pin| {
                    (
                        pin.owner.clone(),
                        pin.title.clone(),
                        pin.partner.as_ref().map(title),
                        pin.layout.clone(),
                    )
                })
                .collect();
            (scope, generation.get(), pending, rows)
        }
        other => panic!("{other:?}"),
    }
}
fn pin_id(store: &Store<'_, '_>, title: &str) -> LocalTabId {
    match store.read(store.token(), Family::Pins).unwrap().content {
        Content::Pins { pins, .. } => pins.into_iter().find(|p| p.title == title).unwrap().id,
        other => panic!("{other:?}"),
    }
}
fn new_pin(title: &str, partner: Option<usize>) -> pins::NewPin {
    pins::NewPin {
        panes: Vec::new(),
        title: title.into(),
        url: UrlInput::UserText(format!("{}.test", title.to_lowercase())),
        partner,
        layout: partner.map(|_| "vertical".into()),
    }
}

#[test]
fn pins_show_the_actual_scope_only_and_follow_scope_requests() {
    let e = Empty::new();
    let mut lock = locking::AccountLock::acquire(&e.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &e.identity).unwrap();
    let mut store = Store::open(&mut control, &e.path).unwrap();
    let first = initialize(
        1,
        vec![native("Default", "Person 1"), native("Profile 1", "Work")],
        "Default",
        "Bookmarks",
    );
    run(&mut store, 1, first.command);
    // A store without a scope register: the native default scope, no Pin.
    assert_eq!(pin_view(&store), (Scope::Profile, 0, None, vec![]));
    let generation = |value: i64| Generation::new(value).unwrap();
    let in_default = || pins::Owner::Profile(profile("Default"));
    let in_other = || pins::Owner::Profile(profile("Profile 1"));
    let create = |owner: pins::Owner, generation: Generation, entries: Vec<pins::NewPin>| {
        Command::CreatePins(pins::Create {
            owner,
            scope_generation: generation,
            entries,
            index: None,
        })
    };
    let created = |outcome: Outcome, count: usize| match outcome {
        Outcome::Created { ids, .. } => assert_eq!(ids.len(), count),
        other => panic!("{other:?}"),
    };
    let pair = run(
        &mut store,
        2,
        create(
            in_default(),
            generation(0),
            vec![new_pin("A", Some(1)), new_pin("B", Some(0))],
        ),
    );
    created(pair, 2);
    let other = run(
        &mut store,
        3,
        create(in_other(), generation(0), vec![new_pin("C", None)]),
    );
    created(other, 1);
    let split = |title: &str, partner: &str| {
        (
            in_default(),
            title.to_owned(),
            Some(partner.to_owned()),
            Some("vertical".to_owned()),
        )
    };
    let single = |owner: pins::Owner, title: &str| (owner, title.to_owned(), None, None);
    assert_eq!(
        pin_view(&store).3,
        [split("A", "B"), split("B", "A"), single(in_other(), "C")]
    );
    let id = pin_id(&store, "C");
    run(
        &mut store,
        4,
        Command::EditPin(pins::Edit {
            id,
            owner: in_other(),
            scope_generation: generation(0),
            title: Some("C2".into()),
            url: None,
        }),
    );
    let id = pin_id(&store, "A");
    run(
        &mut store,
        5,
        Command::SetPinSplit(pins::SetPinSplit {
            panes: Vec::new(),
            id,
            owner: in_default(),
            scope_generation: generation(0),
            partner: None,
            layout: Patch::Keep,
        }),
    );
    let id = pin_id(&store, "B");
    run(
        &mut store,
        6,
        Command::TransferPin(pins::TransferRequest {
            transfer: pins::Transfer {
                id,
                source: in_default(),
                target: in_default(),
                partner_hint: None,
                index: 0,
                index_includes_source: true,
            },
            scope_generation: generation(0),
        }),
    );
    let rows = pin_view(&store).3;
    assert_eq!(
        rows.iter().map(|row| row.1.as_str()).collect::<Vec<_>>(),
        ["B", "A", "C2"],
        "owner order, then the index inside one owner"
    );
    assert!(
        rows.iter().all(|row| row.2.is_none()),
        "the pair is unsplit"
    );

    // A scope request is pending: the scope and the rows do not change yet.
    let requested = run(
        &mut store,
        7,
        Command::ChangePinScope(pins::scope::ChangeScope {
            source: Scope::Profile,
            target: Scope::Space,
            generation: generation(0),
            preferred_profile: None,
            preferred_space: None,
        }),
    );
    assert!(matches!(requested, Outcome::PinScopeRequested { .. }));
    let transition = OperationId::from_bytes([7; 16]);
    let (scope, _, pending, pending_rows) = pin_view(&store);
    assert_eq!(scope, Scope::Profile);
    assert_eq!(
        pending,
        Some(PendingScope {
            transition,
            target: Scope::Space,
            desired_revision: requested.revision(),
        })
    );
    assert_eq!(pending_rows, rows);

    // The conversion: Pins of a Profile move to its Spaces. The Profile rows
    // stay as backups and are not shown. `Profile 1` has no Space, so its Pin
    // is dormant and not shown either.
    let applied = run(
        &mut store,
        8,
        Command::ApplyPinScope(pins::scope::ApplyScope {
            transition,
            desired_revision: requested.revision(),
        }),
    );
    assert!(matches!(applied, Outcome::Changed(_)), "{applied:?}");
    let (scope, current, pending, rows) = pin_view(&store);
    assert_eq!((scope, pending), (Scope::Space, None));
    assert!(current > 0, "the conversion advanced the generation");
    let in_default_space = || pins::Owner::Space {
        profile: profile("Default"),
        space: SpaceRef::Default,
    };
    assert_eq!(
        rows,
        [
            single(in_default_space(), "B"),
            single(in_default_space(), "A")
        ]
    );
    let stored: (i64, i64, i64) = store
        .db
        .query_row(
            "SELECT count(*),sum(pin_dormant),sum(pin_owner_kind=1) FROM tab_rows WHERE row_kind=3",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert!(
        stored.0 > 2 && stored.1 >= 1 && stored.2 >= 1,
        "more rows are stored than shown: {stored:?}"
    );

    // Under the Space scope a Pin follows its Space to another Profile.
    let Outcome::SpaceCreated { id: work, .. } = run(
        &mut store,
        9,
        Command::CreateSpace(CreateSpace {
            profile: profile("Default"),
            name: "Work".into(),
            color_hex: "#123456".into(),
            icon_name: "phi:work".into(),
            root_title: "Bookmarks".into(),
            after: None,
        }),
    ) else {
        panic!()
    };
    let in_work = |owner: &str| pins::Owner::Space {
        profile: profile(owner),
        space: SpaceRef::Space(work.clone()),
    };
    run(
        &mut store,
        10,
        create(
            in_work("Default"),
            generation(current),
            vec![new_pin("W", None)],
        ),
    );
    assert!(
        pin_view(&store)
            .3
            .contains(&single(in_work("Default"), "W"))
    );
    run(
        &mut store,
        11,
        Command::RebindSpace(RebindSpace {
            id: work.clone(),
            profile: profile("Profile 1"),
        }),
    );
    let rows = pin_view(&store).3;
    assert!(
        rows.contains(&single(in_work("Profile 1"), "W")),
        "{rows:?}"
    );
    assert!(!rows.contains(&single(in_work("Default"), "W")));
    // The list is the same after a remount.
    let before = pin_view(&store);
    store.close(&snapshot::Control::default(), |_| {}).unwrap();
    let store = Store::open(&mut control, &e.path).unwrap();
    assert_eq!(pin_view(&store), before);
}

/// The Bookmarks family as `(owner Space, depth, folder, title)` rows.
fn tree(store: &Store<'_, '_>) -> Vec<(String, usize, bool, String)> {
    let Content::Bookmarks(rows) = store
        .read(store.token(), Family::Bookmarks)
        .unwrap()
        .content
    else {
        panic!()
    };
    let mut depth: std::collections::BTreeMap<LocalTabId, usize> = Default::default();
    rows.into_iter()
        .map(|row| {
            // A parent always comes before its children.
            let level = row.parent.as_ref().map_or(0, |parent| depth[parent] + 1);
            depth.insert(row.id.clone(), level);
            let owner = match &row.owner.space {
                SpaceRef::Default => format!("{}/default", row.owner.profile.as_str()),
                SpaceRef::Space(_) => format!("{}/space", row.owner.profile.as_str()),
            };
            (owner, level, row.folder, row.title)
        })
        .collect()
}
fn bookmark_id(store: &Store<'_, '_>, title: &str) -> LocalTabId {
    let Content::Bookmarks(rows) = store
        .read(store.token(), Family::Bookmarks)
        .unwrap()
        .content
    else {
        panic!()
    };
    rows.into_iter().find(|row| row.title == title).unwrap().id
}

#[test]
fn bookmarks_show_every_visible_tree_parents_first_and_in_sibling_order() {
    let e = Empty::new();
    let mut lock = locking::AccountLock::acquire(&e.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &e.identity).unwrap();
    let mut store = Store::open(&mut control, &e.path).unwrap();
    assert_eq!(tree(&store), vec![]);
    let first = initialize(
        1,
        vec![native("Default", "Person 1")],
        "Default",
        "Bookmarks",
    );
    run(&mut store, 1, first.command);
    let row = |owner: &str, depth: usize, folder: bool, title: &str| {
        (owner.to_owned(), depth, folder, title.to_owned())
    };
    // The first rows gave the owner its root.
    assert_eq!(tree(&store), [row("Default/default", 0, true, "Bookmarks")]);
    let default = || Owner {
        profile: profile("Default"),
        space: SpaceRef::Default,
    };
    let into = |owner: Owner, parent: Parent| Destination { owner, parent };
    let created = |outcome: Outcome| match outcome {
        Outcome::Created { ids, .. } => ids.into_iter().next().unwrap(),
        other => panic!("{other:?}"),
    };
    let reading = created(run(
        &mut store,
        2,
        Command::CreateFolder(CreateFolder {
            title: "Reading".into(),
            destination: into(default(), Parent::UseRoot),
            index: None,
        }),
    ));
    let bookmark = |title: &str, destination: Destination, index: Option<i64>| {
        Command::CreateBookmark(CreateBookmark {
            extra_panes: Vec::new(),
            url: UrlInput::UserText(format!("{}.test", title.to_lowercase())),
            title: Some(title.into()),
            empty_title: EmptyTitle::Preserve,
            secondary: None,
            assets: [None, None],
            destination,
            index,
        })
    };
    run(
        &mut store,
        3,
        bookmark(
            "Deep",
            into(default(), Parent::Explicit(reading.clone())),
            None,
        ),
    );
    // Index 0 puts the new bookmark before the folder.
    run(
        &mut store,
        4,
        bookmark("First", into(default(), Parent::UseRoot), Some(0)),
    );
    let Outcome::SpaceCreated { id: work, .. } = run(
        &mut store,
        5,
        Command::CreateSpace(CreateSpace {
            profile: profile("Default"),
            name: "Work".into(),
            color_hex: "#123456".into(),
            icon_name: "phi:work".into(),
            root_title: "Work bookmarks".into(),
            after: None,
        }),
    ) else {
        panic!()
    };
    let in_work = || Owner {
        profile: profile("Default"),
        space: SpaceRef::Space(work.clone()),
    };
    run(
        &mut store,
        6,
        bookmark("Task", into(in_work(), Parent::UseRoot), None),
    );
    assert_eq!(
        tree(&store),
        [
            row("Default/default", 0, true, "Bookmarks"),
            row("Default/default", 1, false, "First"),
            row("Default/default", 1, true, "Reading"),
            row("Default/default", 2, false, "Deep"),
            row("Default/space", 0, true, "Work bookmarks"),
            row("Default/space", 1, false, "Task"),
        ]
    );
    let Content::Bookmarks(rows) = store
        .read(store.token(), Family::Bookmarks)
        .unwrap()
        .content
    else {
        panic!()
    };
    let deep = rows.iter().find(|row| row.title == "Deep").unwrap();
    assert_eq!(deep.parent.as_ref(), Some(&reading));
    assert_eq!(deep.owner, default());
    assert!(deep.url.contains("deep.test"), "{}", deep.url);
    assert!(rows[0].parent.is_none() && rows[4].parent.is_none());

    let id = bookmark_id(&store, "Deep");
    run(
        &mut store,
        7,
        Command::RenameBookmark(RenameBookmark {
            id,
            profile: profile("Default"),
            space: SpaceRef::Default,
            title: "Deeper".into(),
            empty_title: EmptyTitle::Preserve,
        }),
    );
    // A folder moves with its subtree into another owner.
    run(
        &mut store,
        8,
        Command::MoveBookmarks(MoveRequest {
            selection: Selection::new(vec![reading.clone()]).unwrap(),
            source: default(),
            destination: into(in_work(), Parent::UseRoot),
            index: Some(0),
        }),
    );
    let id = bookmark_id(&store, "First");
    run(
        &mut store,
        9,
        Command::DeleteBookmarks(DeleteRequest {
            selection: Selection::new(vec![id]).unwrap(),
            owner: default(),
        }),
    );
    let moved = [
        row("Default/default", 0, true, "Bookmarks"),
        row("Default/space", 0, true, "Work bookmarks"),
        row("Default/space", 1, true, "Reading"),
        row("Default/space", 2, false, "Deeper"),
        row("Default/space", 1, false, "Task"),
    ];
    assert_eq!(tree(&store), moved);
    // The Space takes its tree to another Profile.
    initialize_second_profile(&mut store);
    run(
        &mut store,
        10,
        Command::RebindSpace(RebindSpace {
            id: work.clone(),
            profile: profile("Profile 1"),
        }),
    );
    let rebound: Vec<_> = moved
        .iter()
        .map(|(owner, depth, folder, title)| {
            let owner = owner.replace("Default/space", "Profile 1/space");
            (owner, *depth, *folder, title.clone())
        })
        .collect();
    assert_eq!(tree(&store), rebound);
    let before = tree(&store);
    store.close(&snapshot::Control::default(), |_| {}).unwrap();
    let store = Store::open(&mut control, &e.path).unwrap();
    assert_eq!(tree(&store), before);
    // The tree of a hidden Space is not shown (a synthetic row state that only
    // a Space deletion writes).
    store
        .db
        .execute("UPDATE spaces SET visibility=1 WHERE name='Work'", [])
        .unwrap();
    assert_eq!(tree(&store), [row("Default/default", 0, true, "Bookmarks")]);
}

/// A second native Profile for a rebind. Only a fixture: production rows of a
/// later Profile come from the Profile creation effect.
fn initialize_second_profile(store: &mut Store<'_, '_>) {
    store
        .db
        .execute(
            "INSERT INTO profiles SELECT 'Profile 1','second-guid','Work',NULL,created_at,0,revision,0 FROM profiles WHERE local_id='Default'",
            [],
        )
        .unwrap();
}

#[test]
fn rules_show_live_rules_by_target_in_their_order() {
    let e = Empty::new();
    let mut lock = locking::AccountLock::acquire(&e.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &e.identity).unwrap();
    let mut store = Store::open(&mut control, &e.path).unwrap();
    let first = initialize(
        1,
        vec![native("Default", "Person 1")],
        "Default",
        "Bookmarks",
    );
    run(&mut store, 1, first.command);
    let shown =
        |store: &Store<'_, '_>| match store.read(store.token(), Family::Rules).unwrap().content {
            Content::Rules(rules) => rules,
            other => panic!("{other:?}"),
        };
    assert!(shown(&store).is_empty());
    let create =
        |host: &str, path: Option<&str>, target: rules::Target, index: Option<i64>| rules::Create {
            content: rules::Content {
                host: host.into(),
                path: path.map(str::to_owned),
                ask: path.is_some(),
            },
            target,
            index,
        };
    let Outcome::RulesCreated { ids, .. } = run(
        &mut store,
        2,
        Command::EditRules(rules::Request {
            creates: vec![
                create("a.test", None, rules::Target::Default, None),
                create("b.test", Some("/docs"), rules::Target::Incognito, None),
                create("c.test", None, rules::Target::Kiosk, None),
            ],
            ..rules::Request::default()
        }),
    ) else {
        panic!()
    };
    let view = |store: &Store<'_, '_>| {
        shown(store)
            .into_iter()
            .map(|rule| (rule.host, rule.path_prefix, rule.target, rule.ask))
            .collect::<Vec<_>>()
    };
    // Grouped by target: the default Space, then Kiosk, then Incognito.
    assert_eq!(
        view(&store),
        [
            ("a.test".into(), None, rules::Target::Default, false),
            ("c.test".into(), None, rules::Target::Kiosk, false),
            (
                "b.test".into(),
                Some("/docs".into()),
                rules::Target::Incognito,
                true
            ),
        ]
    );
    assert_eq!(
        shown(&store)
            .into_iter()
            .map(|rule| rule.id)
            .collect::<Vec<_>>(),
        [ids[0].clone(), ids[2].clone(), ids[1].clone()]
    );
    // One batch: the first rule joins the Kiosk group behind the rule that
    // keeps index 0 there, and the Incognito rule is deleted.
    run(
        &mut store,
        3,
        Command::EditRules(rules::Request {
            edits: vec![
                rules::Edit {
                    id: ids[2].clone(),
                    content: None,
                    target: None,
                    index: Some(0),
                },
                rules::Edit {
                    id: ids[0].clone(),
                    content: None,
                    target: Some(rules::Target::Kiosk),
                    index: None,
                },
            ],
            creates: vec![],
            deletes: vec![ids[1].clone()],
        }),
    );
    assert_eq!(
        view(&store),
        [
            ("c.test".into(), None, rules::Target::Kiosk, false),
            ("a.test".into(), None, rules::Target::Kiosk, false),
        ]
    );
    // The deleted rule is still stored, and it is not shown after a remount.
    let stored: i64 = store
        .db
        .query_row("SELECT count(*) FROM url_rules", [], |r| r.get(0))
        .unwrap();
    assert_eq!(stored, 3);
    let before = view(&store);
    store.close(&snapshot::Control::default(), |_| {}).unwrap();
    let store = Store::open(&mut control, &e.path).unwrap();
    assert_eq!(view(&store), before);
}

#[test]
fn settings_show_the_ordinary_registers_and_follow_an_edit() {
    let e = Empty::new();
    let mut lock = locking::AccountLock::acquire(&e.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &e.identity).unwrap();
    let mut store = Store::open(&mut control, &e.path).unwrap();
    let shown = |store: &Store<'_, '_>| match store
        .read(store.token(), Family::Settings)
        .unwrap()
        .content
    {
        Content::Settings(settings) => settings,
        other => panic!("{other:?}"),
    };
    assert_eq!(shown(&store), []);
    let first = initialize(
        1,
        vec![native("Default", "Person 1")],
        "Default",
        "Bookmarks",
    );
    assert_eq!(
        read::families(&first.command),
        [
            Family::Profiles,
            Family::Spaces,
            Family::Bookmarks,
            Family::Settings
        ]
    );
    run(&mut store, 1, first.command);
    // The eleven ordinary settings in key order (the registry order before
    // slice 6; the eleventh, `newTabsAtTop`, is the last key and the Mac's
    // second registry entry), each with its captured value. The Pin scope and
    // the default Space role are never listed.
    let mut ordinary: Vec<Key> = ALL
        .into_iter()
        .filter(|key| key.ownership() == Ownership::Preference)
        .collect();
    ordinary.sort();
    assert_eq!(ordinary.len(), 11);
    let listed = shown(&store);
    assert_eq!(
        listed.iter().map(|setting| setting.key).collect::<Vec<_>>(),
        ordinary
    );
    for setting in &listed {
        assert_eq!(setting.value, setting.key.default_value());
    }

    // An edit names the family and shows at once; `run` checks the naming.
    let edit = Command::EditSetting {
        key: Key::SelectionTint,
        value: Scalar::Bool(false),
    };
    assert_eq!(read::families(&edit), [Family::Settings]);
    assert!(matches!(
        run(&mut store, 2, edit.clone()),
        Outcome::Changed(_)
    ));
    let tint = |store: &Store<'_, '_>| {
        shown(store)
            .into_iter()
            .find(|setting| setting.key == Key::SelectionTint)
            .unwrap()
            .value
    };
    assert_eq!(tint(&store), Some(Scalar::Bool(false)));
    // The same value again changes nothing.
    let mut again = request(3, edit);
    again.expected_revision = None;
    let before = shown(&store);
    assert!(matches!(
        store.execute_at(store.token(), &again, date()).unwrap(),
        Outcome::Unchanged(_)
    ));
    assert_eq!(shown(&store), before);
    // The role register is written by its own command and is not a setting
    // of this family.
    let role = Command::SetDefaultSpace(space("default-space"));
    let outcome = run(&mut store, 4, role);
    assert!(!matches!(outcome, Outcome::Rejected { .. }), "{outcome:?}");
    assert_eq!(shown(&store), before);
}

#[path = "data_profile_reconcile_tests.rs"]
mod profile_reconcile;
