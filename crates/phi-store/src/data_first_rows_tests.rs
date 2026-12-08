use super::*;
use crate::activation::{self, NoLegacySource};
use crate::data::read::{Content, Family, Setting};
use phi_core::{
    bookmarks::{
        creation::CreateFolder,
        movement::{Destination, Owner, Parent},
    },
    commands::{CreateSpace, EditSpace, InitializeAccount, NativeProfileName},
    ids::{LocalSpaceId, generate_local_profile_guid, generate_local_tab_id},
    settings::{ALL, CapturedPreferences, Key},
    wire::{EntityKind, Scalar, SettingValue},
};

pub(super) const STORE: [u8; 16] = [7; 16];
/// The root's identity, kind, native type, title, URL, index, icon, Chromium
/// flag, Profile, Space reference kind, absence of every optional field, and
/// both dates.
type RootRow = (
    String,
    i64,
    i64,
    String,
    String,
    i64,
    String,
    i64,
    String,
    i64,
    bool,
    TimestampValue,
    TimestampValue,
);
/// Every table the command may write, and every table it must leave alone.
const TABLES: [&str; 16] = [
    "profiles",
    "spaces",
    "tab_rows",
    "bookmark_roots",
    "space_local_state",
    "command_receipts",
    "profile_local_state",
    "profile_mappings",
    "space_mappings",
    "entity_cursors",
    "lifecycle_journals",
    "host_effects",
    "data_settings",
    "setting_values",
    "sync_state",
    "space_preferences",
];

/// A store that empty-account activation built, with nothing in it.
pub(super) struct Empty {
    pub dir: PathBuf,
    pub path: PathBuf,
    pub identity: control::Identity,
}
impl Empty {
    pub fn new() -> Self {
        let dir = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "phi-first-rows-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("data.sqlite");
        let identity = control::Identity::new("backend".into(), "account".into()).unwrap();
        let mut lock = locking::AccountLock::acquire(&dir).unwrap();
        let outcome = activation::activate_empty_account(
            &mut lock,
            &identity,
            &path,
            STORE,
            NoLegacySource::attested_by_host_discovery(),
            &snapshot::Control::default(),
        )
        .unwrap();
        assert!(matches!(outcome, activation::Outcome::Activated(_)));
        Self {
            dir,
            path,
            identity,
        }
    }
    pub fn scan(&self) -> verification::StoreSnapshot {
        verification::scan(&self.path, &snapshot::Control::default(), |_| {}).unwrap()
    }
}
impl Drop for Empty {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

pub(super) fn native(id: &str, name: &str) -> NativeProfileName {
    NativeProfileName {
        id: LocalProfileId::new(id.into()).unwrap(),
        name: name.into(),
        device_only: false,
    }
}
/// A complete capture: the UI default of each of the eleven ordinary settings (the eleventh, `newTabsAtTop`, since slice 6).
pub(super) fn captured() -> CapturedPreferences {
    CapturedPreferences::new(
        ALL.into_iter()
            .filter_map(|key| Some((key, key.default_value()?))),
    )
    .unwrap()
}
pub(super) fn initialize(
    op: u8,
    profiles: Vec<NativeProfileName>,
    owner: &str,
    root_title: &str,
) -> Request {
    Request {
        operation: OperationId::from_bytes([op; 16]),
        store: StoreId::from_bytes(STORE),
        expected_revision: None,
        command: Command::InitializeAccount(InitializeAccount {
            profiles,
            owner: LocalProfileId::new(owner.into()).unwrap(),
            root_title: root_title.into(),
            preferences: captured(),
        }),
    }
}
fn first(op: u8) -> Request {
    initialize(
        op,
        vec![native("Default", "Person 1")],
        "Default",
        "Bookmarks",
    )
}
fn counts(db: &Connection) -> Vec<i64> {
    TABLES
        .iter()
        .map(|table| {
            db.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
                .unwrap()
        })
        .collect()
}
fn reference(case: &str) -> serde_json::Value {
    let all: serde_json::Value = serde_json::from_str(include_str!(
        "../../../compatibility/store/mac-first-launch.json"
    ))
    .unwrap();
    let cases = all["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 10);
    // The core has no wide-split model until the next slice: every V14 split column is nil.
    let split = ["splitPaneGuids", "splitExtraPanes"];
    let names = all["inventory"]["TabDataModel"].as_array().unwrap();
    assert!(split.iter().all(|f| names.iter().any(|n| n == f)));
    for snapshot in cases
        .iter()
        .flat_map(|c| c["snapshots"].as_array().unwrap())
    {
        for row in snapshot["TabDataModel"].as_array().into_iter().flatten() {
            assert!(
                split
                    .iter()
                    .all(|f| row.get(*f) == Some(&serde_json::Value::Null)),
                "{row}"
            );
        }
    }
    let case = cases.iter().find(|c| c["name"] == case).unwrap();
    case["snapshots"]
        .as_array()
        .unwrap()
        .last()
        .unwrap()
        .clone()
}
fn rejected(outcome: &Outcome) -> Option<Rejection> {
    match outcome {
        Outcome::Rejected { reason, .. } => Some(*reason),
        _ => None,
    }
}

#[test]
fn first_rows_equal_the_native_first_launch_reference() {
    let native = reference("first_launch");
    let (profiles, spaces, tabs) = (
        native["ProfileModel"].as_array().unwrap(),
        native["SpaceModel"].as_array().unwrap(),
        native["TabDataModel"].as_array().unwrap(),
    );
    assert_eq!((profiles.len(), spaces.len(), tabs.len()), (1, 1, 1));
    let (profile, space, root) = (&profiles[0], &spaces[0], &tabs[0]);
    // The native aliases: the Profile and the default Space point to one root.
    assert_eq!(profile["bookmarkRoot"], root["guid"]);
    assert_eq!(space["bookmarkRoot"], root["guid"]);
    assert_eq!(root["spaceId"], "default-space");

    let e = Empty::new();
    let mut lock = locking::AccountLock::acquire(&e.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &e.identity).unwrap();
    let mut store = Store::open(&mut control, &e.path).unwrap();
    let before = counts(&store.db);
    assert!(before.iter().all(|n| *n == 0), "{before:?}");
    let high = store.control.state().unwrap().high_water;
    let request = first(1);
    let outcome = store.execute_at(store.token(), &request, date()).unwrap();
    assert_eq!(outcome, Outcome::Changed(StoreRevision::new(1).unwrap()));
    assert_eq!(
        store.control.state().unwrap().high_water,
        high,
        "derived first rows reserve no logical time"
    );
    // Exactly one Profile, Space, root, alias, Space state, receipt and Pin
    // scope state, and the eleven setting registers (ten before slice 6); nothing else.
    assert_eq!(
        counts(&store.db),
        [1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 1, 11, 0, 0]
    );
    // The native default scope: Profile, generation zero, nothing pending and
    // no role mirror.
    let scope: (i64, i64, i64, i64, bool) = store
        .db
        .query_row(
            "SELECT actual_pin_scope,desired_pin_scope,scope_generation,desired_revision,default_space_uuid IS NULL AND pending_scope_operation IS NULL FROM data_settings",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .unwrap();
    assert_eq!(scope, (1, 1, 0, 0, true));

    let row: (String, String, Option<String>, Option<Vec<u8>>, TimestampValue, i64, i64) = store
        .db
        .query_row(
            "SELECT local_id,guid,display_name,sync_uuid,created_at,availability,revision FROM profiles",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)),
        )
        .unwrap();
    assert_eq!(row.0, profile["profileId"].as_str().unwrap());
    assert_eq!(
        row.1,
        generate_local_profile_guid(request.store, request.operation, 0)
    );
    assert_eq!(row.2.as_deref(), profile["displayName"].as_str());
    assert!(row.3.is_none() && profile["syncId"].is_null());
    assert_eq!((row.4.0, row.5, row.6), (date(), 0, 1));

    let row: (String, String, String, String, String, i64, i64, TimestampValue, TimestampValue, i64, i64) = store
        .db
        .query_row(
            "SELECT local_id,profile_id,name,color_hex,icon_name,sort_order,display_order,created_at,updated_at,visibility,revision FROM spaces",
            [],
            |r| {
                Ok((
                    r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?,
                    r.get(6)?, r.get(7)?, r.get(8)?, r.get(9)?, r.get(10)?,
                ))
            },
        )
        .unwrap();
    for (ours, field) in [
        (&row.0, "spaceId"),
        (&row.1, "profileId"),
        (&row.2, "name"),
        (&row.3, "colorHex"),
        (&row.4, "iconName"),
    ] {
        assert_eq!(ours, space[field].as_str().unwrap(), "{field}");
    }
    assert_eq!(row.5, space["sortOrder"].as_i64().unwrap());
    assert_eq!(
        (row.6, row.7.0, row.8.0, row.9, row.10),
        (0, date(), date(), 0, 1)
    );

    let row: RootRow = store
        .db
        .query_row(
            "SELECT local_id,row_kind,source_type,title,url,local_index,icon,created_by_chromium,profile_id,space_ref_kind,space_id IS NULL AND parent_id IS NULL AND rank IS NULL AND sync_uuid IS NULL AND content_edited_at IS NULL AND location_edited_at IS NULL AND pin_lineage IS NULL AND split_partner IS NULL,created_at,updated_at FROM tab_rows",
            [],
            |r| {
                Ok((
                    r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?,
                    r.get(7)?, r.get(8)?, r.get(9)?, r.get(10)?, r.get(11)?, r.get(12)?,
                ))
            },
        )
        .unwrap();
    assert_eq!(
        row.0,
        generate_local_tab_id(request.store, request.operation, 0).as_str()
    );
    assert_eq!(row.1, 2, "a folder");
    assert_eq!(row.2, root["type"].as_i64().unwrap());
    assert_eq!(row.3, root["title"].as_str().unwrap());
    assert_eq!(row.4, root["url"].as_str().unwrap());
    assert_eq!(row.5, root["index"].as_i64().unwrap());
    assert_eq!(row.6, root["icon"].as_str().unwrap());
    assert_eq!(row.7 != 0, root["isCreatedByChromium"].as_bool().unwrap());
    assert_eq!(row.8, root["profileId"].as_str().unwrap());
    // The native tag `default-space` is the typed default reference here.
    assert_eq!(row.9, 0);
    assert!(
        row.10,
        "no parent, rank, sync identity, edit date or pin field"
    );
    for field in [
        "parent",
        "syncId",
        "contentUpdatedDate",
        "locationUpdatedDate",
    ] {
        assert!(root[field].is_null(), "{field}");
    }
    assert_eq!((row.11.0, row.12.0), (date(), date()));
    let alias: (String, i64, String, String) = store
        .db
        .query_row(
            "SELECT profile_id,space_ref_kind,space_ref_id,root_id FROM bookmark_roots",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .unwrap();
    assert_eq!(alias, ("Default".into(), 0, String::new(), row.0));
    assert_eq!(
        store.receipt(store.token(), request.operation).unwrap(),
        Some(outcome)
    );
}

#[test]
fn first_rows_give_the_default_space_zero_stamp_provenance_until_a_real_edit() {
    let e = Empty::new();
    let mut lock = locking::AccountLock::acquire(&e.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &e.identity).unwrap();
    let mut store = Store::open(&mut control, &e.path).unwrap();
    store.execute_at(store.token(), &first(1), date()).unwrap();
    let state: (bool, i64) = store
        .db
        .query_row(
            "SELECT intent IS NULL AND projection_seed IS NOT NULL,revision FROM space_local_state WHERE local_id='default-space'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(state, (true, 1), "a seed and no authored intent");
    let project = |db: &Connection| {
        let entity = space_content::initial_projection(
            db,
            "default-space",
            "default-space",
            SettingValue::string("V", 0),
        )
        .unwrap()
        .expect("the default Space can publish");
        match entity.kind {
            Some(EntityKind::Space(space)) => space,
            _ => panic!(),
        }
    };
    let space = project(&store.db);
    assert_eq!(space.space_uuid, "default-space");
    for (value, expected) in [
        (&space.name, InitializeAccount::SPACE_NAME),
        (&space.color_hex, InitializeAccount::SPACE_COLOR_HEX),
        (&space.icon_name, InitializeAccount::SPACE_ICON_NAME),
    ] {
        assert_eq!(value, &Some(SettingValue::string(expected, 0)));
    }
    for value in [&space.overlay_opacity_light, &space.overlay_opacity_dark] {
        let value = value.as_ref().unwrap();
        assert_eq!(
            (&value.value, value.updated_at_ms),
            (&Some(Scalar::Int(-1)), 0)
        );
    }
    assert!(space.theme_id.is_none() && space.profile_uuid.is_none());
    assert_eq!(
        space.created_at_ms,
        date()
            .to_wire_milliseconds(MillisecondRounding::TowardZero)
            .unwrap()
    );

    // A user's edit is stamped at its command; the untouched fields stay derived.
    let rename = Request {
        operation: OperationId::from_bytes([2; 16]),
        store: StoreId::from_bytes(STORE),
        expected_revision: None,
        command: Command::EditSpace(EditSpace {
            id: LocalSpaceId::new("default-space".into()).unwrap(),
            name: Some("Home".into()),
            color_hex: None,
            icon_name: None,
        }),
    };
    assert_eq!(
        store.execute_at(store.token(), &rename, date()).unwrap(),
        Outcome::Changed(StoreRevision::new(2).unwrap())
    );
    let space = project(&store.db);
    let name = space.name.unwrap();
    assert_eq!(name.value, Some(Scalar::String("Home".into())));
    assert!(name.updated_at_ms > 0);
    assert_eq!(
        space.color_hex,
        Some(SettingValue::string(InitializeAccount::SPACE_COLOR_HEX, 0))
    );
}

/// The coordinator's ruling of 2026-12-03 on the Space seed: a seed that
/// carries no opacity (a legacy client's baseline of a Space without a raw
/// override) beside a local "no override" publishes the opacity absent, as
/// the seed has it; every other field is derived as before. An opacity that
/// the user set is published as set.
#[test]
fn a_space_seed_without_opacity_publishes_it_absent_and_an_override_as_set() {
    let e = Empty::new();
    let mut lock = locking::AccountLock::acquire(&e.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &e.identity).unwrap();
    let mut store = Store::open(&mut control, &e.path).unwrap();
    store.execute_at(store.token(), &first(1), date()).unwrap();
    space_content::drop_seed_opacity(&store.db, "default-space");
    let project = |db: &Connection| {
        let entity = space_content::initial_projection(
            db,
            "default-space",
            "default-space",
            SettingValue::string("V", 0),
        )
        .unwrap()
        .expect("the Space can publish");
        match entity.kind {
            Some(EntityKind::Space(space)) => space,
            _ => panic!(),
        }
    };
    let space = project(&store.db);
    assert!(space.overlay_opacity_light.is_none() && space.overlay_opacity_dark.is_none());
    for (value, expected) in [
        (&space.name, InitializeAccount::SPACE_NAME),
        (&space.color_hex, InitializeAccount::SPACE_COLOR_HEX),
        (&space.icon_name, InitializeAccount::SPACE_ICON_NAME),
    ] {
        assert_eq!(value, &Some(SettingValue::string(expected, 0)));
    }
    let opacity = Request {
        operation: OperationId::from_bytes([2; 16]),
        store: StoreId::from_bytes(STORE),
        expected_revision: None,
        command: Command::EditSpaceOpacity(phi_core::commands::EditSpaceOpacity {
            id: LocalSpaceId::new("default-space".into()).unwrap(),
            light: phi_core::bookmarks::editing::Patch::Set(
                phi_core::numeric::FiniteReal::new(0.25).unwrap(),
            ),
            dark: phi_core::bookmarks::editing::Patch::Keep,
        }),
    };
    assert!(matches!(
        store.execute_at(store.token(), &opacity, date()).unwrap(),
        Outcome::Changed(_)
    ));
    let space = project(&store.db);
    let light = space.overlay_opacity_light.unwrap();
    assert_eq!(light.value, Some(Scalar::Int(250)));
    assert!(light.updated_at_ms > 0);
    assert!(space.overlay_opacity_dark.is_none());
}

#[test]
fn first_rows_survive_a_remount_and_admit_the_ordinary_commands() {
    let e = Empty::new();
    let mut lock = locking::AccountLock::acquire(&e.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &e.identity).unwrap();
    let mut store = Store::open(&mut control, &e.path).unwrap();
    store.execute_at(store.token(), &first(1), date()).unwrap();
    store.close(&snapshot::Control::default(), |_| {}).unwrap();
    let after = e.scan();
    // Mount validation admits the rows, and nothing rewrites them.
    let mut store = Store::open(&mut control, &e.path).unwrap();
    assert_eq!(e.scan(), after);
    // A Pin command needs the scope state that the first rows wrote.
    let pin = Request {
        operation: OperationId::from_bytes([9; 16]),
        store: StoreId::from_bytes(STORE),
        expected_revision: None,
        command: Command::CreatePins(phi_core::pins::Create {
            owner: phi_core::pins::Owner::Profile(LocalProfileId::new("Default".into()).unwrap()),
            scope_generation: phi_core::ids::Generation::new(0).unwrap(),
            entries: vec![phi_core::pins::NewPin {
                panes: Vec::new(),
                title: "A".into(),
                url: phi_core::bookmarks::creation::UrlInput::UserText("a.test".into()),
                partner: None,
                layout: None,
            }],
            index: None,
        }),
    };
    assert!(matches!(
        store.execute_at(store.token(), &pin, date()).unwrap(),
        Outcome::Created { .. }
    ));
    let default = Owner {
        profile: LocalProfileId::new("Default".into()).unwrap(),
        space: SpaceRef::Default,
    };
    let folder = Request {
        operation: OperationId::from_bytes([2; 16]),
        store: StoreId::from_bytes(STORE),
        expected_revision: None,
        command: Command::CreateFolder(CreateFolder {
            title: "Reading".into(),
            destination: Destination {
                owner: default,
                parent: Parent::UseRoot,
            },
            index: None,
        }),
    };
    assert!(matches!(
        store.execute_at(store.token(), &folder, date()).unwrap(),
        Outcome::Created { .. }
    ));
    let parent: String = store
        .db
        .query_row(
            "SELECT parent_id FROM tab_rows WHERE title='Reading'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        parent,
        generate_local_tab_id(
            StoreId::from_bytes(STORE),
            OperationId::from_bytes([1; 16]),
            0
        )
        .as_str()
    );
    let space = Request {
        operation: OperationId::from_bytes([3; 16]),
        store: StoreId::from_bytes(STORE),
        expected_revision: None,
        command: Command::CreateSpace(CreateSpace {
            profile: LocalProfileId::new("Default".into()).unwrap(),
            name: "Work".into(),
            color_hex: "#123456".into(),
            icon_name: "phi:test".into(),
            root_title: "Bookmarks".into(),
            after: Some(LocalSpaceId::new("default-space".into()).unwrap()),
        }),
    };
    assert!(matches!(
        store.execute_at(store.token(), &space, date()).unwrap(),
        Outcome::SpaceCreated { .. }
    ));
    let strip: Vec<(String, i64)> = store
        .db
        .prepare("SELECT name,sort_order FROM spaces ORDER BY display_order")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(strip, [("Default".into(), 0), ("Work".into(), 1)]);
    let role = Request {
        operation: OperationId::from_bytes([4; 16]),
        store: StoreId::from_bytes(STORE),
        expected_revision: None,
        command: Command::SetDefaultSpace(LocalSpaceId::new("default-space".into()).unwrap()),
    };
    let outcome = store.execute_at(store.token(), &role, date()).unwrap();
    assert_eq!(rejected(&outcome), None, "{outcome:?}");
    store.close(&snapshot::Control::default(), |_| {}).unwrap();
    Store::open(&mut control, &e.path).unwrap();
}

#[test]
fn first_rows_follow_the_native_name_trim_and_owner() {
    let edges = reference("names_edges");
    let named: Vec<(String, String)> = edges["ProfileModel"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| {
            (
                p["profileId"].as_str().unwrap().to_owned(),
                p["displayName"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    assert_eq!(
        named.len(),
        2,
        "native rows only for non-empty trimmed names"
    );

    let e = Empty::new();
    let mut lock = locking::AccountLock::acquire(&e.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &e.identity).unwrap();
    let mut store = Store::open(&mut control, &e.path).unwrap();
    // The inputs of the native `names_edges` case, without its empty identifier.
    let request = initialize(
        1,
        vec![
            native("Default", "  Person 1 \n"),
            native("Profile 1", ""),
            native("Profile 2", " \t "),
            native("Profile 3", "Work \u{5de5}\u{4f5c}"),
        ],
        "Profile 3",
        "Bookmarks",
    );
    assert_eq!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        Outcome::Changed(StoreRevision::new(1).unwrap())
    );
    let rows: Vec<(String, String, Option<String>)> = store
        .db
        .prepare("SELECT local_id,guid,display_name FROM profiles ORDER BY local_id")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(rows.len(), 4, "one row for every listed native Profile");
    for (ordinal, (id, guid, name)) in rows.iter().enumerate() {
        assert_eq!(
            guid,
            &generate_local_profile_guid(request.store, request.operation, ordinal as u64)
        );
        match named.iter().find(|(native_id, _)| native_id == id) {
            Some((_, native_name)) => assert_eq!(name.as_ref(), Some(native_name), "{id}"),
            // Mac writes no row for these until another writer needs one.
            None => assert!(name.is_none(), "{id}"),
        }
    }
    // The owner is an input, as in the native `other_owner` case.
    let owner = reference("other_owner");
    assert_eq!(owner["SpaceModel"][0]["profileId"], "Profile 7");
    let bound: (String, String, i64) = store
        .db
        .query_row(
            "SELECT s.profile_id,b.profile_id,(SELECT count(*) FROM bookmark_roots) FROM spaces s, bookmark_roots b",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(bound, ("Profile 3".into(), "Profile 3".into(), 1));
    store.close(&snapshot::Control::default(), |_| {}).unwrap();
    Store::open(&mut control, &e.path).unwrap();
}

#[test]
fn first_rows_are_refused_for_invalid_input_and_for_a_store_that_is_not_empty() {
    let e = Empty::new();
    let mut lock = locking::AccountLock::acquire(&e.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &e.identity).unwrap();
    let mut store = Store::open(&mut control, &e.path).unwrap();
    let person = || native("Default", "Person 1");
    for (op, request, reason) in [
        (
            10,
            initialize(10, vec![], "Default", "Bookmarks"),
            Rejection::InvalidState,
        ),
        (
            11,
            initialize(
                11,
                vec![person(), native("Default", "Twin")],
                "Default",
                "Bookmarks",
            ),
            Rejection::InvalidState,
        ),
        (
            12,
            initialize(12, vec![person()], "Default", ""),
            Rejection::InvalidState,
        ),
        (
            13,
            initialize(13, vec![person()], "Profile 1", "Bookmarks"),
            Rejection::UnavailableOwner,
        ),
    ] {
        let outcome = store.execute_at(store.token(), &request, date()).unwrap();
        assert_eq!(rejected(&outcome), Some(reason), "operation {op}");
        assert_eq!(outcome.revision().get(), 0);
        assert!(counts(&store.db)[..5].iter().all(|n| *n == 0));
    }
    // A refusal leaves the store empty, so the valid command still applies.
    let request = first(1);
    let outcome = store.execute_at(store.token(), &request, date()).unwrap();
    assert_eq!(outcome, Outcome::Changed(StoreRevision::new(1).unwrap()));
    store.close(&snapshot::Control::default(), |_| {}).unwrap();
    let after = e.scan();
    let mut store = Store::open(&mut control, &e.path).unwrap();
    // The same operation answers from its receipt and writes nothing.
    assert_eq!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        outcome
    );
    assert_eq!(e.scan(), after);
    // The same operation with other content is not the same command.
    assert_eq!(
        store.execute_at(
            store.token(),
            &initialize(1, vec![native("Default", "Other")], "Default", "Bookmarks"),
            date()
        ),
        Err(Error::OperationIdConflict)
    );
    // Another operation finds rows and is refused.
    let rows = counts(&store.db);
    let again = store.execute_at(store.token(), &first(2), date()).unwrap();
    assert_eq!(rejected(&again), Some(Rejection::InvalidState));
    assert_eq!(counts(&store.db)[..5], rows[..5]);
    drop(store);

    // A store with rows of any other origin is refused as well.
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let mut request = first(3);
    request.store = StoreId::from_bytes([2; 16]);
    let outcome = store.execute_at(store.token(), &request, date()).unwrap();
    assert_eq!(rejected(&outcome), Some(Rejection::InvalidState));
    assert_eq!(
        store
            .db
            .query_row("SELECT count(*) FROM spaces", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        0
    );
}

#[test]
fn first_rows_admission_reads_every_origin_of_rows() {
    let e = Empty::new();
    let mut db = Connection::open(&e.path).unwrap();
    let pristine = |db: &Connection| crate::data::first_rows::pristine(db).unwrap();
    assert!(pristine(&db));
    // One row of one origin at a time, in a transaction that is never committed.
    for (origin, sql) in [
        (
            "Profile",
            "INSERT INTO profiles VALUES('Default','guid',NULL,NULL,NULL,0,0,0)",
        ),
        (
            "Space",
            "INSERT INTO spaces VALUES('default-space','Default','Default','','',0,0,x'00',x'00',0,0)",
        ),
        (
            "tab row",
            "INSERT INTO tab_rows(local_id,row_kind,source_type,title,url,local_index,created_at,updated_at,source,icon,is_opened,created_by_chromium,needs_metadata,pin_dormant,revision) VALUES('t',1,0,'','',0,x'00',x'00',0,'',0,0,0,0,0)",
        ),
        (
            "bookmark root",
            "INSERT INTO bookmark_roots VALUES('Default',0,'','root')",
        ),
        (
            "Profile mapping",
            "INSERT INTO profile_mappings VALUES('Default',x'01',0,1)",
        ),
        (
            "Space mapping",
            "INSERT INTO space_mappings VALUES(1,'s',x'01',0,1)",
        ),
        (
            "cursor",
            "INSERT INTO entity_cursors(kind,identity,server_version,comparison_version,pending_tombstone,pending_delete,delete_rejections,rekey_rejections,hidden,refused,purged,defer_count,deleted_before_publish) VALUES(2,x'01',0,1,0,0,0,0,0,0,0,0,0)",
        ),
        (
            "setting register",
            "INSERT INTO setting_values(key,value_kind,stamp,stamped_signature,applicability,adoption_state,revision) VALUES('alwaysShowURLPath',0,0,x'',0,2,0)",
        ),
        (
            "import manifest",
            "UPDATE store_meta SET imported_manifest_digest=zeroblob(32)",
        ),
        (
            "migration",
            "UPDATE store_meta SET migration_uuid=zeroblob(16)",
        ),
    ] {
        let tx = db.transaction().unwrap();
        assert_eq!(tx.execute(sql, []).unwrap(), 1, "{origin}");
        assert!(!pristine(&tx), "{origin}");
    }
    assert!(pristine(&db));
}

#[test]
fn first_rows_roll_back_together_at_every_transaction_stage() {
    for point in [
        Failure::Row,
        Failure::Intent,
        Failure::Sequence,
        Failure::Receipt,
        Failure::Commit,
    ] {
        let e = Empty::new();
        let mut lock = locking::AccountLock::acquire(&e.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &e.identity).unwrap();
        let mut store = Store::open(&mut control, &e.path).unwrap();
        let before = e.scan();
        store.failure = Some(point);
        let request = first(1);
        assert!(
            store.execute_at(store.token(), &request, date()).is_err(),
            "{point:?}"
        );
        if point != Failure::Commit {
            assert_eq!(e.scan(), before, "{point:?}");
        }
        drop(store);
        let mut store = Store::open(&mut control, &e.path).unwrap();
        assert_eq!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            Outcome::Changed(StoreRevision::new(1).unwrap()),
            "{point:?}"
        );
        assert_eq!(
            counts(&store.db)[..6],
            [1, 1, 1, 1, 1, 1],
            "{point:?}: one set of rows and one receipt"
        );
    }
}

#[test]
fn first_rows_seed_the_ordinary_setting_registers_from_the_capture() {
    let e = Empty::new();
    let mut lock = locking::AccountLock::acquire(&e.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &e.identity).unwrap();
    let mut store = Store::open(&mut control, &e.path).unwrap();
    let settings = |store: &Store<'_, '_>| match store
        .read(store.token(), Family::Settings)
        .unwrap()
        .content
    {
        Content::Settings(settings) => settings,
        other => panic!("{other:?}"),
    };
    let shown = |store: &Store<'_, '_>, key: Key| {
        settings(store)
            .into_iter()
            .find(|setting| setting.key == key)
            .unwrap()
            .value
    };
    let edit = |op: u8, key: Key, value: Scalar| Request {
        operation: OperationId::from_bytes([op; 16]),
        store: StoreId::from_bytes(STORE),
        expected_revision: None,
        command: Command::EditSetting { key, value },
    };
    // Without first rows there is no register, and an edit finds none.
    assert_eq!(settings(&store), []);
    let early = edit(20, Key::Theme, Scalar::String("forest".into()));
    let outcome = store.execute_at(store.token(), &early, date()).unwrap();
    assert_eq!(rejected(&outcome), Some(Rejection::NotFound));

    // A capture that differs from the UI defaults in each scalar kind.
    let capture = CapturedPreferences::new(captured().values().map(|(key, value)| {
        (
            key,
            match key {
                Key::AlwaysShowURLPath => Scalar::Bool(true),
                Key::Appearance => Scalar::Int(2),
                Key::Theme => Scalar::String("ocean".into()),
                _ => value.clone(),
            },
        )
    }))
    .unwrap();
    let mut request = first(1);
    let Command::InitializeAccount(command) = &mut request.command else {
        unreachable!()
    };
    command.preferences = capture.clone();
    let high = store.control.state().unwrap().high_water;
    assert_eq!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        Outcome::Changed(StoreRevision::new(1).unwrap())
    );
    assert_eq!(
        store.control.state().unwrap().high_water,
        high,
        "a seed reserves no logical time"
    );

    // Every register is a derived seed: the captured value without an edit
    // time, an intent, a held value or a display.
    let rows: Vec<(String, i64, Vec<u8>, bool, i64)> = store
        .db
        .prepare("SELECT key,stamp,stamped_signature,applicability=0 AND adoption_state=0 AND pending_intent IS NULL AND held_remote IS NULL AND stand_in IS NULL,revision FROM setting_values ORDER BY key")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let mut expected: Vec<_> = capture
        .values()
        .map(|(key, value)| {
            let seed = SettingValue {
                value: Some(value.clone()),
                ..SettingValue::default()
            };
            (
                key.as_str().to_owned(),
                0,
                phi_core::merge::value_signature(&seed),
                true,
                1,
            )
        })
        .collect();
    expected.sort();
    assert_eq!(rows.len(), 11);
    assert_eq!(rows, expected);
    let typed = |key: &str| -> (i64, Option<bool>, Option<i64>, Option<String>) {
        store
            .db
            .query_row(
                "SELECT value_kind,bool_value,integer_value,text_value FROM setting_values WHERE key=?",
                [key],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .unwrap()
    };
    assert_eq!(typed("alwaysShowURLPath"), (1, Some(true), None, None));
    assert_eq!(typed("PhiUserAppearanceChoice"), (2, None, Some(2), None));
    assert_eq!(
        typed("PhiCurrentThemeId"),
        (3, None, None, Some("ocean".into()))
    );
    // The read shows the captured values in registry order.
    assert_eq!(
        settings(&store),
        capture
            .values()
            .map(|(key, value)| Setting {
                key,
                value: Some(value.clone()),
            })
            .collect::<Vec<_>>()
    );

    // A register admits an edit. The edit is stamped; the other ten stay seeds (nine before slice 6).
    let change = edit(2, Key::Theme, Scalar::String("forest".into()));
    assert_eq!(
        store.execute_at(store.token(), &change, date()).unwrap(),
        Outcome::Changed(StoreRevision::new(2).unwrap())
    );
    let (stamp, adoption, seeds): (i64, i64, i64) = store
        .db
        .query_row(
            "SELECT stamp,adoption_state,(SELECT count(*) FROM setting_values WHERE adoption_state=0 AND stamp=0) FROM setting_values WHERE key='PhiCurrentThemeId'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert!(stamp > 0);
    assert_eq!((adoption, seeds), (3, 10));
    assert_eq!(
        shown(&store, Key::Theme),
        Some(Scalar::String("forest".into()))
    );
    // The Store still decides what an edit may be.
    for (op, key, value, reason) in [
        (
            3,
            Key::Appearance,
            Scalar::Int(9),
            Rejection::InvalidSetting,
        ),
        (
            4,
            Key::PinScope,
            Scalar::String("app".into()),
            Rejection::InvalidState,
        ),
    ] {
        let outcome = store
            .execute_at(store.token(), &edit(op, key, value), date())
            .unwrap();
        assert_eq!(rejected(&outcome), Some(reason), "operation {op}");
    }
    // The capture is part of the command's identity.
    assert_eq!(
        store.execute_at(store.token(), &first(1), date()),
        Err(Error::OperationIdConflict)
    );
    assert_eq!(
        store.execute_at(store.token(), &request, date()).unwrap(),
        Outcome::Changed(StoreRevision::new(1).unwrap())
    );

    // Mount validation admits the seeds and the edit, and rewrites nothing.
    store.close(&snapshot::Control::default(), |_| {}).unwrap();
    let after = e.scan();
    let store = Store::open(&mut control, &e.path).unwrap();
    assert_eq!(e.scan(), after);
    assert_eq!(settings(&store).len(), 11);

    // An account value that this version does not accept for its key is shown
    // without a value. The register keeps it.
    let later = SettingValue {
        value: Some(Scalar::String("neon".into())),
        ..SettingValue::default()
    };
    assert_eq!(
        store
            .db
            .execute(
                "UPDATE setting_values SET text_value='neon',stamped_signature=?,stamp=5,adoption_state=2 WHERE key='layoutMode'",
                params![phi_core::merge::value_signature(&later)],
            )
            .unwrap(),
        1
    );
    assert_eq!(shown(&store, Key::LayoutMode), None);
    assert_eq!(settings(&store).len(), 11);
}
