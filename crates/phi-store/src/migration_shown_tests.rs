//! What an imported store shows against what the legacy client showed from
//! the same export: healthy exports show the same, and each planted
//! corruption of a built target is counted where it is.
//!
//! The tests named `finding_` pin a difference that a healthy export shows
//! today: each is a minimal reproduction of something the import does not
//! yet show as the legacy client did (`docs/import-as-shown.md`).
use super::*;
use crate::{
    control::ControlStore,
    migration::tests::{Account, identity},
    migration_activate::tests::{
        mountable, never_synced,
        sync_tests::{plist_data, synced_records},
    },
    migration_import::tests::Codec,
    snapshot,
};
use phi_core::legacy_export::{Body, DefaultValue, MacTab, Record};
use phi_core::legacy_import::encode_extra_panes;
use phi_core::legacy_shown::{Kind, Surface, compare, compare::explain, export::from_export};
use rusqlite::OpenFlags;
use std::fs;

/// What the legacy client showed from `records`, what the verified target
/// shows, and what the activated, mounted store shows.
fn imported(records: Vec<Record>) -> (Shown, Shown, Shown) {
    let account = Account::new();
    let codec = Codec::default();
    let legacy = from_export(&records);
    let digest = account.verified(&codec, records);
    let target = {
        let db = Connection::open_with_flags(account.building(), OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap();
        of_target(&db).unwrap()
    };
    account.activate(digest).unwrap();
    let mounted = {
        let mut lock = account.lock();
        let mut control = ControlStore::open(&mut lock, &identity()).unwrap();
        let store = Store::open_with_verification(
            &mut control,
            &account.data(),
            &snapshot::Control::default(),
            |_| {},
        )
        .unwrap();
        of_store(&store, store.token()).unwrap()
    };
    (legacy, target, mounted)
}

/// What the legacy client showed from `records`, and the built target of
/// their import, before its verification and activation.
fn built(records: Vec<Record>) -> (Shown, Account) {
    let account = Account::new();
    let legacy = from_export(&records);
    account.built(&Codec::default(), records);
    (legacy, account)
}

fn differences(old: &Shown, new: &Shown) -> Vec<(Surface, Kind, u64)> {
    let (differences, names) = explain(old, new, 40);
    assert_eq!(differences, compare(old, new));
    for name in &names {
        eprintln!("{name}");
    }
    differences.nonzero()
}

#[test]
fn healthy_exports_show_what_the_legacy_client_showed() {
    let mut cases = vec![
        ("mountable", mountable()),
        ("never synced", never_synced()),
        ("synced", synced_records(true, |_| {})),
        ("synced, not paired", synced_records(false, |_| {})),
        ("rich", rich()),
    ];
    for scope in ["app", "profile", "space"] {
        cases.push((scope, scoped(mountable(), scope)));
        cases.push((scope, scoped(rich(), scope)));
    }
    for (name, records) in cases {
        let (legacy, target, mounted) = imported(records);
        // The target and the mounted store read the same.
        assert_eq!(target, mounted, "{name}");
        assert_eq!(differences(&legacy, &mounted), vec![], "{name}");
    }
}

/// The reference store widened: more bookmarks after the split bookmark,
/// one with a favicon, a second split bookmark, a subfolder with more
/// bookmarks than one read of images answers, and Pins of the Profile
/// `Default` with a split pair, a custom icon and a favicon.
fn rich() -> Vec<Record> {
    let mut records = scoped(mountable(), "profile");
    copy(
        &mut records,
        "empty-bookmark",
        "more-1",
        Some("folder"),
        5,
        1.0,
    );
    copy(
        &mut records,
        "empty-bookmark",
        "more-2",
        Some("folder"),
        6,
        2.0,
    )
    .favicon = Some(vec![9; 40]);
    let split = copy(&mut records, "bookmark", "more-3", Some("folder"), 7, 3.0);
    split.split_extra_panes = None;
    split.layout = None;
    copy(&mut records, "folder", "sub", Some("folder"), 8, 4.0);
    for n in 0..130 {
        let guid = format!("in-sub-{n:03}");
        copy(&mut records, "empty-bookmark", &guid, Some("sub"), n, 5.0).favicon =
            Some(vec![n as u8; 64]);
    }
    for (n, guid) in ["q1", "q2", "q3", "q4"].iter().enumerate() {
        let pin = copy(&mut records, "pin-a", guid, None, n as i64, n as f64);
        pin.profile_id = Some("Default".into());
        pin.profile = Some(b"profile-guid".to_vec());
        pin.icon = if n == 3 { "phi:star" } else { "default" }.into();
        pin.favicon = (n == 0).then(|| vec![7; 20]);
    }
    tab(&mut records, "q2").split_partner_guid = Some("q3".into());
    tab(&mut records, "q3").split_partner_guid = Some("q2".into());
    relink(&mut records);
    records
}

/// A split bookmark whose extra pane has an empty title keeps its third pane.
#[test]
fn an_extra_pane_with_an_empty_title_is_shown() {
    let mut records = mountable();
    tab(&mut records, "bookmark").split_extra_panes = Some(encode_extra_panes(&[(
        "https://e.test/".into(),
        Some(String::new()),
    )]));
    let (legacy, _, mounted) = imported(records);
    assert_eq!(differences(&legacy, &mounted), vec![]);
}

/// The Pin read answers an imported Pin's override title, which the legacy
/// address bar search read in place of the title.
#[test]
fn an_imported_pin_keeps_its_override_title_for_the_search() {
    let mut records = mountable();
    for record in records.iter_mut() {
        if let Body::MacDataSettings(s) = &mut record.body {
            s.pinned_tab_scope = "app".into();
        }
    }
    tab(&mut records, "pin-a").override_title = Some("Mine".into());
    let (_, account) = built(records);
    let db = Connection::open(account.building()).unwrap();
    let pins = read::shown(&db).unwrap().pins;
    let titles: Vec<_> = pins
        .iter()
        .map(|p| (p.id.as_str(), p.override_title.as_deref()))
        .filter(|(id, _)| id.starts_with("pin-"))
        .collect();
    assert_eq!(titles, [("pin-a", Some("Mine")), ("pin-b", None)]);
}

/// Finding: a Space that the legacy client hid (its sync cursor is hidden)
/// is imported visible, with its bookmarks and with its rules routing.
#[test]
fn finding_a_hidden_space_is_shown() {
    let mut records = synced_records(true, |_| {});
    for record in records.iter_mut() {
        if let Body::Default(DefaultValue { key, value, .. }) = &mut record.body
            && key == "sync.phiSpaces"
        {
            let length = u64::from_be_bytes(value[10..18].try_into().unwrap()) as usize;
            let json = String::from_utf8(value[18..18 + length].to_vec()).unwrap();
            *value = plist_data(
                json.replace(r#""hidden":false"#, r#""hidden":true"#)
                    .as_bytes(),
            );
        }
    }
    let (legacy, _, mounted) = imported(records);
    assert!(!legacy.spaces.iter().any(|s| s.id == "work"));
    assert_eq!(
        differences(&legacy, &mounted),
        vec![
            (Surface::Space, Kind::Extra, 1),
            (Surface::Bookmark, Kind::Extra, 3),
            (Surface::Rule, Kind::Content, 1)
        ]
    );
}

/// Siblings with equal indices keep the legacy order (creation date), which
/// the core's own order (the local IDs) would not give.
#[test]
fn equal_sibling_indices_keep_the_legacy_order() {
    let mut records = mountable();
    copy(
        &mut records,
        "empty-bookmark",
        "a-later",
        Some("folder"),
        5,
        2.0,
    );
    copy(
        &mut records,
        "empty-bookmark",
        "z-earlier",
        Some("folder"),
        5,
        1.0,
    );
    relink(&mut records);
    let (legacy, _, mounted) = imported(records);
    assert_eq!(differences(&legacy, &mounted), vec![]);
}

/// Each corruption planted in a copy of a healthy target is counted once,
/// on its surface and as its kind.
#[test]
fn a_corrupted_target_is_counted_where_it_is_corrupted() {
    let (legacy, account) = built(rich());
    let target = account.building();
    let read = |path: &std::path::Path| {
        let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        of_target(&db).unwrap()
    };
    assert_eq!(differences(&legacy, &read(&target)), vec![]);
    for (fault, expected) in [
        (
            "UPDATE tab_rows SET title='changed' WHERE local_id='more-1'",
            vec![(Surface::Bookmark, Kind::Content, 1)],
        ),
        (
            "UPDATE tab_rows SET local_index=99 WHERE local_id='in-sub-005'",
            vec![(Surface::Bookmark, Kind::Place, 1)],
        ),
        (
            "UPDATE tab_rows SET parent_id='root' WHERE local_id='more-2'",
            vec![(Surface::Bookmark, Kind::Place, 1)],
        ),
        (
            "DELETE FROM tab_rows WHERE local_id='q4'",
            vec![(Surface::Pin, Kind::Missing, 1)],
        ),
        (
            "UPDATE tab_rows SET split_partner=NULL WHERE local_id IN ('q2','q3')",
            vec![
                (Surface::Pin, Kind::Extra, 2),
                (Surface::Split, Kind::Missing, 1),
            ],
        ),
        (
            "UPDATE spaces SET visibility=1 WHERE local_id='work'",
            vec![
                (Surface::Space, Kind::Missing, 1),
                (Surface::Bookmark, Kind::Missing, 137),
                (Surface::Rule, Kind::Content, 1),
            ],
        ),
        (
            "UPDATE spaces SET name='renamed' WHERE local_id='without-root'",
            vec![(Surface::Space, Kind::Content, 1)],
        ),
        (
            "UPDATE url_rules SET host='other.test' WHERE local_id='active-rule'",
            vec![(Surface::Rule, Kind::Content, 1)],
        ),
    ] {
        let copy = target.with_file_name("corrupted.sqlite");
        let _ = fs::remove_file(&copy);
        Connection::open(&target)
            .unwrap()
            .execute("VACUUM INTO ?", [copy.to_str().unwrap()])
            .unwrap();
        Connection::open(&copy).unwrap().execute(fault, []).unwrap();
        assert_eq!(differences(&legacy, &read(&copy)), expected, "{fault}");
        fs::remove_file(&copy).unwrap();
    }
}

fn scoped(mut records: Vec<Record>, scope: &str) -> Vec<Record> {
    tab(&mut records, "dormant-pin").is_pinned_tab_dormant = false;
    for record in records.iter_mut() {
        if let Body::MacDataSettings(settings) = &mut record.body {
            settings.pinned_tab_scope = scope.into();
        }
    }
    records
}

fn tab<'r>(records: &'r mut [Record], guid: &str) -> &'r mut MacTab {
    records
        .iter_mut()
        .find_map(|r| match &mut r.body {
            Body::MacTab(t) if t.guid == guid => Some(&mut **t),
            _ => None,
        })
        .unwrap()
}

/// A copy of the Tab row `like` as `guid`, under `parent`, at `index`,
/// created `created` seconds after `like`.
fn copy<'r>(
    records: &'r mut Vec<Record>,
    like: &str,
    guid: &str,
    parent: Option<&str>,
    index: i64,
    created: f64,
) -> &'r mut MacTab {
    let mut record = records
        .iter()
        .find(|r| r.handle == like.as_bytes())
        .unwrap()
        .clone();
    record.handle = guid.as_bytes().to_vec();
    record.extensions.clear();
    if let Body::MacTab(t) = &mut record.body {
        t.guid = guid.into();
        t.title = format!("{guid} title");
        t.url = format!("https://{guid}.test/");
        t.sync_id = None;
        t.pin_lineage_id = t.pin_lineage_id.as_ref().map(|_| format!("lineage-{guid}"));
        t.split_partner_guid = None;
        t.split_pane_guids = None;
        t.parent = parent.map(|p| p.as_bytes().to_vec());
        t.index = index;
        t.created_date = (f64::from_bits(t.created_date) + created).to_bits();
        t.children.clear();
    }
    records.push(record);
    tab(records, guid)
}

/// The Profiles' Tab lists and the Tabs' child lists, from the rows'
/// relationships.
fn relink(records: &mut [Record]) {
    type Links = (Vec<u8>, Option<Vec<u8>>, Option<Vec<u8>>);
    let tabs: Vec<Links> = records
        .iter()
        .filter_map(|r| match &r.body {
            Body::MacTab(t) => Some((r.handle.clone(), t.profile.clone(), t.parent.clone())),
            _ => None,
        })
        .collect();
    for record in records.iter_mut() {
        let handle = record.handle.clone();
        match &mut record.body {
            Body::MacProfile(p) => {
                p.tabs = tabs
                    .iter()
                    .filter(|(_, profile, _)| profile.as_deref() == Some(&handle[..]))
                    .map(|(h, _, _)| h.clone())
                    .collect();
            }
            Body::MacTab(t) => {
                t.children = tabs
                    .iter()
                    .filter(|(_, _, parent)| parent.as_deref() == Some(&handle[..]))
                    .map(|(h, _, _)| h.clone())
                    .collect();
            }
            _ => {}
        }
    }
}
