//! The legacy side of the comparison of what is shown, one malformed shape
//! at a time, with the shown content written by hand from the legacy
//! client's rules; the comparison's counts; and seeded random damage.
use super::export::{SETTINGS_ID, SPACE_MAPPINGS_KEY, SPACE_TABLE_KEY, from_export};
use super::*;
use crate::legacy_export::{
    Body, DefaultValue, DefaultsDomain, MacDataSettings, MacProfile, MacSpace, MacTab, MacUrlRule,
    Record, default_handle,
};

const BASE: f64 = 700_000_000.0;

fn date(offset: f64) -> u64 {
    (BASE + offset).to_bits()
}

fn record(handle: &str, body: Body) -> Record {
    Record {
        handle: handle.as_bytes().to_vec(),
        body,
        extensions: Vec::new(),
    }
}

fn profile(handle: &str, id: &str) -> Record {
    record(
        handle,
        Body::MacProfile(MacProfile {
            guid: handle.into(),
            profile_id: id.into(),
            display_name: None,
            sync_id: None,
            created_date: Some(date(0.0)),
            tabs: Vec::new(),
            bookmark_root: None,
        }),
    )
}

fn space(id: &str, profile: &str, sort: i64, created: f64) -> Record {
    record(
        id,
        Body::MacSpace(MacSpace {
            space_id: id.into(),
            profile_id: profile.into(),
            name: format!("{id} name"),
            color_hex: "#123456".into(),
            icon_name: "phi:icon".into(),
            sort_order: sort,
            created_date: date(created),
            updated_date: date(created),
            bookmark_root: None,
        }),
    )
}

/// A Tab row: `kind` 1 Pin, 2 bookmark, 3 folder. Its title is its GUID.
fn tab(guid: &str, kind: i64) -> MacTab {
    MacTab {
        guid: guid.into(),
        title: guid.into(),
        index: 0,
        url: format!("https://{guid}.test/"),
        favicon: None,
        created_date: date(0.0),
        updated_date: date(0.0),
        kind,
        override_title: None,
        is_openned: false,
        is_created_by_chromium: false,
        need_update_meta_data: false,
        space_id: None,
        profile_id: None,
        source: 0,
        secondary_url: None,
        secondary_title: None,
        split_extra_panes: None,
        split_partner_guid: None,
        split_pane_guids: None,
        layout: None,
        last_seen: None,
        icon: "default".into(),
        pin_lineage_id: Some(guid.into()),
        is_pinned_tab_dormant: false,
        sync_id: None,
        content_updated_date: None,
        location_updated_date: None,
        parent: None,
        children: Vec::new(),
        profile: None,
    }
}

fn row(tab: MacTab) -> Record {
    let handle = tab.guid.clone();
    record(&handle, Body::MacTab(Box::new(tab)))
}

/// A bookmark (`folder` false) or folder of Profile `Default` (handle `p1`)
/// in `space`, under `parent`, at `index`, created at `created`.
fn mark(
    guid: &str,
    folder: bool,
    space: &str,
    parent: Option<&str>,
    index: i64,
    created: f64,
) -> Record {
    let mut t = tab(guid, if folder { 3 } else { 2 });
    t.space_id = Some(space.into());
    t.profile_id = Some("Default".into());
    t.profile = Some(b"p1".to_vec());
    t.parent = parent.map(|p| p.as_bytes().to_vec());
    t.index = index;
    t.created_date = date(created);
    row(t)
}

fn pin(guid: &str, profile: Option<&str>, space: Option<&str>, index: i64) -> MacTab {
    let mut t = tab(guid, 1);
    t.profile_id = profile.map(Into::into);
    t.space_id = space.map(Into::into);
    t.index = index;
    t
}

fn rule(id: &str, target: &str, host: &str, sort: i64) -> MacUrlRule {
    MacUrlRule {
        id: id.into(),
        space_id: target.into(),
        host: host.into(),
        path_prefix: None,
        ask_before_routing: false,
        sort_order: sort,
        created_date: date(0.0),
        sync_id: None,
        content_updated_date: None,
        target_updated_date: None,
        deleted_date: None,
        pending_local_edit: false,
        merge_partner_sync_id: None,
    }
}

fn settings(scope: &str) -> Record {
    record(
        SETTINGS_ID,
        Body::MacDataSettings(MacDataSettings {
            id: SETTINGS_ID.into(),
            pinned_tab_scope: scope.into(),
        }),
    )
}

/// A binary property list whose one object is `data`.
fn plist_data(data: &[u8]) -> Vec<u8> {
    let mut out = b"bplist00".to_vec();
    out.push(0x4F);
    out.push(0x13);
    out.extend_from_slice(&(data.len() as u64).to_be_bytes());
    out.extend_from_slice(data);
    let offset_table = out.len() as u64;
    out.extend_from_slice(&8u64.to_be_bytes()[7..]);
    let mut trailer = vec![0u8; 6];
    trailer.extend_from_slice(&[1, 1]);
    trailer.extend_from_slice(&1u64.to_be_bytes());
    trailer.extend_from_slice(&0u64.to_be_bytes());
    trailer.extend_from_slice(&offset_table.to_be_bytes());
    out.extend_from_slice(&trailer);
    out
}

fn account_default(key: &str, json: &str) -> Record {
    Record {
        handle: default_handle(DefaultsDomain::Account, key),
        body: Body::Default(DefaultValue {
            domain: DefaultsDomain::Account,
            key: key.into(),
            value: plist_data(json.as_bytes()),
        }),
        extensions: Vec::new(),
    }
}

/// A Space sync table whose cursors hide `hidden` (sync IDs) and show
/// `shown`.
fn space_table(hidden: &[&str], shown: &[&str]) -> String {
    let cursor = |hide: bool| {
        format!(
            r#"{{"version":1,"pendingDelete":false,"deleteRejectRounds":0,"pendingTombstone":false,"hidden":{hide}}}"#
        )
    };
    let cursors: Vec<String> = hidden
        .iter()
        .map(|s| format!(r#""{s}":{}"#, cursor(true)))
        .chain(shown.iter().map(|s| format!(r#""{s}":{}"#, cursor(false))))
        .collect();
    format!(
        r#"{{"formatVersion":2,"cursors":{{{}}},"drainInProgress":false,"hasDrainedFullReplay":true,"hadRecords":true,"spaceSectionEnabled":true,"markerMovedWhileGateShut":false,"didReplayForEmptyTable":false,"unreadableTagHashes":{{}}}}"#,
        cursors.join(",")
    )
}

/// The base of every case: Profile `Default` (`p1`) with Spaces `s1` and
/// `s2`, no Pins, Profile scope.
fn base() -> Vec<Record> {
    vec![
        profile("p1", "Default"),
        space("s1", "Default", 0, 0.0),
        space("s2", "Default", 1, 0.0),
    ]
}

/// The tree of `space` as indented lines: `+title` a folder, `-title` a
/// bookmark.
fn outline(shown: &Shown, space: &str) -> Vec<String> {
    let tree = &shown.trees[space];
    tree.walk()
        .into_iter()
        .map(|(n, depth)| {
            let (mark, title) = match &tree.nodes[n].item {
                Item::Folder { title, .. } => ('+', title),
                Item::Bookmark { title, .. } => ('-', title),
            };
            format!("{}{mark}{title}", "  ".repeat(depth))
        })
        .collect()
}

/// The grid of `owner` as lines: a single Pin's title, a split's titles
/// joined with `|`.
fn grid(shown: &Shown, owner: &PinOwner) -> Vec<String> {
    shown.pins[owner]
        .iter()
        .map(|cell| match cell {
            Cell::Single(pin) => pin.title.clone(),
            Cell::Split { members, .. } => members
                .iter()
                .map(|m| m.title.as_str())
                .collect::<Vec<_>>()
                .join("|"),
        })
        .collect()
}

fn lines(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

#[test]
fn a_bookmark_follows_its_profile_relationship_not_its_profile_id() {
    let mut records = base();
    records.push(profile("p2", "Other"));
    records.push(mark("root", true, "s1", None, 0, 0.0));
    // Relationship Default, column Other: shown in Default's list.
    let mut t = tab("by-relationship", 2);
    t.space_id = Some("s1".into());
    t.profile_id = Some("Other".into());
    t.profile = Some(b"p1".to_vec());
    t.parent = Some(b"root".to_vec());
    records.push(row(t));
    // Column Default, no relationship (its Profile was deleted): in no list.
    let mut t = tab("no-relationship", 2);
    t.space_id = Some("s1".into());
    t.profile_id = Some("Default".into());
    t.parent = Some(b"root".to_vec());
    t.index = 1;
    records.push(row(t));
    let shown = from_export(&records);
    assert_eq!(outline(&shown, "s1"), lines(&["-by-relationship"]));
}

#[test]
fn the_first_parentless_folder_is_the_root_and_a_second_root_is_a_folder_at_the_top() {
    let mut records = base();
    // Two roots of one Space with equal indices: the older is the root. The
    // other is drawn as a folder, before the root's children (its parent
    // group, none, sorts first).
    records.push(mark("root-b", true, "s1", None, 0, 2.0));
    records.push(mark("root-a", true, "s1", None, 0, 1.0));
    records.push(mark("x", false, "s1", Some("root-a"), 0, 3.0));
    records.push(mark("y", false, "s1", Some("root-b"), 0, 3.0));
    // A parentless bookmark is at the top too, in the first group.
    records.push(mark("loose", false, "s1", None, 1, 3.0));
    let shown = from_export(&records);
    assert_eq!(
        outline(&shown, "s1"),
        lines(&["+root-b", "  -y", "-loose", "-x"])
    );
}

#[test]
fn a_row_whose_parent_is_in_another_list_is_at_the_top_after_the_parentless_rows() {
    let mut records = base();
    records.push(mark("root", true, "s1", None, 0, 0.0));
    records.push(mark("child", false, "s1", Some("root"), 0, 0.0));
    records.push(mark("other-root", true, "s2", None, 0, 0.0));
    records.push(mark("elsewhere", true, "s2", Some("other-root"), 0, 0.0));
    // Its parent is a folder of Space s2.
    records.push(mark("stray", false, "s1", Some("elsewhere"), 5, 0.0));
    // Its parent is a Pin, which no bookmark list holds.
    let mut t = tab("pin-parent", 1);
    t.profile_id = Some("Default".into());
    records.push(row(t));
    records.push(mark("under-pin", false, "s1", Some("pin-parent"), 1, 0.0));
    // Its parent handle names no record.
    records.push(mark("dangling", false, "s1", Some("nothing"), 0, 0.0));
    let shown = from_export(&records);
    assert_eq!(
        outline(&shown, "s1"),
        lines(&["-dangling", "-under-pin", "-stray", "-child"])
    );
    assert_eq!(outline(&shown, "s2"), lines(&["+elsewhere"]));
}

#[test]
fn a_subtree_under_a_bookmark_and_a_cycle_are_hidden() {
    let mut records = base();
    records.push(mark("root", true, "s1", None, 0, 0.0));
    records.push(mark("page", false, "s1", Some("root"), 0, 0.0));
    records.push(mark("under-page", true, "s1", Some("page"), 0, 0.0));
    records.push(mark("deeper", false, "s1", Some("under-page"), 0, 0.0));
    records.push(mark("loop-a", true, "s1", Some("loop-b"), 1, 0.0));
    records.push(mark("loop-b", true, "s1", Some("loop-a"), 2, 0.0));
    records.push(mark("in-loop", false, "s1", Some("loop-a"), 0, 0.0));
    let shown = from_export(&records);
    assert_eq!(outline(&shown, "s1"), lines(&["-page"]));
}

#[test]
fn equal_sibling_indices_are_ordered_by_creation_date() {
    let mut records = base();
    records.push(mark("root", true, "s1", None, 0, 0.0));
    records.push(mark("b-older", false, "s1", Some("root"), 3, 1.0));
    records.push(mark("a-newer", false, "s1", Some("root"), 3, 2.0));
    records.push(mark("first", false, "s1", Some("root"), 1, 9.0));
    let shown = from_export(&records);
    assert_eq!(
        outline(&shown, "s1"),
        lines(&["-first", "-b-older", "-a-newer"])
    );
}

#[test]
fn two_bookmark_rows_with_one_guid_draw_the_later_row_at_both_places() {
    let mut records = base();
    records.push(mark("root", true, "s1", None, 0, 0.0));
    records.push(mark("folder", true, "s1", Some("root"), 0, 0.0));
    let mut first = tab("twin", 2);
    first.title = "first copy".into();
    first.space_id = Some("s1".into());
    first.profile = Some(b"p1".to_vec());
    first.parent = Some(b"root".to_vec());
    first.index = 1;
    records.push(record("twin-1", Body::MacTab(Box::new(first.clone()))));
    let mut second = first;
    second.title = "second copy".into();
    second.parent = Some(b"folder".to_vec());
    second.index = 0;
    records.push(record("twin-2", Body::MacTab(Box::new(second))));
    let shown = from_export(&records);
    // Sorted by (parent, index): the group of parent "folder" sorts before
    // the group of parent "root", so the copy at the top is the later row
    // and its content is drawn at both places.
    assert_eq!(
        outline(&shown, "s1"),
        lines(&["+folder", "  -first copy", "-first copy"])
    );
}

#[test]
fn shared_guids_that_lead_back_to_an_ancestor_terminate() {
    let mut records = base();
    records.push(mark("root", true, "s1", None, 0, 0.0));
    let mut outer = tab("same", 3);
    outer.space_id = Some("s1".into());
    outer.profile = Some(b"p1".to_vec());
    outer.parent = Some(b"root".to_vec());
    records.push(record("same-1", Body::MacTab(Box::new(outer.clone()))));
    let mut inner = outer;
    inner.parent = Some(b"same-1".to_vec());
    records.push(record("same-2", Body::MacTab(Box::new(inner))));
    let shown = from_export(&records);
    // The folder lists itself as its child; it is not drawn inside itself.
    assert_eq!(outline(&shown, "s1"), lines(&["+same"]));
}

#[test]
fn the_displayed_title_split_panes_and_icons_of_a_bookmark() {
    let mut records = base();
    records.push(mark("root", true, "s1", None, 0, 0.0));
    let mut folder = tab("folder", 3);
    folder.space_id = Some("s1".into());
    folder.profile = Some(b"p1".to_vec());
    folder.parent = Some(b"root".to_vec());
    folder.override_title = Some(String::new());
    folder.icon = "phi:star".into();
    records.push(row(folder));
    let mut page = tab("page", 2);
    page.space_id = Some("s1".into());
    page.profile = Some(b"p1".to_vec());
    page.parent = Some(b"root".to_vec());
    page.index = 1;
    page.override_title = Some("Renamed".into());
    page.favicon = Some(vec![1, 2, 3]);
    page.secondary_url = Some("https://two.test/".into());
    page.secondary_title = Some(String::new());
    page.split_extra_panes = Some(
        r#"[{"url":"https://three.test/","title":"Three"},{"url":"https://four.test/"}]"#.into(),
    );
    page.layout = Some("diagonal".into());
    records.push(row(page));
    let mut broken = tab("broken", 2);
    broken.space_id = Some("s1".into());
    broken.profile = Some(b"p1".to_vec());
    broken.parent = Some(b"root".to_vec());
    broken.index = 2;
    broken.secondary_url = Some(String::new());
    broken.split_extra_panes = Some("not json".into());
    records.push(row(broken));
    let shown = from_export(&records);
    let tree = &shown.trees["s1"];
    let items: Vec<&Item> = tree.top.iter().map(|&n| &tree.nodes[n].item).collect();
    assert_eq!(
        items,
        vec![
            &Item::Folder {
                title: "folder".into(),
                icon: "phi:star".into()
            },
            &Item::Bookmark {
                title: "Renamed".into(),
                url: "https://page.test/".into(),
                favicon: image_digest(Some(&[1, 2, 3])),
                split: Some(SplitPanes {
                    second_url: "https://two.test/".into(),
                    second_title: Some(String::new()),
                    extra: vec![
                        ("https://three.test/".into(), Some("Three".into())),
                        ("https://four.test/".into(), None)
                    ],
                    layout: Layout::Vertical,
                }),
            },
            &Item::Bookmark {
                title: "broken".into(),
                url: "https://broken.test/".into(),
                favicon: None,
                split: None,
            },
        ]
    );
}

fn pins_case(scope: &str, pins: Vec<MacTab>) -> Shown {
    let mut records = base();
    records.push(settings(scope));
    records.extend(pins.into_iter().map(row));
    from_export(&records)
}

#[test]
fn an_unknown_or_absent_scope_is_the_profile_scope_and_other_scopes_are_backups() {
    let mut pins = vec![
        pin("app", None, None, 0),
        pin("profile", Some("Default"), None, 0),
        pin("space", Some("Default"), Some("s1"), 0),
        pin("dormant", Some("Default"), None, 1),
    ];
    pins[3].is_pinned_tab_dormant = true;
    let profile = PinOwner::Profile("Default".into());
    for scope in ["profile", "sideways", ""] {
        let shown = pins_case(scope, pins.clone());
        assert_eq!(shown.pin_scope, PinScope::Profile);
        assert_eq!(shown.pins.keys().collect::<Vec<_>>(), vec![&profile]);
        // Dormancy is not read.
        assert_eq!(grid(&shown, &profile), lines(&["profile", "dormant"]));
    }
    let mut records = base();
    records.extend(pins.iter().cloned().map(row));
    assert_eq!(from_export(&records).pin_scope, PinScope::Profile);
    let shown = pins_case("app", pins.clone());
    assert_eq!(grid(&shown, &PinOwner::App), lines(&["app"]));
    let shown = pins_case("space", pins);
    let s1 = PinOwner::Space {
        profile: "Default".into(),
        space: "s1".into(),
    };
    let s2 = PinOwner::Space {
        profile: "Default".into(),
        space: "s2".into(),
    };
    assert_eq!(grid(&shown, &s1), lines(&["space"]));
    assert_eq!(grid(&shown, &s2), Vec::<String>::new());
}

#[test]
fn a_pin_is_matched_by_its_profile_id_or_its_relationship() {
    let mut records = base();
    records.push(profile("p2", "Other"));
    records.push(space("s3", "Other", 2, 0.0));
    records.push(settings("profile"));
    let mut both = pin("both", Some("Default"), None, 0);
    both.profile = Some(b"p2".to_vec());
    records.push(row(both));
    let mut related = pin("related", None, None, 1);
    related.profile = Some(b"p2".to_vec());
    records.push(row(related));
    let shown = from_export(&records);
    assert_eq!(
        grid(&shown, &PinOwner::Profile("Default".into())),
        lines(&["both"])
    );
    assert_eq!(
        grid(&shown, &PinOwner::Profile("Other".into())),
        lines(&["both", "related"])
    );
}

#[test]
fn pins_with_one_guid_show_once_and_variants_of_one_lineage_both_show() {
    let mut a = pin("dup", Some("Default"), None, 1);
    a.title = "kept".into();
    let mut b = pin("dup", Some("Default"), None, 2);
    b.title = "dropped".into();
    let mut c = pin("variant-1", Some("Default"), None, 3);
    c.pin_lineage_id = Some("lineage".into());
    let mut d = pin("variant-2", Some("Default"), None, 4);
    d.pin_lineage_id = Some("LINEAGE".into());
    let shown = pins_case("profile", vec![b, a, d, c]);
    assert_eq!(
        grid(&shown, &PinOwner::Profile("Default".into())),
        lines(&["kept", "variant-1", "variant-2"])
    );
}

#[test]
fn split_links_group_as_the_pin_grid_groups_them() {
    let owner = PinOwner::Profile("Default".into());
    let p = |guid: &str, index| pin(guid, Some("Default"), None, index);
    // A link written on one side only still pairs both.
    let mut a = p("a", 0);
    a.split_partner_guid = Some("b".into());
    a.layout = Some("horizontal".into());
    let b = p("b", 1);
    // A link to a missing Pin leaves a single Pin.
    let mut c = p("c", 2);
    c.split_partner_guid = Some("gone".into());
    // Two Pins naming one partner: the first in order pairs with it.
    let mut d = p("d", 3);
    d.split_partner_guid = Some("f".into());
    let mut e = p("e", 4);
    e.split_partner_guid = Some("f".into());
    let f = p("f", 5);
    // A member list with a missing member keeps the members that exist.
    let mut g = p("g", 6);
    g.split_pane_guids = Some(r#"["g","h","missing"]"#.into());
    let h = p("h", 7);
    // A list with one member that exists is no split.
    let mut i = p("i", 8);
    i.split_pane_guids = Some(r#"["i","nobody"]"#.into());
    // A damaged list is no list.
    let mut j = p("j", 9);
    j.split_pane_guids = Some("[".into());
    let shown = pins_case("profile", vec![a, b, c, d, e, f, g, h, i, j]);
    assert_eq!(
        grid(&shown, &owner),
        lines(&["a|b", "c", "d|f", "e", "g|h", "i", "j"])
    );
    let layouts: Vec<Layout> = shown.pins[&owner]
        .iter()
        .filter_map(|cell| match cell {
            Cell::Split { layout, .. } => Some(*layout),
            Cell::Single(_) => None,
        })
        .collect();
    assert_eq!(
        layouts,
        vec![Layout::Horizontal, Layout::Vertical, Layout::Vertical]
    );
}

#[test]
fn spaces_are_ordered_without_incognito_and_hidden_ones() {
    let mut records = vec![profile("p1", "Default")];
    records.push(space("late", "Default", 1, 0.0));
    records.push(space("b-profile", "B", 0, 0.0));
    records.push(space("a-profile-new", "A", 0, 2.0));
    records.push(space("a-profile-old", "A", 0, 1.0));
    records.push(space("space.incognito.1", "Default", -1, 0.0));
    records.push(space("hidden", "Default", -2, 0.0));
    records.push(space(DEFAULT_SPACE, "Default", 9, 0.0));
    // The table hides the sync IDs of `hidden` and `unmapped`, which names
    // no local Space.
    let mapping = account_default(
        SPACE_MAPPINGS_KEY,
        r#"{"hidden":"sync-hidden","late":"sync-late"}"#,
    );
    let mut hiding = records.clone();
    hiding.push(account_default(
        SPACE_TABLE_KEY,
        &space_table(&["sync-hidden", "unmapped"], &["sync-late"]),
    ));
    hiding.push(mapping.clone());
    let shown = from_export(&hiding);
    let ids: Vec<&str> = shown.spaces.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(
        ids,
        vec![
            "a-profile-old",
            "a-profile-new",
            "b-profile",
            "late",
            DEFAULT_SPACE
        ]
    );
    assert!(!shown.trees.contains_key("hidden"));
    // The default Space is hidden by its reserved sync ID, with no mapping.
    let mut hiding = records;
    hiding.push(account_default(
        SPACE_TABLE_KEY,
        &space_table(&[DEFAULT_SPACE], &[]),
    ));
    let shown = from_export(&hiding);
    assert!(!shown.spaces.iter().any(|s| s.id == DEFAULT_SPACE));
    assert!(shown.spaces.iter().any(|s| s.id == "hidden"));
}

#[test]
fn a_space_table_that_the_client_discards_hides_nothing() {
    let table = space_table(&["sync-hidden"], &[]);
    for damaged in [
        // An older format is discarded.
        table.replace(r#""formatVersion":2"#, r#""formatVersion":1"#),
        // A required member is missing.
        table.replace(r#""hadRecords":true,"#, ""),
        // A cursor lacks a member that its decoder requires.
        table.replace(r#""deleteRejectRounds":0,"#, ""),
        "not json".to_owned(),
    ] {
        let mut records = base();
        records.push(space("hidden", "Default", 2, 0.0));
        records.push(account_default(SPACE_TABLE_KEY, &damaged));
        records.push(account_default(
            SPACE_MAPPINGS_KEY,
            r#"{"hidden":"sync-hidden"}"#,
        ));
        let shown = from_export(&records);
        assert!(shown.spaces.iter().any(|s| s.id == "hidden"), "{damaged}");
    }
}

#[test]
fn live_rules_are_listed_by_target_in_their_order_and_routed_when_the_target_is_live() {
    let mut records = base();
    records.push(space("hidden", "Default", 2, 0.0));
    records.push(account_default(
        SPACE_TABLE_KEY,
        &space_table(&["sync-hidden"], &[]),
    ));
    records.push(account_default(
        SPACE_MAPPINGS_KEY,
        r#"{"hidden":"sync-hidden"}"#,
    ));
    let mut rules = vec![
        rule("r2", "s1", "two.test", 1),
        rule("r1", "s1", "one.test", 1),
        rule("r0", "s1", "zero.test", 0),
        rule("k", KIOSK_TARGET, "kiosk.test", 0),
        rule("i", INCOGNITO_PREFIX, "private.test", 0),
        rule("stale", "space.incognito.7", "stale.test", 0),
        rule("gone", "missing-space", "gone.test", 0),
        rule("h", "hidden", "hidden.test", 0),
        rule("deleted", "s1", "deleted.test", 0),
    ];
    rules[1].sync_id = Some("a-sync".into());
    rules[8].deleted_date = Some(date(1.0));
    records.extend(rules.into_iter().map(|r| {
        let id = r.id.clone();
        record(&id, Body::MacUrlRule(r))
    }));
    let shown = from_export(&records);
    let hosts = |target: &str| -> (bool, Vec<&str>) {
        let group = &shown.rules[target];
        (
            group.enabled,
            group.rules.iter().map(|r| r.host.as_str()).collect(),
        )
    };
    // Equal sort orders: the sync ID, else the ID ("a-sync" < "r2").
    assert_eq!(
        hosts("s1"),
        (true, vec!["zero.test", "one.test", "two.test"])
    );
    assert_eq!(hosts(KIOSK_TARGET), (true, vec!["kiosk.test"]));
    assert_eq!(hosts(INCOGNITO_PREFIX), (true, vec!["private.test"]));
    assert_eq!(hosts("space.incognito.7"), (false, vec!["stale.test"]));
    assert_eq!(hosts("missing-space"), (false, vec!["gone.test"]));
    assert_eq!(hosts("hidden"), (false, vec!["hidden.test"]));
}

// ---------------------------------------------------------------------------
// The comparison.

fn bookmark(title: &str) -> Item {
    Item::Bookmark {
        title: title.into(),
        url: format!("https://{title}.test/"),
        favicon: None,
        split: None,
    }
}

fn folder(title: &str) -> Item {
    Item::Folder {
        title: title.into(),
        icon: "default".into(),
    }
}

/// A tree from (depth, item) lines in display order.
fn tree_of(lines: &[(usize, Item)]) -> Tree {
    let mut tree = Tree::default();
    let mut path: Vec<usize> = Vec::new();
    for (depth, item) in lines {
        path.truncate(*depth);
        let n = tree.nodes.len();
        tree.nodes.push(Node {
            handle: format!("n{n}"),
            item: item.clone(),
            children: Vec::new(),
        });
        match path.last() {
            Some(&p) => tree.nodes[p].children.push(n),
            None => tree.top.push(n),
        }
        path.push(n);
    }
    tree
}

fn with_tree(tree: Tree) -> Shown {
    Shown {
        spaces: vec![Space {
            id: "s".into(),
            ..Space::default()
        }],
        trees: [("s".to_owned(), tree)].into_iter().collect(),
        ..Shown::default()
    }
}

fn counts(old: &Shown, new: &Shown) -> Vec<(Surface, Kind, u64)> {
    let (differences, names) = compare::explain(old, new, 50);
    assert_eq!(differences, compare(old, new));
    assert_eq!(names.len() as u64, differences.total().min(50), "{names:?}");
    differences.nonzero()
}

#[test]
fn equal_values_have_no_difference_and_one_moved_item_counts_once() {
    let items: Vec<(usize, Item)> = (0..10).map(|n| (0, bookmark(&format!("b{n}")))).collect();
    let old = with_tree(tree_of(&items));
    assert!(compare(&old, &old).is_empty());
    let mut moved = items.clone();
    let first = moved.remove(0);
    moved.insert(7, first);
    assert_eq!(
        counts(&old, &with_tree(tree_of(&moved))),
        vec![(Surface::Bookmark, Kind::Place, 1)]
    );
    // Two siblings swapped: one of them moved.
    let mut swapped = items.clone();
    swapped.swap(3, 4);
    assert_eq!(
        counts(&old, &with_tree(tree_of(&swapped))),
        vec![(Surface::Bookmark, Kind::Place, 1)]
    );
}

#[test]
fn a_change_a_removal_and_an_insertion_are_counted_by_kind() {
    let abc = [(0, bookmark("a")), (0, bookmark("b")), (0, bookmark("c"))];
    let old = with_tree(tree_of(&abc));
    // A retitled bookmark keeps its address: changed content.
    let mut retitled = tree_of(&abc);
    if let Item::Bookmark { title, .. } = &mut retitled.nodes[1].item {
        *title = "B".into();
    }
    assert_eq!(
        counts(&old, &with_tree(retitled)),
        vec![(Surface::Bookmark, Kind::Content, 1)]
    );
    // Something else in the same place: changed content.
    assert_eq!(
        counts(
            &old,
            &with_tree(tree_of(&[
                (0, bookmark("a")),
                (0, bookmark("x")),
                (0, bookmark("c"))
            ]))
        ),
        vec![(Surface::Bookmark, Kind::Content, 1)]
    );
    // One removed here, one added there: missing and extra.
    assert_eq!(
        counts(
            &old,
            &with_tree(tree_of(&[
                (0, bookmark("a")),
                (0, bookmark("c")),
                (0, bookmark("d"))
            ]))
        ),
        vec![
            (Surface::Bookmark, Kind::Missing, 1),
            (Surface::Bookmark, Kind::Extra, 1)
        ]
    );
}

#[test]
fn a_move_into_another_folder_counts_once_and_a_dissolved_folder_counts_its_children_as_moved() {
    let old = with_tree(tree_of(&[
        (0, folder("f")),
        (1, bookmark("a")),
        (1, bookmark("b")),
        (0, folder("g")),
        (1, bookmark("c")),
    ]));
    let moved = with_tree(tree_of(&[
        (0, folder("f")),
        (1, bookmark("a")),
        (0, folder("g")),
        (1, bookmark("b")),
        (1, bookmark("c")),
    ]));
    assert_eq!(
        counts(&old, &moved),
        vec![(Surface::Bookmark, Kind::Place, 1)]
    );
    let dissolved = with_tree(tree_of(&[
        (0, bookmark("a")),
        (0, bookmark("b")),
        (0, folder("g")),
        (1, bookmark("c")),
    ]));
    assert_eq!(
        counts(&old, &dissolved),
        vec![
            (Surface::Bookmark, Kind::Missing, 1),
            (Surface::Bookmark, Kind::Place, 2)
        ]
    );
    // A missing Space takes its tree with it.
    assert_eq!(
        counts(&old, &Shown::default()),
        vec![
            (Surface::Space, Kind::Missing, 1),
            (Surface::Bookmark, Kind::Missing, 5)
        ]
    );
}

fn solo(title: &str) -> Pin {
    Pin {
        handle: title.into(),
        title: title.into(),
        url: format!("https://{title}.test/"),
        icon: None,
        favicon: None,
    }
}

fn single(title: &str) -> Cell {
    Cell::Single(solo(title))
}

fn split(titles: &[&str]) -> Cell {
    Cell::Split {
        members: titles.iter().map(|t| solo(t)).collect(),
        layout: Layout::Vertical,
    }
}

#[test]
fn pin_cells_spaces_and_rules_are_counted_by_surface() {
    let with_pins = |cells: Vec<Cell>| Shown {
        pins: [(PinOwner::App, cells)].into_iter().collect(),
        pin_scope: PinScope::App,
        ..Shown::default()
    };
    let old = with_pins(vec![single("a"), split(&["b", "c"]), single("d")]);
    assert_eq!(
        counts(
            &old,
            &with_pins(vec![single("a"), single("b"), single("c"), single("d")])
        ),
        vec![
            (Surface::Pin, Kind::Extra, 2),
            (Surface::Split, Kind::Missing, 1)
        ]
    );
    assert_eq!(
        counts(&old, &with_pins(vec![single("a"), split(&["b", "c"])])),
        vec![(Surface::Pin, Kind::Missing, 1)]
    );
    let mut scoped = old.clone();
    scoped.pin_scope = PinScope::Space;
    assert_eq!(
        counts(&old, &scoped),
        vec![(Surface::Pin, Kind::Content, 1)]
    );

    let space = |id: &str, name: &str| Space {
        id: id.into(),
        profile: "Default".into(),
        name: name.into(),
        color_hex: String::new(),
        icon_name: String::new(),
    };
    let with_spaces = |spaces: Vec<Space>| {
        let trees = spaces
            .iter()
            .map(|s| (s.id.clone(), Tree::default()))
            .collect();
        Shown {
            spaces,
            trees,
            ..Shown::default()
        }
    };
    let old = with_spaces(vec![space("x", "X"), space("y", "Y"), space("z", "Z")]);
    assert_eq!(
        counts(
            &old,
            &with_spaces(vec![
                space("y", "Y"),
                space("x", "renamed"),
                space("w", "W")
            ])
        ),
        vec![
            (Surface::Space, Kind::Missing, 1),
            (Surface::Space, Kind::Extra, 1),
            (Surface::Space, Kind::Content, 1),
            (Surface::Space, Kind::Place, 1)
        ]
    );

    let rule = |host: &str, ask: bool| Rule {
        handle: host.into(),
        host: host.into(),
        path_prefix: None,
        ask,
    };
    let with_rules = |enabled: bool, rules: Vec<Rule>| Shown {
        rules: [("t".to_owned(), RuleGroup { enabled, rules })]
            .into_iter()
            .collect(),
        ..Shown::default()
    };
    let old = with_rules(true, vec![rule("a", false), rule("b", false)]);
    assert_eq!(
        counts(
            &old,
            &with_rules(false, vec![rule("b", false), rule("a", true)])
        ),
        vec![
            (Surface::Rule, Kind::Content, 2),
            (Surface::Rule, Kind::Place, 1)
        ]
    );
}

// ---------------------------------------------------------------------------
// Seeded random damage.

struct Random(u64);
impl Random {
    fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
    fn pick<'a>(&mut self, items: &[&'a str]) -> &'a str {
        items[self.below(items.len() as u64) as usize]
    }
}

/// An export of random rows whose every reference, value and link is drawn
/// from a small pool, so that duplicates, cycles, dangling and crossing
/// references are frequent.
fn damaged(random: &mut Random) -> Vec<Record> {
    let ids = [
        "a",
        "b",
        "c",
        "d",
        "e",
        "f",
        "",
        "\u{e9}",
        "e\u{301}",
        DEFAULT_SPACE,
    ];
    let profiles = ["Default", "Other", "", "Gone"];
    let spaces = ["s1", "s2", DEFAULT_SPACE, INCOGNITO_PREFIX, "gone", ""];
    let lists = [
        r#"["a","b","c"]"#,
        r#"["a","x"]"#,
        "[",
        "[1,2]",
        r#"["d","d","e"]"#,
        "",
    ];
    let mut records = Vec::new();
    let count = random.below(4) as usize + 1;
    for (n, profile_id) in profiles.iter().enumerate().take(count) {
        records.push(profile(&format!("p{n}"), profile_id));
    }
    for _ in 0..random.below(5) {
        let id = random.pick(&spaces);
        let owner = random.pick(&profiles);
        let sort = random.below(3) as i64 - 1;
        let created = random.below(3) as f64;
        records.push(space(id, owner, sort, created));
    }
    for n in 0..random.below(40) {
        let guid = random.pick(&ids);
        let mut t = tab(guid, random.below(5) as i64);
        t.index = random.below(4) as i64 - 1;
        t.created_date = date(random.below(3) as f64);
        if random.below(4) > 0 {
            t.space_id = Some(random.pick(&spaces).into());
        }
        if random.below(3) > 0 {
            t.profile_id = Some(random.pick(&profiles).into());
        }
        if random.below(3) > 0 {
            t.profile = Some(format!("p{}", random.below(5)).into_bytes());
        }
        if random.below(4) > 0 {
            t.parent = Some(format!("h{}", random.below(45)).into_bytes());
        }
        if random.below(3) == 0 {
            t.split_partner_guid = Some(random.pick(&ids).into());
        }
        if random.below(3) == 0 {
            t.split_pane_guids = Some(random.pick(&lists).into());
        }
        if random.below(3) == 0 {
            t.secondary_url = Some(random.pick(&ids).into());
            t.split_extra_panes = Some(random.pick(&lists).into());
        }
        if random.below(4) == 0 {
            t.override_title = Some(random.pick(&ids).into());
        }
        records.push(record(&format!("h{n}"), Body::MacTab(Box::new(t))));
    }
    for n in 0..random.below(6) {
        let target = random.pick(&spaces);
        let host = random.pick(&ids);
        let mut r = rule(&format!("r{n}"), target, host, random.below(3) as i64);
        if random.below(3) == 0 {
            r.deleted_date = Some(date(0.0));
        }
        records.push(record(&format!("r{n}"), Body::MacUrlRule(r)));
    }
    records.push(settings(random.pick(&["app", "profile", "space", "?"])));
    if random.below(2) == 0 {
        let hidden = random.pick(&["sync-1", DEFAULT_SPACE]);
        records.push(account_default(
            SPACE_TABLE_KEY,
            &space_table(&[hidden], &[]),
        ));
        let local = random.pick(&spaces);
        records.push(account_default(
            SPACE_MAPPINGS_KEY,
            &format!(r#"{{"{local}":"sync-1"}}"#),
        ));
    }
    records
}

#[test]
fn random_damage_never_panics_and_terminates() {
    let mut random = Random(0x9E37_79B9_7F4A_7C15);
    let mut previous = Shown::default();
    for _ in 0..2000 {
        let records = damaged(&mut random);
        let shown = from_export(&records);
        // Deterministic, and equal to itself.
        assert_eq!(shown, from_export(&records));
        assert!(compare(&shown, &shown).is_empty());
        let _ = compare(&previous, &shown);
        let _ = compare(&shown, &Shown::default());
        previous = shown;
    }
}

#[test]
fn a_deep_chain_of_folders_is_built_and_compared_without_recursion() {
    let mut records = base();
    records.push(mark("root", true, "s1", None, 0, 0.0));
    let depth = 50_000;
    for n in 0..depth {
        let parent = if n == 0 {
            "root".to_owned()
        } else {
            format!("f{}", n - 1)
        };
        records.push(mark(&format!("f{n}"), true, "s1", Some(&parent), 0, 0.0));
    }
    let shown = from_export(&records);
    assert_eq!(shown.trees["s1"].nodes.len(), depth);
    let mut other = shown.clone();
    let tree = other.trees.get_mut("s1").unwrap();
    if let Item::Folder { title, .. } = &mut tree.nodes[depth - 1].item {
        *title = "changed".into();
    }
    assert_eq!(
        compare(&shown, &other).nonzero(),
        vec![(Surface::Bookmark, Kind::Content, 1)]
    );
}
