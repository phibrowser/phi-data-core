//! Account-side item counts of the pairing preview (adoption item (c)), from
//! hand-built GetUpdates pages. The synthetic service keeps one row per tag, so
//! version order across duplicate deliveries is exercised here.
use phi_core::{
    keys::{SymmetricKey, seal_symmetric},
    merge::client_tag_hash,
    pairing::{
        preview::{Limits, Preview, Scan},
        preview_counts::ItemCounts,
    },
    sync::prepared::EntityKey,
    wire::{
        BookmarkEntity, EntityKind, Message, PhiEntity, PinOwner, PinTabEntity, ProfileEntity,
        Scalar, SettingEntity, SettingValue, SpaceEntity, UrlRuleEntity,
    },
};

fn varint(mut n: u64) -> Vec<u8> {
    let mut out = vec![];
    while n >= 128 {
        out.push(n as u8 | 128);
        n >>= 7;
    }
    out.push(n as u8);
    out
}
fn integer(field: u64, n: u64) -> Vec<u8> {
    [varint(field << 3), varint(n)].concat()
}
fn blob(field: u64, b: &[u8]) -> Vec<u8> {
    [varint(field << 3 | 2), varint(b.len() as u64), b.to_vec()].concat()
}
fn key() -> SymmetricKey {
    SymmetricKey::from_bytes(&[34; 32]).unwrap()
}
fn text(s: &str) -> Option<SettingValue> {
    Some(SettingValue::string(s, 1))
}
fn encode(kind: EntityKind) -> Vec<u8> {
    PhiEntity {
        kind: Some(kind),
        ..Default::default()
    }
    .encode()
}
fn bookmark(id: &str, parent: &str, space: &str, folder: bool) -> Vec<u8> {
    encode(EntityKind::Bookmark(BookmarkEntity {
        bookmark_uuid: id.into(),
        parent_uuid: text(parent),
        space_uuid: text(space),
        is_folder: folder,
        title: text(id),
        url: (!folder).then(|| SettingValue::string("https://example.com/", 1)),
        ..Default::default()
    }))
}
fn pin(id: &str, owner: PinOwner) -> Vec<u8> {
    encode(EntityKind::PinTab(PinTabEntity {
        pin_uuid: id.into(),
        owner,
        url: text("https://example.com/"),
        ..Default::default()
    }))
}
fn rule(id: &str, target: &str) -> Vec<u8> {
    encode(EntityKind::UrlRule(UrlRuleEntity {
        rule_uuid: id.into(),
        host: text("example.com"),
        target_space_uuid: text(target),
        ..Default::default()
    }))
}
fn space(id: &str, profile: &str) -> Vec<u8> {
    encode(EntityKind::Space(SpaceEntity {
        space_uuid: id.into(),
        profile_uuid: text(profile),
        name: text(id),
        ..Default::default()
    }))
}
/// The frozen Mac Agent-Space signature (`merge::space_refuses`).
fn agent_space(id: &str, profile: &str) -> Vec<u8> {
    encode(EntityKind::Space(SpaceEntity {
        space_uuid: id.into(),
        profile_uuid: text(profile),
        name: text("R2"),
        icon_name: text("emoji:1F916"),
        color_hex: text("#5856D6"),
        ..Default::default()
    }))
}
fn profile(id: &str) -> Vec<u8> {
    encode(EntityKind::Profile(ProfileEntity {
        profile_uuid: id.into(),
        name: text(id),
        ..Default::default()
    }))
}
fn tag(payload: &[u8]) -> String {
    EntityKey::from_payload(payload).unwrap().tag().unwrap()
}
fn raw(tag: &str, version: i64, cipher: &[u8], deleted: bool) -> Vec<u8> {
    [
        blob(1, b"entity"),
        varint(4 << 3),
        varint(version as u64),
        blob(23, tag.as_bytes()),
        blob(21, &blob(2000, &blob(1, cipher))),
        integer(18, u64::from(deleted)),
    ]
    .concat()
}
fn live(payload: &[u8], version: i64) -> Vec<u8> {
    raw(
        &tag(payload),
        version,
        &seal_symmetric(payload, &key()).unwrap(),
        false,
    )
}
fn tombstone(tag: &str, version: i64) -> Vec<u8> {
    raw(tag, version, &[], true)
}
fn hashed(name: &str) -> String {
    client_tag_hash(name)
}
fn page(entries: &[Vec<u8>], more: bool, n: usize) -> Vec<u8> {
    let marker = [integer(1, 2000), blob(2, format!("m{n}").as_bytes())].concat();
    let updates = [
        entries.iter().flat_map(|e| blob(1, e)).collect::<Vec<_>>(),
        integer(4, u64::from(more)),
        blob(5, &marker),
    ]
    .concat();
    [blob(2, &updates), blob(6, b"b")].concat()
}
/// One scan over the given pages, each delivered in order.
fn run(pages: &[Vec<Vec<u8>>]) -> Preview {
    let mut s = Scan::new(String::new(), 0, Limits::default()).unwrap();
    for (n, entries) in pages.iter().enumerate() {
        let request = s.request(0).unwrap();
        let more = n + 1 < pages.len();
        let result = s
            .accept(request, &page(entries, more, n), 0, &key())
            .unwrap();
        assert_eq!(result.is_some(), !more);
        if let Some(preview) = result {
            return preview;
        }
    }
    unreachable!()
}
fn counts(bookmarks: usize, pins: usize, rules: usize) -> Option<ItemCounts> {
    Some(ItemCounts {
        bookmarks,
        pins,
        rules,
    })
}

#[test]
fn counts_keep_the_highest_version_and_a_later_tombstone_removes() {
    let a = bookmark("bm-a", "", "s1", false);
    let b = bookmark("bm-b", "", "s1", false);
    let p = pin("pin-a", PinOwner::App);
    let r = rule("rule-a", "default-space");
    // Live then a later tombstone, across a page boundary: removed.
    let out = run(&[
        vec![live(&a, 1), live(&p, 2), live(&r, 3)],
        vec![
            tombstone(&tag(&a), 4),
            tombstone(&tag(&p), 5),
            tombstone(&tag(&r), 6),
        ],
    ]);
    assert_eq!(out.item_counts(), counts(0, 0, 0));
    // A tombstone then a later live version, across a page boundary: counted.
    let out = run(&[
        vec![tombstone(&tag(&a), 1), tombstone(&tag(&p), 2)],
        vec![live(&a, 3), live(&p, 4), live(&b, 5)],
    ]);
    assert_eq!(out.item_counts(), counts(2, 1, 0));
    // An older tombstone delivered after the live version does not remove it.
    let out = run(&[vec![live(&a, 7)], vec![tombstone(&tag(&a), 6)]]);
    assert_eq!(out.item_counts(), counts(1, 0, 0));
    // A repeated identical delivery is one item.
    let out = run(&[vec![live(&a, 7)], vec![live(&a, 7)]]);
    assert_eq!(out.item_counts(), counts(1, 0, 0));
}

#[test]
fn an_unreadable_latest_entity_makes_every_item_count_unknown() {
    let a = bookmark("bm-a", "", "s1", false);
    let p = pin("pin-a", PinOwner::App);
    let other = SymmetricKey::from_bytes(&[7; 32]).unwrap();
    let sealed_elsewhere = raw(&tag(&a), 2, &seal_symmetric(&a, &other).unwrap(), false);
    // The latest version of one entity does not open: all three unknown.
    let out = run(&[
        vec![live(&p, 1), live(&a, 1)],
        vec![sealed_elsewhere.clone()],
    ]);
    assert_eq!(out.item_counts(), None);
    // An unreadable older version superseded by a readable one is not unknown.
    let out = run(&[vec![sealed_elsewhere], vec![live(&a, 3), live(&p, 1)]]);
    assert_eq!(out.item_counts(), counts(1, 1, 0));
    // A tombstoned latest version supersedes an unreadable one too.
    let bad = raw(&hashed("phi-bookmark:bm-x"), 1, b"\x01junk", false);
    let out = run(&[vec![
        bad.clone(),
        tombstone(&hashed("phi-bookmark:bm-x"), 2),
    ]]);
    assert_eq!(out.item_counts(), counts(0, 0, 0));
    // Every other malformation Rust detects is unknown as well.
    let wrong_scalar = encode(EntityKind::UrlRule(UrlRuleEntity {
        rule_uuid: "rule-a".into(),
        host: Some(SettingValue {
            value: Some(Scalar::Int(5)),
            ..Default::default()
        }),
        ..Default::default()
    }));
    let foreign_tag = raw(
        &hashed("phi-bookmark:bm-other"),
        1,
        &seal_symmetric(&a, &key()).unwrap(),
        false,
    );
    let conflicting = live(&bookmark("bm-a", "", "s2", false), 1);
    for entries in [
        vec![bad],
        vec![raw(
            &tag(&wrong_scalar),
            1,
            &seal_symmetric(&wrong_scalar, &key()).unwrap(),
            false,
        )],
        vec![foreign_tag],
        vec![raw("", 1, &seal_symmetric(&a, &key()).unwrap(), false)],
        vec![raw(
            &tag(&a),
            -1,
            &seal_symmetric(&a, &key()).unwrap(),
            false,
        )],
        vec![live(&a, 1), conflicting],
        vec![live(&a, 1), tombstone(&tag(&a), 1)],
    ] {
        assert_eq!(run(&[entries]).item_counts(), None);
    }
    // An unknown entity kind is newer than this build and stays uncounted.
    let unknown = PhiEntity {
        kind: None,
        unknown: blob(99, b"future"),
    }
    .encode();
    let out = run(&[vec![
        raw(
            &hashed("phi-future:x"),
            1,
            &seal_symmetric(&unknown, &key()).unwrap(),
            false,
        ),
        live(&a, 1),
    ]]);
    assert_eq!(out.item_counts(), counts(1, 0, 0));
}

#[test]
fn folders_never_count_and_bookmarks_follow_their_root_space() {
    let entries = vec![
        live(&space("s1", "p1"), 1),
        live(&space("gone", "p1"), 1),
        tombstone(&hashed("phi-space:gone"), 2),
        live(&agent_space("agent", "p1"), 1),
        // A folder tree in s1: the folder never counts, both children do. The
        // child's own space_uuid is diagnostic only; the root's Space decides.
        live(&bookmark("folder", "", "s1", true), 1),
        live(&bookmark("child", "folder", "gone", false), 1),
        live(&bookmark("grandchild", "child", "agent", false), 1),
        // A deleted parent lifts the item to its own Space root.
        tombstone(&hashed("phi-bookmark:dead-parent"), 1),
        live(&bookmark("lifted", "dead-parent", "s1", false), 1),
        live(
            &bookmark("lifted-into-gone", "dead-parent", "gone", false),
            1,
        ),
        // A parent the account does not hold parks the item.
        live(&bookmark("parked", "never-seen", "s1", false), 1),
        // Root Space deleted or refused: discarded.
        live(&bookmark("in-gone", "", "gone", false), 1),
        live(&bookmark("in-agent", "", "agent", false), 1),
        // The reserved default Space and a Space the account never held land
        // (Mac counts both; the latter parks at landing).
        live(&bookmark("in-default", "", "default-space", false), 1),
        live(&bookmark("in-unknown", "", "never-held", false), 1),
        // A cycle: each item's own Space decides.
        live(&bookmark("cycle-a", "cycle-b", "s1", false), 1),
        live(&bookmark("cycle-b", "cycle-a", "gone", false), 1),
        live(&bookmark("into-cycle", "cycle-a", "s1", false), 1),
    ];
    // child, grandchild, lifted, in-default, in-unknown, cycle-a, into-cycle.
    assert_eq!(run(&[entries]).item_counts(), counts(7, 0, 0));
}

#[test]
fn pins_count_by_owner_kind() {
    let entries = vec![
        live(&profile("p1"), 1),
        live(&space("s1", "p1"), 1),
        tombstone(&hashed("phi-space:s1"), 2),
        live(&space("s2", "p1"), 1),
        tombstone(&hashed("phi-space:s2"), 2),
        live(&agent_space("agent", "p1"), 1),
        tombstone(&hashed("phi-profile:p2"), 1),
        // Every Space of p1 is deleted; its Profile-owned pin still counts.
        live(&pin("profile-pin", PinOwner::Profile("p1".into())), 1),
        // Space-owned pins of a deleted or refused Space never count.
        live(&pin("space-pin", PinOwner::Space("s1".into())), 1),
        live(&pin("agent-pin", PinOwner::Space("agent".into())), 1),
        // A pin of a tombstoned Profile does not count.
        live(&pin("dead-profile-pin", PinOwner::Profile("p2".into())), 1),
        // App scope always counts, and every scope-shaped copy counts.
        live(&pin("app-pin", PinOwner::App), 1),
        live(&pin("copy", PinOwner::App), 1),
        live(&pin("copy", PinOwner::Profile("p1".into())), 1),
        live(
            &pin("default-pin", PinOwner::Space("default-space".into())),
            1,
        ),
    ];
    assert_eq!(run(&[entries]).item_counts(), counts(0, 5, 0));
}

#[test]
fn rules_count_unless_the_target_is_empty_deleted_or_refused() {
    let entries = vec![
        live(&space("s1", "p1"), 1),
        live(&space("gone", "p1"), 1),
        tombstone(&hashed("phi-space:gone"), 2),
        live(&agent_space("agent", "p1"), 1),
        live(&rule("r-live", "s1"), 1),
        live(&rule("r-default", "default-space"), 1),
        live(&rule("r-incognito", "incognito-space"), 1),
        live(&rule("r-gone", "gone"), 1),
        live(&rule("r-agent", "agent"), 1),
        live(&rule("r-empty", ""), 1),
    ];
    assert_eq!(run(&[entries]).item_counts(), counts(0, 0, 3));
    // Refusal is decided by the Space's latest version.
    let entries = vec![
        live(&agent_space("s1", "p1"), 1),
        live(&space("s1", "p1"), 2),
        live(&rule("r", "s1"), 1),
    ];
    assert_eq!(run(&[entries]).item_counts(), counts(0, 0, 1));
}

#[test]
fn counting_leaves_space_and_profile_choices_unchanged() {
    let choices = vec![
        live(&profile("p1"), 1),
        live(&space("s1", "p1"), 1),
        live(&space("s2", "p1"), 2),
        tombstone(&hashed("phi-space:s3"), 1),
        live(&agent_space("agent", "p1"), 1),
    ];
    let items = vec![
        live(&bookmark("bm", "", "s1", false), 3),
        live(&pin("pin", PinOwner::Space("s2".into())), 3),
        live(&rule("rule", "s1"), 3),
    ];
    let without = run(std::slice::from_ref(&choices));
    let with = run(&[choices, items]);
    assert!(with.same_choices(&without));
    assert_eq!(with.spaces(), without.spaces());
    assert_eq!(with.profile_names(), without.profile_names());
    assert_eq!(with.tombstones(), without.tombstones());
    assert_eq!(with.skipped_entities(), without.skipped_entities());
    assert_eq!(without.item_counts(), counts(0, 0, 0));
    assert_eq!(with.item_counts(), counts(1, 1, 1));
    assert_ne!(with, without);
}

/// The account's settings entity with the Pin scope `scope`.
fn settings(scope: &str) -> Vec<u8> {
    encode(EntityKind::Setting(SettingEntity {
        values: [(
            "PhiPinnedTabScope".to_owned(),
            SettingValue::string(scope, 1),
        )]
        .into(),
        unknown: Vec::new(),
    }))
}

/// Finding V10 (the coordinator's ruling on the implementer's design): after
/// a change of the Pin scope the account keeps the Pins of its earlier scopes,
/// so the Pins counted are those of the scope that the account's setting
/// names. Without a known scope there (no settings entity, no scope value, an
/// unknown value, a deleted entity, one that does not open) every scope
/// counts, as before, and the counts stay known: the settings entity never
/// made them unknown.
#[test]
fn pins_count_in_the_scope_that_the_accounts_setting_names() {
    let pins = || {
        vec![
            live(&profile("p1"), 1),
            live(&space("s1", "p1"), 1),
            live(&pin("a1", PinOwner::App), 1),
            live(&pin("a2", PinOwner::App), 1),
            live(&pin("p1", PinOwner::Profile("p1".into())), 1),
            live(&pin("p2", PinOwner::Profile("p1".into())), 1),
            live(&pin("p3", PinOwner::Profile("p1".into())), 1),
            live(&pin("s1", PinOwner::Space("s1".into())), 1),
        ]
    };
    for (scope, expected) in [("app", 2), ("profile", 3), ("space", 1), ("galaxy", 6)] {
        let mut entries = pins();
        entries.push(live(&settings(scope), 1));
        assert_eq!(
            run(&[entries]).item_counts(),
            counts(0, expected, 0),
            "{scope}"
        );
    }
    // No settings entity, or one without the scope: every scope.
    assert_eq!(run(&[pins()]).item_counts(), counts(0, 6, 0));
    let mut entries = pins();
    entries.push(live(
        &encode(EntityKind::Setting(SettingEntity {
            values: [("layoutMode".to_owned(), SettingValue::string("x", 1))].into(),
            unknown: Vec::new(),
        })),
        1,
    ));
    assert_eq!(run(&[entries]).item_counts(), counts(0, 6, 0));
    // A deleted settings entity: every scope.
    let mut entries = pins();
    entries.push(live(&settings("app"), 1));
    entries.push(tombstone(&hashed("phi-settings"), 2));
    assert_eq!(run(&[entries]).item_counts(), counts(0, 6, 0));
    // A settings entity that does not open: every scope.
    let mut entries = pins();
    entries.push(raw(
        &hashed("phi-settings"),
        1,
        b"not a sealed payload",
        false,
    ));
    assert_eq!(run(&[entries]).item_counts(), counts(0, 6, 0));
    // The highest version names the scope.
    let mut entries = pins();
    entries.push(live(&settings("space"), 1));
    entries.push(live(&settings("app"), 2));
    assert_eq!(run(&[entries]).item_counts(), counts(0, 2, 0));
}
