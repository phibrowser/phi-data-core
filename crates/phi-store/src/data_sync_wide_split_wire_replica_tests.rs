//! Wider splits slice 6 (the wire of Mac `461fd42d`): what the core does with
//! fields that a newer client writes, on two enrolled replicas of one account.
//! A peer outside the replicas (a newer client) revises a Pin and a bookmark
//! with the four split fields and a field number no client knows (99); the
//! replicas land it, one of them edits the title, and its publication must
//! carry every field it did not edit byte for byte.
use super::*;
use phi_core::{
    bookmarks::{
        creation::{CreateBookmark, UrlInput},
        editing::{EditBookmark, Patch},
        movement::{Destination, Owner as BookmarkOwner, Parent},
    },
    commands::{EmptyTitle, SpaceRef},
    ids::LocalProfileId,
    pins::{self, Owner},
    wire::{self, EntityKind, PhiEntity, SettingValue},
};

fn run(store: &mut Store<'_, '_>, ops: &mut Operations, command: Command) -> Outcome {
    let outcome = store
        .execute_at(
            store.token(),
            &Request {
                store: store.token.store,
                operation: ops.next(),
                expected_revision: None,
                command,
            },
            date(),
        )
        .unwrap();
    assert!(!matches!(outcome, Outcome::Rejected { .. }), "{outcome:?}");
    outcome
}
fn generation(store: &Store<'_, '_>) -> phi_core::ids::Generation {
    store
        .inspect_pin_scope(store.token())
        .unwrap()
        .unwrap()
        .generation
}
fn payload(store: &Store<'_, '_>, kind: i64, id: &str, column: &str) -> Vec<u8> {
    store
        .db
        .query_row(
            &format!("SELECT {column} FROM entity_cursors WHERE kind=? AND local_claim=?"),
            params![kind, id],
            |r| r.get(0),
        )
        .unwrap()
}
const UNKNOWN: [u8; 3] = [0x98, 0x06, 0x01];
/// A `SettingValue` whose own message also carries an unknown field (100).
fn newer(text: &str, stamp: i64) -> Option<SettingValue> {
    Some(SettingValue {
        unknown: vec![0xa0, 0x06, 0x05],
        ..SettingValue::string(text, stamp)
    })
}

fn split_columns(store: &Store<'_, '_>, id: &str) -> Vec<Option<String>> {
    store
        .db
        .query_row(
            "SELECT layout,pane3_url,pane3_title,pane4_url,pane4_title FROM tab_rows WHERE local_id=?",
            [id],
            |r| (0..5).map(|i| r.get(i)).collect(),
        )
        .unwrap()
}
fn claim(store: &Store<'_, '_>, kind: i64) -> String {
    store
        .db
        .query_row(
            "SELECT local_claim FROM entity_cursors WHERE kind=? AND local_claim IS NOT NULL",
            [kind],
            |r| r.get(0),
        )
        .unwrap()
}

/// A bookmark of four panes, stacked, created on A reaches B whole (its first
/// publication states `split_extra_panes` and `split_layout` with the creation
/// stamp); B's edit of the panes and of the layout reaches A; an older client's
/// edit of the title (an entity without the split fields, as a client before
/// Mac 461fd42d writes it) keeps them on both replicas, because the merge
/// assigns a field only when a side carries it and the baseline does.
#[test]
fn a_bookmark_of_four_panes_and_its_layout_sync_and_survive_an_older_client() {
    with_pair(|a, ka, b, kb, server, ops| {
        let ordinary: String =
            a.db.query_row(
                "SELECT local_id FROM spaces WHERE profile_id=? AND name='Ordinary Space'",
                [ORDINARY],
                |r| r.get(0),
            )
            .unwrap();
        let owner = |s: &Store<'_, '_>| -> BookmarkOwner {
            let id: String =
                s.db.query_row(
                    "SELECT local_id FROM spaces WHERE profile_id=? AND name='Ordinary Space'",
                    [ORDINARY],
                    |r| r.get(0),
                )
                .unwrap();
            BookmarkOwner {
                profile: LocalProfileId::new(ORDINARY.into()).unwrap(),
                space: SpaceRef::Space(phi_core::ids::LocalSpaceId::new(id).unwrap()),
            }
        };
        assert!(!ordinary.is_empty());
        let Outcome::Created { ids, .. } = run(
            a,
            ops,
            Command::CreateBookmark(CreateBookmark {
                extra_panes: vec![
                    phi_core::bookmarks::creation::ExtraPane {
                        url: UrlInput::Serialized("https://c.test/".into()),
                        title: Some("C".into()),
                    },
                    phi_core::bookmarks::creation::ExtraPane {
                        url: UrlInput::Serialized("https://d.test/".into()),
                        title: None,
                    },
                ],
                title: Some("Four".into()),
                url: UrlInput::Serialized("https://a.test/".into()),
                destination: Destination {
                    owner: owner(a),
                    parent: Parent::UseRoot,
                },
                index: Some(0),
                empty_title: EmptyTitle::UseUrl,
                secondary: Some(phi_core::bookmarks::creation::SecondaryBookmark {
                    url: UrlInput::Serialized("https://b.test/".into()),
                    title: Some("B".into()),
                    layout: Some("horizontal".into()),
                }),
                assets: [None, None],
            }),
        ) else {
            panic!()
        };
        let on_a = ids[0].as_str().to_owned();
        replica::settle(a, ka, b, kb, server, ops, 25);
        let on_b = claim(b, 3);
        let four = vec![
            Some("horizontal".to_owned()),
            Some("https://c.test/".into()),
            Some("C".into()),
            Some("https://d.test/".into()),
            None,
        ];
        assert_eq!(split_columns(a, &on_a), four);
        assert_eq!(split_columns(b, &on_b), four);
        let served = PhiEntity::decode(&payload(b, 3, &on_b, "server_payload")).unwrap();
        let Some(EntityKind::Bookmark(k)) = &served.kind else {
            panic!()
        };
        assert_eq!(
            wire::value(&k.split_extra_panes).str(),
            "[{\"title\":\"C\",\"url\":\"https://c.test/\"},{\"url\":\"https://d.test/\"}]"
        );
        assert_eq!(wire::value(&k.split_layout).str(), "horizontal");
        assert_eq!(
            wire::value(&k.split_extra_panes).updated_at_ms,
            wire::value(&k.title).updated_at_ms,
            "the creation stamp"
        );

        let edited = |s: &Store<'_, '_>, id: &str| -> Option<TimestampValue> {
            s.db.query_row(
                "SELECT content_edited_at FROM tab_rows WHERE local_id=?",
                [id],
                |r| r.get(0),
            )
            .unwrap()
        };
        let edited_before = edited(a, &on_a);
        // B: three panes, side by side.
        run(
            b,
            ops,
            Command::EditBookmark(EditBookmark {
                id: LocalTabId::new(on_b.clone()).unwrap(),
                owner: owner(b),
                title: None,
                url: None,
                empty_title: EmptyTitle::UseUrl,
                secondary_url: Patch::Keep,
                secondary_title: Patch::Keep,
                layout: Patch::Set("vertical".into()),
                icon: None,
                assets: [Patch::Keep, Patch::Keep],
                extra_panes: Patch::Set(vec![phi_core::bookmarks::creation::ExtraPane {
                    url: UrlInput::Serialized("https://e.test/".into()),
                    title: None,
                }]),
            }),
        );
        replica::settle(a, ka, b, kb, server, ops, 25);
        let three = vec![None, Some("https://e.test/".into()), None, None, None];
        // A landed change of the panes is a content change, as on the Mac.
        assert_ne!(edited(a, &on_a), edited_before);
        assert_eq!(split_columns(a, &on_a), three);
        assert_eq!(split_columns(b, &on_b)[1..], three[1..]);
        let served = PhiEntity::decode(&payload(a, 3, &on_a, "server_payload")).unwrap();
        let Some(EntityKind::Bookmark(k)) = &served.kind else {
            panic!()
        };
        assert_eq!(k.split_layout.as_ref().map(SettingValue::str), Some(""));

        // An older client renames: its entity lacks the split fields.
        let mut older = served.clone();
        let Some(EntityKind::Bookmark(k)) = &mut older.kind else {
            panic!()
        };
        k.split_extra_panes = None;
        k.split_layout = None;
        k.title = Some(SettingValue::string("Older", 9_000_000_000_000));
        server.revise(&older.encode());
        replica::settle(a, ka, b, kb, server, ops, 25);
        assert_eq!(split_columns(a, &on_a), three);
        assert_eq!(split_columns(b, &on_b)[1..], three[1..]);
        let title: String =
            a.db.query_row(
                "SELECT title FROM tab_rows WHERE local_id=?",
                [&on_a],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(title, "Older");
        let kept = |store: &Store<'_, '_>, id: &str| {
            let reconciled =
                PhiEntity::decode(&payload(store, 3, id, "reconciled_payload")).unwrap();
            let Some(EntityKind::Bookmark(k)) = &reconciled.kind else {
                panic!()
            };
            assert_eq!(
                wire::value(&k.split_extra_panes).str(),
                "[{\"url\":\"https://e.test/\"}]",
                "the merge keeps the field that only the baseline carries"
            );
        };
        kept(a, &on_a);
        kept(b, &on_b);
    })
}

#[test]
fn a_local_edit_republishes_the_split_and_unknown_fields_of_a_newer_client() {
    with_pair(|a, ka, b, kb, server, ops| {
        let Outcome::Created { ids, .. } = run(
            a,
            ops,
            Command::CreatePins(pins::Create {
                owner: Owner::App,
                scope_generation: generation(a),
                entries: vec![pins::NewPin {
                    title: "Shared".into(),
                    url: UrlInput::Serialized("https://shared.test/".into()),
                    partner: None,
                    layout: None,
                    panes: Vec::new(),
                }],
                index: None,
            }),
        ) else {
            panic!()
        };
        let pin_a = ids[0].as_str().to_owned();
        let space = |s: &Store<'_, '_>| -> BookmarkOwner {
            let id: String =
                s.db.query_row(
                    "SELECT local_id FROM spaces WHERE profile_id=? AND name='Ordinary Space'",
                    [ORDINARY],
                    |r| r.get(0),
                )
                .unwrap();
            BookmarkOwner {
                profile: LocalProfileId::new(ORDINARY.into()).unwrap(),
                space: SpaceRef::Space(phi_core::ids::LocalSpaceId::new(id).unwrap()),
            }
        };
        let root = Destination {
            owner: space(a),
            parent: Parent::UseRoot,
        };
        let Outcome::Created { ids, .. } = run(
            a,
            ops,
            Command::CreateBookmark(CreateBookmark {
                extra_panes: Vec::new(),
                title: Some("Bookmark".into()),
                url: UrlInput::Serialized("https://a.test/".into()),
                destination: root,
                index: Some(0),
                empty_title: EmptyTitle::UseUrl,
                secondary: Some(phi_core::bookmarks::creation::SecondaryBookmark {
                    url: UrlInput::Serialized("https://b.test/".into()),
                    title: Some("B".into()),
                    layout: None,
                }),
                assets: [None, None],
            }),
        ) else {
            panic!()
        };
        let bookmark_a = ids[0].as_str().to_owned();
        replica::settle(a, ka, b, kb, server, ops, 25);

        // The newer client: a later title, the split fields and field 99.
        let stamp = 9_000_000_000_000;
        let mut pin = PhiEntity::decode(&payload(a, 4, &pin_a, "server_payload")).unwrap();
        let Some(EntityKind::PinTab(p)) = &mut pin.kind else {
            panic!()
        };
        p.title = newer("Newer", stamp);
        p.split_pane_uuids = newer("[\"x\",\"y\",\"z\"]", stamp);
        p.split_layout = newer("horizontal", stamp);
        p.unknown.extend(UNKNOWN);
        pin.unknown.extend([0xa8, 0x06, 0x02]);
        server.revise(&pin.encode());
        let mut bookmark =
            PhiEntity::decode(&payload(a, 3, &bookmark_a, "server_payload")).unwrap();
        let Some(EntityKind::Bookmark(k)) = &mut bookmark.kind else {
            panic!()
        };
        k.title = newer("Newer", stamp);
        k.split_extra_panes = newer("[{\"url\":\"https://c.test/\"}]", stamp);
        k.split_layout = newer("horizontal", stamp);
        k.unknown.extend(UNKNOWN);
        server.revise(&bookmark.encode());
        replica::settle(a, ka, b, kb, server, ops, 25);

        // B renames both; A lands B's publication.
        let pin_b: String =
            b.db.query_row("SELECT local_id FROM tab_rows WHERE row_kind=3", [], |r| {
                r.get(0)
            })
            .unwrap();
        let bookmark_b: String =
            b.db.query_row(
                "SELECT local_claim FROM entity_cursors WHERE kind=3 AND local_claim IS NOT NULL",
                [],
                |r| r.get(0),
            )
            .unwrap();
        run(
            b,
            ops,
            Command::EditPin(pins::Edit {
                id: LocalTabId::new(pin_b.clone()).unwrap(),
                owner: Owner::App,
                scope_generation: generation(b),
                title: Some("Local".into()),
                url: None,
            }),
        );
        run(
            b,
            ops,
            Command::EditBookmark(EditBookmark {
                id: LocalTabId::new(bookmark_b.clone()).unwrap(),
                owner: space(b),
                title: Some("Local".into()),
                url: None,
                empty_title: EmptyTitle::UseUrl,
                secondary_url: Patch::Keep,
                secondary_title: Patch::Keep,
                layout: Patch::Keep,
                icon: None,
                assets: [Patch::Keep, Patch::Keep],
                extra_panes: Patch::Keep,
            }),
        );
        replica::settle(a, ka, b, kb, server, ops, 25);
        // Both replicas hold B's publication as their baseline.
        assert_eq!(
            payload(a, 4, &pin_a, "reconciled_payload"),
            payload(b, 4, &pin_b, "reconciled_payload")
        );
        assert_eq!(
            payload(a, 3, &bookmark_a, "reconciled_payload"),
            payload(b, 3, &bookmark_b, "reconciled_payload")
        );

        // What B published (A's latest server payload): the newer client's
        // entity with exactly the title replaced.
        let published = PhiEntity::decode(&payload(a, 4, &pin_a, "server_payload")).unwrap();
        let Some(EntityKind::PinTab(sent)) = &published.kind else {
            panic!()
        };
        assert_eq!(wire::value(&sent.title).str(), "Local");
        let mut expected = pin.clone();
        let Some(EntityKind::PinTab(e)) = &mut expected.kind else {
            panic!()
        };
        e.title = sent.title.clone();
        assert_eq!(
            published, expected,
            "the Pin keeps every field it did not edit"
        );
        assert_eq!(published.encode(), expected.encode());
        let published = PhiEntity::decode(&payload(a, 3, &bookmark_a, "server_payload")).unwrap();
        let Some(EntityKind::Bookmark(sent)) = &published.kind else {
            panic!()
        };
        assert_eq!(wire::value(&sent.title).str(), "Local");
        let mut expected = bookmark.clone();
        let Some(EntityKind::Bookmark(e)) = &mut expected.kind else {
            panic!()
        };
        e.title = sent.title.clone();
        e.rank = sent.rank.clone();
        assert_eq!(
            published, expected,
            "the bookmark keeps every field it did not edit"
        );
    })
}

// ---- Pins (slice 6, part 2) -------------------------------------------------

/// (lineage, title, anchor title, slot, partner title, layout), by title.
type PinRowView = (
    String,
    String,
    Option<String>,
    Option<i64>,
    Option<String>,
    Option<String>,
);
fn pin_rows(store: &Store<'_, '_>) -> Vec<PinRowView> {
    store
        .db
        .prepare(
            "SELECT t.pin_lineage,t.title,(SELECT a.title FROM tab_rows a WHERE a.local_id=t.split_anchor),t.split_slot,(SELECT p.title FROM tab_rows p WHERE p.local_id=t.split_partner),t.layout FROM tab_rows t WHERE t.row_kind=3 AND t.pin_dormant=0 ORDER BY t.title",
        )
        .unwrap()
        .query_map([], |r| {
            Ok((
                String::from_utf8(r.get::<_, Vec<u8>>(0)?).unwrap(),
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
            ))
        })
        .unwrap()
        .map(Result::unwrap)
        .collect()
}
fn pin_id(store: &Store<'_, '_>, title: &str) -> String {
    store
        .db
        .query_row(
            "SELECT local_id FROM tab_rows WHERE row_kind=3 AND title=?",
            [title],
            |r| r.get(0),
        )
        .unwrap()
}
fn served_pin(store: &Store<'_, '_>, title: &str) -> PhiEntity {
    PhiEntity::decode(&payload(store, 4, &pin_id(store, title), "server_payload")).unwrap()
}
fn pin_of(entity: &mut PhiEntity) -> &mut wire::PinTabEntity {
    let Some(EntityKind::PinTab(p)) = &mut entity.kind else {
        panic!()
    };
    p
}
/// Every service row's version, by tag.
fn versions(server: &Service) -> Vec<(String, u64)> {
    server
        .rows
        .values()
        .map(|r| (r.tag.clone(), r.version))
        .collect()
}
fn create_pins(
    store: &mut Store<'_, '_>,
    ops: &mut Operations,
    titles: &[&str],
    unit: bool,
    layout: Option<&str>,
) {
    let panes: Vec<usize> = if unit {
        (0..titles.len()).collect()
    } else {
        Vec::new()
    };
    run(
        store,
        ops,
        Command::CreatePins(pins::Create {
            owner: Owner::App,
            scope_generation: generation(store),
            entries: titles
                .iter()
                .map(|title| pins::NewPin {
                    title: (*title).into(),
                    url: UrlInput::Serialized(format!("https://{}.test/", title.to_lowercase())),
                    partner: None,
                    layout: layout.map(str::to_owned),
                    panes: panes.clone(),
                })
                .collect(),
            index: None,
        }),
    );
}
/// A Mac at 461fd42d revises a Pin: `change` edits its served entity, and
/// the service keeps it as a newer version.
fn mac_revises(
    store: &Store<'_, '_>,
    server: &mut Service,
    title: &str,
    change: impl FnOnce(&mut wire::PinTabEntity),
) {
    let mut entity = served_pin(store, title);
    change(pin_of(&mut entity));
    server.revise(&entity.encode());
}

/// A unit of three created stacked on A publishes its members' lineages and
/// orientation and lands on B as a unit with the same orientation; B's change
/// of the orientation reaches A; B's close of one pane re-forms a pair on both,
/// published as the Mac's close path writes it: each survivor's partner and
/// `split_pane_uuids` `""`.
#[test]
fn a_unit_syncs_as_a_unit_and_a_closed_pane_leaves_a_pair_on_both_replicas() {
    with_pair(|a, ka, b, kb, server, ops| {
        create_pins(a, ops, &["X", "Y", "Z"], true, Some("horizontal"));
        replica::settle(a, ka, b, kb, server, ops, 25);
        let lineage = |s: &Store<'_, '_>, t: &str| -> String {
            pin_rows(s)
                .into_iter()
                .find(|r| r.1 == t)
                .unwrap()
                .0
                .to_lowercase()
        };
        let list = format!(
            "[\"{}\",\"{}\",\"{}\"]",
            lineage(a, "X"),
            lineage(a, "Y"),
            lineage(a, "Z")
        );
        for title in ["X", "Y", "Z"] {
            let mut e = served_pin(b, title);
            let p = pin_of(&mut e);
            assert_eq!(wire::value(&p.split_pane_uuids).str(), list, "{title}");
            assert_eq!(wire::value(&p.split_layout).str(), "horizontal", "{title}");
            assert_eq!(wire::value(&p.split_partner_uuid).str(), "", "{title}");
        }
        let unit = |s: &Store<'_, '_>| -> Vec<(Option<String>, Option<i64>, Option<String>)> {
            pin_rows(s).into_iter().map(|r| (r.2, r.3, r.5)).collect()
        };
        let stacked = vec![
            (Some("X".to_owned()), Some(0), Some("horizontal".to_owned())),
            (Some("X".to_owned()), Some(1), Some("horizontal".to_owned())),
            (Some("X".to_owned()), Some(2), Some("horizontal".to_owned())),
        ];
        assert_eq!(unit(a), stacked);
        assert_eq!(unit(b), stacked);

        // B: side by side.
        run(
            b,
            ops,
            Command::SetPinSplit(pins::SetPinSplit {
                id: LocalTabId::new(pin_id(b, "X")).unwrap(),
                owner: Owner::App,
                scope_generation: generation(b),
                partner: None,
                layout: Patch::Set("vertical".into()),
                panes: ["X", "Y", "Z"]
                    .iter()
                    .map(|t| LocalTabId::new(pin_id(b, t)).unwrap())
                    .collect(),
            }),
        );
        replica::settle(a, ka, b, kb, server, ops, 25);
        assert!(
            pin_rows(a)
                .iter()
                .all(|r| r.5.as_deref().unwrap_or("vertical") == "vertical")
        );
        assert_eq!(
            wire::value(&pin_of(&mut served_pin(a, "X")).split_layout).str(),
            ""
        );

        // B closes Z alone: X and Y become a pair on both replicas.
        run(
            b,
            ops,
            Command::DeletePin(pins::Delete {
                id: LocalTabId::new(pin_id(b, "Z")).unwrap(),
                owner: Owner::App,
                scope_generation: generation(b),
                only_this_pane: true,
            }),
        );
        replica::settle(a, ka, b, kb, server, ops, 25);
        {
            let s: &Store<'_, '_> = a;
            let rows = pin_rows(s);
            assert_eq!(rows.len(), 2);
            assert_eq!(
                (rows[0].2.clone(), rows[0].4.clone()),
                (None, Some("Y".to_owned()))
            );
            assert_eq!(
                (rows[1].2.clone(), rows[1].4.clone()),
                (None, Some("X".to_owned()))
            );
        }
        let rows = pin_rows(b);
        assert_eq!(
            (rows[0].4.clone(), rows[1].4.clone()),
            (Some("Y".to_owned()), Some("X".to_owned()))
        );
        let x = served_pin(a, "X");
        let Some(EntityKind::PinTab(p)) = &x.kind else {
            panic!()
        };
        assert_eq!(wire::value(&p.split_partner_uuid).str(), lineage(a, "Y"));
        assert_eq!(p.split_pane_uuids.as_ref().map(SettingValue::str), Some(""));
    })
}

/// A Mac's unit of three arrives in parts (each member's entity in its own
/// round, the anchor first): the core holds the rows as they are, publishes
/// nothing, and forms the unit with the anchor's orientation when the last
/// member lands. A Mac republication of a non-anchor member's own orientation
/// then changes nothing and causes no publication (decision 2). An older
/// client's rename (an entity without the fields) keeps the unit. A deletion
/// that leaves two members, republished by the Mac as a two-member list with
/// partner `""`, lands as a pair and publishes no partner (decision 1).
#[test]
fn a_mac_unit_in_parts_forms_on_its_last_member_and_lands_its_later_forms() {
    with_pair(|a, ka, b, kb, server, ops| {
        create_pins(a, ops, &["X", "Y", "Z"], false, None);
        replica::settle(a, ka, b, kb, server, ops, 25);
        let lineages: Vec<String> = ["X", "Y", "Z"]
            .iter()
            .map(|t| pin_of(&mut served_pin(a, t)).pin_uuid.clone())
            .collect();
        let lineage = |t: &str| -> String {
            lineages[["X", "Y", "Z"].iter().position(|x| *x == t).unwrap()].clone()
        };
        let list = format!(
            "[\"{}\",\"{}\",\"{}\"]",
            lineage("X"),
            lineage("Y"),
            lineage("Z")
        );
        let stamp = 9_000_000_000_000;
        let solo = |s: &Store<'_, '_>| pin_rows(s).iter().all(|r| r.2.is_none() && r.4.is_none());
        for (n, title) in ["X", "Y", "Z"].into_iter().enumerate() {
            mac_revises(a, server, title, |p| {
                p.split_partner_uuid = Some(SettingValue::string("", stamp));
                p.split_pane_uuids = Some(SettingValue::string(list.clone(), stamp));
                if title == "X" {
                    p.split_layout = Some(SettingValue::string("horizontal", stamp));
                }
            });
            let before = versions(server);
            replica::settle(a, ka, b, kb, server, ops, 25);
            assert_eq!(versions(server), before, "no publication after part {n}");
            if n < 2 {
                assert!(solo(a) && solo(b), "held as they are after part {n}");
            }
        }
        let unit = |s: &Store<'_, '_>| -> Vec<(Option<String>, Option<i64>, Option<String>)> {
            pin_rows(s).into_iter().map(|r| (r.2, r.3, r.5)).collect()
        };
        let stacked = vec![
            (Some("X".to_owned()), Some(0), Some("horizontal".to_owned())),
            (Some("X".to_owned()), Some(1), Some("horizontal".to_owned())),
            (Some("X".to_owned()), Some(2), Some("horizontal".to_owned())),
        ];
        assert_eq!(unit(a), stacked);
        assert_eq!(unit(b), stacked);

        // Decision 2: Y's own orientation from a Mac differs from the anchor's.
        mac_revises(a, server, "Y", |p| {
            p.split_layout = Some(SettingValue::string("", stamp + 10));
        });
        let before = versions(server);
        replica::settle(a, ka, b, kb, server, ops, 25);
        assert_eq!(versions(server), before, "no ping-pong");
        assert_eq!(unit(a), stacked);
        assert_eq!(unit(b), stacked);

        // An older client renames X: its entity has no split fields.
        mac_revises(a, server, "X", |p| {
            p.split_pane_uuids = None;
            p.split_layout = None;
            p.title = Some(SettingValue::string("X", stamp + 20));
        });
        replica::settle(a, ka, b, kb, server, ops, 25);
        assert_eq!(unit(a), stacked);
        assert_eq!(unit(b), stacked);

        // The Mac deletes Z and republishes X and Y as a two-member list.
        let z = served_pin(a, "Z");
        let Some(EntityKind::PinTab(zp)) = &z.kind else {
            panic!()
        };
        let tag = replica::tag_of(
            4,
            &phi_core::pin_identity::Key::from_entity(zp)
                .unwrap()
                .encode(),
        );
        server.tombstone(&tag);
        let pair = format!("[\"{}\",\"{}\"]", lineage("X"), lineage("Y"));
        for title in ["X", "Y"] {
            mac_revises(a, server, title, |p| {
                p.split_pane_uuids = Some(SettingValue::string(pair.clone(), stamp + 30));
            });
        }
        let before = versions(server);
        replica::settle(a, ka, b, kb, server, ops, 25);
        assert_eq!(versions(server), before, "a landed pair publishes nothing");
        {
            let s: &Store<'_, '_> = a;
            let rows = pin_rows(s);
            assert_eq!(rows.len(), 2);
            assert_eq!(
                (rows[0].4.clone(), rows[1].4.clone()),
                (Some("Y".to_owned()), Some("X".to_owned()))
            );
            assert!(rows.iter().all(|r| r.2.is_none()));
        }
        let rows = pin_rows(b);
        assert_eq!(
            (rows[0].4.clone(), rows[1].4.clone()),
            (Some("Y".to_owned()), Some("X".to_owned()))
        );
        assert_eq!(
            wire::value(&pin_of(&mut served_pin(a, "X")).split_partner_uuid).str(),
            ""
        );
    })
}

/// A local change of a unit's orientation is published with the unknown
/// fields that the latest server value of the field carries (the projection's
/// unknown carrier, as for every other field): a newer client's field 100
/// inside `split_layout` survives B's edit (mutation M18 of part 1).
#[test]
fn a_local_orientation_change_keeps_the_unknown_fields_of_the_served_value() {
    with_pair(|a, ka, b, kb, server, ops| {
        create_pins(a, ops, &["X", "Y", "Z"], true, None);
        replica::settle(a, ka, b, kb, server, ops, 25);
        mac_revises(a, server, "X", |p| {
            p.split_layout = Some(SettingValue {
                unknown: vec![0xa0, 0x06, 0x05],
                ..SettingValue::string("horizontal", 9_000_000_000_000)
            });
        });
        replica::settle(a, ka, b, kb, server, ops, 25);
        assert!(
            pin_rows(b)
                .iter()
                .all(|r| r.5.as_deref() == Some("horizontal"))
        );
        run(
            b,
            ops,
            Command::SetPinSplit(pins::SetPinSplit {
                id: LocalTabId::new(pin_id(b, "X")).unwrap(),
                owner: Owner::App,
                scope_generation: generation(b),
                partner: None,
                layout: Patch::Set("vertical".into()),
                panes: ["X", "Y", "Z"]
                    .iter()
                    .map(|t| LocalTabId::new(pin_id(b, t)).unwrap())
                    .collect(),
            }),
        );
        replica::settle(a, ka, b, kb, server, ops, 25);
        let mut served = served_pin(a, "X");
        let layout = pin_of(&mut served).split_layout.clone().unwrap();
        assert_eq!(layout.str(), "");
        assert_eq!(layout.unknown, vec![0xa0, 0x06, 0x05]);
        assert!(
            pin_rows(a)
                .iter()
                .all(|r| r.5.as_deref().unwrap_or("vertical") == "vertical")
        );
    })
}

/// The live Pins: (title, slot, layout, URL), by slot then title.
fn unit_view(store: &Store<'_, '_>) -> Vec<(String, Option<i64>, Option<String>, String)> {
    store
        .db
        .prepare("SELECT title,split_slot,layout,url FROM tab_rows WHERE row_kind=3 AND pin_dormant=0 ORDER BY split_slot,title")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}
fn wide_bookmark(store: &Store<'_, '_>) -> Option<(String, Vec<Option<String>>)> {
    let id: Option<String> = store
        .db
        .query_row(
            "SELECT local_id FROM tab_rows WHERE row_kind<>3 AND url='https://a.test/'",
            [],
            |r| r.get(0),
        )
        .optional()
        .unwrap();
    id.map(|id| {
        let columns = split_columns(store, &id);
        (id, columns)
    })
}

/// The conversions with bookmarks across devices (slice 6 part 2): A turns a
/// stacked bookmark of four panes into Pins; the unit, its pane order and its
/// layout reach B (the conversion creates the unit through `CreatePins`, so it
/// is published as a unit). B turns the unit back into a bookmark: the whole
/// unit is deleted on both replicas and the bookmark of four panes reaches A.
#[test]
fn a_bookmark_converted_to_a_unit_and_back_syncs_on_both_replicas() {
    with_pair(|a, ka, b, kb, server, ops| {
        let owner = |s: &Store<'_, '_>| -> BookmarkOwner {
            let id: String =
                s.db.query_row(
                    "SELECT local_id FROM spaces WHERE profile_id=? AND name='Ordinary Space'",
                    [ORDINARY],
                    |r| r.get(0),
                )
                .unwrap();
            BookmarkOwner {
                profile: LocalProfileId::new(ORDINARY.into()).unwrap(),
                space: SpaceRef::Space(phi_core::ids::LocalSpaceId::new(id).unwrap()),
            }
        };
        let Outcome::Created { ids, .. } = run(
            a,
            ops,
            Command::CreateBookmark(CreateBookmark {
                extra_panes: vec![
                    phi_core::bookmarks::creation::ExtraPane {
                        url: UrlInput::Serialized("https://c.test/".into()),
                        title: Some("C".into()),
                    },
                    phi_core::bookmarks::creation::ExtraPane {
                        url: UrlInput::Serialized("https://d.test/".into()),
                        title: Some("D".into()),
                    },
                ],
                title: Some("A".into()),
                url: UrlInput::Serialized("https://a.test/".into()),
                destination: Destination {
                    owner: owner(a),
                    parent: Parent::UseRoot,
                },
                index: Some(0),
                empty_title: EmptyTitle::UseUrl,
                secondary: Some(phi_core::bookmarks::creation::SecondaryBookmark {
                    url: UrlInput::Serialized("https://b.test/".into()),
                    title: Some("B".into()),
                    layout: Some("horizontal".into()),
                }),
                assets: [None, None],
            }),
        ) else {
            panic!()
        };
        replica::settle(a, ka, b, kb, server, ops, 25);
        let converted = run(
            a,
            ops,
            Command::ConvertBookmarksToPins(phi_core::pins::conversion::BookmarksToPins {
                bookmarks: vec![phi_core::pins::conversion::FromBookmark {
                    id: ids[0].clone(),
                    split: true,
                    extra_panes: 2,
                }],
                source: owner(a),
                target: Owner::App,
                scope_generation: generation(a),
                index: Some(0),
            }),
        );
        assert!(
            matches!(converted, Outcome::Created { .. }),
            "{converted:?}"
        );
        replica::settle(a, ka, b, kb, server, ops, 25);
        let unit: Vec<_> = [
            ("A", "https://a.test/"),
            ("B", "https://b.test/"),
            ("C", "https://c.test/"),
            ("D", "https://d.test/"),
        ]
        .iter()
        .enumerate()
        .map(|(slot, (title, url))| {
            (
                title.to_string(),
                Some(slot as i64),
                Some("horizontal".to_owned()),
                url.to_string(),
            )
        })
        .collect();
        let as_unit = |s: &Store<'_, '_>| {
            assert_eq!(unit_view(s), unit);
            assert!(wide_bookmark(s).is_none());
        };
        as_unit(a);
        as_unit(b);
        let mut served = served_pin(b, "A");
        assert_eq!(
            phi_core::split_wire::pane_lineages(&pin_of(&mut served).split_pane_uuids).len(),
            4
        );
        let back = run(
            b,
            ops,
            Command::ConvertPinToBookmark(phi_core::pins::conversion::PinToBookmark {
                pin: LocalTabId::new(pin_id(b, "A")).unwrap(),
                owner: Owner::App,
                scope_generation: generation(b),
                destination: Destination {
                    owner: owner(b),
                    parent: Parent::UseRoot,
                },
                index: Some(0),
            }),
        );
        assert!(matches!(back, Outcome::Created { .. }), "{back:?}");
        replica::settle(a, ka, b, kb, server, ops, 25);
        let as_bookmark = |s: &Store<'_, '_>| {
            assert!(unit_view(s).is_empty());
            let (_, columns) = wide_bookmark(s).expect("the bookmark");
            assert_eq!(
                columns,
                vec![
                    Some("horizontal".to_owned()),
                    Some("https://c.test/".into()),
                    Some("C".into()),
                    Some("https://d.test/".into()),
                    Some("D".into()),
                ]
            );
        };
        as_bookmark(a);
        as_bookmark(b);
    })
}
