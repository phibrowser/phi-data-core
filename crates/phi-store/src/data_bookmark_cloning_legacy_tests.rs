//! The core's copy against the recorded output of the pinned Mac
//! `cloneBookmarks` on SwiftData (`compatibility/store/mac-bookmark-cloning.json`).
//! The legacy store starts with the rows of the core's Pin fixture and
//! `source_tree`, and copies into the same root.
//!
//! Where the two agree: the copies' places (appended to the root, children
//! under the copy of their nearest copied ancestor), titles (an empty
//! bookmark title as its URL), URLs, second panes, layouts, the favicon, last
//! seen, override title, source and icon; a whole folder, a shell with its
//! selected descendants, a folder with one of its own bookmarks, and several
//! roots. Where they differ on purpose: the request (legacy takes a selection
//! and expands it; the core takes the expanded list, so that the request fixes
//! the IDs), the IDs, the dates, and what legacy skips silently (an unknown
//! row, a root, rows of another Profile) where the core refuses the whole
//! copy.
//!
//! Panes 3 and 4 (wider splits, slice 5; scenarios `wide-*`, where `B1`
//! holds them): both copy them, also inside a whole folder. Different on
//! purpose (`wide-unvalidated-url`): legacy copies the raw column, also a pane
//! URL that its create path stored unchecked; the core refuses the copy
//! (`InvalidUrl`), as it refuses a stored second-pane URL that a new
//! bookmark would not take.
use super::*;
use phi_core::bookmarks::{
    creation::{ExtraPane, UrlInput},
    editing::{EditBookmark, Patch},
};
use serde_json::Value;
use std::collections::BTreeMap;

fn text(value: &Value) -> Option<String> {
    value.as_str().map(str::to_owned)
}
fn base64(text: &str) -> Vec<u8> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let (mut bits, mut count, mut out) = (0_u32, 0, Vec::new());
    for c in text.bytes().filter(|c| *c != b'=') {
        bits = bits << 6 | ALPHABET.iter().position(|a| *a == c).unwrap() as u32;
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
        }
    }
    out
}

/// A copy as both stores show it: name, kind, parent name, index, title, URL,
/// second pane, layout, the local members and panes 3 and 4 (URL and title;
/// only the `wide-*` scenarios record them, the frozen ones have none).
type Shared = (
    (String, String, String, i64),
    (
        String,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
    ),
    (Option<Vec<u8>>, Option<i64>, Option<String>, i64, String),
    Vec<(String, Option<String>)>,
);

fn legacy_copies(scenario: &Value) -> Vec<Shared> {
    let mut rows: Vec<Shared> = scenario["rows"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["guid"].as_str().unwrap().starts_with("new:"))
        .map(|r| {
            (
                (
                    text(&r["guid"]).unwrap(),
                    text(&r["type"]).unwrap(),
                    text(&r["parent"]).unwrap(),
                    r["index"].as_i64().unwrap(),
                ),
                (
                    text(&r["title"]).unwrap(),
                    text(&r["url"]).unwrap(),
                    text(&r["secondaryUrl"]),
                    text(&r["secondaryTitle"]),
                    text(&r["layout"]),
                ),
                (
                    text(&r["favicon"]).map(|f| base64(&f)),
                    r["lastSeenMs"].as_i64(),
                    text(&r["overrideTitle"]),
                    r["source"].as_i64().unwrap(),
                    text(&r["icon"]).unwrap(),
                ),
                r["extraPanes"].as_array().map_or_else(Vec::new, |panes| {
                    panes
                        .iter()
                        .map(|p| (text(&p["url"]).unwrap(), text(&p["title"])))
                        .collect()
                }),
            )
        })
        .collect();
    rows.sort();
    rows
}

fn core_copies(
    db: &Connection,
    seeded: &BTreeMap<String, String>,
    copies: &[LocalTabId],
) -> Vec<Shared> {
    let parent_of = |id: &str| -> (Option<String>, i64) {
        db.query_row(
            "SELECT parent_id,local_index FROM tab_rows WHERE local_id=?",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap()
    };
    fn name(
        id: &str,
        seeded: &BTreeMap<String, String>,
        parent_of: &dyn Fn(&str) -> (Option<String>, i64),
    ) -> String {
        if let Some(name) = seeded.get(id) {
            return name.clone();
        }
        let (parent, index) = parent_of(id);
        format!("new:{}:{index}", name(&parent.unwrap(), seeded, parent_of))
    }
    let mut rows: Vec<Shared> = copies
        .iter()
        .map(|id| {
            type Members = (i64, Option<String>, i64, String, String, Option<String>, Option<String>, Option<String>, Option<Vec<u8>>, Option<TimestampValue>, Option<String>, i64, String);
            let m: Members = db
                .query_row(
                    "SELECT row_kind,parent_id,local_index,title,url,secondary_url,secondary_title,layout,(SELECT bytes FROM tab_assets WHERE tab_id=local_id AND pane=0),last_seen,override_title,source,icon FROM tab_rows WHERE local_id=?",
                    [id.as_str()],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?, r.get(9)?, r.get(10)?, r.get(11)?, r.get(12)?)),
                )
                .unwrap();
            let seen = m.9.map(|t| t.0.to_wire_milliseconds(MillisecondRounding::NearestTiesAwayFromZero).unwrap());
            let panes = crate::data::creation::read_extra_panes(db, id.as_str())
                .unwrap()
                .into_iter()
                .map(|p| (p.url, p.title))
                .collect();
            (
                (
                    name(id.as_str(), seeded, &parent_of),
                    if m.0 == 2 { "folder" } else { "bookmark" }.to_owned(),
                    name(&m.1.unwrap(), seeded, &parent_of),
                    m.2,
                ),
                (m.3, m.4, m.5, m.6, m.7),
                (m.8, seen, m.10, m.11, m.12),
                panes,
            )
        })
        .collect();
    rows.sort();
    rows
}

#[test]
fn the_core_copies_as_the_legacy_clone_and_differs_only_on_purpose() {
    let reference: Value = serde_json::from_str(include_str!(
        "../../../compatibility/store/mac-bookmark-cloning.json"
    ))
    .unwrap();
    let scenarios = reference["scenarios"].as_array().unwrap();
    // Six frozen scenarios, then three of the wider splits (slice 5).
    assert_eq!(scenarios.len(), 9);
    for scenario in scenarios {
        let label = scenario["label"].as_str().unwrap();
        let fixture = fixture(1);
        let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let mut store = Store::open(&mut control, &fixture.path).unwrap();
        let names = source_tree(&mut store);
        // `B1`'s panes 3 and 4 as the legacy seed has them: set by the core's
        // command, or, for the unchecked URL that only the legacy create path
        // can store, written into the columns.
        match label {
            "wide-bookmark" | "wide-whole-folder" => {
                let edit = Command::EditBookmark(EditBookmark {
                    id: names["B1"].clone(),
                    owner: phi_core::bookmarks::movement::Owner {
                        profile: LocalProfileId::new("Default".into()).unwrap(),
                        space: SpaceRef::Default,
                    },
                    title: None,
                    url: None,
                    empty_title: EmptyTitle::Preserve,
                    secondary_url: Patch::Keep,
                    secondary_title: Patch::Keep,
                    layout: Patch::Keep,
                    icon: None,
                    assets: [Patch::Keep, Patch::Keep],
                    extra_panes: Patch::Set(vec![
                        ExtraPane {
                            url: UrlInput::Serialized("https://one-c.test/".into()),
                            title: Some("One C".into()),
                        },
                        ExtraPane {
                            url: UrlInput::Serialized("https://one-d.test/".into()),
                            title: None,
                        },
                    ]),
                });
                assert!(matches!(
                    store
                        .execute_at(store.token(), &at(69, edit), date())
                        .unwrap(),
                    Outcome::Changed(_)
                ));
            }
            "wide-unvalidated-url" => {
                store
                    .db
                    .execute(
                        "UPDATE tab_rows SET pane3_url='   ',pane3_title='Blank' WHERE local_id=?",
                        [names["B1"].as_str()],
                    )
                    .unwrap();
            }
            _ => {}
        }
        let seeded: BTreeMap<String, String> = names
            .iter()
            .map(|(name, id)| (id.as_str().to_owned(), (*name).to_owned()))
            .chain([
                ("root".to_owned(), "root".to_owned()),
                ("a".to_owned(), "a".to_owned()),
            ])
            .collect();
        let listed: &[(&str, bool)] = match label {
            "whole" => &[("F", true), ("B1", false), ("G", true), ("G1", false)],
            "partial" => &[("F", false), ("G1", false)],
            "several" => &[("B1", false), ("X", false)],
            "folder-and-descendant" => &[("F", false), ("B1", false)],
            "skips" => &[("missing", false), ("root", false), ("a", false)],
            "other-profile" => &[("X", false)],
            "wide-bookmark" | "wide-unvalidated-url" => &[("B1", false)],
            "wide-whole-folder" => &[("F", true), ("B1", false), ("G", true), ("G1", false)],
            other => panic!("{other}"),
        };
        let mut command = clone_of(&names, listed, Parent::UseRoot, None);
        if label == "other-profile" {
            let Command::CloneBookmarks(c) = &mut command else {
                panic!()
            };
            c.source.profile = LocalProfileId::new("Other".into()).unwrap();
        }
        let outcome = store
            .execute_at(store.token(), &at(70, command), date())
            .unwrap();
        match (label, outcome) {
            ("skips", Outcome::Rejected { reason, .. }) => {
                // Legacy skips each listed row and writes nothing.
                assert_eq!(reason, Rejection::NotFound);
                assert!(legacy_copies(scenario).is_empty());
            }
            ("other-profile", Outcome::Rejected { reason, .. }) => {
                assert_eq!(reason, Rejection::WrongOwner);
                assert!(legacy_copies(scenario).is_empty());
            }
            ("wide-unvalidated-url", Outcome::Rejected { reason, .. }) => {
                // Different on purpose: legacy copies the unchecked URL.
                assert_eq!(reason, Rejection::InvalidUrl);
                let legacy = legacy_copies(scenario);
                assert_eq!(legacy.len(), 1);
                assert_eq!(legacy[0].3, [("   ".to_owned(), Some("Blank".to_owned()))]);
            }
            (_, Outcome::Created { ids, .. }) => {
                assert_eq!(
                    core_copies(&store.db, &seeded, &ids),
                    legacy_copies(scenario),
                    "{label}"
                );
                // Neither store gives a copy a sync identity at creation.
                for row in scenario["rows"].as_array().unwrap() {
                    assert_eq!(row["syncId"], Value::Null, "{label}");
                }
            }
            (label, other) => panic!("{label}: {other:?}"),
        }
    }
}
