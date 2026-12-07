//! The core's folder with its bookmarks against the recorded output of the
//! pinned Mac `createDirectoryWithBookmarks` on SwiftData
//! (`compatibility/store/mac-folder-bookmarks.json`). The legacy store starts
//! with the same root and bookmark `a` as the core's command fixture.
//!
//! Where the two agree: the folder's place among the root's children, the
//! bookmarks' order, titles, URLs, second panes, layouts and favicons, the
//! empty folder, and that an invalid URL anywhere writes nothing. Where they
//! differ on purpose: the IDs (the app gives the legacy rows their GUIDs; the
//! core plans them from the operation), a missing parent or a bookmark as
//! parent (the legacy UI falls back to the root; the core refuses), and the
//! dates (one legacy `now`; the core's command date).
//!
//! Panes 3 and 4 (wider splits, slice 5; the scenarios labelled `wide*`):
//! equal where the legacy input is one the core takes. Differences on
//! purpose, each asserted on its scenario: the legacy operation writes panes
//! on a child without a second pane (`wide-panes-without-second-pane`; the
//! core refuses, `InvalidState`), checks no pane URL (`wide-unvalidated-url`;
//! the core refuses, `InvalidUrl`), stores a pane URL as given
//! (`wide-unnormalized-url`; the core resolves it as the second pane's URL)
//! and keeps an empty pane title (`wide-empty-title`; the core stores none).
use super::*;
use phi_core::bookmarks::{
    creation::{
        CreateFolder, CreateFolderWithBookmarks, ExtraPane, FolderBookmark, LocalAsset,
        SecondaryBookmark, UrlInput,
    },
    movement::{Destination, Owner, Parent},
};
use serde_json::Value;
use std::collections::BTreeMap;

fn text(value: &Value) -> Option<String> {
    value.as_str().map(str::to_owned)
}

/// The core command for a recorded legacy call.
fn command(scenario: &Value, operation: u8) -> Request {
    let bookmarks = scenario["bookmarks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|b| FolderBookmark {
            // Raw text, as the second pane's URL is given.
            extra_panes: b["splitExtraPanes"]
                .as_array()
                .map_or_else(Vec::new, |panes| {
                    panes
                        .iter()
                        .map(|pane| ExtraPane {
                            url: UrlInput::UserText(pane["url"].as_str().unwrap().into()),
                            title: text(&pane["title"]),
                        })
                        .collect()
                }),
            url: UrlInput::UserText(b["url"].as_str().unwrap().into()),
            title: text(&b["title"]),
            empty_title: EmptyTitle::UseUrl,
            secondary: text(&b["secondaryUrl"]).map(|url| SecondaryBookmark {
                url: UrlInput::UserText(url),
                title: text(&b["secondaryTitle"]),
                layout: text(&b["layout"]),
            }),
            assets: [
                text(&b["favicon"]).map(|favicon| LocalAsset::Encoded(base64(&favicon))),
                None,
            ],
        })
        .collect();
    let parent = match scenario["parentId"].as_str() {
        None | Some("root") => Parent::UseRoot,
        Some(id) => Parent::Explicit(LocalTabId::new(id.into()).unwrap()),
    };
    Request {
        operation: OperationId::from_bytes([operation; 16]),
        store: StoreId::from_bytes([2; 16]),
        expected_revision: None,
        command: Command::CreateFolderWithBookmarks(CreateFolderWithBookmarks {
            folder: CreateFolder {
                title: scenario["folderTitle"].as_str().unwrap().into(),
                destination: Destination {
                    owner: Owner {
                        profile: LocalProfileId::new("Default".into()).unwrap(),
                        space: SpaceRef::Default,
                    },
                    parent,
                },
                index: scenario["index"].as_i64(),
            },
            bookmarks,
        }),
    }
}

/// Standard base64 of the recorded favicons.
fn base64(text: &str) -> Vec<u8> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut bits = 0_u32;
    let mut count = 0;
    let mut out = Vec::new();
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

/// Panes 3 and 4: URL and title, in order.
type Panes = Vec<(String, Option<String>)>;
/// A row as both stores show it: parent, index, folder, title, URL, second
/// pane, layout, favicon and panes 3 and 4 (only the `wide*` scenarios record
/// them; the frozen ones have none), with each ID replaced by its legacy GUID.
type Shared = (
    Option<String>,
    i64,
    bool,
    String,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<Vec<u8>>,
    Panes,
);

fn legacy_panes(row: &Value) -> Panes {
    row["extraPanes"].as_array().map_or_else(Vec::new, |panes| {
        panes
            .iter()
            .map(|p| (text(&p["url"]).unwrap(), text(&p["title"])))
            .collect()
    })
}

fn legacy_rows(scenario: &Value) -> BTreeMap<String, Shared> {
    scenario["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                r["guid"].as_str().unwrap().to_owned(),
                (
                    text(&r["parent"]),
                    r["index"].as_i64().unwrap(),
                    r["folder"].as_bool().unwrap(),
                    text(&r["title"]).unwrap(),
                    text(&r["url"]).unwrap(),
                    text(&r["secondaryUrl"]),
                    text(&r["secondaryTitle"]),
                    text(&r["layout"]),
                    text(&r["favicon"]).map(|f| base64(&f)),
                    legacy_panes(r),
                ),
            )
        })
        .collect()
}

fn core_rows(db: &Connection, guids: &BTreeMap<String, String>) -> BTreeMap<String, Shared> {
    let name = |id: String| guids.get(&id).cloned().unwrap_or(id);
    db.prepare("SELECT local_id,parent_id,local_index,row_kind=2,title,url,secondary_url,secondary_title,layout,(SELECT bytes FROM tab_assets WHERE tab_id=local_id AND pane=0),pane3_url,pane3_title,pane4_url,pane4_title FROM tab_rows WHERE row_kind IN(1,2) AND local_id<>'root'")
        .unwrap()
        .query_map([], |r| {
            let mut panes = Vec::new();
            for (url, title) in [(10, 11), (12, 13)] {
                if let Some(url) = r.get::<_, Option<String>>(url)? {
                    panes.push((url, r.get(title)?));
                }
            }
            Ok((
                r.get::<_, String>(0)?,
                (
                    r.get::<_, Option<String>>(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                    r.get(8)?,
                    r.get(9)?,
                    panes,
                ),
            ))
        })
        .unwrap()
        .map(|row| {
            let (id, mut shared) = row.unwrap();
            shared.0 = shared.0.map(name);
            (name(id), shared)
        })
        .collect()
}

#[test]
fn the_core_writes_the_rows_that_the_legacy_operation_writes_and_differs_only_on_purpose() {
    let reference: Value = serde_json::from_str(include_str!(
        "../../../compatibility/store/mac-folder-bookmarks.json"
    ))
    .unwrap();
    let scenarios = reference["scenarios"].as_array().unwrap();
    // Six frozen scenarios, then five of the wider splits (slice 5).
    assert_eq!(scenarios.len(), 11);
    for (n, scenario) in scenarios.iter().enumerate() {
        let label = scenario["label"].as_str().unwrap();
        let fixture = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let mut store = Store::open(&mut control, &fixture.path).unwrap();
        // The fixture's root and bookmark `a` are the legacy seed's; only
        // their titles and dates come from each store's own seed.
        let request = command(scenario, 30 + n as u8);
        let outcome = store.execute_at(store.token(), &request, date()).unwrap();
        let mut guids = BTreeMap::new();
        guids.insert("root".to_owned(), "root".to_owned());
        match (label, outcome) {
            (
                "three" | "empty" | "wide" | "wide-unnormalized-url" | "wide-empty-title",
                Outcome::Created { ids, .. },
            ) => {
                guids.insert(
                    ids[0].as_str().to_owned(),
                    scenario["folderGuid"].as_str().unwrap().into(),
                );
                for (id, bookmark) in ids[1..]
                    .iter()
                    .zip(scenario["bookmarks"].as_array().unwrap())
                {
                    guids.insert(
                        id.as_str().to_owned(),
                        bookmark["guid"].as_str().unwrap().into(),
                    );
                }
                let mut legacy = legacy_rows(scenario);
                // Different on purpose (wider splits): the core resolves a
                // pane URL as the second pane's and stores no empty title.
                let pane = legacy.get_mut("f7-0").map(|row| &mut row.9[0]);
                match (label, pane) {
                    ("wide-unnormalized-url", Some(pane)) => {
                        assert_eq!(pane.0, " d.test ");
                        pane.0 = "https://d.test".into();
                    }
                    ("wide-empty-title", Some(pane)) => {
                        assert_eq!(pane.1.as_deref(), Some(""));
                        pane.1 = None;
                    }
                    ("three" | "empty", None) | ("wide", Some(_)) => {}
                    (label, pane) => panic!("{label}: {pane:?}"),
                }
                assert_eq!(core_rows(&store.db, &guids), legacy, "{label}");
                // Neither store gives a new row a sync identity or a stamped
                // content or location date at creation.
                for row in scenario["rows"].as_array().unwrap() {
                    assert_eq!(row["syncId"], Value::Null, "{label}");
                    assert_eq!(row["contentUpdated"], false, "{label}");
                    assert_eq!(row["locationUpdated"], false, "{label}");
                }
            }
            ("invalid" | "invalid-secondary", Outcome::Rejected { reason, .. }) => {
                // Both write nothing; legacy does not even queue its write.
                assert_eq!(reason, Rejection::InvalidUrl, "{label}");
                assert_eq!(scenario["jobs"], 0, "{label}");
                assert_eq!(
                    core_rows(&store.db, &guids),
                    legacy_rows(scenario),
                    "{label}"
                );
            }
            ("missing-parent" | "into-folder", Outcome::Rejected { reason, .. }) => {
                // Different on purpose: the legacy UI falls back to the root.
                assert_eq!(reason, Rejection::InvalidParent, "{label}");
                let legacy = legacy_rows(scenario);
                let folder = &legacy[scenario["folderGuid"].as_str().unwrap()];
                assert_eq!(folder.0.as_deref(), Some("root"), "{label}");
                assert_eq!(core_rows(&store.db, &guids).len(), 1, "{label}");
            }
            (
                "wide-panes-without-second-pane" | "wide-unvalidated-url",
                Outcome::Rejected { reason, .. },
            ) => {
                // Different on purpose (wider splits): the legacy operation
                // writes panes on a child without a second pane and checks no
                // pane URL; the core refuses the whole command, as a second
                // pane's rules refuse the same input, and writes nothing.
                let (expected, child, url) = if label == "wide-unvalidated-url" {
                    (Rejection::InvalidUrl, "f7-0", "   ")
                } else {
                    (Rejection::InvalidState, "f7-2", "https://one-c.test/")
                };
                assert_eq!(reason, expected, "{label}");
                let legacy = legacy_rows(scenario);
                assert_eq!(legacy[child].9[0].0, url, "{label}");
                assert_eq!(
                    legacy[child].5.is_none(),
                    label == "wide-panes-without-second-pane"
                );
                assert_eq!(core_rows(&store.db, &guids).len(), 1, "{label}");
            }
            (label, outcome) => panic!("{label}: {outcome:?}"),
        }
    }
}
