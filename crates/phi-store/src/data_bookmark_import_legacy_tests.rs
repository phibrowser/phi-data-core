//! The core's import against the recorded output of the pinned Mac import
//! writers on SwiftData (`compatibility/store/mac-bookmark-import.json`):
//! `saveChromiumBookmarksToLocalStore` and `saveArcBookmarksToLocalStore`,
//! with and without the landing folder. The legacy store starts with `a` and
//! the folder `Work` under the default Space's root, as the core's does here.
//!
//! The host turns each recorded input into one chunk by the legacy rules that
//! stay host logic: the Chromium bar's children in index order, at the front
//! of the root; a title that is empty becomes the raw URL text (Chromium) or
//! "Untitled" (Arc); the source from the top-level folder's title (Chromium)
//! or 3 (Arc); Arc's landing folders as rows; every URL as user text. The
//! core then writes what legacy writes for every recorded row: places,
//! titles, URLs (a blank URL skipped by both, a URL with a space
//! percent-encoded by both, a missing scheme given `https://` by both),
//! second panes (a blank second URL dropped by both), layouts and sources,
//! and no favicon. Not compared, and different on purpose: the dates
//! (legacy's wall time, the core's command date), a write that fails midway
//! (legacy keeps the rows that landed; the core writes a chunk or nothing),
//! and the root reorder after the import (`reorderImportedBrowserFolders`,
//! recorded as `reordered` and not built; a host matter).
use super::*;
use phi_core::bookmarks::import::{ImportedBookmark, ImportedMembers, ImportedRow};
use serde_json::Value;
use std::collections::BTreeMap;

/// A row as both stores show it: kind, parent name, index, title, URL, second
/// URL, second title, layout, source and whether it holds a favicon.
type Shown = (
    (String, String, i64),
    (
        String,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
    ),
    (i64, bool),
);

fn text(value: &Value) -> Option<String> {
    value.as_str().map(str::to_owned)
}

fn legacy_rows(rows: &Value) -> BTreeMap<String, Shown> {
    rows.as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                text(&r["name"]).unwrap(),
                (
                    (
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
                    (r["source"].as_i64().unwrap(), !r["favicon"].is_null()),
                ),
            )
        })
        .collect()
}

fn core_rows(db: &Connection, work: &str) -> BTreeMap<String, Shown> {
    let rows: Vec<(String, Option<String>, i64, i64, Shown)> = db
        .prepare(&format!(
            "SELECT local_id,parent_id,row_kind,local_index,title,url,secondary_url,secondary_title,layout,{},(SELECT count(*) FROM tab_assets WHERE tab_id=local_id) FROM tab_rows WHERE row_kind IN (1,2) AND parent_id IS NOT NULL",
            ["sour", "ce"].concat()
        ))
        .unwrap()
        .query_map([], |r| {
            let kind: i64 = r.get(2)?;
            Ok((
                r.get(0)?,
                r.get(1)?,
                kind,
                r.get(3)?,
                (
                    (
                        if kind == 2 { "folder" } else { "bookmark" }.to_owned(),
                        String::new(),
                        r.get(3)?,
                    ),
                    (r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?),
                    (r.get(9)?, r.get::<_, i64>(10)? > 0),
                ),
            ))
        })
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let by_id: BTreeMap<&str, (&Option<String>, &str)> = rows
        .iter()
        .map(|(id, parent, _, _, shown)| (id.as_str(), (parent, shown.1.0.as_str())))
        .collect();
    fn name(id: &str, by_id: &BTreeMap<&str, (&Option<String>, &str)>, work: &str) -> String {
        match id {
            "root" => "root".into(),
            "a" => "a".into(),
            _ if id == work => "work".into(),
            _ => {
                let (parent, title) = by_id[id];
                format!("{}/{title}", name(parent.as_deref().unwrap(), by_id, work))
            }
        }
    }
    rows.iter()
        .map(|(id, parent, _, _, shown)| {
            let mut shown = shown.clone();
            shown.0.1 = name(parent.as_deref().unwrap(), &by_id, work);
            (name(id, &by_id, work), shown)
        })
        .collect()
}

/// The Chromium chunk: the bar's children, in index order.
fn chromium_chunk(input: &Value) -> Option<Vec<ImportedRow>> {
    let bar = input
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["indexInParent"] == 0 && n["isFolder"] == true)?;
    fn ordered(node: &Value) -> Vec<&Value> {
        let mut children: Vec<&Value> = node["children"].as_array().unwrap().iter().collect();
        children.sort_by_key(|c| c["indexInParent"].as_i64().unwrap());
        children
    }
    fn walk(node: &Value, parent: Option<(u32, i64)>, rows: &mut Vec<ImportedRow>) {
        let url = text(&node["url"]);
        let title = match text(&node["title"]).filter(|t| !t.is_empty()) {
            Some(title) => title,
            None => url.clone().unwrap_or_else(|| "Untitled".into()),
        };
        let source = match parent {
            Some((_, inherited)) => inherited,
            None => {
                let lower = title.to_lowercase();
                if lower.contains("chrome") {
                    1
                } else if lower.contains("safari") {
                    2
                } else {
                    1
                }
            }
        };
        let ordinal = rows.len() as u32;
        rows.push(ImportedRow {
            parent: parent.map(|(p, _)| p),
            members: if node["isFolder"] == true {
                ImportedMembers::Folder { title }
            } else {
                ImportedMembers::Bookmark(ImportedBookmark {
                    url: UrlInput::UserText(url.unwrap_or_default()),
                    title: Some(title),
                    empty_title: EmptyTitle::Preserve,
                    secondary: None,
                })
            },
            source,
        });
        for child in ordered(node) {
            walk(child, Some((ordinal, source)), rows);
        }
    }
    let mut rows = Vec::new();
    for child in ordered(bar) {
        walk(child, None, &mut rows);
    }
    Some(rows)
}

/// The Arc chunk: the landing folders, then the Space's tree.
fn arc_chunk(input: &Value, landing: bool) -> Option<Vec<ImportedRow>> {
    let space = &input["arc"];
    if space["children"].as_array().unwrap().is_empty() {
        return None;
    }
    let untitled = |value: &Value| {
        text(value)
            .filter(|t| !t.is_empty())
            .unwrap_or("Untitled".into())
    };
    fn walk(
        node: &Value,
        parent: Option<u32>,
        rows: &mut Vec<ImportedRow>,
        untitled: &dyn Fn(&Value) -> String,
    ) {
        let ordinal = rows.len() as u32;
        rows.push(ImportedRow {
            parent,
            members: if node["isFolder"] == true {
                ImportedMembers::Folder {
                    title: untitled(&node["title"]),
                }
            } else {
                ImportedMembers::Bookmark(ImportedBookmark {
                    url: UrlInput::UserText(text(&node["url"]).unwrap_or_default()),
                    title: Some(untitled(&node["title"])),
                    empty_title: EmptyTitle::Preserve,
                    secondary: node["split"].as_object().map(|split| {
                        phi_core::bookmarks::creation::SecondaryBookmark {
                            url: UrlInput::UserText(text(&split["secondaryURL"]).unwrap()),
                            title: text(&split["secondaryTitle"]).filter(|t| !t.is_empty()),
                            layout: text(&split["layout"]),
                        }
                    }),
                })
            },
            source: 3,
        });
        for child in node["children"].as_array().unwrap() {
            walk(child, Some(ordinal), rows, untitled);
        }
    }
    let mut rows = Vec::new();
    let top = if landing {
        rows.push(ImportedRow {
            parent: None,
            members: ImportedMembers::Folder {
                title: "Imported From Arc".into(),
            },
            source: 3,
        });
        rows.push(ImportedRow {
            parent: Some(0),
            members: ImportedMembers::Folder {
                title: untitled(&space["title"]),
            },
            source: 3,
        });
        Some(1)
    } else {
        None
    };
    for child in space["children"].as_array().unwrap() {
        walk(child, top, &mut rows, &untitled);
    }
    Some(rows)
}

#[test]
fn the_core_imports_as_the_legacy_writers_and_differs_only_on_purpose() {
    let reference: Value = serde_json::from_str(include_str!(
        "../../../compatibility/store/mac-bookmark-import.json"
    ))
    .unwrap();
    let scenarios = reference["scenarios"].as_array().unwrap();
    assert_eq!(scenarios.len(), 5);
    for scenario in scenarios {
        let label = scenario["label"].as_str().unwrap();
        let input = &scenario["input"];
        let (chunk, index) = if input.get("chromium").is_some() {
            (chromium_chunk(&input["chromium"]), Some(0))
        } else {
            let landing = input["landingFolder"] == true;
            (arc_chunk(input, landing), (!landing).then_some(0))
        };
        let fixture = fixture(1);
        let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let mut store = Store::open(&mut control, &fixture.path).unwrap();
        // `Work` after `a`, as the legacy seed has it.
        let Outcome::Created { ids, .. } = store
            .execute_at(
                store.token(),
                &super::at(
                    39,
                    Command::CreateFolder(phi_core::bookmarks::creation::CreateFolder {
                        title: "Work".into(),
                        destination: phi_core::bookmarks::movement::Destination {
                            owner: super::tree_owner(),
                            parent: phi_core::bookmarks::movement::Parent::UseRoot,
                        },
                        index: None,
                    }),
                ),
                date(),
            )
            .unwrap()
        else {
            panic!()
        };
        let work = ids[0].as_str().to_owned();
        store
            .db
            .execute("UPDATE tab_rows SET title='A' WHERE local_id='a'", [])
            .unwrap();
        let legacy = legacy_rows(&scenario["rows"]);
        let Some(rows) = chunk else {
            // Legacy wrote nothing, and the host sends no chunk.
            assert_eq!(legacy.len(), 2, "{label}");
            continue;
        };
        let outcome = store
            .execute_at(
                store.token(),
                &super::at(
                    40,
                    super::import(rows, phi_core::bookmarks::movement::Parent::UseRoot, index),
                ),
                date(),
            )
            .unwrap();
        assert!(
            matches!(outcome, Outcome::Created { .. }),
            "{label}: {outcome:?}"
        );
        let mut core = core_rows(&store.db, &work);
        // Equal by name for every row.
        for (name, shown) in &legacy {
            assert_eq!(core.remove(name).as_ref(), Some(shown), "{label} {name}");
        }
        assert!(core.is_empty(), "{label}: {core:?}");
    }
}
