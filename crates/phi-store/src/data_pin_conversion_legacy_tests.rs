//! The core's conversions against the recorded output of the pinned Mac
//! Library path on SwiftData (`compatibility/store/mac-pin-conversion.json`).
//! The legacy store starts with the rows that the core's Pin fixture and the
//! conversion witnesses' `bookmarks` and `pair` make.
//!
//! Where the two agree: the new Pins' order, place, titles (the second pane's
//! title, or else the bookmark's), URLs, split links and layouts; the favicon
//! on the first Pin only; no last seen, override title or source on a new
//! row; the deleted bookmarks; the bookmark of a Pin pair made from the lower
//! Pin with the other as its second pane, whichever half is named, its
//! favicon and its place; and that a folder, a repeated bookmark, bookmarks of
//! another owner and a bookmark as parent write nothing. Where they differ on
//! purpose: the IDs and lineages (legacy makes a new Pin's lineage its GUID;
//! the core mints both), the dates, and the reasons (legacy has two errors;
//! the core answers the rejection of the single command).
//!
//! Wider splits (slice 5; the scenarios labelled `wide-*`, on a seed with
//! bookmarks of three and four panes and Pin splits of three and four panes
//! whose pane order differs from their grid order): both make a bookmark of
//! three or four panes a unit of three or four Pins in pane order, titled by
//! each pane or else by the bookmark, with the bookmark's layout on every Pin
//! and its favicon on the first; both make a unit one bookmark whose panes
//! are the Pins in grid order (index, then ID), with the first Pin's favicon
//! and layout. Different on purpose, each asserted on its scenario: legacy
//! drops a pane whose stored URL `URL(string:)` does not parse and converts
//! the rest (`wide-to-pins-unparseable`), while the core refuses the
//! conversion (`InvalidUrl`), as it refuses a second pane's URL that the
//! creation check refuses; legacy keeps a Pin's empty title as a pane title
//! (`wide-to-bookmark-three`), while the core stores none.
use super::*;
use phi_core::bookmarks::creation::ExtraPane;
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

/// A row as both stores show it: type, name, parent, index, title, URL,
/// second pane, layout, favicon, split partner, a bookmark's panes 3 and 4
/// (URL and title) and the members of a Pin's split of three or four panes
/// in pane order (only the `wide-*` scenarios record the last two; the frozen
/// ones have none).
type Shared = (
    String,
    String,
    Option<String>,
    i64,
    String,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<Vec<u8>>,
    Option<String>,
    (Vec<(String, Option<String>)>, Vec<String>),
);

fn legacy_rows(scenario: &Value) -> Vec<Shared> {
    let mut rows: Vec<Shared> = scenario["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| {
            (
                text(&r["type"]).unwrap(),
                text(&r["guid"]).unwrap(),
                text(&r["parent"]),
                r["index"].as_i64().unwrap(),
                text(&r["title"]).unwrap(),
                text(&r["url"]).unwrap(),
                text(&r["secondaryUrl"]),
                text(&r["secondaryTitle"]),
                text(&r["layout"]),
                text(&r["favicon"]).map(|f| base64(&f)),
                text(&r["splitPartner"]),
                (
                    r["extraPanes"].as_array().map_or_else(Vec::new, |panes| {
                        panes
                            .iter()
                            .map(|p| (text(&p["url"]).unwrap(), text(&p["title"])))
                            .collect()
                    }),
                    r["splitPaneGuids"]
                        .as_array()
                        .map_or_else(Vec::new, |members| {
                            members.iter().map(|m| text(m).unwrap()).collect()
                        }),
                ),
            )
        })
        .collect();
    rows.sort();
    rows
}

fn core_rows(db: &Connection, names: &BTreeMap<String, String>) -> Vec<Shared> {
    let kinds: BTreeMap<String, (i64, i64)> = db
        .prepare("SELECT local_id,row_kind,local_index FROM tab_rows WHERE local_id<>'root'")
        .unwrap()
        .query_map([], |r| Ok((r.get::<_, String>(0)?, (r.get(1)?, r.get(2)?))))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let name = |id: String| -> String {
        names.get(&id).cloned().unwrap_or_else(|| {
            let (kind, index) = kinds[&id];
            format!(
                "{}{index}",
                if kind == 3 {
                    "new-pin-"
                } else {
                    "new-bookmark-"
                }
            )
        })
    };
    // Each unit's members in pane order, by anchor.
    let mut units: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (anchor, id) in db
        .prepare("SELECT split_anchor,local_id FROM tab_rows WHERE split_anchor IS NOT NULL ORDER BY split_anchor,split_slot")
        .unwrap()
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
        .unwrap()
        .map(Result::unwrap)
    {
        units.entry(anchor).or_default().push(id);
    }
    let mut rows: Vec<Shared> = db
        .prepare("SELECT local_id,row_kind,parent_id,local_index,title,url,secondary_url,secondary_title,layout,(SELECT bytes FROM tab_assets WHERE tab_id=local_id AND pane=0),split_partner,split_anchor FROM tab_rows WHERE local_id<>'root'")
        .unwrap()
        .query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, Option<String>>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
                r.get::<_, Option<String>>(6)?,
                r.get::<_, Option<String>>(7)?,
                r.get::<_, Option<String>>(8)?,
                r.get::<_, Option<Vec<u8>>>(9)?,
                (r.get::<_, Option<String>>(10)?, r.get::<_, Option<String>>(11)?),
            ))
        })
        .unwrap()
        .map(Result::unwrap)
        .map(|(id, kind, parent, index, title, url, second, second_title, layout, favicon, (partner, anchor))| {
            // The fixture's Pin keeps legacy panes of its own; a Pin's second
            // pane columns are not part of the comparison.
            let (second, second_title) = if kind == 3 { (None, None) } else { (second, second_title) };
            let panes = crate::data::creation::read_extra_panes(db, &id)
                .unwrap()
                .into_iter()
                .map(|p| (p.url, p.title))
                .collect();
            let members = anchor.map_or_else(Vec::new, |anchor| {
                units[&anchor].iter().cloned().map(name).collect()
            });
            (
                if kind == 3 { "pin" } else { "bookmark" }.to_owned(),
                name(id),
                parent.map(name),
                index,
                title,
                url,
                second,
                second_title,
                layout,
                favicon,
                partner.map(name),
                (panes, members),
            )
        })
        .collect();
    rows.sort();
    rows
}

/// The legacy wide seed, made by the core's commands: bookmarks `b4` (four
/// panes, a favicon), `b5` (three panes) and `b6` (four panes whose pane 3
/// then holds a URL that only the legacy create path stores unchecked), and
/// the Pin splits `w3c, w3a, w3b` (`w3c` titled "") and `w4b, w4a, w4d, w4c`
/// in pane order, created in grid order after the fixture's Pins.
fn wide_seed(store: &mut Store<'_, '_>) -> Vec<(LocalTabId, &'static str)> {
    let pane = |url: &str, title: Option<&str>| ExtraPane {
        url: UrlInput::Serialized(url.into()),
        title: title.map(str::to_owned),
    };
    type Seed = (
        &'static str,
        &'static str,
        &'static str,
        &'static str,
        Option<&'static str>,
        &'static str,
        Option<Vec<u8>>,
        Vec<ExtraPane>,
    );
    let bookmarks: [Seed; 3] = [
        (
            "b4",
            "Four",
            "https://four.test/",
            "https://four-b.test/",
            Some("Four B"),
            "horizontal",
            Some(vec![4, 4]),
            vec![
                pane("https://four-c.test/", Some("Four C")),
                pane("https://four-d.test/", None),
            ],
        ),
        (
            "b5",
            "Three",
            "https://three.test/",
            "https://three-b.test/",
            None,
            "vertical",
            None,
            vec![pane("https://three-c.test/", None)],
        ),
        (
            "b6",
            "Bad",
            "https://bad.test/",
            "https://bad-b.test/",
            None,
            "vertical",
            None,
            vec![
                pane("https://bad-c.test/", Some("Bad C")),
                pane("https://bad-d.test/", None),
            ],
        ),
    ];
    let mut named = Vec::new();
    for (n, (name, title, url, second, second_title, layout, favicon, extra)) in
        bookmarks.into_iter().enumerate()
    {
        let command = Command::CreateBookmark(CreateBookmark {
            url: UrlInput::Serialized(url.into()),
            title: Some(title.into()),
            empty_title: EmptyTitle::Preserve,
            secondary: Some(SecondaryBookmark {
                url: UrlInput::Serialized(second.into()),
                title: second_title.map(str::to_owned),
                layout: Some(layout.into()),
            }),
            extra_panes: extra,
            assets: [favicon.map(LocalAsset::Encoded), None],
            destination: Destination {
                owner: tree_owner(),
                parent: Parent::UseRoot,
            },
            index: None,
        });
        let outcome = store
            .execute_at(store.token(), &at(50 + n as u8, command), date())
            .unwrap();
        named.push((created(outcome)[0].clone(), name));
    }
    store
        .db
        .execute(
            "UPDATE tab_rows SET pane3_url='http://[bad' WHERE local_id=?",
            [named[2].0.as_str()],
        )
        .unwrap();
    type Member = (&'static str, &'static str, Option<Vec<u8>>);
    let units: [(Vec<Member>, Vec<usize>, &str); 2] = [
        (
            vec![
                ("w3a", "W3 A", Some(vec![3, 1])),
                ("w3b", "W3 B", None),
                ("w3c", "", Some(vec![3, 3])),
            ],
            vec![2, 0, 1],
            "horizontal",
        ),
        (
            vec![
                ("w4a", "W4 A", Some(vec![4, 1])),
                ("w4b", "W4 B", None),
                ("w4c", "W4 C", None),
                ("w4d", "W4 D", None),
            ],
            vec![1, 0, 3, 2],
            "vertical",
        ),
    ];
    for (n, (members, panes, layout)) in units.into_iter().enumerate() {
        let entries = members
            .iter()
            .map(|(name, title, _)| core_pins::NewPin {
                title: (*title).into(),
                url: UrlInput::Serialized(format!("https://{name}.test/")),
                partner: None,
                layout: Some(layout.into()),
                panes: panes.clone(),
            })
            .collect();
        let create = Command::CreatePins(core_pins::Create {
            owner: owner(1),
            scope_generation: Generation::new(4).unwrap(),
            entries,
            index: None,
        });
        let ids = created(
            store
                .execute_at(store.token(), &at(55 + n as u8, create), date())
                .unwrap(),
        );
        for (id, (name, _, favicon)) in ids.into_iter().zip(members) {
            if let Some(bytes) = favicon {
                store
                    .db
                    .execute(
                        "INSERT INTO tab_assets VALUES(?,0,0,?,NULL,NULL)",
                        params![id.as_str(), bytes],
                    )
                    .unwrap();
            }
            named.push((id, name));
        }
    }
    named
}

/// `command` with each bookmark's stated panes beyond the second.
fn stated(mut command: Command, extra: &[u8]) -> Command {
    let Command::ConvertBookmarksToPins(c) = &mut command else {
        panic!()
    };
    for (bookmark, extra) in c.bookmarks.iter_mut().zip(extra) {
        bookmark.extra_panes = *extra;
    }
    command
}

#[test]
fn the_core_converts_as_the_legacy_library_path_and_differs_only_on_purpose() {
    let reference: Value = serde_json::from_str(include_str!(
        "../../../compatibility/store/mac-pin-conversion.json"
    ))
    .unwrap();
    let scenarios = reference["scenarios"].as_array().unwrap();
    // Six frozen scenarios, then four of the wider splits (slice 5).
    assert_eq!(scenarios.len(), 10);
    for scenario in scenarios {
        let label = scenario["label"].as_str().unwrap();
        let fixture = fixture(1);
        let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let mut store = Store::open(&mut control, &fixture.path).unwrap();
        let ids = bookmarks(&mut store);
        let (left, right) = pair(&mut store);
        // The legacy fixture's Pin has no layout.
        store
            .db
            .execute("UPDATE tab_rows SET layout=NULL WHERE local_id='pin-a'", [])
            .unwrap();
        // The legacy fixture's names of the rows that both start with.
        let mut names: BTreeMap<String, String> = [
            ("root", "root"),
            ("a", "a"),
            ("pin-a", "pin-a"),
            (ids[0].as_str(), "b1"),
            (ids[1].as_str(), "b2"),
            (ids[2].as_str(), "b3"),
            (left.as_str(), "left"),
            (right.as_str(), "right"),
        ]
        .into_iter()
        .map(|(id, name)| (id.to_owned(), name.to_owned()))
        .collect();
        if label.starts_with("wide-") {
            for (id, name) in wide_seed(&mut store) {
                names.insert(id.as_str().to_owned(), name.to_owned());
            }
        }
        let by_name =
            |name: &str| -> LocalTabId { tab(names.iter().find(|(_, n)| *n == name).unwrap().0) };
        let command = match label {
            "to-pins" => to_pins(&ids, &[false, true, true]),
            "to-pins-folder" => to_pins(&[ids[0].clone(), tab("root")], &[false, false]),
            "to-pins-repeated" => to_pins(&[ids[0].clone(), ids[0].clone()], &[false, false]),
            "to-pins-other-owner" => {
                let mut command = to_pins(&ids[..1], &[false]);
                let Command::ConvertBookmarksToPins(c) = &mut command else {
                    panic!()
                };
                c.source.space = SpaceRef::Space(LocalSpaceId::new("other".into()).unwrap());
                command
            }
            "to-bookmark" => to_bookmark(&by_name("right"), Parent::UseRoot, Some(0)),
            "to-bookmark-bookmark-parent" => {
                to_bookmark(&by_name("left"), Parent::Explicit(by_name("a")), Some(0))
            }
            // The stated panes beyond the second fix the planned IDs.
            "wide-to-pins" => stated(
                to_pins(
                    &[by_name("b4"), by_name("b5"), by_name("b2")],
                    &[true, true, true],
                ),
                &[2, 1, 0],
            ),
            "wide-to-pins-unparseable" => stated(to_pins(&[by_name("b6")], &[true]), &[2]),
            "wide-to-bookmark-three" => to_bookmark(&by_name("w3b"), Parent::UseRoot, Some(0)),
            "wide-to-bookmark-four" => to_bookmark(&by_name("w4c"), Parent::UseRoot, Some(0)),
            other => panic!("{other}"),
        };
        let outcome = store
            .execute_at(store.token(), &at(60, command), date())
            .unwrap();
        let legacy_error = text(&scenario["error"]);
        let mut legacy = legacy_rows(scenario);
        match label {
            "wide-to-pins-unparseable" => {
                // Different on purpose: legacy drops the pane whose URL does
                // not parse and makes three Pins; the core refuses.
                assert_eq!(
                    outcome,
                    Outcome::Rejected {
                        revision: store.revision(store.token()).unwrap(),
                        reason: Rejection::InvalidUrl
                    }
                );
                assert_eq!(legacy_error, None);
                let new: Vec<_> = legacy
                    .iter()
                    .filter(|r| r.1.starts_with("new-pin-"))
                    .map(|r| r.5.as_str())
                    .collect();
                assert_eq!(
                    new,
                    [
                        "https://bad.test/",
                        "https://bad-b.test/",
                        "https://bad-d.test/"
                    ]
                );
                assert!(core_rows(&store.db, &names).iter().any(|r| r.1 == "b6"));
                continue;
            }
            "wide-to-bookmark-three" => {
                // Different on purpose: legacy keeps the Pin's empty title as
                // pane 3's title; the core stores none.
                let bookmark = legacy.iter_mut().find(|r| r.1 == "new-bookmark-0").unwrap();
                assert_eq!(bookmark.11.0[0].1.as_deref(), Some(""));
                bookmark.11.0[0].1 = None;
            }
            _ => {}
        }
        match (&outcome, legacy_error.as_deref()) {
            (Outcome::Created { ids, .. }, None) => {
                for id in ids {
                    names.remove(id.as_str());
                }
            }
            (Outcome::Rejected { reason, .. }, Some(error)) => {
                let expected = match label {
                    "to-pins-folder" | "to-pins-repeated" => Rejection::InvalidState,
                    "to-pins-other-owner" => Rejection::WrongOwner,
                    _ => Rejection::InvalidParent,
                };
                assert_eq!(*reason, expected, "{label}");
                assert!(
                    ["invalidSource", "invalidDestination"].contains(&error),
                    "{label}"
                );
            }
            other => panic!("{label}: {other:?}"),
        }
        legacy.sort();
        assert_eq!(core_rows(&store.db, &names), legacy, "{label}");
        // New rows carry no last seen, override title or source in either;
        // legacy makes a new Pin's lineage its GUID, the core mints it.
        for row in scenario["rows"].as_array().unwrap() {
            if row["createdIsFixed"] == false && row["guid"].as_str().unwrap().starts_with("new-") {
                assert_eq!(row["lastSeen"], false, "{label}");
                assert_eq!(row["overrideTitle"], Value::Null, "{label}");
                assert_eq!(row["source"], 0, "{label}");
                assert_eq!(row["lineageIsGuid"], row["type"] == "pin", "{label}");
            }
        }
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT count(*) FROM tab_rows WHERE row_kind IN(1,3) AND local_id<>'pin-a' AND (last_seen IS NOT NULL OR override_title IS NOT NULL OR source<>0) AND local_id NOT IN(?,?)",
                    params![left.as_str(), right.as_str()],
                    |r| r.get::<_, i64>(0),
                )
                .unwrap(),
            0,
            "{label}"
        );
    }
}
