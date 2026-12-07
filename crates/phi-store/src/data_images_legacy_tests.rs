//! The core's image writes against the recorded output of the pinned Mac
//! favicon writes on SwiftData (`compatibility/store/mac-row-images.json`):
//! `updateTabFavicon` without a source URL, with and without
//! `onlyIfMissing`, `updatePinnedTabFavicon` on a row that is no Pin, and the
//! batch `updateTabFaviconsThrowing`. The legacy store starts with the rows
//! of the core's Pin fixture (`a`, `pin-a`, the root) and a bookmark `b` that
//! holds an image.
//!
//! Where the two agree: the image a write leaves, equal bytes skipped without
//! touching the row, `onlyIfMissing` leaving a held image, a missing row
//! changing nothing, a batch whose later write of a row sees the earlier one,
//! and that a row's date (legacy `updatedDate`, the core's `updated_at` and
//! revision) moves exactly when its image changes. Where they differ on
//! purpose: a folder (legacy writes its favicon; the core refuses it as
//! `NOT_FOUND`), and `pinnedOnly` (legacy's live path for Pins; the core's
//! write names its row, so the host writes a Pin's image to a Pin's ID, and
//! has no such flag). The source URL guard is not compared: legacy matches
//! canonical URLs through a function that is not pinned (the fixture's stub
//! is never called), the core matches the exact string of the core's row.
use super::*;
use serde_json::Value;
use std::collections::BTreeMap;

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

/// A row as both stores show it: its image and whether its date moved.
type Shown = (Option<Vec<u8>>, bool);
/// Each row's image and its revision and date in the core.
type CoreRows = BTreeMap<String, (Option<Vec<u8>>, (i64, TimestampValue))>;

#[test]
fn the_core_writes_images_as_the_legacy_favicon_writes_and_differs_only_on_purpose() {
    let reference: Value = serde_json::from_str(include_str!(
        "../../../compatibility/store/mac-row-images.json"
    ))
    .unwrap();
    let scenarios = reference["scenarios"].as_array().unwrap();
    assert_eq!(scenarios.len(), 11);
    for scenario in scenarios {
        let label = scenario["label"].as_str().unwrap();
        let input = &scenario["input"];
        let legacy: BTreeMap<String, Shown> = scenario["rows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                (
                    r["guid"].as_str().unwrap().to_owned(),
                    (
                        r["favicon"].as_str().map(base64),
                        !r["updatedIsFixed"].as_bool().unwrap(),
                    ),
                )
            })
            .collect();

        let fixture = fixture(1);
        let mut lock = locking::AccountLock::acquire(&fixture.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &fixture.identity).unwrap();
        let mut store = Store::open(&mut control, &fixture.path).unwrap();
        // The bookmark `b` with an image, as the legacy seed has it.
        let created = store
            .execute_at(
                store.token(),
                &Request {
                    operation: OperationId::from_bytes([40; 16]),
                    store: StoreId::from_bytes([2; 16]),
                    expected_revision: None,
                    command: Command::CreateBookmark(CreateBookmark {
                        extra_panes: Vec::new(),
                        url: phi_core::bookmarks::creation::UrlInput::Serialized(
                            "https://b.test/".into(),
                        ),
                        title: Some("b".into()),
                        empty_title: EmptyTitle::Preserve,
                        secondary: None,
                        assets: [Some(LocalAsset::Encoded(vec![1, 2])), None],
                        destination: phi_core::bookmarks::movement::Destination {
                            owner: phi_core::bookmarks::movement::Owner {
                                profile: LocalProfileId::new("Default".into()).unwrap(),
                                space: SpaceRef::Default,
                            },
                            parent: phi_core::bookmarks::movement::Parent::UseRoot,
                        },
                        index: None,
                    }),
                },
                date(),
            )
            .unwrap();
        let Outcome::Created { ids, .. } = created else {
            panic!("{created:?}")
        };
        let names: BTreeMap<&str, String> = [
            ("a", "a".to_owned()),
            ("b", ids[0].as_str().to_owned()),
            ("pin-a", "pin-a".to_owned()),
            ("root", "root".to_owned()),
            ("missing", "missing".to_owned()),
        ]
        .into();
        let shown = |store: &Store<'_, '_>| -> CoreRows {
            names
                .iter()
                .filter(|(name, _)| **name != "missing")
                .map(|(name, id)| {
                    let image = store
                        .db
                        .query_row(
                            "SELECT bytes FROM tab_assets WHERE tab_id=? AND pane=0",
                            [id],
                            |r| r.get(0),
                        )
                        .optional()
                        .unwrap();
                    let date = store
                        .db
                        .query_row(
                            "SELECT revision,updated_at FROM tab_rows WHERE local_id=?",
                            [id],
                            |r| Ok((r.get(0)?, r.get(1)?)),
                        )
                        .unwrap();
                    ((*name).to_owned(), (image, date))
                })
                .collect()
        };
        let before = shown(&store);
        let write = |guid: &str, favicon: &str, only_if_missing: bool| ImageWrite {
            row: LocalTabId::new(names[guid].clone()).unwrap(),
            pane: 0,
            image: Some(LocalAsset::Encoded(base64(favicon))),
            only_if_missing,
            expected_url: None,
        };
        let writes: Vec<ImageWrite> = match input["write"].as_str().unwrap() {
            "single" => vec![write(
                input["guid"].as_str().unwrap(),
                input["favicon"].as_str().unwrap(),
                input["onlyIfMissing"].as_bool().unwrap(),
            )],
            "batch" => input["writes"]
                .as_array()
                .unwrap()
                .iter()
                .map(|w| {
                    write(
                        w["guid"].as_str().unwrap(),
                        w["favicon"].as_str().unwrap(),
                        false,
                    )
                })
                .collect(),
            // Differs on purpose: the core has no `pinnedOnly`. Legacy left
            // the bookmark alone, and the host does not write it.
            "pinned" => {
                assert!(legacy.values().all(|(_, moved)| !moved), "{label}");
                assert_eq!(legacy["a"].0, None, "{label}");
                continue;
            }
            other => panic!("{other}"),
        };
        let written = store
            .set_row_images_at(store.token(), &writes, write_date())
            .unwrap();
        let after = shown(&store);
        for (name, (image, date)) in &after {
            let core: Shown = (image.clone(), *date != before[name].1);
            if label == "folder" && name == "root" {
                // Differs on purpose: legacy writes a folder's favicon; the
                // core refuses a folder.
                assert_eq!(legacy[name], (Some(vec![3]), true), "{label}");
                assert_eq!(core, (None, false), "{label}");
                assert_eq!(
                    written.outcomes,
                    [ImageOutcome::Refused(Rejection::NotFound)]
                );
                continue;
            }
            assert_eq!(core, legacy[name], "{label} {name}");
        }
        if label == "missing-row" {
            assert_eq!(
                written.outcomes,
                [ImageOutcome::Refused(Rejection::NotFound)]
            );
        }
    }
}
