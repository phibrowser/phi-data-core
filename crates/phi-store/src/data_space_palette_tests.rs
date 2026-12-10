//! Linked theme palettes (`spaceThemePalettes`) against the reviewed native
//! reference `compatibility/store/mac-theme-palettes.json`.
use super::*;
use crate::values::RawNumberValue;
use phi_core::{
    commands::{
        PaletteHarmony, SetSpacePresentation, SetSpaceTheme, SpacePresentation, SpaceTheme,
        ThemePalette, palette_hue, palette_unit,
    },
    numeric::{FiniteReal, RawNumber},
};
use space_theme::offline;

const PALETTE: [&str; 4] = [
    "palette.hue",
    "palette.saturation",
    "palette.brightness",
    "palette.harmony",
];
const SCALARS: [&str; 4] = [
    "pureTheme.slider",
    "saturation.overlayLight",
    "saturation.overlayDark",
    "saturation.windowBackgroundDark",
];
fn reference() -> serde_json::Value {
    serde_json::from_str(include_str!(
        "../../../compatibility/store/mac-theme-palettes.json"
    ))
    .unwrap()
}
fn bits(value: &serde_json::Value) -> f64 {
    f64::from_bits(u64::from_str_radix(value.as_str().unwrap(), 16).unwrap())
}
fn harmony(name: &str) -> PaletteHarmony {
    PaletteHarmony::parse(name).unwrap()
}
fn op(n: u16) -> OperationId {
    let mut b = [0x5a; 16];
    b[..2].copy_from_slice(&n.to_be_bytes());
    OperationId::from_bytes(b)
}
fn request(id: &str, value: SpacePresentation, n: u16) -> Request {
    Request {
        store: StoreId::from_bytes([2; 16]),
        operation: op(n),
        expected_revision: None,
        command: Command::SetSpacePresentation(SetSpacePresentation {
            id: LocalSpaceId::new(id.into()).unwrap(),
            value,
        }),
    }
}
fn palette(hue: f64, saturation: f64, brightness: f64, h: PaletteHarmony) -> SpacePresentation {
    let r = |v| FiniteReal::new(v).unwrap();
    SpacePresentation::ThemePalette(ThemePalette {
        hue: r(hue),
        saturation: r(saturation),
        brightness: r(brightness),
        harmony: h,
    })
}
fn scalar(kind: &str, value: f64) -> SpacePresentation {
    let value = FiniteReal::new(value).unwrap();
    match kind {
        "slider" => SpacePresentation::PureThemeSlider(value),
        "light" => SpacePresentation::OverlayLightSaturation(value),
        _ => SpacePresentation::OverlayDarkSaturation(value),
    }
}
fn theme(id: &str, theme: Option<&str>, color: &str, n: u16) -> Request {
    Request {
        store: StoreId::from_bytes([2; 16]),
        operation: op(n),
        expected_revision: None,
        command: Command::SetSpaceTheme(SetSpaceTheme {
            id: LocalSpaceId::new(id.into()).unwrap(),
            theme: theme.map_or(SpaceTheme::FollowGlobal, |t| SpaceTheme::Pinned {
                theme: t.into(),
                resolved_color_hex: color.into(),
            }),
            keep_palette: false,
        }),
    }
}
/// The stored palette as (hue, saturation, brightness, harmony), binary64 rows only.
fn stored(db: &Connection, id: &str) -> Option<(f64, f64, f64, String)> {
    let n = |key: &str| {
        db.query_row(
            "SELECT raw_number FROM space_preferences WHERE space_id=? AND key=? AND text_value IS NULL",
            params![id, key],
            |r| r.get::<_, RawNumberValue>(0),
        )
        .optional()
        .unwrap()
        .map(|v| match v.0 {
            RawNumber::Binary64(b) => f64::from_bits(b),
            other => panic!("{other:?}"),
        })
    };
    let h: Option<String> = db
        .query_row(
            "SELECT text_value FROM space_preferences WHERE space_id=? AND key='palette.harmony' AND raw_number IS NULL",
            [id],
            |r| r.get(0),
        )
        .optional()
        .unwrap();
    match (n(PALETTE[0]), n(PALETTE[1]), n(PALETTE[2]), h) {
        (None, None, None, None) => None,
        (Some(a), Some(b), Some(c), Some(d)) => Some((a, b, c, d)),
        other => panic!("partial palette {other:?}"),
    }
}
fn scalars(db: &Connection, id: &str) -> Vec<Option<RawNumber>> {
    SCALARS
        .iter()
        .map(|key| {
            db.query_row(
                "SELECT raw_number FROM space_preferences WHERE space_id=? AND key=?",
                params![id, key],
                |r| r.get::<_, RawNumberValue>(0),
            )
            .optional()
            .unwrap()
            .map(|v| v.0)
        })
        .collect()
}
fn seed_scalars(store: &mut Store<'_, '_>, id: &str) {
    store.commit_lifecycle(|db| {
        for (key, value) in SCALARS.into_iter().zip([25.0, 0.25, 0.5, 0.6]) {
            db.execute("INSERT INTO space_preferences(space_id,key,raw_number) VALUES(?,?,?) ON CONFLICT(space_id,key) DO UPDATE SET raw_number=excluded.raw_number",params![id,key,RawNumberValue(RawNumber::Binary64(f64::to_bits(value)))])?;
        }
        Ok(())
    }).unwrap();
}
fn local_state(db: &Connection) -> Vec<Vec<u8>> {
    let mut stmt = db
        .prepare("SELECT local_id||':'||quote(intent)||':'||quote(projection_seed) FROM space_local_state ORDER BY local_id")
        .unwrap();
    stmt.query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .map(|r| r.unwrap().into_bytes())
        .collect()
}
fn stable(db: &Connection, id: &str) -> (String, TimestampValue, TimestampValue) {
    db.query_row(
        "SELECT color_hex,created_at,updated_at FROM spaces WHERE local_id=?",
        [id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )
    .unwrap()
}
fn assert_palette(
    actual: Option<(f64, f64, f64, String)>,
    expected: &serde_json::Value,
    ctx: &str,
) {
    let (hue, saturation, brightness, h) = actual.unwrap_or_else(|| panic!("{ctx}: no palette"));
    assert_eq!(
        hue.to_bits(),
        bits(&expected["hue"]).to_bits(),
        "{ctx}: hue"
    );
    assert_eq!(
        saturation.to_bits(),
        bits(&expected["saturation"]).to_bits(),
        "{ctx}: saturation"
    );
    assert_eq!(
        brightness.to_bits(),
        bits(&expected["brightness"]).to_bits(),
        "{ctx}: brightness"
    );
    assert_eq!(h, expected["harmony"].as_str().unwrap(), "{ctx}: harmony");
}

#[test]
fn space_palette_reference_provenance_and_normalization_match_reviewed_native_construction() {
    let r = reference();
    assert_eq!(r["format"], 1);
    assert_eq!(
        r["source_revision"],
        "461fd42daf4496597c0fad5d9dc03ecda4678685"
    );
    assert_eq!(r["construct"].as_array().unwrap().len(), 54);
    let f = offline();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let clock = store.control.state().unwrap().high_water;
    let (mut finite, mut nonfinite) = (0, 0);
    for (n, case) in r["construct"].as_array().unwrap().iter().enumerate() {
        let input = bits(&case["input"]);
        let out = &case["output"];
        let Some(h) = case["harmony"].as_str() else {
            // Native Harmony(colorCount:) is the decode fallback the M6 import uses.
            let count = case["colorCount"].as_i64().unwrap();
            assert_eq!(
                PaletteHarmony::from_mac_color_count(count).as_str(),
                out["harmony"].as_str().unwrap(),
                "colorCount {count}"
            );
            continue;
        };
        // The pure normalization is native wrappedHue/unit, nonfinite included.
        assert_eq!(palette_hue(input).to_bits(), bits(&out["hue"]).to_bits());
        assert_eq!(
            palette_unit(input).to_bits(),
            bits(&out["saturation"]).to_bits()
        );
        assert_eq!(
            palette_unit(input).to_bits(),
            bits(&out["brightness"]).to_bits()
        );
        if !input.is_finite() {
            // New nonfinite command input is refused at the typed boundary.
            assert!(FiniteReal::new(input).is_err());
            nonfinite += 1;
            continue;
        }
        store
            .execute_at(
                store.token(),
                &request(
                    "ordinary",
                    palette(input, input, input, harmony(h)),
                    n as u16,
                ),
                date(),
            )
            .unwrap();
        assert_palette(
            stored(&store.db, "ordinary"),
            out,
            &format!("construct {n}"),
        );
        finite += 1;
    }
    assert_eq!((finite, nonfinite), (36, 12));
    // No logical edit clock, intent or seed for a local preference.
    assert_eq!(store.control.state().unwrap().high_water, clock);
    assert!(local_state(&store.db).is_empty());
    drop(store);
    drop(Store::open(&mut control, &f.path).unwrap());
}

/// The M6 import derivation, stated against the reviewed native decoder: a
/// missing required member or a mistyped one empties the whole native map.
type Derived = (f64, f64, f64, PaletteHarmony);
fn derive(entry: &serde_json::Value) -> Option<Derived> {
    let version = match entry.get("version") {
        None => 1,
        Some(v) => v.as_i64()?,
    };
    let count = entry.get("colorCount")?.as_i64()?;
    let h = match entry.get("harmony") {
        None => None,
        Some(v) => Some(v.as_str()?),
    };
    let h = h
        .and_then(PaletteHarmony::parse)
        .unwrap_or_else(|| PaletteHarmony::from_mac_color_count(count));
    let hue = entry.get("hue")?.as_f64()?;
    let saturation = entry.get("saturation")?.as_f64()?;
    let brightness = if version < 2 {
        1.0
    } else {
        entry.get("brightness")?.as_f64()?
    };
    Some((
        palette_hue(hue),
        palette_unit(saturation),
        palette_unit(brightness),
        h,
    ))
}
#[test]
fn space_palette_import_rules_match_reviewed_native_decoder_and_encoding() {
    let r = reference();
    let cases = r["decode"].as_array().unwrap();
    assert_eq!(cases.len(), 17);
    let mut empty = 0;
    for case in cases {
        let blob: serde_json::Value = serde_json::from_str(case["blob"].as_str().unwrap()).unwrap();
        let out = case["output"].as_object().unwrap();
        let derived: Option<Vec<(String, Derived)>> = blob.as_object().and_then(|m| {
            m.iter()
                .map(|(k, v)| derive(v).map(|d| (k.clone(), d)))
                .collect()
        });
        match derived {
            Some(entries) if !out.is_empty() || entries.is_empty() => {
                assert_eq!(entries.len(), out.len(), "{blob}");
                for (key, (hue, saturation, brightness, h)) in entries {
                    let e = &out[&key];
                    assert_eq!(hue.to_bits(), bits(&e["hue"]).to_bits(), "{blob}");
                    assert_eq!(saturation.to_bits(), bits(&e["saturation"]).to_bits());
                    assert_eq!(brightness.to_bits(), bits(&e["brightness"]).to_bits());
                    assert_eq!(h.as_str(), e["harmony"].as_str().unwrap(), "{blob}");
                }
                if out.is_empty() {
                    empty += 1;
                }
            }
            _ => {
                assert!(out.is_empty(), "{blob}");
                empty += 1;
            }
        }
    }
    assert_eq!(empty, 5);
    // Native writes version 3 plus a derived colorCount; neither is stored by Rust.
    let json = &r["encode"]["json"]["a"];
    let mut keys: Vec<_> = json.as_object().unwrap().keys().cloned().collect();
    keys.sort();
    assert_eq!(
        keys,
        [
            "brightness",
            "colorCount",
            "harmony",
            "hue",
            "saturation",
            "version"
        ]
    );
    assert_eq!(
        (json["version"].as_i64(), json["colorCount"].as_i64()),
        (Some(3), Some(2))
    );
    assert_eq!(r["encode"]["stored"], true);
}

#[test]
fn space_palette_redirects_slider_and_saturation_like_native_but_keeps_harmony() {
    let r = reference();
    let cases = r["redirect"].as_array().unwrap();
    assert_eq!(cases.len(), 88);
    let f = offline();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let clock = store.control.state().unwrap().high_water;
    let before = stable(&store.db, "ordinary");
    let mut differences = 0;
    for (n, case) in cases.iter().enumerate() {
        let kind = case["kind"].as_str().unwrap();
        let h = harmony(case["harmony"].as_str().unwrap());
        let input = bits(&case["input"]);
        let out = &case["output"];
        seed_scalars(&mut store, "ordinary");
        store
            .execute_at(
                store.token(),
                &request("ordinary", palette(0.3, 0.5, 0.6, h), 1000 + 2 * n as u16),
                date(),
            )
            .unwrap();
        let seeded = scalars(&store.db, "ordinary");
        let result = store
            .execute_at(
                store.token(),
                &request("ordinary", scalar(kind, input), 1001 + 2 * n as u16),
                date(),
            )
            .unwrap();
        let expected = &out["palettes"]["target"];
        let ctx = format!("{kind}/{h:?}/{input}");
        let mut native = expected.clone();
        if h == PaletteHarmony::Analogous && kind != "slider" {
            // Documented difference: native rebuilds through colorCount and turns
            // analogous into complementary; Rust keeps the user's harmony.
            assert_eq!(expected["harmony"], "complementary", "{ctx}");
            native["harmony"] = "analogous".into();
            differences += 1;
        }
        assert_palette(stored(&store.db, "ordinary"), &native, &ctx);
        // Slider and saturation rows are untouched while a palette exists.
        assert_eq!(scalars(&store.db, "ordinary"), seeded, "{ctx}");
        assert_eq!(out["sliders"]["target"], "4039000000000000");
        let palette_changed = ["hue", "saturation", "brightness"].iter().any(|k| {
            expected[k]
                != serde_json::json!(format!(
                    "{:x}",
                    match *k {
                        "hue" => 0.3f64,
                        "saturation" => 0.5,
                        _ => 0.6,
                    }
                    .to_bits()
                ))
        });
        assert_eq!(
            matches!(result, Outcome::Changed(_)),
            palette_changed,
            "{ctx}"
        );
        if !(h == PaletteHarmony::Analogous && kind != "slider") {
            // Native writes (and notifies) exactly when the palette changed.
            assert_eq!(
                out["events"].as_array().unwrap().is_empty(),
                !palette_changed,
                "{ctx}"
            );
        }
        // Reset to the base palette for the next case.
        store
            .commit_lifecycle(|db| {
                for key in PALETTE {
                    db.execute(
                        "DELETE FROM space_preferences WHERE space_id='ordinary' AND key=?",
                        [key],
                    )?;
                }
                Ok(())
            })
            .unwrap();
    }
    assert_eq!(differences, 14);
    assert_eq!(stable(&store.db, "ordinary"), before);
    assert_eq!(store.control.state().unwrap().high_water, clock);
    assert!(local_state(&store.db).is_empty());
}

#[test]
fn space_palette_set_lifecycle_and_theme_clear_match_native_and_stay_local() {
    let r = reference();
    let lifecycle: std::collections::BTreeMap<_, _> = r["lifecycle"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| (c["kind"].as_str().unwrap().to_string(), &c["output"]))
        .collect();
    let base = || palette(0.3, 0.5, 0.6, PaletteHarmony::Analogous);
    for (n, (kind, command)) in [
        (
            "set-equal",
            Some(palette(1.3, 0.5, 0.6, PaletteHarmony::Analogous)),
        ),
        (
            "set-changed",
            Some(palette(0.3, 0.5, 0.6, PaletteHarmony::Single)),
        ),
        ("theme-same", None),
        ("theme-other", None),
        ("theme-none", None),
    ]
    .into_iter()
    .enumerate()
    {
        let f = offline();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        // The Space already pins `night` with its resolved color.
        store
            .execute_at(
                store.token(),
                &theme("ordinary", Some("night"), "before", 1),
                date(),
            )
            .unwrap();
        store
            .execute_at(store.token(), &request("ordinary", base(), 2), date())
            .unwrap();
        store
            .execute_at(store.token(), &request("default-space", base(), 3), date())
            .unwrap();
        let intents = local_state(&store.db);
        let clock = store.control.state().unwrap().high_water;
        let before = stable(&store.db, "ordinary");
        let out = lifecycle[kind];
        let request = match (kind, command) {
            (_, Some(c)) => request("ordinary", c, 10 + n as u16),
            ("theme-same", _) => theme("ordinary", Some("night"), "before", 10),
            ("theme-other", _) => theme("ordinary", Some("day"), "before", 10),
            _ => theme("ordinary", None, "before", 10),
        };
        let receipt = store.execute_at(store.token(), &request, date()).unwrap();
        assert!(matches!(receipt, Outcome::Changed(_)), "{kind}");
        assert_eq!(
            store.execute_at(store.token(), &request, date()).unwrap(),
            receipt
        );
        match out["palettes"].get("target") {
            Some(expected) => assert_palette(stored(&store.db, "ordinary"), expected, kind),
            None => assert_eq!(stored(&store.db, "ordinary"), None, "{kind}"),
        }
        // Other Spaces keep their palette.
        assert!(stored(&store.db, "default-space").is_some());
        assert!(out["palettes"].get("unrelated").is_some());
        if !matches!(kind, "theme-other" | "theme-none") {
            // A palette set or a palette-only clear (re-picking the same theme)
            // is local: no stamp, intent, seed, content date or color change.
            // Another theme or follow-global also changes the synced theme.
            assert_eq!(store.control.state().unwrap().high_water, clock, "{kind}");
            assert_eq!(local_state(&store.db), intents, "{kind}");
            assert_eq!(stable(&store.db, "ordinary").0, before.0, "{kind}");
        }
        drop(store);
        drop(Store::open(&mut control, &f.path).unwrap());
    }
    // Without a palette the same-theme command remains a no-op.
    let f = offline();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    store
        .execute_at(
            store.token(),
            &theme("ordinary", Some("night"), "before", 1),
            date(),
        )
        .unwrap();
    assert!(matches!(
        store
            .execute_at(
                store.token(),
                &theme("ordinary", Some("night"), "before", 2),
                date()
            )
            .unwrap(),
        Outcome::Unchanged(_)
    ));
    // Native keeps the palette when a remote theme lands and clears it with the Space.
    assert!(
        lifecycle["remote-theme"]["palettes"]
            .get("target")
            .is_some()
    );
    assert!(lifecycle["clear"]["palettes"].get("target").is_none());
}

/// A seeded preference row: key, text value, binary64 value.
type Row = (&'static str, Option<&'static str>, Option<f64>);
#[test]
fn space_palette_partial_or_mistyped_rows_are_never_interpreted() {
    let seeds: [&[Row]; 4] = [
        &[("palette.hue", None, Some(0.5))],
        &[
            ("palette.hue", None, Some(0.5)),
            ("palette.saturation", None, Some(0.5)),
            ("palette.brightness", None, Some(0.5)),
            ("palette.harmony", None, Some(1.0)),
        ],
        &[
            ("palette.hue", None, Some(0.5)),
            ("palette.saturation", None, Some(0.5)),
            ("palette.brightness", None, Some(0.5)),
            ("palette.harmony", Some("triadic"), None),
        ],
        &[
            ("palette.hue", Some("0.5"), None),
            ("palette.saturation", None, Some(0.5)),
            ("palette.brightness", None, Some(0.5)),
            ("palette.harmony", Some("single"), None),
        ],
    ];
    for seed in seeds {
        let f = offline();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        store
            .commit_lifecycle(|db| {
                for (key, text, number) in seed {
                    db.execute(
                        "INSERT INTO space_preferences VALUES('ordinary',?,?,?)",
                        params![
                            key,
                            text,
                            number.map(|v| RawNumberValue(RawNumber::Binary64(v.to_bits())))
                        ],
                    )?;
                }
                Ok(())
            })
            .unwrap();
        let before = f.scan();
        for (n, request) in [
            request(
                "ordinary",
                palette(0.1, 0.2, 0.3, PaletteHarmony::Single),
                1,
            ),
            request("ordinary", scalar("slider", 40.0), 2),
            request("ordinary", scalar("dark", 0.4), 3),
            theme("ordinary", Some("night"), "before", 4),
        ]
        .iter()
        .enumerate()
        {
            assert!(
                matches!(
                    store.execute_at(store.token(), request, date()),
                    Err(Error::UnsupportedState)
                ),
                "{n}"
            );
        }
        assert_eq!(f.scan(), before);
    }
}

#[test]
fn space_palette_writes_and_theme_clear_roll_back_at_every_fault() {
    for failure in [
        Failure::SpacePresentation(0),
        Failure::SpacePresentation(1),
        Failure::SpacePresentation(2),
        Failure::SpacePresentation(3),
        Failure::Row,
        Failure::Sequence,
        Failure::Receipt,
        Failure::Commit,
    ] {
        let f = offline();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let before = f.scan();
        let c = request(
            "ordinary",
            palette(0.25, 0.5, 0.75, PaletteHarmony::SplitComplementary),
            1,
        );
        store.failure = Some(failure);
        assert!(store.execute_at(store.token(), &c, date()).is_err());
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        if failure == Failure::Commit {
            assert!(stored(&store.db, "ordinary").is_some());
        } else {
            assert_eq!(stored(&store.db, "ordinary"), None);
            assert_eq!(f.scan(), before);
        }
        let result = store.execute_at(store.token(), &c, date()).unwrap();
        assert!(matches!(result, Outcome::Changed(_)));
        assert_eq!(store.execute_at(store.token(), &c, date()).unwrap(), result);
        assert_eq!(
            stored(&store.db, "ordinary"),
            Some((0.25, 0.5, 0.75, "splitComplementary".into()))
        );
        if matches!(failure, Failure::SpacePresentation(_)) {
            continue;
        }
        // The palette-only clear of SetSpaceTheme rolls back as one transaction.
        let before = f.scan();
        let clear = theme("ordinary", None, "before", 2);
        store.failure = Some(failure);
        assert!(store.execute_at(store.token(), &clear, date()).is_err());
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        if failure == Failure::Commit {
            assert_eq!(stored(&store.db, "ordinary"), None);
        } else {
            assert!(stored(&store.db, "ordinary").is_some());
            assert_eq!(f.scan(), before);
        }
        assert!(matches!(
            store.execute_at(store.token(), &clear, date()).unwrap(),
            Outcome::Changed(_)
        ));
        assert_eq!(stored(&store.db, "ordinary"), None);
    }
    // A real SQL abort on the last member leaves no partial set.
    let f = offline();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let before = f.scan();
    store.db.execute_batch("CREATE TEMP TRIGGER reject_harmony BEFORE INSERT ON space_preferences WHEN NEW.key='palette.harmony' BEGIN SELECT RAISE(ABORT,'harmony fault'); END").unwrap();
    assert!(
        store
            .execute_at(
                store.token(),
                &request(
                    "ordinary",
                    palette(0.25, 0.5, 0.75, PaletteHarmony::Single),
                    1
                ),
                date()
            )
            .is_err()
    );
    assert_eq!(f.scan(), before);
}

#[test]
fn imported_palette_is_restored_once_and_later_edits_survive_remount() {
    let f = offline();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let compact = palette(0.56, 1.0, 1.0, PaletteHarmony::Single);
    for (n, id) in ["ordinary", "default-space"].iter().enumerate() {
        store
            .execute_at(
                store.token(),
                &request(id, compact.clone(), n as u16),
                date(),
            )
            .unwrap();
    }
    // A v0.3 import with one untouched Space and one already edited by the user.
    store
        .commit_lifecycle(|db| {
            db.execute(
                "UPDATE store_meta SET imported_manifest_digest=zeroblob(32)",
                [],
            )?;
            db.execute("UPDATE spaces SET revision=1 WHERE local_id='ordinary'", [])?;
            Ok(())
        })
        .unwrap();
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    let json = crate::data::space_presentation::mac_json(&store.db, "ordinary")
        .unwrap()
        .unwrap();
    let recovered: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(
        recovered,
        serde_json::json!({"version":3,"colorCount":1,"hue":0.56,"saturation":1.0,"brightness":1.0,"harmony":"single"})
    );
    assert_eq!(
        crate::data::space_presentation::mac_json(&store.db, "default-space").unwrap(),
        None
    );
    let revision = store.revision(store.token()).unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(store.revision(store.token()).unwrap(), revision);
    let SpacePresentation::ThemePalette(fields) = compact.clone() else {
        unreachable!()
    };
    let edited = r#"{"version":7,"hue":0.56,"saturation":1,"brightness":1,"harmony":"single","colorCount":1,"opacity":0.81}"#;
    store
        .execute_at(
            store.token(),
            &request(
                "ordinary",
                SpacePresentation::MacPalette(fields, edited.into()),
                3,
            ),
            date(),
        )
        .unwrap();
    drop(store);
    let mut store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        crate::data::space_presentation::mac_json(&store.db, "ordinary")
            .unwrap()
            .as_deref(),
        Some(edited)
    );
    store
        .execute_at(store.token(), &request("ordinary", compact, 4), date())
        .unwrap();
    drop(store);
    let store = Store::open(&mut control, &f.path).unwrap();
    assert_eq!(
        crate::data::space_presentation::mac_json(&store.db, "ordinary").unwrap(),
        None
    );
}

#[test]
fn space_palette_owner_gates_match_other_presentation_inputs() {
    for mode in ["missing", "private", "hidden", "unavailable"] {
        let f = offline();
        let db = f.connection();
        let id = match mode {
            "private" => {
                db.execute("UPDATE spaces SET local_id='space.incognito.fixture' WHERE local_id='ordinary'", []).unwrap();
                db.execute("UPDATE space_preferences SET space_id='space.incognito.fixture' WHERE space_id='ordinary'", []).unwrap();
                "space.incognito.fixture"
            }
            "missing" => "missing",
            _ => "ordinary",
        };
        if mode == "hidden" {
            db.execute(
                "UPDATE spaces SET visibility=1 WHERE local_id='ordinary'",
                [],
            )
            .unwrap();
        }
        if mode == "unavailable" {
            db.execute(
                "UPDATE profiles SET availability=1 WHERE local_id='Default'",
                [],
            )
            .unwrap();
        }
        drop(db);
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert!(matches!(
            store
                .execute_at(
                    store.token(),
                    &request(id, palette(0.5, 0.5, 0.5, PaletteHarmony::Single), 1),
                    date()
                )
                .unwrap(),
            Outcome::Rejected { .. }
        ));
        assert_eq!(stored(&store.db, id), None);
    }
}

#[test]
fn space_palette_does_not_publish_and_survives_remote_theme_landing_and_account_cleanup() {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = paired(&mut store);
    let (initial, _) = setup(&mut store, &private, &proof, false, 1);
    let a = issue(&mut store, &initial, &private, 179);
    let j = retained(&store, 179);
    let mut remote = PhiEntity::decode(
        j.artifact.record().entries[0]
            .snapshot
            .projection
            .as_ref()
            .unwrap(),
    )
    .unwrap();
    complete(&mut store, a, &results(&j, 1, 3));
    let Some(EntityKind::Space(s)) = &mut remote.kind else {
        panic!()
    };
    // A remote theme for the Space lands while the local palette exists.
    s.theme_id = Some(SettingValue::string("remote-theme", 30));
    let id = space_theme::local(&store);
    let clock = store.control.state().unwrap().high_water;
    store
        .execute_at(
            store.token(),
            &request(&id, palette(0.3, 0.5, 0.6, PaletteHarmony::Analogous), 1),
            date(),
        )
        .unwrap();
    store
        .execute_at(
            store.token(),
            &request(&id, scalar("slider", 40.25), 2),
            date(),
        )
        .unwrap();
    assert_eq!(store.control.state().unwrap().high_water, clock);
    let h = begin(&mut store, &private, &proof);
    finish(
        &mut store,
        &h,
        &private,
        &page(b"palette-remote", false, &[arrival(4, &remote.encode())]),
    )
    .unwrap();
    settle_initial_settings(&mut store, &h, &private);
    assert!(matches!(
        store
            .prepare_sync_next(
                store.token(),
                &h,
                OperationId::from_bytes([180; 16]),
                &private
            )
            .unwrap(),
        Preparation::NoChange
    ));
    assert_eq!(
        store
            .db
            .query_row(
                "SELECT text_value FROM space_preferences WHERE space_id=? AND key='theme'",
                [&id],
                |r| r.get::<_, String>(0)
            )
            .unwrap(),
        "remote-theme"
    );
    let landed = Some((
        0.3,
        0.5,
        palette_unit(1.0 - 40.25 / 100.0),
        "analogous".to_string(),
    ));
    assert_eq!(stored(&store.db, &id), landed);
    let op = OperationId::from_bytes([233; 16]);
    store
        .stage_sync_cleanup(
            store.token(),
            op,
            OperationId::from_bytes([191; 16]),
            cleanup::Mode::Reconfigure,
        )
        .unwrap();
    cleanup_tests::quiesce(&mut store, op);
    store.retire_local_sync_metadata(store.token(), op).unwrap();
    assert_eq!(stored(&store.db, &id), landed);
    drop(store);
    drop(Store::open(&mut control, &f.path).unwrap());
}

/// `SetSpaceTheme` that the host sends by itself (`keep_palette`, ABI 1.66).
fn kept(id: &str, theme_id: Option<&str>, color: &str, n: u16) -> Request {
    let mut request = theme(id, theme_id, color, n);
    let Command::SetSpaceTheme(c) = &mut request.command else {
        unreachable!()
    };
    c.keep_palette = true;
    request
}
/// Every preference row of the Space but its theme, byte for byte.
fn kept_rows(db: &Connection, id: &str) -> Vec<String> {
    let mut stmt = db
        .prepare("SELECT key||':'||quote(text_value)||':'||quote(raw_number) FROM space_preferences WHERE space_id=? AND key<>'theme' ORDER BY key")
        .unwrap();
    stmt.query_map([id], |r| r.get::<_, String>(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}
fn theme_row(db: &Connection, id: &str) -> Option<String> {
    db.query_row(
        "SELECT text_value FROM space_preferences WHERE space_id=? AND key='theme'",
        [id],
        |r| r.get(0),
    )
    .optional()
    .unwrap()
}
fn read_appearance(store: &Store<'_, '_>, id: &str) -> read::Appearance {
    match store
        .read(store.token(), read::Family::Spaces)
        .unwrap()
        .content
    {
        read::Content::Spaces { strip, .. } => {
            strip
                .into_iter()
                .find(|space| space.id.as_str() == id)
                .unwrap()
                .appearance
        }
        other => panic!("{other:?}"),
    }
}
const MAC_TEXT: &str = r#"{"version":7,"hue":0.3,"saturation":0.5,"brightness":0.6,"harmony":"analogous","colorCount":3,"opacity":0.81}"#;
fn mac_palette() -> SpacePresentation {
    let SpacePresentation::ThemePalette(fields) = palette(0.3, 0.5, 0.6, PaletteHarmony::Analogous)
    else {
        unreachable!()
    };
    SpacePresentation::MacPalette(fields, MAC_TEXT.into())
}

#[test]
fn space_theme_that_keeps_the_palette_changes_only_theme_and_colour() {
    // The same commands with and without the flag: everything but the
    // palette rows ends the same, and only the flag keeps them.
    let mut ends = Vec::new();
    for keep in [true, false] {
        let f = offline();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        store
            .execute_at(
                store.token(),
                &request("ordinary", mac_palette(), 1),
                date(),
            )
            .unwrap();
        seed_scalars(&mut store, "ordinary");
        let rows = kept_rows(&store.db, "ordinary");
        assert!(rows.iter().any(|r| r.starts_with("palette.macJSON:")));
        let appearance = read_appearance(&store, "ordinary");
        assert_eq!(appearance.mac_palette_json.as_deref(), Some(MAC_TEXT));
        assert!(appearance.palette.is_some());
        let send = |store: &mut Store<'_, '_>, theme_id: Option<&str>, color: &str, n: u16| {
            let request = if keep {
                kept("ordinary", theme_id, color, n)
            } else {
                theme("ordinary", theme_id, color, n)
            };
            let outcome = store.execute_at(store.token(), &request, date()).unwrap();
            assert_eq!(
                store.execute_at(store.token(), &request, date()).unwrap(),
                outcome
            );
            outcome
        };
        // A pin with a new colour, then following the global theme.
        let pinned = send(&mut store, Some("night"), "#123456", 2);
        assert!(matches!(pinned, Outcome::Changed(_)));
        assert_eq!(theme_row(&store.db, "ordinary").as_deref(), Some("night"));
        assert_eq!(stable(&store.db, "ordinary").0, "#123456");
        if keep {
            assert_eq!(kept_rows(&store.db, "ordinary"), rows);
            let after = read_appearance(&store, "ordinary");
            assert_eq!(after.palette, appearance.palette);
            assert_eq!(after.mac_palette_json, appearance.mac_palette_json);
            assert_eq!(after.theme.as_deref(), Some("night"));
        } else {
            assert_eq!(stored(&store.db, "ordinary"), None);
            assert_eq!(
                crate::data::space_presentation::mac_json(&store.db, "ordinary").unwrap(),
                None
            );
        }
        let global = send(&mut store, None, "", 3);
        assert!(matches!(global, Outcome::Changed(_)));
        assert_eq!(theme_row(&store.db, "ordinary"), None);
        if keep {
            assert_eq!(kept_rows(&store.db, "ordinary"), rows);
        }
        drop(store);
        let store = Store::open(&mut control, &f.path).unwrap();
        if keep {
            assert_eq!(kept_rows(&store.db, "ordinary"), rows);
            assert_eq!(
                read_appearance(&store, "ordinary")
                    .mac_palette_json
                    .as_deref(),
                Some(MAC_TEXT)
            );
        }
        ends.push((
            stable(&store.db, "ordinary"),
            theme_row(&store.db, "ordinary"),
            local_state(&store.db),
            store.control.state().unwrap().high_water,
            store.revision(store.token()).unwrap(),
        ));
    }
    assert_eq!(ends[0], ends[1]);
}

#[test]
fn space_theme_that_keeps_the_palette_is_unchanged_when_theme_and_colour_are() {
    let f = offline();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    store
        .execute_at(
            store.token(),
            &kept("ordinary", Some("night"), "before", 1),
            date(),
        )
        .unwrap();
    store
        .execute_at(
            store.token(),
            &request("ordinary", mac_palette(), 2),
            date(),
        )
        .unwrap();
    let rows = kept_rows(&store.db, "ordinary");
    let revision = store.revision(store.token()).unwrap();
    // The palette does not make the same theme and colour a change.
    let same = kept("ordinary", Some("night"), "before", 3);
    assert!(matches!(
        store.execute_at(store.token(), &same, date()).unwrap(),
        Outcome::Unchanged(_)
    ));
    assert_eq!(store.revision(store.token()).unwrap(), revision);
    assert_eq!(kept_rows(&store.db, "ordinary"), rows);
    // The same operation without the flag is another command.
    assert!(matches!(
        store.execute_at(
            store.token(),
            &theme("ordinary", Some("night"), "before", 3),
            date()
        ),
        Err(Error::OperationIdConflict)
    ));
    // Without the flag the same state is a change: the palette goes.
    assert!(matches!(
        store
            .execute_at(
                store.token(),
                &theme("ordinary", Some("night"), "before", 4),
                date()
            )
            .unwrap(),
        Outcome::Changed(_)
    ));
    assert_eq!(stored(&store.db, "ordinary"), None);
    assert_eq!(
        crate::data::space_presentation::mac_json(&store.db, "ordinary").unwrap(),
        None
    );
    // A flagged operation replayed without the flag is refused, and the
    // other way round.
    let changed = kept("ordinary", Some("day"), "before", 5);
    let outcome = store.execute_at(store.token(), &changed, date()).unwrap();
    assert!(matches!(outcome, Outcome::Changed(_)));
    assert!(matches!(
        store.execute_at(
            store.token(),
            &theme("ordinary", Some("day"), "before", 5),
            date()
        ),
        Err(Error::OperationIdConflict)
    ));
    assert!(matches!(
        store.execute_at(
            store.token(),
            &kept("ordinary", Some("night"), "before", 4),
            date()
        ),
        Err(Error::OperationIdConflict)
    ));
    assert_eq!(
        store.execute_at(store.token(), &changed, date()).unwrap(),
        outcome
    );
}

#[test]
fn space_theme_without_a_palette_is_the_same_with_or_without_the_flag() {
    let mut ends = Vec::new();
    for keep in [true, false] {
        let f = offline();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        seed_scalars(&mut store, "ordinary");
        let mut outcomes = Vec::new();
        for (n, (theme_id, color)) in [
            (Some("night"), "before"),
            (Some("night"), "before"),
            (Some("night"), "#654321"),
            (None, ""),
            (None, ""),
        ]
        .into_iter()
        .enumerate()
        {
            let request = if keep {
                kept("ordinary", theme_id, color, n as u16 + 1)
            } else {
                theme("ordinary", theme_id, color, n as u16 + 1)
            };
            outcomes.push(
                match store.execute_at(store.token(), &request, date()).unwrap() {
                    Outcome::Changed(_) => "changed",
                    Outcome::Unchanged(_) => "unchanged",
                    other => panic!("{other:?}"),
                },
            );
        }
        assert_eq!(
            outcomes,
            ["changed", "unchanged", "changed", "changed", "unchanged"]
        );
        ends.push((
            kept_rows(&store.db, "ordinary"),
            stable(&store.db, "ordinary"),
            theme_row(&store.db, "ordinary"),
            local_state(&store.db),
            store.control.state().unwrap().high_water,
            store.revision(store.token()).unwrap(),
        ));
    }
    assert_eq!(ends[0], ends[1]);
}

#[test]
fn space_theme_that_keeps_the_palette_leaves_an_imported_palette_as_it_is() {
    for text_missing in [false, true] {
        let f = offline();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        store
            .execute_at(
                store.token(),
                &request(
                    "ordinary",
                    palette(0.56, 1.0, 1.0, PaletteHarmony::Single),
                    1,
                ),
                date(),
            )
            .unwrap();
        // An import with one untouched Space (the import's revision).
        store
            .commit_lifecycle(|db| {
                db.execute(
                    "UPDATE store_meta SET imported_manifest_digest=zeroblob(32)",
                    [],
                )?;
                db.execute(
                    "UPDATE spaces SET revision=? WHERE local_id='ordinary'",
                    [phi_core::legacy_import::BUILD_REVISION],
                )?;
                Ok(())
            })
            .unwrap();
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert!(
            crate::data::space_presentation::mac_json(&store.db, "ordinary")
                .unwrap()
                .is_some()
        );
        if text_missing {
            // A Space that the recovery left without the text.
            store
                .commit_lifecycle(|db| {
                    db.execute(
                        "DELETE FROM space_preferences WHERE space_id='ordinary' AND key='palette.macJSON'",
                        [],
                    )?;
                    Ok(())
                })
                .unwrap();
        }
        let rows = kept_rows(&store.db, "ordinary");
        assert!(stored(&store.db, "ordinary").is_some());
        assert!(matches!(
            store
                .execute_at(
                    store.token(),
                    &kept("ordinary", Some("night"), "#123456", 2),
                    date()
                )
                .unwrap(),
            Outcome::Changed(_)
        ));
        assert_eq!(kept_rows(&store.db, "ordinary"), rows);
        drop(store);
        // The pin changed the Space after the import, so a later mount leaves
        // its palette as the pin left it, with or without the text.
        let store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(kept_rows(&store.db, "ordinary"), rows);
        assert_eq!(
            crate::data::space_presentation::mac_json(&store.db, "ordinary")
                .unwrap()
                .is_some(),
            !text_missing
        );
    }
}
