//! Independent reference outputs from the shipped clients, never generated here.
use phi_core::{clock::*, merge, normalize, rank, wire::*};
use serde_json::Value;
use std::{collections::BTreeMap, path::PathBuf};

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../compatibility/vectors")
}
fn read(name: &str) -> Value {
    serde_json::from_slice(&std::fs::read(fixtures().join(format!("{name}.json"))).unwrap())
        .unwrap()
}
fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap()
}
fn number(v: &Value, key: &str) -> i64 {
    text(v, key).parse().unwrap()
}
fn unhex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
fn message<T: Message>(v: &Value, key: &str) -> T {
    let raw = unhex(text(v, key));
    let decoded = T::decode(&raw).unwrap();
    assert_eq!(
        decoded.encode(),
        raw,
        "non-identical input round trip: {key}"
    );
    decoded
}
fn check(name: &str, count: usize, run: impl Fn(&Value)) {
    let data = read(name);
    assert_eq!(data["family"], name);
    assert_eq!(data["format"], 1);
    let cases = data["cases"].as_array().unwrap();
    assert_eq!(cases.len(), count);
    for (i, case) in cases.iter().enumerate() {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(case)));
        assert!(
            result.is_ok(),
            "{name} case {i} failed (see original assertion)"
        );
    }
}
fn merged_bytes<T: Message>(v: &Value, merged: &T) {
    assert_eq!(
        merged.encode(),
        unhex(text(v, "merged")),
        "merged wire bytes"
    );
}
fn owned(v: &Value, signature: Vec<u8>, content: i64, location: i64) {
    owned_with_suffix(v, signature, &[], content, location);
}
/// Mac `461fd42d` appends the text of the two wider-split fields, separated by a
/// zero byte, to the Bookmark and Pin content signatures. The frozen producer
/// (`9ff12904`) predates them and its entities never carry them, so the current
/// signature is the frozen one followed by exactly that suffix: `[0]`. Its content
/// stamp is also the maximum over the two absent fields, whose stamp reads 0, so a
/// frozen negative content stamp reads 0 (recorded at `461fd42d` in
/// `wide_split_wire.json`).
fn owned_with_suffix(v: &Value, signature: Vec<u8>, suffix: &[u8], content: i64, location: i64) {
    let mut expected = unhex(text(v, "merged_content_signature"));
    expected.extend_from_slice(suffix);
    assert_eq!(signature, expected);
    let frozen = number(v, "merged_content_stamp");
    assert_eq!(
        content,
        if suffix.is_empty() {
            frozen
        } else {
            frozen.max(0)
        }
    );
    assert_eq!(location, number(v, "merged_location_stamp"));
}

#[test]
fn all_reference_families_are_accounted_for() {
    let counts: BTreeMap<String, usize> =
        serde_json::from_value(read("manifest")["families"].clone()).unwrap();
    let implemented = BTreeMap::from(
        [
            ("bookmarks_merge", 1000),
            ("client_tag_hash", 201),
            ("clock_functions", 600),
            ("clock_sequence", 300),
            ("lww_winner", 1000),
            ("pins_merge", 1000),
            ("rank_assign", 1000),
            ("rank_between", 1000),
            ("rank_is_legal", 714),
            ("settings_merge", 1000),
            ("spaces_merge", 1000),
            ("urlrule_normalized_host", 318),
            ("urlrule_normalized_path_prefix", 328),
            ("urlrules_merge", 1000),
        ]
        .map(|(s, n)| (s.to_owned(), n)),
    );
    assert_eq!(counts, implemented);
    assert_eq!(counts.values().sum::<usize>(), 10461);
}
#[test]
fn lww_winner() {
    check("lww_winner", 1000, |v| {
        let a = message::<SettingValue>(v, "a");
        let b = message::<SettingValue>(v, "b");
        assert_eq!(merge::lww(&a, &b).encode(), unhex(text(v, "winner")));
    });
}
#[test]
fn settings_merge() {
    check("settings_merge", 1000, |v| {
        merged_bytes(
            v,
            &merge::settings(&message(v, "local"), &message(v, "remote")),
        );
    });
}
#[test]
fn spaces_merge() {
    check("spaces_merge", 1000, |v| {
        let m = merge::space(&message(v, "local"), &message(v, "remote"));
        merged_bytes(v, &m);
        assert_eq!(
            merge::space_refuses(&m),
            v["merged_refuses"].as_bool().unwrap()
        );
    });
}
#[test]
fn bookmarks_merge() {
    check("bookmarks_merge", 1000, |v| {
        let m = merge::bookmark(&message(v, "local"), &message(v, "remote"));
        merged_bytes(v, &m);
        assert!(m.split_extra_panes.is_none() && m.split_layout.is_none());
        owned_with_suffix(
            v,
            merge::bookmark_content_signature(&m),
            &[0],
            merge::bookmark_content_stamp(&m),
            merge::bookmark_location_stamp(&m),
        );
    });
}
#[test]
fn pins_merge() {
    check("pins_merge", 1000, |v| {
        let m = merge::pin(&message(v, "local"), &message(v, "remote"));
        merged_bytes(v, &m);
        assert!(m.split_pane_uuids.is_none() && m.split_layout.is_none());
        owned_with_suffix(
            v,
            merge::pin_content_signature(&m),
            &[0],
            merge::pin_content_stamp(&m),
            merge::pin_location_stamp(&m),
        );
        assert_eq!(merge::pin_identity(&m), text(v, "merged_identity"));
    });
}
#[test]
fn urlrules_merge() {
    check("urlrules_merge", 1000, |v| {
        let m = merge::url_rule(&message(v, "local"), &message(v, "remote"));
        merged_bytes(v, &m);
        owned(
            v,
            merge::url_rule_content_signature(&m),
            merge::url_rule_content_stamp(&m),
            merge::url_rule_location_stamp(&m),
        );
    });
}
#[test]
fn client_tag_hash() {
    check("client_tag_hash", 201, |v| {
        assert_eq!(merge::client_tag_hash(text(v, "tag")), text(v, "hash"));
    });
}
#[test]
fn clock_functions() {
    check("clock_functions", 600, |v| {
        let (a, b) = (number(v, "a"), number(v, "b"));
        assert_eq!(edit_stamp(a, b), number(v, "edit_stamp"));
        assert_eq!(corrected(a, b), number(v, "corrected"));
        assert_eq!(
            wall_clock_correction(a, b),
            number(v, "wall_clock_correction")
        );
    });
}
#[test]
fn clock_sequence() {
    check("clock_sequence", 300, |v| {
        let mut clock = HybridClock::default();
        for step in v["steps"].as_array().unwrap() {
            match text(step, "op") {
                "init" => clock = HybridClock::new(number(step, "max_seen")),
                "observe" => clock.observe(number(step, "stamp_ms")),
                "stamp" => assert_eq!(clock.stamp(number(step, "wall_ms")), number(step, "out")),
                other => panic!("unrecognized operation {other}"),
            }
            assert_eq!(clock.max_seen(), number(step, "max_seen"));
        }
    });
}
#[test]
fn rank_between() {
    check("rank_between", 1000, |v| {
        assert_eq!(
            rank::between(v["lower"].as_str(), v["upper"].as_str()).unwrap(),
            text(v, "out")
        );
    });
}
#[test]
fn rank_is_legal() {
    check("rank_is_legal", 714, |v| {
        assert_eq!(
            rank::is_legal(text(v, "rank")),
            v["legal"].as_bool().unwrap()
        );
    });
}
#[test]
fn rank_assign() {
    check("rank_assign", 1000, |v| {
        let order: Vec<_> = v["order"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| rank::RankedItem {
                uuid: text(i, "uuid").to_owned(),
                rank: i["rank"].as_str().map(str::to_owned),
            })
            .collect();
        let expected: BTreeMap<String, String> =
            serde_json::from_value(v["assigned"].clone()).unwrap();
        assert_eq!(rank::assign(&order).unwrap(), expected);
    });
}
#[test]
fn normalized_host() {
    check("urlrule_normalized_host", 318, |v| {
        assert_eq!(normalize::host(text(v, "raw")), text(v, "out"));
    });
}
#[test]
fn normalized_path() {
    check("urlrule_normalized_path_prefix", 328, |v| {
        assert_eq!(
            normalize::path_prefix(v["raw"].as_str()).as_deref(),
            v["out"].as_str()
        );
    });
}
