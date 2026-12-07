//! The wire of the wider splits against the reviewed Mac revision `461fd42d`
//! (`fixtures/wide_split_wire.json`, recorded by
//! `scripts/check_wide_split_wire_reference.py` from the unchanged `PinKind` and
//! `BookmarkKind` bodies; never generated from this crate).
use phi_core::{
    merge, pin_identity,
    split_wire::{self, ExtraPane},
    wire::*,
};
use serde_json::Value;

fn fixture() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/wide_split_wire.json"
    );
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}
fn cases<'a>(fixture: &'a Value, name: &str) -> &'a Vec<Value> {
    fixture[name].as_array().unwrap()
}
fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn text_field(text: &Value) -> Option<SettingValue> {
    text.as_str().map(|t| SettingValue::string(t, 7))
}
fn strings(value: &Value) -> Vec<String> {
    value
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_owned())
        .collect()
}
fn panes(value: &Value) -> Vec<ExtraPane> {
    value
        .as_array()
        .unwrap()
        .iter()
        .map(|p| ExtraPane {
            url: p["url"].as_str().unwrap().to_owned(),
            title: p["title"].as_str().map(str::to_owned),
        })
        .collect()
}
/// Decoding and encoding a Mac entity (the kind's message, without the
/// envelope) reproduces its bytes exactly.
fn round_trip<T: Message>(bytes: &str) -> T {
    let raw = unhex(bytes);
    let entity = T::decode(&raw).unwrap();
    assert_eq!(hex(&entity.encode()), bytes);
    entity
}
fn pin_of(bytes: &str) -> PinTabEntity {
    round_trip(bytes)
}
fn bookmark_of(bytes: &str) -> BookmarkEntity {
    round_trip(bytes)
}

#[test]
fn the_reference_names_the_reviewed_revision_and_its_case_counts() {
    let f = fixture();
    assert_eq!(
        f["source_revision"],
        "461fd42daf4496597c0fad5d9dc03ecda4678685"
    );
    for (name, count) in [
        ("pane_codec", 10),
        ("pane_decode", 112),
        ("extra_codec", 8),
        ("extra_decode", 44),
        ("layouts", 10),
        ("pin_publications", 99),
        ("bookmark_publications", 54),
        ("pin_merges", 128),
        ("bookmark_merges", 128),
    ] {
        assert_eq!(cases(&f, name).len(), count, "{name}");
    }
}

#[test]
fn member_lists_encode_and_decode_as_the_mac_does() {
    let f = fixture();
    for case in cases(&f, "pane_codec") {
        let lineages: Vec<String> = strings(&case["lineages"])
            .iter()
            .map(|l| pin_identity::local_lineage_key(l))
            .collect();
        assert_eq!(
            split_wire::encode_pane_lineages(&lineages),
            case["text"].as_str().unwrap(),
            "{case}"
        );
    }
    for case in cases(&f, "pane_decode") {
        let pin = PinTabEntity {
            pin_uuid: case["own"].as_str().unwrap().into(),
            split_partner_uuid: Some(SettingValue::string(case["partner"].as_str().unwrap(), 1)),
            split_pane_uuids: text_field(&case["text"]),
            ..Default::default()
        };
        assert_eq!(
            split_wire::pane_lineages(&pin.split_pane_uuids),
            strings(&case["lineages"]),
            "{case}"
        );
        assert_eq!(
            split_wire::split_members(&pin),
            strings(&case["members"]),
            "{case}"
        );
        assert_eq!(
            split_wire::layout_anchor(&pin).as_deref(),
            case["anchor"].as_str(),
            "{case}"
        );
    }
}

#[test]
fn extra_panes_encode_decode_and_refuse_as_the_mac_does() {
    let f = fixture();
    for case in cases(&f, "extra_codec") {
        assert_eq!(
            split_wire::encode_extra_panes(&panes(&case["panes"])),
            case["text"].as_str().unwrap(),
            "{case}"
        );
    }
    for case in cases(&f, "extra_decode") {
        let bookmark = BookmarkEntity {
            bookmark_uuid: "bookmark".into(),
            is_folder: case["folder"].as_bool().unwrap(),
            split_extra_panes: text_field(&case["text"]),
            ..Default::default()
        };
        assert_eq!(
            split_wire::extra_panes(&bookmark.split_extra_panes),
            panes(&case["panes"]),
            "{case}"
        );
        assert_eq!(
            split_wire::refuses_extra_panes(&bookmark),
            case["refusal"] == "invalidURL",
            "{case}"
        );
        assert!(case["refusal"].is_null() || case["refusal"] == "invalidURL");
    }
}

#[test]
fn layouts_map_as_the_mac_does() {
    let f = fixture();
    // The first six record `wireSplitLayout(local)`, the last four
    // `localSplitLayout(wire)`.
    for (index, case) in cases(&f, "layouts").iter().enumerate() {
        let local = case["local"].as_str();
        let wire = case["wire"].as_str().unwrap();
        if index < 6 {
            assert_eq!(split_wire::wire_layout(local), wire, "{case}");
        } else {
            assert_eq!(split_wire::local_layout(wire), local, "{case}");
        }
    }
}

#[test]
fn every_publication_round_trips_through_the_codec() {
    let f = fixture();
    for case in cases(&f, "pin_publications") {
        pin_of(case["bytes"].as_str().unwrap());
        if let Some(base) = case["baseline_bytes"].as_str() {
            pin_of(base);
        }
    }
    for case in cases(&f, "bookmark_publications") {
        bookmark_of(case["bytes"].as_str().unwrap());
        if let Some(base) = case["baseline_bytes"].as_str() {
            bookmark_of(base);
        }
    }
}

#[test]
fn merges_follow_the_mac_per_field_presence_rule() {
    let f = fixture();
    for case in cases(&f, "pin_merges") {
        let local = pin_of(case["local_bytes"].as_str().unwrap());
        let remote = pin_of(case["remote_bytes"].as_str().unwrap());
        let merged = merge::pin(&local, &remote);
        assert_eq!(
            hex(&merged.encode()),
            case["merged"].as_str().unwrap(),
            "{case}"
        );
        assert_eq!(
            hex(&merge::pin(&remote, &local).encode()),
            case["swapped"].as_str().unwrap(),
            "{case}"
        );
        assert_eq!(
            hex(&merge::pin_content_signature(&merged)),
            case["signature"].as_str().unwrap(),
            "{case}"
        );
        assert_eq!(
            merge::pin_content_stamp(&merged).to_string(),
            case["content_stamp"].as_str().unwrap(),
            "{case}"
        );
    }
    for case in cases(&f, "bookmark_merges") {
        let local = bookmark_of(case["local_bytes"].as_str().unwrap());
        let remote = bookmark_of(case["remote_bytes"].as_str().unwrap());
        let merged = merge::bookmark(&local, &remote);
        assert_eq!(
            hex(&merged.encode()),
            case["merged"].as_str().unwrap(),
            "{case}"
        );
        assert_eq!(
            hex(&merge::bookmark(&remote, &local).encode()),
            case["swapped"].as_str().unwrap(),
            "{case}"
        );
        assert_eq!(
            hex(&merge::bookmark_content_signature(&merged)),
            case["signature"].as_str().unwrap(),
            "{case}"
        );
        assert_eq!(
            merge::bookmark_content_stamp(&merged).to_string(),
            case["content_stamp"].as_str().unwrap(),
            "{case}"
        );
    }
}
