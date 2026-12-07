//! Expected pairs and all merge bytes are outputs of the original Swift functions.
use phi_core::{
    bookmarks::adoption::{self, Input, Local},
    ids::{BookmarkUuid, LocalSpaceId, LocalTabId, SpaceUuid},
    legacy_stamp::{self, Clock, OwnedDates},
    timestamp::{LocalTimestamp, MillisecondRounding},
    wire::{BookmarkEntity, EntityKind, Message, PhiEntity, SettingValue, value},
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
fn local(s: &str) -> LocalTabId {
    LocalTabId::new(s.into()).unwrap()
}
fn identity(s: &str) -> BookmarkUuid {
    BookmarkUuid::new(s.into()).unwrap()
}
fn space(s: &str) -> LocalSpaceId {
    LocalSpaceId::new(s.into()).unwrap()
}
fn account(s: &str) -> SpaceUuid {
    SpaceUuid::new(s.into()).unwrap()
}
fn hex(s: &str) -> Vec<u8> {
    s.as_bytes()
        .chunks_exact(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect()
}
fn date(ms: i64) -> LocalTimestamp {
    LocalTimestamp::from_apple_reference_bits((ms as f64 / 1000.0 - 978_307_200.0).to_bits())
        .unwrap()
}
fn payload(v: &Value) -> Vec<u8> {
    let field = |name: &str, stamp: &str| {
        let mut out = SettingValue::string(v[name].as_str().unwrap(), v[stamp].as_i64().unwrap());
        if let Some(marker) = v["fields"][name].as_u64().filter(|v| *v != 0) {
            out.unknown = vec![0xa0, 6, marker as u8];
        }
        Some(out)
    };
    PhiEntity {
        kind: Some(EntityKind::Bookmark(BookmarkEntity {
            bookmark_uuid: v["identity"].as_str().unwrap().into(),
            is_folder: v["folder"].as_bool().unwrap(),
            space_uuid: field("owner", "owner_stamp"),
            parent_uuid: field("parent", "parent_stamp"),
            rank: field("rank", "rank_stamp"),
            title: field("title", "title_stamp"),
            url: field("url", "url_stamp"),
            secondary_url: field("secondary_url", "secondary_url_stamp"),
            secondary_title: field("secondary_title", "secondary_title_stamp"),
            source: v["source"].as_i64().unwrap() as i32,
            created_at_ms: v["created"].as_i64().unwrap(),
            split_extra_panes: None,
            split_layout: None,
            unknown: if v["unknown"].as_u64().unwrap() == 0 {
                vec![]
            } else {
                vec![0xa0, 6, v["unknown"].as_u64().unwrap() as u8]
            },
        })),
        unknown: vec![],
    }
    .encode()
}
fn input(v: &Value) -> Input {
    Input {
        locals: v["rows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                let created = date(r["created"].as_i64().unwrap());
                // Native dates are explicit attributable-legacy input. The adoption
                // kernel receives the resulting accepted stamp, never a wall clock.
                let stamped = legacy_stamp::bookmark(
                    &BookmarkEntity::default(),
                    None,
                    OwnedDates {
                        created,
                        content: r["content"].as_i64().map(date),
                    },
                    None,
                    "",
                    Clock {
                        now: 0,
                        high_water: 0,
                        wall_offset: v["offset"].as_i64().unwrap(),
                    },
                )
                .unwrap();
                Local {
                    id: local(r["id"].as_str().unwrap()),
                    identity: r["identity"].as_str().map(identity),
                    adoptable: true,
                    space: space(r["space"].as_str().unwrap()),
                    parent: r["parent"].as_str().map(local),
                    index: r["index"].as_i64().unwrap(),
                    folder: r["folder"].as_bool().unwrap(),
                    title: r["title"].as_str().unwrap().into(),
                    url: r["url"].as_str().unwrap().into(),
                    secondary_url: r["secondary_url"].as_str().map(str::to_owned),
                    secondary_title: r["secondary_title"].as_str().map(str::to_owned),
                    source: r["source"].as_i64().unwrap() as i32,
                    created_at_ms: created
                        .to_wire_milliseconds(MillisecondRounding::NearestTiesAwayFromZero)
                        .unwrap(),
                    content_stamp: Some(value(&stamped.title).updated_at_ms),
                }
            })
            .collect(),
        arrivals: v["arrivals"]
            .as_array()
            .unwrap()
            .iter()
            .map(payload)
            .collect(),
        owners: v["owners"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (space(k), account(v.as_str().unwrap())))
            .collect(),
        local_spaces: v["reverse"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (account(k), space(v.as_str().unwrap())))
            .collect(),
    }
}
#[test]
fn native_top_down_pairs_and_every_merged_byte_and_disposition_agree() {
    let f: Value = serde_json::from_str(include_str!("fixtures/bookmark_adoption.json")).unwrap();
    let mut pairs = 0;
    for c in f["cases"].as_array().unwrap() {
        let i = input(&c["input"]);
        let before = i.clone();
        let actual = adoption::plan(&i).unwrap_or_else(|e| panic!("{}: {e:?}", c["label"]));
        assert_eq!(i, before, "planner mutated input");
        let e = &c["output"];
        let label = c["label"].as_str().unwrap();
        let expected: BTreeMap<_, _> = e["pairs"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (identity(k), local(v.as_str().unwrap())))
            .collect();
        assert_eq!(actual.pairs, expected, "{label}");
        let expected: BTreeMap<_, _> = e["merges"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (identity(k), hex(v.as_str().unwrap())))
            .collect();
        assert_eq!(actual.merges, expected, "{label}");
        let ids = |v: &Value| {
            v.as_array()
                .unwrap()
                .iter()
                .map(|v| identity(v.as_str().unwrap()))
                .collect::<BTreeSet<_>>()
        };
        assert_eq!(actual.field_writes, ids(&e["writes"]), "{label}");
        assert_eq!(actual.must_republish, ids(&e["republish"]), "{label}");
        assert_eq!(
            actual.unmatched_folders,
            e["unmatched_folders"].as_u64().unwrap() as usize,
            "{label}"
        );
        assert_eq!(
            actual.unmergeable_pairs,
            e["unmergeable"].as_u64().unwrap() as usize,
            "{label}"
        );
        pairs += actual.pairs.len();
    }
    assert_eq!(pairs, 1551);
}

fn row(name: &str) -> Local {
    Local {
        id: local(name),
        identity: None,
        adoptable: true,
        space: space("local"),
        parent: None,
        index: 0,
        folder: false,
        title: "local title".into(),
        url: "https://example.test/".into(),
        secondary_url: None,
        secondary_title: None,
        source: 0,
        created_at_ms: 1,
        content_stamp: Some(37),
    }
}
fn remote(name: &str, folder: bool, parent: &str, title: &str) -> Vec<u8> {
    PhiEntity {
        kind: Some(EntityKind::Bookmark(BookmarkEntity {
            bookmark_uuid: name.into(),
            is_folder: folder,
            space_uuid: Some(SettingValue::string("account", 20)),
            parent_uuid: Some(SettingValue::string(parent, 20)),
            rank: Some(SettingValue::string("V", 0)),
            title: Some(SettingValue::string(title, 20)),
            url: Some(SettingValue::string("https://example.test/", 20)),
            secondary_url: Some(SettingValue::string("", 20)),
            secondary_title: Some(SettingValue::string("", 20)),
            created_at_ms: 1,
            ..Default::default()
        })),
        ..Default::default()
    }
    .encode()
}
fn one() -> Input {
    Input {
        locals: vec![row("local-row")],
        arrivals: vec![remote("remote", false, "", "remote title")],
        owners: [(space("local"), account("account"))].into(),
        local_spaces: [(account("account"), space("local"))].into(),
    }
}
#[test]
fn accepted_logical_stamps_are_preserved_and_unattributable_content_never_falls_back_to_remote() {
    let mut i = one();
    i.locals[0].content_stamp = Some(i64::MAX);
    let p = adoption::plan(&i).unwrap();
    let e = PhiEntity::decode(&p.merges[&identity("remote")]).unwrap();
    let Some(EntityKind::Bookmark(e)) = e.kind else {
        panic!()
    };
    assert_eq!(value(&e.title).str(), "local title");
    assert_eq!(value(&e.title).updated_at_ms, i64::MAX);
    assert_eq!(value(&e.parent_uuid).updated_at_ms, 20);
    assert_eq!(value(&e.rank).updated_at_ms, 0);
    assert_eq!(adoption::plan(&i).unwrap(), p);
    i.locals[0].content_stamp = None;
    let held = adoption::plan(&i).unwrap();
    assert!(held.pairs.is_empty());
    assert!(held.merges.is_empty());
    assert_eq!(held.unmergeable_pairs, 1);
    i.locals[0].identity = Some(identity("existing"));
    let published = adoption::plan(&i).unwrap();
    assert!(published.pairs.is_empty());
    assert_eq!(published.unmergeable_pairs, 0);
}
#[test]
fn outer_unknown_carrier_is_retained_while_the_legacy_kind_only_adapter_cannot_carry_it() {
    let mut i = one();
    let mut e = PhiEntity::decode(&i.arrivals[0]).unwrap();
    e.unknown = vec![0xa0, 6, 41];
    i.arrivals[0] = e.encode();
    let p = adoption::plan(&i).unwrap();
    assert_eq!(
        PhiEntity::decode(&p.merges[&identity("remote")])
            .unwrap()
            .unknown,
        e.unknown
    );
    assert_eq!(p.pairs[&identity("remote")], local("local-row"));
}
#[test]
fn canonical_keys_pair_without_rewriting_content_or_conflating_namespaces() {
    let mut i = one();
    i.locals[0].folder = true;
    i.locals[0].title = "e\u{301}".into();
    i.arrivals = vec![remote("remote", true, "", "é")];
    let p = adoption::plan(&i).unwrap();
    assert_eq!(p.pairs[&identity("remote")], local("local-row"));
    let Some(EntityKind::Bookmark(e)) = PhiEntity::decode(&p.merges[&identity("remote")])
        .unwrap()
        .kind
    else {
        panic!()
    };
    assert_eq!(value(&e.title).str(), "e\u{301}");
    // Matching never uses a path string joined with separators. Opaque local
    // names remain distinct, even when a NUL occurs inside a name.
    i.locals[0].id = local("row\0with\0separators");
    let p = adoption::plan(&i).unwrap();
    assert_eq!(p.pairs[&identity("remote")], i.locals[0].id);
}
#[test]
fn duplicate_alias_corrupt_tree_and_mapping_inputs_produce_no_partial_claims() {
    use adoption::Error;
    let mut cases = vec![];
    let mut i = one();
    i.locals.push(i.locals[0].clone());
    cases.push((i, Error::InvalidContext));
    let mut i = one();
    i.arrivals.push(i.arrivals[0].clone());
    cases.push((i, Error::ConflictingIdentity));
    let mut i = one();
    i.locals[0].parent = Some(local("missing"));
    cases.push((i, Error::InvalidContext));
    let mut i = one();
    i.locals[0].folder = true;
    i.locals[0].parent = Some(i.locals[0].id.clone());
    cases.push((i, Error::InvalidContext));
    let mut i = one();
    let mut child = row("child");
    child.parent = Some(i.locals[0].id.clone());
    i.locals.push(child);
    cases.push((i, Error::InvalidContext));
    let mut i = one();
    i.locals[0].folder = true;
    let mut child = row("child");
    child.parent = Some(i.locals[0].id.clone());
    child.space = space("wrong-space");
    i.locals.push(child);
    cases.push((i, Error::InvalidContext));
    let mut i = one();
    i.locals[0].identity = Some(identity("same"));
    let mut second = row("other");
    second.identity = Some(identity("same"));
    i.locals.push(second);
    cases.push((i, Error::ConflictingIdentity));
    let mut i = one();
    i.locals[0].id = local("é");
    i.locals.push(row("e\u{301}"));
    cases.push((i, Error::IdentityAlias));
    let mut i = one();
    i.arrivals = vec![
        remote("é", false, "", "a"),
        remote("e\u{301}", false, "", "a"),
    ];
    cases.push((i, Error::IdentityAlias));
    let mut i = one();
    i.local_spaces
        .insert(account("account"), space("elsewhere"));
    cases.push((i, Error::InvalidContext));
    let mut i = one();
    i.owners.insert(space("elsewhere"), account("account"));
    cases.push((i, Error::InvalidContext));
    let mut i = one();
    i.local_spaces.insert(account("other"), space("local"));
    cases.push((i, Error::InvalidContext));
    let mut i = one();
    i.arrivals[0] = vec![255];
    cases.push((i, Error::InvalidProjection));
    let mut i = one();
    let mut e = PhiEntity::decode(&i.arrivals[0]).unwrap();
    let Some(EntityKind::Bookmark(b)) = &mut e.kind else {
        panic!()
    };
    b.title = Some(SettingValue {
        value: Some(phi_core::wire::Scalar::Bool(true)),
        ..Default::default()
    });
    i.arrivals[0] = e.encode();
    cases.push((i, Error::InvalidProjection));
    for (n, (i, error)) in cases.into_iter().enumerate() {
        let before = i.clone();
        assert_eq!(adoption::plan(&i), Err(error), "case {n}");
        assert_eq!(i, before);
    }
}
#[test]
fn deep_and_wide_matching_remain_one_to_one_under_reversed_enumeration() {
    const COUNT: usize = 12_000;
    for deep in [true, false] {
        let mut i = one();
        i.locals.clear();
        i.arrivals.clear();
        for n in 0..COUNT {
            let mut r = row(&format!("local-{n:05}"));
            r.folder = true;
            r.title = if deep {
                format!("folder-{n}")
            } else {
                "same-title".into()
            };
            r.index = n as i64;
            if deep && n != 0 {
                r.parent = Some(local(&format!("local-{:05}", n - 1)));
            }
            i.arrivals.push(remote(
                &format!("remote-{n:05}"),
                true,
                &if deep && n != 0 {
                    format!("remote-{:05}", n - 1)
                } else {
                    String::new()
                },
                &r.title,
            ));
            i.locals.push(r);
        }
        let p = adoption::plan(&i).unwrap();
        assert_eq!(p.pairs.len(), COUNT);
        assert_eq!(p.unmatched_folders, 0);
        for n in 0..COUNT {
            assert_eq!(
                p.pairs[&identity(&format!("remote-{n:05}"))],
                local(&format!("local-{n:05}"))
            );
        }
        i.locals.reverse();
        i.arrivals.reverse();
        assert_eq!(adoption::plan(&i).unwrap(), p);
    }
}
#[test]
fn row_and_byte_limits_return_an_error_before_any_result_is_exposed() {
    use adoption::Error;
    let mut i = one();
    i.arrivals = vec![vec![]; adoption::MAX_ROWS + 1];
    assert_eq!(adoption::plan(&i), Err(Error::Limit));
    i.arrivals = vec![vec![0; adoption::MAX_INPUT_BYTES + 1]];
    assert_eq!(adoption::plan(&i), Err(Error::Limit));
}

#[test]
fn explicit_legacy_admission_excludes_new_lookalikes_without_hiding_ancestry() {
    let mut i = one();
    i.locals[0].adoptable = false;
    assert!(adoption::plan(&i).unwrap().pairs.is_empty());
    let mut legacy = row("legacy");
    legacy.index = 1;
    i.locals.push(legacy);
    let p = adoption::plan(&i).unwrap();
    assert_eq!(p.pairs[&identity("remote")], local("legacy"));
    assert_eq!(p.pairs.len(), 1);
    i.locals.reverse();
    assert_eq!(adoption::plan(&i).unwrap(), p);

    let mut i = one();
    i.locals[0].folder = true;
    i.locals[0].adoptable = false;
    let mut child = row("legacy-child");
    child.parent = Some(local("local-row"));
    i.locals.push(child);
    i.arrivals = vec![
        remote("parent", true, "", "local title"),
        remote("child", false, "parent", "child"),
    ];
    assert!(adoption::plan(&i).unwrap().pairs.is_empty());
    // A previously claimed parent is still an ancestry anchor, independently
    // of whether it originally came from an import or a new core command.
    i.locals[0].identity = Some(identity("parent"));
    let p = adoption::plan(&i).unwrap();
    assert_eq!(p.pairs[&identity("child")], local("legacy-child"));
    assert_eq!(p.pairs.len(), 1);

    i.locals[0].parent = Some(local("local-row"));
    assert_eq!(adoption::plan(&i), Err(adoption::Error::InvalidContext));
}
