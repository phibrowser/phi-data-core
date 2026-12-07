use phi_core::{
    bookmarks::projection::{self, Local},
    ids::{BookmarkUuid, SpaceUuid},
    rank::StoredRank,
    wire::{BookmarkEntity, EntityKind, Message, PhiEntity, SettingValue, value},
};
fn id(s: &str) -> BookmarkUuid {
    BookmarkUuid::new(s.into()).unwrap()
}
fn owner(s: &str) -> SpaceUuid {
    SpaceUuid::new(s.into()).unwrap()
}
fn baseline() -> PhiEntity {
    PhiEntity {
        kind: Some(EntityKind::Bookmark(BookmarkEntity {
            bookmark_uuid: "identity".into(),
            is_folder: false,
            space_uuid: Some(SettingValue::string("account", 10)),
            parent_uuid: Some(SettingValue::string("", 10)),
            rank: Some(SettingValue::string("V", 0)),
            title: Some(SettingValue::string("title", 1)),
            url: Some(SettingValue::string("relative/path", 2)),
            secondary_url: None,
            secondary_title: None,
            source: 2,
            created_at_ms: 10,
            split_extra_panes: None,
            split_layout: None,
            unknown: vec![0xa0, 6, 1],
        })),
        unknown: vec![0xa8, 6, 1],
    }
}
fn local<'a>(owner: &'a SpaceUuid, rank: &'a StoredRank) -> Local<'a> {
    Local {
        folder: false,
        owner,
        parent: None,
        title: "title",
        url: "relative/path",
        secondary_url: None,
        secondary_title: None,
        rank,
        source: 9,
        created_at_ms: 20,
        creation_stamp: None,
        location_stamp: None,
        extra_panes: &[],
        layout: None,
    }
}
fn book(e: &PhiEntity) -> &BookmarkEntity {
    let Some(EntityKind::Bookmark(e)) = &e.kind else {
        panic!()
    };
    e
}
fn book_mut(e: &mut PhiEntity) -> &mut BookmarkEntity {
    let Some(EntityKind::Bookmark(e)) = &mut e.kind else {
        panic!()
    };
    e
}
#[test]
fn unchanged_known_units_keep_presence_stamps_and_non_lww_origin_without_new_intent() {
    let key = id("identity");
    let o = owner("account");
    let rank = StoredRank::new("V".into(), 0).unwrap();
    let b = baseline();
    let bytes = b.encode();
    let mut l = local(&o, &rank);
    l.creation_stamp = Some(9999);
    l.location_stamp = Some(9999);
    let out = projection::project(&key, l, Some(&bytes), Some(&bytes), None).unwrap();
    assert_eq!(out, b);
    assert_eq!(
        projection::project(&key, l, Some(&bytes), Some(&bytes), None)
            .unwrap()
            .encode(),
        out.encode()
    );
}
#[test]
fn content_intent_is_independent_and_latest_server_unknowns_are_the_only_carrier() {
    let key = id("identity");
    let o = owner("account");
    let rank = StoredRank::new("z".into(), 80).unwrap();
    let b = baseline();
    let mut pending = b.clone();
    let mut server = b.clone();
    book_mut(&mut pending).title = Some(SettingValue::string("edited", 50));
    book_mut(&mut pending).url.as_mut().unwrap().unknown = vec![0xa0, 6, 9];
    server.unknown = vec![0xa8, 6, 2];
    book_mut(&mut server).unknown = vec![0xa0, 6, 2];
    book_mut(&mut server).title.as_mut().unwrap().unknown = vec![0xa0, 6, 7];
    let mut l = local(&o, &rank);
    l.title = "edited";
    l.creation_stamp = Some(i64::MAX);
    let out = projection::project(
        &key,
        l,
        Some(&b.encode()),
        Some(&server.encode()),
        Some(&pending.encode()),
    )
    .unwrap();
    let v = book(&out);
    assert_eq!(value(&v.title).updated_at_ms, 50);
    assert_eq!(value(&v.url).updated_at_ms, 2);
    assert_eq!(value(&v.rank).updated_at_ms, 80);
    assert_eq!(value(&v.space_uuid).updated_at_ms, 10);
    assert_eq!(v.source, 2);
    assert_eq!(v.created_at_ms, 10);
    assert_eq!(out.unknown, server.unknown);
    assert_eq!(v.unknown, book(&server).unknown);
    assert_eq!(value(&v.title).unknown, vec![0xa0, 6, 7]);
    assert!(value(&v.url).unknown.is_empty());
    assert!(v.secondary_url.is_none());
    assert!(v.secondary_title.is_none());
}
#[test]
fn current_parent_and_rank_use_saved_intent_while_descendant_space_remains_diagnostic() {
    let key = id("identity");
    let o = owner("different-account");
    let parent = id("parent");
    let rank = StoredRank::new("z".into(), 80).unwrap();
    let b = baseline();
    let mut l = local(&o, &rank);
    l.parent = Some(&parent);
    l.location_stamp = Some(60);
    let moved = projection::project(&key, l, Some(&b.encode()), Some(&b.encode()), None).unwrap();
    let v = book(&moved);
    assert_eq!(value(&v.parent_uuid).str(), "parent");
    assert_eq!(value(&v.space_uuid).str(), "account");
    assert_eq!(value(&v.parent_uuid).updated_at_ms, 60);
    assert_eq!(value(&v.space_uuid).updated_at_ms, 60);
    assert_eq!(value(&v.rank).updated_at_ms, 80);
    l.location_stamp = None;
    assert_eq!(
        projection::project(&key, l, Some(&moved.encode()), Some(&moved.encode()), None).unwrap(),
        moved
    );
    l.parent = None;
    l.location_stamp = Some(90);
    let lifted =
        projection::project(&key, l, Some(&moved.encode()), Some(&moved.encode()), None).unwrap();
    let v = book(&lifted);
    assert_eq!(value(&v.parent_uuid).str(), "");
    assert_eq!(value(&v.space_uuid).str(), "different-account");
    assert_eq!(value(&v.space_uuid).updated_at_ms, 90);
}
#[test]
fn new_projection_uses_explicit_creation_and_location_stamps_and_retains_wire_strings() {
    let key = id("identity");
    let o = owner("account");
    let rank = StoredRank::new("V".into(), 0).unwrap();
    let mut l = local(&o, &rank);
    l.creation_stamp = Some(100);
    l.location_stamp = Some(0);
    l.secondary_title = Some("orphan title");
    let p = projection::project(&key, l, None, None, None).unwrap();
    let v = book(&p);
    for f in [&v.title, &v.url, &v.secondary_url, &v.secondary_title] {
        assert_eq!(value(f).updated_at_ms, 100);
    }
    assert_eq!(value(&v.url).str(), "relative/path");
    assert_eq!(value(&v.secondary_title).str(), "orphan title");
    assert_eq!(value(&v.space_uuid).updated_at_ms, 0);
    assert_eq!(v.source, 9);
    assert_eq!(v.created_at_ms, 20);
    l.creation_stamp = Some(i64::MAX);
    l.location_stamp = Some(i64::MAX);
    let p = projection::project(&key, l, None, None, None).unwrap();
    assert_eq!(value(&book(&p).title).updated_at_ms, i64::MAX);
    assert_eq!(value(&book(&p).parent_uuid).updated_at_ms, i64::MAX);
}
#[test]
fn missing_or_inconsistent_intent_is_not_reconstructed_from_current_time_or_other_fields() {
    use projection::Error;
    let key = id("identity");
    let o = owner("account");
    let rank = StoredRank::new("V".into(), 0).unwrap();
    let mut l = local(&o, &rank);
    let b = baseline();
    assert_eq!(
        projection::project(&key, l, None, None, None),
        Err(Error::MissingIntent)
    );
    l.creation_stamp = Some(100);
    assert_eq!(
        projection::project(&key, l, None, None, None),
        Err(Error::MissingIntent)
    );
    l.title = "unrecorded edit";
    assert_eq!(
        projection::project(&key, l, Some(&b.encode()), Some(&b.encode()), None),
        Err(Error::MissingIntent)
    );
    assert_eq!(
        projection::project(
            &key,
            l,
            Some(&b.encode()),
            Some(&b.encode()),
            Some(&b.encode())
        ),
        Err(Error::InconsistentIntent)
    );
    l.title = "title";
    let parent = id("new-parent");
    l.parent = Some(&parent);
    assert_eq!(
        projection::project(&key, l, Some(&b.encode()), Some(&b.encode()), None),
        Err(Error::MissingIntent)
    );
}

#[test]
fn unacknowledged_creation_keeps_saved_content_and_allows_a_later_saved_move() {
    let key = id("identity");
    let o = owner("account");
    let parent = id("later-parent");
    let rank = StoredRank::new("V".into(), 0).unwrap();
    let b = baseline();
    let mut l = local(&o, &rank);
    assert_eq!(
        projection::project(&key, l, None, None, Some(&b.encode())).unwrap(),
        b
    );
    l.parent = Some(&parent);
    l.location_stamp = Some(80);
    let p = projection::project(&key, l, None, None, Some(&b.encode())).unwrap();
    let v = book(&p);
    assert_eq!(value(&v.title).updated_at_ms, 1);
    assert_eq!(value(&v.url).updated_at_ms, 2);
    assert_eq!(value(&v.parent_uuid).updated_at_ms, 80);
    assert_eq!(value(&v.parent_uuid).str(), "later-parent");
    l.parent = None;
    l.location_stamp = None;
    assert_eq!(
        projection::project(&key, l, None, Some(&b.encode()), None),
        Err(projection::Error::MissingIntent)
    );
}
#[test]
fn wrong_identity_kind_field_types_and_untrusted_rank_carriers_never_authorize_projection() {
    use projection::Error;
    let key = id("identity");
    let o = owner("account");
    let rank = StoredRank::new("V".into(), 0).unwrap();
    let l = local(&o, &rank);
    let b = baseline();
    let mut wrong = b.clone();
    book_mut(&mut wrong).bookmark_uuid = "another".into();
    assert_eq!(
        projection::project(&key, l, Some(&b.encode()), Some(&wrong.encode()), None),
        Err(Error::Identity)
    );
    assert_eq!(
        projection::project(&key, l, Some(&b.encode()), None, Some(&wrong.encode())),
        Err(Error::Identity)
    );
    let wrong = PhiEntity {
        kind: Some(EntityKind::Space(Default::default())),
        ..Default::default()
    };
    assert_eq!(
        projection::project(&key, l, Some(&wrong.encode()), None, None),
        Err(Error::Identity)
    );
    let mut wrong = b.clone();
    book_mut(&mut wrong).is_folder = true;
    assert_eq!(
        projection::project(&key, l, Some(&wrong.encode()), None, None),
        Err(Error::UnsupportedValue)
    );
    let mut wrong = b.clone();
    book_mut(&mut wrong).title.as_mut().unwrap().value = Some(phi_core::wire::Scalar::Bool(true));
    assert_eq!(
        projection::project(&key, l, Some(&wrong.encode()), None, None),
        Err(Error::UnsupportedValue)
    );
    let mut bad_rank = SettingValue::string("V", 0);
    bad_rank.unknown = vec![0x1a, 1, b'X']; // SettingValue.string_value is field 3.
    let bad_rank = StoredRank::from_wire(bad_rank);
    let mut l = local(&o, &bad_rank);
    l.creation_stamp = Some(1);
    l.location_stamp = Some(0);
    assert_eq!(
        projection::project(&key, l, None, None, None),
        Err(Error::Encoding)
    );
    let bad_rank = StoredRank::from_wire(SettingValue::string("!", 0));
    let l = local(&o, &bad_rank);
    assert_eq!(
        projection::project(&key, l, Some(&b.encode()), None, None),
        Err(Error::UnsupportedValue)
    );
}
#[test]
fn self_parent_aliases_and_aggregate_input_limits_fail_closed() {
    use projection::Error;
    let key = id("idé");
    let alias = id("ide\u{301}");
    let o = owner("account");
    let rank = StoredRank::new("V".into(), 0).unwrap();
    let mut l = local(&o, &rank);
    l.parent = Some(&alias);
    assert_eq!(
        projection::project(&key, l, None, None, None),
        Err(Error::InvalidParent)
    );
    l.parent = None;
    let half = vec![0; phi_core::wire::MAX_MESSAGE_BYTES / 2];
    assert_eq!(
        projection::project(&key, l, Some(&half), Some(&half), None),
        Err(Error::Limit)
    );
    let huge = "x".repeat(phi_core::wire::MAX_MESSAGE_BYTES + 1);
    l.title = &huge;
    assert_eq!(
        projection::project(&key, l, None, None, None),
        Err(Error::Limit)
    );
}
#[test]
fn unknown_only_empty_members_keep_their_presence_without_copying_remote_known_values() {
    let key = id("identity");
    let o = owner("account");
    let rank = StoredRank::new("V".into(), 0).unwrap();
    let b = baseline();
    let mut server = b.clone();
    book_mut(&mut server).secondary_title = Some(SettingValue {
        unknown: vec![0xa0, 6, 8],
        ..Default::default()
    });
    book_mut(&mut server).title = Some(SettingValue::string("unlanded remote title", 999));
    let p = projection::project(
        &key,
        local(&o, &rank),
        Some(&b.encode()),
        Some(&server.encode()),
        None,
    )
    .unwrap();
    let v = book(&p);
    assert_eq!(value(&v.title).str(), "title");
    assert_eq!(value(&v.title).updated_at_ms, 1);
    assert!(v.secondary_title.is_some());
    assert!(value(&v.secondary_title).value.is_none());
    assert_eq!(value(&v.secondary_title).unknown, vec![0xa0, 6, 8]);
    assert_eq!(PhiEntity::decode(&p.encode()).unwrap(), p);
}
