use phi_core::{
    projection::{self, Encoding, Kind, ScalarKind, Source},
    wire::{EntityKind, Message, PhiEntity, Scalar, SettingEntity, SettingValue},
};

#[test]
fn documented_proto_scalar_cases_are_checked_without_changing_wire_decoding() {
    // Field numbers/types come from the pinned phi_entity.proto comments.
    // Hand-built wire values keep this independent of entity constructors.
    use ScalarKind::{Bool, Int, String};
    let fields = [
        (Kind::Space, 2, "name", String),
        (Kind::Space, 3, "icon_name", String),
        (Kind::Space, 4, "color_hex", String),
        (Kind::Space, 5, "rank", String),
        (Kind::Space, 6, "profile_uuid", String),
        (Kind::Space, 7, "theme_id", String),
        (Kind::Space, 8, "overlay_opacity_light", Int),
        (Kind::Space, 9, "overlay_opacity_dark", Int),
        (Kind::Bookmark, 2, "space_uuid", String),
        (Kind::Bookmark, 3, "parent_uuid", String),
        (Kind::Bookmark, 4, "rank", String),
        (Kind::Bookmark, 6, "title", String),
        (Kind::Bookmark, 7, "url", String),
        (Kind::Bookmark, 8, "secondary_url", String),
        (Kind::Bookmark, 9, "secondary_title", String),
        (Kind::Pin, 4, "rank", String),
        (Kind::Pin, 5, "title", String),
        (Kind::Pin, 6, "url", String),
        (Kind::Pin, 7, "split_partner_uuid", String),
        (Kind::Rule, 2, "host", String),
        (Kind::Rule, 3, "path_prefix", String),
        (Kind::Rule, 4, "ask", Bool),
        (Kind::Rule, 5, "target_space_uuid", String),
        (Kind::Rule, 6, "rank", String),
        (Kind::Profile, 2, "name", String),
    ];
    for (kind, number, name, expected) in fields {
        for (actual, scalar) in [
            (None, vec![]),
            (Some(Bool), vec![0x10, 0]),
            (Some(String), vec![0x1a, 0]),
            (Some(Int), vec![0x20, 0]),
        ] {
            let mut value = vec![0x08, 7];
            value.extend(scalar);
            value.extend([0x78, 5]); // Unknown nested field retained.
            let mut inner = vec![number << 3 | 2, value.len() as u8];
            inner.extend(value);
            inner.extend([0x78, 9]);
            let mut bytes = vec![(kind as u8) << 3 | 2, inner.len() as u8];
            bytes.extend(inner);
            bytes.extend([0xa0, 6, 1]);
            let entity = PhiEntity::decode(&bytes).unwrap();
            let result = projection::validate_known_scalars(&entity);
            if actual.is_some_and(|value| value != expected) {
                let error = result.unwrap_err();
                assert_eq!(
                    (error.kind, error.field, error.expected),
                    (kind, name, expected)
                );
                assert_eq!(Some(error.actual), actual);
            } else {
                result.unwrap();
            }
            assert_eq!(entity.encode(), bytes);
            // Comparison remains a preservation primitive, not authorization
            // to interpret a wrong scalar as its protobuf getter's default.
            assert!(
                projection::comparison(
                    &bytes,
                    kind,
                    Encoding {
                        source: Source::Core,
                        version: 1
                    }
                )
                .is_ok()
            );
        }
    }
}

#[test]
fn heterogeneous_settings_and_unknown_only_envelopes_require_separate_admission() {
    let mut settings = SettingEntity::default();
    for (key, value) in [
        ("future-flag", Some(Scalar::Bool(false))),
        ("future-text", Some(Scalar::String(String::new()))),
        ("future-integer", Some(Scalar::Int(i64::MIN))),
        ("future-scalar", None),
    ] {
        settings.values.insert(
            key.into(),
            SettingValue {
                updated_at_ms: i64::MAX,
                value,
                unknown: vec![0x78, 8],
            },
        );
    }
    for entity in [
        PhiEntity {
            kind: Some(EntityKind::Setting(settings)),
            unknown: vec![0x78, 3],
        },
        PhiEntity {
            kind: None,
            unknown: vec![0x78, 3],
        },
    ] {
        let bytes = entity.encode();
        projection::validate_known_scalars(&entity).unwrap();
        assert_eq!(entity.encode(), bytes);
    }
}
