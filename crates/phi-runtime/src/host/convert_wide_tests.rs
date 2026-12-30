//! The host members of the wider splits, the source and dates of the rows,
//! the Pin ID changes of a scope conversion and the follower's event (ABI
//! 1.35), against the reference bytes that the pinned protoc wrote.
use super::*;
use crate::Ticket;
use phi_core::{
    bookmarks::creation::StoredPane,
    commands::EmptyTitle,
    ids::{Generation, LocalProfileId, LocalTabId},
    pins::scope::IdChanges,
};
use phi_store::data::read::{Bookmark, Pin};
use std::fs;

fn directory() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../compatibility/host/v1")
}
fn reference(name: &str) -> Vec<u8> {
    fs::read(directory().join(format!("{name}.bin"))).unwrap()
}
/// The request that a reference submission decodes to.
fn request(name: &str) -> Request {
    match submission(&reference(name)) {
        Ok(Work::Execute(request)) => *request,
        other => panic!("{name}: {other:?}"),
    }
}
fn hex(digest: [u8; 32]) -> String {
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}
fn tab(id: &str) -> LocalTabId {
    LocalTabId::new(id.into()).unwrap()
}
fn profile(id: &str) -> LocalProfileId {
    LocalProfileId::new(id.into()).unwrap()
}
fn operation(byte: u8) -> OperationId {
    OperationId::from_bytes([byte; 16])
}
fn default_tree() -> Owner {
    Owner {
        profile: profile("Default"),
        space: SpaceRef::Default,
    }
}
fn into_root() -> Destination {
    Destination {
        owner: default_tree(),
        parent: Parent::UseRoot,
    }
}
fn request_of(byte: u8, command: Command) -> Request {
    Request {
        operation: operation(byte),
        store: StoreId::from_bytes([2; 16]),
        expected_revision: None,
        command,
    }
}
fn pane(url: UrlInput, title: Option<&str>) -> ExtraPane {
    ExtraPane {
        url,
        title: title.map(Into::into),
    }
}

/// The command digest of every host request reference case that existed
/// before ABI 1.35, computed through the host decoding path on the branch's
/// base `a4054b4` before any change of this slice (the log of that run is
/// `ws_s7_base_digests.log` of the implementer). A request without the new
/// members must keep its digest, its receipts and its lost-result retries.
const BASE_DIGESTS: [(&str, &str); 46] = [
    (
        "submission_apply_pin_scope",
        "9ea0141db685a8e7b2acfb0245e1581bb75212adc4c016a893568baca66f2475",
    ),
    (
        "submission_cancel_pin_scope",
        "354ba82fac54d9143765519f337e967a3dc36a5a6dcde52ef494e16c22733eeb",
    ),
    (
        "submission_change_pin_scope",
        "5b3d633db410ae0b279f00ff44100dc4de746ad485e87aeffbe7515ca2a86f6d",
    ),
    (
        "submission_clone_bookmarks",
        "cb568ab8f3b990e97d68aa531c76b1d552b5a1829b6adc21da12d378f3f32ded",
    ),
    (
        "submission_convert_bookmarks_to_pins",
        "5679a19ebc2313d2fe660244781fb14a700818b9b3635a12455188074478b12f",
    ),
    (
        "submission_convert_pin_to_bookmark",
        "93295a0a7c08b1c3cb6ff9299de0f217d6ecfac8b457a9def9f5ba6fd858a1a1",
    ),
    (
        "submission_create_bookmark",
        "5e6516f89bf7a193b7b40e9d8a48cdf987b9ada81dc1a6ae8b8de4adbb54c096",
    ),
    (
        "submission_create_bookmark_split",
        "aad82bb9bbc947bb2e178fc1f1cc53777667339a2af224dc0e876ba3cd2b4e99",
    ),
    (
        "submission_create_folder",
        "10869ba228e55e7478f2cd3705d3058b76f52353479ded7aa0c661d5bf018447",
    ),
    (
        "submission_create_folder_with_bookmarks",
        "2adc12da5d9a64b43dabc873127710fa6d803ce4d6a27a4c414b459c5d6932fa",
    ),
    (
        "submission_create_folder_with_bookmarks_empty",
        "8b48dd1d2ac731fcd172fe8e917e9ffa44f3da95257cf8ef5529324b2602c118",
    ),
    (
        "submission_create_pins",
        "b1cfa46747d24452504633e1f7cfaaf532ae5462138af4533b3d04d161910667",
    ),
    (
        "submission_create_space",
        "ddf84ee388f7e61064e376c8e20b74b0fe3ef18626f5f6c698c1c4913e5fa6cc",
    ),
    (
        "submission_create_space_appended",
        "ecbf07a3397965ef688f0b6b5d48c196978055fc9f867110826cbbec2ca0ac2f",
    ),
    (
        "submission_delete_bookmarks",
        "cb5f5749df8056a84887c00048fbb82f6860fe53af54817ed265ae1b1052cfe5",
    ),
    (
        "submission_delete_pin",
        "33393dbbcec6026c4f4c8d391648ba1fd1fb831870e8caa46dac14d1b7661405",
    ),
    (
        "submission_edit_bookmark",
        "68269b0303409263dc94757003f63089a9324325e80952af38990b7136ae27bc",
    ),
    (
        "submission_edit_bookmark_keep",
        "d2ca7246a54bd770911beae688f0e5972c42cb906cddfaf4833ba453035391fe",
    ),
    (
        "submission_edit_pin",
        "1f02a354d56748aa821ba7eac23eaac99f5566ac1781cc35bb8878ca99a30703",
    ),
    (
        "submission_edit_rules",
        "92d0df9d707f4d0785d27801b00819113f92f3aa6f7a4c6eefaeed6eea5f4b5e",
    ),
    (
        "submission_edit_rules_default_target",
        "b8f94aefe85106e93fbbf6d9bfd346d68e36f42d7e54e678f1c41453016110a0",
    ),
    (
        "submission_edit_setting_boolean",
        "96064ae5e27b16f8206e1ffb5bd0b04dec332f56ef5c150d35c516aa899e327c",
    ),
    (
        "submission_edit_setting_integer",
        "299d4d98465a8cc66670985c5a8138f95c2887d85a76e0487247b4cb79020e2a",
    ),
    (
        "submission_edit_setting_text",
        "60df75d8e920d9e8f135945d739d9bc0a094ab69b643802b74cbfaf79837dcf8",
    ),
    (
        "submission_edit_space",
        "d509ced9ce8caa852985175c76e8b64cc52823beb5ba02afc1e96f55a9bfe83f",
    ),
    (
        "submission_edit_space_opacity",
        "a6bb68dc7d231947de9642b955a74f1b878b9e329fb4ff356845d1f800ad09cf",
    ),
    (
        "submission_edit_space_opacity_zero",
        "ab23d8da06febc24b7c13db3b2f78190ad5e68a96bcfe0e93629dfe19bd5ff8f",
    ),
    (
        "submission_execute",
        "94c4b6d59fdab7f1b4141bdb865a4a2c46fb5dab39ceb0eaa5d3805f95206134",
    ),
    (
        "submission_execute_unconditional",
        "677da6dc3fd4802939e88e12ce29b7304ddb725cb112f8fff11d155baea0b130",
    ),
    (
        "submission_import_bookmarks",
        "7f1fa898de98011c7e1308c89a2301eee6e805f8723959167ff1c1693f4b2bc2",
    ),
    (
        "submission_import_pins",
        "5f5b836bfc5ac50a5eee396281616a7871edb6cc775de0533fa79f14d3ce9626",
    ),
    (
        "submission_initialize_account_preferences",
        // ABI 1.39 (slice 6): the case names the eleventh setting, which every
        // InitializeAccount must now name; the ten-key digest was 88dd1034…b447.
        "8e6020bac47fce23a6cddcf59c80b2756097d721bc16805b2f9910cd93090b57",
    ),
    (
        "submission_move_bookmark_selection",
        "88b3bba7f2e949e25f11c1099dd5f27ae4fef771b43369ef60f25805d7b4724a",
    ),
    (
        "submission_move_bookmark_space_batch",
        "cd63e0f580f86680d9fa6329425bd03ad42e979b05084b967a0ce6989e8378d2",
    ),
    (
        "submission_move_bookmarks",
        "adbce33905d3d3f825820900f9f55000641538e4ac16295a4552d9979ce2c537",
    ),
    (
        "submission_move_bookmarks_to_root",
        "1724c6735cc93556c6f31a6d4479e95db688dfc0f97f967fc7d71b56a29ee1e8",
    ),
    (
        "submission_rebind_space",
        "5d5aecfb6915c99e911d990edc994eaa7ef5dbb5ee7d0d26565e97e473845720",
    ),
    (
        "submission_rename_bookmark",
        "ff7c1ec1223b445720a909c160e31fddfcb21a1a152f47b9a7fab9dd2b154431",
    ),
    (
        "submission_reorder_spaces",
        "4051acedcf8ebe0b97e98414ba5089b21842b3593d38d19e50e51122d09b4a2a",
    ),
    (
        "submission_set_pin_split_partner",
        "011e415db896b032331712bd6b56d643c430c3f8487aa4b055ce4ea51aeacc7b",
    ),
    (
        "submission_set_pin_split_unsplit",
        "d92e293ce8fdc55235ab3fe33e90bdc14b2ff97c0f34df77398af023928613df",
    ),
    (
        "submission_set_space_presentation_palette",
        "22d3c315b5d4bf57ddf7ced939884bf9fa489bdd98823636d0afd81eb44cb0b2",
    ),
    (
        "submission_set_space_presentation_slider",
        "c556971aa6ca85458cf7e6c14c0fe938ed39dd8886b8cab71f09700f339c5821",
    ),
    (
        "submission_set_space_theme_global",
        "6b60c95cbaaa853c869fc0a64d3c635f8bf23d233f4417cc7b9078ba849634df",
    ),
    (
        "submission_set_space_theme_pinned",
        "7a30f0e5e00989650e48c9e32f9f0c48c241d445d41d8ef24cfebda7a2b37773",
    ),
    (
        "submission_transfer_pin",
        "6c845d768addc5f4d7fb97af82776d13614a6dd4ab736118131638977a9ad8ef",
    ),
];

/// The request cases of ABI 1.35; every other execute case is listed above.
const WIDE_REQUESTS: [&str; 8] = [
    "submission_convert_bookmarks_to_pins_extra_panes",
    "submission_create_bookmark_extra_panes",
    "submission_create_folder_with_bookmarks_extra_panes",
    "submission_create_pins_panes",
    "submission_delete_pin_only_this_pane",
    "submission_edit_bookmark_extra_panes_clear",
    "submission_edit_bookmark_extra_panes_set",
    "submission_set_pin_split_panes",
];

/// The two Pin repair requests, carried since ABI 1.51, with the command
/// digest that the host decoding path gave when their cases were added. The
/// digest rule of these commands is M4's and is pinned by the references of
/// `phi-core/tests/command_identity.rs`; this pins the host's mapping onto it.
const REPAIR_DIGESTS: [(&str, &str); 2] = [
    (
        "submission_apply_pin_repair",
        "3878053559dbfb44ac63c4c79aa9b1397dcc9f757590d63131980f44b3f46fa0",
    ),
    (
        "submission_record_pin_repair_decision",
        "d6ba603614981576b7d2117493898b43acd9a3f9ef8377a346234cf3d65df01d",
    ),
];

#[test]
fn every_earlier_host_request_keeps_its_command_digest() {
    let mut executes = Vec::new();
    for entry in fs::read_dir(directory()).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_stem().unwrap().to_str().unwrap().to_owned();
        if path.extension().is_some_and(|e| e == "bin")
            && name.starts_with("submission_")
            && matches!(submission(&fs::read(&path).unwrap()), Ok(Work::Execute(_)))
        {
            executes.push(name);
        }
    }
    executes.sort();
    let mut expected: Vec<String> = BASE_DIGESTS
        .iter()
        .map(|(name, _)| (*name).to_owned())
        .chain(WIDE_REQUESTS.iter().map(|name| (*name).to_owned()))
        .chain(REPAIR_DIGESTS.iter().map(|(name, _)| (*name).to_owned()))
        .collect();
    expected.sort();
    // No execute case is left out: a new one is either a wide request or
    // listed with its earlier digest.
    assert_eq!(executes, expected);
    for (name, digest) in BASE_DIGESTS.into_iter().chain(REPAIR_DIGESTS) {
        assert_eq!(hex(request(name).digest()), digest, "{name}");
    }
}

#[test]
fn the_wide_requests_become_the_store_commands_and_extend_the_digest() {
    // (case, the Store command, the same command without the new member)
    let generation = |n| Generation::new(n).unwrap();
    let new_pin = |title: &str, url: UrlInput, panes: Vec<usize>| pins::NewPin {
        title: title.into(),
        url,
        partner: None,
        layout: (!panes.is_empty()).then(|| "grid".into()),
        panes,
    };
    let create_pins = |panes: Vec<usize>| {
        Command::CreatePins(pins::Create {
            owner: pins::Owner::Profile(profile("Profile 1")),
            scope_generation: generation(0),
            entries: vec![
                new_pin(
                    "Solo",
                    UrlInput::Serialized("https://solo.test/".into()),
                    Vec::new(),
                ),
                new_pin(
                    "C",
                    UrlInput::Serialized("https://c.test/".into()),
                    panes.clone(),
                ),
                new_pin("A", UrlInput::UserText("a.test".into()), panes.clone()),
                new_pin("B", UrlInput::UserText("b.test".into()), panes),
            ],
            index: Some(0),
        })
    };
    let set_split = |panes: Vec<LocalTabId>| {
        Command::SetPinSplit(pins::SetPinSplit {
            id: tab("pin-2"),
            owner: pins::Owner::Profile(profile("Default")),
            scope_generation: generation(1),
            partner: None,
            layout: Patch::Set("grid".into()),
            panes,
        })
    };
    let delete = |only_this_pane| {
        Command::DeletePin(pins::Delete {
            id: tab("pin-2"),
            owner: pins::Owner::App,
            scope_generation: generation(2),
            only_this_pane,
        })
    };
    let create_bookmark = |extra_panes| {
        Command::CreateBookmark(CreateBookmark {
            url: UrlInput::Serialized("https://one.test/".into()),
            title: Some("Four panes".into()),
            empty_title: EmptyTitle::UseUrl,
            secondary: Some(SecondaryBookmark {
                url: UrlInput::Serialized("https://two.test/".into()),
                title: Some("Two".into()),
                layout: Some("grid".into()),
            }),
            extra_panes,
            assets: [None, None],
            destination: into_root(),
            index: None,
        })
    };
    let folder_bookmarks = |extra_panes| {
        Command::CreateFolderWithBookmarks(CreateFolderWithBookmarks {
            folder: CreateFolder {
                title: "Folder".into(),
                destination: into_root(),
                index: None,
            },
            bookmarks: vec![
                FolderBookmark {
                    url: UrlInput::Serialized("https://plain.test/".into()),
                    title: Some("Plain".into()),
                    empty_title: EmptyTitle::UseUrl,
                    secondary: None,
                    extra_panes: Vec::new(),
                    assets: [None, None],
                },
                FolderBookmark {
                    url: UrlInput::Serialized("https://one.test/".into()),
                    title: Some("Three panes".into()),
                    empty_title: EmptyTitle::UseUrl,
                    secondary: Some(SecondaryBookmark {
                        url: UrlInput::Serialized("https://two.test/".into()),
                        title: None,
                        layout: None,
                    }),
                    extra_panes,
                    assets: [None, None],
                },
            ],
        })
    };
    let edit = |extra_panes| {
        Command::EditBookmark(EditBookmark {
            id: tab("tab-1"),
            owner: default_tree(),
            title: None,
            url: None,
            empty_title: EmptyTitle::UseUrl,
            secondary_url: Patch::Keep,
            secondary_title: Patch::Keep,
            layout: Patch::Keep,
            icon: None,
            assets: [Patch::Keep, Patch::Keep],
            extra_panes,
        })
    };
    let convert = |extra: [u8; 3]| {
        Command::ConvertBookmarksToPins(pins::conversion::BookmarksToPins {
            bookmarks: [("tab-1", false), ("tab-2", true), ("tab-3", true)]
                .into_iter()
                .zip(extra)
                .map(
                    |((id, split), extra_panes)| pins::conversion::FromBookmark {
                        id: tab(id),
                        split,
                        extra_panes,
                    },
                )
                .collect(),
            source: default_tree(),
            target: pins::Owner::Profile(profile("Default")),
            scope_generation: generation(3),
            index: None,
        })
    };
    let three_four = || {
        vec![
            pane(UrlInput::UserText("three.test".into()), Some("Three")),
            pane(UrlInput::Serialized("https://four.test/".into()), None),
        ]
    };
    let cases: Vec<(&str, u8, Command, Command)> = vec![
        (
            "submission_create_pins_panes",
            65,
            create_pins(vec![3, 1, 2]),
            create_pins(Vec::new()),
        ),
        (
            "submission_set_pin_split_panes",
            66,
            set_split(vec![tab("pin-3"), tab("pin-2"), tab("pin-1"), tab("pin-4")]),
            // The same request as an unsplit one: the arm is the only
            // difference.
            set_split(Vec::new()),
        ),
        (
            "submission_delete_pin_only_this_pane",
            67,
            delete(true),
            delete(false),
        ),
        (
            "submission_create_bookmark_extra_panes",
            68,
            create_bookmark(three_four()),
            create_bookmark(Vec::new()),
        ),
        (
            "submission_create_folder_with_bookmarks_extra_panes",
            69,
            folder_bookmarks(vec![pane(
                UrlInput::Serialized("https://three.test/".into()),
                Some("Three"),
            )]),
            folder_bookmarks(Vec::new()),
        ),
        (
            "submission_edit_bookmark_extra_panes_set",
            70,
            edit(Patch::Set(vec![
                pane(UrlInput::UserText("three.test".into()), Some("Three")),
                // An empty title reaches the Store, which stores none.
                pane(UrlInput::Serialized("https://four.test/".into()), Some("")),
            ])),
            edit(Patch::Keep),
        ),
        (
            "submission_edit_bookmark_extra_panes_clear",
            71,
            edit(Patch::Clear),
            edit(Patch::Keep),
        ),
        (
            "submission_convert_bookmarks_to_pins_extra_panes",
            72,
            convert([0, 2, 1]),
            convert([0, 0, 0]),
        ),
    ];
    let mut digests = std::collections::BTreeSet::new();
    for (name, byte, command, without) in cases {
        let decoded = request(name);
        let expected = request_of(byte, command);
        assert_eq!(decoded, expected, "{name}");
        // The new member is a trailing extension of the digest: present, it
        // changes the digest; absent, the request is a pair-only one.
        let pair_only = request_of(byte, without);
        assert_ne!(decoded.digest(), pair_only.digest(), "{name}");
        assert!(digests.insert(decoded.digest()), "{name}");
        // No wide request shares a digest with an earlier request.
        assert!(
            BASE_DIGESTS
                .iter()
                .all(|(_, digest)| *digest != hex(decoded.digest())),
            "{name}"
        );
    }
    // A Set of the panes and a Clear are distinct requests.
    assert_ne!(
        request("submission_edit_bookmark_extra_panes_set").digest(),
        request("submission_edit_bookmark_extra_panes_clear").digest()
    );
}

#[test]
fn the_planned_ids_of_the_wide_requests_follow_from_the_request() {
    let created = |name: &str| match pb::PlannedIds::decode(&planned_ids(&reference(name)).unwrap())
        .unwrap()
        .kind
    {
        Some(pb::PlannedIdsKind::Created(ids)) => ids.ids,
        other => panic!("{name}: {other:?}"),
    };
    // One ID for each entry of CreatePins, members of a split included.
    assert_eq!(created("submission_create_pins_panes").len(), 4);
    // 1 + (1 + 1 + 2) + (1 + 1 + 1): each bookmark's Pins in pane order.
    assert_eq!(
        created("submission_convert_bookmarks_to_pins_extra_panes").len(),
        8
    );
    assert_eq!(created("submission_create_bookmark_extra_panes").len(), 1);
    assert_eq!(
        created("submission_create_folder_with_bookmarks_extra_panes").len(),
        3
    );
}

#[test]
fn malformed_wide_members_never_reach_the_store() {
    let execute = |kind: pb::CommandKind| {
        pb::Submission {
            work: Some(pb::SubmissionWork::Execute(Box::new(pb::ExecuteCommand {
                operation: vec![9; 16],
                store: vec![2; 16],
                expected_revision: None,
                command: Some(pb::Command { kind: Some(kind) }),
            }))),
        }
        .encode()
    };
    let decoded = |name: &str| match pb::Submission::decode(&reference(name)).unwrap().work {
        Some(pb::SubmissionWork::Execute(execute)) => execute.command.unwrap().kind.unwrap(),
        other => panic!("{other:?}"),
    };
    // A number of panes after the second that is no byte.
    let pb::CommandKind::ConvertBookmarksToPins(mut convert) =
        decoded("submission_convert_bookmarks_to_pins_extra_panes")
    else {
        panic!()
    };
    convert.bookmarks[1].extra_panes = 256;
    assert_eq!(
        submission(&execute(pb::CommandKind::ConvertBookmarksToPins(
            convert.clone()
        )))
        .err(),
        Some(Refusal::Invalid)
    );
    // 255 is a byte: the Store decides (the panes are not as stated).
    convert.bookmarks[1].extra_panes = 255;
    assert!(submission(&execute(pb::CommandKind::ConvertBookmarksToPins(convert))).is_ok());
    // An empty `panes` arm would be a second encoding of `unsplit`.
    let pb::CommandKind::SetPinSplit(mut split) = decoded("submission_set_pin_split_panes") else {
        panic!()
    };
    split.split = Some(pb::SetPinSplitSplit::Panes(Box::default()));
    assert_eq!(
        submission(&execute(pb::CommandKind::SetPinSplit(split.clone()))).err(),
        Some(Refusal::Invalid)
    );
    // A list of two reaches the Store, which refuses it with a receipt.
    split.split = Some(pb::SetPinSplitSplit::Panes(Box::new(pb::PinPanes {
        ids: vec!["pin-1".into(), "pin-2".into()],
    })));
    assert!(submission(&execute(pb::CommandKind::SetPinSplit(split))).is_ok());
    // A pane without a URL, and a patch without a kind.
    let pb::CommandKind::CreateBookmark(mut create) =
        decoded("submission_create_bookmark_extra_panes")
    else {
        panic!()
    };
    create.extra_panes[0].url = None;
    assert_eq!(
        submission(&execute(pb::CommandKind::CreateBookmark(create))).err(),
        Some(Refusal::Invalid)
    );
    let pb::CommandKind::EditBookmark(mut edit) =
        decoded("submission_edit_bookmark_extra_panes_clear")
    else {
        panic!()
    };
    edit.extra_panes = Some(pb::ExtraPanesPatch { kind: None });
    assert_eq!(
        submission(&execute(pb::CommandKind::EditBookmark(edit))).err(),
        Some(Refusal::Invalid)
    );
    // A `set` of none reaches the Store, which refuses it (that is `clear`).
    let pb::CommandKind::EditBookmark(mut edit) =
        decoded("submission_edit_bookmark_extra_panes_set")
    else {
        panic!()
    };
    edit.extra_panes = Some(pb::ExtraPanesPatch {
        kind: Some(pb::ExtraPanesPatchKind::Set(Box::default())),
    });
    match submission(&execute(pb::CommandKind::EditBookmark(edit))) {
        Ok(Work::Execute(request)) => assert!(matches!(
            request.command,
            Command::EditBookmark(EditBookmark {
                extra_panes: Patch::Set(ref panes),
                ..
            }) if panes.is_empty()
        )),
        other => panic!("{other:?}"),
    }
    // The pane positions are packed varints, as protoc writes them; the
    // unpacked form is a wire type that the reference generators never write
    // here, and a position wider than 32 bits is out of range.
    assert_eq!(
        pb::NewPin::decode(&[0x2a, 0x03, 0x03, 0x01, 0x02])
            .unwrap()
            .panes,
        [3, 1, 2]
    );
    assert_eq!(
        pb::NewPin::decode(&[0x2a, 0x01, 0x03, 0x2a, 0x02, 0x01, 0x02])
            .unwrap()
            .panes,
        [3, 1, 2]
    );
    assert_eq!(
        pb::NewPin::decode(&[0x28, 0x03]).err(),
        Some(DecodeError::WrongWireType)
    );
    assert_eq!(
        pb::NewPin::decode(&[0x2a, 0x05, 0x80, 0x80, 0x80, 0x80, 0x10]).err(),
        Some(DecodeError::InvalidValue)
    );
    assert_eq!(
        pb::NewPin::decode(&[0x2a, 0x02, 0x80]).err(),
        Some(DecodeError::Truncated)
    );
    // Empty: nothing is written, as protoc omits it.
    assert!(pb::NewPin::default().encode().is_empty());
}

#[test]
fn the_rows_the_id_changes_and_the_follower_event_use_the_reference_messages() {
    let store = StoreId::from_bytes([2; 16]);
    let snapshot = |ticket: u64, revision: i64, content: Content| {
        event(Event::Completed {
            ticket: Ticket(ticket),
            completion: Completion::Snapshot(Box::new(Snapshot {
                store,
                revision: StoreRevision::new(revision).unwrap(),
                content,
            })),
        })
    };
    let member = |id: &str, title: &str| Pin {
        id: tab(id),
        owner: pins::Owner::Profile(profile("Default")),
        title: title.into(),
        url: format!("https://{}.test/", title.to_lowercase()),
        needs_metadata: false,
        partner: None,
        layout: Some("grid".into()),
        panes: vec![tab("pin-3"), tab("pin-1"), tab("pin-2")],
        last_seen_ms: None,
        images: [false, false],
        revision: 12,
        created_ms: 1_763_337_600_000,
        updated_ms: 1_763_337_600_500,
        icon: None,
        split_icon: None,
        override_title: None,
    };
    assert_eq!(
        snapshot(
            31,
            12,
            Content::Pins {
                scope: pins::Scope::Profile,
                generation: Generation::new(1).unwrap(),
                pending: None,
                pins: vec![
                    member("pin-1", "A"),
                    member("pin-2", "B"),
                    member("pin-3", "C")
                ],
            }
        ),
        reference("event_completed_snapshot_pins_panes")
    );
    let folder = |id: &str, parent: Option<&str>, title: &str| Bookmark {
        id: tab(id),
        parent: parent.map(tab),
        owner: default_tree(),
        folder: true,
        title: title.into(),
        url: "https://bookmark.phi/folder".into(),
        override_title: None,
        icon: "default".into(),
        folder_color: None,
        pane_icons: Vec::new(),
        split_icon: None,
        secondary_url: None,
        secondary_title: None,
        layout: None,
        extra_panes: Vec::new(),
        needs_metadata: false,
        last_seen_ms: None,
        images: [false, false],
        revision: 0,
        source: 0,
        created_ms: 0,
        updated_ms: 0,
    };
    assert_eq!(
        snapshot(
            32,
            13,
            Content::Bookmarks(vec![
                Bookmark {
                    created_ms: 1_763_337_000_000,
                    updated_ms: 1_763_337_000_000,
                    ..folder("root-1", None, "Bookmarks")
                },
                Bookmark {
                    source: 3,
                    created_ms: 1_763_337_100_000,
                    updated_ms: 1_763_337_200_000,
                    ..folder("folder-1", Some("root-1"), "Imported From Arc")
                },
                Bookmark {
                    folder: false,
                    title: "Four panes".into(),
                    url: "https://one.test/".into(),
                    secondary_url: Some("https://two.test/".into()),
                    secondary_title: Some("Two".into()),
                    layout: Some("grid".into()),
                    extra_panes: vec![
                        StoredPane {
                            url: "https://three.test/".into(),
                            title: Some("Three".into()),
                        },
                        StoredPane {
                            url: "https://four.test/".into(),
                            title: None,
                        },
                    ],
                    revision: 13,
                    created_ms: 1_763_337_600_000,
                    updated_ms: 1_763_337_600_500,
                    ..folder("tab-1", Some("folder-1"), "")
                },
            ])
        ),
        reference("event_completed_snapshot_bookmarks_extra_panes")
    );
    let changes = |ticket: u64, changes| {
        event(Event::Completed {
            ticket: Ticket(ticket),
            completion: Completion::PinIdChanges(changes),
        })
    };
    let pairs = |pairs: &[(&str, &str)]| {
        pairs
            .iter()
            .map(|(old, new)| (tab(old), tab(new)))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        changes(
            33,
            Some(vec![
                IdChanges {
                    owner: pins::Owner::Profile(profile("Default")),
                    changes: pairs(&[("pin-a", "pin-a1"), ("pin-b", "pin-b1")]),
                },
                IdChanges {
                    owner: pins::Owner::Profile(profile("Profile 1")),
                    changes: pairs(&[("pin-a", "pin-a2"), ("pin-b", "pin-b2")]),
                },
            ])
        ),
        reference("event_completed_pin_id_changes")
    );
    assert_eq!(
        changes(
            34,
            Some(vec![IdChanges {
                owner: pins::Owner::App,
                changes: pairs(&[("pin-a1", "pin-x"), ("pin-a2", "pin-x")]),
            }])
        ),
        reference("event_completed_pin_id_changes_widening")
    );
    assert_eq!(
        changes(35, None),
        reference("event_completed_pin_id_changes_none")
    );
    // A conversion that changed no ID is still a conversion.
    assert_eq!(
        pb::Event::decode(&changes(36, Some(Vec::new())))
            .unwrap()
            .kind,
        Some(pb::EventKind::Completed(Box::new(pb::Completed {
            ticket: 36,
            result: Some(pb::CompletedResult::PinIdChanges(Box::new(
                pb::PinIdChanges {
                    converted: true,
                    owners: Vec::new(),
                }
            ))),
        })))
    );
    assert_eq!(
        event(Event::PinScopeApplied {
            operation: operation(74),
            revision: StoreRevision::new(14).unwrap(),
        }),
        reference("event_pin_scope_applied")
    );
    assert!(matches!(
        submission(&reference("submission_read_pin_id_changes")),
        Ok(Work::PinIdChanges(read)) if read == operation(73)
    ));
    // An operation is sixteen bytes.
    assert_eq!(
        submission(
            &pb::Submission {
                work: Some(pb::SubmissionWork::ReadPinIdChanges(Box::new(
                    pb::ReadPinIdChanges {
                        operation: vec![1; 15],
                    }
                ))),
            }
            .encode()
        )
        .err(),
        Some(Refusal::Invalid)
    );
}

/// ABI 1.37: `SetPinIcon` decodes to the work, an absent icon is a reset, and
/// a value that is no icon is `INVALID_ARGUMENT` before any work.
#[test]
fn a_pin_icon_decodes_and_an_invalid_value_is_refused() {
    let tab = |id: &str| LocalTabId::new(id.into()).unwrap();
    assert!(matches!(
        submission(&reference("submission_set_pin_icon")),
        Ok(Work::SetPinIcon { pin, icon: Some(icon), .. })
            if pin == tab("pin-a") && icon == "emoji:1F680"
    ));
    assert!(matches!(
        submission(&reference("submission_set_pin_icon_reset")),
        Ok(Work::SetPinIcon { icon: None, .. })
    ));
    let long = "x".repeat(phi_store::data::pin_icon::MAX_PIN_ICON_BYTES + 1);
    for bad in ["", "default", "a\u{7}b", long.as_str()] {
        let encoded = pb::Submission {
            work: Some(pb::SubmissionWork::SetPinIcon(Box::new(pb::SetPinIcon {
                store: vec![2; 16],
                pin: "pin-a".into(),
                icon: Some(bad.into()),
            }))),
        }
        .encode();
        assert_eq!(
            submission(&encoded).err(),
            Some(Refusal::Invalid),
            "{bad:?}"
        );
    }
}

/// ABI 1.74: `SetRowIcons` decodes to the work, and a value that is no icon or
/// no color, a fifth page and an absent kind are `INVALID_ARGUMENT` before any
/// work.
#[test]
fn row_icons_decode_and_an_invalid_value_is_refused() {
    use phi_store::data::row_icons::Icons;
    let decoded = |name: &str| match submission(&reference(name)) {
        Ok(Work::SetRowIcons { icons, .. }) => icons,
        other => panic!("{:?}", other.err()),
    };
    let icon = |value: &str| Some(value.to_owned());
    assert_eq!(
        decoded("submission_set_row_icons_folder"),
        Icons::Folder {
            icon: icon("emoji:1F680"),
            color: icon("#A1B2C3"),
        }
    );
    assert_eq!(
        decoded("submission_set_row_icons_bookmark"),
        Icons::Bookmark {
            panes: vec![None, icon("emoji:1F3AF")],
            split: icon("phi:star"),
        }
    );
    assert_eq!(
        decoded("submission_set_row_icons_pin_split_reset"),
        Icons::PinSplit(None)
    );
    let folder = |icon: Option<String>, color: Option<String>| {
        pb::SetRowIconsIcons::Folder(Box::new(pb::FolderIcons { icon, color }))
    };
    let pages = |panes: Vec<String>| {
        pb::SetRowIconsIcons::Bookmark(Box::new(pb::BookmarkIcons { panes, split: None }))
    };
    for bad in [
        None,
        Some(folder(icon("default"), None)),
        Some(folder(None, icon("red"))),
        Some(pages(vec!["a\u{1f}b".into()])),
        Some(pages(vec!["phi:star".into(); 5])),
    ] {
        let encoded = pb::Submission {
            work: Some(pb::SubmissionWork::SetRowIcons(Box::new(pb::SetRowIcons {
                store: vec![2; 16],
                row: "tab-1".into(),
                icons: bad.clone(),
            }))),
        }
        .encode();
        assert_eq!(
            submission(&encoded).err(),
            Some(Refusal::Invalid),
            "{bad:?}"
        );
    }
}
