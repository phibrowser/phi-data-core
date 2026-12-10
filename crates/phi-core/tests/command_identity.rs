use phi_core::{commands::*, ids::*};

#[test]
fn bookmark_selection_digest_binds_gesture_order_optional_scope_and_destination() {
    use phi_core::bookmarks::{
        movement::{Destination, Owner, Parent},
        selection::{Gesture, Request as SelectionRequest},
    };
    let request = Request {
        operation: OperationId::from_bytes([7; 16]),
        store: StoreId::from_bytes([5; 16]),
        expected_revision: None,
        command: Command::MoveBookmarkSelection(SelectionRequest {
            gesture: Gesture::SpaceBatch,
            selection: ["c", "a", "a"]
                .into_iter()
                .map(|s| LocalTabId::new(s.into()).unwrap())
                .collect(),
            source_profile: LocalProfileId::new("Default".into()).unwrap(),
            source_space: None,
            destination: Destination {
                owner: Owner {
                    profile: LocalProfileId::new("Other".into()).unwrap(),
                    space: SpaceRef::Default,
                },
                parent: Parent::Explicit(LocalTabId::new("folder".into()).unwrap()),
            },
            index: Some(-3),
        }),
    };
    // Independent Python hashlib/struct encoding of tag 24 and the original
    // request, before filtering, duplicate handling or index clamping.
    assert_eq!(
        request
            .digest()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
        "bbdbd2d5ec9c37e9a7eca974e3a101b82d193876c8ff535b3e04875e140b78be"
    );
    for n in 0..9 {
        let mut changed = request.clone();
        let Command::MoveBookmarkSelection(c) = &mut changed.command else {
            panic!()
        };
        match n {
            0 => c.gesture = Gesture::Selection,
            1 => c.selection.swap(0, 1),
            2 => {
                c.selection.pop();
            }
            3 => c.source_profile = LocalProfileId::new("default".into()).unwrap(),
            4 => c.source_space = Some(SpaceRef::Default),
            5 => c.destination.owner.profile = LocalProfileId::new("Default".into()).unwrap(),
            6 => {
                c.destination.owner.space =
                    SpaceRef::Space(LocalSpaceId::new("space".into()).unwrap())
            }
            7 => c.destination.parent = Parent::UseRoot,
            _ => c.index = Some(0),
        }
        assert_ne!(request.digest(), changed.digest(), "field {n}");
    }
}

#[test]
fn space_opacity_digest_keeps_presence_appearance_and_exact_finite_bits() {
    use phi_core::{bookmarks::editing::Patch, numeric::FiniteReal};
    let request = Request {
        operation: OperationId::from_bytes([7; 16]),
        store: StoreId::from_bytes([5; 16]),
        expected_revision: None,
        command: Command::EditSpaceOpacity(EditSpaceOpacity {
            id: LocalSpaceId::new("space".into()).unwrap(),
            light: Patch::Set(FiniteReal::new(0.123456789).unwrap()),
            dark: Patch::Clear,
        }),
    };
    // Independent Python hashlib/struct: tag 22, patch tags, big-endian f64.
    assert_eq!(
        request
            .digest()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
        "3141f1091f36a55cf41b84e0636bd6ee14216f7f1f33457878620cb11a91c981"
    );
    for index in 0..5 {
        let mut changed = request.clone();
        let Command::EditSpaceOpacity(c) = &mut changed.command else {
            panic!()
        };
        match index {
            0 => c.light = Patch::Keep,
            1 => c.light = Patch::Clear,
            2 => c.dark = Patch::Keep,
            3 => std::mem::swap(&mut c.light, &mut c.dark),
            _ => c.light = Patch::Set(FiniteReal::new(0.1234).unwrap()),
        }
        assert_ne!(request.digest(), changed.digest());
    }
    assert_eq!(FiniteReal::new(0.0), FiniteReal::new(-0.0));
    assert!(FiniteReal::new(f64::NAN).is_err());
}

#[test]
fn space_theme_digest_distinguishes_clear_empty_pin_color_and_exact_strings() {
    let request = Request {
        operation: OperationId::from_bytes([7; 16]),
        store: StoreId::from_bytes([5; 16]),
        expected_revision: None,
        command: Command::SetSpaceTheme(SetSpaceTheme {
            id: LocalSpaceId::new("space".into()).unwrap(),
            theme: SpaceTheme::Pinned {
                theme: "é".into(),
                resolved_color_hex: "#fff".into(),
            },
            keep_palette: false,
        }),
    };
    // Independent Python hashlib: tag 21, choice byte and length-prefixed UTF-8.
    assert_eq!(
        request
            .digest()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
        "755bec7d60301752deeadf198fea4a1a37cda0e3ccb14e73f6e0c7945ecc9bb2"
    );
    for theme in [
        SpaceTheme::FollowGlobal,
        SpaceTheme::Pinned {
            theme: "".into(),
            resolved_color_hex: "#fff".into(),
        },
        SpaceTheme::Pinned {
            theme: "e\u{301}".into(),
            resolved_color_hex: "#fff".into(),
        },
        SpaceTheme::Pinned {
            theme: "é".into(),
            resolved_color_hex: "#000".into(),
        },
    ] {
        let mut changed = request.clone();
        let Command::SetSpaceTheme(c) = &mut changed.command else {
            panic!()
        };
        c.theme = theme;
        assert_ne!(request.digest(), changed.digest());
    }
}

#[test]
fn space_theme_keep_palette_is_a_trailing_extension_hashed_only_when_set() {
    let hex = |request: &Request| {
        request
            .digest()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };
    let request = |theme: SpaceTheme, keep_palette: bool| Request {
        operation: OperationId::from_bytes([7; 16]),
        store: StoreId::from_bytes([5; 16]),
        expected_revision: None,
        command: Command::SetSpaceTheme(SetSpaceTheme {
            id: LocalSpaceId::new("space".into()).unwrap(),
            theme,
            keep_palette,
        }),
    };
    let pinned = || SpaceTheme::Pinned {
        theme: "é".into(),
        resolved_color_hex: "#fff".into(),
    };
    // Independent Python hashlib: the encoding before ABI 1.66, then one
    // trailing byte 1 when the flag is set.
    for (theme, without, with) in [
        (
            pinned(),
            "755bec7d60301752deeadf198fea4a1a37cda0e3ccb14e73f6e0c7945ecc9bb2",
            "6b1405dba59272abd5c9215202994f9673cd3e2d18383307b6d44af212b7831e",
        ),
        (
            SpaceTheme::FollowGlobal,
            "f6f69a1d2ba7611914c7f00be99ed28af446d9095a7d97ec7e18c161cbbfc6dd",
            "9c97a3b59165e0ae54e7a0395ef2acc8b3d9d8a860487b89b7699f1837d4bf52",
        ),
    ] {
        assert_eq!(hex(&request(theme.clone(), false)), without);
        assert_eq!(hex(&request(theme, true)), with);
    }
}

#[test]
fn space_order_digest_keeps_order_count_and_exact_identity_bytes() {
    let request = Request {
        operation: OperationId::from_bytes([7; 16]),
        store: StoreId::from_bytes([5; 16]),
        expected_revision: None,
        command: Command::ReorderSpaces(
            ["c", "a", "b"]
                .into_iter()
                .map(|s| LocalSpaceId::new(s.into()).unwrap())
                .collect(),
        ),
    };
    // Independent Python hashlib: tag 20 and u64 count/UTF-8 byte lengths.
    assert_eq!(
        request
            .digest()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
        "c4d3f1255c89423f27911fc71192dbb1984f1b733b22c33643518d5ae458c1c2"
    );
    for ids in [
        vec!["a", "c", "b"],
        vec!["c", "a"],
        vec!["c", "a", "a"],
        vec!["C", "a", "b"],
    ] {
        let mut changed = request.clone();
        changed.command = Command::ReorderSpaces(
            ids.into_iter()
                .map(|s| LocalSpaceId::new(s.into()).unwrap())
                .collect(),
        );
        assert_ne!(request.digest(), changed.digest());
    }
}

#[test]
fn space_rebind_digest_binds_exact_space_and_local_profile() {
    let request = Request {
        operation: OperationId::from_bytes([7; 16]),
        store: StoreId::from_bytes([5; 16]),
        expected_revision: None,
        command: Command::RebindSpace(RebindSpace {
            id: LocalSpaceId::new("space".into()).unwrap(),
            profile: LocalProfileId::new("Other".into()).unwrap(),
        }),
    };
    // Independent Python hashlib: tag 19, exact length-prefixed UTF-8 IDs.
    assert_eq!(
        request
            .digest()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
        "218d0efce3e74956da423a3cbc88df5a4f8707d2d9bc6bab2457b5730531ca01"
    );
    for n in 0..2 {
        let mut changed = request.clone();
        let Command::RebindSpace(c) = &mut changed.command else {
            panic!()
        };
        if n == 0 {
            c.id = LocalSpaceId::new("Space".into()).unwrap();
        } else {
            c.profile = LocalProfileId::new("other".into()).unwrap();
        }
        assert_ne!(changed.digest(), request.digest());
    }
}

#[test]
fn space_creation_has_independent_ids_digest_and_a_typed_bounded_receipt() {
    let request = Request {
        operation: OperationId::from_bytes([7; 16]),
        store: StoreId::from_bytes([5; 16]),
        expected_revision: None,
        command: Command::CreateSpace(CreateSpace {
            profile: LocalProfileId::new("Default".into()).unwrap(),
            name: "é".into(),
            color_hex: "#fff".into(),
            icon_name: "work".into(),
            root_title: "书签".into(),
            after: None,
        }),
    };
    // Independently computed with Python hashlib and RFC UUID bit placement.
    assert_eq!(
        request
            .digest()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
        "23316aecffa0a5ad8380d654116b077aaecc63300462782885c5912dc3795f4f"
    );
    // An insert-after anchor appends a marker byte and the length-framed id;
    // without one the pre-anchor digest above is unchanged (also from hashlib).
    let mut anchored = request.clone();
    let Command::CreateSpace(c) = &mut anchored.command else {
        panic!()
    };
    c.after = Some(LocalSpaceId::new("default-space".into()).unwrap());
    assert_eq!(
        anchored
            .digest()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
        "bd6c43b8dbe1683ac9179e793e5c51bfab690247415d04879d9927ae6c6b7400"
    );
    let id = generate_local_space_id(request.store, request.operation, 0);
    assert_eq!(id.as_str(), "7D09B00B-709B-80CC-93A7-8D8E3C4989D7");
    assert_ne!(
        id.as_str(),
        generate_local_tab_id(request.store, request.operation, 0).as_str()
    );
    assert_ne!(
        id.as_str(),
        generate_space_uuid(request.store, request.operation, 0).as_str()
    );
    let outcome = Outcome::SpaceCreated {
        revision: StoreRevision::new(9).unwrap(),
        id: LocalSpaceId::new("s".into()).unwrap(),
        root: LocalTabId::new("r".into()).unwrap(),
    };
    let mut literal = vec![1, 7];
    literal.extend(9i64.to_be_bytes());
    literal.extend(1u64.to_be_bytes());
    literal.push(b's');
    literal.extend(1u64.to_be_bytes());
    literal.push(b'r');
    assert_eq!(outcome.encode(), literal);
    assert_eq!(Outcome::decode(&literal).unwrap(), outcome);
    for end in 0..literal.len() {
        assert!(Outcome::decode(&literal[..end]).is_err());
    }
    let mut invalid = literal.clone();
    invalid.extend([0]);
    assert!(Outcome::decode(&invalid).is_err());
    let mut invalid = literal.clone();
    invalid[10..18].copy_from_slice(&u64::MAX.to_be_bytes());
    assert!(Outcome::decode(&invalid).is_err());
    let mut invalid = literal.clone();
    invalid[19..27].copy_from_slice(&0u64.to_be_bytes());
    invalid.pop();
    assert!(Outcome::decode(&invalid).is_err());
    for n in 0..7 {
        let mut changed = request.clone();
        let Command::CreateSpace(c) = &mut changed.command else {
            panic!()
        };
        match n {
            0 => c.profile = LocalProfileId::new("Other".into()).unwrap(),
            1 => c.name.push('x'),
            2 => c.color_hex.push('x'),
            3 => c.icon_name.push('x'),
            4 => c.root_title.push('x'),
            5 => c.after = Some(LocalSpaceId::new("x".into()).unwrap()),
            _ => c.after = Some(LocalSpaceId::new("default-spacf".into()).unwrap()),
        }
        assert_ne!(changed.digest(), request.digest());
        assert_ne!(changed.digest(), anchored.digest());
    }
}

#[test]
fn space_content_digest_keeps_exact_optional_strings_and_owner_identity() {
    let request = Request {
        operation: OperationId::from_bytes([7; 16]),
        store: StoreId::from_bytes([5; 16]),
        expected_revision: None,
        command: Command::EditSpace(EditSpace {
            id: LocalSpaceId::new("space".into()).unwrap(),
            name: Some("é".into()),
            color_hex: Some(String::new()),
            icon_name: None,
        }),
    };
    // Independent Python hashlib, u32 tag 17 and u64 UTF-8 lengths.
    assert_eq!(
        request
            .digest()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
        "e371f11383fcd18600a842e76b7c71f873906dfe338fe8861ac3c273e4400cec"
    );
    for index in 0..4 {
        let mut changed = request.clone();
        let Command::EditSpace(c) = &mut changed.command else {
            panic!()
        };
        match index {
            0 => c.name = Some("e\u{301}".into()),
            1 => c.color_hex = None,
            2 => c.icon_name = Some(String::new()),
            _ => c.id = LocalSpaceId::new("Space".into()).unwrap(),
        }
        assert_ne!(changed.digest(), request.digest());
    }
    let mut retry = request.clone();
    retry.operation = OperationId::from_bytes([8; 16]);
    assert_eq!(retry.digest(), request.digest());
}

#[test]
fn repair_application_digest_and_completion_receipt_match_independent_framing() {
    let request = Request {
        operation: OperationId::from_bytes([7; 16]),
        store: StoreId::from_bytes([5; 16]),
        expected_revision: Some(StoreRevision::new(9).unwrap()),
        command: Command::ApplyPinRepair(phi_core::pin_identity::resolution::Apply {
            case: OperationId::from_bytes([3; 16]),
            evidence_digest: [4; 32],
            decision: OperationId::from_bytes([6; 16]),
            generation: Generation::new(4).unwrap(),
        }),
    };
    // Python hashlib over the documented fixed-width framing, not Rust output.
    let digest = request
        .digest()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    assert_eq!(
        digest,
        "d8e86b78aabba5872410510c92445c3da9667e0a995387c1172fc552694e3afb"
    );
    let mut retry = request.clone();
    retry.operation = OperationId::from_bytes([8; 16]);
    assert_eq!(retry.digest(), request.digest());
    retry.expected_revision = None;
    assert_ne!(retry.digest(), request.digest());
    let outcome = Outcome::PinRepairResolved {
        revision: StoreRevision::new(9).unwrap(),
        case: OperationId::from_bytes([3; 16]),
    };
    let mut exact = vec![1, 6];
    exact.extend(9i64.to_be_bytes());
    exact.extend([3; 16]);
    assert_eq!(outcome.encode(), exact);
    assert_eq!(Outcome::decode(&exact).unwrap(), outcome);
    for end in 0..exact.len() {
        assert!(Outcome::decode(&exact[..end]).is_err());
    }
    exact.push(0);
    assert!(Outcome::decode(&exact).is_err());
    for (code, reason) in [
        (19u16, Rejection::RepairDecisionRequired),
        (20, Rejection::RepairApplicationBlocked),
        (21, Rejection::RepairAlreadyResolved),
    ] {
        let value = Outcome::Rejected {
            revision: StoreRevision::new(9).unwrap(),
            reason,
        };
        let mut bytes = vec![1, 2];
        bytes.extend(9i64.to_be_bytes());
        bytes.extend(code.to_be_bytes());
        assert_eq!(value.encode(), bytes);
        assert_eq!(Outcome::decode(&bytes).unwrap(), value);
    }
}

#[test]
fn repair_decision_digest_and_receipt_match_independent_framing() {
    use phi_core::pin_identity::resolution::{Action, Choice, Contribution, Decision};
    let source = LocalTabId::new("source-1\0é".into()).unwrap();
    let decision = Decision {
        case: OperationId::from_bytes([3; 16]),
        evidence_digest: [4; 32],
        generation: Generation::new(4).unwrap(),
        sources: vec![(source.clone(), StoreRevision::new(7).unwrap())],
        choices: vec![Choice {
            contribution: Contribution {
                candidate: 1,
                source,
            },
            action: Action::KeepNew { partner: None },
        }],
    };
    // Independently framed with Python struct/SHA-256, including embedded NUL
    // and the UTF-8 byte count rather than Unicode character count.
    let hex = "7068692d70696e2d6465636973696f6e2d76310003030303030303030303030303030303040404040404040404040404040404040404040404040404040404040404040400000000000000040000000000000001000000000000000b736f757263652d3100c3a9000000000000000700000000000000010000000000000001000000000000000b736f757263652d3100c3a901";
    let bytes: Vec<_> = hex
        .as_bytes()
        .chunks_exact(2)
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
        .collect();
    assert_eq!(decision.encode(), bytes);
    assert_eq!(Decision::decode(&bytes).unwrap(), decision);
    let mut request = Request {
        operation: OperationId::from_bytes([6; 16]),
        store: StoreId::from_bytes([5; 16]),
        expected_revision: Some(StoreRevision::new(9).unwrap()),
        command: Command::RecordPinRepairDecision(decision),
    };
    assert_eq!(
        request
            .digest()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
        "d6b3fda2211d41954ffc610c741e5eb83424829c83e6fd217ddb11c2d3668eec"
    );
    let digest = request.digest();
    request.operation = OperationId::from_bytes([7; 16]);
    assert_eq!(request.digest(), digest);
    request.expected_revision = None;
    assert_ne!(request.digest(), digest);
    let outcome = Outcome::PinRepairDecisionRecorded {
        revision: StoreRevision::new(10).unwrap(),
        case: OperationId::from_bytes([3; 16]),
    };
    let mut encoded = vec![1, 5, 0, 0, 0, 0, 0, 0, 0, 10];
    encoded.extend([3; 16]);
    assert_eq!(outcome.encode(), encoded);
    assert_eq!(Outcome::decode(&encoded).unwrap(), outcome);
    for end in 0..encoded.len() {
        assert!(Outcome::decode(&encoded[..end]).is_err());
    }
    encoded.push(0);
    assert!(Outcome::decode(&encoded).is_err());
    for (reason, tag) in [
        (Rejection::StaleRepairEvidence, 16),
        (Rejection::InvalidRepairDecision, 17),
        (Rejection::RepairDecisionAlreadyRecorded, 18),
    ] {
        let result = Outcome::Rejected {
            revision: StoreRevision::new(10).unwrap(),
            reason,
        };
        let bytes = result.encode();
        assert_eq!(&bytes[10..], &[0, tag]);
        assert_eq!(Outcome::decode(&bytes).unwrap(), result);
    }
}

#[test]
fn repair_rejection_receipt_binds_exact_case_and_rejects_wrong_lengths() {
    let mut expected = vec![1, 2, 0, 0, 0, 0, 0, 0, 0, 7, 0, 15];
    expected.extend(0u8..16);
    let case = OperationId::from_bytes(std::array::from_fn(|i| i as u8));
    let outcome = Outcome::Rejected {
        revision: StoreRevision::new(7).unwrap(),
        reason: Rejection::PinIdentityRepairRequired(case),
    };
    assert_eq!(outcome.encode(), expected);
    assert_eq!(Outcome::decode(&expected).unwrap(), outcome);
    for end in 0..expected.len() {
        assert!(Outcome::decode(&expected[..end]).is_err());
    }
    let mut trailing = expected.clone();
    trailing.push(0);
    assert!(Outcome::decode(&trailing).is_err());
    for reason in 0..=16 {
        if reason == 15 {
            continue;
        }
        let mut invalid = expected.clone();
        invalid[11] = reason;
        assert!(Outcome::decode(&invalid).is_err());
        // Existing reasons retain the exact 12-byte representation.
        if (1..=14).contains(&reason) {
            let legacy = &invalid[..12];
            assert_eq!(Outcome::decode(legacy).unwrap().encode(), legacy);
        }
    }
}

#[test]
fn split_command_digest_preserves_layout_patch_intent_and_exact_partner() {
    use phi_core::{
        bookmarks::editing::Patch,
        pins::{Owner, SetPinSplit},
    };
    let mut command = request();
    command.command = Command::SetPinSplit(SetPinSplit {
        panes: Vec::new(),
        id: LocalTabId::new("pin\0中文".into()).unwrap(),
        owner: Owner::Profile(LocalProfileId::new("P".into()).unwrap()),
        scope_generation: Generation::new(9).unwrap(),
        partner: Some(LocalTabId::new("pair".into()).unwrap()),
        layout: Patch::Set("vertical".into()),
    });
    let expected = command.digest();
    assert_eq!(
        expected
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
        "67488b0b9663f62b1414206c25e4db5e5316677e4c2a7bfd87ac845e4ad9b65e"
    );
    for case in 0..9 {
        let mut next = command.clone();
        let Command::SetPinSplit(c) = &mut next.command else {
            panic!()
        };
        match case {
            0 => c.id = LocalTabId::new("another".into()).unwrap(),
            1 => c.owner = Owner::App,
            2 => c.scope_generation = Generation::new(10).unwrap(),
            3 => c.partner = None,
            4 => c.layout = Patch::Keep,
            5 => c.layout = Patch::Clear,
            6 => c.layout = Patch::Set(String::new()),
            7 => next.expected_revision = None,
            _ => next.store = StoreId::from_bytes([9; 16]),
        }
        assert_ne!(next.digest(), expected, "{case}");
    }
}

#[test]
fn pin_transfer_digest_covers_owners_generation_hint_and_index_interpretation() {
    use phi_core::pins::{Owner, Transfer, TransferRequest};
    let mut command = request();
    command.command = Command::TransferPin(TransferRequest {
        transfer: Transfer {
            id: LocalTabId::new("pin\0中文".into()).unwrap(),
            source: Owner::Space {
                profile: LocalProfileId::new("P".into()).unwrap(),
                space: SpaceRef::Default,
            },
            target: Owner::Space {
                profile: LocalProfileId::new("Q".into()).unwrap(),
                space: SpaceRef::Space(LocalSpaceId::new("dest".into()).unwrap()),
            },
            partner_hint: Some(LocalTabId::new("pair".into()).unwrap()),
            index: -2,
            index_includes_source: true,
        },
        scope_generation: Generation::new(9).unwrap(),
    });
    // Independently serialized with Python struct/SHA-256, not a Rust oracle.
    let expected = command.digest();
    assert_eq!(
        expected
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
        "3312e26635b802b841e0a3f06f4ab2bc0546a56d90f7c20f45c4f671565c6247"
    );
    for change in 0..9 {
        let mut next = command.clone();
        let Command::TransferPin(pin) = &mut next.command else {
            panic!()
        };
        match change {
            0 => pin.transfer.id = LocalTabId::new("other".into()).unwrap(),
            1 => pin.transfer.source = Owner::App,
            2 => pin.transfer.target = Owner::App,
            3 => pin.scope_generation = Generation::new(10).unwrap(),
            4 => pin.transfer.partner_hint = None,
            5 => pin.transfer.index = 0,
            6 => pin.transfer.index_includes_source = false,
            7 => next.expected_revision = None,
            _ => next.store = StoreId::from_bytes([9; 16]),
        }
        assert_ne!(next.digest(), expected, "{change}");
    }
}

#[test]
fn pin_delete_digest_covers_physical_owner_scope_and_revision() {
    let mut command = request();
    command.command = Command::DeletePin(phi_core::pins::Delete {
        only_this_pane: false,
        id: LocalTabId::new("pin\0中文".into()).unwrap(),
        owner: phi_core::pins::Owner::Space {
            profile: LocalProfileId::new("P".into()).unwrap(),
            space: SpaceRef::Default,
        },
        scope_generation: Generation::new(9).unwrap(),
    });
    let expected = command.digest();
    assert_eq!(
        expected
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
        "ed6152dd7c464282d47006e296afc96b452f2cd279278bc0e117c4eb242ba095"
    );
    for change in 0..5 {
        let mut next = command.clone();
        let Command::DeletePin(pin) = &mut next.command else {
            panic!()
        };
        match change {
            0 => pin.id = LocalTabId::new("other".into()).unwrap(),
            1 => pin.owner = phi_core::pins::Owner::App,
            2 => pin.scope_generation = Generation::new(10).unwrap(),
            3 => next.expected_revision = None,
            _ => next.store = StoreId::from_bytes([9; 16]),
        }
        assert_ne!(next.digest(), expected);
    }
}

#[test]
fn pin_creation_digest_and_identity_allocation_match_independent_vectors() {
    use phi_core::{
        bookmarks::creation::UrlInput,
        pins::{Create, NewPin, Owner},
    };
    let mut request = request();
    request.command = Command::CreatePins(Create {
        owner: Owner::Space {
            profile: LocalProfileId::new("P".into()).unwrap(),
            space: SpaceRef::Default,
        },
        scope_generation: Generation::new(9).unwrap(),
        index: Some(-2),
        entries: vec![
            NewPin {
                panes: Vec::new(),
                title: "NUL\0中文".into(),
                url: UrlInput::Serialized("https://new.test/".into()),
                partner: Some(1),
                layout: Some("vertical".into()),
            },
            NewPin {
                panes: Vec::new(),
                title: "".into(),
                url: UrlInput::UserText("example.test".into()),
                partner: Some(0),
                layout: None,
            },
        ],
    });
    let digest = request.digest();
    assert_eq!(
        digest
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
        "fb971184fafad8c09c965b7af3330016784c226b9040026e14950a923dd31be6"
    );
    for field in 0..9 {
        let mut changed = request.clone();
        let Command::CreatePins(c) = &mut changed.command else {
            panic!()
        };
        match field {
            0 => c.owner = Owner::App,
            1 => c.scope_generation = Generation::new(10).unwrap(),
            2 => c.index = None,
            3 => c.entries.reverse(),
            4 => c.entries[0].partner = None,
            5 => c.entries[0].layout = None,
            6 => c.entries[0].title = "different".into(),
            7 => c.entries[0].url = UrlInput::UserText("https://new.test/".into()),
            _ => c.entries.pop().map(|_| ()).unwrap(),
        }
        assert_ne!(changed.digest(), digest);
    }
    let lineage = generate_pin_lineage(request.store, request.operation, 0);
    assert_eq!(
        lineage.as_str().to_owned(),
        "79926f7c-970e-88c2-8546-1f52d7fe2bc9"
    );
    assert_ne!(
        lineage.as_str().to_uppercase(),
        generate_local_tab_id(request.store, request.operation, 0).as_str()
    );
    assert_ne!(
        lineage,
        generate_pin_lineage(request.store, request.operation, 1)
    );
    assert_ne!(
        lineage,
        generate_pin_lineage(StoreId::from_bytes([3; 16]), request.operation, 0)
    );
    assert_ne!(
        lineage,
        generate_pin_lineage(request.store, OperationId::from_bytes([3; 16]), 0)
    );
}

/// Wider splits (M5): a new argument is a trailing extension hashed only when
/// present, so every solo and pair request above keeps its ABI 1.33 digest
/// (those vectors are unchanged), and a wide request differs from it. The
/// wide vectors are independently framed with Python struct/SHA-256.
#[test]
fn wide_split_arguments_extend_pin_digests_only_when_present() {
    use phi_core::{
        bookmarks::{creation::UrlInput, editing::Patch},
        pins::{Create, Delete, NewPin, Owner, SetPinSplit},
    };
    let hex = |request: &Request| {
        request
            .digest()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };
    let tab = |s: &str| LocalTabId::new(s.into()).unwrap();
    let mut split = request();
    split.command = Command::SetPinSplit(SetPinSplit {
        id: tab("pin\0中文"),
        owner: Owner::Profile(LocalProfileId::new("P".into()).unwrap()),
        scope_generation: Generation::new(9).unwrap(),
        partner: None,
        layout: Patch::Set("vertical".into()),
        panes: vec![tab("pin\0中文"), tab("pair"), tab("third")],
    });
    assert_eq!(
        hex(&split),
        "4f51ea02d5a302a80c709176a6623fff03cf101f5486466fba4dc47aa02cdb0b"
    );
    let mut delete = request();
    delete.command = Command::DeletePin(Delete {
        id: tab("pin\0中文"),
        owner: Owner::Space {
            profile: LocalProfileId::new("P".into()).unwrap(),
            space: SpaceRef::Default,
        },
        scope_generation: Generation::new(9).unwrap(),
        only_this_pane: true,
    });
    assert_eq!(
        hex(&delete),
        "1db71e0da34974456f47af830383cfd889e5c2336443e9528e11bd3083f9a844"
    );
    let entry = |title: &str| NewPin {
        title: title.into(),
        url: UrlInput::Serialized(format!("https://{title}.test/")),
        partner: None,
        layout: Some("vertical".into()),
        panes: vec![2, 0, 1],
    };
    let mut create = request();
    create.command = Command::CreatePins(Create {
        owner: Owner::Space {
            profile: LocalProfileId::new("P".into()).unwrap(),
            space: SpaceRef::Default,
        },
        scope_generation: Generation::new(9).unwrap(),
        index: Some(-2),
        entries: vec![entry("one"), entry("two"), entry("three")],
    });
    assert_eq!(
        hex(&create),
        "cdf992c86be4aed722ed2017b6d8b9c816ead6e0c1dd71f196e69d9ab382862f"
    );
    // Removing the extension gives the solo/pair framing, a different digest;
    // each element of the extension is bound.
    let without = |mut request: Request| {
        match &mut request.command {
            Command::SetPinSplit(c) => c.panes.clear(),
            Command::DeletePin(c) => c.only_this_pane = false,
            Command::CreatePins(c) => c.entries.iter_mut().for_each(|e| e.panes.clear()),
            _ => unreachable!(),
        }
        request
    };
    for wide in [&split, &delete, &create] {
        assert_ne!(without(wide.clone()).digest(), wide.digest());
    }
    let mut reordered = split.clone();
    let Command::SetPinSplit(c) = &mut reordered.command else {
        unreachable!()
    };
    c.panes.swap(1, 2);
    assert_ne!(reordered.digest(), split.digest());
    let mut reordered = create.clone();
    let Command::CreatePins(c) = &mut reordered.command else {
        unreachable!()
    };
    c.entries[2].panes = vec![0, 1, 2];
    assert_ne!(reordered.digest(), create.digest());
}

#[test]
fn pin_edit_digest_binds_scope_generation_owner_and_exact_optional_fields() {
    use phi_core::{
        bookmarks::creation::UrlInput,
        pins::{Edit, Owner},
    };
    let mut request = request();
    request.command = Command::EditPin(Edit {
        id: LocalTabId::new("pin-a".into()).unwrap(),
        owner: Owner::Space {
            profile: LocalProfileId::new("P".into()).unwrap(),
            space: SpaceRef::Default,
        },
        scope_generation: Generation::new(9).unwrap(),
        title: Some("NUL\0中文".into()),
        url: Some(UrlInput::Serialized("https://new.test/".into())),
    });
    let digest = request.digest();
    assert_eq!(
        digest
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
        "6eb5f1fe9198736307318501ecd2916a7760bdd4a7773bb8f40fb9eda910bb4c"
    );
    for field in 0..5 {
        let mut changed = request.clone();
        let Command::EditPin(c) = &mut changed.command else {
            panic!()
        };
        match field {
            0 => c.scope_generation = Generation::new(10).unwrap(),
            1 => c.owner = Owner::Profile(LocalProfileId::new("P".into()).unwrap()),
            2 => c.title = None,
            3 => c.url = None,
            _ => c.url = Some(UrlInput::UserText("https://new.test/".into())),
        }
        assert_ne!(changed.digest(), digest);
    }
    let outcome = Outcome::Rejected {
        revision: StoreRevision::new(7).unwrap(),
        reason: Rejection::StaleScope,
    };
    assert_eq!(Outcome::decode(&outcome.encode()).unwrap(), outcome);
}

fn request() -> Request {
    Request {
        operation: OperationId::from_bytes([2; 16]),
        store: StoreId::from_bytes([1; 16]),
        expected_revision: Some(StoreRevision::new(7).unwrap()),
        command: Command::RenameBookmark(RenameBookmark {
            id: LocalTabId::new("a".into()).unwrap(),
            profile: LocalProfileId::new("Default".into()).unwrap(),
            space: SpaceRef::Default,
            title: "x".into(),
            empty_title: EmptyTitle::Preserve,
        }),
    }
}

#[test]
fn command_identity_is_store_and_intent_bound_but_not_retry_identity_bound() {
    let request = request();
    let actual: String = request
        .digest()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(
        actual,
        "57bd747a781c0febb0de685181b23d999c721ba1af7c69afca99383756d6d446"
    );
    let mut retry = request.clone();
    retry.operation = OperationId::from_bytes([3; 16]);
    assert_eq!(request.digest(), retry.digest());
    retry.store = StoreId::from_bytes([4; 16]);
    assert_ne!(request.digest(), retry.digest());
    retry = request.clone();
    retry.expected_revision = None;
    assert_ne!(request.digest(), retry.digest());
    let mut changed = request.clone();
    let Command::RenameBookmark(edit) = &mut changed.command else {
        panic!("expected rename")
    };
    edit.title = "x\0".into();
    assert_ne!(request.digest(), changed.digest());
}

#[test]
fn setting_command_digest_freezes_key_scalar_case_and_exact_value() {
    use phi_core::{settings::Key, wire::Scalar};
    for (key, value, expected) in [
        (
            Key::LayoutMode,
            Scalar::String("balanced".into()),
            "c5559b0a8602b4dee9049a225767bde84334fb030159dfcbb2d06906b33a5dc4",
        ),
        (
            Key::Appearance,
            Scalar::Int(-1),
            "e75bf710190d554d6d0add3d21944187326583c9388a2b2e9e6e0fcff5a98156",
        ),
        (
            Key::AlwaysShowURLPath,
            Scalar::Bool(false),
            "4545b359904af6bb568d16689ddf4bf063c54b1e7f91e04f5b65660325e1f432",
        ),
    ] {
        let mut request = request();
        request.command = Command::EditSetting { key, value };
        let hash = request.digest();
        assert_eq!(
            hash.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            expected
        );
        request.command = Command::EditSetting {
            key,
            value: Scalar::String("balanced\0".into()),
        };
        assert_ne!(request.digest(), hash);
    }
    let outcome = Outcome::Rejected {
        revision: StoreRevision::new(7).unwrap(),
        reason: Rejection::InvalidSetting,
    };
    let bytes = outcome.encode();
    assert_eq!(&bytes[10..], &[0, 13]);
    assert_eq!(Outcome::decode(&bytes).unwrap(), outcome);
}

#[test]
fn receipt_outcomes_preserve_revision_and_reject_truncated_or_future_formats() {
    for (outcome, hex) in [
        (
            Outcome::Changed(StoreRevision::new(7).unwrap()),
            "01000000000000000007",
        ),
        (
            Outcome::Unchanged(StoreRevision::new(i64::MAX).unwrap()),
            "01017fffffffffffffff",
        ),
        (
            Outcome::Rejected {
                revision: StoreRevision::new(3).unwrap(),
                reason: Rejection::StaleRevision,
            },
            "010200000000000000030001",
        ),
    ] {
        let bytes: Vec<_> = hex
            .as_bytes()
            .chunks_exact(2)
            .map(|b| u8::from_str_radix(std::str::from_utf8(b).unwrap(), 16).unwrap())
            .collect();
        assert_eq!(outcome.encode(), bytes);
        assert_eq!(Outcome::decode(&bytes).unwrap(), outcome);
        for length in 0..bytes.len() {
            assert!(Outcome::decode(&bytes[..length]).is_err());
        }
        let mut bad = bytes.clone();
        bad[0] = 2;
        assert!(Outcome::decode(&bad).is_err());
        bad = bytes.clone();
        bad.push(0);
        assert!(Outcome::decode(&bad).is_err());
        bad = bytes.clone();
        bad[2] = 0xff;
        assert!(Outcome::decode(&bad).is_err());
    }
}

#[test]
fn batch_move_digest_covers_selection_order_owners_parent_and_original_index() {
    use phi_core::bookmarks::movement::{Destination, MoveRequest, Owner, Parent, Selection};
    let mut request = request();
    request.command = Command::MoveBookmarks(MoveRequest {
        selection: Selection::new(
            ["f", "c", "f"]
                .map(|s| LocalTabId::new(s.into()).unwrap())
                .into(),
        )
        .unwrap(),
        source: Owner {
            profile: LocalProfileId::new("A".into()).unwrap(),
            space: SpaceRef::Default,
        },
        destination: Destination {
            owner: Owner {
                profile: LocalProfileId::new("B".into()).unwrap(),
                space: SpaceRef::Space(LocalSpaceId::new("work".into()).unwrap()),
            },
            parent: Parent::Explicit(LocalTabId::new("folder".into()).unwrap()),
        },
        index: Some(-1),
    });
    assert_eq!(
        request
            .digest()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
        "2caa1b20c80c55992df129ba781bb4633c80f36c67a24e97c8b61bca4441becb"
    );
    let mut changed = request.clone();
    let Command::MoveBookmarks(command) = &mut changed.command else {
        panic!()
    };
    command.index = None;
    assert_ne!(request.digest(), changed.digest());
    changed = request.clone();
    let Command::MoveBookmarks(command) = &mut changed.command else {
        panic!()
    };
    command.selection = Selection::new(
        ["f", "c"]
            .map(|s| LocalTabId::new(s.into()).unwrap())
            .into(),
    )
    .unwrap();
    assert_ne!(request.digest(), changed.digest());
}

#[test]
fn appended_structural_rejections_have_distinct_stable_receipt_codes() {
    for (code, reason) in [
        (6, Rejection::InvalidParent),
        (7, Rejection::InvalidTree),
        (8, Rejection::WouldCycle),
        (9, Rejection::InvalidRank),
        (10, Rejection::UnavailableOwner),
    ] {
        let outcome = Outcome::Rejected {
            revision: StoreRevision::new(0).unwrap(),
            reason,
        };
        let mut bytes = vec![1, 2];
        bytes.extend([0; 8]);
        bytes.extend([0, code]);
        assert_eq!(outcome.encode(), bytes);
        assert_eq!(Outcome::decode(&bytes).unwrap(), outcome);
    }
}

#[test]
fn recursive_delete_digest_keeps_the_exact_selection_and_owner() {
    use phi_core::bookmarks::{
        deletion::DeleteRequest,
        movement::{Owner, Selection},
    };
    let mut request = request();
    request.command = Command::DeleteBookmarks(DeleteRequest {
        selection: Selection::new(
            ["f", "c", "f"]
                .map(|v| LocalTabId::new(v.into()).unwrap())
                .into(),
        )
        .unwrap(),
        owner: Owner {
            profile: LocalProfileId::new("A".into()).unwrap(),
            space: SpaceRef::Default,
        },
    });
    assert_eq!(
        request
            .digest()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
        "b56eae650b67bed52d6445c102730348e47e36631689c15a33bb64414f9af1d6"
    );
    let mut other = request.clone();
    let Command::DeleteBookmarks(delete) = &mut other.command else {
        panic!()
    };
    delete.owner.profile = LocalProfileId::new("B".into()).unwrap();
    assert_ne!(request.digest(), other.digest());
}

#[test]
fn create_digest_and_returned_ids_have_independent_stable_encodings() {
    use phi_core::bookmarks::{
        creation::CreateFolder,
        movement::{Destination, Owner, Parent},
    };
    let mut request = request();
    request.command = Command::CreateFolder(CreateFolder {
        title: "folder".into(),
        destination: Destination {
            owner: Owner {
                profile: LocalProfileId::new("A".into()).unwrap(),
                space: SpaceRef::Default,
            },
            parent: Parent::UseRoot,
        },
        index: None,
    });
    assert_eq!(
        request
            .digest()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
        "accc0998e740e588df606a22719f071989efa34150a5d82a6840a9ae07b9518d"
    );
    let outcome = Outcome::Created {
        revision: StoreRevision::new(1).unwrap(),
        ids: vec![LocalTabId::new("a\0".into()).unwrap()],
    };
    let expected = [
        1, 3, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2, b'a', 0,
    ];
    assert_eq!(outcome.encode(), expected);
    assert_eq!(Outcome::decode(&expected).unwrap(), outcome);
    for length in 0..expected.len() {
        assert!(Outcome::decode(&expected[..length]).is_err());
    }
    for field in [10, 18] {
        let mut corrupt = expected;
        corrupt[field..field + 8].fill(255);
        assert!(Outcome::decode(&corrupt).is_err());
        corrupt = expected;
        corrupt[field..field + 8].fill(0);
        assert!(Outcome::decode(&corrupt).is_err());
    }
    let mut corrupt = expected.to_vec();
    corrupt.push(0);
    assert!(Outcome::decode(&corrupt).is_err());
    corrupt = expected.to_vec();
    corrupt[26] = 255;
    assert!(Outcome::decode(&corrupt).is_err());
    let duplicate = Outcome::Created {
        revision: StoreRevision::new(1).unwrap(),
        ids: vec![LocalTabId::new("a".into()).unwrap(); 2],
    };
    assert!(Outcome::decode(&duplicate.encode()).is_err());
}

#[test]
fn bookmark_create_digest_binds_url_representation_split_metadata_and_asset_bytes() {
    use phi_core::bookmarks::{
        creation::*,
        movement::{Destination, Owner, Parent},
    };
    let mut request = request();
    request.command = Command::CreateBookmark(CreateBookmark {
        extra_panes: Vec::new(),
        url: UrlInput::UserText("example.test".into()),
        title: None,
        empty_title: EmptyTitle::UseUrl,
        secondary: Some(SecondaryBookmark {
            url: UrlInput::Serialized("https://s/".into()),
            title: Some(String::new()),
            layout: Some("vertical".into()),
        }),
        assets: [
            Some(LocalAsset::Encoded(vec![0, 255])),
            Some(LocalAsset::Bgra {
                bytes: vec![1, 2, 3, 4],
                width: 1,
                height: 1,
            }),
        ],
        destination: Destination {
            owner: Owner {
                profile: LocalProfileId::new("A".into()).unwrap(),
                space: SpaceRef::Default,
            },
            parent: Parent::Explicit(LocalTabId::new("root".into()).unwrap()),
        },
        index: Some(-1),
    });
    let digest = request.digest();
    assert_eq!(
        digest
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
        "a164fe28f3ebd4cdfaeb128c55c84923f884597ac49e25e9f9862373a13e61ad"
    );
    for change in 0..8 {
        let mut changed = request.clone();
        let Command::CreateBookmark(c) = &mut changed.command else {
            panic!()
        };
        match change {
            0 => c.url = UrlInput::Serialized("example.test".into()),
            1 => c.title = Some(String::new()),
            2 => c.empty_title = EmptyTitle::Preserve,
            3 => c.secondary.as_mut().unwrap().title = None,
            4 => c.secondary.as_mut().unwrap().layout = None,
            5 => c.assets.swap(0, 1),
            6 => c.assets[0] = Some(LocalAsset::Encoded(vec![255, 0])),
            _ => c.index = Some(0),
        }
        assert_ne!(changed.digest(), digest, "change {change}");
    }
    for (reason, code) in [(Rejection::InvalidUrl, 11), (Rejection::InvalidAsset, 12)] {
        let outcome = Outcome::Rejected {
            revision: StoreRevision::new(0).unwrap(),
            reason,
        };
        let bytes = [1, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, code];
        assert_eq!(outcome.encode(), bytes);
        assert_eq!(Outcome::decode(&bytes).unwrap(), outcome);
    }
}

#[test]
fn bookmark_edit_digest_binds_patch_presence_even_for_equivalent_results() {
    use phi_core::bookmarks::{
        creation::{LocalAsset, UrlInput},
        editing::{EditBookmark, Patch},
        movement::Owner,
    };
    let mut request = request();
    request.command = Command::EditBookmark(EditBookmark {
        extra_panes: phi_core::bookmarks::editing::Patch::Keep,
        id: LocalTabId::new("a".into()).unwrap(),
        owner: Owner {
            profile: LocalProfileId::new("A".into()).unwrap(),
            space: SpaceRef::Default,
        },
        title: Some("new".into()),
        url: Some(UrlInput::UserText(" example.test ".into())),
        empty_title: EmptyTitle::Preserve,
        secondary_url: Patch::Clear,
        secondary_title: Patch::Keep,
        layout: Patch::Clear,
        icon: Some("default".into()),
        assets: [Patch::Set(LocalAsset::Encoded(vec![0, 255])), Patch::Clear],
    });
    let expected = request.digest();
    assert_eq!(
        expected
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
        "a541c0a1740dab58421d842acbc9cb9861c470dd5aab7c0317da5817a106400a"
    );
    for change in 0..8 {
        let mut changed = request.clone();
        let Command::EditBookmark(c) = &mut changed.command else {
            panic!()
        };
        match change {
            0 => c.secondary_url = Patch::Keep,
            1 => c.secondary_title = Patch::Clear,
            2 => c.secondary_title = Patch::Set(String::new()),
            3 => c.layout = Patch::Keep,
            4 => c.icon = None,
            5 => c.assets[1] = Patch::Keep,
            6 => c.assets[0] = Patch::Clear,
            _ => c.url = Some(UrlInput::Serialized("https://example.test".into())),
        }
        assert_ne!(changed.digest(), expected, "{change}");
    }
}

/// Wider splits (slice 5): panes 3 and 4 of `CreateBookmark`, the
/// `CreateFolderWithBookmarks` bookmarks and the `EditBookmark` patch, and the
/// stated panes of `ConvertBookmarksToPins`, are trailing extensions hashed
/// only when present, so every request without them keeps its ABI 1.33
/// digest (the vectors above and the Store's frozen vectors are unchanged).
/// Every vector here is framed independently with Python struct/SHA-256
/// (`ws_s5_digests.py` of the slice's scratchpad), which recomputes the two
/// ABI 1.33 vectors above first.
#[test]
fn wide_bookmark_arguments_extend_digests_only_when_present() {
    use phi_core::{
        bookmarks::{
            creation::*,
            editing::{EditBookmark, Patch},
            movement::{Destination, Owner, Parent},
        },
        pins::{
            self,
            conversion::{BookmarksToPins, FromBookmark},
        },
    };
    let hex = |request: &Request| {
        request
            .digest()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };
    let owner = || Owner {
        profile: LocalProfileId::new("A".into()).unwrap(),
        space: SpaceRef::Default,
    };
    let panes = vec![
        ExtraPane {
            url: UrlInput::UserText(" c.test ".into()),
            title: Some("C".into()),
        },
        ExtraPane {
            url: UrlInput::Serialized("https://d.test/".into()),
            title: None,
        },
    ];
    // Kind 5: the ABI 1.33 vector's request with panes 3 and 4.
    let mut create = request();
    create.command = Command::CreateBookmark(CreateBookmark {
        extra_panes: panes.clone(),
        url: UrlInput::UserText("example.test".into()),
        title: None,
        empty_title: EmptyTitle::UseUrl,
        secondary: Some(SecondaryBookmark {
            url: UrlInput::Serialized("https://s/".into()),
            title: Some(String::new()),
            layout: Some("vertical".into()),
        }),
        assets: [
            Some(LocalAsset::Encoded(vec![0, 255])),
            Some(LocalAsset::Bgra {
                bytes: vec![1, 2, 3, 4],
                width: 1,
                height: 1,
            }),
        ],
        destination: Destination {
            owner: owner(),
            parent: Parent::Explicit(LocalTabId::new("root".into()).unwrap()),
        },
        index: Some(-1),
    });
    assert_eq!(
        hex(&create),
        "7f995afaba3afa6cde7005393643be668645fe7c1328c2d96c5afad458e7df89"
    );
    // Kind 6: the ABI 1.33 vector's request with a panes patch.
    let mut edit = request();
    edit.command = Command::EditBookmark(EditBookmark {
        extra_panes: Patch::Clear,
        id: LocalTabId::new("a".into()).unwrap(),
        owner: owner(),
        title: Some("new".into()),
        url: Some(UrlInput::UserText(" example.test ".into())),
        empty_title: EmptyTitle::Preserve,
        secondary_url: Patch::Clear,
        secondary_title: Patch::Keep,
        layout: Patch::Clear,
        icon: Some("default".into()),
        assets: [Patch::Set(LocalAsset::Encoded(vec![0, 255])), Patch::Clear],
    });
    assert_eq!(
        hex(&edit),
        "6ad3a9cbbe62e238db8e4a7bbe28377b120a1aa2db2d454256212edeed6ecd1a"
    );
    let mut edit_set = edit.clone();
    let Command::EditBookmark(c) = &mut edit_set.command else {
        unreachable!()
    };
    c.extra_panes = Patch::Set(panes.clone());
    assert_eq!(
        hex(&edit_set),
        "21f662637f6f3f1cefae9f6fdcc22dde83b6952a8779c89bbe2890ed2d24af9f"
    );
    // Kind 29: a folder whose second bookmark has a second pane, without and
    // with pane 3.
    let mut folder = request();
    folder.command = Command::CreateFolderWithBookmarks(CreateFolderWithBookmarks {
        folder: CreateFolder {
            title: "F".into(),
            destination: Destination {
                owner: owner(),
                parent: Parent::UseRoot,
            },
            index: None,
        },
        bookmarks: vec![
            FolderBookmark {
                url: UrlInput::Serialized("https://a.test/".into()),
                title: None,
                empty_title: EmptyTitle::UseUrl,
                secondary: None,
                extra_panes: Vec::new(),
                assets: [None, None],
            },
            FolderBookmark {
                url: UrlInput::Serialized("https://b.test/".into()),
                title: Some("B".into()),
                empty_title: EmptyTitle::Preserve,
                secondary: Some(SecondaryBookmark {
                    url: UrlInput::Serialized("https://b2.test/".into()),
                    title: None,
                    layout: None,
                }),
                extra_panes: Vec::new(),
                assets: [None, None],
            },
        ],
    });
    assert_eq!(
        hex(&folder),
        "f180cac5c62aee66f876bd3a8037b90a98fe79aa699de40652a46a595d9a9a8c"
    );
    let mut folder_wide = folder.clone();
    let Command::CreateFolderWithBookmarks(c) = &mut folder_wide.command else {
        unreachable!()
    };
    c.bookmarks[1].extra_panes = vec![ExtraPane {
        url: UrlInput::Serialized("https://b3.test/".into()),
        title: Some("B3".into()),
    }];
    assert_eq!(
        hex(&folder_wide),
        "b2b943dde2f952d894effd147dccbc64c683c1e22361561c413a9be12d2dff18"
    );
    // Kind 30: the stated panes after the second, without and with.
    let mut convert = request();
    convert.command = Command::ConvertBookmarksToPins(BookmarksToPins {
        bookmarks: vec![
            FromBookmark {
                id: LocalTabId::new("b1".into()).unwrap(),
                split: false,
                extra_panes: 0,
            },
            FromBookmark {
                id: LocalTabId::new("b2".into()).unwrap(),
                split: true,
                extra_panes: 0,
            },
        ],
        source: owner(),
        target: pins::Owner::Profile(LocalProfileId::new("P".into()).unwrap()),
        scope_generation: Generation::new(9).unwrap(),
        index: Some(0),
    });
    assert_eq!(
        hex(&convert),
        "f1328ca95d784beadf29de0c8bac7b290e0e31042724d06aa110add8fc17e3f4"
    );
    let mut convert_wide = convert.clone();
    let Command::ConvertBookmarksToPins(c) = &mut convert_wide.command else {
        unreachable!()
    };
    c.bookmarks[1].extra_panes = 2;
    assert_eq!(c.pin_count(), 5);
    assert_eq!(
        hex(&convert_wide),
        "7944671492ebe3b1590c121b12068225ee2e36b7a89893c46389288182c5d9d7"
    );
    let PlannedIds::Rows(planned) = convert_wide.planned_ids() else {
        unreachable!()
    };
    assert_eq!(planned.len(), 5);
    // Each element of an extension is bound: the order, a URL's form, a
    // title, the patch's arm and a stated count.
    for (n, changed) in [
        {
            let mut r = create.clone();
            let Command::CreateBookmark(c) = &mut r.command else {
                unreachable!()
            };
            c.extra_panes.swap(0, 1);
            r
        },
        {
            let mut r = create.clone();
            let Command::CreateBookmark(c) = &mut r.command else {
                unreachable!()
            };
            c.extra_panes[0].url = UrlInput::Serialized(" c.test ".into());
            r
        },
        {
            let mut r = create.clone();
            let Command::CreateBookmark(c) = &mut r.command else {
                unreachable!()
            };
            c.extra_panes[1].title = Some(String::new());
            r
        },
        {
            let mut r = edit.clone();
            let Command::EditBookmark(c) = &mut r.command else {
                unreachable!()
            };
            c.extra_panes = Patch::Keep;
            r
        },
        {
            let mut r = convert_wide.clone();
            let Command::ConvertBookmarksToPins(c) = &mut r.command else {
                unreachable!()
            };
            c.bookmarks[1].extra_panes = 1;
            r
        },
    ]
    .into_iter()
    .enumerate()
    {
        for other in [&create, &edit, &edit_set, &folder_wide, &convert_wide] {
            assert_ne!(changed.digest(), other.digest(), "{n}");
        }
    }
    // Without the extension the ABI 1.33 framing returns.
    let Command::EditBookmark(c) = &mut edit.command else {
        unreachable!()
    };
    c.extra_panes = Patch::Keep;
    assert_eq!(
        hex(&edit),
        "a541c0a1740dab58421d842acbc9cb9861c470dd5aab7c0317da5817a106400a"
    );
    let Command::CreateBookmark(c) = &mut create.command else {
        unreachable!()
    };
    c.extra_panes.clear();
    assert_eq!(
        hex(&create),
        "a164fe28f3ebd4cdfaeb128c55c84923f884597ac49e25e9f9862373a13e61ad"
    );
}

#[test]
fn rule_batch_identity_digest_and_typed_created_receipt_have_independent_goldens() {
    use phi_core::rules::{self, Content, Target};
    let (local, wire) = generate_rule_ids(
        StoreId::from_bytes([1; 16]),
        OperationId::from_bytes([2; 16]),
        0,
    );
    assert_eq!(local.as_str(), "B670FD6D-AE32-831F-88BF-4574F223ABBA");
    assert_eq!(
        wire.as_str().to_owned(),
        "aea877b9-ac25-8ae6-96c1-baeecab5ae78"
    );
    let mut request = request();
    request.command = Command::EditRules(rules::Request {
        edits: vec![rules::Edit {
            id: LocalRuleId::new("a".into()).unwrap(),
            content: Some(Content {
                host: " Example.Test. ".into(),
                path: Some(String::new()),
                ask: true,
            }),
            target: Some(Target::Kiosk),
            index: Some(-2),
        }],
        creates: vec![rules::Create {
            content: Content {
                host: "*.test".into(),
                path: None,
                ask: false,
            },
            target: Target::Space(LocalSpaceId::new("work".into()).unwrap()),
            index: None,
        }],
        deletes: vec![LocalRuleId::new("gone".into()).unwrap()],
    });
    let digest = request.digest();
    assert_eq!(
        digest
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
        "e6a83e98386412674de3cc94700c492d0c2f2ec9be6ea3d26e5e844588fc2b49"
    );
    for mutation in 0..6 {
        let mut changed = request.clone();
        let Command::EditRules(c) = &mut changed.command else {
            panic!()
        };
        match mutation {
            0 => c.edits[0].content = None,
            1 => c.edits[0].content.as_mut().unwrap().path = None,
            2 => c.edits[0].target = None,
            3 => c.edits[0].index = None,
            4 => c.creates[0].index = Some(0),
            _ => c.deletes.clear(),
        }
        assert_ne!(changed.digest(), digest);
    }
    let outcome = Outcome::RulesCreated {
        revision: StoreRevision::new(8).unwrap(),
        ids: vec![local.clone()],
    };
    let bytes = outcome.encode();
    assert_eq!(bytes[..2], [1, 4]);
    assert_eq!(Outcome::decode(&bytes).unwrap(), outcome);
    for count in [0, 2] {
        let invalid = Outcome::RulesCreated {
            revision: StoreRevision::new(8).unwrap(),
            ids: vec![local.clone(); count],
        };
        assert!(Outcome::decode(&invalid.encode()).is_err());
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(Outcome::decode(&trailing).is_err());
    for end in 0..bytes.len() {
        assert!(Outcome::decode(&bytes[..end]).is_err());
    }
    let (next, next_wire) = generate_rule_ids(
        StoreId::from_bytes([1; 16]),
        OperationId::from_bytes([2; 16]),
        1,
    );
    assert_ne!(next, local);
    assert_ne!(next_wire, wire);
    assert_ne!(
        local.as_str(),
        generate_local_tab_id(
            StoreId::from_bytes([1; 16]),
            OperationId::from_bytes([2; 16]),
            0
        )
        .as_str()
    );
}

#[test]
fn space_presentation_digest_binds_unclamped_finite_input_and_each_role() {
    use phi_core::numeric::FiniteReal;
    let value = FiniteReal::new(0.123456789).unwrap();
    for (variant, expected) in [
        (
            SpacePresentation::PureThemeSlider(value),
            "ee12975afcd7433ef743d912f3a7bcca1cf0fe96815237c957e2272b22851c9c",
        ),
        (
            SpacePresentation::OverlayLightSaturation(value),
            "044546043678c7c3158384f5caa21b2e659b344ddfedd0f8694f3a42928f97a2",
        ),
        (
            SpacePresentation::OverlayDarkSaturation(value),
            "b0791ff12073526c37e27384c1fd78ae1212feb1d0787bf4e32ef08a769e2fab",
        ),
    ] {
        let request = Request {
            store: StoreId::from_bytes([5; 16]),
            operation: OperationId::from_bytes([7; 16]),
            expected_revision: None,
            command: Command::SetSpacePresentation(SetSpacePresentation {
                id: LocalSpaceId::new("space".into()).unwrap(),
                value: variant,
            }),
        };
        // Independent Python hashlib/struct; command tag 23, role byte, f64.
        assert_eq!(
            request
                .digest()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>(),
            expected
        );
        let mut changed = request.clone();
        changed.operation = OperationId::from_bytes([8; 16]);
        assert_eq!(request.digest(), changed.digest());
        let Command::SetSpacePresentation(c) = &mut changed.command else {
            panic!()
        };
        c.id = LocalSpaceId::new("Space".into()).unwrap();
        assert_ne!(request.digest(), changed.digest());
    }
    for value in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        assert!(FiniteReal::new(value).is_err());
    }
}

#[test]
fn space_presentation_palette_digest_binds_unclamped_members_and_harmony_byte() {
    use phi_core::numeric::FiniteReal;
    let real = |v: f64| FiniteReal::new(v).unwrap();
    let request = |palette: ThemePalette| Request {
        store: StoreId::from_bytes([5; 16]),
        operation: OperationId::from_bytes([7; 16]),
        expected_revision: None,
        command: Command::SetSpacePresentation(SetSpacePresentation {
            id: LocalSpaceId::new("space".into()).unwrap(),
            value: SpacePresentation::ThemePalette(palette),
        }),
    };
    let hex = |r: &Request| {
        r.digest()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };
    // Independent Python hashlib/struct: tag 23, role byte 3, the three
    // unclamped binary64 members, then harmony byte 0...3.
    for (harmony, expected) in PaletteHarmony::ALL.into_iter().zip([
        "264eaf5f4456e163777ef7796e8f391a6f70d0ba00a81e99a1ce5a600341d4a3",
        "6b40c9c77aaf615d24365302c9a234358815b72c02ee6e04119c9273c4b73d3b",
        "0803f2463d13abe683fd3a16fa10e4c8bb9a6cc419d34c601cff763f6053aab6",
        "e4431d8f49487118800fb7fa482846260cb82eda7a0f3c7820701bfc045c9a80",
    ]) {
        let palette = ThemePalette {
            hue: real(1.25),
            saturation: real(0.5),
            brightness: real(-0.75),
            harmony,
        };
        let base = request(palette);
        assert_eq!(hex(&base), expected);
        // Unclamped input is bound: values that normalize alike still differ.
        for changed in [
            ThemePalette {
                hue: real(0.25),
                ..palette
            },
            ThemePalette {
                saturation: real(0.25),
                ..palette
            },
            ThemePalette {
                brightness: real(-1.0),
                ..palette
            },
        ] {
            assert_ne!(base.digest(), request(changed).digest());
        }
        let mut other = base.clone();
        other.operation = OperationId::from_bytes([8; 16]);
        assert_eq!(base.digest(), other.digest());
    }
    // The palette role never collides with a scalar role of the same leading bits.
    let scalar = Request {
        command: Command::SetSpacePresentation(SetSpacePresentation {
            id: LocalSpaceId::new("space".into()).unwrap(),
            value: SpacePresentation::PureThemeSlider(real(1.25)),
        }),
        ..request(ThemePalette {
            hue: real(1.25),
            saturation: real(0.5),
            brightness: real(-0.75),
            harmony: PaletteHarmony::Single,
        })
    };
    assert_eq!(
        hex(&scalar),
        "e5e23883107e0bb3192f3fe7f4fa045e4b1a1b5161c5596ecf247acd68d2cad1"
    );
}

#[test]
fn palette_harmony_names_and_native_color_count_fallback() {
    assert_eq!(
        PaletteHarmony::ALL.map(PaletteHarmony::as_str),
        ["single", "analogous", "complementary", "splitComplementary"]
    );
    for harmony in PaletteHarmony::ALL {
        assert_eq!(PaletteHarmony::parse(harmony.as_str()), Some(harmony));
    }
    assert_eq!(PaletteHarmony::parse("Single"), None);
    for (count, expected) in [
        (i64::MIN, PaletteHarmony::Single),
        (0, PaletteHarmony::Single),
        (1, PaletteHarmony::Single),
        (2, PaletteHarmony::Complementary),
        (3, PaletteHarmony::SplitComplementary),
        (i64::MAX, PaletteHarmony::SplitComplementary),
    ] {
        assert_eq!(PaletteHarmony::from_mac_color_count(count), expected);
    }
}
