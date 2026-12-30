use super::*;
use crate::{Ticket, host::wire::Enumeration};
use phi_core::ids::{Generation, LocalProfileId, LocalRuleId, LocalTabId};
use phi_store::data::read::Setting;
use std::{fs, time::Duration};

/// Bytes that the pinned protoc wrote for a reference case.
fn reference(name: &str) -> Vec<u8> {
    fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../compatibility/host/v1")
            .join(format!("{name}.bin")),
    )
    .unwrap()
}
fn revision(value: i64) -> StoreRevision {
    StoreRevision::new(value).unwrap()
}
fn operation(byte: u8) -> OperationId {
    OperationId::from_bytes([byte; 16])
}
fn operation_id(byte: u8) -> OperationId {
    operation(byte)
}
fn completed(ticket: u64, completion: Completion) -> Event {
    Event::Completed {
        ticket: Ticket(ticket),
        completion,
    }
}
fn answered(ticket: u64, outcome: Outcome) -> Event {
    completed(ticket, Completion::Outcome(outcome))
}

#[test]
fn the_core_information_is_the_reference_message() {
    assert_eq!(core_info(), reference("core_info"));
}

#[test]
fn runtime_events_encode_to_the_reference_bytes() {
    let cases = [
        (
            "event_mount_ready",
            Event::Mount(MountStatus::Ready {
                store: StoreId::from_bytes([7; 16]),
                revision: revision(300),
            }),
        ),
        (
            "event_mount_retrying",
            Event::Mount(MountStatus::Retrying {
                attempt: 2,
                delay: Duration::from_millis(5000),
                cause: snapshot::Incomplete::Deadline,
            }),
        ),
        (
            "event_mount_unavailable_store",
            Event::Mount(MountStatus::Unavailable(MountError::Store(
                data::Error::VerificationIncomplete(snapshot::Incomplete::Cancelled),
            ))),
        ),
        (
            "event_mount_unavailable_plain",
            Event::Mount(MountStatus::Unavailable(MountError::NotActivated)),
        ),
        (
            "event_verification",
            Event::Verification {
                attempt: 1,
                progress: snapshot::Progress::RowScanned {
                    table: 6,
                    rows: 123_456_789,
                },
            },
        ),
        (
            "event_closing",
            Event::Closing(snapshot::Progress::SchemaValidated),
        ),
        (
            "event_completed_rejected",
            answered(
                7,
                Outcome::Rejected {
                    revision: revision(0),
                    reason: Rejection::PinIdentityRepairRequired(operation(3)),
                },
            ),
        ),
        (
            "event_completed_receipt_absent",
            completed(1, Completion::Receipt(None)),
        ),
        (
            "event_completed_receipt_changed",
            completed(2, Completion::Receipt(Some(Outcome::Changed(revision(4))))),
        ),
        (
            "event_completed_rules_created",
            answered(
                4,
                Outcome::RulesCreated {
                    revision: revision(1),
                    ids: vec![],
                },
            ),
        ),
        (
            "event_completed_space_created",
            answered(
                5,
                Outcome::SpaceCreated {
                    revision: revision(2),
                    id: LocalSpaceId::new("space-1".into()).unwrap(),
                    root: LocalTabId::new("root-1".into()).unwrap(),
                },
            ),
        ),
        (
            "event_completed_unchanged",
            answered(8, Outcome::Unchanged(revision(0))),
        ),
        (
            "event_completed_repair_resolved",
            answered(
                9,
                Outcome::PinRepairResolved {
                    revision: revision(1),
                    case: operation(4),
                },
            ),
        ),
        (
            "event_completed_failed",
            completed(11, Completion::Failed(data::Error::CommitOutcomeUnknown)),
        ),
        (
            "event_completed_cancelled",
            completed(u64::MAX, Completion::Cancelled),
        ),
        (
            "event_completed_interrupted",
            completed(12, Completion::Interrupted),
        ),
        (
            "event_completed_retired",
            completed(13, Completion::Retired),
        ),
        // The close event already says "unclean"; its error is the cause.
        (
            "event_closed_unclean",
            Event::Closed {
                report: CloseReport::Unclean,
                error: Some(data::Error::UncleanClose(Box::new(data::Error::Storage(
                    None,
                )))),
            },
        ),
    ];
    for (name, value) in cases {
        assert_eq!(event(value), reference(name), "{name}");
    }

    assert_eq!(
        join_result(Closed {
            report: CloseReport::Clean,
            undelivered: vec![
                completed(1, Completion::Receipt(None)),
                Event::Closed {
                    report: CloseReport::Clean,
                    error: None,
                },
            ],
        }),
        reference("join_result")
    );
    assert_eq!(
        join_result(Closed {
            report: CloseReport::NotMounted,
            undelivered: vec![],
        }),
        reference("join_result_empty")
    );
}

#[test]
fn outcomes_without_a_reference_case_carry_every_member() {
    let decode = |value: Event| match pb::Event::decode(&event(value)).unwrap().kind {
        Some(pb::EventKind::Completed(completed)) => match completed.result {
            Some(pb::CompletedResult::Outcome(outcome)) => *outcome,
            other => panic!("{other:?}"),
        },
        other => panic!("{other:?}"),
    };
    assert_eq!(
        decode(answered(
            1,
            Outcome::Created {
                revision: revision(6),
                ids: vec![
                    LocalTabId::new("a".into()).unwrap(),
                    LocalTabId::new("é".into()).unwrap(),
                ],
            },
        )),
        pb::Outcome {
            revision: 6,
            kind: Some(pb::OutcomeKind::Created(Box::new(pb::LocalIds {
                ids: vec!["a".into(), "é".into()],
            }))),
        }
    );
    assert_eq!(
        decode(answered(
            2,
            Outcome::RulesCreated {
                revision: revision(7),
                ids: vec![LocalRuleId::new("rule".into()).unwrap()],
            },
        )),
        pb::Outcome {
            revision: 7,
            kind: Some(pb::OutcomeKind::RulesCreated(Box::new(pb::LocalIds {
                ids: vec!["rule".into()],
            }))),
        }
    );
    assert_eq!(
        decode(answered(
            3,
            Outcome::PinScopeRequested {
                revision: revision(8),
                intent: phi_core::pins::scope::ChangeScope {
                    source: Scope::App,
                    target: Scope::Space,
                    generation: Generation::new(9).unwrap(),
                    preferred_profile: Some(LocalProfileId::new("Default".into()).unwrap()),
                    preferred_space: None,
                },
            },
        )),
        pb::Outcome {
            revision: 8,
            kind: Some(pb::OutcomeKind::PinScopeRequested(Box::new(
                pb::PinScopeIntent {
                    source: pb::PinScope::App,
                    target: pb::PinScope::Space,
                    generation: 9,
                    preferred_profile: Some("Default".into()),
                    preferred_space: None,
                }
            ))),
        }
    );
    assert_eq!(
        decode(answered(
            4,
            Outcome::PinRepairDecisionRecorded {
                revision: revision(9),
                case: operation(5),
            },
        )),
        pb::Outcome {
            revision: 9,
            kind: Some(pb::OutcomeKind::PinRepairDecisionRecorded(vec![5; 16])),
        }
    );
}

#[test]
fn open_requests_are_validated_before_any_mount() {
    let config = open_request(&reference("open_request")).unwrap();
    assert_eq!(config.identity.backend(), "https://sync.example");
    assert_eq!(config.identity.storage(), "café-account");
    assert_eq!(config.directory, Path::new("/private/accounts/café"));
    assert_eq!(config.data_file, "data.sqlite");
    assert!(config.no_legacy_source.is_some());
    assert!(!config.policy.start_over_requests);
    let config = open_request(&reference("open_request_active")).unwrap();
    assert!(config.no_legacy_source.is_none());
    // ABI 1.61: the host's service has the routes of a request to start over.
    let config = open_request(&reference("open_request_start_over")).unwrap();
    assert!(config.policy.start_over_requests);
    assert!(!config.guest);
    // ABI 1.73: the store is a guest's.
    let config = open_request(&reference("open_request_guest")).unwrap();
    assert!(config.guest && config.no_legacy_source.is_none() && !config.migration);

    let valid = pb::OpenRequest {
        backend_identity: "backend".into(),
        account_storage_id: "account".into(),
        control_directory: "/accounts/a".into(),
        data_file: "data.sqlite".into(),
        no_legacy_source: false,
        migration: false,
        start_over_requests: false,
        guest: false,
    };
    assert!(open_request(&valid.encode()).is_ok());
    let invalid = |change: &dyn Fn(&mut pb::OpenRequest)| {
        let mut request = valid.clone();
        change(&mut request);
        assert_eq!(
            open_request(&request.encode()).err(),
            Some(Refusal::Invalid)
        );
    };
    invalid(&|request| request.backend_identity.clear());
    invalid(&|request| request.account_storage_id.clear());
    invalid(&|request| request.control_directory = "accounts/a".into());
    invalid(&|request| request.control_directory.clear());
    for name in ["", ".", "..", "a/b", "/data.sqlite", "data.sqlite/"] {
        invalid(&|request| request.data_file = name.into());
    }
    assert_eq!(
        open_request(&[0x48, 0x01]).err(),
        Some(Refusal::Malformed(DecodeError::UnknownField))
    );
}

#[test]
fn submissions_are_validated_before_they_reach_the_mailbox() {
    let request = |operation_byte: u8, store: u8, expected: Option<i64>, space: &str| Request {
        operation: operation(operation_byte),
        store: StoreId::from_bytes([store; 16]),
        expected_revision: expected.map(revision),
        command: Command::SetDefaultSpace(LocalSpaceId::new(space.into()).unwrap()),
    };
    match submission(&reference("submission_execute")).unwrap() {
        Work::Execute(decoded) => assert_eq!(*decoded, request(1, 2, Some(0), "default-space")),
        other => panic!("{other:?}"),
    }
    match submission(&reference("submission_execute_unconditional")).unwrap() {
        Work::Execute(decoded) => assert_eq!(*decoded, request(255, 8, None, "s")),
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        submission(&reference("submission_receipt")).unwrap(),
        Work::Receipt(decoded) if decoded == operation(9)
    ));

    let execute = |change: &dyn Fn(&mut pb::ExecuteCommand)| {
        let mut execute = pb::ExecuteCommand {
            operation: vec![1; 16],
            store: vec![2; 16],
            expected_revision: Some(0),
            command: Some(pb::Command {
                kind: Some(pb::CommandKind::SetDefaultSpace(Box::new(
                    pb::SetDefaultSpace { space: "s".into() },
                ))),
            }),
        };
        change(&mut execute);
        submission(
            &pb::Submission {
                work: Some(pb::SubmissionWork::Execute(Box::new(execute))),
            }
            .encode(),
        )
        .err()
    };
    assert_eq!(execute(&|_| {}), None);
    let refused = Some(Refusal::Invalid);
    assert_eq!(execute(&|e| e.operation = vec![1; 15]), refused);
    assert_eq!(execute(&|e| e.operation.clear()), refused);
    assert_eq!(execute(&|e| e.store = vec![2; 17]), refused);
    assert_eq!(execute(&|e| e.expected_revision = Some(-1)), refused);
    assert_eq!(execute(&|e| e.command = None), refused);
    assert_eq!(
        execute(&|e| e.command = Some(pb::Command { kind: None })),
        refused
    );
    assert_eq!(
        execute(&|e| {
            e.command = Some(pb::Command {
                kind: Some(pb::CommandKind::SetDefaultSpace(Box::default())),
            })
        }),
        refused
    );
    // An unset oneof is refused, never defaulted to some work.
    assert_eq!(submission(&[]).err(), refused);
    assert_eq!(
        submission(
            &pb::Submission {
                work: Some(pb::SubmissionWork::Receipt(Box::default())),
            }
            .encode()
        )
        .err(),
        refused
    );
    // An unknown command variant is refused by the codec itself.
    assert_eq!(
        submission(&[0x0a, 0x05, 0x22, 0x03, 0xc2, 0x3e, 0x00]).err(),
        Some(Refusal::Malformed(DecodeError::UnknownField))
    );
}

#[test]
fn the_first_rows_command_carries_the_native_profiles_as_listed() {
    let profile = |id: &str, name: &str| NativeProfileName {
        id: LocalProfileId::new(id.into()).unwrap(),
        name: name.into(),
        device_only: false,
    };
    let capture = settings::CapturedPreferences::new([
        (settings::Key::OpenNewTabPageOnCmdT, Scalar::Bool(true)),
        (settings::Key::AlwaysShowURLPath, Scalar::Bool(false)),
        (settings::Key::AlwaysShowBookmarkBar, Scalar::Bool(false)),
        (
            settings::Key::ShowBookmarkBarOnNewTabPage,
            Scalar::Bool(true),
        ),
        (
            settings::Key::SuppressCloseIncognitoSpaceWarning,
            Scalar::Bool(false),
        ),
        (
            settings::Key::LayoutMode,
            Scalar::String("comfortable".into()),
        ),
        (
            settings::Key::AutoPictureInPictureMode,
            Scalar::String("parked".into()),
        ),
        (settings::Key::Appearance, Scalar::Int(2)),
        (settings::Key::Theme, Scalar::String("ocean".into())),
        (settings::Key::SelectionTint, Scalar::Bool(true)),
        (settings::Key::NewTabsAtTop, Scalar::Bool(true)),
    ])
    .unwrap();
    match submission(&reference("submission_initialize_account_preferences")).unwrap() {
        Work::Execute(decoded) => assert_eq!(
            *decoded,
            Request {
                operation: operation(59),
                store: StoreId::from_bytes([2; 16]),
                expected_revision: None,
                command: Command::InitializeAccount(InitializeAccount {
                    // Order is kept, and an empty display name is a value.
                    profiles: vec![profile("Default", "Person 1"), profile("Profile 1", "")],
                    owner: LocalProfileId::new("Default".into()).unwrap(),
                    root_title: "\u{4e66}\u{7b7e}".into(),
                    // The case lists the theme first; a capture has no order.
                    preferences: capture,
                }),
            }
        ),
        other => panic!("{other:?}"),
    }
    // The same command without its capture is not a command.
    assert_eq!(
        submission(&reference("submission_initialize_account")).err(),
        Some(Refusal::Invalid)
    );
    // ABI 1.63: the device-only mark of a listed Profile reaches the command.
    let mut flagged =
        pb::Submission::decode(&reference("submission_initialize_account_preferences")).unwrap();
    let Some(pb::SubmissionWork::Execute(execute)) = &mut flagged.work else {
        panic!()
    };
    let Some(pb::CommandKind::InitializeAccount(command)) =
        execute.command.as_mut().and_then(|c| c.kind.as_mut())
    else {
        panic!()
    };
    command.profiles[1].device_only = true;
    match submission(&flagged.encode()).unwrap() {
        Work::Execute(decoded) => match &decoded.command {
            Command::InitializeAccount(command) => assert_eq!(
                command
                    .profiles
                    .iter()
                    .map(|p| p.device_only)
                    .collect::<Vec<_>>(),
                [false, true]
            ),
            other => panic!("{other:?}"),
        },
        other => panic!("{other:?}"),
    }
    let listed = |key: pb::SettingKey, value: pb::EditSettingValue| pb::EditSetting {
        key,
        value: Some(value),
    };
    let initialize = |change: &dyn Fn(&mut pb::InitializeAccount)| {
        use pb::{EditSettingValue::*, SettingKey};
        let mut command = pb::InitializeAccount {
            profiles: vec![pb::NativeProfile {
                id: "Default".into(),
                name: "Person 1".into(),
                device_only: false,
            }],
            owner: "Default".into(),
            root_title: "Bookmarks".into(),
            preferences: vec![
                listed(SettingKey::OpenNewTabPageOnCmdT, Boolean(true)),
                listed(SettingKey::AlwaysShowUrlPath, Boolean(false)),
                listed(SettingKey::AlwaysShowBookmarkBar, Boolean(false)),
                listed(SettingKey::ShowBookmarkBarOnNewTabPage, Boolean(true)),
                listed(
                    SettingKey::SuppressCloseIncognitoSpaceWarning,
                    Boolean(false),
                ),
                listed(SettingKey::LayoutMode, Text("balanced".into())),
                listed(SettingKey::AutoPictureInPictureMode, Text("normal".into())),
                listed(SettingKey::Appearance, Integer(0)),
                listed(SettingKey::Theme, Text("default".into())),
                listed(SettingKey::SelectionTint, Boolean(true)),
                listed(SettingKey::NewTabsAtTop, Boolean(false)),
            ],
        };
        change(&mut command);
        submission(
            &pb::Submission {
                work: Some(pb::SubmissionWork::Execute(Box::new(pb::ExecuteCommand {
                    operation: vec![1; 16],
                    store: vec![2; 16],
                    expected_revision: None,
                    command: Some(pb::Command {
                        kind: Some(pb::CommandKind::InitializeAccount(Box::new(command))),
                    }),
                }))),
            }
            .encode(),
        )
        .err()
    };
    assert_eq!(initialize(&|_| {}), None);
    // An identifier that cannot name a Profile never reaches the mailbox.
    let refused = Some(Refusal::Invalid);
    assert_eq!(initialize(&|c| c.owner.clear()), refused);
    assert_eq!(initialize(&|c| c.profiles[0].id.clear()), refused);
    // What the Store decides stays with the Store, which records a rejection.
    assert_eq!(initialize(&|c| c.profiles.clear()), None);
    assert_eq!(initialize(&|c| c.owner = "Profile 9".into()), None);
    assert_eq!(initialize(&|c| c.root_title.clear()), None);
    // The capture names each ordinary setting once, with a value that its key
    // accepts. Anything else cannot form the command; the order is free.
    assert_eq!(initialize(&|c| c.preferences.reverse()), None);
    assert_eq!(initialize(&|c| c.preferences.clear()), refused);
    assert_eq!(
        initialize(&|c| {
            c.preferences.pop();
        }),
        refused,
        "a missing setting"
    );
    assert_eq!(
        initialize(&|c| {
            let twin = c.preferences[0].clone();
            c.preferences.push(twin);
        }),
        refused,
        "a repeated setting"
    );
    for owner in [pb::SettingKey::PinScope, pb::SettingKey::DefaultSpaceRole] {
        assert_eq!(
            initialize(&|c| c
                .preferences
                .push(listed(owner, pb::EditSettingValue::Text("app".into())))),
            refused,
            "{owner:?} has its own register"
        );
    }
    assert_eq!(
        initialize(&|c| c.preferences[0].value = Some(pb::EditSettingValue::Integer(1))),
        refused,
        "a value of another kind"
    );
    assert_eq!(
        initialize(&|c| c.preferences[5].value = Some(pb::EditSettingValue::Text("wide".into()))),
        refused,
        "a value outside the key's set"
    );
    assert_eq!(initialize(&|c| c.preferences[0].value = None), refused);
    assert_eq!(
        initialize(&|c| c.preferences[0].key = pb::SettingKey::Unspecified),
        refused
    );
}

#[test]
fn every_mount_failure_and_store_error_family_has_its_code() {
    let failure = |error: MountError| mount_error(&error).failure;
    assert_eq!(
        failure(MountError::Lock(locking::Error::Busy)),
        pb::MountFailure::LockBusy
    );
    assert_eq!(
        failure(MountError::Lock(locking::Error::InvalidPath)),
        pb::MountFailure::LockInvalidPath
    );
    assert_eq!(
        failure(MountError::Lock(locking::Error::Io(
            std::io::ErrorKind::PermissionDenied
        ))),
        pb::MountFailure::LockIo
    );
    assert_eq!(
        failure(MountError::MigrationRequired(None)),
        pb::MountFailure::MigrationRequired
    );
    assert_eq!(failure(MountError::Entropy), pb::MountFailure::Entropy);
    assert_eq!(failure(MountError::Closed), pb::MountFailure::Closed);
    assert_eq!(failure(MountError::Cancelled), pb::MountFailure::Cancelled);
    assert_eq!(
        failure(MountError::Control(phi_store::control::Error::Missing)),
        pb::MountFailure::Control
    );
    assert_eq!(
        failure(MountError::Activation(
            phi_store::activation::Error::RecoveryRequired
        )),
        pb::MountFailure::Activation
    );

    use pb::StoreErrorCode as Code;
    let code = |error: data::Error| store_error(&error).code;
    for (error, expected) in [
        (
            data::Error::Control(phi_store::control::Error::Fenced),
            Code::Control,
        ),
        (
            data::Error::VerificationUnclassified {
                extended_code: Some(1),
            },
            Code::VerificationUnclassified,
        ),
        (data::Error::InvalidPath, Code::InvalidPath),
        (data::Error::InvalidData, Code::InvalidData),
        (data::Error::UnsupportedState, Code::UnsupportedState),
        (data::Error::RecoveryRequired, Code::RecoveryRequired),
        (
            data::Error::CleanupPendingRepair(operation(1)),
            Code::CleanupPending,
        ),
        (
            data::Error::CleanupPendingNativeEffects,
            Code::CleanupPending,
        ),
        (
            data::Error::CleanupPendingKeyOperation(operation(1)),
            Code::CleanupPending,
        ),
        (data::Error::StaleSession, Code::StaleSession),
        (data::Error::OperationIdConflict, Code::OperationIdConflict),
        (data::Error::AccountDeleted, Code::AccountDeleted),
        (data::Error::Busy, Code::Busy),
        (data::Error::Exhausted, Code::Exhausted),
        (data::Error::Fenced, Code::Fenced),
        (data::Error::Storage(Some(13)), Code::Storage),
        (data::Error::Clock, Code::Clock),
        (data::Error::GuestRetired, Code::GuestRetired),
        // A family that no host message can trigger yet.
        (data::Error::SyncHttp(503), Code::Other),
        (data::Error::PreviewUnavailable, Code::Other),
    ] {
        assert_eq!(code(error), expected);
    }
    assert_eq!(
        store_error(&data::Error::VerificationIncomplete(
            snapshot::Incomplete::Read
        )),
        pb::StoreError {
            code: Code::VerificationIncomplete,
            incomplete: pb::Incomplete::Read,
            rejection: None,
        }
    );
}

#[test]
fn space_and_setting_commands_become_the_core_commands() {
    let space = |id: &str| LocalSpaceId::new(id.into()).unwrap();
    let profile = |id: &str| LocalProfileId::new(id.into()).unwrap();
    let real = |value: f64| FiniteReal::new(value).unwrap();
    let decoded = |name: &str| match submission(&reference(&format!("submission_{name}"))) {
        Ok(Work::Execute(request)) => {
            assert_eq!(request.store, StoreId::from_bytes([2; 16]), "{name}");
            (request.expected_revision, request.command)
        }
        other => panic!("{name}: {other:?}"),
    };
    let cases = [
        (
            "edit_space",
            Command::EditSpace(EditSpace {
                id: space("space-1"),
                name: Some(String::new()),
                color_hex: None,
                icon_name: Some("phi:work".into()),
            }),
        ),
        (
            "create_space",
            Command::CreateSpace(CreateSpace {
                profile: profile("Profile 1"),
                name: "Work \u{5de5}\u{4f5c}".into(),
                color_hex: "#123456".into(),
                icon_name: "phi:work".into(),
                root_title: "Bookmarks".into(),
                after: Some(space("default-space")),
            }),
        ),
        (
            "create_space_appended",
            Command::CreateSpace(CreateSpace {
                profile: profile("Default"),
                name: "Home".into(),
                color_hex: String::new(),
                icon_name: String::new(),
                root_title: "Bookmarks".into(),
                after: None,
            }),
        ),
        (
            "rebind_space",
            Command::RebindSpace(RebindSpace {
                id: space("space-1"),
                profile: profile("Profile 1"),
            }),
        ),
        (
            "reorder_spaces",
            Command::ReorderSpaces(vec![
                space("space-2"),
                space("default-space"),
                space("space-1"),
            ]),
        ),
        (
            "set_space_theme_pinned",
            Command::SetSpaceTheme(SetSpaceTheme {
                id: space("space-1"),
                theme: SpaceTheme::Pinned {
                    theme: "ocean".into(),
                    resolved_color_hex: "#0A84FF".into(),
                },
                keep_palette: false,
            }),
        ),
        (
            "set_space_theme_global",
            Command::SetSpaceTheme(SetSpaceTheme {
                id: space("space-1"),
                theme: SpaceTheme::FollowGlobal,
                keep_palette: false,
            }),
        ),
        (
            "edit_space_opacity",
            Command::EditSpaceOpacity(EditSpaceOpacity {
                id: space("space-1"),
                light: Patch::Set(real(0.25)),
                dark: Patch::Clear,
            }),
        ),
        (
            "edit_space_opacity_zero",
            Command::EditSpaceOpacity(EditSpaceOpacity {
                id: space("space-1"),
                light: Patch::Keep,
                dark: Patch::Set(real(0.0)),
            }),
        ),
        (
            "set_space_presentation_slider",
            Command::SetSpacePresentation(SetSpacePresentation {
                id: space("space-1"),
                value: SpacePresentation::PureThemeSlider(real(37.5)),
            }),
        ),
        (
            "set_space_presentation_palette",
            Command::SetSpacePresentation(SetSpacePresentation {
                id: space("space-1"),
                value: SpacePresentation::ThemePalette(ThemePalette {
                    hue: real(0.75),
                    saturation: real(1.0),
                    // The domain type has one zero.
                    brightness: real(0.0),
                    harmony: PaletteHarmony::SplitComplementary,
                }),
            }),
        ),
        (
            "edit_setting_boolean",
            Command::EditSetting {
                key: settings::Key::AlwaysShowURLPath,
                value: Scalar::Bool(false),
            },
        ),
        (
            "edit_setting_text",
            Command::EditSetting {
                key: settings::Key::Theme,
                value: Scalar::String("ocean".into()),
            },
        ),
        (
            "edit_setting_integer",
            Command::EditSetting {
                key: settings::Key::LayoutMode,
                value: Scalar::Int(-1),
            },
        ),
    ];
    for (name, expected) in cases {
        let (expected_revision, command) = decoded(name);
        assert_eq!(command, expected, "{name}");
        assert_eq!(
            expected_revision,
            (name == "edit_space").then(|| revision(4)),
            "{name}"
        );
    }
    // A number that is not finite never reaches the Store.
    let refused = Some(Refusal::Invalid);
    assert_eq!(
        submission(&reference("submission_set_space_presentation_not_finite")).err(),
        refused
    );

    let send = |kind: pb::CommandKind| {
        submission(
            &pb::Submission {
                work: Some(pb::SubmissionWork::Execute(Box::new(pb::ExecuteCommand {
                    operation: vec![1; 16],
                    store: vec![2; 16],
                    expected_revision: None,
                    command: Some(pb::Command { kind: Some(kind) }),
                }))),
            }
            .encode(),
        )
        .err()
    };
    use pb::CommandKind as Kind;
    let named = |space: &str| pb::EditSpace {
        space: space.into(),
        ..pb::EditSpace::default()
    };
    assert_eq!(send(Kind::EditSpace(Box::new(named("s")))), None);
    // An empty identifier names nothing, also inside a list or an anchor.
    for kind in [
        Kind::EditSpace(Box::new(named(""))),
        Kind::CreateSpace(Box::new(pb::CreateSpace {
            profile: String::new(),
            ..pb::CreateSpace::default()
        })),
        Kind::CreateSpace(Box::new(pb::CreateSpace {
            profile: "Default".into(),
            after: Some(String::new()),
            ..pb::CreateSpace::default()
        })),
        Kind::RebindSpace(Box::new(pb::RebindSpace {
            space: "s".into(),
            profile: String::new(),
        })),
        Kind::ReorderSpaces(Box::new(pb::ReorderSpaces {
            spaces: vec!["s".into(), String::new()],
        })),
        Kind::SetSpaceTheme(Box::default()),
        Kind::EditSpaceOpacity(Box::default()),
        Kind::SetSpacePresentation(Box::default()),
    ] {
        assert_eq!(send(kind.clone()), refused, "{kind:?}");
    }
    // An unset oneof and an unspecified enumeration value are not a default.
    let double = Double::new;
    let palette = |harmony, hue: f64| {
        Kind::SetSpacePresentation(Box::new(pb::SetSpacePresentation {
            space: "s".into(),
            value: Some(pb::SetSpacePresentationValue::ThemePalette(Box::new(
                pb::ThemePalette {
                    mac_json: None,
                    hue: double(hue),
                    saturation: double(0.5),
                    brightness: double(0.5),
                    harmony,
                },
            ))),
        }))
    };
    assert_eq!(send(palette(pb::PaletteHarmony::Single, 0.5)), None);
    assert_eq!(send(palette(pb::PaletteHarmony::Unspecified, 0.5)), refused);
    assert_eq!(
        send(palette(pb::PaletteHarmony::Single, f64::INFINITY)),
        refused
    );
    for kind in [
        Kind::SetSpacePresentation(Box::new(pb::SetSpacePresentation {
            space: "s".into(),
            value: None,
        })),
        Kind::EditSpaceOpacity(Box::new(pb::EditSpaceOpacity {
            space: "s".into(),
            light: Some(pb::OpacityPatch { kind: None }),
            dark: None,
        })),
        Kind::EditSpaceOpacity(Box::new(pb::EditSpaceOpacity {
            space: "s".into(),
            light: None,
            dark: Some(pb::OpacityPatch {
                kind: Some(pb::OpacityPatchKind::Set(double(f64::NEG_INFINITY))),
            }),
        })),
        Kind::EditSetting(Box::new(pb::EditSetting {
            key: pb::SettingKey::Theme,
            value: None,
        })),
        Kind::EditSetting(Box::new(pb::EditSetting {
            key: pb::SettingKey::Unspecified,
            value: Some(pb::EditSettingValue::Boolean(true)),
        })),
    ] {
        assert_eq!(send(kind.clone()), refused, "{kind:?}");
    }
    // Every key converts, also the two that the Store rejects for this command.
    for number in 1..=12 {
        let key = <pb::SettingKey as Enumeration>::from_number(number).unwrap();
        assert_eq!(
            send(Kind::EditSetting(Box::new(pb::EditSetting {
                key,
                value: Some(pb::EditSettingValue::Boolean(true)),
            }))),
            None,
            "{key:?}"
        );
    }
}

#[test]
fn set_space_theme_carries_keep_palette_and_its_absence_keeps_the_reference_bytes() {
    let pinned = SpaceTheme::Pinned {
        theme: "ocean".into(),
        resolved_color_hex: "#0A84FF".into(),
    };
    for (name, theme) in [
        ("submission_set_space_theme_pinned", pinned),
        (
            "submission_set_space_theme_global",
            SpaceTheme::FollowGlobal,
        ),
    ] {
        let bytes = reference(name);
        let mut message = pb::Submission::decode(&bytes).unwrap();
        // Absent on the wire is false, and a message without it encodes to
        // the bytes that hosts before ABI 1.66 send.
        assert_eq!(message.encode(), bytes, "{name}");
        let Some(pb::SubmissionWork::Execute(execute)) = &mut message.work else {
            panic!("{name}")
        };
        let Some(pb::CommandKind::SetSpaceTheme(command)) =
            execute.command.as_mut().and_then(|c| c.kind.as_mut())
        else {
            panic!("{name}")
        };
        assert!(!command.keep_palette, "{name}");
        let plain = command.encode();
        command.keep_palette = true;
        assert_eq!(
            command.encode(),
            [plain, vec![0x18, 0x01]].concat(),
            "{name}"
        );
        let flagged = message.encode();
        for (input, keep_palette) in [(bytes, false), (flagged, true)] {
            match submission(&input).unwrap() {
                Work::Execute(request) => assert_eq!(
                    request.command,
                    Command::SetSpaceTheme(SetSpaceTheme {
                        id: LocalSpaceId::new("space-1".into()).unwrap(),
                        theme: theme.clone(),
                        keep_palette,
                    }),
                    "{name}"
                ),
                other => panic!("{name}: {other:?}"),
            }
        }
    }
}

#[test]
fn bookmark_commands_become_the_core_commands() {
    let tab = |id: &str| LocalTabId::new(id.into()).unwrap();
    let default_owner = || Owner {
        profile: LocalProfileId::new("Default".into()).unwrap(),
        space: SpaceRef::Default,
    };
    let space_one = || SpaceRef::Space(LocalSpaceId::new("space-1".into()).unwrap());
    let into_root = || Destination {
        owner: default_owner(),
        parent: Parent::UseRoot,
    };
    let into_folder = || Destination {
        owner: default_owner(),
        parent: Parent::Explicit(tab("folder-1")),
    };
    let cases = [
        (
            "rename_bookmark",
            Command::RenameBookmark(RenameBookmark {
                id: tab("tab-1"),
                profile: default_owner().profile,
                space: SpaceRef::Default,
                title: String::new(),
                empty_title: EmptyTitle::UseUrl,
            }),
        ),
        (
            "move_bookmarks",
            Command::MoveBookmarks(MoveRequest {
                selection: Selection::new(vec![tab("tab-1"), tab("tab-2")]).unwrap(),
                source: Owner {
                    profile: default_owner().profile,
                    space: space_one(),
                },
                destination: Destination {
                    owner: Owner {
                        profile: LocalProfileId::new("Profile 1".into()).unwrap(),
                        space: SpaceRef::Default,
                    },
                    parent: Parent::Explicit(tab("folder-1")),
                },
                index: Some(0),
            }),
        ),
        (
            "move_bookmarks_to_root",
            Command::MoveBookmarks(MoveRequest {
                selection: Selection::new(vec![tab("tab-1")]).unwrap(),
                source: default_owner(),
                destination: into_root(),
                index: None,
            }),
        ),
        (
            "move_bookmark_selection",
            Command::MoveBookmarkSelection(selection::Request {
                gesture: selection::Gesture::Selection,
                // The list is passed as it was sent.
                selection: vec![tab("tab-1"), tab("tab-1"), tab("tab-2")],
                source_profile: default_owner().profile,
                source_space: Some(space_one()),
                destination: into_root(),
                index: Some(2),
            }),
        ),
        (
            "move_bookmark_space_batch",
            Command::MoveBookmarkSelection(selection::Request {
                gesture: selection::Gesture::SpaceBatch,
                selection: vec![tab("tab-3")],
                source_profile: default_owner().profile,
                source_space: None,
                destination: into_folder(),
                index: None,
            }),
        ),
        (
            "delete_bookmarks",
            Command::DeleteBookmarks(DeleteRequest {
                selection: Selection::new(vec![tab("tab-1")]).unwrap(),
                owner: default_owner(),
            }),
        ),
        (
            "create_folder",
            Command::CreateFolder(CreateFolder {
                title: "Reading \u{9605}\u{8bfb}".into(),
                destination: into_root(),
                index: None,
            }),
        ),
        (
            "create_bookmark",
            Command::CreateBookmark(CreateBookmark {
                extra_panes: Vec::new(),
                url: UrlInput::UserText("example.com".into()),
                title: None,
                empty_title: EmptyTitle::UseUrl,
                secondary: None,
                assets: [None, None],
                destination: into_folder(),
                index: Some(3),
            }),
        ),
        (
            "create_bookmark_split",
            Command::CreateBookmark(CreateBookmark {
                extra_panes: Vec::new(),
                url: UrlInput::Serialized("https://example.test/a?q=%E4%B8%AD".into()),
                title: Some("A".into()),
                empty_title: EmptyTitle::Preserve,
                secondary: Some(SecondaryBookmark {
                    url: UrlInput::UserText("second.test".into()),
                    title: Some(String::new()),
                    layout: Some("horizontal".into()),
                }),
                assets: [
                    Some(LocalAsset::Encoded(vec![1, 2])),
                    Some(LocalAsset::Bgra {
                        bytes: vec![0, 1, 2, 3, 4, 5, 6, 7],
                        width: 2,
                        height: 1,
                    }),
                ],
                destination: into_root(),
                index: None,
            }),
        ),
        (
            "edit_bookmark",
            Command::EditBookmark(EditBookmark {
                extra_panes: phi_core::bookmarks::editing::Patch::Keep,
                id: tab("tab-1"),
                owner: default_owner(),
                title: Some("New".into()),
                url: Some(UrlInput::Serialized("https://example.test/b".into())),
                empty_title: EmptyTitle::Preserve,
                secondary_url: Patch::Clear,
                secondary_title: Patch::Set(String::new()),
                layout: Patch::Set("vertical".into()),
                icon: Some("phi:star".into()),
                assets: [Patch::Clear, Patch::Set(LocalAsset::Encoded(vec![255]))],
            }),
        ),
        (
            "edit_bookmark_keep",
            Command::EditBookmark(EditBookmark {
                extra_panes: phi_core::bookmarks::editing::Patch::Keep,
                id: tab("tab-1"),
                owner: default_owner(),
                title: None,
                url: None,
                empty_title: EmptyTitle::UseUrl,
                secondary_url: Patch::Keep,
                secondary_title: Patch::Keep,
                layout: Patch::Keep,
                icon: None,
                assets: [Patch::Keep, Patch::Keep],
            }),
        ),
    ];
    for (name, expected) in cases {
        match submission(&reference(&format!("submission_{name}"))) {
            Ok(Work::Execute(request)) => assert_eq!(request.command, expected, "{name}"),
            other => panic!("{name}: {other:?}"),
        }
    }

    let send = |kind: pb::CommandKind| {
        submission(
            &pb::Submission {
                work: Some(pb::SubmissionWork::Execute(Box::new(pb::ExecuteCommand {
                    operation: vec![1; 16],
                    store: vec![2; 16],
                    expected_revision: None,
                    command: Some(pb::Command { kind: Some(kind) }),
                }))),
            }
            .encode(),
        )
        .err()
    };
    use pb::CommandKind as Kind;
    let empty = Box::<pb::Empty>::default;
    let owner = || {
        Some(pb::SpaceOwner {
            profile: "Default".into(),
            space: Some(pb::SpaceRef {
                kind: Some(pb::SpaceRefKind::DefaultSpace(empty())),
            }),
        })
    };
    let root = || {
        Some(pb::BookmarkDestination {
            owner: owner(),
            parent: Some(pb::BookmarkDestinationParent::UseRoot(empty())),
        })
    };
    let folder = |change: &dyn Fn(&mut pb::CreateFolder)| {
        let mut command = pb::CreateFolder {
            title: "t".into(),
            destination: root(),
            index: None,
        };
        change(&mut command);
        send(Kind::CreateFolder(Box::new(command)))
    };
    assert_eq!(folder(&|_| {}), None);
    let refused = Some(Refusal::Invalid);
    // The destination, its owner, the owner's Space and the parent are each
    // required. An unset parent is not the root.
    assert_eq!(folder(&|c| c.destination = None), refused);
    assert_eq!(
        folder(&|c| c.destination.as_mut().unwrap().owner = None),
        refused
    );
    assert_eq!(
        folder(&|c| c.destination.as_mut().unwrap().parent = None),
        refused
    );
    assert_eq!(
        folder(&|c| c
            .destination
            .as_mut()
            .unwrap()
            .owner
            .as_mut()
            .unwrap()
            .space = None),
        refused
    );
    assert_eq!(
        folder(&|c| {
            c.destination
                .as_mut()
                .unwrap()
                .owner
                .as_mut()
                .unwrap()
                .space = Some(pb::SpaceRef { kind: None })
        }),
        refused
    );
    assert_eq!(
        folder(&|c| {
            c.destination.as_mut().unwrap().parent =
                Some(pb::BookmarkDestinationParent::Folder(String::new()))
        }),
        refused
    );
    // A strict move and a deletion name at least one row; a selection move
    // leaves an empty list and a missing source Space to the Store.
    assert_eq!(
        send(Kind::MoveBookmarks(Box::new(pb::MoveBookmarks {
            ids: vec![],
            source: owner(),
            destination: root(),
            index: None,
        }))),
        refused
    );
    assert_eq!(
        send(Kind::DeleteBookmarks(Box::new(pb::DeleteBookmarks {
            ids: vec![],
            owner: owner(),
        }))),
        refused
    );
    let selection = |gesture, ids: Vec<String>| {
        send(Kind::MoveBookmarkSelection(Box::new(
            pb::MoveBookmarkSelection {
                gesture,
                ids,
                source_profile: "Default".into(),
                source_space: None,
                destination: root(),
                index: None,
            },
        )))
    };
    assert_eq!(selection(pb::MoveGesture::Selection, vec![]), None);
    assert_eq!(
        selection(pb::MoveGesture::Unspecified, vec!["a".into()]),
        refused
    );
    assert_eq!(
        selection(pb::MoveGesture::SpaceBatch, vec![String::new()]),
        refused
    );
    // An unspecified title rule, an unset URL kind, an unset asset kind and an
    // unset patch kind are not defaults.
    let bookmark = |change: &dyn Fn(&mut pb::CreateBookmark)| {
        let mut command = pb::CreateBookmark {
            url: Some(pb::UrlInput {
                kind: Some(pb::UrlInputKind::UserText("example.com".into())),
            }),
            empty_title: pb::EmptyTitle::UseUrl,
            destination: root(),
            ..pb::CreateBookmark::default()
        };
        change(&mut command);
        send(Kind::CreateBookmark(Box::new(command)))
    };
    assert_eq!(bookmark(&|_| {}), None);
    assert_eq!(bookmark(&|c| c.url = None), refused);
    assert_eq!(
        bookmark(&|c| c.url = Some(pb::UrlInput { kind: None })),
        refused
    );
    assert_eq!(
        bookmark(&|c| c.empty_title = pb::EmptyTitle::Unspecified),
        refused
    );
    assert_eq!(
        bookmark(&|c| c.asset = Some(pb::LocalAsset { kind: None })),
        refused
    );
    assert_eq!(
        bookmark(&|c| c.secondary = Some(pb::SecondaryBookmark::default())),
        refused
    );
    // A BGRA image of the wrong size reaches the Store, which rejects it.
    assert_eq!(
        bookmark(&|c| {
            c.asset = Some(pb::LocalAsset {
                kind: Some(pb::LocalAssetKind::Bgra(Box::new(pb::BgraImage {
                    pixels: vec![0; 3],
                    width: 1,
                    height: 1,
                }))),
            })
        }),
        None
    );
    let edit = |change: &dyn Fn(&mut pb::EditBookmark)| {
        let mut command = pb::EditBookmark {
            id: "tab-1".into(),
            owner: owner(),
            empty_title: pb::EmptyTitle::Preserve,
            ..pb::EditBookmark::default()
        };
        change(&mut command);
        send(Kind::EditBookmark(Box::new(command)))
    };
    assert_eq!(edit(&|_| {}), None);
    assert_eq!(edit(&|c| c.id.clear()), refused);
    assert_eq!(edit(&|c| c.owner = None), refused);
    assert_eq!(
        edit(&|c| c.layout = Some(pb::TextPatch { kind: None })),
        refused
    );
    assert_eq!(
        edit(&|c| c.secondary_url = Some(pb::UrlPatch { kind: None })),
        refused
    );
    assert_eq!(
        edit(&|c| {
            c.secondary_url = Some(pb::UrlPatch {
                kind: Some(pb::UrlPatchKind::Set(Box::default())),
            })
        }),
        refused
    );
    assert_eq!(
        edit(&|c| {
            c.secondary_asset = Some(pb::AssetPatch {
                kind: Some(pb::AssetPatchKind::Set(Box::default())),
            })
        }),
        refused
    );
    assert_eq!(
        send(Kind::RenameBookmark(Box::new(pb::RenameBookmark {
            id: "tab-1".into(),
            owner: owner(),
            title: "t".into(),
            empty_title: pb::EmptyTitle::Unspecified,
        }))),
        refused
    );
}

#[test]
fn rule_pin_and_scope_commands_become_the_core_commands() {
    let tab = |id: &str| LocalTabId::new(id.into()).unwrap();
    let rule = |id: &str| LocalRuleId::new(id.into()).unwrap();
    let profile = |id: &str| LocalProfileId::new(id.into()).unwrap();
    let space = |id: &str| LocalSpaceId::new(id.into()).unwrap();
    let generation = |value: i64| Generation::new(value).unwrap();
    let content = |host: &str, path: Option<&str>, ask: bool| rules::Content {
        host: host.into(),
        path: path.map(str::to_owned),
        ask,
    };
    let in_default_space = || pins::Owner::Space {
        profile: profile("Default"),
        space: SpaceRef::Default,
    };
    let cases = [
        (
            "edit_rules",
            Command::EditRules(rules::Request {
                edits: vec![
                    rules::Edit {
                        id: rule("rule-1"),
                        content: Some(content("example.com", Some("/docs"), true)),
                        target: None,
                        index: Some(0),
                    },
                    rules::Edit {
                        id: rule("rule-2"),
                        content: None,
                        target: Some(rules::Target::Kiosk),
                        index: None,
                    },
                ],
                creates: vec![
                    // The host text is passed as it was sent; the core
                    // normalizes it and decides what an `app:` host is.
                    rules::Create {
                        content: content("app:mail", None, false),
                        target: rules::Target::Space(space("space-1")),
                        index: None,
                    },
                    rules::Create {
                        content: content("b.test", Some(""), false),
                        target: rules::Target::Incognito,
                        index: Some(2),
                    },
                ],
                deletes: vec![rule("rule-3")],
            }),
        ),
        (
            "edit_rules_default_target",
            Command::EditRules(rules::Request {
                edits: vec![],
                creates: vec![rules::Create {
                    content: content("a.test", None, false),
                    target: rules::Target::Default,
                    index: None,
                }],
                deletes: vec![],
            }),
        ),
        (
            "edit_pin",
            Command::EditPin(pins::Edit {
                id: tab("pin-1"),
                owner: in_default_space(),
                scope_generation: generation(3),
                title: Some("T".into()),
                url: Some(UrlInput::UserText("x.test".into())),
            }),
        ),
        (
            "create_pins",
            Command::CreatePins(pins::Create {
                owner: pins::Owner::Profile(profile("Profile 1")),
                scope_generation: generation(0),
                entries: vec![
                    pins::NewPin {
                        panes: Vec::new(),
                        title: "A".into(),
                        url: UrlInput::Serialized("https://a.test/".into()),
                        partner: Some(1),
                        layout: Some("vertical".into()),
                    },
                    pins::NewPin {
                        panes: Vec::new(),
                        title: String::new(),
                        url: UrlInput::UserText("b.test".into()),
                        partner: Some(0),
                        layout: None,
                    },
                ],
                index: Some(0),
            }),
        ),
        (
            "delete_pin",
            Command::DeletePin(pins::Delete {
                only_this_pane: false,
                id: tab("pin-1"),
                owner: pins::Owner::App,
                scope_generation: generation(2),
            }),
        ),
        (
            "transfer_pin",
            Command::TransferPin(pins::TransferRequest {
                transfer: pins::Transfer {
                    id: tab("pin-1"),
                    source: pins::Owner::App,
                    target: in_default_space(),
                    partner_hint: Some(tab("pin-2")),
                    index: -1,
                    index_includes_source: true,
                },
                scope_generation: generation(7),
            }),
        ),
        (
            "set_pin_split_partner",
            Command::SetPinSplit(pins::SetPinSplit {
                panes: Vec::new(),
                id: tab("pin-1"),
                owner: pins::Owner::Profile(profile("Default")),
                scope_generation: generation(1),
                partner: Some(tab("pin-2")),
                layout: Patch::Set("horizontal".into()),
            }),
        ),
        (
            "set_pin_split_unsplit",
            Command::SetPinSplit(pins::SetPinSplit {
                panes: Vec::new(),
                id: tab("pin-1"),
                owner: pins::Owner::Profile(profile("Default")),
                scope_generation: generation(1),
                partner: None,
                layout: Patch::Keep,
            }),
        ),
        (
            "change_pin_scope",
            Command::ChangePinScope(pins::scope::ChangeScope {
                source: Scope::Space,
                target: Scope::Profile,
                generation: generation(4),
                preferred_profile: Some(profile("Default")),
                preferred_space: Some(space("space-1")),
            }),
        ),
        (
            "cancel_pin_scope",
            Command::CancelPinScope(pins::scope::CancelScope {
                transition: operation(9),
                desired_revision: revision(5),
            }),
        ),
        (
            "apply_pin_scope",
            Command::ApplyPinScope(pins::scope::ApplyScope {
                transition: operation(9),
                desired_revision: revision(0),
            }),
        ),
    ];
    for (name, expected) in cases {
        match submission(&reference(&format!("submission_{name}"))) {
            Ok(Work::Execute(request)) => assert_eq!(request.command, expected, "{name}"),
            other => panic!("{name}: {other:?}"),
        }
    }

    let send = |kind: pb::CommandKind| {
        submission(
            &pb::Submission {
                work: Some(pb::SubmissionWork::Execute(Box::new(pb::ExecuteCommand {
                    operation: vec![1; 16],
                    store: vec![2; 16],
                    expected_revision: None,
                    command: Some(pb::Command { kind: Some(kind) }),
                }))),
            }
            .encode(),
        )
        .err()
    };
    use pb::CommandKind as Kind;
    let empty = Box::<pb::Empty>::default;
    let refused = Some(Refusal::Invalid);
    // An empty batch is a valid command; the Store answers it.
    assert_eq!(send(Kind::EditRules(Box::default())), None);
    let rules = |change: &dyn Fn(&mut pb::EditRules)| {
        let mut command = pb::EditRules {
            edits: vec![pb::RuleEdit {
                id: "rule-1".into(),
                ..pb::RuleEdit::default()
            }],
            creates: vec![pb::RuleCreate {
                content: Some(pb::RuleContent::default()),
                target: Some(pb::RuleTarget {
                    kind: Some(pb::RuleTargetKind::Kiosk(empty())),
                }),
                index: None,
            }],
            deletes: vec!["rule-2".into()],
        };
        change(&mut command);
        send(Kind::EditRules(Box::new(command)))
    };
    assert_eq!(rules(&|_| {}), None);
    // A new rule states its content and its target; an edit states its rule.
    assert_eq!(rules(&|c| c.creates[0].content = None), refused);
    assert_eq!(rules(&|c| c.creates[0].target = None), refused);
    assert_eq!(
        rules(&|c| c.creates[0].target = Some(pb::RuleTarget { kind: None })),
        refused
    );
    assert_eq!(
        rules(&|c| {
            c.creates[0].target = Some(pb::RuleTarget {
                kind: Some(pb::RuleTargetKind::Space(String::new())),
            })
        }),
        refused
    );
    assert_eq!(rules(&|c| c.edits[0].id.clear()), refused);
    assert_eq!(
        rules(&|c| c.edits[0].target = Some(pb::RuleTarget { kind: None })),
        refused
    );
    assert_eq!(rules(&|c| c.deletes[0].clear()), refused);

    let app = || {
        Some(pb::PinOwner {
            kind: Some(pb::PinOwnerKind::App(empty())),
        })
    };
    let delete = |change: &dyn Fn(&mut pb::DeletePin)| {
        let mut command = pb::DeletePin {
            id: "pin-1".into(),
            owner: app(),
            scope_generation: 0,
            only_this_pane: false,
        };
        change(&mut command);
        send(Kind::DeletePin(Box::new(command)))
    };
    assert_eq!(delete(&|_| {}), None);
    // The owner is always stated, and a generation is never negative.
    assert_eq!(delete(&|c| c.owner = None), refused);
    assert_eq!(
        delete(&|c| c.owner = Some(pb::PinOwner { kind: None })),
        refused
    );
    assert_eq!(
        delete(&|c| {
            c.owner = Some(pb::PinOwner {
                kind: Some(pb::PinOwnerKind::Profile(String::new())),
            })
        }),
        refused
    );
    assert_eq!(
        delete(&|c| {
            c.owner = Some(pb::PinOwner {
                kind: Some(pb::PinOwnerKind::Space(Box::default())),
            })
        }),
        refused
    );
    assert_eq!(delete(&|c| c.scope_generation = -1), refused);
    assert_eq!(delete(&|c| c.id.clear()), refused);
    // A new Pin states its URL. A partner position outside the batch reaches
    // the Store, which rejects it.
    let create = |entry: pb::NewPin| {
        send(Kind::CreatePins(Box::new(pb::CreatePins {
            owner: app(),
            scope_generation: 0,
            entries: vec![entry],
            index: None,
        })))
    };
    let url = || {
        Some(pb::UrlInput {
            kind: Some(pb::UrlInputKind::UserText("a.test".into())),
        })
    };
    assert_eq!(
        create(pb::NewPin {
            url: url(),
            partner: Some(9),
            ..pb::NewPin::default()
        }),
        None
    );
    assert_eq!(create(pb::NewPin::default()), refused);
    // The split is always stated; an unset member never unlinks a Pin.
    let split = |split| {
        send(Kind::SetPinSplit(Box::new(pb::SetPinSplit {
            id: "pin-1".into(),
            owner: app(),
            scope_generation: 0,
            split,
            layout: None,
        })))
    };
    assert_eq!(split(Some(pb::SetPinSplitSplit::Unsplit(empty()))), None);
    assert_eq!(split(None), refused);
    assert_eq!(
        split(Some(pb::SetPinSplitSplit::Partner(String::new()))),
        refused
    );
    // A scope is never unspecified; a transition is sixteen bytes; a revision
    // is not negative.
    let change = |source, target| {
        send(Kind::ChangePinScope(Box::new(pb::ChangePinScope {
            source,
            target,
            generation: 0,
            preferred_profile: None,
            preferred_space: None,
        })))
    };
    assert_eq!(change(pb::PinScope::App, pb::PinScope::Space), None);
    assert_eq!(
        change(pb::PinScope::Unspecified, pb::PinScope::Space),
        refused
    );
    assert_eq!(
        change(pb::PinScope::App, pb::PinScope::Unspecified),
        refused
    );
    for (transition, desired_revision, expected) in [
        (vec![9; 16], 0, None),
        (vec![9; 15], 0, refused),
        (vec![], 0, refused),
        (vec![9; 16], -1, refused),
    ] {
        assert_eq!(
            send(Kind::ApplyPinScope(Box::new(pb::ApplyPinScope {
                transition: transition.clone(),
                desired_revision,
            }))),
            expected
        );
        assert_eq!(
            send(Kind::CancelPinScope(Box::new(pb::CancelPinScope {
                transition,
                desired_revision,
            }))),
            expected
        );
    }
}

#[test]
fn reads_snapshots_and_changes_use_the_reference_messages() {
    use phi_store::data::read::{Bookmark, Palette, PendingScope, Pin, Profile, Rule, Space};
    let default_tree = || Owner {
        profile: LocalProfileId::new("Default".into()).unwrap(),
        space: SpaceRef::Default,
    };
    let folder_root = |id: &str, title: &str, owner: Owner| Bookmark {
        extra_panes: Vec::new(),
        id: LocalTabId::new(id.into()).unwrap(),
        parent: None,
        owner,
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
        needs_metadata: false,
        last_seen_ms: None,
        images: [false, false],
        revision: 0,
        source: 0,
        created_ms: 0,
        updated_ms: 0,
    };
    let listed =
        |id: &str, host: &str, path: Option<&str>, target: rules::Target, ask: bool| Rule {
            id: LocalRuleId::new(id.into()).unwrap(),
            host: host.into(),
            path_prefix: path.map(str::to_owned),
            target,
            ask,
        };
    let tab = |id: &str| LocalTabId::new(id.into()).unwrap();
    let pin = |id: &str, owner: pins::Owner, title: &str| Pin {
        panes: Vec::new(),
        id: tab(id),
        owner,
        title: title.into(),
        url: format!("https://{}.test", title.to_lowercase()),
        needs_metadata: false,
        partner: None,
        layout: None,
        last_seen_ms: None,
        images: [false, false],
        revision: 0,
        created_ms: 0,
        updated_ms: 0,
        icon: None,
        split_icon: None,
        override_title: None,
    };
    // A read request names its family; an unspecified family is refused.
    for (name, family) in [
        ("spaces", Family::Spaces),
        ("profiles", Family::Profiles),
        ("pins", Family::Pins),
        ("bookmarks", Family::Bookmarks),
        ("rules", Family::Rules),
        ("settings", Family::Settings),
    ] {
        assert!(matches!(
            submission(&reference(&format!("submission_read_{name}"))),
            Ok(Work::Read(read)) if read == family
        ));
    }
    assert_eq!(
        submission(
            &pb::Submission {
                work: Some(pb::SubmissionWork::Read(Box::default())),
            }
            .encode()
        )
        .err(),
        Some(Refusal::Invalid)
    );

    let store = StoreId::from_bytes([2; 16]);
    let profile = |id: &str| LocalProfileId::new(id.into()).unwrap();
    let space = |id: &str| LocalSpaceId::new(id.into()).unwrap();
    let snapshot = |ticket: u64, revision_number: i64, content: Content| {
        completed(
            ticket,
            Completion::Snapshot(Box::new(Snapshot {
                store,
                revision: revision(revision_number),
                content,
            })),
        )
    };
    let cases = [
        (
            "event_changed",
            Event::Changed {
                revision: revision(7),
                families: vec![Family::Profiles, Family::Spaces],
            },
        ),
        (
            "event_changed_no_family",
            Event::Changed {
                revision: revision(8),
                families: Vec::new(),
            },
        ),
        (
            "event_completed_snapshot_profiles",
            snapshot(
                11,
                3,
                Content::Profiles(vec![
                    Profile {
                        id: profile("Default"),
                        display_name: Some("Person 1".into()),
                        available: true,
                        device_only: false,
                        in_account: false,
                        leaving_account: false,
                    },
                    Profile {
                        id: profile("Profile 1"),
                        display_name: None,
                        available: false,
                        device_only: false,
                        in_account: false,
                        leaving_account: false,
                    },
                ]),
            ),
        ),
        (
            "event_completed_snapshot_profiles_device_only",
            snapshot(
                11,
                3,
                Content::Profiles(vec![
                    Profile {
                        id: profile("Default"),
                        display_name: Some("Person 1".into()),
                        available: true,
                        device_only: false,
                        in_account: false,
                        leaving_account: false,
                    },
                    Profile {
                        id: profile("Profile 7"),
                        display_name: None,
                        available: true,
                        device_only: true,
                        in_account: false,
                        leaving_account: false,
                    },
                ]),
            ),
        ),
        (
            "event_completed_snapshot_profiles_in_account",
            snapshot(
                11,
                3,
                Content::Profiles(vec![
                    Profile {
                        id: profile("Default"),
                        display_name: Some("Person 1".into()),
                        available: true,
                        device_only: false,
                        in_account: true,
                        leaving_account: false,
                    },
                    Profile {
                        id: profile("Profile 7"),
                        display_name: None,
                        available: true,
                        device_only: true,
                        in_account: false,
                        leaving_account: true,
                    },
                ]),
            ),
        ),
        (
            "event_completed_snapshot_spaces",
            snapshot(
                12,
                3,
                Content::Spaces {
                    strip: vec![
                        Space {
                            id: space("default-space"),
                            profile: profile("Default"),
                            name: "Default".into(),
                            color_hex: "#3A6FF8".into(),
                            icon_name: "phi:phi-icon-view-grid-add".into(),
                            profile_available: true,
                            appearance: Appearance::default(),
                        },
                        Space {
                            id: space("space-2"),
                            profile: profile("Profile 1"),
                            name: String::new(),
                            color_hex: String::new(),
                            icon_name: String::new(),
                            profile_available: false,
                            appearance: Appearance::default(),
                        },
                    ],
                    default_space: space("default-space"),
                },
            ),
        ),
        (
            "event_completed_snapshot_spaces_appearance",
            snapshot(
                14,
                9,
                Content::Spaces {
                    strip: vec![
                        Space {
                            id: space("space-1"),
                            profile: profile("Default"),
                            name: "Work".into(),
                            color_hex: "#0A84FF".into(),
                            icon_name: "phi:work".into(),
                            profile_available: true,
                            appearance: Appearance {
                                mac_palette_json: None,
                                theme: Some("ocean".into()),
                                opacity_light: Some(Number::new(0.25)),
                                opacity_dark: Some(Number::new(0.0)),
                                pure_theme_slider: Some(Number::new(40.0)),
                                overlay_light_saturation: Some(Number::new(0.3)),
                                overlay_dark_saturation: Some(Number::new(0.6)),
                                window_background_dark_saturation: Some(Number::new(0.6)),
                                palette: Some(Palette {
                                    hue: Number::new(0.75),
                                    saturation: Number::new(0.5),
                                    brightness: Number::new(1.0),
                                    harmony: PaletteHarmony::Analogous,
                                }),
                            },
                        },
                        // A stored value that no command writes is shown as it is.
                        Space {
                            id: space("space-2"),
                            profile: profile("Default"),
                            name: "Odd".into(),
                            color_hex: String::new(),
                            icon_name: String::new(),
                            profile_available: true,
                            appearance: Appearance {
                                opacity_light: Some(Number::new(f64::NAN)),
                                ..Appearance::default()
                            },
                        },
                    ],
                    default_space: space("space-1"),
                },
            ),
        ),
        (
            "event_completed_snapshot_pins",
            snapshot(
                15,
                4,
                Content::Pins {
                    scope: Scope::Profile,
                    generation: Generation::new(2).unwrap(),
                    pending: Some(PendingScope {
                        transition: operation(9),
                        target: Scope::Space,
                        desired_revision: revision(4),
                    }),
                    pins: vec![
                        Pin {
                            partner: Some(tab("pin-2")),
                            layout: Some("vertical".into()),
                            ..pin("pin-1", pins::Owner::Profile(profile("Default")), "A")
                        },
                        Pin {
                            title: String::new(),
                            url: "https://b.test".into(),
                            needs_metadata: true,
                            partner: Some(tab("pin-1")),
                            ..pin("pin-2", pins::Owner::Profile(profile("Default")), "B")
                        },
                    ],
                },
            ),
        ),
        (
            "event_completed_snapshot_pins_space",
            snapshot(
                16,
                5,
                Content::Pins {
                    scope: Scope::Space,
                    generation: Generation::new(0).unwrap(),
                    pending: None,
                    pins: vec![
                        pin(
                            "pin-3",
                            pins::Owner::Space {
                                profile: profile("Default"),
                                space: SpaceRef::Default,
                            },
                            "C",
                        ),
                        pin(
                            "pin-4",
                            pins::Owner::Space {
                                profile: profile("Profile 1"),
                                space: SpaceRef::Space(space("space-1")),
                            },
                            "D",
                        ),
                    ],
                },
            ),
        ),
        (
            "event_completed_snapshot_pins_app",
            snapshot(
                17,
                0,
                Content::Pins {
                    scope: Scope::App,
                    generation: Generation::new(1).unwrap(),
                    pending: None,
                    pins: vec![pin("pin-5", pins::Owner::App, "E")],
                },
            ),
        ),
        (
            "event_completed_snapshot_bookmarks",
            snapshot(
                18,
                6,
                Content::Bookmarks(vec![
                    folder_root("root-1", "Bookmarks", default_tree()),
                    Bookmark {
                        extra_panes: Vec::new(),
                        id: tab("tab-1"),
                        parent: Some(tab("root-1")),
                        owner: default_tree(),
                        folder: false,
                        title: "Split".into(),
                        url: "https://a.test/".into(),
                        override_title: Some(String::new()),
                        icon: "phi:star".into(),
                        folder_color: None,
                        pane_icons: Vec::new(),
                        split_icon: None,
                        secondary_url: Some("https://b.test/".into()),
                        secondary_title: Some("B".into()),
                        layout: Some("horizontal".into()),
                        needs_metadata: true,
                        last_seen_ms: None,
                        images: [false, false],
                        revision: 0,
                        source: 0,
                        created_ms: 0,
                        updated_ms: 0,
                    },
                    folder_root(
                        "root-2",
                        "Work",
                        Owner {
                            profile: profile("Profile 1"),
                            space: SpaceRef::Space(space("space-1")),
                        },
                    ),
                ]),
            ),
        ),
        (
            "event_completed_snapshot_bookmarks_last_seen",
            snapshot(
                23,
                9,
                Content::Bookmarks(vec![
                    folder_root("root-1", "Bookmarks", default_tree()),
                    Bookmark {
                        extra_panes: Vec::new(),
                        id: tab("tab-1"),
                        parent: Some(tab("root-1")),
                        owner: default_tree(),
                        folder: false,
                        title: "Seen".into(),
                        url: "https://seen.test/".into(),
                        override_title: None,
                        icon: "default".into(),
                        folder_color: None,
                        pane_icons: Vec::new(),
                        split_icon: None,
                        secondary_url: None,
                        secondary_title: None,
                        layout: None,
                        needs_metadata: false,
                        last_seen_ms: Some(1_763_337_600_123),
                        images: [false, false],
                        revision: 0,
                        source: 0,
                        created_ms: 0,
                        updated_ms: 0,
                    },
                ]),
            ),
        ),
        (
            "event_completed_snapshot_pins_last_seen",
            snapshot(
                24,
                9,
                Content::Pins {
                    scope: Scope::Profile,
                    generation: Generation::new(0).unwrap(),
                    pending: None,
                    pins: vec![Pin {
                        last_seen_ms: Some(1_763_337_600_123),
                        images: [false, false],
                        revision: 0,
                        ..pin("pin-1", pins::Owner::Profile(profile("Default")), "A")
                    }],
                },
            ),
        ),
        (
            "event_completed_snapshot_pins_override",
            snapshot(
                17,
                4,
                Content::Pins {
                    scope: Scope::Profile,
                    generation: Generation::new(2).unwrap(),
                    pending: None,
                    pins: vec![Pin {
                        override_title: Some("Mine".into()),
                        ..pin("pin-1", pins::Owner::Profile(profile("Default")), "A")
                    }],
                },
            ),
        ),
        (
            "event_completed_snapshot_pins_images",
            snapshot(
                25,
                10,
                Content::Pins {
                    scope: Scope::Profile,
                    generation: Generation::new(0).unwrap(),
                    pending: None,
                    pins: vec![Pin {
                        images: [true, false],
                        revision: 10,
                        ..pin("pin-1", pins::Owner::Profile(profile("Default")), "A")
                    }],
                },
            ),
        ),
        (
            "event_completed_snapshot_bookmarks_images",
            snapshot(
                26,
                10,
                Content::Bookmarks(vec![Bookmark {
                    extra_panes: Vec::new(),
                    id: tab("tab-1"),
                    parent: Some(tab("root-1")),
                    owner: default_tree(),
                    folder: false,
                    title: "Split".into(),
                    url: "https://a.test/".into(),
                    override_title: None,
                    icon: "default".into(),
                    folder_color: None,
                    pane_icons: Vec::new(),
                    split_icon: None,
                    secondary_url: Some("https://b.test/".into()),
                    secondary_title: None,
                    layout: None,
                    needs_metadata: false,
                    last_seen_ms: None,
                    images: [true, true],
                    revision: 10,
                    source: 0,
                    created_ms: 0,
                    updated_ms: 0,
                }]),
            ),
        ),
        (
            "event_completed_snapshot_rules",
            snapshot(
                19,
                7,
                Content::Rules(vec![
                    listed("rule-1", "a.test", None, rules::Target::Default, false),
                    listed(
                        "rule-2",
                        "b.test",
                        Some("/docs"),
                        rules::Target::Space(space("space-1")),
                        true,
                    ),
                    listed("rule-3", "app:mail", Some(""), rules::Target::Kiosk, false),
                    listed("rule-4", "c.test", None, rules::Target::Incognito, false),
                ]),
            ),
        ),
        (
            "event_completed_snapshot_settings",
            snapshot(
                20,
                7,
                Content::Settings(vec![
                    Setting {
                        key: settings::Key::AlwaysShowURLPath,
                        value: Some(Scalar::Bool(false)),
                    },
                    // An account value that this version does not accept.
                    Setting {
                        key: settings::Key::LayoutMode,
                        value: None,
                    },
                    Setting {
                        key: settings::Key::Appearance,
                        value: Some(Scalar::Int(2)),
                    },
                    Setting {
                        key: settings::Key::Theme,
                        value: Some(Scalar::String("ocean".into())),
                    },
                ]),
            ),
        ),
        (
            "event_completed_snapshot_empty",
            snapshot(
                13,
                0,
                Content::Spaces {
                    strip: vec![],
                    default_space: space("default-space"),
                },
            ),
        ),
    ];
    for (name, value) in cases {
        assert_eq!(event(value), reference(name), "{name}");
    }
    // A family that the feed announces is the family that a read request
    // names: the two conversions are inverse for every family.
    let announced = pb::Event::decode(&event(Event::Changed {
        revision: revision(9),
        families: Family::ALL.to_vec(),
    }))
    .unwrap();
    let Some(pb::EventKind::Changed(change)) = announced.kind else {
        panic!("not a change event")
    };
    assert_eq!(change.families.len(), Family::ALL.len());
    for (announced, family) in change.families.iter().zip(Family::ALL) {
        let request = pb::Submission {
            work: Some(pb::SubmissionWork::Read(Box::new(pb::ReadSnapshot {
                family: announced.family,
            }))),
        }
        .encode();
        assert!(
            matches!(submission(&request), Ok(Work::Read(read)) if read == family),
            "{family:?}"
        );
    }
}

#[test]
fn a_folder_with_its_bookmarks_uses_the_reference_messages() {
    use phi_core::ids::{LocalSpaceId, generate_local_tab_id};
    let sent = |name: &str| match submission(&reference(name)).unwrap() {
        Work::Execute(request) => *request,
        other => panic!("{name}: {other:?}"),
    };
    let request = sent("submission_create_folder_with_bookmarks");
    assert_eq!(request.operation, OperationId::from_bytes([43; 16]));
    assert_eq!(
        request.command,
        Command::CreateFolderWithBookmarks(CreateFolderWithBookmarks {
            folder: CreateFolder {
                title: "Saved tabs".into(),
                destination: Destination {
                    owner: Owner {
                        profile: LocalProfileId::new("Profile 1".into()).unwrap(),
                        space: SpaceRef::Space(LocalSpaceId::new("space-1".into()).unwrap()),
                    },
                    parent: Parent::Explicit(LocalTabId::new("folder-2".into()).unwrap()),
                },
                index: Some(1),
            },
            bookmarks: vec![
                FolderBookmark {
                    extra_panes: Vec::new(),
                    url: UrlInput::UserText("example.com".into()),
                    title: None,
                    empty_title: EmptyTitle::UseUrl,
                    secondary: None,
                    assets: [None, None],
                },
                FolderBookmark {
                    extra_panes: Vec::new(),
                    url: UrlInput::Serialized("https://example.test/a?q=%E4%B8%AD".into()),
                    title: Some("A".into()),
                    empty_title: EmptyTitle::Preserve,
                    secondary: Some(SecondaryBookmark {
                        url: UrlInput::UserText("second.test".into()),
                        title: Some(String::new()),
                        layout: Some("horizontal".into()),
                    }),
                    assets: [
                        Some(LocalAsset::Encoded(vec![1, 2])),
                        Some(LocalAsset::Bgra {
                            bytes: vec![0, 1, 2, 3, 4, 5, 6, 7],
                            width: 2,
                            height: 1,
                        }),
                    ],
                },
            ],
        })
    );
    let empty = sent("submission_create_folder_with_bookmarks_empty");
    assert!(matches!(
        &empty.command,
        Command::CreateFolderWithBookmarks(c) if c.bookmarks.is_empty() && c.folder.title == "Empty"
    ));
    // Planned IDs: the folder, then each bookmark in order.
    for (name, request, count) in [
        ("submission_create_folder_with_bookmarks", &request, 3_u64),
        ("submission_create_folder_with_bookmarks_empty", &empty, 1),
    ] {
        let planned = pb::PlannedIds::decode(&planned_ids(&reference(name)).unwrap())
            .unwrap()
            .kind;
        assert_eq!(
            planned,
            Some(pb::PlannedIdsKind::Created(Box::new(pb::LocalIds {
                ids: (0..count)
                    .map(|ordinal| generate_local_tab_id(
                        StoreId::from_bytes([2; 16]),
                        request.operation,
                        ordinal
                    )
                    .as_str()
                    .to_owned())
                    .collect(),
            }))),
            "{name}"
        );
    }
    // A bookmark without a URL, and an asset without its kind, name nothing.
    for broken in 0..2 {
        let mut message =
            pb::Submission::decode(&reference("submission_create_folder_with_bookmarks")).unwrap();
        let Some(pb::SubmissionWork::Execute(execute)) = &mut message.work else {
            panic!()
        };
        let Some(pb::CommandKind::CreateFolderWithBookmarks(command)) =
            &mut execute.command.as_mut().unwrap().kind
        else {
            panic!()
        };
        if broken == 0 {
            command.bookmarks[0].url = None;
        } else {
            command.bookmarks[1].asset = Some(pb::LocalAsset { kind: None });
        }
        assert_eq!(
            submission(&message.encode()).err(),
            Some(Refusal::Invalid),
            "{broken}"
        );
    }
}

#[test]
fn the_conversions_between_bookmarks_and_pins_use_the_reference_messages() {
    use phi_core::{
        ids::{LocalSpaceId, generate_local_tab_id},
        pins::conversion::{BookmarksToPins, FromBookmark, PinToBookmark},
    };
    let sent = |name: &str| match submission(&reference(name)).unwrap() {
        Work::Execute(request) => *request,
        other => panic!("{name}: {other:?}"),
    };
    let tab = |id: &str| LocalTabId::new(id.into()).unwrap();
    let default = || LocalProfileId::new("Default".into()).unwrap();
    let to_pins = sent("submission_convert_bookmarks_to_pins");
    assert_eq!(
        to_pins.command,
        Command::ConvertBookmarksToPins(BookmarksToPins {
            bookmarks: vec![
                FromBookmark {
                    extra_panes: 0,
                    id: tab("tab-1"),
                    split: false
                },
                FromBookmark {
                    extra_panes: 0,
                    id: tab("tab-2"),
                    split: true
                },
            ],
            source: Owner {
                profile: default(),
                space: SpaceRef::Default,
            },
            target: pins::Owner::Profile(default()),
            scope_generation: Generation::new(3).unwrap(),
            index: Some(0),
        })
    );
    let space_one = || pins::Owner::Space {
        profile: LocalProfileId::new("Profile 1".into()).unwrap(),
        space: SpaceRef::Space(LocalSpaceId::new("space-1".into()).unwrap()),
    };
    let to_bookmark = sent("submission_convert_pin_to_bookmark");
    assert_eq!(
        to_bookmark.command,
        Command::ConvertPinToBookmark(PinToBookmark {
            pin: tab("pin-1"),
            owner: space_one(),
            scope_generation: Generation::new(3).unwrap(),
            destination: Destination {
                owner: Owner {
                    profile: LocalProfileId::new("Profile 1".into()).unwrap(),
                    space: SpaceRef::Space(LocalSpaceId::new("space-1".into()).unwrap()),
                },
                parent: Parent::Explicit(tab("folder-2")),
            },
            index: Some(2),
        })
    );
    // Planned IDs: three Pins (the second bookmark is a pair), and one bookmark.
    for (name, request, count) in [
        ("submission_convert_bookmarks_to_pins", &to_pins, 3_u64),
        ("submission_convert_pin_to_bookmark", &to_bookmark, 1),
    ] {
        let planned = pb::PlannedIds::decode(&planned_ids(&reference(name)).unwrap())
            .unwrap()
            .kind;
        assert_eq!(
            planned,
            Some(pb::PlannedIdsKind::Created(Box::new(pb::LocalIds {
                ids: (0..count)
                    .map(|ordinal| generate_local_tab_id(
                        StoreId::from_bytes([2; 16]),
                        request.operation,
                        ordinal
                    )
                    .as_str()
                    .to_owned())
                    .collect(),
            }))),
            "{name}"
        );
    }
    // An empty ID and an unset destination name nothing.
    let mut message =
        pb::Submission::decode(&reference("submission_convert_bookmarks_to_pins")).unwrap();
    let Some(pb::SubmissionWork::Execute(execute)) = &mut message.work else {
        panic!()
    };
    let Some(pb::CommandKind::ConvertBookmarksToPins(command)) =
        &mut execute.command.as_mut().unwrap().kind
    else {
        panic!()
    };
    command.bookmarks[1].id = String::new();
    assert_eq!(submission(&message.encode()).err(), Some(Refusal::Invalid));
    let mut message =
        pb::Submission::decode(&reference("submission_convert_pin_to_bookmark")).unwrap();
    let Some(pb::SubmissionWork::Execute(execute)) = &mut message.work else {
        panic!()
    };
    let Some(pb::CommandKind::ConvertPinToBookmark(command)) =
        &mut execute.command.as_mut().unwrap().kind
    else {
        panic!()
    };
    command.destination = None;
    assert_eq!(submission(&message.encode()).err(), Some(Refusal::Invalid));
}

#[test]
fn the_copy_of_bookmark_rows_uses_the_reference_messages() {
    use phi_core::{
        bookmarks::cloning::{CloneBookmarks, ClonedRow},
        ids::{LocalSpaceId, generate_local_tab_id},
    };
    let request = match submission(&reference("submission_clone_bookmarks")).unwrap() {
        Work::Execute(request) => *request,
        other => panic!("{other:?}"),
    };
    let tab = |id: &str| LocalTabId::new(id.into()).unwrap();
    assert_eq!(
        request.command,
        Command::CloneBookmarks(CloneBookmarks {
            rows: vec![
                ClonedRow {
                    id: tab("folder-1"),
                    whole: true
                },
                ClonedRow {
                    id: tab("tab-1"),
                    whole: false
                },
            ],
            source: Owner {
                profile: LocalProfileId::new("Default".into()).unwrap(),
                space: SpaceRef::Default,
            },
            destination: Destination {
                owner: Owner {
                    profile: LocalProfileId::new("Profile 1".into()).unwrap(),
                    space: SpaceRef::Space(LocalSpaceId::new("space-1".into()).unwrap()),
                },
                parent: Parent::UseRoot,
            },
            index: None,
        })
    );
    // One planned ID for each listed row, in order.
    let planned =
        pb::PlannedIds::decode(&planned_ids(&reference("submission_clone_bookmarks")).unwrap())
            .unwrap()
            .kind;
    assert_eq!(
        planned,
        Some(pb::PlannedIdsKind::Created(Box::new(pb::LocalIds {
            ids: (0..2)
                .map(|ordinal| generate_local_tab_id(
                    StoreId::from_bytes([2; 16]),
                    request.operation,
                    ordinal
                )
                .as_str()
                .to_owned())
                .collect(),
        })))
    );
    // An empty row ID names nothing.
    let mut message = pb::Submission::decode(&reference("submission_clone_bookmarks")).unwrap();
    let Some(pb::SubmissionWork::Execute(execute)) = &mut message.work else {
        panic!()
    };
    let Some(pb::CommandKind::CloneBookmarks(command)) =
        &mut execute.command.as_mut().unwrap().kind
    else {
        panic!()
    };
    command.rows[1].id = String::new();
    assert_eq!(submission(&message.encode()).err(), Some(Refusal::Invalid));
}

#[test]
fn the_device_local_images_use_the_reference_messages() {
    use phi_store::data::images::{
        ImageOutcome, ImageWrite, ImagesRead, ImagesWritten, PaneImage, RowImages,
    };
    let tab = |id: &str| LocalTabId::new(id.into()).unwrap();
    match submission(&reference("submission_set_row_images")).unwrap() {
        Work::SetRowImages { store, writes } => {
            assert_eq!(store, StoreId::from_bytes([2; 16]));
            assert_eq!(
                writes,
                [
                    ImageWrite {
                        row: tab("tab-1"),
                        pane: 1,
                        image: Some(LocalAsset::Encoded(vec![1, 2, 3])),
                        only_if_missing: true,
                        expected_url: Some("https://a.test/".into()),
                    },
                    ImageWrite {
                        row: tab("pin-1"),
                        pane: 0,
                        image: None,
                        only_if_missing: false,
                        expected_url: None,
                    },
                ]
            );
        }
        other => panic!("{other:?}"),
    }
    match submission(&reference("submission_read_row_images")).unwrap() {
        Work::ReadRowImages { store, rows } => {
            assert_eq!(store, StoreId::from_bytes([2; 16]));
            assert_eq!(rows, [tab("tab-1"), tab("pin-1")]);
        }
        other => panic!("{other:?}"),
    }
    // Neither plans an ID; an empty batch, more than 100 writes or rows, a
    // write without a change and an empty row name nothing.
    for name in ["submission_set_row_images", "submission_read_row_images"] {
        assert_eq!(
            planned_ids(&reference(name)),
            Err(Refusal::Invalid),
            "{name}"
        );
    }
    let write = |row: &str, change| pb::RowImageWrite {
        row: row.into(),
        pane: 0,
        change,
        only_if_missing: false,
        expected_url: None,
    };
    let clear = || Some(pb::RowImageWriteChange::Clear(Box::new(pb::Empty {})));
    let set = |writes: Vec<pb::RowImageWrite>| {
        submission(
            &pb::Submission {
                work: Some(pb::SubmissionWork::SetRowImages(Box::new(
                    pb::SetRowImages {
                        store: vec![2; 16],
                        writes,
                    },
                ))),
            }
            .encode(),
        )
        .err()
    };
    assert_eq!(set(vec![write("tab-1", clear()); 100]), None);
    assert_eq!(
        set(vec![write("tab-1", clear()); 101]),
        Some(Refusal::Invalid)
    );
    assert_eq!(set(Vec::new()), Some(Refusal::Invalid));
    assert_eq!(set(vec![write("tab-1", None)]), Some(Refusal::Invalid));
    assert_eq!(set(vec![write("", clear())]), Some(Refusal::Invalid));
    let read = |rows: Vec<String>| {
        submission(
            &pb::Submission {
                work: Some(pb::SubmissionWork::ReadRowImages(Box::new(
                    pb::ReadRowImages {
                        store: vec![2; 16],
                        rows,
                    },
                ))),
            }
            .encode(),
        )
        .err()
    };
    assert_eq!(read(vec!["tab-1".into(); 100]), None);
    assert_eq!(read(vec!["tab-1".into(); 101]), Some(Refusal::Invalid));
    assert_eq!(read(Vec::new()), Some(Refusal::Invalid));
    // The answers.
    let revision = StoreRevision::new(8).unwrap();
    assert_eq!(
        event(completed(
            183,
            Completion::RowImagesWritten(ImagesWritten {
                revision,
                outcomes: vec![
                    ImageOutcome::Changed,
                    ImageOutcome::Unchanged,
                    ImageOutcome::UrlMismatch,
                    ImageOutcome::Refused(phi_core::commands::Rejection::InvalidAsset),
                ],
                bookmarks: true,
                pins: false,
            })
        )),
        reference("event_completed_row_images_written")
    );
    assert_eq!(
        event(completed(
            184,
            Completion::RowImages(ImagesRead {
                revision,
                rows: vec![
                    RowImages::Found {
                        revision: 5,
                        panes: [
                            PaneImage::Image(LocalAsset::Encoded(vec![1, 2, 3])),
                            PaneImage::Image(LocalAsset::Bgra {
                                bytes: vec![0, 1, 2, 3, 4, 5, 6, 7],
                                width: 2,
                                height: 1,
                            }),
                        ],
                    },
                    RowImages::Found {
                        revision: 6,
                        panes: [PaneImage::TooLarge, PaneImage::Absent],
                    },
                    RowImages::NotFound,
                ],
                complete: false,
            })
        )),
        reference("event_completed_row_images")
    );
}

#[test]
fn the_planned_ids_of_a_command_follow_from_its_submission_alone() {
    use phi_core::ids::{generate_local_space_id, generate_local_tab_id, generate_rule_ids};
    let store = StoreId::from_bytes([2; 16]);
    let sent = |name: &str| match submission(&reference(name)).unwrap() {
        Work::Execute(request) => *request,
        other => panic!("{name}: {other:?}"),
    };
    let planned = |name: &str| {
        pb::PlannedIds::decode(&planned_ids(&reference(name)).unwrap())
            .unwrap()
            .kind
    };
    let rows = |ids: Vec<String>| Some(pb::PlannedIdsKind::Created(Box::new(pb::LocalIds { ids })));
    let row = |operation: OperationId, ordinal: u64| {
        generate_local_tab_id(store, operation, ordinal)
            .as_str()
            .to_owned()
    };

    // A new Space: the Space and its bookmark root.
    let operation = sent("submission_create_space").operation;
    assert_eq!(
        planned("submission_create_space"),
        Some(pb::PlannedIdsKind::SpaceCreated(Box::new(
            pb::SpaceCreated {
                id: generate_local_space_id(store, operation, 0)
                    .as_str()
                    .to_owned(),
                root: row(operation, 0),
            }
        )))
    );
    // One row for a folder and for a bookmark, also for a split bookmark.
    for name in [
        "submission_create_folder",
        "submission_create_bookmark",
        "submission_create_bookmark_split",
    ] {
        let operation = sent(name).operation;
        assert_eq!(planned(name), rows(vec![row(operation, 0)]), "{name}");
    }
    // One row for each new Pin, in the order of the command.
    let pins = sent("submission_create_pins");
    assert!(matches!(&pins.command, Command::CreatePins(c) if c.entries.len() == 2));
    assert_eq!(
        planned("submission_create_pins"),
        rows(vec![row(pins.operation, 0), row(pins.operation, 1)])
    );
    // One rule for each creation; the edits and the deletion plan nothing.
    let rules = sent("submission_edit_rules");
    assert!(matches!(&rules.command, Command::EditRules(c) if c.creates.len() == 2));
    assert_eq!(
        planned("submission_edit_rules"),
        Some(pb::PlannedIdsKind::RulesCreated(Box::new(pb::LocalIds {
            ids: (0..2)
                .map(|ordinal| generate_rule_ids(store, rules.operation, ordinal)
                    .0
                    .as_str()
                    .to_owned())
                .collect(),
        })))
    );
    // Another operation plans other IDs; the same bytes plan the same.
    let mut other = pb::Submission::decode(&reference("submission_create_folder")).unwrap();
    let Some(pb::SubmissionWork::Execute(execute)) = &mut other.work else {
        panic!()
    };
    execute.operation = vec![0x77; 16];
    let other = pb::PlannedIds::decode(&planned_ids(&other.encode()).unwrap())
        .unwrap()
        .kind;
    assert_eq!(other, rows(vec![row(operation_id(0x77), 0)]));
    assert_ne!(other, planned("submission_create_folder"));
    assert_eq!(
        planned_ids(&reference("submission_create_folder")),
        planned_ids(&reference("submission_create_folder"))
    );

    // Every reference submission: a command plans IDs exactly when its answer
    // names them, a receipt query and a read are refused, and bytes that are
    // not a submission are refused as they are for a submit.
    let mut seen = 0;
    for entry in
        fs::read_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../compatibility/host/v1"))
            .unwrap()
    {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap().to_owned();
        if !name.starts_with("submission_") || !name.ends_with(".bin") {
            continue;
        }
        seen += 1;
        let bytes = fs::read(&path).unwrap();
        match submission(&bytes) {
            Ok(Work::Execute(request)) => {
                let creates = match &request.command {
                    Command::CreateSpace(_)
                    | Command::CreateFolder(_)
                    | Command::CreateBookmark(_)
                    | Command::CreateFolderWithBookmarks(_)
                    | Command::ConvertBookmarksToPins(_)
                    | Command::ConvertPinToBookmark(_)
                    | Command::CloneBookmarks(_)
                    | Command::ImportBookmarks(_)
                    | Command::ImportPins(_)
                    | Command::CreatePins(_) => true,
                    Command::EditRules(command) => !command.creates.is_empty(),
                    _ => false,
                };
                let kind = pb::PlannedIds::decode(&planned_ids(&bytes).unwrap())
                    .unwrap()
                    .kind;
                assert_eq!(kind.is_some(), creates, "{name}");
                if !creates {
                    assert_eq!(planned_ids(&bytes).unwrap(), reference("planned_ids_none"));
                }
            }
            Ok(_) => assert_eq!(planned_ids(&bytes), Err(Refusal::Invalid), "{name}"),
            Err(refusal) => assert_eq!(planned_ids(&bytes), Err(refusal), "{name}"),
        }
    }
    assert!(seen >= 40, "{seen} reference submissions");
    assert!(matches!(
        planned_ids(&[0x38, 0x01]),
        Err(Refusal::Malformed(_))
    ));
}

#[test]
fn a_space_deletion_its_effects_and_their_answers_use_the_reference_messages() {
    use crate::{Effect, EffectResult, EffectToken, SpaceDeletion};
    use phi_store::data::space_deletion::{Observation, Outcome as HideOutcome};
    let space = |id: &str| LocalSpaceId::new(id.into()).unwrap();
    // The request names its operation, the mounted store and the Space.
    assert!(matches!(
        submission(&reference("submission_delete_space")).unwrap(),
        Work::DeleteSpace { operation: asked, store, space: named }
            if asked == operation(0x40)
                && store == StoreId::from_bytes([2; 16])
                && named == space("space-1")
    ));
    let delete = |change: &dyn Fn(&mut pb::DeleteSpace)| {
        let mut delete = pb::DeleteSpace {
            operation: vec![0x40; 16],
            store: vec![2; 16],
            space: "space-1".into(),
        };
        change(&mut delete);
        submission(
            &pb::Submission {
                work: Some(pb::SubmissionWork::DeleteSpace(Box::new(delete))),
            }
            .encode(),
        )
        .err()
    };
    assert_eq!(delete(&|_| {}), None);
    let refused = Some(Refusal::Invalid);
    assert_eq!(delete(&|d| d.operation.pop().map(drop).unwrap()), refused);
    assert_eq!(delete(&|d| d.store.clear()), refused);
    assert_eq!(delete(&|d| d.space.clear()), refused);

    // The effects and the ways a deletion ends.
    let token = |mount: u64, serial: u64| EffectToken { mount, serial };
    let hide = |space_id: &str, profile: &str, lookup: bool| Effect::HideSpace {
        operation: operation(0x40),
        space: space(space_id),
        profile: LocalProfileId::new(profile.into()).unwrap(),
        lookup,
    };
    let deletion = |ticket: u64, deletion: SpaceDeletion| {
        completed(ticket, Completion::SpaceDeletion(deletion))
    };
    for (name, value) in [
        (
            "event_effect_observe_space",
            Event::Effect {
                token: token(3, 1),
                effect: Effect::ObserveSpace {
                    space: space("space-1"),
                },
            },
        ),
        (
            "event_effect_hide_space",
            Event::Effect {
                token: token(3, 2),
                effect: hide("space-1", "Profile 1", false),
            },
        ),
        (
            "event_effect_hide_space_lookup",
            Event::Effect {
                token: token(4, 1),
                effect: hide("default-space", "Default", true),
            },
        ),
        (
            "event_completed_space_deleted",
            deletion(21, SpaceDeletion::Deleted(revision(9))),
        ),
        (
            "event_completed_space_deletion_not_deleted",
            deletion(22, SpaceDeletion::NotDeleted),
        ),
        (
            "event_completed_space_deletion_importing",
            deletion(22, SpaceDeletion::Importing),
        ),
        (
            "event_completed_space_deletion_last_space",
            deletion(22, SpaceDeletion::LastSpace),
        ),
        (
            "event_completed_space_deletion_unknown",
            deletion(22, SpaceDeletion::Unknown),
        ),
    ] {
        assert_eq!(event(value), reference(name), "{name}");
    }

    // The answers of the host.
    for (name, expected) in [
        (
            "effect_completion_space_present",
            (
                token(3, 1),
                EffectResult::SpaceObserved(Observation::Present {
                    local: space("space-1"),
                    importing: true,
                }),
            ),
        ),
        (
            "effect_completion_space_unavailable",
            (
                token(3, 1),
                EffectResult::SpaceObserved(Observation::Unavailable),
            ),
        ),
        (
            "effect_completion_space_hidden",
            (token(3, 2), EffectResult::SpaceHidden(HideOutcome::Hidden)),
        ),
        (
            "effect_completion_space_not_hidden",
            (
                token(3, 2),
                EffectResult::SpaceHidden(HideOutcome::NotHidden),
            ),
        ),
        (
            "effect_completion_space_unknown",
            (token(3, 2), EffectResult::SpaceHidden(HideOutcome::Unknown)),
        ),
    ] {
        assert_eq!(effect_completion(&reference(name)), Ok(expected), "{name}");
    }
    let answer = |change: &dyn Fn(&mut pb::EffectCompletion)| {
        let mut completion =
            pb::EffectCompletion::decode(&reference("effect_completion_space_present")).unwrap();
        change(&mut completion);
        effect_completion(&completion.encode()).err()
    };
    assert_eq!(answer(&|_| {}), None);
    // A token names a mount and a serial; an answer has a member; a present
    // Space has an identifier; an outcome is stated.
    assert_eq!(answer(&|c| c.token = None), refused);
    assert_eq!(answer(&|c| c.token.as_mut().unwrap().mount = 0), refused);
    assert_eq!(answer(&|c| c.token.as_mut().unwrap().serial = 0), refused);
    assert_eq!(answer(&|c| c.result = None), refused);
    assert_eq!(
        answer(&|c| {
            c.result = Some(pb::EffectCompletionResult::SpaceObserved(Box::default()));
        }),
        refused
    );
    assert_eq!(
        answer(&|c| {
            c.result = Some(pb::EffectCompletionResult::SpaceObserved(Box::new(
                pb::SpaceObserved {
                    kind: Some(pb::SpaceObservedKind::Present(Box::default())),
                },
            )));
        }),
        refused
    );
    assert_eq!(
        answer(&|c| {
            c.result = Some(pb::EffectCompletionResult::SpaceHidden(Box::default()));
        }),
        refused
    );
    assert!(matches!(
        effect_completion(&[0x38, 0x01]),
        Err(Refusal::Malformed(_))
    ));
}

#[test]
fn the_unlock_its_status_its_effects_and_their_answers_use_the_reference_messages() {
    use crate::{Effect, EffectResult, EffectToken, HttpAnswer, SyncStatus, UnlockStart};
    use phi_core::keys::http::{self, Method};
    let request: Vec<u8> = vec![
        0x0a, 0x00, 0x10, 0x63, 0x18, 0x02, 0x2a, 0x09, 0x32, 0x05, 0x08, 0xd0, 0x0f, 0x12, 0x00,
        0x48, 0x04, 0x3a, 0x00,
    ];
    // The request names the mounted store and nothing else.
    assert!(matches!(
        submission(&reference("submission_unlock_sync")).unwrap(),
        Work::Unlock { store } if store == StoreId::from_bytes([2; 16])
    ));
    let unlock = |store: Vec<u8>| {
        submission(
            &pb::Submission {
                work: Some(pb::SubmissionWork::UnlockSync(Box::new(pb::UnlockSync {
                    store,
                }))),
            }
            .encode(),
        )
        .err()
    };
    let refused = Some(Refusal::Invalid);
    assert_eq!(unlock(vec![2; 16]), None);
    assert_eq!(unlock(vec![2; 15]), refused);
    assert_eq!(unlock(Vec::new()), refused);
    // It creates nothing, so it has no planned IDs.
    assert_eq!(
        planned_ids(&reference("submission_unlock_sync")),
        Err(Refusal::Invalid)
    );

    // The request for a round names the mounted store and why the host asks.
    for (name, expected) in [
        ("submission_request_sync_user", crate::SyncDemand::User),
        (
            "submission_request_sync_foreground",
            crate::SyncDemand::Foreground,
        ),
    ] {
        assert!(
            matches!(
                submission(&reference(name)).unwrap(),
                Work::Sync { store, demand }
                    if store == StoreId::from_bytes([2; 16]) && demand == expected
            ),
            "{name}"
        );
        assert_eq!(
            planned_ids(&reference(name)),
            Err(Refusal::Invalid),
            "{name}"
        );
    }
    let ask = |store: Vec<u8>, demand: pb::SyncDemand| {
        submission(
            &pb::Submission {
                work: Some(pb::SubmissionWork::RequestSync(Box::new(pb::RequestSync {
                    store,
                    demand,
                }))),
            }
            .encode(),
        )
        .err()
    };
    assert_eq!(ask(vec![2; 16], pb::SyncDemand::User), None);
    assert_eq!(ask(vec![2; 15], pb::SyncDemand::User), refused);
    // A request says why the host asks.
    assert_eq!(ask(vec![2; 16], pb::SyncDemand::Unspecified), refused);

    // What the core sends: the answer, every status and the effects. The
    // requests are the ones that the key service module builds.
    let token = |mount: u64, serial: u64| EffectToken { mount, serial };
    assert_eq!(http::list_devices().path, "/keys/v1/devices");
    for (name, value) in [
        (
            "event_completed_sync_unlock_started",
            completed(31, Completion::Unlock(UnlockStart::Started)),
        ),
        (
            "event_completed_sync_unlock_not_enrolled",
            completed(32, Completion::Unlock(UnlockStart::NotEnrolled)),
        ),
        (
            "event_completed_sync_requested",
            completed(33, Completion::Sync(crate::SyncRequest::Requested)),
        ),
        (
            "event_completed_sync_request_not_ready",
            completed(34, Completion::Sync(crate::SyncRequest::NotReady)),
        ),
        ("event_sync_unlocking", Event::Sync(SyncStatus::Unlocking)),
        ("event_sync_resolving", Event::Sync(SyncStatus::Resolving)),
        ("event_sync_ready", Event::Sync(SyncStatus::Ready)),
        ("event_sync_waiting", Event::Sync(SyncStatus::Waiting)),
        ("event_sync_needs_join", Event::Sync(SyncStatus::NeedsJoin)),
        (
            "event_sync_not_signed_in",
            Event::Sync(SyncStatus::NotSignedIn),
        ),
        (
            "event_sync_device_key_missing",
            Event::Sync(SyncStatus::DeviceKeyMissing),
        ),
        (
            "event_sync_device_key_unavailable",
            Event::Sync(SyncStatus::DeviceKeyUnavailable),
        ),
        ("event_sync_stopped", Event::Sync(SyncStatus::Stopped)),
        (
            "event_effect_read_device_key",
            Event::Effect {
                token: token(5, 1),
                effect: Effect::ReadDeviceKey,
            },
        ),
        (
            "event_effect_http_get",
            Event::Effect {
                token: token(5, 2),
                effect: Effect::Http(http::list_devices()),
            },
        ),
        (
            "event_effect_http_put",
            Event::Effect {
                token: token(5, 4),
                effect: Effect::Http(http::put_domain_key(&[1, 2, 3])),
            },
        ),
        (
            "event_effect_http_patch",
            Event::Effect {
                token: token(5, 15),
                effect: Effect::Http(http::replace_profile_key(
                    &phi_core::ids::ProfileUuid::new("0f8fad5b-d9cb-469f-a165-70867728950e".into())
                        .unwrap(),
                    &[1, 2, 3],
                    &[1, 4, 5],
                )),
            },
        ),
        // The GetUpdates request of the reviewed Mac client
        // (`compatibility/pairing-preview.json`), as a command.
        (
            "event_effect_http_post",
            Event::Effect {
                token: token(5, 6),
                effect: Effect::Http(
                    phi_core::sync::http::command("dGVzdC1kZXZpY2UtaWQx", &request).unwrap(),
                ),
            },
        ),
    ] {
        assert_eq!(event(value), reference(name), "{name}");
    }
    assert_eq!(http::put_domain_key(&[1, 2, 3]).method, Method::Put);
    assert_eq!(
        phi_core::wire::updates::request(b"", "").unwrap(),
        request,
        "the request of the first pull"
    );

    // The answers of the host.
    for (name, expected) in [
        (
            "effect_completion_device_key_missing",
            (token(5, 1), EffectResult::DeviceKeyMissing),
        ),
        (
            "effect_completion_device_key_unavailable",
            (token(5, 1), EffectResult::DeviceKeyUnavailable),
        ),
        (
            "effect_completion_http_response",
            (
                token(5, 2),
                EffectResult::Http(HttpAnswer::Response {
                    status: 200,
                    body: br#"{"ark_envelope":"AQID"}"#.to_vec(),
                    date: Vec::new(),
                    retry_after: Vec::new(),
                }),
            ),
        ),
        (
            "effect_completion_http_status_only",
            (
                token(5, 3),
                EffectResult::Http(HttpAnswer::Response {
                    status: 404,
                    body: Vec::new(),
                    date: Vec::new(),
                    retry_after: Vec::new(),
                }),
            ),
        ),
        (
            "effect_completion_http_no_response",
            (token(5, 2), EffectResult::Http(HttpAnswer::NoResponse)),
        ),
        // Each occurrence of a header field is one value, in its order.
        (
            "effect_completion_http_dated",
            (
                token(5, 6),
                EffectResult::Http(HttpAnswer::Response {
                    status: 200,
                    body: vec![
                        0x12, 0x0b, 0x20, 0x00, 0x2a, 0x07, 0x08, 0xd0, 0x0f, 0x12, 0x02, 0x6d,
                        0x31, 0x32, 0x02, 0x62, 0x31,
                    ],
                    date: vec!["Tue, 14 Nov 2023 22:13:20 GMT".into()],
                    retry_after: Vec::new(),
                }),
            ),
        ),
        (
            "effect_completion_http_retry_after",
            (
                token(5, 6),
                EffectResult::Http(HttpAnswer::Response {
                    status: 503,
                    body: Vec::new(),
                    date: vec![
                        "Tue, 14 Nov 2023 22:13:20 GMT".into(),
                        "Tue, 14 Nov 2023 22:13:21 GMT".into(),
                    ],
                    retry_after: vec!["5".into()],
                }),
            ),
        ),
    ] {
        assert_eq!(effect_completion(&reference(name)), Ok(expected), "{name}");
    }
    let answer = |change: &dyn Fn(&mut pb::EffectCompletion)| {
        let mut completion =
            pb::EffectCompletion::decode(&reference("effect_completion_http_response")).unwrap();
        change(&mut completion);
        effect_completion(&completion.encode()).err()
    };
    let response = |status: u32| {
        answer(&|c| {
            c.result = Some(pb::EffectCompletionResult::Http(Box::new(pb::HttpAnswer {
                kind: Some(pb::HttpAnswerKind::Response(Box::new(pb::HttpResponse {
                    status,
                    body: Vec::new(),
                    date: Vec::new(),
                    retry_after: Vec::new(),
                }))),
            })));
        })
    };
    // An answer carries no more header fields, and no more of their bytes,
    // than the Store reads.
    let headers = |date: Vec<String>, retry_after: Vec<String>| {
        answer(&|c| {
            c.result = Some(pb::EffectCompletionResult::Http(Box::new(pb::HttpAnswer {
                kind: Some(pb::HttpAnswerKind::Response(Box::new(pb::HttpResponse {
                    status: 200,
                    body: Vec::new(),
                    date: date.clone(),
                    retry_after: retry_after.clone(),
                }))),
            })));
        })
    };
    let fields = phi_core::sync::http::MAX_HEADER_FIELDS;
    let bytes = phi_core::sync::http::MAX_HEADER_BYTES;
    assert_eq!(headers(vec![String::new(); fields], Vec::new()), None);
    assert_eq!(
        headers(vec![String::new(); fields - 1], vec![String::new()]),
        None
    );
    assert_eq!(
        headers(vec![String::new(); fields], vec![String::new()]),
        refused
    );
    // The name of a field counts with its value, as in the Store.
    let rest = bytes - "Date".len() - "Retry-After".len();
    assert_eq!(headers(vec!["d".repeat(rest - 1)], vec!["r".into()]), None);
    assert_eq!(
        headers(vec!["d".repeat(rest - 1)], vec!["rr".into()]),
        refused
    );
    assert_eq!(
        headers(vec!["d".repeat(bytes - "Date".len())], Vec::new()),
        None
    );
    assert_eq!(
        headers(vec!["d".repeat(bytes - "Date".len() + 1)], Vec::new()),
        refused
    );
    assert_eq!(answer(&|_| {}), None);
    // An HTTP answer has a member, and a response has an HTTP status.
    assert_eq!(
        answer(&|c| {
            c.result = Some(pb::EffectCompletionResult::Http(Box::default()));
        }),
        refused
    );
    for status in [100, 204, 401, 599] {
        assert_eq!(response(status), None, "{status}");
    }
    for status in [0, 99, 600, 65_535, 65_536, 65_736, u32::MAX] {
        assert_eq!(response(status), refused, "{status}");
    }
    // The key is no member of any answer: the message has eighteen results
    // (ABI 1.43 adds members 14 to 16, ABI 1.50 members 17 and 18, ABI 1.67
    // member 19, the unavailable secret store, which a core before it
    // refused as below), so member 20 is unknown.
    assert_eq!(
        effect_completion(&[0x0a, 0x04, 0x08, 0x05, 0x10, 0x01, 0x9a, 0x01, 0x00]),
        Ok((
            EffectToken {
                mount: 5,
                serial: 1
            },
            EffectResult::DeviceKeyUnavailable
        ))
    );
    assert_eq!(
        effect_completion(&[0x0a, 0x04, 0x08, 0x05, 0x10, 0x01, 0xa2, 0x01, 0x00]),
        Err(Refusal::Malformed(DecodeError::UnknownField))
    );
}

#[test]
fn an_answer_about_the_hosts_sync_artifacts_names_only_the_allowlist() {
    use crate::{EffectResult, EffectToken, SyncArtifact};
    let answer = |removed: Vec<pb::SyncArtifactEntry>| {
        pb::EffectCompletion {
            token: Some(pb::EffectToken {
                mount: 5,
                serial: 8,
            }),
            result: Some(pb::EffectCompletionResult::SyncArtifacts(Box::new(
                pb::SyncArtifactsState {
                    available: true,
                    manifest_version: 1,
                    removed,
                    ..Default::default()
                },
            ))),
        }
        .encode()
    };
    let entry = |artifact| pb::SyncArtifactEntry { artifact };
    let (_, read) =
        effect_completion(&answer(vec![entry(pb::SyncArtifact::LegacyMarker)])).unwrap();
    assert!(matches!(
        read,
        EffectResult::SyncArtifacts(Some(state)) if state.removed == [SyncArtifact::LegacyMarker]
    ));
    let _ = EffectToken {
        mount: 5,
        serial: 8,
    };
    // The unnamed default is no artifact.
    assert_eq!(
        effect_completion(&answer(vec![entry(pb::SyncArtifact::Unspecified)])),
        Err(Refusal::Invalid)
    );
    // A value past the allowlist is refused by the codec: the last entry's
    // value 11 (LEGACY_MARKER) becomes 12.
    let mut bytes = answer(vec![entry(pb::SyncArtifact::LegacyMarker)]);
    let at = bytes.len() - 1;
    assert_eq!(bytes[at], 11);
    bytes[at] = 12;
    assert!(matches!(
        effect_completion(&bytes),
        Err(Refusal::Malformed(_))
    ));
    // A device key of the wrong length is no answer.
    let rotation = pb::EffectCompletion {
        token: Some(pb::EffectToken {
            mount: 5,
            serial: 9,
        }),
        result: Some(pb::EffectCompletionResult::DeviceKeyRotation(Box::new(
            pb::DeviceKeyRotationState {
                result: pb::DeviceKeyRotationResult::Absent,
                has_current: true,
                current: vec![1; 31],
                ..Default::default()
            },
        ))),
    };
    assert_eq!(effect_completion(&rotation.encode()), Err(Refusal::Invalid));
}

#[test]
fn the_native_profile_list_and_its_answers_use_the_reference_messages() {
    use crate::{Effect, EffectResult, EffectToken};
    let token = EffectToken {
        mount: 5,
        serial: 5,
    };
    assert_eq!(
        event(Event::Effect {
            token,
            effect: Effect::ObserveProfiles,
        }),
        reference("event_effect_observe_profiles")
    );
    let native = |id: &str, name: &str| NativeProfileName {
        id: LocalProfileId::new(id.into()).unwrap(),
        name: name.into(),
        device_only: false,
    };
    for (name, expected) in [
        (
            "effect_completion_profiles_observed",
            Some(vec![native("Default", "Person 1"), native("Profile 1", "")]),
        ),
        // ABI 1.63: the host's device-only mark reaches the store.
        (
            "effect_completion_profiles_device_only",
            Some(vec![
                native("Default", "Person 1"),
                NativeProfileName {
                    device_only: true,
                    ..native("Profile 7", "Phi Agent (reserved)")
                },
            ]),
        ),
        // A list that was read and is empty is a list.
        ("effect_completion_profiles_none", Some(Vec::new())),
        ("effect_completion_profiles_unavailable", None),
    ] {
        assert_eq!(
            effect_completion(&reference(name)),
            Ok((token, EffectResult::Profiles(expected))),
            "{name}"
        );
    }
    let answer = |change: &dyn Fn(&mut pb::NativeProfileList)| {
        let mut completion =
            pb::EffectCompletion::decode(&reference("effect_completion_profiles_observed"))
                .unwrap();
        let Some(pb::EffectCompletionResult::Profiles(list)) = &mut completion.result else {
            panic!()
        };
        change(list);
        effect_completion(&completion.encode()).err()
    };
    let refused = Some(Refusal::Invalid);
    assert_eq!(answer(&|_| {}), None);
    // An answer says whether the list was read, and a native Profile has
    // an ID that a local Profile ID can be.
    assert_eq!(answer(&|list| list.kind = None), refused);
    assert_eq!(
        answer(&|list| {
            let Some(pb::NativeProfileListKind::Observed(observed)) = &mut list.kind else {
                panic!()
            };
            observed.profiles[1].id.clear();
        }),
        refused
    );
}

#[test]
fn the_creation_of_the_account_keys_uses_the_reference_messages() {
    use crate::{AccountKeys, Effect, EffectToken, Recovery};
    let store = StoreId::from_bytes([2; 16]);
    // The beginning names the mounted store and nothing else.
    assert!(matches!(
        submission(&reference("submission_create_account_keys")).unwrap(),
        Work::CreateAccountKeys { store: named } if named == store
    ));
    let begin = |store: Vec<u8>| {
        submission(
            &pb::Submission {
                work: Some(pb::SubmissionWork::CreateAccountKeys(Box::new(
                    pb::CreateAccountKeys { store },
                ))),
            }
            .encode(),
        )
        .err()
    };
    let refused = Some(Refusal::Invalid);
    assert_eq!(begin(vec![2; 16]), None);
    assert_eq!(begin(vec![2; 15]), refused);
    assert_eq!(begin(Vec::new()), refused);

    // The confirmation is work only with its code beside it. The code is
    // text as the user typed it: no rule of the recovery code is applied
    // here, and it is in no message.
    let confirm = reference("submission_confirm_recovery");
    assert!(matches!(submission(&confirm), Err(Refusal::Invalid)));
    for code in ["ABCDE-FGHJK", "", "  ｆｕｌｌ width "] {
        match secret_submission(&confirm, code.as_bytes()).unwrap() {
            Work::ConfirmRecovery {
                store: named,
                code: carried,
            } => {
                assert_eq!(named, store);
                assert_eq!(carried.expose(), code);
            }
            other => panic!("{other:?}"),
        }
    }
    // The work is never printed with its code.
    let work = secret_submission(&confirm, b"ABCDE-FGHJK").unwrap();
    assert!(!format!("{work:?}").contains("ABCDE"));
    // A code that is no text, a store of another length and every other
    // submission are refused with their secret.
    assert!(matches!(
        secret_submission(&confirm, &[0xff, 0xfe]),
        Err(Refusal::Invalid)
    ));
    let other_store = pb::Submission {
        work: Some(pb::SubmissionWork::ConfirmRecovery(Box::new(
            pb::ConfirmRecovery { store: vec![2; 15] },
        ))),
    }
    .encode();
    assert!(matches!(
        secret_submission(&other_store, b"code"),
        Err(Refusal::Invalid)
    ));
    for name in [
        "submission_create_account_keys",
        "submission_unlock_sync",
        "submission_request_sync_user",
        "submission_receipt",
        "submission_execute",
    ] {
        assert!(
            matches!(
                secret_submission(&reference(name), b"code"),
                Err(Refusal::Invalid)
            ),
            "{name}"
        );
    }
    assert!(matches!(
        secret_submission(&[0x38, 0x01], b"code"),
        Err(Refusal::Malformed(_))
    ));
    // Neither creates anything to plan.
    for name in [
        "submission_create_account_keys",
        "submission_confirm_recovery",
    ] {
        assert_eq!(
            planned_ids(&reference(name)),
            Err(Refusal::Invalid),
            "{name}"
        );
    }

    // What the core sends: every answer, and the effect.
    for (ticket, name, state) in [
        (41, "recovery_code", AccountKeys::RecoveryCode),
        (42, "confirm_recovery", AccountKeys::ConfirmRecovery),
        (43, "confirmed", AccountKeys::Confirmed),
        (44, "join_required", AccountKeys::JoinRequired),
        (45, "not_signed_in", AccountKeys::NotSignedIn),
        (46, "unavailable", AccountKeys::Unavailable),
        (47, "device_key_missing", AccountKeys::DeviceKeyMissing),
        (
            47,
            "device_key_unavailable",
            AccountKeys::DeviceKeyUnavailable,
        ),
        (48, "busy", AccountKeys::Busy),
    ] {
        assert_eq!(
            event(completed(ticket, Completion::AccountKeys(state))),
            reference(&format!("event_completed_account_keys_{name}")),
            "{name}"
        );
    }
    for (ticket, name, outcome) in [
        (51, "confirmed", Recovery::Confirmed),
        (52, "wrong_code", Recovery::WrongCode),
        (53, "nothing_to_confirm", Recovery::NothingToConfirm),
        (54, "join_required", Recovery::JoinRequired),
        (55, "not_signed_in", Recovery::NotSignedIn),
        (56, "unavailable", Recovery::Unavailable),
        (57, "device_key_missing", Recovery::DeviceKeyMissing),
        (57, "device_key_unavailable", Recovery::DeviceKeyUnavailable),
        (58, "device_key_changed", Recovery::DeviceKeyChanged),
        (59, "busy", Recovery::Busy),
    ] {
        assert_eq!(
            event(completed(ticket, Completion::Recovery(outcome))),
            reference(&format!("event_completed_recovery_{name}")),
            "{name}"
        );
    }
    assert_eq!(
        event(Event::Effect {
            token: EffectToken {
                mount: 5,
                serial: 9,
            },
            effect: Effect::CreateDeviceKey,
        }),
        reference("event_effect_create_device_key")
    );
}

#[test]
fn the_registration_of_the_device_uses_the_reference_messages() {
    use crate::DeviceRegistration;
    let store = StoreId::from_bytes([2; 16]);
    // The submission names the store and what the service keeps for the
    // device, as it was given. Both texts can be empty.
    match submission(&reference("submission_register_device")).unwrap() {
        Work::RegisterDevice {
            store: named,
            name,
            platform,
        } => assert_eq!(
            (named, name.as_str(), platform.as_str()),
            (store, "Büro Mac", "macos")
        ),
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        submission(&reference("submission_register_device_unnamed")).unwrap(),
        Work::RegisterDevice { name, platform, .. } if name.is_empty() && platform.is_empty()
    ));
    let register = |store: Vec<u8>, name: String, platform: String| {
        submission(
            &pb::Submission {
                work: Some(pb::SubmissionWork::RegisterDevice(Box::new(
                    pb::RegisterDevice {
                        store,
                        name,
                        platform,
                    },
                ))),
            }
            .encode(),
        )
        .err()
    };
    let refused = Some(Refusal::Invalid);
    assert_eq!(register(vec![2; 16], "Mac".into(), "macos".into()), None);
    assert_eq!(register(vec![2; 15], "Mac".into(), "macos".into()), refused);
    // The Store's bound of the two texts holds at the boundary: 4096 bytes
    // each, and no NUL.
    let longest = "é".repeat(2048);
    assert_eq!(longest.len(), 4096);
    assert_eq!(
        register(vec![2; 16], longest.clone(), longest.clone()),
        None
    );
    let longer = format!("{longest}a");
    assert_eq!(
        register(vec![2; 16], longer.clone(), "macos".into()),
        refused
    );
    assert_eq!(register(vec![2; 16], "Mac".into(), longer), refused);
    assert_eq!(
        register(vec![2; 16], "M\0c".into(), "macos".into()),
        refused
    );
    assert_eq!(register(vec![2; 16], "Mac".into(), "\0".into()), refused);
    // It creates nothing to plan, and it takes no secret.
    assert_eq!(
        planned_ids(&reference("submission_register_device")),
        Err(Refusal::Invalid)
    );
    assert!(matches!(
        secret_submission(&reference("submission_register_device"), b"code"),
        Err(Refusal::Invalid)
    ));

    for (ticket, name, outcome) in [
        (61, "registered", DeviceRegistration::Registered),
        (
            62,
            "nothing_to_register",
            DeviceRegistration::NothingToRegister,
        ),
        (63, "confirm_recovery", DeviceRegistration::ConfirmRecovery),
        (64, "join_required", DeviceRegistration::JoinRequired),
        (65, "revoked", DeviceRegistration::Revoked),
        (66, "not_signed_in", DeviceRegistration::NotSignedIn),
        (67, "unavailable", DeviceRegistration::Unavailable),
        (
            68,
            "device_key_missing",
            DeviceRegistration::DeviceKeyMissing,
        ),
        (
            68,
            "device_key_unavailable",
            DeviceRegistration::DeviceKeyUnavailable,
        ),
        (
            69,
            "device_key_changed",
            DeviceRegistration::DeviceKeyChanged,
        ),
        (70, "busy", DeviceRegistration::Busy),
    ] {
        assert_eq!(
            event(completed(ticket, Completion::DeviceRegistration(outcome))),
            reference(&format!("event_completed_device_registration_{name}")),
            "{name}"
        );
    }
}

#[test]
fn the_pairing_uses_the_reference_messages() {
    use crate::{
        Pairing, PairingAccountProfile, PairingAccountSpace, PairingLocalProfile,
        PairingLocalSpace, PairingReview,
    };
    let store = StoreId::from_bytes([2; 16]);
    // Both submissions name the mounted store and nothing else.
    assert!(matches!(
        submission(&reference("submission_review_pairing")).unwrap(),
        Work::ReviewPairing { store: named } if named == store
    ));
    assert!(matches!(
        submission(&reference("submission_confirm_pairing")).unwrap(),
        Work::ConfirmPairing { store: named, choices: None } if named == store
    ));
    // The confirmation carries the user's choices. Choices that are present
    // and empty are choices, not the proposal of the review.
    let chosen = |name: &str| match submission(&reference(name)).unwrap() {
        Work::ConfirmPairing {
            store: named,
            choices: Some(choices),
        } if named == store => choices,
        other => panic!("{other:?}"),
    };
    assert_eq!(
        chosen("submission_confirm_pairing_no_choices"),
        PairingChoices::default()
    );
    let local = |id: &str| LocalProfileId::new(id.into()).unwrap();
    assert_eq!(
        chosen("submission_confirm_pairing_choices"),
        PairingChoices {
            profiles: [
                (
                    local("Default"),
                    ProfileChoice::Remote(
                        ProfileUuid::new("8d6f3c1e-52b7-4f0a-9a3e-0c1d2e3f4a5b".into()).unwrap()
                    )
                ),
                (local("Profile 1"), ProfileChoice::RegisterNew),
            ]
            .into(),
            account_profiles: [(
                ProfileUuid::new("legacy-profile".into()).unwrap(),
                local("Profile 2")
            )]
            .into(),
            spaces: [
                (
                    LocalSpaceId::new("33AFBE0E-0176-8D78-A9A0-DBA0DD24ADE2".into()).unwrap(),
                    SpaceChoice::Existing(
                        SpaceUuid::new("0b9c7a52-1d3e-4f60-8a71-92b3c4d5e6f7".into()).unwrap()
                    )
                ),
                (
                    LocalSpaceId::new("5C1D2E3F-4A5B-6C7D-8E9F-0A1B2C3D4E5F".into()).unwrap(),
                    SpaceChoice::AddAsNew
                ),
            ]
            .into(),
            ..Default::default()
        }
    );
    // A choice without a target, an empty identifier and a second entry for
    // the same Profile or Space are refused: what a choice means is never
    // guessed.
    let confirming = |choices: pb::PairingChoices| {
        submission(
            &pb::Submission {
                work: Some(pb::SubmissionWork::ConfirmPairing(Box::new(
                    pb::ConfirmPairing {
                        store: vec![2; 16],
                        choices: Some(choices),
                    },
                ))),
            }
            .encode(),
        )
        .err()
    };
    let profile =
        |profile: &str, target: Option<pb::PairingProfileChoiceTarget>| pb::PairingProfileChoice {
            profile: profile.into(),
            target,
        };
    let space =
        |space: &str, target: Option<pb::PairingSpaceChoiceTarget>| pb::PairingSpaceChoice {
            space: space.into(),
            target,
        };
    let adoption = |account_profile: &str, adopted_by: &str| pb::PairingAccountProfileChoice {
        account_profile: account_profile.into(),
        adopted_by: adopted_by.into(),
    };
    let new_profile = || Some(pb::PairingProfileChoiceTarget::RegisterNew(empty()));
    let new_space = || Some(pb::PairingSpaceChoiceTarget::AddAsNew(empty()));
    let invalid = Some(Refusal::Invalid);
    for (what, choices) in [
        (
            "a Profile without a target",
            pb::PairingChoices {
                profiles: vec![profile("Default", None)],
                ..Default::default()
            },
        ),
        (
            "a Profile without an ID",
            pb::PairingChoices {
                profiles: vec![profile("", new_profile())],
                ..Default::default()
            },
        ),
        (
            "an account Profile without an ID",
            pb::PairingChoices {
                profiles: vec![profile(
                    "Default",
                    Some(pb::PairingProfileChoiceTarget::AccountProfile(String::new())),
                )],
                ..Default::default()
            },
        ),
        (
            "a Profile twice",
            pb::PairingChoices {
                profiles: vec![
                    profile("Default", new_profile()),
                    profile("Default", new_profile()),
                ],
                ..Default::default()
            },
        ),
        (
            "an adoption without an account Profile",
            pb::PairingChoices {
                account_profiles: vec![adoption("", "Default")],
                ..Default::default()
            },
        ),
        (
            "an adoption without a Profile",
            pb::PairingChoices {
                account_profiles: vec![adoption("legacy-profile", "")],
                ..Default::default()
            },
        ),
        (
            "an account Profile twice",
            pb::PairingChoices {
                account_profiles: vec![
                    adoption("legacy-profile", "Default"),
                    adoption("legacy-profile", "Profile 1"),
                ],
                ..Default::default()
            },
        ),
        (
            "a Space without a target",
            pb::PairingChoices {
                spaces: vec![space("33AFBE0E-0176-8D78-A9A0-DBA0DD24ADE2", None)],
                ..Default::default()
            },
        ),
        (
            "a Space without an ID",
            pb::PairingChoices {
                spaces: vec![space("", new_space())],
                ..Default::default()
            },
        ),
        (
            "an account Space without an ID",
            pb::PairingChoices {
                spaces: vec![space(
                    "33AFBE0E-0176-8D78-A9A0-DBA0DD24ADE2",
                    Some(pb::PairingSpaceChoiceTarget::AccountSpace(String::new())),
                )],
                ..Default::default()
            },
        ),
        (
            "a Space twice",
            pb::PairingChoices {
                spaces: vec![
                    space("33AFBE0E-0176-8D78-A9A0-DBA0DD24ADE2", new_space()),
                    space("33AFBE0E-0176-8D78-A9A0-DBA0DD24ADE2", new_space()),
                ],
                ..Default::default()
            },
        ),
    ] {
        assert_eq!(confirming(choices), invalid, "{what}");
    }
    // One of each kind is taken.
    assert_eq!(
        confirming(pb::PairingChoices {
            profiles: vec![profile("Default", new_profile())],
            account_profiles: vec![adoption("legacy-profile", "Profile 1")],
            spaces: vec![space("33AFBE0E-0176-8D78-A9A0-DBA0DD24ADE2", new_space())],
            ..Default::default()
        }),
        None
    );
    let refused = Some(Refusal::Invalid);
    for short in [vec![2; 15], Vec::new()] {
        let review = pb::Submission {
            work: Some(pb::SubmissionWork::ReviewPairing(Box::new(
                pb::ReviewPairing {
                    store: short.clone(),
                },
            ))),
        };
        assert_eq!(submission(&review.encode()).err(), refused);
        let confirm = pb::Submission {
            work: Some(pb::SubmissionWork::ConfirmPairing(Box::new(
                pb::ConfirmPairing {
                    store: short,
                    choices: None,
                },
            ))),
        };
        assert_eq!(submission(&confirm.encode()).err(), refused);
    }
    // Neither creates anything to plan, and neither takes a secret.
    for name in [
        "submission_review_pairing",
        "submission_confirm_pairing",
        "submission_confirm_pairing_choices",
    ] {
        assert_eq!(
            planned_ids(&reference(name)),
            Err(Refusal::Invalid),
            "{name}"
        );
        assert!(
            matches!(
                secret_submission(&reference(name), b"code"),
                Err(Refusal::Invalid)
            ),
            "{name}"
        );
    }

    for (ticket, name, state) in [
        (71, "nothing_to_choose", PairingReview::NothingToChoose),
        (73, "paired", PairingReview::Paired),
        (74, "register_device", PairingReview::RegisterDevice),
        (
            75,
            "profiles_unavailable",
            PairingReview::ProfilesUnavailable,
        ),
        (76, "not_signed_in", PairingReview::NotSignedIn),
        (77, "unavailable", PairingReview::Unavailable),
        (78, "device_key_missing", PairingReview::DeviceKeyMissing),
        (
            78,
            "device_key_unavailable",
            PairingReview::DeviceKeyUnavailable,
        ),
        (79, "device_key_changed", PairingReview::DeviceKeyChanged),
        (80, "busy", PairingReview::Busy),
        (105, "profile_unresolved", PairingReview::ProfileUnresolved),
        (106, "profile_not_created", PairingReview::ProfileNotCreated),
    ] {
        assert_eq!(
            event(completed(ticket, Completion::PairingReview(state))),
            reference(&format!("event_completed_pairing_review_{name}")),
            "{name}"
        );
    }
    for (ticket, name, outcome) in [
        (81, "paired", Pairing::Paired),
        (82, "nothing_reviewed", Pairing::NothingReviewed),
        (83, "choices_required", Pairing::ChoicesRequired),
        (84, "register_device", Pairing::RegisterDevice),
        (85, "profiles_unavailable", Pairing::ProfilesUnavailable),
        (86, "not_signed_in", Pairing::NotSignedIn),
        (87, "unavailable", Pairing::Unavailable),
        (88, "device_key_missing", Pairing::DeviceKeyMissing),
        (88, "device_key_unavailable", Pairing::DeviceKeyUnavailable),
        (89, "device_key_changed", Pairing::DeviceKeyChanged),
        (90, "busy", Pairing::Busy),
        (103, "choices_incomplete", Pairing::ChoicesIncomplete),
        (104, "choices_refused", Pairing::ChoicesRefused),
        (107, "profile_unresolved", Pairing::ProfileUnresolved),
        (108, "profile_not_created", Pairing::ProfileNotCreated),
        (114, "choices_differ", Pairing::ChoicesDiffer),
    ] {
        assert_eq!(
            event(completed(ticket, Completion::Pairing(outcome))),
            reference(&format!("event_completed_pairing_{name}")),
            "{name}"
        );
    }

    // The review that asks for choices carries its view. The state alone,
    // as the schema had it before, is no answer of this runtime.
    let home = ProfileUuid::new("8d6f3c1e-52b7-4f0a-9a3e-0c1d2e3f4a5b".into()).unwrap();
    let legacy = ProfileUuid::new("legacy-profile".into()).unwrap();
    let view = PairingView {
        profiles: vec![
            PairingLocalProfile {
                id: local("Default"),
                name: "Person 1".into(),
                is_default: true,
                proposal: ProfileChoice::Remote(home.clone()),
                fixed: true,
            },
            PairingLocalProfile {
                id: local("Profile 1"),
                name: "Büro".into(),
                is_default: false,
                proposal: ProfileChoice::RegisterNew,
                fixed: false,
            },
        ],
        account_profiles: vec![
            PairingAccountProfile {
                id: home.clone(),
                name: Some("Home".into()),
                is_default: Some(true),
                creatable: false,
            },
            PairingAccountProfile {
                id: legacy.clone(),
                name: Some(String::new()),
                is_default: Some(false),
                creatable: false,
            },
        ],
        spaces: vec![PairingLocalSpace {
            id: LocalSpaceId::new("33AFBE0E-0176-8D78-A9A0-DBA0DD24ADE2".into()).unwrap(),
            profile: local("Profile 1"),
            name: "Work".into(),
            color_hex: "#3A6FF8".into(),
            icon_name: "phi:phi-icon-view-grid-add".into(),
        }],
        account_spaces: vec![
            PairingAccountSpace {
                id: SpaceUuid::new("f2a1b0c9-d8e7-4f65-a4b3-c2d1e0f9a8b7".into()).unwrap(),
                profile: home.clone(),
                profile_name: Some("Home".into()),
                name: "Personal".into(),
                color_hex: "#FF8800".into(),
                icon_name: "phi:phi-icon-home".into(),
                theme: "aurora".into(),
                overlay_opacity_light: 35,
                overlay_opacity_dark: -1,
            },
            PairingAccountSpace {
                id: SpaceUuid::new("0b9c7a52-1d3e-4f60-8a71-92b3c4d5e6f7".into()).unwrap(),
                profile: legacy,
                profile_name: None,
                name: "Work".into(),
                color_hex: "#3A6FF8".into(),
                icon_name: "phi:phi-icon-view-grid-add".into(),
                theme: String::new(),
                overlay_opacity_light: 0,
                overlay_opacity_dark: 0,
            },
        ],
        skipped_entities: 0,
    };
    assert_eq!(
        event(completed(
            101,
            Completion::PairingReview(PairingReview::ChoicesRequired(Box::new(view)))
        )),
        reference("event_completed_pairing_review_view")
    );
    let incomplete = PairingView {
        profiles: vec![PairingLocalProfile {
            id: local("Default"),
            name: "Person 1".into(),
            is_default: true,
            proposal: ProfileChoice::RegisterNew,
            fixed: false,
        }],
        account_profiles: vec![PairingAccountProfile {
            id: home,
            name: None,
            is_default: None,
            creatable: false,
        }],
        spaces: Vec::new(),
        account_spaces: Vec::new(),
        skipped_entities: 3,
    };
    assert_eq!(
        event(completed(
            102,
            Completion::PairingReview(PairingReview::ChoicesRequired(Box::new(incomplete)))
        )),
        reference("event_completed_pairing_review_view_incomplete")
    );
    assert_ne!(
        event(completed(
            72,
            Completion::PairingReview(PairingReview::ChoicesRequired(Box::new(PairingView {
                profiles: Vec::new(),
                account_profiles: Vec::new(),
                spaces: Vec::new(),
                account_spaces: Vec::new(),
                skipped_entities: 0,
            })))
        )),
        reference("event_completed_pairing_review_choices_required")
    );
}

#[test]
fn the_join_with_the_recovery_code_uses_the_reference_messages() {
    use crate::Join;
    let store = StoreId::from_bytes([2; 16]);
    // The join is work only with its code beside it. The code is text as
    // the user typed it and is in no message.
    let join = reference("submission_join_with_recovery");
    assert!(matches!(submission(&join), Err(Refusal::Invalid)));
    match secret_submission(&join, "ABCDE-ｆghjk".as_bytes()).unwrap() {
        Work::JoinWithRecovery {
            store: named,
            name,
            platform,
            code,
        } => {
            assert_eq!(
                (named, name.as_str(), platform.as_str()),
                (store, "Büro Mac", "macos")
            );
            assert_eq!(code.expose(), "ABCDE-ｆghjk");
        }
        other => panic!("{other:?}"),
    }
    let work = secret_submission(&join, b"ABCDE-FGHJK").unwrap();
    assert!(!format!("{work:?}").contains("ABCDE"));
    assert!(matches!(
        secret_submission(&join, &[0xff, 0xfe]),
        Err(Refusal::Invalid)
    ));
    // The store and the two texts follow the rules of the registration.
    let refused = |store: Vec<u8>, name: &str, platform: &str| {
        secret_submission(
            &pb::Submission {
                work: Some(pb::SubmissionWork::JoinWithRecovery(Box::new(
                    pb::JoinWithRecovery {
                        store,
                        name: name.into(),
                        platform: platform.into(),
                    },
                ))),
            }
            .encode(),
            b"code",
        )
        .is_err()
    };
    assert!(!refused(vec![2; 16], "", ""));
    assert!(refused(vec![2; 15], "Mac", "macos"));
    assert!(refused(vec![2; 16], "M\0c", "macos"));
    assert!(refused(vec![2; 16], "Mac", &"a".repeat(4097)));
    assert_eq!(planned_ids(&join), Err(Refusal::Invalid));

    for (ticket, name, outcome) in [
        (91, "joined", Join::Joined),
        (92, "wrong_code", Join::WrongCode),
        (93, "no_account_keys", Join::NoAccountKeys),
        (94, "not_joinable", Join::NotJoinable),
        (95, "not_signed_in", Join::NotSignedIn),
        (96, "unavailable", Join::Unavailable),
        (97, "device_key_missing", Join::DeviceKeyMissing),
        (97, "device_key_unavailable", Join::DeviceKeyUnavailable),
        (98, "device_key_changed", Join::DeviceKeyChanged),
        (99, "busy", Join::Busy),
    ] {
        assert_eq!(
            event(completed(ticket, Completion::Join(outcome))),
            reference(&format!("event_completed_join_{name}")),
            "{name}"
        );
    }
}

#[test]
fn the_native_profiles_of_a_pairing_use_the_reference_messages() {
    use crate::{
        PairingAccountProfile, PairingLocalProfile, PairingReview, ProfileCreation, ProfileNames,
        ProfileNamesCompared,
    };
    use phi_core::ids::EffectId;
    let token = |serial| EffectToken { mount: 5, serial };
    let effect = |serial, effect| Event::Effect {
        token: token(serial),
        effect,
    };
    // The two effects. A lookup is the same request with its flag.
    assert_eq!(
        event(effect(
            11,
            Effect::CheckProfileNames {
                candidates: vec!["Büro".into(), "Büro (2)".into(), "Büro (0A1F)".into()],
                reserved: vec!["Work".into()],
                excluding: None,
            }
        )),
        reference("event_effect_check_profile_names")
    );
    assert_eq!(
        event(effect(
            14,
            Effect::CompareProfileNames {
                name: "Büro".into(),
                names: vec!["Person 1".into(), "büro".into()],
            }
        )),
        reference("event_effect_compare_profile_names")
    );
    for (name, serial, lookup) in [
        ("event_effect_create_profile", 12, false),
        ("event_effect_create_profile_lookup", 13, true),
    ] {
        assert_eq!(
            event(effect(
                serial,
                Effect::CreateProfile {
                    creation: EffectId::from_bytes([3; 16]),
                    name: "Büro (2)".into(),
                    lookup,
                }
            )),
            reference(name),
            "{name}"
        );
    }
    // The check of a round names the Profile whose own name does not count,
    // and the rename of a native Profile is a request with its operation.
    let profile = || LocalProfileId::new("Profile 3".into()).unwrap();
    assert_eq!(
        event(effect(
            17,
            Effect::CheckProfileNames {
                candidates: vec!["Büro".into()],
                reserved: Vec::new(),
                excluding: Some(profile()),
            }
        )),
        reference("event_effect_check_profile_names_excluding")
    );
    // A rename of a round names no incarnation: its bytes are those of ABI
    // 1.21. The user's rename is bound to the physical Profile.
    for (name, serial, lookup, incarnation) in [
        ("event_effect_rename_profile", 15, false, None),
        ("event_effect_rename_profile_lookup", 16, true, None),
        (
            "event_effect_rename_profile_bound",
            21,
            false,
            Some([7; 32]),
        ),
        (
            "event_effect_rename_profile_bound_lookup",
            22,
            true,
            Some([7; 32]),
        ),
    ] {
        assert_eq!(
            event(effect(
                serial,
                Effect::RenameProfile {
                    operation: OperationId::from_bytes([4; 16]),
                    profile: profile(),
                    name: "Büro".into(),
                    lookup,
                    incarnation,
                }
            )),
            reference(name),
            "{name}"
        );
    }
    for (name, expected) in [
        (
            "effect_completion_profile_renamed",
            ProfileRename::Renamed {
                profile: profile(),
                name: "Büro (2)".into(),
            },
        ),
        (
            "effect_completion_profile_not_renamed",
            ProfileRename::NotRenamed,
        ),
        (
            "effect_completion_profile_rename_unresolved",
            ProfileRename::Unresolved,
        ),
    ] {
        assert_eq!(
            effect_completion(&reference(name)),
            Ok((token(15), EffectResult::ProfileRenamed(expected))),
            "{name}"
        );
    }
    // A renamed Profile without a native ID, and an answer without a kind,
    // are refused.
    let mut renamed =
        pb::EffectCompletion::decode(&reference("effect_completion_profile_renamed")).unwrap();
    if let Some(pb::EffectCompletionResult::ProfileRenamed(answer)) = &mut renamed.result
        && let Some(pb::ProfileRenamedKind::Renamed(profile)) = &mut answer.kind
    {
        profile.profile.clear();
    }
    assert_eq!(effect_completion(&renamed.encode()), Err(Refusal::Invalid));
    renamed.result = Some(pb::EffectCompletionResult::ProfileRenamed(Box::default()));
    assert_eq!(effect_completion(&renamed.encode()), Err(Refusal::Invalid));

    // The observation of a Profile that the account deleted, and its
    // deletion with its lookup.
    assert_eq!(
        event(effect(18, Effect::ObserveProfile { profile: profile() })),
        reference("event_effect_observe_profile")
    );
    for (name, serial, lookup) in [
        ("event_effect_delete_profile", 19, false),
        ("event_effect_delete_profile_lookup", 20, true),
    ] {
        assert_eq!(
            event(effect(
                serial,
                Effect::DeleteProfile {
                    operation: OperationId::from_bytes([5; 16]),
                    profile: profile(),
                    incarnation: [7; 32],
                    lookup,
                }
            )),
            reference(name),
            "{name}"
        );
    }
    for (name, expected) in [
        (
            "effect_completion_profile_present",
            ProfileObservation::Present {
                profile: profile(),
                incarnation: [7; 32],
                importing: true,
                agent: false,
            },
        ),
        (
            "effect_completion_profile_absent",
            ProfileObservation::Absent {
                profile: profile(),
                incarnation: [7; 32],
            },
        ),
        (
            "effect_completion_profile_observation_unavailable",
            ProfileObservation::Unavailable,
        ),
    ] {
        assert_eq!(
            effect_completion(&reference(name)),
            Ok((token(18), EffectResult::ProfileObserved(expected))),
            "{name}"
        );
    }
    for (name, expected) in [
        ("effect_completion_profile_deleted", NativeResult::Deleted),
        (
            "effect_completion_profile_not_deleted",
            NativeResult::NotDeleted,
        ),
        (
            "effect_completion_profile_deletion_unknown",
            NativeResult::Unknown,
        ),
    ] {
        assert_eq!(
            effect_completion(&reference(name)),
            Ok((token(19), EffectResult::ProfileDeleted(expected))),
            "{name}"
        );
    }
    // An incarnation of another length, an observation without a kind and
    // an outcome that says nothing are refused.
    let mut observed =
        pb::EffectCompletion::decode(&reference("effect_completion_profile_present")).unwrap();
    if let Some(pb::EffectCompletionResult::ProfileObserved(answer)) = &mut observed.result
        && let Some(pb::ProfileObservedKind::Present(present)) = &mut answer.kind
    {
        present.incarnation.pop();
    }
    assert_eq!(effect_completion(&observed.encode()), Err(Refusal::Invalid));
    observed.result = Some(pb::EffectCompletionResult::ProfileObserved(Box::default()));
    assert_eq!(effect_completion(&observed.encode()), Err(Refusal::Invalid));
    observed.result = Some(pb::EffectCompletionResult::ProfileDeleted(Box::default()));
    assert_eq!(effect_completion(&observed.encode()), Err(Refusal::Invalid));

    // Their answers.
    let person = || NativeProfileName {
        id: LocalProfileId::new("Default".into()).unwrap(),
        name: "Person 1".into(),
        device_only: false,
    };
    for (name, expected) in [
        (
            "effect_completion_profile_names",
            Some(ProfileNames {
                native: vec![person()],
                refused: vec!["Büro".into()],
            }),
        ),
        (
            "effect_completion_profile_names_none_refused",
            Some(ProfileNames {
                native: vec![person()],
                refused: Vec::new(),
            }),
        ),
        ("effect_completion_profile_names_unavailable", None),
    ] {
        assert_eq!(
            effect_completion(&reference(name)),
            Ok((token(11), EffectResult::ProfileNames(expected))),
            "{name}"
        );
    }
    for (name, expected) in [
        (
            "effect_completion_profile_names_compared",
            Some(ProfileNamesCompared {
                native: vec![person()],
                same: vec!["büro".into()],
            }),
        ),
        (
            "effect_completion_profile_names_compared_none_same",
            Some(ProfileNamesCompared {
                native: vec![person()],
                same: Vec::new(),
            }),
        ),
        ("effect_completion_profile_names_compared_unavailable", None),
    ] {
        assert_eq!(
            effect_completion(&reference(name)),
            Ok((token(14), EffectResult::ProfileNamesCompared(expected))),
            "{name}"
        );
    }
    for (name, expected) in [
        (
            "effect_completion_profile_created",
            ProfileCreation::Created {
                local: LocalProfileId::new("Profile 3".into()).unwrap(),
                incarnation: [7; 32],
            },
        ),
        (
            "effect_completion_profile_not_created",
            ProfileCreation::NotCreated,
        ),
        (
            "effect_completion_profile_unresolved",
            ProfileCreation::Unresolved,
        ),
    ] {
        assert_eq!(
            effect_completion(&reference(name)),
            Ok((token(12), EffectResult::ProfileCreation(expected))),
            "{name}"
        );
    }
    // An answer without its member, a Profile without an ID and an
    // incarnation of another length are no answer.
    let answered = |result: pb::EffectCompletionResult| {
        effect_completion(
            &pb::EffectCompletion {
                token: Some(pb::EffectToken {
                    mount: 5,
                    serial: 12,
                }),
                result: Some(result),
            }
            .encode(),
        )
        .err()
    };
    let created = |profile: &str, incarnation: Vec<u8>| {
        pb::EffectCompletionResult::ProfileCreation(Box::new(pb::ProfileCreation {
            kind: Some(pb::ProfileCreationKind::Created(Box::new(
                pb::ProfileCreated {
                    profile: profile.into(),
                    incarnation,
                },
            ))),
        }))
    };
    let invalid = Some(Refusal::Invalid);
    assert_eq!(answered(created("Profile 3", vec![7; 32])), None);
    assert_eq!(answered(created("", vec![7; 32])), invalid);
    assert_eq!(answered(created("Profile 3", vec![7; 31])), invalid);
    assert_eq!(answered(created("Profile 3", vec![7; 33])), invalid);
    assert_eq!(answered(created("Profile 3", Vec::new())), invalid);
    assert_eq!(
        answered(pb::EffectCompletionResult::ProfileCreation(Box::default())),
        invalid
    );
    assert_eq!(
        answered(pb::EffectCompletionResult::ProfileNames(Box::default())),
        invalid
    );
    assert_eq!(
        answered(pb::EffectCompletionResult::ProfileNames(Box::new(
            pb::ProfileNamesChecked {
                kind: Some(pb::ProfileNamesCheckedKind::Checked(Box::new(
                    pb::ProfileNameAnswers {
                        profiles: vec![pb::NativeProfile {
                            id: String::new(),
                            name: "Person 1".into(),
                            device_only: false
                        }],
                        refused: Vec::new(),
                    }
                ))),
            }
        ))),
        invalid
    );

    // The choices that ask for native Profiles.
    let home = ProfileUuid::new("8d6f3c1e-52b7-4f0a-9a3e-0c1d2e3f4a5b".into()).unwrap();
    let legacy = ProfileUuid::new("legacy-profile".into()).unwrap();
    match submission(&reference("submission_confirm_pairing_create")).unwrap() {
        Work::ConfirmPairing {
            choices: Some(choices),
            ..
        } => assert_eq!(
            choices,
            PairingChoices {
                create: [home.clone(), legacy.clone()].into(),
                new_profile_name: "Profil".into(),
                ..PairingChoices::default()
            }
        ),
        other => panic!("{other:?}"),
    }
    let confirming = |choices: pb::PairingChoices| {
        submission(
            &pb::Submission {
                work: Some(pb::SubmissionWork::ConfirmPairing(Box::new(
                    pb::ConfirmPairing {
                        store: vec![2; 16],
                        choices: Some(choices),
                    },
                ))),
            }
            .encode(),
        )
        .err()
    };
    for (what, choices) in [
        (
            "a Profile to create without an ID",
            pb::PairingChoices {
                create: vec![String::new()],
                ..Default::default()
            },
        ),
        (
            "a Profile to create twice",
            pb::PairingChoices {
                create: vec!["legacy-profile".into(), "legacy-profile".into()],
                ..Default::default()
            },
        ),
        (
            "a Profile to create and to adopt",
            pb::PairingChoices {
                account_profiles: vec![pb::PairingAccountProfileChoice {
                    account_profile: "legacy-profile".into(),
                    adopted_by: "Profile 1".into(),
                }],
                create: vec!["legacy-profile".into()],
                ..Default::default()
            },
        ),
        (
            "a name with a NUL",
            pb::PairingChoices {
                new_profile_name: "Pro\0fil".into(),
                ..Default::default()
            },
        ),
    ] {
        assert_eq!(confirming(choices), invalid, "{what}");
    }

    // The view says which Profile of the account can have a native Profile.
    let view = PairingView {
        profiles: vec![PairingLocalProfile {
            id: LocalProfileId::new("Default".into()).unwrap(),
            name: "Person 1".into(),
            is_default: true,
            proposal: ProfileChoice::Remote(home.clone()),
            fixed: true,
        }],
        account_profiles: vec![
            PairingAccountProfile {
                id: home,
                name: Some("Home".into()),
                is_default: Some(true),
                creatable: false,
            },
            PairingAccountProfile {
                id: legacy,
                name: Some("Work".into()),
                is_default: Some(false),
                creatable: true,
            },
        ],
        spaces: Vec::new(),
        account_spaces: Vec::new(),
        skipped_entities: 0,
    };
    assert_eq!(
        event(completed(
            109,
            Completion::PairingReview(PairingReview::ChoicesRequired(Box::new(view)))
        )),
        reference("event_completed_pairing_review_view_creatable")
    );
}

#[test]
fn the_cancellation_of_a_pairing_uses_the_reference_messages() {
    use crate::PairingCancellation;
    // The submission names the mounted store and nothing else. It plans no
    // identity and takes no secret.
    let cancel = reference("submission_cancel_pairing");
    assert!(matches!(
        submission(&cancel).unwrap(),
        Work::CancelPairing { store } if store == StoreId::from_bytes([2; 16])
    ));
    for short in [vec![2; 15], Vec::new()] {
        let cancel = pb::Submission {
            work: Some(pb::SubmissionWork::CancelPairing(Box::new(
                pb::CancelPairing { store: short },
            ))),
        };
        assert_eq!(submission(&cancel.encode()).err(), Some(Refusal::Invalid));
    }
    assert_eq!(planned_ids(&cancel), Err(Refusal::Invalid));
    assert!(matches!(
        secret_submission(&cancel, b"code"),
        Err(Refusal::Invalid)
    ));
    for (ticket, name, outcome) in [
        (110, "cancelled", PairingCancellation::Cancelled),
        (111, "nothing_staged", PairingCancellation::NothingStaged),
        (112, "paired", PairingCancellation::Paired),
        (113, "busy", PairingCancellation::Busy),
    ] {
        assert_eq!(
            event(completed(ticket, Completion::PairingCancellation(outcome))),
            reference(&format!("event_completed_pairing_cancellation_{name}")),
            "{name}"
        );
    }
}

#[test]
fn the_evaluation_of_pairing_choices_uses_the_reference_messages() {
    use crate::{
        AccountProfileChoice, PairingAccountProfileOptions, PairingEvaluation, PairingOptions,
        PairingProfileOptions, PairingSpaceChange, PairingSpaceField, PairingSpaceOptions,
        PairingSpaceOverwrite, PairingSpaceValue,
    };
    let store = StoreId::from_bytes([2; 16]);
    let local = |id: &str| LocalProfileId::new(id.into()).unwrap();
    let account = |id: &str| ProfileUuid::new(id.into()).unwrap();
    let space = |id: &str| LocalSpaceId::new(id.into()).unwrap();
    let account_space = |id: &str| SpaceUuid::new(id.into()).unwrap();
    // The submission carries choices as a confirmation does. Without them it
    // evaluates empty choices: nothing is confirmed, so no proposal stands in.
    match submission(&reference("submission_evaluate_pairing")).unwrap() {
        Work::EvaluatePairing {
            store: named,
            choices,
        } => {
            assert_eq!(named, store);
            assert_eq!(
                choices,
                PairingChoices {
                    profiles: [(
                        local("Profile 1"),
                        ProfileChoice::Remote(account("legacy-profile"))
                    )]
                    .into(),
                    spaces: [(
                        space("33AFBE0E-0176-8D78-A9A0-DBA0DD24ADE2"),
                        SpaceChoice::Existing(account_space(
                            "0b9c7a52-1d3e-4f60-8a71-92b3c4d5e6f7"
                        ))
                    )]
                    .into(),
                    ..PairingChoices::default()
                }
            );
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        submission(&reference("submission_evaluate_pairing_without_choices")).unwrap(),
        Work::EvaluatePairing { choices, .. } if choices == PairingChoices::default()
    ));
    // Choices that a confirmation refuses at the boundary are refused here.
    let evaluating = |store: Vec<u8>, choices: pb::PairingChoices| {
        submission(
            &pb::Submission {
                work: Some(pb::SubmissionWork::EvaluatePairing(Box::new(
                    pb::EvaluatePairing {
                        store,
                        choices: Some(choices),
                    },
                ))),
            }
            .encode(),
        )
        .err()
    };
    let invalid = Some(Refusal::Invalid);
    assert_eq!(evaluating(vec![2; 16], Default::default()), None);
    assert_eq!(evaluating(vec![2; 15], Default::default()), invalid);
    assert_eq!(
        evaluating(
            vec![2; 16],
            pb::PairingChoices {
                create: vec!["legacy-profile".into(), "legacy-profile".into()],
                ..Default::default()
            }
        ),
        invalid
    );
    for name in [
        "submission_evaluate_pairing",
        "submission_evaluate_pairing_without_choices",
    ] {
        assert_eq!(
            planned_ids(&reference(name)),
            Err(Refusal::Invalid),
            "{name}"
        );
        assert!(
            matches!(
                secret_submission(&reference(name), b"code"),
                Err(Refusal::Invalid)
            ),
            "{name}"
        );
    }

    // The rows of a wizard, with each kind of member.
    let change = |field, local, account| PairingSpaceChange {
        field,
        local,
        account,
    };
    let text = |text: &str| PairingSpaceValue::Text(text.into());
    let options = PairingOptions {
        profiles: vec![
            PairingProfileOptions {
                id: local("Default"),
                selection: ProfileChoice::Remote(account("8d6f3c1e-52b7-4f0a-9a3e-0c1d2e3f4a5b")),
                fixed: true,
                options: vec![account("8d6f3c1e-52b7-4f0a-9a3e-0c1d2e3f4a5b")],
            },
            PairingProfileOptions {
                id: local("Profile 1"),
                selection: ProfileChoice::RegisterNew,
                fixed: false,
                options: vec![account("legacy-profile"), account("third-profile")],
            },
        ],
        account_profiles: vec![
            PairingAccountProfileOptions {
                id: account("legacy-profile"),
                choice: Some(AccountProfileChoice::AdoptedBy(local("Profile 1"))),
                adopters: vec![local("Profile 1")],
                creatable: true,
            },
            PairingAccountProfileOptions {
                id: account("third-profile"),
                choice: Some(AccountProfileChoice::Create),
                adopters: Vec::new(),
                creatable: true,
            },
            PairingAccountProfileOptions {
                id: account("fourth-profile"),
                choice: None,
                adopters: vec![local("Profile 1")],
                creatable: false,
            },
        ],
        spaces: vec![
            PairingSpaceOptions {
                id: space("33AFBE0E-0176-8D78-A9A0-DBA0DD24ADE2"),
                assignment: Some(SpaceChoice::Existing(account_space(
                    "0b9c7a52-1d3e-4f60-8a71-92b3c4d5e6f7",
                ))),
                options: vec![
                    account_space("0b9c7a52-1d3e-4f60-8a71-92b3c4d5e6f7"),
                    account_space("f2a1b0c9-d8e7-4f65-a4b3-c2d1e0f9a8b7"),
                ],
                suggestion: None,
            },
            PairingSpaceOptions {
                id: space("5C1D2E3F-4A5B-6C7D-8E9F-0A1B2C3D4E5F"),
                assignment: Some(SpaceChoice::AddAsNew),
                options: vec![account_space("f2a1b0c9-d8e7-4f65-a4b3-c2d1e0f9a8b7")],
                suggestion: None,
            },
            PairingSpaceOptions {
                id: space("third-space"),
                assignment: None,
                options: vec![account_space("f2a1b0c9-d8e7-4f65-a4b3-c2d1e0f9a8b7")],
                suggestion: Some(account_space("f2a1b0c9-d8e7-4f65-a4b3-c2d1e0f9a8b7")),
            },
        ],
        unassigned_account_spaces: vec![account_space("f2a1b0c9-d8e7-4f65-a4b3-c2d1e0f9a8b7")],
        overwrites: vec![PairingSpaceOverwrite {
            space: space("33AFBE0E-0176-8D78-A9A0-DBA0DD24ADE2"),
            name: "Office".into(),
            icon_name: "phi:phi-icon-home".into(),
            changes: vec![
                change(PairingSpaceField::Name, text("Office"), text("Work")),
                change(
                    PairingSpaceField::Icon,
                    PairingSpaceValue::Icon("phi:phi-icon-home".into()),
                    PairingSpaceValue::Icon("phi:phi-icon-view-grid-add".into()),
                ),
                change(PairingSpaceField::Color, text("#FF8800"), text("#3A6FF8")),
                change(
                    PairingSpaceField::Theme,
                    PairingSpaceValue::Default,
                    text("aurora"),
                ),
                change(
                    PairingSpaceField::OpacityLight,
                    PairingSpaceValue::Percent(35),
                    PairingSpaceValue::Default,
                ),
                change(
                    PairingSpaceField::OpacityDark,
                    PairingSpaceValue::Percent(0),
                    PairingSpaceValue::Percent(80),
                ),
            ],
        }],
        complete: true,
    };
    assert_eq!(
        event(completed(
            115,
            Completion::PairingEvaluation(PairingEvaluation::Evaluated(Box::new(options)))
        )),
        reference("event_completed_pairing_evaluation")
    );
    for (ticket, name, state) in [
        (116, "choices_refused", PairingEvaluation::ChoicesRefused),
        (117, "nothing_reviewed", PairingEvaluation::NothingReviewed),
        (118, "busy", PairingEvaluation::Busy),
    ] {
        assert_eq!(
            event(completed(ticket, Completion::PairingEvaluation(state))),
            reference(&format!("event_completed_pairing_evaluation_{name}")),
            "{name}"
        );
    }
}

#[test]
fn the_replace_of_the_devices_data_uses_the_reference_messages() {
    use crate::{
        LocalReplacement, ReplaceAccountCounts, ReplaceAdmission, ReplaceDeviceCounts,
        ReplaceItemCounts, ReplacePlan, ReplacePreview,
    };
    let store = StoreId::from_bytes([2; 16]);
    assert!(matches!(
        submission(&reference("submission_preview_replace")).unwrap(),
        Work::PreviewReplace { store: named } if named == store
    ));
    let local = |id: &str| LocalProfileId::new(id.into()).unwrap();
    for (name, shown) in [
        (
            "submission_replace_local_data",
            std::collections::BTreeSet::from([local("Profile 1"), local("Profile 3")]),
        ),
        (
            "submission_replace_local_data_no_profile",
            std::collections::BTreeSet::new(),
        ),
    ] {
        assert!(
            matches!(
                submission(&reference(name)).unwrap(),
                Work::ReplaceLocalData { store: named, operation, profiles }
                    if named == store
                        && operation == OperationId::from_bytes([4; 16])
                        && profiles == shown
            ),
            "{name}"
        );
    }
    // A store or an operation of another length names nothing, and neither
    // does a Profile without an ID or one that is named twice.
    let replacing = |store: Vec<u8>, operation: Vec<u8>, profiles: &[&str]| {
        submission(
            &pb::Submission {
                work: Some(pb::SubmissionWork::ReplaceLocalData(Box::new(
                    pb::ReplaceLocalData {
                        store,
                        operation,
                        profiles: profiles.iter().map(|id| (*id).into()).collect(),
                    },
                ))),
            }
            .encode(),
        )
        .err()
    };
    let invalid = Some(Refusal::Invalid);
    assert_eq!(replacing(vec![2; 16], vec![4; 16], &["Profile 1"]), None);
    assert_eq!(replacing(vec![2; 15], vec![4; 16], &[]), invalid);
    assert_eq!(replacing(vec![2; 16], vec![4; 17], &[]), invalid);
    assert_eq!(replacing(vec![2; 16], Vec::new(), &[]), invalid);
    assert_eq!(replacing(vec![2; 16], vec![4; 16], &[""]), invalid);
    assert_eq!(
        replacing(vec![2; 16], vec![4; 16], &["Profile 1", "Profile 1"]),
        invalid
    );
    let previewing = pb::Submission {
        work: Some(pb::SubmissionWork::PreviewReplace(Box::new(
            pb::PreviewReplace { store: Vec::new() },
        ))),
    };
    assert_eq!(submission(&previewing.encode()).err(), invalid);
    // Neither plans an identity nor takes a secret.
    for name in [
        "submission_preview_replace",
        "submission_replace_local_data",
        "submission_replace_local_data_no_profile",
    ] {
        assert_eq!(
            planned_ids(&reference(name)),
            Err(Refusal::Invalid),
            "{name}"
        );
        assert!(
            matches!(
                secret_submission(&reference(name), b"code"),
                Err(Refusal::Invalid)
            ),
            "{name}"
        );
    }

    let small = ReplaceDeviceCounts {
        profiles: 1,
        spaces: 1,
        bookmarks: 0,
        folders: 0,
        pins: 0,
        rules: 0,
        holds_data: false,
    };
    for (ticket, name, plan) in [
        (
            119,
            "event_completed_replace_preview",
            ReplacePlan {
                admission: ReplaceAdmission::Replaceable,
                removed_profiles: vec![local("Profile 1"), local("Profile 3")],
                device: ReplaceDeviceCounts {
                    profiles: 3,
                    spaces: 4,
                    bookmarks: 120,
                    folders: 9,
                    pins: 7,
                    rules: 2,
                    holds_data: true,
                },
                account: ReplaceAccountCounts {
                    profiles: 2,
                    spaces: 5,
                    items: Some(ReplaceItemCounts {
                        bookmarks: 340,
                        pins: 11,
                        rules: 3,
                    }),
                },
            },
        ),
        (
            120,
            "event_completed_replace_preview_unknown_items",
            ReplacePlan {
                admission: ReplaceAdmission::DefaultUnavailable,
                removed_profiles: Vec::new(),
                device: small,
                account: ReplaceAccountCounts {
                    profiles: 1,
                    spaces: 1,
                    items: None,
                },
            },
        ),
        (
            121,
            "event_completed_replace_preview_account_empty",
            ReplacePlan {
                admission: ReplaceAdmission::AccountEmpty,
                removed_profiles: Vec::new(),
                device: small,
                account: ReplaceAccountCounts {
                    profiles: 0,
                    spaces: 1,
                    items: Some(ReplaceItemCounts {
                        bookmarks: 0,
                        pins: 0,
                        rules: 0,
                    }),
                },
            },
        ),
    ] {
        assert_eq!(
            event(completed(
                ticket,
                Completion::ReplacePreview(ReplacePreview::Previewed(Box::new(plan)))
            )),
            reference(name),
            "{name}"
        );
    }
    for (ticket, name, state) in [
        (122, "nothing_reviewed", ReplacePreview::NothingReviewed),
        (123, "busy", ReplacePreview::Busy),
    ] {
        assert_eq!(
            event(completed(ticket, Completion::ReplacePreview(state))),
            reference(&format!("event_completed_replace_preview_{name}")),
            "{name}"
        );
    }
    for (ticket, name, outcome) in [
        (
            124,
            "replaced",
            LocalReplacement::Replaced {
                profiles: vec![local("Profile 1"), local("Profile 3")],
            },
        ),
        (
            125,
            "replaced_no_profile",
            LocalReplacement::Replaced {
                profiles: Vec::new(),
            },
        ),
        (126, "nothing_reviewed", LocalReplacement::NothingReviewed),
        (127, "account_empty", LocalReplacement::AccountEmpty),
        (
            128,
            "default_unavailable",
            LocalReplacement::DefaultUnavailable,
        ),
        (129, "history", LocalReplacement::History),
        (130, "pending_work", LocalReplacement::PendingWork),
        (131, "imported_data", LocalReplacement::ImportedData),
        (
            132,
            "profile_not_deletable",
            LocalReplacement::ProfileNotDeletable,
        ),
        (133, "operation_reused", LocalReplacement::OperationReused),
        (134, "paired", LocalReplacement::Paired),
        (135, "busy", LocalReplacement::Busy),
        (136, "plan_changed", LocalReplacement::PlanChanged),
        (
            137,
            "profiles_remain",
            LocalReplacement::ProfilesRemain {
                profiles: vec![local("Profile 3")],
            },
        ),
    ] {
        assert_eq!(
            event(completed(ticket, Completion::LocalReplacement(outcome))),
            reference(&format!("event_completed_local_replacement_{name}")),
            "{name}"
        );
    }
}

#[test]
fn the_state_of_a_setup_and_the_cancellation_of_a_join_use_the_reference_messages() {
    use crate::{JoinCancellation, SetupStage, SetupState};
    let store = StoreId::from_bytes([2; 16]);
    assert!(matches!(
        submission(&reference("submission_inspect_setup")).unwrap(),
        Work::InspectSetup { store: named } if named == store
    ));
    assert!(matches!(
        submission(&reference("submission_cancel_join")).unwrap(),
        Work::CancelJoin { store: named } if named == store
    ));
    // A store of another length names nothing.
    let invalid = Some(Refusal::Invalid);
    for store in [Vec::new(), vec![2; 15], vec![2; 17]] {
        let inspecting = pb::Submission {
            work: Some(pb::SubmissionWork::InspectSetup(Box::new(
                pb::InspectSetup {
                    store: store.clone(),
                },
            ))),
        };
        assert_eq!(submission(&inspecting.encode()).err(), invalid);
        let cancelling = pb::Submission {
            work: Some(pb::SubmissionWork::CancelJoin(Box::new(pb::CancelJoin {
                store,
            }))),
        };
        assert_eq!(submission(&cancelling.encode()).err(), invalid);
    }
    // Neither plans an identity nor takes a secret.
    for name in ["submission_inspect_setup", "submission_cancel_join"] {
        assert_eq!(
            planned_ids(&reference(name)),
            Err(Refusal::Invalid),
            "{name}"
        );
        assert!(
            matches!(
                secret_submission(&reference(name), b"code"),
                Err(Refusal::Invalid)
            ),
            "{name}"
        );
    }

    for (ticket, name, stage) in [
        (137, "not_begun", SetupStage::NotBegun),
        (138, "recovery_code", SetupStage::RecoveryCode),
        (139, "confirm_recovery", SetupStage::ConfirmRecovery),
        (140, "keys_confirmed", SetupStage::KeysConfirmed),
        (141, "joined", SetupStage::Joined),
        (142, "join_required", SetupStage::JoinRequired),
        (143, "revoked", SetupStage::Revoked),
        (144, "pairing_staged", SetupStage::PairingStaged),
        (145, "paired", SetupStage::Paired),
    ] {
        let state = SetupState {
            stage,
            busy: false,
            review_waits: false,
            verification_code: None,
        };
        assert_eq!(
            event(completed(ticket, Completion::SetupState(state))),
            reference(&format!("event_completed_setup_state_{name}")),
            "{name}"
        );
    }
    let waiting = SetupState {
        stage: SetupStage::Joined,
        busy: true,
        review_waits: true,
        verification_code: None,
    };
    assert_eq!(
        event(completed(146, Completion::SetupState(waiting))),
        reference("event_completed_setup_state_waiting")
    );
    // Each of the two flags is its own member.
    for (busy, review_waits) in [(true, false), (false, true)] {
        let one = SetupState {
            stage: SetupStage::Joined,
            busy,
            review_waits,
            verification_code: None,
        };
        let message =
            pb::Event::decode(&event(completed(146, Completion::SetupState(one)))).unwrap();
        let Some(pb::EventKind::Completed(done)) = message.kind else {
            panic!("no completion");
        };
        let Some(pb::CompletedResult::SetupState(told)) = done.result else {
            panic!("no state of a setup");
        };
        assert_eq!((told.busy, told.review_waits), (busy, review_waits));
    }
    for (ticket, name, outcome) in [
        (
            147,
            "cancelled",
            JoinCancellation::Cancelled { registered: false },
        ),
        (148, "nothing_staged", JoinCancellation::NothingStaged),
        (149, "pairing_staged", JoinCancellation::PairingStaged),
        (150, "paired", JoinCancellation::Paired),
        (151, "busy", JoinCancellation::Busy),
        (
            152,
            "cancelled_registered",
            JoinCancellation::Cancelled { registered: true },
        ),
    ] {
        assert_eq!(
            event(completed(ticket, Completion::JoinCancellation(outcome))),
            reference(&format!("event_completed_join_cancellation_{name}")),
            "{name}"
        );
    }
}

#[test]
fn the_creation_of_a_profile_uses_the_reference_messages() {
    use crate::{PendingProfileAddition, PendingProfileAdditions, ProfileAddition};
    let store = StoreId::from_bytes([2; 16]);
    match submission(&reference("submission_add_profile")).unwrap() {
        Work::AddProfile {
            operation,
            store: named,
            name,
        } => {
            assert_eq!(operation, OperationId::from_bytes([4; 16]));
            assert_eq!(named, store);
            assert_eq!(name, "Work");
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        submission(&reference("submission_list_profile_additions")).unwrap(),
        Work::PendingProfileAdditions { store: named } if named == store
    ));
    // An operation or a store of another length names nothing.
    let adding = |operation: Vec<u8>, store: Vec<u8>| {
        submission(
            &pb::Submission {
                work: Some(pb::SubmissionWork::AddProfile(Box::new(pb::AddProfile {
                    operation,
                    store,
                    name: "Work".into(),
                }))),
            }
            .encode(),
        )
        .err()
    };
    let invalid = Some(Refusal::Invalid);
    assert_eq!(adding(vec![4; 16], vec![2; 16]), None);
    assert_eq!(adding(vec![4; 15], vec![2; 16]), invalid);
    assert_eq!(adding(Vec::new(), vec![2; 16]), invalid);
    assert_eq!(adding(vec![4; 16], vec![2; 17]), invalid);
    let listing = pb::Submission {
        work: Some(pb::SubmissionWork::ListProfileAdditions(Box::new(
            pb::ListProfileAdditions { store: Vec::new() },
        ))),
    };
    assert_eq!(submission(&listing.encode()).err(), invalid);
    // Neither plans an identity nor takes a secret.
    for name in [
        "submission_add_profile",
        "submission_list_profile_additions",
    ] {
        assert_eq!(
            planned_ids(&reference(name)),
            Err(Refusal::Invalid),
            "{name}"
        );
        assert!(
            matches!(
                secret_submission(&reference(name), b"code"),
                Err(Refusal::Invalid)
            ),
            "{name}"
        );
    }

    // The host's proof that a Profile which a creation made is gone.
    let local = |id: &str| LocalProfileId::new(id.into()).unwrap();
    assert_eq!(
        effect_completion(&reference("effect_completion_profile_gone")),
        Ok((
            EffectToken {
                mount: 5,
                serial: 12
            },
            EffectResult::ProfileCreation(ProfileCreation::Gone {
                local: local("Profile 3"),
                incarnation: [7; 32],
            })
        ))
    );
    let gone = |profile: &str, incarnation: Vec<u8>| {
        effect_completion(
            &pb::EffectCompletion {
                token: Some(pb::EffectToken {
                    mount: 5,
                    serial: 12,
                }),
                result: Some(pb::EffectCompletionResult::ProfileCreation(Box::new(
                    pb::ProfileCreation {
                        kind: Some(pb::ProfileCreationKind::Gone(Box::new(
                            pb::ProfileCreated {
                                profile: profile.into(),
                                incarnation,
                            },
                        ))),
                    },
                ))),
            }
            .encode(),
        )
        .err()
    };
    assert_eq!(gone("Profile 3", vec![7; 32]), None);
    assert_eq!(gone("", vec![7; 32]), invalid);
    assert_eq!(gone("Profile 3", vec![7; 31]), invalid);

    assert_eq!(
        event(completed(
            153,
            Completion::ProfileAddition(ProfileAddition::Added {
                local: local("Profile 2"),
                name: "Work".into(),
            })
        )),
        reference("event_completed_profile_addition_added")
    );
    for (ticket, name, outcome) in [
        (154, "name_taken", ProfileAddition::NameTaken),
        (155, "not_created", ProfileAddition::NotCreated),
        (156, "gone", ProfileAddition::Gone),
        (157, "unresolved", ProfileAddition::Unresolved),
        (158, "unavailable", ProfileAddition::Unavailable),
        (159, "not_now", ProfileAddition::NotNow),
        (160, "operation_reused", ProfileAddition::OperationReused),
    ] {
        assert_eq!(
            event(completed(ticket, Completion::ProfileAddition(outcome))),
            reference(&format!("event_completed_profile_addition_{name}")),
            "{name}"
        );
    }
    let pending = |byte: u8, name: &str| PendingProfileAddition {
        operation: OperationId::from_bytes([byte; 16]),
        name: name.into(),
    };
    assert_eq!(
        event(completed(
            161,
            Completion::PendingProfileAdditions(PendingProfileAdditions {
                additions: vec![pending(5, "Work"), pending(6, "Play")],
                more: true,
            })
        )),
        reference("event_completed_profile_additions")
    );
    assert_eq!(
        event(completed(
            162,
            Completion::PendingProfileAdditions(PendingProfileAdditions {
                additions: Vec::new(),
                more: false,
            })
        )),
        reference("event_completed_profile_additions_none")
    );
}

#[test]
fn the_mark_of_a_seen_row_uses_the_reference_messages() {
    use crate::RowSeen;
    match submission(&reference("submission_mark_row_seen")).unwrap() {
        Work::MarkRowSeen {
            store,
            row,
            seen_ms,
        } => {
            assert_eq!(store, StoreId::from_bytes([2; 16]));
            assert_eq!(row.as_str(), "pin-a");
            assert_eq!(seen_ms, 1_763_337_600_123);
        }
        other => panic!("{other:?}"),
    }
    // A store of another length, and no row, name nothing.
    let marking = |store: Vec<u8>, row: &str| {
        submission(
            &pb::Submission {
                work: Some(pb::SubmissionWork::MarkRowSeen(Box::new(pb::MarkRowSeen {
                    store,
                    row: row.into(),
                    seen_ms: 1,
                }))),
            }
            .encode(),
        )
        .err()
    };
    assert_eq!(marking(vec![2; 16], "pin-a"), None);
    assert_eq!(marking(vec![2; 15], "pin-a"), Some(Refusal::Invalid));
    assert_eq!(marking(vec![2; 16], ""), Some(Refusal::Invalid));
    // It plans no identity and takes no secret.
    assert_eq!(
        planned_ids(&reference("submission_mark_row_seen")),
        Err(Refusal::Invalid)
    );
    assert!(matches!(
        secret_submission(&reference("submission_mark_row_seen"), b"code"),
        Err(Refusal::Invalid)
    ));
    let revision = StoreRevision::new(7).unwrap();
    for (ticket, name, seen) in [
        (180, "marked", RowSeen::Marked(revision)),
        (181, "unchanged", RowSeen::Unchanged(revision)),
        (
            182,
            "refused",
            RowSeen::Refused(revision, phi_core::commands::Rejection::UnavailableOwner),
        ),
    ] {
        assert_eq!(
            event(completed(ticket, Completion::RowSeen(seen))),
            reference(&format!("event_completed_row_seen_{name}")),
            "{name}"
        );
    }
}

#[test]
fn the_rename_of_a_profile_uses_the_reference_messages() {
    use crate::LocalProfileRename;
    match submission(&reference("submission_rename_local_profile")).unwrap() {
        Work::RenameLocalProfile {
            operation,
            store,
            profile,
            name,
        } => {
            assert_eq!(operation, OperationId::from_bytes([4; 16]));
            assert_eq!(store, StoreId::from_bytes([2; 16]));
            assert_eq!(profile.as_str(), "Profile 3");
            assert_eq!(name, "Büro");
        }
        other => panic!("{other:?}"),
    }
    // An operation or a store of another length, or no Profile, names
    // nothing.
    let renaming = |operation: Vec<u8>, store: Vec<u8>, profile: &str| {
        submission(
            &pb::Submission {
                work: Some(pb::SubmissionWork::RenameLocalProfile(Box::new(
                    pb::RenameLocalProfile {
                        operation,
                        store,
                        profile: profile.into(),
                        name: "Büro".into(),
                    },
                ))),
            }
            .encode(),
        )
        .err()
    };
    let invalid = Some(Refusal::Invalid);
    assert_eq!(renaming(vec![4; 16], vec![2; 16], "Profile 3"), None);
    assert_eq!(renaming(vec![4; 15], vec![2; 16], "Profile 3"), invalid);
    assert_eq!(renaming(vec![4; 16], Vec::new(), "Profile 3"), invalid);
    assert_eq!(renaming(vec![4; 16], vec![2; 16], ""), invalid);
    // It neither plans an identity nor takes a secret.
    assert_eq!(
        planned_ids(&reference("submission_rename_local_profile")),
        Err(Refusal::Invalid)
    );
    assert!(matches!(
        secret_submission(&reference("submission_rename_local_profile"), b"code"),
        Err(Refusal::Invalid)
    ));
    for (ticket, name, outcome) in [
        (
            170,
            "renamed",
            LocalProfileRename::Renamed {
                name: "Büro (2)".into(),
            },
        ),
        (171, "unchanged", LocalProfileRename::Unchanged),
        (172, "name_taken", LocalProfileRename::NameTaken),
        (173, "not_renamed", LocalProfileRename::NotRenamed),
        (174, "gone", LocalProfileRename::Gone),
        (175, "unavailable", LocalProfileRename::Unavailable),
        (176, "unresolved", LocalProfileRename::Unresolved),
        (177, "not_now", LocalProfileRename::NotNow),
        (178, "operation_reused", LocalProfileRename::OperationReused),
    ] {
        assert_eq!(
            event(completed(ticket, Completion::LocalProfileRename(outcome))),
            reference(&format!("event_completed_local_profile_rename_{name}")),
            "{name}"
        );
    }
}

#[test]
fn the_invalidation_stream_uses_the_reference_messages() {
    use crate::{StreamDelivery, StreamHead};
    let token = EffectToken {
        mount: 5,
        serial: 21,
    };
    let store = StoreId::from_bytes([2; 16]);
    assert_eq!(
        event(Event::Effect {
            token,
            effect: Effect::OpenInvalidationStream {
                path: "/sync/invalidations?client_id=device-1".into(),
            },
        }),
        reference("event_effect_open_invalidation_stream")
    );
    for (name, expected) in [
        (
            "effect_completion_stream_opened",
            Some(StreamHead {
                status: 200,
                content_type: vec!["text/event-stream".into()],
                date: vec!["Sun, 06 Nov 1994 08:49:37 GMT".into()],
                retry_after: Vec::new(),
            }),
        ),
        (
            "effect_completion_stream_opened_503",
            Some(StreamHead {
                status: 503,
                content_type: vec!["application/json".into()],
                date: Vec::new(),
                retry_after: vec!["120".into()],
            }),
        ),
        ("effect_completion_stream_no_response", None),
    ] {
        assert_eq!(
            effect_completion(&reference(name)),
            Ok((token, EffectResult::StreamOpened(expected))),
            "{name}"
        );
    }
    // A status outside 100 to 599 and a head without a kind are refused.
    let mut opened =
        pb::EffectCompletion::decode(&reference("effect_completion_stream_opened")).unwrap();
    if let Some(pb::EffectCompletionResult::StreamOpened(answer)) = &mut opened.result
        && let Some(pb::StreamOpenedKind::Head(head)) = &mut answer.kind
    {
        head.status = 600;
    }
    assert_eq!(effect_completion(&opened.encode()), Err(Refusal::Invalid));
    opened.result = Some(pb::EffectCompletionResult::StreamOpened(Box::default()));
    assert_eq!(effect_completion(&opened.encode()), Err(Refusal::Invalid));

    // The body and the end of the stream name the stream by its effect.
    assert!(matches!(
        submission(&reference("submission_stream_bytes")).unwrap(),
        Work::StreamBytes { store: s, stream, data }
            if s == store && stream == token && data == b"event: ready\ndata: {}\n\n"
    ));
    assert!(matches!(
        submission(&reference("submission_stream_ended")).unwrap(),
        Work::StreamEnded { store: s, stream } if s == store && stream == token
    ));
    // Bytes that are empty or larger than one read, and a stream without
    // a token, are refused.
    let bytes = |data: Vec<u8>, stream: Option<pb::EffectToken>| {
        submission(
            &pb::Submission {
                work: Some(pb::SubmissionWork::StreamBytes(Box::new(pb::StreamBytes {
                    store: vec![2; 16],
                    stream,
                    data,
                }))),
            }
            .encode(),
        )
    };
    let stream = || {
        Some(pb::EffectToken {
            mount: 5,
            serial: 21,
        })
    };
    let max = phi_core::sync::invalidation::MAX_CHUNK_BYTES;
    assert!(bytes(vec![1; max], stream()).is_ok());
    assert!(matches!(
        bytes(vec![1; max + 1], stream()),
        Err(Refusal::Invalid)
    ));
    assert!(matches!(bytes(Vec::new(), stream()), Err(Refusal::Invalid)));
    assert!(matches!(bytes(vec![1], None), Err(Refusal::Invalid)));
    assert!(matches!(
        bytes(
            vec![1],
            Some(pb::EffectToken {
                mount: 5,
                serial: 0
            })
        ),
        Err(Refusal::Invalid)
    ));

    for (name, delivery) in [
        ("event_completed_stream_taken", StreamDelivery::Taken),
        (
            "event_completed_stream_not_current",
            StreamDelivery::NotCurrent,
        ),
    ] {
        assert_eq!(
            event(completed(34, Completion::Stream(delivery))),
            reference(name),
            "{name}"
        );
    }
    assert_eq!(
        event(Event::StreamClosed { stream: token }),
        reference("event_stream_closed")
    );
}

#[test]
fn the_hints_for_chromium_use_the_reference_messages() {
    use crate::{ChromiumInvalidation, ProfileInvalidation};
    for (name, user_initiated) in [
        ("event_chromium_invalidation_catch_up", false),
        ("event_chromium_invalidation_catch_up_user", true),
    ] {
        assert_eq!(
            event(Event::ChromiumInvalidation(ChromiumInvalidation::CatchUp {
                user_initiated
            })),
            reference(name),
            "{name}"
        );
    }
    assert_eq!(
        event(Event::ChromiumInvalidation(ChromiumInvalidation::Profiles(
            vec![
                ProfileInvalidation {
                    profile: "6f1c2a9e-4b7d-4e2a-9c1f-0d3b5a7e9f21".into(),
                    data_types: vec![32904, 37702],
                    excluding_client: "device-2".into(),
                },
                ProfileInvalidation {
                    profile: "b2d4f6a8-1c3e-4a5b-8d7f-9e0a1b2c3d4e".into(),
                    data_types: vec![37702],
                    excluding_client: String::new(),
                },
            ]
        ))),
        reference("event_chromium_invalidation_profiles")
    );
}

#[test]
fn the_largest_answer_of_a_read_of_images_fits_one_host_message() {
    use phi_store::data::images::{
        ImagesRead, MAX_ANSWER_IMAGE_BYTES, MAX_IMAGE_ROWS, MAX_SENT_IMAGE_BYTES, PaneImage,
        RowImages,
    };
    // The Store's bounds: at most 100 rows, no image over 1 MiB, at most
    // 8 MiB of images. The largest answer: eight images of exactly 1 MiB
    // (BGRA, which also carries its size), and every other row found with
    // the largest revision and both panes too large.
    let side = 512_u32;
    assert_eq!((side * side * 4) as usize, MAX_SENT_IMAGE_BYTES);
    let full = || {
        PaneImage::Image(LocalAsset::Bgra {
            bytes: vec![0xff; MAX_SENT_IMAGE_BYTES],
            width: side,
            height: side,
        })
    };
    let images = MAX_ANSWER_IMAGE_BYTES / MAX_SENT_IMAGE_BYTES;
    let rows: Vec<_> = (0..MAX_IMAGE_ROWS)
        .map(|n| RowImages::Found {
            revision: i64::MAX,
            panes: if 2 * n + 1 < images {
                [full(), full()]
            } else {
                [PaneImage::TooLarge, PaneImage::TooLarge]
            },
        })
        .collect();
    let sent: usize = rows
        .iter()
        .flat_map(|row| match row {
            RowImages::Found { panes, .. } => panes.iter(),
            RowImages::NotFound => [].iter(),
        })
        .filter(|pane| matches!(pane, PaneImage::Image(_)))
        .count()
        * MAX_SENT_IMAGE_BYTES;
    assert_eq!(sent, MAX_ANSWER_IMAGE_BYTES);
    let bytes = event(completed(
        u64::MAX,
        Completion::RowImages(ImagesRead {
            revision: StoreRevision::new(i64::MAX).unwrap(),
            rows,
            complete: false,
        }),
    ));
    // Everything but the images is a few kilobytes; the answer is far below
    // the host message bound.
    assert!(
        bytes.len() <= MAX_ANSWER_IMAGE_BYTES + 16 * 1024,
        "{}",
        bytes.len()
    );
    assert!(bytes.len() <= crate::host::wire::MAX_MESSAGE_BYTES / 2 + 16 * 1024);
    assert!(bytes.len() < crate::host::wire::MAX_MESSAGE_BYTES);
}

#[test]
fn the_import_of_bookmarks_uses_the_reference_messages() {
    use crate::{BookmarksImported, ImportedRowAnswer};
    use phi_core::{
        bookmarks::{
            creation::SecondaryBookmark,
            import::{ImportBookmarks, ImportedBookmark, ImportedMembers, ImportedRow, RowFate},
        },
        ids::{LocalSpaceId, generate_local_tab_id},
    };
    let request = match submission(&reference("submission_import_bookmarks")).unwrap() {
        Work::Execute(request) => *request,
        other => panic!("{other:?}"),
    };
    assert_eq!(
        request.command,
        Command::ImportBookmarks(ImportBookmarks {
            rows: vec![
                ImportedRow {
                    parent: None,
                    members: ImportedMembers::Folder {
                        title: "Imported From Arc".into()
                    },
                    source: 3,
                },
                ImportedRow {
                    parent: Some(0),
                    members: ImportedMembers::Bookmark(ImportedBookmark {
                        url: UrlInput::UserText("one.test".into()),
                        title: Some("One".into()),
                        empty_title: EmptyTitle::UseUrl,
                        secondary: Some(SecondaryBookmark {
                            url: UrlInput::Serialized("https://one-b.test/".into()),
                            title: None,
                            layout: Some("vertical".into()),
                        }),
                    }),
                    source: 3,
                },
            ],
            destination: Destination {
                owner: Owner {
                    profile: LocalProfileId::new("Profile 1".into()).unwrap(),
                    space: SpaceRef::Space(LocalSpaceId::new("space-1".into()).unwrap()),
                },
                parent: Parent::UseRoot,
            },
            index: Some(0),
        })
    );
    // One planned ID for each listed row, in order.
    let planned =
        pb::PlannedIds::decode(&planned_ids(&reference("submission_import_bookmarks")).unwrap())
            .unwrap()
            .kind;
    let ids: Vec<LocalTabId> = (0..2)
        .map(|ordinal| {
            generate_local_tab_id(StoreId::from_bytes([2; 16]), request.operation, ordinal)
        })
        .collect();
    assert_eq!(
        planned,
        Some(pb::PlannedIdsKind::Created(Box::new(pb::LocalIds {
            ids: ids.iter().map(|id| id.as_str().to_owned()).collect(),
        })))
    );
    // A row without its kind, a bookmark without its URL, a second pane
    // without its URL and a missing destination name nothing.
    let refused = |change: &dyn Fn(&mut pb::ImportBookmarks)| {
        let mut message =
            pb::Submission::decode(&reference("submission_import_bookmarks")).unwrap();
        let Some(pb::SubmissionWork::Execute(execute)) = &mut message.work else {
            panic!()
        };
        let Some(pb::CommandKind::ImportBookmarks(command)) =
            &mut execute.command.as_mut().unwrap().kind
        else {
            panic!()
        };
        change(command);
        submission(&message.encode()).err()
    };
    let bookmark = |c: &pb::ImportBookmarks| -> pb::ImportedBookmark {
        let Some(pb::ImportedRowKind::Bookmark(b)) = c.rows[1].kind.clone() else {
            panic!()
        };
        *b
    };
    assert_eq!(refused(&|c| c.rows[0].kind = None), Some(Refusal::Invalid));
    assert_eq!(
        refused(&|c| {
            let mut b = bookmark(c);
            b.url = None;
            c.rows[1].kind = Some(pb::ImportedRowKind::Bookmark(Box::new(b)));
        }),
        Some(Refusal::Invalid)
    );
    assert_eq!(
        refused(&|c| {
            let mut b = bookmark(c);
            b.secondary.as_mut().unwrap().url = None;
            c.rows[1].kind = Some(pb::ImportedRowKind::Bookmark(Box::new(b)));
        }),
        Some(Refusal::Invalid)
    );
    assert_eq!(refused(&|c| c.destination = None), Some(Refusal::Invalid));
    // The answer: the written rows' IDs go to the rows that are not skipped.
    let Command::ImportBookmarks(mut command) = request.command.clone() else {
        panic!()
    };
    let refused_url = || UrlInput::Serialized("https://a/a b".into());
    for (url, title) in [
        (refused_url(), None),
        (
            UrlInput::Serialized("https://three.test/".into()),
            Some("Three"),
        ),
    ] {
        command.rows.push(ImportedRow {
            parent: Some(0),
            members: ImportedMembers::Bookmark(ImportedBookmark {
                url,
                title: title.map(str::to_owned),
                empty_title: EmptyTitle::UseUrl,
                secondary: Some(SecondaryBookmark {
                    url: refused_url(),
                    title: None,
                    layout: None,
                }),
            }),
            source: 1,
        });
    }
    let tab = |id: &str| LocalTabId::new(id.into()).unwrap();
    let revision = StoreRevision::new(9).unwrap();
    let answer = BookmarksImported::of(
        &command,
        Outcome::Created {
            revision,
            ids: vec![tab("tab-0"), tab("tab-1"), tab("tab-3")],
        },
    );
    let fate = |skipped, second_pane_dropped| RowFate {
        skipped,
        second_pane_dropped,
    };
    assert_eq!(
        answer.rows,
        [
            ImportedRowAnswer {
                id: Some(tab("tab-0")),
                fate: fate(false, false)
            },
            ImportedRowAnswer {
                id: Some(tab("tab-1")),
                fate: fate(false, false)
            },
            ImportedRowAnswer {
                id: None,
                fate: fate(true, false)
            },
            ImportedRowAnswer {
                id: Some(tab("tab-3")),
                fate: fate(false, true)
            },
        ]
    );
    // A rejection has no rows; an unchanged chunk, every row skipped, has
    // them all.
    assert!(
        BookmarksImported::of(
            &command,
            Outcome::Rejected {
                revision,
                reason: phi_core::commands::Rejection::InvalidParent
            }
        )
        .rows
        .is_empty()
    );
    let mut skipped = command.clone();
    skipped.rows = vec![command.rows[2].clone(), command.rows[2].clone()];
    assert_eq!(
        BookmarksImported::of(&skipped, Outcome::Unchanged(revision)).rows,
        vec![
            ImportedRowAnswer {
                id: None,
                fate: fate(true, false)
            };
            2
        ]
    );
    // The reference answer: a kept row, a skipped one, a dropped second pane.
    command.rows.remove(0);
    command.rows.iter_mut().for_each(|row| row.parent = None);
    if let ImportedMembers::Bookmark(first) = &mut command.rows[0].members {
        first.secondary = None;
    }
    assert_eq!(
        event(completed(
            185,
            Completion::BookmarksImported(BookmarksImported::of(
                &command,
                Outcome::Created {
                    revision,
                    ids: vec![tab("tab-1"), tab("tab-3")],
                },
            ))
        )),
        reference("event_completed_bookmarks_imported")
    );
}

#[test]
fn the_import_of_pins_uses_the_reference_messages() {
    use crate::{ImportedPinAnswer, PinsImported};
    use phi_core::{
        bookmarks::import::RowFate,
        ids::{Generation, LocalSpaceId, generate_local_tab_id},
        pins::import::{CopyOwner, ImportPins, ImportedPin, SecondPage},
    };
    let request = match submission(&reference("submission_import_pins")).unwrap() {
        Work::Execute(request) => *request,
        other => panic!("{other:?}"),
    };
    let space = |s: SpaceRef| pins::Owner::Space {
        profile: LocalProfileId::new("Default".into()).unwrap(),
        space: s,
    };
    let expected = ImportPins {
        entries: vec![
            ImportedPin {
                title: "A".into(),
                url: UrlInput::UserText("a.test".into()),
                second: None,
                layout: None,
            },
            ImportedPin {
                title: "B".into(),
                url: UrlInput::Serialized("https://b.test/".into()),
                second: Some(SecondPage {
                    title: "B second".into(),
                    url: UrlInput::Serialized("https://b-two.test/".into()),
                }),
                layout: Some("vertical".into()),
            },
        ],
        owners: vec![
            CopyOwner {
                owner: space(SpaceRef::Default),
                scope_generation: Generation::new(4).unwrap(),
                index: None,
            },
            CopyOwner {
                owner: space(SpaceRef::Space(
                    LocalSpaceId::new("space-1".into()).unwrap(),
                )),
                scope_generation: Generation::new(4).unwrap(),
                index: Some(0),
            },
        ],
    };
    assert_eq!(request.command, Command::ImportPins(expected.clone()));
    // For each entry, for each owner, the first page and the second.
    let planned =
        pb::PlannedIds::decode(&planned_ids(&reference("submission_import_pins")).unwrap())
            .unwrap()
            .kind;
    let id = |ordinal| {
        generate_local_tab_id(StoreId::from_bytes([2; 16]), request.operation, ordinal)
            .as_str()
            .to_owned()
    };
    assert_eq!(
        planned,
        Some(pb::PlannedIdsKind::Created(Box::new(pb::LocalIds {
            ids: vec![id(0), id(2), id(4), id(5), id(6), id(7)],
        })))
    );
    // An entry or a second page without its URL, and an owner without its
    // owner, name nothing.
    let refused = |change: &dyn Fn(&mut pb::ImportPins)| {
        let mut message = pb::Submission::decode(&reference("submission_import_pins")).unwrap();
        let Some(pb::SubmissionWork::Execute(execute)) = &mut message.work else {
            panic!()
        };
        let Some(pb::CommandKind::ImportPins(command)) =
            &mut execute.command.as_mut().unwrap().kind
        else {
            panic!()
        };
        change(command);
        submission(&message.encode()).err()
    };
    assert_eq!(
        refused(&|c| c.entries[0].url = None),
        Some(Refusal::Invalid)
    );
    assert_eq!(
        refused(&|c| c.entries[1].second.as_mut().unwrap().url = None),
        Some(Refusal::Invalid)
    );
    assert_eq!(
        refused(&|c| c.owners[0].owner = None),
        Some(Refusal::Invalid)
    );
    // The answer: the written IDs by entry, owner and page.
    let mut command = expected;
    command.entries.push(ImportedPin {
        title: "Bad".into(),
        url: UrlInput::Serialized("https://a/a b".into()),
        second: None,
        layout: None,
    });
    command.entries.push(ImportedPin {
        title: "C".into(),
        url: UrlInput::Serialized("https://c.test/".into()),
        second: Some(SecondPage {
            title: "Gone".into(),
            url: UrlInput::Serialized("https://a/a b".into()),
        }),
        layout: Some("vertical".into()),
    });
    command.entries.remove(0);
    let tab = |id: &str| LocalTabId::new(id.into()).unwrap();
    let revision = StoreRevision::new(10).unwrap();
    let answer = PinsImported::of(
        &command,
        Outcome::Created {
            revision,
            ids: (1..=6).map(|n| tab(&format!("pin-{n}"))).collect(),
        },
    );
    let fate = |skipped, second_pane_dropped| RowFate {
        skipped,
        second_pane_dropped,
    };
    assert_eq!(
        answer.entries,
        [
            ImportedPinAnswer {
                fate: fate(false, false),
                copies: vec![
                    (tab("pin-1"), Some(tab("pin-2"))),
                    (tab("pin-3"), Some(tab("pin-4")))
                ],
            },
            ImportedPinAnswer {
                fate: fate(true, false),
                copies: Vec::new(),
            },
            ImportedPinAnswer {
                fate: fate(false, true),
                copies: vec![(tab("pin-5"), None), (tab("pin-6"), None)],
            },
        ]
    );
    assert_eq!(
        event(completed(186, Completion::PinsImported(answer))),
        reference("event_completed_pins_imported")
    );
    // A rejection has no entries; an all-skipped command has them all.
    assert!(
        PinsImported::of(
            &command,
            Outcome::Rejected {
                revision,
                reason: phi_core::commands::Rejection::StaleScope
            }
        )
        .entries
        .is_empty()
    );
    let mut skipped = command.clone();
    skipped.entries = vec![command.entries[1].clone()];
    assert_eq!(
        PinsImported::of(&skipped, Outcome::Unchanged(revision)).entries,
        [ImportedPinAnswer {
            fate: fate(true, false),
            copies: Vec::new()
        }]
    );
}

/// ABI 1.45: the user's deletion of a Profile, its preview, the listing of
/// open deletions and the agent of an observation.
#[test]
fn the_users_deletion_of_a_profile_uses_the_reference_messages() {
    use crate::LocalProfileDeletion;
    use phi_store::data::profile_deletion::user::{
        OpenDeletion, OpenStage, Preflight, Refusal as UserRefusal, SpaceRemoval,
    };
    let space = |id: &str| LocalSpaceId::new(id.into()).unwrap();
    match submission(&reference("submission_delete_local_profile")).unwrap() {
        Work::DeleteLocalProfile {
            operation,
            store,
            profile,
            spaces,
        } => {
            assert_eq!(operation, OperationId::from_bytes([4; 16]));
            assert_eq!(store, StoreId::from_bytes([2; 16]));
            assert_eq!(profile.as_str(), "Profile 3");
            assert_eq!(spaces, [space("space-desk"), space("space-attic")]);
        }
        other => panic!("{other:?}"),
    }
    match submission(&reference("submission_cancel_local_profile_deletion")).unwrap() {
        Work::CancelLocalProfileDeletion {
            operation,
            store,
            profile,
        } => {
            assert_eq!(operation, OperationId::from_bytes([4; 16]));
            assert_eq!(store, StoreId::from_bytes([2; 16]));
            assert_eq!(profile.as_str(), "Profile 3");
        }
        other => panic!("{other:?}"),
    }
    match submission(&reference("submission_make_profile_device_only")).unwrap() {
        Work::MakeProfileDeviceOnly {
            store,
            profile,
            remove_from_account,
        } => {
            assert_eq!(store, StoreId::from_bytes([2; 16]));
            assert_eq!(profile.as_str(), "Profile 3");
            assert!(remove_from_account);
        }
        other => panic!("{other:?}"),
    }
    // A cancel names its operation, its store and its Profile exactly.
    let cancelling = |operation: Vec<u8>, store: Vec<u8>, profile: &str| {
        submission(
            &pb::Submission {
                work: Some(pb::SubmissionWork::CancelLocalProfileDeletion(Box::new(
                    pb::CancelLocalProfileDeletion {
                        operation,
                        store,
                        profile: profile.into(),
                    },
                ))),
            }
            .encode(),
        )
        .err()
    };
    assert_eq!(cancelling(vec![4; 16], vec![2; 16], "Profile 3"), None);
    assert_eq!(
        cancelling(vec![4; 15], vec![2; 16], "Profile 3"),
        Some(Refusal::Invalid)
    );
    assert_eq!(
        cancelling(vec![4; 16], vec![2; 17], "Profile 3"),
        Some(Refusal::Invalid)
    );
    assert_eq!(
        cancelling(vec![4; 16], vec![2; 16], ""),
        Some(Refusal::Invalid)
    );
    match submission(&reference("submission_preview_profile_deletion")).unwrap() {
        Work::PreviewProfileDeletion { store, profile } => {
            assert_eq!(store, StoreId::from_bytes([2; 16]));
            assert_eq!(profile.as_str(), "Profile 3");
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        submission(&reference("submission_list_profile_deletions")).unwrap(),
        Work::ListProfileDeletions { store } if store == StoreId::from_bytes([2; 16])
    ));
    // An empty Space ID or Profile, or an operation of another length, names
    // nothing.
    let deleting = |operation: Vec<u8>, profile: &str, spaces: Vec<String>| {
        submission(
            &pb::Submission {
                work: Some(pb::SubmissionWork::DeleteLocalProfile(Box::new(
                    pb::DeleteLocalProfile {
                        operation,
                        store: vec![2; 16],
                        profile: profile.into(),
                        spaces,
                    },
                ))),
            }
            .encode(),
        )
        .err()
    };
    assert_eq!(deleting(vec![4; 16], "Profile 3", Vec::new()), None);
    assert_eq!(
        deleting(vec![4; 15], "Profile 3", Vec::new()),
        Some(Refusal::Invalid)
    );
    assert_eq!(
        deleting(vec![4; 16], "", Vec::new()),
        Some(Refusal::Invalid)
    );
    assert_eq!(
        deleting(vec![4; 16], "Profile 3", vec![String::new()]),
        Some(Refusal::Invalid)
    );
    let three = LocalProfileId::new("Profile 3".into()).unwrap();
    let open = OpenDeletion {
        profile: three.clone(),
        operation: None,
        stage: OpenStage::Spaces,
        spaces_left: 2,
        spaces_deleted: 1,
    };
    assert_eq!(
        event(completed(
            450,
            Completion::ProfileDeletionPreview(Box::new(Preflight {
                refusal: None,
                spaces: vec![
                    SpaceRemoval {
                        space: space("space-attic"),
                        name: "Attic".into(),
                        bookmarks: 3,
                        folders: 1,
                        pins: 2,
                        other: 4,
                        rules: 1,
                    },
                    SpaceRemoval {
                        space: space("space-desk"),
                        name: "Desk ü".into(),
                        bookmarks: 1,
                        folders: 0,
                        pins: 0,
                        other: 0,
                        rules: 0,
                    },
                ],
                profile_pins: 5,
                open: Some(open.clone()),
            })),
        )),
        reference("event_completed_profile_deletion_preview")
    );
    assert_eq!(
        event(completed(
            451,
            Completion::ProfileDeletionPreview(Box::new(Preflight {
                refusal: Some(UserRefusal::SpaceNotDeletable(space("space.incognito.1"))),
                spaces: Vec::new(),
                profile_pins: 0,
                open: None,
            })),
        )),
        reference("event_completed_profile_deletion_preview_refused")
    );
    {
        use phi_store::data::profile_deletion::removal::{Outcome, Refusal};
        for (ticket, name, answer) in [
            (
                453,
                "removed",
                Outcome::Removed(StoreRevision::new(78).unwrap()),
            ),
            (454, "already", Outcome::Already),
            (
                455,
                "refused_in_account",
                Outcome::Refused(Refusal::InAccount),
            ),
        ] {
            assert_eq!(
                event(completed(ticket, Completion::ProfileDeviceOnly(answer))),
                reference(&format!("event_completed_profile_device_only_{name}")),
                "{name}"
            );
        }
    }
    for (ticket, name, answer) in [
        (
            452,
            "deleted",
            LocalProfileDeletion::Deleted(StoreRevision::new(77).unwrap()),
        ),
        (
            453,
            "refused_agent_running",
            LocalProfileDeletion::Refused(UserRefusal::AgentRunning),
        ),
        (
            454,
            "refused_space_not_deletable",
            LocalProfileDeletion::Refused(UserRefusal::SpaceNotDeletable(space("default-space"))),
        ),
        (
            455,
            "not_deleted_space",
            LocalProfileDeletion::NotDeleted {
                space: Some(space("space-desk")),
            },
        ),
        (
            456,
            "not_deleted",
            LocalProfileDeletion::NotDeleted { space: None },
        ),
        (457, "unresolved", LocalProfileDeletion::Unresolved),
        (458, "unavailable", LocalProfileDeletion::Unavailable),
        (
            459,
            "operation_reused",
            LocalProfileDeletion::OperationReused,
        ),
    ] {
        assert_eq!(
            event(completed(ticket, Completion::LocalProfileDeletion(answer))),
            reference(&format!("event_completed_local_profile_deletion_{name}")),
            "{name}"
        );
    }
    assert_eq!(
        event(completed(
            460,
            Completion::ProfileDeletions(vec![
                OpenDeletion {
                    profile: three,
                    operation: Some(OperationId::from_bytes([4; 16])),
                    stage: OpenStage::Dispatched,
                    spaces_left: 0,
                    spaces_deleted: 2,
                },
                OpenDeletion {
                    profile: LocalProfileId::new("Profile 4".into()).unwrap(),
                    spaces_left: 1,
                    ..open
                },
            ]),
        )),
        reference("event_completed_profile_deletions")
    );
    assert_eq!(
        event(completed(461, Completion::ProfileDeletions(Vec::new()))),
        reference("event_completed_profile_deletions_none")
    );
    assert_eq!(
        effect_completion(&reference("effect_completion_profile_present_agent")),
        Ok((
            EffectToken {
                mount: 3,
                serial: 9
            },
            EffectResult::ProfileObserved(ProfileObservation::Present {
                profile: LocalProfileId::new("Profile 3".into()).unwrap(),
                incarnation: [7; 32],
                importing: false,
                agent: true,
            })
        ))
    );
}

/// M5 O31 (ABI 1.47): the held-input read and its answer, against the
/// reference cases recorded by protoc.
#[test]
fn the_held_input_read_and_its_counts_are_the_reference_messages() {
    use phi_store::data::held_input::{Count, HeldInput, InboundHold as In, OutboundHold as Out};
    assert!(matches!(
        submission(&reference("submission_read_held_input")).unwrap(),
        Work::ReadHeldInput { store } if store == StoreId::from_bytes([2; 16])
    ));
    let held = |revision, unclassified, inbound, outbound| {
        Completion::HeldInput(Box::new(HeldInput {
            store: StoreId::from_bytes([2; 16]),
            revision: StoreRevision::new(revision).unwrap(),
            pin_input_unclassified: unclassified,
            inbound,
            outbound,
        }))
    };
    let inbound = |family, reason, count| Count {
        family,
        reason,
        count,
    };
    assert_eq!(
        event(completed(
            470,
            held(
                41,
                false,
                vec![
                    inbound(None, In::Unreadable, 2),
                    inbound(Some(Family::Pins), In::AwaitingLanding, 3),
                    inbound(Some(Family::Spaces), In::AwaitingProfile, 1),
                    inbound(Some(Family::Settings), In::UnsupportedValue, 1),
                ],
                vec![
                    Count {
                        family: Family::Bookmarks,
                        reason: Out::Stopped,
                        count: 1,
                    },
                    Count {
                        family: Family::Settings,
                        reason: Out::EditWaiting,
                        count: 4,
                    },
                ],
            )
        )),
        reference("event_completed_held_input")
    );
    assert_eq!(
        event(completed(
            471,
            held(
                0,
                true,
                vec![inbound(Some(Family::Rules), In::Contradictory, 1)],
                Vec::new()
            )
        )),
        reference("event_completed_held_input_unclassified")
    );
    assert_eq!(
        event(completed(472, held(7, false, Vec::new(), Vec::new()))),
        reference("event_completed_held_input_none")
    );
    // Every reason has its own message value, so none can stand in for
    // another (a new reason must be given one).
    let reasons = [
        In::Unreadable,
        In::UnknownKind,
        In::AwaitingLanding,
        In::Contradictory,
        In::InvalidPinIdentity,
        In::DeletionDeferred,
        In::AwaitingProfile,
        In::AwaitingPartner,
        In::Parked,
        In::PinRepair,
        In::UnsupportedValue,
    ];
    let values: std::collections::BTreeSet<u64> = reasons
        .iter()
        .map(|reason| {
            let message = held_input_message(HeldInput {
                store: StoreId::from_bytes([2; 16]),
                revision: StoreRevision::new(0).unwrap(),
                pin_input_unclassified: false,
                inbound: vec![inbound(None, *reason, 1)],
                outbound: Vec::new(),
            });
            message.inbound[0].reason.number()
        })
        .collect();
    assert_eq!(values, (1..=11).collect());
    let outbound = [
        Out::Stopped,
        Out::Rejected,
        Out::Oversized,
        Out::OutcomeUnknown,
        Out::DeletionWaiting,
        Out::EditWaiting,
    ];
    let values: std::collections::BTreeSet<u64> = outbound
        .iter()
        .map(|reason| {
            let message = held_input_message(HeldInput {
                store: StoreId::from_bytes([2; 16]),
                revision: StoreRevision::new(0).unwrap(),
                pin_input_unclassified: false,
                inbound: Vec::new(),
                outbound: vec![Count {
                    family: Family::Pins,
                    reason: *reason,
                    count: 1,
                }],
            });
            message.outbound[0].reason.number()
        })
        .collect();
    assert_eq!(values, (1..=6).collect());
}

/// M5 O32 (ABI 1.48): the preview of a bookmark deletion and the page of
/// deletion warnings, against the reference cases recorded by protoc.
#[test]
fn the_bookmark_deletion_preview_and_warnings_are_the_reference_messages() {
    use phi_core::ids::BatchId;
    use phi_store::data::{
        bookmark_deletion_preview::BookmarkDeletionPreview,
        sync::{BookmarkDeletionWarning, BookmarkDeletionWarningCursor, BookmarkDeletionWarnings},
    };
    match submission(&reference("submission_preview_bookmark_deletion")).unwrap() {
        Work::PreviewBookmarkDeletion { store, request } => {
            assert_eq!(store, StoreId::from_bytes([2; 16]));
            assert_eq!(
                request
                    .selection
                    .items()
                    .iter()
                    .map(|id| id.as_str())
                    .collect::<Vec<_>>(),
                ["tab-1", "tab-2"]
            );
            assert_eq!(request.owner.profile.as_str(), "Default");
            assert!(
                matches!(request.owner.space, SpaceRef::Space(ref space) if space.as_str() == "space-a")
            );
        }
        other => panic!("{other:?}"),
    }
    match submission(&reference("submission_read_bookmark_deletion_warnings")).unwrap() {
        Work::ReadBookmarkDeletionWarnings {
            store,
            after: Some(after),
        } => {
            assert_eq!(store, StoreId::from_bytes([2; 16]));
            assert_eq!(after.revision(), 12);
            assert_eq!(after.batch(), BatchId::from_bytes([7; 16]));
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        submission(&reference(
            "submission_read_bookmark_deletion_warnings_first"
        ))
        .unwrap(),
        Work::ReadBookmarkDeletionWarnings { after: None, .. }
    ));
    // A preview without its deletion, and a cursor at a negative revision,
    // are refused before the mailbox.
    let mut bytes = reference("submission_preview_bookmark_deletion");
    let decoded = pb::Submission::decode(&bytes).unwrap();
    let Some(pb::SubmissionWork::PreviewBookmarkDeletion(mut preview)) = decoded.work else {
        unreachable!()
    };
    preview.deletion = None;
    bytes = pb::Submission {
        work: Some(pb::SubmissionWork::PreviewBookmarkDeletion(preview)),
    }
    .encode();
    assert!(matches!(submission(&bytes), Err(Refusal::Invalid)));
    let negative = pb::Submission {
        work: Some(pb::SubmissionWork::ReadBookmarkDeletionWarnings(Box::new(
            pb::ReadBookmarkDeletionWarnings {
                store: vec![2; 16],
                after: Some(pb::BookmarkDeletionWarningCursor {
                    revision: -1,
                    batch: vec![7; 16],
                }),
            },
        ))),
    }
    .encode();
    assert!(matches!(submission(&negative), Err(Refusal::Invalid)));

    let preview = |refused, counts: [u64; 6]| {
        Completion::BookmarkDeletionPreview(Box::new(BookmarkDeletionPreview {
            store: StoreId::from_bytes([2; 16]),
            revision: StoreRevision::new(33).unwrap(),
            refused,
            roots: counts[0],
            folder_roots: counts[1],
            bookmarks: counts[2],
            folders: counts[3],
            splits: counts[4],
            on_account: counts[5],
        }))
    };
    assert_eq!(
        event(completed(480, preview(None, [2, 1, 5, 2, 1, 4]))),
        reference("event_completed_bookmark_deletion_preview")
    );
    assert_eq!(
        event(completed(
            481,
            preview(Some(phi_core::commands::Rejection::ProtectedRoot), [0; 6])
        )),
        reference("event_completed_bookmark_deletion_preview_refused")
    );
    assert_eq!(
        event(completed(
            482,
            Completion::BookmarkDeletionWarnings(Box::new(BookmarkDeletionWarnings {
                warnings: vec![
                    BookmarkDeletionWarning {
                        batch: BatchId::from_bytes([7; 16]),
                        rejected_descendants: 2,
                    },
                    BookmarkDeletionWarning {
                        batch: BatchId::from_bytes([9; 16]),
                        rejected_descendants: 1,
                    },
                ],
                after: Some(BookmarkDeletionWarningCursor::new(
                    12,
                    BatchId::from_bytes([9; 16])
                )),
                more: true,
            }))
        )),
        reference("event_completed_bookmark_deletion_warnings")
    );
    assert_eq!(
        event(completed(
            483,
            Completion::BookmarkDeletionWarnings(Box::new(BookmarkDeletionWarnings {
                warnings: Vec::new(),
                after: None,
                more: false,
            }))
        )),
        reference("event_completed_bookmark_deletion_warnings_none")
    );
}

/// The deletion of an account's data (ABI 1.50) against the reference
/// bytes: the submission, the two effects, their answers and the outcome.
#[test]
fn the_deletion_of_an_accounts_data_uses_the_reference_messages() {
    use crate::{
        AccountDataDeletion, AccountDataItem, DeviceKeyRemovalState, DeviceKeyRemovalStep,
        EffectToken,
    };
    assert!(matches!(
        submission(&reference("submission_delete_account_data")),
        Ok(Work::DeleteAccountData { store }) if store == StoreId::from_bytes([2; 16])
    ));
    let deletion = format!("phi.account.deletion.v1/{}", "ef".repeat(32));
    let rotations = vec![
        format!("phi.device.rotation.v1/{}", "ab".repeat(32)),
        format!("phi.device.rotation.v1/{}", "ac".repeat(32)),
    ];
    let token = |serial| EffectToken { mount: 5, serial };
    assert_eq!(
        event(Event::Effect {
            token: token(11),
            effect: Effect::DeviceKeyRemoval {
                step: DeviceKeyRemovalStep::Lookup,
                reference: deletion.clone(),
                rotation_references: rotations.clone(),
            },
        }),
        reference("event_effect_device_key_removal_lookup")
    );
    assert_eq!(
        event(Event::Effect {
            token: token(12),
            effect: Effect::DeviceKeyRemoval {
                step: DeviceKeyRemovalStep::Remove,
                reference: deletion.clone(),
                rotation_references: Vec::new(),
            },
        }),
        reference("event_effect_device_key_removal_remove")
    );
    assert_eq!(
        event(Event::Effect {
            token: token(13),
            effect: Effect::RemoveAccountData {
                reference: deletion.clone(),
                items: AccountDataItem::ALL.to_vec(),
            },
        }),
        reference("event_effect_remove_account_data")
    );
    for (ticket, name, outcome) in [
        (70, "deleted", AccountDataDeletion::Deleted),
        (71, "pending", AccountDataDeletion::Pending),
    ] {
        assert_eq!(
            event(completed(ticket, Completion::AccountDataDeletion(outcome))),
            reference(&format!("event_completed_account_data_deletion_{name}"))
        );
    }
    assert_eq!(
        effect_completion(&reference("effect_completion_device_key_removal")),
        Ok((
            token(11),
            EffectResult::DeviceKeyRemoval(Some(DeviceKeyRemovalState {
                reference: deletion.clone(),
                account_item_absent: true,
                absent_references: vec![rotations[1].clone()],
            }))
        ))
    );
    assert_eq!(
        effect_completion(&reference(
            "effect_completion_device_key_removal_unavailable"
        )),
        Ok((token(12), EffectResult::DeviceKeyRemoval(None)))
    );
    assert_eq!(
        effect_completion(&reference("effect_completion_account_data_removal")),
        Ok((
            token(13),
            EffectResult::AccountDataRemoval(Some(deletion.clone()))
        ))
    );
    assert_eq!(
        effect_completion(&reference(
            "effect_completion_account_data_removal_unavailable"
        )),
        Ok((token(13), EffectResult::AccountDataRemoval(None)))
    );
    // An answer that says it cannot do it carries nothing else.
    let answer = |result| {
        pb::EffectCompletion {
            token: Some(pb::EffectToken {
                mount: 5,
                serial: 12,
            }),
            result: Some(result),
        }
        .encode()
    };
    for unavailable in [
        pb::DeviceKeyRemovalState {
            reference: deletion.clone(),
            ..Default::default()
        },
        pb::DeviceKeyRemovalState {
            account_item_absent: true,
            ..Default::default()
        },
        pb::DeviceKeyRemovalState {
            absent_references: rotations.clone(),
            ..Default::default()
        },
    ] {
        assert_eq!(
            effect_completion(&answer(pb::EffectCompletionResult::DeviceKeyRemoval(
                Box::new(unavailable)
            ))),
            Err(Refusal::Invalid)
        );
    }
    assert_eq!(
        effect_completion(&answer(pb::EffectCompletionResult::AccountDataRemoval(
            Box::new(pb::AccountDataRemoval {
                accepted: false,
                reference: deletion,
            })
        ))),
        Err(Refusal::Invalid)
    );
}

/// M5 W4 and W5 (ABI 1.51): the two Pin repair commands and the listing of
/// the open cases, against the reference cases recorded by protoc.
#[test]
fn the_pin_repair_commands_and_the_listed_cases_are_the_reference_messages() {
    use phi_core::pin_identity::resolution as r;
    use phi_store::data::pin_repair_cases::{
        CaseContribution, CaseDecision, OwnerKind, PlannedRow, RepairCase, RepairCases,
    };
    let tab = |id: &str| LocalTabId::new(id.into()).unwrap();
    let contribution = |candidate, source: &str| r::Contribution {
        candidate,
        source: tab(source),
    };
    let store = StoreId::from_bytes([2; 16]);
    let case = OperationId::from_bytes([17; 16]);
    let generation = Generation::new(4).unwrap();
    assert!(matches!(
        submission(&reference("submission_read_pin_repair_cases")).unwrap(),
        Work::ReadPinRepairCases { store: named } if named == store
    ));
    let Work::Execute(request) =
        submission(&reference("submission_record_pin_repair_decision")).unwrap()
    else {
        panic!("a decision is a command")
    };
    assert_eq!(
        *request,
        Request {
            store,
            operation: OperationId::from_bytes([61; 16]),
            expected_revision: None,
            command: Command::RecordPinRepairDecision(r::Decision {
                case,
                evidence_digest: [18; 32],
                generation,
                sources: vec![
                    (tab("pin-a"), revision(12)),
                    (tab("pin-b"), revision(13)),
                    (tab("pin-c"), revision(14)),
                    (tab("pin-d"), revision(15)),
                ],
                choices: vec![
                    r::Choice {
                        contribution: contribution(1, "pin-a"),
                        action: r::Action::Archive,
                    },
                    r::Choice {
                        contribution: contribution(2, "pin-b"),
                        action: r::Action::KeepNew {
                            partner: Some(contribution(3, "pin-c")),
                        },
                    },
                    r::Choice {
                        contribution: contribution(3, "pin-c"),
                        action: r::Action::KeepNew {
                            partner: Some(contribution(2, "pin-b")),
                        },
                    },
                    r::Choice {
                        contribution: contribution(4, "pin-d"),
                        action: r::Action::KeepNew { partner: None },
                    },
                ],
            }),
        }
    );
    let Work::Execute(request) = submission(&reference("submission_apply_pin_repair")).unwrap()
    else {
        panic!("an application is a command")
    };
    assert_eq!(
        *request,
        Request {
            store,
            operation: OperationId::from_bytes([62; 16]),
            expected_revision: None,
            command: Command::ApplyPinRepair(r::Apply {
                case,
                evidence_digest: [18; 32],
                decision: OperationId::from_bytes([61; 16]),
                generation,
            }),
        }
    );
    // A digest or a case of the wrong length, a choice without its
    // contribution, a choice without an action and a negative revision are
    // refused before the Store sees anything.
    let refused = |edit: &dyn Fn(&mut pb::RecordPinRepairDecision)| {
        let mut message =
            pb::Submission::decode(&reference("submission_record_pin_repair_decision")).unwrap();
        let Some(pb::SubmissionWork::Execute(execute)) = &mut message.work else {
            panic!()
        };
        let Some(pb::CommandKind::RecordPinRepairDecision(decision)) =
            &mut execute.command.as_mut().unwrap().kind
        else {
            panic!()
        };
        edit(decision);
        submission(&message.encode()).is_err()
    };
    assert!(!refused(&|_| {}));
    assert!(refused(&|d| d.evidence_digest.truncate(31)));
    assert!(refused(&|d| d.repair_case.push(0)));
    assert!(refused(&|d| d.choices[0].contribution = None));
    assert!(refused(&|d| d.choices[0].action = None));
    assert!(refused(&|d| d.sources[0].revision = -1));

    let cases = |revision_value, cases| {
        Completion::PinRepairCases(Box::new(RepairCases {
            store,
            revision: revision(revision_value),
            cases,
        }))
    };
    assert_eq!(
        event(completed(
            490,
            cases(
                44,
                vec![
                    RepairCase {
                        case,
                        evidence_digest: [18; 32],
                        generation,
                        decidable: true,
                        sources: vec![(tab("pin-a"), revision(12)), (tab("pin-b"), revision(13))],
                        contributions: vec![
                            CaseContribution {
                                contribution: contribution(1, "pin-a"),
                                owner_kind: OwnerKind::Space,
                                owner_group: 0,
                            },
                            CaseContribution {
                                contribution: contribution(2, "pin-b"),
                                owner_kind: OwnerKind::Profile,
                                owner_group: 1,
                            },
                        ],
                        decision: Some(CaseDecision {
                            operation: OperationId::from_bytes([61; 16]),
                            planned: vec![
                                PlannedRow {
                                    contribution: contribution(1, "pin-a"),
                                    row: tab("pin-new-a"),
                                    partner: Some(tab("pin-new-b")),
                                },
                                PlannedRow {
                                    contribution: contribution(2, "pin-b"),
                                    row: tab("pin-new-b"),
                                    partner: None,
                                },
                            ],
                        }),
                    },
                    RepairCase {
                        case: OperationId::from_bytes([19; 16]),
                        evidence_digest: [20; 32],
                        generation,
                        decidable: false,
                        sources: vec![(tab("pin-e"), revision(3))],
                        contributions: vec![CaseContribution {
                            contribution: contribution(7, "pin-e"),
                            owner_kind: OwnerKind::App,
                            owner_group: 0,
                        }],
                        decision: None,
                    },
                ],
            )
        )),
        reference("event_completed_pin_repair_cases")
    );
    assert_eq!(
        event(completed(491, cases(7, Vec::new()))),
        reference("event_completed_pin_repair_cases_none")
    );
}

/// ABI 1.53: the migration session, its steps and answers, and the status
/// beside `MOUNT_FAILURE_MIGRATION_REQUIRED`, against the protoc references.
#[test]
fn the_migration_journal_messages_convert_both_ways() {
    use phi_store::migration::{
        Attempt, AuthorityKind, BlockedReason, Error as JournalError, Refusal as JournalRefusal,
        Source, SourceKind, Stage, Status,
    };
    let config = open_request(&reference("open_request_migration")).unwrap();
    assert!(config.migration && config.no_legacy_source.is_none());
    let both = pb::OpenRequest {
        backend_identity: "backend".into(),
        account_storage_id: "account".into(),
        control_directory: "/accounts/a".into(),
        data_file: "data.sqlite".into(),
        no_legacy_source: true,
        migration: true,
        start_over_requests: false,
        guest: false,
    };
    assert!(matches!(
        open_request(&both.encode()),
        Err(Refusal::Invalid)
    ));

    let source = Source {
        digest: [1; 32],
        kind: SourceKind::Mac,
        schema_version: 14,
    };
    assert!(matches!(
        submission(&reference("submission_migration_begin")),
        Ok(Work::Migration(MigrationWork::Begin { migration, source: s }))
            if migration == [3; 16] && s == source
    ));
    assert!(matches!(
        submission(&reference("submission_migration_status")),
        Ok(Work::Migration(MigrationWork::Status))
    ));
    assert!(matches!(
        submission(&reference("submission_migration_abort")),
        Ok(Work::Migration(MigrationWork::Abort { migration })) if migration == [3; 16]
    ));
    // A source without its kind, a short digest, a short UUID, no step.
    let begin = |kind, digest: Vec<u8>, migration: Vec<u8>| {
        pb::Submission {
            work: Some(pb::SubmissionWork::Migration(Box::new(
                pb::MigrationRequest {
                    step: Some(pb::MigrationRequestStep::Begin(Box::new(
                        pb::BeginMigration {
                            migration,
                            source: Some(pb::MigrationSource {
                                digest,
                                kind,
                                schema_version: 14,
                            }),
                        },
                    ))),
                },
            ))),
        }
        .encode()
    };
    for bytes in [
        begin(
            pb::MigrationSourceKind::Unspecified,
            vec![1; 32],
            vec![3; 16],
        ),
        begin(pb::MigrationSourceKind::Mac, vec![1; 31], vec![3; 16]),
        begin(pb::MigrationSourceKind::Mac, vec![1; 32], vec![3; 15]),
        pb::Submission {
            work: Some(pb::SubmissionWork::Migration(Box::default())),
        }
        .encode(),
    ] {
        assert!(matches!(submission(&bytes), Err(Refusal::Invalid)));
    }

    let quiescing = Attempt {
        migration: [3; 16],
        ordinal: 1,
        source,
        stage: Stage::Quiescing,
        prior_stage: None,
        blocked: None,
        abandoned: false,
        export_digest: None,
        target_uuid: None,
        refusals: Vec::new(),
        verification_digest: None,
        refusal_detail: Vec::new(),
        dispositions: Vec::new(),
        shown: None,
    };
    let legacy = |attempt| Status {
        authority: Some(AuthorityKind::Legacy),
        legacy_source: true,
        attempt: Some(attempt),
        export: None,
        build: None,
    };
    assert_eq!(
        event(Event::Mount(MountStatus::Migration(Box::new(Status {
            authority: None,
            legacy_source: false,
            attempt: None,
            export: None,
            build: None,
        })))),
        reference("event_migration_session")
    );
    assert_eq!(
        event(completed(
            9,
            Completion::Migration(MigrationAnswer {
                mismatches: Vec::new(),
                outcome: MigrationOutcome::Done,
                status: Some(legacy(Attempt {
                    stage: Stage::Blocked,
                    prior_stage: Some(Stage::Quiescing),
                    blocked: Some(BlockedReason::Cancelled),
                    abandoned: true,
                    ..quiescing.clone()
                })),
            })
        )),
        reference("event_completed_migration_blocked")
    );
    assert_eq!(
        event(completed(
            10,
            Completion::Migration(MigrationAnswer {
                mismatches: Vec::new(),
                outcome: MigrationOutcome::Refused(JournalRefusal::SourceMismatch),
                status: Some(legacy(quiescing.clone())),
            })
        )),
        reference("event_completed_migration_refused")
    );
    // ABI 1.54 (M6-2): the export's steps carry its bytes as they are, and
    // the status carries the bound digest and what is staged.
    assert!(matches!(
        submission(&reference("submission_migration_submit_manifest")),
        Ok(Work::Migration(MigrationWork::SubmitManifest { migration, manifest }))
            if migration == [3; 16] && manifest == b"manifest bytes"
    ));
    assert!(matches!(
        submission(&reference("submission_migration_import_chunk")),
        Ok(Work::Migration(MigrationWork::ImportChunk { migration, export_digest, index: 2, chunk }))
            if migration == [3; 16] && export_digest == [5; 32] && chunk == b"chunk bytes"
    ));
    assert_eq!(
        event(completed(
            11,
            Completion::Migration(MigrationAnswer {
                mismatches: Vec::new(),
                outcome: MigrationOutcome::Done,
                status: Some(Status {
                    export: Some(phi_store::migration::ExportProgress {
                        staged: vec![0, 2],
                        complete: false,
                    }),
                    ..legacy(Attempt {
                        stage: Stage::Sealed,
                        export_digest: Some([5; 32]),
                        ..quiescing.clone()
                    })
                }),
            })
        )),
        reference("event_completed_migration_sealed")
    );
    assert_eq!(
        event(completed(
            12,
            Completion::Migration(MigrationAnswer {
                mismatches: Vec::new(),
                outcome: MigrationOutcome::InvalidExport(phi_core::legacy_export::Invalid::Secret),
                status: Some(legacy(quiescing.clone())),
            })
        )),
        reference("event_completed_migration_invalid_export")
    );
    // ABI 1.55 (M6-3): the build step, a building status and a refused one.
    assert!(matches!(
        submission(&reference("submission_migration_build_target")),
        Ok(Work::Migration(MigrationWork::BuildTarget { migration, export_digest }))
            if migration == [3; 16] && export_digest == [5; 32]
    ));
    let sealed = Attempt {
        stage: Stage::Sealed,
        export_digest: Some([5; 32]),
        ..quiescing.clone()
    };
    assert_eq!(
        event(completed(
            13,
            Completion::Migration(MigrationAnswer {
                mismatches: Vec::new(),
                outcome: MigrationOutcome::Done,
                status: Some(Status {
                    build: Some(phi_store::migration::BuildProgress {
                        target: [9; 16],
                        complete: true,
                    }),
                    ..legacy(Attempt {
                        stage: Stage::Building,
                        target_uuid: Some([9; 16]),
                        ..sealed.clone()
                    })
                }),
            })
        )),
        reference("event_completed_migration_building")
    );
    assert_eq!(
        event(completed(
            14,
            Completion::Migration(MigrationAnswer {
                mismatches: Vec::new(),
                outcome: MigrationOutcome::Done,
                status: Some(legacy(Attempt {
                    stage: Stage::Blocked,
                    prior_stage: Some(Stage::Sealed),
                    blocked: Some(BlockedReason::Refused),
                    refusals: vec![
                        (phi_store::migration::RefusalClass::DanglingReference, 2),
                        (phi_store::migration::RefusalClass::Unplaced, 1),
                    ],
                    ..sealed.clone()
                })),
            })
        )),
        reference("event_completed_migration_refused_build")
    );
    assert_eq!(
        event(completed(
            15,
            Completion::Migration(MigrationAnswer {
                mismatches: Vec::new(),
                outcome: MigrationOutcome::Refused(JournalRefusal::ExportIncomplete),
                status: None,
            })
        )),
        reference("event_completed_migration_export_incomplete")
    );
    assert_eq!(
        migration_answer(&MigrationAnswer {
            mismatches: Vec::new(),
            outcome: MigrationOutcome::TargetFailed,
            status: None,
        })
        .outcome,
        pb::MigrationOutcome::TargetFailed
    );
    // Every refusal class has its own code.
    let codes: std::collections::BTreeSet<_> = phi_store::migration::RefusalClass::ALL
        .into_iter()
        .map(|class| refusal_class(class) as i32)
        .collect();
    assert_eq!(codes.len(), 11);
    assert!(!codes.contains(&(pb::MigrationRefusalClass::Unspecified as i32)));
    // ABI 1.69: the detail of a refused build crosses with its class, reason,
    // record kind and count, in the order the core gives it.
    {
        use phi_store::migration::{RefusalDetail, RefusalReason, RefusedRecordKind};
        let detail = |reason, record| RefusalDetail {
            reason,
            record,
            count: 1,
        };
        assert_eq!(
            event(completed(
                14,
                Completion::Migration(MigrationAnswer {
                    mismatches: Vec::new(),
                    outcome: MigrationOutcome::Done,
                    status: Some(legacy(Attempt {
                        stage: Stage::Blocked,
                        prior_stage: Some(Stage::Sealed),
                        blocked: Some(BlockedReason::Refused),
                        refusals: vec![
                            (phi_store::migration::RefusalClass::DanglingReference, 2),
                            (phi_store::migration::RefusalClass::Unplaced, 1),
                        ],
                        refusal_detail: vec![
                            detail(
                                RefusalReason::TabParentDangling,
                                RefusedRecordKind::Bookmark
                            ),
                            detail(
                                RefusalReason::SplitPartnerMissing,
                                RefusedRecordKind::PinnedTab,
                            ),
                            detail(RefusalReason::BookmarkUnrooted, RefusedRecordKind::Folder),
                        ],
                        ..sealed.clone()
                    })),
                })
            )),
            reference("event_completed_migration_refused_build_detail")
        );
        // Every reason and record kind has the schema's value of its own
        // number and name, and its class is the schema's class.
        for reason in RefusalReason::ALL.iter().copied() {
            let converted = refusal_reason(reason);
            assert_eq!(converted as i64, reason.code(), "{reason:?}");
            assert_eq!(format!("{converted:?}"), format!("{reason:?}"));
            assert_eq!(
                format!("{:?}", refusal_class(reason.class())),
                format!("{:?}", reason.class())
            );
        }
        assert_eq!(
            RefusalReason::ALL.len() as u64,
            (1..)
                .take_while(|n| pb::MigrationRefusalReason::from_number(*n).is_some())
                .count() as u64
        );
        for kind in RefusedRecordKind::ALL {
            let converted = refused_record_kind(kind);
            assert_eq!(converted as i64, kind.code(), "{kind:?}");
            assert_eq!(format!("{converted:?}"), format!("{kind:?}"));
        }
        assert_eq!(pb::MigrationRecordKind::from_number(12), None);
    }
    // ABI 1.70: the dispositions of a build cross with their reason, record
    // kind, action and count, in the order the core gives them.
    {
        use phi_core::legacy_normalize::{Action, Disposition};
        use phi_store::migration::{RefusalReason, RefusedRecordKind};
        let disposition = |reason, record, action, count| Disposition {
            reason,
            record,
            action,
            count,
        };
        assert_eq!(
            event(completed(
                13,
                Completion::Migration(MigrationAnswer {
                    mismatches: Vec::new(),
                    outcome: MigrationOutcome::Done,
                    status: Some(Status {
                        build: Some(phi_store::migration::BuildProgress {
                            target: [9; 16],
                            complete: true,
                        }),
                        ..legacy(Attempt {
                            stage: Stage::Building,
                            target_uuid: Some([9; 16]),
                            dispositions: vec![
                                disposition(
                                    RefusalReason::TabParentDangling,
                                    RefusedRecordKind::Bookmark,
                                    Action::Repaired,
                                    2,
                                ),
                                disposition(
                                    RefusalReason::RuleSpaceMissing,
                                    RefusedRecordKind::UrlRule,
                                    Action::DroppedAlthoughShown,
                                    1,
                                ),
                                disposition(
                                    RefusalReason::SplitMembersInconsistent,
                                    RefusedRecordKind::PinnedTab,
                                    Action::Repaired,
                                    3,
                                ),
                            ],
                            ..sealed.clone()
                        })
                    }),
                })
            )),
            reference("event_completed_migration_build_dispositions")
        );
        // Every action has the schema's value of its own number and name.
        for action in Action::ALL {
            let converted =
                pb::MigrationDispositionAction::from_number(action.code() as u64).unwrap();
            assert_eq!(format!("{converted:?}"), format!("{action:?}"));
        }
        assert_eq!(pb::MigrationDispositionAction::from_number(6), None);
    }
    // ABI 1.70: the comparison of what is shown crosses with its surfaces and
    // kinds, and a comparison without a difference is not an absent one.
    {
        use phi_core::legacy_shown::{Kind, Shown, Space, Surface, compare};
        let none = Shown::default();
        let one = Shown {
            spaces: vec![Space::default()],
            ..Shown::default()
        };
        for (shown, expected) in [
            (None, None),
            (Some(compare(&none, &none)), Some(Vec::new())),
            (
                Some(compare(&none, &one)),
                Some(vec![pb::MigrationShownDifference {
                    surface: pb::MigrationShownSurface::Space,
                    kind: pb::MigrationShownDifferenceKind::Extra,
                    count: 1,
                }]),
            ),
        ] {
            let status = migration_status(&legacy(Attempt {
                stage: Stage::Verified,
                shown: shown.map(Box::new),
                ..sealed.clone()
            }));
            assert_eq!(
                status
                    .attempt
                    .unwrap()
                    .shown_comparison
                    .map(|c| c.differences),
                expected
            );
        }
        for surface in Surface::ALL {
            let converted = pb::MigrationShownSurface::from_number(surface.code()).unwrap();
            assert_eq!(format!("{converted:?}"), format!("{surface:?}"));
        }
        for kind in Kind::ALL {
            let converted = pb::MigrationShownDifferenceKind::from_number(kind.code()).unwrap();
            assert_eq!(format!("{converted:?}"), format!("{kind:?}"));
        }
    }
    // ABI 1.56 (M6-5): verification and activation.
    assert!(matches!(
        submission(&reference("submission_migration_verify_target")),
        Ok(Work::Migration(MigrationWork::VerifyTarget { migration, export_digest }))
            if migration == [3; 16] && export_digest == [5; 32]
    ));
    assert!(matches!(
        submission(&reference("submission_migration_activate_target")),
        Ok(Work::Migration(MigrationWork::ActivateTarget { migration, verification_digest }))
            if migration == [3; 16] && verification_digest == [6; 32]
    ));
    let verified = |stage| Attempt {
        stage,
        target_uuid: Some([9; 16]),
        verification_digest: Some([6; 32]),
        ..sealed.clone()
    };
    assert_eq!(
        event(completed(
            16,
            Completion::Migration(MigrationAnswer {
                mismatches: Vec::new(),
                outcome: MigrationOutcome::Done,
                status: Some(legacy(verified(Stage::Verified))),
            })
        )),
        reference("event_completed_migration_verified")
    );
    assert_eq!(
        event(completed(
            17,
            Completion::Migration(MigrationAnswer {
                mismatches: Vec::new(),
                outcome: MigrationOutcome::Done,
                status: Some(Status {
                    authority: Some(AuthorityKind::Core),
                    ..legacy(verified(Stage::Retained))
                }),
            })
        )),
        reference("event_completed_migration_retained")
    );
    assert_eq!(
        event(completed(
            18,
            Completion::Migration(MigrationAnswer {
                mismatches: vec![
                    phi_core::legacy_verify::Mismatch {
                        entity: "TabDataModel".into(),
                        property: "title".into(),
                        count: 1,
                    },
                    phi_core::legacy_verify::Mismatch {
                        entity: "tab_rows".into(),
                        property: "content_stamp".into(),
                        count: 2,
                    },
                ],
                outcome: MigrationOutcome::VerificationFailed,
                status: None,
            })
        )),
        reference("event_completed_migration_verification_failed")
    );
    assert_eq!(
        event(completed(
            19,
            Completion::Migration(MigrationAnswer {
                mismatches: Vec::new(),
                outcome: MigrationOutcome::TargetNotMountable(
                    phi_store::migration::MountRefusal::InvalidData
                ),
                status: None,
            })
        )),
        reference("event_completed_migration_not_mountable")
    );
    for (refusal, code) in [
        (
            JournalRefusal::BuildIncomplete,
            pb::MigrationOutcome::BuildIncomplete,
        ),
        (
            JournalRefusal::VerificationMismatch,
            pb::MigrationOutcome::VerificationMismatch,
        ),
    ] {
        assert_eq!(
            migration_answer(&MigrationAnswer {
                mismatches: Vec::new(),
                outcome: MigrationOutcome::Refused(refusal),
                status: None,
            })
            .outcome,
            code
        );
    }
    // A chunk's export digest is 32 bytes.
    let short_digest = pb::Submission {
        work: Some(pb::SubmissionWork::Migration(Box::new(
            pb::MigrationRequest {
                step: Some(pb::MigrationRequestStep::ImportChunk(Box::new(
                    pb::ImportChunk {
                        migration: vec![3; 16],
                        export_digest: vec![5; 31],
                        index: 0,
                        chunk: Vec::new(),
                    },
                ))),
            },
        ))),
    }
    .encode();
    assert!(matches!(submission(&short_digest), Err(Refusal::Invalid)));
    assert_eq!(
        event(Event::Mount(MountStatus::Unavailable(
            MountError::MigrationRequired(Some(Box::new(legacy(quiescing))))
        ))),
        reference("event_mount_unavailable_migration")
    );
    // Every refusal has its own code; a session that cannot read control
    // names the control.
    let outcome = |refusal| {
        migration_answer(&MigrationAnswer {
            mismatches: Vec::new(),
            outcome: MigrationOutcome::Refused(refusal),
            status: None,
        })
        .outcome
    };
    assert_eq!(
        outcome(JournalRefusal::EmptyAccount),
        pb::MigrationOutcome::EmptyAccount
    );
    assert_eq!(
        outcome(JournalRefusal::AlreadyCore),
        pb::MigrationOutcome::AlreadyCore
    );
    assert_eq!(
        outcome(JournalRefusal::AttemptInProgress),
        pb::MigrationOutcome::AttemptInProgress
    );
    assert_eq!(outcome(JournalRefusal::Stale), pb::MigrationOutcome::Stale);
    assert_eq!(
        outcome(JournalRefusal::ExportMismatch),
        pb::MigrationOutcome::ExportMismatch
    );
    assert_eq!(
        outcome(JournalRefusal::WrongStage),
        pb::MigrationOutcome::WrongStage
    );
    let corrupt = migration_answer(&MigrationAnswer {
        mismatches: Vec::new(),
        outcome: MigrationOutcome::StagingCorrupt,
        status: None,
    });
    assert_eq!(
        (corrupt.outcome, corrupt.problem),
        (
            pb::MigrationOutcome::StagingCorrupt,
            pb::LegacyExportProblem::Unspecified
        )
    );
    assert_eq!(
        mount_error(&MountError::Migration(JournalError::Control(
            phi_store::control::Error::AccountMismatch
        )))
        .failure,
        pb::MountFailure::Control
    );
}

#[test]
fn the_join_by_approval_uses_the_reference_messages() {
    use crate::{JoinApproval, JoinCancellation, SetupStage, SetupState};
    let store = StoreId::from_bytes([2; 16]);
    match submission(&reference("submission_join_by_approval")).unwrap() {
        Work::JoinByApproval {
            store: named,
            name,
            platform,
        } => {
            assert_eq!(named, store);
            assert_eq!(name, "Büro Mac");
            assert_eq!(platform, "macos");
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        submission(&reference("submission_check_join_approval")).unwrap(),
        Work::CheckJoinApproval { store: named } if named == store
    ));
    // Neither plans an identity nor takes a secret.
    for name in [
        "submission_join_by_approval",
        "submission_check_join_approval",
    ] {
        assert_eq!(
            planned_ids(&reference(name)),
            Err(Refusal::Invalid),
            "{name}"
        );
        assert!(
            matches!(
                secret_submission(&reference(name), b"code"),
                Err(Refusal::Invalid)
            ),
            "{name}"
        );
    }
    let waiting = |expires_ms| JoinApproval::Waiting {
        code: "K7QP-3M2A".into(),
        expires_ms,
    };
    assert_eq!(
        event(completed(
            159,
            Completion::JoinApproval(waiting(Some(1_796_379_972_345)))
        )),
        reference("event_completed_join_approval_waiting")
    );
    assert_eq!(
        event(completed(160, Completion::JoinApproval(waiting(None)))),
        reference("event_completed_join_approval_waiting_expiry_unknown")
    );
    for (name, outcome) in [
        ("approved", JoinApproval::Approved),
        ("denied", JoinApproval::Denied),
        ("expired", JoinApproval::Expired),
        ("cancelled", JoinApproval::Cancelled),
        ("too_many_pending", JoinApproval::TooManyPending),
        ("not_joinable", JoinApproval::NotJoinable),
        ("not_signed_in", JoinApproval::NotSignedIn),
        ("unavailable", JoinApproval::Unavailable),
        ("device_key_missing", JoinApproval::DeviceKeyMissing),
        ("device_key_unavailable", JoinApproval::DeviceKeyUnavailable),
        ("device_key_changed", JoinApproval::DeviceKeyChanged),
        ("busy", JoinApproval::Busy),
        ("nothing_staged", JoinApproval::NothingStaged),
        ("refused", JoinApproval::Refused),
    ] {
        assert_eq!(
            event(completed(163, Completion::JoinApproval(outcome))),
            reference(&format!("event_completed_join_approval_{name}")),
            "{name}"
        );
    }
    let awaiting = SetupState {
        stage: SetupStage::AwaitingApproval,
        busy: false,
        review_waits: false,
        verification_code: Some("K7QP-3M2A".into()),
    };
    assert_eq!(
        event(completed(161, Completion::SetupState(awaiting))),
        reference("event_completed_setup_state_awaiting_approval")
    );
    assert_eq!(
        event(completed(
            162,
            Completion::JoinCancellation(JoinCancellation::Unavailable)
        )),
        reference("event_completed_join_cancellation_unavailable")
    );
}

#[test]
fn the_approval_of_another_device_uses_the_reference_messages() {
    use crate::{JoinRequestDecision, JoinRequests, PendingJoinRequest, StartOverRequest};
    let store = StoreId::from_bytes([2; 16]);
    assert!(matches!(
        submission(&reference("submission_list_join_requests")).unwrap(),
        Work::ListJoinRequests { store: named } if named == store
    ));
    match submission(&reference("submission_approve_join_request")).unwrap() {
        Work::ApproveJoinRequest {
            store: named,
            request_id,
            code,
        } => {
            assert_eq!(named, store);
            assert_eq!(request_id, "5b0c7e1e-3f9a-4c1d-8e2b-6a7d9c0f1e23");
            assert_eq!(code, "K7QP-3M2A");
        }
        other => panic!("{other:?}"),
    }
    match submission(&reference("submission_deny_join_request")).unwrap() {
        Work::DenyJoinRequest {
            store: named,
            request_id,
        } => {
            assert_eq!(named, store);
            assert_eq!(request_id, "5b0c7e1e-3f9a-4c1d-8e2b-6a7d9c0f1e23");
        }
        other => panic!("{other:?}"),
    }
    for name in [
        "submission_list_join_requests",
        "submission_approve_join_request",
        "submission_deny_join_request",
    ] {
        assert_eq!(
            planned_ids(&reference(name)),
            Err(Refusal::Invalid),
            "{name}"
        );
        assert!(
            matches!(
                secret_submission(&reference(name), b"code"),
                Err(Refusal::Invalid)
            ),
            "{name}"
        );
    }
    let listed = JoinRequests::Listed {
        requests: vec![
            PendingJoinRequest {
                request_id: "5b0c7e1e-3f9a-4c1d-8e2b-6a7d9c0f1e23".into(),
                name: "Büro Mac".into(),
                platform: "macos".into(),
                verification_code: "K7QP-3M2A".into(),
                created_ms: 1_796_379_072_345,
                expires_ms: 1_796_379_972_345,
            },
            PendingJoinRequest {
                request_id: "second".into(),
                name: "Windows PC".into(),
                platform: "windows".into(),
                verification_code: "0123-4567".into(),
                created_ms: 1_796_379_000_000,
                expires_ms: 1_796_551_872_000,
            },
        ],
        start_over: None,
    };
    assert_eq!(
        event(completed(164, Completion::JoinRequests(listed))),
        reference("event_completed_join_requests_listed")
    );
    // ABI 1.61: the account's pending request to start over beside them.
    let start_over = JoinRequests::Listed {
        requests: Vec::new(),
        start_over: Some(StartOverRequest {
            join_request_id: "8f1e2d3c-4b5a-4968-8776-655443322110".into(),
            name: "Büro Mac".into(),
            platform: "macos".into(),
            verification_code: "K7QP-3M2A".into(),
            created_ms: 1_796_379_072_345,
            execute_after_ms: 1_796_551_872_345,
            approvable: true,
        }),
    };
    assert_eq!(
        event(completed(164, Completion::JoinRequests(start_over))),
        reference("event_completed_join_requests_listed_start_over")
    );
    for (name, answer) in [
        (
            "listed_empty",
            JoinRequests::Listed {
                requests: Vec::new(),
                start_over: None,
            },
        ),
        ("not_signed_in", JoinRequests::NotSignedIn),
        ("unavailable", JoinRequests::Unavailable),
        ("busy", JoinRequests::Busy),
    ] {
        assert_eq!(
            event(completed(165, Completion::JoinRequests(answer))),
            reference(&format!("event_completed_join_requests_{name}")),
            "{name}"
        );
    }
    for (name, decision) in [
        ("approved", JoinRequestDecision::Approved),
        ("denied", JoinRequestDecision::Denied),
        (
            "declined_start_over",
            JoinRequestDecision::DeclinedStartOver,
        ),
        ("already_resolved", JoinRequestDecision::AlreadyResolved),
        ("expired", JoinRequestDecision::Expired),
        ("changed", JoinRequestDecision::Changed),
        ("not_ready", JoinRequestDecision::NotReady),
        ("not_enrolled", JoinRequestDecision::NotEnrolled),
        ("not_signed_in", JoinRequestDecision::NotSignedIn),
        ("unavailable", JoinRequestDecision::Unavailable),
        ("busy", JoinRequestDecision::Busy),
    ] {
        assert_eq!(
            event(completed(166, Completion::JoinRequestDecision(decision))),
            reference(&format!("event_completed_join_request_decision_{name}")),
            "{name}"
        );
    }
}

/// ABI 1.62: the notice that a request to start over may be new or have
/// ended is an empty, replaceable event.
#[test]
fn the_notice_of_a_request_to_start_over_is_an_empty_event() {
    assert_eq!(
        event(Event::StartOverNotice),
        reference("event_start_over_notice")
    );
}

/// ABI 1.63: the answers of a name check and of a name comparison carry the
/// host's device-only mark of each listed Profile into the core.
#[test]
fn the_name_answers_carry_the_device_only_mark() {
    for name in [
        "effect_completion_profile_names",
        "effect_completion_profile_names_compared",
    ] {
        let mut completion = pb::EffectCompletion::decode(&reference(name)).unwrap();
        let listed = match &mut completion.result {
            Some(pb::EffectCompletionResult::ProfileNames(checked)) => match &mut checked.kind {
                Some(pb::ProfileNamesCheckedKind::Checked(answers)) => &mut answers.profiles,
                other => panic!("{other:?}"),
            },
            Some(pb::EffectCompletionResult::ProfileNamesCompared(compared)) => {
                match &mut compared.kind {
                    Some(pb::ProfileNamesComparedKind::Compared(comparison)) => {
                        &mut comparison.profiles
                    }
                    other => panic!("{other:?}"),
                }
            }
            other => panic!("{other:?}"),
        };
        listed[0].device_only = true;
        let native = match effect_completion(&completion.encode()).unwrap().1 {
            EffectResult::ProfileNames(Some(names)) => names.native,
            EffectResult::ProfileNamesCompared(Some(compared)) => compared.native,
            other => panic!("{other:?}"),
        };
        assert!(native[0].device_only, "{name}");
        assert!(native[1..].iter().all(|p| !p.device_only), "{name}");
    }
}

/// The third answer to the device-key effects (ABI 1.67) and the answers
/// that only it brings: the request to start over and the reduced status,
/// whose other values no table above converts, against protoc's bytes. The
/// two answers are distinct on the wire and in the runtime.
#[test]
fn the_unavailable_device_key_converts_to_its_own_reference_bytes() {
    assert_eq!(
        event(completed(
            177,
            Completion::StartOver(crate::StartOverState::DeviceKeyUnavailable)
        )),
        reference("event_completed_start_over_device_key_unavailable")
    );
    assert_eq!(
        event(completed(
            177,
            Completion::StartOver(crate::StartOverState::DeviceKeyMissing)
        )),
        reference("event_completed_start_over_device_key_missing")
    );
    assert_eq!(
        event(Event::SyncReport(crate::SyncReport {
            last_success_ms: Some(1_700_000_000_000),
            round_running: false,
            problem: Some(crate::SyncProblem::DeviceKeyUnavailable),
            failed_rounds: 0,
            setup_required: false,
        })),
        reference("event_sync_report_device_key_unavailable")
    );
    assert_ne!(
        reference("effect_completion_device_key_unavailable"),
        reference("effect_completion_device_key_missing")
    );
    assert_ne!(
        effect_completion(&reference("effect_completion_device_key_unavailable")),
        effect_completion(&reference("effect_completion_device_key_missing"))
    );
}

/// The transfer of a guest's data (ABI 1.73): the works, every answer, and
/// the two store errors of the feature. Every reason, kind and fate has its
/// own value; the matches of the conversion have no fallback.
#[test]
fn the_guest_transfer_uses_the_reference_messages() {
    use guest_transfer::{Count, Fate, GuestStore, Kind, Mapping, Refusal as Store, Report};
    use phi_core::pins::Owner;

    match submission(&reference("submission_transfer_guest")).unwrap() {
        Work::TransferGuest { store, transfer } => {
            assert_eq!(store, StoreId::from_bytes([2; 16]));
            assert_eq!(
                *transfer,
                guest_transfer::Transfer {
                    id: operation(1),
                    guest: GuestStore {
                        identity: Identity::new("local".into(), "guest".into()).unwrap(),
                        path: "/accounts/guest/data.sqlite".into(),
                    },
                    folder_title: "Imported café".into(),
                }
            );
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        submission(&reference("submission_guest_transfer_status")).unwrap(),
        Work::GuestTransferStatus { store, transfer }
            if store == StoreId::from_bytes([2; 16]) && transfer == operation(1)
    ));
    assert!(matches!(
        submission(&reference("submission_read_guest_transfer_mappings")).unwrap(),
        Work::GuestTransferMappings { store, transfer, offset: 300, limit: 200 }
            if store == StoreId::from_bytes([2; 16]) && transfer == operation(1)
    ));
    assert!(matches!(
        submission(&reference("submission_finish_guest_transfer")).unwrap(),
        Work::FinishGuestTransfer { store, transfer }
            if store == StoreId::from_bytes([2; 16]) && transfer == operation(1)
    ));

    // What no transfer can name is refused before the mailbox.
    let refused =
        |work: pb::SubmissionWork| submission(&pb::Submission { work: Some(work) }.encode()).err();
    let transfer = |change: &dyn Fn(&mut pb::TransferGuest)| {
        let mut message = pb::TransferGuest {
            store: vec![2; 16],
            transfer: vec![1; 16],
            guest: Some(pb::GuestStore {
                backend_identity: "local".into(),
                account_storage_id: "guest".into(),
                control_directory: "/accounts/guest".into(),
                data_file: "data.sqlite".into(),
            }),
            folder_title: "Guest".into(),
        };
        change(&mut message);
        refused(pb::SubmissionWork::TransferGuest(Box::new(message)))
    };
    assert_eq!(transfer(&|_| {}), None);
    let invalid = Some(Refusal::Invalid);
    assert_eq!(transfer(&|m| m.store.clear()), invalid);
    assert_eq!(transfer(&|m| m.transfer = vec![1; 15]), invalid);
    assert_eq!(transfer(&|m| m.folder_title.clear()), invalid);
    assert_eq!(transfer(&|m| m.guest = None), invalid);
    let guest =
        |change: &dyn Fn(&mut pb::GuestStore)| transfer(&|m| change(m.guest.as_mut().unwrap()));
    assert_eq!(guest(&|g| g.backend_identity.clear()), invalid);
    assert_eq!(guest(&|g| g.account_storage_id.clear()), invalid);
    assert_eq!(guest(&|g| g.control_directory = "guest".into()), invalid);
    for name in ["", ".", "..", "a/b", "/data.sqlite", "data.sqlite/"] {
        assert_eq!(guest(&|g| g.data_file = name.into()), invalid, "{name}");
    }
    for (store, transfer) in [(vec![], vec![1; 16]), (vec![2; 16], vec![])] {
        for work in [
            pb::SubmissionWork::GuestTransferStatus(Box::new(pb::GuestTransferStatus {
                store: store.clone(),
                transfer: transfer.clone(),
            })),
            pb::SubmissionWork::ReadGuestTransferMappings(Box::new(
                pb::ReadGuestTransferMappings {
                    store: store.clone(),
                    transfer: transfer.clone(),
                    offset: 0,
                    limit: 0,
                },
            )),
            pb::SubmissionWork::FinishGuestTransfer(Box::new(pb::FinishGuestTransfer {
                store: store.clone(),
                transfer: transfer.clone(),
            })),
        ] {
            assert_eq!(refused(work), invalid);
        }
    }

    // The answers.
    let count = |kind, fate, rows| Count { kind, fate, rows };
    let committed = Report {
        transfer: operation(1),
        guest: StoreId::from_bytes([3; 16]),
        moved: true,
        finished: false,
        counts: vec![
            count(Kind::Space, Fate::Moved, 2),
            count(Kind::Space, Fate::Merged, 1),
            count(Kind::Folder, Fate::NotShown, 4),
            count(Kind::Bookmark, Fate::ProfileUnavailable, 5),
            count(Kind::Pin, Fate::DeviceOnly, 6),
            count(Kind::Rule, Fate::SpaceMissing, 300),
        ],
        mappings: 1000,
    };
    let tab = |id: &str| LocalTabId::new(id.into()).unwrap();
    let space = |id: &str| LocalSpaceId::new(id.into()).unwrap();
    let profile = LocalProfileId::new("Default".into()).unwrap();
    let pin = |to: &str, owner, merged, dormant, panes| Mapping::Pin {
        from: tab("pin-a"),
        to: tab(to),
        owner,
        merged,
        dormant,
        panes,
    };
    for (name, ticket, completion) in [
        (
            "event_completed_guest_transferred_committed",
            600,
            Completion::GuestTransferred(GuestTransferred::Committed(committed.clone())),
        ),
        (
            "event_completed_guest_transferred_already",
            601,
            Completion::GuestTransferred(GuestTransferred::AlreadyTransferred(Report {
                transfer: operation(4),
                finished: true,
                counts: vec![count(Kind::Space, Fate::Moved, 2)],
                mappings: 0,
                ..committed.clone()
            })),
        ),
        (
            "event_completed_guest_transferred_nothing",
            602,
            Completion::GuestTransferred(GuestTransferred::NothingToTransfer(Report {
                moved: false,
                counts: vec![count(Kind::Space, Fate::Merged, 1)],
                mappings: 2,
                ..committed.clone()
            })),
        ),
        (
            "event_completed_guest_transferred_refused",
            603,
            Completion::GuestTransferred(GuestTransferred::Refused(GuestRefusal::Store(
                Store::TargetScopeChangePending,
            ))),
        ),
        (
            "event_completed_guest_transfer_state_committed",
            604,
            Completion::GuestTransferState(Some(Report {
                counts: vec![count(Kind::Space, Fate::Moved, 2)],
                mappings: 7,
                ..committed
            })),
        ),
        (
            "event_completed_guest_transfer_state_none",
            605,
            Completion::GuestTransferState(None),
        ),
        (
            "event_completed_guest_transfer_mappings",
            606,
            Completion::GuestTransferMappings(crate::GuestMappings {
                found: true,
                offset: 300,
                total: 1000,
                mappings: vec![
                    Mapping::Profile {
                        from: profile.clone(),
                        to: profile.clone(),
                    },
                    Mapping::Space {
                        from: space("space-a"),
                        to: space("space-b"),
                    },
                    Mapping::Bookmark {
                        from: tab("tab-a"),
                        to: tab("tab-b"),
                    },
                    pin("pin-b", Owner::App, true, false, vec![]),
                    pin(
                        "pin-c",
                        Owner::Profile(profile.clone()),
                        false,
                        true,
                        vec![],
                    ),
                    pin(
                        "pin-d",
                        Owner::Space {
                            profile,
                            space: SpaceRef::Space(space("space-b")),
                        },
                        false,
                        false,
                        vec![tab("pin-d"), tab("pin-e")],
                    ),
                ],
            }),
        ),
        (
            "event_completed_guest_transfer_mappings_unknown",
            607,
            Completion::GuestTransferMappings(crate::GuestMappings {
                found: false,
                offset: 5,
                total: 0,
                mappings: vec![],
            }),
        ),
        (
            "event_completed_guest_transfer_finished_retired",
            608,
            Completion::GuestTransferFinished(GuestTransferFinish::Retired),
        ),
        (
            "event_completed_guest_transfer_finished_source_changed",
            609,
            Completion::GuestTransferFinished(GuestTransferFinish::SourceChanged),
        ),
        (
            "event_completed_guest_transfer_finished_unknown",
            610,
            Completion::GuestTransferFinished(GuestTransferFinish::Unknown),
        ),
        (
            "event_completed_guest_transfer_finished_refused",
            611,
            Completion::GuestTransferFinished(GuestTransferFinish::Refused(GuestRefusal::Store(
                Store::GuestBusy,
            ))),
        ),
        (
            "event_completed_failed_guest_transfer_rejected",
            612,
            Completion::Failed(data::Error::GuestTransferRejected(
                Rejection::PinIdentityRepairRequired(operation(5)),
            )),
        ),
    ] {
        assert_eq!(
            event(completed(ticket, completion)),
            reference(name),
            "{name}"
        );
    }
    assert_eq!(
        event(Event::Mount(MountStatus::Unavailable(MountError::Store(
            data::Error::GuestRetired
        )))),
        reference("event_mount_unavailable_guest_retired")
    );

    // Every reason, of a transfer and of a finish.
    use pb::GuestTransferRefusal as R;
    for (refusal, expected) in [
        (GuestRefusal::Store(Store::GuestBusy), R::GuestBusy),
        (
            GuestRefusal::Store(Store::GuestUnreadable),
            R::GuestUnreadable,
        ),
        (GuestRefusal::Store(Store::GuestNewer), R::GuestNewer),
        (GuestRefusal::Store(Store::GuestRetired), R::GuestRetired),
        (
            GuestRefusal::Store(Store::TargetNotReady),
            R::TargetNotReady,
        ),
        (
            GuestRefusal::Store(Store::TargetScopeChangePending),
            R::TargetScopeChangePending,
        ),
        (
            GuestRefusal::Store(Store::SourceChangedAfterTransfer),
            R::SourceChangedAfterTransfer,
        ),
        (GuestRefusal::Store(Store::TooLarge), R::TooLarge),
        (GuestRefusal::TargetIsGuest, R::TargetIsGuest),
        (GuestRefusal::GuestIsTarget, R::GuestIsTarget),
        (GuestRefusal::MigrationSession, R::MigrationSession),
    ] {
        assert_eq!(
            guest_transferred(GuestTransferred::Refused(refusal)),
            pb::GuestTransferred {
                outcome: pb::GuestTransferOutcome::Refused,
                refusal: expected,
                report: None,
            }
        );
        assert_eq!(
            guest_finished(GuestTransferFinish::Refused(refusal)),
            pb::GuestTransferFinished {
                outcome: pb::GuestTransferFinish::Refused,
                refusal: expected,
            }
        );
    }
    // The rejection of the rows a transfer planned keeps its reason.
    assert_eq!(
        store_error(&data::Error::GuestTransferRejected(Rejection::InvalidState)).code,
        pb::StoreErrorCode::GuestTransferRejected
    );
}
