//! The generated types against reference bytes that the pinned protoc wrote.
//! The `.bin` files are never produced by this codec.
use super::{
    schema::*,
    wire::Enumeration,
    wire::{DecodeError, Double, MAX_MESSAGE_BYTES, Message},
};
use std::{collections::BTreeSet, fmt::Debug, fs, path::PathBuf};

fn directory() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../compatibility/host/v1")
}

struct Cases(BTreeSet<String>);
impl Cases {
    /// Decoding the reference bytes gives `expected`, and encoding `expected`
    /// gives exactly the reference bytes.
    fn check<T: Message + PartialEq + Debug>(&mut self, name: &str, expected: T) {
        let bytes = fs::read(directory().join(format!("{name}.bin"))).unwrap();
        assert_eq!(T::decode(&bytes).unwrap(), expected, "{name}: decode");
        assert_eq!(expected.encode(), bytes, "{name}: encode");
        assert!(self.0.insert(name.to_owned()), "{name} listed twice");
    }
}

fn id(byte: u8) -> Vec<u8> {
    vec![byte; 16]
}
fn empty() -> Box<Empty> {
    Box::default()
}
/// A command of store 2 under an operation of sixteen equal bytes.
fn command(operation: u8, expected_revision: Option<i64>, kind: CommandKind) -> Submission {
    Submission {
        work: Some(SubmissionWork::Execute(Box::new(ExecuteCommand {
            operation: id(operation),
            store: id(2),
            expected_revision,
            command: Some(Command { kind: Some(kind) }),
        }))),
    }
}
fn event(kind: EventKind) -> Event {
    Event { kind: Some(kind) }
}
fn completed(ticket: u64, result: CompletedResult) -> Event {
    event(EventKind::Completed(Box::new(Completed {
        ticket,
        result: Some(result),
    })))
}
fn outcome(revision: i64, kind: OutcomeKind) -> CompletedResult {
    CompletedResult::Outcome(Box::new(Outcome {
        revision,
        kind: Some(kind),
    }))
}
fn execute(operation: u8, store: u8, expected_revision: Option<i64>, space: &str) -> Submission {
    Submission {
        work: Some(SubmissionWork::Execute(Box::new(ExecuteCommand {
            operation: id(operation),
            store: id(store),
            expected_revision,
            command: Some(Command {
                kind: Some(CommandKind::SetDefaultSpace(Box::new(SetDefaultSpace {
                    space: space.into(),
                }))),
            }),
        }))),
    }
}
fn failure(code: StoreErrorCode, incomplete: Incomplete) -> StoreError {
    StoreError {
        code,
        incomplete,
        rejection: None,
    }
}

#[test]
fn every_reference_case_decodes_and_encodes_to_the_reference_bytes() {
    let mut cases = Cases(BTreeSet::new());
    cases.check(
        "core_info",
        CoreInfo {
            abi_major: 1,
            abi_minor: 74,
            core_version: "0.10.0".into(),
            host_schema: 1,
            data_schema: 13,
            max_message_bytes: 16_777_216,
        },
    );
    cases.check(
        "open_request",
        OpenRequest {
            backend_identity: "https://sync.example".into(),
            account_storage_id: "café-account".into(),
            control_directory: "/private/accounts/café".into(),
            data_file: "data.sqlite".into(),
            no_legacy_source: true,
            migration: false,
            start_over_requests: false,
            guest: false,
        },
    );
    cases.check(
        "open_request_active",
        OpenRequest {
            backend_identity: "backend".into(),
            account_storage_id: "account".into(),
            control_directory: "/accounts/a".into(),
            data_file: "data.sqlite".into(),
            no_legacy_source: false,
            migration: false,
            start_over_requests: false,
            guest: false,
        },
    );
    // ABI 1.61: the host's service has the routes of a request to start over.
    cases.check(
        "open_request_start_over",
        OpenRequest {
            backend_identity: "backend".into(),
            account_storage_id: "account".into(),
            control_directory: "/accounts/a".into(),
            data_file: "data.sqlite".into(),
            no_legacy_source: false,
            migration: false,
            start_over_requests: true,
            guest: false,
        },
    );
    // An explicit zero revision is present on the wire; an absent one is not.
    cases.check(
        "submission_execute",
        execute(1, 2, Some(0), "default-space"),
    );
    cases.check(
        "submission_execute_unconditional",
        execute(255, 8, None, "s"),
    );
    // A repeated message keeps its order; an empty name is absent on the wire.
    cases.check(
        "submission_initialize_account",
        Submission {
            work: Some(SubmissionWork::Execute(Box::new(ExecuteCommand {
                operation: id(3),
                store: id(2),
                expected_revision: None,
                command: Some(Command {
                    kind: Some(CommandKind::InitializeAccount(Box::new(
                        InitializeAccount {
                            profiles: vec![
                                NativeProfile {
                                    id: "Default".into(),
                                    name: "Person 1".into(),
                                    device_only: false,
                                },
                                NativeProfile {
                                    id: "Profile 1".into(),
                                    name: String::new(),
                                    device_only: false,
                                },
                            ],
                            owner: "Default".into(),
                            root_title: "\u{4e66}\u{7b7e}".into(),
                            preferences: vec![],
                        },
                    ))),
                }),
            }))),
        },
    );
    // ABI 1.63: a Profile that the host keeps on this device only.
    cases.check(
        "submission_initialize_account_device_only",
        Submission {
            work: Some(SubmissionWork::Execute(Box::new(ExecuteCommand {
                operation: id(3),
                store: id(2),
                expected_revision: None,
                command: Some(Command {
                    kind: Some(CommandKind::InitializeAccount(Box::new(
                        InitializeAccount {
                            profiles: vec![
                                NativeProfile {
                                    id: "Default".into(),
                                    name: "Person 1".into(),
                                    device_only: false,
                                },
                                NativeProfile {
                                    id: "Profile 7".into(),
                                    name: "Phi Agent (reserved)".into(),
                                    device_only: true,
                                },
                            ],
                            owner: "Default".into(),
                            root_title: "\u{4e66}\u{7b7e}".into(),
                            preferences: vec![],
                        },
                    ))),
                }),
            }))),
        },
    );
    // The capture of the ordinary settings keeps the order it was listed in.
    let captured = |key: SettingKey, value: EditSettingValue| EditSetting {
        key,
        value: Some(value),
    };
    cases.check(
        "submission_initialize_account_preferences",
        Submission {
            work: Some(SubmissionWork::Execute(Box::new(ExecuteCommand {
                operation: id(59),
                store: id(2),
                expected_revision: None,
                command: Some(Command {
                    kind: Some(CommandKind::InitializeAccount(Box::new(
                        InitializeAccount {
                            profiles: vec![
                                NativeProfile {
                                    id: "Default".into(),
                                    name: "Person 1".into(),
                                    device_only: false,
                                },
                                NativeProfile {
                                    id: "Profile 1".into(),
                                    name: String::new(),
                                    device_only: false,
                                },
                            ],
                            owner: "Default".into(),
                            root_title: "\u{4e66}\u{7b7e}".into(),
                            preferences: vec![
                                captured(SettingKey::Theme, EditSettingValue::Text("ocean".into())),
                                captured(
                                    SettingKey::OpenNewTabPageOnCmdT,
                                    EditSettingValue::Boolean(true),
                                ),
                                captured(
                                    SettingKey::AlwaysShowUrlPath,
                                    EditSettingValue::Boolean(false),
                                ),
                                captured(
                                    SettingKey::AlwaysShowBookmarkBar,
                                    EditSettingValue::Boolean(false),
                                ),
                                captured(
                                    SettingKey::ShowBookmarkBarOnNewTabPage,
                                    EditSettingValue::Boolean(true),
                                ),
                                captured(
                                    SettingKey::SuppressCloseIncognitoSpaceWarning,
                                    EditSettingValue::Boolean(false),
                                ),
                                captured(
                                    SettingKey::LayoutMode,
                                    EditSettingValue::Text("comfortable".into()),
                                ),
                                captured(
                                    SettingKey::AutoPictureInPictureMode,
                                    EditSettingValue::Text("parked".into()),
                                ),
                                captured(SettingKey::Appearance, EditSettingValue::Integer(2)),
                                captured(
                                    SettingKey::SelectionTint,
                                    EditSettingValue::Boolean(true),
                                ),
                                captured(SettingKey::NewTabsAtTop, EditSettingValue::Boolean(true)),
                            ],
                        },
                    ))),
                }),
            }))),
        },
    );
    cases.check(
        "submission_receipt",
        Submission {
            work: Some(SubmissionWork::Receipt(Box::new(ReceiptQuery {
                operation: id(9),
            }))),
        },
    );
    for (name, revision) in [
        ("event_mount_ready", 300),
        ("event_mount_ready_negative", -1),
    ] {
        cases.check(
            name,
            event(EventKind::MountReady(Box::new(MountReady {
                store: id(7),
                revision,
            }))),
        );
    }
    cases.check(
        "event_mount_retrying",
        event(EventKind::MountRetrying(Box::new(MountRetrying {
            attempt: 2,
            delay_ms: 5000,
            cause: Incomplete::Deadline,
        }))),
    );
    cases.check(
        "event_mount_unavailable_store",
        event(EventKind::MountUnavailable(Box::new(MountUnavailable {
            failure: MountFailure::Store,
            store: Some(failure(
                StoreErrorCode::VerificationIncomplete,
                Incomplete::Cancelled,
            )),
            migration: None,
        }))),
    );
    cases.check(
        "event_mount_unavailable_plain",
        event(EventKind::MountUnavailable(Box::new(MountUnavailable {
            failure: MountFailure::NotActivated,
            store: None,
            migration: None,
        }))),
    );
    cases.check(
        "event_verification",
        event(EventKind::Verification(Box::new(ScanProgress {
            attempt: 1,
            stage: ScanStage::RowScanned,
            table: 6,
            rows: 123_456_789,
        }))),
    );
    cases.check(
        "event_closing",
        event(EventKind::Closing(Box::new(ScanProgress {
            attempt: 0,
            stage: ScanStage::SchemaValidated,
            table: 0,
            rows: 0,
        }))),
    );
    cases.check(
        "event_completed_rejected",
        completed(
            7,
            outcome(
                0,
                OutcomeKind::Rejected(Box::new(Rejection {
                    code: RejectionCode::PinIdentityRepairRequired,
                    repair_case: id(3),
                })),
            ),
        ),
    );
    cases.check(
        "event_completed_receipt_absent",
        completed(
            1,
            CompletedResult::Receipt(Box::new(Receipt { outcome: None })),
        ),
    );
    cases.check(
        "event_completed_receipt_changed",
        completed(
            2,
            CompletedResult::Receipt(Box::new(Receipt {
                outcome: Some(Outcome {
                    revision: 4,
                    kind: Some(OutcomeKind::Changed(empty())),
                }),
            })),
        ),
    );
    // A repeated string keeps an empty element and non-ASCII text.
    cases.check(
        "event_completed_created",
        completed(
            3,
            outcome(
                9_007_199_254_740_993,
                OutcomeKind::Created(Box::new(LocalIds {
                    ids: vec!["a".into(), String::new(), "é".into()],
                })),
            ),
        ),
    );
    cases.check(
        "event_completed_rules_created",
        completed(
            4,
            outcome(
                1,
                OutcomeKind::RulesCreated(Box::new(LocalIds { ids: vec![] })),
            ),
        ),
    );
    cases.check(
        "event_completed_space_created",
        completed(
            5,
            outcome(
                2,
                OutcomeKind::SpaceCreated(Box::new(SpaceCreated {
                    id: "space-1".into(),
                    root: "root-1".into(),
                })),
            ),
        ),
    );
    // An `optional` empty string is present; the other optional is absent.
    cases.check(
        "event_completed_pin_scope",
        completed(
            6,
            outcome(
                5,
                OutcomeKind::PinScopeRequested(Box::new(PinScopeIntent {
                    source: PinScope::Space,
                    target: PinScope::Profile,
                    generation: 3,
                    preferred_profile: Some(String::new()),
                    preferred_space: None,
                })),
            ),
        ),
    );
    cases.check(
        "event_completed_unchanged",
        completed(8, outcome(0, OutcomeKind::Unchanged(empty()))),
    );
    cases.check(
        "event_completed_repair_resolved",
        completed(9, outcome(1, OutcomeKind::PinRepairResolved(id(4)))),
    );
    // A oneof member is written even when its bytes are empty.
    cases.check(
        "event_completed_repair_decision_empty",
        completed(
            10,
            outcome(1, OutcomeKind::PinRepairDecisionRecorded(Vec::new())),
        ),
    );
    cases.check(
        "event_completed_failed",
        completed(
            11,
            CompletedResult::Failed(Box::new(failure(
                StoreErrorCode::CommitOutcomeUnknown,
                Incomplete::Unspecified,
            ))),
        ),
    );
    cases.check(
        "event_completed_cancelled",
        completed(u64::MAX, CompletedResult::Cancelled(empty())),
    );
    cases.check(
        "event_completed_interrupted",
        completed(12, CompletedResult::Interrupted(empty())),
    );
    cases.check(
        "event_completed_retired",
        completed(13, CompletedResult::Retired(empty())),
    );
    cases.check(
        "event_closed_unclean",
        event(EventKind::Closed(Box::new(Closed {
            report: CloseReport::Unclean,
            error: Some(failure(StoreErrorCode::Storage, Incomplete::Unspecified)),
        }))),
    );
    cases.check(
        "join_result",
        JoinResult {
            report: CloseReport::Clean,
            undelivered: vec![
                completed(
                    1,
                    CompletedResult::Receipt(Box::new(Receipt { outcome: None })),
                ),
                event(EventKind::Closed(Box::new(Closed {
                    report: CloseReport::Clean,
                    error: None,
                }))),
            ],
        },
    );
    cases.check(
        "join_result_empty",
        JoinResult {
            report: CloseReport::NotMounted,
            undelivered: vec![],
        },
    );

    // Space and setting commands. A present empty string is on the wire; an
    // absent optional member is not.
    cases.check(
        "submission_edit_space",
        command(
            16,
            Some(4),
            CommandKind::EditSpace(Box::new(EditSpace {
                space: "space-1".into(),
                name: Some(String::new()),
                color_hex: None,
                icon_name: Some("phi:work".into()),
            })),
        ),
    );
    cases.check(
        "submission_create_space",
        command(
            17,
            None,
            CommandKind::CreateSpace(Box::new(CreateSpace {
                profile: "Profile 1".into(),
                name: "Work \u{5de5}\u{4f5c}".into(),
                color_hex: "#123456".into(),
                icon_name: "phi:work".into(),
                root_title: "Bookmarks".into(),
                after: Some("default-space".into()),
            })),
        ),
    );
    cases.check(
        "submission_create_space_appended",
        command(
            18,
            None,
            CommandKind::CreateSpace(Box::new(CreateSpace {
                profile: "Default".into(),
                name: "Home".into(),
                root_title: "Bookmarks".into(),
                ..CreateSpace::default()
            })),
        ),
    );
    cases.check(
        "submission_rebind_space",
        command(
            19,
            None,
            CommandKind::RebindSpace(Box::new(RebindSpace {
                space: "space-1".into(),
                profile: "Profile 1".into(),
            })),
        ),
    );
    cases.check(
        "submission_reorder_spaces",
        command(
            20,
            None,
            CommandKind::ReorderSpaces(Box::new(ReorderSpaces {
                spaces: vec!["space-2".into(), "default-space".into(), "space-1".into()],
            })),
        ),
    );
    cases.check(
        "submission_set_space_theme_pinned",
        command(
            21,
            None,
            CommandKind::SetSpaceTheme(Box::new(SetSpaceTheme {
                space: "space-1".into(),
                pinned: Some(PinnedTheme {
                    theme: "ocean".into(),
                    resolved_color_hex: "#0A84FF".into(),
                }),
                keep_palette: false,
            })),
        ),
    );
    cases.check(
        "submission_set_space_theme_global",
        command(
            22,
            None,
            CommandKind::SetSpaceTheme(Box::new(SetSpaceTheme {
                space: "space-1".into(),
                pinned: None,
                keep_palette: false,
            })),
        ),
    );
    cases.check(
        "submission_edit_space_opacity",
        command(
            23,
            None,
            CommandKind::EditSpaceOpacity(Box::new(EditSpaceOpacity {
                space: "space-1".into(),
                light: Some(OpacityPatch {
                    kind: Some(OpacityPatchKind::Set(Double::new(0.25))),
                }),
                dark: Some(OpacityPatch {
                    kind: Some(OpacityPatchKind::Clear(empty())),
                }),
            })),
        ),
    );
    // A oneof member is present also when its value is zero.
    cases.check(
        "submission_edit_space_opacity_zero",
        command(
            24,
            None,
            CommandKind::EditSpaceOpacity(Box::new(EditSpaceOpacity {
                space: "space-1".into(),
                light: None,
                dark: Some(OpacityPatch {
                    kind: Some(OpacityPatchKind::Set(Double::new(0.0))),
                }),
            })),
        ),
    );
    cases.check(
        "submission_set_space_presentation_slider",
        command(
            25,
            None,
            CommandKind::SetSpacePresentation(Box::new(SetSpacePresentation {
                space: "space-1".into(),
                value: Some(SetSpacePresentationValue::PureThemeSlider(Double::new(
                    37.5,
                ))),
            })),
        ),
    );
    // protoc writes a negative zero of an implicit member; only positive zero
    // is the default.
    cases.check(
        "submission_set_space_presentation_palette",
        command(
            26,
            None,
            CommandKind::SetSpacePresentation(Box::new(SetSpacePresentation {
                space: "space-1".into(),
                value: Some(SetSpacePresentationValue::ThemePalette(Box::new(
                    ThemePalette {
                        mac_json: None,
                        hue: Double::new(0.75),
                        saturation: Double::new(1.0),
                        brightness: Double::new(-0.0),
                        harmony: PaletteHarmony::SplitComplementary,
                    },
                ))),
            })),
        ),
    );
    // The codec keeps a value that the conversion refuses.
    cases.check(
        "submission_set_space_presentation_not_finite",
        command(
            27,
            None,
            CommandKind::SetSpacePresentation(Box::new(SetSpacePresentation {
                space: "space-1".into(),
                value: Some(SetSpacePresentationValue::OverlayDarkSaturation(
                    Double::new(f64::NAN),
                )),
            })),
        ),
    );
    cases.check(
        "submission_edit_setting_boolean",
        command(
            28,
            None,
            CommandKind::EditSetting(Box::new(EditSetting {
                key: SettingKey::AlwaysShowUrlPath,
                value: Some(EditSettingValue::Boolean(false)),
            })),
        ),
    );
    cases.check(
        "submission_edit_setting_text",
        command(
            29,
            None,
            CommandKind::EditSetting(Box::new(EditSetting {
                key: SettingKey::Theme,
                value: Some(EditSettingValue::Text("ocean".into())),
            })),
        ),
    );
    cases.check(
        "submission_edit_setting_integer",
        command(
            30,
            None,
            CommandKind::EditSetting(Box::new(EditSetting {
                key: SettingKey::LayoutMode,
                value: Some(EditSettingValue::Integer(-1)),
            })),
        ),
    );

    // Bookmark commands. The parent of a destination is always stated.
    let default_owner = || {
        Some(SpaceOwner {
            profile: "Default".into(),
            space: Some(SpaceRef {
                kind: Some(SpaceRefKind::DefaultSpace(empty())),
            }),
        })
    };
    let into_root = || {
        Some(BookmarkDestination {
            owner: default_owner(),
            parent: Some(BookmarkDestinationParent::UseRoot(empty())),
        })
    };
    let into_folder = || {
        Some(BookmarkDestination {
            owner: default_owner(),
            parent: Some(BookmarkDestinationParent::Folder("folder-1".into())),
        })
    };
    let space_one = || SpaceRef {
        kind: Some(SpaceRefKind::Space("space-1".into())),
    };
    cases.check(
        "submission_rename_bookmark",
        command(
            32,
            None,
            CommandKind::RenameBookmark(Box::new(RenameBookmark {
                id: "tab-1".into(),
                owner: default_owner(),
                title: String::new(),
                empty_title: EmptyTitle::UseUrl,
            })),
        ),
    );
    // A present index of zero is on the wire.
    cases.check(
        "submission_move_bookmarks",
        command(
            33,
            None,
            CommandKind::MoveBookmarks(Box::new(MoveBookmarks {
                ids: vec!["tab-1".into(), "tab-2".into()],
                source: Some(SpaceOwner {
                    profile: "Default".into(),
                    space: Some(space_one()),
                }),
                destination: Some(BookmarkDestination {
                    owner: Some(SpaceOwner {
                        profile: "Profile 1".into(),
                        space: Some(SpaceRef {
                            kind: Some(SpaceRefKind::DefaultSpace(empty())),
                        }),
                    }),
                    parent: Some(BookmarkDestinationParent::Folder("folder-1".into())),
                }),
                index: Some(0),
            })),
        ),
    );
    cases.check(
        "submission_move_bookmarks_to_root",
        command(
            34,
            None,
            CommandKind::MoveBookmarks(Box::new(MoveBookmarks {
                ids: vec!["tab-1".into()],
                source: default_owner(),
                destination: into_root(),
                index: None,
            })),
        ),
    );
    // A repeated ID stays repeated: the core owns the deduplication.
    cases.check(
        "submission_move_bookmark_selection",
        command(
            35,
            None,
            CommandKind::MoveBookmarkSelection(Box::new(MoveBookmarkSelection {
                gesture: MoveGesture::Selection,
                ids: vec!["tab-1".into(), "tab-1".into(), "tab-2".into()],
                source_profile: "Default".into(),
                source_space: Some(space_one()),
                destination: into_root(),
                index: Some(2),
            })),
        ),
    );
    cases.check(
        "submission_move_bookmark_space_batch",
        command(
            36,
            None,
            CommandKind::MoveBookmarkSelection(Box::new(MoveBookmarkSelection {
                gesture: MoveGesture::SpaceBatch,
                ids: vec!["tab-3".into()],
                source_profile: "Default".into(),
                source_space: None,
                destination: into_folder(),
                index: None,
            })),
        ),
    );
    cases.check(
        "submission_delete_bookmarks",
        command(
            37,
            None,
            CommandKind::DeleteBookmarks(Box::new(DeleteBookmarks {
                ids: vec!["tab-1".into()],
                owner: default_owner(),
            })),
        ),
    );
    cases.check(
        "submission_create_folder",
        command(
            38,
            None,
            CommandKind::CreateFolder(Box::new(CreateFolder {
                title: "Reading \u{9605}\u{8bfb}".into(),
                destination: into_root(),
                index: None,
            })),
        ),
    );
    let user_text = |text: &str| UrlInput {
        kind: Some(UrlInputKind::UserText(text.into())),
    };
    let serialized = |text: &str| UrlInput {
        kind: Some(UrlInputKind::Serialized(text.into())),
    };
    cases.check(
        "submission_create_bookmark",
        command(
            39,
            None,
            CommandKind::CreateBookmark(Box::new(CreateBookmark {
                url: Some(user_text("example.com")),
                title: None,
                empty_title: EmptyTitle::UseUrl,
                secondary: None,
                asset: None,
                secondary_asset: None,
                destination: into_folder(),
                index: Some(3),
                extra_panes: Vec::new(),
            })),
        ),
    );
    cases.check(
        "submission_create_bookmark_split",
        command(
            40,
            None,
            CommandKind::CreateBookmark(Box::new(CreateBookmark {
                url: Some(serialized("https://example.test/a?q=%E4%B8%AD")),
                title: Some("A".into()),
                empty_title: EmptyTitle::Preserve,
                secondary: Some(SecondaryBookmark {
                    url: Some(user_text("second.test")),
                    title: Some(String::new()),
                    layout: Some("horizontal".into()),
                }),
                asset: Some(LocalAsset {
                    kind: Some(LocalAssetKind::Encoded(vec![1, 2])),
                }),
                secondary_asset: Some(LocalAsset {
                    kind: Some(LocalAssetKind::Bgra(Box::new(BgraImage {
                        pixels: vec![0, 1, 2, 3, 4, 5, 6, 7],
                        width: 2,
                        height: 1,
                    }))),
                }),
                destination: into_root(),
                index: None,
                extra_panes: Vec::new(),
            })),
        ),
    );
    // A folder with its bookmarks, in a Space under a folder at an index, and
    // an empty one at the end of the root.
    let space_folder = || {
        Some(BookmarkDestination {
            owner: Some(SpaceOwner {
                profile: "Profile 1".into(),
                space: Some(space_one()),
            }),
            parent: Some(BookmarkDestinationParent::Folder("folder-2".into())),
        })
    };
    cases.check(
        "submission_create_folder_with_bookmarks",
        command(
            43,
            None,
            CommandKind::CreateFolderWithBookmarks(Box::new(CreateFolderWithBookmarks {
                title: "Saved tabs".into(),
                destination: space_folder(),
                index: Some(1),
                bookmarks: vec![
                    FolderBookmark {
                        url: Some(user_text("example.com")),
                        title: None,
                        empty_title: EmptyTitle::UseUrl,
                        secondary: None,
                        asset: None,
                        secondary_asset: None,
                        extra_panes: Vec::new(),
                    },
                    FolderBookmark {
                        url: Some(serialized("https://example.test/a?q=%E4%B8%AD")),
                        title: Some("A".into()),
                        empty_title: EmptyTitle::Preserve,
                        secondary: Some(SecondaryBookmark {
                            url: Some(user_text("second.test")),
                            title: Some(String::new()),
                            layout: Some("horizontal".into()),
                        }),
                        asset: Some(LocalAsset {
                            kind: Some(LocalAssetKind::Encoded(vec![1, 2])),
                        }),
                        secondary_asset: Some(LocalAsset {
                            kind: Some(LocalAssetKind::Bgra(Box::new(BgraImage {
                                pixels: vec![0, 1, 2, 3, 4, 5, 6, 7],
                                width: 2,
                                height: 1,
                            }))),
                        }),
                        extra_panes: Vec::new(),
                    },
                ],
            })),
        ),
    );
    cases.check(
        "submission_create_folder_with_bookmarks_empty",
        command(
            44,
            None,
            CommandKind::CreateFolderWithBookmarks(Box::new(CreateFolderWithBookmarks {
                title: "Empty".into(),
                destination: into_root(),
                index: None,
                bookmarks: Vec::new(),
            })),
        ),
    );
    cases.check(
        "submission_clone_bookmarks",
        command(
            47,
            None,
            CommandKind::CloneBookmarks(Box::new(CloneBookmarks {
                rows: vec![
                    ClonedRow {
                        id: "folder-1".into(),
                        whole: true,
                    },
                    ClonedRow {
                        id: "tab-1".into(),
                        whole: false,
                    },
                ],
                source: default_owner(),
                destination: Some(BookmarkDestination {
                    owner: Some(SpaceOwner {
                        profile: "Profile 1".into(),
                        space: Some(space_one()),
                    }),
                    parent: Some(BookmarkDestinationParent::UseRoot(empty())),
                }),
                index: None,
            })),
        ),
    );
    cases.check(
        "submission_import_bookmarks",
        command(
            48,
            None,
            CommandKind::ImportBookmarks(Box::new(ImportBookmarks {
                rows: vec![
                    ImportedRow {
                        parent: None,
                        kind: Some(ImportedRowKind::Folder("Imported From Arc".into())),
                        source: 3,
                    },
                    ImportedRow {
                        parent: Some(0),
                        kind: Some(ImportedRowKind::Bookmark(Box::new(ImportedBookmark {
                            url: Some(UrlInput {
                                kind: Some(UrlInputKind::UserText("one.test".into())),
                            }),
                            title: Some("One".into()),
                            empty_title: EmptyTitle::UseUrl,
                            secondary: Some(SecondaryBookmark {
                                url: Some(UrlInput {
                                    kind: Some(UrlInputKind::Serialized(
                                        "https://one-b.test/".into(),
                                    )),
                                }),
                                title: None,
                                layout: Some("vertical".into()),
                            }),
                        }))),
                        source: 3,
                    },
                ],
                destination: Some(BookmarkDestination {
                    owner: Some(SpaceOwner {
                        profile: "Profile 1".into(),
                        space: Some(space_one()),
                    }),
                    parent: Some(BookmarkDestinationParent::UseRoot(empty())),
                }),
                index: Some(0),
            })),
        ),
    );
    cases.check(
        "submission_import_pins",
        command(
            49,
            None,
            CommandKind::ImportPins(Box::new(ImportPins {
                entries: vec![
                    ImportedPin {
                        title: "A".into(),
                        url: Some(UrlInput {
                            kind: Some(UrlInputKind::UserText("a.test".into())),
                        }),
                        second: None,
                        layout: None,
                    },
                    ImportedPin {
                        title: "B".into(),
                        url: Some(UrlInput {
                            kind: Some(UrlInputKind::Serialized("https://b.test/".into())),
                        }),
                        second: Some(SecondPage {
                            title: "B second".into(),
                            url: Some(UrlInput {
                                kind: Some(UrlInputKind::Serialized("https://b-two.test/".into())),
                            }),
                        }),
                        layout: Some("vertical".into()),
                    },
                ],
                owners: vec![
                    CopyOwner {
                        owner: Some(PinOwner {
                            kind: Some(PinOwnerKind::Space(Box::new(default_owner().unwrap()))),
                        }),
                        scope_generation: 4,
                        index: None,
                    },
                    CopyOwner {
                        owner: Some(PinOwner {
                            kind: Some(PinOwnerKind::Space(Box::new(SpaceOwner {
                                profile: "Default".into(),
                                space: Some(space_one()),
                            }))),
                        }),
                        scope_generation: 4,
                        index: Some(0),
                    },
                ],
            })),
        ),
    );
    cases.check(
        "submission_edit_bookmark",
        command(
            41,
            None,
            CommandKind::EditBookmark(Box::new(EditBookmark {
                id: "tab-1".into(),
                owner: default_owner(),
                title: Some("New".into()),
                url: Some(serialized("https://example.test/b")),
                empty_title: EmptyTitle::Preserve,
                secondary_url: Some(UrlPatch {
                    kind: Some(UrlPatchKind::Clear(empty())),
                }),
                secondary_title: Some(TextPatch {
                    kind: Some(TextPatchKind::Set(String::new())),
                }),
                layout: Some(TextPatch {
                    kind: Some(TextPatchKind::Set("vertical".into())),
                }),
                icon: Some("phi:star".into()),
                asset: Some(AssetPatch {
                    kind: Some(AssetPatchKind::Clear(empty())),
                }),
                secondary_asset: Some(AssetPatch {
                    kind: Some(AssetPatchKind::Set(Box::new(LocalAsset {
                        kind: Some(LocalAssetKind::Encoded(vec![255])),
                    }))),
                }),
                extra_panes: None,
            })),
        ),
    );
    cases.check(
        "submission_edit_bookmark_keep",
        command(
            42,
            None,
            CommandKind::EditBookmark(Box::new(EditBookmark {
                id: "tab-1".into(),
                owner: default_owner(),
                empty_title: EmptyTitle::UseUrl,
                ..EditBookmark::default()
            })),
        ),
    );

    // URL-rule, Pin and Pin-scope commands.
    let rule = |host: &str, path_prefix: Option<&str>, ask: bool| {
        Some(RuleContent {
            host: host.into(),
            path_prefix: path_prefix.map(str::to_owned),
            ask,
        })
    };
    let target = |kind: RuleTargetKind| Some(RuleTarget { kind: Some(kind) });
    cases.check(
        "submission_edit_rules",
        command(
            48,
            None,
            CommandKind::EditRules(Box::new(EditRules {
                edits: vec![
                    RuleEdit {
                        id: "rule-1".into(),
                        content: rule("example.com", Some("/docs"), true),
                        target: None,
                        index: Some(0),
                    },
                    RuleEdit {
                        id: "rule-2".into(),
                        content: None,
                        target: target(RuleTargetKind::Kiosk(empty())),
                        index: None,
                    },
                ],
                creates: vec![
                    RuleCreate {
                        content: rule("app:mail", None, false),
                        target: target(RuleTargetKind::Space("space-1".into())),
                        index: None,
                    },
                    RuleCreate {
                        content: rule("b.test", Some(""), false),
                        target: target(RuleTargetKind::Incognito(empty())),
                        index: Some(2),
                    },
                ],
                deletes: vec!["rule-3".into()],
            })),
        ),
    );
    cases.check(
        "submission_edit_rules_default_target",
        command(
            49,
            None,
            CommandKind::EditRules(Box::new(EditRules {
                edits: vec![],
                creates: vec![RuleCreate {
                    content: rule("a.test", None, false),
                    target: target(RuleTargetKind::DefaultSpace(empty())),
                    index: None,
                }],
                deletes: vec![],
            })),
        ),
    );
    let pin_owner = |kind: PinOwnerKind| Some(PinOwner { kind: Some(kind) });
    let in_default_space = || {
        pin_owner(PinOwnerKind::Space(Box::new(SpaceOwner {
            profile: "Default".into(),
            space: Some(SpaceRef {
                kind: Some(SpaceRefKind::DefaultSpace(empty())),
            }),
        })))
    };
    cases.check(
        "submission_edit_pin",
        command(
            50,
            None,
            CommandKind::EditPin(Box::new(EditPin {
                id: "pin-1".into(),
                owner: in_default_space(),
                scope_generation: 3,
                title: Some("T".into()),
                url: Some(user_text("x.test")),
            })),
        ),
    );
    // A partner position of zero is present; a generation of zero is not.
    cases.check(
        "submission_create_pins",
        command(
            51,
            None,
            CommandKind::CreatePins(Box::new(CreatePins {
                owner: pin_owner(PinOwnerKind::Profile("Profile 1".into())),
                scope_generation: 0,
                entries: vec![
                    NewPin {
                        title: "A".into(),
                        url: Some(serialized("https://a.test/")),
                        partner: Some(1),
                        layout: Some("vertical".into()),
                        panes: Vec::new(),
                    },
                    NewPin {
                        title: String::new(),
                        url: Some(user_text("b.test")),
                        partner: Some(0),
                        layout: None,
                        panes: Vec::new(),
                    },
                ],
                index: Some(0),
            })),
        ),
    );
    cases.check(
        "submission_delete_pin",
        command(
            52,
            None,
            CommandKind::DeletePin(Box::new(DeletePin {
                id: "pin-1".into(),
                owner: pin_owner(PinOwnerKind::App(empty())),
                scope_generation: 2,
                only_this_pane: false,
            })),
        ),
    );
    // The conversions between bookmarks and Pins.
    let space_one_owner = || SpaceOwner {
        profile: "Profile 1".into(),
        space: Some(space_one()),
    };
    cases.check(
        "submission_convert_bookmarks_to_pins",
        command(
            45,
            None,
            CommandKind::ConvertBookmarksToPins(Box::new(ConvertBookmarksToPins {
                bookmarks: vec![
                    ConvertedBookmark {
                        id: "tab-1".into(),
                        split: false,
                        extra_panes: 0,
                    },
                    ConvertedBookmark {
                        id: "tab-2".into(),
                        split: true,
                        extra_panes: 0,
                    },
                ],
                source: default_owner(),
                target: pin_owner(PinOwnerKind::Profile("Default".into())),
                scope_generation: 3,
                index: Some(0),
            })),
        ),
    );
    cases.check(
        "submission_convert_pin_to_bookmark",
        command(
            46,
            None,
            CommandKind::ConvertPinToBookmark(Box::new(ConvertPinToBookmark {
                pin: "pin-1".into(),
                owner: pin_owner(PinOwnerKind::Space(Box::new(space_one_owner()))),
                scope_generation: 3,
                destination: Some(BookmarkDestination {
                    owner: Some(space_one_owner()),
                    parent: Some(BookmarkDestinationParent::Folder("folder-2".into())),
                }),
                index: Some(2),
            })),
        ),
    );
    cases.check(
        "submission_transfer_pin",
        command(
            53,
            None,
            CommandKind::TransferPin(Box::new(TransferPin {
                id: "pin-1".into(),
                source: pin_owner(PinOwnerKind::App(empty())),
                target: in_default_space(),
                partner_hint: Some("pin-2".into()),
                index: -1,
                index_includes_source: true,
                scope_generation: 7,
            })),
        ),
    );
    let in_default_profile = || pin_owner(PinOwnerKind::Profile("Default".into()));
    cases.check(
        "submission_set_pin_split_partner",
        command(
            54,
            None,
            CommandKind::SetPinSplit(Box::new(SetPinSplit {
                id: "pin-1".into(),
                owner: in_default_profile(),
                scope_generation: 1,
                split: Some(SetPinSplitSplit::Partner("pin-2".into())),
                layout: Some(TextPatch {
                    kind: Some(TextPatchKind::Set("horizontal".into())),
                }),
            })),
        ),
    );
    cases.check(
        "submission_set_pin_split_unsplit",
        command(
            55,
            None,
            CommandKind::SetPinSplit(Box::new(SetPinSplit {
                id: "pin-1".into(),
                owner: in_default_profile(),
                scope_generation: 1,
                split: Some(SetPinSplitSplit::Unsplit(empty())),
                layout: None,
            })),
        ),
    );
    cases.check(
        "submission_change_pin_scope",
        command(
            56,
            None,
            CommandKind::ChangePinScope(Box::new(ChangePinScope {
                source: PinScope::Space,
                target: PinScope::Profile,
                generation: 4,
                preferred_profile: Some("Default".into()),
                preferred_space: Some("space-1".into()),
            })),
        ),
    );
    cases.check(
        "submission_cancel_pin_scope",
        command(
            57,
            None,
            CommandKind::CancelPinScope(Box::new(CancelPinScope {
                transition: id(9),
                desired_revision: 5,
            })),
        ),
    );
    cases.check(
        "submission_apply_pin_scope",
        command(
            58,
            None,
            CommandKind::ApplyPinScope(Box::new(ApplyPinScope {
                transition: id(9),
                desired_revision: 0,
            })),
        ),
    );

    // The read model: a read request, the change event and three snapshots.
    for (name, family) in [
        ("submission_read_spaces", Family::Spaces),
        ("submission_read_profiles", Family::Profiles),
        ("submission_read_pins", Family::Pins),
        ("submission_read_bookmarks", Family::Bookmarks),
        ("submission_read_rules", Family::Rules),
        ("submission_read_settings", Family::Settings),
    ] {
        cases.check(
            name,
            Submission {
                work: Some(SubmissionWork::Read(Box::new(ReadSnapshot { family }))),
            },
        );
    }
    cases.check(
        "event_changed",
        event(EventKind::Changed(Box::new(Changed {
            revision: 7,
            families: vec![
                ChangedFamily {
                    family: Family::Profiles,
                },
                ChangedFamily {
                    family: Family::Spaces,
                },
            ],
        }))),
    );
    // A change that names no family tells the revision alone.
    cases.check(
        "event_changed_no_family",
        event(EventKind::Changed(Box::new(Changed {
            revision: 8,
            families: Vec::new(),
        }))),
    );
    let snapshot = |ticket: u64, revision: i64, content: SnapshotContent| {
        completed(
            ticket,
            CompletedResult::Snapshot(Box::new(Snapshot {
                store: id(2),
                revision,
                content: Some(content),
            })),
        )
    };
    // An absent name stays absent, and `false` is not on the wire.
    cases.check(
        "event_completed_snapshot_profiles",
        snapshot(
            11,
            3,
            SnapshotContent::Profiles(Box::new(ProfilesSnapshot {
                profiles: vec![
                    ProfileRow {
                        id: "Default".into(),
                        display_name: Some("Person 1".into()),
                        available: true,
                        device_only: false,
                        in_account: false,
                        leaving_account: false,
                    },
                    ProfileRow {
                        id: "Profile 1".into(),
                        display_name: None,
                        available: false,
                        device_only: false,
                        in_account: false,
                        leaving_account: false,
                    },
                ],
            })),
        ),
    );
    // ABI 1.63: a device-only Profile.
    cases.check(
        "event_completed_snapshot_profiles_device_only",
        snapshot(
            11,
            3,
            SnapshotContent::Profiles(Box::new(ProfilesSnapshot {
                profiles: vec![
                    ProfileRow {
                        id: "Default".into(),
                        display_name: Some("Person 1".into()),
                        available: true,
                        device_only: false,
                        in_account: false,
                        leaving_account: false,
                    },
                    ProfileRow {
                        id: "Profile 7".into(),
                        display_name: None,
                        available: true,
                        device_only: true,
                        in_account: false,
                        leaving_account: false,
                    },
                ],
            })),
        ),
    );
    // ABI 1.71: a Profile in the account and one leaving it.
    cases.check(
        "event_completed_snapshot_profiles_in_account",
        snapshot(
            11,
            3,
            SnapshotContent::Profiles(Box::new(ProfilesSnapshot {
                profiles: vec![
                    ProfileRow {
                        id: "Default".into(),
                        display_name: Some("Person 1".into()),
                        available: true,
                        device_only: false,
                        in_account: true,
                        leaving_account: false,
                    },
                    ProfileRow {
                        id: "Profile 7".into(),
                        display_name: None,
                        available: true,
                        device_only: true,
                        in_account: false,
                        leaving_account: true,
                    },
                ],
            })),
        ),
    );
    cases.check(
        "event_completed_snapshot_spaces",
        snapshot(
            12,
            3,
            SnapshotContent::Spaces(Box::new(SpacesSnapshot {
                spaces: vec![
                    SpaceRow {
                        id: "default-space".into(),
                        profile: "Default".into(),
                        name: "Default".into(),
                        color_hex: "#3A6FF8".into(),
                        icon_name: "phi:phi-icon-view-grid-add".into(),
                        profile_available: true,
                        appearance: None,
                    },
                    SpaceRow {
                        id: "space-2".into(),
                        profile: "Profile 1".into(),
                        ..SpaceRow::default()
                    },
                ],
                default_space: "default-space".into(),
            })),
        ),
    );
    cases.check(
        "event_completed_snapshot_empty",
        snapshot(
            13,
            0,
            SnapshotContent::Spaces(Box::new(SpacesSnapshot {
                spaces: vec![],
                default_space: "default-space".into(),
            })),
        ),
    );

    // The stored appearance: a present zero, and a value that no command writes.
    cases.check(
        "event_completed_snapshot_spaces_appearance",
        snapshot(
            14,
            9,
            SnapshotContent::Spaces(Box::new(SpacesSnapshot {
                spaces: vec![
                    SpaceRow {
                        id: "space-1".into(),
                        profile: "Default".into(),
                        name: "Work".into(),
                        color_hex: "#0A84FF".into(),
                        icon_name: "phi:work".into(),
                        profile_available: true,
                        appearance: Some(SpaceAppearance {
                            theme: Some("ocean".into()),
                            opacity_light: Some(Double::new(0.25)),
                            opacity_dark: Some(Double::new(0.0)),
                            pure_theme_slider: Some(Double::new(40.0)),
                            overlay_light_saturation: Some(Double::new(0.3)),
                            overlay_dark_saturation: Some(Double::new(0.6)),
                            window_background_dark_saturation: Some(Double::new(0.6)),
                            palette: Some(ThemePalette {
                                mac_json: None,
                                hue: Double::new(0.75),
                                saturation: Double::new(0.5),
                                brightness: Double::new(1.0),
                                harmony: PaletteHarmony::Analogous,
                            }),
                        }),
                    },
                    SpaceRow {
                        id: "space-2".into(),
                        profile: "Default".into(),
                        name: "Odd".into(),
                        profile_available: true,
                        appearance: Some(SpaceAppearance {
                            opacity_light: Some(Double::new(f64::NAN)),
                            ..SpaceAppearance::default()
                        }),
                        ..SpaceRow::default()
                    },
                ],
                default_space: "space-1".into(),
            })),
        ),
    );

    // The Pins family: a pending scope request, a split pair, and each owner.
    let pin = |id: &str, owner: PinOwnerKind, title: &str| PinRow {
        id: id.into(),
        owner: Some(PinOwner { kind: Some(owner) }),
        title: title.into(),
        url: format!("https://{}.test", title.to_lowercase()),
        ..PinRow::default()
    };
    let in_default = || PinOwnerKind::Profile("Default".into());
    cases.check(
        "event_completed_snapshot_pins",
        snapshot(
            15,
            4,
            SnapshotContent::Pins(Box::new(PinsSnapshot {
                scope: PinScope::Profile,
                scope_generation: 2,
                pending: Some(PendingPinScope {
                    transition: id(9),
                    target: PinScope::Space,
                    desired_revision: 4,
                }),
                pins: vec![
                    PinRow {
                        partner: Some("pin-2".into()),
                        layout: Some("vertical".into()),
                        ..pin("pin-1", in_default(), "A")
                    },
                    PinRow {
                        title: String::new(),
                        url: "https://b.test".into(),
                        needs_metadata: true,
                        partner: Some("pin-1".into()),
                        ..pin("pin-2", in_default(), "B")
                    },
                ],
            })),
        ),
    );
    let space_owner = |profile: &str, kind: SpaceRefKind| {
        PinOwnerKind::Space(Box::new(SpaceOwner {
            profile: profile.into(),
            space: Some(SpaceRef { kind: Some(kind) }),
        }))
    };
    cases.check(
        "event_completed_snapshot_pins_space",
        snapshot(
            16,
            5,
            SnapshotContent::Pins(Box::new(PinsSnapshot {
                scope: PinScope::Space,
                scope_generation: 0,
                pending: None,
                pins: vec![
                    pin(
                        "pin-3",
                        space_owner("Default", SpaceRefKind::DefaultSpace(empty())),
                        "C",
                    ),
                    pin(
                        "pin-4",
                        space_owner("Profile 1", SpaceRefKind::Space("space-1".into())),
                        "D",
                    ),
                ],
            })),
        ),
    );
    cases.check(
        "event_completed_snapshot_pins_app",
        snapshot(
            17,
            0,
            SnapshotContent::Pins(Box::new(PinsSnapshot {
                scope: PinScope::App,
                scope_generation: 1,
                pending: None,
                pins: vec![pin("pin-5", PinOwnerKind::App(empty()), "E")],
            })),
        ),
    );

    // The Bookmarks family: two roots, and a row with every optional member.
    let tree_owner = |profile: &str, kind: SpaceRefKind| {
        Some(SpaceOwner {
            profile: profile.into(),
            space: Some(SpaceRef { kind: Some(kind) }),
        })
    };
    let folder_root = |id: &str, title: &str, owner: Option<SpaceOwner>| BookmarkRow {
        id: id.into(),
        owner,
        folder: true,
        title: title.into(),
        url: "https://bookmark.phi/folder".into(),
        icon: "default".into(),
        ..BookmarkRow::default()
    };
    cases.check(
        "event_completed_snapshot_bookmarks",
        snapshot(
            18,
            6,
            SnapshotContent::Bookmarks(Box::new(BookmarksSnapshot {
                bookmarks: vec![
                    folder_root(
                        "root-1",
                        "Bookmarks",
                        tree_owner("Default", SpaceRefKind::DefaultSpace(empty())),
                    ),
                    BookmarkRow {
                        id: "tab-1".into(),
                        parent: Some("root-1".into()),
                        owner: tree_owner("Default", SpaceRefKind::DefaultSpace(empty())),
                        folder: false,
                        title: "Split".into(),
                        url: "https://a.test/".into(),
                        override_title: Some(String::new()),
                        icon: "phi:star".into(),
                        secondary_url: Some("https://b.test/".into()),
                        secondary_title: Some("B".into()),
                        layout: Some("horizontal".into()),
                        needs_metadata: true,
                        last_seen_ms: None,
                        image_primary: false,
                        image_secondary: false,
                        revision: 0,
                        extra_panes: Vec::new(),
                        source: 0,
                        created_ms: 0,
                        updated_ms: 0,
                        folder_color: None,
                        pane_icons: Vec::new(),
                        split_icon: None,
                    },
                    folder_root(
                        "root-2",
                        "Work",
                        tree_owner("Profile 1", SpaceRefKind::Space("space-1".into())),
                    ),
                ],
            })),
        ),
    );
    // The device-local last seen of a bookmark and of a Pin.
    cases.check(
        "event_completed_snapshot_bookmarks_last_seen",
        snapshot(
            23,
            9,
            SnapshotContent::Bookmarks(Box::new(BookmarksSnapshot {
                bookmarks: vec![
                    folder_root(
                        "root-1",
                        "Bookmarks",
                        tree_owner("Default", SpaceRefKind::DefaultSpace(empty())),
                    ),
                    BookmarkRow {
                        id: "tab-1".into(),
                        parent: Some("root-1".into()),
                        owner: tree_owner("Default", SpaceRefKind::DefaultSpace(empty())),
                        title: "Seen".into(),
                        url: "https://seen.test/".into(),
                        icon: "default".into(),
                        last_seen_ms: Some(1_763_337_600_123),
                        ..BookmarkRow::default()
                    },
                ],
            })),
        ),
    );
    cases.check(
        "event_completed_snapshot_pins_last_seen",
        snapshot(
            24,
            9,
            SnapshotContent::Pins(Box::new(PinsSnapshot {
                scope: PinScope::Profile,
                scope_generation: 0,
                pending: None,
                pins: vec![PinRow {
                    id: "pin-1".into(),
                    owner: Some(PinOwner {
                        kind: Some(PinOwnerKind::Profile("Default".into())),
                    }),
                    title: "A".into(),
                    url: "https://a.test".into(),
                    last_seen_ms: Some(1_763_337_600_123),
                    ..PinRow::default()
                }],
            })),
        ),
    );
    // ABI 1.70: the override title of an imported Pin.
    cases.check(
        "event_completed_snapshot_pins_override",
        snapshot(
            17,
            4,
            SnapshotContent::Pins(Box::new(PinsSnapshot {
                scope: PinScope::Profile,
                scope_generation: 2,
                pending: None,
                pins: vec![PinRow {
                    id: "pin-1".into(),
                    owner: Some(PinOwner {
                        kind: Some(PinOwnerKind::Profile("Default".into())),
                    }),
                    title: "A".into(),
                    url: "https://a.test".into(),
                    override_title: Some("Mine".into()),
                    ..PinRow::default()
                }],
            })),
        ),
    );
    // The device-local mark: the submission and its three answers.
    cases.check(
        "submission_mark_row_seen",
        Submission {
            work: Some(SubmissionWork::MarkRowSeen(Box::new(MarkRowSeen {
                store: id(2),
                row: "pin-a".into(),
                seen_ms: 1_763_337_600_123,
            }))),
        },
    );
    for (ticket, name, outcome, rejection) in [
        (180, "marked", RowSeenOutcome::Marked, None),
        (181, "unchanged", RowSeenOutcome::Unchanged, None),
        (
            182,
            "refused",
            RowSeenOutcome::Refused,
            Some(Rejection {
                code: RejectionCode::UnavailableOwner,
                repair_case: Vec::new(),
            }),
        ),
    ] {
        cases.check(
            &format!("event_completed_row_seen_{name}"),
            completed(
                ticket,
                CompletedResult::RowSeen(Box::new(RowSeen {
                    outcome,
                    revision: 7,
                    rejection,
                })),
            ),
        );
    }
    // The device-local images: the two submissions, their answers, and the
    // rows' image members.
    let encoded = |bytes: Vec<u8>| LocalAsset {
        kind: Some(LocalAssetKind::Encoded(bytes)),
    };
    cases.check(
        "submission_set_row_images",
        Submission {
            work: Some(SubmissionWork::SetRowImages(Box::new(SetRowImages {
                store: id(2),
                writes: vec![
                    RowImageWrite {
                        row: "tab-1".into(),
                        pane: 1,
                        change: Some(RowImageWriteChange::Image(Box::new(encoded(vec![1, 2, 3])))),
                        only_if_missing: true,
                        expected_url: Some("https://a.test/".into()),
                    },
                    RowImageWrite {
                        row: "pin-1".into(),
                        pane: 0,
                        change: Some(RowImageWriteChange::Clear(empty())),
                        only_if_missing: false,
                        expected_url: None,
                    },
                ],
            }))),
        },
    );
    cases.check(
        "submission_read_row_images",
        Submission {
            work: Some(SubmissionWork::ReadRowImages(Box::new(ReadRowImages {
                store: id(2),
                rows: vec!["tab-1".into(), "pin-1".into()],
            }))),
        },
    );
    let result = |outcome, code: Option<RejectionCode>| RowImageResult {
        outcome,
        rejection: code.map(|code| Rejection {
            code,
            repair_case: Vec::new(),
        }),
    };
    cases.check(
        "event_completed_row_images_written",
        completed(
            183,
            CompletedResult::RowImagesWritten(Box::new(RowImagesWritten {
                revision: 8,
                results: vec![
                    result(RowImageOutcome::Changed, None),
                    result(RowImageOutcome::Unchanged, None),
                    result(RowImageOutcome::UrlMismatch, None),
                    result(RowImageOutcome::Refused, Some(RejectionCode::InvalidAsset)),
                ],
            })),
        ),
    );
    cases.check(
        "event_completed_row_images",
        completed(
            184,
            CompletedResult::RowImages(Box::new(RowImages {
                revision: 8,
                rows: vec![
                    RowImagesRow {
                        found: true,
                        revision: 5,
                        primary: Some(PaneImage {
                            kind: Some(PaneImageKind::Image(Box::new(encoded(vec![1, 2, 3])))),
                        }),
                        secondary: Some(PaneImage {
                            kind: Some(PaneImageKind::Image(Box::new(LocalAsset {
                                kind: Some(LocalAssetKind::Bgra(Box::new(BgraImage {
                                    pixels: vec![0, 1, 2, 3, 4, 5, 6, 7],
                                    width: 2,
                                    height: 1,
                                }))),
                            }))),
                        }),
                    },
                    RowImagesRow {
                        found: true,
                        revision: 6,
                        primary: Some(PaneImage {
                            kind: Some(PaneImageKind::TooLarge(empty())),
                        }),
                        secondary: None,
                    },
                    RowImagesRow::default(),
                ],
                complete: false,
            })),
        ),
    );
    cases.check(
        "event_completed_snapshot_pins_images",
        snapshot(
            25,
            10,
            SnapshotContent::Pins(Box::new(PinsSnapshot {
                scope: PinScope::Profile,
                scope_generation: 0,
                pending: None,
                pins: vec![PinRow {
                    id: "pin-1".into(),
                    owner: Some(PinOwner {
                        kind: Some(PinOwnerKind::Profile("Default".into())),
                    }),
                    title: "A".into(),
                    url: "https://a.test".into(),
                    image_primary: true,
                    revision: 10,
                    ..PinRow::default()
                }],
            })),
        ),
    );
    cases.check(
        "event_completed_snapshot_bookmarks_images",
        snapshot(
            26,
            10,
            SnapshotContent::Bookmarks(Box::new(BookmarksSnapshot {
                bookmarks: vec![BookmarkRow {
                    id: "tab-1".into(),
                    parent: Some("root-1".into()),
                    owner: tree_owner("Default", SpaceRefKind::DefaultSpace(empty())),
                    title: "Split".into(),
                    url: "https://a.test/".into(),
                    icon: "default".into(),
                    secondary_url: Some("https://b.test/".into()),
                    image_primary: true,
                    image_secondary: true,
                    revision: 10,
                    ..BookmarkRow::default()
                }],
            })),
        ),
    );
    // The answer to an import: the created rows, a skipped one and a dropped
    // second pane.
    cases.check(
        "event_completed_bookmarks_imported",
        completed(
            185,
            CompletedResult::BookmarksImported(Box::new(BookmarksImported {
                outcome: Some(Outcome {
                    revision: 9,
                    kind: Some(OutcomeKind::Created(Box::new(LocalIds {
                        ids: vec!["tab-1".into(), "tab-3".into()],
                    }))),
                }),
                rows: vec![
                    ImportedRowResult {
                        id: "tab-1".into(),
                        skipped: false,
                        second_pane_dropped: false,
                    },
                    ImportedRowResult {
                        id: String::new(),
                        skipped: true,
                        second_pane_dropped: false,
                    },
                    ImportedRowResult {
                        id: "tab-3".into(),
                        skipped: false,
                        second_pane_dropped: true,
                    },
                ],
            })),
        ),
    );
    // The answer to a Pin import: two owners, a split entry, a skipped one and
    // a dropped second page.
    cases.check(
        "event_completed_pins_imported",
        completed(
            186,
            CompletedResult::PinsImported(Box::new(PinsImported {
                outcome: Some(Outcome {
                    revision: 10,
                    kind: Some(OutcomeKind::Created(Box::new(LocalIds {
                        ids: vec![
                            "pin-1".into(),
                            "pin-2".into(),
                            "pin-3".into(),
                            "pin-4".into(),
                            "pin-5".into(),
                            "pin-6".into(),
                        ],
                    }))),
                }),
                entries: vec![
                    ImportedPinResult {
                        skipped: false,
                        second_page_dropped: false,
                        copies: vec![
                            ImportedPinCopy {
                                id: "pin-1".into(),
                                second_id: "pin-2".into(),
                            },
                            ImportedPinCopy {
                                id: "pin-3".into(),
                                second_id: "pin-4".into(),
                            },
                        ],
                    },
                    ImportedPinResult {
                        skipped: true,
                        second_page_dropped: false,
                        copies: Vec::new(),
                    },
                    ImportedPinResult {
                        skipped: false,
                        second_page_dropped: true,
                        copies: vec![
                            ImportedPinCopy {
                                id: "pin-5".into(),
                                second_id: String::new(),
                            },
                            ImportedPinCopy {
                                id: "pin-6".into(),
                                second_id: String::new(),
                            },
                        ],
                    },
                ],
            })),
        ),
    );
    // The Rules family: each target, and a present empty path prefix.
    let listed =
        |id: &str, host: &str, path_prefix: Option<&str>, kind: RuleTargetKind, ask: bool| {
            RuleRow {
                id: id.into(),
                host: host.into(),
                path_prefix: path_prefix.map(str::to_owned),
                target: Some(RuleTarget { kind: Some(kind) }),
                ask,
            }
        };
    cases.check(
        "event_completed_snapshot_rules",
        snapshot(
            19,
            7,
            SnapshotContent::Rules(Box::new(RulesSnapshot {
                rules: vec![
                    listed(
                        "rule-1",
                        "a.test",
                        None,
                        RuleTargetKind::DefaultSpace(empty()),
                        false,
                    ),
                    listed(
                        "rule-2",
                        "b.test",
                        Some("/docs"),
                        RuleTargetKind::Space("space-1".into()),
                        true,
                    ),
                    listed(
                        "rule-3",
                        "app:mail",
                        Some(""),
                        RuleTargetKind::Kiosk(empty()),
                        false,
                    ),
                    listed(
                        "rule-4",
                        "c.test",
                        None,
                        RuleTargetKind::Incognito(empty()),
                        false,
                    ),
                ],
            })),
        ),
    );

    // The Settings family: each scalar kind, a present `false`, and a row
    // whose account value this version does not accept.
    let setting = |key: SettingKey, value: Option<SettingRowValue>| SettingRow { key, value };
    cases.check(
        "event_completed_snapshot_settings",
        snapshot(
            20,
            7,
            SnapshotContent::Settings(Box::new(SettingsSnapshot {
                settings: vec![
                    setting(
                        SettingKey::AlwaysShowUrlPath,
                        Some(SettingRowValue::Boolean(false)),
                    ),
                    setting(SettingKey::LayoutMode, None),
                    setting(SettingKey::Appearance, Some(SettingRowValue::Integer(2))),
                    setting(
                        SettingKey::Theme,
                        Some(SettingRowValue::Text("ocean".into())),
                    ),
                ],
            })),
        ),
    );

    // The planned IDs of a command: each member, and no member at all.
    let local = |ids: &[&str]| {
        Box::new(LocalIds {
            ids: ids.iter().map(|id| (*id).to_owned()).collect(),
        })
    };
    cases.check(
        "planned_ids_created",
        PlannedIds {
            kind: Some(PlannedIdsKind::Created(local(&["row-1", "row-2"]))),
        },
    );
    cases.check(
        "planned_ids_rules_created",
        PlannedIds {
            kind: Some(PlannedIdsKind::RulesCreated(local(&["rule-1"]))),
        },
    );
    cases.check(
        "planned_ids_space_created",
        PlannedIds {
            kind: Some(PlannedIdsKind::SpaceCreated(Box::new(SpaceCreated {
                id: "space-1".into(),
                root: "root-1".into(),
            }))),
        },
    );
    cases.check("planned_ids_none", PlannedIds { kind: None });

    // The deletion of a Space: the request, its two effects, the answers of
    // the host and each way it ends.
    cases.check(
        "submission_delete_space",
        Submission {
            work: Some(SubmissionWork::DeleteSpace(Box::new(DeleteSpace {
                operation: id(0x40),
                store: id(2),
                space: "space-1".into(),
            }))),
        },
    );
    let token = |mount: u64, serial: u64| Some(EffectToken { mount, serial });
    cases.check(
        "event_effect_observe_space",
        event(EventKind::Effect(Box::new(Effect {
            token: token(3, 1),
            kind: Some(EffectKind::ObserveSpace(Box::new(ObserveSpace {
                space: "space-1".into(),
            }))),
        }))),
    );
    let hide = |space: &str, profile: &str, lookup: bool| {
        EffectKind::HideSpace(Box::new(HideSpace {
            operation: id(0x40),
            space: space.into(),
            profile: profile.into(),
            lookup,
        }))
    };
    cases.check(
        "event_effect_hide_space",
        event(EventKind::Effect(Box::new(Effect {
            token: token(3, 2),
            kind: Some(hide("space-1", "Profile 1", false)),
        }))),
    );
    cases.check(
        "event_effect_hide_space_lookup",
        event(EventKind::Effect(Box::new(Effect {
            token: token(4, 1),
            kind: Some(hide("default-space", "Default", true)),
        }))),
    );
    let observed = |kind: SpaceObservedKind| EffectCompletion {
        token: token(3, 1),
        result: Some(EffectCompletionResult::SpaceObserved(Box::new(
            SpaceObserved { kind: Some(kind) },
        ))),
    };
    cases.check(
        "effect_completion_space_present",
        observed(SpaceObservedKind::Present(Box::new(SpacePresent {
            space: "space-1".into(),
            importing: true,
        }))),
    );
    cases.check(
        "effect_completion_space_unavailable",
        observed(SpaceObservedKind::Unavailable(empty())),
    );
    for (name, outcome) in [
        ("hidden", SpaceHideOutcome::Hidden),
        ("not_hidden", SpaceHideOutcome::NotHidden),
        ("unknown", SpaceHideOutcome::Unknown),
    ] {
        cases.check(
            &format!("effect_completion_space_{name}"),
            EffectCompletion {
                token: token(3, 2),
                result: Some(EffectCompletionResult::SpaceHidden(Box::new(SpaceHidden {
                    outcome,
                }))),
            },
        );
    }
    let deletion = |ticket: u64, state: SpaceDeletionState, revision: Option<i64>| {
        completed(
            ticket,
            CompletedResult::SpaceDeletion(Box::new(SpaceDeletion { state, revision })),
        )
    };
    cases.check(
        "event_completed_space_deleted",
        deletion(21, SpaceDeletionState::Deleted, Some(9)),
    );
    for (name, state) in [
        ("not_deleted", SpaceDeletionState::NotDeleted),
        ("importing", SpaceDeletionState::Importing),
        ("last_space", SpaceDeletionState::LastSpace),
        ("unknown", SpaceDeletionState::Unknown),
    ] {
        cases.check(
            &format!("event_completed_space_deletion_{name}"),
            deletion(22, state, None),
        );
    }

    // The unlock of sync: the request and its answer, the status, the two
    // effects and the answers of the host.
    cases.check(
        "submission_unlock_sync",
        Submission {
            work: Some(SubmissionWork::UnlockSync(Box::new(UnlockSync {
                store: id(2),
            }))),
        },
    );
    for (name, ticket, start) in [
        ("started", 31, SyncUnlockStart::Started),
        ("not_enrolled", 32, SyncUnlockStart::NotEnrolled),
    ] {
        cases.check(
            &format!("event_completed_sync_unlock_{name}"),
            completed(
                ticket,
                CompletedResult::SyncUnlock(Box::new(SyncUnlock { start })),
            ),
        );
    }
    // The host's request for a round, and its answer.
    for (name, demand) in [
        ("user", SyncDemand::User),
        ("foreground", SyncDemand::Foreground),
    ] {
        cases.check(
            &format!("submission_request_sync_{name}"),
            Submission {
                work: Some(SubmissionWork::RequestSync(Box::new(RequestSync {
                    store: id(2),
                    demand,
                }))),
            },
        );
    }
    for (name, ticket, outcome) in [
        ("sync_requested", 33, SyncRequestOutcome::Requested),
        ("sync_request_not_ready", 34, SyncRequestOutcome::NotReady),
    ] {
        cases.check(
            &format!("event_completed_{name}"),
            completed(
                ticket,
                CompletedResult::SyncRequested(Box::new(SyncRequested { outcome })),
            ),
        );
    }
    // The invalidation stream: its effect, the three answers to it, the
    // body and the end as submissions, their answers, and the close.
    cases.check(
        "event_effect_open_invalidation_stream",
        event(EventKind::Effect(Box::new(Effect {
            token: token(5, 21),
            kind: Some(EffectKind::OpenInvalidationStream(Box::new(
                OpenInvalidationStream {
                    path: "/sync/invalidations?client_id=device-1".into(),
                },
            ))),
        }))),
    );
    for (name, kind) in [
        (
            "effect_completion_stream_opened",
            StreamOpenedKind::Head(Box::new(StreamHead {
                status: 200,
                content_type: vec!["text/event-stream".into()],
                date: vec!["Sun, 06 Nov 1994 08:49:37 GMT".into()],
                retry_after: Vec::new(),
            })),
        ),
        (
            "effect_completion_stream_opened_503",
            StreamOpenedKind::Head(Box::new(StreamHead {
                status: 503,
                content_type: vec!["application/json".into()],
                date: Vec::new(),
                retry_after: vec!["120".into()],
            })),
        ),
        (
            "effect_completion_stream_no_response",
            StreamOpenedKind::NoResponse(empty()),
        ),
    ] {
        cases.check(
            name,
            EffectCompletion {
                token: token(5, 21),
                result: Some(EffectCompletionResult::StreamOpened(Box::new(
                    StreamOpened { kind: Some(kind) },
                ))),
            },
        );
    }
    cases.check(
        "submission_stream_bytes",
        Submission {
            work: Some(SubmissionWork::StreamBytes(Box::new(StreamBytes {
                store: id(2),
                stream: token(5, 21),
                data: b"event: ready\ndata: {}\n\n".to_vec(),
            }))),
        },
    );
    cases.check(
        "submission_stream_ended",
        Submission {
            work: Some(SubmissionWork::StreamEnded(Box::new(StreamEnded {
                store: id(2),
                stream: token(5, 21),
            }))),
        },
    );
    for (name, outcome) in [
        ("stream_taken", StreamDeliveryOutcome::Taken),
        ("stream_not_current", StreamDeliveryOutcome::NotCurrent),
    ] {
        cases.check(
            &format!("event_completed_{name}"),
            completed(
                34,
                CompletedResult::Stream(Box::new(StreamDelivery { outcome })),
            ),
        );
    }
    cases.check(
        "event_stream_closed",
        event(EventKind::StreamClosed(Box::new(StreamClosed {
            stream: token(5, 21),
        }))),
    );
    // The hints for Chromium: a catch-up, one that the user asked for, and
    // the hints of two Profiles.
    for (name, user_initiated) in [
        ("event_chromium_invalidation_catch_up", false),
        ("event_chromium_invalidation_catch_up_user", true),
    ] {
        cases.check(
            name,
            event(EventKind::ChromiumInvalidation(Box::new(
                ChromiumInvalidation {
                    hints: Some(ChromiumInvalidationHints::CatchUp(Box::new(
                        ChromiumCatchUp { user_initiated },
                    ))),
                },
            ))),
        );
    }
    let types = |ids: &[u32]| ids.iter().map(|id| ChromiumDataType { id: *id }).collect();
    cases.check(
        "event_chromium_invalidation_profiles",
        event(EventKind::ChromiumInvalidation(Box::new(
            ChromiumInvalidation {
                hints: Some(ChromiumInvalidationHints::Profiles(Box::new(
                    ChromiumProfileHints {
                        profiles: vec![
                            ChromiumProfileHint {
                                profile: "6f1c2a9e-4b7d-4e2a-9c1f-0d3b5a7e9f21".into(),
                                data_types: types(&[32904, 37702]),
                                excluding_client: "device-2".into(),
                            },
                            ChromiumProfileHint {
                                profile: "b2d4f6a8-1c3e-4a5b-8d7f-9e0a1b2c3d4e".into(),
                                data_types: types(&[37702]),
                                excluding_client: String::new(),
                            },
                        ],
                    },
                ))),
            },
        ))),
    );
    // The creation of the account's keys: the two submissions, their
    // answers and the effect that has the host create the device key.
    cases.check(
        "submission_create_account_keys",
        Submission {
            work: Some(SubmissionWork::CreateAccountKeys(Box::new(
                CreateAccountKeys { store: id(2) },
            ))),
        },
    );
    cases.check(
        "submission_confirm_recovery",
        Submission {
            work: Some(SubmissionWork::ConfirmRecovery(Box::new(ConfirmRecovery {
                store: id(2),
            }))),
        },
    );
    for (ticket, name, state) in [
        (41, "recovery_code", AccountKeysState::RecoveryCode),
        (42, "confirm_recovery", AccountKeysState::ConfirmRecovery),
        (43, "confirmed", AccountKeysState::Confirmed),
        (44, "join_required", AccountKeysState::JoinRequired),
        (45, "not_signed_in", AccountKeysState::NotSignedIn),
        (46, "unavailable", AccountKeysState::Unavailable),
        (47, "device_key_missing", AccountKeysState::DeviceKeyMissing),
        (
            47,
            "device_key_unavailable",
            AccountKeysState::DeviceKeyUnavailable,
        ),
        (48, "busy", AccountKeysState::Busy),
    ] {
        cases.check(
            &format!("event_completed_account_keys_{name}"),
            completed(
                ticket,
                CompletedResult::AccountKeys(Box::new(AccountKeys { state })),
            ),
        );
    }
    for (ticket, name, outcome) in [
        (51, "confirmed", RecoveryOutcome::Confirmed),
        (52, "wrong_code", RecoveryOutcome::WrongCode),
        (53, "nothing_to_confirm", RecoveryOutcome::NothingToConfirm),
        (54, "join_required", RecoveryOutcome::JoinRequired),
        (55, "not_signed_in", RecoveryOutcome::NotSignedIn),
        (56, "unavailable", RecoveryOutcome::Unavailable),
        (57, "device_key_missing", RecoveryOutcome::DeviceKeyMissing),
        (
            57,
            "device_key_unavailable",
            RecoveryOutcome::DeviceKeyUnavailable,
        ),
        (58, "device_key_changed", RecoveryOutcome::DeviceKeyChanged),
        (59, "busy", RecoveryOutcome::Busy),
    ] {
        cases.check(
            &format!("event_completed_recovery_{name}"),
            completed(
                ticket,
                CompletedResult::Recovery(Box::new(RecoveryConfirmation { outcome })),
            ),
        );
    }
    // The registration of the device: the submission and its answers.
    cases.check(
        "submission_register_device",
        Submission {
            work: Some(SubmissionWork::RegisterDevice(Box::new(RegisterDevice {
                store: id(2),
                name: "Büro Mac".into(),
                platform: "macos".into(),
            }))),
        },
    );
    cases.check(
        "submission_register_device_unnamed",
        Submission {
            work: Some(SubmissionWork::RegisterDevice(Box::new(RegisterDevice {
                store: id(2),
                name: String::new(),
                platform: String::new(),
            }))),
        },
    );
    for (ticket, name, outcome) in [
        (61, "registered", DeviceRegistrationOutcome::Registered),
        (
            62,
            "nothing_to_register",
            DeviceRegistrationOutcome::NothingToRegister,
        ),
        (
            63,
            "confirm_recovery",
            DeviceRegistrationOutcome::ConfirmRecovery,
        ),
        (64, "join_required", DeviceRegistrationOutcome::JoinRequired),
        (65, "revoked", DeviceRegistrationOutcome::Revoked),
        (66, "not_signed_in", DeviceRegistrationOutcome::NotSignedIn),
        (67, "unavailable", DeviceRegistrationOutcome::Unavailable),
        (
            68,
            "device_key_missing",
            DeviceRegistrationOutcome::DeviceKeyMissing,
        ),
        (
            68,
            "device_key_unavailable",
            DeviceRegistrationOutcome::DeviceKeyUnavailable,
        ),
        (
            69,
            "device_key_changed",
            DeviceRegistrationOutcome::DeviceKeyChanged,
        ),
        (70, "busy", DeviceRegistrationOutcome::Busy),
    ] {
        cases.check(
            &format!("event_completed_device_registration_{name}"),
            completed(
                ticket,
                CompletedResult::DeviceRegistration(Box::new(DeviceRegistration { outcome })),
            ),
        );
    }
    // The pairing: the two submissions and their answers.
    cases.check(
        "submission_review_pairing",
        Submission {
            work: Some(SubmissionWork::ReviewPairing(Box::new(ReviewPairing {
                store: id(2),
            }))),
        },
    );
    cases.check(
        "submission_confirm_pairing",
        Submission {
            work: Some(SubmissionWork::ConfirmPairing(Box::new(ConfirmPairing {
                store: id(2),
                choices: None,
            }))),
        },
    );
    // The confirmation with the user's choices: present and empty, and one
    // of each kind.
    cases.check(
        "submission_confirm_pairing_no_choices",
        Submission {
            work: Some(SubmissionWork::ConfirmPairing(Box::new(ConfirmPairing {
                store: id(2),
                choices: Some(PairingChoices::default()),
            }))),
        },
    );
    cases.check(
        "submission_confirm_pairing_choices",
        Submission {
            work: Some(SubmissionWork::ConfirmPairing(Box::new(ConfirmPairing {
                store: id(2),
                choices: Some(PairingChoices {
                    profiles: vec![
                        PairingProfileChoice {
                            profile: "Default".into(),
                            target: Some(PairingProfileChoiceTarget::AccountProfile(
                                "8d6f3c1e-52b7-4f0a-9a3e-0c1d2e3f4a5b".into(),
                            )),
                        },
                        PairingProfileChoice {
                            profile: "Profile 1".into(),
                            target: Some(PairingProfileChoiceTarget::RegisterNew(empty())),
                        },
                    ],
                    account_profiles: vec![PairingAccountProfileChoice {
                        account_profile: "legacy-profile".into(),
                        adopted_by: "Profile 2".into(),
                    }],
                    spaces: vec![
                        PairingSpaceChoice {
                            space: "33AFBE0E-0176-8D78-A9A0-DBA0DD24ADE2".into(),
                            target: Some(PairingSpaceChoiceTarget::AccountSpace(
                                "0b9c7a52-1d3e-4f60-8a71-92b3c4d5e6f7".into(),
                            )),
                        },
                        PairingSpaceChoice {
                            space: "5C1D2E3F-4A5B-6C7D-8E9F-0A1B2C3D4E5F".into(),
                            target: Some(PairingSpaceChoiceTarget::AddAsNew(empty())),
                        },
                    ],
                    ..Default::default()
                }),
            }))),
        },
    );
    for (ticket, name, state) in [
        (71, "nothing_to_choose", PairingReviewState::NothingToChoose),
        (72, "choices_required", PairingReviewState::ChoicesRequired),
        (73, "paired", PairingReviewState::Paired),
        (74, "register_device", PairingReviewState::RegisterDevice),
        (
            75,
            "profiles_unavailable",
            PairingReviewState::ProfilesUnavailable,
        ),
        (76, "not_signed_in", PairingReviewState::NotSignedIn),
        (77, "unavailable", PairingReviewState::Unavailable),
        (
            78,
            "device_key_missing",
            PairingReviewState::DeviceKeyMissing,
        ),
        (
            78,
            "device_key_unavailable",
            PairingReviewState::DeviceKeyUnavailable,
        ),
        (
            79,
            "device_key_changed",
            PairingReviewState::DeviceKeyChanged,
        ),
        (80, "busy", PairingReviewState::Busy),
        (
            105,
            "profile_unresolved",
            PairingReviewState::ProfileUnresolved,
        ),
        (
            106,
            "profile_not_created",
            PairingReviewState::ProfileNotCreated,
        ),
    ] {
        cases.check(
            &format!("event_completed_pairing_review_{name}"),
            completed(
                ticket,
                CompletedResult::PairingReview(Box::new(PairingReview { state, view: None })),
            ),
        );
    }
    // The review with its view: a Profile whose proposal is fixed and one
    // that becomes a new one, a Profile of the account with an empty name,
    // a Space of each side, and a Space whose Profile has no name here.
    cases.check(
        "event_completed_pairing_review_view",
        completed(
            101,
            CompletedResult::PairingReview(Box::new(PairingReview {
                state: PairingReviewState::ChoicesRequired,
                view: Some(PairingView {
                    profiles: vec![
                        PairingLocalProfile {
                            id: "Default".into(),
                            name: "Person 1".into(),
                            is_default: true,
                            proposal: Some(PairingLocalProfileProposal::AccountProfile(
                                "8d6f3c1e-52b7-4f0a-9a3e-0c1d2e3f4a5b".into(),
                            )),
                            fixed: true,
                        },
                        PairingLocalProfile {
                            id: "Profile 1".into(),
                            name: "Büro".into(),
                            is_default: false,
                            proposal: Some(PairingLocalProfileProposal::RegisterNew(empty())),
                            fixed: false,
                        },
                    ],
                    account_profiles: vec![
                        PairingAccountProfile {
                            id: "8d6f3c1e-52b7-4f0a-9a3e-0c1d2e3f4a5b".into(),
                            name: Some("Home".into()),
                            is_default: Some(true),
                            creatable: false,
                        },
                        PairingAccountProfile {
                            id: "legacy-profile".into(),
                            name: Some(String::new()),
                            is_default: Some(false),
                            creatable: false,
                        },
                    ],
                    spaces: vec![PairingLocalSpace {
                        id: "33AFBE0E-0176-8D78-A9A0-DBA0DD24ADE2".into(),
                        profile: "Profile 1".into(),
                        name: "Work".into(),
                        color_hex: "#3A6FF8".into(),
                        icon_name: "phi:phi-icon-view-grid-add".into(),
                    }],
                    account_spaces: vec![
                        PairingAccountSpace {
                            id: "f2a1b0c9-d8e7-4f65-a4b3-c2d1e0f9a8b7".into(),
                            profile: "8d6f3c1e-52b7-4f0a-9a3e-0c1d2e3f4a5b".into(),
                            profile_name: Some("Home".into()),
                            name: "Personal".into(),
                            color_hex: "#FF8800".into(),
                            icon_name: "phi:phi-icon-home".into(),
                            theme: "aurora".into(),
                            overlay_opacity_light: 35,
                            overlay_opacity_dark: -1,
                        },
                        PairingAccountSpace {
                            id: "0b9c7a52-1d3e-4f60-8a71-92b3c4d5e6f7".into(),
                            profile: "legacy-profile".into(),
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
                }),
            })),
        ),
    );
    // A reading that skipped entities, and a Profile of the account that
    // this device cannot read.
    cases.check(
        "event_completed_pairing_review_view_incomplete",
        completed(
            102,
            CompletedResult::PairingReview(Box::new(PairingReview {
                state: PairingReviewState::ChoicesRequired,
                view: Some(PairingView {
                    profiles: vec![PairingLocalProfile {
                        id: "Default".into(),
                        name: "Person 1".into(),
                        is_default: true,
                        proposal: Some(PairingLocalProfileProposal::RegisterNew(empty())),
                        fixed: false,
                    }],
                    account_profiles: vec![PairingAccountProfile {
                        id: "8d6f3c1e-52b7-4f0a-9a3e-0c1d2e3f4a5b".into(),
                        name: None,
                        is_default: None,
                        creatable: false,
                    }],
                    spaces: Vec::new(),
                    account_spaces: Vec::new(),
                    skipped_entities: 3,
                }),
            })),
        ),
    );
    for (ticket, name, outcome) in [
        (81, "paired", PairingOutcome::Paired),
        (82, "nothing_reviewed", PairingOutcome::NothingReviewed),
        (83, "choices_required", PairingOutcome::ChoicesRequired),
        (84, "register_device", PairingOutcome::RegisterDevice),
        (
            85,
            "profiles_unavailable",
            PairingOutcome::ProfilesUnavailable,
        ),
        (86, "not_signed_in", PairingOutcome::NotSignedIn),
        (87, "unavailable", PairingOutcome::Unavailable),
        (88, "device_key_missing", PairingOutcome::DeviceKeyMissing),
        (
            88,
            "device_key_unavailable",
            PairingOutcome::DeviceKeyUnavailable,
        ),
        (89, "device_key_changed", PairingOutcome::DeviceKeyChanged),
        (90, "busy", PairingOutcome::Busy),
        (103, "choices_incomplete", PairingOutcome::ChoicesIncomplete),
        (104, "choices_refused", PairingOutcome::ChoicesRefused),
        (107, "profile_unresolved", PairingOutcome::ProfileUnresolved),
        (
            108,
            "profile_not_created",
            PairingOutcome::ProfileNotCreated,
        ),
        (114, "choices_differ", PairingOutcome::ChoicesDiffer),
    ] {
        cases.check(
            &format!("event_completed_pairing_{name}"),
            completed(
                ticket,
                CompletedResult::Pairing(Box::new(Pairing { outcome })),
            ),
        );
    }
    // The evaluation of the choices of a pairing: the submission with and
    // without choices, the rows of a wizard with each kind of member, and the
    // other answers.
    cases.check(
        "submission_evaluate_pairing",
        Submission {
            work: Some(SubmissionWork::EvaluatePairing(Box::new(EvaluatePairing {
                store: id(2),
                choices: Some(PairingChoices {
                    profiles: vec![PairingProfileChoice {
                        profile: "Profile 1".into(),
                        target: Some(PairingProfileChoiceTarget::AccountProfile(
                            "legacy-profile".into(),
                        )),
                    }],
                    spaces: vec![PairingSpaceChoice {
                        space: "33AFBE0E-0176-8D78-A9A0-DBA0DD24ADE2".into(),
                        target: Some(PairingSpaceChoiceTarget::AccountSpace(
                            "0b9c7a52-1d3e-4f60-8a71-92b3c4d5e6f7".into(),
                        )),
                    }],
                    ..Default::default()
                }),
            }))),
        },
    );
    cases.check(
        "submission_evaluate_pairing_without_choices",
        Submission {
            work: Some(SubmissionWork::EvaluatePairing(Box::new(EvaluatePairing {
                store: id(2),
                choices: None,
            }))),
        },
    );
    let text = |text: &str| {
        Some(PairingSpaceValue {
            kind: Some(PairingSpaceValueKind::Text(text.into())),
        })
    };
    let icon = |icon: &str| {
        Some(PairingSpaceValue {
            kind: Some(PairingSpaceValueKind::Icon(icon.into())),
        })
    };
    let default_value = || {
        Some(PairingSpaceValue {
            kind: Some(PairingSpaceValueKind::DefaultValue(empty())),
        })
    };
    let percent = |percent| {
        Some(PairingSpaceValue {
            kind: Some(PairingSpaceValueKind::Percent(percent)),
        })
    };
    let change = |field, local, account| PairingSpaceChange {
        field,
        local,
        account,
    };
    cases.check(
        "event_completed_pairing_evaluation",
        completed(
            115,
            CompletedResult::PairingEvaluation(Box::new(PairingEvaluation {
                state: PairingEvaluationState::Evaluated,
                options: Some(PairingOptions {
                    profiles: vec![
                        PairingProfileOptions {
                            profile: "Default".into(),
                            selection: Some(PairingProfileOptionsSelection::AccountProfile(
                                "8d6f3c1e-52b7-4f0a-9a3e-0c1d2e3f4a5b".into(),
                            )),
                            fixed: true,
                            options: vec!["8d6f3c1e-52b7-4f0a-9a3e-0c1d2e3f4a5b".into()],
                        },
                        PairingProfileOptions {
                            profile: "Profile 1".into(),
                            selection: Some(PairingProfileOptionsSelection::RegisterNew(empty())),
                            fixed: false,
                            options: vec!["legacy-profile".into(), "third-profile".into()],
                        },
                    ],
                    account_profiles: vec![
                        PairingAccountProfileOptions {
                            account_profile: "legacy-profile".into(),
                            choice: Some(PairingAccountProfileOptionsChoice::AdoptedBy(
                                "Profile 1".into(),
                            )),
                            adopters: vec!["Profile 1".into()],
                            creatable: true,
                        },
                        PairingAccountProfileOptions {
                            account_profile: "third-profile".into(),
                            choice: Some(PairingAccountProfileOptionsChoice::Create(empty())),
                            adopters: Vec::new(),
                            creatable: true,
                        },
                        PairingAccountProfileOptions {
                            account_profile: "fourth-profile".into(),
                            choice: None,
                            adopters: vec!["Profile 1".into()],
                            creatable: false,
                        },
                    ],
                    spaces: vec![
                        PairingSpaceOptions {
                            space: "33AFBE0E-0176-8D78-A9A0-DBA0DD24ADE2".into(),
                            assignment: Some(PairingSpaceOptionsAssignment::AccountSpace(
                                "0b9c7a52-1d3e-4f60-8a71-92b3c4d5e6f7".into(),
                            )),
                            options: vec![
                                "0b9c7a52-1d3e-4f60-8a71-92b3c4d5e6f7".into(),
                                "f2a1b0c9-d8e7-4f65-a4b3-c2d1e0f9a8b7".into(),
                            ],
                            suggestion: None,
                        },
                        PairingSpaceOptions {
                            space: "5C1D2E3F-4A5B-6C7D-8E9F-0A1B2C3D4E5F".into(),
                            assignment: Some(PairingSpaceOptionsAssignment::AddAsNew(empty())),
                            options: vec!["f2a1b0c9-d8e7-4f65-a4b3-c2d1e0f9a8b7".into()],
                            suggestion: None,
                        },
                        PairingSpaceOptions {
                            space: "third-space".into(),
                            assignment: None,
                            options: vec!["f2a1b0c9-d8e7-4f65-a4b3-c2d1e0f9a8b7".into()],
                            suggestion: Some("f2a1b0c9-d8e7-4f65-a4b3-c2d1e0f9a8b7".into()),
                        },
                    ],
                    unassigned_account_spaces: vec!["f2a1b0c9-d8e7-4f65-a4b3-c2d1e0f9a8b7".into()],
                    overwrites: vec![PairingSpaceOverwrite {
                        space: "33AFBE0E-0176-8D78-A9A0-DBA0DD24ADE2".into(),
                        name: "Office".into(),
                        icon_name: "phi:phi-icon-home".into(),
                        changes: vec![
                            change(PairingSpaceField::Name, text("Office"), text("Work")),
                            change(
                                PairingSpaceField::Icon,
                                icon("phi:phi-icon-home"),
                                icon("phi:phi-icon-view-grid-add"),
                            ),
                            change(PairingSpaceField::Color, text("#FF8800"), text("#3A6FF8")),
                            change(PairingSpaceField::Theme, default_value(), text("aurora")),
                            change(
                                PairingSpaceField::OpacityLight,
                                percent(35),
                                default_value(),
                            ),
                            change(PairingSpaceField::OpacityDark, percent(0), percent(80)),
                        ],
                    }],
                    complete: true,
                }),
            })),
        ),
    );
    for (ticket, name, state) in [
        (
            116,
            "choices_refused",
            PairingEvaluationState::ChoicesRefused,
        ),
        (
            117,
            "nothing_reviewed",
            PairingEvaluationState::NothingReviewed,
        ),
        (118, "busy", PairingEvaluationState::Busy),
    ] {
        cases.check(
            &format!("event_completed_pairing_evaluation_{name}"),
            completed(
                ticket,
                CompletedResult::PairingEvaluation(Box::new(PairingEvaluation {
                    state,
                    options: None,
                })),
            ),
        );
    }
    // The replace of the device's data by the account's: its preview, the
    // replace and their answers.
    cases.check(
        "submission_preview_replace",
        Submission {
            work: Some(SubmissionWork::PreviewReplace(Box::new(PreviewReplace {
                store: id(2),
            }))),
        },
    );
    for (name, profiles) in [
        (
            "submission_replace_local_data",
            vec!["Profile 1".into(), "Profile 3".into()],
        ),
        ("submission_replace_local_data_no_profile", Vec::new()),
    ] {
        cases.check(
            name,
            Submission {
                work: Some(SubmissionWork::ReplaceLocalData(Box::new(
                    ReplaceLocalData {
                        store: id(2),
                        operation: id(4),
                        profiles,
                    },
                ))),
            },
        );
    }
    let previewed = |ticket, plan| {
        completed(
            ticket,
            CompletedResult::ReplacePreview(Box::new(ReplacePreview {
                state: ReplacePreviewState::Previewed,
                plan: Some(plan),
            })),
        )
    };
    cases.check(
        "event_completed_replace_preview",
        previewed(
            119,
            ReplacePlan {
                admission: ReplaceAdmission::Replaceable,
                removed_profiles: vec!["Profile 1".into(), "Profile 3".into()],
                device: Some(ReplaceDeviceCounts {
                    profiles: 3,
                    spaces: 4,
                    bookmarks: 120,
                    folders: 9,
                    pins: 7,
                    rules: 2,
                    holds_data: true,
                }),
                account: Some(ReplaceAccountCounts {
                    profiles: 2,
                    spaces: 5,
                    items: Some(ReplaceItemCounts {
                        bookmarks: 340,
                        pins: 11,
                        rules: 3,
                    }),
                }),
            },
        ),
    );
    // The items of the account are unknown, and they are known to be none.
    cases.check(
        "event_completed_replace_preview_unknown_items",
        previewed(
            120,
            ReplacePlan {
                admission: ReplaceAdmission::DefaultUnavailable,
                removed_profiles: Vec::new(),
                device: Some(ReplaceDeviceCounts {
                    profiles: 1,
                    spaces: 1,
                    ..Default::default()
                }),
                account: Some(ReplaceAccountCounts {
                    profiles: 1,
                    spaces: 1,
                    items: None,
                }),
            },
        ),
    );
    cases.check(
        "event_completed_replace_preview_account_empty",
        previewed(
            121,
            ReplacePlan {
                admission: ReplaceAdmission::AccountEmpty,
                removed_profiles: Vec::new(),
                device: Some(ReplaceDeviceCounts {
                    profiles: 1,
                    spaces: 1,
                    ..Default::default()
                }),
                account: Some(ReplaceAccountCounts {
                    profiles: 0,
                    spaces: 1,
                    items: Some(ReplaceItemCounts::default()),
                }),
            },
        ),
    );
    for (ticket, name, state) in [
        (
            122,
            "nothing_reviewed",
            ReplacePreviewState::NothingReviewed,
        ),
        (123, "busy", ReplacePreviewState::Busy),
    ] {
        cases.check(
            &format!("event_completed_replace_preview_{name}"),
            completed(
                ticket,
                CompletedResult::ReplacePreview(Box::new(ReplacePreview { state, plan: None })),
            ),
        );
    }
    let replacement = |ticket, outcome, profiles: &[&str]| {
        completed(
            ticket,
            CompletedResult::LocalReplacement(Box::new(LocalReplacement {
                outcome,
                profiles: profiles.iter().map(|id| (*id).into()).collect(),
            })),
        )
    };
    cases.check(
        "event_completed_local_replacement_replaced",
        replacement(
            124,
            LocalReplacementOutcome::Replaced,
            &["Profile 1", "Profile 3"],
        ),
    );
    cases.check(
        "event_completed_local_replacement_replaced_no_profile",
        replacement(125, LocalReplacementOutcome::Replaced, &[]),
    );
    // ABI 1.44: the data is replaced, and a native Profile is not removed yet.
    cases.check(
        "event_completed_local_replacement_profiles_remain",
        replacement(137, LocalReplacementOutcome::ProfilesRemain, &["Profile 3"]),
    );
    for (ticket, name, outcome) in [
        (
            126,
            "nothing_reviewed",
            LocalReplacementOutcome::NothingReviewed,
        ),
        (127, "account_empty", LocalReplacementOutcome::AccountEmpty),
        (
            128,
            "default_unavailable",
            LocalReplacementOutcome::DefaultUnavailable,
        ),
        (129, "history", LocalReplacementOutcome::History),
        (130, "pending_work", LocalReplacementOutcome::PendingWork),
        (131, "imported_data", LocalReplacementOutcome::ImportedData),
        (
            132,
            "profile_not_deletable",
            LocalReplacementOutcome::ProfileNotDeletable,
        ),
        (
            133,
            "operation_reused",
            LocalReplacementOutcome::OperationReused,
        ),
        (134, "paired", LocalReplacementOutcome::Paired),
        (135, "busy", LocalReplacementOutcome::Busy),
        (136, "plan_changed", LocalReplacementOutcome::PlanChanged),
    ] {
        cases.check(
            &format!("event_completed_local_replacement_{name}"),
            replacement(ticket, outcome, &[]),
        );
    }
    // A new Profile: the submission, the list of the creations that are not
    // finished, and their answers.
    cases.check(
        "submission_add_profile",
        Submission {
            work: Some(SubmissionWork::AddProfile(Box::new(AddProfile {
                operation: id(4),
                store: id(2),
                name: "Work".into(),
            }))),
        },
    );
    cases.check(
        "submission_list_profile_additions",
        Submission {
            work: Some(SubmissionWork::ListProfileAdditions(Box::new(
                ListProfileAdditions { store: id(2) },
            ))),
        },
    );
    let added = |ticket, outcome, profile: &str, name: &str| {
        completed(
            ticket,
            CompletedResult::ProfileAddition(Box::new(ProfileAddition {
                outcome,
                profile: profile.into(),
                name: name.into(),
            })),
        )
    };
    cases.check(
        "event_completed_profile_addition_added",
        added(153, ProfileAdditionOutcome::Added, "Profile 2", "Work"),
    );
    for (ticket, name, outcome) in [
        (154, "name_taken", ProfileAdditionOutcome::NameTaken),
        (155, "not_created", ProfileAdditionOutcome::NotCreated),
        (156, "gone", ProfileAdditionOutcome::Gone),
        (157, "unresolved", ProfileAdditionOutcome::Unresolved),
        (158, "unavailable", ProfileAdditionOutcome::Unavailable),
        (159, "not_now", ProfileAdditionOutcome::NotNow),
        (
            160,
            "operation_reused",
            ProfileAdditionOutcome::OperationReused,
        ),
    ] {
        cases.check(
            &format!("event_completed_profile_addition_{name}"),
            added(ticket, outcome, "", ""),
        );
    }
    // The user's rename of a Profile: the submission and its answers.
    cases.check(
        "submission_rename_local_profile",
        Submission {
            work: Some(SubmissionWork::RenameLocalProfile(Box::new(
                RenameLocalProfile {
                    operation: id(4),
                    store: id(2),
                    profile: "Profile 3".into(),
                    name: "Büro".into(),
                },
            ))),
        },
    );
    for (ticket, name, outcome) in [
        (170, "renamed", LocalProfileRenameOutcome::Renamed),
        (171, "unchanged", LocalProfileRenameOutcome::Unchanged),
        (172, "name_taken", LocalProfileRenameOutcome::NameTaken),
        (173, "not_renamed", LocalProfileRenameOutcome::NotRenamed),
        (174, "gone", LocalProfileRenameOutcome::Gone),
        (175, "unavailable", LocalProfileRenameOutcome::Unavailable),
        (176, "unresolved", LocalProfileRenameOutcome::Unresolved),
        (177, "not_now", LocalProfileRenameOutcome::NotNow),
        (
            178,
            "operation_reused",
            LocalProfileRenameOutcome::OperationReused,
        ),
    ] {
        let name_of = if name == "renamed" { "Büro (2)" } else { "" };
        cases.check(
            &format!("event_completed_local_profile_rename_{name}"),
            completed(
                ticket,
                CompletedResult::LocalProfileRename(Box::new(LocalProfileRename {
                    outcome,
                    name: name_of.into(),
                })),
            ),
        );
    }
    // ABI 1.45: the user's deletion of a Profile, its preview and the
    // listing of open deletions.
    cases.check(
        "submission_preview_profile_deletion",
        Submission {
            work: Some(SubmissionWork::PreviewProfileDeletion(Box::new(
                PreviewProfileDeletion {
                    store: id(2),
                    profile: "Profile 3".into(),
                },
            ))),
        },
    );
    cases.check(
        "submission_delete_local_profile",
        Submission {
            work: Some(SubmissionWork::DeleteLocalProfile(Box::new(
                DeleteLocalProfile {
                    operation: id(4),
                    store: id(2),
                    profile: "Profile 3".into(),
                    spaces: vec!["space-desk".into(), "space-attic".into()],
                },
            ))),
        },
    );
    cases.check(
        "submission_cancel_local_profile_deletion",
        Submission {
            work: Some(SubmissionWork::CancelLocalProfileDeletion(Box::new(
                CancelLocalProfileDeletion {
                    operation: id(4),
                    store: id(2),
                    profile: "Profile 3".into(),
                },
            ))),
        },
    );
    cases.check(
        "submission_make_profile_device_only",
        Submission {
            work: Some(SubmissionWork::MakeProfileDeviceOnly(Box::new(
                MakeProfileDeviceOnly {
                    store: id(2),
                    profile: "Profile 3".into(),
                    remove_from_account: true,
                },
            ))),
        },
    );
    for (ticket, name, outcome, refusal, revision) in [
        (
            453,
            "removed",
            ProfileDeviceOnlyOutcome::Removed,
            ProfileDeviceOnlyRefusal::Unspecified,
            78,
        ),
        (
            454,
            "already",
            ProfileDeviceOnlyOutcome::Already,
            ProfileDeviceOnlyRefusal::Unspecified,
            0,
        ),
        (
            455,
            "refused_in_account",
            ProfileDeviceOnlyOutcome::Refused,
            ProfileDeviceOnlyRefusal::InAccount,
            0,
        ),
    ] {
        cases.check(
            &format!("event_completed_profile_device_only_{name}"),
            completed(
                ticket,
                CompletedResult::ProfileDeviceOnly(Box::new(ProfileDeviceOnly {
                    outcome,
                    refusal,
                    revision,
                })),
            ),
        );
    }
    guest_transfer_cases(&mut cases);
    cases.check(
        "submission_list_profile_deletions",
        Submission {
            work: Some(SubmissionWork::ListProfileDeletions(Box::new(
                ListProfileDeletions { store: id(2) },
            ))),
        },
    );
    cases.check(
        "event_completed_profile_deletion_preview",
        completed(
            450,
            CompletedResult::ProfileDeletionPreview(Box::new(ProfileDeletionPreview {
                refusal: ProfileDeletionRefusal::Unspecified,
                refused_space: String::new(),
                spaces: vec![
                    SpaceRemoval {
                        space: "space-attic".into(),
                        name: "Attic".into(),
                        bookmarks: 3,
                        folders: 1,
                        pins: 2,
                        other_rows: 4,
                        rules: 1,
                    },
                    SpaceRemoval {
                        space: "space-desk".into(),
                        name: "Desk \u{fc}".into(),
                        bookmarks: 1,
                        ..Default::default()
                    },
                ],
                profile_pins: 5,
                open: Some(OpenProfileDeletion {
                    profile: "Profile 3".into(),
                    operation: Vec::new(),
                    stage: OpenProfileDeletionStage::Spaces,
                    spaces_left: 2,
                    spaces_deleted: 1,
                }),
            })),
        ),
    );
    cases.check(
        "event_completed_profile_deletion_preview_refused",
        completed(
            451,
            CompletedResult::ProfileDeletionPreview(Box::new(ProfileDeletionPreview {
                refusal: ProfileDeletionRefusal::SpaceNotDeletable,
                refused_space: "space.incognito.1".into(),
                ..Default::default()
            })),
        ),
    );
    for (ticket, name, outcome, refusal, space, revision) in [
        (
            452,
            "deleted",
            LocalProfileDeletionOutcome::Deleted,
            ProfileDeletionRefusal::Unspecified,
            "",
            77,
        ),
        (
            453,
            "refused_agent_running",
            LocalProfileDeletionOutcome::Refused,
            ProfileDeletionRefusal::AgentRunning,
            "",
            0,
        ),
        (
            454,
            "refused_space_not_deletable",
            LocalProfileDeletionOutcome::Refused,
            ProfileDeletionRefusal::SpaceNotDeletable,
            "default-space",
            0,
        ),
        (
            455,
            "not_deleted_space",
            LocalProfileDeletionOutcome::NotDeleted,
            ProfileDeletionRefusal::Unspecified,
            "space-desk",
            0,
        ),
        (
            456,
            "not_deleted",
            LocalProfileDeletionOutcome::NotDeleted,
            ProfileDeletionRefusal::Unspecified,
            "",
            0,
        ),
        (
            457,
            "unresolved",
            LocalProfileDeletionOutcome::Unresolved,
            ProfileDeletionRefusal::Unspecified,
            "",
            0,
        ),
        (
            458,
            "unavailable",
            LocalProfileDeletionOutcome::Unavailable,
            ProfileDeletionRefusal::Unspecified,
            "",
            0,
        ),
        (
            459,
            "operation_reused",
            LocalProfileDeletionOutcome::OperationReused,
            ProfileDeletionRefusal::Unspecified,
            "",
            0,
        ),
    ] {
        cases.check(
            &format!("event_completed_local_profile_deletion_{name}"),
            completed(
                ticket,
                CompletedResult::LocalProfileDeletion(Box::new(LocalProfileDeletion {
                    outcome,
                    refusal,
                    space: space.into(),
                    revision,
                })),
            ),
        );
    }
    cases.check(
        "event_completed_profile_deletions",
        completed(
            460,
            CompletedResult::ProfileDeletions(Box::new(ProfileDeletions {
                deletions: vec![
                    OpenProfileDeletion {
                        profile: "Profile 3".into(),
                        operation: id(4),
                        stage: OpenProfileDeletionStage::Dispatched,
                        spaces_left: 0,
                        spaces_deleted: 2,
                    },
                    OpenProfileDeletion {
                        profile: "Profile 4".into(),
                        operation: Vec::new(),
                        stage: OpenProfileDeletionStage::Spaces,
                        spaces_left: 1,
                        spaces_deleted: 1,
                    },
                ],
            })),
        ),
    );
    cases.check(
        "event_completed_profile_deletions_none",
        completed(461, CompletedResult::ProfileDeletions(Box::default())),
    );
    cases.check(
        "submission_read_held_input",
        Submission {
            work: Some(SubmissionWork::ReadHeldInput(Box::new(ReadHeldInput {
                store: id(2),
            }))),
        },
    );
    cases.check(
        "event_completed_held_input",
        completed(
            470,
            CompletedResult::HeldInput(Box::new(HeldInput {
                store: id(2),
                revision: 41,
                pin_input_unclassified: false,
                inbound: vec![
                    InboundHeldCount {
                        family: None,
                        reason: InboundHold::Unreadable,
                        count: 2,
                    },
                    InboundHeldCount {
                        family: Some(Family::Pins),
                        reason: InboundHold::AwaitingLanding,
                        count: 3,
                    },
                    InboundHeldCount {
                        family: Some(Family::Spaces),
                        reason: InboundHold::AwaitingProfile,
                        count: 1,
                    },
                    InboundHeldCount {
                        family: Some(Family::Settings),
                        reason: InboundHold::UnsupportedValue,
                        count: 1,
                    },
                ],
                outbound: vec![
                    OutboundHeldCount {
                        family: Family::Bookmarks,
                        reason: OutboundHold::Stopped,
                        count: 1,
                    },
                    OutboundHeldCount {
                        family: Family::Settings,
                        reason: OutboundHold::EditWaiting,
                        count: 4,
                    },
                ],
            })),
        ),
    );
    cases.check(
        "event_completed_held_input_unclassified",
        completed(
            471,
            CompletedResult::HeldInput(Box::new(HeldInput {
                store: id(2),
                revision: 0,
                pin_input_unclassified: true,
                inbound: vec![InboundHeldCount {
                    family: Some(Family::Rules),
                    reason: InboundHold::Contradictory,
                    count: 1,
                }],
                outbound: Vec::new(),
            })),
        ),
    );
    let deletion = || DeleteBookmarks {
        ids: vec!["tab-1".into(), "tab-2".into()],
        owner: Some(SpaceOwner {
            profile: "Default".into(),
            space: Some(SpaceRef {
                kind: Some(SpaceRefKind::Space("space-a".into())),
            }),
        }),
    };
    cases.check(
        "submission_preview_bookmark_deletion",
        Submission {
            work: Some(SubmissionWork::PreviewBookmarkDeletion(Box::new(
                PreviewBookmarkDeletion {
                    store: id(2),
                    deletion: Some(deletion()),
                },
            ))),
        },
    );
    cases.check(
        "submission_read_bookmark_deletion_warnings",
        Submission {
            work: Some(SubmissionWork::ReadBookmarkDeletionWarnings(Box::new(
                ReadBookmarkDeletionWarnings {
                    store: id(2),
                    after: Some(BookmarkDeletionWarningCursor {
                        revision: 12,
                        batch: id(7),
                    }),
                },
            ))),
        },
    );
    cases.check(
        "submission_read_bookmark_deletion_warnings_first",
        Submission {
            work: Some(SubmissionWork::ReadBookmarkDeletionWarnings(Box::new(
                ReadBookmarkDeletionWarnings {
                    store: id(2),
                    after: None,
                },
            ))),
        },
    );
    cases.check(
        "event_completed_bookmark_deletion_preview",
        completed(
            480,
            CompletedResult::BookmarkDeletionPreview(Box::new(BookmarkDeletionPreview {
                store: id(2),
                revision: 33,
                rejected: None,
                roots: 2,
                folder_roots: 1,
                bookmarks: 5,
                folders: 2,
                splits: 1,
                on_account: 4,
            })),
        ),
    );
    cases.check(
        "event_completed_bookmark_deletion_preview_refused",
        completed(
            481,
            CompletedResult::BookmarkDeletionPreview(Box::new(BookmarkDeletionPreview {
                store: id(2),
                revision: 33,
                rejected: Some(Rejection {
                    code: RejectionCode::ProtectedRoot,
                    repair_case: Vec::new(),
                }),
                ..Default::default()
            })),
        ),
    );
    cases.check(
        "event_completed_bookmark_deletion_warnings",
        completed(
            482,
            CompletedResult::BookmarkDeletionWarnings(Box::new(BookmarkDeletionWarnings {
                warnings: vec![
                    BookmarkDeletionWarning {
                        batch: id(7),
                        rejected_descendants: 2,
                    },
                    BookmarkDeletionWarning {
                        batch: id(9),
                        rejected_descendants: 1,
                    },
                ],
                after: Some(BookmarkDeletionWarningCursor {
                    revision: 12,
                    batch: id(9),
                }),
                more: true,
            })),
        ),
    );
    cases.check(
        "event_completed_bookmark_deletion_warnings_none",
        completed(
            483,
            CompletedResult::BookmarkDeletionWarnings(Box::default()),
        ),
    );
    let contribution = |candidate: u64, source: &str| {
        Some(PinRepairContribution {
            candidate,
            source: source.into(),
        })
    };
    let source = |row: &str, revision: i64| PinRepairSource {
        row: row.into(),
        revision,
    };
    cases.check(
        "submission_read_pin_repair_cases",
        Submission {
            work: Some(SubmissionWork::ReadPinRepairCases(Box::new(
                ReadPinRepairCases { store: id(2) },
            ))),
        },
    );
    cases.check(
        "submission_record_pin_repair_decision",
        command(
            61,
            None,
            CommandKind::RecordPinRepairDecision(Box::new(RecordPinRepairDecision {
                repair_case: id(17),
                evidence_digest: vec![18; 32],
                generation: 4,
                sources: vec![
                    source("pin-a", 12),
                    source("pin-b", 13),
                    source("pin-c", 14),
                    source("pin-d", 15),
                ],
                choices: vec![
                    PinRepairChoice {
                        contribution: contribution(1, "pin-a"),
                        action: Some(PinRepairChoiceAction::Archive(empty())),
                    },
                    PinRepairChoice {
                        contribution: contribution(2, "pin-b"),
                        action: Some(PinRepairChoiceAction::Keep(Box::new(PinRepairKeep {
                            partner: contribution(3, "pin-c"),
                        }))),
                    },
                    PinRepairChoice {
                        contribution: contribution(3, "pin-c"),
                        action: Some(PinRepairChoiceAction::Keep(Box::new(PinRepairKeep {
                            partner: contribution(2, "pin-b"),
                        }))),
                    },
                    PinRepairChoice {
                        contribution: contribution(4, "pin-d"),
                        action: Some(PinRepairChoiceAction::Keep(Box::default())),
                    },
                ],
            })),
        ),
    );
    cases.check(
        "submission_apply_pin_repair",
        command(
            62,
            None,
            CommandKind::ApplyPinRepair(Box::new(ApplyPinRepair {
                repair_case: id(17),
                evidence_digest: vec![18; 32],
                decision: id(61),
                generation: 4,
            })),
        ),
    );
    cases.check(
        "event_completed_pin_repair_cases",
        completed(
            490,
            CompletedResult::PinRepairCases(Box::new(PinRepairCases {
                store: id(2),
                revision: 44,
                cases: vec![
                    PinRepairCase {
                        repair_case: id(17),
                        evidence_digest: vec![18; 32],
                        generation: 4,
                        decidable: true,
                        sources: vec![source("pin-a", 12), source("pin-b", 13)],
                        contributions: vec![
                            PinRepairCaseContribution {
                                contribution: contribution(1, "pin-a"),
                                owner_kind: PinRepairOwnerKind::Space,
                                owner_group: 0,
                            },
                            PinRepairCaseContribution {
                                contribution: contribution(2, "pin-b"),
                                owner_kind: PinRepairOwnerKind::Profile,
                                owner_group: 1,
                            },
                        ],
                        decision: Some(PinRepairCaseDecision {
                            operation: id(61),
                            planned: vec![
                                PinRepairPlannedRow {
                                    contribution: contribution(1, "pin-a"),
                                    row: "pin-new-a".into(),
                                    partner: Some("pin-new-b".into()),
                                },
                                PinRepairPlannedRow {
                                    contribution: contribution(2, "pin-b"),
                                    row: "pin-new-b".into(),
                                    partner: None,
                                },
                            ],
                        }),
                    },
                    PinRepairCase {
                        repair_case: id(19),
                        evidence_digest: vec![20; 32],
                        generation: 4,
                        decidable: false,
                        sources: vec![source("pin-e", 3)],
                        contributions: vec![PinRepairCaseContribution {
                            contribution: contribution(7, "pin-e"),
                            owner_kind: PinRepairOwnerKind::App,
                            owner_group: 0,
                        }],
                        decision: None,
                    },
                ],
            })),
        ),
    );
    cases.check(
        "event_completed_pin_repair_cases_none",
        completed(
            491,
            CompletedResult::PinRepairCases(Box::new(PinRepairCases {
                store: id(2),
                revision: 7,
                ..Default::default()
            })),
        ),
    );
    cases.check(
        "event_completed_held_input_none",
        completed(
            472,
            CompletedResult::HeldInput(Box::new(HeldInput {
                store: id(2),
                revision: 7,
                ..Default::default()
            })),
        ),
    );
    cases.check(
        "effect_completion_profile_present_agent",
        EffectCompletion {
            token: Some(EffectToken {
                mount: 3,
                serial: 9,
            }),
            result: Some(EffectCompletionResult::ProfileObserved(Box::new(
                ProfileObserved {
                    kind: Some(ProfileObservedKind::Present(Box::new(ProfilePresent {
                        profile: "Profile 3".into(),
                        incarnation: vec![7; 32],
                        importing: false,
                        agent: true,
                    }))),
                },
            ))),
        },
    );
    cases.check(
        "event_completed_profile_additions",
        completed(
            161,
            CompletedResult::ProfileAdditions(Box::new(ProfileAdditions {
                additions: vec![
                    PendingProfileAddition {
                        operation: id(5),
                        name: "Work".into(),
                    },
                    PendingProfileAddition {
                        operation: id(6),
                        name: "Play".into(),
                    },
                ],
                more: true,
            })),
        ),
    );
    cases.check(
        "event_completed_profile_additions_none",
        completed(162, CompletedResult::ProfileAdditions(Box::default())),
    );
    // Where a setup stands, and the cancellation of a join.
    cases.check(
        "submission_inspect_setup",
        Submission {
            work: Some(SubmissionWork::InspectSetup(Box::new(InspectSetup {
                store: id(2),
            }))),
        },
    );
    cases.check(
        "submission_cancel_join",
        Submission {
            work: Some(SubmissionWork::CancelJoin(Box::new(CancelJoin {
                store: id(2),
            }))),
        },
    );
    let stood = |ticket, stage, waiting: bool| {
        completed(
            ticket,
            CompletedResult::SetupState(Box::new(SetupState {
                stage,
                busy: waiting,
                review_waits: waiting,
                verification_code: String::new(),
            })),
        )
    };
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
        cases.check(
            &format!("event_completed_setup_state_{name}"),
            stood(ticket, stage, false),
        );
    }
    cases.check(
        "event_completed_setup_state_waiting",
        stood(146, SetupStage::Joined, true),
    );
    // The join by approval, the approving side (ABI 1.60).
    cases.check(
        "submission_list_join_requests",
        Submission {
            work: Some(SubmissionWork::ListJoinRequests(Box::new(
                ListJoinRequests { store: id(2) },
            ))),
        },
    );
    cases.check(
        "submission_approve_join_request",
        Submission {
            work: Some(SubmissionWork::ApproveJoinRequest(Box::new(
                ApproveJoinRequest {
                    store: id(2),
                    request_id: "5b0c7e1e-3f9a-4c1d-8e2b-6a7d9c0f1e23".into(),
                    verification_code: "K7QP-3M2A".into(),
                },
            ))),
        },
    );
    cases.check(
        "submission_deny_join_request",
        Submission {
            work: Some(SubmissionWork::DenyJoinRequest(Box::new(DenyJoinRequest {
                store: id(2),
                request_id: "5b0c7e1e-3f9a-4c1d-8e2b-6a7d9c0f1e23".into(),
            }))),
        },
    );
    cases.check(
        "event_completed_join_requests_listed",
        completed(
            164,
            CompletedResult::JoinRequests(Box::new(JoinRequests {
                outcome: JoinRequestsOutcome::Listed,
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
            })),
        ),
    );
    // ABI 1.61: the account's pending request to start over.
    cases.check(
        "event_completed_join_requests_listed_start_over",
        completed(
            164,
            CompletedResult::JoinRequests(Box::new(JoinRequests {
                outcome: JoinRequestsOutcome::Listed,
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
            })),
        ),
    );
    for (name, outcome) in [
        ("listed_empty", JoinRequestsOutcome::Listed),
        ("not_signed_in", JoinRequestsOutcome::NotSignedIn),
        ("unavailable", JoinRequestsOutcome::Unavailable),
        ("busy", JoinRequestsOutcome::Busy),
    ] {
        cases.check(
            &format!("event_completed_join_requests_{name}"),
            completed(
                165,
                CompletedResult::JoinRequests(Box::new(JoinRequests {
                    outcome,
                    requests: Vec::new(),
                    start_over: None,
                })),
            ),
        );
    }
    for (name, outcome) in [
        ("approved", JoinRequestDecisionOutcome::Approved),
        ("denied", JoinRequestDecisionOutcome::Denied),
        (
            "declined_start_over",
            JoinRequestDecisionOutcome::DeclinedStartOver,
        ),
        (
            "already_resolved",
            JoinRequestDecisionOutcome::AlreadyResolved,
        ),
        ("expired", JoinRequestDecisionOutcome::Expired),
        ("changed", JoinRequestDecisionOutcome::Changed),
        ("not_ready", JoinRequestDecisionOutcome::NotReady),
        ("not_enrolled", JoinRequestDecisionOutcome::NotEnrolled),
        ("not_signed_in", JoinRequestDecisionOutcome::NotSignedIn),
        ("unavailable", JoinRequestDecisionOutcome::Unavailable),
        ("busy", JoinRequestDecisionOutcome::Busy),
    ] {
        cases.check(
            &format!("event_completed_join_request_decision_{name}"),
            completed(
                166,
                CompletedResult::JoinRequestDecision(Box::new(JoinRequestDecision { outcome })),
            ),
        );
    }
    // The join by approval, the asking side (ABI 1.59).
    cases.check(
        "submission_join_by_approval",
        Submission {
            work: Some(SubmissionWork::JoinByApproval(Box::new(JoinByApproval {
                store: id(2),
                name: "Büro Mac".into(),
                platform: "macos".into(),
            }))),
        },
    );
    cases.check(
        "submission_check_join_approval",
        Submission {
            work: Some(SubmissionWork::CheckJoinApproval(Box::new(
                CheckJoinApproval { store: id(2) },
            ))),
        },
    );
    let approval = |ticket, outcome, code: &str, expires_ms| {
        completed(
            ticket,
            CompletedResult::JoinApproval(Box::new(JoinApproval {
                outcome,
                verification_code: code.into(),
                expires_ms,
            })),
        )
    };
    cases.check(
        "event_completed_join_approval_waiting",
        approval(
            159,
            JoinApprovalOutcome::Waiting,
            "K7QP-3M2A",
            1_796_379_972_345,
        ),
    );
    cases.check(
        "event_completed_join_approval_waiting_expiry_unknown",
        approval(160, JoinApprovalOutcome::Waiting, "K7QP-3M2A", 0),
    );
    for (name, outcome) in [
        ("approved", JoinApprovalOutcome::Approved),
        ("denied", JoinApprovalOutcome::Denied),
        ("expired", JoinApprovalOutcome::Expired),
        ("cancelled", JoinApprovalOutcome::Cancelled),
        ("too_many_pending", JoinApprovalOutcome::TooManyPending),
        ("not_joinable", JoinApprovalOutcome::NotJoinable),
        ("not_signed_in", JoinApprovalOutcome::NotSignedIn),
        ("unavailable", JoinApprovalOutcome::Unavailable),
        ("device_key_missing", JoinApprovalOutcome::DeviceKeyMissing),
        (
            "device_key_unavailable",
            JoinApprovalOutcome::DeviceKeyUnavailable,
        ),
        ("device_key_changed", JoinApprovalOutcome::DeviceKeyChanged),
        ("busy", JoinApprovalOutcome::Busy),
        ("nothing_staged", JoinApprovalOutcome::NothingStaged),
        ("refused", JoinApprovalOutcome::Refused),
    ] {
        cases.check(
            &format!("event_completed_join_approval_{name}"),
            approval(163, outcome, "", 0),
        );
    }
    cases.check(
        "event_completed_setup_state_awaiting_approval",
        completed(
            161,
            CompletedResult::SetupState(Box::new(SetupState {
                stage: SetupStage::AwaitingApproval,
                busy: false,
                review_waits: false,
                verification_code: "K7QP-3M2A".into(),
            })),
        ),
    );
    cases.check(
        "event_completed_join_cancellation_unavailable",
        completed(
            162,
            CompletedResult::JoinCancellation(Box::new(JoinCancellation {
                outcome: JoinCancellationOutcome::Unavailable,
                device_registered: false,
            })),
        ),
    );
    // Asking to start sync over (ABI 1.64).
    cases.check(
        "submission_start_over",
        Submission {
            work: Some(SubmissionWork::StartOver(Box::new(StartOver {
                store: id(2),
                name: "Büro Mac".into(),
                platform: "macos".into(),
            }))),
        },
    );
    cases.check(
        "submission_read_start_over",
        Submission {
            work: Some(SubmissionWork::ReadStartOver(Box::new(ReadStartOver {
                store: id(2),
            }))),
        },
    );
    cases.check(
        "submission_cancel_start_over",
        Submission {
            work: Some(SubmissionWork::CancelStartOver(Box::new(CancelStartOver {
                store: id(2),
            }))),
        },
    );
    cases.check(
        "submission_finish_start_over",
        Submission {
            work: Some(SubmissionWork::FinishStartOver(Box::new(FinishStartOver {
                store: id(2),
            }))),
        },
    );
    let start_over = |ticket, state: StartOverState| {
        completed(ticket, CompletedResult::StartOver(Box::new(state)))
    };
    let dated = |outcome, execute_after_ms, code: &str| StartOverState {
        outcome,
        execute_after_ms,
        verification_code: code.into(),
        ..StartOverState::default()
    };
    cases.check(
        "event_completed_start_over_pending",
        start_over(
            171,
            dated(StartOverOutcome::Pending, 1_796_551_872_345, "K7QP-3M2A"),
        ),
    );
    cases.check(
        "event_completed_start_over_ready",
        start_over(
            172,
            dated(StartOverOutcome::Ready, 1_796_551_872_345, "K7QP-3M2A"),
        ),
    );
    cases.check(
        "event_completed_start_over_devices_active",
        start_over(
            173,
            StartOverState {
                outcome: StartOverOutcome::DevicesActive,
                last_active_ms: 1_795_162_150_123,
                device_name: "Office Mac".into(),
                ..StartOverState::default()
            },
        ),
    );
    cases.check(
        "event_completed_start_over_blocked",
        start_over(
            174,
            StartOverState {
                outcome: StartOverOutcome::Blocked,
                last_active_ms: 1_795_162_150_123,
                ..StartOverState::default()
            },
        ),
    );
    cases.check(
        "event_completed_start_over_request_exists",
        start_over(
            175,
            dated(StartOverOutcome::RequestExists, 1_796_551_872_345, ""),
        ),
    );
    cases.check(
        "event_completed_start_over_too_early",
        start_over(
            176,
            dated(StartOverOutcome::TooEarly, 1_796_551_872_345, ""),
        ),
    );
    for (name, outcome) in [
        ("approved", StartOverOutcome::Approved),
        ("denied", StartOverOutcome::Denied),
        ("expired", StartOverOutcome::Expired),
        ("executed", StartOverOutcome::Executed),
        ("none", StartOverOutcome::None),
        (
            "stale_authentication",
            StartOverOutcome::StaleAuthentication,
        ),
        ("account_empty", StartOverOutcome::AccountEmpty),
        ("device_known", StartOverOutcome::DeviceKnown),
        ("conflict", StartOverOutcome::Conflict),
        ("not_offered", StartOverOutcome::NotOffered),
        ("not_joinable", StartOverOutcome::NotJoinable),
        ("not_signed_in", StartOverOutcome::NotSignedIn),
        ("unavailable", StartOverOutcome::Unavailable),
        ("device_key_missing", StartOverOutcome::DeviceKeyMissing),
        (
            "device_key_unavailable",
            StartOverOutcome::DeviceKeyUnavailable,
        ),
        ("busy", StartOverOutcome::Busy),
    ] {
        cases.check(
            &format!("event_completed_start_over_{name}"),
            start_over(177, dated(outcome, 0, "")),
        );
    }
    cases.check(
        "event_completed_account_keys_start_over_pending",
        completed(
            178,
            CompletedResult::AccountKeys(Box::new(AccountKeys {
                state: AccountKeysState::StartOverPending,
            })),
        ),
    );
    cases.check(
        "event_completed_setup_state_start_over_pending",
        completed(
            179,
            CompletedResult::SetupState(Box::new(SetupState {
                stage: SetupStage::StartOverPending,
                busy: false,
                review_waits: false,
                verification_code: String::new(),
            })),
        ),
    );
    let join_cancelled = |ticket, outcome, device_registered| {
        completed(
            ticket,
            CompletedResult::JoinCancellation(Box::new(JoinCancellation {
                outcome,
                device_registered,
            })),
        )
    };
    for (ticket, name, outcome) in [
        (147, "cancelled", JoinCancellationOutcome::Cancelled),
        (
            148,
            "nothing_staged",
            JoinCancellationOutcome::NothingStaged,
        ),
        (
            149,
            "pairing_staged",
            JoinCancellationOutcome::PairingStaged,
        ),
        (150, "paired", JoinCancellationOutcome::Paired),
        (151, "busy", JoinCancellationOutcome::Busy),
    ] {
        cases.check(
            &format!("event_completed_join_cancellation_{name}"),
            join_cancelled(ticket, outcome, false),
        );
    }
    cases.check(
        "event_completed_join_cancellation_cancelled_registered",
        join_cancelled(152, JoinCancellationOutcome::Cancelled, true),
    );
    // The cancellation of a staged pairing: the submission and its answers.
    cases.check(
        "submission_cancel_pairing",
        Submission {
            work: Some(SubmissionWork::CancelPairing(Box::new(CancelPairing {
                store: id(2),
            }))),
        },
    );
    for (ticket, name, outcome) in [
        (110, "cancelled", PairingCancellationOutcome::Cancelled),
        (
            111,
            "nothing_staged",
            PairingCancellationOutcome::NothingStaged,
        ),
        (112, "paired", PairingCancellationOutcome::Paired),
        (113, "busy", PairingCancellationOutcome::Busy),
    ] {
        cases.check(
            &format!("event_completed_pairing_cancellation_{name}"),
            completed(
                ticket,
                CompletedResult::PairingCancellation(Box::new(PairingCancellation { outcome })),
            ),
        );
    }
    // The join with the recovery code: the submission and its answers.
    cases.check(
        "submission_join_with_recovery",
        Submission {
            work: Some(SubmissionWork::JoinWithRecovery(Box::new(
                JoinWithRecovery {
                    store: id(2),
                    name: "Büro Mac".into(),
                    platform: "macos".into(),
                },
            ))),
        },
    );
    for (ticket, name, outcome) in [
        (91, "joined", JoinOutcome::Joined),
        (92, "wrong_code", JoinOutcome::WrongCode),
        (93, "no_account_keys", JoinOutcome::NoAccountKeys),
        (94, "not_joinable", JoinOutcome::NotJoinable),
        (95, "not_signed_in", JoinOutcome::NotSignedIn),
        (96, "unavailable", JoinOutcome::Unavailable),
        (97, "device_key_missing", JoinOutcome::DeviceKeyMissing),
        (
            97,
            "device_key_unavailable",
            JoinOutcome::DeviceKeyUnavailable,
        ),
        (98, "device_key_changed", JoinOutcome::DeviceKeyChanged),
        (99, "busy", JoinOutcome::Busy),
    ] {
        cases.check(
            &format!("event_completed_join_{name}"),
            completed(ticket, CompletedResult::Join(Box::new(Join { outcome }))),
        );
    }
    cases.check(
        "event_effect_create_device_key",
        event(EventKind::Effect(Box::new(Effect {
            token: token(5, 9),
            kind: Some(EffectKind::CreateDeviceKey(empty())),
        }))),
    );
    // The native Profiles of a pairing: the choices that ask for them, the
    // view that says which Profile can have one, the two effects and their
    // answers.
    cases.check(
        "submission_confirm_pairing_create",
        Submission {
            work: Some(SubmissionWork::ConfirmPairing(Box::new(ConfirmPairing {
                store: id(2),
                choices: Some(PairingChoices {
                    create: vec![
                        "8d6f3c1e-52b7-4f0a-9a3e-0c1d2e3f4a5b".into(),
                        "legacy-profile".into(),
                    ],
                    new_profile_name: "Profil".into(),
                    ..Default::default()
                }),
            }))),
        },
    );
    cases.check(
        "event_completed_pairing_review_view_creatable",
        completed(
            109,
            CompletedResult::PairingReview(Box::new(PairingReview {
                state: PairingReviewState::ChoicesRequired,
                view: Some(PairingView {
                    profiles: vec![PairingLocalProfile {
                        id: "Default".into(),
                        name: "Person 1".into(),
                        is_default: true,
                        proposal: Some(PairingLocalProfileProposal::AccountProfile(
                            "8d6f3c1e-52b7-4f0a-9a3e-0c1d2e3f4a5b".into(),
                        )),
                        fixed: true,
                    }],
                    account_profiles: vec![
                        PairingAccountProfile {
                            id: "8d6f3c1e-52b7-4f0a-9a3e-0c1d2e3f4a5b".into(),
                            name: Some("Home".into()),
                            is_default: Some(true),
                            creatable: false,
                        },
                        PairingAccountProfile {
                            id: "legacy-profile".into(),
                            name: Some("Work".into()),
                            is_default: Some(false),
                            creatable: true,
                        },
                    ],
                    ..Default::default()
                }),
            })),
        ),
    );
    cases.check(
        "event_effect_check_profile_names",
        event(EventKind::Effect(Box::new(Effect {
            token: token(5, 11),
            kind: Some(EffectKind::CheckProfileNames(Box::new(CheckProfileNames {
                candidates: vec!["Büro".into(), "Büro (2)".into(), "Büro (0A1F)".into()],
                reserved: vec!["Work".into()],
                excluding: String::new(),
            }))),
        }))),
    );
    cases.check(
        "event_effect_compare_profile_names",
        event(EventKind::Effect(Box::new(Effect {
            token: token(5, 14),
            kind: Some(EffectKind::CompareProfileNames(Box::new(
                CompareProfileNames {
                    name: "Büro".into(),
                    names: vec!["Person 1".into(), "büro".into()],
                },
            ))),
        }))),
    );
    for (name, serial, lookup) in [
        ("event_effect_create_profile", 12, false),
        ("event_effect_create_profile_lookup", 13, true),
    ] {
        cases.check(
            name,
            event(EventKind::Effect(Box::new(Effect {
                token: token(5, serial),
                kind: Some(EffectKind::CreateProfile(Box::new(CreateProfile {
                    creation: id(3),
                    name: "Büro (2)".into(),
                    lookup,
                }))),
            }))),
        );
    }
    let person = || NativeProfile {
        id: "Default".into(),
        name: "Person 1".into(),
        device_only: false,
    };
    for (name, kind) in [
        (
            "effect_completion_profile_names",
            ProfileNamesCheckedKind::Checked(Box::new(ProfileNameAnswers {
                profiles: vec![person()],
                refused: vec!["Büro".into()],
            })),
        ),
        (
            "effect_completion_profile_names_none_refused",
            ProfileNamesCheckedKind::Checked(Box::new(ProfileNameAnswers {
                profiles: vec![person()],
                refused: Vec::new(),
            })),
        ),
        (
            "effect_completion_profile_names_unavailable",
            ProfileNamesCheckedKind::Unavailable(empty()),
        ),
    ] {
        cases.check(
            name,
            EffectCompletion {
                token: token(5, 11),
                result: Some(EffectCompletionResult::ProfileNames(Box::new(
                    ProfileNamesChecked { kind: Some(kind) },
                ))),
            },
        );
    }
    for (name, kind) in [
        (
            "effect_completion_profile_names_compared",
            ProfileNamesComparedKind::Compared(Box::new(ProfileNameComparison {
                profiles: vec![person()],
                same: vec!["büro".into()],
            })),
        ),
        (
            "effect_completion_profile_names_compared_none_same",
            ProfileNamesComparedKind::Compared(Box::new(ProfileNameComparison {
                profiles: vec![person()],
                same: Vec::new(),
            })),
        ),
        (
            "effect_completion_profile_names_compared_unavailable",
            ProfileNamesComparedKind::Unavailable(empty()),
        ),
    ] {
        cases.check(
            name,
            EffectCompletion {
                token: token(5, 14),
                result: Some(EffectCompletionResult::ProfileNamesCompared(Box::new(
                    ProfileNamesCompared { kind: Some(kind) },
                ))),
            },
        );
    }
    cases.check(
        "event_effect_check_profile_names_excluding",
        event(EventKind::Effect(Box::new(Effect {
            token: token(5, 17),
            kind: Some(EffectKind::CheckProfileNames(Box::new(CheckProfileNames {
                candidates: vec!["Büro".into()],
                reserved: Vec::new(),
                excluding: "Profile 3".into(),
            }))),
        }))),
    );
    for (name, serial, lookup, incarnation) in [
        ("event_effect_rename_profile", 15, false, vec![]),
        ("event_effect_rename_profile_lookup", 16, true, vec![]),
        ("event_effect_rename_profile_bound", 21, false, vec![7; 32]),
        (
            "event_effect_rename_profile_bound_lookup",
            22,
            true,
            vec![7; 32],
        ),
    ] {
        cases.check(
            name,
            event(EventKind::Effect(Box::new(Effect {
                token: token(5, serial),
                kind: Some(EffectKind::RenameProfile(Box::new(RenameProfile {
                    operation: vec![4; 16],
                    profile: "Profile 3".into(),
                    name: "Büro".into(),
                    lookup,
                    incarnation,
                }))),
            }))),
        );
    }
    for (name, kind) in [
        (
            "effect_completion_profile_renamed",
            ProfileRenamedKind::Renamed(Box::new(ProfileName {
                profile: "Profile 3".into(),
                name: "Büro (2)".into(),
            })),
        ),
        (
            "effect_completion_profile_not_renamed",
            ProfileRenamedKind::NotRenamed(empty()),
        ),
        (
            "effect_completion_profile_rename_unresolved",
            ProfileRenamedKind::Unresolved(empty()),
        ),
    ] {
        cases.check(
            name,
            EffectCompletion {
                token: token(5, 15),
                result: Some(EffectCompletionResult::ProfileRenamed(Box::new(
                    ProfileRenamed { kind: Some(kind) },
                ))),
            },
        );
    }
    cases.check(
        "event_effect_observe_profile",
        event(EventKind::Effect(Box::new(Effect {
            token: token(5, 18),
            kind: Some(EffectKind::ObserveProfile(Box::new(ObserveProfile {
                profile: "Profile 3".into(),
            }))),
        }))),
    );
    for (name, serial, lookup) in [
        ("event_effect_delete_profile", 19, false),
        ("event_effect_delete_profile_lookup", 20, true),
    ] {
        cases.check(
            name,
            event(EventKind::Effect(Box::new(Effect {
                token: token(5, serial),
                kind: Some(EffectKind::DeleteProfile(Box::new(DeleteProfile {
                    operation: vec![5; 16],
                    profile: "Profile 3".into(),
                    incarnation: vec![7; 32],
                    lookup,
                }))),
            }))),
        );
    }
    for (name, kind) in [
        (
            "effect_completion_profile_present",
            ProfileObservedKind::Present(Box::new(ProfilePresent {
                profile: "Profile 3".into(),
                incarnation: vec![7; 32],
                importing: true,
                agent: false,
            })),
        ),
        (
            "effect_completion_profile_absent",
            ProfileObservedKind::Absent(Box::new(ProfileAbsent {
                profile: "Profile 3".into(),
                incarnation: vec![7; 32],
            })),
        ),
        (
            "effect_completion_profile_observation_unavailable",
            ProfileObservedKind::Unavailable(empty()),
        ),
    ] {
        cases.check(
            name,
            EffectCompletion {
                token: token(5, 18),
                result: Some(EffectCompletionResult::ProfileObserved(Box::new(
                    ProfileObserved { kind: Some(kind) },
                ))),
            },
        );
    }
    for (name, outcome) in [
        (
            "effect_completion_profile_deleted",
            ProfileDeletionOutcome::Deleted,
        ),
        (
            "effect_completion_profile_not_deleted",
            ProfileDeletionOutcome::NotDeleted,
        ),
        (
            "effect_completion_profile_deletion_unknown",
            ProfileDeletionOutcome::Unknown,
        ),
    ] {
        cases.check(
            name,
            EffectCompletion {
                token: token(5, 19),
                result: Some(EffectCompletionResult::ProfileDeleted(Box::new(
                    ProfileDeleted { outcome },
                ))),
            },
        );
    }
    for (name, kind) in [
        (
            "effect_completion_profile_created",
            ProfileCreationKind::Created(Box::new(ProfileCreated {
                profile: "Profile 3".into(),
                incarnation: vec![7; 32],
            })),
        ),
        (
            "effect_completion_profile_gone",
            ProfileCreationKind::Gone(Box::new(ProfileCreated {
                profile: "Profile 3".into(),
                incarnation: vec![7; 32],
            })),
        ),
        (
            "effect_completion_profile_not_created",
            ProfileCreationKind::NotCreated(empty()),
        ),
        (
            "effect_completion_profile_unresolved",
            ProfileCreationKind::Unresolved(empty()),
        ),
    ] {
        cases.check(
            name,
            EffectCompletion {
                token: token(5, 12),
                result: Some(EffectCompletionResult::ProfileCreation(Box::new(
                    ProfileCreation { kind: Some(kind) },
                ))),
            },
        );
    }
    for (name, status) in [
        ("unlocking", SyncStatus::Unlocking),
        ("resolving", SyncStatus::Resolving),
        ("ready", SyncStatus::Ready),
        ("waiting", SyncStatus::Waiting),
        ("needs_join", SyncStatus::NeedsJoin),
        ("not_signed_in", SyncStatus::NotSignedIn),
        ("device_key_missing", SyncStatus::DeviceKeyMissing),
        ("device_key_unavailable", SyncStatus::DeviceKeyUnavailable),
        ("stopped", SyncStatus::Stopped),
    ] {
        cases.check(
            &format!("event_sync_{name}"),
            event(EventKind::Sync(Box::new(SyncStatusChanged { status }))),
        );
    }
    cases.check(
        "event_effect_read_device_key",
        event(EventKind::Effect(Box::new(Effect {
            token: token(5, 1),
            kind: Some(EffectKind::ReadDeviceKey(empty())),
        }))),
    );
    cases.check(
        "event_effect_http_get",
        event(EventKind::Effect(Box::new(Effect {
            token: token(5, 2),
            kind: Some(EffectKind::Http(Box::new(HttpRequest {
                method: HttpMethod::Get,
                path: "/keys/v1/devices".into(),
                body: None,
                content_type: HttpContentType::Unspecified,
            }))),
        }))),
    );
    cases.check(
        "event_effect_http_put",
        event(EventKind::Effect(Box::new(Effect {
            token: token(5, 4),
            kind: Some(EffectKind::Http(Box::new(HttpRequest {
                method: HttpMethod::Put,
                path: "/keys/v1/domains/phi".into(),
                body: Some(br#"{"domain_key_envelope":"AQID"}"#.to_vec()),
                content_type: HttpContentType::Json,
            }))),
        }))),
    );
    // The replacement of a Profile key envelope.
    cases.check(
        "event_effect_http_patch",
        event(EventKind::Effect(Box::new(Effect {
            token: token(5, 15),
            kind: Some(EffectKind::Http(Box::new(HttpRequest {
                method: HttpMethod::Patch,
                path: "/keys/v1/profiles/0f8fad5b-d9cb-469f-a165-70867728950e".into(),
                body: Some(
                    br#"{"expected_profile_key_envelope":"AQID","profile_key_envelope":"AQQF"}"#
                        .to_vec(),
                ),
                content_type: HttpContentType::Json,
            }))),
        }))),
    );
    // A command of the sync protocol: the path ends with a query, and the
    // body is the serialized message.
    cases.check(
        "event_effect_http_post",
        event(EventKind::Effect(Box::new(Effect {
            token: token(5, 6),
            kind: Some(EffectKind::Http(Box::new(HttpRequest {
                method: HttpMethod::Post,
                path: "/chromium-sync/phi/command/?client_id=dGVzdC1kZXZpY2UtaWQx".into(),
                body: Some(vec![
                    0x0a, 0x00, 0x10, 0x63, 0x18, 0x02, 0x2a, 0x09, 0x32, 0x05, 0x08, 0xd0, 0x0f,
                    0x12, 0x00, 0x48, 0x04, 0x3a, 0x00,
                ]),
                content_type: HttpContentType::OctetStream,
            }))),
        }))),
    );
    cases.check(
        "effect_completion_device_key_missing",
        EffectCompletion {
            token: token(5, 1),
            result: Some(EffectCompletionResult::DeviceKeyMissing(empty())),
        },
    );
    // ABI 1.67: the secret store cannot be read now.
    cases.check(
        "effect_completion_device_key_unavailable",
        EffectCompletion {
            token: token(5, 1),
            result: Some(EffectCompletionResult::DeviceKeyUnavailable(empty())),
        },
    );
    let http = |serial: u64, kind: HttpAnswerKind| EffectCompletion {
        token: token(5, serial),
        result: Some(EffectCompletionResult::Http(Box::new(HttpAnswer {
            kind: Some(kind),
        }))),
    };
    cases.check(
        "effect_completion_http_response",
        http(
            2,
            HttpAnswerKind::Response(Box::new(HttpResponse {
                status: 200,
                body: br#"{"ark_envelope":"AQID"}"#.to_vec(),
                date: Vec::new(),
                retry_after: Vec::new(),
            })),
        ),
    );
    cases.check(
        "effect_completion_http_status_only",
        http(
            3,
            HttpAnswerKind::Response(Box::new(HttpResponse {
                status: 404,
                body: Vec::new(),
                date: Vec::new(),
                retry_after: Vec::new(),
            })),
        ),
    );
    // The two header fields of an answer, each occurrence as one value.
    cases.check(
        "effect_completion_http_dated",
        http(
            6,
            HttpAnswerKind::Response(Box::new(HttpResponse {
                status: 200,
                body: vec![
                    0x12, 0x0b, 0x20, 0x00, 0x2a, 0x07, 0x08, 0xd0, 0x0f, 0x12, 0x02, 0x6d, 0x31,
                    0x32, 0x02, 0x62, 0x31,
                ],
                date: vec!["Tue, 14 Nov 2023 22:13:20 GMT".into()],
                retry_after: Vec::new(),
            })),
        ),
    );
    cases.check(
        "effect_completion_http_retry_after",
        http(
            6,
            HttpAnswerKind::Response(Box::new(HttpResponse {
                status: 503,
                body: Vec::new(),
                date: vec![
                    "Tue, 14 Nov 2023 22:13:20 GMT".into(),
                    "Tue, 14 Nov 2023 22:13:21 GMT".into(),
                ],
                retry_after: vec!["5".into()],
            })),
        ),
    );
    cases.check(
        "effect_completion_http_no_response",
        http(2, HttpAnswerKind::NoResponse(empty())),
    );

    // The native Profile list: the effect and the three answers. A list
    // that was read and is empty is not a list that cannot be read.
    cases.check(
        "event_effect_observe_profiles",
        event(EventKind::Effect(Box::new(Effect {
            token: token(5, 5),
            kind: Some(EffectKind::ObserveProfiles(empty())),
        }))),
    );
    let listed = |kind: NativeProfileListKind| EffectCompletion {
        token: token(5, 5),
        result: Some(EffectCompletionResult::Profiles(Box::new(
            NativeProfileList { kind: Some(kind) },
        ))),
    };
    cases.check(
        "effect_completion_profiles_observed",
        listed(NativeProfileListKind::Observed(Box::new(NativeProfiles {
            profiles: vec![
                NativeProfile {
                    id: "Default".into(),
                    name: "Person 1".into(),
                    device_only: false,
                },
                NativeProfile {
                    id: "Profile 1".into(),
                    name: String::new(),
                    device_only: false,
                },
            ],
        }))),
    );
    cases.check(
        "effect_completion_profiles_device_only",
        listed(NativeProfileListKind::Observed(Box::new(NativeProfiles {
            profiles: vec![
                NativeProfile {
                    id: "Default".into(),
                    name: "Person 1".into(),
                    device_only: false,
                },
                NativeProfile {
                    id: "Profile 7".into(),
                    name: "Phi Agent (reserved)".into(),
                    device_only: true,
                },
            ],
        }))),
    );
    cases.check(
        "effect_completion_profiles_none",
        listed(NativeProfileListKind::Observed(Box::default())),
    );
    cases.check(
        "effect_completion_profiles_unavailable",
        listed(NativeProfileListKind::Unavailable(empty())),
    );

    // The wider splits, the row source and dates, and the Pin ID changes of
    // a scope conversion (ABI 1.35).
    let wide = |title: &str, url: UrlInput, panes: &[u32]| NewPin {
        title: title.into(),
        url: Some(url),
        partner: None,
        layout: (!panes.is_empty()).then(|| "grid".into()),
        panes: panes.to_vec(),
    };
    cases.check(
        "submission_create_pins_panes",
        command(
            65,
            None,
            CommandKind::CreatePins(Box::new(CreatePins {
                owner: pin_owner(PinOwnerKind::Profile("Profile 1".into())),
                scope_generation: 0,
                entries: vec![
                    wide("Solo", serialized("https://solo.test/"), &[]),
                    wide("C", serialized("https://c.test/"), &[3, 1, 2]),
                    wide("A", user_text("a.test"), &[3, 1, 2]),
                    wide("B", user_text("b.test"), &[3, 1, 2]),
                ],
                index: Some(0),
            })),
        ),
    );
    cases.check(
        "submission_set_pin_split_panes",
        command(
            66,
            None,
            CommandKind::SetPinSplit(Box::new(SetPinSplit {
                id: "pin-2".into(),
                owner: pin_owner(PinOwnerKind::Profile("Default".into())),
                scope_generation: 1,
                split: Some(SetPinSplitSplit::Panes(Box::new(PinPanes {
                    ids: vec![
                        "pin-3".into(),
                        "pin-2".into(),
                        "pin-1".into(),
                        "pin-4".into(),
                    ],
                }))),
                layout: Some(TextPatch {
                    kind: Some(TextPatchKind::Set("grid".into())),
                }),
            })),
        ),
    );
    cases.check(
        "submission_delete_pin_only_this_pane",
        command(
            67,
            None,
            CommandKind::DeletePin(Box::new(DeletePin {
                id: "pin-2".into(),
                owner: pin_owner(PinOwnerKind::App(empty())),
                scope_generation: 2,
                only_this_pane: true,
            })),
        ),
    );
    let pane = |url: UrlInput, title: Option<&str>| ExtraPane {
        url: Some(url),
        title: title.map(Into::into),
    };
    cases.check(
        "submission_create_bookmark_extra_panes",
        command(
            68,
            None,
            CommandKind::CreateBookmark(Box::new(CreateBookmark {
                url: Some(serialized("https://one.test/")),
                title: Some("Four panes".into()),
                empty_title: EmptyTitle::UseUrl,
                secondary: Some(SecondaryBookmark {
                    url: Some(serialized("https://two.test/")),
                    title: Some("Two".into()),
                    layout: Some("grid".into()),
                }),
                destination: into_root(),
                extra_panes: vec![
                    pane(user_text("three.test"), Some("Three")),
                    pane(serialized("https://four.test/"), None),
                ],
                ..CreateBookmark::default()
            })),
        ),
    );
    cases.check(
        "submission_create_folder_with_bookmarks_extra_panes",
        command(
            69,
            None,
            CommandKind::CreateFolderWithBookmarks(Box::new(CreateFolderWithBookmarks {
                title: "Folder".into(),
                destination: into_root(),
                index: None,
                bookmarks: vec![
                    FolderBookmark {
                        url: Some(serialized("https://plain.test/")),
                        title: Some("Plain".into()),
                        empty_title: EmptyTitle::UseUrl,
                        ..FolderBookmark::default()
                    },
                    FolderBookmark {
                        url: Some(serialized("https://one.test/")),
                        title: Some("Three panes".into()),
                        empty_title: EmptyTitle::UseUrl,
                        secondary: Some(SecondaryBookmark {
                            url: Some(serialized("https://two.test/")),
                            title: None,
                            layout: None,
                        }),
                        extra_panes: vec![pane(serialized("https://three.test/"), Some("Three"))],
                        ..FolderBookmark::default()
                    },
                ],
            })),
        ),
    );
    let edit_panes = |operation: u8, patch: ExtraPanesPatchKind| {
        command(
            operation,
            None,
            CommandKind::EditBookmark(Box::new(EditBookmark {
                id: "tab-1".into(),
                owner: default_owner(),
                empty_title: EmptyTitle::UseUrl,
                extra_panes: Some(ExtraPanesPatch { kind: Some(patch) }),
                ..EditBookmark::default()
            })),
        )
    };
    cases.check(
        "submission_edit_bookmark_extra_panes_set",
        edit_panes(
            70,
            ExtraPanesPatchKind::Set(Box::new(ExtraPanes {
                panes: vec![
                    pane(user_text("three.test"), Some("Three")),
                    pane(serialized("https://four.test/"), Some("")),
                ],
            })),
        ),
    );
    cases.check(
        "submission_edit_bookmark_extra_panes_clear",
        edit_panes(71, ExtraPanesPatchKind::Clear(empty())),
    );
    let converted = |id: &str, split: bool, extra_panes: u32| ConvertedBookmark {
        id: id.into(),
        split,
        extra_panes,
    };
    cases.check(
        "submission_convert_bookmarks_to_pins_extra_panes",
        command(
            72,
            None,
            CommandKind::ConvertBookmarksToPins(Box::new(ConvertBookmarksToPins {
                bookmarks: vec![
                    converted("tab-1", false, 0),
                    converted("tab-2", true, 2),
                    converted("tab-3", true, 1),
                ],
                source: default_owner(),
                target: pin_owner(PinOwnerKind::Profile("Default".into())),
                scope_generation: 3,
                index: None,
            })),
        ),
    );
    cases.check(
        "submission_read_pin_id_changes",
        Submission {
            work: Some(SubmissionWork::ReadPinIdChanges(Box::new(
                ReadPinIdChanges { operation: id(73) },
            ))),
        },
    );
    let member = |id: &str, title: &str| PinRow {
        id: id.into(),
        owner: pin_owner(PinOwnerKind::Profile("Default".into())),
        title: title.into(),
        url: format!("https://{}.test/", title.to_lowercase()),
        layout: Some("grid".into()),
        revision: 12,
        panes: vec!["pin-3".into(), "pin-1".into(), "pin-2".into()],
        created_ms: 1_763_337_600_000,
        updated_ms: 1_763_337_600_500,
        ..PinRow::default()
    };
    cases.check(
        "event_completed_snapshot_pins_panes",
        completed(
            31,
            CompletedResult::Snapshot(Box::new(Snapshot {
                store: id(2),
                revision: 12,
                content: Some(SnapshotContent::Pins(Box::new(PinsSnapshot {
                    scope: PinScope::Profile,
                    scope_generation: 1,
                    pending: None,
                    pins: vec![
                        member("pin-1", "A"),
                        member("pin-2", "B"),
                        member("pin-3", "C"),
                    ],
                }))),
            })),
        ),
    );
    let default_tree = || tree_owner("Default", SpaceRefKind::DefaultSpace(empty()));
    let folder = |id: &str, parent: Option<&str>, title: &str| BookmarkRow {
        id: id.into(),
        parent: parent.map(Into::into),
        owner: default_tree(),
        folder: true,
        title: title.into(),
        url: "https://bookmark.phi/folder".into(),
        icon: "default".into(),
        ..BookmarkRow::default()
    };
    cases.check(
        "event_completed_snapshot_bookmarks_extra_panes",
        completed(
            32,
            CompletedResult::Snapshot(Box::new(Snapshot {
                store: id(2),
                revision: 13,
                content: Some(SnapshotContent::Bookmarks(Box::new(BookmarksSnapshot {
                    bookmarks: vec![
                        BookmarkRow {
                            created_ms: 1_763_337_000_000,
                            updated_ms: 1_763_337_000_000,
                            ..folder("root-1", None, "Bookmarks")
                        },
                        BookmarkRow {
                            source: 3,
                            created_ms: 1_763_337_100_000,
                            updated_ms: 1_763_337_200_000,
                            ..folder("folder-1", Some("root-1"), "Imported From Arc")
                        },
                        BookmarkRow {
                            id: "tab-1".into(),
                            parent: Some("folder-1".into()),
                            owner: default_tree(),
                            title: "Four panes".into(),
                            url: "https://one.test/".into(),
                            icon: "default".into(),
                            secondary_url: Some("https://two.test/".into()),
                            secondary_title: Some("Two".into()),
                            layout: Some("grid".into()),
                            revision: 13,
                            extra_panes: vec![
                                ExtraPaneRow {
                                    url: "https://three.test/".into(),
                                    title: Some("Three".into()),
                                },
                                ExtraPaneRow {
                                    url: "https://four.test/".into(),
                                    title: None,
                                },
                            ],
                            created_ms: 1_763_337_600_000,
                            updated_ms: 1_763_337_600_500,
                            ..BookmarkRow::default()
                        },
                    ],
                }))),
            })),
        ),
    );
    let change = |old: &str, new: &str| PinIdChange {
        old_id: old.into(),
        new_id: new.into(),
    };
    let profile_changes = |profile: &str, suffix: &str| OwnerPinIdChanges {
        owner: pin_owner(PinOwnerKind::Profile(profile.into())),
        changes: vec![
            change("pin-a", &format!("pin-a{suffix}")),
            change("pin-b", &format!("pin-b{suffix}")),
        ],
    };
    cases.check(
        "event_completed_pin_id_changes",
        completed(
            33,
            CompletedResult::PinIdChanges(Box::new(PinIdChanges {
                converted: true,
                owners: vec![
                    profile_changes("Default", "1"),
                    profile_changes("Profile 1", "2"),
                ],
            })),
        ),
    );
    cases.check(
        "event_completed_pin_id_changes_widening",
        completed(
            34,
            CompletedResult::PinIdChanges(Box::new(PinIdChanges {
                converted: true,
                owners: vec![OwnerPinIdChanges {
                    owner: pin_owner(PinOwnerKind::App(empty())),
                    changes: vec![change("pin-a1", "pin-x"), change("pin-a2", "pin-x")],
                }],
            })),
        ),
    );
    cases.check(
        "event_completed_pin_id_changes_none",
        completed(35, CompletedResult::PinIdChanges(Box::default())),
    );
    cases.check(
        "event_pin_scope_applied",
        event(EventKind::PinScopeApplied(Box::new(PinScopeApplied {
            operation: id(74),
            revision: 14,
        }))),
    );
    // ABI 1.36: the last completed Pin scope conversion, and a host's request
    // that the store follow the native Profiles now.
    cases.check(
        "submission_read_last_pin_scope_conversion",
        Submission {
            work: Some(SubmissionWork::ReadLastPinScopeConversion(Box::new(
                ReadLastPinScopeConversion { store: id(80) },
            ))),
        },
    );
    cases.check(
        "event_completed_last_pin_scope_conversion",
        completed(
            36,
            CompletedResult::LastPinScopeConversion(Box::new(LastPinScopeConversion {
                converted: true,
                operation: id(74),
            })),
        ),
    );
    cases.check(
        "event_completed_last_pin_scope_conversion_none",
        completed(37, CompletedResult::LastPinScopeConversion(Box::default())),
    );
    cases.check(
        "submission_follow_native_profiles",
        Submission {
            work: Some(SubmissionWork::FollowNativeProfiles(Box::new(
                FollowNativeProfiles { store: id(81) },
            ))),
        },
    );
    cases.check(
        "event_completed_native_profiles_followed_changed",
        completed(
            38,
            CompletedResult::NativeProfilesFollowed(Box::new(NativeProfilesFollowed {
                outcome: NativeProfilesOutcome::Changed,
                taken_in: vec!["Profile 3".into()],
                absent: vec!["Profile 1".into()],
                returned: vec!["Profile 2".into()],
                hold: NativeProfilesHold::Unspecified,
            })),
        ),
    );
    cases.check(
        "event_completed_native_profiles_followed_held",
        completed(
            39,
            CompletedResult::NativeProfilesFollowed(Box::new(NativeProfilesFollowed {
                outcome: NativeProfilesOutcome::Held,
                hold: NativeProfilesHold::Sync,
                ..Default::default()
            })),
        ),
    );
    cases.check(
        "event_completed_native_profiles_followed_unavailable",
        completed(
            40,
            CompletedResult::NativeProfilesFollowed(Box::new(NativeProfilesFollowed {
                outcome: NativeProfilesOutcome::Unavailable,
                ..Default::default()
            })),
        ),
    );
    // ABI 1.37: a Pin's custom icon, its reset, the three answers and a Pin
    // row that carries one.
    cases.check(
        "submission_set_pin_icon",
        Submission {
            work: Some(SubmissionWork::SetPinIcon(Box::new(SetPinIcon {
                store: id(2),
                pin: "pin-a".into(),
                icon: Some("emoji:1F680".into()),
            }))),
        },
    );
    cases.check(
        "submission_set_pin_icon_reset",
        Submission {
            work: Some(SubmissionWork::SetPinIcon(Box::new(SetPinIcon {
                store: id(2),
                pin: "pin-a".into(),
                icon: None,
            }))),
        },
    );
    for (ticket, name, outcome, rejection) in [
        (41, "set", PinIconOutcome::Set, None),
        (42, "unchanged", PinIconOutcome::Unchanged, None),
        (
            43,
            "refused",
            PinIconOutcome::Refused,
            Some(Rejection {
                code: RejectionCode::StaleScope,
                repair_case: Vec::new(),
            }),
        ),
    ] {
        cases.check(
            &format!("event_completed_pin_icon_{name}"),
            completed(
                ticket,
                CompletedResult::PinIconSet(Box::new(PinIconSet {
                    outcome,
                    revision: 9,
                    rejection,
                })),
            ),
        );
    }
    cases.check(
        "event_completed_snapshot_pins_icon",
        completed(
            44,
            CompletedResult::Snapshot(Box::new(Snapshot {
                store: id(2),
                revision: 9,
                content: Some(SnapshotContent::Pins(Box::new(PinsSnapshot {
                    scope: PinScope::Profile,
                    scope_generation: 1,
                    pending: None,
                    pins: vec![
                        PinRow {
                            id: "pin-a".into(),
                            owner: pin_owner(PinOwnerKind::Profile("Default".into())),
                            title: "Rocket".into(),
                            url: "https://rocket.test/".into(),
                            revision: 9,
                            created_ms: 1_763_337_600_000,
                            updated_ms: 1_763_337_600_900,
                            icon: Some("emoji:1F680".into()),
                            ..PinRow::default()
                        },
                        PinRow {
                            id: "pin-b".into(),
                            owner: pin_owner(PinOwnerKind::Profile("Default".into())),
                            title: "Plain".into(),
                            url: "https://plain.test/".into(),
                            revision: 8,
                            created_ms: 1_763_337_600_000,
                            updated_ms: 1_763_337_600_000,
                            ..PinRow::default()
                        },
                    ],
                }))),
            })),
        ),
    );
    // ABI 1.74: the icons of a folder, a bookmark and a pinned split, the three
    // answers, and rows that carry them.
    for (name, row, icons) in [
        (
            "folder",
            "folder-a",
            SetRowIconsIcons::Folder(Box::new(FolderIcons {
                icon: Some("emoji:1F680".into()),
                color: Some("#A1B2C3".into()),
            })),
        ),
        (
            "bookmark",
            "tab-1",
            SetRowIconsIcons::Bookmark(Box::new(BookmarkIcons {
                panes: vec![String::new(), "emoji:1F3AF".into()],
                split: Some("phi:star".into()),
            })),
        ),
        (
            "pin_split_reset",
            "pin-a",
            SetRowIconsIcons::PinSplit(Box::new(PinSplitIcon { icon: None })),
        ),
    ] {
        cases.check(
            &format!("submission_set_row_icons_{name}"),
            Submission {
                work: Some(SubmissionWork::SetRowIcons(Box::new(SetRowIcons {
                    store: id(2),
                    row: row.into(),
                    icons: Some(icons),
                }))),
            },
        );
    }
    for (ticket, name, outcome, rejection) in [
        (45, "set", RowIconsOutcome::Set, None),
        (46, "unchanged", RowIconsOutcome::Unchanged, None),
        (
            47,
            "refused",
            RowIconsOutcome::Refused,
            Some(Rejection {
                code: RejectionCode::InvalidState,
                repair_case: Vec::new(),
            }),
        ),
    ] {
        cases.check(
            &format!("event_completed_row_icons_{name}"),
            completed(
                ticket,
                CompletedResult::RowIconsSet(Box::new(RowIconsSet {
                    outcome,
                    revision: 9,
                    rejection,
                })),
            ),
        );
    }
    cases.check(
        "event_completed_snapshot_bookmarks_icons",
        completed(
            48,
            CompletedResult::Snapshot(Box::new(Snapshot {
                store: id(2),
                revision: 9,
                content: Some(SnapshotContent::Bookmarks(Box::new(BookmarksSnapshot {
                    bookmarks: vec![
                        BookmarkRow {
                            id: "folder-a".into(),
                            folder: true,
                            title: "Folder".into(),
                            icon: "emoji:1F680".into(),
                            folder_color: Some("#A1B2C3".into()),
                            ..BookmarkRow::default()
                        },
                        BookmarkRow {
                            id: "tab-1".into(),
                            title: "Split".into(),
                            url: "https://a.test/".into(),
                            icon: "default".into(),
                            secondary_url: Some("https://b.test/".into()),
                            pane_icons: vec!["emoji:1F3AF".into()],
                            split_icon: Some("phi:star".into()),
                            ..BookmarkRow::default()
                        },
                    ],
                }))),
            })),
        ),
    );
    cases.check(
        "event_completed_snapshot_pins_split_icon",
        completed(
            49,
            CompletedResult::Snapshot(Box::new(Snapshot {
                store: id(2),
                revision: 9,
                content: Some(SnapshotContent::Pins(Box::new(PinsSnapshot {
                    scope: PinScope::Profile,
                    scope_generation: 1,
                    pending: None,
                    pins: vec![PinRow {
                        id: "pin-a".into(),
                        title: "Rocket".into(),
                        url: "https://rocket.test/".into(),
                        partner: Some("pin-b".into()),
                        split_icon: Some("phi:star".into()),
                        ..PinRow::default()
                    }],
                }))),
            })),
        ),
    );
    // ABI 1.39: the Chromium passphrase of a Profile, its answers (the secret
    // itself is in no message) and the notice that the passphrases changed.
    cases.check(
        "submission_read_chromium_passphrase",
        Submission {
            work: Some(SubmissionWork::ReadChromiumPassphrase(Box::new(
                ReadChromiumPassphrase {
                    store: id(2),
                    profile: "Default".into(),
                },
            ))),
        },
    );
    for (ticket, name, outcome, account_profile) in [
        (
            45,
            "ready",
            ChromiumPassphraseOutcome::Ready,
            "5f1e2d3c-4b5a-4968-8776-a5b4c3d2e1f0",
        ),
        (46, "locked", ChromiumPassphraseOutcome::Locked, ""),
        (47, "withdrawn", ChromiumPassphraseOutcome::Withdrawn, ""),
        (48, "unmapped", ChromiumPassphraseOutcome::Unmapped, ""),
        (
            49,
            "not_eligible",
            ChromiumPassphraseOutcome::NotEligible,
            "",
        ),
    ] {
        cases.check(
            &format!("event_completed_chromium_passphrase_{name}"),
            completed(
                ticket,
                CompletedResult::ChromiumPassphrase(Box::new(ChromiumPassphrase {
                    outcome,
                    account_profile: account_profile.into(),
                })),
            ),
        );
    }
    cases.check(
        "event_chromium_keys_changed",
        event(EventKind::ChromiumKeysChanged(Box::default())),
    );
    // ABI 1.62: a request to start over may be new or have ended.
    cases.check(
        "event_start_over_notice",
        event(EventKind::StartOverNotice(Box::default())),
    );
    // ABI 1.40: the reduced status, with a problem and without one.
    cases.check(
        "event_sync_report",
        event(EventKind::SyncReport(Box::new(SyncReport {
            last_success_ms: Some(1_700_000_000_000),
            round_running: true,
            problem: SyncProblem::UnnamedFailure,
            failed_rounds: 3,
            setup_required: false,
        }))),
    );
    cases.check(
        "event_sync_report_none",
        event(EventKind::SyncReport(Box::new(SyncReport {
            problem: SyncProblem::None,
            ..Default::default()
        }))),
    );
    cases.check(
        "event_sync_report_reset_required",
        event(EventKind::SyncReport(Box::new(SyncReport {
            last_success_ms: Some(0),
            problem: SyncProblem::ResetRequired,
            setup_required: true,
            ..Default::default()
        }))),
    );
    // ABI 1.57: a publication blocked on local state that no round can
    // supply (M6-4a).
    cases.check(
        "event_sync_report_local_state_missing",
        event(EventKind::SyncReport(Box::new(SyncReport {
            problem: SyncProblem::LocalStateMissing,
            failed_rounds: 1,
            ..Default::default()
        }))),
    );
    // ABI 1.67: the host's secret store could not be read.
    cases.check(
        "event_sync_report_device_key_unavailable",
        event(EventKind::SyncReport(Box::new(SyncReport {
            last_success_ms: Some(1_700_000_000_000),
            problem: SyncProblem::DeviceKeyUnavailable,
            ..Default::default()
        }))),
    );
    // ABI 1.42: the account's list of devices. The listed answer holds a
    // revocation time of zero, which is a time (it has presence), and a
    // creation time before 1970.
    cases.check(
        "submission_list_account_devices",
        Submission {
            work: Some(SubmissionWork::ListAccountDevices(Box::new(
                ListAccountDevices { store: id(2) },
            ))),
        },
    );
    cases.check(
        "event_completed_account_devices_listed",
        completed(
            50,
            CompletedResult::AccountDevices(Box::new(AccountDevices {
                outcome: AccountDevicesOutcome::Listed,
                devices: vec![
                    AccountDevice {
                        id: "dGVzdC1kZXZpY2UtaWQx".into(),
                        name: "Mac".into(),
                        platform: "macos".into(),
                        status: AccountDeviceStatus::Active,
                        created_ms: 1_767_323_045_000,
                        revoked_ms: None,
                        this_device: true,
                    },
                    AccountDevice {
                        id: "b3RoZXItZGV2aWNlLWlk".into(),
                        name: "Windows".into(),
                        platform: "windows".into(),
                        status: AccountDeviceStatus::Revoked,
                        created_ms: -1000,
                        revoked_ms: Some(1_770_091_506_123),
                        this_device: false,
                    },
                    AccountDevice {
                        id: "dGhpcmQtZGV2aWNl".into(),
                        name: String::new(),
                        platform: "linux".into(),
                        status: AccountDeviceStatus::Other,
                        created_ms: 0,
                        revoked_ms: Some(0),
                        this_device: false,
                    },
                ],
            })),
        ),
    );
    for (ticket, name, outcome) in [
        (51, "not_signed_in", AccountDevicesOutcome::NotSignedIn),
        (52, "unavailable", AccountDevicesOutcome::Unavailable),
        (53, "busy", AccountDevicesOutcome::Busy),
    ] {
        cases.check(
            &format!("event_completed_account_devices_{name}"),
            completed(
                ticket,
                CompletedResult::AccountDevices(Box::new(AccountDevices {
                    outcome,
                    devices: Vec::new(),
                })),
            ),
        );
    }

    // ABI 1.43: the removal of this device, the deletion of the account's
    // sync data and the reconfiguration, their answer, and the three effects
    // with their answers. The new device key is in no message: a stage names
    // the ticket under which it waits.
    for (name, work) in [
        (
            "submission_remove_this_device",
            SubmissionWork::RemoveThisDevice(Box::new(RemoveThisDevice { store: id(2) })),
        ),
        (
            "submission_reset_account_sync_data",
            SubmissionWork::ResetAccountSyncData(Box::new(ResetAccountSyncData { store: id(2) })),
        ),
        (
            "submission_reconfigure_sync",
            SubmissionWork::ReconfigureSync(Box::new(ReconfigureSync { store: id(2) })),
        ),
    ] {
        cases.check(name, Submission { work: Some(work) });
    }
    for (ticket, name, mode, outcome) in [
        (
            60,
            "device_removed",
            SyncCleanupMode::RemoveThisDevice,
            SyncCleanupOutcome::DeviceRemoved,
        ),
        (
            61,
            "account_sync_data_deleted",
            SyncCleanupMode::ResetAccountSyncData,
            SyncCleanupOutcome::AccountSyncDataDeleted,
        ),
        (
            62,
            "other_pending",
            SyncCleanupMode::Reconfigure,
            SyncCleanupOutcome::OtherPending,
        ),
    ] {
        cases.check(
            &format!("event_completed_sync_cleanup_{name}"),
            completed(
                ticket,
                CompletedResult::SyncCleanup(Box::new(SyncCleanup { mode, outcome })),
            ),
        );
    }
    let cleanup_reference = format!("phi.sync.cleanup.v1/{}", "cd".repeat(32));
    let rotation_reference = format!("phi.device.rotation.v1/{}", "ab".repeat(32));
    let effect_token = |serial| Some(EffectToken { mount: 5, serial });
    cases.check(
        "event_effect_quiesce_sync",
        event(EventKind::Effect(Box::new(Effect {
            token: effect_token(7),
            kind: Some(EffectKind::QuiesceSync(Box::new(QuiesceSync {
                reference: cleanup_reference.clone(),
                enrollment_epoch: 2,
            }))),
        }))),
    );
    let allowlist: Vec<SyncArtifactEntry> = (1..=11)
        .map(|value| SyncArtifactEntry {
            artifact: SyncArtifact::from_number(value).unwrap(),
        })
        .collect();
    cases.check(
        "event_effect_sync_artifacts_remove",
        event(EventKind::Effect(Box::new(Effect {
            token: effect_token(8),
            kind: Some(EffectKind::SyncArtifacts(Box::new(SyncArtifacts {
                step: SyncArtifactsStep::Remove,
                reference: cleanup_reference.clone(),
                enrollment_epoch: 2,
                retired_revision: 9,
                manifest_version: 1,
                artifacts: allowlist,
            }))),
        }))),
    );
    for (serial, name, step, candidate, handover_ticket) in [
        (9, "stage", DeviceKeyRotationStep::Stage, Vec::new(), 63),
        (
            10,
            "activate",
            DeviceKeyRotationStep::Activate,
            vec![0x22; 32],
            0,
        ),
    ] {
        cases.check(
            &format!("event_effect_device_key_rotation_{name}"),
            event(EventKind::Effect(Box::new(Effect {
                token: effect_token(serial),
                kind: Some(EffectKind::DeviceKeyRotation(Box::new(DeviceKeyRotation {
                    step,
                    reference: rotation_reference.clone(),
                    expected_old: vec![0x11; 32],
                    candidate,
                    handover_ticket,
                }))),
            }))),
        );
    }
    let answer = |serial, result| EffectCompletion {
        token: effect_token(serial),
        result: Some(result),
    };
    cases.check(
        "effect_completion_sync_quiesced",
        answer(
            7,
            EffectCompletionResult::SyncQuiesced(Box::new(SyncQuiesced {
                quiesced: true,
                reference: cleanup_reference.clone(),
            })),
        ),
    );
    cases.check(
        "effect_completion_sync_quiesced_unavailable",
        answer(7, EffectCompletionResult::SyncQuiesced(Box::default())),
    );
    cases.check(
        "effect_completion_sync_artifacts",
        answer(
            8,
            EffectCompletionResult::SyncArtifacts(Box::new(SyncArtifactsState {
                available: true,
                reference: cleanup_reference,
                enrollment_epoch: 2,
                retired_revision: 9,
                manifest_version: 1,
                barrier_intact: true,
                receipt: false,
                removed: vec![
                    SyncArtifactEntry {
                        artifact: SyncArtifact::Enrollment,
                    },
                    SyncArtifactEntry {
                        artifact: SyncArtifact::LegacyMarker,
                    },
                ],
            })),
        ),
    );
    cases.check(
        "effect_completion_device_key_rotation_present",
        answer(
            10,
            EffectCompletionResult::DeviceKeyRotation(Box::new(DeviceKeyRotationState {
                result: DeviceKeyRotationResult::Present,
                has_current: true,
                current: vec![0x22; 32],
                reference: rotation_reference,
                expected_old: vec![0x11; 32],
                candidate: vec![0x22; 32],
                old_retired: false,
            })),
        ),
    );
    cases.check(
        "effect_completion_device_key_rotation_absent",
        answer(
            9,
            EffectCompletionResult::DeviceKeyRotation(Box::new(DeviceKeyRotationState {
                result: DeviceKeyRotationResult::Absent,
                has_current: true,
                current: vec![0x11; 32],
                ..Default::default()
            })),
        ),
    );
    cases.check(
        "effect_completion_device_key_rotation_unavailable",
        answer(
            9,
            EffectCompletionResult::DeviceKeyRotation(Box::new(DeviceKeyRotationState {
                result: DeviceKeyRotationResult::Unavailable,
                ..Default::default()
            })),
        ),
    );

    // The deletion of an account's data (ABI 1.50).
    cases.check(
        "submission_delete_account_data",
        Submission {
            work: Some(SubmissionWork::DeleteAccountData(Box::new(
                DeleteAccountData { store: id(2) },
            ))),
        },
    );
    for (ticket, name, outcome) in [
        (70, "deleted", AccountDataDeletionOutcome::Deleted),
        (71, "pending", AccountDataDeletionOutcome::Pending),
    ] {
        cases.check(
            &format!("event_completed_account_data_deletion_{name}"),
            completed(
                ticket,
                CompletedResult::AccountDataDeletion(Box::new(AccountDataDeletion { outcome })),
            ),
        );
    }
    let deletion_reference = format!("phi.account.deletion.v1/{}", "ef".repeat(32));
    let rotations = [
        format!("phi.device.rotation.v1/{}", "ab".repeat(32)),
        format!("phi.device.rotation.v1/{}", "ac".repeat(32)),
    ];
    for (serial, name, step, rotation_references) in [
        (
            11,
            "lookup",
            DeviceKeyRemovalStep::Lookup,
            rotations.to_vec(),
        ),
        (12, "remove", DeviceKeyRemovalStep::Remove, Vec::new()),
    ] {
        cases.check(
            &format!("event_effect_device_key_removal_{name}"),
            event(EventKind::Effect(Box::new(Effect {
                token: effect_token(serial),
                kind: Some(EffectKind::DeviceKeyRemoval(Box::new(DeviceKeyRemoval {
                    step,
                    reference: deletion_reference.clone(),
                    rotation_references,
                }))),
            }))),
        );
    }
    cases.check(
        "event_effect_remove_account_data",
        event(EventKind::Effect(Box::new(Effect {
            token: effect_token(13),
            kind: Some(EffectKind::RemoveAccountData(Box::new(RemoveAccountData {
                reference: deletion_reference.clone(),
                items: vec![AccountDataEntry {
                    item: AccountDataItem::DataRoot,
                }],
            }))),
        }))),
    );
    cases.check(
        "effect_completion_device_key_removal",
        answer(
            11,
            EffectCompletionResult::DeviceKeyRemoval(Box::new(DeviceKeyRemovalState {
                available: true,
                reference: deletion_reference.clone(),
                account_item_absent: true,
                absent_references: vec![rotations[1].clone()],
            })),
        ),
    );
    cases.check(
        "effect_completion_device_key_removal_unavailable",
        answer(12, EffectCompletionResult::DeviceKeyRemoval(Box::default())),
    );
    cases.check(
        "effect_completion_account_data_removal",
        answer(
            13,
            EffectCompletionResult::AccountDataRemoval(Box::new(AccountDataRemoval {
                accepted: true,
                reference: deletion_reference,
            })),
        ),
    );
    cases.check(
        "effect_completion_account_data_removal_unavailable",
        answer(
            13,
            EffectCompletionResult::AccountDataRemoval(Box::default()),
        ),
    );

    // ABI 1.53: the migration journal (M6-1).
    cases.check(
        "open_request_migration",
        OpenRequest {
            backend_identity: "backend".into(),
            account_storage_id: "account".into(),
            control_directory: "/accounts/a".into(),
            data_file: "data.sqlite".into(),
            no_legacy_source: false,
            migration: true,
            start_over_requests: false,
            guest: false,
        },
    );
    let source = MigrationSource {
        digest: vec![1; 32],
        kind: MigrationSourceKind::Mac,
        schema_version: 14,
    };
    cases.check(
        "submission_migration_begin",
        Submission {
            work: Some(SubmissionWork::Migration(Box::new(MigrationRequest {
                step: Some(MigrationRequestStep::Begin(Box::new(BeginMigration {
                    migration: id(3),
                    source: Some(source.clone()),
                }))),
            }))),
        },
    );
    cases.check(
        "submission_migration_status",
        Submission {
            work: Some(SubmissionWork::Migration(Box::new(MigrationRequest {
                step: Some(MigrationRequestStep::Status(empty())),
            }))),
        },
    );
    cases.check(
        "submission_migration_abort",
        Submission {
            work: Some(SubmissionWork::Migration(Box::new(MigrationRequest {
                step: Some(MigrationRequestStep::Abort(Box::new(AbortMigration {
                    migration: id(3),
                }))),
            }))),
        },
    );
    let quiescing = MigrationStatus {
        authority: MigrationAuthority::Legacy,
        legacy_source: true,
        attempt: Some(MigrationAttempt {
            migration: id(3),
            ordinal: 1,
            source: Some(source.clone()),
            stage: MigrationStage::Quiescing,
            prior_stage: MigrationStage::Unspecified,
            blocked: MigrationBlockedReason::Unspecified,
            abandoned: false,
            export_digest: Vec::new(),
            target_uuid: Vec::new(),
            refusals: Vec::new(),
            refusal_details: Vec::new(),
            dispositions: Vec::new(),
            shown_comparison: None,
            verification_digest: Vec::new(),
        }),
        export: None,
        build: None,
    };
    cases.check(
        "event_migration_session",
        event(EventKind::MigrationSession(Box::new(MigrationStatus {
            authority: MigrationAuthority::None,
            legacy_source: false,
            attempt: None,
            export: None,
            build: None,
        }))),
    );
    cases.check(
        "event_completed_migration_blocked",
        completed(
            9,
            CompletedResult::Migration(Box::new(MigrationAnswer {
                mismatches: Vec::new(),
                mount_refusal: MigrationMountRefusal::Unspecified,
                outcome: MigrationOutcome::Done,
                status: Some(MigrationStatus {
                    authority: MigrationAuthority::Legacy,
                    legacy_source: true,
                    attempt: Some(MigrationAttempt {
                        migration: id(3),
                        ordinal: 1,
                        source: Some(source.clone()),
                        stage: MigrationStage::Blocked,
                        prior_stage: MigrationStage::Quiescing,
                        blocked: MigrationBlockedReason::Cancelled,
                        abandoned: true,
                        export_digest: Vec::new(),
                        target_uuid: Vec::new(),
                        refusals: Vec::new(),
                        refusal_details: Vec::new(),
                        dispositions: Vec::new(),
                        shown_comparison: None,
                        verification_digest: Vec::new(),
                    }),
                    export: None,
                    build: None,
                }),
                problem: LegacyExportProblem::Unspecified,
            })),
        ),
    );
    cases.check(
        "event_completed_migration_refused",
        completed(
            10,
            CompletedResult::Migration(Box::new(MigrationAnswer {
                mismatches: Vec::new(),
                mount_refusal: MigrationMountRefusal::Unspecified,
                outcome: MigrationOutcome::SourceMismatch,
                status: Some(quiescing.clone()),
                problem: LegacyExportProblem::Unspecified,
            })),
        ),
    );
    cases.check(
        "event_mount_unavailable_migration",
        event(EventKind::MountUnavailable(Box::new(MountUnavailable {
            failure: MountFailure::MigrationRequired,
            store: None,
            migration: Some(quiescing),
        }))),
    );

    // ABI 1.54: the legacy export, format 1, and its staging (M6-2).
    cases.check(
        "submission_migration_submit_manifest",
        Submission {
            work: Some(SubmissionWork::Migration(Box::new(MigrationRequest {
                step: Some(MigrationRequestStep::SubmitManifest(Box::new(
                    SubmitSealedManifest {
                        migration: id(3),
                        manifest: b"manifest bytes".to_vec(),
                    },
                ))),
            }))),
        },
    );
    cases.check(
        "submission_migration_import_chunk",
        Submission {
            work: Some(SubmissionWork::Migration(Box::new(MigrationRequest {
                step: Some(MigrationRequestStep::ImportChunk(Box::new(ImportChunk {
                    migration: id(3),
                    export_digest: vec![5; 32],
                    index: 2,
                    chunk: b"chunk bytes".to_vec(),
                }))),
            }))),
        },
    );
    let attempt = |stage, export_digest| MigrationAttempt {
        migration: id(3),
        ordinal: 1,
        source: Some(source.clone()),
        stage,
        prior_stage: MigrationStage::Unspecified,
        blocked: MigrationBlockedReason::Unspecified,
        abandoned: false,
        export_digest,
        target_uuid: Vec::new(),
        refusals: Vec::new(),
        refusal_details: Vec::new(),
        dispositions: Vec::new(),
        shown_comparison: None,
        verification_digest: Vec::new(),
    };
    cases.check(
        "event_completed_migration_sealed",
        completed(
            11,
            CompletedResult::Migration(Box::new(MigrationAnswer {
                mismatches: Vec::new(),
                mount_refusal: MigrationMountRefusal::Unspecified,
                outcome: MigrationOutcome::Done,
                status: Some(MigrationStatus {
                    authority: MigrationAuthority::Legacy,
                    legacy_source: true,
                    attempt: Some(attempt(MigrationStage::Sealed, vec![5; 32])),
                    export: Some(MigrationExport {
                        staged: vec![0, 2],
                        complete: false,
                    }),
                    build: None,
                }),
                problem: LegacyExportProblem::Unspecified,
            })),
        ),
    );
    cases.check(
        "event_completed_migration_invalid_export",
        completed(
            12,
            CompletedResult::Migration(Box::new(MigrationAnswer {
                mismatches: Vec::new(),
                mount_refusal: MigrationMountRefusal::Unspecified,
                outcome: MigrationOutcome::InvalidExport,
                status: Some(MigrationStatus {
                    authority: MigrationAuthority::Legacy,
                    legacy_source: true,
                    attempt: Some(attempt(MigrationStage::Quiescing, Vec::new())),
                    export: None,
                    build: None,
                }),
                problem: LegacyExportProblem::Secret,
            })),
        ),
    );
    use LegacyExportRecordKind as K;
    cases.check(
        "legacy_export_manifest",
        LegacyExportManifest {
            format: 1,
            migration: id(3),
            source: Some(source.clone()),
            chunks: vec![LegacyExportChunkEntry {
                digest: vec![5; 32],
                records: 7,
                size: 900,
            }],
            counts: [
                K::MacProfile,
                K::MacSpace,
                K::MacTab,
                K::MacUrlRule,
                K::MacDataSettings,
                K::FilePart,
                K::Default,
            ]
            .into_iter()
            .map(|kind| LegacyExportCount { kind, count: 1 })
            .collect(),
            files: vec![LegacyExportFile {
                kind: LegacyExportFileKind::MacSync,
                name: "marker.json".into(),
                size: 2,
                digest: vec![6; 32],
            }],
            defaults: vec![LegacyExportDefault {
                domain: LegacyExportDefaultsDomain::Account,
                key: "sync.phiSpaces".into(),
                digest: vec![7; 32],
            }],
        },
    );
    cases.check("legacy_export_chunk", legacy_export_chunk());

    // ABI 1.56: verification and activation (M6-5).
    cases.check(
        "submission_migration_verify_target",
        Submission {
            work: Some(SubmissionWork::Migration(Box::new(MigrationRequest {
                step: Some(MigrationRequestStep::VerifyTarget(Box::new(VerifyTarget {
                    migration: id(3),
                    export_digest: vec![5; 32],
                }))),
            }))),
        },
    );
    cases.check(
        "submission_migration_activate_target",
        Submission {
            work: Some(SubmissionWork::Migration(Box::new(MigrationRequest {
                step: Some(MigrationRequestStep::ActivateTarget(Box::new(
                    ActivateTarget {
                        migration: id(3),
                        verification_digest: vec![6; 32],
                    },
                ))),
            }))),
        },
    );
    let verified_at = |stage| MigrationAttempt {
        migration: id(3),
        ordinal: 1,
        source: Some(source.clone()),
        stage,
        prior_stage: MigrationStage::Unspecified,
        blocked: MigrationBlockedReason::Unspecified,
        abandoned: false,
        export_digest: vec![5; 32],
        target_uuid: vec![9; 16],
        refusals: Vec::new(),
        refusal_details: Vec::new(),
        dispositions: Vec::new(),
        shown_comparison: None,
        verification_digest: vec![6; 32],
    };
    for (name, ticket, authority, stage) in [
        (
            "event_completed_migration_verified",
            16,
            MigrationAuthority::Legacy,
            MigrationStage::Verified,
        ),
        (
            "event_completed_migration_retained",
            17,
            MigrationAuthority::Core,
            MigrationStage::Retained,
        ),
    ] {
        cases.check(
            name,
            completed(
                ticket,
                CompletedResult::Migration(Box::new(MigrationAnswer {
                    outcome: MigrationOutcome::Done,
                    status: Some(MigrationStatus {
                        authority,
                        legacy_source: true,
                        attempt: Some(verified_at(stage)),
                        export: None,
                        build: None,
                    }),
                    problem: LegacyExportProblem::Unspecified,
                    mismatches: Vec::new(),
                    mount_refusal: MigrationMountRefusal::Unspecified,
                })),
            ),
        );
    }
    cases.check(
        "event_completed_migration_verification_failed",
        completed(
            18,
            CompletedResult::Migration(Box::new(MigrationAnswer {
                outcome: MigrationOutcome::VerificationFailed,
                status: None,
                problem: LegacyExportProblem::Unspecified,
                mismatches: vec![
                    MigrationMismatch {
                        entity: "TabDataModel".into(),
                        property: "title".into(),
                        count: 1,
                    },
                    MigrationMismatch {
                        entity: "tab_rows".into(),
                        property: "content_stamp".into(),
                        count: 2,
                    },
                ],
                mount_refusal: MigrationMountRefusal::Unspecified,
            })),
        ),
    );
    cases.check(
        "event_completed_migration_not_mountable",
        completed(
            19,
            CompletedResult::Migration(Box::new(MigrationAnswer {
                outcome: MigrationOutcome::TargetNotMountable,
                status: None,
                problem: LegacyExportProblem::Unspecified,
                mismatches: Vec::new(),
                mount_refusal: MigrationMountRefusal::InvalidData,
            })),
        ),
    );

    // ABI 1.55: the build of the target (M6-3).
    cases.check(
        "submission_migration_build_target",
        Submission {
            work: Some(SubmissionWork::Migration(Box::new(MigrationRequest {
                step: Some(MigrationRequestStep::BuildTarget(Box::new(BuildTarget {
                    migration: id(3),
                    export_digest: vec![5; 32],
                }))),
            }))),
        },
    );
    let attempt_at = |stage, prior_stage, blocked, target_uuid, refusals| MigrationAttempt {
        migration: id(3),
        ordinal: 1,
        source: Some(source.clone()),
        stage,
        prior_stage,
        blocked,
        abandoned: false,
        export_digest: vec![5; 32],
        target_uuid,
        refusals,
        refusal_details: Vec::new(),
        dispositions: Vec::new(),
        shown_comparison: None,
        verification_digest: Vec::new(),
    };
    let answered = |ticket, attempt, build| {
        completed(
            ticket,
            CompletedResult::Migration(Box::new(MigrationAnswer {
                mismatches: Vec::new(),
                mount_refusal: MigrationMountRefusal::Unspecified,
                outcome: MigrationOutcome::Done,
                status: Some(MigrationStatus {
                    authority: MigrationAuthority::Legacy,
                    legacy_source: true,
                    attempt: Some(attempt),
                    export: None,
                    build,
                }),
                problem: LegacyExportProblem::Unspecified,
            })),
        )
    };
    cases.check(
        "event_completed_migration_building",
        answered(
            13,
            attempt_at(
                MigrationStage::Building,
                MigrationStage::Unspecified,
                MigrationBlockedReason::Unspecified,
                vec![9; 16],
                Vec::new(),
            ),
            Some(MigrationBuild {
                target: vec![9; 16],
                complete: true,
            }),
        ),
    );
    cases.check(
        "event_completed_migration_refused_build",
        answered(
            14,
            attempt_at(
                MigrationStage::Blocked,
                MigrationStage::Sealed,
                MigrationBlockedReason::Refused,
                Vec::new(),
                vec![
                    MigrationRefusalCount {
                        class: MigrationRefusalClass::DanglingReference,
                        count: 2,
                    },
                    MigrationRefusalCount {
                        class: MigrationRefusalClass::Unplaced,
                        count: 1,
                    },
                ],
            ),
            None,
        ),
    );
    // ABI 1.69: the same refused build with the detail of its refusal, which
    // only the build's own answer carries.
    let refused = attempt_at(
        MigrationStage::Blocked,
        MigrationStage::Sealed,
        MigrationBlockedReason::Refused,
        Vec::new(),
        vec![
            MigrationRefusalCount {
                class: MigrationRefusalClass::DanglingReference,
                count: 2,
            },
            MigrationRefusalCount {
                class: MigrationRefusalClass::Unplaced,
                count: 1,
            },
        ],
    );
    let detail = |class, reason, record| MigrationRefusalDetail {
        class,
        reason,
        record,
        count: 1,
    };
    cases.check(
        "event_completed_migration_refused_build_detail",
        answered(
            14,
            MigrationAttempt {
                refusal_details: vec![
                    detail(
                        MigrationRefusalClass::DanglingReference,
                        MigrationRefusalReason::TabParentDangling,
                        MigrationRecordKind::Bookmark,
                    ),
                    detail(
                        MigrationRefusalClass::DanglingReference,
                        MigrationRefusalReason::SplitPartnerMissing,
                        MigrationRecordKind::PinnedTab,
                    ),
                    detail(
                        MigrationRefusalClass::Unplaced,
                        MigrationRefusalReason::BookmarkUnrooted,
                        MigrationRecordKind::Folder,
                    ),
                ],
                ..refused
            },
            None,
        ),
    );
    // ABI 1.70: a build that normalized its export answers what it did.
    let disposition = |reason, record, action, count| MigrationDisposition {
        reason,
        record,
        action,
        count,
    };
    cases.check(
        "event_completed_migration_build_dispositions",
        answered(
            13,
            MigrationAttempt {
                dispositions: vec![
                    disposition(
                        MigrationRefusalReason::TabParentDangling,
                        MigrationRecordKind::Bookmark,
                        MigrationDispositionAction::Repaired,
                        2,
                    ),
                    disposition(
                        MigrationRefusalReason::RuleSpaceMissing,
                        MigrationRecordKind::UrlRule,
                        MigrationDispositionAction::DroppedAlthoughShown,
                        1,
                    ),
                    disposition(
                        MigrationRefusalReason::SplitMembersInconsistent,
                        MigrationRecordKind::PinnedTab,
                        MigrationDispositionAction::Repaired,
                        3,
                    ),
                ],
                ..attempt_at(
                    MigrationStage::Building,
                    MigrationStage::Unspecified,
                    MigrationBlockedReason::Unspecified,
                    vec![9; 16],
                    Vec::new(),
                )
            },
            Some(MigrationBuild {
                target: vec![9; 16],
                complete: true,
            }),
        ),
    );
    // ABI 1.70: a verification answers how the target differs from what the
    // legacy client showed; no difference is an empty comparison.
    let verified = attempt_at(
        MigrationStage::Verified,
        MigrationStage::Unspecified,
        MigrationBlockedReason::Unspecified,
        vec![9; 16],
        Vec::new(),
    );
    cases.check(
        "event_completed_migration_verified_shown",
        answered(
            14,
            MigrationAttempt {
                verification_digest: vec![6; 32],
                shown_comparison: Some(MigrationShownComparison {
                    differences: vec![
                        MigrationShownDifference {
                            surface: MigrationShownSurface::Space,
                            kind: MigrationShownDifferenceKind::Extra,
                            count: 1,
                        },
                        MigrationShownDifference {
                            surface: MigrationShownSurface::Rule,
                            kind: MigrationShownDifferenceKind::Missing,
                            count: 2,
                        },
                    ],
                }),
                ..verified.clone()
            },
            None,
        ),
    );
    cases.check(
        "event_completed_migration_verified_shown_same",
        answered(
            15,
            MigrationAttempt {
                verification_digest: vec![6; 32],
                shown_comparison: Some(MigrationShownComparison::default()),
                ..verified
            },
            None,
        ),
    );
    for number in 1..=5 {
        assert!(MigrationShownSurface::from_number(number).is_some());
    }
    assert_eq!(MigrationShownSurface::from_number(6), None);
    for number in 1..=4 {
        assert!(MigrationShownDifferenceKind::from_number(number).is_some());
    }
    assert_eq!(MigrationShownDifferenceKind::from_number(5), None);
    // Every reason, record kind and action has its number, and none is
    // unspecified.
    for number in 1..=109 {
        assert!(MigrationRefusalReason::from_number(number).is_some());
    }
    assert_eq!(MigrationRefusalReason::from_number(110), None);
    for number in 1..=5 {
        assert!(MigrationDispositionAction::from_number(number).is_some());
    }
    assert_eq!(MigrationDispositionAction::from_number(6), None);
    for number in 1..=11 {
        assert!(MigrationRecordKind::from_number(number).is_some());
    }
    assert_eq!(MigrationRecordKind::from_number(12), None);
    cases.check(
        "event_completed_migration_export_incomplete",
        completed(
            15,
            CompletedResult::Migration(Box::new(MigrationAnswer {
                mismatches: Vec::new(),
                mount_refusal: MigrationMountRefusal::Unspecified,
                outcome: MigrationOutcome::ExportIncomplete,
                status: None,
                problem: LegacyExportProblem::Unspecified,
            })),
        ),
    );

    // The presentation table (ABI 1.49) is checked entry by entry in
    // `host::presentation`; here it only decodes and encodes.
    let table = fs::read(directory().join("presentation_map.bin")).unwrap();
    let decoded = PresentationMap::decode(&table).unwrap();
    assert_eq!(decoded.encode(), table);
    assert!(cases.0.insert("presentation_map".to_owned()));

    // A reference case that no assertion reads would prove nothing.
    let recorded: BTreeSet<String> = fs::read_dir(directory())
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "bin"))
        .map(|path| path.file_stem().unwrap().to_str().unwrap().to_owned())
        .collect();
    assert_eq!(cases.0, recorded);
}

/// The transfer of a guest (ABI 1.73).
fn guest_transfer_cases(cases: &mut Cases) {
    use GuestTransferFate as Fate;
    use GuestTransferKind as Kind;
    cases.check(
        "open_request_guest",
        OpenRequest {
            backend_identity: "local".into(),
            account_storage_id: "guest".into(),
            control_directory: "/accounts/guest".into(),
            data_file: "data.sqlite".into(),
            no_legacy_source: false,
            migration: false,
            start_over_requests: false,
            guest: true,
        },
    );
    for (name, work) in [
        (
            "submission_transfer_guest",
            SubmissionWork::TransferGuest(Box::new(TransferGuest {
                store: id(2),
                transfer: id(1),
                guest: Some(GuestStore {
                    backend_identity: "local".into(),
                    account_storage_id: "guest".into(),
                    control_directory: "/accounts/guest".into(),
                    data_file: "data.sqlite".into(),
                }),
                folder_title: "Imported café".into(),
            })),
        ),
        (
            "submission_guest_transfer_status",
            SubmissionWork::GuestTransferStatus(Box::new(GuestTransferStatus {
                store: id(2),
                transfer: id(1),
            })),
        ),
        (
            "submission_read_guest_transfer_mappings",
            SubmissionWork::ReadGuestTransferMappings(Box::new(ReadGuestTransferMappings {
                store: id(2),
                transfer: id(1),
                offset: 300,
                limit: 200,
            })),
        ),
        (
            "submission_finish_guest_transfer",
            SubmissionWork::FinishGuestTransfer(Box::new(FinishGuestTransfer {
                store: id(2),
                transfer: id(1),
            })),
        ),
    ] {
        cases.check(name, Submission { work: Some(work) });
    }
    let counts = |rows: &[(Kind, Fate, u64)]| -> Vec<GuestTransferCount> {
        rows.iter()
            .map(|&(kind, fate, rows)| GuestTransferCount { kind, fate, rows })
            .collect()
    };
    let every = counts(&[
        (Kind::Space, Fate::Moved, 2),
        (Kind::Space, Fate::Merged, 1),
        (Kind::Folder, Fate::NotShown, 4),
        (Kind::Bookmark, Fate::ProfileUnavailable, 5),
        (Kind::Pin, Fate::DeviceOnly, 6),
        (Kind::Rule, Fate::SpaceMissing, 300),
    ]);
    let report = |transfer, moved, finished, counts, mappings| GuestTransferReport {
        transfer: id(transfer),
        guest_store: id(3),
        moved,
        finished,
        counts,
        mappings,
    };
    for (ticket, name, outcome, refusal, report) in [
        (
            600,
            "committed",
            GuestTransferOutcome::Committed,
            GuestTransferRefusal::Unspecified,
            Some(report(1, true, false, every.clone(), 1000)),
        ),
        (
            601,
            "already",
            GuestTransferOutcome::AlreadyTransferred,
            GuestTransferRefusal::Unspecified,
            Some(report(4, true, true, every[..1].to_vec(), 0)),
        ),
        (
            602,
            "nothing",
            GuestTransferOutcome::NothingToTransfer,
            GuestTransferRefusal::Unspecified,
            Some(report(1, false, false, every[1..2].to_vec(), 2)),
        ),
        (
            603,
            "refused",
            GuestTransferOutcome::Refused,
            GuestTransferRefusal::TargetScopeChangePending,
            None,
        ),
    ] {
        cases.check(
            &format!("event_completed_guest_transferred_{name}"),
            completed(
                ticket,
                CompletedResult::GuestTransferred(Box::new(GuestTransferred {
                    outcome,
                    refusal,
                    report,
                })),
            ),
        );
    }
    for (ticket, name, report) in [
        (
            604,
            "committed",
            Some(report(1, true, false, every[..1].to_vec(), 7)),
        ),
        (605, "none", None),
    ] {
        cases.check(
            &format!("event_completed_guest_transfer_state_{name}"),
            completed(
                ticket,
                CompletedResult::GuestTransferState(Box::new(GuestTransferState { report })),
            ),
        );
    }
    let ids = |from: &str, to: &str| {
        Box::new(LocalIdMapping {
            from: from.into(),
            to: to.into(),
        })
    };
    let pin = |to: &str, owner, merged, dormant, panes: &[&str]| {
        GuestTransferMappingKind::Pin(Box::new(GuestPinMapping {
            from: "pin-a".into(),
            to: to.into(),
            owner: Some(PinOwner { kind: Some(owner) }),
            merged,
            dormant,
            panes: panes.iter().map(|&pane| pane.into()).collect(),
        }))
    };
    cases.check(
        "event_completed_guest_transfer_mappings",
        completed(
            606,
            CompletedResult::GuestTransferMappings(Box::new(GuestTransferMappings {
                found: true,
                offset: 300,
                total: 1000,
                mappings: [
                    GuestTransferMappingKind::Profile(ids("Default", "Default")),
                    GuestTransferMappingKind::Space(ids("space-a", "space-b")),
                    GuestTransferMappingKind::Bookmark(ids("tab-a", "tab-b")),
                    pin(
                        "pin-b",
                        PinOwnerKind::App(Box::new(Empty {})),
                        true,
                        false,
                        &[],
                    ),
                    pin(
                        "pin-c",
                        PinOwnerKind::Profile("Default".into()),
                        false,
                        true,
                        &[],
                    ),
                    pin(
                        "pin-d",
                        PinOwnerKind::Space(Box::new(SpaceOwner {
                            profile: "Default".into(),
                            space: Some(SpaceRef {
                                kind: Some(SpaceRefKind::Space("space-b".into())),
                            }),
                        })),
                        false,
                        false,
                        &["pin-d", "pin-e"],
                    ),
                ]
                .into_iter()
                .map(|kind| GuestTransferMapping { kind: Some(kind) })
                .collect(),
            })),
        ),
    );
    cases.check(
        "event_completed_guest_transfer_mappings_unknown",
        completed(
            607,
            CompletedResult::GuestTransferMappings(Box::new(GuestTransferMappings {
                found: false,
                offset: 5,
                total: 0,
                mappings: Vec::new(),
            })),
        ),
    );
    for (ticket, name, outcome, refusal) in [
        (
            608,
            "retired",
            GuestTransferFinish::Retired,
            GuestTransferRefusal::Unspecified,
        ),
        (
            609,
            "source_changed",
            GuestTransferFinish::SourceChanged,
            GuestTransferRefusal::Unspecified,
        ),
        (
            610,
            "unknown",
            GuestTransferFinish::Unknown,
            GuestTransferRefusal::Unspecified,
        ),
        (
            611,
            "refused",
            GuestTransferFinish::Refused,
            GuestTransferRefusal::GuestBusy,
        ),
    ] {
        cases.check(
            &format!("event_completed_guest_transfer_finished_{name}"),
            completed(
                ticket,
                CompletedResult::GuestTransferFinished(Box::new(GuestTransferFinished {
                    outcome,
                    refusal,
                })),
            ),
        );
    }
    cases.check(
        "event_mount_unavailable_guest_retired",
        event(EventKind::MountUnavailable(Box::new(MountUnavailable {
            failure: MountFailure::Store,
            store: Some(failure(
                StoreErrorCode::GuestRetired,
                Incomplete::Unspecified,
            )),
            migration: None,
        }))),
    );
    cases.check(
        "event_completed_failed_guest_transfer_rejected",
        completed(
            612,
            CompletedResult::Failed(Box::new(StoreError {
                code: StoreErrorCode::GuestTransferRejected,
                incomplete: Incomplete::Unspecified,
                rejection: Some(Rejection {
                    code: RejectionCode::PinIdentityRepairRequired,
                    repair_case: id(5),
                }),
            })),
        ),
    );
    // Every value has its number, and there is none after the last.
    assert!((1..=11).all(|n| GuestTransferRefusal::from_number(n).is_some()));
    assert_eq!(GuestTransferRefusal::from_number(12), None);
    assert!((1..=4).all(|n| GuestTransferFinish::from_number(n).is_some()));
    assert_eq!(GuestTransferFinish::from_number(5), None);
    assert!((1..=6).all(|n| GuestTransferFate::from_number(n).is_some()));
    assert_eq!(GuestTransferFate::from_number(7), None);
}

#[test]
fn malformed_unknown_and_out_of_range_input_is_refused() {
    use DecodeError::*;
    let core_info: [(&[u8], DecodeError); 11] = [
        // Field 7 does not exist.
        (&[0x38, 0x01], UnknownField),
        (&[0x08], Truncated),
        // abi_major = 2^32 does not fit its declared 32 bits.
        (&[0x08, 0x80, 0x80, 0x80, 0x80, 0x10], InvalidValue),
        (
            &[
                0x08, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02,
            ],
            VarintOverflow,
        ),
        // A known field with another wire type is not skipped, it is refused.
        (&[0x0a, 0x00], WrongWireType),
        (&[0x1a, 0x02, 0xc3, 0x28], InvalidUtf8),
        (&[0x1a, 0x05, 0x61], Truncated),
        (&[0x00, 0x00], InvalidTag),
        // Fixed-width fields and groups do not occur in the schema.
        (&[0x0d, 0x00, 0x00, 0x00, 0x00], WrongWireType),
        (&[0x09, 0, 0, 0, 0, 0, 0, 0, 0], WrongWireType),
        (&[0x0b], WrongWireType),
    ];
    for (bytes, error) in core_info {
        assert_eq!(CoreInfo::decode(bytes), Err(error), "{bytes:x?}");
    }
    assert_eq!(OpenRequest::decode(&[0x28, 0x02]), Err(InvalidValue));
    assert_eq!(MountRetrying::decode(&[0x18, 0x06]), Err(UnknownEnum));
    // An unknown command variant is an unknown oneof member. Member 1000 is
    // far above every command of this schema version.
    assert_eq!(Command::decode(&[0xc2, 0x3e, 0x00]), Err(UnknownField));
    // A `double` is eight bytes of wire type 1 and nothing else.
    let double = |bytes: &[u8]| OpacityPatch::decode(bytes).map(|patch| patch.kind);
    assert_eq!(
        double(&[0x11, 0, 0, 0, 0, 0, 0, 0xd0, 0x3f]),
        Ok(Some(OpacityPatchKind::Set(Double::new(0.25))))
    );
    assert_eq!(double(&[0x11, 0, 0, 0, 0, 0, 0, 0xd0]), Err(Truncated));
    assert_eq!(double(&[0x10, 0x01]), Err(WrongWireType));
    assert_eq!(double(&[0x15, 0, 0, 0x80, 0x3e]), Err(WrongWireType));
    assert_eq!(double(&[0x12, 0x00]), Err(WrongWireType));
    // A varint member does not accept eight fixed bytes.
    assert_eq!(
        CoreInfo::decode(&[0x09, 1, 0, 0, 0, 0, 0, 0, 0]),
        Err(WrongWireType)
    );
    // Every bit pattern survives, including a signalling NaN payload.
    let odd = Double::new(f64::from_bits(0x7ff0_0000_0000_0001));
    let patch = OpacityPatch {
        kind: Some(OpacityPatchKind::Set(odd)),
    };
    assert_eq!(OpacityPatch::decode(&patch.encode()), Ok(patch));
    // A failure inside a nested message fails the whole message.
    assert_eq!(
        Submission::decode(&[0x0a, 0x02, 0x48, 0x01]),
        Err(UnknownField)
    );
    assert_eq!(
        CoreInfo::decode(&vec![0; MAX_MESSAGE_BYTES + 1]),
        Err(TooLarge)
    );

    // Valid edge forms: an empty message is all defaults, and a repeated
    // singular field keeps the last value, as the reference decoders do.
    assert_eq!(CoreInfo::decode(&[]), Ok(CoreInfo::default()));
    assert_eq!(
        CoreInfo::decode(&[0x08, 0x01, 0x08, 0x02])
            .unwrap()
            .abi_major,
        2
    );
}

/// The chunk of the reference case `legacy_export_chunk`: one record of each
/// kind, every member of the Tab set.
fn legacy_export_chunk() -> LegacyExportChunk {
    let record = |handle: &[u8], body| LegacyExportRecord {
        handle: handle.to_vec(),
        body: Some(body),
        extensions: Vec::new(),
    };
    let s = |text: &str| Some(text.to_owned());
    let mut file_handle = b"\x01marker.json".to_vec();
    file_handle.extend_from_slice(&[0; 9]);
    LegacyExportChunk {
        migration: id(3),
        index: 0,
        records: vec![
            record(
                b"p",
                LegacyExportRecordBody::MacProfile(Box::new(LegacyMacProfile {
                    guid: "profile-guid".into(),
                    profile_id: "Default".into(),
                    display_name: s(""),
                    sync_id: None,
                    created_date: Some(4739155233967426926),
                    tabs: vec![b"t".to_vec(), b"root".to_vec()],
                    bookmark_root: Some(b"root".to_vec()),
                })),
            ),
            record(
                b"s",
                LegacyExportRecordBody::MacSpace(Box::new(LegacyMacSpace {
                    space_id: "work".into(),
                    profile_id: "Default".into(),
                    name: "Work".into(),
                    color_hex: "#123456".into(),
                    icon_name: "phi:work".into(),
                    sort_order: -1,
                    created_date: 4739155233967426926,
                    updated_date: 4739155233981200814,
                    bookmark_root: Some(b"root".to_vec()),
                })),
            ),
            LegacyExportRecord {
                extensions: vec![LegacyExportExtension {
                    field: "themeId".into(),
                    class: LegacyExtensionClass::Unclassified,
                    value: b"x".to_vec(),
                }],
                ..record(
                    b"t",
                    LegacyExportRecordBody::MacTab(Box::new(LegacyMacTab {
                        guid: "t".into(),
                        title: "Title".into(),
                        index: -3,
                        url: "https://a.example/".into(),
                        favicon: Some(vec![0, 255, 0, 255]),
                        created_date: 13832806255468478464,
                        updated_date: u64::MAX,
                        kind: 3,
                        override_title: s(""),
                        is_openned: true,
                        is_created_by_chromium: true,
                        need_update_meta_data: true,
                        space_id: s("work"),
                        profile_id: s("Default"),
                        source: 2,
                        secondary_url: s("https://b.example/"),
                        secondary_title: s("B"),
                        split_extra_panes: s("[]"),
                        split_partner_guid: s("q"),
                        split_pane_guids: s("t,q"),
                        layout: s("horizontal"),
                        last_seen: Some(1),
                        icon: "default".into(),
                        pin_lineage_id: s("l"),
                        is_pinned_tab_dormant: true,
                        sync_id: s("y"),
                        content_updated_date: Some(2),
                        location_updated_date: Some(0),
                        parent: Some(b"root".to_vec()),
                        children: vec![b"c1".to_vec(), b"c2".to_vec()],
                        profile: Some(b"p".to_vec()),
                    })),
                )
            },
            record(
                b"r",
                LegacyExportRecordBody::MacUrlRule(Box::new(LegacyMacUrlRule {
                    id: "rule".into(),
                    space_id: "work".into(),
                    host: "a.test".into(),
                    path_prefix: s("/docs"),
                    ask_before_routing: true,
                    sort_order: 4,
                    created_date: 4739155233967426926,
                    sync_id: s("rule-sync"),
                    content_updated_date: Some(5),
                    target_updated_date: Some(6),
                    deleted_date: Some(7),
                    pending_local_edit: true,
                    merge_partner_sync_id: s("partner"),
                })),
            ),
            record(
                b"d",
                LegacyExportRecordBody::MacDataSettings(Box::new(LegacyMacDataSettings {
                    id: "browser-data-settings".into(),
                    pinned_tab_scope: "space".into(),
                })),
            ),
            record(
                &file_handle,
                LegacyExportRecordBody::FilePart(Box::new(LegacyFilePart {
                    kind: LegacyExportFileKind::MacSync,
                    name: "marker.json".into(),
                    offset: 0,
                    content: b"{}".to_vec(),
                })),
            ),
            record(
                b"\x01sync.phiSpaces",
                LegacyExportRecordBody::DefaultValue(Box::new(LegacyDefaultValue {
                    domain: LegacyExportDefaultsDomain::Account,
                    key: "sync.phiSpaces".into(),
                    value: b"bplist00".to_vec(),
                })),
            ),
        ],
    }
}
