//! The migration journal through the runtime (M6-1, ABI 1.53): a migration
//! session takes the account lock and the journal's steps, and a mount of an
//! account with a legacy source answers `MigrationRequired` with the
//! journal's status and opens no store.
use super::*;
use phi_store::migration::{
    Attempt, AuthorityKind, BlockedReason, Refusal, Source, SourceKind, Stage, Status,
};

const FIRST: [u8; 16] = [3; 16];
const SECOND: [u8; 16] = [4; 16];

fn mac(digest: u8) -> Source {
    Source {
        digest: [digest; 32],
        kind: SourceKind::Mac,
        schema_version: 14,
    }
}
fn begin(migration: [u8; 16], source: Source) -> Work {
    Work::Migration(MigrationWork::Begin { migration, source })
}
fn quiescing(migration: [u8; 16], ordinal: i64, source: Source) -> Attempt {
    Attempt {
        migration,
        ordinal,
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
    }
}
fn legacy(attempt: Option<Attempt>) -> Status {
    Status {
        authority: Some(AuthorityKind::Legacy),
        legacy_source: true,
        attempt,
        export: None,
        build: None,
    }
}
fn done(status: Status) -> MigrationAnswer {
    MigrationAnswer {
        mismatches: Vec::new(),
        outcome: MigrationOutcome::Done,
        status: Some(status),
    }
}

impl Account {
    fn migration(&self) -> Config {
        let mut config = self.config();
        config.migration = true;
        config
    }
    /// No data file, build file or sidecar of either.
    fn no_target(&self) -> bool {
        ["data.sqlite", "data.sqlite.building"].iter().all(|name| {
            ["", "-wal", "-shm", "-journal"]
                .iter()
                .all(|suffix| !self.directory.join(format!("{name}{suffix}")).exists())
        })
    }
}

/// Opens a migration session and returns its handle with the status that it
/// announced.
fn session(runtime: &Runtime, config: Config) -> (Handle, Status) {
    let handle = runtime.open(config).unwrap();
    match next(runtime, handle) {
        Event::Mount(MountStatus::Migration(status)) => (handle, *status),
        other => panic!("{other:?}"),
    }
}
fn step(runtime: &Runtime, handle: Handle, work: Work) -> Completion {
    let ticket = runtime.submit(handle, work).unwrap();
    match next(runtime, handle) {
        Event::Completed {
            ticket: answered,
            completion,
        } if answered == ticket => completion,
        other => panic!("{other:?}"),
    }
}
fn migration_step(runtime: &Runtime, handle: Handle, work: Work) -> MigrationAnswer {
    match step(runtime, handle, work) {
        Completion::Migration(answer) => answer,
        other => panic!("{other:?}"),
    }
}
fn end(runtime: &Runtime, handle: Handle) {
    let closed = close(runtime, handle);
    assert_eq!(closed.report, CloseReport::NotMounted);
}
fn required(runtime: &Runtime, config: Config) -> Option<Status> {
    let handle = runtime.open(config).unwrap();
    let error = match next(runtime, handle) {
        Event::Mount(MountStatus::Unavailable(error)) => error,
        other => panic!("{other:?}"),
    };
    let _ = runtime.join_close(handle, Some(WAIT)).unwrap();
    match error {
        MountError::MigrationRequired(status) => status.map(|status| *status),
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_session_begins_reads_and_aborts_an_attempt_and_mounts_answer_its_stage() {
    let account = Account::new();
    let runtime = Runtime::new();
    let (handle, status) = session(&runtime, account.migration());
    assert_eq!(
        status,
        Status {
            authority: None,
            legacy_source: false,
            attempt: None,
            export: None,
            build: None,
        }
    );
    let begun = legacy(Some(quiescing(FIRST, 1, mac(1))));
    assert_eq!(
        migration_step(&runtime, handle, begin(FIRST, mac(1))),
        done(begun.clone())
    );
    // Work of a mount is not a migration session's.
    assert!(matches!(
        step(&runtime, handle, Work::Read(Family::Spaces)),
        Completion::Failed(data::Error::StaleSession)
    ));
    end(&runtime, handle);

    // A mount opens no store: it answers the attempt's stage, attested or
    // not, and leaves no data file.
    assert_eq!(required(&runtime, account.config()), Some(begun.clone()));
    assert_eq!(required(&runtime, account.fresh()), Some(begun.clone()));
    assert!(account.no_target());

    // A lost answer is read back from the status of a new session.
    let (handle, status) = session(&runtime, account.migration());
    assert_eq!(status, begun);
    assert_eq!(
        migration_step(&runtime, handle, Work::Migration(MigrationWork::Status)),
        done(begun.clone())
    );
    // A repeated begin answers the stage; another source is refused.
    assert_eq!(
        migration_step(&runtime, handle, begin(FIRST, mac(1))),
        done(begun.clone())
    );
    assert_eq!(
        migration_step(&runtime, handle, begin(FIRST, mac(2))),
        MigrationAnswer {
            mismatches: Vec::new(),
            outcome: MigrationOutcome::Refused(Refusal::SourceMismatch),
            status: Some(begun.clone())
        }
    );
    assert_eq!(
        migration_step(&runtime, handle, begin(SECOND, mac(1))).outcome,
        MigrationOutcome::Refused(Refusal::AttemptInProgress)
    );

    // The abort blocks the attempt for good.
    let blocked = legacy(Some(Attempt {
        stage: Stage::Blocked,
        prior_stage: Some(Stage::Quiescing),
        blocked: Some(BlockedReason::Cancelled),
        abandoned: true,
        ..quiescing(FIRST, 1, mac(1))
    }));
    let abort = Work::Migration(MigrationWork::Abort { migration: FIRST });
    assert_eq!(
        migration_step(&runtime, handle, abort),
        done(blocked.clone())
    );
    assert_eq!(
        migration_step(&runtime, handle, begin(FIRST, mac(1))).outcome,
        MigrationOutcome::Refused(Refusal::Stale)
    );
    assert_eq!(
        migration_step(
            &runtime,
            handle,
            Work::Migration(MigrationWork::Abort { migration: SECOND })
        )
        .outcome,
        MigrationOutcome::Refused(Refusal::Stale)
    );
    end(&runtime, handle);
    assert_eq!(required(&runtime, account.config()), Some(blocked));
    assert!(account.no_target());
}

#[test]
fn a_session_of_another_account_an_empty_account_and_a_core_account_are_kept_apart() {
    let runtime = Runtime::new();

    // The capability of another account: the session cannot read this
    // account's control database, and nothing changes.
    let account = Account::new();
    let (handle, _) = session(&runtime, account.migration());
    migration_step(&runtime, handle, begin(FIRST, mac(1)));
    end(&runtime, handle);
    let mut other = account.migration();
    other.identity = control::Identity::new("backend".into(), "other".into()).unwrap();
    let handle = runtime.open(other).unwrap();
    assert!(matches!(
        next(&runtime, handle),
        Event::Mount(MountStatus::Unavailable(MountError::Migration(
            phi_store::migration::Error::Control(control::Error::AccountMismatch)
        )))
    ));
    let _ = runtime.join_close(handle, Some(WAIT)).unwrap();
    assert_eq!(
        required(&runtime, account.config()),
        Some(legacy(Some(quiescing(FIRST, 1, mac(1)))))
    );

    // An empty account mounts as before, refuses a begin and its mount
    // refuses the journal's work.
    let account = Account::new();
    let handle = runtime.open(account.fresh()).unwrap();
    let store = ready(&runtime, handle);
    assert!(matches!(
        step(&runtime, handle, begin(FIRST, mac(1))),
        Completion::Failed(data::Error::StaleSession)
    ));
    assert_eq!(close(&runtime, handle).report, CloseReport::Clean);
    let (handle, status) = session(&runtime, account.migration());
    assert_eq!(status.authority, Some(AuthorityKind::Core));
    assert_eq!(
        migration_step(&runtime, handle, begin(FIRST, mac(1))).outcome,
        MigrationOutcome::Refused(Refusal::AlreadyCore)
    );
    end(&runtime, handle);
    let handle = runtime.open(account.config()).unwrap();
    assert_eq!(ready(&runtime, handle), store);
    assert_eq!(close(&runtime, handle).report, CloseReport::Clean);

    // A session holds the account lock: a mount waits for its close.
    let account = Account::new();
    let (handle, _) = session(&runtime, account.migration());
    let mount = runtime.open(account.config()).unwrap();
    assert!(matches!(
        next(&runtime, mount),
        Event::Mount(MountStatus::Unavailable(MountError::Lock(
            phi_store::locking::Error::Busy
        )))
    ));
    let _ = runtime.join_close(mount, Some(WAIT)).unwrap();
    end(&runtime, handle);
}

/// The export of M6-2 through the session: a synthetic export of every row
/// of the V14 fixture is sealed, staged in two sessions with a lost one
/// between them, read back after a reopen byte for byte and field for field,
/// and removed by the abort.
#[test]
fn a_session_stages_an_export_that_resumes_and_reads_back_field_for_field() {
    use crate::host::export::{Codec, tests::fixture_export};
    use phi_core::legacy_export::{Decoder, Invalid};
    use phi_store::migration::ExportProgress;

    let account = Account::new();
    let runtime = Runtime::new();
    let export = fixture_export(FIRST, [1; 32], 4);
    let count = export.chunks.len() as u32;
    assert!(count > 3);
    let chunk = |index: u32, bytes: &[u8]| {
        Work::Migration(MigrationWork::ImportChunk {
            migration: FIRST,
            export_digest: export.digest,
            index,
            chunk: bytes.to_vec(),
        })
    };
    let progress = |staged: Vec<u32>, complete| Some(ExportProgress { staged, complete });

    let (handle, _) = session(&runtime, account.migration());
    migration_step(&runtime, handle, begin(FIRST, mac(1)));
    let sealed = migration_step(
        &runtime,
        handle,
        Work::Migration(MigrationWork::SubmitManifest {
            migration: FIRST,
            manifest: export.manifest.clone(),
        }),
    );
    assert_eq!(sealed.outcome, MigrationOutcome::Done);
    let status = sealed.status.unwrap();
    let attempt = status.attempt.unwrap();
    assert_eq!(
        (attempt.stage, attempt.export_digest),
        (Stage::Sealed, Some(export.digest))
    );
    assert_eq!(status.export, progress(Vec::new(), false));
    // Every chunk but the last; then the session ends.
    for index in 0..count - 1 {
        let answer = migration_step(
            &runtime,
            handle,
            chunk(index, &export.chunks[index as usize]),
        );
        assert_eq!(answer.outcome, MigrationOutcome::Done);
    }
    end(&runtime, handle);

    // A mount answers the stage and what is staged; a new session reads it.
    let staged: Vec<u32> = (0..count - 1).collect();
    let required_status = required(&runtime, account.config()).unwrap();
    assert_eq!(required_status.export, progress(staged.clone(), false));
    let (handle, status) = session(&runtime, account.migration());
    assert_eq!(status, required_status);
    // Other bytes for the missing chunk are refused, and change nothing.
    let last = count - 1;
    let mut other = export.chunks[last as usize].clone();
    other.push(0);
    let refused = migration_step(&runtime, handle, chunk(last, &other));
    assert_eq!(
        refused.outcome,
        MigrationOutcome::InvalidExport(Invalid::Digest)
    );
    assert_eq!(refused.status, Some(status));
    // The host sends what is missing.
    let missing: Vec<u32> = (0..count).filter(|i| !staged.contains(i)).collect();
    assert_eq!(missing, vec![last]);
    let done = migration_step(&runtime, handle, chunk(last, &export.chunks[last as usize]));
    assert_eq!(
        done.status.unwrap().export,
        progress((0..count).collect(), true)
    );
    end(&runtime, handle);

    // Reopened: the staged bytes are the submitted bytes, and they decode to
    // the fixture's records, field for field, with the manifest's counts.
    let directory = account
        .directory
        .join("migrations")
        .join("03".repeat(16))
        .join("export");
    assert_eq!(
        fs::read(directory.join("manifest.bin")).unwrap(),
        export.manifest
    );
    let manifest = Codec.manifest(&export.manifest).unwrap();
    let mut records = Vec::new();
    for index in 0..count {
        let bytes = fs::read(directory.join(format!("chunk-{index:05}.bin"))).unwrap();
        assert_eq!(bytes, export.chunks[index as usize]);
        records.extend(Codec.chunk(&bytes).unwrap().records);
    }
    assert_eq!(records, export.records);
    let total: u64 = manifest.counts.iter().map(|(_, count)| count).sum();
    assert_eq!(total, records.len() as u64);
    assert!(account.no_target());

    // The abort removes the staged export.
    let (handle, _) = session(&runtime, account.migration());
    let aborted = migration_step(
        &runtime,
        handle,
        Work::Migration(MigrationWork::Abort { migration: FIRST }),
    );
    assert_eq!(aborted.outcome, MigrationOutcome::Done);
    end(&runtime, handle);
    assert!(!directory.parent().unwrap().exists());
    assert!(account.no_target());
}

/// The build of M6-3 through the session (ABI 1.55): an incomplete export is
/// refused, a complete one is built into a target whose UUID the core draws,
/// a repeated build after the target file was lost rebuilds it under the same
/// UUID, the status survives a reopen and a mount, and the abort removes the
/// target. A second account whose export names a missing parent is built
/// as the legacy client showed it (import as shown, ABI 1.70): the build
/// answers the repair as a disposition and refuses nothing.
#[test]
fn a_session_builds_the_target_and_a_malformed_export_as_shown() {
    use crate::host::export::tests::{FixtureExport, fixture_export_unsynced, fixture_export_with};
    use phi_core::legacy_export::Body;
    use phi_store::migration::BuildProgress;

    let runtime = Runtime::new();
    let submit = |handle: Handle, export: &FixtureExport, chunks: std::ops::Range<usize>| {
        let sealed = migration_step(
            &runtime,
            handle,
            Work::Migration(MigrationWork::SubmitManifest {
                migration: FIRST,
                manifest: export.manifest.clone(),
            }),
        );
        assert_eq!(sealed.outcome, MigrationOutcome::Done);
        for index in chunks {
            let answer = migration_step(
                &runtime,
                handle,
                Work::Migration(MigrationWork::ImportChunk {
                    migration: FIRST,
                    export_digest: export.digest,
                    index: index as u32,
                    chunk: export.chunks[index].clone(),
                }),
            );
            assert_eq!(answer.outcome, MigrationOutcome::Done);
        }
    };
    let build = |handle: Handle, export: &FixtureExport| {
        migration_step(
            &runtime,
            handle,
            Work::Migration(MigrationWork::BuildTarget {
                migration: FIRST,
                export_digest: export.digest,
            }),
        )
    };

    // An export without sync state: the fixture's `sync/` part is not a
    // legacy cursor table, which the build refuses since M6-4.
    let account = Account::new();
    let target_file = account.directory.join("data.sqlite.building");
    let export = fixture_export_unsynced(FIRST, [1; 32], 4, |_| {});
    let count = export.chunks.len();
    let (handle, _) = session(&runtime, account.migration());
    migration_step(&runtime, handle, begin(FIRST, mac(1)));
    submit(handle, &export, 0..count - 1);
    // Not every chunk is staged: no build, nothing written.
    let incomplete = build(handle, &export);
    assert_eq!(
        incomplete.outcome,
        MigrationOutcome::Refused(Refusal::ExportIncomplete)
    );
    assert_eq!(
        incomplete.status.unwrap().attempt.unwrap().stage,
        Stage::Sealed
    );
    assert!(account.no_target());
    submit(handle, &export, count - 1..count);
    let built = build(handle, &export);
    assert_eq!(built.outcome, MigrationOutcome::Done);
    let status = built.status.unwrap();
    let attempt = status.attempt.clone().unwrap();
    assert_eq!(attempt.stage, Stage::Building);
    let target = attempt.target_uuid.unwrap();
    assert_ne!(target, [0; 16]);
    assert_eq!(
        status.build,
        Some(BuildProgress {
            target,
            complete: true
        })
    );
    assert!(target_file.exists());
    assert!(!account.directory.join("data.sqlite").exists());
    // Repeated, the build answers the same target; only the answer that
    // built it names the dispositions (the fixture's identities have no
    // sync state).
    let mut kept = status.clone();
    let dispositions = std::mem::take(&mut kept.attempt.as_mut().unwrap().dispositions);
    assert!(!dispositions.is_empty());
    assert_eq!(build(handle, &export).status, Some(kept.clone()));
    end(&runtime, handle);

    // The target file is lost: the next build rebuilds it under the same UUID.
    std::fs::remove_file(&target_file).unwrap();
    // After a reopen the status says so; a mount answers it too.
    let (handle, reopened) = session(&runtime, account.migration());
    assert_eq!(
        reopened.build,
        Some(BuildProgress {
            target,
            complete: false
        })
    );
    assert_eq!(build(handle, &export).status, Some(status.clone()));
    end(&runtime, handle);
    assert_eq!(required(&runtime, account.config()), Some(kept));

    // The abort removes the target and blocks the attempt for good.
    let (handle, _) = session(&runtime, account.migration());
    let aborted = migration_step(
        &runtime,
        handle,
        Work::Migration(MigrationWork::Abort { migration: FIRST }),
    );
    assert_eq!(aborted.outcome, MigrationOutcome::Done);
    let attempt = aborted.status.unwrap().attempt.unwrap();
    assert_eq!(
        (attempt.stage, attempt.prior_stage, attempt.abandoned),
        (Stage::Blocked, Some(Stage::Building), true)
    );
    end(&runtime, handle);
    assert!(account.no_target());

    // A malformed export: a Tab whose parent names no record.
    let account = Account::new();
    let malformed_export = fixture_export_with(FIRST, [1; 32], 4, |records| {
        let tab = records
            .iter_mut()
            .find_map(|record| match &mut record.body {
                Body::MacTab(tab) if tab.parent.is_some() => Some(tab),
                _ => None,
            })
            .unwrap();
        tab.parent = Some(b"no such record".to_vec());
    });
    let (handle, _) = session(&runtime, account.migration());
    migration_step(&runtime, handle, begin(FIRST, mac(1)));
    submit(handle, &malformed_export, 0..malformed_export.chunks.len());
    let built = build(handle, &malformed_export);
    assert_eq!(built.outcome, MigrationOutcome::Done);
    let attempt = built.status.unwrap().attempt.unwrap();
    assert_eq!(attempt.stage, Stage::Building);
    assert!(attempt.refusals.is_empty());
    assert!(
        attempt.dispositions.iter().any(|d| d.reason
            == phi_core::legacy_import::RefusalReason::TabParentDangling
            && d.action == phi_core::legacy_normalize::Action::Repaired),
        "{:?}",
        attempt.dispositions
    );
    assert!(attempt.target_uuid.is_some());
    end(&runtime, handle);
}

/// Verification and activation of M6-5 through the session (ABI 1.56): a
/// planted fault is named by the verifier; a clean target is verified,
/// activated and retained, after which the account mounts as an ordinary
/// core store and an abort is refused. (The case of a target with sync state
/// that M6-4 had not imported yet is gone: M6-4 imports it, and its
/// witnesses are those of the import with sync state.)
#[test]
fn a_session_verifies_and_activates_a_target_that_then_mounts() {
    use crate::host::export::tests::{FixtureExport, fixture_export_unsynced};
    use phi_core::legacy_export::{Body, Record};

    let runtime = Runtime::new();
    let strip = |records: &mut Vec<Record>| {
        for record in records.iter_mut() {
            match &mut record.body {
                Body::MacTab(t) => t.sync_id = None,
                Body::MacUrlRule(r) => {
                    r.sync_id = None;
                    r.merge_partner_sync_id = None;
                    r.deleted_date = None;
                }
                _ => {}
            }
        }
    };
    let built = |account: &Account, export: &FixtureExport| {
        let (handle, _) = session(&runtime, account.migration());
        migration_step(&runtime, handle, begin(FIRST, mac(1)));
        migration_step(
            &runtime,
            handle,
            Work::Migration(MigrationWork::SubmitManifest {
                migration: FIRST,
                manifest: export.manifest.clone(),
            }),
        );
        for (index, chunk) in export.chunks.iter().enumerate() {
            migration_step(
                &runtime,
                handle,
                Work::Migration(MigrationWork::ImportChunk {
                    migration: FIRST,
                    export_digest: export.digest,
                    index: index as u32,
                    chunk: chunk.clone(),
                }),
            );
        }
        let answer = migration_step(
            &runtime,
            handle,
            Work::Migration(MigrationWork::BuildTarget {
                migration: FIRST,
                export_digest: export.digest,
            }),
        );
        assert_eq!(answer.outcome, MigrationOutcome::Done);
        handle
    };
    let verify = |handle: Handle, export: &FixtureExport| {
        migration_step(
            &runtime,
            handle,
            Work::Migration(MigrationWork::VerifyTarget {
                migration: FIRST,
                export_digest: export.digest,
            }),
        )
    };

    // A planted fault: a Tab's title changed in the target.
    let account = Account::new();
    let export = fixture_export_unsynced(FIRST, [1; 32], 4, strip);
    let handle = built(&account, &export);
    let target = account.directory.join("data.sqlite.building");
    let db = rusqlite::Connection::open(&target).unwrap();
    db.execute(
        "UPDATE tab_rows SET title=title||'x' WHERE local_id=(SELECT min(local_id) FROM tab_rows)",
        [],
    )
    .unwrap();
    drop(db);
    let answer = verify(handle, &export);
    assert_eq!(answer.outcome, MigrationOutcome::VerificationFailed);
    assert!(
        answer
            .mismatches
            .iter()
            .any(|m| m.entity == "TabDataModel" && m.property == "title" && m.count == 1)
    );
    end(&runtime, handle);

    // A clean target of a store that never synced: verified, activated, mounted.
    let export = fixture_export_unsynced(FIRST, [1; 32], 4, strip);
    let account = Account::new();
    let handle = built(&account, &export);
    let verified = verify(handle, &export);
    assert_eq!(verified.outcome, MigrationOutcome::Done);
    let attempt = verified.status.unwrap().attempt.unwrap();
    assert_eq!(attempt.stage, Stage::Verified);
    let digest = attempt.verification_digest.unwrap();
    let activated = migration_step(
        &runtime,
        handle,
        Work::Migration(MigrationWork::ActivateTarget {
            migration: FIRST,
            verification_digest: digest,
        }),
    );
    assert_eq!(activated.outcome, MigrationOutcome::Done);
    let status = activated.status.unwrap();
    assert_eq!(status.authority, Some(AuthorityKind::Core));
    assert_eq!(status.attempt.clone().unwrap().stage, Stage::Retained);
    assert_eq!(
        migration_step(
            &runtime,
            handle,
            Work::Migration(MigrationWork::Abort { migration: FIRST })
        )
        .outcome,
        MigrationOutcome::Refused(Refusal::AlreadyCore)
    );
    end(&runtime, handle);
    assert!(account.directory.join("data.sqlite").exists());
    let mount = runtime.open(account.config()).unwrap();
    // The imported rows are at the build revision.
    assert!(matches!(
        next(&runtime, mount),
        Event::Mount(MountStatus::Ready { revision, .. }) if revision.get() == 1
    ));
    assert_eq!(close(&runtime, mount).report, CloseReport::Clean);
}
