//! Local deletion intent survives account metadata retirement only while the
//! exact original hidden shell still exists. These tests never use real data.
use super::*;
use crate::data::cleanup::{Artifact, ArtifactResult, ArtifactState};

fn complete_cleanup(store: &mut Store<'_, '_>) {
    let cleanup = op(233);
    store
        .stage_sync_cleanup(
            store.token(),
            cleanup,
            op(191),
            crate::data::cleanup::Mode::Reconfigure,
        )
        .unwrap();
    cleanup_tests::quiesce(store, cleanup);
    store
        .retire_local_sync_metadata(store.token(), cleanup)
        .unwrap();
    let a = store
        .issue_cleanup_artifact_lookup(store.token(), cleanup)
        .unwrap();
    let c = a.cleanup();
    let mut host = ArtifactState {
        reference: c.host_reference.clone().unwrap(),
        enrollment_epoch: c.enrollment_epoch,
        retired_revision: c.retired_revision.unwrap(),
        manifest_version: 1,
        quiesced: true,
        receipt: false,
        removed: vec![],
    };
    store
        .finish_cleanup_artifacts(a, ArtifactResult::State(host.clone()))
        .unwrap();
    let a = store
        .issue_cleanup_artifact_removal(store.token(), cleanup)
        .unwrap();
    host.removed = Artifact::ALL.to_vec();
    host.receipt = true;
    store
        .finish_cleanup_artifacts(a, ArtifactResult::State(host))
        .unwrap();
    store.complete_sync_cleanup(store.token(), cleanup).unwrap();
}

#[test]
fn local_space_retired_unmapped_intent_purges_only_its_unchanged_hidden_shell() {
    for replacement in [0, 1, 2, 3] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let private = pairing_completion_tests::prepared(&mut store);
        store
            .complete_pairing(store.token(), op(229), &private)
            .unwrap();
        seed(&mut store, &["default-space", "removed"]);
        let a = issue(&mut store, 201, "removed");
        assert!(a.request().space.is_none());
        store
            .finish_local_space_deletion(a, NativeOutcome::Hidden, 0, date())
            .unwrap();
        complete_cleanup(&mut store);
        if replacement > 0 {
            // Synthetic later local metadata. Retired evidence cannot acquire
            // an unhidden row or another model revision under the same ID.
            store
                .commit_lifecycle(|db| {
                    let revision = header(db)?.0 + 1;
                    if replacement == 1 {
                        db.execute(
                            "UPDATE spaces SET visibility=0,revision=? WHERE local_id='removed'",
                            [revision],
                        )?;
                    } else if replacement == 2 {
                        db.execute(
                            "UPDATE spaces SET created_at=?,revision=? WHERE local_id='removed'",
                            params![
                                TimestampValue(LocalTimestamp::from_unix_milliseconds(9999)),
                                revision
                            ],
                        )?;
                    } else {
                        db.execute(
                            "UPDATE spaces SET revision=? WHERE local_id='removed'",
                            [revision],
                        )?;
                    }
                    Ok(())
                })
                .unwrap();
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            store
                .sweep_local_space_retention(store.token(), None, RETENTION_MS + 1123)
                .unwrap()
                .purged,
            0
        );
        let result = store
            .sweep_local_space_retention(store.token(), None, RETENTION_MS + 1124)
            .unwrap();
        assert_eq!(result.purged, usize::from(replacement == 0));
        assert_eq!(
            sync::metadata::space_retention::absent(&store.db, "removed").unwrap(),
            replacement == 0
        );
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            store
                .sweep_local_space_retention(store.token(), None, RETENTION_MS + 1125)
                .unwrap()
                .purged,
            0
        );
    }
}

#[test]
fn local_space_retired_unmapped_purge_faults_preserve_atomic_history_after_reopen() {
    for fault in [
        Some(Failure::Row),
        Some(Failure::Sequence),
        Some(Failure::Commit),
        None,
    ] {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let private = pairing_completion_tests::prepared(&mut store);
        store
            .complete_pairing(store.token(), op(229), &private)
            .unwrap();
        seed(&mut store, &["default-space", "removed"]);
        let a = issue(&mut store, 201, "removed");
        store
            .finish_local_space_deletion(a, NativeOutcome::Hidden, 0, date())
            .unwrap();
        complete_cleanup(&mut store);
        let before = f.scan();
        if fault.is_none() {
            store.db.execute_batch("CREATE TEMP TRIGGER reject_retired_purge BEFORE DELETE ON spaces BEGIN SELECT RAISE(ABORT,'retired purge fault'); END;").unwrap();
        }
        store.failure = fault;
        assert!(
            store
                .sweep_local_space_retention(store.token(), None, RETENTION_MS + 1124)
                .is_err()
        );
        if fault != Some(Failure::Commit) {
            assert_eq!(before, f.scan(), "{fault:?}");
        }
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            sync::metadata::space_retention::absent(&store.db, "removed").unwrap(),
            fault == Some(Failure::Commit)
        );
        assert_eq!(
            store
                .db
                .query_row(
                    "SELECT format_version FROM host_effects WHERE kind=6",
                    [],
                    |r| r.get::<_, i64>(0)
                )
                .unwrap(),
            if fault == Some(Failure::Commit) { 2 } else { 1 }
        );
        assert_eq!(
            store
                .sweep_local_space_retention(store.token(), None, RETENTION_MS + 1124)
                .unwrap()
                .purged,
            usize::from(fault != Some(Failure::Commit))
        );
        drop(store);
        Store::open(&mut control, &f.path).unwrap();
    }
}
