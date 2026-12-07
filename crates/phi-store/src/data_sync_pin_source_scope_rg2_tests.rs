//! M4 review fixes, G2 follower (2026-11-04): a split survivor whose partner's
//! remote death is matched (review R-g2-1), and a held death of one split half
//! with a held update of its survivor (review R-g2-2). The reference for each
//! held run is the same input under the stable scope. Synthetic temporary
//! Stores only.
use super::*;

/// A claimed App split pair `source-a`/`source-b`, settled.
fn split_pair(store: &mut Store<'_, '_>) -> (DevicePrivateKey, DeviceAuthorization) {
    let (private, proof) = paired(store);
    app_scope(store);
    let h = drain(
        store,
        &private,
        &proof,
        &[
            arrival(1, &pin("source-a", "source-b", "V", 100)),
            arrival(1, &pin("source-b", "source-a", "W", 100)),
        ],
    );
    claim_tests::settle_empty(store, &h, &private);
    (private, proof)
}
/// Pin rows by owner kind and title, with the physical partner presence and
/// the projection seed (format byte 2 marks an awaiting projection).
fn rows(store: &Store<'_, '_>) -> Image {
    image(
        &store.db,
        "SELECT pin_owner_kind,title,split_partner IS NOT NULL,layout,pin_projection_seed FROM tab_rows WHERE row_kind=3 ORDER BY 1,2",
    )
}
/// Pin cursors: identity, server association and version, claim presence,
/// payload presence and the recorded partner wait.
fn cursors(store: &Store<'_, '_>) -> Image {
    image(
        &store.db,
        "SELECT identity,server_id,server_version,local_claim IS NOT NULL,server_payload IS NOT NULL,reconciled_payload,pending_outbound IS NOT NULL,pending_partner_lineage FROM entity_cursors WHERE kind=4 ORDER BY identity",
    )
}
fn wake(store: &mut Store<'_, '_>, now: u64, trigger: Trigger) -> Progress {
    store
        .follow_pin_scope_at(store.token(), now, trigger, Some(date()))
        .unwrap()
}
fn awaiting_copy(store: &Store<'_, '_>) -> bool {
    store.db.query_row(
        "SELECT EXISTS(SELECT 1 FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=1 AND split_partner IS NULL AND substr(pin_projection_seed,1,1)=x'02')",
        [],
        |r| r.get(0),
    ).unwrap()
}

/// Review R-g2-1: the survivor's wait for a partner whose remote death is
/// matched is a stable state (sync-design "Pin remote-death transaction"), not
/// `PartnerInput`. The death lands before the choice (stable scope) or is held
/// by the pending choice and lands immediately before Apply. Either way the
/// first Wake applies without Cancel; the survivor converts as a single Pin
/// that keeps its awaiting projection (no physical partner, no unlink), and
/// its App source backup keeps the death-matched wait. Both orders end in the
/// same rows and cursors; reopen and `ExplicitRetry` report `Stable`.
#[test]
fn rg2_death_matched_split_survivor_converts_without_partner_input() {
    let mut results = Vec::new();
    for during in [false, true] {
        let ctx = format!("death during the choice={during}");
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, proof) = split_pair(&mut store);
        if !during {
            land(
                &mut store,
                &private,
                &proof,
                b"death",
                &[deletion_tests::death("source-a", 2)],
            );
            assert_eq!(
                image(
                    &store.db,
                    "SELECT identity FROM entity_cursors WHERE kind=4 AND pending_partner_lineage IS NOT NULL"
                ),
                vec![vec![rusqlite::types::Value::Blob(key("source-b"))]],
                "{ctx}: the survivor waits"
            );
        }
        let apply = scope_request(&mut store, phi_core::pins::Scope::Profile, 242);
        if during {
            land(
                &mut store,
                &private,
                &proof,
                b"death",
                &[deletion_tests::death("source-a", 2)],
            );
        }
        let progress = wake(&mut store, 0, Trigger::Wake);
        assert!(
            matches!(progress, Progress::Applied { .. }),
            "{ctx}: {progress:?}"
        );
        assert!(
            store
                .inspect_pin_scope(store.token())
                .unwrap()
                .unwrap()
                .pending
                .is_none()
        );
        assert!(
            awaiting_copy(&store),
            "{ctx}: the converted survivor keeps its awaiting projection"
        );
        assert_eq!(
            image(
                &store.db,
                "SELECT identity,pending_partner_lineage FROM entity_cursors WHERE kind=4 AND pending_partner_lineage IS NOT NULL"
            ),
            vec![vec![
                rusqlite::types::Value::Blob(key("source-b")),
                rusqlite::types::Value::Blob(b"source-a".to_vec()),
            ]],
            "{ctx}: the App source backup keeps the death-matched wait"
        );
        let proof = fresh(&mut store, &private);
        land(&mut store, &private, &proof, b"after", &[]);
        results.push((rows(&store), cursors(&store)));
        let scan = f.scan();
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(f.scan(), scan, "{ctx}: mount writes nothing");
        assert_eq!(
            wake(&mut store, 0, Trigger::ExplicitRetry),
            Progress::Stable,
            "{ctx}"
        );
        assert_eq!(f.scan(), scan, "{ctx}: a stable follower writes nothing");
        assert!(matches!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            Outcome::Rejected { .. }
        ));
    }
    assert_eq!(results[0], results[1], "both orders reach the same state");
}

#[derive(Clone, Copy, Debug)]
enum Pages {
    /// The death and the survivor's update on one page.
    One,
    /// The death first, then the update.
    DeathFirst,
    /// The update first, then the death.
    UpdateFirst,
}
fn held_input(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
    pages: Pages,
) {
    let death = deletion_tests::death("source-a", 2);
    let update = arrival(2, &changed("source-b", "source-a", "held b"));
    match pages {
        Pages::One => land(store, private, proof, b"held", &[death, update]),
        Pages::DeathFirst => {
            land(store, private, proof, b"held-1", &[death]);
            land(store, private, proof, b"held-2", &[update]);
        }
        Pages::UpdateFirst => {
            land(store, private, proof, b"held-1", &[update]);
            land(store, private, proof, b"held-2", &[death]);
        }
    }
}
/// The App-scope result a later page reconciles in both runs: App rows,
/// cursors and the raw death cells.
fn app_state(store: &Store<'_, '_>) -> (Image, Image, (Image, Image)) {
    (
        image(
            &store.db,
            "SELECT title,split_partner IS NOT NULL,layout,pin_projection_seed FROM tab_rows WHERE row_kind=3 AND pin_owner_kind=0 ORDER BY title",
        ),
        cursors(store),
        death_state(store),
    )
}
fn reference(pages: Pages) -> (Image, Image, (Image, Image)) {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, proof) = split_pair(&mut store);
    held_input(&mut store, &private, &proof, pages);
    let proof = fresh(&mut store, &private);
    land(&mut store, &private, &proof, b"after", &[]);
    app_state(&store)
}
fn held_setup(store: &mut Store<'_, '_>, pages: Pages) -> (DevicePrivateKey, Request) {
    let (private, proof) = split_pair(store);
    let apply = scope_request(store, phi_core::pins::Scope::Profile, 242);
    held_input(store, &private, &proof, pages);
    (private, apply)
}

/// Review R-g2-2: while App to Profile is pending, the death of `source-a`
/// and an update of its survivor `source-b` that still names `source-a` are
/// held, on one page or on two pages in either order. The follower applies
/// on its first Wake (never `InvalidData`): the death lands through the
/// stable-scope death transaction and the survivor's update through the
/// stable-scope page landing, both immediately before Apply. The App result
/// equals the stable-scope reference: the survivor row with the update's
/// content, no live partner, its death-matched wait, and the same raw death
/// cells. The converted copy keeps the awaiting projection; reopen is stable.
#[test]
fn rg2_held_death_and_survivor_update_apply_like_the_stable_scope() {
    for pages in [Pages::One, Pages::DeathFirst, Pages::UpdateFirst] {
        let expected = reference(pages);
        let held_b: Image = vec![vec![
            rusqlite::types::Value::Text("held b".into()),
            rusqlite::types::Value::Integer(0),
        ]];
        assert_eq!(
            expected
                .0
                .iter()
                .map(|r| r[..2].to_vec())
                .collect::<Image>(),
            held_b,
            "{pages:?}: the stable reference keeps the survivor with the update's content"
        );
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        let (private, apply) = held_setup(&mut store, pages);
        let progress = wake(&mut store, 0, Trigger::Wake);
        assert!(
            matches!(progress, Progress::Applied { .. }),
            "{pages:?}: {progress:?}"
        );
        assert!(awaiting_copy(&store), "{pages:?}");
        assert_eq!(
            titled(&store, "held b"),
            2,
            "{pages:?}: App backup and Profile copy"
        );
        let proof = fresh(&mut store, &private);
        land(&mut store, &private, &proof, b"after", &[]);
        assert_eq!(
            app_state(&store),
            expected,
            "{pages:?}: equal to the stable scope"
        );
        let scan = f.scan();
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(f.scan(), scan, "{pages:?}: reopen is byte-stable");
        assert_eq!(
            wake(&mut store, 0, Trigger::ExplicitRetry),
            Progress::Stable
        );
        assert!(matches!(
            store.execute_at(store.token(), &apply, date()).unwrap(),
            Outcome::Rejected { .. }
        ));
    }
}

const DIR: &str = "PHI_RG2_HELD_DIR";
const EXIT_AT: &str = "PHI_RG2_HELD_EXIT_AT";

/// Child: mount the prepared Store and Wake the follower; the commit hook
/// exits the process at the given commit (1: the death landing, 2: the
/// survivor update landing, 3: the Apply), so that commit never happens.
#[test]
fn rg2_held_exit_child() {
    let Ok(dir) = std::env::var(DIR) else {
        return;
    };
    let dir = std::path::PathBuf::from(dir);
    let exit_at: u32 = std::env::var(EXIT_AT).unwrap().parse().unwrap();
    let identity = control::Identity::new("backend".into(), "account".into()).unwrap();
    let mut lock = locking::AccountLock::acquire(&dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &identity).unwrap();
    let mut store = Store::open(&mut control, &dir.join("data.sqlite")).unwrap();
    let commits = std::cell::Cell::new(0);
    store
        .db
        .commit_hook(Some(move || -> bool {
            commits.set(commits.get() + 1);
            if commits.get() == exit_at {
                std::process::exit(87);
            }
            false
        }))
        .unwrap();
    let progress = store.follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()));
    panic!("the follower finished without the planned exit: {progress:?}");
}

/// Review R-g2-2 with a real process exit around Apply: before the held death
/// commits, after it and before the survivor update commits, and after both
/// and before Apply commits. On reopen the choice is still pending, every
/// committed landing equals the stable-scope page, and the next Wake applies
/// with the same operation and result as an uninterrupted run. The receipt
/// and bytes are stable across another reopen.
#[test]
fn rg2_process_exit_around_apply_after_held_death_and_survivor_update() {
    let uninterrupted = {
        let f = Fixture::new();
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let mut store = Store::open(&mut control, &f.path).unwrap();
        held_setup(&mut store, Pages::One);
        let Progress::Applied { operation, .. } = wake(&mut store, 0, Trigger::Wake) else {
            panic!()
        };
        (
            operation,
            rows(&store),
            cursors(&store),
            death_state(&store),
        )
    };
    for exit_at in [1, 2, 3] {
        let f = Fixture::new();
        let pending = {
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let mut store = Store::open(&mut control, &f.path).unwrap();
            held_setup(&mut store, Pages::One);
            store.inspect_pin_scope(store.token()).unwrap()
        };
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "data::tests::sync_tests::pin_tests::publication_tests::scope_tests::source_scope::rg2::rg2_held_exit_child",
                "--nocapture",
            ])
            .env(DIR, &f.dir)
            .env(EXIT_AT, exit_at.to_string())
            .output()
            .unwrap();
        assert_eq!(
            child.status.code(),
            Some(87),
            "exit at {exit_at}\n{}\n{}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
        let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
        let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
        let store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(
            store.inspect_pin_scope(store.token()).unwrap(),
            pending,
            "exit at {exit_at}: the choice is still pending"
        );
        let held_update: bool = store.db.query_row("SELECT EXISTS(SELECT 1 FROM unreadable_arrivals WHERE inferred_kind=4 AND reason=3 AND disposition=0)", [], |r| r.get(0)).unwrap();
        assert_eq!(
            held_update,
            exit_at <= 2,
            "exit at {exit_at}: the survivor update landed only if committed"
        );
        let scan = f.scan();
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(f.scan(), scan, "exit at {exit_at}: reopen is byte-stable");
        let Progress::Applied { operation, .. } = wake(&mut store, 0, Trigger::Wake) else {
            panic!("exit at {exit_at}")
        };
        assert_eq!(
            operation, uninterrupted.0,
            "exit at {exit_at}: same operation"
        );
        assert_eq!(rows(&store), uninterrupted.1, "exit at {exit_at}");
        assert_eq!(cursors(&store), uninterrupted.2, "exit at {exit_at}");
        assert_eq!(death_state(&store), uninterrupted.3, "exit at {exit_at}");
        let receipt = store.receipt(store.token(), operation).unwrap();
        assert!(receipt.is_some());
        let scan = f.scan();
        drop(store);
        let mut store = Store::open(&mut control, &f.path).unwrap();
        assert_eq!(f.scan(), scan, "exit at {exit_at}");
        assert_eq!(store.receipt(store.token(), operation).unwrap(), receipt);
        assert_eq!(wake(&mut store, 1, Trigger::Wake), Progress::Stable);
    }
}
