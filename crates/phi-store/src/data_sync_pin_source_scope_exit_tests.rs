//! M4 acceptance G2.3 (2026-11-03): a real process exit inside the follower
//! after the held source death has landed (its own lifecycle commit) and before
//! the conversion Apply commits. Synthetic temporary Stores only.
use super::*;

const DIR: &str = "PHI_G2_HELD_DEATH_DIR";
const PHASE: &str = "PHI_G2_HELD_DEATH_PHASE";

fn digest(path: &std::path::Path) -> Vec<u8> {
    verification::scan(path, &snapshot::Control::default(), |_| {})
        .unwrap()
        .digest()
        .to_vec()
}

/// Child: mount the prepared Store and Wake the follower. The commit hook
/// exits the process on the first commit (`death-uncommitted`: the death
/// transaction never commits) or on the second (`death-committed`: the death
/// commit is durable and the Apply never commits). When the landed death
/// leaves an owed revival, the Wake waits for it (source revival before
/// Apply, review R-g2-1c) and makes no second commit; the child then exits
/// right after that Wake, still after the death commit and before Apply.
#[test]
fn g2_held_death_exit_child() {
    let Ok(dir) = std::env::var(DIR) else {
        return;
    };
    let dir = std::path::PathBuf::from(dir);
    let phase = std::env::var(PHASE).unwrap();
    let identity = control::Identity::new("backend".into(), "account".into()).unwrap();
    let mut lock = locking::AccountLock::acquire(&dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &identity).unwrap();
    let path = dir.join("data.sqlite");
    let mut store = Store::open(&mut control, &path).unwrap();
    std::fs::write(dir.join("g2-before.digest"), digest(&path)).unwrap();
    let exit_at = if phase == "death-uncommitted" { 1 } else { 2 };
    let commits = std::cell::Cell::new(0);
    store
        .db
        .commit_hook(Some(move || -> bool {
            commits.set(commits.get() + 1);
            if commits.get() == exit_at {
                std::process::exit(86);
            }
            false
        }))
        .unwrap();
    let progress = store.follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()));
    if phase == "death-committed"
        && let Ok(Progress::Waiting(w)) = &progress
        && w.dependencies == vec![Dependency::UnsentRequest]
    {
        std::process::exit(86);
    }
    panic!("the follower finished without the planned exit: {progress:?}");
}

/// Reference: the uninterrupted follower run for the same setup: the death
/// state after the pre-Apply landing, the Pin rows, the Apply operation and
/// the final death state. A survivor's owed revival publishes between the
/// waiting Wake and the applying one (review R-g2-1c, E2).
fn uninterrupted(survived: bool) -> ((Image, Image), i64, OperationId, (Image, Image)) {
    let f = Fixture::new();
    let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
    let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
    let mut store = Store::open(&mut control, &f.path).unwrap();
    let (private, _, _) = held_death_setup(&mut store, survived);
    let mut progress = store
        .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
        .unwrap();
    let landed = death_state(&store);
    if survived {
        assert!(matches!(progress, Progress::Waiting(_)), "{progress:?}");
        publish_owed_revival(&mut store, &private);
        progress = store
            .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
            .unwrap();
    }
    let Progress::Applied { operation, .. } = progress else {
        panic!("{progress:?}")
    };
    (landed, pin_rows(&store), operation, death_state(&store))
}

/// After the held deaths land and before Apply, the process exits. On reopen
/// the choice is still pending, the death is durable exactly as a stable page
/// writes it (or absent if its transaction never committed), and the next
/// Wake applies with the same follower operation and result as an
/// uninterrupted run; the receipt is stable across another reopen and a retry
/// is `Stable`.
///
/// Expectation change (review R-g2-1c, E2): with a survivor, the landed death
/// leaves an owed revival, so the follower waits instead of applying; the
/// `death-committed` exit then follows that waiting Wake, and after reopen
/// the revival publishes before the applying Wake.
#[test]
fn g2_process_exit_after_held_deaths_land_and_before_apply() {
    for survived in [false, true] {
        let reference = uninterrupted(survived);
        for phase in ["death-uncommitted", "death-committed"] {
            let f = Fixture::new();
            let (pending, apply, held, private) = {
                let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
                let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
                let mut store = Store::open(&mut control, &f.path).unwrap();
                let (private, _, apply) = held_death_setup(&mut store, survived);
                (
                    store.inspect_pin_scope(store.token()).unwrap(),
                    apply,
                    death_state(&store),
                    private,
                )
            };
            let child = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "data::tests::sync_tests::pin_tests::publication_tests::scope_tests::source_scope::exit_tests::g2_held_death_exit_child",
                    "--nocapture",
                ])
                .env(DIR, &f.dir)
                .env(PHASE, phase)
                .output()
                .unwrap();
            assert_eq!(
                child.status.code(),
                Some(86),
                "{survived} {phase}\n{}\n{}",
                String::from_utf8_lossy(&child.stdout),
                String::from_utf8_lossy(&child.stderr)
            );
            let before = std::fs::read(f.dir.join("g2-before.digest")).unwrap();
            let committed = phase == "death-committed";
            assert_eq!(
                f.scan().digest().as_slice() == before.as_slice(),
                !committed,
                "{survived} {phase}: only the death commit may change the bytes"
            );
            let mut lock = locking::AccountLock::acquire(&f.dir).unwrap();
            let mut control = ControlStore::open(&mut lock, &f.identity).unwrap();
            let store = Store::open(&mut control, &f.path).unwrap();
            let scan = f.scan();
            assert_eq!(
                f.scan().digest().as_slice() == before.as_slice(),
                !committed,
                "{survived} {phase}: mount recovery writes nothing"
            );
            assert_eq!(
                store.inspect_pin_scope(store.token()).unwrap(),
                pending,
                "{survived} {phase}: the choice is still pending"
            );
            if committed {
                // As if the death had landed before the choice.
                assert_eq!(death_state(&store), reference.0, "{survived} {phase}");
                assert_eq!(pin_rows(&store), i64::from(survived), "{survived} {phase}");
            } else {
                assert_eq!(death_state(&store), held, "{survived} {phase}");
            }
            drop(store);
            let mut store = Store::open(&mut control, &f.path).unwrap();
            assert_eq!(f.scan(), scan, "{survived} {phase}: reopen is stable");
            let mut progress = store
                .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
                .unwrap();
            if survived {
                assert!(
                    matches!(progress, Progress::Waiting(_)),
                    "{survived} {phase}: {progress:?}"
                );
                assert_eq!(death_state(&store), reference.0, "{survived} {phase}");
                publish_owed_revival(&mut store, &private);
                progress = store
                    .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
                    .unwrap();
            }
            let Progress::Applied { operation, .. } = progress else {
                panic!("{survived} {phase}: {progress:?}")
            };
            assert_eq!(operation, reference.2, "{survived} {phase}: same operation");
            assert_eq!(death_state(&store), reference.3, "{survived} {phase}");
            assert_eq!(pin_rows(&store), reference.1, "{survived} {phase}");
            let receipt = store.receipt(store.token(), operation).unwrap();
            assert!(receipt.is_some(), "{survived} {phase}");
            let scan = f.scan();
            drop(store);
            let mut store = Store::open(&mut control, &f.path).unwrap();
            assert_eq!(f.scan(), scan, "{survived} {phase}");
            assert_eq!(
                store.receipt(store.token(), operation).unwrap(),
                receipt,
                "{survived} {phase}: same receipt after reopen"
            );
            assert_eq!(
                store
                    .follow_pin_scope_at(store.token(), 1, Trigger::Wake, Some(date()))
                    .unwrap(),
                Progress::Stable,
                "{survived} {phase}"
            );
            assert!(matches!(
                store.execute_at(store.token(), &apply, date()).unwrap(),
                Outcome::Rejected { .. }
            ));
        }
    }
}
