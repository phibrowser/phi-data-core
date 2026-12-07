//! A measurement tool, not a witness (2026-12-01, the coordinator's task on
//! the slow mounts of device B; `scripts/measure_mount.sh` runs it in the
//! release profile that the Mac library is built with): the phases of a mount
//! of the account directory that `PHI_MOUNT_STORE` names, each on a fresh copy
//! of it. Prints `PHASE <name> <ms>` lines.
use super::*;
use crate::control::Identity;
use std::time::Instant;

fn copy_store(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        if entry.file_type().unwrap().is_file() {
            fs::copy(entry.path(), to.join(entry.file_name())).unwrap();
        }
    }
}

fn phase<T>(name: &str, f: impl FnOnce() -> T) -> T {
    let start = Instant::now();
    let value = f();
    println!("PHASE {name} {:.2}", start.elapsed().as_secs_f64() * 1000.0);
    value
}

#[test]
#[ignore = "a measurement tool: scripts/measure_mount.sh"]
fn mount_phases() {
    let source = PathBuf::from(std::env::var("PHI_MOUNT_STORE").unwrap());
    let directory = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("phi-mount-phases-{}", std::process::id()));
    let _ = fs::remove_dir_all(&directory);
    copy_store(&source, &directory);
    let path = directory.join("data.sqlite");
    let identity = Identity::new("backend".into(), "account".into()).unwrap();
    let scan = snapshot::Control::default();
    {
        let mut lock = phase("lock", || {
            locking::AccountLock::acquire(&directory).unwrap()
        });
        let control = phase("control_open", || {
            ControlStore::open(&mut lock, &identity).unwrap()
        });
        let security = control.state().unwrap().security_generation;
        phase("verification_scan", || {
            verification::scan(&path, &scan, |_| {}).unwrap()
        });
        // The domain validation of the mount, on a read-only transaction,
        // each owner on its own.
        let db = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
        let tx = db.unchecked_transaction().unwrap();
        let (revision, _) = header(&tx).unwrap();
        phase("validate_local_subset", || {
            crate::data::validate_local_subset(&tx).unwrap()
        });
        phase("  local_tabs", || {
            crate::data::local_tabs::validate(&tx, revision).unwrap()
        });
        phase("  deletion", || {
            crate::data::deletion::validate(&tx).unwrap()
        });
        phase("  sync", || crate::data::sync::validate(&tx).unwrap());
        phase("  profile_content", || {
            crate::data::profile_content::validate(&tx, revision).unwrap()
        });
        phase("  space_content", || {
            crate::data::space_content::validate(&tx, revision).unwrap()
        });
        phase("  settings", || {
            crate::data::settings::validate(&tx, revision).unwrap()
        });
        phase("  pins", || {
            crate::data::pins::validate(&tx, revision).unwrap()
        });
        phase("  pin_allocation", || {
            crate::data::pin_allocation::validate(&tx).unwrap()
        });
        phase("  scope_conversion", || {
            crate::data::scope_conversion::validate(&tx).unwrap()
        });
        phase("  scope_conversion_repair", || {
            crate::data::scope_conversion::repair::validate(&tx).unwrap()
        });
        phase("  pin_scope_remote", || {
            crate::data::pin_scope::remote::validate(&tx).unwrap()
        });
        phase("  pin_scope_input", || {
            crate::data::pin_scope::input::validate(&tx).unwrap()
        });
        phase("  pins_validate_matches", || {
            crate::data::pins::validate_matches(&tx).unwrap()
        });
        phase("  repairs_load", || {
            crate::data::repairs::load(&tx, revision).unwrap()
        });
        phase("profile_rename", || {
            crate::data::profile_rename::validate(&tx, security).unwrap()
        });
        phase("validate_lifecycle", || {
            crate::data::validate_lifecycle(&tx, security).unwrap()
        });
        tx.commit().unwrap();
    }
    // The whole mount of the Store, on a fresh copy: the scan, the
    // validation, the checkpoint, the mount's own writes and the settle pass.
    fs::remove_dir_all(&directory).unwrap();
    copy_store(&source, &directory);
    {
        let mut lock = locking::AccountLock::acquire(&directory).unwrap();
        let mut control = ControlStore::open(&mut lock, &identity).unwrap();
        let mut store = phase("store_open_total", || {
            Store::open_with_verification(&mut control, &path, &scan, |_| {}).unwrap()
        });
        phase("settle_pin_repairs_again", || {
            store.settle_pin_repairs().unwrap()
        });
    }
    // What one small write transaction costs here with the writers'
    // durability settings (`control::configure_writer`: WAL, synchronous
    // FULL, and on Apple platforms fullfsync and checkpoint_fullfsync), on a scratch
    // database beside the copies.
    let scratch = directory.with_extension("commit.sqlite");
    let _ = fs::remove_file(&scratch);
    let db = Connection::open(&scratch).unwrap();
    crate::control::configure_writer(&db).unwrap();
    db.execute_batch("CREATE TABLE t(v INTEGER)").unwrap();
    for n in 0..5 {
        phase("one_commit", || {
            db.execute("INSERT INTO t VALUES(?)", [n]).unwrap()
        });
    }
    drop(db);
    for suffix in ["", "-wal", "-shm"] {
        let _ = fs::remove_file(format!("{}{suffix}", scratch.display()));
    }
    fs::remove_dir_all(&directory).unwrap();
}
