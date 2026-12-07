use phi_store::locking::{AccountLock, Error};
use std::{
    fs,
    path::PathBuf,
    process::Command,
    sync::atomic::{AtomicU64, Ordering},
};
static NEXT: AtomicU64 = AtomicU64::new(0);
struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        let path = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "phi-lock-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn independent_opens_cannot_share_an_account_lock_and_drop_releases_it() {
    let dir = Directory::new();
    let other = Directory::new();
    let held = AccountLock::acquire(&dir.0).unwrap();
    assert!(matches!(AccountLock::acquire(&dir.0), Err(Error::Busy)));
    let independent = AccountLock::acquire(&other.0).unwrap();
    drop(independent);
    let child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "lock_child_probe", "--nocapture"])
        .env("PHI_TEST_LOCK_DIRECTORY", &dir.0)
        .env("PHI_TEST_LOCK_EXPECT_BUSY", "1")
        .output()
        .unwrap();
    assert!(
        child.status.success(),
        "{}",
        String::from_utf8_lossy(&child.stdout)
    );
    drop(held);
    let reopened = AccountLock::acquire(&dir.0).unwrap();
    drop(reopened);
    // Never delete/recreate the lock file: every participant uses the same inode.
    assert!(dir.0.join("account.lock").is_file());
}

#[test]
fn lock_child_probe() {
    let Some(path) = std::env::var_os("PHI_TEST_LOCK_DIRECTORY") else {
        return;
    };
    let result = AccountLock::acquire(&PathBuf::from(path));
    if std::env::var_os("PHI_TEST_LOCK_EXPECT_BUSY").is_some() {
        assert!(matches!(result, Err(Error::Busy)));
    } else {
        let _held = result.unwrap();
        if std::env::var_os("PHI_TEST_LOCK_HOLD").is_some() {
            use std::io::{Read, Write};
            println!("LOCK_HELD");
            std::io::stdout().flush().unwrap();
            let mut byte = [0];
            std::io::stdin().read_exact(&mut byte).unwrap();
        }
    }
}

#[test]
fn process_termination_releases_lock_without_a_cleanup_handler() {
    use std::{
        io::{BufRead, BufReader},
        process::Stdio,
        sync::mpsc,
        time::Duration,
    };
    struct Child(std::process::Child);
    impl Drop for Child {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let dir = Directory::new();
    let mut child = Child(
        Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "lock_child_probe", "--nocapture"])
            .env("PHI_TEST_LOCK_DIRECTORY", &dir.0)
            .env("PHI_TEST_LOCK_HOLD", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let stdout = child.0.stdout.take().unwrap();
    let (send, receive) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            if line == "LOCK_HELD" {
                let _ = send.send(());
                break;
            }
        }
    });
    receive.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(matches!(AccountLock::acquire(&dir.0), Err(Error::Busy)));
    child.0.kill().unwrap();
    child.0.wait().unwrap();
    AccountLock::acquire(&dir.0).unwrap();
}

#[test]
fn lock_rejects_relative_missing_and_non_directory_inputs() {
    let dir = Directory::new();
    assert!(matches!(
        AccountLock::acquire(std::path::Path::new("relative")),
        Err(Error::InvalidPath)
    ));
    assert!(AccountLock::acquire(&dir.0.join("missing")).is_err());
    let file = dir.0.join("file");
    fs::write(&file, []).unwrap();
    assert!(AccountLock::acquire(&file).is_err());
}

#[cfg(unix)]
#[test]
fn symlink_components_and_lock_files_are_refused_without_touching_targets() {
    use std::os::unix::fs::symlink;
    let dir = Directory::new();
    let real = Directory::new();
    let link = dir.0.join("alias");
    symlink(&real.0, &link).unwrap();
    assert!(matches!(
        AccountLock::acquire(&link),
        Err(Error::InvalidPath)
    ));
    assert!(!real.0.join("account.lock").exists());
    let target = dir.0.join("target");
    fs::write(&target, b"unchanged").unwrap();
    symlink(&target, real.0.join("account.lock")).unwrap();
    assert!(matches!(
        AccountLock::acquire(&real.0),
        Err(Error::InvalidPath)
    ));
    assert_eq!(fs::read(target).unwrap(), b"unchanged");
}
