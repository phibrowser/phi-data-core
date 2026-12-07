//! The Chromium sync passphrase of a Profile through the runtime (ABI 1.39):
//! handed out only while the unlock is `Ready`, for a mapped Profile whose
//! key the Store's maintenance holds, once per ask, through the secret call
//! only; and the notice that the passphrases a host may hold changed.
use super::*;
use crate::{ChromiumPassphrase, host::convert};
use phi_core::ids::LocalProfileId;

/// The Profile key of the joined account's one Profile
/// (`test_support/joined_account.rs`).
const PROFILE_KEY: [u8; 32] = [39; 32];

/// The passphrase of that key as `docs/key-crypto.md` lays it down: the 32
/// key bytes as 64 lowercase hexadecimal characters. Written out here, not
/// computed by the core.
const PASSPHRASE: &str = "2727272727272727272727272727272727272727272727272727272727272727";

impl Host {
    /// Asks for the passphrase of `profile` and returns the answer with its
    /// ticket. The answer, encoded as the boundary encodes it, holds neither
    /// the passphrase nor the key.
    fn passphrase(&mut self, profile: &str) -> (Ticket, ChromiumPassphrase) {
        let ticket = self
            .runtime
            .submit(
                self.handle,
                Work::ChromiumPassphrase {
                    store: self.store,
                    profile: LocalProfileId::new(profile.into()).unwrap(),
                },
            )
            .unwrap();
        match self.event() {
            Event::Completed {
                ticket: answered,
                completion: Completion::ChromiumPassphrase(answer),
            } if answered == ticket => {
                assert_holds_no_secret(&convert::event(Event::Completed {
                    ticket,
                    completion: Completion::ChromiumPassphrase(answer.clone()),
                }));
                (ticket, answer)
            }
            other => panic!("{other:?}"),
        }
    }

    /// Everything that waits, encoded as the boundary encodes it: none of it
    /// holds the passphrase or the key.
    fn drained_holds_no_secret(&mut self) {
        while let Some(event) = self
            .runtime
            .poll(self.handle, Some(Duration::from_millis(200)))
            .unwrap()
        {
            assert_holds_no_secret(&convert::event(event));
        }
    }
}

fn assert_holds_no_secret(bytes: &[u8]) {
    assert!(
        !bytes
            .windows(PASSPHRASE.len())
            .any(|window| window == PASSPHRASE.as_bytes()),
        "the passphrase is in a message"
    );
    assert!(
        !bytes
            .windows(PROFILE_KEY.len())
            .any(|window| window == PROFILE_KEY),
        "the Profile key is in a message"
    );
}

/// No file of the account holds the passphrase or the Profile key in the
/// clear.
fn assert_no_passphrase_on_disk(account: &Account) {
    for entry in fs::read_dir(&account.directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_file() {
            let bytes = fs::read(&path).unwrap();
            assert!(
                !bytes
                    .windows(PASSPHRASE.len())
                    .any(|window| window == PASSPHRASE.as_bytes()),
                "{path:?} holds the passphrase"
            );
            assert!(
                !bytes
                    .windows(PROFILE_KEY.len())
                    .any(|window| window == PROFILE_KEY),
                "{path:?} holds the Profile key"
            );
        }
    }
}

#[test]
fn a_ready_unlock_hands_out_the_passphrase_of_a_mapped_profile_once() {
    let mut host = Host::joined();
    keys_notices();
    // Before the unlock no key is held.
    let (ticket, answer) = host.passphrase(NATIVE_PROFILE.0);
    assert_eq!(answer, ChromiumPassphrase::Locked);
    assert!(
        host.runtime
            .take_secret(host.handle, ticket)
            .unwrap()
            .is_none()
    );
    host.unlock_with_key();
    host.unlock_device();
    let domain = host.request(&http::domain_key());
    host.answer(domain, host.enrolled.domain_key());
    host.resolve();
    host.first_round();
    host.quiet();
    // `Ready` handed the maintenance its keys: the host was told.
    assert!(keys_notices() > 0);

    let (ticket, answer) = host.passphrase(NATIVE_PROFILE.0);
    assert_eq!(
        answer,
        ChromiumPassphrase::Ready {
            profile: phi_core::ids::ProfileUuid::new(PROFILE.into()).unwrap()
        }
    );
    let secret = host
        .runtime
        .take_secret(host.handle, ticket)
        .unwrap()
        .expect("the passphrase waits under the ticket");
    assert_eq!(secret.expose(), PASSPHRASE);
    assert_eq!(format!("{secret:?}"), "SecretText([REDACTED])");
    // Once: it is gone after it was taken.
    assert!(
        host.runtime
            .take_secret(host.handle, ticket)
            .unwrap()
            .is_none()
    );
    drop(secret);
    // A second ask hands it out again, under its own ticket.
    let (again, _) = host.passphrase(NATIVE_PROFILE.0);
    assert_ne!(again, ticket);
    assert!(
        host.runtime
            .take_secret(host.handle, ticket)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        host.runtime
            .take_secret(host.handle, again)
            .unwrap()
            .unwrap()
            .expose(),
        PASSPHRASE
    );

    // A Profile that the store does not hold has no Profile of the account.
    let (ticket, answer) = host.passphrase("Profile 9");
    assert_eq!(answer, ChromiumPassphrase::Unmapped);
    assert!(
        host.runtime
            .take_secret(host.handle, ticket)
            .unwrap()
            .is_none()
    );
    // Another store's ask is refused and hands out nothing.
    let ticket = host
        .runtime
        .submit(
            host.handle,
            Work::ChromiumPassphrase {
                store: StoreId::from_bytes([200; 16]),
                profile: LocalProfileId::new(NATIVE_PROFILE.0.into()).unwrap(),
            },
        )
        .unwrap();
    match host.event() {
        Event::Completed {
            ticket: answered,
            completion: Completion::Failed(data::Error::StaleSession),
        } => assert_eq!(answered, ticket),
        other => panic!("{other:?}"),
    }
    assert!(
        host.runtime
            .take_secret(host.handle, ticket)
            .unwrap()
            .is_none()
    );

    // The service revoked this device: the next pass ends at `NeedsJoin`,
    // the host is told that its passphrases changed, and none is handed out.
    let ticket = host.unlock();
    let devices = host.request(&http::list_devices());
    host.started(ticket, UnlockStart::Started);
    host.answer(devices, host.enrolled.devices("revoked"));
    host.reaches(SyncStatus::NeedsJoin);
    host.quiet();
    assert!(keys_notices() > 0);
    let (ticket, answer) = host.passphrase(NATIVE_PROFILE.0);
    assert_eq!(answer, ChromiumPassphrase::Locked);
    assert!(
        host.runtime
            .take_secret(host.handle, ticket)
            .unwrap()
            .is_none()
    );
    host.drained_holds_no_secret();
    let account = host.close();
    assert_no_passphrase_on_disk(&account);
}

#[test]
fn passphrases_that_no_one_took_are_bounded_and_wiped_with_the_mount() {
    let mut host = Host::joined();
    host.unlock_with_key();
    host.unlock_device();
    let domain = host.request(&http::domain_key());
    host.answer(domain, host.enrolled.domain_key());
    host.resolve();
    host.first_round();
    host.quiet();
    // Five asks that no one takes: the oldest is dropped, the four others
    // wait, each under its own ticket.
    let tickets: Vec<Ticket> = (0..5)
        .map(|_| host.passphrase(NATIVE_PROFILE.0).0)
        .collect();
    assert!(
        host.runtime
            .take_secret(host.handle, tickets[0])
            .unwrap()
            .is_none()
    );
    for ticket in &tickets[1..] {
        assert_eq!(
            host.runtime
                .take_secret(host.handle, *ticket)
                .unwrap()
                .unwrap()
                .expose(),
            PASSPHRASE
        );
    }
    // A passphrase that waits when the worker ends is wiped with it: the
    // handle still answers, and nothing waits under the ticket.
    let (ticket, _) = host.passphrase(NATIVE_PROFILE.0);
    let runtime = &host.runtime;
    let handle = host.handle;
    runtime.begin_close(handle, None).unwrap();
    loop {
        match runtime.poll(handle, Some(WAIT)).unwrap() {
            Some(Event::Closed { .. }) => break,
            Some(_) => {}
            None => panic!("the worker did not end"),
        }
    }
    assert!(runtime.take_secret(handle, ticket).unwrap().is_none());
    runtime.join_close(handle, Some(WAIT)).unwrap().unwrap();
}
