//! The default backfill, through the startup of the runtime: beside the
//! rounds of a ready startup, the key envelope of each of the account's
//! Profiles is read, and one without its default flag is replaced.
use super::*;

/// The requests of a startup for the key service of the Profiles, in order.
fn key_requests(asked: &[String]) -> Vec<&str> {
    asked
        .iter()
        .map(String::as_str)
        .filter(|name| [PROFILE_KEY, CREATE_PROFILE_KEY, REPLACE_PROFILE_KEY].contains(name))
        .collect()
}

impl Host {
    /// What the envelope that the service holds for the account's first
    /// Profile says: its name and its default flag.
    fn held(&self, code: &str) -> (String, Option<bool>) {
        let standard = base64::engine::general_purpose::STANDARD;
        let envelope = standard.decode(&self.service.profiles[0].1).unwrap();
        let payload = profiles::Payload::open(&envelope, &account_key(self, code)).unwrap();
        (payload.name().to_owned(), payload.is_default())
    }

    /// Seals the key of the account's first Profile anew with this default
    /// flag, as a client that wrote the flag otherwise, or not at all, left
    /// it with the service. The key and the name stay.
    fn seals_default(&mut self, code: &str, is_default: Option<bool>) {
        let standard = base64::engine::general_purpose::STANDARD;
        let ark = account_key(self, code);
        let envelope = standard.decode(&self.service.profiles[0].1).unwrap();
        let payload = profiles::Payload::open(&envelope, &ark).unwrap();
        let sealed = profiles::seal(payload.key(), payload.name(), is_default, &ark).unwrap();
        self.service.profiles[0].1 = standard.encode(sealed);
    }
}

/// The recovery codes of the devices of the two tests whose hooks change
/// what the service holds: a function pointer carries no state, and each
/// test has its own device.
static ONCE: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);
static ALWAYS: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

#[test]
fn an_envelope_without_its_default_flag_is_replaced_beside_the_rounds() {
    let (mut host, code) = Host::paired();
    host.unlocks();
    // A startup whose envelopes have their flags: the backfill reads the
    // key of the one Profile after the review did, and replaces nothing.
    let asked = host.starts(None);
    assert_eq!(host.statuses.last(), Some(&SyncStatus::Ready));
    assert_eq!(key_requests(&asked), [PROFILE_KEY, PROFILE_KEY]);
    assert_eq!(host.held(&code), ("Person 1".to_owned(), Some(true)));
    let before = host.service.profiles.clone();

    // The envelope of the default Profile has no flag: the backfill reads
    // it, replaces it with one that has the flag, and reads it again.
    host.seals_default(&code, None);
    let asked = host.starts(None);
    assert_eq!(host.statuses.last(), Some(&SyncStatus::Ready));
    assert_eq!(
        key_requests(&asked),
        [PROFILE_KEY, PROFILE_KEY, REPLACE_PROFILE_KEY, PROFILE_KEY]
    );
    assert_eq!(host.held(&code), ("Person 1".to_owned(), Some(true)));
    // The key is the same key: the envelope alone was written anew.
    assert_ne!(host.service.profiles, before);
    assert_eq!(host.service.profiles.len(), before.len());
    // The rounds went on beside it.
    assert!(asked.contains(&"pull".to_owned()), "{asked:?}");

    // A flag that is wrong is replaced as one that is missing.
    host.seals_default(&code, Some(false));
    let asked = host.starts(None);
    assert_eq!(
        key_requests(&asked),
        [PROFILE_KEY, PROFILE_KEY, REPLACE_PROFILE_KEY, PROFILE_KEY]
    );
    assert_eq!(host.held(&code), ("Person 1".to_owned(), Some(true)));

    // The startup after it has nothing to replace.
    let asked = host.starts(None);
    assert_eq!(key_requests(&asked), [PROFILE_KEY, PROFILE_KEY]);
}

#[test]
fn an_envelope_that_another_device_replaced_first_is_read_again_before_it_is_replaced() {
    let (mut host, code) = Host::paired();
    host.unlocks();
    host.seals_default(&code, None);
    *ONCE.lock().unwrap() = Some(code.clone());
    // Between the read and the replacement another device writes the
    // envelope, with another flag. The service refuses the replacement; the
    // backfill reads what the service holds now, replaces that, and reads
    // it again.
    let asked = host.starts(Some(Trouble::BeforeReplace(|host| {
        // The other device writes once.
        if let Some(code) = ONCE.lock().unwrap().take() {
            host.seals_default(&code, Some(false));
        }
    })));
    assert_eq!(host.statuses.last(), Some(&SyncStatus::Ready));
    assert_eq!(
        key_requests(&asked),
        [
            PROFILE_KEY,
            PROFILE_KEY,
            REPLACE_PROFILE_KEY,
            PROFILE_KEY,
            REPLACE_PROFILE_KEY,
            PROFILE_KEY
        ]
    );
    assert_eq!(host.held(&code).1, Some(true));
}

#[test]
fn a_device_that_loses_every_replacement_gives_up_and_keeps_syncing() {
    let (mut host, code) = Host::paired();
    host.unlocks();
    host.seals_default(&code, None);
    *ALWAYS.lock().unwrap() = Some(code.clone());
    // Another device writes the envelope before each replacement. The
    // Store reads again and tries again, three times in all, and then
    // leaves the Profile; the rounds go on.
    let asked = host.starts(Some(Trouble::BeforeReplace(|host| {
        let code = ALWAYS.lock().unwrap().clone().unwrap();
        host.seals_default(&code, Some(false));
    })));
    assert_eq!(host.statuses.last(), Some(&SyncStatus::Ready));
    assert_eq!(
        key_requests(&asked),
        [
            PROFILE_KEY,
            PROFILE_KEY,
            REPLACE_PROFILE_KEY,
            PROFILE_KEY,
            REPLACE_PROFILE_KEY,
            PROFILE_KEY,
            REPLACE_PROFILE_KEY
        ]
    );
    // The other device's envelope stands.
    assert_eq!(host.held(&code).1, Some(false));
    assert!(asked.contains(&"pull".to_owned()), "{asked:?}");
}

#[test]
fn a_token_that_the_service_refuses_at_a_read_of_the_backfill_ends_the_pass() {
    let (mut host, code) = Host::paired();
    host.unlocks();
    host.seals_default(&code, None);
    let asked = host.starts(Some(Trouble::RefusesBackfillKey));
    assert_eq!(host.statuses.last(), Some(&SyncStatus::NotSignedIn));
    assert!(
        !asked.contains(&REPLACE_PROFILE_KEY.to_owned()),
        "{asked:?}"
    );
    assert_eq!(host.held(&code).1, None);
}

#[test]
fn a_host_that_cannot_list_its_profiles_for_the_backfill_keeps_syncing() {
    let (mut host, code) = Host::paired();
    host.unlocks();
    host.seals_default(&code, None);
    // A later startup asks for the native Profile list five times: for the
    // maintenance, for the discovery, for the registration review, for the
    // backfill, and for its first round. The host cannot answer the
    // fourth: the backfill ends, and nothing else does.
    host.remount();
    host.statuses.clear();
    let ticket = host
        .runtime
        .submit(host.handle, Work::Unlock { store: host.store })
        .unwrap();
    let natives = host.natives.clone();
    let mut asked: Vec<String> = Vec::new();
    let mut lists = 0;
    loop {
        let event = polled(&host.runtime, host.handle, Duration::from_millis(400));
        match event {
            None => break,
            Some(Event::Completed {
                ticket: answered,
                completion: Completion::Unlock(UnlockStart::Started),
            }) if answered == ticket => {}
            Some(Event::Sync(status)) => host.statuses.push(status),
            Some(Event::Changed { .. }) => {}
            Some(Event::Effect { token, effect }) => {
                if matches!(effect, Effect::ObserveProfiles) {
                    lists += 1;
                    host.natives = natives.clone().filter(|_| lists != 4);
                }
                asked.extend(host.does(token, effect));
            }
            Some(other) => panic!("{other:?}"),
        }
    }
    assert_eq!(lists, 5, "{asked:?}");
    assert_eq!(host.statuses.last(), Some(&SyncStatus::Ready));
    // The review read the key; the backfill read and replaced nothing.
    assert_eq!(key_requests(&asked), [PROFILE_KEY]);
    assert!(asked.contains(&"pull".to_owned()), "{asked:?}");
    assert_eq!(host.held(&code).1, None);
}
