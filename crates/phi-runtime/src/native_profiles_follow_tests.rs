//! A host has the store follow its native Profiles now (M5 slice K3, ABI
//! 1.36, `Work::FollowNativeProfiles`), and reads the last completed Pin
//! scope conversion (`Work::LastPinScopeConversion`). The guest store of the
//! parent module, two Profiles and a Space of the second one.
use super::*;
use crate::NativeProfilesFollowed;
use phi_store::data::profile_reconcile::Hold;

/// Mounts with a clock that only the test moves; takes `Ready` with its
/// store and the mount's question for the list, unanswered.
fn mounted(account: &Account, runtime: &Runtime) -> (Handle, StoreId, EffectToken, Arc<AtomicU64>) {
    let (config, clock) = clocked(account.config());
    let handle = runtime.open(config).unwrap();
    let store = match soon(runtime, handle) {
        Event::Mount(MountStatus::Ready { store, .. }) => store,
        other => panic!("{other:?}"),
    };
    let list = list_of(Some(soon(runtime, handle)));
    (handle, store, list, clock)
}

/// Sends the work and returns the list that it asks for, which comes at once.
fn follow(runtime: &Runtime, handle: Handle, store: StoreId) -> (Ticket, EffectToken) {
    let ticket = runtime
        .submit(handle, Work::FollowNativeProfiles { store })
        .unwrap();
    (ticket, list_of(Some(soon(runtime, handle))))
}

/// The answer to `ticket`, which is the next event.
fn followed(runtime: &Runtime, handle: Handle, ticket: Ticket) -> NativeProfilesFollowed {
    match soon(runtime, handle) {
        Event::Completed {
            ticket: answered,
            completion: Completion::NativeProfilesFollowed(done),
        } if answered == ticket => done,
        other => panic!("{other:?}"),
    }
}

fn ids(ids: &[&str]) -> Vec<LocalProfileId> {
    ids.iter()
        .map(|id| LocalProfileId::new((*id).into()).unwrap())
        .collect()
}

#[test]
fn a_host_has_the_store_follow_its_native_profiles_now() {
    let (account, runtime) = guest();
    let (handle, store, list, clock) = mounted(&account, &runtime);
    // The host's list is not loaded at launch: the lane waits to ask again.
    runtime
        .complete_effect(handle, list, EffectResult::Profiles(None))
        .unwrap();
    silent(&runtime, handle);

    // The list is ready now: the host asks the store to follow it. The core
    // asks at once; the store takes Profile 3 in and marks Profile 2
    // absent; the change is announced before the answer, which names both.
    let (ticket, list) = follow(&runtime, handle, store);
    runtime
        .complete_effect(
            handle,
            list,
            EffectResult::Profiles(Some(vec![
                native("Default", "Person 1"),
                native("Profile 3", "Travel"),
            ])),
        )
        .unwrap();
    match soon(&runtime, handle) {
        Event::Changed { families, .. } => assert_eq!(families, FOLLOWED),
        other => panic!("{other:?}"),
    }
    assert_eq!(
        followed(&runtime, handle, ticket),
        NativeProfilesFollowed::Changed {
            taken_in: ids(&["Profile 3"]),
            absent: ids(&["Profile 2"]),
            returned: Vec::new(),
        }
    );
    // The lane's wait ended: no list is asked when its time comes.
    assert!(advances(&runtime, handle, &clock, HELD_RETRY_MS, 1).is_none());

    // The same list again: unchanged, and nothing is announced.
    let (ticket, list) = follow(&runtime, handle, store);
    runtime
        .complete_effect(
            handle,
            list,
            EffectResult::Profiles(Some(vec![
                native("Default", "Person 1"),
                native("Profile 3", "Travel"),
            ])),
        )
        .unwrap();
    assert_eq!(
        followed(&runtime, handle, ticket),
        NativeProfilesFollowed::Unchanged
    );
    // Profile 2 is back.
    let (ticket, list) = follow(&runtime, handle, store);
    runtime
        .complete_effect(
            handle,
            list,
            EffectResult::Profiles(Some(vec![
                native("Default", "Person 1"),
                native("Profile 2", "Work"),
                native("Profile 3", "Travel"),
            ])),
        )
        .unwrap();
    assert!(matches!(soon(&runtime, handle), Event::Changed { .. }));
    assert_eq!(
        followed(&runtime, handle, ticket),
        NativeProfilesFollowed::Changed {
            taken_in: Vec::new(),
            absent: Vec::new(),
            returned: ids(&["Profile 2"]),
        }
    );
    // An empty list is never followed; a list that the host cannot read
    // writes nothing, and the lane asks again after its interval.
    let (ticket, list) = follow(&runtime, handle, store);
    runtime
        .complete_effect(handle, list, EffectResult::Profiles(Some(Vec::new())))
        .unwrap();
    assert_eq!(
        followed(&runtime, handle, ticket),
        NativeProfilesFollowed::Held(Hold::EmptyList)
    );
    let (ticket, list) = follow(&runtime, handle, store);
    runtime
        .complete_effect(handle, list, EffectResult::Profiles(None))
        .unwrap();
    assert_eq!(
        followed(&runtime, handle, ticket),
        NativeProfilesFollowed::Unavailable
    );
    let list = list_of(advances(&runtime, handle, &clock, HELD_RETRY_MS, 2));
    runtime
        .complete_effect(
            handle,
            list,
            EffectResult::Profiles(Some(vec![
                native("Default", "Person 1"),
                native("Profile 2", "Work"),
                native("Profile 3", "Travel"),
            ])),
        )
        .unwrap();
    silent(&runtime, handle);
    // Another store's work fails and asks nothing.
    let ticket = runtime
        .submit(
            handle,
            Work::FollowNativeProfiles {
                store: StoreId::from_bytes([0xab; 16]),
            },
        )
        .unwrap();
    match soon(&runtime, handle) {
        Event::Completed {
            ticket: answered,
            completion: Completion::Failed(phi_store::data::Error::StaleSession),
        } if answered == ticket => {}
        other => panic!("{other:?}"),
    }
    silent(&runtime, handle);
    assert_eq!(close(&runtime, handle).report, CloseReport::Clean);
}

/// The last completed Pin scope conversion of a store that has none, and of
/// another store. A conversion is read back in `pin_scope_round_tests.rs`
/// (`applied_once`).
#[test]
fn a_store_without_a_pin_scope_conversion_has_no_last_one() {
    let (account, runtime) = guest();
    let (handle, store, _list, _clock) = mounted(&account, &runtime);
    for (asked, expected) in [(store, true), (StoreId::from_bytes([0xab; 16]), false)] {
        let ticket = runtime
            .submit(handle, Work::LastPinScopeConversion { store: asked })
            .unwrap();
        match soon(&runtime, handle) {
            Event::Completed {
                ticket: answered,
                completion: Completion::LastPinScopeConversion(None),
            } if answered == ticket && expected => {}
            Event::Completed {
                ticket: answered,
                completion: Completion::Failed(phi_store::data::Error::StaleSession),
            } if answered == ticket && !expected => {}
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(close(&runtime, handle).report, CloseReport::Clean);
}
