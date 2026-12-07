//! A new Profile through the runtime: the host makes a native Profile, and
//! the store gets its row.
use super::*;
use crate::{PendingProfileAddition, PendingProfileAdditions, ProfileAddition};

#[path = "profile_registration_tests.rs"]
mod registration;

/// The creation that the host is asked for under an operation.
fn creation(byte: u8) -> EffectId {
    EffectId::from_bytes([byte; 16])
}

fn pending(byte: u8, name: &str) -> PendingProfileAddition {
    PendingProfileAddition {
        operation: operation(byte),
        name: name.into(),
    }
}

fn added(id: &str, name: &str) -> ProfileAddition {
    ProfileAddition::Added {
        local: local(id),
        name: name.into(),
    }
}

impl Host {
    fn add(&mut self, byte: u8, name: &str) -> Ticket {
        self.runtime
            .submit(
                self.handle,
                Work::AddProfile {
                    operation: operation(byte),
                    store: self.store,
                    name: name.into(),
                },
            )
            .unwrap()
    }

    /// Adds a Profile and does everything that the work asks for.
    fn adds(&mut self, byte: u8, name: &str) -> (Vec<String>, ProfileAddition) {
        let ticket = self.add(byte, name);
        match self.runs(ticket) {
            (asked, Completion::ProfileAddition(addition)) => (asked, addition),
            (_, other) => panic!("{other:?}"),
        }
    }

    /// Does the next effect of a work, which is this one.
    fn does_next(&mut self, expected: &str) {
        match self.event() {
            Event::Effect { token, effect } => {
                assert_eq!(self.does(token, effect).as_deref(), Some(expected));
            }
            other => panic!("{other:?}"),
        }
    }

    /// The next event is the question for the native Profile list.
    fn list_effect(&mut self) -> EffectToken {
        match self.event() {
            Event::Effect {
                token,
                effect: Effect::ObserveProfiles,
            } => token,
            other => panic!("{other:?}"),
        }
    }

    fn addition(&mut self, ticket: Ticket) -> ProfileAddition {
        match self.event() {
            Event::Completed {
                ticket: answered,
                completion: Completion::ProfileAddition(addition),
            } if answered == ticket => addition,
            other => panic!("{other:?}"),
        }
    }

    /// The creations that are not finished. The work asks nothing.
    fn pending(&mut self) -> Vec<PendingProfileAddition> {
        let ticket = self
            .runtime
            .submit(
                self.handle,
                Work::PendingProfileAdditions { store: self.store },
            )
            .unwrap();
        match self.event() {
            Event::Completed {
                ticket: answered,
                completion:
                    Completion::PendingProfileAdditions(PendingProfileAdditions { additions, more }),
            } if answered == ticket => {
                assert!(!more);
                additions
            }
            other => panic!("{other:?}"),
        }
    }

    /// The native Profile of a creation leaves the host, which keeps the
    /// record of the creation.
    fn loses(&mut self, byte: u8) {
        let (id, _) = self.made[&creation(byte)].clone();
        self.natives
            .as_mut()
            .unwrap()
            .retain(|profile| profile.id != id);
        self.gone.insert(creation(byte));
    }
}

#[test]
fn a_new_profile_is_made_by_the_host_and_becomes_a_row_of_the_store() {
    let mut host = Host::new();
    let person = ("Default".to_owned(), Some("Person 1".to_owned()));
    assert_eq!(host.profile_rows(), std::slice::from_ref(&person));

    // The host says that its creation takes the name, makes the Profile and
    // lists its Profiles. The name is asked about as the creation trims it,
    // alone and with nothing reserved, and the creation is the operation.
    let revisions = host.revisions.len();
    let announced = host.announced.len();
    let (asked, addition) = host.adds(40, "  Work  ");
    assert_eq!(asked, [NAMES, MAKE, NATIVES]);
    assert_eq!(addition, added("Profile 1", "Work"));
    assert_eq!(host.checked, [(vec!["Work".to_owned()], Vec::new())]);
    assert_eq!(host.made[&creation(40)].0, local("Profile 1"));
    let work = ("Profile 1".to_owned(), Some("Work".to_owned()));
    assert_eq!(host.profile_rows(), [person.clone(), work.clone()]);
    // Each step that wrote was announced as a change of the Profiles, and
    // the host knows the revision that its next command is checked against.
    assert!(host.revisions.len() > revisions);
    assert!(
        host.announced[announced..]
            .iter()
            .all(|families| families == &[Family::Profiles]),
        "{:?}",
        host.announced
    );
    assert!(host.revision_is_current());
    assert!(host.pending().is_empty());

    // The same operation again answers from the record and asks nothing.
    // With another name it is another creation, and an operation of other
    // work, here the one of the first rows, names no creation.
    assert_eq!(
        host.adds(40, "Work"),
        (Vec::new(), added("Profile 1", "Work"))
    );
    assert_eq!(
        host.adds(40, "Play"),
        (Vec::new(), ProfileAddition::OperationReused)
    );
    assert_eq!(
        host.adds(1, "Play"),
        (Vec::new(), ProfileAddition::OperationReused)
    );

    // A name that the host's creation would refuse makes nothing and writes
    // nothing, and neither does a host that cannot say.
    assert_eq!(
        host.adds(41, "work"),
        (vec![NAMES.to_owned()], ProfileAddition::NameTaken)
    );
    host.no_names = true;
    assert_eq!(
        host.adds(41, "Play"),
        (vec![NAMES.to_owned()], ProfileAddition::Unavailable)
    );
    host.no_names = false;
    assert_eq!(host.natives.as_ref().unwrap().len(), 2);
    assert!(host.pending().is_empty());
    // A name that is empty once it is trimmed, and another store.
    let ticket = host.add(42, "   ");
    assert!(matches!(
        host.event(),
        Event::Completed {
            ticket: answered,
            completion: Completion::Failed(data::Error::InvalidData),
        } if answered == ticket
    ));
    for work in [
        Work::AddProfile {
            operation: operation(42),
            store: StoreId::from_bytes([7; 16]),
            name: "Play".into(),
        },
        Work::PendingProfileAdditions {
            store: StoreId::from_bytes([7; 16]),
        },
    ] {
        let ticket = host.runtime.submit(host.handle, work).unwrap();
        assert!(matches!(
            host.event(),
            Event::Completed {
                ticket: answered,
                completion: Completion::Failed(data::Error::StaleSession),
            } if answered == ticket
        ));
    }
    host.quiet();

    // A later mount holds the row, and the operation still answers.
    host.remount();
    assert_eq!(host.profile_rows(), [person, work]);
    assert_eq!(
        host.adds(40, "Work"),
        (Vec::new(), added("Profile 1", "Work"))
    );
}

#[test]
fn a_creation_whose_answer_never_came_is_asked_about_and_never_made_twice() {
    // The host makes the Profile, and its answer says nothing.
    let mut host = Host::new();
    host.making = Making::MakesInSilence;
    assert_eq!(
        host.adds(40, "Work"),
        (
            vec![NAMES.to_owned(), MAKE.to_owned()],
            ProfileAddition::Unresolved
        )
    );
    assert_eq!(host.natives.as_ref().unwrap().len(), 2);
    assert_eq!(host.profile_rows().len(), 1);
    assert_eq!(host.pending(), [pending(40, "Work")]);
    // The record of the dispatch was announced.
    assert!(host.revision_is_current());
    // The same operation asks what became of the creation. The host made
    // one Profile, proves it, and the row is written.
    assert_eq!(
        host.adds(40, "Work"),
        (
            vec![LOOKUP.to_owned(), NATIVES.to_owned()],
            added("Profile 1", "Work")
        )
    );
    assert_eq!(host.natives.as_ref().unwrap().len(), 2);
    assert_eq!(host.profile_rows().len(), 2);
    assert!(host.pending().is_empty());

    // A host that made nothing and cannot say: the creation stays open, in
    // this mount and the next, and nothing is dispatched a second time.
    host.making = Making::DoesNotSay;
    assert_eq!(
        host.adds(41, "Play"),
        (
            vec![NAMES.to_owned(), MAKE.to_owned()],
            ProfileAddition::Unresolved
        )
    );
    host.forgetful = true;
    assert_eq!(
        host.adds(41, "Play"),
        (vec![LOOKUP.to_owned()], ProfileAddition::Unresolved)
    );
    host.remount();
    assert_eq!(host.pending(), [pending(41, "Play")]);
    assert_eq!(
        host.adds(41, "Play"),
        (vec![LOOKUP.to_owned()], ProfileAddition::Unresolved)
    );
    // Once the host says that it never made the Profile, the creation is
    // finished, and the operation answers so without asking.
    host.forgetful = false;
    assert_eq!(
        host.adds(41, "Play"),
        (vec![LOOKUP.to_owned()], ProfileAddition::NotCreated)
    );
    assert_eq!(
        host.adds(41, "Play"),
        (Vec::new(), ProfileAddition::NotCreated)
    );
    assert!(host.pending().is_empty());
    assert_eq!(host.natives.as_ref().unwrap().len(), 2);
    assert_eq!(host.profile_rows().len(), 2);

    // A host that refuses to make the Profile ends the creation at once,
    // and the record of that was announced.
    host.making = Making::Refuses;
    assert_eq!(
        host.adds(42, "Play"),
        (
            vec![NAMES.to_owned(), MAKE.to_owned()],
            ProfileAddition::NotCreated
        )
    );
    assert!(host.revision_is_current());
    assert!(host.pending().is_empty());
}

#[test]
fn a_profile_that_was_made_is_proven_and_listed_before_its_row_is_written() {
    // The host makes the Profile and cannot list its Profiles: the creation
    // stays open with its Profile made, and no row is written.
    let mut host = Host::new();
    let ticket = host.add(40, "Work");
    host.does_next(NAMES);
    // The record of the dispatch is announced before the host is asked to
    // make the Profile: a command that the host sends while it makes the
    // Profile is checked against the revision that it was told.
    let (make, effect) = match host.event() {
        Event::Effect { token, effect } => (token, effect),
        other => panic!("{other:?}"),
    };
    assert!(host.revision_is_current());
    assert_eq!(host.does(make, effect).as_deref(), Some(MAKE));
    let list = host.list_effect();
    host.runtime
        .complete_effect(host.handle, list, EffectResult::Profiles(None))
        .unwrap();
    assert_eq!(host.addition(ticket), ProfileAddition::Unresolved);
    assert_eq!(host.profile_rows().len(), 1);
    assert_eq!(host.pending(), [pending(40, "Work")]);
    // The same operation has the host prove the Profile again, and lists.
    assert_eq!(
        host.adds(40, "Work"),
        (
            vec![LOOKUP.to_owned(), NATIVES.to_owned()],
            added("Profile 1", "Work")
        )
    );

    // The mount closes while the host lists: the work ends unresolved, and
    // the next mount proves the Profile before it writes the row.
    let ticket = host.add(41, "Play");
    host.does_next(NAMES);
    host.does_next(MAKE);
    host.list_effect();
    let undelivered = host.remount();
    assert!(
        undelivered.iter().any(|event| matches!(
            event,
            Event::Completed {
                ticket: answered,
                completion: Completion::ProfileAddition(ProfileAddition::Unresolved),
            } if *answered == ticket
        )),
        "{undelivered:?}"
    );
    assert_eq!(host.profile_rows().len(), 2);
    assert_eq!(host.pending(), [pending(41, "Play")]);
    // The record of an earlier mount is no proof: a host that cannot say
    // what became of the creation leaves it open, and no row is written.
    host.forgetful = true;
    assert_eq!(
        host.adds(41, "Play"),
        (vec![LOOKUP.to_owned()], ProfileAddition::Unresolved)
    );
    assert_eq!(host.profile_rows().len(), 2);
    host.forgetful = false;
    assert_eq!(
        host.adds(41, "Play"),
        (
            vec![LOOKUP.to_owned(), NATIVES.to_owned()],
            added("Profile 2", "Play")
        )
    );
    // A mount that closes while the host checks the name wrote nothing.
    let ticket = host.add(42, "Rest");
    match host.event() {
        Event::Effect {
            effect: Effect::CheckProfileNames { .. },
            ..
        } => {}
        other => panic!("{other:?}"),
    }
    let undelivered = host.remount();
    assert!(
        undelivered.iter().any(|event| matches!(
            event,
            Event::Completed {
                ticket: answered,
                completion: Completion::Cancelled,
            } if *answered == ticket
        )),
        "{undelivered:?}"
    );
    assert!(host.pending().is_empty());

    // The Profile is made and proven, and leaves the host before the list:
    // the list does not hold it, so no row is written. The host then proves
    // that it is gone, which ends the creation.
    let ticket = host.add(43, "Brief");
    host.does_next(NAMES);
    host.does_next(MAKE);
    let list = host.list_effect();
    host.loses(43);
    host.runtime
        .complete_effect(
            host.handle,
            list,
            EffectResult::Profiles(host.natives.clone()),
        )
        .unwrap();
    assert_eq!(host.addition(ticket), ProfileAddition::Unresolved);
    assert_eq!(host.pending(), [pending(43, "Brief")]);
    assert_eq!(
        host.adds(43, "Brief"),
        (vec![LOOKUP.to_owned()], ProfileAddition::Gone)
    );
    assert_eq!(host.adds(43, "Brief"), (Vec::new(), ProfileAddition::Gone));
    assert!(host.pending().is_empty());
    assert_eq!(host.profile_rows().len(), 3);

    // A Profile whose making was never answered and that is gone ends the
    // same way.
    host.making = Making::MakesInSilence;
    assert_eq!(host.adds(44, "Lost").1, ProfileAddition::Unresolved);
    host.loses(44);
    assert_eq!(
        host.adds(44, "Lost"),
        (vec![LOOKUP.to_owned()], ProfileAddition::Gone)
    );
    assert!(host.pending().is_empty());

    // The store changes while the host lists its Profiles: no row is written
    // on that list, and the same operation proves the Profile and lists
    // again.
    let ticket = host.add(46, "Late");
    host.does_next(NAMES);
    host.does_next(MAKE);
    let list = host.list_effect();
    host.makes_space("Meanwhile");
    host.runtime
        .complete_effect(
            host.handle,
            list,
            EffectResult::Profiles(host.natives.clone()),
        )
        .unwrap();
    assert_eq!(host.addition(ticket), ProfileAddition::Unresolved);
    assert_eq!(host.pending(), [pending(46, "Late")]);
    let (asked, addition) = host.adds(46, "Late");
    assert_eq!(asked, [LOOKUP, NATIVES]);
    assert!(
        matches!(&addition, ProfileAddition::Added { name, .. } if name == "Late"),
        "{addition:?}"
    );

    // A host that refuses a name that it was not asked about refuses
    // nothing of this creation.
    let ticket = host.add(45, "Solo");
    let check = match host.event() {
        Event::Effect {
            token,
            effect: Effect::CheckProfileNames { .. },
        } => token,
        other => panic!("{other:?}"),
    };
    host.runtime
        .complete_effect(
            host.handle,
            check,
            EffectResult::ProfileNames(Some(ProfileNames {
                native: host.natives.clone().unwrap(),
                refused: vec!["Other".into()],
            })),
        )
        .unwrap();
    host.does_next(MAKE);
    host.does_next(NATIVES);
    let addition = host.addition(ticket);
    assert!(
        matches!(&addition, ProfileAddition::Added { name, .. } if name == "Solo"),
        "{addition:?}"
    );
}

#[test]
fn no_profile_is_made_while_a_pairing_is_in_progress() {
    let (mut first, code) = Host::paired();
    let mut second = Host::joined(
        &mut first,
        &code,
        &[("Default", "Me"), ("Profile 1", "Mine")],
    );
    // A pairing is staged and has not completed.
    let view = second.views();
    let ticket = second.confirm_with(Host::proposed(&view, &[]));
    let (token, _) = second.runs_until(PROFILE_KEY, 2);
    second.answer(token, HttpAnswer::NoResponse);
    let (_, completion) = second.runs(ticket);
    assert!(
        matches!(completion, Completion::Pairing(Pairing::Unavailable)),
        "{completion:?}"
    );
    let natives = second.natives.as_ref().unwrap().len();
    assert_eq!(
        second.adds(60, "Work"),
        (Vec::new(), ProfileAddition::NotNow)
    );
    assert_eq!(second.natives.as_ref().unwrap().len(), natives);
    assert!(second.pending().is_empty());
    // Once the pairing is cancelled, the same operation makes the Profile.
    assert_eq!(second.cancels(), PairingCancellation::Cancelled);
    let (asked, addition) = second.adds(60, "Work");
    assert_eq!(asked, [NAMES, MAKE, NATIVES]);
    assert!(
        matches!(&addition, ProfileAddition::Added { name, .. } if name == "Work"),
        "{addition:?}"
    );
    assert_eq!(second.natives.as_ref().unwrap().len(), natives + 1);
}
