//! The witness of the change feed in the runtime's tests (precise
//! announcements, M5 W5). Around every step of the worker it compares the
//! host-visible snapshot of every family before and after, and checks that
//! a `Changed` event named each family that changed. A round that prepares a
//! commit announces what the preparation wrote with the commit's answer, so
//! a family may stay owed while a round runs; once no round runs, nothing is
//! owed. It also numbers every step and, at a step of accepted work,
//! records the time to the worker's earliest timer, which a harness reads
//! for its fence (`tests::Rest`). The witness never decides anything for the
//! worker.
use super::Session;
use phi_store::data::read::{Content, Families, Family};

#[derive(Default)]
pub(super) struct Witness {
    before: Option<Vec<Content>>,
    /// Families that a step changed and that no event has named since.
    owed: Families,
}

impl Witness {
    /// Looks at the step that ended: what it changed against what was told.
    pub(super) fn step(&mut self, session: &Session<'_, '_, '_>) {
        // Every step is counted, and at a step of accepted work the time to
        // the worker's earliest timer is kept, for a harness that fenced the
        // worker with that work (`tests::Rest`). A poll that took hints for
        // Chromium has the worker look at its timers at once.
        let (running, chromium) = {
            let shared = session.mount.guard();
            (shared.running, shared.chromium_taken)
        };
        let work = running.map(|ticket| {
            let wake_in = if chromium {
                Some(std::time::Duration::ZERO)
            } else {
                session
                    .next_wake()
                    .map(|wake| wake.saturating_duration_since(std::time::Instant::now()))
            };
            (ticket, wake_in)
        });
        crate::tests::record_step(session.token.store(), work);
        let after: Option<Vec<Content>> = Family::ALL
            .into_iter()
            .map(|family| {
                session
                    .store
                    .read(session.token, family)
                    .ok()
                    .map(|snapshot| snapshot.content)
            })
            .collect();
        let told = std::mem::take(&mut session.mount.guard().told);
        if let (Some(before), Some(after)) = (&self.before, &after) {
            for ((family, before), after) in Family::ALL.into_iter().zip(before).zip(after) {
                if before != after {
                    self.owed.insert(Families::of(&[family]));
                }
            }
        }
        self.owed = self.owed.without(told);
        assert!(
            session.round_runs() || self.owed.is_empty(),
            "a step changed {:?} and no event named it",
            self.owed.to_vec()
        );
        self.before = after;
    }
}
