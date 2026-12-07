//! The routing of the invalidation stream's hints to Chromium's own sync,
//! beside the stream's lane: it never waits for a round, and no round waits
//! for it.
//!
//! The Store keeps the hints that the stream brought, coalesced and bounded
//! (128 namespaces of at most 64 data types, and beyond that one catch-up),
//! and hands them out once its window of a quarter of a second from the
//! first of them is over (`take_sync_invalidations`). The Store also keeps a
//! catch-up when the stream becomes ready, when the user or the foreground
//! asks for sync, and when its Profile maintenance asks for one itself. The
//! same hints are demand for a round; the routing only tells the host, which
//! notifies Chromium's sync, as the reviewed Mac client does. Hints of Phi's
//! own namespace are left out (`Hint::profile`): they are the rounds'
//! business.
//!
//! The driver wakes at the end of the Store's window, which it reads
//! (`sync_invalidations_due`), and takes what the Store keeps. One word waits
//! for the host at most: while one waits, nothing is taken from the Store, so
//! the bound stays the Store's; when a poll takes the word, the worker takes
//! the next hints at once.
//!
//! A catch-up that the user asked for ("Sync now", `SyncDemand::User`) says
//! so, as the Mac client passes `userInitiated`: Chromium also skips its
//! backoff. The Store keeps no such mark; the driver keeps it from the
//! request until the next catch-up that it hands out.
use super::Session;
use crate::{ChromiumInvalidation, ProfileInvalidation};
use phi_core::sync::{invalidation::Demand, schedule};

/// What the routing keeps between two steps.
#[derive(Default)]
pub(super) struct Routing {
    /// A word waited for the host when the Store's hints were due: they are
    /// taken when a poll took it.
    held: bool,
    /// The user asked for the catch-up that the Store keeps.
    requested: bool,
    /// The Store could not hand its hints out: it is asked again after one
    /// window, not at once.
    not_before: u64,
}

impl Session<'_, '_, '_> {
    fn routing(&mut self) -> Option<&mut Routing> {
        self.unlock
            .active
            .as_mut()
            .map(|active| &mut active.routing)
    }

    /// When the routing wants to take from the Store: the end of its window,
    /// unless a word waits for the host or the startup is not `Ready`.
    pub(super) fn routing_wake(&self) -> Option<u64> {
        let active = self.unlock.active.as_ref()?;
        if active.routing.held || !self.rounds_authorized() {
            return None;
        }
        let due = self.store.sync_invalidations_due(self.token).ok()??;
        Some(due.max(active.routing.not_before))
    }

    /// The user asked for sync: the catch-up that the Store keeps now says
    /// so.
    pub(super) fn routing_requested(&mut self) {
        if let Some(routing) = self.routing() {
            routing.requested = true;
        }
    }

    /// The window is over, or a poll took the word that waited. Returns
    /// whether it did anything.
    pub(super) fn routing_tick(&mut self, now: u64) -> bool {
        let waits = self.mount.chromium_waits();
        let due = self.routing_wake().is_some_and(|at| now >= at);
        let Some(routing) = self.routing() else {
            return false;
        };
        let released = routing.held && !waits;
        if !due && !released {
            return false;
        }
        routing.held = false;
        self.route(now);
        true
    }

    /// Takes what the Store keeps and tells the host, unless a word waits.
    fn route(&mut self, now: u64) {
        if self.round_authorization().is_none() {
            return;
        }
        if self.mount.chromium_waits() {
            if let Some(routing) = self.routing() {
                routing.held = true;
            }
            return;
        }
        let taken = self.store.take_sync_invalidations(self.token, now);
        let Some(routing) = self.routing() else {
            return;
        };
        let word = match taken {
            Ok(Some(Demand::CatchUp)) => Some(ChromiumInvalidation::CatchUp {
                user_initiated: std::mem::take(&mut routing.requested),
            }),
            Ok(Some(Demand::Changes(hints))) => {
                let profiles: Vec<ProfileInvalidation> = hints
                    .into_iter()
                    .filter_map(|hint| {
                        let profile = hint.profile()?.to_owned();
                        Some(ProfileInvalidation {
                            profile,
                            // The stream's numbers are 1 to `i32::MAX`.
                            data_types: hint
                                .data_types
                                .into_iter()
                                .filter_map(|id| u32::try_from(id).ok())
                                .collect(),
                            excluding_client: hint.source_client_id,
                        })
                    })
                    .collect();
                (!profiles.is_empty()).then_some(ChromiumInvalidation::Profiles(profiles))
            }
            Ok(None) => None,
            Err(_) => {
                routing.not_before = now.saturating_add(schedule::COALESCE_MS);
                None
            }
        };
        if let Some(word) = word {
            self.mount.invalidate_chromium(word);
        }
    }

    /// The startup left `Ready`, or the mount closes: nothing more is
    /// routed. What the Store still keeps stays with the Store, which drops
    /// it with the authorization of the pass.
    pub(super) fn end_routing(&mut self) {
        if let Some(routing) = self.routing() {
            *routing = Routing::default();
        }
    }
}
