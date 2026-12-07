//! Monotonic round pacing. Events are demand, never publication authority.
//! The serialized Store supplies the actual terminal round outcome.

pub const FALLBACK_POLL_MS: u64 = 60_000;
pub const HEALTHY_POLL_MS: u64 = 300_000;
pub const COALESCE_MS: u64 = 250;
pub const MAX_BUDGET_FOLLOWUPS: u8 = 4;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Demand {
    User,
    Foreground,
    LocalEdit,
    Invalidation,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Wake {
    /// Keep the timer armed even while transport/application work is pending.
    Running { poll_at: u64 },
    /// Milliseconds on the caller's monotonic clock, never a wall-clock date.
    At(u64),
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Completion {
    Drained,
    PageBudget,
    Failed,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    TimeRegressed,
    TimeExhausted,
    Busy,
    TooEarly(u64),
    NotRunning,
}
#[derive(Debug)]
pub struct Scheduler {
    clock: Option<u64>,
    next_poll: Option<u64>,
    healthy: bool,
    running: bool,
    immediate: bool,
    hint_pending: bool,
    hint_at: Option<u64>,
    followups: u8,
    not_before: u64,
}
impl Default for Scheduler {
    fn default() -> Self {
        Self {
            clock: None,
            next_poll: None,
            healthy: false,
            running: false,
            immediate: true,
            hint_pending: false,
            hint_at: None,
            followups: 0,
            not_before: 0,
        }
    }
}
impl Scheduler {
    fn interval(&self) -> u64 {
        if self.healthy {
            HEALTHY_POLL_MS
        } else {
            FALLBACK_POLL_MS
        }
    }
    fn observe(&mut self, now: u64) -> Result<(), Error> {
        if self.clock.is_some_and(|old| now < old) {
            return Err(Error::TimeRegressed);
        }
        now.checked_add(HEALTHY_POLL_MS)
            .ok_or(Error::TimeExhausted)?;
        self.clock = Some(now);
        let next = now.saturating_add(self.interval());
        if self.next_poll.is_some_and(|deadline| now >= deadline) {
            self.next_poll = Some(next);
            self.hint(now);
        } else {
            self.next_poll.get_or_insert(next);
        }
        Ok(())
    }
    fn hint(&mut self, now: u64) {
        if self.running {
            self.hint_pending = true;
        } else {
            self.hint_at.get_or_insert(now.saturating_add(COALESCE_MS));
        }
    }
    pub fn running(&self) -> bool {
        self.running
    }
    pub fn last_observed_ms(&self) -> Option<u64> {
        self.clock
    }
    pub fn demand(&mut self, now: u64, demand: Demand) -> Result<Wake, Error> {
        self.observe(now)?;
        match demand {
            Demand::User | Demand::Foreground => self.immediate = true,
            Demand::LocalEdit | Demand::Invalidation => {
                // Fixed window from the first hint; a stream of subsequent
                // hints cannot postpone work indefinitely.
                self.hint(now);
            }
        }
        self.wake(now)
    }
    pub fn health(&mut self, now: u64, healthy: bool) -> Result<Wake, Error> {
        self.observe(now)?;
        if healthy != self.healthy {
            self.healthy = healthy;
            self.next_poll = Some(now.saturating_add(self.interval()));
            if healthy {
                self.demand(now, Demand::Invalidation)?;
            }
        }
        self.wake(now)
    }
    /// The transport owner supplies only a validated delay. Demand, polling and
    /// automatic continuations all honor the same lower bound.
    pub fn defer(&mut self, now: u64, delay_ms: u64) -> Result<Wake, Error> {
        self.observe(now)?;
        self.not_before = self.not_before.max(now.saturating_add(delay_ms));
        self.wake(now)
    }
    pub fn wake(&mut self, now: u64) -> Result<Wake, Error> {
        self.observe(now)?;
        if self.running {
            return Ok(Wake::Running {
                poll_at: self.next_poll.unwrap_or(now),
            });
        }
        let mut at = self.next_poll.unwrap_or(now);
        if self.immediate {
            at = now;
        }
        if let Some(hint) = self.hint_at {
            at = at.min(hint);
        }
        Ok(Wake::At(at.max(self.not_before)))
    }
    pub fn start(&mut self, now: u64) -> Result<(), Error> {
        match self.wake(now)? {
            Wake::Running { .. } => return Err(Error::Busy),
            Wake::At(at) if at > now => return Err(Error::TooEarly(at)),
            Wake::At(_) => {}
        }
        self.running = true;
        self.immediate = false;
        self.hint_at = None;
        self.hint_pending = false;
        Ok(())
    }
    pub fn complete(&mut self, now: u64, result: Completion) -> Result<Wake, Error> {
        if !self.running {
            return Err(Error::NotRunning);
        }
        self.observe(now)?;
        self.running = false;
        if self.hint_pending {
            self.hint_at = Some(now.saturating_add(COALESCE_MS));
            self.hint_pending = false;
        }
        match result {
            Completion::Drained => self.followups = 0,
            Completion::PageBudget if self.followups < MAX_BUDGET_FOLLOWUPS => {
                self.followups += 1;
                self.immediate = true;
            }
            Completion::PageBudget | Completion::Failed => {}
        }
        self.wake(now)
    }
}
