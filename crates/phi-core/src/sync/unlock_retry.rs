//! Native silent-unlock pacing. Effects are demand, never key authority. Store
//! derives held-key state from current permissions and applies its security gates
//! before this policy; a stale/auth-rejected reply cannot restore those permissions.
use std::sync::Arc;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Unlocked,
    NeedsJoin,
    NotSignedIn,
    Failure,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Stale,
    Early,
    TimeRegressed,
    Exhausted,
    InvalidInput,
}
#[derive(Clone, Debug)]
pub struct Attempt(Arc<()>);
#[derive(Clone, Debug)]
pub struct Resolution(Arc<()>);
#[derive(Clone, Debug)]
pub struct Timer {
    nonce: Arc<()>,
    at: u64,
}
impl Timer {
    pub fn deadline_ms(&self) -> u64 {
        self.at
    }
}
#[derive(Debug)]
pub enum Effect {
    Unlock(Attempt),
    Resolve(Resolution),
    Clear { forget_absence: bool },
}
enum Active {
    Unlock(Arc<()>),
    Resolve(Arc<()>),
}
#[derive(Default)]
pub struct Model {
    clock: Option<u64>,
    active: Option<Active>,
    pending: bool,
    retry: Option<Timer>,
    retry_attempt: u64,
    retired: bool,
}
impl Model {
    pub fn retired(&self) -> bool {
        self.retired
    }
    pub fn running(&self) -> bool {
        self.active.is_some()
    }
    pub fn pending(&self) -> bool {
        self.pending
    }
    pub fn timer(&self) -> Option<Timer> {
        self.retry.clone()
    }
    pub fn retry_attempt(&self) -> u64 {
        self.retry_attempt
    }
    pub fn check_time(&self, now: u64) -> Result<(), Error> {
        if self.clock.is_some_and(|old| now < old) {
            return Err(Error::TimeRegressed);
        }
        now.checked_add(60_000).ok_or(Error::Exhausted)?;
        Ok(())
    }
    fn observe(&mut self, now: u64) -> Result<(), Error> {
        self.check_time(now)?;
        self.clock = Some(now);
        Ok(())
    }
    fn start(&mut self) -> Vec<Effect> {
        if self.active.is_some() {
            self.pending = true;
            return vec![];
        }
        self.pending = false;
        let nonce = Arc::new(());
        self.active = Some(Active::Unlock(nonce.clone()));
        vec![Effect::Unlock(Attempt(nonce))]
    }
    fn cancel_retry(&mut self) {
        self.retry = None;
        self.retry_attempt = 0;
    }
    pub fn request(&mut self, now: u64) -> Result<Vec<Effect>, Error> {
        if self.retired {
            return Err(Error::Stale);
        }
        self.observe(now)?;
        Ok(self.start())
    }
    pub fn kick(&mut self, held: bool, now: u64) -> Result<Vec<Effect>, Error> {
        if self.retired {
            return Err(Error::Stale);
        }
        if held {
            return Ok(vec![]);
        }
        self.observe(now)?;
        self.cancel_retry();
        Ok(self.start())
    }
    fn complete(&mut self) -> Vec<Effect> {
        self.active = None;
        if self.pending { self.start() } else { vec![] }
    }
    pub fn finish(
        &mut self,
        attempt: Attempt,
        result: Outcome,
        held: bool,
        now: u64,
    ) -> Result<Vec<Effect>, Error> {
        if !matches!(&self.active,Some(Active::Unlock(n)) if Arc::ptr_eq(n,&attempt.0)) {
            return Err(Error::Stale);
        }
        if result == Outcome::Unlocked && !held {
            return Err(Error::InvalidInput);
        }
        self.observe(now)?;
        let resolve = match result {
            Outcome::Unlocked => {
                self.cancel_retry();
                true
            }
            Outcome::NeedsJoin => {
                self.cancel_retry();
                false
            }
            Outcome::NotSignedIn => {
                self.cancel_retry();
                held
            }
            Outcome::Failure => {
                if !held && self.retry.is_none() {
                    let at = now + super::profile_pause::unlock_delay_ms(self.retry_attempt);
                    self.retry_attempt =
                        self.retry_attempt.checked_add(1).ok_or(Error::Exhausted)?;
                    self.retry = Some(Timer {
                        at,
                        nonce: Arc::new(()),
                    });
                }
                held
            }
        };
        if resolve {
            let nonce = Arc::new(());
            self.active = Some(Active::Resolve(nonce.clone()));
            Ok(vec![Effect::Resolve(Resolution(nonce))])
        } else {
            let mut effects = vec![Effect::Clear {
                forget_absence: !held,
            }];
            effects.extend(self.complete());
            Ok(effects)
        }
    }
    pub fn resolved(&mut self, attempt: Resolution, now: u64) -> Result<Vec<Effect>, Error> {
        if !matches!(&self.active,Some(Active::Resolve(n)) if Arc::ptr_eq(n,&attempt.0)) {
            return Err(Error::Stale);
        }
        self.observe(now)?;
        Ok(self.complete())
    }
    pub fn check_timer(&self, timer: &Timer, now: u64) -> Result<(), Error> {
        if self
            .retry
            .as_ref()
            .is_none_or(|t| !Arc::ptr_eq(&t.nonce, &timer.nonce))
        {
            return Err(Error::Stale);
        }
        if now < timer.at {
            return Err(Error::Early);
        }
        Ok(())
    }
    pub fn fire(&mut self, timer: Timer, now: u64) -> Result<Vec<Effect>, Error> {
        self.check_timer(&timer, now)?;
        self.observe(now)?;
        self.retry = None;
        Ok(self.start())
    }
    pub fn retire(&mut self) -> Vec<Effect> {
        self.retired = true;
        self.active = None;
        self.pending = false;
        self.cancel_retry();
        vec![Effect::Clear {
            forget_absence: true,
        }]
    }
}
