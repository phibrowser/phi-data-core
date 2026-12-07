//! Native-compatible Profile mapping pause and retry decisions. The Store owns
//! the inputs and executes effects only under its current account capabilities.
use crate::{
    ids::{LocalProfileId, ProfileUuid},
    pairing::profiles::Local,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

pub const GRACE_MS: u64 = 15_000;
pub const FIRST_RETRY_MS: u64 = 5_000;
pub const MAX_REPAIR_MS: u64 = 300_000;
pub const MAX_LIST_MS: u64 = 30_000;
pub const MAX_OFFLINE_MS: u64 = 30_000;
pub const HINT_INTERVAL_MS: u64 = 30_000;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PassResult {
    Measured,
    Transient,
    Definitive,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Category {
    Offline,
    SignInExpired,
    ServerError,
    Other,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reason {
    Registering,
    Retrying,
    NeedsAttention,
}
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Pause {
    locals: Vec<LocalProfileId>,
    reason: Option<Reason>,
}
impl Pause {
    pub fn evaluate(
        locals: &[LocalProfileId],
        mappings: &BTreeMap<LocalProfileId, ProfileUuid>,
        known: &BTreeSet<LocalProfileId>,
        creating: &BTreeSet<LocalProfileId>,
        result: Option<PassResult>,
    ) -> Result<Self, Error> {
        let snapshot = super::profiles::Locals {
            assignable: locals
                .iter()
                .map(|id| Local {
                    id: id.clone(),
                    name: String::new(),
                    is_default: id.as_str() == "Default",
                })
                .collect(),
            mappings: mappings.clone(),
            pending: BTreeMap::new(),
        };
        snapshot.validate().map_err(|_| Error::InvalidInput)?;
        let mut missing: Vec<_> = locals
            .iter()
            .filter(|id| {
                !creating.contains(*id) && (!mappings.contains_key(*id) || known.contains(*id))
            })
            .cloned()
            .collect();
        missing.sort_by(|a, b| crate::text::source_order(a.as_str(), b.as_str()));
        missing.dedup();
        let reason = (!missing.is_empty()).then_some(match result {
            Some(PassResult::Transient) => Reason::Retrying,
            Some(PassResult::Definitive) => Reason::NeedsAttention,
            _ => Reason::Registering,
        });
        Ok(Self {
            locals: missing,
            reason,
        })
    }
    pub fn locals(&self) -> &[LocalProfileId] {
        &self.locals
    }
    pub fn reason(&self) -> Option<Reason> {
        self.reason
    }
    pub fn paused(&self) -> bool {
        self.reason.is_some()
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Inputs {
    pub engine: Option<u64>,
    pub controller: Option<u64>,
    pub prerequisites: bool,
    pub enumerated: bool,
    pub pause: Pause,
    pub category: Option<Category>,
    pub unlocked: bool,
    pub retiring_controller: bool,
}
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum Status {
    #[default]
    None,
    Grace,
    Paused {
        reason: Reason,
        category: Option<Category>,
        locals: Vec<LocalProfileId>,
    },
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Episode {
    pub id: u64,
    pub started_ms: u64,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ListWait {
    pub engine: u64,
    pub since_ms: u64,
}
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Outputs {
    pub gate_engine: Option<u64>,
    pub keys_withdrawn_controller: Option<u64>,
    pub status: Status,
    pub status_engine: Option<u64>,
    pub list_wait: Option<ListWait>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FollowUp {
    Nothing,
    Unlock,
    Repair,
}
pub fn list_follow_up(had_episode: bool, has_episode: bool, unlocked: bool) -> FollowUp {
    if !has_episode || !unlocked {
        FollowUp::Unlock
    } else if had_episode {
        FollowUp::Repair
    } else {
        FollowUp::Nothing
    }
}
/// Revalidate a queued list-follow-up before starting silent unlock. A newly
/// established pause owns recovery now; an old controller cannot withdraw its keys.
pub fn should_run_deferred_unlock(
    chosen_for: Option<u64>,
    current: Option<u64>,
    has_episode: bool,
) -> bool {
    chosen_for.is_some() && chosen_for == current && !has_episode
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidInput,
    TimeRegressed,
    Exhausted,
    Stale,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TimerKind {
    Status(u64),
    Repair(u64),
    List,
}
#[derive(Clone, Debug)]
pub struct Timer {
    at: u64,
    order: u64,
    kind: TimerKind,
    nonce: Arc<()>,
}
impl Timer {
    pub fn deadline_ms(&self) -> u64 {
        self.at
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AttemptKind {
    Repair(u64),
    Hint,
}
#[derive(Clone, Debug)]
pub struct Attempt {
    kind: AttemptKind,
    nonce: Arc<()>,
}
#[derive(Clone, Debug)]
pub enum Effect {
    Gate {
        engine: u64,
        closed: bool,
    },
    Keys {
        controller: u64,
        withdrawn: bool,
    },
    NotifyKeys {
        controller: u64,
    },
    PublishStatus {
        engine: u64,
        status: Status,
    },
    PublishListWait {
        engine: u64,
        since_ms: Option<u64>,
    },
    Resume {
        engine: u64,
    },
    RunRepair(Attempt),
    RefreshList,
    /// Re-read current prerequisites before another transition. Hosts cannot
    /// substitute this notification for a fresh Store input snapshot.
    Reconcile,
}
#[derive(Debug)]
struct Repair {
    episode: u64,
    delay: u64,
    running: Option<Arc<()>>,
    again: bool,
    wait: Option<Timer>,
}
#[derive(Debug, Default)]
pub struct Reconciler {
    clock: Option<u64>,
    episode: Option<Episode>,
    outputs: Outputs,
    last_episode: u64,
    timer_order: u64,
    status_timer: Option<Timer>,
    repair: Option<Repair>,
    list_delay: Option<u64>,
    list_timer: Option<Timer>,
    last_hint: Option<u64>,
    hint: Option<Arc<()>>,
}
impl Reconciler {
    pub fn episode(&self) -> Option<Episode> {
        self.episode
    }
    pub fn outputs(&self) -> &Outputs {
        &self.outputs
    }
    pub fn timers(&self) -> Vec<Timer> {
        let mut timers: Vec<_> = [
            self.status_timer.as_ref(),
            self.list_timer.as_ref(),
            self.repair.as_ref().and_then(|r| r.wait.as_ref()),
        ]
        .into_iter()
        .flatten()
        .cloned()
        .collect();
        timers.sort_by_key(|t| (t.at, t.order));
        timers
    }
    fn observe(&mut self, now: u64) -> Result<(), Error> {
        if self.clock.is_some_and(|old| now < old) {
            return Err(Error::TimeRegressed);
        }
        now.checked_add(MAX_REPAIR_MS).ok_or(Error::Exhausted)?;
        self.clock = Some(now);
        Ok(())
    }
    fn timer(&mut self, now: u64, delay: u64, kind: TimerKind) -> Result<Timer, Error> {
        self.timer_order = self.timer_order.checked_add(1).ok_or(Error::Exhausted)?;
        Ok(Timer {
            at: now.checked_add(delay).ok_or(Error::Exhausted)?,
            order: self.timer_order,
            kind,
            nonce: Arc::new(()),
        })
    }
    fn wait_repair(&mut self, now: u64, delay: u64) -> Result<(), Error> {
        if let Some(id) = self.repair.as_ref().map(|r| r.episode) {
            let timer = self.timer(now, delay, TimerKind::Repair(id))?;
            self.repair.as_mut().ok_or(Error::Stale)?.wait = Some(timer);
        }
        Ok(())
    }
    fn run_repair(
        &mut self,
        now: u64,
        can_run: bool,
        effects: &mut Vec<Effect>,
    ) -> Result<(), Error> {
        let Some(r) = self.repair.as_mut() else {
            return Ok(());
        };
        if r.running.is_some() {
            return Ok(());
        }
        r.wait = None;
        r.again = false;
        if !can_run {
            let delay = r.delay;
            effects.push(Effect::Reconcile);
            self.wait_repair(now, delay)?;
        } else {
            let nonce = Arc::new(());
            r.running = Some(nonce.clone());
            effects.push(Effect::RunRepair(Attempt {
                kind: AttemptKind::Repair(r.episode),
                nonce,
            }));
        }
        Ok(())
    }
    pub fn reconcile(
        &mut self,
        input: &Inputs,
        now: u64,
        can_run: bool,
    ) -> Result<Vec<Effect>, Error> {
        self.observe(now)?;
        let previous = self.episode;
        let current = if input.prerequisites
            && input.engine.is_some()
            && input.controller.is_some()
            && input.enumerated
            && input.pause.paused()
        {
            Some(match previous {
                Some(e) => e,
                None => Episode {
                    id: self.last_episode.checked_add(1).ok_or(Error::Exhausted)?,
                    started_ms: now,
                },
            })
        } else {
            None
        };
        let mut desired = Outputs::default();
        if let Some(engine) = input.engine {
            if !input.enumerated || current.is_some() {
                desired.gate_engine = Some(engine)
            }
            if let Some(episode) = current {
                desired.status_engine = Some(engine);
                if now - episode.started_ms < GRACE_MS {
                    desired.status = Status::Grace
                } else {
                    desired.keys_withdrawn_controller = input.controller;
                    desired.status = Status::Paused {
                        reason: input.pause.reason().ok_or(Error::InvalidInput)?,
                        category: input.category,
                        locals: input.pause.locals().to_vec(),
                    };
                }
            }
            if !input.enumerated {
                desired.list_wait = Some(
                    self.outputs
                        .list_wait
                        .filter(|w| w.engine == engine)
                        .unwrap_or(ListWait {
                            engine,
                            since_ms: now,
                        }),
                );
            }
        }
        // Commit the complete decision before returning any bridge effect.
        let old = std::mem::replace(&mut self.outputs, desired.clone());
        self.episode = current;
        let mut effects = Vec::new();
        if previous.map(|e| e.id) != current.map(|e| e.id) {
            self.status_timer = None;
            self.repair = None;
            if let Some(episode) = current {
                self.last_episode = episode.id;
                self.repair = Some(Repair {
                    episode: episode.id,
                    delay: FIRST_RETRY_MS,
                    running: None,
                    again: false,
                    wait: None,
                });
                self.run_repair(now, can_run, &mut effects)?;
            }
        }
        if let Some(episode) = current
            && desired.status == Status::Grace
            && self.status_timer.is_none()
        {
            self.status_timer = Some(self.timer(
                now,
                GRACE_MS - (now - episode.started_ms),
                TimerKind::Status(episode.id),
            )?);
        }
        if input.engine.is_none() || input.enumerated {
            self.list_delay = None;
            self.list_timer = None
        } else if self.list_timer.is_none() {
            let delay = self.list_delay.unwrap_or(FIRST_RETRY_MS);
            self.list_delay = Some((delay * 2).min(MAX_LIST_MS));
            self.list_timer = Some(self.timer(now, delay, TimerKind::List)?);
        }
        let mut resumed = None;
        if desired.gate_engine != old.gate_engine {
            if let Some(engine) = desired.gate_engine {
                effects.push(Effect::Gate {
                    engine,
                    closed: true,
                })
            } else if let Some(engine) = old.gate_engine.filter(|e| Some(*e) == input.engine) {
                effects.push(Effect::Gate {
                    engine,
                    closed: false,
                });
                resumed = Some(engine)
            }
        }
        if desired.keys_withdrawn_controller != old.keys_withdrawn_controller {
            if let Some(controller) = desired.keys_withdrawn_controller {
                effects.extend([
                    Effect::Keys {
                        controller,
                        withdrawn: true,
                    },
                    Effect::NotifyKeys { controller },
                ]);
            } else if let Some(controller) = old
                .keys_withdrawn_controller
                .filter(|c| Some(*c) == input.controller && !input.retiring_controller)
            {
                effects.extend([
                    Effect::Keys {
                        controller,
                        withdrawn: false,
                    },
                    Effect::NotifyKeys { controller },
                ]);
            }
        }
        if desired.status != old.status || desired.status_engine != old.status_engine {
            if let Some(engine) = desired.status_engine {
                effects.push(Effect::PublishStatus {
                    engine,
                    status: desired.status,
                })
            } else if let Some(engine) = old.status_engine.filter(|e| Some(*e) == input.engine) {
                effects.push(Effect::PublishStatus {
                    engine,
                    status: Status::None,
                })
            }
        }
        if desired.list_wait != old.list_wait {
            if let Some(wait) = desired.list_wait {
                effects.push(Effect::PublishListWait {
                    engine: wait.engine,
                    since_ms: Some(wait.since_ms),
                })
            } else if let Some(wait) = old.list_wait.filter(|w| Some(w.engine) == input.engine) {
                effects.push(Effect::PublishListWait {
                    engine: wait.engine,
                    since_ms: None,
                })
            }
        }
        if let Some(engine) = resumed {
            effects.push(Effect::Resume { engine })
        }
        Ok(effects)
    }
    pub fn kick(&mut self, now: u64, can_run: bool) -> Result<Vec<Effect>, Error> {
        self.observe(now)?;
        let mut effects = Vec::new();
        if let Some(r) = self.repair.as_mut() {
            r.delay = FIRST_RETRY_MS;
            if r.running.is_some() {
                r.again = true
            } else {
                self.run_repair(now, can_run, &mut effects)?
            }
        }
        Ok(effects)
    }
    pub fn hint(&mut self, now: u64, can_run: bool) -> Result<Vec<Effect>, Error> {
        self.observe(now)?;
        if self.episode.is_some()
            || self.outputs.gate_engine.is_some()
            || self.hint.is_some()
            || self
                .last_hint
                .is_some_and(|last| now - last < HINT_INTERVAL_MS)
            || !can_run
        {
            return Ok(Vec::new());
        }
        self.last_hint = Some(now);
        let nonce = Arc::new(());
        self.hint = Some(nonce.clone());
        Ok(vec![Effect::RunRepair(Attempt {
            kind: AttemptKind::Hint,
            nonce,
        })])
    }
    pub fn finish(
        &mut self,
        attempt: Attempt,
        now: u64,
        can_run: bool,
        category: Option<Category>,
    ) -> Result<Vec<Effect>, Error> {
        let matches = match attempt.kind {
            AttemptKind::Hint => self
                .hint
                .as_ref()
                .is_some_and(|n| Arc::ptr_eq(n, &attempt.nonce)),
            AttemptKind::Repair(id) => self.repair.as_ref().is_some_and(|r| {
                r.episode == id
                    && r.running
                        .as_ref()
                        .is_some_and(|n| Arc::ptr_eq(n, &attempt.nonce))
            }),
        };
        if !matches {
            return Err(Error::Stale);
        }
        self.observe(now)?;
        let mut effects = Vec::new();
        if attempt.kind == AttemptKind::Hint {
            self.hint = None;
            return Ok(effects);
        }
        let r = self.repair.as_mut().ok_or(Error::Stale)?;
        r.running = None;
        if r.again {
            self.run_repair(now, can_run, &mut effects)?
        } else {
            let delay = r.delay.min(if category == Some(Category::Offline) {
                MAX_OFFLINE_MS
            } else {
                MAX_REPAIR_MS
            });
            r.delay = (delay * 2).min(MAX_REPAIR_MS);
            self.wait_repair(now, delay)?;
        }
        Ok(effects)
    }
    pub fn check_timer(&self, timer: &Timer, now: u64) -> Result<(), Error> {
        let current = match timer.kind {
            TimerKind::Status(_) => self.status_timer.as_ref(),
            TimerKind::List => self.list_timer.as_ref(),
            TimerKind::Repair(_) => self.repair.as_ref().and_then(|r| r.wait.as_ref()),
        };
        if current.is_none_or(|t| !Arc::ptr_eq(&t.nonce, &timer.nonce)) {
            return Err(Error::Stale);
        }
        if now < timer.at {
            return Err(Error::InvalidInput);
        }
        Ok(())
    }
    pub fn fire(&mut self, timer: Timer, now: u64, can_run: bool) -> Result<Vec<Effect>, Error> {
        self.check_timer(&timer, now)?;
        self.observe(now)?;
        let mut effects = Vec::new();
        match timer.kind {
            TimerKind::Status(_) => {
                self.status_timer = None;
                effects.push(Effect::Reconcile)
            }
            TimerKind::List => {
                self.list_timer = None;
                effects.extend([Effect::RefreshList, Effect::Reconcile]);
            }
            TimerKind::Repair(_) => {
                self.repair.as_mut().ok_or(Error::Stale)?.wait = None;
                self.run_repair(now, can_run, &mut effects)?;
            }
        }
        Ok(effects)
    }
    pub fn retire(&mut self) {
        self.episode = None;
        self.outputs = Outputs::default();
        self.status_timer = None;
        self.repair = None;
        self.list_timer = None;
        self.list_delay = None;
        self.hint = None;
        self.last_hint = None;
    }
}

pub fn unlock_delay_ms(attempt: u64) -> u64 {
    (5u64 << attempt.min(4)).min(60) * 1000
}
