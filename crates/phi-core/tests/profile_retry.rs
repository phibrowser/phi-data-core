use phi_core::{
    ids::{LocalProfileId, ProfileUuid},
    sync::profile_pause::*,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
fn local(s: &str) -> LocalProfileId {
    LocalProfileId::new(s.into()).unwrap()
}
fn remote(s: &str) -> ProfileUuid {
    ProfileUuid::new(s.into()).unwrap()
}
fn category(s: &str) -> Option<Category> {
    match s {
        "offline" => Some(Category::Offline),
        "signInExpired" => Some(Category::SignInExpired),
        "serverError" => Some(Category::ServerError),
        "other" => Some(Category::Other),
        _ => None,
    }
}
fn category_name(c: Option<Category>) -> Option<&'static str> {
    c.map(|c| match c {
        Category::Offline => "offline",
        Category::SignInExpired => "signInExpired",
        Category::ServerError => "serverError",
        Category::Other => "other",
    })
}
fn reason_name(r: Reason) -> &'static str {
    match r {
        Reason::Registering => "registering",
        Reason::Retrying => "retrying",
        Reason::NeedsAttention => "needsAttention",
    }
}
struct Fixture {
    core: Reconciler,
    now: u64,
    engine: Option<u64>,
    controller: Option<u64>,
    generation: u64,
    unlocked: bool,
    retired: bool,
    retiring: bool,
    reset: bool,
    blocked: bool,
    enumerated: bool,
    list_success: bool,
    locals: Vec<LocalProfileId>,
    mappings: BTreeMap<LocalProfileId, ProfileUuid>,
    known: BTreeSet<LocalProfileId>,
    creating: BTreeSet<LocalProfileId>,
    result: Option<PassResult>,
    category: Option<Category>,
    passes: Vec<u64>,
    pending: VecDeque<Attempt>,
    list_reads: usize,
    resumes: usize,
    effects: Vec<String>,
    followups: Vec<&'static str>,
    unlocks: usize,
    withdrawn: bool,
}
impl Fixture {
    fn new() -> Self {
        Self {
            core: Reconciler::default(),
            now: 0,
            engine: Some(1),
            controller: Some(2),
            generation: 2,
            unlocked: true,
            retired: false,
            retiring: false,
            reset: false,
            blocked: false,
            enumerated: true,
            list_success: false,
            locals: vec![local("Default")],
            mappings: BTreeMap::from([(local("Default"), remote("u-default"))]),
            known: BTreeSet::new(),
            creating: BTreeSet::new(),
            result: None,
            category: None,
            passes: Vec::new(),
            pending: VecDeque::new(),
            list_reads: 0,
            resumes: 0,
            effects: Vec::new(),
            followups: Vec::new(),
            unlocks: 0,
            withdrawn: false,
        }
    }
    fn can_run(&self) -> bool {
        !self.reset && !self.blocked
    }
    fn input(&self) -> Inputs {
        let prerequisites = self.engine.is_some()
            && self.controller.is_some()
            && self.unlocked
            && !self.retired
            && !self.reset;
        Inputs {
            engine: self.engine,
            controller: self.controller,
            prerequisites,
            enumerated: self.enumerated,
            pause: if prerequisites && self.enumerated {
                Pause::evaluate(
                    &self.locals,
                    &self.mappings,
                    &self.known,
                    &self.creating,
                    self.result,
                )
                .unwrap()
            } else {
                Pause::default()
            },
            category: self.category,
            unlocked: self.unlocked,
            retiring_controller: self.retiring,
        }
    }
    fn reconcile(&mut self) {
        let effects = self
            .core
            .reconcile(&self.input(), self.now, self.can_run())
            .unwrap();
        self.apply(effects)
    }
    fn apply(&mut self, effects: Vec<Effect>) {
        for e in effects {
            match e {
                Effect::Gate { closed, .. } => self.effects.push(format!("gate {closed}")),
                Effect::Keys { withdrawn, .. } => {
                    self.withdrawn = withdrawn;
                    self.effects.push(format!("keys {withdrawn}"));
                }
                Effect::NotifyKeys { .. } => {
                    assert_eq!(
                        self.core.outputs().keys_withdrawn_controller.is_some(),
                        self.withdrawn
                    );
                    self.effects.push("notify".into());
                }
                Effect::PublishStatus { .. } => self.effects.push("status".into()),
                Effect::PublishListWait { .. } => self.effects.push("list wait".into()),
                Effect::Resume { .. } => {
                    self.resumes += 1;
                    self.effects.push("resume".into());
                }
                Effect::RunRepair(a) => {
                    self.pending.push_back(a);
                    self.passes.push(self.now);
                    self.effects.push("pass".into());
                }
                Effect::RefreshList => {
                    self.list_reads += 1;
                    if self.list_success {
                        self.enumerated = true;
                        self.reconcile()
                    }
                }
                Effect::Reconcile => self.reconcile(),
            }
        }
    }
    fn advance(&mut self, to: u64) {
        while let Some(t) = self
            .core
            .timers()
            .into_iter()
            .find(|t| t.deadline_ms() <= to)
        {
            self.now = self.now.max(t.deadline_ms());
            let e = self.core.fire(t, self.now, self.can_run()).unwrap();
            self.apply(e);
        }
        self.now = to;
    }
    fn step(&mut self, s: &Value) {
        let id = local(s["id"].as_str().unwrap_or("Work"));
        let on = s["on"].as_bool().unwrap_or(false);
        match s["event"].as_str().unwrap() {
            "reconcile" => self.reconcile(),
            "advance" => self.advance(s["ms"].as_u64().unwrap()),
            "add" => self.locals.push(id),
            "map" => {
                self.mappings
                    .insert(id.clone(), remote(&format!("u-{}", id.as_str())));
                self.known.remove(&id);
            }
            "known" => {
                self.known.insert(id);
            }
            "creating" => {
                self.creating = if on {
                    BTreeSet::from([id])
                } else {
                    BTreeSet::new()
                }
            }
            "finish" => {
                let a = self.pending.pop_front().expect("native pass");
                match self.core.finish(a, self.now, self.can_run(), self.category) {
                    Ok(e) => self.apply(e),
                    Err(Error::Stale) => {}
                    Err(e) => panic!("{e:?}"),
                }
            }
            "kick" => {
                let e = self.core.kick(self.now, self.can_run()).unwrap();
                self.apply(e)
            }
            "hint" => {
                let e = self.core.hint(self.now, self.can_run()).unwrap();
                self.apply(e)
            }
            "category" => self.category = category(s["value"].as_str().unwrap_or("")),
            "result" => {
                self.result = match s["value"].as_str() {
                    Some("heldTransient") => Some(PassResult::Transient),
                    Some("definitiveFailure") => Some(PassResult::Definitive),
                    Some("measured") => Some(PassResult::Measured),
                    _ => None,
                }
            }
            "enumerated" => self.enumerated = on,
            "list_success" => self.list_success = on,
            "blocked" => self.blocked = on,
            "reset" => self.reset = on,
            "unlocked" => self.unlocked = on,
            "list_published" => {
                self.enumerated = true;
                let before = self.core.episode().is_some();
                self.reconcile();
                let choice = list_follow_up(before, self.core.episode().is_some(), self.unlocked);
                self.followups.push(match choice {
                    FollowUp::Nothing => "nothing",
                    FollowUp::Unlock => "silentUnlockAndResolve",
                    FollowUp::Repair => "repairPass",
                });
                match choice {
                    FollowUp::Repair => {
                        let e = self.core.kick(self.now, self.can_run()).unwrap();
                        self.apply(e)
                    }
                    FollowUp::Unlock => self.unlocks += 1,
                    _ => {}
                }
            }
            "engine" => {
                self.generation += 1;
                self.engine = on.then_some(self.generation)
            }
            "controller" => {
                self.generation += 1;
                self.controller = on.then_some(self.generation);
                self.withdrawn = false
            }
            "retiring" => {
                self.retiring = true;
                self.retired = true
            }
            x => panic!("unhandled reference event {x}"),
        }
    }
    fn snapshot(&self) -> Value {
        let a = self.core.outputs();
        let status = match &a.status {
            Status::None => json!({"kind":"none"}),
            Status::Grace => json!({"kind":"grace"}),
            Status::Paused {
                reason,
                category,
                locals,
            } => {
                json!({"kind":"paused","reason":reason_name(*reason),"category":category_name(*category),"locals":locals.iter().map(LocalProfileId::as_str).collect::<Vec<_>>()})
            }
        };
        json!({"at_ms":self.now,"episode":self.core.episode().map(|e|json!({"id":e.id,"at_ms":e.started_ms})),"gate":a.gate_engine.is_some(),"keys_withdrawn":a.keys_withdrawn_controller.is_some(),"status":status,"list_wait_ms":a.list_wait.map(|w|w.since_ms),"passes_ms":self.passes,"pending_passes":self.pending.len(),"list_reads":self.list_reads,"armed_ms":self.core.timers().iter().map(Timer::deadline_ms).collect::<Vec<_>>(),"resumes":self.resumes,"effects":self.effects,"follow_ups":self.followups,"scheduled_unlocks":self.unlocks})
    }
}

#[test]
fn native_episode_retry_and_bridge_effect_traces_match_at_every_event() {
    let reference: Value =
        serde_json::from_str(include_str!("../../../compatibility/profile-retry.json")).unwrap();
    for case in reference["cases"].as_array().unwrap() {
        let mut f = Fixture::new();
        for (n, (step, expected)) in case["steps"]
            .as_array()
            .unwrap()
            .iter()
            .zip(case["observations"].as_array().unwrap())
            .enumerate()
        {
            f.step(step);
            assert_eq!(f.snapshot(), *expected, "{} step {n}: {step}", case["name"]);
        }
    }
    for case in reference["unlock"].as_array().unwrap() {
        assert_eq!(
            unlock_delay_ms(case["attempt"].as_u64().unwrap()),
            case["delay_ms"].as_u64().unwrap()
        );
    }
}

#[test]
fn foreign_and_retired_callbacks_cannot_advance_time_or_consume_a_current_timer_or_pass() {
    let mut first = Fixture::new();
    first.locals.push(local("Work"));
    first.reconcile();
    let old = first.pending.pop_front().unwrap();
    let timer = first.core.timers().remove(0);
    let mut second = Fixture::new();
    second.locals.push(local("Work"));
    second.reconcile();
    assert!(matches!(
        second.core.finish(old.clone(), u64::MAX, true, None),
        Err(Error::Stale)
    ));
    assert!(matches!(
        second.core.fire(timer, u64::MAX, true),
        Err(Error::Stale)
    ));
    let current = second.pending.pop_front().unwrap();
    second.core.finish(current, 0, true, None).unwrap();
    first.core.retire();
    assert!(matches!(
        first.core.finish(old, u64::MAX, true, None),
        Err(Error::Stale)
    ));
    first.reconcile();
    assert_eq!(first.core.episode().unwrap().id, 2);
}

#[test]
fn early_or_invalid_time_never_consumes_the_due_native_list_retry() {
    let mut f = Fixture::new();
    f.enumerated = false;
    f.reconcile();
    let t = f.core.timers().remove(0);
    assert!(matches!(
        f.core.fire(t.clone(), 4999, true),
        Err(Error::InvalidInput)
    ));
    assert!(matches!(
        f.core.fire(t.clone(), u64::MAX, true),
        Err(Error::Exhausted)
    ));
    let e = f.core.fire(t.clone(), 5000, true).unwrap();
    f.now = 5000;
    f.apply(e);
    assert_eq!(f.list_reads, 1);
    assert!(matches!(f.core.fire(t, 5000, true), Err(Error::Stale)));
    assert!(matches!(f.core.kick(4999, true), Err(Error::TimeRegressed)));
    assert_eq!(f.core.timers()[0].deadline_ms(), 15000);
}

#[test]
fn queued_unlock_does_not_run_after_a_new_pause_or_controller_replacement() {
    // Pinned coordinator's shouldRunDeferredSilentUnlock contract: delivery
    // checks current identity/episode again rather than replaying the old choice.
    let mut f = Fixture::new();
    let chosen = f.controller;
    assert!(should_run_deferred_unlock(chosen, f.controller, false));
    f.locals.push(local("Work"));
    f.reconcile();
    assert!(!should_run_deferred_unlock(
        chosen,
        f.controller,
        f.core.episode().is_some()
    ));
    f.mappings.insert(local("Work"), remote("work"));
    f.reconcile();
    assert!(should_run_deferred_unlock(
        chosen,
        f.controller,
        f.core.episode().is_some()
    ));
    assert!(!should_run_deferred_unlock(chosen, Some(3), false));
    assert!(!should_run_deferred_unlock(None, None, false));
    assert!(!should_run_deferred_unlock(chosen, None, false));
}
