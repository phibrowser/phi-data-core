use phi_core::sync::unlock_retry::{Attempt, Effect, Error, Model, Outcome};
use serde_json::{Value, json};
use std::collections::VecDeque;

struct Driver {
    model: Model,
    now: u64,
    held: bool,
    cached: bool,
    known: bool,
    reads: Vec<u64>,
    resolves: Vec<u64>,
    inflight: Option<Attempt>,
    clears: u64,
    notifications: u64,
}
impl Driver {
    fn effects(&mut self, effects: Vec<Effect>) {
        let mut queue = VecDeque::from(effects);
        while let Some(effect) = queue.pop_front() {
            match effect {
                Effect::Unlock(attempt) => {
                    assert!(self.inflight.is_none());
                    self.reads.push(self.now);
                    self.inflight = Some(attempt);
                }
                Effect::Resolve(attempt) => {
                    self.resolves.push(self.now);
                    // The native reference's mapping port completes immediately.
                    queue.extend(self.model.resolved(attempt, self.now).unwrap());
                }
                Effect::Clear { forget_absence } => {
                    self.clears += 1;
                    self.notifications += u64::from(self.cached);
                    self.cached = false;
                    if forget_absence {
                        self.known = false;
                    }
                }
            }
        }
    }
    fn step(&mut self, step: &Value) {
        let effects = match step["event"].as_str().unwrap() {
            "request" => self.model.request(self.now),
            "kick" => self.model.kick(self.held, self.now),
            "finish" => {
                let result = match step["value"].as_str().unwrap() {
                    "unlocked" => {
                        self.held = true;
                        Outcome::Unlocked
                    }
                    "needsJoin" => Outcome::NeedsJoin,
                    "notSignedIn" => Outcome::NotSignedIn,
                    "failure" => Outcome::Failure,
                    other => panic!("{other}"),
                };
                self.model
                    .finish(self.inflight.take().unwrap(), result, self.held, self.now)
            }
            "advance" => {
                self.now = step["ms"].as_u64().unwrap();
                match self.model.timer().filter(|t| t.deadline_ms() <= self.now) {
                    Some(timer) => self.model.fire(timer, self.now),
                    None => Ok(vec![]),
                }
            }
            "held" => {
                self.held = step["on"].as_bool().unwrap();
                Ok(vec![])
            }
            "cached" => {
                self.cached = step["on"].as_bool().unwrap();
                Ok(vec![])
            }
            "retire" => Ok(self.model.retire()),
            other => panic!("{other}"),
        };
        match effects {
            Ok(effects) => self.effects(effects),
            Err(Error::Stale) if self.model.retired() => {}
            Err(error) => panic!("{error:?} for {step}"),
        }
    }
    fn snapshot(&self) -> Value {
        json!({"at_ms":self.now,"reads_ms":self.reads,"resolves_ms":self.resolves,
            "in_flight":self.inflight.is_some(),"pending":self.model.pending(),
            "running":self.model.running(),"retry":self.model.timer().is_some(),
            "attempt":self.model.retry_attempt(),"armed_ms":self.model.timer().map(|t|vec![t.deadline_ms()]).unwrap_or_default(),
            "held":self.held,"cached":self.cached,"known":if self.known {vec!["Work"]} else {vec![]},
            "notifications":self.notifications,"clears":self.clears,"retired":self.model.retired()})
    }
}

#[test]
fn every_native_unlock_schedule_matches_requests_retries_and_key_withdrawal() {
    let fixture: Value =
        serde_json::from_str(include_str!("../../../compatibility/unlock-retry.json")).unwrap();
    assert_eq!(fixture["cases"].as_array().unwrap().len(), 17);
    for case in fixture["cases"].as_array().unwrap() {
        let mut d = Driver {
            model: Model::default(),
            now: 0,
            held: case["held"].as_bool().unwrap(),
            cached: case["cached"].as_bool().unwrap(),
            known: true,
            reads: vec![],
            resolves: vec![],
            inflight: None,
            clears: 0,
            notifications: 0,
        };
        for (step, expected) in case["steps"]
            .as_array()
            .unwrap()
            .iter()
            .zip(case["observations"].as_array().unwrap())
        {
            d.step(step);
            let mut expected = expected.clone();
            // Swift's cancelled Task object may still await an abandoned port.
            // Core retires its capability immediately; that physical task is not
            // current work. The fixture retains the original observation.
            if d.model.retired() {
                expected["running"] = json!(false);
            }
            assert_eq!(d.snapshot(), expected, "{} at {step}", case["name"]);
        }
    }
}

fn attempt(model: &mut Model, now: u64) -> Attempt {
    let mut effects = model.request(now).unwrap();
    let Effect::Unlock(a) = effects.remove(0) else {
        panic!("unlock")
    };
    a
}
#[test]
fn old_callbacks_and_early_timers_cannot_consume_current_unlock_or_poison_its_clock() {
    let mut a = Model::default();
    let old = attempt(&mut a, 0);
    let mut b = Model::default();
    let current = attempt(&mut b, 0);
    assert!(matches!(
        b.finish(old.clone(), Outcome::Failure, false, u64::MAX),
        Err(Error::Stale)
    ));
    b.finish(current, Outcome::Failure, false, 0).unwrap();
    let timer = b.timer().unwrap();
    assert_eq!(timer.deadline_ms(), 5000);
    assert!(matches!(b.fire(timer.clone(), 4999), Err(Error::Early)));
    assert!(matches!(
        b.fire(timer.clone(), u64::MAX),
        Err(Error::Exhausted)
    ));
    let mut effects = b.fire(timer.clone(), 5000).unwrap();
    let Effect::Unlock(next) = effects.remove(0) else {
        panic!("unlock")
    };
    assert!(matches!(b.fire(timer, u64::MAX), Err(Error::Stale)));
    assert!(matches!(
        b.finish(next.clone(), Outcome::Failure, false, 4999),
        Err(Error::TimeRegressed)
    ));
    b.finish(next, Outcome::Failure, false, 5000).unwrap();
    assert_eq!(b.timer().unwrap().deadline_ms(), 15000);
    a.retire();
    assert!(matches!(
        a.finish(old, Outcome::Unlocked, true, u64::MAX),
        Err(Error::Stale)
    ));
}

#[test]
fn mapping_resolution_is_an_actual_completion_barrier_for_coalesced_unlock_requests() {
    let mut model = Model::default();
    let a = attempt(&mut model, 0);
    model.request(0).unwrap();
    let mut effects = model.finish(a.clone(), Outcome::Unlocked, true, 0).unwrap();
    let Effect::Resolve(resolve) = effects.remove(0) else {
        panic!("resolve")
    };
    assert!(effects.is_empty());
    assert!(model.running());
    assert!(model.request(1).unwrap().is_empty());
    assert!(matches!(
        model.finish(a, Outcome::NotSignedIn, false, u64::MAX),
        Err(Error::Stale)
    ));
    assert!(matches!(
        model.resolved(resolve.clone(), 0),
        Err(Error::TimeRegressed)
    ));
    let mut effects = model.resolved(resolve.clone(), 1).unwrap();
    assert!(matches!(effects.remove(0), Effect::Unlock(_)));
    assert!(matches!(
        model.resolved(resolve, u64::MAX),
        Err(Error::Stale)
    ));
}
