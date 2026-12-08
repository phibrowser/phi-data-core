//! Bounded, incremental parsing of the pinned Phi invalidation protocol.
//! Events request a fresh pull; they never carry durable entity or cursor data.
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_EVENT_BYTES: usize = 16 * 1024;
/// Transport adapters split larger reads at this boundary before calling feed.
pub const MAX_CHUNK_BYTES: usize = 64 * 1024;
pub const WATCHDOG_MS: u64 = 45_000;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Hint {
    pub namespace: String,
    pub data_types: Vec<i32>,
    pub source_client_id: String,
}
impl Hint {
    /// The Profile of the account that this hint is for: its namespace's
    /// segment after `chromium:`, unchanged, when that segment is a UUID as
    /// Foundation's `UUID(uuidString:)` reads one (36 characters, hyphens at
    /// 8, 13, 18 and 23, hexadecimal digits of either case). Every device of
    /// the account receives the hints of every namespace, and the account's
    /// other products sync under segments of their own (`chromium:folio`),
    /// as Phi's own data does (`chromium:phi`); such a hint names no Profile
    /// (Mac `8214b1dc`, reviewed at `3d5863f2`).
    pub fn profile(&self) -> Option<&str> {
        self.namespace
            .strip_prefix("chromium:")
            .filter(|segment| crate::ids::parse_uuid(segment).is_ok())
    }
    fn decode(payload: &str) -> Result<Self, Error> {
        let value: serde_json::Value =
            serde_json::from_str(payload).map_err(|_| Error::MalformedEvent)?;
        let namespace = value["namespace"].as_str().ok_or(Error::MalformedEvent)?;
        let suffix = namespace
            .strip_prefix("chromium:")
            .ok_or(Error::MalformedEvent)?;
        let source = value["source_client_id"]
            .as_str()
            .ok_or(Error::MalformedEvent)?;
        let types = value["data_types"]
            .as_array()
            .ok_or(Error::MalformedEvent)?;
        if suffix.is_empty()
            || suffix.len() > 64
            || !suffix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b))
            || source.len() > 256
            || types.is_empty()
            || types.len() > 64
        {
            return Err(Error::MalformedEvent);
        }
        let data_types = types
            .iter()
            .map(|value| {
                // Foundation's Int decoder also accepts integral JSON decimals and
                // exponents; booleans and fractional/out-of-range values fail.
                let number = value.as_f64().ok_or(Error::MalformedEvent)?;
                if !(1.0..=f64::from(i32::MAX)).contains(&number) || number.fract() != 0.0 {
                    return Err(Error::MalformedEvent);
                }
                Ok(number as i32)
            })
            .collect::<Result<Vec<_>, Error>>()?;
        Ok(Self {
            namespace: namespace.into(),
            data_types,
            source_client_id: source.into(),
        })
    }
}

/// The kind of an SSE `account` event: a notice about the account with no
/// other payload (sync-service `b93d1a2`, `internal/model/invalidation.go`).
/// A kind that is not known here is ignored, as an unknown event is.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountEvent {
    /// A device that is not set up asked to start sync over.
    ResetRequested,
    /// A request to start over ended (answered, withdrawn or executed).
    ResetResolved,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "type", content = "hint", rename_all = "lowercase")]
pub enum Event {
    Ready,
    Heartbeat,
    Invalidate(Hint),
    /// Read as the Mac client at `3d5863f2` reads it
    /// (`compatibility/sync-account-events.json`): its data must be an
    /// object with a string `kind`, or the event is malformed.
    Account(AccountEvent),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    MalformedEvent,
    OversizedEvent,
    OversizedChunk,
    Poisoned,
    InvalidResponse,
    WrongPhase,
    Watchdog,
}

#[derive(Debug)]
pub struct Parser {
    line: Vec<u8>,
    name: String,
    data: Vec<String>,
    bytes: usize,
    previous_cr: bool,
    first: bool,
    poisoned: bool,
}
impl Default for Parser {
    fn default() -> Self {
        Self {
            line: Vec::new(),
            name: String::new(),
            data: Vec::new(),
            bytes: 0,
            previous_cr: false,
            first: true,
            poisoned: false,
        }
    }
}
impl Parser {
    /// A failed chunk yields no prefix events. Errors permanently poison this
    /// parser: a new connection must start with an empty parser.
    pub fn feed(&mut self, input: &[u8]) -> Result<Vec<Event>, Error> {
        if self.poisoned {
            return Err(Error::Poisoned);
        }
        let result = self.feed_inner(input);
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }
    fn feed_inner(&mut self, input: &[u8]) -> Result<Vec<Event>, Error> {
        if input.len() > MAX_CHUNK_BYTES {
            return Err(Error::OversizedChunk);
        }
        let mut output = Vec::new();
        for &byte in input {
            if self.previous_cr {
                self.previous_cr = false;
                if byte == b'\n' {
                    continue;
                }
            }
            if byte == b'\n' || byte == b'\r' {
                if let Some(event) = self.finish_line()? {
                    output.push(event);
                }
                self.previous_cr = byte == b'\r';
            } else {
                if self.line.len() >= MAX_EVENT_BYTES {
                    return Err(Error::OversizedEvent);
                }
                self.line.push(byte);
            }
        }
        Ok(output)
    }
    fn finish_line(&mut self) -> Result<Option<Event>, Error> {
        let line = std::mem::take(&mut self.line);
        let raw = if std::mem::replace(&mut self.first, false) {
            line.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(&line)
        } else {
            &line
        };
        let text = std::str::from_utf8(raw).map_err(|_| Error::MalformedEvent)?;
        if text.is_empty() {
            let name = std::mem::take(&mut self.name);
            let data = std::mem::take(&mut self.data);
            self.bytes = 0;
            if data.is_empty() {
                return Ok(None);
            }
            let payload = data.join("\n");
            return Ok(match name.as_str() {
                "ready" => {
                    if !serde_json::from_str::<serde_json::Value>(&payload)
                        .is_ok_and(|v| v.is_object())
                    {
                        return Err(Error::MalformedEvent);
                    }
                    Some(Event::Ready)
                }
                "invalidate" => Some(Event::Invalidate(Hint::decode(&payload)?)),
                "account" => {
                    let value: serde_json::Value =
                        serde_json::from_str(&payload).map_err(|_| Error::MalformedEvent)?;
                    match value.get("kind").and_then(serde_json::Value::as_str) {
                        Some("reset_requested") => {
                            Some(Event::Account(AccountEvent::ResetRequested))
                        }
                        Some("reset_resolved") => Some(Event::Account(AccountEvent::ResetResolved)),
                        Some(_) if value.is_object() => None,
                        _ => return Err(Error::MalformedEvent),
                    }
                }
                _ => None,
            });
        }
        if text.starts_with(':') {
            return Ok(Some(Event::Heartbeat));
        }
        self.bytes += raw.len();
        if self.bytes > MAX_EVENT_BYTES {
            return Err(Error::OversizedEvent);
        }
        let (field, value) = text.split_once(':').unwrap_or((text, ""));
        let value = value.strip_prefix(' ').unwrap_or(value);
        match field {
            "event" => self.name = value.into(),
            "data" => self.data.push(value.into()),
            _ => (),
        }
        Ok(None)
    }
}

/// An active transport, distinct from reconnection policy. Before ready, even
/// continuous comments cannot extend the deadline measured from connection start.
#[derive(Debug)]
pub struct Connection {
    parser: Parser,
    started: u64,
    activity: u64,
    opened: bool,
    healthy: bool,
}
impl Connection {
    pub fn new(now: u64) -> Self {
        Self {
            parser: Parser::default(),
            started: now,
            activity: now,
            opened: false,
            healthy: false,
        }
    }
    pub fn healthy(&self) -> bool {
        self.healthy
    }
    pub fn deadline(&self) -> u64 {
        (if self.healthy {
            self.activity
        } else {
            self.started
        })
        .saturating_add(WATCHDOG_MS)
    }
    pub fn open(&mut self, status: u16, headers: &[super::http::Header<'_>]) -> Result<(), Error> {
        if self.opened {
            return Err(Error::WrongPhase);
        }
        let mut content_types = headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("Content-Type"));
        let content_type = content_types.next().map(|(_, v)| *v);
        if status != 200
            || content_types.next().is_some()
            || content_type.is_none_or(|v| {
                !v.split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .eq_ignore_ascii_case("text/event-stream")
            })
        {
            return Err(Error::InvalidResponse);
        }
        self.opened = true;
        Ok(())
    }
    pub fn feed(&mut self, now: u64, bytes: &[u8]) -> Result<Vec<Event>, Error> {
        if !self.opened {
            return Err(Error::WrongPhase);
        }
        if now >= self.deadline() {
            return Err(Error::Watchdog);
        }
        let events = self.parser.feed(bytes)?;
        let mut healthy = self.healthy;
        for event in &events {
            match event {
                Event::Ready => healthy = true,
                Event::Invalidate(_) if !healthy => return Err(Error::MalformedEvent),
                _ => (),
            }
        }
        self.healthy = healthy;
        if !bytes.is_empty() {
            self.activity = now;
        }
        Ok(events)
    }
}

#[derive(Debug, Default)]
pub struct Reconnect {
    failures: u8,
    not_before: u64,
}
impl Reconnect {
    pub fn deadline(&self) -> u64 {
        self.not_before
    }
    /// Foreground recovery starts a fresh connection generation without erasing
    /// a server cooldown already observed while disconnected.
    pub fn foreground(&mut self) {
        self.failures = 0;
    }
    pub fn disconnected(&mut self, now: u64, healthy: bool, retry_after: Option<u64>) {
        let mut bytes = u16::MAX.to_le_bytes();
        let jitter = if getrandom::fill(&mut bytes).is_ok() {
            u16::from_le_bytes(bytes)
        } else {
            u16::MAX
        };
        self.ended(now, healthy, retry_after, jitter);
    }
    /// Randomness affects timing only. The caller may safely use u16::MAX if
    /// its system random source fails; server cooldown always remains a floor.
    pub fn ended(&mut self, now: u64, healthy: bool, retry_after: Option<u64>, jitter: u16) {
        self.failures = if healthy {
            0
        } else {
            (self.failures + 1).min(6)
        };
        let ceiling = (1000u64 << self.failures).min(60_000);
        let delay = ceiling * 4 / 5 + ceiling / 5 * u64::from(jitter) / u64::from(u16::MAX);
        self.not_before = now.saturating_add(delay.max(retry_after.unwrap_or(0)));
    }
}

/// Coalesces routing hints while work is stalled. Overflow becomes a catch-up
/// instead of dropping a namespace or growing without a bound.
#[derive(Debug, Default)]
pub struct Pending {
    catch_up: bool,
    hints: BTreeMap<String, Hint>,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Demand {
    CatchUp,
    Changes(Vec<Hint>),
}
impl Pending {
    pub fn catch_up(&mut self) {
        self.catch_up = true;
        self.hints.clear();
    }
    pub fn insert(&mut self, hint: Hint) {
        if self.catch_up {
            return;
        }
        if let Some(old) = self.hints.get_mut(&hint.namespace) {
            let types: BTreeSet<_> = old
                .data_types
                .iter()
                .chain(&hint.data_types)
                .copied()
                .collect();
            if types.len() > 64 {
                self.catch_up();
            } else {
                old.data_types = types.into_iter().collect();
                if old.source_client_id != hint.source_client_id {
                    old.source_client_id.clear();
                }
            }
        } else if self.hints.len() < 128 {
            self.hints.insert(hint.namespace.clone(), hint);
        } else {
            self.catch_up();
        }
    }
    pub fn take(&mut self) -> Option<Demand> {
        if std::mem::take(&mut self.catch_up) {
            Some(Demand::CatchUp)
        } else if self.hints.is_empty() {
            None
        } else {
            Some(Demand::Changes(
                std::mem::take(&mut self.hints).into_values().collect(),
            ))
        }
    }
}
