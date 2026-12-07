//! Runtime Profile discovery policy. Registry/name evidence is not permission
//! to install a mapping: the Store must bind each read, comparison and effect
//! to current authorization, drained live entities and durable receipts.
use crate::{
    ids::{LocalProfileId, ProfileUuid},
    pairing::{
        InputError, check_size, identities,
        profiles::{Local, Remote},
        registry::MAX_PROFILES,
    },
    text::source_order,
};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::Arc,
};

pub const CLAIM_LIMIT: usize = 3;
pub const READ_WIDTH: usize = 3;
pub const SCAN_MILLIS: u64 = 10_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidSnapshot,
    TooLarge,
    AmbiguousIdentity,
    Stale,
    ClockRegressed,
    InvalidEvidence,
}
impl From<InputError> for Error {
    fn from(error: InputError) -> Self {
        match error {
            InputError::TooLarge => Self::TooLarge,
            InputError::AmbiguousIdentity => Self::AmbiguousIdentity,
        }
    }
}

/// Assignable native order is significant. Mappings also include deleted locals.
/// Pending entries must come from verified native creation receipts in the Store.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Locals {
    pub assignable: Vec<Local>,
    pub mappings: BTreeMap<LocalProfileId, ProfileUuid>,
    pub pending: BTreeMap<ProfileUuid, LocalProfileId>,
}
impl Locals {
    pub fn validate(&self) -> Result<(), Error> {
        if self
            .assignable
            .len()
            .max(self.mappings.len())
            .max(self.pending.len())
            > MAX_PROFILES
        {
            return Err(Error::TooLarge);
        }
        if self.assignable.iter().filter(|l| l.is_default).count() > 1
            || self
                .assignable
                .iter()
                .map(|l| &l.id)
                .collect::<BTreeSet<_>>()
                .len()
                != self.assignable.len()
            || self.mappings.values().collect::<BTreeSet<_>>().len() != self.mappings.len()
            || self.pending.values().collect::<BTreeSet<_>>().len() != self.pending.len()
        {
            return Err(Error::InvalidSnapshot);
        }
        check_size(
            self.assignable
                .iter()
                .flat_map(|l| [l.id.as_str(), l.name.as_str()])
                .chain(
                    self.mappings
                        .iter()
                        .flat_map(|(l, r)| [l.as_str(), r.as_str()]),
                )
                .chain(
                    self.pending
                        .iter()
                        .flat_map(|(r, l)| [r.as_str(), l.as_str()]),
                ),
        )?;
        identities(
            self.assignable
                .iter()
                .map(|l| l.id.as_str())
                .chain(self.mappings.keys().map(LocalProfileId::as_str))
                .chain(self.pending.values().map(LocalProfileId::as_str)),
        )?;
        identities(
            self.mappings
                .values()
                .chain(self.pending.keys())
                .map(ProfileUuid::as_str),
        )?;
        Ok(())
    }
    fn default_free(&self, registry: &BTreeSet<ProfileUuid>) -> bool {
        self.assignable
            .iter()
            .any(|l| l.is_default && !self.taken(&l.id, registry))
    }
    fn taken(&self, local: &LocalProfileId, registry: &BTreeSet<ProfileUuid>) -> bool {
        self.mappings
            .get(local)
            .is_some_and(|id| registry.contains(id))
    }
}

#[derive(Debug)]
pub struct Read {
    nonce: Arc<()>,
    profile: ProfileUuid,
}
impl Read {
    pub fn profile(&self) -> &ProfileUuid {
        &self.profile
    }
}

#[derive(Debug)]
pub struct Candidate {
    nonce: Arc<()>,
    remote: Remote,
    name: String,
    default_closed: bool,
}
impl Candidate {
    pub fn remote(&self) -> &Remote {
        &self.remote
    }
    pub fn name(&self) -> &str {
        &self.name
    }
}

/// A frozen native string-comparison query, not a host-supplied choice. As in
/// pairing name availability, the host supplies only the platform primitive;
/// Rust applies ownership, pending-reuse and Default rules in native row order.
#[derive(Debug)]
pub struct Comparison {
    nonce: Arc<()>,
    locals: Locals,
    name: String,
}
impl Comparison {
    pub fn locals(&self) -> &[Local] {
        &self.locals.assignable
    }
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn revalidate(&self, current: &Locals) -> Result<(), Error> {
        if &self.locals != current {
            return Err(Error::Stale);
        }
        Ok(())
    }
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Target {
    Adopt {
        local: LocalProfileId,
        is_default: bool,
    },
    ReuseCreated(LocalProfileId),
    Create,
}
#[derive(Debug)]
pub enum Work {
    Read(Read),
    Compare(Candidate),
    /// Some is the bounded scan deadline. None waits for a claim or a single
    /// streamed read; the Store owns that read's transport timeout.
    Wait(Option<u64>),
    Done,
}

pub struct Discovery {
    nonce: Arc<()>,
    registry: BTreeSet<ProfileUuid>,
    names: BTreeMap<ProfileUuid, String>,
    missing: Vec<ProfileUuid>,
    next: usize,
    inflight: BTreeSet<ProfileUuid>,
    readable: BTreeMap<ProfileUuid, Remote>,
    candidates: VecDeque<Remote>,
    scan: bool,
    scan_done: bool,
    incomplete: bool,
    default_closed: bool,
    deadline: u64,
    now: u64,
    active: Option<Arc<()>>,
    attempts: usize,
    retained_bytes: usize,
}
impl Discovery {
    /// Call only with a fresh complete registry and drained live Profile view.
    /// Empty success is distinct from a failed list; failure never constructs it.
    pub fn new(
        registry: Vec<ProfileUuid>,
        names: BTreeMap<ProfileUuid, String>,
        locals: &Locals,
        now: u64,
    ) -> Result<Self, Error> {
        locals.validate()?;
        if registry.len().max(names.len()) > MAX_PROFILES {
            return Err(Error::TooLarge);
        }
        check_size(
            registry
                .iter()
                .map(ProfileUuid::as_str)
                .chain(names.iter().flat_map(|(r, n)| [r.as_str(), n.as_str()])),
        )?;
        identities(
            registry
                .iter()
                .chain(names.keys())
                .chain(locals.mappings.values())
                .chain(locals.pending.keys())
                .map(ProfileUuid::as_str),
        )?;
        let count = registry.len();
        let registry: BTreeSet<_> = registry.into_iter().collect();
        if registry.len() != count {
            return Err(Error::InvalidSnapshot);
        }
        let mapped: BTreeSet<_> = locals.mappings.values().collect();
        let mut missing: Vec<_> = registry
            .iter()
            .filter(|r| !mapped.contains(r) && names.contains_key(r))
            .cloned()
            .collect();
        missing.sort_by(|a, b| source_order(a.as_str(), b.as_str()));
        let scan = locals.default_free(&registry);
        Ok(Self {
            nonce: Arc::new(()),
            registry,
            names,
            missing,
            next: 0,
            inflight: BTreeSet::new(),
            readable: BTreeMap::new(),
            candidates: VecDeque::new(),
            scan,
            scan_done: !scan,
            incomplete: false,
            default_closed: false,
            deadline: now.saturating_add(SCAN_MILLIS),
            now,
            active: None,
            attempts: 0,
            retained_bytes: 0,
        })
    }
    fn clock(&mut self, now: u64) -> Result<(), Error> {
        if now < self.now {
            return Err(Error::ClockRegressed);
        }
        self.now = now;
        Ok(())
    }
    fn finish_scan(&mut self) {
        self.scan_done = true;
        self.default_closed =
            self.incomplete || self.readable.values().any(|r| r.is_default == Some(true));
        let mut candidates: Vec<_> = std::mem::take(&mut self.readable).into_values().collect();
        candidates.sort_by(|a, b| {
            (b.is_default == Some(true))
                .cmp(&(a.is_default == Some(true)))
                .then_with(|| source_order(a.id.as_str(), b.id.as_str()))
        });
        self.candidates = candidates.into();
    }
    fn expire(&mut self) {
        if self.scan && !self.scan_done && self.now >= self.deadline {
            self.incomplete = true;
            self.next = self.missing.len();
            self.inflight.clear();
            self.finish_scan();
        }
    }
    pub fn next(&mut self, now: u64) -> Result<Work, Error> {
        self.clock(now)?;
        self.expire();
        if self.active.is_some() {
            return Ok(Work::Wait(None));
        }
        if self.attempts == CLAIM_LIMIT {
            return Ok(Work::Done);
        }
        if self.scan
            && !self.scan_done
            && self.next == self.missing.len()
            && self.inflight.is_empty()
        {
            self.finish_scan()
        }
        if let Some(remote) = self.candidates.pop_front() {
            self.attempts += 1;
            let nonce = Arc::new(());
            self.active = Some(nonce.clone());
            let name = self
                .names
                .get(&remote.id)
                .filter(|s| !s.is_empty())
                .cloned()
                .or_else(|| remote.name.clone())
                .ok_or(Error::InvalidEvidence)?;
            return Ok(Work::Compare(Candidate {
                nonce,
                remote,
                name,
                default_closed: self.default_closed,
            }));
        }
        let width = if self.scan { READ_WIDTH } else { 1 };
        if self.next < self.missing.len() && self.inflight.len() < width {
            let profile = self.missing[self.next].clone();
            self.next += 1;
            self.inflight.insert(profile.clone());
            return Ok(Work::Read(Read {
                nonce: self.nonce.clone(),
                profile,
            }));
        }
        if self.inflight.is_empty() {
            Ok(Work::Done)
        } else {
            Ok(Work::Wait(self.scan.then_some(self.deadline)))
        }
    }
    /// Check before interpreting HTTP status, decrypting or applying any other
    /// response effect. An expired callback must not revoke current authority.
    pub fn check_read(&mut self, read: &Read, now: u64) -> Result<(), Error> {
        if !Arc::ptr_eq(&read.nonce, &self.nonce) || !self.inflight.contains(&read.profile) {
            return Err(Error::Stale);
        }
        self.clock(now)?;
        self.expire();
        if !self.inflight.contains(&read.profile) {
            return Err(Error::Stale);
        }
        Ok(())
    }
    /// None is a failed read; Some with no name is a known unreadable envelope.
    /// Validate the authenticated envelope's requested identity before calling.
    pub fn finish_read(
        &mut self,
        read: Read,
        now: u64,
        result: Option<Remote>,
    ) -> Result<(), Error> {
        self.check_read(&read, now)?;
        self.inflight.remove(&read.profile);
        match result {
            Some(remote) => {
                if remote.id != read.profile {
                    self.incomplete = true;
                    return Err(Error::InvalidEvidence);
                }
                if let Some(name) = &remote.name {
                    self.retained_bytes = self
                        .retained_bytes
                        .saturating_add(name.len())
                        .saturating_add(8);
                    if self.retained_bytes > crate::wire::MAX_MESSAGE_BYTES {
                        self.incomplete = true;
                        return Err(Error::TooLarge);
                    }
                    if self.scan {
                        self.readable.insert(remote.id.clone(), remote);
                    } else {
                        self.candidates.push_back(remote);
                    }
                }
            }
            None => self.incomplete = true,
        }
        if self.scan
            && !self.scan_done
            && self.next == self.missing.len()
            && self.inflight.is_empty()
        {
            self.finish_scan()
        }
        Ok(())
    }
    fn candidate(&self, candidate: &Candidate) -> Result<(), Error> {
        if !self
            .active
            .as_ref()
            .is_some_and(|n| Arc::ptr_eq(n, &candidate.nonce))
        {
            return Err(Error::Stale);
        }
        Ok(())
    }
    pub fn comparisons(&self, candidate: &Candidate, locals: Locals) -> Result<Comparison, Error> {
        self.candidate(candidate)?;
        locals.validate()?;
        identities(
            self.registry
                .iter()
                .chain(locals.mappings.values())
                .chain(locals.pending.keys())
                .map(ProfileUuid::as_str),
        )?;
        // Another owner already claimed the remote: restart with fresh evidence.
        if locals
            .mappings
            .values()
            .any(|id| id == &candidate.remote.id)
        {
            return Err(Error::Stale);
        }
        Ok(Comparison {
            nonce: candidate.nonce.clone(),
            locals,
            name: candidate.name.clone(),
        })
    }
    pub fn select(
        &self,
        candidate: &Candidate,
        comparison: &Comparison,
        same_name: &[bool],
    ) -> Result<Target, Error> {
        self.candidate(candidate)?;
        if !Arc::ptr_eq(&candidate.nonce, &comparison.nonce) {
            return Err(Error::Stale);
        }
        let locals = &comparison.locals;
        if same_name.len() != locals.assignable.len() {
            return Err(Error::InvalidEvidence);
        }
        if let Some(id) = locals.pending.get(&candidate.remote.id).filter(|id| {
            locals.assignable.iter().any(|l| &l.id == *id) && !locals.mappings.contains_key(*id)
        }) {
            return Ok(Target::ReuseCreated(id.clone()));
        }
        let default = locals
            .assignable
            .iter()
            .find(|l| l.is_default && !locals.taken(&l.id, &self.registry));
        let flagged = candidate.remote.is_default == Some(true);
        let twin = if flagged && default.is_some() {
            default
        } else {
            // Extra flagged defaults are ordinary once the local Default is taken.
            let known_ordinary = candidate.remote.is_default == Some(false) || flagged;
            locals
                .assignable
                .iter()
                .zip(same_name)
                .find(|(l, same)| {
                    **same
                        && !locals.taken(&l.id, &self.registry)
                        && !(l.is_default && (candidate.default_closed || known_ordinary))
                })
                .map(|(l, _)| l)
        };
        Ok(twin
            .map(|l| Target::Adopt {
                local: l.id.clone(),
                is_default: l.is_default,
            })
            .unwrap_or(Target::Create))
    }
    /// A failed claim consumes its attempt too. Store completion and durable
    /// native/key receipts must be handled before advancing to another candidate.
    pub fn finish_claim(&mut self, candidate: Candidate) -> Result<(), Error> {
        self.candidate(&candidate)?;
        self.active = None;
        Ok(())
    }
    pub fn attempts(&self) -> usize {
        self.attempts
    }
    pub fn incomplete(&self) -> bool {
        self.incomplete
    }
}
