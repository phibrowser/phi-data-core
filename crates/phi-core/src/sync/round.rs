//! Pull-before-publication sequencing with explicit storage acknowledgement.
//! A new instance always starts by pulling, including after process restart.
use crate::wire::updates;
use std::sync::Arc;

pub const PAGE_BUDGET: usize = 64;

/// The Store derives this from account authority, enrollment, unlocked keys,
/// device authentication and Profile mappings. An invalidation hint cannot open
/// a gate. Mapping pause drains a previously admitted round; other gates revoke it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Gate {
    Open,
    LocalOnly,
    Locked,
    AwaitingProfiles,
    MappingPaused,
    ReconfigurationRequired,
    Retiring,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    PullReady,
    PullInFlight,
    PageAwaitingCommit,
    PublicationAllowed,
    BudgetExhausted,
    Failed,
    Retired,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Admission(Gate),
    StaleCompletion,
    WrongPhase,
    Protocol(updates::Error),
}

/// Transport handle bound to one round and one dispatch. It cannot be built or
/// cloned by the host. Transport failures must be reported, not abandoned while
/// allowing another request to run concurrently.
#[derive(Debug)]
pub struct PullRequest {
    owner: Arc<()>,
    sequence: usize,
    body: Vec<u8>,
}
impl PullRequest {
    pub fn body(&self) -> &[u8] {
        &self.body
    }
}

/// A validated response still awaiting its atomic data/disposition/cursor/marker
/// transaction. Parsing alone never grants publication permission.
#[derive(Debug)]
pub struct PageToCommit {
    owner: Arc<()>,
    sequence: usize,
    page: updates::Page,
}
impl PageToCommit {
    pub fn page(&self) -> &updates::Page {
        &self.page
    }
}

#[derive(Debug)]
pub struct Round {
    owner: Arc<()>,
    phase: Phase,
    marker: Vec<u8>,
    birthday: String,
    pages: usize,
}
impl Round {
    /// Inputs are the Store's last committed cursor, never a host cache or an
    /// uncommitted response. The birthday and opaque marker must belong to the
    /// same store UUID/baseline. Store mount validation owns that durable binding.
    pub fn new(gate: Gate, marker: Vec<u8>, birthday: String) -> Result<Self, Error> {
        if gate != Gate::Open {
            return Err(Error::Admission(gate));
        }
        // Check codec bounds now, before accepting an unusable durable cursor.
        updates::request(&marker, &birthday).map_err(Error::Protocol)?;
        Ok(Self {
            owner: Arc::new(()),
            phase: Phase::PullReady,
            marker,
            birthday,
            pages: 0,
        })
    }

    pub fn phase(&self) -> Phase {
        self.phase
    }

    pub fn committed_marker(&self) -> &[u8] {
        &self.marker
    }

    pub fn committed_birthday(&self) -> &str {
        &self.birthday
    }

    /// Called immediately when Store authority/security changes. Only a mapping
    /// pause permits the admitted round to drain. Reopening a gate cannot revive
    /// a failed, exhausted or retired round.
    pub fn gate_changed(&mut self, gate: Gate) {
        if !matches!(gate, Gate::Open | Gate::MappingPaused) {
            self.phase = Phase::Retired;
        }
    }

    pub fn request_pull(&mut self) -> Result<PullRequest, Error> {
        if self.phase != Phase::PullReady {
            return Err(Error::WrongPhase);
        }
        let body = updates::request(&self.marker, &self.birthday).map_err(Error::Protocol)?;
        self.phase = Phase::PullInFlight;
        Ok(PullRequest {
            owner: self.owner.clone(),
            sequence: self.pages,
            body,
        })
    }

    pub fn receive(&mut self, request: &PullRequest, bytes: &[u8]) -> Result<PageToCommit, Error> {
        self.check(&request.owner, request.sequence, Phase::PullInFlight)?;
        let result = updates::decode_response(bytes, &self.marker).and_then(|page| {
            if !self.birthday.is_empty() && page.birthday != self.birthday {
                Err(updates::Error::ReconfigurationRequired)
            } else {
                Ok(page)
            }
        });
        match result {
            Ok(page) => {
                self.phase = Phase::PageAwaitingCommit;
                Ok(PageToCommit {
                    owner: self.owner.clone(),
                    sequence: self.pages,
                    page,
                })
            }
            Err(error) => {
                self.phase = Phase::Failed;
                Err(Error::Protocol(error))
            }
        }
    }

    pub fn transport_failed(&mut self, request: &PullRequest) -> Result<(), Error> {
        self.check(&request.owner, request.sequence, Phase::PullInFlight)?;
        self.phase = Phase::Failed;
        Ok(())
    }

    /// Call only after the serialized Store writer has committed the entire
    /// page. A COMMIT with an unknown result is a storage failure until reopening
    /// and verification; it must not call this method optimistically.
    pub fn page_committed(&mut self, ticket: &PageToCommit) -> Result<(), Error> {
        self.check(&ticket.owner, ticket.sequence, Phase::PageAwaitingCommit)?;
        self.marker.clone_from(&ticket.page.marker);
        self.birthday.clone_from(&ticket.page.birthday);
        self.pages += 1;
        self.phase = if !ticket.page.more {
            Phase::PublicationAllowed
        } else if self.pages >= PAGE_BUDGET {
            Phase::BudgetExhausted
        } else {
            Phase::PullReady
        };
        Ok(())
    }

    pub fn page_failed(&mut self, ticket: &PageToCommit) -> Result<(), Error> {
        self.check(&ticket.owner, ticket.sequence, Phase::PageAwaitingCommit)?;
        self.phase = Phase::Failed;
        Ok(())
    }

    /// A conflict/invalid-message policy can require another drained pull before
    /// later sections publish. This does not reset the per-round page budget or
    /// implement the separate one-scoped-retry/dependency/rejection policies.
    pub fn require_pull(&mut self) -> Result<(), Error> {
        if self.phase != Phase::PublicationAllowed {
            return Err(Error::WrongPhase);
        }
        self.phase = if self.pages >= PAGE_BUDGET {
            Phase::BudgetExhausted
        } else {
            Phase::PullReady
        };
        Ok(())
    }

    /// Only after Store atomically arms replay with the causing receipt. Keep
    /// the round's consumed page budget while rewinding the durable marker.
    pub fn replay_armed(&mut self) -> Result<(), Error> {
        self.require_pull()?;
        self.marker.clear();
        Ok(())
    }

    /// Stop after a publication/storage failure or ordinary round completion.
    /// Later demand starts a new round with a fresh admission and drained pull.
    pub fn finish(&mut self) {
        self.phase = Phase::Retired;
    }

    fn check(&self, owner: &Arc<()>, sequence: usize, phase: Phase) -> Result<(), Error> {
        if !Arc::ptr_eq(&self.owner, owner) || sequence != self.pages || self.phase != phase {
            return Err(Error::StaleCompletion);
        }
        Ok(())
    }
}
