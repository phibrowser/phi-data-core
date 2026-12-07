//! Explicit decision/plan v1 bytes. Decoding never authorizes application.
use super::*;
const DECISION: &[u8] = b"phi-pin-decision-v1\0";
const PLAN: &[u8] = b"phi-pin-decision-plan-v1\0";
fn bytes(out: &mut Vec<u8>, value: &[u8]) {
    out.extend_from_slice(&(value.len() as u64).to_be_bytes());
    out.extend_from_slice(value);
}
fn contribution(out: &mut Vec<u8>, value: &Contribution) {
    out.extend_from_slice(&value.candidate.to_be_bytes());
    bytes(out, value.source.as_str().as_bytes());
}
struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let head = self.0.get(..n).ok_or(Error::Encoding)?;
        self.0 = &self.0[n..];
        Ok(head)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        self.take(N)?.try_into().map_err(|_| Error::Encoding)
    }
    fn tag(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }
    fn count(&mut self) -> Result<usize, Error> {
        let n = usize::try_from(u64::from_be_bytes(self.array()?)).map_err(|_| Error::Encoding)?;
        if n > self.0.len() {
            return Err(Error::Encoding);
        }
        Ok(n)
    }
    fn bytes(&mut self) -> Result<&'a [u8], Error> {
        let n = self.count()?;
        self.take(n)
    }
    fn row(&mut self) -> Result<LocalTabId, Error> {
        LocalTabId::new(
            std::str::from_utf8(self.bytes()?)
                .map_err(|_| Error::Encoding)?
                .into(),
        )
        .map_err(|_| Error::Encoding)
    }
    fn contribution(&mut self) -> Result<Contribution, Error> {
        Ok(Contribution {
            candidate: u64::from_be_bytes(self.array()?),
            source: self.row()?,
        })
    }
    fn key(&mut self) -> Result<Key, Error> {
        Key::decode(self.bytes()?).map_err(|_| Error::Encoding)
    }
}
impl Decision {
    /// Canonical ordering affects only decision framing, never stored identities.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = DECISION.to_vec();
        out.extend_from_slice(self.case.as_bytes());
        out.extend_from_slice(&self.evidence_digest);
        out.extend_from_slice(&self.generation.get().to_be_bytes());
        let mut sources = self.sources.clone();
        sources.sort();
        out.extend_from_slice(&(sources.len() as u64).to_be_bytes());
        for (row, revision) in sources {
            bytes(&mut out, row.as_str().as_bytes());
            out.extend_from_slice(&revision.get().to_be_bytes());
        }
        let mut choices = self.choices.clone();
        choices.sort_by(|a, b| a.contribution.cmp(&b.contribution));
        out.extend_from_slice(&(choices.len() as u64).to_be_bytes());
        for choice in choices {
            contribution(&mut out, &choice.contribution);
            match choice.action {
                Action::Archive => out.push(0),
                Action::KeepNew { partner: None } => out.push(1),
                Action::KeepNew { partner: Some(p) } => {
                    out.push(2);
                    contribution(&mut out, &p);
                }
            }
        }
        out
    }
    pub fn decode(input: &[u8]) -> Result<Self, Error> {
        Self::decode_choices(input, false)
    }
    pub(crate) fn decode_scope_confirmation(input: &[u8]) -> Result<Self, Error> {
        Self::decode_choices(input, true)
    }
    fn decode_choices(input: &[u8], allow_empty: bool) -> Result<Self, Error> {
        let mut r = Reader(input);
        if r.take(DECISION.len())? != DECISION {
            return Err(Error::Encoding);
        }
        let case = OperationId::from_bytes(r.array()?);
        let evidence_digest = r.array()?;
        let generation =
            Generation::new(i64::from_be_bytes(r.array()?)).map_err(|_| Error::Encoding)?;
        let mut sources = Vec::new();
        for _ in 0..r.count()? {
            sources.push((
                r.row()?,
                StoreRevision::new(i64::from_be_bytes(r.array()?)).map_err(|_| Error::Encoding)?,
            ));
        }
        let mut choices = Vec::new();
        for _ in 0..r.count()? {
            let contribution = r.contribution()?;
            let action = match r.tag()? {
                0 => Action::Archive,
                1 => Action::KeepNew { partner: None },
                2 => Action::KeepNew {
                    partner: Some(r.contribution()?),
                },
                _ => return Err(Error::Encoding),
            };
            choices.push(Choice {
                contribution,
                action,
            });
        }
        if !r.0.is_empty()
            || sources.is_empty()
            || (!allow_empty && choices.is_empty())
            || sources.windows(2).any(|s| s[0].0 >= s[1].0)
            || choices
                .windows(2)
                .any(|c| c[0].contribution >= c[1].contribution)
        {
            return Err(Error::Encoding);
        }
        let result = Self {
            case,
            evidence_digest,
            generation,
            sources,
            choices,
        };
        if result.encode() != input {
            return Err(Error::Encoding);
        }
        Ok(result)
    }
}
impl Plan {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = PLAN.to_vec();
        out.extend_from_slice(self.store.as_bytes());
        out.extend_from_slice(self.operation.as_bytes());
        bytes(&mut out, &self.decision.encode());
        out.extend_from_slice(&(self.created.len() as u64).to_be_bytes());
        for p in &self.created {
            contribution(&mut out, &p.contribution);
            bytes(&mut out, p.row.as_str().as_bytes());
            bytes(&mut out, &p.identity.encode());
            match (&p.partner, &p.partner_identity) {
                (Some(row), Some(key)) => {
                    out.push(1);
                    bytes(&mut out, row.as_str().as_bytes());
                    bytes(&mut out, &key.encode());
                }
                _ => out.push(0),
            }
        }
        out
    }
    pub fn decode(input: &[u8]) -> Result<Self, Error> {
        Self::decode_minted(input, false)
    }
    /// [`Self::decode`] for the plan of a settlement: a new lineage may be
    /// the preferred one of [`plan_minting`], which only the case's record
    /// can derive, so the caller must run [`Self::validate_settlement_for`].
    /// Everything else, the row of each new Pin included, is checked here.
    pub fn decode_settlement(input: &[u8]) -> Result<Self, Error> {
        Self::decode_minted(input, true)
    }
    fn decode_minted(input: &[u8], preferred: bool) -> Result<Self, Error> {
        let mut r = Reader(input);
        if r.take(PLAN.len())? != PLAN {
            return Err(Error::Encoding);
        }
        let store = StoreId::from_bytes(r.array()?);
        let operation = OperationId::from_bytes(r.array()?);
        let decision = Decision::decode(r.bytes()?)?;
        let mut created = Vec::new();
        for _ in 0..r.count()? {
            let contribution = r.contribution()?;
            let row = r.row()?;
            let identity = r.key()?;
            let (partner, partner_identity) = match r.tag()? {
                0 => (None, None),
                1 => (Some(r.row()?), Some(r.key()?)),
                _ => return Err(Error::Encoding),
            };
            created.push(NewPin {
                contribution,
                row,
                identity,
                partner,
                partner_identity,
            });
        }
        let result = Self {
            store,
            operation,
            decision,
            created,
        };
        if !r.0.is_empty() || result.encode() != input {
            return Err(Error::Encoding);
        }
        let by_choice: BTreeMap<_, _> = result
            .created
            .iter()
            .map(|p| (&p.contribution, p))
            .collect();
        if by_choice.len() != result.created.len()
            || result
                .created
                .windows(2)
                .any(|p| p[0].contribution >= p[1].contribution)
        {
            return Err(Error::Encoding);
        }
        let mut count = 0;
        for (ordinal, choice) in result.decision.choices.iter().enumerate() {
            let Action::KeepNew { partner } = &choice.action else {
                if by_choice.contains_key(&choice.contribution) {
                    return Err(Error::Encoding);
                }
                continue;
            };
            count += 1;
            let p = by_choice.get(&choice.contribution).ok_or(Error::Encoding)?;
            if p.row != generate_local_tab_id(store, operation, ordinal as u64)
                || (!preferred
                    && p.identity.lineage()
                        != generate_pin_lineage(store, operation, ordinal as u64).as_str())
            {
                return Err(Error::Encoding);
            }
            match partner {
                None if p.partner.is_none() && p.partner_identity.is_none() => {}
                Some(other) => {
                    let q = by_choice.get(other).ok_or(Error::Encoding)?;
                    if other == &p.contribution
                        || p.partner.as_ref() != Some(&q.row)
                        || p.partner_identity.as_ref() != Some(&q.identity)
                        || q.partner.as_ref() != Some(&p.row)
                        || q.partner_identity.as_ref() != Some(&p.identity)
                        || p.identity.owner() != q.identity.owner()
                    {
                        return Err(Error::Encoding);
                    }
                }
                _ => return Err(Error::Encoding),
            }
        }
        if count != result.created.len() {
            return Err(Error::Encoding);
        }
        Ok(result)
    }
    /// Check persisted allocation and all choices against the original case.
    /// Current reservations and live revisions remain the store's responsibility.
    pub fn validate_for(&self, case: Case<'_>) -> Result<(), Error> {
        if plan(self.store, self.operation, case, &self.decision, &[], &[])? != *self {
            return Err(Error::Encoding);
        }
        Ok(())
    }
    /// [`Self::validate_for`] for the plan of a settlement ([`plan_minting`]):
    /// everything but the new lineages equals the ordinary recomputation, each
    /// new lineage is the preferred one or the ordinary one for its ordinal
    /// ([`minted_as_planned`]), and each new partner identity is the identity
    /// that its partner's new Pin was given.
    pub fn validate_settlement_for(
        &self,
        case: Case<'_>,
        preferred: &BTreeMap<Contribution, PinLineage>,
    ) -> Result<(), Error> {
        let ordinary = plan(self.store, self.operation, case, &self.decision, &[], &[])?;
        if ordinary.store != self.store
            || ordinary.operation != self.operation
            || ordinary.decision != self.decision
            || ordinary.created.len() != self.created.len()
            || !minted_as_planned(self, preferred)
        {
            return Err(Error::Encoding);
        }
        let by_row: BTreeMap<_, _> = self.created.iter().map(|p| (&p.row, &p.identity)).collect();
        for (mine, theirs) in self.created.iter().zip(&ordinary.created) {
            if mine.contribution != theirs.contribution
                || mine.row != theirs.row
                || mine.partner != theirs.partner
                || mine.identity.owner() != theirs.identity.owner()
                || mine.partner_identity.as_ref()
                    != mine.partner.as_ref().and_then(|p| by_row.get(p).copied())
            {
                return Err(Error::Encoding);
            }
        }
        Ok(())
    }
}
