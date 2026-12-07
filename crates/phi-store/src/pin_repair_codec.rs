//! Versioned record framing. V2 retains non-exact alias arrival identities.
use super::*;
const PREFIX: &[u8] = b"phi-pin-repair-v1\0";
const ALIAS_PREFIX: &[u8] = b"phi-pin-repair-v2\0";
const ALLOCATION_PREFIX: &[u8] = b"phi-pin-allocation-v1\0";
const MATCH_PREFIX: &[u8] = b"phi-pin-derived-match-plan-v1\0";
struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8], RecordError> {
        if count > self.0.len() {
            return Err(RecordError::Truncated);
        }
        let (head, tail) = self.0.split_at(count);
        self.0 = tail;
        Ok(head)
    }
}
trait Codec: Sized {
    fn put(&self, out: &mut Vec<u8>);
    fn get(input: &mut Reader<'_>) -> Result<Self, RecordError>;
}
macro_rules! number {
    ($t:ty,$n:expr) => {
        impl Codec for $t {
            fn put(&self, out: &mut Vec<u8>) {
                out.extend_from_slice(&self.to_be_bytes());
            }
            fn get(input: &mut Reader<'_>) -> Result<Self, RecordError> {
                let mut b = [0; $n];
                b.copy_from_slice(input.take($n)?);
                Ok(<$t>::from_be_bytes(b))
            }
        }
    };
}
number!(u8, 1);
number!(u64, 8);
number!(i64, 8);
impl<const N: usize> Codec for [u8; N] {
    fn put(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(self);
    }
    fn get(input: &mut Reader<'_>) -> Result<Self, RecordError> {
        let mut b = [0; N];
        b.copy_from_slice(input.take(N)?);
        Ok(b)
    }
}
impl<T: Codec> Codec for Vec<T> {
    fn put(&self, out: &mut Vec<u8>) {
        (self.len() as u64).put(out);
        for value in self {
            value.put(out);
        }
    }
    fn get(input: &mut Reader<'_>) -> Result<Self, RecordError> {
        let count = usize::try_from(u64::get(input)?).map_err(|_| RecordError::Truncated)?;
        // Every supported element has at least one encoded byte. Never reserve
        // capacity from an unchecked count; nested records have fixed type depth.
        if count > input.0.len() {
            return Err(RecordError::Truncated);
        }
        let mut out = Vec::new();
        for _ in 0..count {
            out.push(T::get(input)?);
        }
        Ok(out)
    }
}
impl Codec for String {
    fn put(&self, out: &mut Vec<u8>) {
        (self.len() as u64).put(out);
        out.extend_from_slice(self.as_bytes());
    }
    fn get(input: &mut Reader<'_>) -> Result<Self, RecordError> {
        let size = usize::try_from(u64::get(input)?).map_err(|_| RecordError::Truncated)?;
        std::str::from_utf8(input.take(size)?)
            .map(str::to_owned)
            .map_err(|_| RecordError::Encoding)
    }
}
impl<T: Codec> Codec for Option<T> {
    fn put(&self, out: &mut Vec<u8>) {
        match self {
            None => 0u8.put(out),
            Some(v) => {
                1u8.put(out);
                v.put(out);
            }
        }
    }
    fn get(input: &mut Reader<'_>) -> Result<Self, RecordError> {
        match u8::get(input)? {
            0 => Ok(None),
            1 => T::get(input).map(Some),
            _ => Err(RecordError::Encoding),
        }
    }
}
impl<T: Codec + Ord> Codec for BTreeSet<T> {
    fn put(&self, out: &mut Vec<u8>) {
        (self.len() as u64).put(out);
        for v in self {
            v.put(out);
        }
    }
    fn get(input: &mut Reader<'_>) -> Result<Self, RecordError> {
        let values = Vec::<T>::get(input)?;
        if values.windows(2).any(|p| p[0] >= p[1]) {
            return Err(RecordError::NonCanonical);
        }
        Ok(values.into_iter().collect())
    }
}
macro_rules! identity {
    ($($t:ty),+) => {$ (impl Codec for $t {
        fn put(&self,out:&mut Vec<u8>) {self.as_bytes().put(out);}
        fn get(input:&mut Reader<'_>)->Result<Self,RecordError> {Ok(Self::from_bytes(<[u8;16]>::get(input)?))}
    })+};
}
identity!(StoreId, OperationId);
macro_rules! local {
    ($($t:ty),+) => {$ (impl Codec for $t {
        fn put(&self,out:&mut Vec<u8>) {self.as_str().to_owned().put(out);}
        fn get(input:&mut Reader<'_>)->Result<Self,RecordError> {Self::new(String::get(input)?).map_err(|_|RecordError::Encoding)}
    })+};
}
local!(LocalTabId, ServerEntityId);
macro_rules! counter {
    ($($t:ty),+) => {$ (impl Codec for $t {
        fn put(&self,out:&mut Vec<u8>) {self.get().put(out);}
        fn get(input:&mut Reader<'_>)->Result<Self,RecordError> {Self::new(i64::get(input)?).map_err(|_|RecordError::Encoding)}
    })+};
}
counter!(StoreRevision, Generation, ServerVersion);
impl Codec for Key {
    fn put(&self, out: &mut Vec<u8>) {
        self.encode().put(out);
    }
    fn get(input: &mut Reader<'_>) -> Result<Self, RecordError> {
        Self::decode(&Vec::<u8>::get(input)?).map_err(|_| RecordError::Encoding)
    }
}
impl Codec for a::Signature {
    fn put(&self, out: &mut Vec<u8>) {
        let (t, u, p) = self.parts();
        t.to_owned().put(out);
        u.to_owned().put(out);
        p.map(str::to_owned).put(out);
    }
    fn get(input: &mut Reader<'_>) -> Result<Self, RecordError> {
        let title = String::get(input)?;
        let url = String::get(input)?;
        let partner = Option::<String>::get(input)?;
        let result = Self::new(title, url, partner.clone());
        if result.parts().2 != partner.as_deref() {
            return Err(RecordError::NonCanonical);
        }
        Ok(result)
    }
}
macro_rules! fields {
    ($t:path { $($field:ident : $kind:ty),+ $(,)? }) => {impl Codec for $t {
        fn put(&self,out:&mut Vec<u8>) {$(self.$field.put(out);)+}
        fn get(input:&mut Reader<'_>)->Result<Self,RecordError> {Ok(Self {$($field:<$kind as Codec>::get(input)?),+})}
    }};
}
fields!(a::Context {
    operation: OperationId,
    generation: Generation,
    evidence_digest: [u8; 32]
});
fields!(a::Candidate {
    id: u64,
    row: LocalTabId,
    source_row: LocalTabId,
    source_revision: StoreRevision,
    source_identity: Key,
    base: Key,
    index: i64,
    signature: a::Signature
});
fields!(a::Allocation {context:a::Context,candidate:u64,row:LocalTabId,source_row:LocalTabId,source_revision:StoreRevision,source_identity:Key,base:Key,target:Key,ordinal:u64,rule_version:u8,members:Vec<a::Candidate>});
fields!(a::Arrival {
    key: Key,
    server_id: ServerEntityId,
    version: ServerVersion,
    payload_digest: [u8; 32],
    signature: a::Signature
});
fields!(c::PlannedPin {allocation:a::Allocation,partner_candidate:Option<u64>,final_signature:a::Signature,arrivals:Vec<a::Arrival>,match_arrival:Option<a::Arrival>});
fields!(c::Binding {candidate:u64,sources:Vec<LocalTabId>});
fields!(c::ExternalReference {source:Vec<u8>,target:LocalTabId,original:Vec<u8>});
impl Codec for c::RowEvidence {
    fn put(&self, out: &mut Vec<u8>) {
        self.row.put(out);
        self.revision.put(out);
        self.identity.put(out);
        self.signature.put(out);
        self.partner.put(out);
        self.original.put(out);
    }
    fn get(input: &mut Reader<'_>) -> Result<Self, RecordError> {
        let row = LocalTabId::get(input)?;
        let revision = <StoreRevision as Codec>::get(input)?;
        let identity = Key::get(input)?;
        let signature = a::Signature::get(input)?;
        let partner = Option::<LocalTabId>::get(input)?;
        let original = Vec::<u8>::get(input)?;
        let comparable = pin_evidence::decode_original(&original)
            .map_err(|_| RecordError::InvalidImage)?
            .comparable();
        Ok(Self {
            row,
            revision,
            identity,
            signature,
            partner,
            original,
            comparable,
        })
    }
}
fields!(c::Component {pins:Vec<c::PlannedPin>,bindings:Vec<c::Binding>,sources:Vec<c::RowEvidence>,external:Vec<c::ExternalReference>,reasons:BTreeSet<c::Reason>});
fields!(Evidence {kind:EvidenceKind,key:Vec<u8>,bytes:Vec<u8>});
macro_rules! enumeration {
    ($t:path { $($variant:path = $tag:literal),+ $(,)? }) => {impl Codec for $t {
        fn put(&self,out:&mut Vec<u8>) {let tag:u8=match self {$($variant=>$tag),+}; tag.put(out);}
        fn get(input:&mut Reader<'_>)->Result<Self,RecordError> {match u8::get(input)? {$($tag=>Ok($variant)),+,_=>Err(RecordError::Encoding)}}
    }};
}
enumeration!(EvidenceKind {EvidenceKind::Cursor=1,EvidenceKind::PreparedRequest=2,EvidenceKind::IncomingPayload=3,EvidenceKind::IncomingEnvelope=4,EvidenceKind::Reservation=5,EvidenceKind::Page=6});
enumeration!(a::Reason {a::Reason::ConflictingClaim=0,a::Reason::OccupiedIdentity=1,a::Reason::OtherReservation=2,a::Reason::ChangedEvidence=3,a::Reason::UncertainRequest=4,a::Reason::CompetingCandidate=5,a::Reason::ConflictingArrivals=6,a::Reason::SignatureMismatch=7,a::Reason::UnexpectedArrival=8,a::Reason::ClientTagAlias=9});
impl Codec for c::Reason {
    fn put(&self, out: &mut Vec<u8>) {
        use c::Reason::*;
        let tag: u8 = match self {
            Allocation(reason) => {
                0u8.put(out);
                reason.put(out);
                return;
            }
            ChangedSource => 1,
            LocalFieldsDiffer => 2,
            MissingPartner => 3,
            ConflictingPartners => 4,
            SelfPartner => 5,
            NonReciprocal => 6,
            ExternalReference => 7,
            AmbiguousPartnerIdentity => 8,
            FinalSignatureMismatch => 9,
        };
        tag.put(out);
    }
    fn get(input: &mut Reader<'_>) -> Result<Self, RecordError> {
        use c::Reason::*;
        Ok(match u8::get(input)? {
            0 => Allocation(a::Reason::get(input)?),
            1 => ChangedSource,
            2 => LocalFieldsDiffer,
            3 => MissingPartner,
            4 => ConflictingPartners,
            5 => SelfPartner,
            6 => NonReciprocal,
            7 => ExternalReference,
            8 => AmbiguousPartnerIdentity,
            9 => FinalSignatureMismatch,
            _ => return Err(RecordError::Encoding),
        })
    }
}
impl Record {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = if self.has_alias_arrivals() {
            ALIAS_PREFIX
        } else {
            PREFIX
        }
        .to_vec();
        out.extend_from_slice(&schema::ROW_IMAGE_VERSION.to_be_bytes());
        self.store.put(&mut out);
        self.case.put(&mut out);
        self.view.put(&mut out);
        self.component.put(&mut out);
        self.evidence.put(&mut out);
        out
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, RecordError> {
        let mut input = Reader(bytes);
        let prefix = input.take(PREFIX.len())?;
        if (prefix != PREFIX && prefix != ALIAS_PREFIX)
            || input.take(4)? != schema::ROW_IMAGE_VERSION.to_be_bytes()
        {
            return Err(RecordError::Format);
        }
        let record = Self::new(
            StoreId::get(&mut input)?,
            OperationId::get(&mut input)?,
            <StoreRevision as Codec>::get(&mut input)?,
            c::Component::get(&mut input)?,
            Vec::<Evidence>::get(&mut input)?,
        )?;
        if !input.0.is_empty() || record.encode() != bytes {
            return Err(RecordError::NonCanonical);
        }
        Ok(record)
    }
}

pub(crate) fn encode_allocation(record: &Record) -> Vec<u8> {
    let mut out = ALLOCATION_PREFIX.to_vec();
    out.extend_from_slice(&schema::ROW_IMAGE_VERSION.to_be_bytes());
    record.store.put(&mut out);
    record.case.put(&mut out);
    record.view.put(&mut out);
    record.component.put(&mut out);
    record.evidence.put(&mut out);
    out
}

pub(crate) fn decode_allocation(
    bytes: &[u8],
) -> Result<crate::pin_allocations::Record, RecordError> {
    if bytes.len() > phi_core::wire::MAX_MESSAGE_BYTES {
        return Err(RecordError::Format);
    }
    let mut input = Reader(bytes);
    if input.take(ALLOCATION_PREFIX.len())? != ALLOCATION_PREFIX
        || input.take(4)? != schema::ROW_IMAGE_VERSION.to_be_bytes()
    {
        return Err(RecordError::Format);
    }
    let record = crate::pin_allocations::Record::new(
        StoreId::get(&mut input)?,
        OperationId::get(&mut input)?,
        <StoreRevision as Codec>::get(&mut input)?,
        c::Component::get(&mut input)?,
        Vec::<Evidence>::get(&mut input)?,
    )?;
    if !input.0.is_empty() || record.encode() != bytes {
        return Err(RecordError::NonCanonical);
    }
    Ok(record)
}

fields!(crate::pin_matches::Origin {
    row: LocalTabId,
    completion: OperationId,
    digest: [u8; 32]
});
fields!(crate::pin_matches::Account {
    birthday: String,
    epoch: i64
});
fields!(crate::pin_matches::Zero {
    candidate: u64,
    row: LocalTabId,
    key: Key,
    server_id: ServerEntityId,
    server_version: ServerVersion,
    payload_digest: [u8; 32],
    rule: u8,
    generation: Generation,
    disclosure: Vec<u8>
});
/// V2 (owner policy 2026-10-30, G1-F2) appends the nonempty named ordinal-zero
/// match list to the unchanged v1 fields. V1 keeps its exact meaning.
const MATCH_PREFIX_V2: &[u8] = b"phi-pin-derived-match-plan-v2\0";
/// V3 (D3, page-owner fan-in) has the v2 field sequence. At least one named
/// entry carries rule 2; a record whose entries are all rule 1 is encoded as
/// v2, so every record has exactly one encoding.
const MATCH_PREFIX_V3: &[u8] = b"phi-pin-derived-match-plan-v3\0";
fields!(crate::pin_matches::Awaiting {
    candidate: u64,
    lineage: String,
    proof: Vec<u8>
});
/// V4 (P4 dead-partner equality, review R-g2-1b, 2026-11-04) has the v3 field
/// sequence with the named ordinal-zero list allowed empty, then a nonempty
/// list of awaiting entries. A record without awaiting entries is never v4.
const MATCH_PREFIX_V4: &[u8] = b"phi-pin-derived-match-plan-v4\0";
/// V5 (a merge after a cleanup of the sync setup; owner decision 2026-11-25,
/// option B) has the v3 field sequence. Every named entry carries rule 3 and
/// the record has no awaiting entries, so its encoding is unique too.
const MATCH_PREFIX_V5: &[u8] = b"phi-pin-derived-match-plan-v5\0";
pub(crate) fn encode_match(record: &crate::pin_matches::Record) -> Vec<u8> {
    let mut out = match record.format() {
        1 => MATCH_PREFIX,
        2 => MATCH_PREFIX_V2,
        3 => MATCH_PREFIX_V3,
        4 => MATCH_PREFIX_V4,
        _ => MATCH_PREFIX_V5,
    }
    .to_vec();
    out.extend_from_slice(&schema::ROW_IMAGE_VERSION.to_be_bytes());
    record.plan.store.put(&mut out);
    record.plan.case.put(&mut out);
    record.plan.view.put(&mut out);
    record.plan.component.put(&mut out);
    record.plan.evidence.put(&mut out);
    record.origins.put(&mut out);
    record.account.put(&mut out);
    if !record.zero.is_empty() || !record.awaiting.is_empty() {
        record.zero.put(&mut out);
    }
    if !record.awaiting.is_empty() {
        record.awaiting.put(&mut out);
    }
    out
}
pub(crate) fn decode_match(bytes: &[u8]) -> Result<crate::pin_matches::Record, RecordError> {
    if bytes.len() > phi_core::wire::MAX_MESSAGE_BYTES {
        return Err(RecordError::Format);
    }
    let mut input = Reader(bytes);
    let prefix = [
        MATCH_PREFIX_V2,
        MATCH_PREFIX_V3,
        MATCH_PREFIX_V4,
        MATCH_PREFIX_V5,
    ]
    .into_iter()
    .find(|p| bytes.starts_with(p))
    .unwrap_or(MATCH_PREFIX);
    let named = prefix != MATCH_PREFIX;
    let v4 = prefix == MATCH_PREFIX_V4;
    if input.take(prefix.len())? != prefix
        || input.take(4)? != schema::ROW_IMAGE_VERSION.to_be_bytes()
    {
        return Err(RecordError::Format);
    }
    let store = StoreId::get(&mut input)?;
    let case = OperationId::get(&mut input)?;
    let view = <StoreRevision as Codec>::get(&mut input)?;
    let component = c::Component::get(&mut input)?;
    let evidence = Vec::<Evidence>::get(&mut input)?;
    let origins = Vec::<crate::pin_matches::Origin>::get(&mut input)?;
    let account = crate::pin_matches::Account::get(&mut input)?;
    let zero = if named {
        let zero = Vec::<crate::pin_matches::Zero>::get(&mut input)?;
        if zero.is_empty() && !v4 {
            return Err(RecordError::NonCanonical);
        }
        zero
    } else {
        vec![]
    };
    let awaiting = if v4 {
        let awaiting = Vec::<crate::pin_matches::Awaiting>::get(&mut input)?;
        if awaiting.is_empty() {
            return Err(RecordError::NonCanonical);
        }
        awaiting
    } else {
        vec![]
    };
    let record = crate::pin_matches::Record::new(
        store, case, view, component, evidence, origins, account, zero, awaiting,
    )?;
    if !input.0.is_empty() || record.encode() != bytes {
        return Err(RecordError::NonCanonical);
    }
    Ok(record)
}

impl RecordedDecision {
    pub(crate) fn encode(&self, record: &Record) -> Vec<u8> {
        let mut out = b"phi-pin-repair-decision-v1\0".to_vec();
        record.encode().put(&mut out);
        self.plan.encode().put(&mut out);
        self.expected_revision.put(&mut out);
        self.revision.put(&mut out);
        self.sequence.get().put(&mut out);
        out
    }
    pub(crate) fn decode(bytes: &[u8]) -> Result<(Record, Self), RecordError> {
        const PREFIX: &[u8] = b"phi-pin-repair-decision-v1\0";
        let mut input = Reader(bytes);
        if input.take(PREFIX.len())? != PREFIX {
            return Err(RecordError::Format);
        }
        let record = Record::decode(&Vec::<u8>::get(&mut input)?)?;
        let plan = pin_identity::resolution::Plan::decode(&Vec::<u8>::get(&mut input)?)
            .map_err(|_| RecordError::InvalidPlan)?;
        let decision = Self {
            plan,
            expected_revision: Option::<StoreRevision>::get(&mut input)?,
            revision: <StoreRevision as Codec>::get(&mut input)?,
            sequence: StorageSequence::new(i64::get(&mut input)?)
                .map_err(|_| RecordError::Encoding)?,
        };
        decision
            .plan
            .validate_for(pin_identity::resolution::Case {
                id: record.case(),
                evidence_digest: record.digest(),
                component: record.component(),
            })
            .map_err(|_| RecordError::InvalidPlan)?;
        if decision.plan.store() != record.store()
            || !input.0.is_empty()
            || decision.encode(&record) != bytes
        {
            return Err(RecordError::NonCanonical);
        }
        Ok((record, decision))
    }
}

fields!(PriorCursor {server_id:ServerEntityId,version:ServerVersion,server:Vec<u8>,reconciled:Option<Vec<u8>>,outbound:Option<Vec<u8>>});
impl Codec for ArrivalOrigin {
    fn put(&self, out: &mut Vec<u8>) {
        match self {
            Self::Unclaimed { birthday } => {
                0u8.put(out);
                birthday.put(out);
            }
            Self::Established(prior) => {
                1u8.put(out);
                prior.put(out);
            }
        }
    }
    fn get(input: &mut Reader<'_>) -> Result<Self, RecordError> {
        match u8::get(input)? {
            0 => Ok(Self::Unclaimed {
                birthday: String::get(input)?,
            }),
            1 => Ok(Self::Established(PriorCursor::get(input)?)),
            _ => Err(RecordError::Encoding),
        }
    }
}
fields!(ResolvedArrival {key:Vec<u8>,row:LocalTabId,origin:ArrivalOrigin,projected:Option<Vec<u8>>,reconciled:Option<Vec<u8>>});
/// Existing v1 evidence keeps its original bytes without a new origin tag.
struct EstablishedArrival(ResolvedArrival);
impl Codec for EstablishedArrival {
    fn put(&self, out: &mut Vec<u8>) {
        self.0.key.put(out);
        self.0.row.put(out);
        self.0
            .origin
            .prior()
            .expect("v1 requires an established prior")
            .put(out);
        self.0.projected.put(out);
        self.0.reconciled.put(out);
    }
    fn get(input: &mut Reader<'_>) -> Result<Self, RecordError> {
        Ok(Self(ResolvedArrival {
            key: Vec::<u8>::get(input)?,
            row: LocalTabId::get(input)?,
            origin: ArrivalOrigin::Established(PriorCursor::get(input)?),
            projected: Option::<Vec<u8>>::get(input)?,
            reconciled: Option::<Vec<u8>>::get(input)?,
        }))
    }
}
impl Codec for phi_core::pins::Scope {
    fn put(&self, out: &mut Vec<u8>) {
        phi_core::pins::scope::scope_number(*self).put(out);
    }
    fn get(input: &mut Reader<'_>) -> Result<Self, RecordError> {
        phi_core::pins::scope::scope_from_number(u8::get(input)?).ok_or(RecordError::Encoding)
    }
}
fields!(PhysicalScopeChoice { operation: OperationId, sequence: i64, digest: Option<[u8; 32]> });
fields!(PhysicalScope {
    actual: phi_core::pins::Scope,
    desired: phi_core::pins::Scope,
    generation: Generation,
    desired_revision: StoreRevision,
    pending: Option<PhysicalScopeChoice>
});
impl Resolved {
    pub(crate) fn encode(&self, record: &Record, decision: &RecordedDecision) -> Vec<u8> {
        let physical = self.physical_scope.is_some();
        let established = !physical && self.arrivals.iter().all(|a| a.origin.prior().is_some());
        let mut out = if physical {
            b"phi-pin-repair-resolved-v3\0"
        } else if established {
            b"phi-pin-repair-resolved-v1\0"
        } else {
            b"phi-pin-repair-resolved-v2\0"
        }
        .to_vec();
        decision.encode(record).put(&mut out);
        self.operation.put(&mut out);
        self.expected_revision.put(&mut out);
        self.revision.put(&mut out);
        self.sequence.get().put(&mut out);
        self.stamp.put(&mut out);
        if established {
            (self.arrivals.len() as u64).put(&mut out);
            for arrival in &self.arrivals {
                EstablishedArrival(arrival.clone()).put(&mut out);
            }
        } else {
            self.arrivals.put(&mut out);
        }
        self.rows.put(&mut out);
        if let Some(scope) = &self.physical_scope {
            scope.put(&mut out);
        }
        out
    }
    pub(crate) fn decode(bytes: &[u8]) -> Result<(Record, RecordedDecision, Self), RecordError> {
        const PREFIX: &[u8] = b"phi-pin-repair-resolved-v1\0";
        let mut input = Reader(bytes);
        let (established, physical) = match input.take(PREFIX.len())? {
            b"phi-pin-repair-resolved-v1\0" => (true, false),
            b"phi-pin-repair-resolved-v2\0" => (false, false),
            b"phi-pin-repair-resolved-v3\0" => (false, true),
            _ => return Err(RecordError::Format),
        };
        let (record, decision) = RecordedDecision::decode(&Vec::<u8>::get(&mut input)?)?;
        let resolved = Self {
            operation: OperationId::get(&mut input)?,
            expected_revision: Option::<StoreRevision>::get(&mut input)?,
            revision: <StoreRevision as Codec>::get(&mut input)?,
            sequence: StorageSequence::new(i64::get(&mut input)?)
                .map_err(|_| RecordError::Encoding)?,
            stamp: Option::<i64>::get(&mut input)?,
            arrivals: if established {
                Vec::<EstablishedArrival>::get(&mut input)?
                    .into_iter()
                    .map(|a| a.0)
                    .collect()
            } else {
                Vec::<ResolvedArrival>::get(&mut input)?
            },
            rows: Vec::<Vec<u8>>::get(&mut input)?,
            physical_scope: if physical {
                Some(PhysicalScope::get(&mut input)?)
            } else {
                None
            },
        };
        resolved.validate(&record, &decision)?;
        if !input.0.is_empty() || resolved.encode(&record, &decision) != bytes {
            return Err(RecordError::NonCanonical);
        }
        Ok((record, decision, resolved))
    }
}

const SETTLEMENT_PREFIX: &[u8] = b"phi-pin-repair-settlement-v1\0";
/// Version 2 (M5 slice S6a): the version-1 layout followed by the scope fence
/// of a settlement applied in the unchanged actual scope while a scope choice
/// was pending (the accepted physical-repair owner). Version 1 stays the form
/// of every settlement without a fence.
const SETTLEMENT_V2_PREFIX: &[u8] = b"phi-pin-repair-settlement-v2\0";
/// Status 5: a case that the Store settled by itself (M5, after the owner's
/// decisions of 2026-11-25; the format is the implementer's). The original
/// record, the Store's plan and the completion of its application, with no
/// request and no expected revision; a physical scope only in version 2.
/// Every choice and every new identity is recomputed from the record when it
/// is read.
pub(crate) fn encode_settlement(
    record: &Record,
    plan: &pin_identity::resolution::Plan,
    resolved: &Resolved,
) -> Vec<u8> {
    let mut out = if resolved.physical_scope.is_some() {
        SETTLEMENT_V2_PREFIX
    } else {
        SETTLEMENT_PREFIX
    }
    .to_vec();
    record.encode().put(&mut out);
    plan.encode().put(&mut out);
    resolved.revision.put(&mut out);
    resolved.sequence.get().put(&mut out);
    resolved.stamp.put(&mut out);
    resolved.arrivals.put(&mut out);
    resolved.rows.put(&mut out);
    if let Some(scope) = &resolved.physical_scope {
        scope.put(&mut out);
    }
    out
}
/// A settlement of a case of one source (slices S2 to S4). A member's case of
/// a split of three or four panes is refused here: it is checked only with
/// its siblings (`decode_settlement_with`).
pub(crate) fn decode_settlement(
    bytes: &[u8],
) -> Result<(Record, RecordedDecision, Resolved), RecordError> {
    decode_settlement_with(bytes, || Err(RecordError::InvalidPlan))
}
/// A settlement, read as a mount reads it. `siblings` returns the envelopes
/// of every settled case (status 5) of the store; it is asked only for a
/// member's case of a split of three or four panes (slice S5, the
/// coordinator's ruling on option 1): such a record is checked together with
/// the settled cases whose sources name the same anchor and that were
/// recorded at the same revision, and the group is recomputed from its
/// records (`pin_settlement::validate_unit`). A member without its complete
/// sibling set, or siblings that disagree, is refused.
pub(crate) fn decode_settlement_with(
    bytes: &[u8],
    siblings: impl FnOnce() -> Result<Vec<Vec<u8>>, RecordError>,
) -> Result<(Record, RecordedDecision, Resolved), RecordError> {
    let (record, plan, resolved) = settlement_parts(bytes)?;
    // Since slice S6h this includes the case of a pair whose arrival states a
    // split of three or four panes. No earlier build settled such a case as a
    // pair's: `derive` leaves every arrival that names panes.
    if crate::data::pin_settlement::unit_case(&record)?.is_some() {
        // Every read of the store's records reads each member: a group whose
        // exact bytes (this envelope and every settled envelope of the store)
        // were already found valid on this thread is not recomputed again.
        // Only successful checks are remembered, keyed by the bytes they read.
        let all = siblings()?;
        let mut hash = Sha256::new();
        hash.update(b"phi-pin-unit-settlement-check-v1\0");
        for part in std::iter::once(bytes).chain(all.iter().map(Vec::as_slice)) {
            hash.update((part.len() as u64).to_be_bytes());
            hash.update(part);
        }
        let key: [u8; 32] = hash.finalize().into();
        if VALID_GROUPS.with(|v| v.borrow().contains(&key)) {
            return Ok((
                record,
                RecordedDecision {
                    plan,
                    expected_revision: None,
                    revision: resolved.revision,
                    sequence: resolved.sequence,
                },
                resolved,
            ));
        }
        let mut settled = Vec::new();
        let mut keys = Vec::new();
        for other in &all {
            let parts = settlement_parts(other)?;
            if parts.2.revision != resolved.revision {
                continue;
            }
            if let Some(case) = crate::data::pin_settlement::unit_case(&parts.0)? {
                keys.push((settled.len(), case));
                settled.push(parts);
            }
        }
        let group = crate::data::pin_settlement::unit_groups(&keys)
            .into_iter()
            .find(|g| g.iter().any(|n| settled[*n].0.case() == record.case()))
            .ok_or(RecordError::InvalidPlan)?;
        let members: Vec<_> = group
            .iter()
            .map(|n| (&settled[*n].0, &settled[*n].1, &settled[*n].2))
            .collect();
        crate::data::pin_settlement::validate_unit(&members)?;
        VALID_GROUPS.with(|v| {
            let mut v = v.borrow_mut();
            if v.len() >= 1024 {
                v.clear();
            }
            v.insert(key);
        });
    } else {
        crate::data::pin_settlement::validate_plan(&record, &plan, |standing, restamped| {
            resolved.validate_settlement(&record, &plan, standing, restamped)
        })?;
    }
    let decision = RecordedDecision {
        plan,
        expected_revision: None,
        revision: resolved.revision,
        sequence: resolved.sequence,
    };
    Ok((record, decision, resolved))
}
thread_local! {
    /// The groups of settled unit members already found valid on this thread
    /// (slice S5), keyed by a digest of every envelope the check read.
    static VALID_GROUPS: std::cell::RefCell<std::collections::BTreeSet<[u8; 32]>> =
        const { std::cell::RefCell::new(std::collections::BTreeSet::new()) };
}
/// The parts of a settlement envelope, in canonical form; nothing decided.
fn settlement_parts(
    bytes: &[u8],
) -> Result<(Record, pin_identity::resolution::Plan, Resolved), RecordError> {
    let mut input = Reader(bytes);
    let fenced = match input.take(SETTLEMENT_PREFIX.len())? {
        SETTLEMENT_PREFIX => false,
        SETTLEMENT_V2_PREFIX => true,
        _ => return Err(RecordError::Format),
    };
    let record = Record::decode(&Vec::<u8>::get(&mut input)?)?;
    let plan = pin_identity::resolution::Plan::decode_settlement(&Vec::<u8>::get(&mut input)?)
        .map_err(|_| RecordError::InvalidPlan)?;
    let revision = <StoreRevision as Codec>::get(&mut input)?;
    let sequence =
        StorageSequence::new(i64::get(&mut input)?).map_err(|_| RecordError::Encoding)?;
    let stamp = Option::<i64>::get(&mut input)?;
    let arrivals = Vec::<ResolvedArrival>::get(&mut input)?;
    let rows = Vec::<Vec<u8>>::get(&mut input)?;
    let resolved = Resolved {
        operation: plan.operation(),
        expected_revision: None,
        revision,
        sequence,
        stamp,
        physical_scope: if fenced {
            Some(PhysicalScope::get(&mut input)?)
        } else {
            None
        },
        arrivals,
        rows,
    };
    if plan.store() != record.store() {
        return Err(RecordError::InvalidPlan);
    }
    if !input.0.is_empty() || encode_settlement(&record, &plan, &resolved) != bytes {
        return Err(RecordError::NonCanonical);
    }
    Ok((record, plan, resolved))
}

const ENDED_PREFIX: &[u8] = b"phi-pin-repair-ended-v1\0";
/// Status 6: an open case that the retirement of a cleanup ended (M5 slice
/// S3; the format is the implementer's): the original record, or the decision
/// envelope with it when a host had recorded a decision, and the
/// retirement's revision and storage sequence.
pub(crate) fn encode_ended(
    record: &Record,
    decision: Option<&RecordedDecision>,
    ended: &Ended,
) -> Vec<u8> {
    let mut out = ENDED_PREFIX.to_vec();
    match decision {
        None => {
            0u8.put(&mut out);
            record.encode().put(&mut out);
        }
        Some(d) => {
            1u8.put(&mut out);
            d.encode(record).put(&mut out);
        }
    }
    ended.revision.put(&mut out);
    ended.sequence.get().put(&mut out);
    out
}
pub(crate) fn decode_ended(
    bytes: &[u8],
) -> Result<(Record, Option<RecordedDecision>, Ended), RecordError> {
    let mut input = Reader(bytes);
    if input.take(ENDED_PREFIX.len())? != ENDED_PREFIX {
        return Err(RecordError::Format);
    }
    let (record, decision) = match u8::get(&mut input)? {
        0 => (Record::decode(&Vec::<u8>::get(&mut input)?)?, None),
        1 => {
            let (r, d) = RecordedDecision::decode(&Vec::<u8>::get(&mut input)?)?;
            (r, Some(d))
        }
        _ => return Err(RecordError::Encoding),
    };
    let ended = Ended {
        revision: <StoreRevision as Codec>::get(&mut input)?,
        sequence: StorageSequence::new(i64::get(&mut input)?).map_err(|_| RecordError::Encoding)?,
    };
    if ended.revision.get() <= record.view().get().saturating_add(1) {
        return Err(RecordError::InvalidPlan);
    }
    if !input.0.is_empty() || encode_ended(&record, decision.as_ref(), &ended) != bytes {
        return Err(RecordError::NonCanonical);
    }
    Ok((record, decision, ended))
}

impl Superseded {
    pub(crate) fn encode(&self, record: &Record, decision: Option<&RecordedDecision>) -> Vec<u8> {
        let mut out = b"phi-pin-repair-superseded-v1\0".to_vec();
        match decision {
            None => {
                0u8.put(&mut out);
                record.encode().put(&mut out);
            }
            Some(d) => {
                1u8.put(&mut out);
                d.encode(record).put(&mut out);
            }
        }
        self.successor.put(&mut out);
        self.successor_digest.put(&mut out);
        self.revision.put(&mut out);
        self.sequence.get().put(&mut out);
        out
    }
    pub(crate) fn decode(
        bytes: &[u8],
    ) -> Result<(Record, Option<RecordedDecision>, Self), RecordError> {
        const PREFIX: &[u8] = b"phi-pin-repair-superseded-v1\0";
        let mut input = Reader(bytes);
        if input.take(PREFIX.len())? != PREFIX {
            return Err(RecordError::Format);
        }
        let (record, decision) = match u8::get(&mut input)? {
            0 => (Record::decode(&Vec::<u8>::get(&mut input)?)?, None),
            1 => {
                let (r, d) = RecordedDecision::decode(&Vec::<u8>::get(&mut input)?)?;
                (r, Some(d))
            }
            _ => return Err(RecordError::Encoding),
        };
        let link = Self {
            successor: OperationId::get(&mut input)?,
            successor_digest: <[u8; 32]>::get(&mut input)?,
            revision: <StoreRevision as Codec>::get(&mut input)?,
            sequence: StorageSequence::new(i64::get(&mut input)?)
                .map_err(|_| RecordError::Encoding)?,
        };
        link.validate(&record, decision.as_ref())?;
        if !input.0.is_empty() || link.encode(&record, decision.as_ref()) != bytes {
            return Err(RecordError::NonCanonical);
        }
        Ok((record, decision, link))
    }
}

const MATCH_COMPLETED_PREFIX: &[u8] = b"phi-pin-derived-id-signature-match-v1\0";
pub(crate) fn encode_match_completion(value: &crate::pin_matches::Completion) -> Vec<u8> {
    let mut out = MATCH_COMPLETED_PREFIX.to_vec();
    value.record.encode().put(&mut out);
    value.birthday.put(&mut out);
    value.epoch.put(&mut out);
    value.revision.put(&mut out);
    value.sequence.put(&mut out);
    value.wall.put(&mut out);
    value.rows.put(&mut out);
    out
}
pub(crate) fn decode_match_completion(
    raw: &[u8],
) -> Result<crate::pin_matches::Completion, RecordError> {
    if raw.len() > phi_core::wire::MAX_MESSAGE_BYTES {
        return Err(RecordError::Format);
    }
    let mut input = Reader(raw);
    if input.take(MATCH_COMPLETED_PREFIX.len())? != MATCH_COMPLETED_PREFIX {
        return Err(RecordError::Format);
    }
    let value = crate::pin_matches::Completion {
        record: crate::pin_matches::Record::decode(&Vec::<u8>::get(&mut input)?)?,
        birthday: String::get(&mut input)?,
        epoch: i64::get(&mut input)?,
        revision: <StoreRevision as Codec>::get(&mut input)?,
        sequence: i64::get(&mut input)?,
        wall: i64::get(&mut input)?,
        rows: Vec::<Vec<u8>>::get(&mut input)?,
    };
    if !input.0.is_empty() || value.encode() != raw {
        return Err(RecordError::NonCanonical);
    }
    value.validate()?;
    Ok(value)
}
