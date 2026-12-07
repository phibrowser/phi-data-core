//! Immutable whole-conversion evidence, independent of later physical row edits.
use super::*;
use phi_core::ids::Generation;
use phi_core::pin_identity::allocation::ZeroRule;
use phi_core::pins::scope::ApplyScope;
const MAGIC_V1: &[u8] = b"phi-pin-scope-conversion-v1\0";
const MAGIC_V2: &[u8] = b"phi-pin-scope-conversion-v2\0";
const MAGIC_V3: &[u8] = b"phi-pin-scope-conversion-v3\0";
const MAGIC_V4: &[u8] = b"phi-pin-scope-conversion-v4\0";
const MAGIC_V5: &[u8] = b"phi-pin-scope-conversion-v5\0";
const MAGIC_V6: &[u8] = b"phi-pin-scope-conversion-v6\0";
const MAGIC_V7: &[u8] = b"phi-pin-scope-conversion-v7\0";
const MAGIC_V8: &[u8] = b"phi-pin-scope-conversion-v8\0";
const MAGIC_V9: &[u8] = b"phi-pin-scope-conversion-v9\0";
const MAGIC_V10: &[u8] = b"phi-pin-scope-conversion-v10\0";
const MAGIC_V11: &[u8] = b"phi-pin-scope-conversion-v11\0";
const MAGIC_V12: &[u8] = b"phi-pin-scope-conversion-v12\0";
const MAGIC_V13: &[u8] = b"phi-pin-scope-conversion-v13\0";
const MAGIC_V14: &[u8] = b"phi-pin-scope-conversion-v14\0";
const MAGIC_V15: &[u8] = b"phi-pin-scope-conversion-v15\0";
const MAGIC_V16: &[u8] = b"phi-pin-scope-conversion-v16\0";
const MAGIC_V17: &[u8] = b"phi-pin-scope-conversion-v17\0";
const MAGIC_V18: &[u8] = b"phi-pin-scope-conversion-v18\0";
const MAGIC_V19: &[u8] = b"phi-pin-scope-conversion-v19\0";
/// Body wrapper naming automatic ordinal-zero matches of a v9 body (owner
/// policy 2026-10-30), or of a v16/v17 body applying a kind-35 v5 case.
/// Outer wrappers (12-15, 18, 19) keep their meaning.
const MAGIC_V20: &[u8] = b"phi-pin-scope-conversion-v20\0";
/// Body wrapper naming every automatic P4 match of a v9 body (or of a v16/v17
/// body applying a kind-35 v5 case) when at least one is positive-ordinal
/// (G1-F3): the v20 entry plus the local baseline digest, rule byte 4 for
/// positive ordinals. Outer wrappers enclose it like v20.
const MAGIC_V21: &[u8] = b"phi-pin-scope-conversion-v21\0";
/// Body wrapper recording the replica-independent ordinal order (A27,
/// `OrdinalOrder::OwnerIdentity`) of a body with runtime bindings: v4-v9,
/// v10/v11 applying a kind-35 source-v7 case, or v16/v17 applying a source-v6
/// case. One framed inner body, no other
/// field. It sits inside v20/v21 and the outer wrappers 12-15, 18 and 19. A
/// record without it recomputes the legacy order.
const MAGIC_V22: &[u8] = b"phi-pin-scope-conversion-v22\0";
/// Body of plan version 23 (M5 slice 4b, owner decisions of 2026-11-19): the
/// v9 layout under the merge rule (`merge::VERSION`). It sits inside the v22
/// order wrapper (and v20/v21 and the outer wrappers) like a v9 body.
const MAGIC_V23: &[u8] = b"phi-pin-scope-conversion-v23\0";
/// Version 24 (slice S6b): the v23 layout; the plan also keeps a claimed backup
/// whose fate the store cannot prove.
const MAGIC_V24: &[u8] = b"phi-pin-scope-conversion-v24\0";
const COLUMNS: &str = "operation_uuid,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,request_id,public_key_identity,secret_reference,evidence,decision_digest,attempt_count,outcome";
fn id(plan: &Plan) -> OperationId {
    let mut hash = Sha256::new();
    hash.update(b"phi-pin-scope-completion-id-v1\0");
    hash.update(plan.request.store.as_bytes());
    hash.update(plan.request.operation.as_bytes());
    let digest: [u8; 32] = hash.finalize().into();
    OperationId::from_bytes(digest[..16].try_into().expect("fixed digest"))
}
fn field(out: &mut Vec<u8>, raw: &[u8]) {
    out.extend((raw.len() as u64).to_be_bytes());
    out.extend(raw);
}
/// Kind-35 sources embed the kind-31 encoding without the v22 wrapper; their
/// own magic (source v6) carries the order. Also the order-free comparison
/// context of a case, so an older-order case still binds the same source.
pub(super) fn encode_source(plan: &Plan) -> Vec<u8> {
    if plan.order == scope::allocation::OrdinalOrder::Legacy {
        return encode(plan);
    }
    let mut legacy = plan.clone();
    legacy.order = scope::allocation::OrdinalOrder::Legacy;
    encode(&legacy)
}
pub(super) fn encode(plan: &Plan) -> Vec<u8> {
    if !plan.completed_repairs.locals.is_empty() {
        let mut out = MAGIC_V19.to_vec();
        field(&mut out, &encode_runtime(plan));
        out.extend((plan.completed_repairs.locals.len() as u64).to_be_bytes());
        for local in &plan.completed_repairs.locals {
            out.extend(local.operation.as_bytes());
            out.extend(local.digest);
            out.extend(local.completed.get().to_be_bytes());
            field(&mut out, &local.key.encode());
            field(&mut out, local.row.as_str().as_bytes());
            encode_owner(&mut out, &local.owner);
            field(&mut out, local.lineage.as_str().as_bytes());
            out.extend(local.revision.get().to_be_bytes());
        }
        return out;
    }
    encode_runtime(plan)
}
fn encode_runtime(plan: &Plan) -> Vec<u8> {
    if !plan.runtime.retained.is_empty() {
        let mut out = MAGIC_V18.to_vec();
        field(&mut out, &encode_legacy(plan));
        out.extend((plan.runtime.retained.len() as u64).to_be_bytes());
        for raw in &plan.runtime.retained {
            field(&mut out, raw);
        }
        return out;
    }
    encode_legacy(plan)
}
fn encode_legacy(plan: &Plan) -> Vec<u8> {
    let body = encode_body(plan);
    if plan.completed_repairs.is_empty() {
        return body;
    }
    let mut out = if !plan.completed_repairs.choices.is_empty() {
        MAGIC_V15
    } else if !plan.completed_repairs.retired.is_empty() {
        MAGIC_V14
    } else if plan.completed_repairs.deletions.is_empty() {
        MAGIC_V12
    } else {
        MAGIC_V13
    }
    .to_vec();
    field(&mut out, &body);
    out.extend((plan.completed_repairs.entries.len() as u64).to_be_bytes());
    for entry in &plan.completed_repairs.entries {
        out.extend(entry.case.as_bytes());
        out.extend(entry.digest);
        out.extend(entry.revision.get().to_be_bytes());
        out.extend(entry.sequence.to_be_bytes());
        out.extend((entry.rows.len() as u64).to_be_bytes());
        for row in &entry.rows {
            field(&mut out, row.as_str().as_bytes());
        }
        out.extend((entry.keys.len() as u64).to_be_bytes());
        for key in &entry.keys {
            field(&mut out, &key.encode());
        }
    }
    if !plan.completed_repairs.deletions.is_empty()
        || !plan.completed_repairs.retired.is_empty()
        || !plan.completed_repairs.choices.is_empty()
    {
        out.extend((plan.completed_repairs.deletions.len() as u64).to_be_bytes());
        for deletion in &plan.completed_repairs.deletions {
            out.extend(deletion.operation.as_bytes());
            out.extend(deletion.digest);
            out.extend(deletion.revision.get().to_be_bytes());
            field(&mut out, deletion.local.as_str().as_bytes());
            field(&mut out, &deletion.identity.encode());
        }
    }
    if !plan.completed_repairs.retired.is_empty() || !plan.completed_repairs.choices.is_empty() {
        out.extend((plan.completed_repairs.retired.len() as u64).to_be_bytes());
        for reference in &plan.completed_repairs.retired {
            out.push(reference.kind);
            out.extend(reference.operation.as_bytes());
            out.extend(reference.digest);
            out.extend(reference.revision.get().to_be_bytes());
            field(&mut out, &reference.key.encode());
        }
    }
    if !plan.completed_repairs.choices.is_empty() {
        out.extend((plan.completed_repairs.choices.len() as u64).to_be_bytes());
        for c in &plan.completed_repairs.choices {
            out.extend(c.source.as_bytes());
            out.extend(c.source_digest);
            out.extend(c.transition.as_bytes());
            out.extend(c.operation.as_bytes());
            out.extend(c.digest);
            out.extend(c.revision.get().to_be_bytes());
            out.extend(c.sequence.to_be_bytes());
            out.extend((c.pins.len() as u64).to_be_bytes());
            for pin in &c.pins {
                field(&mut out, pin.row.as_str().as_bytes());
                encode_owner(&mut out, &pin.identity.owner);
                field(&mut out, pin.identity.lineage.as_str().as_bytes());
                out.push(u8::from(pin.key.is_some()));
                if let Some(key) = &pin.key {
                    field(&mut out, &key.encode());
                }
            }
        }
    }
    out
}
fn format(plan: &Plan) -> u8 {
    if !plan.completed_repairs.locals.is_empty() {
        return 19;
    }
    if !plan.runtime.retained.is_empty() {
        return 18;
    }
    if !plan.completed_repairs.choices.is_empty() {
        15
    } else if !plan.completed_repairs.retired.is_empty() {
        14
    } else if !plan.completed_repairs.deletions.is_empty() {
        13
    } else if plan.completed_repairs.is_empty() {
        if plan.named.is_empty() {
            match plan.order {
                scope::allocation::OrdinalOrder::Legacy => plan.version,
                scope::allocation::OrdinalOrder::OwnerIdentity => 22,
            }
        } else if plan.named.iter().any(matching::NamedMatch::positive) {
            21
        } else {
            20
        }
    } else {
        12
    }
}
fn encode_ordered_body(plan: &Plan) -> Vec<u8> {
    let body = encode_plain_body(plan);
    if plan.order == scope::allocation::OrdinalOrder::Legacy {
        return body;
    }
    let mut out = MAGIC_V22.to_vec();
    field(&mut out, &body);
    out
}
fn encode_body(plan: &Plan) -> Vec<u8> {
    let body = encode_ordered_body(plan);
    if plan.named.is_empty() {
        return body;
    }
    // v20 stays byte-identical for ordinal-zero-only lists; any positive
    // ordinal selects v21, which adds the baseline digest to every entry.
    let v21 = plan.named.iter().any(matching::NamedMatch::positive);
    let mut out = if v21 { MAGIC_V21 } else { MAGIC_V20 }.to_vec();
    field(&mut out, &body);
    out.extend((plan.named.len() as u64).to_be_bytes());
    for m in &plan.named {
        out.extend(m.candidate.to_be_bytes());
        field(&mut out, m.row.as_str().as_bytes());
        field(&mut out, &m.key.encode());
        field(&mut out, m.server_id.as_bytes());
        out.extend(m.server_version.to_be_bytes());
        out.extend(m.payload_digest);
        out.push(match m.rule {
            matching::MatchRule::Zero(ZeroRule::SoleCandidate) => 1,
            matching::MatchRule::Zero(ZeroRule::SignatureFanIn) => 2,
            matching::MatchRule::Zero(ZeroRule::CanonicalAlias) => 3,
            matching::MatchRule::Positive => 4,
        });
        out.extend(m.generation.to_be_bytes());
        if v21 {
            out.extend(m.baseline);
        }
    }
    out
}
fn encode_plain_body(plan: &Plan) -> Vec<u8> {
    let mut out = match plan.version {
        1 => MAGIC_V1,
        2 => MAGIC_V2,
        3 => MAGIC_V3,
        4 => MAGIC_V4,
        5 => MAGIC_V5,
        6 => MAGIC_V6,
        7 => MAGIC_V7,
        8 => MAGIC_V8,
        9 => MAGIC_V9,
        10 => MAGIC_V10,
        11 => MAGIC_V11,
        16 => MAGIC_V16,
        17 => MAGIC_V17,
        merge::VERSION => MAGIC_V23,
        merge::KEPT_VERSION => MAGIC_V24,
        _ => unreachable!("validated conversion version"),
    }
    .to_vec();
    out.extend(plan.request.store.as_bytes());
    out.extend(plan.request.operation.as_bytes());
    out.extend(plan.request.digest());
    out.push(u8::from(plan.request.expected_revision.is_some()));
    if let Some(v) = plan.request.expected_revision {
        out.extend(v.get().to_be_bytes());
    }
    out.extend(plan.view.get().to_be_bytes());
    out.extend(plan.sequence.to_be_bytes());
    out.extend(plan.pending.operation.as_bytes());
    field(
        &mut out,
        &Outcome::PinScopeRequested {
            revision: plan.pending.revision,
            intent: plan.pending.intent.clone(),
        }
        .encode(),
    );
    out.extend((plan.inventory.profiles.len() as u64).to_be_bytes());
    for p in &plan.inventory.profiles {
        field(&mut out, p.as_str().as_bytes());
    }
    out.extend((plan.inventory.spaces.len() as u64).to_be_bytes());
    for (s, p) in &plan.inventory.spaces {
        field(&mut out, s.as_str().as_bytes());
        field(&mut out, p.as_str().as_bytes());
    }
    for images in [&plan.before, &plan.after] {
        out.extend((images.len() as u64).to_be_bytes());
        for raw in images {
            field(&mut out, raw);
        }
    }
    if plan.version >= 2 {
        out.extend((plan.allocations.len() as u64).to_be_bytes());
        for a in &plan.allocations {
            out.extend(a.candidate.to_be_bytes());
            field(&mut out, a.source.as_str().as_bytes());
            encode_owner(&mut out, &a.source_owner);
            field(&mut out, a.source_lineage.as_str().as_bytes());
            encode_owner(&mut out, &a.owner);
            field(&mut out, a.base.as_str().as_bytes());
            field(&mut out, a.target.as_str().as_bytes());
            out.extend(a.ordinal.to_be_bytes());
            out.push(a.rule_version);
        }
    }
    if plan.version >= 3 {
        out.push(u8::from(plan.stamp.is_some()));
        if let Some(stamp) = plan.stamp {
            out.extend(stamp.to_be_bytes());
        }
    }
    if plan.version >= 4 {
        out.extend((plan.runtime.bindings.len() as u64).to_be_bytes());
        for (owner, wire) in &plan.runtime.bindings {
            encode_owner(&mut out, owner);
            match wire {
                None => out.push(0),
                Some(wire::PinOwner::App) => out.push(1),
                Some(wire::PinOwner::Profile(v)) => {
                    out.push(2);
                    field(&mut out, v.as_bytes());
                }
                Some(wire::PinOwner::Space(v)) => {
                    out.push(3);
                    field(&mut out, v.as_bytes());
                }
            }
        }
        out.extend((plan.runtime.cursors.len() as u64).to_be_bytes());
        for raw in &plan.runtime.cursors {
            field(&mut out, raw);
        }
    }
    if plan.version >= 7 {
        out.push(u8::from(plan.remote_decision.is_some()));
    }
    if plan.version >= 6
        && let Some(digest) = plan.remote_decision
    {
        out.extend(digest);
    }
    if plan.version >= 8 {
        out.extend((plan.inputs.records.len() as u64).to_be_bytes());
        for raw in &plan.inputs.records {
            field(&mut out, raw);
        }
    }
    if plan.version >= 9 {
        out.extend(plan.wall.to_be_bytes());
    }
    if let Some(completion) = &plan.repair {
        field(&mut out, &repair::encode_completion(completion));
    }
    out
}
fn encode_owner(out: &mut Vec<u8>, owner: &Owner) {
    match owner {
        Owner::App => out.push(0),
        Owner::Profile(p) => {
            out.push(1);
            field(out, p.as_str().as_bytes());
        }
        Owner::Space { profile, space } => {
            out.push(2);
            field(out, profile.as_str().as_bytes());
            match space {
                SpaceRef::Default => out.push(0),
                SpaceRef::Space(s) => {
                    out.push(1);
                    field(out, s.as_str().as_bytes());
                }
            }
        }
    }
}
struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let raw = self.0.get(..N).ok_or(Error::InvalidData)?;
        let out = raw.try_into().map_err(invalid)?;
        self.0 = &self.0[N..];
        Ok(out)
    }
    fn count(&mut self) -> Result<usize, Error> {
        let n = usize::try_from(u64::from_be_bytes(self.take()?)).map_err(invalid)?;
        if n > self.0.len() {
            return Err(Error::InvalidData);
        }
        Ok(n)
    }
    fn field(&mut self) -> Result<&'a [u8], Error> {
        let n = self.count()?;
        let raw = self.0.get(..n).ok_or(Error::InvalidData)?;
        self.0 = &self.0[n..];
        Ok(raw)
    }
    fn text(&mut self) -> Result<String, Error> {
        Ok(std::str::from_utf8(self.field()?).map_err(invalid)?.into())
    }
    fn revision(&mut self) -> Result<StoreRevision, Error> {
        StoreRevision::new(i64::from_be_bytes(self.take()?)).map_err(invalid)
    }
    fn images(&mut self) -> Result<Vec<Vec<u8>>, Error> {
        let n = self.count()?;
        let mut result = Vec::new();
        for _ in 0..n {
            result.push(self.field()?.to_vec());
        }
        Ok(result)
    }
    fn lineage(&mut self) -> Result<PinLineage, Error> {
        PinLineage::new(self.text()?).map_err(invalid)
    }
    fn owner(&mut self) -> Result<Owner, Error> {
        match self.take::<1>()?[0] {
            0 => Ok(Owner::App),
            1 => Ok(Owner::Profile(
                LocalProfileId::new(self.text()?).map_err(invalid)?,
            )),
            2 => {
                let profile = LocalProfileId::new(self.text()?).map_err(invalid)?;
                let space = match self.take::<1>()?[0] {
                    0 => SpaceRef::Default,
                    1 => SpaceRef::Space(LocalSpaceId::new(self.text()?).map_err(invalid)?),
                    _ => return Err(Error::InvalidData),
                };
                Ok(Owner::Space { profile, space })
            }
            _ => Err(Error::InvalidData),
        }
    }
    fn allocations(&mut self) -> Result<Vec<scope::allocation::Allocation>, Error> {
        let n = self.count()?;
        let mut result = Vec::new();
        for _ in 0..n {
            result.push(scope::allocation::Allocation {
                candidate: u64::from_be_bytes(self.take()?),
                source: LocalTabId::new(self.text()?).map_err(invalid)?,
                source_owner: self.owner()?,
                source_lineage: self.lineage()?,
                owner: self.owner()?,
                base: self.lineage()?,
                target: self.lineage()?,
                ordinal: u64::from_be_bytes(self.take()?),
                rule_version: self.take::<1>()?[0],
            });
        }
        Ok(result)
    }
}
/// Decodes a completed conversion and checks its shape; returns the
/// links of the conversion that the shape check recomputed (each converted
/// row and its sources). Both are a pure function of
/// the record's bytes, so a record already decoded and checked is taken from
/// `decoded` (2026-12-01); bytes that fail are decoded and fail again on every
/// read. What reads the database (`check_receipts`, the frame's columns)
/// still runs on every read.
fn decode_shaped(raw: &[u8]) -> Result<(Plan, Links), Error> {
    if let Some(hit) = decoded::get(raw) {
        return Ok(hit);
    }
    let plan = decode_fields(raw)?;
    let links = shaped(&plan)?.links;
    decoded::put(raw, &plan, &links);
    Ok((plan, links))
}
/// Each converted target row and the source rows it was produced from.
type Links = Vec<(LocalTabId, Vec<LocalTabId>)>;

/// The kind-31 records that `decode_shaped` decoded and shape-checked, by
/// their bytes (2026-12-01). A store reads its conversion records again in
/// every round (the late deaths, the choice reservations, the page's
/// validation) and at every mount; each read decoded the record and
/// recomputed its conversion. Only records that passed both are kept, keyed by
/// the complete bytes (a lookup compares them all), so a reader gets an entry
/// only for bytes identical to the ones that were checked; a failure is never
/// kept. The state is one list of the process, owned by this module and shared
/// by every store and account in it, which is safe because identical bytes
/// give identical results. Bounded: at most `ENTRIES` records and `BYTES` of
/// their bytes, the least recently used going first; the decoded forms take a
/// few times the bytes. A poisoned lock reads and keeps nothing.
mod decoded {
    use super::{Links, Plan};
    use std::sync::Mutex;

    /// The most records kept.
    const ENTRIES: usize = 16;
    /// The most bytes of records kept; a larger record is not kept.
    const BYTES: usize = 8 << 20;

    struct Entry {
        raw: Vec<u8>,
        plan: Plan,
        links: Links,
    }

    /// Least recently used first.
    static KEPT: Mutex<Vec<Entry>> = Mutex::new(Vec::new());

    /// The decoded and checked form of exactly these bytes, if kept.
    pub(super) fn get(raw: &[u8]) -> Option<(Plan, Links)> {
        let mut kept = KEPT.lock().ok()?;
        let at = kept.iter().position(|entry| entry.raw == raw)?;
        let entry = kept.remove(at);
        let hit = (entry.plan.clone(), entry.links.clone());
        kept.push(entry);
        Some(hit)
    }

    /// Keeps the decoded and checked form of these bytes.
    pub(super) fn put(raw: &[u8], plan: &Plan, links: &Links) {
        if raw.len() > BYTES {
            return;
        }
        let Ok(mut kept) = KEPT.lock() else {
            return;
        };
        if kept.iter().any(|entry| entry.raw == raw) {
            return;
        }
        kept.push(Entry {
            raw: raw.to_vec(),
            plan: plan.clone(),
            links: links.clone(),
        });
        while kept.len() > ENTRIES
            || kept.iter().map(|entry| entry.raw.len()).sum::<usize>() > BYTES
        {
            kept.remove(0);
        }
    }
}
/// A separately tagged repair source is not a completed conversion. Decode its
/// shared evidence fields without accepting conversion output or a receipt.
pub(super) fn decode_source(raw: &[u8]) -> Result<Plan, Error> {
    if !raw.starts_with(MAGIC_V9)
        && !raw.starts_with(MAGIC_V12)
        && !raw.starts_with(MAGIC_V13)
        && !raw.starts_with(MAGIC_V14)
        && !raw.starts_with(MAGIC_V15)
        && !raw.starts_with(MAGIC_V18)
        && !raw.starts_with(MAGIC_V19)
    {
        return Err(Error::InvalidData);
    }
    let mut plan = decode_fields(raw)?;
    // The source-v6 magic, not a v22 wrapper, carries a case's order.
    if plan.version != 9 || plan.order != scope::allocation::OrdinalOrder::Legacy {
        return Err(Error::InvalidData);
    }
    check_source_shape(&plan)?;
    if !plan.after.is_empty()
        || !plan.allocations.is_empty()
        || !plan.named.is_empty()
        || plan.stamp.is_some()
        || plan.wall != 0
    {
        return Err(Error::InvalidData);
    }
    plan.sealed = false;
    Ok(plan)
}
fn decode_fields(raw: &[u8]) -> Result<Plan, Error> {
    if raw.len() > wire::MAX_MESSAGE_BYTES {
        return Err(Error::InvalidData);
    }
    if let Some(body) = raw.strip_prefix(MAGIC_V19) {
        let mut r = Reader(body);
        let inner = r.field()?;
        if inner.starts_with(MAGIC_V19) {
            return Err(Error::InvalidData);
        }
        let mut locals = Vec::new();
        for _ in 0..r.count()? {
            locals.push(LocalReservation {
                operation: OperationId::from_bytes(r.take()?),
                digest: r.take()?,
                completed: r.revision()?,
                key: phi_core::pin_identity::Key::decode(r.field()?).map_err(invalid)?,
                row: LocalTabId::new(r.text()?).map_err(invalid)?,
                owner: r.owner()?,
                lineage: r.lineage()?,
                revision: r.revision()?,
            });
        }
        if !r.0.is_empty() || locals.is_empty() {
            return Err(Error::InvalidData);
        }
        let plan = decode_runtime_fields(inner, locals)?;
        if plan.version < 7 || encode(&plan) != raw {
            return Err(Error::InvalidData);
        }
        return Ok(plan);
    }
    decode_runtime_fields(raw, vec![])
}
fn decode_runtime_fields(raw: &[u8], locals: Vec<LocalReservation>) -> Result<Plan, Error> {
    if let Some(body) = raw.strip_prefix(MAGIC_V18) {
        let mut r = Reader(body);
        let inner = r.field()?;
        let retained = r.images()?;
        if !r.0.is_empty() || retained.is_empty() || inner.starts_with(MAGIC_V18) {
            return Err(Error::InvalidData);
        }
        let plan = decode_legacy_fields(inner, retained, locals)?;
        if plan.version < 7 || encode_runtime(&plan) != raw {
            return Err(Error::InvalidData);
        }
        return Ok(plan);
    }
    decode_legacy_fields(raw, vec![], locals)
}
fn decode_legacy_fields(
    raw: &[u8],
    retained: Vec<Vec<u8>>,
    locals: Vec<LocalReservation>,
) -> Result<Plan, Error> {
    let has_choices = raw.starts_with(MAGIC_V15);
    let has_retired = has_choices || raw.starts_with(MAGIC_V14);
    let has_deletions = has_retired || raw.starts_with(MAGIC_V13);
    if let Some(body) = raw
        .strip_prefix(MAGIC_V15)
        .or_else(|| raw.strip_prefix(MAGIC_V14))
        .or_else(|| raw.strip_prefix(MAGIC_V13))
        .or_else(|| raw.strip_prefix(MAGIC_V12))
    {
        let mut r = Reader(body);
        let inner = r.field()?;
        if inner.starts_with(MAGIC_V12)
            || inner.starts_with(MAGIC_V13)
            || inner.starts_with(MAGIC_V14)
            || inner.starts_with(MAGIC_V15)
        {
            return Err(Error::InvalidData);
        }
        let mut completed_repairs = repair_history::Snapshot {
            locals,
            ..Default::default()
        };
        for _ in 0..r.count()? {
            let case = OperationId::from_bytes(r.take()?);
            let digest = r.take()?;
            let revision = r.revision()?;
            let sequence = i64::from_be_bytes(r.take()?);
            let mut rows = Vec::new();
            for _ in 0..r.count()? {
                rows.push(LocalTabId::new(r.text()?).map_err(invalid)?);
            }
            let mut keys = Vec::new();
            for _ in 0..r.count()? {
                keys.push(phi_core::pin_identity::Key::decode(r.field()?).map_err(invalid)?);
            }
            completed_repairs.entries.push(repair_history::Entry {
                case,
                digest,
                revision,
                sequence,
                rows,
                keys,
            });
        }
        if has_deletions {
            for _ in 0..r.count()? {
                completed_repairs
                    .deletions
                    .push(pins::local_deletion::Reservation {
                        operation: OperationId::from_bytes(r.take()?),
                        digest: r.take()?,
                        revision: r.revision()?,
                        local: LocalTabId::new(r.text()?).map_err(invalid)?,
                        identity: phi_core::pin_identity::Key::decode(r.field()?)
                            .map_err(invalid)?,
                    });
            }
            if completed_repairs.deletions.is_empty() && !has_retired {
                return Err(Error::InvalidData);
            }
        }
        if has_retired {
            for _ in 0..r.count()? {
                completed_repairs
                    .retired
                    .push(pins::retired_history::Reference {
                        kind: r.take::<1>()?[0],
                        operation: OperationId::from_bytes(r.take()?),
                        digest: r.take()?,
                        revision: r.revision()?,
                        key: phi_core::pin_identity::Key::decode(r.field()?).map_err(invalid)?,
                    });
            }
            if completed_repairs.retired.is_empty() && !has_choices {
                return Err(Error::InvalidData);
            }
        }
        if has_choices {
            for _ in 0..r.count()? {
                let source = OperationId::from_bytes(r.take()?);
                let source_digest = r.take()?;
                let transition = OperationId::from_bytes(r.take()?);
                let operation = OperationId::from_bytes(r.take()?);
                let digest = r.take()?;
                let revision = r.revision()?;
                let sequence = i64::from_be_bytes(r.take()?);
                let mut pins = Vec::new();
                for _ in 0..r.count()? {
                    let row = LocalTabId::new(r.text()?).map_err(invalid)?;
                    let identity = scope::repair::LocalIdentity {
                        owner: r.owner()?,
                        lineage: r.lineage()?,
                    };
                    let key = match r.take::<1>()?[0] {
                        0 => None,
                        1 => {
                            Some(phi_core::pin_identity::Key::decode(r.field()?).map_err(invalid)?)
                        }
                        _ => return Err(Error::InvalidData),
                    };
                    pins.push(repair::choice_history::ChosenPin { row, identity, key });
                }
                completed_repairs
                    .choices
                    .push(repair::choice_history::Reservation {
                        source,
                        source_digest,
                        transition,
                        operation,
                        digest,
                        revision,
                        sequence,
                        pins,
                    });
            }
            if completed_repairs.choices.is_empty() {
                return Err(Error::InvalidData);
            }
        }
        let plan = decode_body(inner, completed_repairs, retained)?;
        if plan.version < 7
            || !r.0.is_empty()
            || plan.completed_repairs.is_empty()
            || encode_legacy(&plan) != raw
        {
            return Err(Error::InvalidData);
        }
        plan.completed_repairs.validate(&plan)?;
        return Ok(plan);
    }
    decode_body(
        raw,
        repair_history::Snapshot {
            locals,
            ..Default::default()
        },
        retained,
    )
}
fn decode_body(
    raw: &[u8],
    completed_repairs: repair_history::Snapshot,
    retained: Vec<Vec<u8>>,
) -> Result<Plan, Error> {
    let (v21, body) = if let Some(body) = raw.strip_prefix(MAGIC_V21) {
        (true, body)
    } else if let Some(body) = raw.strip_prefix(MAGIC_V20) {
        (false, body)
    } else {
        return decode_ordered_body(raw, completed_repairs, retained);
    };
    let mut r = Reader(body);
    let inner = r.field()?;
    // A v16/v17 inner body is valid only for a kind-35 v5 or v6 case; mount
    // recomputation (`check_shape`) refuses names for a v4 case. A v22
    // wrapper may sit in between.
    if !inner.starts_with(MAGIC_V9)
        && !inner.starts_with(MAGIC_V23)
        && !inner.starts_with(MAGIC_V16)
        && !inner.starts_with(MAGIC_V17)
        && !inner.starts_with(MAGIC_V22)
    {
        return Err(Error::InvalidData);
    }
    let mut plan = decode_ordered_body(inner, completed_repairs, retained)?;
    if !matches!(
        plan.version,
        9 | 16 | 17 | merge::VERSION | merge::KEPT_VERSION
    ) {
        return Err(Error::InvalidData);
    }
    for _ in 0..r.count()? {
        let candidate = u64::from_be_bytes(r.take()?);
        let row = LocalTabId::new(r.text()?).map_err(invalid)?;
        let key = phi_core::pin_identity::Key::decode(r.field()?).map_err(invalid)?;
        let server_id = r.text()?;
        let server_version = i64::from_be_bytes(r.take()?);
        let payload_digest = r.take()?;
        let rule = match r.take::<1>()?[0] {
            1 => matching::MatchRule::Zero(ZeroRule::SoleCandidate),
            2 => matching::MatchRule::Zero(ZeroRule::SignatureFanIn),
            3 => matching::MatchRule::Zero(ZeroRule::CanonicalAlias),
            4 if v21 => matching::MatchRule::Positive,
            _ => return Err(Error::InvalidData),
        };
        let generation = i64::from_be_bytes(r.take()?);
        let baseline = if v21 { r.take()? } else { [0; 32] };
        plan.named.push(matching::NamedMatch {
            candidate,
            row,
            key,
            server_id,
            server_version,
            payload_digest,
            rule,
            generation,
            baseline,
        });
    }
    // The list is only a name for recomputed matches: mount re-derives it in
    // `check_shape`. An empty wrapper, noncanonical order or a v21 wrapper
    // without a positive-ordinal entry is refused.
    if !r.0.is_empty()
        || plan.named.is_empty()
        || (v21 && !plan.named.iter().any(matching::NamedMatch::positive))
        || plan
            .named
            .windows(2)
            .any(|w| w[0].candidate >= w[1].candidate)
        || encode_body(&plan) != raw
    {
        return Err(Error::InvalidData);
    }
    Ok(plan)
}
fn decode_ordered_body(
    raw: &[u8],
    completed_repairs: repair_history::Snapshot,
    retained: Vec<Vec<u8>>,
) -> Result<Plan, Error> {
    let Some(body) = raw.strip_prefix(MAGIC_V22) else {
        return decode_plain_body(
            raw,
            completed_repairs,
            retained,
            scope::allocation::OrdinalOrder::Legacy,
        );
    };
    let mut r = Reader(body);
    let inner = r.field()?;
    let plan = decode_plain_body(
        inner,
        completed_repairs,
        retained,
        scope::allocation::OrdinalOrder::OwnerIdentity,
    )?;
    // Bodies v1-v3 have no bindings.
    if !r.0.is_empty()
        || !matches!(
            plan.version,
            4..=11 | 16 | 17 | merge::VERSION | merge::KEPT_VERSION
        )
        || encode_ordered_body(&plan) != raw
    {
        return Err(Error::InvalidData);
    }
    Ok(plan)
}
fn decode_plain_body(
    raw: &[u8],
    completed_repairs: repair_history::Snapshot,
    retained: Vec<Vec<u8>>,
    order: scope::allocation::OrdinalOrder,
) -> Result<Plan, Error> {
    let (version, body) = if let Some(body) = raw.strip_prefix(MAGIC_V1) {
        (1, body)
    } else if let Some(body) = raw.strip_prefix(MAGIC_V2) {
        (2, body)
    } else if let Some(body) = raw.strip_prefix(MAGIC_V3) {
        (3, body)
    } else if let Some(body) = raw.strip_prefix(MAGIC_V4) {
        (4, body)
    } else if let Some(body) = raw.strip_prefix(MAGIC_V5) {
        (5, body)
    } else if let Some(body) = raw.strip_prefix(MAGIC_V6) {
        (6, body)
    } else if let Some(body) = raw.strip_prefix(MAGIC_V7) {
        (7, body)
    } else if let Some(body) = raw.strip_prefix(MAGIC_V8) {
        (8, body)
    } else if let Some(body) = raw.strip_prefix(MAGIC_V9) {
        (9, body)
    } else if let Some(body) = raw.strip_prefix(MAGIC_V10) {
        (10, body)
    } else if let Some(body) = raw.strip_prefix(MAGIC_V11) {
        (11, body)
    } else if let Some(body) = raw.strip_prefix(MAGIC_V16) {
        (16, body)
    } else if let Some(body) = raw.strip_prefix(MAGIC_V23) {
        (merge::VERSION, body)
    } else if let Some(body) = raw.strip_prefix(MAGIC_V24) {
        (merge::KEPT_VERSION, body)
    } else {
        (17, raw.strip_prefix(MAGIC_V17).ok_or(Error::InvalidData)?)
    };
    let mut r = Reader(body);
    let store = StoreId::from_bytes(r.take()?);
    let operation = OperationId::from_bytes(r.take()?);
    let digest: [u8; 32] = r.take()?;
    let expected_revision = match r.take::<1>()?[0] {
        0 => None,
        1 => Some(r.revision()?),
        _ => return Err(Error::InvalidData),
    };
    let view = r.revision()?;
    let sequence = i64::from_be_bytes(r.take()?);
    let transition = OperationId::from_bytes(r.take()?);
    let Outcome::PinScopeRequested { revision, intent } =
        Outcome::decode(r.field()?).map_err(invalid)?
    else {
        return Err(Error::InvalidData);
    };
    let mut profiles = Vec::new();
    for _ in 0..r.count()? {
        profiles.push(LocalProfileId::new(r.text()?).map_err(invalid)?);
    }
    let mut spaces = Vec::new();
    for _ in 0..r.count()? {
        spaces.push((
            LocalSpaceId::new(r.text()?).map_err(invalid)?,
            LocalProfileId::new(r.text()?).map_err(invalid)?,
        ));
    }
    let before = r.images()?;
    let after = r.images()?;
    let allocations = if version >= 2 {
        r.allocations()?
    } else {
        vec![]
    };
    let stamp = if version >= 3 {
        match r.take::<1>()?[0] {
            0 => None,
            1 => Some(i64::from_be_bytes(r.take()?)),
            _ => return Err(Error::InvalidData),
        }
    } else {
        None
    };
    let mut runtime = runtime::Snapshot {
        retained,
        ..Default::default()
    };
    if version >= 4 {
        for _ in 0..r.count()? {
            let owner = r.owner()?;
            let wire = match r.take::<1>()?[0] {
                0 => None,
                1 => Some(wire::PinOwner::App),
                2 => Some(wire::PinOwner::Profile(r.text()?)),
                3 => Some(wire::PinOwner::Space(r.text()?)),
                _ => return Err(Error::InvalidData),
            };
            runtime.bindings.push((owner, wire));
        }
        runtime.cursors = r.images()?;
    }
    let remote_decision = if version >= 7 {
        match r.take::<1>()?[0] {
            0 => None,
            1 => Some(r.take()?),
            _ => return Err(Error::InvalidData),
        }
    } else if version == 6 {
        Some(r.take()?)
    } else {
        None
    };
    let inputs = pin_scope::input::Snapshot {
        records: if version >= 8 { r.images()? } else { vec![] },
    };
    let wall = if version >= 9 {
        i64::from_be_bytes(r.take()?)
    } else {
        0
    };
    let completion = if matches!(version, 10 | 11 | 16 | 17) {
        Some(r.field()?.to_vec())
    } else {
        None
    };
    let request = Request {
        store,
        operation,
        expected_revision,
        command: Command::ApplyPinScope(ApplyScope {
            transition,
            desired_revision: revision,
        }),
    };
    if !r.0.is_empty() || request.digest() != digest {
        return Err(Error::InvalidData);
    }
    let mut plan = Plan {
        version,
        order,
        sealed: true,
        stamp,
        wall,
        repair: None,
        request,
        view,
        sequence,
        pending: pin_scope::Pending {
            operation: transition,
            revision,
            intent,
        },
        remote_decision,
        inputs,
        inventory: Inventory { profiles, spaces },
        before,
        after,
        allocations,
        named: vec![],
        runtime,
        completed_repairs,
        source_merged: false,
        size: budget::SizeProbe::default(),
        merged_rows: BTreeSet::new(),
    };
    if let Some(raw) = completion {
        plan.repair = Some(Box::new(repair::decode_completion(&plan, &raw)?));
    }
    Ok(plan)
}
fn check_source_shape(plan: &Plan) -> Result<(), Error> {
    plan.completed_repairs.validate(plan)?;
    for raw in &plan.runtime.retained {
        pins::retained::inspect(raw, plan.request.store, plan.view)?;
    }
    if (plan.version < 6 && plan.remote_decision.is_some())
        || (plan.version == 6 && plan.remote_decision.is_none())
        || plan.pending.revision.get() < 1
        || plan.pending.revision > plan.view
        || plan.sequence < 1
        || plan.request.operation == plan.pending.operation
        || plan
            .request
            .expected_revision
            .is_some_and(|v| v != plan.view)
        || plan.inventory.profiles.windows(2).any(|v| v[0] >= v[1])
        || plan.inventory.spaces.windows(2).any(|v| v[0].0 >= v[1].0)
        || plan.pending.intent.generation.get() == i64::MAX
    {
        return Err(Error::InvalidData);
    }
    Ok(())
}
fn check_shape(plan: &Plan) -> Result<(), Error> {
    shaped(plan).map(|_| ())
}
/// The shape check, returning the conversion that it recomputed
/// (`materialize(plan, plan.stamp)`), which a reader of the origins uses
/// instead of recomputing it (2026-12-01).
fn shaped(plan: &Plan) -> Result<Materialization, Error> {
    check_source_shape(plan)?;
    if !plan.sealed
        || (plan.order == scope::allocation::OrdinalOrder::OwnerIdentity
            && !matches!(
                plan.version,
                4..=11 | 16 | 17 | merge::VERSION | merge::KEPT_VERSION
            ))
    {
        return Err(Error::InvalidData);
    }
    let output = materialize(plan, plan.stamp)?;
    let mut named = output.named(plan);
    if plan.version == 9
        && plan.order == scope::allocation::OrdinalOrder::Legacy
        && !plan.named.iter().any(matching::NamedMatch::positive)
    {
        // A v9 or v20 record written before v21 names ordinal-zero matches
        // only and carries no baseline digest; its positive-ordinal matches
        // stay bound by the v9 body alone. Every v21 record (at least one
        // positive entry), every wrapped v16/v17 record and every v22 record
        // (all written after v21) must equal the complete recomputed list.
        named.retain(|m| !m.positive());
        matching::NamedMatch::canonical(&mut named);
    }
    if output.images != plan.after
        || output.allocations != plan.allocations
        || named != plan.named
        || output.link_edits != plan.stamp.is_some()
    {
        return Err(Error::InvalidData);
    }
    crate::pin_repairs::evidence_high_water(
        std::iter::empty(),
        plan.before.iter().chain(&plan.after),
    )
    .map_err(invalid)?;
    Ok(output)
}
/// `shape_checked`: `plan` was decoded by `decode_shaped`, which checked its shape
/// (`check_shape` recomputes the whole conversion, a pure function of the
/// plan, so a second check of the same plan cannot differ; 2026-12-01: a
/// mount checked each record's shape twice). A plan about to be written is
/// checked here.
fn check_receipts(db: &Connection, plan: &Plan, shape_checked: bool) -> Result<(), Error> {
    plan.completed_repairs.verify(db, plan)?;
    plan.runtime.verify(db, plan)?;
    if !shape_checked {
        check_shape(plan)?;
    }
    if matches!(plan.version, 10 | 11 | 16 | 17) {
        repair::verify_history(db, plan)?;
    }
    plan.inputs
        .verify_sources(db, plan.request.store, plan.view, plan.sequence)?;
    check_root_receipt(db, plan)
}
/// This check has no completed-history traversal. Reservation catalogs may
/// use it without introducing a cycle through later scope/choice proofs.
fn check_root_receipt(db: &Connection, plan: &Plan) -> Result<(), Error> {
    let revision = plan.view.next().map_err(|_| Error::InvalidData)?;
    let (head, sequence) = header(db)?;
    let decision =
        pin_scope::remote::decision(db, plan.pending.operation, pin_scope::View::committed(db)?)?;
    if revision.get() > head
        || plan.sequence > sequence
        || decision.pending != plan.pending
        || decision.digest != plan.remote_decision
        || decision.sequence >= plan.sequence
        || read_receipt(db, plan.request.operation)?
            != Some((plan.request.digest(), Outcome::Changed(revision)))
        || db.query_row(
            "SELECT committed_sequence FROM command_receipts WHERE operation_uuid=?",
            [plan.request.operation.as_bytes().as_slice()],
            |r| r.get::<_, i64>(0),
        )? != plan.sequence
    {
        return Err(Error::InvalidData);
    }
    let store: Vec<u8> = db.query_row(
        "SELECT store_uuid FROM store_meta WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    if store != plan.request.store.as_bytes() {
        return Err(Error::InvalidData);
    }
    Ok(())
}
pub(super) fn reserve(db: &Connection, plan: &Plan) -> Result<(), Error> {
    let key = id(plan);
    if key==plan.request.operation || key==plan.pending.operation || enrollment::contains(db,key)? || read_receipt(db,key)?.is_some()
        || db.query_row("SELECT EXISTS(SELECT 1 FROM host_effects WHERE effect_uuid=?1 OR operation_uuid=?1) OR EXISTS(SELECT 1 FROM prepared_batches WHERE batch_uuid=?1 OR request_uuid=?1)",[key.as_bytes().as_slice()],|r|r.get::<_,bool>(0))? {
        return Err(Error::OperationIdConflict);
    }
    Ok(())
}
pub(super) fn write(db: &Connection, plan: &Plan) -> Result<(), Error> {
    check_receipts(db, plan, false)?;
    let raw = encode(plan);
    if raw.len() > wire::MAX_MESSAGE_BYTES {
        return Err(Error::UnsupportedState);
    }
    let digest: [u8; 32] = Sha256::digest(&raw).into();
    db.execute("INSERT INTO lifecycle_journals(operation_uuid,kind,format_version,stage,enrollment_epoch,security_generation,target_identity,expected_revision,evidence,decision_digest,attempt_count,outcome) VALUES(?,31,?,1,0,0,?,?,?,?,0,1)",params![id(plan).as_bytes().as_slice(),format(plan),plan.request.operation.as_bytes().as_slice(),plan.view.next().map_err(invalid)?.get(),raw,digest.as_slice()])?;
    Ok(())
}
fn decode_frame(row: &rusqlite::Row<'_>) -> Result<(Plan, [u8; 32]), Error> {
    decode_frame_shaped(row).map(|(plan, digest, _)| (plan, digest))
}
fn decode_frame_shaped(row: &rusqlite::Row<'_>) -> Result<(Plan, [u8; 32], Links), Error> {
    let length: i64 = row.get(14)?;
    if length < 0 || length > wire::MAX_MESSAGE_BYTES as i64 {
        return Err(Error::InvalidData);
    }
    let raw: Vec<u8> = row.get(10)?;
    let (plan, links) = decode_shaped(&raw)?;
    let digest: [u8; 32] = Sha256::digest(&raw).into();
    if row.get::<_, Vec<u8>>(0)? != id(&plan).as_bytes()
        || row.get::<_, i64>(1)? != i64::from(format(&plan))
        || row.get::<_, i64>(2)? != 1
        || row.get::<_, i64>(3)? != 0
        || row.get::<_, i64>(4)? != 0
        || row.get::<_, Option<Vec<u8>>>(5)?.as_deref() != Some(plan.request.operation.as_bytes())
        || row.get::<_, Option<i64>>(6)? != Some(plan.view.next().map_err(invalid)?.get())
        || row.get::<_, Option<String>>(7)?.is_some()
        || row.get::<_, Option<Vec<u8>>>(8)?.is_some()
        || row.get::<_, Option<String>>(9)?.is_some()
        || row.get::<_, Option<Vec<u8>>>(11)?.as_deref() != Some(digest.as_slice())
        || row.get::<_, i64>(12)? != 0
        || row.get::<_, Option<i64>>(13)? != Some(1)
    {
        return Err(Error::InvalidData);
    }
    Ok((plan, digest, links))
}
fn decode_row(db: &Connection, row: &rusqlite::Row<'_>) -> Result<(Plan, [u8; 32]), Error> {
    // `decode_frame` decodes with `decode_shaped`, which checked the shape.
    let (plan, digest) = decode_frame(row)?;
    check_receipts(db, &plan, true)?;
    Ok((plan, digest))
}
/// Blocking reservations only. Full original-source and dependency validation
/// remains owned by the normal mount/receipt reader; no physical authority is
/// granted by this acyclic projection of canonical completed records.
pub(in crate::data) fn runtime_reservations(
    db: &Connection,
    cutoff: Option<StoreRevision>,
) -> Result<Vec<pins::retired_history::Reference>, Error> {
    runtime_catalog(db, cutoff).map(|(keys, _)| keys)
}
#[derive(Clone, Eq, PartialEq)]
pub(in crate::data) struct LocalReservation {
    pub operation: OperationId,
    pub digest: [u8; 32],
    pub completed: StoreRevision,
    pub key: phi_core::pin_identity::Key,
    pub row: LocalTabId,
    pub owner: Owner,
    pub lineage: PinLineage,
    pub revision: StoreRevision,
}
impl LocalReservation {
    pub fn bytes(&self) -> usize {
        let owner = match &self.owner {
            Owner::App => 1,
            Owner::Profile(id) => 9 + id.as_str().len(),
            Owner::Space { profile, space } => {
                10 + profile.as_str().len()
                    + match space {
                        SpaceRef::Default => 0,
                        SpaceRef::Space(id) => 8 + id.as_str().len(),
                    }
            }
        };
        88 + self.key.encode().len() + self.row.as_str().len() + owner + self.lineage.as_str().len()
    }
}
/// The same canonical, acyclic catalog also preserves original local ownership.
/// It grants no incoming association; the current row must still match exactly
/// on identity and owner before a publication reservation may use its own key.
pub(in crate::data) fn runtime_catalog(
    db: &Connection,
    cutoff: Option<StoreRevision>,
) -> Result<(Vec<pins::retired_history::Reference>, Vec<LocalReservation>), Error> {
    let mut q = db.prepare(&format!("SELECT {COLUMNS},length(evidence) FROM lifecycle_journals WHERE kind=31 AND format_version IN (18,19) AND (?1 IS NULL OR expected_revision<=?1) ORDER BY operation_uuid"))?;
    let mut rows = q.query([cutoff.map(StoreRevision::get)])?;
    let mut result = Vec::new();
    let mut locals = Vec::new();
    let mut remaining = wire::MAX_MESSAGE_BYTES;
    while let Some(row) = rows.next()? {
        let (plan, digest) = decode_frame(row)?;
        check_root_receipt(db, &plan)?;
        for raw in &plan.runtime.retained {
            let image = pins::retained::inspect(raw, plan.request.store, plan.view)?;
            let key = image.key;
            if let Some(physical) = image.physical {
                let original = plan
                    .before
                    .iter()
                    .find(|raw| {
                        pin_evidence::decode_original(raw)
                            .is_ok_and(|i| i.row() == physical.row.as_str())
                    })
                    .ok_or(Error::InvalidData)?;
                let decoded = pin_evidence::decode_original(original).map_err(invalid)?;
                let row = scope_row(original, plan.version)?.row;
                let local = LocalReservation {
                    operation: id(&plan),
                    digest,
                    completed: plan.view.next().map_err(invalid)?,
                    key: key.clone(),
                    row: physical.row,
                    owner: row.owner,
                    lineage: row.lineage,
                    revision: decoded.revision(),
                };
                budget::spend(&mut remaining, local.bytes())?;
                locals.push(local);
            }
            let reference = pins::retired_history::Reference {
                kind: 31,
                operation: id(&plan),
                digest,
                revision: plan.view.next().map_err(invalid)?,
                key,
            };
            budget::spend(&mut remaining, reference.bytes())?;
            result.push(reference);
        }
    }
    Ok((result, locals))
}
pub(in crate::data) fn validate(db: &Connection) -> Result<i64, Error> {
    let mut q = db.prepare(&format!(
        "SELECT {COLUMNS},length(evidence) FROM lifecycle_journals WHERE kind=31"
    ))?;
    let mut rows = q.query([])?;
    let mut high = 0;
    let mut conversions = Vec::new();
    while let Some(row) = rows.next()? {
        let (plan, _) = decode_row(db, row)?;
        conversions.push((
            plan.view.next().map_err(invalid)?.get(),
            plan.pending.intent.source,
            plan.pending.intent.target,
        ));
        high = high.max(plan.runtime.high()?).max(plan.stamp.unwrap_or(0));
        // V9 can merge every remapped split intent into its new cursor. The
        // immutable reservation remains clock evidence after cursor retirement.
        high = high.max(
            crate::pin_repairs::evidence_high_water(
                std::iter::empty(),
                plan.before.iter().chain(&plan.after),
            )
            .map_err(invalid)?,
        );
    }
    check_actual_history(db, conversions)?;
    Ok(high)
}

/// Reverse completeness: every physical scope change has its kind-31 proof.
///
/// Only a committed `ApplyPinScope` (including the empty transition and the
/// repair-carrying formats, which share one writer) changes `actual_pin_scope`,
/// and it always writes one kind-31 proof in the same transaction. Every
/// retained choice observes the physical scope it was made against: a local
/// `PinScopeRequested` receipt (intent source at its revision) and a kind-33
/// remote decision (prior actual at its revision). Walking those observations,
/// the proofs' source -> target edges and the current row in revision order,
/// any unexplained change means a successful Apply's proof is missing; mount
/// refuses it. Proofs are never rebuilt.
///
/// Legitimate states without a proof, deliberately not refused:
/// - The baseline before the first observation: the native/imported physical
///   scope and generation (account inventory seed at timestamp zero, future
///   migration import) carry no Rust history and may be any scope/generation.
/// - Generation alone: cancellation, a local change back to actual and a remote
///   kind-33 return to actual each advance generation without a conversion, so
///   generation never implies a proof.
/// - Pending choices and remote decisions, which keep actual unchanged.
/// - A rejected Apply (`ScopeApplicationBlocked`), which changes nothing.
fn check_actual_history(
    db: &Connection,
    conversions: Vec<(i64, phi_core::pins::Scope, phi_core::pins::Scope)>,
) -> Result<(), Error> {
    use phi_core::pins::Scope;
    // (revision, order, before, after). One transaction never both records a
    // choice and converts; observations sort first at an equal revision.
    let mut events: Vec<(i64, u8, Scope, Scope)> = pin_scope::remote::observed_actual(db)?
        .into_iter()
        .map(|(revision, actual)| (revision, 0, actual, actual))
        .collect();
    let mut q = db.prepare("SELECT result FROM command_receipts")?;
    let mut rows = q.query([])?;
    while let Some(row) = rows.next()? {
        let raw: Vec<u8> = row.get(0)?;
        // Receipt decoding errors are owned by the general receipt validator.
        if let Ok(Outcome::PinScopeRequested { revision, intent }) = Outcome::decode(&raw) {
            events.push((revision.get(), 0, intent.source, intent.source));
        }
    }
    events.extend(
        conversions
            .into_iter()
            .map(|(revision, source, target)| (revision, 1, source, target)),
    );
    events.sort_by_key(|e| (e.0, e.1));
    let mut current: Option<Scope> = None;
    for (_, _, before, after) in events {
        if current.is_some_and(|c| c != before) {
            return Err(Error::InvalidData);
        }
        current = Some(after);
    }
    let actual: Option<i64> = db
        .query_row(
            "SELECT actual_pin_scope FROM data_settings WHERE singleton=1",
            [],
            |r| r.get(0),
        )
        .optional()?;
    if let (Some(expected), Some(actual)) = (current, actual) {
        let actual = u8::try_from(actual)
            .ok()
            .and_then(phi_core::pins::scope::scope_from_number)
            .ok_or(Error::InvalidData)?;
        if actual != expected {
            return Err(Error::InvalidData);
        }
    }
    Ok(())
}

/// Read completed local-domain origins, including currently unmapped owners.
/// Later edits do not rewrite this history or grant a current wire association.
pub(in crate::data) fn origins(db: &Connection) -> Result<Vec<pin_allocation::ScopeOrigin>, Error> {
    let mut q = db.prepare(&format!(
        "SELECT {COLUMNS},length(evidence) FROM lifecycle_journals WHERE kind=31 ORDER BY expected_revision,operation_uuid"
    ))?;
    let mut rows = q.query([])?;
    let mut result = Vec::new();
    let mut seen = BTreeSet::new();
    let mut remaining = wire::MAX_MESSAGE_BYTES;
    while let Some(row) = rows.next()? {
        let (plan, digest, links) = decode_frame_shaped(row)?;
        check_receipts(db, &plan, true)?;
        // A v23 candidate that took over a retired backup keeps that row's ID;
        // the recomputed links name every candidate's row in candidate order
        // (the shape check's recomputation, the same `materialize`).
        let rows = if merge::is_merge(plan.version) {
            Some(links)
        } else {
            None
        };
        for allocation in &plan.allocations {
            if allocation.ordinal == 0 {
                continue;
            }
            let local = match &rows {
                Some(links) => links
                    .get(usize::try_from(allocation.candidate).map_err(invalid)?)
                    .ok_or(Error::InvalidData)?
                    .0
                    .clone(),
                None => generate_local_tab_id(
                    plan.request.store,
                    plan.pending.operation,
                    allocation.candidate,
                ),
            };
            let profile_bytes = match &allocation.owner {
                Owner::Space { profile, .. } => profile.as_str().len(),
                _ => 0,
            };
            let bytes = 512usize
                .checked_add(local.as_str().len())
                .and_then(|n| n.checked_add(local.as_str().len()))
                .and_then(|n| n.checked_add(allocation.source.as_str().len()))
                .and_then(|n| n.checked_add(allocation.owner.canonical_key().1.len()))
                .and_then(|n| n.checked_add(profile_bytes))
                .and_then(|n| n.checked_add(allocation.base.as_str().len()))
                .and_then(|n| n.checked_add(allocation.target.as_str().len()))
                .ok_or(Error::UnsupportedState)?;
            remaining = remaining
                .checked_sub(bytes)
                .ok_or(Error::UnsupportedState)?;
            if !seen.insert(local.clone()) {
                return Err(Error::InvalidData);
            }
            result.push(pin_allocation::ScopeOrigin {
                store: plan.request.store,
                completion: plan.request.operation,
                transition: plan.pending.operation,
                completion_digest: digest,
                row: local,
                source: allocation.source.clone(),
                owner: allocation.owner.clone(),
                base: allocation.base.clone(),
                target: allocation.target.clone(),
                ordinal: allocation.ordinal,
                rule_version: allocation.rule_version,
                revision: plan.view.next().map_err(invalid)?,
                sequence: plan.sequence,
                generation: Generation::new(plan.pending.intent.generation.get() + 1)
                    .map_err(invalid)?,
            });
        }
    }
    Ok(result)
}

/// Conversion provenance for late updates of converted sources (M4 review
/// fix, 2026-11-04): every completed kind-31 record, in completion order,
/// names each converted target row and the source rows it was produced from.
/// The list is recomputed from the validated record by the same materializer
/// that mount uses; nothing new is stored and no format changes.
pub(in crate::data) fn links(db: &Connection) -> Result<Vec<(LocalTabId, Vec<LocalTabId>)>, Error> {
    let mut q = db.prepare(&format!(
        "SELECT {COLUMNS},length(evidence) FROM lifecycle_journals WHERE kind=31 ORDER BY expected_revision,operation_uuid"
    ))?;
    let mut rows = q.query([])?;
    let mut result = Vec::new();
    while let Some(row) = rows.next()? {
        // The shape check's recomputation, the same `materialize`.
        let (plan, _, links) = decode_frame_shaped(row)?;
        check_receipts(db, &plan, true)?;
        result.extend(links);
    }
    Ok(result)
}

/// The wire identity each converted source row held when its conversion was
/// recorded (exact live claims and retained physical reservations of every
/// completed kind-31 record). Recomputed, never stored; used by the late death
/// propagation (review R-g2-8) to recognise a converted source whose identity
/// later died remotely.
pub(in crate::data) fn source_identities(
    db: &Connection,
) -> Result<BTreeMap<LocalTabId, (phi_core::pin_identity::Key, i64)>, Error> {
    let mut q = db.prepare(&format!(
        "SELECT {COLUMNS},length(evidence) FROM lifecycle_journals WHERE kind=31 ORDER BY expected_revision,operation_uuid"
    ))?;
    let mut rows = q.query([])?;
    let mut result = BTreeMap::new();
    while let Some(row) = rows.next()? {
        let (plan, _) = decode_row(db, row)?;
        // The field-stamp floor the converted copy started from: the source's
        // title, URL and split stamps, and a reserved changed-link stamp.
        let reserved = plan.stamp.unwrap_or(0);
        for raw in &plan.runtime.cursors {
            let cursor = crate::pin_repairs::cursor::decode(raw).map_err(invalid)?;
            let floor = field_floor(cursor.seed.entity()).max(reserved);
            result.insert(cursor.claim, (cursor.key, floor));
        }
        for raw in &plan.runtime.retained {
            let image = pins::retained::metadata(raw)?;
            if let Some(physical) = image.physical {
                let floor = field_floor(physical.seed.entity()).max(reserved);
                result.insert(physical.row, (image.key, floor));
            }
        }
    }
    Ok(result)
}

/// The newest title, URL or split-reference stamp of a Pin projection. Rank is
/// excluded: placements re-stamp ranks without a user edit of the copy.
pub(in crate::data) fn field_floor(entity: &wire::PhiEntity) -> i64 {
    let Some(wire::EntityKind::PinTab(pin)) = &entity.kind else {
        return 0;
    };
    [&pin.title, &pin.url, &pin.split_partner_uuid]
        .into_iter()
        .filter_map(|v| v.as_ref().map(|v| v.updated_at_ms))
        .max()
        .unwrap_or(0)
}

/// Exact terminal proof for a completed local scope repair. The caller checks
/// its forward reference; decode_row checks the reverse original source/choice.
pub(super) fn by_operation(
    db: &Connection,
    operation: OperationId,
) -> Result<Option<(Plan, [u8; 32])>, Error> {
    let mut q=db.prepare(&format!("SELECT {COLUMNS},length(evidence) FROM lifecycle_journals WHERE kind=31 AND target_identity=?"))?;
    let mut rows = q.query([operation.as_bytes().as_slice()])?;
    let result = rows.next()?.map(|row| decode_row(db, row)).transpose()?;
    if rows.next()?.is_some() {
        return Err(Error::InvalidData);
    }
    Ok(result)
}

pub(in crate::data) fn verify_operation(
    db: &Connection,
    request: &Request,
    outcome: &Outcome,
) -> Result<(), Error> {
    let (plan, _) = by_operation(db, request.operation)?.ok_or(Error::InvalidData)?;
    if plan.request != *request || *outcome != Outcome::Changed(plan.view.next().map_err(invalid)?)
    {
        return Err(Error::InvalidData);
    }
    Ok(())
}
