//! Exact live claims and unchanged retained obligations have separate roles.
//! Snapshot bindings describe authority; target projections grant no new claim.
use super::*;
use phi_core::pin_identity::{self, Key, Seed};

#[derive(Clone, Default, Eq, PartialEq)]
pub(super) struct Snapshot {
    pub bindings: Vec<(Owner, Option<wire::PinOwner>)>,
    pub cursors: Vec<Vec<u8>>,
    /// Complete typed lifecycle obligations. A physical reservation owns its
    /// original row, but grants no server association or publication permission.
    pub retained: Vec<Vec<u8>>,
}
impl Snapshot {
    /// Exact local identity ownership. Only `cursors` additionally grants the
    /// accepted server authority required by the existing-claim merge planner.
    pub fn physical_reservations(&self) -> Result<BTreeMap<LocalTabId, Key>, Error> {
        let mut result = BTreeMap::new();
        for raw in &self.cursors {
            let c = crate::pin_repairs::cursor::decode(raw).map_err(invalid)?;
            if result.insert(c.claim, c.key).is_some() {
                return Err(Error::InvalidData);
            }
        }
        for raw in &self.retained {
            let image = pins::retained::metadata(raw)?;
            if let Some(physical) = image.physical
                && result.insert(physical.row, image.key).is_some()
            {
                return Err(Error::InvalidData);
            }
        }
        Ok(result)
    }
    /// Reserved identities enter the same full candidate/partner closure as
    /// local ambiguity. They are never offered as a physical contribution.
    pub fn affected(
        &self,
        plan: &Plan,
        proposals: &[scope::allocation::Proposal],
        seeds: &BTreeMap<LocalTabId, Option<Seed>>,
    ) -> Result<BTreeSet<u64>, Error> {
        let mut affected = BTreeSet::new();
        if self.retained.is_empty() {
            return Ok(affected);
        }
        let mut keys = pin_identity::ConflictIndex::default();
        for raw in &self.retained {
            keys.insert(&pins::retained::inspect(raw, plan.request.store, plan.view)?.key);
        }
        for proposal in proposals {
            let a = &proposal.allocation;
            let owner = self
                .bindings
                .iter()
                .find(|(owner, _)| owner.canonical_key() == a.owner.canonical_key())
                .ok_or(Error::InvalidData)?
                .1
                .as_ref()
                .ok_or_else(blocked)?;
            let lineage = seeds
                .get(&a.source)
                .and_then(Option::as_ref)
                .filter(|s| {
                    pin_identity::local_lineages_equal(s.key().lineage(), a.target.as_str())
                })
                .map(|s| s.key().lineage().to_owned())
                .unwrap_or_else(|| pin_identity::local_lineage_key(a.target.as_str()));
            if keys.conflicts(&Key::new(lineage, owner.clone()).map_err(invalid)?) {
                affected.extend(&proposal.members);
            }
        }
        Ok(affected)
    }
    /// The writer advances the database revision, but must preserve every
    /// terminal cursor cell and its lifecycle authority. Capture cutoffs alone
    /// are not part of that physical equality check.
    pub fn same_state(&self, other: &Self) -> Result<bool, Error> {
        if self.bindings != other.bindings || self.cursors != other.cursors {
            return Ok(false);
        }
        let normalize = |rows: &[Vec<u8>]| {
            rows.iter()
                .map(|raw| pins::retained::comparison(raw))
                .collect::<Result<Vec<_>, Error>>()
        };
        Ok(normalize(&self.retained)? == normalize(&other.retained)?)
    }
}
fn owners(inventory: &Inventory, reserved_space: bool) -> Vec<Owner> {
    let mut owners = vec![Owner::App];
    owners.extend(inventory.profiles.iter().cloned().map(Owner::Profile));
    owners.extend(inventory.spaces.iter().map(|(s, p)| Owner::Space {
        profile: p.clone(),
        space: if reserved_space && s.as_str() == "default-space" {
            SpaceRef::Default
        } else {
            SpaceRef::Space(s.clone())
        },
    }));
    owners.sort();
    owners
}
pub(super) fn capture(
    db: &Connection,
    inventory: &Inventory,
    reserved_space: bool,
) -> Result<Snapshot, Error> {
    let mut remaining = wire::MAX_MESSAGE_BYTES;
    // Reject before allocating cursor payloads, then charge exact snapshots.
    budget::registered(db, 15, "kind=4")?;
    budget::registered(db, 16, "kind=4")?;
    budget::registered(db, 13, "1")?;
    budget::registered(db, 14, "1")?;
    let birthdays:i64=db.query_row("SELECT COALESCE((SELECT length(CAST(birthday AS BLOB)) FROM sync_state),0)*(SELECT count(*) FROM entity_cursors WHERE kind=4)",[],|r|r.get(0))?;
    if birthdays < 0 || birthdays > remaining as i64 {
        return Err(blocked());
    }
    let mut bindings = Vec::new();
    for owner in owners(inventory, reserved_space) {
        let wire = pins::wire_owner(db, &owner)?;
        budget::spend(
            &mut remaining,
            64 + owner.canonical_key().1.len()
                + wire.as_ref().map_or(0, |w| match w {
                    wire::PinOwner::App => 0,
                    wire::PinOwner::Profile(v) | wire::PinOwner::Space(v) => v.len(),
                }),
        )?;
        bindings.push((owner, wire));
    }
    let mut q = db.prepare("SELECT identity FROM entity_cursors WHERE kind=4 ORDER BY identity")?;
    let mut cursors = Vec::new();
    let mut retained = Vec::new();
    for key in q.query_map([], |r| r.get::<_, Vec<u8>>(0))? {
        let key = Key::decode(&key?).map_err(invalid)?;
        if let Some(evidence) = crate::pin_repairs::cursor::capture(db, &key).map_err(invalid)? {
            budget::spend(&mut remaining, 8 + evidence.bytes.len())?;
            cursors.push(evidence.bytes);
        } else if let Some(evidence) = pins::retained::capture(db, &key)? {
            budget::spend(&mut remaining, 8 + evidence.len())?;
            retained.push(evidence);
        } else {
            return Err(blocked());
        }
    }
    let terminal_keys = retained
        .iter()
        .map(|raw| pins::retained::metadata(raw).map(|i| i.key.encode()))
        .collect::<Result<BTreeSet<_>, _>>()?;
    let mut q = db.prepare("SELECT identity FROM live_rejections WHERE kind=4")?;
    for key in q.query_map([], |r| r.get::<_, Vec<u8>>(0))? {
        // A tagged lifecycle original must own the unchanged rejection image.
        if !terminal_keys.contains(&key?) {
            return Err(blocked());
        }
    }
    superseded_arrivals(db, &cursors, &retained)?;
    Ok(Snapshot {
        bindings,
        cursors,
        retained,
    })
}
/// Older retained envelopes grant no identity authority. Admit their terminal
/// disposition only with a closed current claim and the exact newer landed
/// envelope or request-bound live ACK, or an absent cursor with a typed retirement
/// and exact consumed death.
/// Both paths retain the account, tag, server association and version ordering.
fn superseded_arrivals(
    db: &Connection,
    cursors: &[Vec<u8>],
    terminals: &[Vec<u8>],
) -> Result<(), Error> {
    let mut claims = BTreeMap::new();
    for raw in cursors {
        let cursor = crate::pin_repairs::cursor::decode(raw).map_err(invalid)?;
        let tag = phi_core::merge::client_tag_hash(&cursor.key.client_tag());
        if claims.insert(tag, cursor).is_some() {
            return Err(blocked());
        }
    }
    let mut retired = BTreeMap::new();
    for key in pins::expiry::retained_keys(db)? {
        let tag = key.tag().map_err(invalid)?;
        if retired.get(&tag).is_some_and(|old| old != &key) {
            return Err(Error::InvalidData);
        }
        retired.insert(tag, key);
    }
    let mut retained_by_tag = BTreeMap::new();
    for raw in terminals {
        let terminal = pins::retained::metadata(raw)?;
        let key = phi_core::sync::prepared::EntityKey {
            kind: phi_core::projection::Kind::Pin,
            identity: terminal.key.encode(),
        };
        let tag = key.tag().map_err(invalid)?;
        if retired.get(&tag).is_some_and(|old| old != &key) {
            return Err(Error::InvalidData);
        }
        if pins::retained::death_bound(raw)?.is_some() || terminal.terminal {
            retired.insert(tag.clone(), key);
        }
        if retained_by_tag.insert(tag, (terminal, raw)).is_some() {
            return Err(blocked());
        }
    }
    let mut q = db.prepare("SELECT birthday,tag_hash,server_id,server_version,resolved_by_version,disposition FROM unreadable_arrivals WHERE inferred_kind=4 AND disposition IN(2,4)")?;
    let mut rows = q.query([])?;
    while let Some(row) = rows.next()? {
        let birthday: String = row.get(0)?;
        let tag: String = row.get(1)?;
        let server: String = row.get(2)?;
        let old: i64 = row.get(3)?;
        let newer: i64 = row.get(4)?;
        if row.get::<_, i64>(5)? == 2 {
            let Some(key) = retired.get(&tag) else {
                // Review R-g2-8: held input of an identity this replica never
                // claimed, superseded by that identity's held death (for
                // example a peer's converted copy and its later deletion,
                // both held by a pending choice), has no local cursor or
                // retirement (`capture` puts every Pin cursor into `claims`
                // or `retained`). It cannot be a conversion source and stays
                // raw for ordinary landing after Apply.
                if !claims.contains_key(&tag)
                    && !retained_by_tag.contains_key(&tag)
                    && db.query_row("SELECT EXISTS(SELECT 1 FROM unreadable_arrivals WHERE birthday=? AND tag_hash=? AND server_id=? AND server_version=? AND reason=5 AND disposition=3)", params![birthday,tag,server,newer], |r|r.get::<_,bool>(0))?
                {
                    continue;
                }
                return Err(blocked());
            };
            if claims.contains_key(&tag)
                || newer <= old
                || retained_by_tag.get(&tag).is_some_and(|(t, raw)| t.context.0 != birthday || !pins::retained::death_bound(raw).is_ok_and(|b|b.is_some_and(|(s,v)|s==server && v>=newer)))
                || !db.query_row("SELECT EXISTS(SELECT 1 FROM unreadable_arrivals WHERE birthday=? AND tag_hash=? AND server_id=? AND server_version=? AND reason=5 AND disposition=7)", params![birthday,tag,server,newer], |r|r.get::<_,bool>(0))?
                || !pins::validate_deletion_receipt(db, key, &server, newer)?
            {
                return Err(blocked());
            }
            continue;
        }
        let (key, context, claim_server, version, local) = if let Some(claim) = claims.get(&tag) {
            (
                claim.key.clone(),
                claim.context.clone(),
                Some(claim.server.as_str().to_owned()),
                claim.version.get(),
                Some(claim.claim.clone()),
            )
        } else if let Some((image, raw)) = retained_by_tag.get(&tag) {
            let bound = pins::retained::supersession_bound(raw)?;
            (
                image.key.clone(),
                image.context.clone(),
                bound.as_ref().map(|(s, _)| s.clone()),
                bound.map_or(0, |(_, v)| v),
                pins::retained::historical_claim(db, raw)?,
            )
        } else {
            return Err(blocked());
        };
        if context.0 != birthday
            || claim_server.as_deref() != Some(&server)
            || newer <= old
            || version < newer
        {
            return Err(blocked());
        }
        let pulled = db.query_row("SELECT EXISTS(SELECT 1 FROM unreadable_arrivals WHERE birthday=? AND tag_hash=? AND server_id=? AND server_version=? AND inferred_kind=4 AND reason=3 AND disposition=10)", params![birthday,tag,server,newer], |r| r.get::<_,bool>(0))?;
        if !pulled {
            let Some(local) = local else {
                return Err(blocked());
            };
            if !sync::journal::has_live_claim_receipt(
                db,
                &phi_core::sync::prepared::EntityKey {
                    kind: phi_core::projection::Kind::Pin,
                    identity: key.encode(),
                },
                (&birthday, context.1),
                local.as_str(),
                (&server, newer),
            )? {
                return Err(blocked());
            }
        }
    }
    Ok(())
}
/// Whether a held live copy of the awaited lineage under the conversion's
/// target scope is the converted partner (R-g2-8b). Tests may restore the
/// earlier rule to write records with it.
fn converted_copy_rule() -> bool {
    #[cfg(test)]
    if crate::data::tests::PRE_RG2_8B_CARRIERS.with(std::cell::Cell::get) {
        return false;
    }
    true
}
/// Whether a wire Pin owner belongs to `scope`.
fn owner_in_scope(owner: &wire::PinOwner, scope: phi_core::pins::Scope) -> bool {
    matches!(
        (owner, scope),
        (wire::PinOwner::App, phi_core::pins::Scope::App)
            | (wire::PinOwner::Profile(_), phi_core::pins::Scope::Profile)
            | (wire::PinOwner::Space(_), phi_core::pins::Scope::Space)
    )
}
/// The native local-lineage form of an awaiting seed's split reference.
pub(super) fn awaited_lineage(seed: &Seed) -> Result<String, Error> {
    let Some(wire::EntityKind::PinTab(pin)) = &seed.entity().kind else {
        return Err(Error::InvalidData);
    };
    Ok(pin_identity::local_lineage_key(
        wire::value(&pin.split_partner_uuid).str(),
    ))
}
fn row_seed(raw: &[u8]) -> Result<Option<Seed>, Error> {
    let image = pin_evidence::decode_original(raw).map_err(invalid)?;
    match cell(&image, 36)? {
        ValueRef::Null => Ok(None),
        ValueRef::Blob(raw) => Seed::decode(raw).map(Some).map_err(invalid),
        _ => Err(Error::InvalidData),
    }
}
pub(super) fn has_seeds(before: &[Vec<u8>]) -> Result<bool, Error> {
    before
        .iter()
        .try_fold(false, |has, raw| Ok(has || row_seed(raw)?.is_some()))
}
impl Snapshot {
    pub fn high(&self) -> Result<i64, Error> {
        let high = self
            .retained
            .iter()
            .try_fold(0, |high, raw| -> Result<i64, Error> {
                Ok(high.max(pins::retained::metadata(raw)?.high))
            })?;
        self.cursors.iter().try_fold(high, |high, raw| {
            Ok(high.max(
                crate::pin_repairs::cursor::decode(raw)
                    .map_err(invalid)?
                    .high_water,
            ))
        })
    }
    pub fn bytes(&self) -> Result<usize, Error> {
        let mut remaining = wire::MAX_MESSAGE_BYTES;
        for (o, w) in &self.bindings {
            budget::spend(
                &mut remaining,
                64 + o.canonical_key().1.len()
                    + w.as_ref().map_or(0, |w| match w {
                        wire::PinOwner::App => 0,
                        wire::PinOwner::Profile(v) | wire::PinOwner::Space(v) => v.len(),
                    }),
            )?;
        }
        for raw in self.cursors.iter().chain(&self.retained) {
            budget::spend(&mut remaining, 8 + raw.len())?;
        }
        Ok(wire::MAX_MESSAGE_BYTES - remaining)
    }
    pub fn seeds(&self, plan: &Plan) -> Result<BTreeMap<LocalTabId, Option<Seed>>, Error> {
        if plan.version < 4 {
            if *self != Self::default() {
                return Err(Error::InvalidData);
            }
            return Ok(BTreeMap::new());
        }
        if self
            .bindings
            .iter()
            .map(|(o, _)| o)
            .ne(owners(&plan.inventory, plan.version >= 7).iter())
        {
            return Err(Error::InvalidData);
        }
        for (o, w) in &self.bindings {
            match (o, w) {
                (Owner::App, Some(wire::PinOwner::App))
                | (Owner::Profile(_), Some(wire::PinOwner::Profile(_)))
                | (Owner::Space { .. }, Some(wire::PinOwner::Space(_)))
                | (Owner::Profile(_) | Owner::Space { .. }, None) => (),
                _ => return Err(Error::InvalidData),
            }
            if let Some(wire::PinOwner::Profile(v) | wire::PinOwner::Space(v)) = w {
                phi_core::ids::AccountName::new(v.clone()).map_err(invalid)?;
            }
        }
        let mut seeds = BTreeMap::new();
        let mut rows = BTreeMap::new();
        for raw in &plan.before {
            let row = scope_row(raw, 4)?;
            let seed = row_seed(raw)?;
            // An unclaimed converted row may keep a dead-partner awaiting
            // projection (P4 dead-partner equality, review R-g2-1b).
            if let Some(s) = &seed
                && ((s.awaiting_partner() && !self.death_matched(plan, s, &row.row)?)
                    || !pin_identity::local_lineages_equal(
                        s.key().lineage(),
                        row.row.lineage.as_str(),
                    ))
            {
                return Err(blocked());
            }
            seeds.insert(row.row.id.clone(), seed);
            rows.insert(row.row.id.clone(), row);
        }
        let mut previous = None;
        let mut context = None;
        let mut claims = BTreeSet::new();
        for raw in &self.cursors {
            let cursor = crate::pin_repairs::cursor::decode(raw).map_err(invalid)?;
            let row = rows.get(&cursor.claim).ok_or(Error::InvalidData)?;
            let binding = self
                .bindings
                .iter()
                .find(|(o, _)| o.canonical_key() == row.row.owner.canonical_key())
                .ok_or_else(blocked)?;
            if (cursor.has_partner_wait && !self.death_matched(plan, &cursor.seed, &row.row)?)
                || row.row.dormant
                || binding.1.as_ref() != Some(cursor.key.owner())
                || !pin_identity::local_lineages_equal(
                    cursor.key.lineage(),
                    row.row.lineage.as_str(),
                )
                || !claims.insert(cursor.claim.clone())
                || previous.as_ref().is_some_and(|p| p >= &cursor.key.encode())
                || context.as_ref().is_some_and(|c| c != &cursor.context)
            {
                return Err(blocked());
            }
            previous = Some(cursor.key.encode());
            context = Some(cursor.context);
            seeds.insert(cursor.claim, cursor.seed.into());
        }
        let mut terminal_keys = BTreeSet::new();
        for raw in &self.retained {
            let image = pins::retained::inspect(raw, plan.request.store, plan.view)?;
            if context.as_ref().is_some_and(|c| c != &image.context)
                || !terminal_keys.insert(image.key.encode())
                || self.cursors.iter().any(|raw| {
                    crate::pin_repairs::cursor::decode(raw).is_ok_and(|c| c.key == image.key)
                })
            {
                return Err(Error::InvalidData);
            }
            context = Some(image.context);
            if let Some(physical) = image.physical {
                let row = rows.get(&physical.row).ok_or(Error::InvalidData)?;
                let binding = self
                    .bindings
                    .iter()
                    .find(|(o, _)| o.canonical_key() == row.row.owner.canonical_key())
                    .ok_or_else(blocked)?;
                if (physical.seed.awaiting_partner()
                    && !self.death_matched(plan, &physical.seed, &row.row)?)
                    || row.row.dormant
                    || binding.1.as_ref() != Some(image.key.owner())
                    || !pin_identity::local_lineages_equal(
                        image.key.lineage(),
                        row.row.lineage.as_str(),
                    )
                    || !claims.insert(physical.row.clone())
                {
                    return Err(blocked());
                }
                seeds.insert(physical.row, Some(physical.seed));
            }
        }
        if self
            .retained
            .iter()
            .map(|raw| pins::retained::metadata(raw).map(|i| i.key.encode()))
            .collect::<Result<Vec<_>, _>>()?
            .iter()
            .ne(terminal_keys.iter())
        {
            return Err(Error::InvalidData);
        }
        // Recheck original content against the effective projection, including
        // explicit local edits and the exact established partner spelling.
        for raw in &plan.before {
            let image = pin_evidence::decode_original(raw).map_err(invalid)?;
            let id = LocalTabId::new(image.row().into()).map_err(invalid)?;
            let Some(seed) = &seeds[&id] else { continue };
            phi_core::projection::validate_known_scalars(seed.entity()).map_err(invalid)?;
            let Some(wire::EntityKind::PinTab(pin)) = &seed.entity().kind else {
                return Err(Error::InvalidData);
            };
            if !phi_core::rank::is_legal(wire::value(&pin.rank).str())
                || !phi_core::url_input::is_serialized(wire::value(&pin.url).str())
            {
                return Err(Error::InvalidData);
            }
            let intent = match cell(&image, 35)? {
                ValueRef::Null => phi_core::local_intent::Intents::default(),
                ValueRef::Blob(v) => phi_core::local_intent::Intents::decode(v).map_err(invalid)?,
                _ => return Err(Error::InvalidData),
            };
            let partner = rows[&id]
                .row
                .split_partner
                .as_ref()
                .map(|p| -> Result<String, Error> {
                    let row = rows.get(p).ok_or(Error::InvalidData)?;
                    Ok(seeds[p]
                        .as_ref()
                        .map(|s| s.key().lineage().to_owned())
                        .unwrap_or_else(|| {
                            pin_identity::local_lineage_key(row.row.lineage.as_str())
                        }))
                })
                .transpose()?
                .unwrap_or_default();
            use phi_core::local_intent::Field;
            // A death-matched partner wait projects like the stable-scope
            // validator: no physical partner, no split intent, and the
            // retained baseline reference is kept as is (never an unlink).
            let awaiting = seed.awaiting_partner();
            if awaiting
                && (rows[&id].row.split_partner.is_some()
                    || intent.get(Field::SplitPartner).is_some())
            {
                return Err(blocked());
            }
            for (field, saved, value) in [
                (Field::Title, &pin.title, rows[&id].content.title.as_str()),
                (Field::Url, &pin.url, rows[&id].content.url.as_str()),
                (
                    Field::SplitPartner,
                    &pin.split_partner_uuid,
                    partner.as_str(),
                ),
            ] {
                // Slice 6: a pair from a two-member list (effective partner).
                let effective = (field == Field::SplitPartner && intent.get(field).is_none())
                    .then(|| phi_core::split_wire::effective_partner(pin));
                let accepted = effective.as_deref().unwrap_or_else(|| {
                    intent
                        .get(field)
                        .or(saved.as_ref())
                        .map_or("", wire::SettingValue::str)
                });
                if field == Field::SplitPartner && awaiting {
                    continue;
                }
                if if field == Field::SplitPartner {
                    !pin_identity::local_lineages_equal(accepted, value)
                } else {
                    accepted != value
                } {
                    return Err(blocked());
                }
            }
        }
        Ok(seeds)
    }
    /// A recorded partner wait is a stable state once the partner's remote
    /// death is matched (sync-design "Pin remote-death transaction", owner
    /// decision 2026-10-31), tested at lineage level ([`Self::dead_lineage`],
    /// P4 dead-partner equality, review R-g2-1b). Only then does the conversion
    /// stage the survivor as a single Pin that keeps its awaiting projection
    /// (no fabricated unlink).
    fn death_matched(
        &self,
        plan: &Plan,
        seed: &Seed,
        row: &phi_core::pins::Row,
    ) -> Result<bool, Error> {
        if row.split_partner.is_some() {
            return Ok(false);
        }
        self.dead_lineage(plan, &awaited_lineage(seed)?, row.owner.scope())
    }
    /// P4 dead-partner equality (review R-g2-1b, 2026-11-04), condition (iii):
    /// lineage `L`'s remote death is matched locally and nothing captured
    /// carries `L` live. Some retained image of lineage `L`, under any owner,
    /// keeps a bound remote death with no physical row and a positive version.
    /// No live carrier exists in `scope`, the waiting Pin's own scope: no
    /// held input of lineage `L` in any owner, and no non-dormant row of
    /// `scope` with lineage `L`, nor a claim or physical reservation held by
    /// such a row. Rows and claims of another scope cannot satisfy the wait;
    /// for a conversion source `scope` is the actual scope, so they cannot
    /// materialize `L` in the conversion's target either. Lineage identifies the partner Pin;
    /// owner differences come only from scope copies. Any revival of `L`
    /// fails this test, so the ordinary missing-partner rule decides.
    pub fn dead_lineage(
        &self,
        plan: &Plan,
        lineage: &str,
        scope: phi_core::pins::Scope,
    ) -> Result<bool, Error> {
        if lineage.is_empty() {
            return Ok(false);
        }
        let equal = |other: &str| pin_identity::local_lineages_equal(other, lineage);
        let mut active = BTreeMap::new();
        for raw in &plan.before {
            let row = scope_row(raw, plan.version)?.row;
            let live = !row.dormant && row.owner.scope() == scope;
            if live && equal(row.lineage.as_str()) {
                return Ok(false);
            }
            active.insert(row.id, live);
        }
        let claimed_live = |row: &LocalTabId| active.get(row).copied().unwrap_or(true);
        for raw in &self.cursors {
            let cursor = crate::pin_repairs::cursor::decode(raw).map_err(invalid)?;
            if equal(cursor.key.lineage()) && claimed_live(&cursor.claim) {
                return Ok(false);
            }
        }
        for pin in plan.inputs.held_pins()? {
            // R-g2-8b (acceptor's ruling 2026-11-11): a held live copy of `L`
            // under an owner of the conversion's target scope is the converted
            // Pin of `L` that the initiator published; it is the partner the
            // arrival pair supplies and lands right after Apply, completing
            // the wait. It is not a live carrier of a local source of `L`.
            if equal(&pin.pin_uuid)
                && !(converted_copy_rule()
                    && owner_in_scope(&pin.owner, plan.pending.intent.target))
            {
                return Ok(false);
            }
        }
        let mut dead = false;
        for raw in &self.retained {
            let image = pins::retained::inspect(raw, plan.request.store, plan.view)?;
            if !equal(image.key.lineage()) {
                continue;
            }
            match &image.physical {
                Some(physical) if claimed_live(&physical.row) => return Ok(false),
                Some(_) => {}
                None => {
                    dead |= image.version > 0 && pins::retained::death_bound(raw)?.is_some();
                }
            }
        }
        Ok(dead)
    }
    /// The awaiting map of P4 dead-partner equality: each source row whose
    /// recorded projection awaits a split partner lineage `L` (its claimed
    /// cursor's wait, its retained live image's wait, or else its own
    /// row-cell seed) with no physical partner, no split intent and
    /// [`Self::dead_lineage`]. Derived only from the captured or recorded
    /// plan, so mount recomputes it exactly.
    pub fn awaiting(&self, plan: &Plan) -> Result<BTreeMap<LocalTabId, String>, Error> {
        let mut recorded = BTreeMap::new();
        for raw in &self.cursors {
            let cursor = crate::pin_repairs::cursor::decode(raw).map_err(invalid)?;
            if cursor.has_partner_wait {
                recorded.insert(cursor.claim, cursor.seed);
            }
        }
        for raw in &self.retained {
            let image = pins::retained::inspect(raw, plan.request.store, plan.view)?;
            if let Some(physical) = image.physical
                && physical.seed.awaiting_partner()
            {
                recorded.insert(physical.row, physical.seed);
            }
        }
        let mut result = BTreeMap::new();
        for raw in &plan.before {
            let row = scope_row(raw, plan.version)?.row;
            let seed = match recorded.remove(&row.id) {
                Some(seed) => seed,
                None => match row_seed(raw)? {
                    Some(seed) if seed.awaiting_partner() => seed,
                    _ => continue,
                },
            };
            let image = pin_evidence::decode_original(raw).map_err(invalid)?;
            let intent = match cell(&image, 35)? {
                ValueRef::Null => phi_core::local_intent::Intents::default(),
                ValueRef::Blob(v) => phi_core::local_intent::Intents::decode(v).map_err(invalid)?,
                _ => return Err(Error::InvalidData),
            };
            let lineage = awaited_lineage(&seed)?;
            if row.split_partner.is_none()
                && intent
                    .get(phi_core::local_intent::Field::SplitPartner)
                    .is_none()
                && self.dead_lineage(plan, &lineage, row.owner.scope())?
            {
                result.insert(row.id, lineage);
            }
        }
        Ok(result)
    }
    pub fn preserve_claims(
        &self,
        before: &[Vec<u8>],
        after: &[Vec<u8>],
        updates: &[matching::Claim],
    ) -> Result<(), Error> {
        self.preserve_claims_taking(before, after, updates, &BTreeSet::new())
    }
    /// [`Self::preserve_claims`] where the rows in `taken` are retired backups
    /// that a kind-31 v23 candidate took over (slice 4b): the row keeps its ID
    /// and live claim, and its image becomes the merged Pin's.
    pub fn preserve_claims_taking(
        &self,
        before: &[Vec<u8>],
        after: &[Vec<u8>],
        updates: &[matching::Claim],
        taken: &BTreeSet<LocalTabId>,
    ) -> Result<(), Error> {
        fn index(images: &[Vec<u8>]) -> Result<BTreeMap<&str, &[u8]>, Error> {
            images
                .iter()
                .map(|raw| {
                    Ok((
                        pin_evidence::decode_original(raw).map_err(invalid)?.row(),
                        raw.as_slice(),
                    ))
                })
                .collect()
        }
        let before = index(before)?;
        let images = after;
        let after = index(after)?;
        let mut claims = BTreeMap::new();
        for raw in &self.cursors {
            let cursor = crate::pin_repairs::cursor::decode(raw).map_err(invalid)?;
            if before.get(cursor.claim.as_str()) != after.get(cursor.claim.as_str())
                && !(taken.contains(&cursor.claim) && after.contains_key(cursor.claim.as_str()))
                && !updates.iter().any(|update| {
                    update.original.as_ref().is_some_and(|original| {
                        original.permits(
                            &cursor.claim,
                            before.get(cursor.claim.as_str()).copied(),
                            after.get(cursor.claim.as_str()).copied(),
                        )
                    })
                })
            {
                return Err(blocked());
            }
            claims.insert(cursor.claim, cursor.key);
        }
        for raw in &self.retained {
            let image = pins::retained::metadata(raw)?;
            if let Some(physical) = image.physical
                && (!before.contains_key(physical.row.as_str())
                    || before.get(physical.row.as_str()) != after.get(physical.row.as_str())
                    || claims.insert(physical.row, image.key).is_some())
            {
                return Err(blocked());
            }
        }
        if self.bindings.is_empty() {
            return Ok(());
        }
        let bindings = self
            .bindings
            .iter()
            .map(|(o, w)| (o.canonical_key(), w))
            .collect::<BTreeMap<_, _>>();
        let mut keys = self
            .retained
            .iter()
            .map(|raw| pins::retained::metadata(raw))
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .filter(|i| i.physical.is_none())
            .map(|i| i.key)
            .collect::<Vec<_>>();
        for raw in images {
            let row = scope_row(raw, 4)?.row;
            let key = if let Some(key) = claims.get(&row.id) {
                Some(key.clone())
            } else {
                bindings
                    .get(&row.owner.canonical_key())
                    .ok_or_else(blocked)?
                    .as_ref()
                    .map(|owner| {
                        Key::new(runtime_lineage(raw, &row)?, owner.clone()).map_err(invalid)
                    })
                    .transpose()?
            };
            if let Some(key) = key {
                if keys.iter().any(|old| pin_identity::conflicts(old, &key)) {
                    return Err(blocked());
                }
                keys.push(key);
            } else if !self.retained.is_empty() {
                // A missing owner mapping cannot prove disjointness from a
                // terminal reservation's wire identity.
                return Err(blocked());
            }
        }
        Ok(())
    }
    pub fn verify(&self, db: &Connection, plan: &Plan) -> Result<(), Error> {
        for raw in &self.retained {
            pins::retained::verify(db, raw, plan.request.store, plan.view)?;
        }
        Ok(())
    }
}
