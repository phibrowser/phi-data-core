//! Bounded read-only explanations. They grant no landing/repair authority.
use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Dependency {
    /// Request owner: exact retry/pull/ACK must settle possibly dispatched work.
    RequestOutcome,
    /// Publication owner: withdraw the obsolete never-dispatched reservation.
    UnsentRequest,
    /// Request owner: resolve an oversized request (a Pin commit or dependency)
    /// using its existing policy.
    RequestSize,
    /// Settings owner: authenticated supported scope interpretation must finish.
    Settings,
    /// Physical repair owner: a stable-scope repair case, or a decided current
    /// scope case whose application is still refused, must finish. Also the
    /// pending user decision on an undecided current scope case that was
    /// already reported as `RepairRequired` (review G2-F4, 2026-11-03): a
    /// decision, a superseding case or Cancel resumes it. `case` names the
    /// current scope case when one exists; it is `None` when only stable-scope
    /// repair cases hold.
    IdentityRepair { case: Option<OperationId> },
    /// Profile lifecycle owner: confirmed mapping/removal/native effect completes.
    /// A Profile under a deletion only; an absent Profile (M5 slice K3) holds
    /// no conversion.
    ProfileAvailability,
    /// Space lifecycle owner: confirmed hide/removal/retention completes.
    /// Only a hidden Space that still holds a Pin row (2026-12-13); the
    /// empty shell of a deleted Space holds no conversion.
    SpaceAvailability,
    /// Mapping owner: an explicit confirmed Profile/Space mapping becomes usable.
    OwnerMapping,
    /// Page owner: actual missing partner input closes the physical component.
    /// Observed for a claimed cursor waiting on its partner lineage and for
    /// held Pin input (claimed or unclaimed) that names a split partner no
    /// local row, cursor or other held input carries yet (M4 G2.14, owner
    /// decision 2026-11-03). Resume: the partner arrives; never Cancel.
    PartnerInput,
    /// Page owner: held Pin input that has no admissible kind-34 proof yet.
    /// A page replay or a newer version for that tag resumes it. Input held
    /// only because of the pending choice (with its proof) is never reported
    /// here (owner decision 2026-10-30). Also a claimed survivor whose partner
    /// died under its own owner while held input still carries a live
    /// converted copy of that lineage; the copy's propagated tombstone resumes
    /// it (review R-g2-8, 2026-11-10).
    PinInput,
    /// Key/decoder owner: usable key material or supported decoding becomes available.
    UnreadableInput,
    /// Raw ledger owner: newer authenticated evidence resolves the contradiction.
    ContradictoryInput,
    /// Recovery owner: preserve/export and explicitly repair unsupported local
    /// projection or capacity. Reported only when the case planner itself cannot
    /// represent the blocked state and no other category applies; never a
    /// catch-all. Repeating sync is not promised to resolve this. Besides the
    /// planner's own refusal, this covers a blocked conversion for which the
    /// planner finds no case while proven held Pin input exists (the seed-NULL
    /// shape: held input colliding with a converting identity whose local row
    /// has no projection evidence; M4 G2 fixes, 2026-11-03).
    LocalRecovery,
}

pub(super) fn capture(
    db: &Connection,
    store: StoreId,
    unrepresentable: bool,
    no_case: bool,
    case: Option<OperationId>,
) -> Result<Vec<Dependency>, Error> {
    use Dependency::*;
    let hidden_space = format!("SELECT {}", super::super::HIDDEN_SPACE_WITH_PINS);
    let mut result = Vec::new();
    // Fixed-size category set; no unbounded allocation of user rows or payloads.
    for (reason, sql) in [
        (
            RequestOutcome,
            "SELECT EXISTS(SELECT 1 FROM prepared_batches b WHERE b.status=1 AND (EXISTS(SELECT 1 FROM prepared_commits c WHERE c.batch_uuid=b.batch_uuid AND c.kind=4) OR EXISTS(SELECT 1 FROM prepared_dependencies d WHERE d.batch_uuid=b.batch_uuid AND d.dependency_kind=4)))",
        ),
        (
            UnsentRequest,
            "SELECT EXISTS(SELECT 1 FROM prepared_batches b WHERE b.status=0 AND (EXISTS(SELECT 1 FROM prepared_commits c WHERE c.batch_uuid=b.batch_uuid AND c.kind=4) OR EXISTS(SELECT 1 FROM prepared_dependencies d WHERE d.batch_uuid=b.batch_uuid AND d.dependency_kind=4)))",
        ),
        (
            RequestSize,
            "SELECT EXISTS(SELECT 1 FROM prepared_batches b WHERE b.status=3 AND (EXISTS(SELECT 1 FROM prepared_commits c WHERE c.batch_uuid=b.batch_uuid AND c.kind=4) OR EXISTS(SELECT 1 FROM prepared_dependencies d WHERE d.batch_uuid=b.batch_uuid AND d.dependency_kind=4)))",
        ),
        (
            IdentityRepair { case: None },
            "SELECT EXISTS(SELECT 1 FROM pin_identity_repairs WHERE status IN(0,1))",
        ),
        (
            ProfileAvailability,
            "SELECT EXISTS(SELECT 1 FROM profiles WHERE availability=1)",
        ),
        (SpaceAvailability, hidden_space.as_str()),
        (
            OwnerMapping,
            "SELECT EXISTS(SELECT 1 FROM tab_rows t WHERE t.row_kind=3 AND ((t.pin_owner_kind=1 AND NOT EXISTS(SELECT 1 FROM profile_mappings m WHERE m.local_id=t.pin_owner_id)) OR (t.pin_owner_kind=2 AND t.space_ref_kind<>0 AND NOT EXISTS(SELECT 1 FROM space_mappings m WHERE m.local_ref_kind=1 AND m.local_ref_id=t.space_id))))",
        ),
        (
            // Claimed waits are classified below; a death-matched wait is a
            // stable state, not a dependency (review R-g2-1).
            PartnerInput,
            "SELECT 0",
        ),
        (
            // Unknown-kind input counts only when recorded during the pending
            // choice (review R-g2-4); see `unknown_kind::held_during_choice`.
            UnreadableInput,
            "SELECT EXISTS(SELECT 1 FROM unreadable_arrivals WHERE disposition=0 AND reason=1)",
        ),
        (
            ContradictoryInput,
            "SELECT EXISTS(SELECT 1 FROM unreadable_arrivals WHERE reason=4 AND disposition IN(0,8))",
        ),
    ] {
        if db.query_row(sql, [], |r| r.get::<_, bool>(0))?
            || (reason == PartnerInput && (partner_wait_open(db)? || held_partner_missing(db)?))
            || (reason == UnreadableInput && super::super::unknown_kind::held_during_choice(db)?)
        {
            result.push(reason);
        }
    }
    // A decided current scope case whose application is still refused belongs
    // to the explicit repair owner, like a stable-scope physical repair. So
    // does an already reported, undecided current case: its owner is the
    // pending user decision (review G2-F4). The entry names the scope case.
    let stable = result
        .iter()
        .position(|d| matches!(d, IdentityRepair { .. }));
    if let Some(at) = stable
        && case.is_some()
    {
        result[at] = IdentityRepair { case };
    } else if stable.is_none()
        && (case.is_some() || super::super::scope_conversion::repair::decided_current(db, store)?)
    {
        let at = result
            .iter()
            .position(|d| {
                !matches!(
                    d,
                    RequestOutcome | UnsentRequest | RequestSize | IdentityRepair { .. }
                )
            })
            .unwrap_or(result.len());
        result.insert(at, IdentityRepair { case });
    }
    if unproven_pin_input(db)? || held_copy_wait(db)? {
        let at = result
            .iter()
            .position(|d| {
                !matches!(
                    d,
                    RequestOutcome
                        | UnsentRequest
                        | RequestSize
                        | IdentityRepair { .. }
                        | ProfileAvailability
                        | SpaceAvailability
                        | OwnerMapping
                        | PartnerInput
                )
            })
            .unwrap_or(result.len());
        result.insert(at, PinInput);
    }
    if sync::arrivals::held_for_key(
        db,
        &phi_core::sync::prepared::EntityKey {
            kind: phi_core::projection::Kind::Settings,
            identity: b"phi-settings".to_vec(),
        },
    )? {
        result.insert(0, Settings);
    }
    // Bounded: only when the case planner cannot represent the state (capacity,
    // unrepresented local rows, or an input relation no case can carry).
    if result.is_empty() && (unrepresentable || (no_case && held_proven_input(db)?)) {
        result.push(LocalRecovery);
    }
    Ok(result)
}

/// A Pin cursor waits for a split partner whose remote death is not matched.
/// The death-matched form is a stable state per sync-design "Pin remote-death
/// transaction" (owner decision 2026-10-31), so it is never `PartnerInput`.
/// Matching is at lineage level (`pins::dead_lineage`, P4 dead-partner equality,
/// review R-g2-1b): a scope copy's wait for `(L, target owner)` is matched by
/// the death of lineage `L` under the source owner.
fn partner_wait_open(db: &Connection) -> Result<bool, Error> {
    let mut q = db.prepare(
        "SELECT identity,pending_partner_lineage FROM entity_cursors WHERE kind=4 AND pending_partner_lineage IS NOT NULL",
    )?;
    let mut rows = q.query([])?;
    while let Some(row) = rows.next()? {
        let survivor = phi_core::pin_identity::Key::decode(&row.get::<_, Vec<u8>>(0)?)
            .map_err(|_| Error::InvalidData)?;
        let lineage = String::from_utf8(row.get(1)?).map_err(|_| Error::InvalidData)?;
        if !crate::data::pins::dead_lineage(db, &lineage, survivor.owner())?
            && !held_copy_of_dead_partner(db, &survivor, &lineage)?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Review R-g2-8 (2026-11-10): the survivor's partner died under the
/// survivor's own owner (its cursor keeps the tombstone association, no claim,
/// no live payload), but held input still carries a live copy of that lineage
/// under another owner: a peer's converted copy whose late death has not
/// propagated yet. The partner has arrived, so this is not `PartnerInput`; the
/// owner is the page owner and the resume event is a newer version of that
/// copy's tag (the propagated tombstone), as for `PinInput`.
fn held_copy_of_dead_partner(
    db: &Connection,
    survivor: &phi_core::pin_identity::Key,
    lineage: &str,
) -> Result<bool, Error> {
    let Ok(partner) =
        phi_core::pin_identity::Key::new(lineage.to_owned(), survivor.owner().clone())
    else {
        return Ok(false);
    };
    if !db.query_row(
        "SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=4 AND identity=? AND server_id IS NOT NULL AND server_version>0 AND local_claim IS NULL AND (server_payload IS NULL OR length(server_payload)=0))",
        [partner.encode()],
        |r| r.get::<_, bool>(0),
    )? {
        return Ok(false);
    }
    let held = match super::super::input::complete(db) {
        Ok(snapshot) => snapshot.held_pins()?,
        Err(Error::UnsupportedState) => return Ok(false),
        Err(error) => return Err(error),
    };
    Ok(held.iter().any(|pin| {
        pin.owner != *survivor.owner()
            && phi_core::pin_identity::local_lineages_equal(&pin.pin_uuid, lineage)
    }))
}

/// Whether any claimed wait is the `held_copy_of_dead_partner` shape.
fn held_copy_wait(db: &Connection) -> Result<bool, Error> {
    let mut q = db.prepare(
        "SELECT identity,pending_partner_lineage FROM entity_cursors WHERE kind=4 AND pending_partner_lineage IS NOT NULL",
    )?;
    let mut rows = q.query([])?;
    while let Some(row) = rows.next()? {
        let survivor = phi_core::pin_identity::Key::decode(&row.get::<_, Vec<u8>>(0)?)
            .map_err(|_| Error::InvalidData)?;
        let lineage = String::from_utf8(row.get(1)?).map_err(|_| Error::InvalidData)?;
        if !crate::data::pins::dead_lineage(db, &lineage, survivor.owner())?
            && held_copy_of_dead_partner(db, &survivor, &lineage)?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Held Pin input whose complete kind-34 proof set exists and is non-empty.
fn held_proven_input(db: &Connection) -> Result<bool, Error> {
    match super::super::input::complete(db) {
        Ok(snapshot) => Ok(!snapshot.records.is_empty()),
        Err(Error::UnsupportedState) => Ok(false),
        Err(error) => Err(error),
    }
}

/// Held, proven Pin input whose split partner has not arrived: its partner
/// lineage is carried by no local Pin row, no Pin cursor of the same owner and
/// no other held input, and is not a `pins::dead_lineage`. Bounded by the complete
/// held-input proof set; unproven input is `PinInput` instead.
fn held_partner_missing(db: &Connection) -> Result<bool, Error> {
    if !db.query_row(
        "SELECT EXISTS(SELECT 1 FROM unreadable_arrivals WHERE inferred_kind=4 AND reason=3 AND disposition=0)",
        [],
        |r| r.get::<_, bool>(0),
    )? {
        return Ok(false);
    }
    let pins = match super::super::input::complete(db) {
        Ok(snapshot) => snapshot.held_pins()?,
        Err(Error::UnsupportedState) => return Ok(false),
        Err(error) => return Err(error),
    };
    let mut local = Vec::new();
    let mut q = db.prepare("SELECT pin_lineage FROM tab_rows WHERE row_kind=3")?;
    let mut rows = q.query([])?;
    while let Some(row) = rows.next()? {
        let lineage = String::from_utf8(row.get(0)?).map_err(|_| Error::InvalidData)?;
        local.push(lineage);
    }
    for pin in &pins {
        let partner = wire::value(&pin.split_partner_uuid).str();
        if partner.is_empty() {
            continue;
        }
        let equal = |lineage: &str| phi_core::pin_identity::local_lineages_equal(lineage, partner);
        // A reference to a dead lineage is equal state for the P4 owner (P4
        // dead-partner equality, review R-g2-1b); no partner can arrive.
        if local.iter().any(|l| equal(l))
            || pins.iter().any(|p| equal(&p.pin_uuid))
            || crate::data::pins::dead_lineage(db, partner, &pin.owner)?
        {
            continue;
        }
        let cursor = phi_core::pin_identity::Key::new(partner.to_owned(), pin.owner.clone())
            .ok()
            .map(|k| {
                db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=4 AND identity=?)",
                    [k.encode()],
                    |r| r.get::<_, bool>(0),
                )
            })
            .transpose()?
            .unwrap_or(false);
        if !cursor {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Held live Pin input that the conversion cannot yet account for. With a
/// populated projection the page owner retains a kind-34 proof for every
/// admissible held arrival; when the complete proof set exists, the remaining
/// hold is the pending choice itself and is not a page dependency.
fn unproven_pin_input(db: &Connection) -> Result<bool, Error> {
    if !db.query_row(
        "SELECT EXISTS(SELECT 1 FROM unreadable_arrivals WHERE inferred_kind=4 AND reason=3 AND disposition=0)",
        [],
        |r| r.get::<_, bool>(0),
    )? {
        return Ok(false);
    }
    if !db.query_row(
        "SELECT EXISTS(SELECT 1 FROM tab_rows WHERE row_kind=3) OR EXISTS(SELECT 1 FROM entity_cursors WHERE kind=4)",
        [],
        |r| r.get::<_, bool>(0),
    )? {
        return Ok(false);
    }
    match super::super::input::complete(db) {
        Ok(_) => Ok(false),
        Err(Error::UnsupportedState) => Ok(true),
        Err(error) => Err(error),
    }
}
