//! Closed physical components for unclaimed page collisions. Cursor/request
//! contexts still need their typed runtime evidence before those cases can stage.
use super::*;
use crate::{
    pin_evidence,
    pin_repairs::{self, Evidence, EvidenceKind, Record},
};
use phi_core::{
    ids::{OperationId, ServerEntityId, ServerVersion, StoreId, StoreRevision},
    pin_identity::{allocation as a, components as c, resolution},
};
use sha2::{Digest, Sha256};

fn hash_field(hash: &mut Sha256, bytes: &[u8]) {
    hash.update((bytes.len() as u64).to_be_bytes());
    hash.update(bytes);
}

#[derive(Default)]
pub(in crate::data) struct PageRepairs {
    pub records: Vec<Record>,
    pub matches: Vec<crate::pin_matches::Record>,
    pub replacements: Vec<(pin_repairs::Pending, Record)>,
}
pub(in crate::data) fn plan(
    db: &Connection,
    incoming: &[Incoming],
    account: crate::pin_matches::Account,
) -> Result<PageRepairs, Error> {
    if incoming.is_empty() {
        return Ok(PageRepairs::default());
    }
    let (view, _) = header(db)?;
    let stable = page_scope(db, view)?;
    let refresh_only = stable.is_none();
    let Some((active, generation)) = (match stable {
        Some(scope) => Some(scope),
        None => crate::data::pin_scope::physical_repair::refresh(db, view)?,
    }) else {
        return Ok(PageRepairs::default());
    };
    bounded(db)?;
    let rows = read(db)?;
    let cursors = cursors::read(db)?;
    let keys: BTreeMap<_, _> = repair_identities(db)?.into_iter().collect();
    // Validate all original images and opaque gates before excluding any reservation.
    let all_gates = crate::data::repairs::load(db, view)?;
    let mut arrivals = Vec::new();
    let mut evidence = BTreeMap::new();
    for next in incoming {
        let Ok(seed) = pin_identity::Seed::new(next.plaintext.clone()) else {
            continue;
        };
        if cursors::payload(&next.plaintext, seed.key()).is_err()
            || blocked(db, seed.key(), next.transport.version, false)?
        {
            continue;
        }
        let Some(EntityKind::PinTab(pin)) = &seed.entity().kind else {
            continue;
        };
        let arrival = a::Arrival {
            key: seed.key().clone(),
            server_id: ServerEntityId::new(next.transport.id.clone())
                .map_err(|_| Error::InvalidData)?,
            version: ServerVersion::new(next.transport.version).map_err(|_| Error::InvalidData)?,
            payload_digest: Sha256::digest(&next.plaintext).into(),
            signature: a::Signature::new(
                value(&pin.title).str().into(),
                value(&pin.url).str().into(),
                pin.split_partner_uuid.as_ref().map(|v| v.str().to_owned()),
            ),
        };
        let id = pin_repairs::arrival_key(&arrival);
        let exact = (next.plaintext.clone(), next.transport.raw.clone());
        if evidence
            .insert(id, exact.clone())
            .is_some_and(|old| old != exact)
        {
            // Two envelopes at one exact version cannot fit v1's one-source
            // evidence key. Keep their original raw quarantine intact.
            return Ok(PageRepairs::default());
        }
        arrivals.push(arrival);
    }
    if !rows.iter().any(|row| {
        !row.dormant
            && row.owner.scope() == active
            && !cursors.iter().any(|c| c.claim.as_ref() == Some(&row.id))
            && keys.get(&row.id).is_some_and(|key| {
                arrivals
                    .iter()
                    .any(|a| pin_identity::conflicts(&a.key, key))
            })
    }) {
        return Ok(PageRepairs::default());
    }
    let pending = pin_repairs::pending_in_view(db).map_err(crate::data::repairs::error)?;
    // M5 slice S5b: an open case without a host decision is refreshed too
    // when this page brings the first copy of one of its Pins that had none
    // (the later half of a pair whose halves arrived on two pages), so the
    // successor holds the whole pair and the settle pass can decide it.
    let refresh: BTreeSet<_> = pending
        .iter()
        .filter(|p| {
            p.is_pending()
                && (pin_repairs::has_newer_arrival(&p.record, arrivals.iter())
                    || (p.decision.is_none()
                        && pin_repairs::has_first_arrival(&p.record, arrivals.iter())))
        })
        .map(|p| p.record.case())
        .collect();
    let gates = crate::data::repairs::load_excluding(db, view, &refresh)?;
    // Inactive local backups without a mapping have no current wire identity.
    // They cannot reserve a guessed account owner or block an unrelated active
    // component. Keep active unbound rows and any cross-boundary reference held.
    let unbound: BTreeSet<_> = rows
        .iter()
        .filter(|r| !keys.contains_key(&r.id))
        .map(|r| r.id.clone())
        .collect();
    // A member of a split of three or four panes stages like a solo (wider
    // splits, slice 4): a repair never writes membership. Its application
    // keeps every member's row and unit and refuses the choices that would
    // split the unit (`data_pin_application`), and the repair gates close a
    // pending case over the whole unit (`repairs::load_excluding`).
    if rows.iter().any(|r| {
        r.revision > view
            || (unbound.contains(&r.id) && !r.dormant && r.owner.scope() == active)
            || r.partner
                .as_ref()
                .is_some_and(|p| unbound.contains(p) != unbound.contains(&r.id))
    }) {
        return Ok(PageRepairs::default());
    }
    let rows: Vec<_> = rows
        .into_iter()
        .filter(|r| !unbound.contains(&r.id))
        .collect();
    let store: Vec<u8> = db.query_row(
        "SELECT store_uuid FROM store_meta WHERE singleton=1",
        [],
        |r| r.get(0),
    )?;
    let store = StoreId::from_bytes(store.try_into().map_err(|_| Error::InvalidData)?);
    let revision = StoreRevision::new(view).map_err(|_| Error::InvalidData)?;
    let images = pin_evidence::capture_in_view(
        db,
        store,
        revision,
        &rows.iter().map(|r| r.id.clone()).collect::<Vec<_>>(),
    )
    .map_err(|_| Error::InvalidData)?;
    let mut hash = Sha256::new();
    hash.update(b"phi-pin-page-repair-view-v1\0");
    hash.update(store.as_bytes());
    hash.update(view.to_be_bytes());
    hash.update(generation.get().to_be_bytes());
    let mut total = 0usize;
    for image in &images {
        total = total
            .checked_add(image.original.len())
            .ok_or(Error::RecoveryRequired)?;
        if total > landing::MAX_INPUT_BYTES {
            return Err(Error::RecoveryRequired);
        }
        hash_field(&mut hash, &image.original);
    }
    for (key, (plain, raw)) in &evidence {
        for bytes in [key, plain, raw] {
            hash_field(&mut hash, bytes)
        }
    }
    let mut sources = Vec::new();
    let mut candidates = Vec::new();
    let mut bindings = Vec::new();
    let mut occupied = Vec::new();
    for (index, row) in rows.iter().enumerate() {
        let image = images
            .iter()
            .find(|i| i.row == row.id)
            .ok_or(Error::InvalidData)?;
        let key = keys[&row.id].clone();
        hash_field(&mut hash, b"local-identity");
        hash_field(&mut hash, row.id.as_str().as_bytes());
        hash_field(&mut hash, &key.encode());
        let partner = row
            .partner
            .as_ref()
            .and_then(|id| keys.get(id))
            .map(|k| k.lineage().to_owned());
        let signature =
            a::Signature::new(row.content.title.clone(), row.content.url.clone(), partner);
        sources.push(c::RowEvidence {
            row: row.id.clone(),
            revision: image.revision,
            identity: key.clone(),
            signature: signature.clone(),
            partner: row.partner.clone(),
            original: image.original.clone(),
            comparable: image.comparable.clone(),
        });
        occupied.push(a::Occupant {
            key: key.clone(),
            state: a::Occupancy::Local {
                row: row.id.clone(),
            },
        });
        if row.dormant || row.owner.scope() != active || !owner_available(db, &row.owner)? {
            continue;
        }
        let id = u64::try_from(index).map_err(|_| Error::RecoveryRequired)?;
        candidates.push(a::Candidate {
            id,
            row: row.id.clone(),
            source_row: row.id.clone(),
            source_revision: image.revision,
            source_identity: key.clone(),
            base: key,
            index: row.index,
            signature,
        });
        bindings.push(c::Binding {
            candidate: id,
            sources: vec![row.id.clone()],
        });
    }
    // Live established peers can be retained with complete, current typed
    // evidence. All unrepresented requests and lifecycle history stay reserved.
    let mut runtime = BTreeMap::new();
    for cursor in &cursors {
        if let Some(evidence) =
            pin_repairs::cursor::capture(db, &cursor.key).map_err(crate::data::repairs::error)?
        {
            let image =
                pin_repairs::cursor::decode(&evidence.bytes).map_err(|_| Error::InvalidData)?;
            total = total
                .checked_add(evidence.bytes.len())
                .ok_or(Error::RecoveryRequired)?;
            if total > landing::MAX_INPUT_BYTES {
                return Err(Error::RecoveryRequired);
            }
            hash_field(&mut hash, b"live-cursor");
            hash_field(&mut hash, &evidence.bytes);
            occupied.push(a::Occupant {
                key: image.key.clone(),
                state: a::Occupancy::Established {
                    row: image.claim,
                    server_id: Some(image.server),
                },
            });
            runtime.insert(cursor.key.clone(), evidence);
        }
    }
    // P4 dead-partner equality (review R-g2-1b, kind-32 plan v4): a source
    // with no physical partner and no split intent whose claimed cursor waits
    // for, or whose own unclaimed row-cell seed awaits, a dead lineage `L`.
    // `L` is dead when `pins::dead_lineage` holds and no arrival of this page
    // carries it; a retained terminal image of `L` proves the death. Each
    // admitted source, lineage and proof enters the planning digest, so the
    // absence half of the test is a planning-time gate bound by that digest.
    let mut awaiting = BTreeMap::new();
    let mut proofs: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for row in &rows {
        if row.partner.is_some()
            || row
                .intent
                .get(phi_core::local_intent::Field::SplitPartner)
                .is_some()
        {
            continue;
        }
        let claimed = cursors.iter().find(|c| c.claim.as_ref() == Some(&row.id));
        let seed = match claimed {
            Some(cursor) => {
                let Some(evidence) = runtime.get(&cursor.key) else {
                    continue;
                };
                let image =
                    pin_repairs::cursor::decode(&evidence.bytes).map_err(|_| Error::InvalidData)?;
                if image.claim != row.id || !image.has_partner_wait {
                    continue;
                }
                image.seed
            }
            None => match &row.seed {
                Some(seed) if seed.awaiting_partner() => seed.clone(),
                _ => continue,
            },
        };
        let Some(EntityKind::PinTab(pin)) = &seed.entity().kind else {
            return Err(Error::InvalidData);
        };
        let lineage = pin_identity::local_lineage_key(value(&pin.split_partner_uuid).str());
        if lineage.is_empty()
            || arrivals
                .iter()
                .any(|a| pin_identity::local_lineages_equal(a.key.lineage(), &lineage))
            || !super::dead_lineage(db, &lineage, keys[&row.id].owner())?
        {
            continue;
        }
        if !proofs.contains_key(&lineage) {
            let Some(proof) = death_proof(db, store, revision, &lineage)? else {
                continue;
            };
            proofs.insert(lineage.clone(), proof);
        }
        hash_field(&mut hash, b"awaiting-dead-partner");
        hash_field(&mut hash, row.id.as_str().as_bytes());
        hash_field(&mut hash, lineage.as_bytes());
        hash_field(&mut hash, &proofs[&lineage]);
        awaiting.insert(row.id.clone(), lineage);
    }
    let mut history: BTreeSet<Key> = cursors
        .iter()
        .filter(|c| !runtime.contains_key(&c.key))
        .map(|c| c.key.clone())
        .collect();
    history.extend(
        expiry::retained_keys(db)?
            .into_iter()
            .map(|k| Key::decode(&k.identity).map_err(|_| Error::InvalidData))
            .collect::<Result<Vec<_>, _>>()?,
    );
    let mut q = db.prepare("SELECT DISTINCT identity FROM prepared_commits WHERE kind=4")?;
    for key in q.query_map([], |r| r.get::<_, Vec<u8>>(0))? {
        let key = Key::decode(&key?).map_err(|_| Error::InvalidData)?;
        if !runtime.contains_key(&key) {
            history.insert(key);
        }
    }
    for key in keys.values() {
        if local_deletion::latest(db, key)?.is_some() {
            history.insert(key.clone());
        }
    }
    for key in &history {
        hash_field(&mut hash, b"occupied-history");
        hash_field(&mut hash, &key.encode());
        occupied.push(a::Occupant {
            key: key.clone(),
            state: a::Occupancy::DeletionHistory,
        });
    }
    for pending in &pending {
        if pending.is_pending() {
            hash_field(&mut hash, b"pending-case");
            hash_field(&mut hash, &pending.record.encode());
            if let Some(decision) = &pending.decision {
                hash_field(&mut hash, b"pending-decision");
                hash_field(&mut hash, &decision.encode(&pending.record));
            }
            if refresh.contains(&pending.record.case()) {
                continue;
            }
            for pin in pending.record.component().pins.iter() {
                occupied.push(a::Occupant {
                    key: pin.allocation.target.clone(),
                    state: a::Occupancy::Reservation(Box::new(pin.allocation.clone())),
                });
            }
        }
    }
    let historical = crate::data::pin_allocation::scope_origins(db)?;
    let mut origins = Vec::new();
    let mut origin_refs = BTreeMap::new();
    let origin_floor = generation.get();
    #[cfg(test)]
    let origin_floor = if crate::data::tests::HIDE_PAGE_ORIGINS.with(std::cell::Cell::get) {
        origin_floor.saturating_sub(1)
    } else {
        origin_floor
    };
    for candidate in &candidates {
        let Some(origin) = historical.iter().find(|o| o.row == candidate.row) else {
            continue;
        };
        let row = rows
            .iter()
            .find(|r| r.id == candidate.row)
            .ok_or(Error::InvalidData)?;
        if row.owner.canonical_key() != origin.owner.canonical_key()
            || row.revision < origin.revision.get()
            || origin_floor < origin.generation.get()
            || candidate.source_identity.lineage() != origin.target.as_str()
            || all_gates
                .footprint(
                    std::slice::from_ref(&row.id),
                    std::slice::from_ref(&candidate.source_identity),
                )
                .is_some()
        {
            continue;
        }
        let base = Key::new(
            pin_identity::local_lineage_key(origin.base.as_str()),
            candidate.base.owner().clone(),
        )
        .map_err(|_| Error::InvalidData)?;
        origins.push(a::MaterializedOrigin {
            row: row.id.clone(),
            base,
            target: candidate.source_identity.clone(),
            ordinal: origin.ordinal,
            rule_version: origin.rule_version,
        });
        hash_field(&mut hash, b"materialized-scope-origin");
        hash_field(&mut hash, row.id.as_str().as_bytes());
        hash_field(&mut hash, origin.completion.as_bytes());
        hash_field(&mut hash, &origin.completion_digest);
        origin_refs.insert(
            row.id.clone(),
            crate::pin_matches::Origin {
                row: row.id.clone(),
                completion: origin.completion,
                digest: origin.completion_digest,
            },
        );
    }
    // D3 sibling guard: a live row whose recorded scope origin was not
    // admitted above is a hidden sibling of that origin's base. It is counted
    // in no group, so it could make a larger group look like a group of one
    // and let rule (a) waive the signature against the wrong variant. Every
    // ordinal-zero match at such a base keeps the refusal analysis.
    let mut hidden = Vec::new();
    for row in rows
        .iter()
        .filter(|r| !r.dormant && !origin_refs.contains_key(&r.id))
    {
        if let Some(origin) = historical.iter().find(|o| o.row == row.id) {
            hidden.push(
                Key::new(
                    pin_identity::local_lineage_key(origin.base.as_str()),
                    keys[&row.id].owner().clone(),
                )
                .map_err(|_| Error::InvalidData)?,
            );
        }
    }
    if !origins.is_empty() {
        hash_field(&mut hash, b"arrival-account-context");
        hash_field(&mut hash, account.birthday.as_bytes());
        hash_field(&mut hash, &account.epoch.to_be_bytes());
    }
    // Every input supplied to finite allocation participates, including global
    // identities, conservative history occupancy and existing reservations.
    // This restricted owner never uses a cursor's baseline to authorize a match.
    let digest: [u8; 32] = hash.finalize().into();
    let context = a::Context {
        operation: OperationId::from_bytes(digest[..16].try_into().expect("digest prefix")),
        generation,
        evidence_digest: digest,
    };
    let propose = |policy| {
        if origins.is_empty() {
            a::plan_with(policy, &context, &candidates, &occupied, &arrivals)
        } else {
            a::continuations_with(
                policy,
                &context,
                &candidates,
                &origins,
                &occupied,
                &arrivals,
            )
        }
        .map_err(|_| Error::InvalidData)
    };
    let proposals = propose(a::OrdinalZero::Refuse)?;
    let components =
        c::plan(&proposals, &bindings, &sources, &[]).map_err(|_| Error::InvalidData)?;
    // Owner policy 2026-10-30 (G1-F2) and D3 (kind-32 plan v3): a device that
    // converted before seeing another device's converted Pins meets them here,
    // at its own identities. Rule (a) for a base with one candidate on the
    // complete page; rule (b), an equal final signature, for a base with
    // several. Both need a disclosed lineage; aliases stay refused and every
    // other gate is unchanged. Only components that become automatic under
    // that rule, with the same sources, use the ordinal-zero analysis. All
    // other components, and every durable repair case, keep the original
    // refusal so their recorded plans recompute.
    let zero_proposals = propose(a::OrdinalZero::PageFanIn)?;
    let zero_components = c::plan_with(
        a::OrdinalZero::PageFanIn,
        &zero_proposals,
        &bindings,
        &sources,
        &[],
    )
    .map_err(|_| Error::InvalidData)?;
    let zero_automatic = |c: &c::Component| {
        c.reasons.is_empty()
            && c.pins
                .iter()
                .any(|p| p.allocation.ordinal == 0 && p.match_arrival.is_some())
            && !c.pins.iter().any(|p| {
                p.allocation.ordinal == 0
                    && p.match_arrival.is_some()
                    && hidden.iter().any(|h| {
                        h.owner() == p.allocation.base.owner()
                            && pin_identity::local_lineages_equal(
                                h.lineage(),
                                p.allocation.base.lineage(),
                            )
                    })
            })
    };
    let components: Vec<_> = if zero_components.len() == components.len() {
        components
            .into_iter()
            .zip(zero_components)
            .map(|(old, new)| {
                if !old.reasons.is_empty() && zero_automatic(&new) && old.sources == new.sources {
                    new
                } else {
                    old
                }
            })
            .collect()
    } else {
        components
    };
    // P4 dead-partner equality (kind-32 plan v4): only a component that
    // becomes automatic with the awaiting map, with the same sources, uses
    // it; every other component and every repair case keeps the analysis
    // without it, so recorded v1-v3 plans and repair cases recompute.
    let components: Vec<_> = if awaiting.is_empty() {
        components
    } else {
        let refuse = c::plan_awaiting(
            a::OrdinalZero::Refuse,
            &proposals,
            &bindings,
            &sources,
            &[],
            &awaiting,
        )
        .map_err(|_| Error::InvalidData)?;
        let zero = c::plan_awaiting(
            a::OrdinalZero::PageFanIn,
            &zero_proposals,
            &bindings,
            &sources,
            &[],
            &awaiting,
        )
        .map_err(|_| Error::InvalidData)?;
        let automatic = |c: &c::Component| {
            c.reasons.is_empty() && c.pins.iter().any(|p| p.match_arrival.is_some())
        };
        if refuse.len() == components.len() && zero.len() == components.len() {
            components
                .into_iter()
                .zip(refuse.into_iter().zip(zero))
                .map(|(old, (refuse, zero))| {
                    if !old.reasons.is_empty()
                        && automatic(&refuse)
                        && old.sources == refuse.sources
                    {
                        refuse
                    } else if !old.reasons.is_empty()
                        && zero_automatic(&zero)
                        && old.sources == zero.sources
                    {
                        zero
                    } else {
                        old
                    }
                })
                .collect()
        } else {
            components
        }
    };
    // A merge after a cleanup of the sync setup (the owner's decision of
    // 2026-11-25, option B: pinned tabs are merged by their content; the
    // design is the implementer's, kind-32 plan v5). Only inside
    // `cleanup::rejoin_window`, only without materialized origins, and only
    // for a component that is still a case: it is matched when it becomes
    // automatic under `OrdinalZero::Rejoin` with the same sources, every pin
    // keeps ordinal zero, and every match joins copies whose content is equal
    // by the widening merge's rule (`same_content`). Every other component,
    // and every store outside the window, keeps the analysis above.
    let mut rejoined = BTreeSet::new();
    let components: Vec<_> = if origins.is_empty() && crate::data::cleanup::rejoin_window(db)? {
        let rejoin_proposals = propose(a::OrdinalZero::Rejoin)?;
        let rejoin = c::plan_with(
            a::OrdinalZero::Rejoin,
            &rejoin_proposals,
            &bindings,
            &sources,
            &[],
        )
        .map_err(|_| Error::InvalidData)?;
        if rejoin.len() == components.len() {
            let mut matched = BTreeSet::new();
            for (index, (old, new)) in components.iter().zip(&rejoin).enumerate() {
                if !old.reasons.is_empty()
                    && zero_automatic(new)
                    && old.sources == new.sources
                    && new.pins.iter().all(|p| p.allocation.ordinal == 0)
                    && same_content(&rows, &evidence, new)?
                {
                    matched.insert(index);
                }
            }
            // M5 slice S5 (step 0; the implementer's design): a member of a
            // split of three or four panes stages as a case of its own, so a
            // unit is matched whole or not at all: a member's match stands
            // only when every member of its unit is matched on this page.
            // Otherwise its members stay cases and the settle pass decides
            // the unit whole (`pin_settlement::derive_unit`).
            loop {
                let rows_matched: BTreeSet<&LocalTabId> = matched
                    .iter()
                    .flat_map(|i: &usize| rejoin[*i].sources.iter().map(|s| &s.row))
                    .collect();
                let broken: Vec<usize> = matched
                    .iter()
                    .copied()
                    .filter(|i| {
                        rejoin[*i].sources.iter().any(|s| {
                            rows.iter()
                                .find(|r| r.id == s.row)
                                .and_then(|r| r.unit.as_ref())
                                .is_some_and(|(anchor, _)| {
                                    rows.iter().any(|m| {
                                        m.unit.as_ref().is_some_and(|(a, _)| a == anchor)
                                            && !rows_matched.contains(&m.id)
                                    })
                                })
                        })
                    })
                    .collect();
                if broken.is_empty() {
                    break;
                }
                for index in broken {
                    matched.remove(&index);
                }
            }
            let mut out = Vec::with_capacity(components.len());
            for (index, (old, new)) in components.into_iter().zip(rejoin).enumerate() {
                if matched.contains(&index) {
                    rejoined.insert(index);
                    out.push(new);
                } else {
                    out.push(old);
                }
            }
            out
        } else {
            components
        }
    } else {
        components
    };
    // M5 slice S6j3 (the implementer's design under the coordinator's ruling,
    // after the owner's decisions of 2026-11-25): while this device was not
    // syncing, another device paired a Pin that this device kept (a half of a
    // pair or a solo) with a new Pin. The kept Pin's copy names that new Pin,
    // which is no pin of any component here: it has no row, no cursor and no
    // history on this device. Such a partner also closes the component when
    // the new Pin's own copy is on this page and names back the Pin whose copy
    // names it. The component is then staged as a case; its settlement lets
    // the standing arrival wait for the new Pin (`data_pin_application`), and
    // the new Pin's held copy lands on a later page and completes the wait.
    let fresh = |naming: &a::Arrival, partner: &str| -> bool {
        let Ok(key) = Key::new(partner.to_owned(), naming.key.owner().clone()) else {
            return false;
        };
        let mut copies = arrivals
            .iter()
            .filter(|a| pin_identity::conflicts(&a.key, &key))
            .peekable();
        copies.peek().is_some()
            && copies.all(|a| {
                a.signature.parts().2.is_some_and(|back| {
                    pin_identity::local_lineages_equal(back, naming.key.lineage())
                })
            })
            && !keys.values().any(|k| pin_identity::conflicts(k, &key))
            && !cursors
                .iter()
                .any(|c| pin_identity::conflicts(&c.key, &key))
            && !history.iter().any(|h| pin_identity::conflicts(h, &key))
    };
    let mut planned = PageRepairs::default();
    for (index, component) in components.into_iter().enumerate() {
        let automatic = component.reasons.is_empty()
            && component.pins.iter().any(|p| p.match_arrival.is_some());
        if refresh_only && automatic {
            continue;
        }
        if (!automatic && component.reasons.is_empty())
            || resolution::unresolved(&component)
            || !component.pins.iter().any(|p| !p.arrivals.is_empty())
        {
            continue;
        }
        // Incoming edges join represented proposals in the component planner.
        // A missing physical/runtime dependency still keeps the entire input
        // held; joining visible proposals cannot make an absent half complete.
        // An automatic P4 dead-partner match is closed by its death proof:
        // its arrival names exactly the dead lineage its source awaits.
        let closed = component.pins.iter().all(|pin| {
            pin.arrivals.iter().all(|arrival| {
                arrival.signature.parts().2.is_none_or(|partner| {
                    component.pins.iter().any(|p| {
                        p.allocation.target.owner() == arrival.key.owner()
                            && pin_identity::local_lineages_equal(
                                p.allocation.target.lineage(),
                                partner,
                            )
                    }) || (automatic
                        && awaited(&awaiting, &component, pin)
                            .is_some_and(|l| pin_identity::local_lineages_equal(l, partner)))
                        || (!automatic && fresh_closes() && fresh(arrival, partner))
                })
            })
        });
        if !closed {
            continue;
        }
        let mut available = true;
        for source in &component.sources {
            let row = rows
                .iter()
                .find(|r| r.id == source.row)
                .ok_or(Error::InvalidData)?;
            if row.dormant || row.owner.scope() != active || !owner_available(db, &row.owner)? {
                available = false;
                break;
            }
        }
        if !available {
            continue;
        }
        let ids: Vec<_> = component.sources.iter().map(|s| s.row.clone()).collect();
        let footprint: Vec<_> = component
            .sources
            .iter()
            .map(|s| s.identity.clone())
            .chain(
                component
                    .pins
                    .iter()
                    .flat_map(|p| [p.allocation.base.clone(), p.allocation.target.clone()]),
            )
            .chain(
                component
                    .pins
                    .iter()
                    .flat_map(|p| p.arrivals.iter().map(|a| a.key.clone())),
            )
            .collect();
        // M5 slice S5b: a member of a split of three or four panes that its
        // siblings' open cases gate only through the unit's membership (no
        // case names its row or a key of it) stages a case of its own, as it
        // would have on its siblings' page, when every such case is an open
        // case without a host decision. The settle pass then finds the group
        // complete. Every other gate holds the component as before.
        let gated = gates.footprint(&ids, &footprint).is_some() && {
            let (direct, closing) = gates.footprint_beyond_units(&ids, &footprint);
            #[cfg(test)]
            let closing = if crate::data::tests::HOLD_SPLIT_MEMBERS.with(std::cell::Cell::get) {
                BTreeSet::new()
            } else {
                closing
            };
            direct.is_some()
                || closing.is_empty()
                || !closing.iter().all(|case| {
                    pending
                        .iter()
                        .any(|p| p.record.case() == *case && p.is_pending() && p.decision.is_none())
                })
        };
        if gated
            || footprint
                .iter()
                .any(|key| history.iter().any(|h| resolution::conflicts(h, key)))
        {
            continue;
        }
        let mut proof = Vec::new();
        for (key, evidence) in &runtime {
            if component.sources.iter().any(|s| s.identity == *key) {
                proof.push(evidence.clone());
            }
        }
        for arrival in component.pins.iter().flat_map(|p| &p.arrivals) {
            let key = pin_repairs::arrival_key(arrival);
            let (plain, raw) = evidence.get(&key).ok_or(Error::InvalidData)?;
            proof.push(Evidence {
                kind: EvidenceKind::IncomingPayload,
                key: key.clone(),
                bytes: plain.clone(),
            });
            proof.push(Evidence {
                kind: EvidenceKind::IncomingEnvelope,
                key,
                bytes: raw.clone(),
            });
        }
        let mut hash = Sha256::new();
        hash.update(if automatic {
            b"phi-pin-page-match-case-v1\0".as_slice()
        } else {
            b"phi-pin-page-repair-case-v1\0".as_slice()
        });
        hash.update(digest);
        hash.update((index as u64).to_be_bytes());
        let case: [u8; 32] = hash.finalize().into();
        let case = OperationId::from_bytes(case[..16].try_into().expect("digest prefix"));
        if crate::data::enrollment::contains(db, case)? || read_receipt(db, case)?.is_some()
            || db.query_row("SELECT EXISTS(SELECT 1 FROM prepared_batches WHERE batch_uuid=?1 OR request_uuid=?1) OR EXISTS(SELECT 1 FROM host_effects WHERE effect_uuid=?1 OR operation_uuid=?1)",[case.as_bytes().as_slice()],|r|r.get::<_,bool>(0))? {
            return Err(Error::OperationIdConflict);
        }
        if automatic {
            let refs = component
                .pins
                .iter()
                .filter(|p| p.allocation.ordinal > 0)
                .map(|p| {
                    origin_refs
                        .get(&p.allocation.row)
                        .cloned()
                        .ok_or(Error::InvalidData)
                })
                .collect::<Result<Vec<_>, _>>()?;
            // Name every ordinal-zero match with a captured disclosure proof:
            // an accepted association of the same lineage held by another row.
            let mut zero = Vec::new();
            for pin in &component.pins {
                let (Some(arrival), 0) = (&pin.match_arrival, pin.allocation.ordinal) else {
                    continue;
                };
                let a = &pin.allocation;
                if rejoined.contains(&index) {
                    // Rule 3 (plan v5): the cleanup retired the store's own
                    // association of the lineage, so there is no disclosure.
                    zero.push(crate::pin_matches::Zero {
                        candidate: a.candidate,
                        row: a.row.clone(),
                        key: arrival.key.clone(),
                        server_id: arrival.server_id.clone(),
                        server_version: arrival.version,
                        payload_digest: arrival.payload_digest,
                        rule: 3,
                        generation: a.context.generation,
                        disclosure: Vec::new(),
                    });
                    continue;
                }
                let disclosure = runtime
                    .values()
                    .find(|evidence| {
                        pin_repairs::cursor::decode(&evidence.bytes).is_ok_and(|image| {
                            image.claim != a.row
                                && pin_identity::local_lineages_equal(
                                    image.key.lineage(),
                                    a.target.lineage(),
                                )
                        })
                    })
                    .ok_or(Error::InvalidData)?;
                zero.push(crate::pin_matches::Zero {
                    candidate: a.candidate,
                    row: a.row.clone(),
                    key: arrival.key.clone(),
                    server_id: arrival.server_id.clone(),
                    server_version: arrival.version,
                    payload_digest: arrival.payload_digest,
                    // Rule (a) for a group of one over the complete page
                    // candidate set, otherwise rule (b) (plan v3).
                    rule: if a::group_size(&zero_proposals, &a.base) == 1 {
                        1
                    } else {
                        2
                    },
                    generation: a.context.generation,
                    disclosure: disclosure.bytes.clone(),
                });
            }
            zero.sort_by_key(|z| z.candidate);
            let mut dead = Vec::new();
            for pin in &component.pins {
                if let Some(lineage) = awaited(&awaiting, &component, pin) {
                    dead.push(crate::pin_matches::Awaiting {
                        candidate: pin.allocation.candidate,
                        lineage: lineage.to_owned(),
                        proof: proofs.get(lineage).ok_or(Error::InvalidData)?.clone(),
                    });
                }
            }
            dead.sort_by_key(|d| d.candidate);
            planned.matches.push(
                crate::pin_matches::Record::new(
                    store,
                    case,
                    revision,
                    component,
                    proof,
                    refs,
                    account.clone(),
                    zero,
                    dead,
                )
                .map_err(|_| Error::InvalidData)?,
            );
            continue;
        }
        let record =
            Record::new(store, case, revision, component, proof).map_err(|_| Error::InvalidData)?;
        let mut next_gate = crate::data::repairs::Gates::default();
        next_gate.reserve_staged(std::slice::from_ref(&record));
        let mut replaced = Vec::new();
        let mut complete = true;
        for old in pending
            .iter()
            .filter(|p| refresh.contains(&p.record.case()))
        {
            let mut old_gate = crate::data::repairs::Gates::default();
            old_gate.reserve_pending(old);
            if old_gate.overlaps(&next_gate) {
                if !pin_repairs::complete_successor(&old.record, &record)
                    || planned
                        .replacements
                        .iter()
                        .any(|(p, _)| p.record.case() == old.record.case())
                {
                    complete = false;
                    break;
                }
                replaced.push((old.clone(), record.clone()));
            }
        }
        if complete && (!refresh_only || !replaced.is_empty()) {
            planned.replacements.extend(replaced);
            planned.records.push(record);
        }
    }
    Ok(planned)
}

/// Whether a new Pin of the page closes a component (slice S6j3); the test
/// switch `FRESH_UNCLOSED` (test builds only) restores the rule before it.
fn fresh_closes() -> bool {
    #[cfg(test)]
    if crate::data::tests::FRESH_UNCLOSED.with(std::cell::Cell::get) {
        return false;
    }
    true
}

/// The dead partner lineage a planned pin awaits: no physical partner and its
/// bound sources all await the same lineage, as in the component planner.
fn awaited<'a>(
    awaiting: &'a BTreeMap<LocalTabId, String>,
    component: &c::Component,
    pin: &c::PlannedPin,
) -> Option<&'a str> {
    if pin.partner_candidate.is_some() {
        return None;
    }
    let binding = component
        .bindings
        .iter()
        .find(|b| b.candidate == pin.allocation.candidate)?;
    let mut lineages = binding.sources.iter().map(|s| awaiting.get(s));
    let first = lineages.next().flatten()?;
    lineages
        .all(|l| l.is_some_and(|l| pin_identity::local_lineages_equal(l, first)))
        .then_some(first.as_str())
}

/// A proof of lineage `lineage`'s remote death: the complete retained terminal
/// image of the first Pin cursor of that lineage, in identity order, that
/// keeps a death association with no claim, no physical row and a positive
/// version (form (a)). The writer never emits form (b) (review R-g4-5): when
/// only an LJ-1 tag-only record proves the death, there is no proof, the
/// source gets no awaiting entry and keeps its ordinary wait for this page;
/// the page landing's identification by a local split reference then turns
/// the record into a form-(a) cursor for a later page.
fn death_proof(
    db: &Connection,
    store: StoreId,
    view: StoreRevision,
    lineage: &str,
) -> Result<Option<Vec<u8>>, Error> {
    let mut q = db.prepare(
        "SELECT identity FROM entity_cursors WHERE kind=4 AND local_claim IS NULL AND server_id IS NOT NULL AND server_version>0 AND (server_payload IS NULL OR length(server_payload)=0) ORDER BY identity",
    )?;
    let keys = q
        .query_map([], |r| r.get::<_, Vec<u8>>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    for raw in keys {
        let key = Key::decode(&raw).map_err(|_| Error::InvalidData)?;
        if !pin_identity::local_lineages_equal(key.lineage(), lineage) {
            continue;
        }
        let Some(image) = super::super::retained::capture(db, &key)? else {
            continue;
        };
        let inspected = super::super::retained::inspect(&image, store, view)?;
        if inspected.physical.is_none()
            && inspected.version > 0
            && super::super::retained::death_bound(&image)?.is_some()
        {
            return Ok(Some(image));
        }
    }
    Ok(None)
}

/// Whether every ordinal-zero match of a component joins a kept row and the
/// account's arriving copy with the same content, by the rule of the
/// widening's merge (the owner's decisions of 2026-11-19; the comparison is
/// `VariantSignature::equivalent` and the class is `merge::row_class`, as the
/// widening builds them): the title and URL, the split partner's lineage, the
/// split layout, the members of a split of three or four panes in pane order,
/// and the class of the synced payload (unknown fields, field presence, the
/// awaiting flag). Data that lives on the device (place, override title,
/// dates, icon) is not compared. A partner's own content is compared by the
/// partner's match, because a component is matched whole or not at all. Any
/// input that cannot be read is a difference, so the case stays.
fn same_content(
    rows: &[Row],
    evidence: &BTreeMap<Vec<u8>, (Vec<u8>, Vec<u8>)>,
    component: &c::Component,
) -> Result<bool, Error> {
    use crate::data::scope_conversion::{merge, scope_row};
    use phi_core::pins::scope::{ContentSignature, VariantSignature};
    let present = |field: &Option<wire::SettingValue>| {
        let text = value(field).str();
        (!text.is_empty()).then(|| text.to_owned())
    };
    for pin in &component.pins {
        let (Some(arrival), 0) = (&pin.match_arrival, pin.allocation.ordinal) else {
            continue;
        };
        let (Some(row), Some(source)) = (
            rows.iter().find(|r| r.id == pin.allocation.source_row),
            component
                .sources
                .iter()
                .find(|s| s.row == pin.allocation.source_row),
        ) else {
            return Ok(false);
        };
        let Ok(kept) = scope_row(&source.original, merge::VERSION) else {
            return Ok(false);
        };
        let partner_lineage = match &row.partner {
            None => None,
            Some(partner) => match rows.iter().find(|r| &r.id == partner) {
                Some(partner) => Some(partner.lineage.as_str().to_owned()),
                None => return Ok(false),
            },
        };
        let mut members: Vec<(u8, String)> = match &row.unit {
            None => Vec::new(),
            Some((anchor, _)) => rows
                .iter()
                .filter_map(|r| match &r.unit {
                    Some((a, slot)) if a == anchor => Some((*slot, r.lineage.as_str().to_owned())),
                    _ => None,
                })
                .collect(),
        };
        members.sort();
        // The kept layout in the form that the wire can carry: the default
        // side by side is no value locally, `""` or `"vertical"`, and `""` on
        // the wire (`split_wire::wire_layout`), so an unchanged pair of the
        // default layout equals the account's copy.
        let layout = phi_core::split_wire::local_layout(phi_core::split_wire::wire_layout(
            kept.layout.as_deref(),
        ))
        .map(str::to_owned);
        let local = VariantSignature {
            content: kept.content.clone(),
            partner_lineage,
            partner_content: None,
            layout: layout.clone(),
            pane_lineages: members.into_iter().map(|(_, l)| l).collect(),
            wire_class: merge::row_class(row.seed.as_ref(), layout.as_deref())?,
        };
        let Some((plain, _)) = evidence.get(&pin_repairs::arrival_key(arrival)) else {
            return Ok(false);
        };
        let Ok(seed) = pin_identity::Seed::new(plain.clone()) else {
            return Ok(false);
        };
        let Some(EntityKind::PinTab(p)) = &seed.entity().kind else {
            return Ok(false);
        };
        let layout = present(&p.split_layout);
        let incoming = VariantSignature {
            content: ContentSignature {
                title: value(&p.title).str().into(),
                url: value(&p.url).str().into(),
            },
            partner_lineage: present(&p.split_partner_uuid),
            partner_content: None,
            layout: layout.clone(),
            pane_lineages: phi_core::split_wire::pane_lineages(&p.split_pane_uuids),
            wire_class: merge::row_class(Some(&seed), layout.as_deref())?,
        };
        if !local.equivalent(&incoming) {
            return Ok(false);
        }
    }
    Ok(true)
}
