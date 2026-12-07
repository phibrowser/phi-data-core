use phi_core::{
    ids::{
        BatchId, Generation, LocalTabId, OperationId, ServerEntityId, ServerVersion, StoreRevision,
    },
    pin_identity::{self, Key, allocation::*},
    wire::PinOwner,
};
use serde_json::Value;
use std::collections::BTreeSet;

fn context() -> Context {
    Context {
        operation: OperationId::from_bytes([1; 16]),
        generation: Generation::new(4).unwrap(),
        evidence_digest: [2; 32],
    }
}
fn key(lineage: &str) -> Key {
    Key::new(lineage.into(), PinOwner::App).unwrap()
}
fn row(id: u64) -> LocalTabId {
    LocalTabId::new(format!("row-{id}")).unwrap()
}
fn signature(title: &str) -> Signature {
    Signature::new(title.into(), "https://example.test/".into(), None)
}
fn candidate(id: u64, title: &str) -> Candidate {
    Candidate {
        id,
        row: row(id),
        source_row: row(id),
        source_revision: StoreRevision::new(9).unwrap(),
        source_identity: key("old-guid"),
        base: key("old-guid"),
        index: id as i64,
        signature: signature(title),
    }
}
fn pair() -> Vec<Candidate> {
    vec![candidate(1, "first"), candidate(2, "second")]
}
fn golden(lineage: &str, ordinal: u64) -> Key {
    let fixture: Value = serde_json::from_str(include_str!("fixtures/pin_identity.json")).unwrap();
    let v = fixture["derived"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| {
            v["lineage"] == lineage
                && v["ordinal"].as_str().and_then(|s| s.parse::<u64>().ok()) == Some(ordinal)
        })
        .unwrap();
    key(v["derived"].as_str().unwrap())
}
fn arrival(key: Key, title: &str) -> Arrival {
    Arrival {
        key,
        server_id: ServerEntityId::new("server-row".into()).unwrap(),
        version: ServerVersion::new(7).unwrap(),
        payload_digest: [8; 32],
        signature: signature(title),
    }
}
fn selected(proposals: &[Proposal], id: u64) -> &Proposal {
    proposals
        .iter()
        .find(|p| p.allocation.members.iter().any(|c| c.id == id))
        .unwrap()
}
fn repair(proposal: &Proposal, expected: Reason) {
    let Disposition::Repair(reasons) = &proposal.disposition else {
        panic!("expected {expected:?}: {proposal:?}")
    };
    assert!(reasons.contains(&expected), "{reasons:?}");
}
fn reserve(allocation: &Allocation) -> Occupant {
    Occupant {
        key: allocation.target.clone(),
        state: Occupancy::Reservation(Box::new(allocation.clone())),
    }
}

#[test]
fn materialized_derived_variant_can_match_a_later_arrival_without_reallocation() {
    let initial = plan(&context(), &pair(), &[], &[]).unwrap();
    let old = selected(&initial, 2).allocation.clone();
    let mut current = candidate(2, "second");
    current.base = old.target.clone();
    current.source_identity = old.target.clone();
    current.source_revision = StoreRevision::new(18).unwrap();
    let incoming = arrival(old.target.clone(), "second");
    let occupied = [Occupant {
        key: old.target.clone(),
        state: Occupancy::Local {
            row: current.row.clone(),
        },
    }];
    let origin = MaterializedOrigin {
        row: current.row.clone(),
        base: old.base,
        target: old.target,
        ordinal: old.ordinal,
        rule_version: old.rule_version,
    };
    let proposals = continuations(
        &context(),
        std::slice::from_ref(&current),
        &[origin],
        &occupied,
        std::slice::from_ref(&incoming),
    )
    .unwrap();
    assert_eq!(
        proposals[0].disposition,
        Disposition::MatchPendingLosslessness(incoming)
    );
    assert_eq!(proposals[0].allocation.ordinal, 1);
    assert_eq!(proposals[0].allocation.target, current.source_identity);
}

#[test]
fn native_a11_signature_uses_canonical_strings_normalized_partner_and_optional_presence() {
    let a = Signature::new("é".into(), "https://example.test/".into(), Some("ǅ".into()));
    let b = Signature::new(
        "e\u{301}".into(),
        "https://example.test/".into(),
        Some("ǆ".into()),
    );
    assert!(a.equivalent(&b));
    assert!(!a.equivalent(&signature("é")));
    assert!(signature("é").equivalent(&Signature::new(
        "é".into(),
        "https://example.test/".into(),
        Some("".into())
    )));
    assert!(!signature("é").equivalent(&Signature::new(
        "é".into(),
        "HTTPS://example.test/".into(),
        None
    )));
}

#[test]
fn finite_ordinals_match_independent_native_goldens_and_keep_source_provenance() {
    let fixture: Value = serde_json::from_str(include_str!("fixtures/pin_identity.json")).unwrap();
    let mut checked = 0;
    for v in fixture["derived"].as_array().unwrap() {
        let seed = v["lineage"].as_str().unwrap();
        let ordinal: u64 = v["ordinal"].as_str().unwrap().parse().unwrap();
        if ordinal == 0 || ordinal > 7 || !pin_identity::accepts_lineage(seed) {
            continue;
        }
        let candidates: Vec<_> = (0..=ordinal)
            .map(|i| {
                let mut c = candidate(i, &format!("variant-{i}"));
                c.base = key(seed);
                c.source_identity = key(seed);
                c
            })
            .collect();
        let original = candidates.clone();
        let proposals = plan(&context(), &candidates, &[], &[]).unwrap();
        assert_eq!(proposals.len(), candidates.len());
        let p = selected(&proposals, ordinal);
        assert_eq!(p.allocation.target.lineage(), v["derived"]);
        assert_eq!(
            p.allocation.members,
            vec![candidates[ordinal as usize].clone()]
        );
        assert_eq!(p.allocation.source_identity, key(seed));
        assert_eq!(p.allocation.source_row, row(ordinal));
        assert_eq!(p.allocation.source_revision.get(), 9);
        assert_eq!(p.allocation.ordinal, ordinal);
        assert_eq!(p.allocation.context, context());
        assert_eq!(p.allocation.rule_version, RULE_VERSION);
        assert_eq!(candidates, original);
        checked += 1;
    }
    assert!(checked >= 45);
}

#[test]
fn duplicate_evidence_does_not_consume_ordinals_or_discard_sources() {
    let mut candidates = pair();
    candidates[0].signature = signature("é");
    candidates[1].signature = signature("e\u{301}");
    candidates.push(candidate(3, "different"));
    let p = plan(&context(), &candidates, &[], &[]).unwrap();
    assert_eq!(p.len(), 2);
    assert_eq!(selected(&p, 1).allocation.members, candidates[..2]);
    assert_eq!(selected(&p, 3).allocation.target, golden("old-guid", 1));
    assert_eq!(selected(&p, 3).allocation.ordinal, 1);
}

#[test]
fn published_and_possibly_dispatched_rows_keep_their_existing_tuple_over_native_order() {
    for uncertain in [false, true] {
        let candidates = pair();
        let state = if uncertain {
            Occupancy::Uncertain {
                row: row(2),
                batch: BatchId::from_bytes([3; 16]),
            }
        } else {
            Occupancy::Established {
                row: row(2),
                server_id: None,
            }
        };
        let p = plan(
            &context(),
            &candidates,
            &[Occupant {
                key: key("old-guid"),
                state,
            }],
            &[],
        )
        .unwrap();
        assert_eq!(selected(&p, 2).allocation.target, key("old-guid"));
        assert_eq!(selected(&p, 2).allocation.ordinal, 0);
        assert_eq!(selected(&p, 1).allocation.target, golden("old-guid", 1));
        if uncertain {
            repair(selected(&p, 2), Reason::UncertainRequest);
        } else {
            assert_eq!(selected(&p, 2).disposition, Disposition::Unclaimed);
        }
    }
    let mut candidates = pair();
    candidates[1].signature = candidates[0].signature.clone();
    let p = plan(
        &context(),
        &candidates,
        &[Occupant {
            key: key("old-guid"),
            state: Occupancy::Established {
                row: row(2),
                server_id: None,
            },
        }],
        &[],
    )
    .unwrap();
    assert_eq!(p.len(), 1);
    assert_eq!(p[0].allocation.candidate, 2);
    assert_eq!(
        p[0].allocation.members,
        vec![candidates[1].clone(), candidates[0].clone()]
    );
}

#[test]
fn conflicting_claims_remain_repair_evidence_without_reassigning_either_and_unrelated_groups_continue()
 {
    let mut candidates = pair();
    let mut unrelated = candidate(3, "unrelated");
    unrelated.base = key("other");
    unrelated.source_identity = key("other");
    candidates.push(unrelated);
    let occupied: Vec<_> = [1, 2]
        .into_iter()
        .map(|id| Occupant {
            key: key("old-guid"),
            state: Occupancy::Established {
                row: row(id),
                server_id: None,
            },
        })
        .collect();
    let p = plan(&context(), &candidates, &occupied, &[]).unwrap();
    for id in [1, 2] {
        repair(selected(&p, id), Reason::ConflictingClaim);
        assert_eq!(selected(&p, id).allocation.target, key("old-guid"));
        assert_eq!(selected(&p, id).allocation.ordinal, 0);
    }
    assert_eq!(selected(&p, 3).disposition, Disposition::Unclaimed);
    let foreign = Occupant {
        key: key("other-claim"),
        state: Occupancy::Established {
            row: row(2),
            server_id: None,
        },
    };
    candidates[1].signature = candidates[0].signature.clone();
    let p = plan(&context(), &candidates, &[foreign], &[]).unwrap();
    repair(selected(&p, 1), Reason::ConflictingClaim); // Also protects a non-representative member.
}

#[test]
fn conflicting_server_associations_are_not_hidden_by_one_physical_row() {
    let occupants: Vec<_> = ["server-a", "server-b"]
        .into_iter()
        .map(|id| Occupant {
            key: key("old-guid"),
            state: Occupancy::Established {
                row: row(1),
                server_id: Some(ServerEntityId::new(id.into()).unwrap()),
            },
        })
        .collect();
    let p = plan(&context(), &pair(), &occupants, &[]).unwrap();
    repair(selected(&p, 1), Reason::ConflictingClaim);
    let incoming = arrival(key("old-guid"), "first");
    let p = plan(&context(), &pair(), &occupants[..1], &[incoming]).unwrap();
    repair(selected(&p, 1), Reason::ConflictingClaim);
}

#[test]
fn occupied_derived_identity_is_never_freed_by_deletion_unsent_rows_or_another_planned_group() {
    let candidates = pair();
    let derived = golden("old-guid", 1);
    for state in [
        Occupancy::DeletionHistory,
        Occupancy::Local { row: row(99) },
        Occupancy::Established {
            row: row(99),
            server_id: None,
        },
    ] {
        let p = plan(
            &context(),
            &candidates,
            &[Occupant {
                key: derived.clone(),
                state,
            }],
            &[],
        )
        .unwrap();
        assert!(matches!(
            selected(&p, 2).disposition,
            Disposition::Repair(_)
        ));
        assert_eq!(selected(&p, 2).allocation.target, derived);
        assert_eq!(selected(&p, 2).allocation.ordinal, 1); // No search for ordinal 2.
    }
    let mut candidates = candidates;
    let mut other = candidate(3, "existing-derived-name");
    other.base = derived.clone();
    other.source_identity = derived.clone();
    candidates.push(other);
    let p = plan(&context(), &candidates, &[], &[]).unwrap();
    repair(selected(&p, 2), Reason::OccupiedIdentity);
    repair(selected(&p, 2), Reason::CompetingCandidate);
    repair(selected(&p, 3), Reason::CompetingCandidate);
    // A copied source identity also remains reserved without a live target row.
    candidates[2].base = key("new-owner-target");
    let p = plan(&context(), &candidates, &[], &[]).unwrap();
    repair(selected(&p, 2), Reason::OccupiedIdentity);
}

#[test]
fn simultaneously_derived_targets_reserve_the_whole_plan_and_keep_distinct_owners_independent() {
    let mut candidates = vec![
        candidate(1, "a"),
        candidate(2, "b"),
        candidate(3, "c"),
        candidate(4, "d"),
    ];
    for (i, c) in candidates.iter_mut().enumerate() {
        // Both spellings pass the native guard, remain distinct exact wire
        // claims, and use the same lowercased A11 seed.
        c.base = key(if i < 2 { "ǅ" } else { "ǆ" });
        c.source_identity = c.base.clone();
    }
    let p = plan(&context(), &candidates, &[], &[]).unwrap();
    assert_eq!(
        selected(&p, 2).allocation.target,
        selected(&p, 4).allocation.target
    );
    repair(selected(&p, 2), Reason::CompetingCandidate);
    repair(selected(&p, 4), Reason::CompetingCandidate);
    for (i, c) in candidates.iter_mut().enumerate() {
        c.base = Key::new(
            "old-guid".into(),
            PinOwner::Profile(if i < 2 { "p" } else { "q" }.into()),
        )
        .unwrap();
        c.source_identity = c.base.clone();
    }
    let p = plan(&context(), &candidates, &[], &[]).unwrap();
    assert_ne!(
        selected(&p, 2).allocation.target,
        selected(&p, 4).allocation.target
    );
    assert_eq!(
        selected(&p, 2).allocation.target.lineage(),
        selected(&p, 4).allocation.target.lineage()
    );
    assert!(p.iter().all(|p| p.disposition == Disposition::Unclaimed));
}

#[test]
fn own_reservations_replay_but_changed_evidence_and_foreign_reservations_do_not() {
    let candidates = pair();
    let initial = plan(&context(), &candidates, &[], &[]).unwrap();
    let reservation = reserve(&selected(&initial, 2).allocation);
    assert_eq!(
        plan(
            &context(),
            &candidates,
            std::slice::from_ref(&reservation),
            &[]
        )
        .unwrap(),
        initial
    );
    for change in 0..5 {
        let mut ctx = context();
        let mut changed = candidates.clone();
        match change {
            0 => ctx.evidence_digest[0] ^= 1,
            1 => ctx.generation = ctx.generation.next().unwrap(),
            2 => changed[1].source_revision = StoreRevision::new(10).unwrap(),
            3 => changed[1].signature = signature("edited"),
            4 => {
                changed[1].index = -1;
            } // Candidate now targets the old tuple, not the reserved derived tuple.
            _ => unreachable!(),
        }
        let p = plan(&ctx, &changed, std::slice::from_ref(&reservation), &[]).unwrap();
        repair(selected(&p, 2), Reason::ChangedEvidence);
    }
    let mut other = context();
    other.operation = OperationId::from_bytes([9; 16]);
    let p = plan(&other, &candidates, &[reservation], &[]).unwrap();
    repair(selected(&p, 2), Reason::OtherReservation);
}

#[test]
fn retry_cannot_hide_a_reservation_by_merging_or_removing_its_candidate() {
    let mut candidates = pair();
    let initial = plan(&context(), &candidates, &[], &[]).unwrap();
    let reservation = reserve(&selected(&initial, 2).allocation);
    candidates[1].signature = candidates[0].signature.clone();
    let p = plan(
        &context(),
        &candidates,
        std::slice::from_ref(&reservation),
        &[],
    )
    .unwrap();
    assert_eq!(p.len(), 1);
    repair(&p[0], Reason::ChangedEvidence);
    candidates.pop();
    assert_eq!(
        plan(&context(), &candidates, &[reservation], &[]),
        Err(Error::ChangedPlan)
    );
    let mut duplicates = vec![candidate(1, "same"), candidate(2, "same")];
    let initial = plan(&context(), &duplicates, &[], &[]).unwrap();
    let reservation = reserve(&initial[0].allocation);
    duplicates[1].source_revision = StoreRevision::new(10).unwrap();
    let p = plan(&context(), &duplicates, &[reservation], &[]).unwrap();
    repair(&p[0], Reason::ChangedEvidence);
}

#[test]
fn same_derived_identity_signature_is_only_a_pending_component_match_with_exact_arrival_evidence() {
    let candidates = pair();
    let incoming = arrival(golden("old-guid", 1), "second");
    let p = plan(
        &context(),
        &candidates,
        &[],
        std::slice::from_ref(&incoming),
    )
    .unwrap();
    assert_eq!(
        selected(&p, 2).disposition,
        Disposition::MatchPendingLosslessness(incoming.clone())
    );
    assert_eq!(
        selected(&p, 2).allocation.members,
        vec![candidates[1].clone()]
    );
    assert_eq!(
        plan(&context(), &candidates, &[], &[incoming.clone(), incoming]).unwrap(),
        p
    );
    let p = plan(
        &context(),
        &candidates,
        &[],
        &[arrival(golden("old-guid", 1), "other-peer-variant")],
    )
    .unwrap();
    repair(selected(&p, 2), Reason::SignatureMismatch);
    let p = plan(
        &context(),
        &candidates,
        &[],
        &[arrival(key("old-guid"), "first")],
    )
    .unwrap();
    repair(selected(&p, 1), Reason::UnexpectedArrival); // No cross-identity/twin adoption.
    let mut divergent = arrival(golden("old-guid", 1), "second");
    divergent.payload_digest[0] ^= 1;
    let p = plan(
        &context(),
        &candidates,
        &[],
        &[arrival(golden("old-guid", 1), "second"), divergent],
    )
    .unwrap();
    repair(selected(&p, 2), Reason::ConflictingArrivals);
}

#[test]
fn matching_signature_cannot_bypass_history_reservations_or_unknown_dispatch() {
    let candidates = pair();
    let derived = golden("old-guid", 1);
    let initial = plan(&context(), &candidates, &[], &[]).unwrap();
    let mut reserved = selected(&initial, 2).allocation.clone();
    reserved.context.operation = OperationId::from_bytes([8; 16]);
    for (state, reason) in [
        (Occupancy::DeletionHistory, Reason::OccupiedIdentity),
        (Occupancy::Local { row: row(77) }, Reason::OccupiedIdentity),
        (
            Occupancy::Uncertain {
                row: row(2),
                batch: BatchId::from_bytes([5; 16]),
            },
            Reason::UncertainRequest,
        ),
        (
            Occupancy::Reservation(Box::new(reserved)),
            Reason::OtherReservation,
        ),
    ] {
        let p = plan(
            &context(),
            &candidates,
            &[Occupant {
                key: derived.clone(),
                state,
            }],
            &[arrival(derived.clone(), "second")],
        )
        .unwrap();
        repair(selected(&p, 2), reason);
    }
    // Reconciliation is an explicit change to the supplied evidence. Once a
    // row is established under the derived tuple, ordinary edits keep it there.
    let mut established = candidate(2, "now-locally-edited");
    established.base = derived.clone();
    established.source_identity = derived.clone();
    let incoming = arrival(derived.clone(), "peer-edit");
    let p = plan(
        &context(),
        &[established],
        &[Occupant {
            key: derived.clone(),
            state: Occupancy::Established {
                row: row(2),
                server_id: Some(incoming.server_id.clone()),
            },
        }],
        &[incoming],
    )
    .unwrap();
    assert_eq!(p[0].allocation.target, derived);
    assert_eq!(p[0].disposition, Disposition::Established);
}

#[test]
fn owner_kind_and_exact_names_are_separate_even_when_native_client_tags_alias() {
    let mut candidates = pair();
    for (i, candidate) in candidates.iter_mut().enumerate() {
        candidate.base = Key::new("old-guid".into(), PinOwner::Profile(format!("p-{i}"))).unwrap();
        candidate.source_identity = candidate.base.clone();
    }
    let p = plan(&context(), &candidates, &[], &[]).unwrap();
    assert!(
        p.iter()
            .all(|p| p.allocation.ordinal == 0 && p.disposition == Disposition::Unclaimed)
    );
    candidates[1].base = Key::new("old-guid".into(), PinOwner::Space("p-0".into())).unwrap();
    candidates[1].source_identity = candidates[1].base.clone();
    let p = plan(&context(), &candidates, &[], &[]).unwrap();
    assert_ne!(p[0].allocation.target, p[1].allocation.target);
    for proposal in &p {
        repair(proposal, Reason::ClientTagAlias);
    }
    let alias = Occupant {
        key: Key::new("old-guid".into(), PinOwner::Profile("app".into())).unwrap(),
        state: Occupancy::DeletionHistory,
    };
    let p = plan(&context(), &pair(), &[alias], &[]).unwrap();
    repair(selected(&p, 1), Reason::ClientTagAlias);
}

fn permutations<T: Clone>(items: &[T]) -> Vec<Vec<T>> {
    if items.is_empty() {
        return vec![vec![]];
    }
    let mut out = Vec::new();
    for i in 0..items.len() {
        let mut remaining = items.to_vec();
        let first = remaining.remove(i);
        for mut tail in permutations(&remaining) {
            tail.insert(0, first.clone());
            out.push(tail);
        }
    }
    out
}

#[test]
fn complete_input_permutations_produce_identical_finite_dispositions() {
    let mut candidates = pair();
    candidates.push(candidate(3, "first"));
    let mut other = candidate(4, "other");
    other.base = key("other");
    other.source_identity = key("other");
    candidates.push(other);
    let occupants = vec![
        Occupant {
            key: key("old-guid"),
            state: Occupancy::Local { row: row(1) },
        },
        Occupant {
            key: key("old-guid"),
            state: Occupancy::Local { row: row(2) },
        },
        Occupant {
            key: key("history"),
            state: Occupancy::DeletionHistory,
        },
    ];
    let arrivals = vec![
        arrival(golden("old-guid", 1), "second"),
        arrival(key("unrelated"), "different"),
    ];
    let expected = plan(&context(), &candidates, &occupants, &arrivals).unwrap();
    let mut checked = 0;
    for c in permutations(&candidates) {
        for o in permutations(&occupants) {
            for a in permutations(&arrivals) {
                let p = plan(&context(), &c, &o, &a).unwrap();
                assert_eq!(p, expected);
                let retained: BTreeSet<_> = p
                    .iter()
                    .flat_map(|p| p.allocation.members.iter().map(|c| c.id))
                    .collect();
                assert_eq!(retained, BTreeSet::from([1, 2, 3, 4]));
                checked += 1;
            }
        }
    }
    assert_eq!(checked, 288);
}

#[test]
fn malformed_inputs_and_forged_reservations_are_refused_without_partial_output() {
    let mut candidates = pair();
    candidates[1].id = 1;
    assert_eq!(
        plan(&context(), &candidates, &[], &[]),
        Err(Error::DuplicateCandidate)
    );
    candidates = pair();
    candidates[1].row = row(1);
    assert_eq!(
        plan(&context(), &candidates, &[], &[]),
        Err(Error::DuplicateRow)
    );
    candidates = pair();
    candidates[1].base = key("UPPER");
    assert_eq!(
        plan(&context(), &candidates, &[], &[]),
        Err(Error::InvalidIdentity)
    );
    candidates = pair();
    candidates[1].signature = Signature::new("x".into(), "https://x.test/raw space".into(), None);
    assert_eq!(
        plan(&context(), &candidates, &[], &[]),
        Err(Error::InvalidSignature)
    );
    let p = plan(&context(), &pair(), &[], &[]).unwrap();
    for tamper in 0..4 {
        let mut a = selected(&p, 2).allocation.clone();
        match tamper {
            0 => a.rule_version += 1,
            1 => a.members.clear(),
            2 => a.ordinal = 7,
            3 => a.source_revision = StoreRevision::new(99).unwrap(),
            _ => unreachable!(),
        }
        assert_eq!(
            plan(&context(), &pair(), &[reserve(&a)], &[]),
            Err(Error::InvalidReservation)
        );
    }
}

#[test]
fn unacknowledged_claim_never_unconditionally_merges_an_unexpected_arrival() {
    let candidates = pair();
    let p = plan(
        &context(),
        &candidates,
        &[Occupant {
            key: key("old-guid"),
            state: Occupancy::Established {
                row: row(2),
                server_id: None,
            },
        }],
        &[arrival(key("old-guid"), "different peer variant")],
    )
    .unwrap();
    repair(selected(&p, 2), Reason::UnexpectedArrival);
}

#[test]
fn empty_partner_arrival_matches_an_unpaired_derived_candidate() {
    let mut incoming = arrival(golden("old-guid", 1), "second");
    incoming.signature = Signature::new(
        "second".into(),
        "https://example.test/".into(),
        Some(String::new()),
    );
    let p = plan(&context(), &pair(), &[], &[incoming]).unwrap();
    assert!(matches!(
        selected(&p, 2).disposition,
        Disposition::MatchPendingLosslessness(_)
    ));
}

#[test]
fn canonical_and_local_lineage_aliases_are_conflicts_without_rewriting_targets() {
    let pairs = [
        (key("é"), key("e\u{301}")),
        (key("ǅ"), key("ǆ")),
        (
            Key::new("x".into(), PinOwner::Profile("é".into())).unwrap(),
            Key::new("x".into(), PinOwner::Profile("e\u{301}".into())).unwrap(),
        ),
        (
            Key::new("ǅ".into(), PinOwner::Profile("é".into())).unwrap(),
            Key::new("ǆ".into(), PinOwner::Space("e\u{301}".into())).unwrap(),
        ),
    ];
    for (left, right) in pairs {
        assert!(pin_identity::accepts_lineage(left.lineage()));
        assert!(pin_identity::accepts_lineage(right.lineage()));
        let mut candidates = pair();
        for (candidate, key) in candidates.iter_mut().zip([left.clone(), right.clone()]) {
            candidate.source_identity = key.clone();
            candidate.base = key;
        }
        let p = plan(&context(), &candidates, &[], &[]).unwrap();
        for (id, exact) in [(1, &left), (2, &right)] {
            let p = selected(&p, id);
            assert_eq!(&p.allocation.target, exact);
            assert_eq!(p.allocation.ordinal, 0);
            repair(p, Reason::ClientTagAlias);
        }
        let mut other_context = context();
        other_context.operation = OperationId::from_bytes([77; 16]);
        let reservation = plan(&other_context, &candidates[1..], &[], &[])
            .unwrap()
            .remove(0)
            .allocation;
        for state in [
            Occupancy::Local { row: row(77) },
            Occupancy::Established {
                row: row(77),
                server_id: Some(ServerEntityId::new("held".into()).unwrap()),
            },
            Occupancy::Uncertain {
                row: row(77),
                batch: BatchId::from_bytes([77; 16]),
            },
            Occupancy::DeletionHistory,
            Occupancy::Reservation(Box::new(reservation)),
        ] {
            let p = plan(
                &context(),
                &candidates[..1],
                &[Occupant {
                    key: right.clone(),
                    state,
                }],
                &[],
            )
            .unwrap();
            repair(&p[0], Reason::ClientTagAlias);
            assert_eq!(p[0].allocation.target, left);
        }
        let p = plan(
            &context(),
            &candidates[..1],
            &[],
            &[arrival(right.clone(), "first")],
        )
        .unwrap();
        repair(&p[0], Reason::ClientTagAlias);
        assert_eq!(p[0].arrivals, vec![arrival(right, "first")]);
        assert!(!matches!(
            p[0].disposition,
            Disposition::MatchPendingLosslessness(_)
        ));
    }
}

fn materialized() -> (Candidate, MaterializedOrigin, Arrival, Occupant) {
    let old = plan(&context(), &pair(), &[], &[])
        .unwrap()
        .remove(1)
        .allocation;
    let mut current = candidate(2, "second");
    current.base = old.target.clone();
    current.source_identity = old.target.clone();
    current.source_revision = StoreRevision::new(18).unwrap();
    let origin = MaterializedOrigin {
        row: current.row.clone(),
        base: old.base,
        target: old.target.clone(),
        ordinal: old.ordinal,
        rule_version: old.rule_version,
    };
    let incoming = arrival(old.target.clone(), "second");
    let occupied = Occupant {
        key: old.target,
        state: Occupancy::Local {
            row: current.row.clone(),
        },
    };
    (current, origin, incoming, occupied)
}

#[test]
fn continuation_origins_cannot_be_ordinal_zero_stale_malformed_or_duplicated() {
    let (current, origin, incoming, local) = materialized();
    for change in 0..7 {
        let mut bad = origin.clone();
        match change {
            0 => bad.ordinal = 0,
            1 => bad.ordinal += 1,
            2 => bad.rule_version += 1,
            3 => bad.base = key("wrong-base"),
            4 => bad.row = row(99),
            5 => bad.target = key("wrong-target"),
            6 => {
                bad.base = Key::new(
                    origin.base.lineage().into(),
                    PinOwner::Profile("another".into()),
                )
                .unwrap()
            }
            _ => unreachable!(),
        }
        assert_eq!(
            continuations(
                &context(),
                std::slice::from_ref(&current),
                &[bad],
                std::slice::from_ref(&local),
                std::slice::from_ref(&incoming)
            ),
            Err(Error::InvalidOrigin),
            "{change}"
        );
    }
    assert_eq!(
        continuations(
            &context(),
            std::slice::from_ref(&current),
            &[origin.clone(), origin.clone()],
            &[],
            &[]
        ),
        Err(Error::InvalidOrigin)
    );
    for change in 0..2 {
        let mut changed = current.clone();
        if change == 0 {
            changed.source_row = row(99);
        } else {
            changed.base = key("wrong");
        }
        assert_eq!(
            continuations(
                &context(),
                &[changed],
                std::slice::from_ref(&origin),
                &[],
                &[]
            ),
            Err(Error::InvalidOrigin)
        );
    }
    let ordinary = continuations(
        &context(),
        std::slice::from_ref(&current),
        &[],
        &[local],
        &[incoming],
    )
    .unwrap();
    repair(&ordinary[0], Reason::UnexpectedArrival);
    assert_eq!(ordinary[0].allocation.ordinal, 0);
    assert_eq!(ordinary[0].allocation.target, current.source_identity);
}

#[test]
fn historical_ordinal_cannot_bypass_occupancy_or_new_arrival_evidence() {
    let (current, origin, incoming, local) = materialized();
    let reservation = plan(&context(), &pair(), &[], &[])
        .unwrap()
        .remove(1)
        .allocation;
    for (state, reason) in [
        (Occupancy::DeletionHistory, Reason::OccupiedIdentity),
        (Occupancy::Local { row: row(99) }, Reason::OccupiedIdentity),
        (
            Occupancy::Established {
                row: row(99),
                server_id: Some(incoming.server_id.clone()),
            },
            Reason::ConflictingClaim,
        ),
        (
            Occupancy::Uncertain {
                row: current.row.clone(),
                batch: BatchId::from_bytes([9; 16]),
            },
            Reason::UncertainRequest,
        ),
        (
            Occupancy::Reservation(Box::new(reservation)),
            Reason::OtherReservation,
        ),
    ] {
        let mut now = context();
        now.operation = OperationId::from_bytes([5; 16]);
        now.evidence_digest = [6; 32];
        let p = continuations(
            &now,
            std::slice::from_ref(&current),
            std::slice::from_ref(&origin),
            &[
                local.clone(),
                Occupant {
                    key: origin.target.clone(),
                    state,
                },
            ],
            std::slice::from_ref(&incoming),
        )
        .unwrap();
        repair(&p[0], reason);
        assert_eq!(p[0].allocation.context, now);
        assert_eq!(p[0].allocation.source_revision, current.source_revision);
        assert_eq!(p[0].allocation.target, origin.target);
        assert_eq!(p[0].allocation.ordinal, origin.ordinal);
    }
    let mut different = incoming.clone();
    different.signature = signature("different");
    let p = continuations(
        &context(),
        std::slice::from_ref(&current),
        std::slice::from_ref(&origin),
        std::slice::from_ref(&local),
        std::slice::from_ref(&different),
    )
    .unwrap();
    repair(&p[0], Reason::SignatureMismatch);
    let p = continuations(
        &context(),
        std::slice::from_ref(&current),
        std::slice::from_ref(&origin),
        std::slice::from_ref(&local),
        &[incoming.clone(), different],
    )
    .unwrap();
    repair(&p[0], Reason::ConflictingArrivals);
    let mut duplicate = current.clone();
    duplicate.id = 99;
    duplicate.row = row(99);
    duplicate.source_row = row(99);
    let p = continuations(
        &context(),
        &[current.clone(), duplicate],
        std::slice::from_ref(&origin),
        std::slice::from_ref(&local),
        std::slice::from_ref(&incoming),
    )
    .unwrap();
    assert_eq!(p.len(), 2);
    assert!(p.iter().all(|p| p.allocation.target == origin.target));
    repair(&p[0], Reason::CompetingCandidate);
    repair(&p[1], Reason::CompetingCandidate);
    let alias = Key::new(
        origin.target.lineage().into(),
        PinOwner::Profile("app".into()),
    )
    .unwrap();
    let p = continuations(
        &context(),
        std::slice::from_ref(&current),
        std::slice::from_ref(&origin),
        &[
            local,
            Occupant {
                key: alias,
                state: Occupancy::Local { row: row(99) },
            },
        ],
        &[incoming],
    )
    .unwrap();
    repair(&p[0], Reason::ClientTagAlias);
}

#[test]
fn continuation_keeps_current_field_signatures_and_existing_claims_exact() {
    let (mut current, origin, mut incoming, local) = materialized();
    current.signature = signature("é");
    incoming.signature = signature("e\u{301}");
    let p = continuations(
        &context(),
        std::slice::from_ref(&current),
        std::slice::from_ref(&origin),
        std::slice::from_ref(&local),
        std::slice::from_ref(&incoming),
    )
    .unwrap();
    assert_eq!(
        p[0].allocation.members,
        vec![Candidate {
            base: origin.base.clone(),
            ..current.clone()
        }]
    );
    assert_eq!(
        p[0].disposition,
        Disposition::MatchPendingLosslessness(incoming.clone())
    );
    let claim = Occupant {
        key: origin.target.clone(),
        state: Occupancy::Established {
            row: current.row.clone(),
            server_id: Some(incoming.server_id.clone()),
        },
    };
    let p = continuations(
        &context(),
        std::slice::from_ref(&current),
        std::slice::from_ref(&origin),
        &[local.clone(), claim.clone()],
        std::slice::from_ref(&incoming),
    )
    .unwrap();
    assert_eq!(p[0].disposition, Disposition::Established);
    incoming.server_id = ServerEntityId::new("other-server".into()).unwrap();
    let p = continuations(
        &context(),
        std::slice::from_ref(&current),
        std::slice::from_ref(&origin),
        &[local.clone(), claim.clone()],
        std::slice::from_ref(&incoming),
    )
    .unwrap();
    repair(&p[0], Reason::ConflictingClaim);
    let wrong_claim = Occupant {
        key: key("old-claim"),
        ..claim
    };
    let p = continuations(
        &context(),
        &[current],
        &[origin],
        &[local, wrong_claim],
        &[incoming],
    )
    .unwrap();
    repair(&p[0], Reason::ConflictingClaim);
}

#[test]
fn continuations_preserve_each_physical_row_and_are_order_independent() {
    let (current, origin, incoming, local) = materialized();
    let ordinary = candidate(3, "third");
    let candidates = [current.clone(), ordinary.clone()];
    let a = continuations(
        &context(),
        &candidates,
        std::slice::from_ref(&origin),
        std::slice::from_ref(&local),
        std::slice::from_ref(&incoming),
    )
    .unwrap();
    let b = continuations(
        &context(),
        &[ordinary.clone(), current],
        &[origin],
        &[local],
        &[incoming],
    )
    .unwrap();
    assert_eq!(a, b);
    assert_eq!(a[1].allocation.target, ordinary.source_identity);
    assert_eq!(a[1].allocation.ordinal, 0);
    let duplicates = [candidate(5, "same"), candidate(6, "same")];
    let result = continuations(&context(), &duplicates, &[], &[], &[]).unwrap();
    assert_eq!(result.len(), 2);
    for (actual, original) in result.iter().zip(&duplicates) {
        assert_eq!(actual.allocation.row, original.row);
        assert_eq!(actual.allocation.target, original.source_identity);
        repair(actual, Reason::CompetingCandidate);
    }
}

fn fixed_scope() -> (Vec<Candidate>, Vec<StagedAllocation>, Vec<Occupant>) {
    let mut candidates = vec![candidate(1, "first"), candidate(2, "second")];
    for c in &mut candidates {
        c.source_row = row(100 + c.id);
        c.source_identity = Key::new(
            "old-guid".into(),
            PinOwner::Profile(format!("profile-{}", c.id)),
        )
        .unwrap();
    }
    let fixed = vec![
        StagedAllocation {
            candidate: 1,
            target: key("old-guid"),
            ordinal: 0,
            rule_version: RULE_VERSION,
        },
        StagedAllocation {
            candidate: 2,
            target: golden("old-guid", 1),
            ordinal: 1,
            rule_version: RULE_VERSION,
        },
    ];
    let occupied = candidates
        .iter()
        .map(|c| Occupant {
            key: c.source_identity.clone(),
            state: Occupancy::Local {
                row: c.source_row.clone(),
            },
        })
        .collect();
    (candidates, fixed, occupied)
}
#[test]
fn staged_scope_preserves_each_finite_identity_and_original_source_before_runtime_matching() {
    let (candidates, fixed, occupied) = fixed_scope();
    let incoming = arrival(fixed[1].target.clone(), "second");
    let proposals = staged(
        &context(),
        &candidates,
        &fixed,
        &occupied,
        std::slice::from_ref(&incoming),
    )
    .unwrap();
    assert_eq!(proposals.len(), 2);
    assert_eq!(selected(&proposals, 1).allocation.ordinal, 0);
    let derived = selected(&proposals, 2);
    assert_eq!(
        derived.disposition,
        Disposition::MatchPendingLosslessness(incoming)
    );
    assert_eq!(derived.allocation.ordinal, 1);
    assert_eq!(derived.allocation.target, fixed[1].target);
    assert_eq!(
        derived.allocation.source_identity,
        candidates[1].source_identity
    );
    assert_eq!(derived.allocation.source_row, row(102));
    assert_eq!(derived.allocation.row, row(2));
    let mut reordered = candidates.clone();
    reordered.reverse();
    let mut reversed = fixed.clone();
    reversed.reverse();
    assert_eq!(
        proposals,
        staged(
            &context(),
            &reordered,
            &reversed,
            &occupied,
            &derived.arrivals
        )
        .unwrap()
    );
}
#[test]
fn staged_scope_requires_one_exact_finite_descriptor_for_each_candidate() {
    let (candidates, fixed, occupied) = fixed_scope();
    let mut equal_signatures = candidates.clone();
    equal_signatures[1].signature = equal_signatures[0].signature.clone();
    assert_eq!(
        staged(&context(), &equal_signatures, &fixed, &occupied, &[]),
        Err(Error::InvalidOrigin)
    );
    for mutation in 0..6 {
        let mut bad = fixed.clone();
        match mutation {
            0 => {
                bad.pop();
            }
            1 => bad.push(fixed[0].clone()),
            2 => bad[1].candidate = 99,
            3 => bad[1].target = key("invented"),
            4 => bad[1].ordinal = 2,
            _ => bad[1].rule_version = RULE_VERSION + 1,
        }
        assert_eq!(
            staged(&context(), &candidates, &bad, &occupied, &[]),
            Err(Error::InvalidOrigin),
            "mutation {mutation}"
        );
    }
}
#[test]
fn staged_scope_keeps_ordinary_zero_alias_signature_and_runtime_refusals() {
    let (candidates, fixed, occupied) = fixed_scope();
    let zero = arrival(fixed[0].target.clone(), "first");
    let proposals = staged(&context(), &candidates, &fixed, &occupied, &[zero]).unwrap();
    repair(selected(&proposals, 1), Reason::UnexpectedArrival);
    let target = fixed[1].target.clone();
    for (state, why) in [
        (Occupancy::DeletionHistory, Reason::OccupiedIdentity),
        (
            Occupancy::Uncertain {
                row: row(2),
                batch: BatchId::from_bytes([19; 16]),
            },
            Reason::UncertainRequest,
        ),
        (
            Occupancy::Established {
                row: row(222),
                server_id: Some(ServerEntityId::new("old-owner".into()).unwrap()),
            },
            Reason::ConflictingClaim,
        ),
    ] {
        let mut all = occupied.clone();
        all.push(Occupant {
            key: target.clone(),
            state,
        });
        let proposals = staged(
            &context(),
            &candidates,
            &fixed,
            &all,
            &[arrival(target.clone(), "second")],
        )
        .unwrap();
        repair(selected(&proposals, 2), why);
    }
    let proposals = staged(
        &context(),
        &candidates,
        &fixed,
        &occupied,
        &[arrival(target.clone(), "different")],
    )
    .unwrap();
    repair(selected(&proposals, 2), Reason::SignatureMismatch);
    let alias = Key::new(target.lineage().into(), PinOwner::Profile("app".into())).unwrap();
    let proposals = staged(
        &context(),
        &candidates,
        &fixed,
        &occupied,
        &[arrival(alias, "second")],
    )
    .unwrap();
    repair(selected(&proposals, 2), Reason::ClientTagAlias);
    let mut newer = arrival(target.clone(), "second");
    newer.version = ServerVersion::new(8).unwrap();
    let proposals = staged(
        &context(),
        &candidates,
        &fixed,
        &occupied,
        &[arrival(target, "second"), newer],
    )
    .unwrap();
    repair(selected(&proposals, 2), Reason::ConflictingArrivals);
}

#[test]
fn staged_scope_still_requires_every_original_source_field_and_external_reference() {
    use phi_core::pin_identity::components as c;
    let (candidates, fixed, occupied) = fixed_scope();
    let incoming = arrival(fixed[1].target.clone(), "second");
    let proposals = staged(
        &context(),
        &candidates,
        &fixed,
        &occupied,
        std::slice::from_ref(&incoming),
    )
    .unwrap();
    for different_fields in [false, true] {
        for external in [false, true] {
            let mut sources: Vec<_> = candidates
                .iter()
                .map(|candidate| c::RowEvidence {
                    row: candidate.source_row.clone(),
                    revision: candidate.source_revision,
                    identity: candidate.source_identity.clone(),
                    signature: candidate.signature.clone(),
                    partner: None,
                    original: format!("complete original {}", candidate.source_row.as_str())
                        .into_bytes(),
                    comparable: b"complete comparable fields and assets".to_vec(),
                })
                .collect();
            let mut extra = sources[1].clone();
            extra.row = row(103);
            extra.identity =
                Key::new("old-guid".into(), PinOwner::Profile("profile-3".into())).unwrap();
            extra.original = b"complete extra original".to_vec();
            if different_fields {
                extra.comparable = b"different local-only asset or field".to_vec();
            }
            sources.push(extra);
            let bindings = vec![
                c::Binding {
                    candidate: 1,
                    sources: vec![row(101)],
                },
                c::Binding {
                    candidate: 2,
                    sources: vec![row(102), row(103)],
                },
            ];
            let references = if external {
                vec![c::ExternalReference {
                    source: b"unrepresented reference".to_vec(),
                    target: row(103),
                    original: b"complete reference bytes".to_vec(),
                }]
            } else {
                vec![]
            };
            let components = c::plan(&proposals, &bindings, &sources, &references).unwrap();
            let component = components
                .iter()
                .find(|c| c.pins.iter().any(|p| p.allocation.candidate == 2))
                .unwrap();
            assert_eq!(component.sources.len(), 2);
            let matched = &component
                .pins
                .iter()
                .find(|p| p.allocation.candidate == 2)
                .unwrap()
                .match_arrival;
            assert_eq!(
                matched.as_ref(),
                if different_fields || external {
                    None
                } else {
                    Some(&incoming)
                }
            );
            if different_fields {
                assert!(component.reasons.contains(&c::Reason::LocalFieldsDiffer));
            }
            if external {
                assert!(component.reasons.contains(&c::Reason::ExternalReference));
            }
        }
    }
}

#[test]
fn staged_scope_runtime_claims_do_not_reorder_the_already_selected_zero_variant() {
    let (candidates, fixed, mut occupied) = fixed_scope();
    occupied.push(Occupant {
        key: fixed[0].target.clone(),
        state: Occupancy::Established {
            row: candidates[1].row.clone(),
            server_id: Some(ServerEntityId::new("already-claimed".into()).unwrap()),
        },
    });
    let ordinary = plan(&context(), &candidates, &occupied, &[]).unwrap();
    assert_eq!(selected(&ordinary, 2).allocation.ordinal, 0);
    let frozen = staged(&context(), &candidates, &fixed, &occupied, &[]).unwrap();
    assert_eq!(selected(&frozen, 1).allocation.ordinal, 0);
    assert_eq!(selected(&frozen, 2).allocation.ordinal, 1);
    repair(selected(&frozen, 1), Reason::ConflictingClaim);
    repair(selected(&frozen, 2), Reason::ConflictingClaim);
}

#[test]
fn staged_scope_groups_equal_a11_candidates_without_losing_local_only_differences() {
    use phi_core::pin_identity::components as c;
    let (mut candidates, mut fixed, occupied) = fixed_scope();
    candidates[1].signature = candidates[0].signature.clone();
    fixed[1].target = fixed[0].target.clone();
    fixed[1].ordinal = 0;
    let proposals = staged(&context(), &candidates, &fixed, &occupied, &[]).unwrap();
    assert_eq!(proposals.len(), 1);
    assert_eq!(proposals[0].allocation.ordinal, 0);
    assert_eq!(proposals[0].allocation.members, candidates);
    let sources = candidates
        .iter()
        .enumerate()
        .map(|(i, candidate)| c::RowEvidence {
            row: candidate.source_row.clone(),
            revision: candidate.source_revision,
            identity: candidate.source_identity.clone(),
            signature: candidate.signature.clone(),
            partner: None,
            original: format!("complete original {i}").into_bytes(),
            comparable: format!("complete distinct layout and assets {i}").into_bytes(),
        })
        .collect::<Vec<_>>();
    let bindings = candidates
        .iter()
        .map(|candidate| c::Binding {
            candidate: candidate.id,
            sources: vec![candidate.source_row.clone()],
        })
        .collect::<Vec<_>>();
    let components = c::plan(&proposals, &bindings, &sources, &[]).unwrap();
    assert_eq!(components.len(), 1);
    assert_eq!(components[0].bindings, bindings);
    assert_eq!(components[0].sources, sources);
    assert!(
        components[0]
            .reasons
            .contains(&c::Reason::LocalFieldsDiffer)
    );
    assert!(components[0].pins.iter().all(|p| p.match_arrival.is_none()));
    // A missing member or a manufactured additional ordinal cannot turn this
    // grouped diagnostic into permission to collapse physical contributions.
    for change in 0..3 {
        let mut invalid = fixed.clone();
        match change {
            0 => {
                invalid.pop();
            }
            1 => invalid[1].ordinal = 1,
            _ => invalid[1].target = golden("old-guid", 1),
        }
        assert_eq!(
            staged(&context(), &candidates, &invalid, &occupied, &[]),
            Err(Error::InvalidOrigin)
        );
    }
    let mut reversed = candidates;
    reversed.reverse();
    fixed.reverse();
    assert_eq!(
        staged(&context(), &reversed, &fixed, &occupied, &[]).unwrap(),
        proposals
    );
}

// Owner policy 2026-10-30 (G1-F2): anything that can merge automatically must;
// ordinal-zero scope fan-in does not prompt. `staged` keeps `Refuse`; only the
// whole-scope conversion owner passes `OrdinalZero::Automatic`.
fn sole_scope() -> (Vec<Candidate>, Vec<StagedAllocation>, Vec<Occupant>) {
    let (mut candidates, mut fixed, _) = fixed_scope();
    candidates.truncate(1);
    fixed.truncate(1);
    // The source Pin was published: its lineage is disclosed (rule (a) proof).
    let occupied = vec![Occupant {
        key: candidates[0].source_identity.clone(),
        state: Occupancy::Established {
            row: candidates[0].source_row.clone(),
            server_id: Some(ServerEntityId::new("source-server".into()).unwrap()),
        },
    }];
    (candidates, fixed, occupied)
}
fn automatic(
    candidates: &[Candidate],
    fixed: &[StagedAllocation],
    occupied: &[Occupant],
    arrivals: &[Arrival],
) -> Vec<Proposal> {
    staged_with(
        OrdinalZero::Automatic,
        &context(),
        candidates,
        fixed,
        occupied,
        arrivals,
    )
    .unwrap()
}
#[test]
fn ordinal_zero_rule_selection_counts_every_variant_member() {
    assert_eq!(zero_rule(OrdinalZero::Refuse, 1), None);
    assert_eq!(zero_rule(OrdinalZero::Automatic, 0), None);
    assert_eq!(
        zero_rule(OrdinalZero::Automatic, 1),
        Some(ZeroRule::SoleCandidate)
    );
    assert_eq!(
        zero_rule(OrdinalZero::Automatic, 2),
        Some(ZeroRule::SignatureFanIn)
    );
    let (candidates, _, _) = fixed_scope();
    let proposals = plan(&context(), &candidates, &[], &[]).unwrap();
    assert_eq!(group_size(&proposals, &key("old-guid")), 2);
    // Equal signatures collapse into one variant but still count as two copies.
    let mut equal = candidates.clone();
    equal[1].signature = equal[0].signature.clone();
    let proposals = plan(&context(), &equal, &[], &[]).unwrap();
    assert_eq!(proposals.len(), 1);
    assert_eq!(group_size(&proposals, &key("old-guid")), 2);
}
#[test]
fn ordinal_zero_sole_candidate_matches_without_signature_equality() {
    let (candidates, fixed, occupied) = sole_scope();
    let incoming = arrival(fixed[0].target.clone(), "remote edited title");
    let refused = staged(
        &context(),
        &candidates,
        &fixed,
        &occupied,
        std::slice::from_ref(&incoming),
    )
    .unwrap();
    repair(&refused[0], Reason::UnexpectedArrival);
    let proposals = automatic(
        &candidates,
        &fixed,
        &occupied,
        std::slice::from_ref(&incoming),
    );
    assert_eq!(proposals[0].allocation.ordinal, 0);
    assert_eq!(
        proposals[0].disposition,
        Disposition::MatchPendingLosslessness(incoming.clone())
    );
    // A never-published source (local occupancy only, or a claim without a
    // server ID, or an association of a different lineage) does not prove a
    // disclosed lineage.
    let other = Key::new("other-guid".into(), PinOwner::Profile("profile-1".into())).unwrap();
    for (key, state) in [
        (
            candidates[0].source_identity.clone(),
            Occupancy::Local {
                row: candidates[0].source_row.clone(),
            },
        ),
        (
            candidates[0].source_identity.clone(),
            Occupancy::Established {
                row: candidates[0].source_row.clone(),
                server_id: None,
            },
        ),
        (
            other,
            Occupancy::Established {
                row: row(555),
                server_id: Some(ServerEntityId::new("source-server".into()).unwrap()),
            },
        ),
    ] {
        let local = [Occupant { key, state }];
        let proposals = automatic(&candidates, &fixed, &local, std::slice::from_ref(&incoming));
        repair(&proposals[0], Reason::UnexpectedArrival);
    }
    // Any accepted association of the same lineage proves disclosure, e.g. a
    // retained backup row under another owner (the page-owner case).
    let backup = [Occupant {
        key: Key::new("old-guid".into(), PinOwner::Profile("profile-9".into())).unwrap(),
        state: Occupancy::Established {
            row: row(556),
            server_id: Some(ServerEntityId::new("backup-server".into()).unwrap()),
        },
    }];
    let proposals = automatic(
        &candidates,
        &fixed,
        &backup,
        std::slice::from_ref(&incoming),
    );
    assert_eq!(
        proposals[0].disposition,
        Disposition::MatchPendingLosslessness(incoming.clone())
    );
    // The page owner's `SoleCandidate` policy admits only rule (a).
    assert_eq!(
        zero_rule(OrdinalZero::SoleCandidate, 1),
        Some(ZeroRule::SoleCandidate)
    );
    assert_eq!(zero_rule(OrdinalZero::SoleCandidate, 2), None);
    let page = plan_with(
        OrdinalZero::SoleCandidate,
        &context(),
        &[Candidate {
            row: row(7),
            source_row: row(7),
            source_identity: key("old-guid"),
            base: key("old-guid"),
            ..candidates[0].clone()
        }],
        &[
            Occupant {
                key: key("old-guid"),
                state: Occupancy::Local { row: row(7) },
            },
            backup[0].clone(),
        ],
        &[arrival(key("old-guid"), "remote")],
    )
    .unwrap();
    assert!(matches!(
        page[0].disposition,
        Disposition::MatchPendingLosslessness(_)
    ));
    let refused = plan(
        &context(),
        &[Candidate {
            row: row(7),
            source_row: row(7),
            source_identity: key("old-guid"),
            base: key("old-guid"),
            ..candidates[0].clone()
        }],
        &[backup[0].clone()],
        &[arrival(key("old-guid"), "remote")],
    )
    .unwrap();
    repair(&refused[0], Reason::UnexpectedArrival);
}
#[test]
fn ordinal_zero_fan_in_requires_the_zero_variant_signature() {
    let (candidates, fixed, occupied) = fixed_scope();
    let equal = arrival(fixed[0].target.clone(), "first");
    let proposals = automatic(&candidates, &fixed, &occupied, std::slice::from_ref(&equal));
    assert_eq!(
        selected(&proposals, 1).disposition,
        Disposition::MatchPendingLosslessness(equal)
    );
    assert_eq!(selected(&proposals, 2).disposition, Disposition::Unclaimed);
    // The sibling variant's signature at ordinal zero is not proof of identity.
    for title in ["second", "different"] {
        let proposals = automatic(
            &candidates,
            &fixed,
            &occupied,
            &[arrival(fixed[0].target.clone(), title)],
        );
        repair(selected(&proposals, 1), Reason::SignatureMismatch);
        let Disposition::Repair(reasons) = &selected(&proposals, 1).disposition else {
            unreachable!()
        };
        assert!(!reasons.contains(&Reason::UnexpectedArrival));
    }
    // Fan-in and the derived variant can both match in one pass.
    let zero = arrival(fixed[0].target.clone(), "first");
    let mut derived = arrival(fixed[1].target.clone(), "second");
    derived.server_id = ServerEntityId::new("server-derived".into()).unwrap();
    let proposals = automatic(
        &candidates,
        &fixed,
        &occupied,
        &[zero.clone(), derived.clone()],
    );
    assert_eq!(
        selected(&proposals, 1).disposition,
        Disposition::MatchPendingLosslessness(zero)
    );
    assert_eq!(
        selected(&proposals, 2).disposition,
        Disposition::MatchPendingLosslessness(derived)
    );
}
#[test]
fn ordinal_zero_automatic_policy_keeps_every_other_safety_predicate() {
    let (candidates, fixed, occupied) = sole_scope();
    let target = fixed[0].target.clone();
    let other = plan(
        &Context {
            operation: OperationId::from_bytes([5; 16]),
            ..context()
        },
        &[candidate(9, "other operation")],
        &[],
        &[],
    )
    .unwrap();
    for (state, why) in [
        (Occupancy::DeletionHistory, Reason::OccupiedIdentity),
        (
            Occupancy::LocalReservation { row: row(77) },
            Reason::OccupiedIdentity,
        ),
        (Occupancy::Local { row: row(78) }, Reason::OccupiedIdentity),
        (
            Occupancy::Uncertain {
                row: candidates[0].row.clone(),
                batch: BatchId::from_bytes([19; 16]),
            },
            Reason::UncertainRequest,
        ),
        (
            Occupancy::Established {
                row: row(222),
                server_id: Some(ServerEntityId::new("old-owner".into()).unwrap()),
            },
            Reason::ConflictingClaim,
        ),
        (
            Occupancy::Reservation(Box::new(other[0].allocation.clone())),
            Reason::OtherReservation,
        ),
    ] {
        let mut all = occupied.clone();
        all.push(Occupant {
            key: target.clone(),
            state,
        });
        let proposals = automatic(&candidates, &fixed, &all, &[arrival(target.clone(), "x")]);
        repair(&proposals[0], why);
    }
    // An existing association wins ordinal zero: no second association.
    let mut all = occupied.clone();
    all.push(Occupant {
        key: target.clone(),
        state: Occupancy::Established {
            row: candidates[0].row.clone(),
            server_id: Some(ServerEntityId::new("server-row".into()).unwrap()),
        },
    });
    let proposals = automatic(&candidates, &fixed, &all, &[arrival(target.clone(), "x")]);
    assert_eq!(proposals[0].disposition, Disposition::Established);
    let alias = Key::new(target.lineage().into(), PinOwner::Profile("app".into())).unwrap();
    let proposals = automatic(&candidates, &fixed, &occupied, &[arrival(alias, "first")]);
    repair(&proposals[0], Reason::ClientTagAlias);
    let mut newer = arrival(target.clone(), "first");
    newer.version = ServerVersion::new(8).unwrap();
    let proposals = automatic(
        &candidates,
        &fixed,
        &occupied,
        &[arrival(target.clone(), "first"), newer],
    );
    repair(&proposals[0], Reason::ConflictingArrivals);
}

/// Rule (c), owner decision 2026-10-31: a same-owner canonical alias of a sole,
/// disclosed ordinal-zero target associates automatically under the scope
/// owner's policy only. Several copies, an undisclosed lineage, another owner,
/// the page/refuse policies and an already established target keep the
/// `ClientTagAlias` refusal.
#[test]
fn ordinal_zero_canonical_alias_associates_only_under_rule_a_predicates() {
    let nfc = "\u{e9}";
    let nfd = "e\u{301}";
    let spelled = |(mut candidates, mut fixed, mut occupied): (
        Vec<Candidate>,
        Vec<StagedAllocation>,
        Vec<Occupant>,
    )| {
        for c in &mut candidates {
            c.base = key(nfc);
            c.source_identity = Key::new(nfc.into(), c.source_identity.owner().clone()).unwrap();
        }
        fixed[0].target = key(nfc);
        if fixed.len() > 1 {
            fixed[1].target = golden(nfc, 1);
        }
        for o in &mut occupied {
            o.key = Key::new(nfc.into(), o.key.owner().clone()).unwrap();
        }
        (candidates, fixed, occupied)
    };
    assert!(canonical_alias(&key(nfd), &key(nfc)));
    assert!(!canonical_alias(&key(nfc), &key(nfc)));
    assert!(!canonical_alias(
        &Key::new(nfd.into(), PinOwner::Profile("app".into())).unwrap(),
        &key(nfc)
    ));
    let (candidates, fixed, occupied) = spelled(sole_scope());
    let incoming = arrival(key(nfd), "any remote title");
    let proposals = automatic(
        &candidates,
        &fixed,
        &occupied,
        std::slice::from_ref(&incoming),
    );
    assert_eq!(
        proposals[0].disposition,
        Disposition::MatchPendingLosslessness(incoming.clone())
    );
    // The page owner's subset and the original policy keep the refusal.
    for policy in [OrdinalZero::Refuse, OrdinalZero::SoleCandidate] {
        let refused = staged_with(
            policy,
            &context(),
            &candidates,
            &fixed,
            &occupied,
            std::slice::from_ref(&incoming),
        )
        .unwrap();
        repair(&refused[0], Reason::ClientTagAlias);
    }
    // Undisclosed lineage.
    let local = [Occupant {
        key: candidates[0].source_identity.clone(),
        state: Occupancy::Local {
            row: candidates[0].source_row.clone(),
        },
    }];
    let proposals = automatic(&candidates, &fixed, &local, std::slice::from_ref(&incoming));
    repair(&proposals[0], Reason::ClientTagAlias);
    // A different owner with the same lineage spelling is not a canonical alias.
    let other = arrival(
        Key::new(nfd.into(), PinOwner::Profile("app".into())).unwrap(),
        "x",
    );
    let proposals = automatic(&candidates, &fixed, &occupied, std::slice::from_ref(&other));
    repair(&proposals[0], Reason::ClientTagAlias);
    // Several copies: the alias needs an explicit choice.
    let (candidates, fixed, occupied) = spelled(fixed_scope());
    let mut disclosed = occupied.clone();
    disclosed.push(Occupant {
        key: candidates[0].source_identity.clone(),
        state: Occupancy::Established {
            row: candidates[0].source_row.clone(),
            server_id: Some(ServerEntityId::new("source-server".into()).unwrap()),
        },
    });
    disclosed.remove(0);
    let proposals = automatic(
        &candidates,
        &fixed,
        &disclosed,
        std::slice::from_ref(&incoming),
    );
    repair(selected(&proposals, 1), Reason::ClientTagAlias);
}

/// D3 (kind-32 v3): the page owner's `PageFanIn`. A page with the ordinal-zero
/// row of `old-guid` and the materialized ordinal-one continuation of the same
/// base is a group of two, so an ordinal-zero arrival needs rule (b): the
/// zero variant's signature and, unlike the conversion path (D3-a), a
/// disclosed lineage. Aliases stay refused, and a continuation origin of
/// another rule version is refused under every policy.
#[test]
fn page_fan_in_rule_b_requires_signature_and_disclosure_and_refuses_aliases() {
    assert_eq!(zero_rule(OrdinalZero::PageFanIn, 0), None);
    assert_eq!(
        zero_rule(OrdinalZero::PageFanIn, 1),
        Some(ZeroRule::SoleCandidate)
    );
    assert_eq!(
        zero_rule(OrdinalZero::PageFanIn, 3),
        Some(ZeroRule::SignatureFanIn)
    );
    let (current, origin, _, occupied) = materialized();
    let zero = candidate(1, "first");
    let local = Occupant {
        key: key("old-guid"),
        state: Occupancy::Local { row: row(1) },
    };
    // A retained backup of the same lineage under another owner discloses it.
    let backup = Occupant {
        key: Key::new("old-guid".into(), PinOwner::Profile("profile-9".into())).unwrap(),
        state: Occupancy::Established {
            row: row(556),
            server_id: Some(ServerEntityId::new("backup-server".into()).unwrap()),
        },
    };
    let page = |policy, occupants: &[Occupant], arrival: &Arrival| {
        continuations_with(
            policy,
            &context(),
            &[zero.clone(), current.clone()],
            std::slice::from_ref(&origin),
            occupants,
            std::slice::from_ref(arrival),
        )
        .unwrap()
    };
    let disclosed = [local.clone(), occupied.clone(), backup.clone()];
    let equal = arrival(key("old-guid"), "first");
    let proposals = page(OrdinalZero::PageFanIn, &disclosed, &equal);
    assert_eq!(group_size(&proposals, &key("old-guid")), 2);
    assert_eq!(
        selected(&proposals, 1).disposition,
        Disposition::MatchPendingLosslessness(equal.clone())
    );
    // The earlier page-owner policies refuse a group of two.
    for policy in [OrdinalZero::Refuse, OrdinalZero::SoleCandidate] {
        repair(
            selected(&page(policy, &disclosed, &equal), 1),
            Reason::UnexpectedArrival,
        );
    }
    // Rule (b) signature mismatch, including the sibling variant's signature.
    for title in ["second", "different"] {
        let other = arrival(key("old-guid"), title);
        repair(
            selected(&page(OrdinalZero::PageFanIn, &disclosed, &other), 1),
            Reason::SignatureMismatch,
        );
    }
    // A never-published lineage: no accepted association of `old-guid`.
    let undisclosed = [local.clone(), occupied.clone()];
    repair(
        selected(&page(OrdinalZero::PageFanIn, &undisclosed, &equal), 1),
        Reason::UnexpectedArrival,
    );
    // The conversion path's rule (b) does not ask for disclosure.
    assert_eq!(
        selected(&page(OrdinalZero::Automatic, &undisclosed, &equal), 1).disposition,
        Disposition::MatchPendingLosslessness(equal.clone())
    );
    // A continuation origin of another rule version is never admitted.
    let mut stale = origin.clone();
    stale.rule_version = RULE_VERSION + 1;
    assert_eq!(
        continuations_with(
            OrdinalZero::PageFanIn,
            &context(),
            &[zero.clone(), current.clone()],
            &[stale],
            &disclosed,
            std::slice::from_ref(&equal),
        ),
        Err(Error::InvalidOrigin)
    );
    // Rule (c) is not admitted at the page owner, even for a sole disclosed
    // candidate: a canonical alias arrival keeps `ClientTagAlias`.
    let nfc = "\u{e9}";
    let nfd = "e\u{301}";
    let sole = Candidate {
        base: key(nfc),
        source_identity: key(nfc),
        ..candidate(1, "first")
    };
    let occupants = [
        Occupant {
            key: key(nfc),
            state: Occupancy::Local { row: row(1) },
        },
        Occupant {
            key: Key::new(nfc.into(), PinOwner::Profile("profile-9".into())).unwrap(),
            state: backup.state.clone(),
        },
    ];
    let alias = arrival(key(nfd), "first");
    let proposals = plan_with(
        OrdinalZero::PageFanIn,
        &context(),
        std::slice::from_ref(&sole),
        &occupants,
        std::slice::from_ref(&alias),
    )
    .unwrap();
    repair(&proposals[0], Reason::ClientTagAlias);
    // The same sole candidate with an exact arrival is rule (a).
    let exact = arrival(key(nfc), "remote title");
    let proposals = plan_with(
        OrdinalZero::PageFanIn,
        &context(),
        std::slice::from_ref(&sole),
        &occupants,
        std::slice::from_ref(&exact),
    )
    .unwrap();
    assert_eq!(
        proposals[0].disposition,
        Disposition::MatchPendingLosslessness(exact)
    );
}
