use phi_core::{
    pin_identity::Key,
    pins::{
        Scope,
        landing::{self, Action, Arrival, Cursor, Error, Input, Owner, Parked},
    },
    wire::{EntityKind, Message, PhiEntity, PinOwner, PinTabEntity, SettingValue},
};

fn key(name: &str) -> Key {
    Key::new(name.into(), PinOwner::Space("space".into())).unwrap()
}
fn payload(name: &str, title: &str, rank: &str) -> Vec<u8> {
    PhiEntity {
        kind: Some(EntityKind::PinTab(PinTabEntity {
            pin_uuid: name.into(),
            owner: PinOwner::Space("space".into()),
            title: Some(SettingValue::string(title, 20)),
            rank: Some(SettingValue::string(rank, 20)),
            url: Some(SettingValue::string("https://example.test", 10)),
            ..Default::default()
        })),
        ..Default::default()
    }
    .encode()
}
fn input() -> Input {
    Input {
        local_scope: Some(Scope::Space),
        account_scope: Some(Scope::Space),
        owners: vec![Owner {
            identity: PinOwner::Space("space".into()),
            eligible: true,
            permanently_deleted: false,
        }],
        arrivals: vec![Arrival {
            payload: payload("a", "remote", "b"),
            server_id: "server-a".into(),
            version: 2,
        }],
        ..Default::default()
    }
}
fn refuses(i: &Input, expected: Error) {
    let before = i.clone();
    assert_eq!(landing::plan(i), Err(expected));
    assert_eq!(i, &before);
}

#[test]
fn tuple_order_never_collapses_legacy_tags_or_canonical_byte_variants() {
    let keys: Vec<_> = ["a", "é", "e\u{301}", "a:b", "a\0b"]
        .into_iter()
        .flat_map(|id| {
            [
                PinOwner::App,
                PinOwner::Profile("app".into()),
                PinOwner::Space("app".into()),
                PinOwner::Space("é".into()),
                PinOwner::Space("e\u{301}".into()),
            ]
            .into_iter()
            .map(move |owner| Key::new(id.into(), owner).unwrap())
        })
        .collect();
    for a in &keys {
        for b in &keys {
            assert_eq!(a.cmp(b).is_eq(), a == b);
            assert_eq!(a.cmp(b), b.cmp(a).reverse());
        }
    }
    let ordered: std::collections::BTreeSet<_> = keys.iter().cloned().collect();
    assert_eq!(ordered.len(), keys.len());
    for k in ordered {
        assert_eq!(Key::decode(&k.encode()).unwrap(), k);
    }
}

#[test]
fn malformed_or_inconsistent_context_has_no_partial_plan() {
    let mut i = input();
    i.arrivals[0].version = -1;
    refuses(&i, Error::InvalidContext);
    let mut i = input();
    i.owners.push(i.owners[0].clone());
    refuses(&i, Error::InvalidContext);
    let mut i = input();
    i.owners[0].permanently_deleted = true;
    refuses(&i, Error::InvalidContext);
    let mut i = input();
    i.owners.push(Owner {
        identity: PinOwner::App,
        eligible: false,
        permanently_deleted: true,
    });
    refuses(&i, Error::InvalidContext);
    let mut i = input();
    i.edits.insert(key("hidden"));
    refuses(&i, Error::InvalidContext);
    let mut i = input();
    i.unpublished.insert(key("hidden"));
    refuses(&i, Error::InvalidContext);
    for local in [false, true] {
        for raw in [vec![0xff], payload("different", "title", "V")] {
            let mut i = input();
            if local {
                i.local.insert(key("a"), raw);
            } else {
                i.cursors.insert(
                    key("a"),
                    Cursor {
                        baseline: Some(raw),
                        ..Default::default()
                    },
                );
            }
            refuses(&i, Error::InvalidProjection);
        }
    }
    let mut i = input();
    i.arrivals.push(Arrival {
        payload: payload("é", "title", "V"),
        server_id: "other".into(),
        version: 1,
    });
    i.tombstones.insert(key("e\u{301}"));
    refuses(&i, Error::CanonicalIdentityAlias);
}

#[test]
fn unresolved_version_or_payload_competition_cannot_become_a_last_writer_claim() {
    for version in [1, 2, 3] {
        for reverse in [false, true] {
            let mut i = input();
            i.arrivals.push(Arrival {
                payload: payload("a", "competing", "V"),
                server_id: "server-a".into(),
                version,
            });
            if reverse {
                i.arrivals.reverse();
            }
            refuses(&i, Error::ConflictingArrival);
        }
    }
    let i = input();
    let expected = landing::plan(&i).unwrap();
    let mut repeated = i.clone();
    repeated.arrivals.push(i.arrivals[0].clone());
    assert_eq!(landing::plan(&repeated).unwrap(), expected);
    repeated.arrivals[1].server_id = "wrong-server".into();
    refuses(&repeated, Error::ConflictingServerIdentity);
}

#[test]
fn scope_fences_retain_raw_payloads_and_deaths_without_granting_an_identity() {
    for mismatch in [false, true] {
        let mut i = input();
        if mismatch {
            i.account_scope = Some(Scope::App);
        } else {
            i.scope_moved = true;
        }
        // Duplicate protobuf occurrence: original bytes must survive the fence.
        i.arrivals[0].payload.extend(payload("a", "remote", "b"));
        i.parked.insert(
            key("broken"),
            Parked {
                payload: vec![0xff],
                owner: Some("unresolved".into()),
            },
        );
        i.tombstones.insert(key("death"));
        let before = i.clone();
        let p = landing::plan(&i).unwrap();
        assert_eq!(i, before);
        assert_eq!(p.parked[&key("a")].payload, i.arrivals[0].payload);
        assert_eq!(p.parked[&key("broken")], i.parked[&key("broken")]);
        assert_eq!(p.parked_tombstones, i.tombstones);
        assert!(p.steps.is_empty());
        assert!(p.cancelled_deletes.is_empty());
        assert_eq!(p.harvest[&key("a")].version, 2);
    }
}

#[test]
fn hidden_actual_claims_yield_death_only_while_local_intent_remains() {
    let mut i = input();
    i.arrivals.clear();
    i.owners[0].eligible = false;
    i.live_identities.insert(key("a"));
    i.edits.insert(key("a"));
    i.tombstones.insert(key("a"));
    let p = landing::plan(&i).unwrap();
    assert!(p.steps.is_empty());
    assert!(p.yielded_tombstones.contains(&key("a")));
    i.edits.clear();
    let p = landing::plan(&i).unwrap();
    assert!(matches!(p.steps[0].action, Action::Delete));
}

#[test]
fn row_input_and_expanded_output_limits_refuse_the_entire_plan() {
    let mut i = input();
    i.arrivals[0].payload = vec![0; landing::MAX_INPUT_BYTES + 1];
    refuses(&i, Error::Limit);
    let mut i = input();
    i.arrivals = vec![
        Arrival {
            payload: vec![],
            server_id: String::new(),
            version: 0
        };
        landing::MAX_ROWS + 1
    ];
    refuses(&i, Error::Limit);
    let mut i = input();
    i.cursors.insert(
        key("a"),
        Cursor {
            baseline: Some(payload("a", "old", "V")),
            ..Default::default()
        },
    );
    // Each input fits; independent move/content effects duplicate the large
    // merged payload and must not escape the output bound as a partial plan.
    i.arrivals[0].payload = payload("a", &"x".repeat(landing::MAX_INPUT_BYTES / 2 + 1024), "b");
    refuses(&i, Error::Limit);
}
