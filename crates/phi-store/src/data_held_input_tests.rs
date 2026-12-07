//! M5 O31: the held-by-reason read on two replicas of the synthetic service.
//! Settled replicas hold nothing; a real wait counts under its reason; every
//! durable hold that the strict fixed point names is counted under exactly
//! one reason, with the precedence of `data_held_input.rs`.
use super::*;
use crate::data::{
    held_input::{InboundHold, OutboundHold},
    read::Family,
};

type Counts<F, R> = Vec<(F, R, u64)>;
/// SQL that seeds holds, SQL that undoes them, and the counts they give.
type Seed = (
    Vec<String>,
    Vec<&'static str>,
    Counts<Option<Family>, InboundHold>,
    Counts<Family, OutboundHold>,
);

fn inbound(store: &Store<'_, '_>) -> Counts<Option<Family>, InboundHold> {
    let held = store.held_input(store.token()).unwrap();
    assert!(!held.pin_input_unclassified);
    held.inbound
        .into_iter()
        .map(|c| (c.family, c.reason, c.count))
        .collect()
}
fn outbound(store: &Store<'_, '_>) -> Counts<Family, OutboundHold> {
    store
        .held_input(store.token())
        .unwrap()
        .outbound
        .into_iter()
        .map(|c| (c.family, c.reason, c.count))
        .collect()
}
fn empty(store: &Store<'_, '_>, who: &str) {
    let held = store.held_input(store.token()).unwrap();
    assert!(held.inbound.is_empty(), "{who}: {:?}", held.inbound);
    assert!(held.outbound.is_empty(), "{who}: {:?}", held.outbound);
    assert!(!held.pin_input_unclassified, "{who}");
}
fn identity(store: &Store<'_, '_>, filter: &str) -> String {
    let id: Vec<u8> = store
        .db
        .query_row(
            &format!("SELECT identity FROM entity_cursors WHERE {filter}"),
            [],
            |r| r.get(0),
        )
        .unwrap();
    format!(
        "x'{}'",
        id.iter().map(|b| format!("{b:02x}")).collect::<String>()
    )
}

#[test]
fn settled_replicas_hold_nothing_and_a_partner_wait_counts_on_both() {
    settled!(a, ka, b, kb, server, ops);
    empty(&a, "a settled");
    empty(&b, "b settled");
    server.seed(
        commits::Kind::Pin,
        &pin_with_partner("held-orphan", "held-ghost"),
    );
    let wait =
        phi_core::pin_identity::Key::new("held-orphan".into(), phi_core::wire::PinOwner::App)
            .unwrap()
            .encode();
    replica::settle_expecting(
        &mut [&mut a, &mut b],
        &[&ka, &kb],
        &[0, 1],
        &mut server,
        &mut ops,
        25,
        &[wait.as_slice()],
    );
    for store in [&a, &b] {
        assert_eq!(
            inbound(store),
            vec![(Some(Family::Pins), InboundHold::AwaitingPartner, 1)]
        );
        assert!(outbound(store).is_empty());
    }
}

#[test]
fn each_durable_hold_counts_once_under_its_reason() {
    settled!(_a, _ka, b, _kb, _server, _ops);
    empty(&b, "settled");
    let pin = identity(&b, PIN);
    let space = identity(&b, SPACE);
    let bookmark = identity(
        &b,
        "kind=3 AND identity=(SELECT min(identity) FROM entity_cursors WHERE kind=3)",
    );
    let setting: String =
        b.db.query_row("SELECT min(key) FROM setting_values", [], |r| r.get(0))
            .unwrap();
    let seeded: Vec<Seed> = vec![
        (
            vec![
                "INSERT INTO unreadable_arrivals VALUES('held','t1',1,'s',x'00',NULL,2,NULL,'held',0,0,0,NULL)".into(),
                "INSERT INTO unreadable_arrivals VALUES('held','t2',1,'s',x'00',4,6,NULL,'held',0,0,0,NULL)".into(),
                "INSERT INTO unreadable_arrivals VALUES('held','t3',1,'s',x'00',2,3,NULL,'held',0,0,0,NULL)".into(),
                "INSERT INTO unreadable_arrivals VALUES('held','t4',1,'s',x'00',5,4,NULL,'held',0,0,8,NULL)".into(),
                "INSERT INTO unreadable_arrivals VALUES('held','t5',1,'s',x'00',4,3,NULL,'held',0,0,0,NULL)".into(),
                // Not held: tombstone evidence (3), superseded (4), consumed (10).
                "INSERT INTO unreadable_arrivals VALUES('held','t6',1,'s',x'00',NULL,5,NULL,'held',0,0,3,NULL)".into(),
                "INSERT INTO unreadable_arrivals VALUES('held','t7',1,'s',x'00',3,3,NULL,'held',0,0,4,2)".into(),
                "INSERT INTO unreadable_arrivals VALUES('held','t8',1,'s',x'00',3,3,NULL,'held',0,0,10,NULL)".into(),
            ],
            vec!["DELETE FROM unreadable_arrivals WHERE birthday='held'"],
            vec![
                (None, InboundHold::UnknownKind, 1),
                (Some(Family::Spaces), InboundHold::AwaitingLanding, 1),
                (Some(Family::Pins), InboundHold::AwaitingLanding, 1),
                (Some(Family::Rules), InboundHold::Contradictory, 1),
                (Some(Family::Pins), InboundHold::InvalidPinIdentity, 1),
            ],
            vec![],
        ),
        (
            vec![
                format!("UPDATE entity_cursors SET pending_inbound=x'00' WHERE kind=2 AND identity={space}"),
                format!("UPDATE entity_cursors SET held_global_profile=x'6737',held_local_profile='Default' WHERE kind=2 AND identity={space}"),
            ],
            vec!["UPDATE entity_cursors SET pending_inbound=NULL,held_global_profile=NULL,held_local_profile=NULL WHERE kind=2"],
            vec![(Some(Family::Spaces), InboundHold::AwaitingProfile, 1)],
            vec![],
        ),
        (
            vec![
                format!("UPDATE entity_cursors SET pending_inbound=x'00',held_global_profile=x'6737',held_local_profile='Default',pending_tombstone=1 WHERE kind=2 AND identity={space}"),
                format!("UPDATE entity_cursors SET pending_inbound=x'00' WHERE kind=4 AND identity={pin}"),
            ],
            vec!["UPDATE entity_cursors SET pending_inbound=NULL,held_global_profile=NULL,held_local_profile=NULL,pending_tombstone=0"],
            vec![
                (Some(Family::Spaces), InboundHold::DeletionDeferred, 1),
                (Some(Family::Pins), InboundHold::Parked, 1),
            ],
            vec![],
        ),
        (
            vec![format!("UPDATE entity_cursors SET pending_inbound=x'00',pending_partner_lineage=x'6737' WHERE kind=4 AND identity={pin}")],
            vec!["UPDATE entity_cursors SET pending_inbound=NULL,pending_partner_lineage=NULL"],
            vec![(Some(Family::Pins), InboundHold::AwaitingPartner, 1)],
            vec![],
        ),
        (
            vec![
                "INSERT INTO pin_identity_repairs VALUES(zeroblob(16),0,1,0,zeroblob(32),NULL,NULL,1,x'00')".into(),
                format!("UPDATE setting_values SET held_remote=x'01' WHERE key='{setting}'"),
            ],
            vec!["DELETE FROM pin_identity_repairs", "UPDATE setting_values SET held_remote=NULL"],
            vec![
                (Some(Family::Pins), InboundHold::PinRepair, 1),
                (Some(Family::Settings), InboundHold::UnsupportedValue, 1),
            ],
            vec![],
        ),
        (
            vec![
                format!("INSERT INTO live_rejections VALUES(4,{pin},1,zeroblob(32),3,1,1)"),
                format!("UPDATE entity_cursors SET pending_delete=1 WHERE kind=4 AND identity={pin}"),
                format!("INSERT INTO live_rejections VALUES(2,{space},1,zeroblob(32),1,NULL,1)"),
                format!("UPDATE entity_cursors SET pending_outbound=x'00' WHERE kind=3 AND identity={bookmark}"),
                format!("UPDATE setting_values SET pending_intent=x'01' WHERE key='{setting}'"),
            ],
            vec![
                "DELETE FROM live_rejections",
                "UPDATE entity_cursors SET pending_delete=0,pending_outbound=NULL",
                "UPDATE setting_values SET pending_intent=NULL",
            ],
            vec![],
            vec![
                (Family::Pins, OutboundHold::Stopped, 1),
                (Family::Spaces, OutboundHold::Rejected, 1),
                (Family::Bookmarks, OutboundHold::EditWaiting, 1),
                (Family::Settings, OutboundHold::EditWaiting, 1),
            ],
        ),
        (
            vec![
                "INSERT INTO prepared_batches VALUES(x'01010101010101010101010101010101',zeroblob(16),'held',x'00',zeroblob(32),1,1,0,1,NULL,NULL,NULL)".into(),
                format!("INSERT INTO prepared_commits VALUES(x'01010101010101010101010101010101',3,{bookmark},0,NULL,NULL,NULL,x'00',0,NULL,0,NULL,0,zeroblob(32),0)"),
                format!("UPDATE entity_cursors SET pending_outbound=x'00' WHERE kind=3 AND identity={bookmark}"),
                "INSERT INTO prepared_batches VALUES(x'02020202020202020202020202020202',x'02020202020202020202020202020202','held',x'00',zeroblob(32),3,1,0,1,NULL,NULL,NULL)".into(),
                format!("INSERT INTO prepared_commits VALUES(x'02020202020202020202020202020202',4,{pin},0,NULL,NULL,NULL,x'00',0,NULL,0,NULL,1,zeroblob(32),0)"),
                format!("UPDATE entity_cursors SET pending_delete=1 WHERE kind=4 AND identity={pin}"),
                format!("UPDATE entity_cursors SET pending_delete=1 WHERE kind=2 AND identity={space}"),
            ],
            vec![
                "DELETE FROM prepared_commits",
                "DELETE FROM prepared_batches",
                "UPDATE entity_cursors SET pending_delete=0,pending_outbound=NULL",
            ],
            vec![],
            vec![
                (Family::Pins, OutboundHold::Oversized, 1),
                (Family::Bookmarks, OutboundHold::OutcomeUnknown, 1),
                (Family::Spaces, OutboundHold::DeletionWaiting, 1),
            ],
        ),
    ];
    for (n, (seed, undo, held_in, held_out)) in seeded.into_iter().enumerate() {
        let revision = b.revision(b.token()).unwrap();
        for sql in &seed {
            b.db.execute_batch(sql).unwrap();
        }
        let report = b.held_input(b.token()).unwrap();
        assert_eq!(report.revision, revision, "seed {n}");
        assert_eq!(inbound(&b), held_in, "seed {n} inbound");
        assert_eq!(outbound(&b), held_out, "seed {n} outbound");
        for sql in &undo {
            b.db.execute_batch(sql).unwrap();
        }
        empty(&b, &format!("seed {n} undone"));
    }
    assert_durably_quiescent(&b, "after the seeds", &[]);
}
