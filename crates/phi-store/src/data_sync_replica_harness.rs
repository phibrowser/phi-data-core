//! Shared synthetic service and independent Store replica drivers.
//!
//! The strict fixed point ([`settle_all`]) requires per-replica quiescence
//! (no held input, pending cursor work, Space binding hold, prepared batch,
//! repair or intent unless the test lists that wait) and cross-replica
//! equality of [`projection`]. Three documented representation rules apply to
//! that equality: a hidden, deleted Space compares by deletion state only, the
//! reconciled baseline of a deleted, unclaimed cursor is ignored (it is local
//! merge history that only the author may retain until retention purge), and
//! the own cursor of a listed dormant Pin copy is not compared (see
//! [`Waits::dormant_copies`]).
use super::*;
use crate::data::sync::publish::{self, Preparation};

#[path = "data_sync_replica_service.rs"]
mod service;
pub(super) use service::Service;

#[derive(Default)]
pub(super) struct Operations(u64);
impl Operations {
    pub(super) fn next(&mut self) -> OperationId {
        self.0 += 1;
        let mut id = [0; 16];
        id[..8].copy_from_slice(b"replicas");
        id[8..].copy_from_slice(&self.0.to_be_bytes());
        OperationId::from_bytes(id)
    }
}
pub(super) fn initialize(store: &mut Store<'_, '_>, key: u8) -> DevicePrivateKey {
    // Device registration/domain reads use synthetic authority, as in M3 tests.
    // Replicas share the Phi data key but have separate device keys, store UUIDs,
    // database files, receipts, clocks and caches. This is not a key-service test.
    let private = pairing_completion_tests::prepared_with_key(
        store,
        Default::default(),
        DevicePrivateKey::from_bytes(&[key; 32]).unwrap(),
    );
    store
        .complete_pairing(store.token(), OperationId::from_bytes([229; 16]), &private)
        .unwrap();
    private
}
pub(super) fn pull(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    server: &Service,
    limit: usize,
) -> sync::Handle {
    let proof = fresh(store, private);
    let h = begin_observed(store, private, &proof);
    pull_remaining(store, &h, private, server, limit);
    h
}
/// One round's first pull page, returning the Store's result instead of
/// requiring progress, for witnesses where the service refuses the round.
pub(super) fn first_pull(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    server: &Service,
    limit: usize,
) -> Result<sync::Progress, Error> {
    let proof = fresh(store, private);
    let h = begin_observed(store, private, &proof);
    let a = store.issue_sync_pull(store.token(), &h)?;
    let body = server.pull(a.body(), limit);
    store.finish_sync_pull(
        a,
        HttpResponse {
            headers: &[],
            received: ReceivedAt {
                wall_ms: 1000,
                monotonic_ms: store.sync_session.observed_time(),
            },
            status: 200,
            body: &body,
        },
        private,
    )
}
/// `begin`, except that the round's native inventory reports every available
/// local Profile (as a host enumerating its profiles would), so replicas with
/// more than the Default Profile pass the mapping gate.
pub(super) fn begin_observed(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    proof: &DeviceAuthorization,
) -> sync::Handle {
    let now = store.sync_session.observed_time();
    store
        .request_sync(store.token(), now, phi_core::sync::schedule::Demand::User)
        .unwrap();
    let inventory = store
        .begin_sync_round(store.token(), current_domain(store), proof, private, now)
        .unwrap();
    let handle = inventory.handle().clone();
    let native = native_list(store);
    store
        .finish_sync_inventory(inventory, InventoryResult::Observed(native))
        .unwrap();
    handle
}
/// Every available local Profile, as a host enumerates them.
fn native_list(store: &Store<'_, '_>) -> Vec<NativeProfile> {
    store
        .db
        .prepare("SELECT local_id,CASE WHEN local_id='Default' THEN 'Local' ELSE coalesce(display_name,'Local') END,scope=1 FROM profiles WHERE availability=0 ORDER BY local_id")
        .unwrap()
        .query_map([], |r| {
            // The host marks the device-only Profiles that it keeps.
            Ok(NativeProfile {
                id: LocalProfileId::new(r.get(0)?).unwrap(),
                name: r.get(1)?,
                device_only: r.get(2)?,
            })
        })
        .unwrap()
        .map(Result::unwrap)
        .collect()
}
pub(super) fn pull_remaining(
    store: &mut Store<'_, '_>,
    h: &sync::Handle,
    private: &DevicePrivateKey,
    server: &Service,
    limit: usize,
) {
    for _ in 0..32 {
        let a = store.issue_sync_pull(store.token(), h).unwrap();
        let body = server.pull(a.body(), limit);
        let result = store
            .finish_sync_pull(
                a,
                HttpResponse {
                    headers: &[],
                    received: ReceivedAt {
                        wall_ms: 1000,
                        monotonic_ms: store.sync_session.observed_time(),
                    },
                    status: 200,
                    body: &body,
                },
                private,
            )
            .unwrap();
        match result {
            sync::Progress::More => {}
            // An arrival can legitimately wait for an exact unknown request's
            // settlement. Require zero held evidence at the fixed point below.
            sync::Progress::Drained { .. } => return,
            other => panic!("unexpected replica pull result: {other:?}"),
        }
    }
    panic!("replica pull did not drain")
}
pub(super) fn next(
    store: &mut Store<'_, '_>,
    h: &sync::Handle,
    private: &DevicePrivateKey,
    ops: &mut Operations,
) -> Option<publish::Attempt> {
    for _ in 0..128 {
        match store
            .prepare_sync_next(store.token(), h, ops.next(), private)
            .unwrap()
        {
            Preparation::Ready(p) => {
                return Some(store.issue_sync_commit(store.token(), p, private).unwrap());
            }
            Preparation::Blocked(publish::Block::MetadataPending) => {}
            Preparation::NoChange => return None,
            other => panic!("unexpected replica preparation: {other:?}"),
        }
    }
    panic!("replica publication did not advance")
}
pub(super) fn accept(
    store: &mut Store<'_, '_>,
    a: publish::Attempt,
    body: &[u8],
) -> publish::Progress {
    store
        .finish_sync_commit(
            a,
            HttpResponse {
                headers: &[],
                received: ReceivedAt {
                    wall_ms: 1000,
                    monotonic_ms: store.sync_session.observed_time(),
                },
                status: 200,
                body,
            },
        )
        .unwrap()
}
/// One replica round: drain the pull, then publish until the replica reports
/// no change. A section blocked on a dependency (for example a Pin section
/// waiting for the Settings scope register ACK) ends the round; the strict
/// fixed point below still requires `NoChange`, so a persistent block fails.
pub(super) fn round(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    server: &mut Service,
    ops: &mut Operations,
    limit: usize,
) -> usize {
    let before = server.deliveries.len();
    let h = pull(store, private, server, limit);
    let hidden = host_after_pull(store, &h, ops);
    if hidden > 0 {
        // A completed native effect changes the native inventory this round
        // observed; as a host would, publish from a fresh round.
        return hidden;
    }
    for _ in 0..128 {
        let attempt = match store
            .prepare_sync_next(store.token(), &h, ops.next(), private)
            .unwrap()
        {
            Preparation::Ready(p) => store.issue_sync_commit(store.token(), p, private).unwrap(),
            Preparation::Blocked(publish::Block::MetadataPending) => continue,
            Preparation::ObserveProfiles(observation) => {
                let native = native_list(store);
                store
                    .finish_sync_profile_inventory(observation, InventoryResult::Observed(native))
                    .unwrap();
                continue;
            }
            Preparation::Blocked(publish::Block::Dependency | publish::Block::PinScope)
            | Preparation::NoChange => {
                return server.deliveries.len() - before;
            }
            other => panic!("unexpected replica preparation: {other:?}"),
        };
        let body = server.commit(attempt.device_id(), attempt.body());
        match accept(store, attempt, &body) {
            publish::Progress::Accepted => {}
            publish::Progress::PullRequired => pull_remaining(store, &h, private, server, limit),
            other => panic!("unexpected replica commit result: {other:?}"),
        }
    }
    panic!("replica publication did not drain")
}
/// Lets the replica's serialized Pin scope follower act on an adopted choice.
fn follow(store: &mut Store<'_, '_>) -> crate::data::pin_scope::follower::Progress {
    use crate::data::pin_scope::follower::Trigger;
    store
        .follow_pin_scope_at(store.token(), 0, Trigger::Wake, Some(date()))
        .unwrap()
}
/// A replica store behind a lifetime-erased handle, so that one settle call
/// can drive stores opened (or reopened) at different points of a test.
pub(super) trait Replica {
    fn with(&mut self, f: &mut dyn FnMut(&mut Store<'_, '_>));
}
impl Replica for Store<'_, '_> {
    fn with(&mut self, f: &mut dyn FnMut(&mut Store<'_, '_>)) {
        f(self)
    }
}
/// Two-replica strict settle; see [`settle_all`].
pub(super) fn settle(
    a: &mut Store<'_, '_>,
    ka: &DevicePrivateKey,
    b: &mut Store<'_, '_>,
    kb: &DevicePrivateKey,
    server: &mut Service,
    ops: &mut Operations,
    limit: usize,
) {
    settle_all(&mut [a, b], &[ka, kb], &[0, 1], server, ops, limit)
}
/// Runs rounds and each replica's Pin scope follower in `order` until two
/// consecutive passes send nothing and apply nothing, then requires the strict
/// fixed point (G3-F2): every replica publishes nothing more and is
/// [quiescent](assert_quiescent_waiting), and all replicas hold the same
/// [live projected state](assert_converged).
pub(super) fn settle_all(
    stores: &mut [&mut dyn Replica],
    keys: &[&DevicePrivateKey],
    order: &[usize],
    server: &mut Service,
    ops: &mut Operations,
    limit: usize,
) {
    settle_expecting(stores, keys, order, server, ops, limit, &[])
}
/// [`settle_all`] for a test whose Pins wait for a split partner the service
/// never had. Each listed Pin identity must carry that wait on every replica
/// (the wait is asserted, not tolerated); everything else must be strictly
/// quiescent. The test must later supply the partner and settle again with no
/// expected wait. A wait whose partner's death is matched needs no listing
/// (see [`death_matched_waits`]).
pub(super) fn settle_expecting(
    stores: &mut [&mut dyn Replica],
    keys: &[&DevicePrivateKey],
    order: &[usize],
    server: &mut Service,
    ops: &mut Operations,
    limit: usize,
    partner_waits: &[&[u8]],
) {
    settle_waiting(
        stores,
        keys,
        order,
        server,
        ops,
        limit,
        Waits {
            partner_waits,
            ..Waits::default()
        },
    )
}
/// Waits a test asserts at the strict fixed point. Each listed wait must exist
/// on every replica (it is asserted, not tolerated) and carries nothing else.
#[derive(Clone, Copy, Default)]
pub(super) struct Waits<'a> {
    /// Pin identities waiting for a split partner the service never had.
    pub partner_waits: &'a [&'a [u8]],
    /// Space identities whose cursor keeps a binding hold
    /// (`held_global_profile`, `held_local_profile`; storage-types.md "Space
    /// materialization"): retained work until the owning Profile's mapping
    /// resolves.
    pub space_holds: &'a [&'a [u8]],
    /// Pin identities whose held live input is the documented dormant copy
    /// for another scope (local-transactions.md "Dormant Pin copies for
    /// another scope"): raw (reason 3, disposition 0), replanned on every
    /// page and never held work. Each listed identity must have such input,
    /// all of it classified dormant by the latest page pass
    /// (`pins::dormant::count`); an unlisted dormant copy is a violation. A
    /// partner wait whose awaited tuple (same owner and lineage) is a listed
    /// dormant copy belongs to that other scope's state and is exempt too.
    /// Entries are `(replica index, Pin identity)`: [`settle_waiting`]
    /// applies each entry to that replica only (a replica that revived the
    /// Pin itself has no dormant copy), while [`assert_durably_waiting`]
    /// applies every entry to the one store it checks. The listed identity's
    /// own Pin cursor is left out of the cross-replica equality on every
    /// replica (the third representation rule): until its scope returns, a
    /// replica holding the copy dormant keeps the older cursor while another
    /// replica already landed it. The test must assert that state itself.
    pub dormant_copies: &'a [(usize, &'a [u8])],
}
/// [`settle_expecting`] with every kind of listed wait.
pub(super) fn settle_waiting(
    stores: &mut [&mut dyn Replica],
    keys: &[&DevicePrivateKey],
    order: &[usize],
    server: &mut Service,
    ops: &mut Operations,
    limit: usize,
    waits: Waits<'_>,
) {
    use crate::data::pin_scope::follower::Progress;
    assert_eq!(stores.len(), keys.len());
    let mut quiet = 0;
    for _ in 0..24 {
        let mut activity = 0;
        for &i in order {
            stores[i].with(&mut |store| {
                activity += round(store, keys[i], server, ops, limit);
                if matches!(follow(store), Progress::Applied { .. }) {
                    activity += 1;
                }
            });
        }
        quiet = if activity == 0 { quiet + 1 } else { 0 };
        if quiet == 2 {
            let mut views = Vec::new();
            for (i, replica) in stores.iter_mut().enumerate() {
                let who = format!("replica {i} (limit={limit})");
                let dormant: Vec<(usize, &[u8])> = waits
                    .dormant_copies
                    .iter()
                    .filter(|(r, _)| *r == i)
                    .copied()
                    .collect();
                let mine = Waits {
                    dormant_copies: &dormant,
                    ..waits
                };
                replica.with(&mut |store| {
                    assert_no_publication(store, keys[i], server, ops, limit, &who);
                    assert_quiescent_waiting(store, &who, mine);
                    let mut view = projection(store);
                    // Dormant-copy rule: a listed copy's own Pin cursor is
                    // other-scope state that has not landed on every replica
                    // (see `Waits::dormant_copies`); the test asserts it.
                    for (_, identity) in waits.dormant_copies {
                        view.cursors.remove(&(4, identity.to_vec()));
                    }
                    views.push(view);
                });
            }
            assert_same(&views, &format!("limit={limit}"));
            return;
        }
    }
    panic!(
        "replicas failed to reach a fixed point: {} deliveries",
        server.deliveries.len()
    )
}
/// A fixed point publishes nothing more: a fresh pull followed by preparation
/// reports `NoChange` (neither a dependency block nor a ready request).
fn assert_no_publication(
    store: &mut Store<'_, '_>,
    private: &DevicePrivateKey,
    server: &mut Service,
    ops: &mut Operations,
    limit: usize,
    who: &str,
) {
    let before = server.deliveries.len();
    let h = pull(store, private, server, limit);
    let preparation = loop {
        match store
            .prepare_sync_next(store.token(), &h, ops.next(), private)
            .unwrap()
        {
            Preparation::Blocked(publish::Block::MetadataPending) => continue,
            other => break other,
        }
    };
    assert!(
        matches!(preparation, Preparation::NoChange),
        "{who}: the fixed point still prepares {preparation:?}"
    );
    assert_eq!(server.deliveries.len(), before);
}
fn count(db: &Connection, sql: &str) -> i64 {
    db.query_row(sql, [], |r| r.get(0)).unwrap()
}
const PENDING_CURSOR: &str = "pending_outbound IS NOT NULL OR pending_inbound IS NOT NULL OR pending_delete<>0 OR pending_owner_uuid IS NOT NULL OR pending_tombstone<>0 OR pending_partner_lineage IS NOT NULL";
/// Strict per-replica quiescence (plan "Whole engine": no unexpected held
/// input, pending effects or extra publication). Intentional waits must be
/// asserted by the test itself; this predicate never tolerates them. The only
/// exemptions are listed [`Waits`]: each Pin identity in `partner_waits` must
/// be waiting for its missing split partner (and for nothing else), and each
/// Space identity in `space_holds` must keep its binding hold. An unlisted
/// Space binding hold is a violation.
pub(super) fn assert_quiescent_waiting(store: &mut Store<'_, '_>, who: &str, waits: Waits<'_>) {
    use crate::data::pin_scope::follower::Progress;
    assert_durably_waiting(store, who, waits);
    let progress = follow(store);
    assert!(
        matches!(progress, Progress::Stable),
        "{who}: the Pin scope follower is not stable: {progress:?}"
    );
}
/// Pins whose missing-partner wait is a stable state (owner decision
/// 2026-10-31): the partner's death has been matched on this replica. The test
/// is at lineage level (P4 dead-partner equality, review R-g2-1b,
/// 2026-11-04): some cursor of the awaited lineage, under any owner, keeps the
/// tombstone's server association and version with no local claim and no live
/// payload, or (review R-g3-5) an LJ-1 tag-only record exists for the
/// partner's tag under the waiter's owner, and no live carrier exists: no non-dormant Pin row of the waiting
/// Pin's own scope has that lineage (nor its claim), no unclaimed cursor of
/// that lineage keeps a live payload, and no held live input (a dormant copy
/// included) is of that lineage. Rows and claims of another scope
/// cannot satisfy the wait. A scope copy's wait for its target owner is therefore
/// matched by the death under the source owner. The survivor keeps
/// the native-parity wait (no unlink register is fabricated);
/// `SetPinSplit(None)` cancels it explicitly, and a strictly newer live partner
/// can still satisfy it. Any other missing-partner wait is unresolved work.
pub(super) fn death_matched_waits(store: &Store<'_, '_>) -> Vec<Vec<u8>> {
    let waits: Vec<(Vec<u8>, Vec<u8>)> = store
        .db
        .prepare("SELECT identity,pending_partner_lineage FROM entity_cursors WHERE kind=4 AND pending_partner_lineage IS NOT NULL ORDER BY identity")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    // (lineage, death-matched, unclaimed live payload, claim row's owner kind
    // when non-dormant) per Pin cursor.
    let cursors: Vec<(String, bool, bool, Option<i64>)> = store
        .db
        .prepare("SELECT c.identity,c.server_id IS NOT NULL AND c.server_version>0 AND c.local_claim IS NULL AND (c.server_payload IS NULL OR length(c.server_payload)=0),c.local_claim IS NULL AND coalesce(length(c.server_payload),0)>0,CASE WHEN t.pin_dormant=0 THEN t.pin_owner_kind END FROM entity_cursors c LEFT JOIN tab_rows t ON t.local_id=c.local_claim AND t.row_kind=3 WHERE c.kind=4")
        .unwrap()
        .query_map([], |r| {
            let key = phi_core::pin_identity::Key::decode(&r.get::<_, Vec<u8>>(0)?).unwrap();
            Ok((key.lineage().to_owned(), r.get(1)?, r.get(2)?, r.get(3)?))
        })
        .unwrap()
        .map(Result::unwrap)
        .collect();
    // Held live Pin input, by tag (a dormant copy is held input too).
    let held: Vec<String> = store
        .db
        .prepare("SELECT tag_hash FROM unreadable_arrivals WHERE reason=3 AND inferred_kind=4 AND disposition=0")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let identities: Vec<Vec<u8>> = store
        .db
        .prepare("SELECT identity FROM entity_cursors WHERE kind=4")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let held_lineages: Vec<String> = identities
        .iter()
        .filter(|identity| {
            let tag = phi_core::sync::prepared::EntityKey {
                kind: phi_core::projection::Kind::Pin,
                identity: identity.to_vec(),
            }
            .tag()
            .unwrap();
            held.contains(&tag)
        })
        .map(|identity| {
            phi_core::pin_identity::Key::decode(identity)
                .unwrap()
                .lineage()
                .to_owned()
        })
        .collect();
    // Non-dormant Pin rows: (lineage, owner kind).
    let rows: Vec<(Vec<u8>, i64)> = store
        .db
        .prepare(
            "SELECT pin_lineage,pin_owner_kind FROM tab_rows WHERE row_kind=3 AND pin_dormant=0",
        )
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    waits
        .into_iter()
        .filter(|(identity, lineage)| {
            let Ok(lineage) = std::str::from_utf8(lineage) else {
                return false;
            };
            // Carriers count only in the waiting Pin's own scope.
            let scope = match phi_core::pin_identity::Key::decode(identity)
                .unwrap()
                .owner()
            {
                phi_core::wire::PinOwner::App => 0,
                phi_core::wire::PinOwner::Profile(_) => 1,
                phi_core::wire::PinOwner::Space(_) => 2,
            };
            let equal = |other: &str| phi_core::pin_identity::local_lineages_equal(other, lineage);
            // Form (b), review R-g3-5: an LJ-1 tag-only record of the
            // partner's tag under the waiter's owner (a late joiner).
            let survivor = phi_core::pin_identity::Key::decode(identity).unwrap();
            let tag_only = crate::data::pins::partner_tags(lineage, survivor.owner())
                .iter()
                .any(|tag| {
                    crate::data::pins::tag_record(&store.db, tag)
                        .unwrap()
                        .is_some()
                });
            !lineage.is_empty()
                && (cursors.iter().any(|(l, dead, _, _)| *dead && equal(l)) || tag_only)
                && !cursors
                    .iter()
                    .any(|(l, _, payload, kind)| equal(l) && (*payload || *kind == Some(scope)))
                && !rows
                    .iter()
                    .any(|(r, kind)| *kind == scope && std::str::from_utf8(r).is_ok_and(&equal))
                && !held_lineages.iter().any(|l| equal(l))
        })
        .map(|(identity, _)| identity)
        .collect()
}
/// The durable (read-only) part of [`assert_quiescent_waiting`]: raw
/// ledger, prepared batches, every cursor pending flag, Space binding holds,
/// rejections, repairs, Rule/Setting intents, Pin scope register and replay
/// state.
pub(super) fn assert_durably_quiescent(store: &Store<'_, '_>, who: &str, partner_waits: &[&[u8]]) {
    assert_durably_waiting(
        store,
        who,
        Waits {
            partner_waits,
            ..Waits::default()
        },
    )
}
fn sql_texts<'a>(texts: impl Iterator<Item = &'a String>) -> String {
    texts
        .map(|t| format!("'{}'", t.replace('\'', "''")))
        .collect::<Vec<_>>()
        .join(",")
}
/// Client tag hash of a cursor-shaped (kind, identity) key.
pub(super) fn tag_of(kind: i64, identity: &[u8]) -> String {
    phi_core::sync::prepared::EntityKey {
        kind: phi_core::projection::Kind::from_number(u8::try_from(kind).unwrap()).unwrap(),
        identity: identity.to_vec(),
    }
    .tag()
    .unwrap()
}
/// Tags that something local maps to: any entity cursor, prepared commit or
/// live rejection of that tag, or a live arrival of that tag that a newer
/// tombstone has not resolved (reason other than 5, disposition other than 2).
fn mapped_tags(store: &Store<'_, '_>) -> std::collections::BTreeSet<String> {
    let mut tags = std::collections::BTreeSet::new();
    for sql in [
        "SELECT kind,identity FROM entity_cursors",
        "SELECT kind,identity FROM prepared_commits",
        "SELECT kind,identity FROM live_rejections",
    ] {
        let keys: Vec<(i64, Vec<u8>)> = store
            .db
            .prepare(sql)
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        tags.extend(keys.iter().map(|(k, i)| tag_of(*k, i)));
    }
    tags.extend(rows::<String>(
        store,
        "SELECT tag_hash FROM unreadable_arrivals WHERE reason<>5 AND disposition<>2",
    ));
    tags
}
/// LJ-1 late-joiner tombstone representation (R-g3-1): the tag-only records
/// (`unmatched_tombstones` row plus its reason-5, disposition-3 arrival) whose
/// tag maps to nothing local, as tag -> (server ID, version). Such a record is
/// the designed state of a replica that never held the dead identity: the
/// tombstone carries no specifics, so kind and identity cannot be learned.
pub(super) fn late_joiner_records(
    store: &Store<'_, '_>,
) -> std::collections::BTreeMap<String, (Option<String>, i64)> {
    let mapped = mapped_tags(store);
    store
        .db
        .prepare(
            "SELECT tag_hash,server_id,server_version FROM unmatched_tombstones ORDER BY tag_hash",
        )
        .unwrap()
        .query_map([], |r| Ok((r.get::<_, String>(0)?, (r.get(1)?, r.get(2)?))))
        .unwrap()
        .map(Result::unwrap)
        .filter(|(tag, _)| !mapped.contains(tag))
        .collect()
}
fn sql_blobs(identities: &[&[u8]]) -> String {
    identities
        .iter()
        .map(|i| {
            format!(
                "x'{}'",
                i.iter().map(|b| format!("{b:02x}")).collect::<String>()
            )
        })
        .collect::<Vec<_>>()
        .join(",")
}
/// [`assert_durably_quiescent`] with every kind of listed wait. A Space binding
/// hold is retained work (storage-types.md "Space materialization"): it is a
/// violation unless the test lists that Space in `waits.space_holds`, and a
/// listed hold must exist.
pub(super) fn assert_durably_waiting(store: &Store<'_, '_>, who: &str, waits: Waits<'_>) {
    let partner_waits = waits.partner_waits;
    for identity in waits.space_holds {
        let held: bool = store
            .db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=2 AND identity=? AND (held_global_profile IS NOT NULL OR held_local_profile IS NOT NULL))",
                [identity],
                |r| r.get(0),
            )
            .unwrap();
        assert!(
            held,
            "{who}: expected Space binding hold on {}",
            String::from_utf8_lossy(identity)
        );
    }
    let holds = if waits.space_holds.is_empty() {
        String::new()
    } else {
        format!(
            " AND NOT (kind=2 AND identity IN({}))",
            sql_blobs(waits.space_holds)
        )
    };
    let held_spaces = format!(
        "SELECT count(*) FROM entity_cursors WHERE (held_global_profile IS NOT NULL OR held_local_profile IS NOT NULL){holds}"
    );
    let dormant_tags: Vec<String> = waits
        .dormant_copies
        .iter()
        .map(|(_, identity)| {
            phi_core::sync::prepared::EntityKey {
                kind: phi_core::projection::Kind::Pin,
                identity: identity.to_vec(),
            }
            .tag()
            .unwrap()
        })
        .collect();
    // Creates the per-connection classification table when no page ran yet.
    crate::data::pins::dormant::count(&store.db).unwrap();
    for (tag, (_, identity)) in dormant_tags.iter().zip(waits.dormant_copies) {
        let (held, dormant): (i64, i64) = store
            .db
            .query_row(
                "SELECT count(*),count(*) FILTER (WHERE tag_hash IN (SELECT tag_hash FROM temp.pin_dormant_arrivals)) FROM unreadable_arrivals WHERE reason=3 AND inferred_kind=4 AND disposition=0 AND tag_hash=?",
                [tag],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert!(
            held > 0 && dormant == held,
            "{who}: expected a dormant copy for {} (held {held}, dormant {dormant})",
            String::from_utf8_lossy(identity)
        );
    }
    let dormant_exempt = if dormant_tags.is_empty() {
        String::new()
    } else {
        format!(
            " AND NOT (reason=3 AND inferred_kind=4 AND disposition=0 AND tag_hash IN({}))",
            dormant_tags
                .iter()
                .map(|t| format!("'{t}'"))
                .collect::<Vec<_>>()
                .join(",")
        )
    };
    let mut matched = death_matched_waits(store);
    // Waits for a listed dormant copy's own tuple (see `Waits::dormant_copies`).
    let dormant_keys: Vec<phi_core::pin_identity::Key> = waits
        .dormant_copies
        .iter()
        .map(|(_, identity)| phi_core::pin_identity::Key::decode(identity).unwrap())
        .collect();
    let waiting: Vec<(Vec<u8>, Vec<u8>)> = store
        .db
        .prepare("SELECT identity,pending_partner_lineage FROM entity_cursors WHERE kind=4 AND pending_partner_lineage IS NOT NULL ORDER BY identity")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    for (identity, lineage) in waiting {
        let survivor = phi_core::pin_identity::Key::decode(&identity).unwrap();
        let lineage = String::from_utf8(lineage).unwrap();
        if !matched.contains(&identity)
            && dormant_keys.iter().any(|k| {
                k.owner() == survivor.owner()
                    && phi_core::pin_identity::local_lineages_equal(k.lineage(), &lineage)
            })
        {
            matched.push(identity);
        }
    }
    for identity in partner_waits {
        assert!(
            !matched.iter().any(|m| m == identity),
            "{who}: listed wait on {} is death-matched or waits for a listed dormant copy; only list waits for a partner the service never had",
            String::from_utf8_lossy(identity)
        );
    }
    let partner_waits: Vec<&[u8]> = partner_waits
        .iter()
        .copied()
        .chain(matched.iter().map(Vec::as_slice))
        .collect();
    for identity in &partner_waits {
        let waiting: bool = store
            .db
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM entity_cursors WHERE kind=4 AND identity=? AND pending_partner_lineage IS NOT NULL)",
                [identity],
                |r| r.get(0),
            )
            .unwrap();
        assert!(
            waiting,
            "{who}: expected missing-partner wait on {}",
            String::from_utf8_lossy(identity)
        );
    }
    let exempt = if partner_waits.is_empty() {
        String::new()
    } else {
        format!(
            " AND NOT (kind=4 AND identity IN({}) AND pending_outbound IS NULL AND pending_inbound IS NULL AND pending_delete=0 AND pending_owner_uuid IS NULL AND pending_tombstone=0)",
            sql_blobs(&partner_waits)
        )
    };
    let pending_cursors =
        format!("SELECT count(*) FROM entity_cursors WHERE ({PENDING_CURSOR}){exempt}");
    // LJ-1 (R-g3-1): a tag-only tombstone record whose tag maps to nothing
    // local is the late joiner's designed representation of the death.
    let late = sql_texts(late_joiner_records(store).keys());
    let held_arrivals = format!(
        "SELECT count(*) FROM unreadable_arrivals WHERE disposition IN(0,3,8) AND NOT (reason=5 AND disposition=3 AND tag_hash IN({late})){dormant_exempt}"
    );
    let unmatched =
        format!("SELECT count(*) FROM unmatched_tombstones WHERE tag_hash NOT IN({late})");
    for (what, sql) in [
        // Raw ledger: held (0), unmatched death (3), contradiction (8).
        (
            "held, unmatched or contradictory raw arrivals",
            held_arrivals.as_str(),
        ),
        ("unmatched tombstones", unmatched.as_str()),
        (
            "prepared, outcome-unknown or oversized batches",
            "SELECT count(*) FROM prepared_batches WHERE status IN(0,1,3)",
        ),
        (
            "pending cursor work (outbound, inbound, delete, owner, tombstone, partner)",
            pending_cursors.as_str(),
        ),
        (
            "held Space bindings (held_global_profile, held_local_profile)",
            held_spaces.as_str(),
        ),
        (
            "outstanding live rejections",
            "SELECT count(*) FROM live_rejections WHERE rejection_count>0 OR blocked_reason IS NOT NULL OR requires_pull<>0",
        ),
        (
            "open Pin identity repairs",
            "SELECT count(*) FROM pin_identity_repairs WHERE status IN(0,1)",
        ),
        (
            "pending local Rule edits",
            "SELECT count(*) FROM url_rules WHERE pending_local_edit<>0",
        ),
        (
            "pending or held Setting values",
            "SELECT count(*) FROM setting_values WHERE pending_intent IS NOT NULL OR held_remote IS NOT NULL",
        ),
        (
            "pending Pin scope operation",
            "SELECT count(*) FROM data_settings WHERE pending_scope_operation IS NOT NULL OR actual_pin_scope<>desired_pin_scope",
        ),
        (
            "replay in progress or required",
            "SELECT (SELECT count(*) FROM sync_state WHERE replay_in_progress<>0)+(SELECT count(*) FROM kind_sync_state WHERE replay_required<>0)",
        ),
    ] {
        let n = count(&store.db, sql);
        if n != 0 {
            let detail: Vec<String> = store
                .db
                .prepare(&format!("SELECT kind,hex(identity),local_claim,pending_outbound IS NOT NULL,pending_inbound IS NOT NULL,pending_delete,pending_owner_uuid IS NOT NULL,pending_tombstone,pending_partner_lineage IS NOT NULL FROM entity_cursors WHERE {PENDING_CURSOR}"))
                .unwrap()
                .query_map([], |r| {
                    Ok(format!(
                        "kind={} id={} claim={:?} out={} in={} del={} owner={} tomb={} partner={}",
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, Option<String>>(2)?,
                        r.get::<_, bool>(3)?,
                        r.get::<_, bool>(4)?,
                        r.get::<_, i64>(5)?,
                        r.get::<_, bool>(6)?,
                        r.get::<_, i64>(7)?,
                        r.get::<_, bool>(8)?
                    ))
                })
                .unwrap()
                .map(Result::unwrap)
                .collect();
            let arrivals: Vec<(i64, i64, Option<i64>)> = store
                .db
                .prepare("SELECT reason,disposition,inferred_kind FROM unreadable_arrivals WHERE disposition IN(0,3,8)")
                .unwrap()
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .unwrap()
                .map(Result::unwrap)
                .collect();
            panic!(
                "{who}: {n} {what} at the fixed point; pending cursors {detail:?}; held arrivals (reason, disposition, kind) {arrivals:?}"
            );
        }
    }
    if let Some(state) = store.inspect_pin_scope(store.token()).unwrap() {
        assert!(state.pending.is_none(), "{who}: pending Pin scope choice");
        assert_eq!(state.actual, state.desired, "{who}: Pin scope not stable");
    }
}
/// Server and reconciled state of one cursor, including its owner, without
/// local-only columns (local claim IDs, observation times, retry and defer
/// counters).
#[derive(PartialEq, Eq)]
pub(super) struct CursorView {
    pub server_id: Option<String>,
    pub version: i64,
    pub server: Option<Vec<u8>>,
    pub reconciled: Option<Vec<u8>>,
    pub owner: Option<Vec<u8>>,
    pub claimed: bool,
    pub hidden: bool,
    pub refused: bool,
    pub purged: bool,
    pub deleted: bool,
}
impl std::fmt::Debug for CursorView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let decode = |p: &Option<Vec<u8>>| {
            p.as_deref()
                .map(|p| phi_core::wire::PhiEntity::decode(p).map_err(|_| p.to_vec()))
        };
        f.debug_struct("CursorView")
            .field("server_id", &self.server_id)
            .field("version", &self.version)
            .field("server", &decode(&self.server))
            .field("reconciled", &decode(&self.reconciled))
            .field("owner", &self.owner.as_deref().map(String::from_utf8_lossy))
            .field("claimed", &self.claimed)
            .field("hidden", &self.hidden)
            .field("refused", &self.refused)
            .field("purged", &self.purged)
            .field("deleted", &self.deleted)
            .finish()
    }
}
/// Synced tab row: (row kind, identity, title, URL, parent identity, rank,
/// Pin owner kind, dormant).
pub(super) type TabView = (
    i64,
    Vec<u8>,
    String,
    String,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
    Option<i64>,
    i64,
);
/// Live projected state of one replica, keyed by synced kind and identity so
/// replicas with different local IDs compare equal. Local IDs, wall-clock
/// observation times and retry counters are excluded.
/// Owning Profile global identity, then its visible Space global identities.
pub(super) type SpaceOrder = (Option<Vec<u8>>, Vec<Vec<u8>>);
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Projection {
    pub cursors: std::collections::BTreeMap<(i64, Vec<u8>), CursorView>,
    pub tabs: Vec<TabView>,
    /// Exact local wire projection of every live Rule, by sync identity.
    pub rules: Vec<Vec<u8>>,
    /// Setting key, stamped value signature and stamp.
    pub settings: Vec<(String, Option<Vec<u8>>, i64)>,
    /// Space global identity, name, color, icon and visibility.
    pub spaces: Vec<(Vec<u8>, String, String, String, i64)>,
    /// Local display order of the visible Spaces of each Profile: the owning
    /// Profile's global identity, then the Space global identities in
    /// `display_order, local_id` order. Local IDs and slot numbers are
    /// replica-local, so only the resulting sequence is compared.
    pub space_order: Vec<SpaceOrder>,
    /// LJ-1 tag-only tombstone records, tag -> (server ID, version). Compared
    /// with the other replica's deleted, unclaimed cursors projected to their
    /// tag (see `assert_same`).
    pub late: std::collections::BTreeMap<String, (Option<String>, i64)>,
    /// Profile global identity, display name and availability.
    pub profiles: Vec<(Vec<u8>, Option<String>, i64)>,
}
fn rows<T: rusqlite::types::FromSql>(store: &Store<'_, '_>, sql: &str) -> Vec<T> {
    store
        .db
        .prepare(sql)
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .map(Result::unwrap)
        .collect()
}
pub(super) fn projection(store: &Store<'_, '_>) -> Projection {
    let db = &store.db;
    let cursors = db
        .prepare("SELECT kind,identity,server_id,server_version,server_payload,reconciled_payload,owner_uuid,local_claim IS NOT NULL,hidden,refused,purged,deleted_at_ms IS NOT NULL FROM entity_cursors ORDER BY kind,identity")
        .unwrap()
        .query_map([], |r| {
            Ok((
                (r.get(0)?, r.get(1)?),
                CursorView {
                    server_id: r.get(2)?,
                    version: r.get(3)?,
                    server: r.get(4)?,
                    reconciled: r.get(5)?,
                    owner: r.get(6)?,
                    claimed: r.get(7)?,
                    hidden: r.get(8)?,
                    refused: r.get(9)?,
                    purged: r.get(10)?,
                    deleted: r.get(11)?,
                },
            ))
        })
        .unwrap()
        .map(Result::unwrap)
        .map(|(key, mut view): ((i64, Vec<u8>), CursorView)| {
            // A deleted Space has two designed representations (sync-design.md
            // "Durable Space window-retreat owner" and "Local Space deletion
            // owner"): a remote hide keeps the retained row's claim and
            // payloads for retention, a local deletion releases the claim and
            // its accepted delete finalizes the payloads. Compare the deletion
            // state (association, version, hidden, deleted), not that retention.
            if key.0 == 2 && view.hidden && view.deleted {
                view.server = None;
                view.reconciled = None;
                view.claimed = false;
            }
            // Deleted-cursor baseline rule (COV-1, 2026-11-03): the reconciled
            // baseline of a deleted, unclaimed cursor is local merge history,
            // not shared state. Its author keeps the reconciled projection of
            // its own publication, while a peer that never landed the live
            // arrival before the tombstone has none; retention purge clears
            // both. Compare the association, version, server payload and
            // deletion state, not that baseline. A live or claimed cursor's
            // baseline is still compared.
            if view.deleted && !view.claimed {
                view.reconciled = None;
                // LJ-2 (R-g3-1, 2026-11-04): the owner of a deleted, unclaimed
                // cursor is local history, known only to a replica that held
                // the live row at death. A cursor matched from superseded bytes
                // has none, because the owner at death is not knowable from
                // older bytes. Compare its association and deletion state.
                view.owner = None;
            }
            (key, view)
        })
        .collect();
    let tabs = db
        .prepare("SELECT t.row_kind,t.sync_uuid,t.title,t.url,p.sync_uuid,t.rank,t.pin_owner_kind,t.pin_dormant FROM tab_rows t LEFT JOIN tab_rows p ON p.local_id=t.parent_id WHERE t.row_kind IN(1,2,3) AND t.sync_uuid IS NOT NULL ORDER BY t.row_kind,t.sync_uuid")
        .unwrap()
        .query_map([], |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
                r.get(7)?,
            ))
        })
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let rules = rows::<String>(
        store,
        "SELECT local_id FROM url_rules WHERE deleted_at IS NULL ORDER BY sync_uuid",
    )
    .into_iter()
    .filter_map(|id| {
        crate::data::rules::projection::project(db, &id)
            .unwrap()
            .map(|e| e.encode())
    })
    .collect();
    // LS-1 local-seed rule (R-g7-9, 2026-11-04; acceptor's ruling, owner may
    // override): a derived seed (adoption tag 0) for a key the replica's
    // account register lacks is local history, not shared state ("a key the
    // account lacks keeps its seed value locally", reset-flows.md), so it is
    // excluded from cross-replica equality. Every key the account has, and
    // every established value or core edit, is still compared.
    let account_keys: std::collections::BTreeSet<String> = db
        .query_row(
            "SELECT server_payload FROM entity_cursors WHERE kind=1",
            [],
            |r| r.get::<_, Option<Vec<u8>>>(0),
        )
        .optional()
        .unwrap()
        .flatten()
        .map(
            |bytes| match phi_core::wire::PhiEntity::decode(&bytes).unwrap().kind {
                Some(phi_core::wire::EntityKind::Setting(s)) => s.values.into_keys().collect(),
                other => panic!("settings cursor payload: {other:?}"),
            },
        )
        .unwrap_or_default();
    let settings = db
        .prepare(
            "SELECT key,stamped_signature,stamp,adoption_state FROM setting_values ORDER BY key",
        )
        .unwrap()
        .query_map([], |r| {
            Ok(((r.get(0)?, r.get(1)?, r.get(2)?), r.get::<_, i64>(3)?))
        })
        .unwrap()
        .map(Result::unwrap)
        .filter(
            |((key, _, _), adoption): &((String, Option<Vec<u8>>, i64), i64)| {
                *adoption != 0 || account_keys.contains(key)
            },
        )
        .map(|(row, _)| row)
        .collect();
    let spaces = db
        .prepare("SELECT m.global_uuid,s.name,s.color_hex,s.icon_name,s.visibility FROM spaces s JOIN space_mappings m ON m.local_ref_kind=1 AND m.local_ref_id=s.local_id ORDER BY m.global_uuid")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    let mut space_order: Vec<SpaceOrder> = Vec::new();
    for (profile, space) in db
        .prepare("SELECT pm.global_uuid,m.global_uuid FROM spaces s JOIN space_mappings m ON m.local_ref_kind=1 AND m.local_ref_id=s.local_id LEFT JOIN profile_mappings pm ON pm.local_id=s.profile_id WHERE s.visibility=0 ORDER BY pm.global_uuid,s.display_order,s.local_id")
        .unwrap()
        .query_map([], |r| Ok((r.get::<_, Option<Vec<u8>>>(0)?, r.get::<_, Vec<u8>>(1)?)))
        .unwrap()
        .map(Result::unwrap)
    {
        match space_order.last_mut() {
            Some((last, order)) if *last == profile => order.push(space),
            _ => space_order.push((profile, vec![space])),
        }
    }
    let profiles = db
        .prepare("SELECT m.global_uuid,p.display_name,p.availability FROM profiles p JOIN profile_mappings m ON m.local_id=p.local_id ORDER BY m.global_uuid")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    Projection {
        cursors,
        tabs,
        rules,
        settings,
        spaces,
        space_order,
        late: late_joiner_records(store),
        profiles,
    }
}
/// Cross-replica equality of the live projected state for every kind:
/// identities, server and reconciled payloads, owners, ranks and deletion
/// state.
pub(super) fn assert_converged(stores: &[&Store<'_, '_>], ctx: &str) {
    let views: Vec<_> = stores.iter().map(|s| projection(s)).collect();
    assert_same(&views, ctx)
}
/// A death on one side of LJ-1: present as a tag-only record, or the
/// matching deleted, unclaimed cursor projected to (server ID, version).
fn death_of(view: &Projection, tag: &str) -> Option<(Option<String>, i64)> {
    view.late.get(tag).cloned().or_else(|| {
        view.cursors
            .iter()
            .find(|((k, id), c)| c.deleted && !c.claimed && tag_of(*k, id) == tag)
            .map(|(_, c)| (c.server_id.clone(), c.version))
    })
}
/// Cursor and LJ-1 differences between two projections. A cursor present on
/// one side only is accepted when it is deleted and unclaimed and the other
/// side holds the tag-only record of that tag at the same server ID and
/// version. A tag-only record is accepted against the other side's deleted,
/// unclaimed cursor at the same server ID and version, against an equal
/// record, or against nothing of that tag at all (the matched cursor expired
/// by retention, while the record never expires).
fn cursor_diffs(first: &Projection, other: &Projection, i: usize) -> Vec<String> {
    let mut diffs = Vec::new();
    let keys: std::collections::BTreeSet<_> =
        first.cursors.keys().chain(other.cursors.keys()).collect();
    for k in keys {
        let (a, b) = (first.cursors.get(k), other.cursors.get(k));
        let ok = match (a, b) {
            (Some(x), Some(y)) => x == y,
            (Some(c), None) | (None, Some(c)) => {
                let late = if b.is_none() {
                    &other.late
                } else {
                    &first.late
                };
                c.deleted
                    && !c.claimed
                    && late.get(&tag_of(k.0, &k.1)) == Some(&(c.server_id.clone(), c.version))
            }
            (None, None) => true,
        };
        if !ok {
            diffs.push(format!(
                "kind={} id={}: replica 0 {a:?} / replica {i} {b:?}",
                k.0,
                String::from_utf8_lossy(&k.1)
            ));
        }
    }
    let tags: std::collections::BTreeSet<_> = first.late.keys().chain(other.late.keys()).collect();
    for tag in tags {
        let (a, b) = (death_of(first, tag), death_of(other, tag));
        let live = |v: &Projection| v.cursors.keys().any(|(k, id)| tag_of(*k, id) == *tag);
        let ok = match (&a, &b) {
            (Some(x), Some(y)) => x == y,
            (Some(_), None) => !live(other),
            (None, Some(_)) => !live(first),
            (None, None) => true,
        };
        if !ok {
            diffs.push(format!(
                "LJ-1 tag {tag}: replica 0 {a:?} / replica {i} {b:?}"
            ));
        }
    }
    diffs
}
fn assert_same(views: &[Projection], ctx: &str) {
    let first = &views[0];
    for (i, other) in views.iter().enumerate().skip(1) {
        let diffs = cursor_diffs(first, other, i);
        if diffs.is_empty()
            && first.tabs == other.tabs
            && first.rules == other.rules
            && first.settings == other.settings
            && first.spaces == other.spaces
            && first.space_order == other.space_order
            && first.profiles == other.profiles
        {
            continue;
        }
        panic!(
            "{ctx}: replica {i} diverges from replica 0; cursor diffs {diffs:#?}; tabs {:?} vs {:?}; rules equal={}; settings {:?} vs {:?}; spaces {:?} vs {:?}; space order {:?} vs {:?}; profiles {:?} vs {:?}",
            first.tabs,
            other.tabs,
            first.rules == other.rules,
            first.settings,
            other.settings,
            first.spaces,
            other.spaces,
            first.space_order,
            other.space_order,
            first.profiles,
            other.profiles
        );
    }
}
/// Host-side steps a real client performs after a drained pull, driven through
/// the Store APIs the host calls (the host observation is synthetic: every
/// target is present, not importing and unblocked):
/// - Space materialization;
/// - remote Space hide: review, dispatch, exact `Hidden` receipt;
/// - remote Profile name: prepare, issue, `Applied` native receipt;
/// - remote Profile deletion: review, dispatch, `Deleted` native receipt; for
///   a Profile absent on the replica, the review completes it without an
///   effect (M5 slice K3).
///
/// Returns how many effects completed (activity for the fixed point).
fn host_after_pull(store: &mut Store<'_, '_>, h: &sync::Handle, ops: &mut Operations) -> usize {
    use crate::data::profile_deletion::{
        NativeBlockers, Observation as ProfileObservation, remote,
    };
    use crate::data::space_deletion::{Decision, Observation, Outcome};
    use crate::data::sync::metadata::names;
    while store
        .materialize_sync_spaces(store.token(), h, 1000)
        .unwrap()
        .more
    {}
    let identities = |store: &Store<'_, '_>, sql: &str| -> Vec<Vec<u8>> {
        store
            .db
            .prepare(sql)
            .unwrap()
            .query_map([], |r| r.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect()
    };
    let mut done = 0;
    for identity in identities(
        store,
        "SELECT identity FROM entity_cursors WHERE kind=2 AND pending_tombstone<>0 ORDER BY identity",
    ) {
        let space = phi_core::ids::SpaceUuid::from_utf8(&identity).unwrap();
        let review = store
            .begin_sync_space_hide(store.token(), h, ops.next(), space, 0)
            .unwrap();
        let observed = Observation::Present {
            local: review.local().clone(),
            importing: false,
        };
        match store
            .finish_sync_space_hide_review(review, observed, 0, 1000)
            .unwrap()
        {
            Decision::Dispatch(a) => {
                store
                    .finish_sync_space_hide(a, Outcome::Hidden, 0, 1000)
                    .unwrap();
                done += 1;
            }
            Decision::Deferred(d) => panic!("remote Space hide deferred: {d:?}"),
        }
    }
    for identity in identities(
        store,
        "SELECT identity FROM entity_cursors WHERE kind=6 AND pending_inbound IS NOT NULL AND local_claim IS NOT NULL AND pending_tombstone=0 ORDER BY identity",
    ) {
        let profile = phi_core::ids::ProfileUuid::from_utf8(&identity).unwrap();
        let operation = ops.next();
        let effect = store
            .prepare_sync_profile_name(store.token(), h, operation, profile)
            .unwrap();
        let a = store
            .issue_sync_profile_name(store.token(), h, operation)
            .unwrap();
        store
            .finish_sync_profile_name(
                a,
                names::Outcome::Applied {
                    local: effect.request.local.clone(),
                    name: effect.request.name.clone(),
                },
            )
            .unwrap();
        done += 1;
    }
    for identity in identities(
        store,
        "SELECT identity FROM entity_cursors WHERE kind=6 AND pending_tombstone<>0 AND local_claim IS NOT NULL ORDER BY identity",
    ) {
        let profile = phi_core::ids::ProfileUuid::from_utf8(&identity).unwrap();
        let review = store
            .begin_sync_profile_deletion(store.token(), h, ops.next(), profile, 0)
            .unwrap();
        // A Profile that is absent on this device (M5 slice K3) is done
        // without a host effect.
        if review.absent() {
            match store
                .finish_sync_profile_deletion_followed(review, 0, 1000)
                .unwrap()
            {
                remote::Work::Completed(_) => done += 1,
                other => panic!("an absent Profile's deletion did not complete: {other:?}"),
            }
            continue;
        }
        let observed = ProfileObservation::Present {
            local: review.local().clone(),
            incarnation: NATIVE_INCARNATION,
            blockers: NativeBlockers::default(),
        };
        match store
            .finish_sync_profile_deletion_review(review, observed, 0, 1000)
            .unwrap()
        {
            remote::Work::Delete(a) => {
                store
                    .finish_profile_deletion_at(
                        a,
                        phi_core::sync::profile_deletion::NativeResult::Deleted,
                        0,
                        1000,
                    )
                    .unwrap();
                done += 1;
            }
            remote::Work::Completed(_) => done += 1,
            other => panic!("remote Profile deletion not dispatched: {other:?}"),
        }
    }
    done
}
/// The synthetic physical incarnation every replica's host reports for each
/// native Profile (stable across observations and lifecycles).
pub(super) const NATIVE_INCARNATION: [u8; 32] = [42; 32];
