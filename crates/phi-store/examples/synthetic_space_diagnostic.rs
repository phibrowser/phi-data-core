//! Read-only diagnostic of a stopped synthetic store's publication ranks.
use phi_core::{
    ids::{LocalSpaceId, StoreId, generate_runtime_space_uuid},
    metadata_intent::{Field, Intents, Seed},
    rank::{self, RankedItem},
    wire::{EntityKind, Message, PhiEntity},
};
use rusqlite::{Connection, OpenFlags};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let root = std::path::PathBuf::from(std::env::args_os().nth(1).unwrap());
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    let ctl = Connection::open_with_flags(root.join("control.sqlite"), flags)?;
    let account: String =
        ctl.query_row("SELECT account_storage_id FROM control_meta", [], |r| {
            r.get(0)
        })?;
    assert_eq!(account, "synthetic|user");
    let db = Connection::open_with_flags(root.join("data.sqlite"), flags)?;
    let raw: Vec<u8> = db.query_row("SELECT store_uuid FROM store_meta", [], |r| r.get(0))?;
    let store = StoreId::from_bytes(raw.try_into().unwrap());
    let epoch: i64 = db.query_row("SELECT enrollment_epoch FROM sync_state", [], |r| r.get(0))?;
    let mut q=db.prepare("SELECT s.local_id,m.global_uuid,l.intent,l.projection_seed,c.reconciled_payload,c.pending_inbound FROM spaces s JOIN profiles p ON p.local_id=s.profile_id LEFT JOIN space_mappings m ON m.local_ref_kind=1 AND m.local_ref_id=s.local_id LEFT JOIN space_local_state l ON l.local_id=s.local_id LEFT JOIN entity_cursors c ON c.kind=2 AND c.local_claim=s.local_id WHERE s.visibility=0 AND p.availability=0 AND p.scope=0 ORDER BY s.display_order,s.local_id")?;
    let mut order = vec![];
    for r in q.query_map([], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, Option<Vec<u8>>>(1)?,
            r.get::<_, Option<Vec<u8>>>(2)?,
            r.get::<_, Option<Vec<u8>>>(3)?,
            r.get::<_, Option<Vec<u8>>>(4)?,
            r.get::<_, Option<Vec<u8>>>(5)?,
        ))
    })? {
        let (local, mapped, intent, seed, base, pending) = r?;
        let intent = intent.as_deref().map(Intents::decode).transpose()?;
        let seed = seed.as_deref().map(Seed::decode).transpose()?;
        if base.is_none() {
            println!("unpublished intent={intent:?} seed={seed:?}");
        }
        let base = base.as_deref().map(PhiEntity::decode).transpose()?;
        let get = |e: &PhiEntity| match &e.kind {
            Some(EntityKind::Space(s)) => s.rank.clone(),
            _ => None,
        };
        let a = base.as_ref().and_then(get);
        let b = seed.as_ref().and_then(|s| get(s.entity()));
        let rank = intent
            .as_ref()
            .and_then(|i| i.get(Field::Rank))
            .cloned()
            .or_else(|| match (a, b) {
                (Some(a), Some(b)) => Some(phi_core::merge::lww(&a, &b).clone()),
                (a, b) => a.or(b),
            });
        let global = if local == "default-space" {
            local.clone()
        } else if let Some(m) = mapped {
            String::from_utf8(m)?
        } else {
            generate_runtime_space_uuid(store, epoch as u64, &LocalSpaceId::new(local.clone())?)
                .as_str()
                .into()
        };
        println!(
            "local={local} rank={:?} review={} inbound={}",
            rank.as_ref().map(|r| r.str()),
            intent
                .as_ref()
                .is_some_and(|i| i.pending_review().is_some()),
            pending.is_some()
        );
        order.push(RankedItem {
            uuid: global,
            rank: rank.map(|r| r.str().into()),
        });
    }
    println!("rank changes={:?}", rank::assign(&order));
    Ok(())
}
