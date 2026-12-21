//! The import's publishability gate (M6-4a, the coordinator's ruling of
//! 2026-12-02): after a build, every imported item that the user can see
//! must be publishable by the Store's own projection code. The device run of
//! 2026-12-02 showed why: rows without the state of a create made the
//! publication skip them while the round reported success.
//!
//! The gate works on a copy of the target in memory, never on the target:
//! the copy gets what only an enrollment and a pairing supply (a mapping for
//! every Profile and Space, an identity and a claiming cursor for every
//! unpublished bookmark and folder, as a first publication proposes them),
//! and then each family's own projection runs on each visible item. A
//! projection that the Store would skip or refuse is counted by family. A
//! URL rule that routes to the Kiosk window is not an item of the gate: the
//! Store publishes none (the kiosk has no account owner).
use super::*;
use std::path::Path;

/// The families of the gate, in this order.
pub(crate) const FAMILIES: [&str; 4] = ["Bookmark", "Pin", "Space", "Rule"];

fn synthetic(prefix: u16, n: usize) -> String {
    format!("00000000-0000-4000-{prefix:04x}-{n:012x}")
}

/// Visible imported items that their family's projection would skip, by
/// family (see [`FAMILIES`]).
///
/// With legacy sync state (M6-4): a Space that a carried cursor claims is
/// published and takes its baseline's path, and a Space in `withheld` (one
/// that the legacy client knew as deleted, hidden or purged, ruling P4) is
/// never published by the import; neither is counted.
pub(crate) fn unpublishable(
    target: &Path,
    withheld: &std::collections::BTreeSet<String>,
) -> Result<[u64; 4], Error> {
    let mut db = Connection::open_in_memory()?;
    crate::schema::create_data(&mut db).map_err(|_| Error::InvalidData)?;
    db.execute(
        "ATTACH DATABASE ? AS source",
        [target.to_str().ok_or(Error::InvalidData)?],
    )?;
    let tables: Vec<String> = crate::schema::data_tables()
        .iter()
        .map(|t| t.name.to_string())
        .collect();
    let tx = db.transaction()?;
    tx.execute_batch("PRAGMA defer_foreign_keys=ON")?;
    for table in &tables {
        tx.execute(&format!("DELETE FROM main.{table}"), [])?;
        tx.execute(
            &format!("INSERT INTO main.{table} SELECT * FROM source.{table}"),
            [],
        )?;
    }
    // What an enrollment and a pairing supply.
    let profiles: Vec<String> = tx
        .prepare("SELECT local_id FROM profiles WHERE local_id NOT IN (SELECT local_id FROM profile_mappings)")?
        .query_map([], |r| r.get(0))?
        .collect::<Result<_, _>>()?;
    for (n, id) in profiles.iter().enumerate() {
        tx.execute(
            "INSERT INTO profile_mappings(local_id,global_uuid,mapping_revision,provenance) VALUES(?,?,0,0)",
            params![id, synthetic(0x8001, n).as_bytes()],
        )?;
    }
    tx.execute(
        "INSERT OR IGNORE INTO space_mappings(local_ref_kind,local_ref_id,global_uuid,mapping_revision,provenance) VALUES(0,'',?,0,0)",
        [synthetic(0x8004, 0).as_bytes()],
    )?;
    let spaces: Vec<String> = tx
        .prepare("SELECT local_id FROM spaces WHERE local_id NOT IN (SELECT local_ref_id FROM space_mappings WHERE local_ref_kind=1)")?
        .query_map([], |r| r.get(0))?
        .collect::<Result<_, _>>()?;
    for (n, id) in spaces.iter().enumerate() {
        // The default Space stands for the account's reserved identity.
        let global = if id == "default-space" {
            id.clone()
        } else {
            synthetic(0x8002, n)
        };
        tx.execute(
            "INSERT INTO space_mappings(local_ref_kind,local_ref_id,global_uuid,mapping_revision,provenance) VALUES(1,?,?,0,0)",
            params![id, global.as_bytes()],
        )?;
    }
    let bookmarks: Vec<String> = tx
        .prepare("SELECT local_id FROM tab_rows WHERE row_kind IN (1,2) AND sync_uuid IS NULL AND local_id NOT IN (SELECT root_id FROM bookmark_roots) ORDER BY local_id")?
        .query_map([], |r| r.get(0))?
        .collect::<Result<_, _>>()?;
    for (n, id) in bookmarks.iter().enumerate() {
        let identity = synthetic(0x8003, n);
        tx.execute(
            "UPDATE tab_rows SET sync_uuid=? WHERE local_id=?",
            params![identity.as_bytes(), id],
        )?;
        tx.execute(
            "INSERT INTO entity_cursors(kind,identity,server_version,comparison_version,local_claim,pending_tombstone,pending_delete,delete_rejections,rekey_rejections,hidden,refused,purged,defer_count,deleted_before_publish) VALUES(3,?,0,1,?,0,0,0,0,0,0,0,0,0)",
            params![identity.as_bytes(), id],
        )?;
    }
    let mut counts = [0u64; 4];
    for id in &bookmarks {
        if !matches!(bookmark_projection::project(&tx, id), Ok(Some(_))) {
            counts[0] += 1;
        }
    }
    counts[1] = pins::publication::unpublishable(&tx)?;
    let visible: Vec<(String, Vec<u8>)> = tx
        .prepare("SELECT s.local_id,m.global_uuid FROM spaces s JOIN profiles p ON p.local_id=s.profile_id JOIN space_mappings m ON m.local_ref_kind=1 AND m.local_ref_id=s.local_id WHERE s.visibility=0 AND p.availability=0 AND NOT EXISTS(SELECT 1 FROM entity_cursors c WHERE c.kind=2 AND c.local_claim=s.local_id) ORDER BY s.local_id")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<_, _>>()?;
    for (id, global) in &visible {
        if withheld.contains(id) {
            continue;
        }
        let global = String::from_utf8(global.clone()).map_err(|_| Error::InvalidData)?;
        let rank = phi_core::wire::SettingValue::string("U", 0);
        if !matches!(
            space_content::initial_projection(&tx, id, &global, rank),
            Ok(Some(_))
        ) {
            counts[2] += 1;
        }
    }
    // A rule that routes to the Kiosk window (target kind 2) has no account
    // owner: the Store never publishes it, its own creates included, and the
    // legacy client never did, although both give it a sync identity. Its
    // skipped projection is the design and is not counted.
    let rules: Vec<String> = tx
        .prepare("SELECT local_id FROM url_rules WHERE deleted_at IS NULL AND sync_uuid IS NOT NULL AND target_kind<>2 ORDER BY local_id")?
        .query_map([], |r| r.get(0))?
        .collect::<Result<_, _>>()?;
    for id in &rules {
        if !matches!(rules::projection::project(&tx, id), Ok(Some(_))) {
            counts[3] += 1;
        }
    }
    tx.rollback()?;
    Ok(counts)
}
