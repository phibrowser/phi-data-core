//! Windows LocalStore -> common target planner. No authority or file writes.
//! Unknown tables/types, duplicate IDs and unsupported references fail closed.
use crate::windows_legacy::{Source, Table};
use phi_core::{
    legacy_export::*,
    legacy_import::{self, Context, Plan},
};
use rusqlite::types::Value;
use std::collections::BTreeSet;
#[derive(Debug)]
pub enum Error {
    Shape,
    Refused(legacy_import::Refusals),
}
struct Row<'a> {
    table: &'a Table,
    values: &'a [Value],
}
impl Row<'_> {
    fn v(&self, k: &str) -> Result<&Value, Error> {
        self.table
            .columns
            .iter()
            .position(|n| n == k)
            .and_then(|i| self.values.get(i))
            .ok_or(Error::Shape)
    }
    fn text(&self, k: &str) -> Result<String, Error> {
        match self.v(k)? {
            Value::Text(v) => Ok(v.clone()),
            _ => Err(Error::Shape),
        }
    }
    fn opt(&self, k: &str) -> Result<Option<String>, Error> {
        match self.v(k)? {
            Value::Text(v) => Ok(Some(v.clone())),
            Value::Null => Ok(None),
            _ => Err(Error::Shape),
        }
    }
    fn int(&self, k: &str) -> Result<i64, Error> {
        match self.v(k)? {
            Value::Integer(v) => Ok(*v),
            _ => Err(Error::Shape),
        }
    }
    fn flag(&self, k: &str) -> Result<bool, Error> {
        match self.int(k)? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Error::Shape),
        }
    }
    fn date(&self, k: &str) -> Result<u64, Error> {
        Ok(self.int(k)? as u64)
    }
    fn od(&self, k: &str) -> Result<Option<u64>, Error> {
        match self.v(k)? {
            Value::Integer(v) => Ok(Some(*v as u64)),
            Value::Null => Ok(None),
            _ => Err(Error::Shape),
        }
    }
    fn blob(&self, k: &str) -> Result<Option<Vec<u8>>, Error> {
        match self.v(k)? {
            Value::Blob(v) => Ok(Some(v.clone())),
            Value::Null => Ok(None),
            _ => Err(Error::Shape),
        }
    }
}
fn h(kind: &str, id: &str) -> Vec<u8> {
    format!("{kind}:{id}").into_bytes()
}
fn table<'a>(src: &'a Source, name: &str) -> Result<Vec<Row<'a>>, Error> {
    let t = src.tables.get(name).ok_or(Error::Shape)?;
    if t.columns.iter().collect::<BTreeSet<_>>().len() != t.columns.len()
        || t.rows.iter().any(|r| r.len() != t.columns.len())
    {
        return Err(Error::Shape);
    }
    Ok(t.rows
        .iter()
        .map(|v| Row {
            table: t,
            values: v,
        })
        .collect())
}
fn record(handle: Vec<u8>, body: Body) -> Record {
    Record {
        handle,
        body,
        extensions: vec![],
    }
}
/// Only maps captured database rows. Caller must provide separately validated
/// defaults/sync records before using the result for a signed-in account.
/// Until that adapter exists, any non-null legacy sync identity is refused.
pub(crate) fn local_records(src: &Source) -> Result<Vec<Record>, Error> {
    records(src, false)
}
pub(crate) fn account_records(src: &Source) -> Result<Vec<Record>, Error> {
    records(src, true)
}
fn records(src: &Source, with_sync: bool) -> Result<Vec<Record>, Error> {
    if src
        .tables
        .keys()
        .map(String::as_str)
        .collect::<BTreeSet<_>>()
        != [
            "profile",
            "space",
            "tab",
            "space_url_rule",
            "browser_data_settings",
        ]
        .into()
    {
        return Err(Error::Shape);
    }
    if src.tables["browser_data_settings"]
        .columns
        .iter()
        .any(|c| !["id", "pinnedTabScopeRawValue"].contains(&c.as_str()))
    {
        return Err(Error::Shape);
    }
    if src.tables["profile"].columns.iter().any(|c| {
        ![
            "profileId",
            "guid",
            "displayName",
            "bookmarkRootGuid",
            "syncId",
            "createdDate",
        ]
        .contains(&c.as_str())
    }) {
        return Err(Error::Shape);
    }
    if src.tables["space"].columns.iter().any(|c| {
        ![
            "spaceId",
            "profileId",
            "name",
            "colorHex",
            "iconName",
            "sortOrder",
            "createdDate",
            "updatedDate",
            "bookmarkRootGuid",
        ]
        .contains(&c.as_str())
    }) {
        return Err(Error::Shape);
    }
    if src.tables["space_url_rule"].columns.iter().any(|c| {
        ![
            "id",
            "spaceId",
            "host",
            "pathPrefix",
            "askBeforeRouting",
            "sortOrder",
            "createdDate",
            "syncId",
            "contentUpdatedDate",
            "targetUpdatedDate",
            "deletedDate",
            "pendingLocalEdit",
            "mergePartnerSyncId",
        ]
        .contains(&c.as_str())
    }) {
        return Err(Error::Shape);
    }
    if src.tables["tab"].columns.iter().any(|c| {
        ![
            "guid",
            "type",
            "title",
            "idx",
            "url",
            "favicon",
            "faviconWidth",
            "faviconHeight",
            "createdDate",
            "updatedDate",
            "overrideTitle",
            "isOpenned",
            "isCreatedByChromium",
            "needUpdateMetaData",
            "spaceId",
            "profileId",
            "source",
            "secondaryUrl",
            "secondaryTitle",
            "secondaryFavicon",
            "secondaryFaviconWidth",
            "secondaryFaviconHeight",
            "splitPartnerGuid",
            "layout",
            "lastSeen",
            "icon",
            "pinLineageId",
            "isPinnedTabDormant",
            "syncId",
            "contentUpdatedDate",
            "locationUpdatedDate",
            "parentGuid",
            "splitExtraPanes",
        ]
        .contains(&c.as_str())
    }) {
        return Err(Error::Shape);
    }
    let profiles = table(src, "profile")?;
    let spaces = table(src, "space")?;
    let tabs = table(src, "tab")?;
    let rules = table(src, "space_url_rule")?;
    let settings = table(src, "browser_data_settings")?;
    for rows in [&profiles, &tabs, &rules] {
        for row in rows {
            if !with_sync && row.opt("syncId")?.is_some() {
                return Err(Error::Shape);
            }
        }
    }
    let mut records = vec![];
    let mut ids = BTreeSet::new();
    for r in &profiles {
        let id = r.text("profileId")?;
        let children = tabs
            .iter()
            .filter_map(|t| match t.opt("profileId") {
                Ok(Some(p)) if p == id => Some(t.text("guid").map(|g| h("tab", &g))),
                Ok(_) => None,
                Err(e) => Some(Err(e)),
            })
            .collect::<Result<Vec<_>, _>>()?;
        records.push(record(
            h("profile", &id),
            Body::MacProfile(MacProfile {
                profile_id: id,
                guid: r.text("guid")?,
                display_name: r.opt("displayName")?,
                sync_id: r.opt("syncId")?,
                created_date: r.od("createdDate")?,
                tabs: children,
                bookmark_root: r.opt("bookmarkRootGuid")?.map(|v| h("tab", &v)),
            }),
        ));
    }
    for r in &spaces {
        records.push(record(
            h("space", &r.text("spaceId")?),
            Body::MacSpace(MacSpace {
                space_id: r.text("spaceId")?,
                profile_id: r.text("profileId")?,
                name: r.text("name")?,
                color_hex: r.text("colorHex")?,
                icon_name: r.text("iconName")?,
                sort_order: r.int("sortOrder")?,
                created_date: r.date("createdDate")?,
                updated_date: r.date("updatedDate")?,
                bookmark_root: r.opt("bookmarkRootGuid")?.map(|v| h("tab", &v)),
            }),
        ));
    }
    for r in &tabs {
        let id = r.text("guid")?;
        let children = tabs
            .iter()
            .filter_map(|t| match t.opt("parentGuid") {
                Ok(Some(p)) if p == id => Some(t.text("guid").map(|g| h("tab", &g))),
                Ok(_) => None,
                Err(e) => Some(Err(e)),
            })
            .collect::<Result<Vec<_>, _>>()?;
        let body = MacTab {
            guid: r.text("guid")?,
            title: r.text("title")?,
            index: r.int("idx")?,
            url: r.text("url")?,
            favicon: None, // Windows BGRA assets are mapped separately, with dimensions.
            created_date: r.date("createdDate")?,
            updated_date: r.date("updatedDate")?,
            kind: r.int("type")?,
            override_title: r.opt("overrideTitle")?,
            is_openned: r.flag("isOpenned")?,
            is_created_by_chromium: r.flag("isCreatedByChromium")?,
            need_update_meta_data: r.flag("needUpdateMetaData")?,
            space_id: r.opt("spaceId")?,
            profile_id: r.opt("profileId")?,
            source: r.int("source")?,
            secondary_url: r.opt("secondaryUrl")?,
            secondary_title: r.opt("secondaryTitle")?,
            split_partner_guid: r.opt("splitPartnerGuid")?,
            layout: r.opt("layout")?,
            last_seen: r.od("lastSeen")?,
            icon: r.text("icon")?,
            pin_lineage_id: r.opt("pinLineageId")?,
            is_pinned_tab_dormant: r.flag("isPinnedTabDormant")?,
            sync_id: r.opt("syncId")?,
            content_updated_date: r.od("contentUpdatedDate")?,
            location_updated_date: r.od("locationUpdatedDate")?,
            split_extra_panes: if r.table.columns.iter().any(|c| c == "splitExtraPanes") {
                r.opt("splitExtraPanes")?
            } else {
                None
            },
            split_pane_guids: None,
            parent: r.opt("parentGuid")?.map(|v| h("tab", &v)),
            children,
            profile: r.opt("profileId")?.map(|v| h("profile", &v)),
        };
        records.push(record(h("tab", &id), Body::MacTab(Box::new(body))));
    }
    for r in &rules {
        records.push(record(
            h("rule", &r.text("id")?),
            Body::MacUrlRule(MacUrlRule {
                id: r.text("id")?,
                space_id: r.text("spaceId")?,
                host: r.text("host")?,
                path_prefix: r.opt("pathPrefix")?,
                ask_before_routing: r.flag("askBeforeRouting")?,
                sort_order: r.int("sortOrder")?,
                created_date: r.date("createdDate")?,
                sync_id: r.opt("syncId")?,
                content_updated_date: r.od("contentUpdatedDate")?,
                target_updated_date: r.od("targetUpdatedDate")?,
                deleted_date: r.od("deletedDate")?,
                pending_local_edit: r.flag("pendingLocalEdit")?,
                merge_partner_sync_id: r.opt("mergePartnerSyncId")?,
            }),
        ));
    }
    for r in &settings {
        records.push(record(
            h("settings", &r.text("id")?),
            Body::MacDataSettings(MacDataSettings {
                id: r.text("id")?,
                pinned_tab_scope: r.text("pinnedTabScopeRawValue")?,
            }),
        ));
    }
    for r in &records {
        if !ids.insert(r.handle.clone()) {
            return Err(Error::Shape);
        }
    }
    Ok(records)
}

pub fn plan_local(src: &Source) -> Result<Plan, Error> {
    let records = local_records(src)?;
    plan_records(src, &records, Context::default())
}
pub(crate) fn plan_records(src: &Source, records: &[Record], context: Context<'_>) -> Result<Plan, Error> {
    let manifest = Manifest {
        format: 1,
        migration: [1; 16],
        source_kind: SourceKind::Windows,
        source_schema: 13,
        source_digest: [1; 32],
        chunks: vec![],
        counts: vec![],
        files: vec![],
        defaults: vec![],
    };
    let mut plan = legacy_import::plan_windows_at(&manifest, records, context)
        .map_err(Error::Refused)?;
    for row in table(src, "tab")? {
        for (pane, bytes, width, height) in [
            (0, "favicon", "faviconWidth", "faviconHeight"),
            (
                1,
                "secondaryFavicon",
                "secondaryFaviconWidth",
                "secondaryFaviconHeight",
            ),
        ] {
            let (w, h) = (row.int(width)?, row.int(height)?);
            match row.blob(bytes)? {
                Some(data)
                    if w > 0
                        && h > 0
                        && w <= 256
                        && h <= 256
                        && data.len() == (w * h * 4) as usize =>
                {
                    plan.assets.push(legacy_import::AssetRow {
                        tab_id: row.text("guid")?,
                        pane,
                        format: 1,
                        bytes: data,
                        width: Some(w),
                        height: Some(h),
                    })
                }
                None if w == 0 && h == 0 => {}
                _ => return Err(Error::Shape),
            }
        }
    }
    plan.assets
        .sort_by(|a, b| (&a.tab_id, a.pane).cmp(&(&b.tab_id, b.pane)));
    Ok(plan)
}

/// Build a private, unactivated target from a verified Windows source export.
/// This deliberately does not mark it VERIFIED/CORE_ACTIVE in control. Target
/// must not exist; partial results are retained for inspection, never replaced.
/// Only the currently supported local-data subset is accepted.
pub fn build_local_target(
    src: &Source,
    export: &std::path::Path,
    destination: &std::path::Path,
    identity: &crate::control::Identity,
    attempt: [u8; 16],
    target: [u8; 16],
) -> Result<(), Error> {
    if target == [0; 16] {
        return Err(Error::Shape);
    }
    crate::locking::validate_path(destination, true).map_err(|_| Error::Shape)?;
    let digest: [u8; 32] = crate::windows_export::verify(src, export, identity.storage(), &attempt)
        .map_err(|_| Error::Shape)?
        .try_into()
        .map_err(|_| Error::Shape)?;
    let plan = plan_local(src)?;
    if !crate::migration_import::write(
        destination,
        identity,
        target,
        attempt,
        &digest,
        &plan,
        0,
        None,
    )
    .map_err(|_| Error::Shape)?
    {
        return Err(Error::Shape);
    }
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(destination)
        .and_then(|f| f.sync_all())
        .map_err(|_| Error::Shape)?;
    crate::durability::sync_directory(destination.parent().ok_or(Error::Shape)?)
        .map_err(|_| Error::Shape)?;
    crate::windows_verify::verify_local(src, export, destination, identity, attempt, target)
        .map_err(|_| Error::Shape)?;
    Ok(())
}

/// Recover only a PRIVATE, unactivated staging area. Keep every incomplete or
/// corrupt candidate. Reuse a candidate only after full independent validation;
/// otherwise build at a fresh ordinal. UUIDs and source seal never change.
/// This is intentionally bounded and never deletes unexplained artifacts.
pub fn recover_local_candidate(
    src: &Source,
    export: &std::path::Path,
    directory: &std::path::Path,
    identity: &crate::control::Identity,
    attempt: [u8; 16],
    target: [u8; 16],
) -> Result<std::path::PathBuf, Error> {
    crate::locking::validate_path(directory, false).map_err(|_| Error::Shape)?;
    // Validate source before examining or creating ANY candidate.
    crate::windows_export::verify(src, export, identity.storage(), &attempt)
        .map_err(|_| Error::Shape)?;
    let tag: String = target.iter().map(|b| format!("{b:02x}")).collect();
    for ordinal in 0..64 {
        let candidate = directory.join(format!("windows-{tag}-{ordinal}.building"));
        match std::fs::symlink_metadata(&candidate) {
            Ok(info) => {
                if !info.file_type().is_file() {
                    return Err(Error::Shape);
                }
                if crate::windows_verify::verify_local(
                    src, export, &candidate, identity, attempt, target,
                )
                .is_ok()
                {
                    std::fs::OpenOptions::new()
                        .read(true)
                        .write(true)
                        .open(&candidate)
                        .and_then(|f| f.sync_all())
                        .map_err(|_| Error::Shape)?;
                    crate::durability::sync_directory(directory).map_err(|_| Error::Shape)?;
                    return Ok(candidate);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                build_local_target(src, export, &candidate, identity, attempt, target)?;
                return Ok(candidate);
            }
            Err(_) => return Err(Error::Shape),
        }
    }
    Err(Error::Shape)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::windows_legacy::Table;
    pub(crate) fn fixture(index: usize) -> Source {
        let all: serde_json::Value = serde_json::from_str(include_str!(
            "../../../compatibility/store/windows-v13.json"
        ))
        .unwrap();
        let mut tables = std::collections::BTreeMap::new();
        for (name, t) in all[index]["snapshot"]["tables"].as_object().unwrap() {
            let columns = t["columns"]
                .as_array()
                .unwrap()
                .iter()
                .map(|c| c.as_str().unwrap().to_owned())
                .collect();
            let rows = t["rows"]
                .as_array()
                .unwrap()
                .iter()
                .map(|row| {
                    row.as_array()
                        .unwrap()
                        .iter()
                        .map(|v| {
                            if v.is_null() {
                                Value::Null
                            } else if let Some(s) = v["text"].as_str() {
                                Value::Text(s.into())
                            } else if let Some(s) = v["integer"].as_str() {
                                Value::Integer(s.parse().unwrap())
                            } else if let Some(s) = v["blob"].as_str() {
                                Value::Blob(
                                    s.as_bytes()
                                        .chunks_exact(2)
                                        .map(|p| {
                                            u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16)
                                                .unwrap()
                                        })
                                        .collect(),
                                )
                            } else {
                                panic!("fixture cell type")
                            }
                        })
                        .collect()
                })
                .collect();
            tables.insert(name.clone(), Table { columns, rows });
        }
        Source { tables }
    }
    #[test]
    fn maps_and_verifies_sixteen_localstore_operation_snapshots_including_both_bgra_panes() {
        let dir = std::env::temp_dir().join(format!(
            "phi-win-fixtures-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&dir).unwrap();
        let identity =
            crate::control::Identity::new("guest".into(), "default-account-id".into()).unwrap();
        for index in 4..20 {
            let src = fixture(index);
            let export = dir.join(format!("export-{index}.sqlite"));
            let target = dir.join(format!("target-{index}.building"));
            crate::windows_export::seal(&src, &export, identity.storage(), &[17; 16]).unwrap();
            assert!(
                build_local_target(&src, &export, &target, &identity, [17; 16], [18; 16]).is_ok(),
                "fixture {index}"
            );
            if index == 10 {
                let db = rusqlite::Connection::open(&target).unwrap();
                let images: i64 = db
                    .query_row(
                        "SELECT count(*) FROM tab_assets WHERE format=1 AND width=1 AND height=1",
                        [],
                        |r| r.get(0),
                    )
                    .unwrap();
                assert_eq!(images, 2);
                db.execute("UPDATE tab_assets SET bytes=x'01020304' WHERE pane=1", [])
                    .unwrap();
                drop(db);
                assert!(
                    crate::windows_verify::verify_local(
                        &src, &export, &target, &identity, [17; 16], [18; 16]
                    )
                    .is_err()
                );
            }
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn maps_windows_profiles_spaces_roots_and_integer_dates() {
        let src = fixture(4);
        let plan = plan_local(&src).unwrap();
        assert_eq!(plan.profiles.len(), 2);
        assert_eq!(plan.spaces.len(), 3);
        assert_eq!(plan.tabs.len(), 2);
        assert_eq!(
            plan.spaces
                .iter()
                .find(|s| s.local_id == "work")
                .unwrap()
                .created_at,
            phi_core::timestamp::LocalTimestamp::from_unix_milliseconds(1700000002000)
        );
        assert_eq!(
            plan.profiles
                .iter()
                .find(|p| p.local_id == "Default")
                .unwrap()
                .display_name
                .as_deref(),
            Some("Main 主账号")
        );
        assert_eq!(plan.roots.len(), 2);
    }
    #[test]
    fn writes_an_unactivated_core_target_from_a_sealed_windows_source() {
        let dir = std::env::temp_dir().join(format!(
            "phi-win-target-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&dir).unwrap();
        let src = fixture(4);
        let export = dir.join("export.sqlite");
        let target = dir.join("target.sqlite");
        crate::windows_export::seal(&src, &export, "guest", &[1; 16]).unwrap();
        let identity = crate::control::Identity::new("guest".into(), "guest".into()).unwrap();
        build_local_target(&src, &export, &target, &identity, [1; 16], [2; 16]).unwrap();
        let db = rusqlite::Connection::open_with_flags(
            &target,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        assert_eq!(
            db.query_row("SELECT count(*) FROM profiles", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            2
        );
        assert_eq!(
            db.query_row("SELECT name FROM spaces WHERE local_id='work'", [], |r| {
                r.get::<_, String>(0)
            })
            .unwrap(),
            "Work 工作"
        );
        assert_eq!(
            db.query_row("SELECT count(*) FROM bookmark_roots", [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            2
        );
        drop(db);
        assert!(!dir.join("control.sqlite").exists());
        assert!(build_local_target(&src, &export, &target, &identity, [1; 16], [2; 16]).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn interrupted_target_build_recovers_without_erasing_source_or_partial_work() {
        let dir = std::env::temp_dir().join(format!(
            "phi-win-recovery-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&dir).unwrap();
        let src = fixture(4);
        let export = dir.join("export.sqlite");
        let attempt = [5; 16];
        let target = [6; 16];
        let identity =
            crate::control::Identity::new("guest".into(), "default-account-id".into()).unwrap();
        let digest: [u8; 32] =
            crate::windows_export::seal(&src, &export, identity.storage(), &attempt)
                .unwrap()
                .try_into()
                .unwrap();
        let plan = plan_local(&src).unwrap();
        for (n, stage) in [
            crate::migration::Step::TargetFile,
            crate::migration::Step::TargetRows,
        ]
        .into_iter()
        .enumerate()
        {
            let partial = dir.join(format!(
                "windows-{}-{n}.building",
                target
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            ));
            assert!(
                crate::migration_import::write(
                    &partial,
                    &identity,
                    target,
                    attempt,
                    &digest,
                    &plan,
                    0,
                    Some(stage)
                )
                .is_err()
            );
        }
        let partial = dir.join(format!(
            "windows-{}-0.building",
            target
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        ));
        let before = std::fs::read(&partial).unwrap();
        let recovered =
            recover_local_candidate(&src, &export, &dir, &identity, attempt, target).unwrap();
        assert_eq!(
            recovered
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .rsplit('-')
                .next()
                .unwrap(),
            "1.building"
        );
        assert_eq!(before, std::fs::read(&partial).unwrap());
        assert_eq!(
            recovered,
            recover_local_candidate(&src, &export, &dir, &identity, attempt, target).unwrap()
        );
        assert!(!dir.join("control.sqlite").exists());
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn refuses_unclassified_columns_and_synced_identity() {
        assert!(plan_local(&fixture(0)).is_err()); // Missing native profile truth cannot be invented.
        let mut src = fixture(4);
        src.tables
            .get_mut("profile")
            .unwrap()
            .columns
            .push("future".into());
        assert!(plan_local(&src).is_err());
        let mut src = fixture(4);
        let t = src.tables.get_mut("profile").unwrap();
        let i = t.columns.iter().position(|c| c == "syncId").unwrap();
        t.rows[0][i] = Value::Text("known-sync-id".into());
        assert!(plan_local(&src).is_err());
    }
}
