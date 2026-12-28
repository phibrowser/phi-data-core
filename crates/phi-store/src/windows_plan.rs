//! Windows LocalStore -> common target planner. No authority or file writes.
//! Preserve distinct row handles so the common normalizer can repair references.
use crate::windows_legacy::{Source, Table};
use phi_core::{
    legacy_export::*,
    legacy_import::{self, Plan},
};
use rusqlite::types::Value;
use std::collections::{BTreeMap, BTreeSet};
#[derive(Debug)]
pub enum Error {
    Shape,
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
pub(crate) fn account_records(src: &Source) -> Result<Vec<Record>, Error> {
    let profiles = table(src, "profile")?;
    let spaces = table(src, "space")?;
    let tabs = table(src, "tab")?;
    let rules = table(src, "space_url_rule")?;
    let settings = table(src, "browser_data_settings")?;
    let mut by_parent = BTreeMap::<String, Vec<_>>::new();
    let mut by_profile = BTreeMap::<String, Vec<_>>::new();
    for row in &tabs {
        let handle = h("tab", &row.text("guid")?);
        if let Some(id) = row.opt("parentGuid")? {
            by_parent.entry(id).or_default().push(handle.clone());
        }
        if let Some(id) = row.opt("profileId")? {
            by_profile.entry(id).or_default().push(handle);
        }
    }
    let mut records = vec![];
    let mut ids = BTreeSet::new();
    for r in &profiles {
        let id = r.text("profileId")?;
        let children = by_profile.remove(&id).unwrap_or_default();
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
        let children = by_parent.remove(&id).unwrap_or_default();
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
    for (index, r) in records.iter_mut().enumerate() {
        if !ids.insert(r.handle.clone()) {
            r.handle = format!("duplicate/{index}").into_bytes();
        }
    }
    Ok(records)
}

// Win32 stores two optional BGRA images outside the tab's content. A broken
// cache entry must never cost the bookmark or Pin, even on a discarded row.
pub fn assets(src: &Source, plan: &mut Plan) -> Result<(), Error> {
    let mut kept: BTreeSet<_> = plan.tabs.iter().map(|t| t.local_id.as_str()).collect();
    for row in table(src, "tab")? {
        let id = row.text("guid")?;
        if !kept.remove(id.as_str()) {
            continue;
        }
        for (pane, bytes, width, height) in [
            (0, "favicon", "faviconWidth", "faviconHeight"),
            (
                1,
                "secondaryFavicon",
                "secondaryFaviconWidth",
                "secondaryFaviconHeight",
            ),
        ] {
            let (Ok(w), Ok(h)) = (row.int(width), row.int(height)) else {
                continue;
            };
            match row.blob(bytes).ok().flatten() {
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
                _ => continue,
            }
        }
    }
    plan.assets
        .sort_by(|a, b| (&a.tab_id, a.pane).cmp(&(&b.tab_id, b.pane)));
    Ok(())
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
}
