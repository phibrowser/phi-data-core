//! The guest's transfer against the released Mac client: every case of
//! `mac-guest-migration.json` (`compatibility/store/README.md`, "Guest
//! migration of the released Mac client") through the real transfer.
//!
//! A case's two stores are legacy rows, so both are built by the import of a
//! legacy store, and the transfer runs between the two mounted results. The
//! account afterwards is compared with the rows that the client left behind,
//! as a user sees both: the client's side is read with the client's own
//! selection rules from its rows (`phi_core::legacy_shown::export`), the
//! core's through its ordinary reads (`migration_shown`). Neither side uses
//! the planner. Compared beside that are the looks of the Spaces, the moved
//! Pins that no surface shows, and where each row of the guest went.
//!
//! Local IDs are new in the core, so a new row is named by the guest's row it
//! came from. Every case is the same, or has its lines in [`departures`], in
//! [`made_by_the_import`] or in [`findings`].
//!
//! The import leaves out what the legacy client did not show, a row of a
//! missing Space among it, so in the cases of `missing_space` the transfer
//! never meets that row. `what_the_guest_did_not_show_is_left_out_and_counted`
//! has it in the guest's store itself.
use super::*;
use crate::{
    migration, migration_activate, migration_export,
    migration_import::{
        self,
        tests::{Codec, TARGET, export_of, relink},
    },
    migration_shown::of_store,
};
use base64::Engine;
use phi_core::{
    legacy_export::{
        Body, DefaultValue, DefaultsDomain, MacDataSettings, MacProfile, MacSpace, MacTab,
        MacUrlRule, Record, default_handle,
    },
    legacy_shown::{self, Cell, Shown, export::from_export},
};
use serde_json::Value;
use std::collections::HashMap;

/// How many cases end the same, depart as the design states, differ by the
/// import of the guest, or are findings, of how many.
const SAME_DEPARTS_IMPORT_OPEN_ALL: (usize, usize, usize, usize, usize) = (63, 30, 2, 0, 95);
/// The client's own title of the folder, which its cases have.
const TITLE: &str = "Imported from Guest";

// ---------------------------------------------------------------------------
// A case's rows as an import reads them.

fn text(row: &Value, key: &str) -> String {
    match &row[key] {
        Value::String(text) => text.clone(),
        other => panic!("{key}: {other}"),
    }
}
fn maybe(row: &Value, key: &str) -> Option<String> {
    row[key].as_str().map(str::to_owned)
}
fn flag(row: &Value, key: &str) -> bool {
    row[key].as_bool().unwrap_or(false)
}
/// Milliseconds since 1970 as the legacy store holds a date. The times that a
/// run made anew are names in the fixture; they are later than every other.
fn seconds(row: &Value, key: &str) -> Option<u64> {
    let ms = match &row[key] {
        Value::Null => return None,
        Value::String(_) => 1_800_000_000_000.0,
        value => value.as_f64().unwrap(),
    };
    Some((ms / 1000.0 - 978_307_200.0).to_bits())
}
fn rows<'v>(store: &'v Value, table: &str) -> &'v [Value] {
    store[table].as_array().unwrap()
}

/// A property list of the kinds that the theme maps have.
fn plist(value: &Value) -> Vec<u8> {
    fn sized(out: &mut Vec<u8>, kind: u8, count: usize) {
        if count < 15 {
            out.push(kind | count as u8);
        } else {
            out.extend([kind | 15, 0x11]);
            out.extend((count as u16).to_be_bytes());
        }
    }
    fn add(value: &Value, objects: &mut Vec<Vec<u8>>) -> u8 {
        let at = objects.len();
        objects.push(Vec::new());
        let mut out = Vec::new();
        match value {
            Value::String(text) => {
                assert!(text.is_ascii());
                sized(&mut out, 0x50, text.len());
                out.extend(text.as_bytes());
            }
            Value::Number(number) => {
                out.push(0x23);
                out.extend(number.as_f64().unwrap().to_be_bytes());
            }
            Value::Object(map) => {
                sized(&mut out, 0xD0, map.len());
                let keys: Vec<u8> = map
                    .keys()
                    .map(|k| add(&Value::String(k.clone()), objects))
                    .collect();
                let values: Vec<u8> = map.values().map(|v| add(v, objects)).collect();
                out.extend(keys);
                out.extend(values);
            }
            other => panic!("{other}"),
        }
        objects[at] = out;
        u8::try_from(at).unwrap()
    }
    let mut objects = Vec::new();
    add(value, &mut objects);
    let mut out = b"bplist00".to_vec();
    let mut offsets = Vec::new();
    for object in &objects {
        offsets.push(u16::try_from(out.len()).unwrap());
        out.extend(object);
    }
    let table = out.len() as u64;
    out.extend(offsets.iter().flat_map(|o| o.to_be_bytes()));
    out.extend([0, 0, 0, 0, 0, 0, 2, 1]);
    out.extend((objects.len() as u64).to_be_bytes());
    out.extend(0u64.to_be_bytes());
    out.extend(table.to_be_bytes());
    out
}
/// A value of the kind "data", which holds the palettes' JSON.
fn plist_data(bytes: &[u8]) -> Vec<u8> {
    crate::migration_activate::tests::sync_tests::plist_data(bytes)
}

/// The theme maps of a store. The fixture names the members of a saturation
/// `light` and `dark`, which the client passes on unread; the app writes them
/// as `overlayLight` and `overlayDark`, and only those show.
fn defaults(store: &Value) -> serde_json::Map<String, Value> {
    let mut out = store["defaults"].as_object().unwrap().clone();
    if let Some(Value::Object(spaces)) = out.get_mut("spaceThemeSaturations") {
        for members in spaces.values_mut() {
            let members = members.as_object_mut().unwrap();
            for (theirs, app) in [("light", "overlayLight"), ("dark", "overlayDark")] {
                if let Some(value) = members.remove(theirs) {
                    members.insert(app.into(), value);
                }
            }
        }
    }
    out
}

fn record(handle: String, body: Body) -> Record {
    Record {
        handle: handle.into_bytes(),
        body,
        extensions: Vec::new(),
    }
}
fn records(store: &Value) -> Vec<Record> {
    let mut out = Vec::new();
    // `profile` of a row names the Profile by its native ID.
    let related: HashMap<String, String> = rows(store, "profiles")
        .iter()
        .map(|p| (text(p, "profileId"), text(p, "guid")))
        .collect();
    for p in rows(store, "profiles") {
        out.push(record(
            text(p, "guid"),
            Body::MacProfile(MacProfile {
                guid: text(p, "guid"),
                profile_id: text(p, "profileId"),
                display_name: maybe(p, "displayName"),
                sync_id: None,
                created_date: seconds(p, "createdDate"),
                tabs: Vec::new(),
                bookmark_root: maybe(p, "bookmarkRoot").map(String::into_bytes),
            }),
        ));
    }
    for s in rows(store, "spaces") {
        out.push(record(
            text(s, "spaceId"),
            Body::MacSpace(MacSpace {
                space_id: text(s, "spaceId"),
                profile_id: text(s, "profileId"),
                name: text(s, "name"),
                color_hex: text(s, "colorHex"),
                icon_name: text(s, "iconName"),
                sort_order: s["sortOrder"].as_i64().unwrap(),
                created_date: seconds(s, "createdDate").unwrap(),
                updated_date: seconds(s, "updatedDate").unwrap(),
                bookmark_root: maybe(s, "bookmarkRoot").map(String::into_bytes),
            }),
        ));
    }
    for t in rows(store, "tabs") {
        out.push(record(
            text(t, "guid"),
            Body::MacTab(Box::new(MacTab {
                guid: text(t, "guid"),
                title: text(t, "title"),
                index: t["index"].as_i64().unwrap(),
                url: text(t, "url"),
                favicon: maybe(t, "favicon").map(|text| {
                    base64::engine::general_purpose::STANDARD
                        .decode(text)
                        .unwrap()
                }),
                created_date: seconds(t, "createdDate").unwrap(),
                updated_date: seconds(t, "updatedDate").unwrap(),
                kind: t["type"].as_i64().unwrap(),
                override_title: maybe(t, "overrideTitle"),
                is_openned: flag(t, "isOpenned"),
                is_created_by_chromium: flag(t, "isCreatedByChromium"),
                need_update_meta_data: flag(t, "needUpdateMetaData"),
                space_id: maybe(t, "spaceId"),
                profile_id: maybe(t, "profileId"),
                source: t["source"].as_i64().unwrap_or(0),
                secondary_url: maybe(t, "secondaryUrl"),
                secondary_title: maybe(t, "secondaryTitle"),
                split_extra_panes: maybe(t, "splitExtraPanes"),
                split_partner_guid: maybe(t, "splitPartnerGuid"),
                split_pane_guids: maybe(t, "splitPaneGuids"),
                layout: maybe(t, "layout"),
                last_seen: seconds(t, "lastSeen"),
                icon: maybe(t, "icon").unwrap_or_else(|| "default".into()),
                pin_lineage_id: maybe(t, "pinLineageId"),
                is_pinned_tab_dormant: flag(t, "isPinnedTabDormant"),
                sync_id: maybe(t, "syncId"),
                content_updated_date: seconds(t, "contentUpdatedDate"),
                location_updated_date: seconds(t, "locationUpdatedDate"),
                parent: maybe(t, "parent").map(String::into_bytes),
                children: Vec::new(),
                profile: maybe(t, "profile").map(|p| related[&p].clone().into_bytes()),
            })),
        ));
    }
    for r in rows(store, "urlRules") {
        out.push(record(
            text(r, "id"),
            Body::MacUrlRule(MacUrlRule {
                id: text(r, "id"),
                space_id: text(r, "spaceId"),
                host: text(r, "host"),
                path_prefix: maybe(r, "pathPrefix"),
                ask_before_routing: flag(r, "askBeforeRouting"),
                sort_order: r["sortOrder"].as_i64().unwrap(),
                created_date: seconds(r, "createdDate").unwrap(),
                sync_id: maybe(r, "syncId"),
                content_updated_date: seconds(r, "contentUpdatedDate"),
                target_updated_date: seconds(r, "targetUpdatedDate"),
                deleted_date: seconds(r, "deletedDate"),
                pending_local_edit: flag(r, "pendingLocalEdit"),
                merge_partner_sync_id: maybe(r, "mergePartnerSyncId"),
            }),
        ));
    }
    out.push(record(
        legacy_shown::export::SETTINGS_ID.into(),
        Body::MacDataSettings(MacDataSettings {
            id: legacy_shown::export::SETTINGS_ID.into(),
            pinned_tab_scope: text(store, "pinnedTabScope"),
        }),
    ));
    for (key, value) in &defaults(store) {
        let bytes = match value {
            Value::String(json) => plist_data(json.as_bytes()),
            map => plist(map),
        };
        out.push(Record {
            handle: default_handle(DefaultsDomain::Account, key),
            body: Body::Default(DefaultValue {
                domain: DefaultsDomain::Account,
                key: key.clone(),
                value: bytes,
            }),
            extensions: Vec::new(),
        });
    }
    relink(&mut out);
    out
}

fn fixture() -> Value {
    let text = fs::read_to_string(format!(
        "{}/../../compatibility/store/mac-guest-migration.json",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    serde_json::from_str(&text).unwrap()
}
/// The legacy rows of an account that has a Space and no default Space.
pub(in crate::data::tests) fn without_a_default_space() -> Value {
    fixture()["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == "account_without_the_row")
        .unwrap()["account"]
        .clone()
}

/// The activated import of `store`.
pub(in crate::data::tests) fn imported(backend: &str, uuid: u8, store: &Value) -> Side {
    imported_records(backend, uuid, records(store))
}
/// The activated import of an account with a default Space and nothing in it,
/// from a device that was registered for the legacy sync and never paired.
pub(in crate::data::tests) fn imported_from_an_unpaired_device(backend: &str, uuid: u8) -> Side {
    let fixture = fixture();
    let case = fixture["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == "missing_inserted")
        .unwrap();
    let mut records = records(&case["account"]);
    records.push(crate::migration_activate::tests::sync_tests::unpaired());
    relink(&mut records);
    let side = imported_records(backend, uuid, records);
    side.run(|store| {
        reconcile(store, &[("Default", false)]);
        assert_eq!(strip(store).len(), 1);
        assert!(tree(store).is_empty());
        assert_eq!(
            number(
                store,
                "SELECT count(*) FROM legacy_extensions WHERE field='setupNotActive'"
            ),
            1
        );
    });
    side
}
fn imported_records(backend: &str, uuid: u8, records: Vec<Record>) -> Side {
    const ATTEMPT: [u8; 16] = [3; 16];
    let dir = std::env::temp_dir().canonicalize().unwrap().join(format!(
        "phi-guest-reference-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&dir).unwrap();
    let side = Side {
        path: dir.join("data.sqlite"),
        dir,
        identity: control::Identity::new(backend.into(), format!("{backend}-user")).unwrap(),
        uuid: [uuid; 16],
    };
    let codec = Codec::default();
    let source = migration::tests::mac(1);
    let export = export_of(&codec, ATTEMPT, source.digest, records);
    let mut lock = locking::AccountLock::acquire(&side.dir).unwrap();
    let (identity, path) = (&side.identity, side.path.as_path());
    migration::begin(&mut lock, identity, path, ATTEMPT, source).unwrap();
    migration_export::submit_manifest(&mut lock, identity, ATTEMPT, &export.manifest, &codec)
        .unwrap();
    for (index, bytes) in export.chunks.iter().enumerate() {
        migration_export::submit_chunk(
            &mut lock,
            identity,
            ATTEMPT,
            export.digest,
            index as u32,
            bytes,
            &codec,
        )
        .unwrap();
    }
    let mut target = TARGET;
    target[0] = uuid;
    migration_import::build(
        &mut lock,
        identity,
        path,
        ATTEMPT,
        export.digest,
        target,
        &codec,
    )
    .unwrap();
    let scan = snapshot::Control::default();
    let status = migration_activate::verify(
        &mut lock,
        identity,
        path,
        ATTEMPT,
        export.digest,
        &codec,
        &scan,
    )
    .unwrap();
    let digest = status.attempt.unwrap().verification_digest.unwrap();
    migration_activate::activate(&mut lock, identity, path, ATTEMPT, digest, &scan).unwrap();
    drop(lock);
    side
}

// ---------------------------------------------------------------------------
// What is compared, as lines.

/// How a side names the rows and Spaces that the transfer made: by the
/// guest's.
#[derive(Default)]
struct Names {
    spaces: HashMap<String, String>,
    pins: HashMap<String, String>,
}
impl Names {
    fn space(&self, id: &str) -> String {
        self.spaces.get(id).cloned().unwrap_or_else(|| id.into())
    }
    fn pin(&self, id: &str) -> String {
        self.pins.get(id).cloned().unwrap_or_else(|| id.into())
    }
}

fn image_name(digest: Option<[u8; 32]>) -> String {
    digest.map_or("-".into(), |d| format!("{:02x}{:02x}", d[0], d[1]))
}
fn surface(shown: &Shown, names: &Names) -> Vec<String> {
    let mut out = vec![format!("scope {:?}", shown.pin_scope)];
    for (at, s) in shown.spaces.iter().enumerate() {
        out.push(format!(
            "space {at} {} of {}: {:?} {} {}",
            names.space(&s.id),
            s.profile,
            s.name,
            s.color_hex,
            s.icon_name
        ));
    }
    for (id, tree) in &shown.trees {
        let mut above: Vec<String> = Vec::new();
        let mut at: Vec<usize> = Vec::new();
        for (index, depth) in tree.walk() {
            above.truncate(depth);
            if at.len() <= depth {
                at.resize(depth + 1, 0);
            }
            at.truncate(depth + 1);
            let place = at[depth];
            at[depth] += 1;
            let line = match &tree.nodes[index].item {
                legacy_shown::Item::Folder { title, icon } => {
                    let line = format!("{place} folder {title:?} {icon}");
                    above.push(format!("{place} {title}"));
                    line
                }
                legacy_shown::Item::Bookmark {
                    title,
                    url,
                    favicon,
                    split,
                } => format!(
                    "{place} {title:?} {url} {}{}",
                    image_name(*favicon),
                    split
                        .as_ref()
                        .map_or(String::new(), |split| format!(" {split:?}"))
                ),
            };
            let path: String = above[..depth].iter().map(|a| format!("/{a}")).collect();
            out.push(format!("tree {}{path}/{line}", names.space(id)));
        }
    }
    for (owner, grid) in &shown.pins {
        let owner = match owner {
            legacy_shown::PinOwner::App => "app".to_owned(),
            legacy_shown::PinOwner::Profile(p) => format!("profile {p}"),
            legacy_shown::PinOwner::Space { profile, space } => {
                format!("space {} of {profile}", names.space(space))
            }
        };
        let one = |pin: &legacy_shown::Pin| {
            format!(
                "{:?} {} {} {}",
                pin.title,
                pin.url,
                pin.icon.as_deref().unwrap_or("-"),
                image_name(pin.favicon)
            )
        };
        for (at, cell) in grid.iter().enumerate() {
            out.push(match cell {
                Cell::Single(pin) => format!("pin {owner} {at} {}", one(pin)),
                Cell::Split { members, layout } => format!(
                    "pin {owner} {at} {layout:?} [{}]",
                    members.iter().map(one).collect::<Vec<_>>().join(" + ")
                ),
            });
        }
    }
    for (target, group) in &shown.rules {
        for (at, rule) in group.rules.iter().enumerate() {
            out.push(format!(
                "rule {} {at} {}{} ask={} routes={}",
                names.space(target),
                rule.host,
                rule.path_prefix.as_deref().unwrap_or(""),
                rule.ask,
                group.enabled
            ));
        }
    }
    out
}
fn in_a_cell(shown: &Shown) -> BTreeSet<String> {
    shown
        .pins
        .values()
        .flatten()
        .flat_map(|cell| match cell {
            Cell::Single(pin) => vec![pin.handle.clone()],
            Cell::Split { members, .. } => members.iter().map(|m| m.handle.clone()).collect(),
        })
        .collect()
}
/// "<source> -> <target>": an ID that the account had before, or "new".
fn went(kind: &str, from: &str, to: &str, before: &BTreeSet<String>) -> String {
    let to = if before.contains(to) { to } else { "new" };
    format!("went {kind} {from} -> {to}")
}
fn looks(value: &serde_json::Map<String, Value>, spaces: &BTreeSet<String>) -> Vec<String> {
    let mut out = Vec::new();
    let mut add = |space: &str, name: &str, value: String| {
        // The client keeps entries of Spaces that are gone.
        if spaces.contains(space) {
            out.push(format!("look {space} {name}={value}"));
        }
    };
    for (key, map) in value {
        let parsed;
        let map = match map {
            Value::String(json) => {
                parsed = serde_json::from_str::<Value>(json).unwrap();
                parsed.as_object().unwrap()
            }
            map => map.as_object().unwrap(),
        };
        for (space, value) in map {
            let number = |v: &Value| v.as_f64().unwrap().to_string();
            match key.as_str() {
                "spaceThemeIds" => add(space, "theme", value.as_str().unwrap().into()),
                "spacePureThemeSliderValues" => add(space, "slider", number(value)),
                "spaceThemeSaturations" | "spaceOverlayOpacities" => {
                    let kind = if key == "spaceOverlayOpacities" {
                        "opacity"
                    } else {
                        "saturation"
                    };
                    for (part, value) in value.as_object().unwrap() {
                        add(space, &format!("{kind}.{part}"), number(value));
                    }
                }
                "spaceThemePalettes" => add(
                    space,
                    "palette",
                    format!(
                        "{}/{}/{} {}",
                        value["hue"],
                        value["saturation"],
                        value["brightness"],
                        value["harmony"].as_str().unwrap()
                    ),
                ),
                other => panic!("{other}"),
            }
        }
    }
    out
}

/// The client's side of `case`.
fn client(case: &Value) -> Vec<String> {
    let result = &case["result"];
    let ids = |store: &Value| -> BTreeSet<String> {
        let of = |table: &str, key: &str| {
            rows(store, table)
                .iter()
                .map(|r| text(r, key))
                .collect::<Vec<_>>()
        };
        [of("spaces", "spaceId"), of("tabs", "guid")]
            .into_iter()
            .flatten()
            .collect()
    };
    let mut before = ids(&case["account"]);
    // Every store of the core has its default Space from its first rows on.
    before.insert(InitializeAccount::SPACE_ID.into());
    let spaces = rows(result, "spaces")
        .iter()
        .map(|s| text(s, "spaceId"))
        .collect();
    let mut names = Names::default();
    let mut moved = Vec::new();
    let map = &case["mappings"];
    for (from, to) in map["spaceIDs"].as_object().into_iter().flatten() {
        let to = to.as_str().unwrap();
        if !before.contains(to) {
            names.spaces.insert(to.into(), format!("guest:{from}"));
        }
        moved.push(went("space", from, to, &before));
    }
    for (from, to) in map["profileIDs"].as_object().into_iter().flatten() {
        moved.push(format!("went profile {from} -> {}", to.as_str().unwrap()));
    }
    for (from, to) in map["bookmarkGUIDs"].as_object().into_iter().flatten() {
        moved.push(went("bookmark", from, to.as_str().unwrap(), &before));
    }
    let shown = from_export(&records(result));
    let pins = map["pinnedTargets"].as_array().cloned().unwrap_or_default();
    for pin in &pins {
        let to = text(pin, "targetGUID");
        if !before.contains(&to) {
            names
                .pins
                .insert(to, format!("guest:{}", text(pin, "sourceGUID")));
        }
    }
    let seen = in_a_cell(&shown);
    for pin in &pins {
        let to = text(pin, "targetGUID");
        let panes: Vec<String> = match (
            pin["targetSplitPaneGUIDs"].as_array(),
            maybe(pin, "targetSplitPartnerGUID"),
        ) {
            (Some(list), _) => list.iter().map(|p| p.as_str().unwrap().into()).collect(),
            (None, Some(partner)) => vec![to.clone(), partner],
            _ => vec![],
        };
        moved.push(pin_went(
            &text(pin, "sourceGUID"),
            &to,
            maybe(pin, "targetProfileID").as_deref(),
            maybe(pin, "targetSpaceID").as_deref(),
            flag(pin, "isDormant"),
            &panes,
            seen.contains(&to),
            &names,
        ));
    }
    let mut out = surface(&shown, &names);
    out.extend(looks(&defaults(result), &spaces));
    for line in out.iter_mut() {
        if let Some(rest) = line.strip_prefix("look ") {
            let (space, rest) = rest.split_once(' ').unwrap();
            *line = format!("look {} {rest}", names.space(space));
        }
    }
    out.extend(moved);
    out
}
#[allow(clippy::too_many_arguments)]
fn pin_went(
    from: &str,
    to: &str,
    profile: Option<&str>,
    space: Option<&str>,
    dormant: bool,
    panes: &[String],
    seen: bool,
    names: &Names,
) -> String {
    let owner = match (profile, space) {
        (None, _) => "app".to_owned(),
        (Some(p), None) => format!("profile {p}"),
        (Some(p), Some(s)) => format!("space {} of {p}", names.space(s)),
    };
    let to = names.pin(to);
    let to = if to.starts_with("guest:") { "new" } else { &to };
    let mut panes: Vec<String> = panes.iter().map(|p| names.pin(p)).collect();
    // The two ends of a pair name each other; only a list has an order.
    if panes.len() == 2 {
        panes.sort();
    }
    format!(
        "went pin {from} -> {to} in {owner}{}{}{}",
        if panes.is_empty() {
            String::new()
        } else {
            format!(" [{}]", panes.join(" "))
        },
        if dormant { " dormant" } else { "" },
        if seen { "" } else { " unseen" }
    )
}

/// Every mapping names a row that holds what the guest's row holds, and each
/// new row is named for one row of the guest (a Pin once for each owner).
fn name_their_rows(
    case: &Value,
    guest: &Side,
    account: &Side,
    maps: &[Mapping],
    roots: &BTreeSet<String>,
    (before, spaces_before): (&BTreeSet<String>, &BTreeSet<String>),
) {
    let rows = |side: &Side, sql: &str| -> HashMap<String, Vec<String>> {
        side.run(|store| {
            let mut query = store.db.prepare(sql).unwrap();
            let columns = query.column_count();
            query
                .query_map([], |r| {
                    let id = r.get(0)?;
                    let of = (1..columns).map(|i| r.get(i)).collect::<Result<_, _>>()?;
                    Ok((id, of))
                })
                .unwrap()
                .collect::<Result<_, _>>()
                .unwrap()
        })
    };
    const TABS: &str = "SELECT local_id,CAST(row_kind AS TEXT),title,url,CASE row_kind WHEN 3 THEN '' ELSE coalesce(secondary_url,'')||'|'||coalesce(secondary_title,'')||'|'||coalesce(layout,'') END FROM tab_rows";
    const SPACES: &str = "SELECT local_id,name,color_hex,icon_name FROM spaces";
    let name = &case["name"];
    let (from_tabs, to_tabs) = (rows(guest, TABS), rows(account, TABS));
    let (from_spaces, to_spaces) = (rows(guest, SPACES), rows(account, SPACES));
    let mut new = BTreeSet::new();
    for map in maps {
        let (from, to, merged) = match map {
            Mapping::Profile { from, to } => {
                assert_eq!(from, to, "{name}");
                continue;
            }
            Mapping::Space { from, to } => {
                let old = spaces_before.contains(to.as_str());
                if !old {
                    assert_eq!(
                        from_spaces[from.as_str()],
                        to_spaces[to.as_str()],
                        "{name} {from:?}"
                    );
                    assert!(new.insert(to.as_str().to_owned()), "{name} {to:?}");
                }
                continue;
            }
            // The root of a Space becomes the folder or the root that holds
            // its rows, under a title of the account.
            Mapping::Bookmark { from, .. } if roots.contains(from.as_str()) => continue,
            Mapping::Bookmark { from, to } => (from, to, false),
            Mapping::Pin {
                from, to, merged, ..
            } => (from, to, *merged),
        };
        assert_eq!(
            from_tabs[from.as_str()],
            to_tabs[to.as_str()],
            "{name} {from:?}"
        );
        assert!(merged || !before.contains(to.as_str()), "{name} {to:?}");
        assert!(
            merged || new.insert(to.as_str().to_owned()),
            "{name} {to:?}"
        );
    }
}

/// The core's side of `case`: the transfer between the two imported stores,
/// and what was left out.
fn core(case: &Value) -> (Vec<String>, Vec<String>) {
    let guest = imported("local", 0x60, &case["guest"]);
    let profiles = |side: &Side| -> BTreeSet<String> {
        side.run(|store| ids(store, "SELECT local_id FROM profiles"))
    };
    let store = &case["account"];
    let account = if rows(store, "profiles").is_empty() && rows(store, "spaces").is_empty() {
        // Nothing to import: a new store with its first rows, which it has
        // before a sign-in goes on.
        let mut names = profiles(&guest);
        names.insert("Default".into());
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let account = super::account(&names);
        let scope = match text(store, "pinnedTabScope").as_str() {
            "app" => Scope::App,
            "space" => Scope::Space,
            _ => Scope::Profile,
        };
        account.run(|store| set_scope(store, scope));
        account
    } else {
        imported("staging", 0x70, store)
    };
    let native: Vec<String> = profiles(&guest)
        .union(&profiles(&account))
        .cloned()
        .collect();
    let (before, spaces_before) = account.run(|store| {
        // The device's native Profiles, as a host hands them over at a mount.
        let list: Vec<(&str, bool)> = native.iter().map(|p| (p.as_str(), false)).collect();
        reconcile(store, &list);
        (
            ids(store, "SELECT local_id FROM tab_rows"),
            ids(store, "SELECT local_id FROM spaces"),
        )
    });
    let roots = guest.run(|store| ids(store, "SELECT root_id FROM bookmark_roots"));
    let result = account.run(|store| {
        let mut request = transfer(&guest, 1);
        request.folder_title = TITLE.into();
        store
            .transfer_guest_at(
                store.token(),
                &request,
                &snapshot::Control::default(),
                date(),
            )
            .unwrap()
    });
    let mut left = Vec::new();
    match &result {
        Transferred::Committed(report) | Transferred::NothingToTransfer(report) => {
            if !report.moved {
                left.push("nothing to transfer".to_owned());
            }
            for count in &report.counts {
                if !matches!(count.fate, Fate::Moved | Fate::Merged) {
                    left.push(format!("{:?} {:?} {}", count.kind, count.fate, count.rows));
                }
            }
        }
        Transferred::Refused(refusal) => left.push(format!("refused: {refusal:?}")),
        other => panic!("{other:?}"),
    }
    let mut names = Names::default();
    let mut moved = Vec::new();
    let maps = match &result {
        Transferred::Refused(_) => Vec::new(),
        _ => mappings(&account, 1),
    };
    name_their_rows(
        case,
        &guest,
        &account,
        &maps,
        &roots,
        (&before, &spaces_before),
    );
    for map in &maps {
        match map {
            Mapping::Profile { from, to } => {
                moved.push(format!("went profile {} -> {}", from.as_str(), to.as_str()))
            }
            Mapping::Space { from, to } => {
                if !spaces_before.contains(to.as_str()) {
                    names
                        .spaces
                        .insert(to.as_str().into(), format!("guest:{}", from.as_str()));
                }
                moved.push(went("space", from.as_str(), to.as_str(), &spaces_before));
            }
            // The client's mappings do not name the roots.
            Mapping::Bookmark { from, .. } if roots.contains(from.as_str()) => {}
            Mapping::Bookmark { from, to } => {
                moved.push(went("bookmark", from.as_str(), to.as_str(), &before))
            }
            Mapping::Pin { from, to, .. } => {
                if !before.contains(to.as_str()) {
                    names
                        .pins
                        .insert(to.as_str().into(), format!("guest:{}", from.as_str()));
                }
            }
        }
    }
    account.run(|store| {
        let shown = of_store(store, store.token()).unwrap();
        let seen = in_a_cell(&shown);
        for map in &maps {
            let Mapping::Pin {
                from,
                to,
                owner,
                merged,
                dormant,
                panes,
            } = map
            else {
                continue;
            };
            // An equal Pin of the owner took it: an old one, or the one that
            // another Pin of the guest became.
            assert!(*merged || !before.contains(to.as_str()));
            let (profile, space) = match owner {
                PinOwner::App => (None, None),
                PinOwner::Profile(p) => (Some(p.as_str()), None),
                PinOwner::Space { profile, space } => (
                    Some(profile.as_str()),
                    Some(match space {
                        SpaceRef::Default => InitializeAccount::SPACE_ID,
                        SpaceRef::Space(id) => id.as_str(),
                    }),
                ),
            };
            let panes: Vec<String> = panes.iter().map(|p| p.as_str().into()).collect();
            moved.push(pin_went(
                from.as_str(),
                to.as_str(),
                profile,
                space,
                *dormant,
                &panes,
                seen.contains(to.as_str()),
                &names,
            ));
        }
        let mut out = surface(&shown, &names);
        for s in strip(store) {
            let a = &s.appearance;
            let mut add = |name: &str, value: Option<String>| {
                if let Some(value) = value {
                    let space = names.space(s.id.as_str());
                    out.push(format!("look {space} {name}={value}"));
                }
            };
            let number = |n: Option<read::Number>| n.map(|n| n.get().to_string());
            add("theme", a.theme.clone());
            add("slider", number(a.pure_theme_slider));
            add("opacity.light", number(a.opacity_light));
            add("opacity.dark", number(a.opacity_dark));
            add(
                "saturation.overlayLight",
                number(a.overlay_light_saturation),
            );
            add("saturation.overlayDark", number(a.overlay_dark_saturation));
            add(
                "saturation.windowBackgroundDark",
                number(a.window_background_dark_saturation),
            );
            add(
                "palette",
                a.palette.as_ref().map(|p| {
                    format!(
                        "{}/{}/{} {}",
                        p.hue.get(),
                        p.saturation.get(),
                        p.brightness.get(),
                        format!("{:?}", p.harmony).to_lowercase()
                    )
                }),
            );
        }
        out.extend(moved);
        (out, left)
    })
}
fn ids(store: &Store<'_, '_>, sql: &str) -> BTreeSet<String> {
    store
        .db
        .prepare(sql)
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

// ---------------------------------------------------------------------------
// The verdicts.

/// A case that ends another way than the client's: the lines that only the
/// client has, those that only the core has, and what the core counted as
/// left out.
struct Difference {
    case: &'static str,
    why: &'static str,
    client: &'static [&'static str],
    core: &'static [&'static str],
    left: &'static [&'static str],
}

/// The departures that the design states. `why` names the section of
/// `docs/guest-transfer.md` and its row or point.
#[rustfmt::skip]
fn departures() -> Vec<Difference> {
    vec![
        Difference {
            case: "named_by_a_row_only",
            why: "3, Profiles: the rows of a Profile that the device does not have are left out",
            client: &[
                "went profile Loose -> Loose",
                "went pin g-pin -> new in profile Loose unseen",
            ],
            core: &[],
            left: &[
                "nothing to transfer",
            ],
        },
        Difference {
            case: "dormant_to_app",
            why: "8, dormant Pins: carried only as dormant and only into the Space scope",
            client: &[
                r#"pin app 1 "g-dormant" https://g-dormant.test/ - -"#,
                r#"pin app 2 Vertical ["Left" https://left.test/ - 9dcf + "Right" https://right.test/ - 50cf]"#,
                "went pin g-dormant -> new in app",
                "went pin g-pair-l -> new in app [guest:g-pair-l guest:g-pair-r]",
                "went pin g-pair-r -> new in app [guest:g-pair-l guest:g-pair-r]",
            ],
            core: &[],
            left: &[
                "Pin NotShown 5",
            ],
        },
        Difference {
            case: "dormant_to_profile",
            why: "8, dormant Pins: carried only as dormant and only into the Space scope",
            client: &[
                "went pin g-dormant -> new in profile Work unseen",
                "went pin g-pair-l -> new in profile Work [guest:g-pair-l guest:g-pair-r] unseen",
                "went pin g-pair-r -> new in profile Work [guest:g-pair-l guest:g-pair-r] unseen",
            ],
            core: &[],
            left: &[
                "Pin NotShown 5",
            ],
        },
        Difference {
            case: "dormant_meets_a_space_of_its_profile",
            why: "8, dormant Pins: carried only as dormant and only into the Space scope",
            client: &[
                r#"pin space a-work of Work 0 "g-dormant" https://g-dormant.test/ - -"#,
                r#"pin space a-work of Work 1 Vertical ["Left" https://left.test/ - 9dcf + "Right" https://right.test/ - 50cf]"#,
                "went pin g-dormant -> new in space a-work of Work",
                "went pin g-pair-l -> new in space a-work of Work [guest:g-pair-l guest:g-pair-r]",
                "went pin g-pair-r -> new in space a-work of Work [guest:g-pair-l guest:g-pair-r]",
            ],
            core: &[
                "went pin g-dormant -> new in profile Work dormant unseen",
                "went pin g-pair-l -> new in profile Work [guest:g-pair-l guest:g-pair-r] dormant unseen",
                "went pin g-pair-r -> new in profile Work [guest:g-pair-l guest:g-pair-r] dormant unseen",
            ],
            left: &[
                "Pin NotShown 2",
            ],
        },
        Difference {
            case: "near_miss_lineage",
            why: "3, equal Pins: the content decides and not the lineage",
            client: &[
                r#"pin profile Default 2 "Page" https://page.test/ - e77b"#,
                "went pin g-pin -> new in profile Default",
            ],
            core: &[
                "went pin g-pin -> a-pin in profile Default",
            ],
            left: &[],
        },
        Difference {
            case: "near_miss_favicon",
            why: "3, equal Pins: another stored image is the same Pin",
            client: &[
                r#"pin profile Default 2 "Page" https://page.test/ - e77b"#,
                "went pin g-pin -> new in profile Default",
            ],
            core: &[
                "went pin g-pin -> a-pin in profile Default",
            ],
            left: &[],
        },
        Difference {
            case: "near_miss_favicon_absent",
            why: "3, equal Pins: another stored image is the same Pin",
            client: &[
                r#"pin profile Default 2 "Page" https://page.test/ - e77b"#,
                "went pin g-pin -> new in profile Default",
            ],
            core: &[
                "went pin g-pin -> a-pin in profile Default",
            ],
            left: &[],
        },
        Difference {
            case: "equal_pins_of_the_guest_other_lineage",
            why: "3, equal Pins: the content decides and not the lineage",
            client: &[
                r#"pin profile Default 1 "Page" https://page.test/ - e77b"#,
            ],
            core: &[],
            left: &[],
        },
        Difference {
            case: "equal_pins_of_the_guest_same_lineage",
            why: "3, Pins: lineage: two live Pins of one lineage in one owner are not representable, in the guest either",
            client: &[
                "went pin g-twin -> new in profile Default",
            ],
            core: &[],
            left: &[],
        },
        Difference {
            case: "split_match_other_layout",
            why: "3, equal Pins: another layout or other members are different content",
            client: &[
                "went pin g-pair-l -> a-pair-l in profile Default [a-pair-l a-pair-r]",
                "went pin g-pair-r -> a-pair-r in profile Default [a-pair-l a-pair-r]",
            ],
            core: &[
                r#"pin profile Default 1 Vertical ["Left" https://left.test/ - 9dcf + "Right" https://right.test/ - 50cf]"#,
                "went pin g-pair-l -> new in profile Default [guest:g-pair-l guest:g-pair-r]",
                "went pin g-pair-r -> new in profile Default [guest:g-pair-l guest:g-pair-r]",
            ],
            left: &[],
        },
        Difference {
            case: "near_miss_partner_lineage",
            why: "3, equal Pins: the content decides and not the lineage",
            client: &[
                r#"pin profile Default 1 Vertical ["Left" https://left.test/ - 9dcf + "Right" https://right.test/ - 50cf]"#,
                "went pin g-pair-l -> new in profile Default [guest:g-pair-l guest:g-pair-r]",
                "went pin g-pair-r -> new in profile Default [guest:g-pair-l guest:g-pair-r]",
            ],
            core: &[
                "went pin g-pair-l -> a-pair-l in profile Default [a-pair-l a-pair-r]",
                "went pin g-pair-r -> a-pair-r in profile Default [a-pair-l a-pair-r]",
            ],
            left: &[],
        },
        Difference {
            case: "near_miss_partner_favicon",
            why: "3, equal Pins: another stored image is the same Pin",
            client: &[
                r#"pin profile Default 1 Vertical ["Left" https://left.test/ - 9dcf + "Right" https://right.test/ - 50cf]"#,
                "went pin g-pair-l -> new in profile Default [guest:g-pair-l guest:g-pair-r]",
                "went pin g-pair-r -> new in profile Default [guest:g-pair-l guest:g-pair-r]",
            ],
            core: &[
                "went pin g-pair-l -> a-pair-l in profile Default [a-pair-l a-pair-r]",
                "went pin g-pair-r -> a-pair-r in profile Default [a-pair-l a-pair-r]",
            ],
            left: &[],
        },
        Difference {
            case: "split_of_three_match",
            why: "3, equal Pins: another layout or other members are different content",
            client: &[
                "went pin g-three-a -> a-three-a in profile Default [a-three-b a-three-a a-three-c]",
                "went pin g-three-b -> a-three-b in profile Default [a-three-b a-three-a a-three-c]",
                "went pin g-three-c -> a-three-c in profile Default [a-three-b a-three-a a-three-c]",
            ],
            core: &[
                r#"pin profile Default 1 Horizontal ["Pane a" https://pane-a.test/ - - + "Pane b" https://pane-b.test/ - - + "Pane c" https://pane-c.test/ - -]"#,
                "went pin g-three-b -> new in profile Default [guest:g-three-b guest:g-three-a guest:g-three-c]",
                "went pin g-three-a -> new in profile Default [guest:g-three-b guest:g-three-a guest:g-three-c]",
                "went pin g-three-c -> new in profile Default [guest:g-three-b guest:g-three-a guest:g-three-c]",
            ],
            left: &[],
        },
        Difference {
            case: "split_of_three_against_alone",
            why: "3, equal Pins: another layout or other members are different content",
            client: &[
                r#"pin profile Default 0 Horizontal ["Pane a" https://pane-a.test/ - - + "Pane b" https://pane-b.test/ - - + "Pane c" https://pane-c.test/ - -]"#,
                "went pin g-three-a -> a-pane in profile Default [guest:g-three-b a-pane guest:g-three-c]",
                "went pin g-three-b -> new in profile Default [guest:g-three-b a-pane guest:g-three-c]",
                "went pin g-three-c -> new in profile Default [guest:g-three-b a-pane guest:g-three-c]",
            ],
            core: &[
                r#"pin profile Default 0 "Pane a" https://pane-a.test/ - -"#,
                r#"pin profile Default 1 Horizontal ["Pane a" https://pane-a.test/ - - + "Pane b" https://pane-b.test/ - - + "Pane c" https://pane-c.test/ - -]"#,
                "went pin g-three-b -> new in profile Default [guest:g-three-b guest:g-three-a guest:g-three-c]",
                "went pin g-three-a -> new in profile Default [guest:g-three-b guest:g-three-a guest:g-three-c]",
                "went pin g-three-c -> new in profile Default [guest:g-three-b guest:g-three-a guest:g-three-c]",
            ],
            left: &[],
        },
        Difference {
            case: "split_of_two_equal_content_other_lineage",
            why: "3, equal Pins: the content decides and not the lineage",
            client: &[
                r#"pin profile Default 1 Vertical ["Left" https://left.test/ - 9dcf + "Right" https://right.test/ - 50cf]"#,
                "went pin g-pair-l -> new in profile Default [guest:g-pair-l guest:g-pair-r]",
                "went pin g-pair-r -> new in profile Default [guest:g-pair-l guest:g-pair-r]",
            ],
            core: &[
                "went pin g-pair-l -> a-pair-l in profile Default [a-pair-l a-pair-r]",
                "went pin g-pair-r -> a-pair-r in profile Default [a-pair-l a-pair-r]",
            ],
            left: &[],
        },
        Difference {
            case: "rule_to_incognito",
            why: "3, URL rules: Incognito is a target of its own",
            client: &[],
            core: &[
                r#"tree default-space/0 folder "Imported from Guest" default"#,
                r#"tree default-space/0 Imported from Guest/0 "g-b" https://g-b.test/ -"#,
                "rule space.incognito 0 private.test ask=false routes=true",
                "went profile Default -> Default",
                "went space default-space -> default-space",
                "went bookmark g-b -> new",
            ],
            left: &[],
        },
        Difference {
            case: "rule_of_a_past_incognito_space",
            why: "3, a row that names a missing Space is left out and the rest moves",
            client: &[],
            core: &[
                "went profile Default -> Default",
                "went space default-space -> default-space",
            ],
            left: &[
                "nothing to transfer",
            ],
        },
        Difference {
            case: "rule_id_taken_by_a_deleted_rule",
            why: "3, device data of a row: IDs are derived anew, so none is taken",
            client: &[],
            core: &[
                "rule default-space 0 g.test ask=false routes=true",
                "rule default-space 1 other.test ask=false routes=true",
            ],
            left: &[],
        },
        Difference {
            case: "only_rule_id_taken_by_a_deleted_rule",
            why: "3, device data of a row: IDs are derived anew, so none is taken",
            client: &[],
            core: &[
                "rule default-space 0 g.test ask=false routes=true",
            ],
            left: &[],
        },
        Difference {
            case: "account_store_empty",
            why: "3, the default Space: what the account syncs of it is never the guest's",
            client: &[
                r##"space 0 default-space of Default: "Default" #222222 phi:guest"##,
            ],
            core: &[
                r##"space 0 default-space of Default: "Default" #3A6FF8 phi:phi-icon-view-grid-add"##,
            ],
            left: &[],
        },
        Difference {
            case: "palettes_and_opacities_not_moved",
            why: "3, other Spaces: the whole appearance is carried, the palette and the opacities included",
            client: &[],
            core: &[
                "look guest:g-work opacity.light=0.5",
                "look guest:g-work palette=0.25/0.5/0.75 complementary",
            ],
            left: &[],
        },
        Difference {
            case: "bookmark_of_a_missing_space",
            why: "3, a row that names a missing Space is left out and the rest moves",
            client: &[],
            core: &[
                r#"tree default-space/0 folder "Imported from Guest" default"#,
                r#"tree default-space/0 Imported from Guest/0 "g-good" https://g-good.test/ -"#,
                r#"pin profile Default 0 "g-good-pin" https://g-good-pin.test/ - -"#,
                "rule default-space 0 good.test ask=false routes=true",
                "went profile Default -> Default",
                "went space default-space -> default-space",
                "went bookmark g-good -> new",
                "went pin g-good-pin -> new in profile Default",
            ],
            left: &[],
        },
        Difference {
            case: "pin_of_a_missing_space",
            why: "3, a row that names a missing Space is left out and the rest moves",
            client: &[],
            core: &[
                r#"tree default-space/0 folder "Imported from Guest" default"#,
                r#"tree default-space/0 Imported from Guest/0 "g-good" https://g-good.test/ -"#,
                "went profile Default -> Default",
                "went space default-space -> default-space",
                "went bookmark g-good -> new",
            ],
            left: &[],
        },
        Difference {
            case: "pin_of_an_inactive_scope",
            why: "3, a row that names a missing Space is left out and the rest moves",
            client: &[],
            core: &[
                r#"tree default-space/0 folder "Imported from Guest" default"#,
                r#"tree default-space/0 Imported from Guest/0 "g-good" https://g-good.test/ -"#,
                r#"pin profile Default 0 "g-good-pin" https://g-good-pin.test/ - -"#,
                "rule default-space 0 good.test ask=false routes=true",
                "went profile Default -> Default",
                "went space default-space -> default-space",
                "went bookmark g-good -> new",
                "went pin g-good-pin -> new in profile Default",
            ],
            left: &[],
        },
        Difference {
            case: "rule_of_a_missing_space",
            why: "3, a row that names a missing Space is left out and the rest moves",
            client: &[],
            core: &[
                r#"tree default-space/0 folder "Imported from Guest" default"#,
                r#"tree default-space/0 Imported from Guest/0 "g-good" https://g-good.test/ -"#,
                r#"pin profile Default 0 "g-good-pin" https://g-good-pin.test/ - -"#,
                "rule default-space 0 good.test ask=false routes=true",
                "went profile Default -> Default",
                "went space default-space -> default-space",
                "went bookmark g-good -> new",
                "went pin g-good-pin -> new in profile Default",
            ],
            left: &[],
        },
        Difference {
            case: "account_without_the_row",
            why: "3 and 8, The default Space: an account without one gets the guest's as a new Space with its own tree and no import folder; the ID may carry a deletion in the account",
            client: &[
                r#"space 1 default-space of Default: "Default" #222222 phi:guest"#,
                r#"tree default-space/0 folder "Imported from Guest" default"#,
                r#"tree default-space/0 Imported from Guest/0 "g-b" https://g-b.test/ -"#,
                "went space default-space -> default-space",
            ],
            core: &[
                r#"space 1 guest:default-space of Default: "Default" #222222 phi:guest"#,
                r#"tree guest:default-space/0 "g-b" https://g-b.test/ -"#,
                "went space default-space -> new",
            ],
            left: &[],
        },
        Difference {
            case: "host_with_a_trailing_dot_is_another",
            why: "3, URL rules: hosts are compared in their accepted normal form, in which the two are one rule, so the account's wins",
            client: &[
                "rule default-space 1 dot.test. ask=false routes=true",
            ],
            core: &[],
            left: &[],
        },
        Difference {
            case: "empty_store_into_empty_store",
            why: "3 and 8, The default Space: a store of the core has its default Space and Profile from its first rows; what the user sees is the same",
            client: &[],
            core: &[
                r#"space 0 default-space of Default: "Default" #3A6FF8 phi:phi-icon-view-grid-add"#,
            ],
            left: &[
                "nothing to transfer",
            ],
        },
        Difference {
            case: "guest_and_account_without_the_row",
            why: "3 and 8, The default Space: a store of the core has its default Space and Profile from its first rows; what the user sees is the same",
            client: &[
                "went space default-space -> default-space",
            ],
            core: &[],
            left: &[],
        },
        Difference {
            case: "pins_create_the_default_space",
            why: "3 and 8, The default Space: a store of the core has its default Space and Profile from its first rows; what the user sees is the same",
            client: &[
                "went space default-space -> default-space",
                "went profile Default -> Default",
            ],
            core: &[],
            left: &[],
        },
    ]
}

/// A difference of a legacy guest that the import made, before the transfer saw
/// anything: a store of the core cannot hold the rows in question. `rows` are
/// the lines of [`places`] that only the legacy rows have, and `read` those that
/// only the guest's store has as the transfer reads it. A difference that the
/// transfer makes by itself has neither, so it cannot stand here.
struct MadeByTheImport {
    difference: Difference,
    rows: &'static [&'static str],
    read: &'static [&'static str],
}
#[rustfmt::skip]
fn made_by_the_import() -> Vec<MadeByTheImport> {
    vec![
        MadeByTheImport {
            rows: &[
                "row g-b of no Space: no parent",
            ],
            read: &[],
            difference: Difference {
                case: "guest_without_the_row",
                why: "8, The import of a legacy guest: a bookmark that names no Space is on no list, so the import leaves it out",
                client: &[
                    r#"tree default-space/0 folder "Imported from Guest" default"#,
                    r#"tree default-space/0 Imported from Guest/0 "Loose" https://loose.test/ -"#,
                    "went space default-space -> default-space",
                    "went bookmark g-b -> new",
                ],
                core: &[],
                left: &[
                    "nothing to transfer",
                ],
            },
        },
        MadeByTheImport {
            rows: &[
                "row g-orphan-root of default-space: no parent",
                "row g-root-default-space of default-space: the root",
            ],
            read: &[
                "row g-orphan-root of default-space: the root",
                "row g-root-default-space of default-space: under g-orphan-root",
            ],
            difference: Difference {
                case: "unlinked_root_is_a_folder",
                why: "8, The import of a legacy guest: of two parentless folders the one that a window shows as the root becomes it",
                client: &[
                    r#"tree default-space/0 Imported from Guest/0 Bookmarks/0 "g-under-orphan" https://g-under-orphan.test/ -"#,
                    r#"tree default-space/0 Imported from Guest/1 "g-b" https://g-b.test/ -"#,
                    "went bookmark g-orphan-root -> new",
                ],
                core: &[
                    r#"tree default-space/0 Imported from Guest/0 Bookmarks/0 "g-b" https://g-b.test/ -"#,
                    r#"tree default-space/0 Imported from Guest/1 "g-under-orphan" https://g-under-orphan.test/ -"#,
                    "went bookmark g-root-default-space -> new",
                ],
                left: &[],
            },
        },
    ]
}
/// Where the Spaces and bookmark rows of a guest are: in its legacy rows, and
/// in the store that the import made of them. The import keeps the IDs.
fn places(case: &Value) -> (Vec<String>, Vec<String>) {
    let legacy = &case["guest"];
    let line = |id: &str, space: &str, place: &str| format!("row {id} of {space}: {place}");
    let roots: BTreeSet<String> = rows(legacy, "spaces")
        .iter()
        .chain(rows(legacy, "profiles"))
        .filter_map(|r| maybe(r, "bookmarkRoot"))
        .collect();
    let mut theirs: Vec<String> = rows(legacy, "spaces")
        .iter()
        .map(|s| format!("space {}", text(s, "spaceId")))
        .collect();
    let mut known = BTreeSet::new();
    for t in rows(legacy, "tabs") {
        // Bookmarks and folders.
        if !matches!(t["type"].as_i64(), Some(2 | 3)) {
            continue;
        }
        let id = text(t, "guid");
        let place = match maybe(t, "parent") {
            Some(parent) => format!("under {parent}"),
            None if roots.contains(&id) => "the root".into(),
            None => "no parent".into(),
        };
        let space = maybe(t, "spaceId").unwrap_or_else(|| "no Space".into());
        theirs.push(line(&id, &space, &place));
        known.insert(id);
    }
    let read = imported("local", 0x60, legacy).run(|store| {
        let mut out: Vec<String> = strip(store)
            .iter()
            .map(|s| format!("space {}", s.id.as_str()))
            .collect();
        for row in bookmarks(store) {
            let id = row.id.as_str();
            let place = row
                .parent
                .as_ref()
                .map_or("the root".into(), |p| format!("under {}", p.as_str()));
            let id = if known.contains(id) { id } else { "made" };
            out.push(line(id, space_name(&row.owner.space), &place));
        }
        out
    });
    (theirs, read)
}
fn space_name(space: &SpaceRef) -> &str {
    match space {
        SpaceRef::Default => InitializeAccount::SPACE_ID,
        SpaceRef::Space(id) => id.as_str(),
    }
}

/// The differences that the design does not state. They are findings that wait
/// for a ruling, and no departures. There is none; a new difference fails the
/// test until it stands here or in the design.
fn findings() -> Vec<Difference> {
    vec![]
}

fn only(these: &[String], those: &[String]) -> Vec<String> {
    let mut left = those.to_vec();
    these
        .iter()
        .filter(|line| match left.iter().position(|l| l == *line) {
            Some(at) => {
                left.remove(at);
                false
            }
            None => true,
        })
        .cloned()
        .collect()
}

#[test]
fn every_case_of_the_released_client_has_its_verdict() {
    let fixture = fixture();
    let cases = fixture["cases"].as_array().unwrap();
    let (departs, imports, open) = (departures(), made_by_the_import(), findings());
    let counts = (departs.len(), imports.len(), open.len());
    let mut wrong = Vec::new();
    for made in &imports {
        let case = cases
            .iter()
            .find(|c| c["name"] == made.difference.case)
            .unwrap();
        let (theirs, read) = places(case);
        let (gone, new) = (only(&theirs, &read), only(&read, &theirs));
        if gone.is_empty() && new.is_empty() || gone != made.rows || new != made.read {
            wrong.push(format!(
                "== the import of {}\n  rows\n    {}\n  read\n    {}",
                made.difference.case,
                gone.join("\n    "),
                new.join("\n    ")
            ));
        }
    }
    let mut stated: BTreeMap<&str, Difference> = departs
        .into_iter()
        .chain(imports.into_iter().map(|made| made.difference))
        .chain(open)
        .map(|d| (d.case, d))
        .collect();
    assert_eq!(
        stated.len(),
        counts.0 + counts.1 + counts.2,
        "a case stands twice"
    );
    let mut same = 0;
    // Each case makes two stores, which is mostly waiting for the disk.
    let next = &std::sync::atomic::AtomicUsize::new(0);
    let results: Vec<_> = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(move || {
                    let mut done = Vec::new();
                    while let Some(case) = cases.get(next.fetch_add(1, Ordering::Relaxed)) {
                        done.push((case, client(case), core(case)));
                    }
                    done
                })
            })
            .collect();
        threads
            .into_iter()
            .flat_map(|t| t.join().unwrap())
            .collect()
    });
    assert_eq!(results.len(), cases.len());
    let mut results = results;
    results.sort_by_key(|(case, ..)| cases.iter().position(|c| c == *case));
    for (case, theirs, (ours, left)) in results {
        let name = case["name"].as_str().unwrap();
        let (gone, new) = (only(&theirs, &ours), only(&ours, &theirs));
        match stated.remove(name) {
            Some(d) if gone == d.client && new == d.core && left == d.left => {
                assert!(!d.why.is_empty())
            }
            None if gone.is_empty() && new.is_empty() => same += 1,
            _ => wrong.push(format!(
                "== {name} (left out: {left:?})\n  client\n    {}\n  core\n    {}",
                gone.join("\n    "),
                new.join("\n    ")
            )),
        }
    }
    assert!(stated.is_empty(), "no such case: {:?}", stated.keys());
    assert!(
        wrong.is_empty(),
        "{same} the same\n{} without a verdict:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
    assert_eq!(
        (same, counts.0, counts.1, counts.2, cases.len()),
        SAME_DEPARTS_IMPORT_OPEN_ALL
    );
}
