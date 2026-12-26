//! The verifier's check of the publication state of never-published items
//! (M6-4a), recomputed from the records and the target's own rows, apart
//! from the planner (`legacy_import::state` is not called).
use super::*;
use crate::{
    legacy_export::{DefaultsDomain, MacTab},
    local_intent, metadata_intent,
    metadata_intent::Seed,
    numeric::RawNumber,
    wire::Scalar,
};

/// The stamp of an edit at a Mac date as the legacy client's first
/// publication computes it: the date in wire milliseconds, at least 1.
pub(super) fn first_stamp(bits: u64) -> Option<i64> {
    wire_ms(bits).map(|ms| ms.max(1))
}
fn int(cell: Option<&Cell>) -> Option<i64> {
    match cell {
        Some(Cell::Integer(v)) => Some(*v),
        _ => None,
    }
}
fn text_of(cell: Option<&Cell>) -> Option<&str> {
    match cell {
        Some(Cell::Text(v)) => Some(v.as_str()),
        _ => None,
    }
}

/// Which families the export says never synced.
pub(super) struct Scope {
    pub bookmarks: bool,
    pub pins: bool,
    pub spaces: bool,
    /// With legacy sync state (M6-4, ruling R5): every family is in scope
    /// per item; these local IDs are excluded (published, or withheld
    /// Spaces), and a group with a published member has its own ranks.
    pub excluded: Option<BTreeSet<String>>,
}
impl Scope {
    /// Whether the item `id` of a family in scope takes the create state.
    pub(super) fn takes(&self, family: bool, id: &str) -> bool {
        match &self.excluded {
            Some(excluded) => !excluded.contains(id),
            None => family,
        }
    }
    pub(super) fn of(records: &[Record], synced: Option<&super::sync::Expect>) -> Self {
        if let Some(s) = synced {
            return Self {
                bookmarks: true,
                pins: true,
                spaces: true,
                excluded: Some(s.published.union(&s.withheld).cloned().collect()),
            };
        }
        let file = |name: &str| {
            records
                .iter()
                .any(|r| matches!(&r.body, Body::FilePart(p) if p.name == name))
        };
        let identity = |kinds: &[i64]| {
            records.iter().any(|r| {
                matches!(&r.body, Body::MacTab(t) if kinds.contains(&t.kind) && t.sync_id.is_some())
            })
        };
        let space_sync = records.iter().any(|r| {
            matches!(&r.body, Body::Default(d) if d.domain == DefaultsDomain::Account
                && matches!(d.key.as_str(), "sync.phiSpaces" | "sync.spaceGlobalUuids"))
        });
        Self {
            bookmarks: !file("bookmarks-cursors.json") && !identity(&[2, 3]),
            // A Pin's identity is its lineage and scope; the legacy client
            // never reads the `syncId` of a Pin, and the target has none.
            pins: !file("pins-cursors.json"),
            spaces: !space_sync,
            excluded: None,
        }
    }
}

/// The state of the imported tabs: a never-published bookmark, folder or Pin
/// carries the first-publication stamps of its dates and a rank at stamp 0
/// rising with its siblings' order; a root carries stamps 0 and no rank; a
/// Pin carries its content intent; anything else carries none.
pub(super) fn tabs(
    v: &mut Verifier<'_>,
    scope: &Scope,
    tabs: &[(&Row, &MacTab)],
    roots: &BTreeSet<Cell>,
) {
    let e = "tab_rows";
    type Members = Vec<(i64, String, Cell)>;
    let mut ranked: BTreeMap<(i64, Cell, Cell), Members> = BTreeMap::new();
    for (row, t) in tabs {
        let kind = int(row.get("row_kind")).unwrap_or(0);
        let root = roots.contains(&Cell::Text(t.guid.clone()));
        // A published item (M6-4, ruling R6): its stamps and rank come from
        // its baseline or the legacy snapshot rule, checked by bounds.
        if !root
            && matches!(kind, 1..=3)
            && scope.excluded.as_ref().is_some_and(|x| x.contains(&t.guid))
        {
            let integer = |c: Option<&Cell>| matches!(c, Some(Cell::Integer(n)) if *n >= 0);
            if !integer(row.get("content_stamp")) || !integer(row.get("location_stamp")) {
                v.miss(e, "content_stamp");
            }
            if !matches!(row.get("rank"), Some(Cell::Blob(_))) {
                v.miss(e, "rank");
            }
            continue;
        }
        let in_scope = match kind {
            1 | 2 => scope.takes(scope.bookmarks, &t.guid),
            3 => scope.takes(scope.pins, &t.guid),
            _ => false,
        };
        let content = v
            .first_stamp(t.content_updated_date.unwrap_or(t.created_date))
            .map_or(Cell::Null, Cell::Integer);
        let (stamps, intent_expected) = match (in_scope, kind, root) {
            (false, ..) => ((Cell::Null, Cell::Null), false),
            (true, 1 | 2, true) => ((Cell::Integer(0), Cell::Integer(0)), false),
            (true, 1 | 2, false) => {
                let location = t.location_updated_date.map_or(Cell::Integer(0), |bits| {
                    v.first_stamp(bits).map_or(Cell::Null, Cell::Integer)
                });
                ((content.clone(), location), false)
            }
            (true, _, _) => ((content.clone(), Cell::Integer(0)), true),
        };
        for (column, expected) in [("content_stamp", &stamps.0), ("location_stamp", &stamps.1)] {
            if row.get(column).unwrap_or(&Cell::Null) != expected {
                v.miss(e, column);
            }
        }
        let rank = row.get("rank").unwrap_or(&Cell::Null).clone();
        if in_scope && !root {
            let group = if kind == 3 {
                (
                    3,
                    row.get("pin_owner_kind").cloned().unwrap_or(Cell::Null),
                    row.get("pin_owner_id").cloned().unwrap_or(Cell::Null),
                )
            } else {
                (
                    1,
                    row.get("parent_id").cloned().unwrap_or(Cell::Null),
                    Cell::Null,
                )
            };
            ranked.entry(group).or_default().push((
                int(row.get("local_index")).unwrap_or(i64::MIN),
                t.guid.clone(),
                rank,
            ));
        } else if rank != Cell::Null {
            v.miss(e, "rank");
        }
        let intent = row.get("content_intent").unwrap_or(&Cell::Null);
        if intent_expected {
            let Some(stamp) = int(Some(&content)) else {
                v.miss(e, "content_intent");
                continue;
            };
            if !pin_intent(v, row, intent, stamp) {
                v.miss(e, "content_intent");
            }
        } else if *intent != Cell::Null {
            v.miss(e, "content_intent");
        }
    }
    for members in ranked.values_mut() {
        members.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
        rising(v, e, members.iter().map(|m| &m.2));
    }
}

/// Ranks at stamp 0, legal, strictly rising in the given order.
pub(super) fn rising<'c>(v: &mut Verifier<'_>, table: &str, cells: impl Iterator<Item = &'c Cell>) {
    let mut previous: Option<String> = None;
    for cell in cells {
        let value = match cell {
            Cell::Blob(bytes) => StoredRank::decode(bytes).ok().and_then(|rank| {
                (rank.stamp() == 0)
                    .then(|| rank.legal_value().map(str::to_owned))
                    .flatten()
            }),
            _ => None,
        };
        match value {
            Some(value) if previous.as_ref().is_none_or(|p| *p < value) => previous = Some(value),
            _ => v.miss(table, "rank"),
        }
    }
}

/// A Pin's intent: its title, URL and split partner (the partner row's
/// lineage key, `""` alone), the members of its split of three or four panes
/// and a split's own orientation, each at `stamp`, and nothing else.
fn pin_intent(v: &Verifier<'_>, row: &Row, cell: &Cell, stamp: i64) -> bool {
    let Cell::Blob(bytes) = cell else {
        return false;
    };
    let Ok(intent) = local_intent::Intents::decode(bytes) else {
        return false;
    };
    let lineage = |id: &str| {
        v.rows("tab_rows")
            .iter()
            .find(|r| text_of(r.get("local_id")) == Some(id))
            .and_then(|r| match r.get("pin_lineage") {
                Some(Cell::Blob(b)) => String::from_utf8(b.clone()).ok(),
                Some(Cell::Text(t)) => Some(t.clone()),
                _ => None,
            })
            .map(|l| crate::pin_identity::local_lineage_key(&l))
    };
    let partner = match text_of(row.get("split_partner")) {
        Some(id) => match lineage(id) {
            Some(l) => l,
            None => return false,
        },
        None => String::new(),
    };
    let mut expected: Vec<(local_intent::Field, String)> = vec![
        (
            local_intent::Field::Title,
            text_of(row.get("title")).unwrap_or("").to_owned(),
        ),
        (
            local_intent::Field::Url,
            text_of(row.get("url")).unwrap_or("").to_owned(),
        ),
        (local_intent::Field::SplitPartner, partner.clone()),
    ];
    let anchor = text_of(row.get("split_anchor"));
    if let Some(anchor) = anchor {
        let mut members: Vec<(i64, String)> = v
            .rows("tab_rows")
            .iter()
            .filter(|r| text_of(r.get("split_anchor")) == Some(anchor))
            .filter_map(|r| {
                let slot = int(r.get("split_slot"))?;
                lineage(text_of(r.get("local_id"))?).map(|l| (slot, l))
            })
            .collect();
        members.sort();
        let lineages: Vec<String> = members.into_iter().map(|(_, l)| l).collect();
        expected.push((
            local_intent::Field::SplitPanes,
            crate::split_wire::encode_pane_lineages(&lineages),
        ));
    }
    let layout = crate::split_wire::wire_layout(text_of(row.get("layout")));
    if (!partner.is_empty() || anchor.is_some()) && !layout.is_empty() {
        expected.push((local_intent::Field::SplitLayout, layout.to_owned()));
    }
    intent.iter().count() == expected.len()
        && expected.iter().all(|(field, value)| {
            intent.get(*field).is_some_and(|held| {
                held.updated_at_ms == stamp && held.value == Some(Scalar::String(value.clone()))
            })
        })
}

/// A stored raw number (version 1, tag, bytes big-endian).
fn raw(cell: Option<&Cell>) -> Option<RawNumber> {
    let Some(Cell::Blob(bytes)) = cell else {
        return None;
    };
    match bytes.as_slice() {
        [1, 1, rest @ ..] if rest.len() == 8 => Some(RawNumber::Integer(i64::from_be_bytes(
            rest.try_into().ok()?,
        ))),
        [1, 2, rest @ ..] if rest.len() == 8 => Some(RawNumber::Binary64(u64::from_be_bytes(
            rest.try_into().ok()?,
        ))),
        [1, 3, rest @ ..] if rest.len() == 4 => Some(RawNumber::Binary32(u32::from_be_bytes(
            rest.try_into().ok()?,
        ))),
        _ => None,
    }
}

/// The local state of the imported Spaces: an untouched default Space (the
/// legacy client's seed values, no appearance entry) holds the first-rows
/// seed at stamp 0 with its own values; any other Space holds the fields of
/// a create at the first-publication stamp of its `updatedDate`; and
/// `space_local_state` holds nothing else.
pub(super) fn spaces(v: &mut Verifier<'_>, scope: &Scope, spaces: &[(String, u64)]) {
    let e = "space_local_state";
    let stored = v.rows(e);
    let mut matched = 0;
    for (id, updated) in spaces {
        let row = stored
            .iter()
            .find(|r| text_of(r.get("local_id")) == Some(id.as_str()));
        if !scope.takes(scope.spaces, id) {
            if row.is_some() {
                v.miss(e, "row");
            }
            continue;
        }
        let Some(row) = row else {
            v.miss(e, "row");
            continue;
        };
        matched += 1;
        let Some(space) = v
            .rows("spaces")
            .iter()
            .find(|r| text_of(r.get("local_id")) == Some(id.as_str()))
        else {
            v.miss(e, "row");
            continue;
        };
        let column = |name: &str| text_of(space.get(name)).unwrap_or("").to_owned();
        let preferences: Vec<&Row> = v
            .rows("space_preferences")
            .iter()
            .filter(|p| text_of(p.get("space_id")) == Some(id.as_str()))
            .collect();
        let preference = |key: &str| {
            preferences
                .iter()
                .find(|p| text_of(p.get("key")) == Some(key))
        };
        let untouched = id == DEFAULT_SPACE
            && column("name") == "Default"
            && column("color_hex") == "#3A6FF8"
            && [
                "phi:phi-icon-view-grid-add",
                "phi:phi-icon-22",
                "rectangle.stack",
            ]
            .contains(&column("icon_name").as_str())
            && preferences.is_empty();
        let ok = if untouched {
            seed_holds(row.get("projection_seed"), id, &column)
                && row.get("intent").unwrap_or(&Cell::Null) == &Cell::Null
        } else {
            let Some(stamp) = v.first_stamp(*updated) else {
                v.miss(e, "intent");
                continue;
            };
            let opacity = |key: &str| {
                crate::legacy_metadata::raw_opacity_milli(
                    preference(key).and_then(|p| raw(p.get("raw_number"))),
                )
                .ok()
            };
            let mut expected = vec![
                (metadata_intent::Field::Name, Scalar::String(column("name"))),
                (
                    metadata_intent::Field::Color,
                    Scalar::String(column("color_hex")),
                ),
                (
                    metadata_intent::Field::Icon,
                    Scalar::String(column("icon_name")),
                ),
            ];
            match (opacity("opacity.light"), opacity("opacity.dark")) {
                (Some(light), Some(dark)) => {
                    expected.push((metadata_intent::Field::OpacityLight, Scalar::Int(light)));
                    expected.push((metadata_intent::Field::OpacityDark, Scalar::Int(dark)));
                }
                _ => {
                    v.miss(e, "intent");
                    continue;
                }
            }
            if id != DEFAULT_SPACE {
                expected.push((
                    metadata_intent::Field::LocalProfile,
                    Scalar::String(column("profile_id")),
                ));
                let theme = preference("theme")
                    .and_then(|p| text_of(p.get("text_value")))
                    .unwrap_or("")
                    .to_owned();
                expected.push((metadata_intent::Field::Theme, Scalar::String(theme)));
            }
            row.get("projection_seed").unwrap_or(&Cell::Null) == &Cell::Null
                && match row.get("intent") {
                    Some(Cell::Blob(bytes)) => {
                        metadata_intent::Intents::decode(bytes).is_ok_and(|intent| {
                            intent.iter().count() == expected.len()
                                && expected.iter().all(|(field, value)| {
                                    intent.get(*field).is_some_and(|held| {
                                        held.updated_at_ms == stamp
                                            && held.value.as_ref() == Some(value)
                                    })
                                })
                        })
                    }
                    _ => false,
                }
        };
        if !ok {
            v.miss(
                e,
                if untouched {
                    "projection_seed"
                } else {
                    "intent"
                },
            );
        }
        if row.get("revision") != space.get("revision") {
            v.miss(e, "revision");
        }
    }
    for _ in matched..stored.len() {
        v.miss(e, "row");
    }
}

/// The first-rows seed of a default Space with the row's own values: name,
/// colour and icon at stamp 0, both opacities unset (-1) at stamp 0.
fn seed_holds(cell: Option<&Cell>, id: &str, column: &dyn Fn(&str) -> String) -> bool {
    let Some(Cell::Blob(bytes)) = cell else {
        return false;
    };
    let Ok(seed) = Seed::decode(bytes) else {
        return false;
    };
    let Some(crate::wire::EntityKind::Space(space)) = &seed.entity().kind else {
        return false;
    };
    let text = |value: &Option<crate::wire::SettingValue>, expected: String| {
        value
            .as_ref()
            .is_some_and(|v| v.updated_at_ms == 0 && v.value == Some(Scalar::String(expected)))
    };
    let unset = |value: &Option<crate::wire::SettingValue>| {
        value
            .as_ref()
            .is_some_and(|v| v.updated_at_ms == 0 && v.value == Some(Scalar::Int(-1)))
    };
    space.space_uuid == id
        && seed.max_stamp() == 0
        && text(&space.name, column("name"))
        && text(&space.color_hex, column("color_hex"))
        && text(&space.icon_name, column("icon_name"))
        && unset(&space.overlay_opacity_light)
        && unset(&space.overlay_opacity_dark)
}
