//! Local-only Space appearance overrides; no wire field or logical edit clock.
use super::*;
use crate::values::RawNumberValue;
use phi_core::{
    commands::{
        PaletteHarmony, SetSpacePresentation, SpacePresentation, ThemePalette, palette_hue,
        palette_unit,
    },
    numeric::RawNumber,
};

const SLIDER: &str = "pureTheme.slider";
const LIGHT: &str = "saturation.overlayLight";
const DARK: &str = "saturation.overlayDark";
const WINDOW_DARK: &str = "saturation.windowBackgroundDark";
const HUE: &str = "palette.hue";
const PALETTE_SATURATION: &str = "palette.saturation";
const BRIGHTNESS: &str = "palette.brightness";
const HARMONY: &str = "palette.harmony";
const MAX_MAC_PALETTE_BYTES: usize = 4096;
pub(super) const MAC_JSON: &str = "palette.macJSON";
/// Every linked palette member; all four rows exist or none do.
pub(super) const PALETTE_KEYS: [&str; 4] = [HUE, PALETTE_SATURATION, BRIGHTNESS, HARMONY];
pub(super) struct Plan {
    local: String,
    edits: Vec<(&'static str, Edit)>,
}
enum Edit {
    Number(f64),
    Text(String),
    Remove,
}
/// A stored linked palette, numbers as their binary64 values.
struct Palette {
    hue: f64,
    saturation: f64,
    brightness: f64,
    harmony: PaletteHarmony,
}
/// The stored appearance overrides of one Space, as the read model shows them.
pub(super) struct Stored {
    pub slider: Option<f64>,
    pub light: Option<f64>,
    pub dark: Option<f64>,
    pub window_dark: Option<f64>,
    /// Hue, saturation, brightness and harmony of a complete linked palette.
    pub palette: Option<(f64, f64, f64, PaletteHarmony)>,
}
/// Reads with the rules of the commands: a member in the wrong column and a
/// partial palette are `UnsupportedState`, never a default.
pub(super) fn stored(db: &Connection, local: &str) -> Result<Stored, Error> {
    let value = |key: &str| Ok::<_, Error>(read(db, local, key)?.map(number));
    Ok(Stored {
        slider: value(SLIDER)?,
        light: value(LIGHT)?,
        dark: value(DARK)?,
        window_dark: value(WINDOW_DARK)?,
        palette: palette(db, local)?.map(|p| (p.hue, p.saturation, p.brightness, p.harmony)),
    })
}
pub(super) fn number(n: RawNumber) -> f64 {
    match n {
        RawNumber::Integer(v) => v as f64,
        RawNumber::Binary32(b) => f32::from_bits(b) as f64,
        RawNumber::Binary64(b) => f64::from_bits(b),
    }
}
/// The local-only overrides of a Space in the groups that are taken whole: the
/// slider, the saturations, and last the palette.
const GROUPS: [&[&str]; 3] = [
    &[SLIDER],
    &[LIGHT, DARK, WINDOW_DARK],
    &[HUE, PALETTE_SATURATION, BRIGHTNESS, HARMONY, MAC_JSON],
];

fn copy_key(
    from: &Connection,
    source: &str,
    db: &Connection,
    target: &str,
    key: &str,
) -> Result<bool, Error> {
    let row: Option<(Option<String>, Option<RawNumberValue>)> = from
        .query_row(
            "SELECT text_value,raw_number FROM space_preferences WHERE space_id=? AND key=?",
            params![source, key],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((text, number)) = row else {
        return Ok(false);
    };
    db.execute(
        "INSERT INTO space_preferences(space_id,key,text_value,raw_number) VALUES(?,?,?,?)",
        params![target, key, text, number],
    )?;
    Ok(true)
}
/// Copies the overrides of a guest's Space, value by value as they are
/// stored, to where the target has none of the group. A theme that the target
/// has of its own replaced its palette, so with one it takes no other palette.
/// Answers whether something was copied.
pub(super) fn copy(
    from: &Connection,
    source: &str,
    db: &Connection,
    target: &str,
    own_theme: bool,
) -> Result<bool, Error> {
    let mut copied = false;
    for keys in GROUPS {
        let mut held = own_theme && keys.contains(&HUE);
        for key in keys {
            held |= db.query_row(
                "SELECT EXISTS(SELECT 1 FROM space_preferences WHERE space_id=? AND key=?)",
                params![target, key],
                |r| r.get::<_, bool>(0),
            )?;
        }
        if held {
            continue;
        }
        for key in keys {
            copied |= copy_key(from, source, db, target, key)?;
        }
    }
    Ok(copied)
}
/// Reads the linked palette. A partial set or a member in the wrong column is
/// never interpreted: it is `UnsupportedState` for every command that reads it.
fn palette(db: &Connection, local: &str) -> Result<Option<Palette>, Error> {
    let mut stmt = db.prepare(
        "SELECT key,text_value,raw_number FROM space_preferences WHERE space_id=? AND key IN (?,?,?,?)",
    )?;
    let rows = stmt
        .query_map(
            params![local, HUE, PALETTE_SATURATION, BRIGHTNESS, HARMONY],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, Option<RawNumberValue>>(2)?,
                ))
            },
        )?
        .collect::<Result<Vec<_>, _>>()?;
    if rows.is_empty() {
        return Ok(None);
    }
    if rows.len() != PALETTE_KEYS.len() {
        return Err(Error::UnsupportedState);
    }
    let (mut hue, mut saturation, mut brightness, mut harmony) = (None, None, None, None);
    for (key, text, raw) in rows {
        match (key.as_str(), text, raw) {
            (HARMONY, Some(text), None) => {
                harmony = Some(PaletteHarmony::parse(&text).ok_or(Error::UnsupportedState)?)
            }
            (HUE, None, Some(v)) => hue = Some(number(v.0)),
            (PALETTE_SATURATION, None, Some(v)) => saturation = Some(number(v.0)),
            (BRIGHTNESS, None, Some(v)) => brightness = Some(number(v.0)),
            _ => return Err(Error::UnsupportedState),
        }
    }
    match (hue, saturation, brightness, harmony) {
        (Some(hue), Some(saturation), Some(brightness), Some(harmony)) => Ok(Some(Palette {
            hue,
            saturation,
            brightness,
            harmony,
        })),
        _ => Err(Error::UnsupportedState),
    }
}
impl Store<'_, '_> {
    /// A revision from after import may reflect a deliberate palette change.
    /// Recover only untouched Spaces. Noncanonical imports retained the source
    /// map; otherwise the four fields reproduce a v3 entry exactly.
    pub(super) fn restore_imported_palettes(&mut self) -> Result<(), Error> {
        use phi_core::legacy_import::{BUILD_REVISION, SOURCE_DEFAULTS, plist};
        type SourceMap = std::collections::BTreeMap<String, Box<serde_json::value::RawValue>>;
        let ids = self.db.prepare(
            "SELECT s.local_id FROM spaces s JOIN space_preferences p ON p.space_id=s.local_id AND p.key='palette.hue'
             WHERE s.revision=? AND EXISTS (SELECT 1 FROM store_meta WHERE imported_manifest_digest IS NOT NULL)
             AND NOT EXISTS (SELECT 1 FROM space_preferences m WHERE m.space_id=s.local_id AND m.key=?)"
        )?.query_map(params![BUILD_REVISION, MAC_JSON], |row| row.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        if ids.is_empty() {
            return Ok(());
        }
        let raw: Option<Vec<u8>> = self.db.query_row(
            "SELECT raw_value FROM legacy_extensions WHERE source=? AND record_id=? AND field=''",
            params![SOURCE_DEFAULTS, b"spaceThemePalettes".as_slice()], |r| r.get(0)).optional()?;
        let map = if let Some(raw) = raw {
            let Ok(plist::Value::Data(data)) = plist::decode(&raw) else {
                return Ok(());
            };
            let Ok(map) = serde_json::from_slice::<SourceMap>(&data) else {
                return Ok(());
            };
            Some(map)
        } else {
            None
        };
        let mut recovered = Vec::new();
        for local in ids {
            let p = match palette(&self.db, &local) {
                Ok(Some(p)) => p,
                Ok(None) | Err(Error::UnsupportedState) => continue,
                Err(error) => return Err(error),
            };
            let json = if let Some(map) = &map {
                let Some(entry) = map.get(&local) else {
                    continue;
                };
                if entry.get().len() > MAX_MAC_PALETTE_BYTES {
                    continue;
                }
                entry.get().to_owned()
            } else {
                let count = match p.harmony {
                    PaletteHarmony::Single => 1,
                    PaletteHarmony::Analogous | PaletteHarmony::Complementary => 2,
                    PaletteHarmony::SplitComplementary => 3,
                };
                serde_json::json!({"version":3, "colorCount":count, "hue":p.hue, "brightness":p.brightness,
                                  "saturation":p.saturation,"harmony":p.harmony.as_str()}).to_string()
            };
            recovered.push((local, json));
        }
        if recovered.is_empty() {
            return Ok(());
        }
        self.commit_lifecycle_as(
            read::Families::of(&[read::Family::Spaces]),
            |db| {
                for (local, json) in &recovered {
                    db.execute(
                        "INSERT INTO space_preferences(space_id,key,text_value) VALUES(?,?,?)",
                        params![local, MAC_JSON, json],
                    )?;
                }
                Ok(())
            },
            |db| {
                for (local, json) in &recovered {
                    if mac_json(db, local)?.as_ref() != Some(json) {
                        return Err(Error::InvalidData);
                    }
                }
                Ok(())
            },
        )
    }
}
/// Whether the Space holds a (complete) linked palette; a partial set fails.
pub(super) fn has_palette(db: &Connection, local: &str) -> Result<bool, Error> {
    Ok(palette(db, local)?.is_some())
}
pub(super) fn mac_json(db: &Connection, local: &str) -> Result<Option<String>, Error> {
    Ok(db
        .query_row(
            "SELECT text_value FROM space_preferences WHERE space_id=? AND key=?",
            params![local, MAC_JSON],
            |r| r.get(0),
        )
        .optional()?)
}
fn read(db: &Connection, local: &str, key: &str) -> Result<Option<RawNumber>, Error> {
    let row: Option<(Option<String>, Option<RawNumberValue>)> = db
        .query_row(
            "SELECT text_value,raw_number FROM space_preferences WHERE space_id=? AND key=?",
            params![local, key],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    match row {
        None => Ok(None),
        Some((None, Some(v))) => Ok(Some(v.0)),
        _ => Err(Error::UnsupportedState),
    }
}
/// Normalizes like native `ThemePalette.init`; equal members are not rewritten,
/// so they keep their stored encoding.
fn palette_edits(p: &ThemePalette, stored: Option<&Palette>) -> Vec<(&'static str, Edit)> {
    let mut edits = vec![];
    for (key, value, current) in [
        (HUE, palette_hue(p.hue.get()), stored.map(|o| o.hue)),
        (
            PALETTE_SATURATION,
            palette_unit(p.saturation.get()),
            stored.map(|o| o.saturation),
        ),
        (
            BRIGHTNESS,
            palette_unit(p.brightness.get()),
            stored.map(|o| o.brightness),
        ),
    ] {
        if current != Some(value) {
            edits.push((key, Edit::Number(value)));
        }
    }
    if stored.map(|o| o.harmony) != Some(p.harmony) {
        edits.push((HARMONY, Edit::Text(p.harmony.as_str().into())));
    }
    edits
}
/// Native setPureThemeSliderValue/setOverlaySaturation redirect into an existing
/// palette and leave the slider and saturation keys untouched. Rust keeps the
/// stored harmony where native rebuilds it through colorCount.
fn redirect(value: &SpacePresentation, stored: &Palette) -> Vec<(&'static str, Edit)> {
    let (key, value, current) = match value {
        SpacePresentation::PureThemeSlider(v) => (
            BRIGHTNESS,
            palette_unit(1.0 - v.get() / 100.0),
            stored.brightness,
        ),
        SpacePresentation::OverlayLightSaturation(v)
        | SpacePresentation::OverlayDarkSaturation(v) => {
            // OverlaySaturationScale.sliderValue(forSaturation:) / 100.
            let clamped = v.get().clamp(0.1, 0.9);
            (
                PALETTE_SATURATION,
                palette_unit((clamped - 0.1) / (0.9 - 0.1) * 100.0 / 100.0),
                stored.saturation,
            )
        }
        SpacePresentation::ThemePalette(_) | SpacePresentation::MacPalette(_, _) => return vec![],
    };
    if current == value {
        vec![]
    } else {
        vec![(key, Edit::Number(value))]
    }
}
fn scalar_edits(
    db: &Connection,
    local: &str,
    value: &SpacePresentation,
) -> Result<Vec<(&'static str, Edit)>, Error> {
    let (keys, value): (&[&'static str], f64) = match value {
        SpacePresentation::PureThemeSlider(value) => {
            let value = value.get().clamp(0.0, 100.0);
            // Native min(max(x,0),100) writes positive zero for a new -0 input.
            (&[SLIDER], if value == 0.0 { 0.0 } else { value })
        }
        SpacePresentation::OverlayLightSaturation(value) => (&[LIGHT], value.get().clamp(0.1, 0.9)),
        SpacePresentation::OverlayDarkSaturation(value) => {
            (&[DARK, WINDOW_DARK], value.get().clamp(0.1, 0.9))
        }
        SpacePresentation::ThemePalette(_) | SpacePresentation::MacPalette(_, _) => {
            return Ok(vec![]);
        }
    };
    let mut edits = vec![];
    for key in keys {
        let old = read(db, local, key)?.map(number);
        // Equal values retain exact source representation; a deliberate edit
        // replaces NaN/infinity while unrelated legacy evidence stays intact.
        if old != Some(value) {
            edits.push((*key, Edit::Number(value)));
        }
    }
    Ok(edits)
}
pub(super) fn plan(
    db: &Connection,
    command: &SetSpacePresentation,
) -> Result<Result<Option<Planned>, Rejection>, Error> {
    let local = command.id.as_str();
    let Some(profile) = db
        .query_row(
            "SELECT profile_id FROM spaces WHERE local_id=?",
            [local],
            |r| r.get::<_, String>(0),
        )
        .optional()?
    else {
        return Ok(Err(Rejection::NotFound));
    };
    let profile = LocalProfileId::new(profile).map_err(|_| Error::InvalidData)?;
    if local == "incognito-space"
        || local.starts_with("space.incognito")
        || !writable_owner(db, &profile, &SpaceRef::Space(command.id.clone()))?
    {
        return Ok(Err(Rejection::UnavailableOwner));
    }
    let stored = palette(db, local)?;
    let mut edits = match (&command.value, &stored) {
        (SpacePresentation::ThemePalette(p) | SpacePresentation::MacPalette(p, _), stored) => {
            palette_edits(p, stored.as_ref())
        }
        (value, Some(stored)) => redirect(value, stored),
        (value, None) => scalar_edits(db, local, value)?,
    };
    let previous = mac_json(db, local)?;
    match &command.value {
        SpacePresentation::MacPalette(_, json) => {
            if json.len() > MAX_MAC_PALETTE_BYTES
                || !serde_json::from_str::<serde_json::Value>(json).is_ok_and(|v| v.is_object())
            {
                return Ok(Err(Rejection::InvalidState));
            }
            if previous.as_ref() != Some(json) {
                edits.push((MAC_JSON, Edit::Text(json.clone())));
            }
        }
        _ if previous.is_some()
            && (!edits.is_empty()
                || matches!(command.value, SpacePresentation::ThemePalette(_))) =>
        {
            edits.push((MAC_JSON, Edit::Remove));
        }
        _ => {}
    }
    if edits.is_empty() {
        return Ok(Ok(None));
    }
    Ok(Ok(Some(Planned {
        mutation: Mutation::SetSpacePresentation(Box::new(Plan {
            local: local.into(),
            edits,
        })),
        overwritten: None,
    })))
}
pub(super) fn apply(
    db: &Connection,
    plan: &Plan,
    revision: i64,
    after_row: impl Fn(usize) -> Result<(), Error>,
) -> Result<(), Error> {
    for (index, (key, edit)) in plan.edits.iter().enumerate() {
        match edit {
            Edit::Remove => db.execute("DELETE FROM space_preferences WHERE space_id=? AND key=?",params![plan.local,key])?,
            Edit::Number(value) => db.execute("INSERT INTO space_preferences(space_id,key,raw_number) VALUES(?,?,?) ON CONFLICT(space_id,key) DO UPDATE SET text_value=NULL,raw_number=excluded.raw_number",params![plan.local,key,RawNumberValue(RawNumber::Binary64(value.to_bits()))])?,
            Edit::Text(value) => db.execute("INSERT INTO space_preferences(space_id,key,text_value) VALUES(?,?,?) ON CONFLICT(space_id,key) DO UPDATE SET text_value=excluded.text_value,raw_number=NULL",params![plan.local,key,value])?,
        };
        after_row(index)?;
    }
    db.execute(
        "UPDATE spaces SET revision=? WHERE local_id=?",
        params![revision, plan.local],
    )?;
    Ok(())
}
