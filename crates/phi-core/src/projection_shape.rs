use super::Kind;
use crate::wire::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ScalarKind {
    String,
    Bool,
    Int,
}
impl ScalarKind {
    fn of(value: &Scalar) -> Self {
        match value {
            Scalar::String(_) => Self::String,
            Scalar::Bool(_) => Self::Bool,
            Scalar::Int(_) => Self::Int,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ScalarMismatch {
    pub kind: Kind,
    pub field: &'static str,
    pub expected: ScalarKind,
    pub actual: ScalarKind,
}

/// Check the documented scalar case of known structured fields, before using
/// protobuf default getters as business data. Absence and unknown bytes are
/// retained unchanged. Settings are a heterogeneous bag; their allowlist and
/// adoption policy must validate each applicable key separately. This is not
/// identity, rank/URL, future-format or materialization admission.
pub fn validate_known_scalars(entity: &PhiEntity) -> Result<(), ScalarMismatch> {
    fn field(
        kind: Kind,
        name: &'static str,
        value: &Option<SettingValue>,
        expected: ScalarKind,
    ) -> Result<(), ScalarMismatch> {
        if let Some(value) = value.as_ref().and_then(|v| v.value.as_ref()) {
            let actual = ScalarKind::of(value);
            if actual != expected {
                return Err(ScalarMismatch {
                    kind,
                    field: name,
                    expected,
                    actual,
                });
            }
        }
        Ok(())
    }
    macro_rules! fields {
        ($kind:ident, $entity:ident, $scalar:ident; $($field:ident),+) => {
            $(field(Kind::$kind, stringify!($field), &$entity.$field, ScalarKind::$scalar)?;)+
        }
    }
    match &entity.kind {
        Some(EntityKind::Space(e)) => {
            fields!(Space, e, String; name, icon_name, color_hex, rank, profile_uuid, theme_id);
            fields!(Space, e, Int; overlay_opacity_light, overlay_opacity_dark);
        }
        Some(EntityKind::Bookmark(e)) => {
            fields!(Bookmark, e, String; space_uuid, parent_uuid, rank, title, url, secondary_url, secondary_title, split_extra_panes, split_layout);
        }
        Some(EntityKind::PinTab(e)) => {
            fields!(Pin, e, String; rank, title, url, split_partner_uuid, split_pane_uuids, split_layout);
        }
        Some(EntityKind::UrlRule(e)) => {
            fields!(Rule, e, String; host, path_prefix, target_space_uuid, rank);
            fields!(Rule, e, Bool; ask);
        }
        Some(EntityKind::Profile(e)) => {
            fields!(Profile, e, String; name);
        }
        Some(EntityKind::Setting(_)) | None => {}
    }
    Ok(())
}
