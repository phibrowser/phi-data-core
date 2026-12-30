//! Shared Phi data semantics. Platform effects belong outside this crate.
#![forbid(unsafe_code)]

pub mod bookmarks;
pub mod clock;
pub mod commands;
pub mod ids;
pub mod keys;
pub mod legacy_agent_profiles;
pub mod legacy_export;
pub mod legacy_import;
pub mod legacy_metadata;
pub mod legacy_normalize;
pub mod legacy_shown;
pub mod legacy_stamp;
pub mod legacy_sync;
pub mod legacy_verify;
pub mod local_intent;
pub mod merge;
pub mod metadata_intent;
pub mod normalize;
pub mod numeric;
pub mod pairing;
pub mod pin_identity;
pub mod pins;
pub mod projection;
pub mod rank;
pub mod row_icons;
pub mod rules;
pub mod settings;
pub mod split_wire;
pub mod sync;
pub mod text;
pub mod timestamp;
pub mod url_input;
pub mod wire;
