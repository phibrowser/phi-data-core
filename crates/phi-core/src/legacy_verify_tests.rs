use crate::legacy_import::{MAC_IMPORT_MAP, Target};

/// The verifier covers the declared contract: every property that the
/// mapping imports (a column or a derivation) is named by a check of the
/// verifier for its entity, so a property added to the mapping and
/// forgotten here fails by name. Properties that are not imported are
/// checked by nothing.
#[test]
fn the_verifier_names_every_imported_property_of_the_mapping() {
    let source = include_str!("legacy_verify.rs");
    let entities = [
        ("ProfileModel", "Body::MacProfile"),
        ("SpaceModel", "Body::MacSpace"),
        ("TabDataModel", "Body::MacTab"),
        ("SpaceURLRule", "Body::MacUrlRule"),
        ("BrowserDataSettingsModel", "Body::MacDataSettings"),
    ];
    let mut missing = Vec::new();
    for (entity, property, target) in MAC_IMPORT_MAP {
        if matches!(target, Target::NotImported(_)) {
            continue;
        }
        let Some((_, arm)) = entities.iter().find(|(e, _)| e == entity) else {
            // The account's defaults are checked by key in `preferences`.
            if !source.contains(&format!("\"{property}\"")) {
                missing.push(format!("{entity}.{property}"));
            }
            continue;
        };
        let start = source.rfind(&format!("{arm}(")).unwrap();
        let end = source[start + 1..]
            .find("Body::")
            .map_or(source.len(), |i| start + 1 + i);
        // The split members are checked by helpers that the arm calls.
        let section = if matches!(*property, "splitExtraPanes" | "splitPaneGuids") {
            source
        } else {
            &source[start..end]
        };
        if !section.contains(&format!("\"{property}\"")) {
            missing.push(format!("{entity}.{property}"));
        }
    }
    assert!(missing.is_empty(), "{missing:?}");
}
