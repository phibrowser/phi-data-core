//! Comparison-only indexes and deterministic staging accounting. Never replace
//! original strings with these canonical keys in output rows or evidence.
use super::{ScopeError, VariantSignature};
use unicode_normalization::UnicodeNormalization;

#[derive(Eq, PartialEq, Ord, PartialOrd)]
pub(super) struct Key {
    lineage: String,
    title: String,
    url: String,
    partner: Option<String>,
    partner_content: Option<(String, String)>,
    layout: Option<String>,
    panes: Vec<String>,
    wire_class: Vec<u8>,
}
impl Key {
    pub(super) fn new(lineage: &str, s: &VariantSignature) -> Self {
        Self {
            lineage: lineage.nfc().collect(),
            title: s.content.title.nfc().collect(),
            url: s.content.url.clone(),
            partner: s.partner_lineage.as_ref().map(|v| v.nfc().collect()),
            partner_content: s
                .partner_content
                .as_ref()
                .map(|v| (v.title.nfc().collect(), v.url.clone())),
            layout: s.layout.as_ref().map(|v| v.nfc().collect()),
            panes: s.pane_lineages.iter().map(|v| v.nfc().collect()).collect(),
            wire_class: s.wire_class.clone(),
        }
    }
    pub(super) fn bytes(&self) -> Result<usize, ScopeError> {
        total([
            self.lineage.len(),
            self.title.len(),
            self.url.len(),
            self.partner.as_ref().map_or(0, String::len),
            self.partner_content.as_ref().map_or(0, |v| v.0.len()),
            self.partner_content.as_ref().map_or(0, |v| v.1.len()),
            self.layout.as_ref().map_or(0, String::len),
            self.wire_class.len(),
        ])
        .and_then(|n| total(std::iter::once(n).chain(self.panes.iter().map(String::len))))
    }
}
pub(super) fn total(values: impl IntoIterator<Item = usize>) -> Result<usize, ScopeError> {
    values
        .into_iter()
        .try_fold(0usize, |n, v| n.checked_add(v).ok_or(ScopeError::Exhausted))
}
pub(super) fn spend(remaining: &mut usize, cost: usize) -> Result<(), ScopeError> {
    *remaining = remaining.checked_sub(cost).ok_or(ScopeError::Exhausted)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pins::scope::ContentSignature;
    use serde_json::Value;
    fn signature(v: &Value) -> VariantSignature {
        VariantSignature {
            content: ContentSignature {
                title: v["title"].as_str().unwrap().into(),
                url: v["url"].as_str().unwrap().into(),
            },
            partner_lineage: v["partner"].as_str().map(str::to_owned),
            partner_content: v["partnerTitle"].as_str().map(|title| ContentSignature {
                title: title.into(),
                url: v["partnerUrl"].as_str().unwrap().into(),
            }),
            layout: v["layout"].as_str().map(str::to_owned),
            pane_lineages: vec![],
            wire_class: Vec::new(),
        }
    }
    #[test]
    fn scope_index_matches_frozen_native_signature_and_lineage_comparisons() {
        let f: Value =
            serde_json::from_str(include_str!("../tests/fixtures/pin_scope_signature.json"))
                .unwrap();
        let cases = f["signatures"].as_array().unwrap();
        assert_eq!(cases.len(), 2025);
        for case in cases {
            assert_eq!(
                Key::new("seed", &signature(&case["a"]))
                    == Key::new("seed", &signature(&case["b"])),
                case["equal"].as_bool().unwrap()
            );
        }
        let s = signature(&cases[0]["a"]);
        let strings = f["strings"].as_array().unwrap();
        assert_eq!(strings.len(), 400);
        for case in strings {
            assert_eq!(
                Key::new(case["a"].as_str().unwrap(), &s)
                    == Key::new(case["b"].as_str().unwrap(), &s),
                case["equal"].as_bool().unwrap()
            );
        }
    }
}
