//! Wire values of the wider splits (Mac `461fd42d`): the member list of a Pin
//! split of three or four panes, the panes after the second of a split
//! bookmark, and the split orientation. Pure coders; whether a value is
//! published, landed or kept is decided by the Pin and Bookmark owners.
//!
//! The Mac writes both lists with Foundation's `JSONEncoder` (sorted keys,
//! slashes not escaped, no whitespace) and reads them with `JSONDecoder`;
//! [`json`] reproduces exactly the behaviour the reference
//! `wide_split_wire.json` records, including Foundation's acceptance of a
//! trailing comma and its first-wins duplicate keys. Absent, `""` and text that
//! does not decode all read as no list, as on the Mac.
use crate::{
    pin_identity, url_input,
    wire::{BookmarkEntity, PinTabEntity, SettingValue, value},
};

/// One pane after the second of a split bookmark, in the wire's spelling.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExtraPane {
    pub url: String,
    /// `None` and an empty title are both written as no title.
    pub title: Option<String>,
}

/// `split_layout` for a local layout: `""` for the default side by side (no
/// value, `""` or `"vertical"`), any other value verbatim.
pub fn wire_layout(local: Option<&str>) -> &str {
    match local {
        None | Some("" | "vertical") => "",
        Some(other) => other,
    }
}
/// The local layout of a wire `split_layout`: `None` for `""`.
pub fn local_layout(wire: &str) -> Option<&str> {
    (!wire.is_empty()).then_some(wire)
}

/// `split_pane_uuids` for member lineages that are already normalized
/// (`local_lineage_key`), in pane order; `""` for none.
pub fn encode_pane_lineages(lineages: &[String]) -> String {
    if lineages.is_empty() {
        return String::new();
    }
    let mut out = String::from("[");
    for (index, lineage) in lineages.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        json::string(&mut out, lineage);
    }
    out.push(']');
    out
}
/// The normalized member lineages a `split_pane_uuids` field names, in pane
/// order; empty for absent, `""` or text that is not a JSON array of strings.
/// Nothing is checked beyond that: count, duplicates and the Pin's own lineage
/// are the landing owner's decision, as on the Mac.
pub fn pane_lineages(field: &Option<SettingValue>) -> Vec<String> {
    let text = value(field).str();
    if text.is_empty() {
        return Vec::new();
    }
    let Some(json::Value::Array(items)) = json::parse(text) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let json::Value::String(lineage) = item else {
            return Vec::new();
        };
        out.push(pin_identity::local_lineage_key(&lineage));
    }
    out
}
/// The normalized lineages of the split a Pin entity belongs to, in pane order:
/// its member list, else for a pair the smaller lineage first; empty for a Pin
/// in no split.
pub fn split_members(pin: &PinTabEntity) -> Vec<String> {
    let panes = pane_lineages(&pin.split_pane_uuids);
    if !panes.is_empty() {
        return panes;
    }
    let partner = pin_identity::local_lineage_key(value(&pin.split_partner_uuid).str());
    if partner.is_empty() {
        return Vec::new();
    }
    let own = pin_identity::local_lineage_key(&pin.pin_uuid);
    // Swift's `own < partner` compares the canonical (NFC) scalars; canonically
    // equal strings are not less, so they take the second order.
    use unicode_normalization::UnicodeNormalization;
    if own.nfc().cmp(partner.nfc()).is_lt() {
        vec![own, partner]
    } else {
        vec![partner, own]
    }
}
/// Whether the Pin of lineage `own` is the anchor of a pair with `partner`:
/// the first of the two in `split_members`' order (the smaller lineage in the
/// native lookup form), the half whose layout decides the pair's on receipt
/// (`layout_anchor`). M5 slice S6j5.
pub fn anchors_pair(own: &str, partner: &str) -> bool {
    use unicode_normalization::UnicodeNormalization;
    let own = pin_identity::local_lineage_key(own);
    let partner = pin_identity::local_lineage_key(partner);
    own.nfc().cmp(partner.nfc()).is_lt()
}
/// The partner lineage a Pin entity states for a pair: its `split_partner_uuid`,
/// else the other member of a member list of exactly two that names the Pin
/// itself (the form the Mac at `461fd42d` republishes for the two survivors of
/// a unit of three; the coordinator's decision of 2026-11-22 lands it as a
/// pair); `""` otherwise. Normalized with `local_lineage_key`.
pub fn effective_partner(pin: &PinTabEntity) -> String {
    let partner = pin_identity::local_lineage_key(value(&pin.split_partner_uuid).str());
    if !partner.is_empty() {
        return partner;
    }
    let own = pin_identity::local_lineage_key(&pin.pin_uuid);
    match pane_lineages(&pin.split_pane_uuids).as_slice() {
        [a, b] if a != b && a == &own => b.clone(),
        [a, b] if a != b && b == &own => a.clone(),
        _ => String::new(),
    }
}
/// The member lineages of a split of three or four panes that a Pin entity
/// states, when the list is such a split: three or four distinct members, the
/// Pin's own included, and no partner. Empty otherwise.
pub fn unit_members(pin: &PinTabEntity) -> Vec<String> {
    if !value(&pin.split_partner_uuid).str().is_empty() {
        return Vec::new();
    }
    let panes = pane_lineages(&pin.split_pane_uuids);
    let own = pin_identity::local_lineage_key(&pin.pin_uuid);
    let distinct: std::collections::BTreeSet<_> = panes.iter().collect();
    if (3..=4).contains(&panes.len()) && distinct.len() == panes.len() && panes.contains(&own) {
        panes
    } else {
        Vec::new()
    }
}

/// The member whose `split_layout` decides the whole split's orientation on
/// receipt: the first member in pane order, or a pair's smaller lineage.
pub fn layout_anchor(pin: &PinTabEntity) -> Option<String> {
    split_members(pin).into_iter().next()
}

/// `split_extra_panes` for panes in pane order; `""` for none.
pub fn encode_extra_panes(panes: &[ExtraPane]) -> String {
    if panes.is_empty() {
        return String::new();
    }
    let mut out = String::from("[");
    for (index, pane) in panes.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        out.push('{');
        if let Some(title) = pane.title.as_deref().filter(|t| !t.is_empty()) {
            out.push_str("\"title\":");
            json::string(&mut out, title);
            out.push(',');
        }
        out.push_str("\"url\":");
        json::string(&mut out, &pane.url);
        out.push('}');
    }
    out.push(']');
    out
}
/// The panes a `split_extra_panes` field carries; empty for absent, `""` or
/// text that does not decode. Unknown keys are ignored; an empty or null title
/// reads as none.
pub fn extra_panes(field: &Option<SettingValue>) -> Vec<ExtraPane> {
    let text = value(field).str();
    if text.is_empty() {
        return Vec::new();
    }
    let Some(json::Value::Array(items)) = json::parse(text) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let json::Value::Object(members) = item else {
            return Vec::new();
        };
        let mut url = None;
        let mut title = None;
        for (key, member) in members {
            match (key.as_str(), member) {
                ("url", json::Value::String(text)) => url = Some(text),
                ("url", _) => return Vec::new(),
                ("title", json::Value::String(text)) => title = Some(text),
                ("title", json::Value::Null) => {}
                ("title", _) => return Vec::new(),
                _ => {}
            }
        }
        let Some(url) = url else {
            return Vec::new();
        };
        out.push(ExtraPane {
            url,
            title: title.filter(|t| !t.is_empty()),
        });
    }
    out
}
/// The Mac refuses a bookmark (not a folder) whose extra pane URL does not form
/// a `URL` (`BookmarkKind.refuses`, `.invalidURL`), because its landing would
/// fail the whole batch.
pub fn refuses_extra_panes(bookmark: &BookmarkEntity) -> bool {
    !bookmark.is_folder
        && extra_panes(&bookmark.split_extra_panes)
            .iter()
            .any(|pane| !url_input::accepts_legacy_wire(&pane.url))
}

/// The subset of Foundation's JSON coders that the two lists use.
pub(crate) mod json {
    pub enum Value {
        String(String),
        Array(Vec<Value>),
        /// Members in text order; a repeated key keeps its first value.
        Object(Vec<(String, Value)>),
        Null,
        Other,
    }

    /// Foundation's `JSONEncoder` string form: `"` and `\` escaped, the short
    /// escapes for backspace, form feed, newline, carriage return and tab,
    /// every other control character as `\u00xx` in lower case, and everything
    /// else (slashes, DEL, U+2028) written as it is.
    pub fn string(out: &mut String, text: &str) {
        out.push('"');
        for c in text.chars() {
            match c {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '\u{8}' => out.push_str("\\b"),
                '\u{c}' => out.push_str("\\f"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
                c => out.push(c),
            }
        }
        out.push('"');
    }

    pub fn parse(text: &str) -> Option<Value> {
        let mut parser = Parser {
            bytes: text.as_bytes(),
            pos: 0,
            depth: 0,
        };
        parser.space();
        let value = parser.value()?;
        parser.space();
        (parser.pos == parser.bytes.len()).then_some(value)
    }

    struct Parser<'a> {
        bytes: &'a [u8],
        pos: usize,
        depth: usize,
    }
    impl Parser<'_> {
        fn peek(&self) -> Option<u8> {
            self.bytes.get(self.pos).copied()
        }
        fn space(&mut self) {
            while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
                self.pos += 1;
            }
        }
        fn eat(&mut self, byte: u8) -> bool {
            if self.peek() == Some(byte) {
                self.pos += 1;
                true
            } else {
                false
            }
        }
        fn value(&mut self) -> Option<Value> {
            match self.peek()? {
                b'"' => self.string().map(Value::String),
                b'[' => self.nested(|p| p.array()),
                b'{' => self.nested(|p| p.object()),
                b'n' => self.literal(b"null").then_some(Value::Null),
                b't' => self.literal(b"true").then_some(Value::Other),
                b'f' => self.literal(b"false").then_some(Value::Other),
                b'-' | b'0'..=b'9' => self.number().then_some(Value::Other),
                _ => None,
            }
        }
        fn nested(&mut self, parse: impl FnOnce(&mut Self) -> Option<Value>) -> Option<Value> {
            // Foundation bounds nesting at 512; the lists here never nest.
            if self.depth >= 512 {
                return None;
            }
            self.depth += 1;
            let value = parse(self);
            self.depth -= 1;
            value
        }
        fn literal(&mut self, word: &[u8]) -> bool {
            if self.bytes[self.pos..].starts_with(word) {
                self.pos += word.len();
                true
            } else {
                false
            }
        }
        fn number(&mut self) -> bool {
            let start = self.pos;
            self.eat(b'-');
            let digits = |p: &mut Self| {
                let from = p.pos;
                while matches!(p.peek(), Some(b'0'..=b'9')) {
                    p.pos += 1;
                }
                p.pos > from
            };
            if !digits(self) {
                return false;
            }
            if self.eat(b'.') && !digits(self) {
                return false;
            }
            if matches!(self.peek(), Some(b'e' | b'E')) {
                self.pos += 1;
                if !self.eat(b'+') {
                    self.eat(b'-');
                }
                if !digits(self) {
                    return false;
                }
            }
            self.pos > start
        }
        /// A list whose last element may be followed by a comma, as Foundation
        /// accepts; an empty list is `[]` with optional space only.
        fn list(
            &mut self,
            close: u8,
            mut element: impl FnMut(&mut Self) -> Option<()>,
        ) -> Option<()> {
            self.pos += 1;
            self.space();
            if self.eat(close) {
                return Some(());
            }
            loop {
                element(self)?;
                self.space();
                if self.eat(close) {
                    return Some(());
                }
                if !self.eat(b',') {
                    return None;
                }
                self.space();
                if self.eat(close) {
                    return Some(());
                }
            }
        }
        fn array(&mut self) -> Option<Value> {
            let mut items = Vec::new();
            self.list(b']', |p| {
                items.push(p.value()?);
                Some(())
            })?;
            Some(Value::Array(items))
        }
        fn object(&mut self) -> Option<Value> {
            let mut members: Vec<(String, Value)> = Vec::new();
            self.list(b'}', |p| {
                if p.peek() != Some(b'"') {
                    return None;
                }
                let key = p.string()?;
                p.space();
                if !p.eat(b':') {
                    return None;
                }
                p.space();
                let value = p.value()?;
                if !members.iter().any(|(k, _)| *k == key) {
                    members.push((key, value));
                }
                Some(())
            })?;
            Some(Value::Object(members))
        }
        fn hex4(&mut self) -> Option<u32> {
            let digits = self.bytes.get(self.pos..self.pos + 4)?;
            let text = std::str::from_utf8(digits).ok()?;
            let value = u32::from_str_radix(text, 16).ok()?;
            if !text.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            self.pos += 4;
            Some(value)
        }
        fn string(&mut self) -> Option<String> {
            self.pos += 1;
            let mut out = Vec::new();
            loop {
                let byte = self.peek()?;
                self.pos += 1;
                match byte {
                    b'"' => return String::from_utf8(out).ok(),
                    b'\\' => {
                        let escape = self.peek()?;
                        self.pos += 1;
                        let c = match escape {
                            b'"' => '"',
                            b'\\' => '\\',
                            b'/' => '/',
                            b'b' => '\u{8}',
                            b'f' => '\u{c}',
                            b'n' => '\n',
                            b'r' => '\r',
                            b't' => '\t',
                            b'u' => {
                                let high = self.hex4()?;
                                let scalar = if (0xd800..0xdc00).contains(&high) {
                                    if !(self.eat(b'\\') && self.eat(b'u')) {
                                        return None;
                                    }
                                    let low = self.hex4()?;
                                    if !(0xdc00..0xe000).contains(&low) {
                                        return None;
                                    }
                                    0x10000 + ((high - 0xd800) << 10) + (low - 0xdc00)
                                } else {
                                    high
                                };
                                char::from_u32(scalar)?
                            }
                            _ => return None,
                        };
                        let mut buffer = [0; 4];
                        out.extend_from_slice(c.encode_utf8(&mut buffer).as_bytes());
                    }
                    0..=0x1f => return None,
                    other => out.push(other),
                }
            }
        }
    }
}
