//! Frozen cross-platform URL-rule normalization, not general URL parsing or IDNA.

#[path = "unicode_lower.rs"]
mod unicode_lower;

fn whitespace(c: char) -> bool {
    matches!(c, '\u{9}'..='\u{d}' | '\u{20}' | '\u{85}' | '\u{a0}' | '\u{1680}' | '\u{2000}'..='\u{200a}' | '\u{2028}' | '\u{2029}' | '\u{202f}' | '\u{205f}' | '\u{3000}')
}

pub fn host(raw: &str) -> String {
    let trimmed = raw
        .trim_start_matches(whitespace)
        .trim_end_matches(|c| whitespace(c) || c == '.');
    let mut out = String::new();
    for c in trimmed.chars() {
        match unicode_lower::LOWER.binary_search_by_key(&(c as u32), |(cp, _)| *cp) {
            Ok(i) => out.push_str(unicode_lower::LOWER[i].1),
            Err(_) => out.push(c),
        }
    }
    out
}

fn percent_decode(input: &str) -> Option<String> {
    let mut out = Vec::with_capacity(input.len());
    let mut bytes = input.bytes();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            let high = char::from(bytes.next()?).to_digit(16)?;
            let low = char::from(bytes.next()?).to_digit(16)?;
            out.push((high * 16 + low) as u8);
        } else {
            out.push(b);
        }
    }
    String::from_utf8(out).ok()
}

pub fn path_prefix(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim_matches(whitespace);
    if trimmed.is_empty() {
        return None;
    }
    let path = if trimmed.starts_with('/') {
        trimmed.to_owned()
    } else {
        format!("/{trimmed}")
    };
    let decoded = percent_decode(&path).unwrap_or(path);
    let mut out = String::new();
    const HEX: &[u8] = b"0123456789ABCDEF";
    for b in decoded.bytes() {
        if b.is_ascii_alphanumeric() || b"!$&'()*+,-./:=@_~".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(b >> 4)]));
            out.push(char::from(HEX[usize::from(b & 15)]));
        }
    }
    while out.len() > 1 && out.ends_with('/') {
        out.pop();
    }
    Some(out)
}
