//! Compatibility for Mac bookmark user text, separate from exact persisted URLs.
//!
//! This is a string conversion, not navigation/security validation. In particular,
//! legacy input accepts arbitrary schemes and does not validate IP addresses.

/// Reproduce the pinned Mac bookmark input boundary. Existing stored/wire URLs
/// must not be passed through this function: they are already serialized values.
pub fn legacy_mac_input(raw: Option<&str>) -> Option<String> {
    let raw = raw?.trim_matches(foundation_whitespace);
    if raw.is_empty() {
        return None;
    }
    if let Some((value, true)) = parse(raw) {
        return Some(value);
    }
    parse(&format!("https://{raw}")).map(|(value, _)| value)
}

/// Admission for a new already-serialized value: accept only a nonempty URL
/// whose component spelling needs no conversion. Existing/imported bytes have
/// a separate retention contract and must not be filtered by this predicate.
pub fn is_serialized(raw: &str) -> bool {
    !raw.is_empty() && parse(raw).is_some_and(|(value, _)| value == raw)
}

/// Native Bookmark refusal tests URL(string:) directly, without input trimming,
/// an HTTPS fallback, or a requirement to preserve serialized spelling. Retain
/// original wire bytes even when Foundation would percent-encode presentation.
pub(crate) fn accepts_legacy_wire(raw: &str) -> bool {
    !raw.is_empty() && parse(raw).is_some()
}

fn foundation_whitespace(c: char) -> bool {
    matches!(c, '\u{9}'..='\u{d}' | '\u{20}' | '\u{85}' | '\u{a0}' | '\u{1680}'
        | '\u{2000}'..='\u{200b}' | '\u{2028}' | '\u{2029}' | '\u{202f}'
        | '\u{205f}' | '\u{3000}')
}

#[derive(Clone, Copy)]
enum Component {
    Name,
    Literal,
    Zone,
    Path,
    FirstPath,
    Query,
}

fn allowed(byte: u8, component: Component) -> bool {
    if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
        return true;
    }
    if !matches!(component, Component::Zone) && b"!$&'()*+,;=".contains(&byte) {
        return true;
    }
    match component {
        Component::Name | Component::Zone => false,
        Component::Literal => byte == b':',
        Component::Path => b":@/".contains(&byte),
        Component::FirstPath => b"@/".contains(&byte),
        Component::Query => b":@/?".contains(&byte),
    }
}

fn valid(value: &str, component: Component, escapes: bool) -> bool {
    let mut bytes = value.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' && escapes {
            if !(bytes.next().is_some_and(|b| b.is_ascii_hexdigit())
                && bytes.next().is_some_and(|b| b.is_ascii_hexdigit()))
            {
                return false;
            }
        } else if !allowed(byte, component) {
            return false;
        }
    }
    true
}

fn encode(value: &str, component: Component) -> String {
    let mut out = String::with_capacity(value.len());
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for byte in value.bytes() {
        if allowed(byte, component) {
            out.push(char::from(byte));
        } else {
            out.push('%');
            out.push(char::from(HEX[usize::from(byte >> 4)]));
            out.push(char::from(HEX[usize::from(byte & 15)]));
        }
    }
    out
}

fn encoded(value: &str, component: Component) -> String {
    if valid(value, component, true) {
        value.to_owned()
    } else {
        // Foundation encodes the whole invalid component, including existing %HH.
        encode(value, component)
    }
}

fn literal(value: &str) -> Option<String> {
    let inner = value.strip_prefix('[')?.strip_suffix(']')?;
    if let Some((address, zone)) = inner.split_once('%') {
        if !valid(address, Component::Literal, false) {
            return None;
        }
        if let Some(zone) = zone.strip_prefix("25")
            && valid(zone, Component::Zone, true)
        {
            return Some(value.to_owned());
        }
        Some(format!("[{address}%25{}]", encode(zone, Component::Zone)))
    } else {
        valid(inner, Component::Literal, false).then(|| value.to_owned())
    }
}

fn host(value: &str, scheme: Option<&str>, ip: bool) -> Option<String> {
    if ip {
        return literal(value);
    }
    if valid(value, Component::Name, true) {
        return Some(value.to_owned());
    }
    let percent_host = scheme.is_some_and(|scheme| {
        [
            "tel",
            "telemergencycall",
            "telprompt",
            "callto",
            "facetime",
            "facetime-prompt",
            "facetime-audio",
            "facetime-audio-prompt",
            "imap",
            "pop",
            "addressbook",
            "contact",
            "phasset",
            "http+unix",
            "https+unix",
            "ws+unix",
            "wss+unix",
        ]
        .iter()
        .any(|s| scheme.eq_ignore_ascii_case(s))
    });
    if percent_host {
        return Some(encode(value, Component::Name));
    }
    if value.len() > 2048 {
        return None;
    }
    // ICU checks DNS label lengths during conversion. ASCII names never enter
    // this branch and retain the legacy permissive spelling.
    let ascii = idna::uts46::Uts46::new()
        .to_ascii(
            value.as_bytes(),
            idna::AsciiDenyList::EMPTY,
            idna::uts46::Hyphens::Check,
            idna::uts46::DnsLength::VerifyAllowRootDot,
        )
        .ok()?;
    // ICU's <=256-byte ASCII fast path emits complete ASCII labels before
    // mapping the rest. If that entire remainder disappears, ICU reports an
    // empty name. With a longer input (or an earlier Unicode/Punycode label),
    // ICU maps the whole suffix and allows the resulting trailing root dot.
    // This observable compatibility quirk is frozen by the independent oracle.
    let prefix_len = icu_ascii_prefix_len(value);
    if prefix_len > 0 && ascii.eq_ignore_ascii_case(&value[..prefix_len]) {
        return None;
    }
    valid(&ascii, Component::Name, true).then(|| ascii.into_owned())
}

fn icu_ascii_prefix_len(value: &str) -> usize {
    if value.len() > 256 {
        return 0;
    }
    let bytes = value.as_bytes();
    let mut start = 0;
    for (index, &byte) in bytes.iter().enumerate() {
        if !byte.is_ascii() || (index == start + 3 && byte == b'-' && bytes[index - 1] == b'-') {
            return start;
        }
        if byte == b'.' {
            start = index + 1;
        }
    }
    // A fully ASCII input had no mapping remainder and cannot disappear.
    0
}

fn parse(raw: &str) -> Option<(String, bool)> {
    // All delimiters are ASCII, so slices at their byte positions are UTF-8 safe.
    let mut scheme = None;
    let mut rest = raw;
    for (i, byte) in raw.bytes().enumerate() {
        if byte == b':' {
            let candidate = &raw[..i];
            if !candidate.is_empty()
                && (!candidate
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphabetic)
                    || !candidate
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b)))
            {
                return None;
            }
            scheme = Some(candidate);
            rest = &raw[i + 1..];
            break;
        }
        if b"/?#[]@".contains(&byte) {
            break;
        }
    }
    let mut prefix = scheme.map_or_else(String::new, |s| format!("{s}:"));
    let mut port = None;
    if let Some(authority_and_path) = rest.strip_prefix("//") {
        let end = authority_and_path
            .find(['/', '?', '#'])
            .unwrap_or(authority_and_path.len());
        let mut authority = &authority_and_path[..end];
        rest = &authority_and_path[end..];
        prefix.push_str("//");
        if let Some((user_info, host_port)) = authority.rsplit_once('@') {
            authority = host_port;
            if let Some((user, password)) = user_info.split_once(':') {
                prefix.push_str(&encoded(user, Component::Literal));
                prefix.push(':');
                prefix.push_str(&encoded(password, Component::Literal));
            } else {
                prefix.push_str(&encoded(user_info, Component::Literal));
            }
            prefix.push('@');
        }
        let ip_end = authority
            .starts_with('[')
            .then(|| authority.find(']'))
            .flatten();
        let host_part;
        if let Some(end) = ip_end {
            host_part = &authority[..=end];
            if end + 1 < authority.len() {
                port = Some(authority[end + 1..].strip_prefix(':')?);
            }
        } else if let Some((name, digits)) = authority.split_once(':') {
            host_part = name;
            port = Some(digits);
        } else {
            host_part = authority;
        }
        if port.is_some_and(|p| !p.bytes().all(|b| b.is_ascii_digit()))
            && !scheme.is_some_and(|s| s.eq_ignore_ascii_case("addressbook"))
        {
            return None;
        }
        prefix.push_str(&host(host_part, scheme, ip_end.is_some())?);
        // Keep the spelling until we know whether another component forces a rebuild.
        if let Some(port) = port {
            prefix.push(':');
            prefix.push_str(port);
        }
    }
    let (path_query, fragment) = rest
        .split_once('#')
        .map_or((rest, None), |(a, b)| (a, Some(b)));
    let (path, query) = path_query
        .split_once('?')
        .map_or((path_query, None), |(a, b)| (a, Some(b)));
    let rebuilt_path = if valid(path, Component::Path, true) {
        path.to_owned()
    } else {
        let first_end = path.find('/').unwrap_or(path.len());
        encode(&path[..first_end], Component::FirstPath)
            + &encode(&path[first_end..], Component::Path)
    };
    let rebuilt_query = query.map(|q| encoded(q, Component::Query));
    let rebuilt_fragment = fragment.map(|f| encoded(f, Component::Query));
    let mut out = prefix;
    out.push_str(&rebuilt_path);
    if let Some(query) = &rebuilt_query {
        out.push('?');
        out.push_str(query);
    }
    if let Some(fragment) = &rebuilt_fragment {
        out.push('#');
        out.push_str(fragment);
    }
    if out != raw
        && let Some(port) = port
    {
        // Foundation rebuilds through Int: empty/overflowing ports disappear,
        // and leading zeros disappear only when some component was encoded.
        let old = format!(":{port}");
        let replacement = port
            .parse::<i64>()
            .ok()
            .map_or_else(String::new, |p| format!(":{p}"));
        let prefix_end = out.len()
            - rebuilt_path.len()
            - rebuilt_query.as_ref().map_or(0, |q| q.len() + 1)
            - rebuilt_fragment.as_ref().map_or(0, |f| f.len() + 1);
        let start = prefix_end - old.len();
        out.replace_range(start..prefix_end, &replacement);
    }
    Some((out, scheme.is_some()))
}
