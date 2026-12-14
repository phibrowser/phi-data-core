//! Bounded transport observations. Parsing a Date or Retry-After is not proof
//! that a request succeeded or that an uncertain write was rolled back.
use crate::{
    clock,
    keys::{http as request, reset::valid_device_id},
    wire::updates,
};
use std::time::UNIX_EPOCH;

pub const MAX_HEADER_BYTES: usize = 32 * 1024;
pub const MAX_HEADER_FIELDS: usize = 128;
pub type Header<'a> = (&'a str, &'a str);

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ReceivedAt {
    pub wall_ms: i64,
    pub monotonic_ms: u64,
}
/// `POST /chromium-sync/phi/command/?client_id={device}`: one command of the
/// sync protocol, a GetUpdates or a Commit, as the serialized message that
/// the Store built. `None` for a device ID that the service refuses as
/// malformed.
///
/// Reviewed against the Mac client `094e85c` (`PhiSyncProtocolClient.send`):
/// the literal path segment `phi` selects the namespace, the account comes
/// from the token, `client_id` is this device's key ID, and the body and the
/// answer are raw protobuf. A valid device ID has no character that a query
/// escapes, so the query is the one that the client's `URLQueryItem` builds.
pub fn command(device: &str, body: &[u8]) -> Option<request::Request> {
    valid_device_id(device).then(|| request::Request {
        method: request::Method::Post,
        path: format!("{}?client_id={device}", updates::COMMAND_PATH),
        body: Some(request::Body::Octets(body.to_vec())),
    })
}

/// The path and query that open the invalidation stream: `path`, the
/// Store's stream path, with this device's key ID as `client_id`. `None` for
/// a device ID that the service refuses as malformed.
///
/// Reviewed against the Mac client `094e85c`
/// (`PhiSyncInvalidationHTTPStream.run`, recorded in
/// `compatibility/sync-stream-request.json`): a `GET` of `/sync/invalidations`
/// on the sync host with `client_id` as the one query item, which a valid
/// device ID leaves unescaped.
pub fn invalidation_stream(path: &str, device: &str) -> Option<String> {
    valid_device_id(device).then(|| format!("{path}?client_id={device}"))
}

#[derive(Clone, Copy, Debug)]
pub struct Response<'a> {
    pub status: u16,
    pub body: &'a [u8],
    /// Preserve separate repeated fields; choosing one value can hide ambiguity.
    pub headers: &'a [Header<'a>],
    pub received: ReceivedAt,
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Observation {
    pub server_date_ms: Option<i64>,
    pub retry_after_ms: Option<u64>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    TooLarge,
}

/// The frozen service's gzip guard emits this envelope before invoking the
/// command handler. It tells the typed rejection apart from a generic
/// proxy/Echo 413; the Store splits a first-attempt commit batch on either
/// (2026-12-11) and keeps a typed body as its evidence unchanged. This says
/// nothing about earlier attempts of the same immutable request.
pub fn service_size_rejection(status: u16, body: &[u8]) -> bool {
    if status != 413 || body.len() > 8192 {
        return false;
    }
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Rejection {
        code: String,
        message: String,
        #[serde(rename = "httpStatus")]
        status: u16,
        #[serde(rename = "requestId")]
        request_id: String,
    }
    serde_json::from_slice::<Rejection>(body).is_ok_and(|value| {
        value.code == "body_too_large"
            && value.status == 413
            && value.message == "decompressed body exceeds limit"
            && value.request_id.len() <= 4096
    })
}

pub fn date_ms(value: &str) -> Option<i64> {
    let value = value.trim_matches([' ', '\t']);
    if value.len() > 1024 || !value.is_ascii() || value.bytes().any(|b| b.is_ascii_control()) {
        return None;
    }
    // Match the pinned native parser's SP normalization, including asctime's
    // single-digit day. The date library handles all three HTTP date grammars.
    let tokens: Vec<_> = value.split(' ').filter(|s| !s.is_empty()).collect();
    let normalized = if tokens.len() == 5
        && tokens[0].len() == 3
        && tokens[1].len() == 3
        && tokens[2].len() == 1
    {
        format!(
            "{} {} {:>2} {} {}",
            tokens[0], tokens[1], tokens[2], tokens[3], tokens[4]
        )
    } else {
        tokens.join(" ")
    };
    let time = httpdate::parse_http_date(&normalized).ok()?;
    match time.duration_since(UNIX_EPOCH) {
        Ok(duration) => i64::try_from(duration.as_millis()).ok(),
        Err(error) => i64::try_from(error.duration().as_millis())
            .ok()?
            .checked_neg(),
    }
}

fn delay_ms(value: &str, baseline_ms: i64) -> Option<u64> {
    let value = value.trim_matches([' ', '\t']);
    if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) {
        // A syntactically valid enormous delay must not become "no delay".
        // Saturation leaves it beyond the supported monotonic clock horizon.
        return Some(
            value
                .parse::<u64>()
                .unwrap_or(u64::MAX)
                .saturating_mul(1000),
        );
    }
    let date = date_ms(value)?;
    u64::try_from((i128::from(date) - i128::from(baseline_ms)).max(0)).ok()
}

pub fn inspect(
    headers: &[Header<'_>],
    received: ReceivedAt,
    wall_offset_ms: i64,
) -> Result<Observation, Error> {
    if headers.len() > MAX_HEADER_FIELDS {
        return Err(Error::TooLarge);
    }
    let mut bytes = 0usize;
    let (mut date, mut retry) = (None, None);
    let (mut dates, mut retries) = (0usize, 0usize);
    for (name, value) in headers {
        bytes = bytes
            .checked_add(name.len())
            .and_then(|n| n.checked_add(value.len()))
            .filter(|n| *n <= MAX_HEADER_BYTES)
            .ok_or(Error::TooLarge)?;
        if name.eq_ignore_ascii_case("Date") {
            dates += 1;
            date = Some(*value);
        }
        if name.eq_ignore_ascii_case("Retry-After") {
            retries += 1;
            retry = Some(*value);
        }
    }
    let server_date_ms = if dates == 1 {
        date.and_then(date_ms)
    } else {
        None
    };
    let baseline =
        server_date_ms.unwrap_or_else(|| clock::corrected(received.wall_ms, wall_offset_ms));
    let retry_after_ms = if retries == 1 {
        retry.and_then(|value| delay_ms(value, baseline))
    } else {
        None
    };
    Ok(Observation {
        server_date_ms,
        retry_after_ms,
    })
}
