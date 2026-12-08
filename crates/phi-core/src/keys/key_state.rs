//! The account key state, as the Mac client at `3d5863f2` and sync-service
//! `b93d1a2` use it.
//!
//! Every account key belongs to one key state, named on `/keys/v1` by
//! `key_state_id` (a UUID that the service never reuses); a reset of the
//! account ends it. A writer may name the key state of the account key that it
//! hands to the service, and the service refuses a name that is no longer the
//! account's with `409 {"code":"key_state_changed"}`, writing nothing. A
//! `key_state_id` in an answer is a binding that the service checked and
//! stored with the bytes it comes with; a client names only an id that it
//! obtained together with its account key.
//!
//! Reading follows the Mac client (`KeyEnvelopeAPIClient.keyStateId`): a
//! missing member, `null` and `""` all mean "not named"; any other string is
//! the id, kept as received and sent back unchanged; a member that is not a
//! string makes the whole answer unreadable, as Swift's decoding of it fails.
//! The id is not secret, but it is kept out of SQLite, events, logs and
//! exports: nothing outside the key flows needs it.
use std::fmt;

/// The key state of an account key, as the service named it.
#[derive(Clone, Eq, PartialEq)]
pub struct KeyStateId(String);
impl KeyStateId {
    /// The id as the service wrote it; `None` for the empty text, which names
    /// nothing.
    pub fn new(text: &str) -> Option<Self> {
        (!text.is_empty()).then(|| Self(text.to_owned()))
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}
impl fmt::Debug for KeyStateId {
    // Never printed: an id in a log or an event would tie them to the account.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyStateId(..)")
    }
}

/// The member `key` of an answer's object: `Ok(None)` when it is missing,
/// `null` or `""`; `Err(())` when it is not a string.
pub(crate) fn member(
    object: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<Option<KeyStateId>, ()> {
    match object.get(key) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(text)) => Ok(KeyStateId::new(text)),
        Some(_) => Err(()),
    }
}

/// Whether an answer is `409 key_state_changed`: the key state that a write
/// named is no longer the account's, and nothing was written. Matched on the
/// body's code only, as the Mac client does; every other 409 keeps its own
/// meaning.
pub fn changed(status: u16, body: &[u8]) -> bool {
    status == 409
        && serde_json::from_slice::<serde_json::Value>(body)
            .ok()
            .and_then(|value| {
                Some(value.as_object()?.get("code")?.as_str()? == "key_state_changed")
            })
            .unwrap_or(false)
}

#[cfg(test)]
#[path = "key_state_tests.rs"]
mod tests;
