//! Full-key approval matching. Empty pending lists do not prove POST absence.
use super::{DevicePublicKey, Error};
use std::collections::BTreeSet;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PendingRequest {
    pub request_id: String,
    pub public_key: Vec<u8>,
}

pub fn matching_requests(
    device: &DevicePublicKey,
    requests: &[PendingRequest],
) -> Result<Vec<String>, Error> {
    let mut size = 0usize;
    let mut ids = BTreeSet::new();
    let mut matching = Vec::new();
    for request in requests {
        size = size
            .checked_add(request.request_id.len())
            .and_then(|n| n.checked_add(request.public_key.len()))
            .and_then(|n| n.checked_add(8))
            .ok_or(Error::InputTooLarge)?;
        if size > crate::wire::MAX_MESSAGE_BYTES {
            return Err(Error::InputTooLarge);
        }
        if request.request_id.is_empty() || !ids.insert(&request.request_id) {
            return Err(Error::BadFormat);
        }
        // Service v1 accepts arbitrary nonempty key bytes. Unrelated short or
        // future keys must not block this device's native-compatible preflight.
        if request.public_key == device.as_bytes() {
            matching.push(request.request_id.clone());
        }
    }
    Ok(matching)
}
