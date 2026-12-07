//! The account's list of devices (ABI 1.42): read-only.
//!
//! One HTTP effect asks the key service for the account's devices
//! (`GET /keys/v1/devices`); its answer is read as the reviewed Mac client
//! reads it (`phi_core::keys::http::read_account_devices`), and the device
//! that this store registered or staged last is marked by its identity.
//! Nothing is written, nothing changes at the service, and no device key is
//! asked for: the identity of this device is the public key that the
//! Store's record of its registration or of its keys holds.
//!
//! Approving, denying and removing another device are not here: they wait
//! for the join by approval (`AGENTS.md`, 2026-11-22).
use super::{Session, Step as SetupStep};
use crate::{AccountDevice, AccountDeviceStatus, AccountDevices, Completion, HttpAnswer, Ticket};
use phi_core::{ids::StoreId, keys::http};
use phi_store::data;

impl Session<'_, '_, '_> {
    fn devices(&mut self, ticket: Ticket, answer: AccountDevices) {
        self.mount
            .completed(ticket, Completion::AccountDevices(answer));
    }

    /// Asks the service for the account's devices.
    pub(in super::super) fn list_devices(&mut self, ticket: Ticket, store: StoreId) {
        if store != self.token.store() {
            return self.setup_failed(ticket, data::Error::StaleSession);
        }
        if self.setup.flow.is_some() {
            return self.devices(ticket, AccountDevices::Busy);
        }
        self.setup_wait(
            ticket,
            crate::Effect::Http(http::list_devices()),
            SetupStep::Devices,
        );
    }

    /// The identity of the device that this store registered or staged
    /// last: that of its latest join (recovery code or approval), or else that
    /// of the account keys that it created. `None` when it holds neither.
    fn own_device_id(&self) -> Result<Option<String>, data::Error> {
        if let Some((_, device)) = self.store.joined_registration(self.token)? {
            return Ok(Some(device.id()));
        }
        if let Some(bootstrap) = self.store.current_bootstrap(self.token)? {
            return Ok(Some(bootstrap.draft.device().id()));
        }
        // A store imported from a legacy client: the device ID of its
        // imported enrollment (M6-4).
        Ok(self
            .store
            .imported_enrollment(self.token)?
            .map(|(_, device)| device))
    }

    /// The service answered the list.
    pub(super) fn devices_listed(&mut self, ticket: Ticket, response: &HttpAnswer) {
        let listed = match http::read_account_devices(response.as_answer()) {
            http::AccountDevices::Listed(listed) => listed,
            http::AccountDevices::Unauthorized => {
                return self.devices(ticket, AccountDevices::NotSignedIn);
            }
            http::AccountDevices::Unavailable => {
                return self.devices(ticket, AccountDevices::Unavailable);
            }
        };
        let own = match self.own_device_id() {
            Ok(own) => own,
            Err(error) => return self.setup_failed(ticket, error),
        };
        // At most one device is marked, the first that bears the identity:
        // the service keeps one row for each identity.
        let mut marked = false;
        let devices = listed
            .into_iter()
            .map(|device| {
                let this_device = !marked && own.as_deref() == Some(device.id.as_str());
                marked |= this_device;
                AccountDevice {
                    status: match device.status.as_str() {
                        "active" => AccountDeviceStatus::Active,
                        "revoked" => AccountDeviceStatus::Revoked,
                        _ => AccountDeviceStatus::Other,
                    },
                    id: device.id,
                    name: device.name,
                    platform: device.platform,
                    created_ms: device.created_ms,
                    revoked_ms: device.revoked_ms,
                    this_device,
                }
            })
            .collect();
        self.devices(ticket, AccountDevices::Listed(devices));
    }
}
