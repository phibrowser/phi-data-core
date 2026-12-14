//! The registration of this device with the account whose keys it created
//! or which it joined, and the account's Phi data key: the step of the
//! first-time setup after the account's keys or after the join.
//!
//! The Store's registration and its key operation own every durable
//! decision: whether the device may be registered, what the service's list
//! says about it, when its envelope proves it, and whether the account's
//! data key is read or created. This module carries their steps to the host
//! as effects and their answers back, in the order that the Store asks for:
//! the device list, the registration when the service does not know the
//! device, the list again, the device's envelope, then the read of the data
//! key and, when the account has none, its create and the read again.
//!
//! Every work checks the device afresh and registers nothing that is
//! registered. The proof of the last check is kept for the pairing, which
//! builds on it; the Store grants it to one mount at most, and a new check
//! withdraws it together with a review of the pairing that waited.
//!
//! Two bounds end every schedule. Each round through the device list either
//! ends the work or spends a registration, and each round through the read
//! of the data key either ends it or spends a create.
use super::{Session, Step as SetupStep};
use crate::{Answer, Completion, DeviceRegistration, Effect, EffectResult, HttpAnswer, Ticket};
use phi_core::{
    ids::{OperationId, StoreId},
    keys::{DevicePrivateKey, DevicePublicKey, http},
};
use phi_store::data::{
    self,
    enrollment::Phase,
    key_effects,
    registration::{
        DeviceAuthorization, EnvelopeAttempt, EnvelopeResult, RegisterAttempt, RegisterResult,
        Stage, StatusAttempt, StatusResult,
    },
};

/// The registrations that one work sends at most: the first one, and one
/// more when the service still does not know the device or its envelope.
const REGISTRATIONS: u8 = 2;
/// The creates of the data key that one work sends at most.
const KEY_CREATES: u8 = 2;

/// The check of the device that this mount made last: the proof that the
/// Store granted, and the operation of the account's Phi data key that it
/// read with it.
pub(super) struct Enrolled {
    pub(super) proof: DeviceAuthorization,
    pub(super) domain: OperationId,
    /// The public key of the device that was checked.
    pub(super) device: DevicePublicKey,
}

/// What the store holds for the registration of this device.
pub(super) enum Held {
    /// Nothing: the device neither created the account's keys nor joined.
    Nothing,
    /// Keys of this device's making that are not created yet, or whose code
    /// is not confirmed.
    Unconfirmed,
    /// Keys of another device, or a join that ended: the device joins anew.
    JoinRequired,
    /// A join whose device the service revoked.
    Revoked,
    /// The confirmed keys that this device created.
    Created {
        bootstrap: OperationId,
        device: DevicePublicKey,
    },
    /// A join with the recovery code, with its staged registration.
    Joined {
        registration: OperationId,
        device: DevicePublicKey,
    },
}

pub(super) enum Step {
    /// The device key.
    Key { name: String, platform: String },
    /// The devices of the account.
    Status {
        attempt: StatusAttempt,
        going: Going,
    },
    /// The registration of this device.
    Register {
        attempt: RegisterAttempt,
        going: Going,
    },
    /// The envelope of the account key for this device.
    Envelope {
        attempt: EnvelopeAttempt,
        going: Going,
    },
    /// The read of the account's Phi data key.
    DomainRead {
        attempt: key_effects::ReadAttempt,
        going: Going,
        checked: Checked,
    },
    /// The create of the account's Phi data key.
    DomainWrite {
        attempt: key_effects::WriteAttempt,
        going: Going,
        checked: Checked,
    },
}
impl Step {
    /// How the step ends when the mount closes before the host answered.
    pub(super) fn closing(&self) -> Completion {
        match self {
            // Nothing was written yet.
            Self::Key { .. } => Completion::Cancelled,
            _ => Completion::DeviceRegistration(DeviceRegistration::Unavailable),
        }
    }
}

/// What a registration carries from one request to the next.
pub(super) struct Going {
    registration: OperationId,
    key: DevicePrivateKey,
    /// The key state of the account key that the registration seals, when
    /// the flow that obtained that key learned it in this mount.
    key_state: Option<phi_core::keys::key_state::KeyStateId>,
    registrations: u8,
    key_creates: u8,
}

/// The fresh proof of the device and the operation of the data key.
pub(super) struct Checked {
    proof: DeviceAuthorization,
    domain: OperationId,
}

fn new_operation() -> Result<OperationId, data::Error> {
    let mut id = [0; 16];
    getrandom::fill(&mut id)
        .map_err(|_| data::Error::Key(phi_core::keys::Error::RandomUnavailable))?;
    Ok(OperationId::from_bytes(id))
}

impl Session<'_, '_, '_> {
    fn registration(&mut self, ticket: Ticket, answer: DeviceRegistration) {
        self.mount
            .completed(ticket, Completion::DeviceRegistration(answer));
    }

    /// Registers this device and reads the account's Phi data key, or says
    /// why it cannot.
    pub(in super::super) fn register_device(
        &mut self,
        ticket: Ticket,
        store: StoreId,
        name: String,
        platform: String,
    ) {
        if store != self.token.store() {
            return self.setup_failed(ticket, data::Error::StaleSession);
        }
        if self.setup.flow.is_some() {
            return self.registration(ticket, DeviceRegistration::Busy);
        }
        match self.held_registration() {
            Err(error) => self.setup_failed(ticket, error),
            Ok(Held::Nothing) => self.registration(ticket, DeviceRegistration::NothingToRegister),
            // No key of the account is used before its code is confirmed.
            Ok(Held::Unconfirmed) => self.registration(ticket, DeviceRegistration::ConfirmRecovery),
            Ok(Held::JoinRequired) => self.registration(ticket, DeviceRegistration::JoinRequired),
            Ok(Held::Revoked) => self.registration(ticket, DeviceRegistration::Revoked),
            Ok(Held::Created { .. } | Held::Joined { .. }) => self.setup_wait(
                ticket,
                Effect::ReadDeviceKey,
                SetupStep::from(Step::Key { name, platform }),
            ),
        }
    }

    /// Takes an answer of the host for a step of the registration.
    pub(super) fn device_answer(&mut self, ticket: Ticket, step: Step, answer: Answer) {
        match (step, answer) {
            (Step::Key { name, platform }, Answer::DeviceKey(key)) => {
                self.registering(ticket, &name, &platform, key);
            }
            (Step::Key { .. }, Answer::Result(EffectResult::DeviceKeyMissing)) => {
                self.registration(ticket, DeviceRegistration::DeviceKeyMissing);
            }
            // The secret store cannot be read now (ABI 1.67): nothing is sent.
            (Step::Key { .. }, Answer::Result(EffectResult::DeviceKeyUnavailable)) => {
                self.registration(ticket, DeviceRegistration::DeviceKeyUnavailable);
            }
            (Step::Status { attempt, going }, Answer::Result(EffectResult::Http(response))) => {
                self.device_listed(ticket, attempt, going, &response);
            }
            (Step::Register { attempt, going }, Answer::Result(EffectResult::Http(response))) => {
                self.device_registered(ticket, attempt, going, &response);
            }
            (Step::Envelope { attempt, going }, Answer::Result(EffectResult::Http(response))) => {
                self.device_envelope(ticket, attempt, going, &response);
            }
            (
                Step::DomainRead {
                    attempt,
                    going,
                    checked,
                },
                Answer::Result(EffectResult::Http(response)),
            ) => self.domain_read(ticket, attempt, going, checked, &response),
            (
                Step::DomainWrite {
                    attempt,
                    going,
                    checked,
                },
                Answer::Result(EffectResult::Http(response)),
            ) => self.domain_written(ticket, attempt, going, checked, &response),
            // The registry admits only an answer of the effect's kind.
            _ => self.setup_failed(ticket, data::Error::InvalidData),
        }
    }

    /// What the store holds for the registration of this device. A join is
    /// later than keys of the device's own making, so it comes first.
    pub(super) fn held_registration(&self) -> Result<Held, data::Error> {
        if let Some((registration, device)) = self.store.joined_registration(self.token)? {
            return Ok(match registration.stage {
                Stage::Revoked => Held::Revoked,
                Stage::JoinRequired | Stage::Cancelled => Held::JoinRequired,
                _ => Held::Joined {
                    registration: registration.operation,
                    device,
                },
            });
        }
        // An imported enrollment (M6-4) that the service revoked or does not
        // know, or whose device key the host does not hold: the device joins
        // again, after a cleanup of the sync setup (the store counts as
        // paired until then).
        if let Some((imported, _)) = self.store.imported_enrollment(self.token)? {
            match imported.stage {
                Stage::Revoked => return Ok(Held::Revoked),
                Stage::JoinRequired => return Ok(Held::JoinRequired),
                _ => {}
            }
        }
        Ok(match self.store.current_bootstrap(self.token)? {
            None => Held::Nothing,
            Some(bootstrap) => match bootstrap.phase {
                Phase::JoinRequired => Held::JoinRequired,
                Phase::RecoveryConfirmed => Held::Created {
                    bootstrap: bootstrap.operation,
                    device: bootstrap.draft.device().clone(),
                },
                _ => Held::Unconfirmed,
            },
        })
    }

    /// Finds or stages the registration of the device whose key the host
    /// answered with, and takes its first step.
    fn registering(&mut self, ticket: Ticket, name: &str, platform: &str, key: DevicePrivateKey) {
        let held = match self.held_registration() {
            Ok(held) => held,
            Err(error) => return self.setup_failed(ticket, error),
        };
        let (bootstrap, joined, device) = match held {
            Held::Created { bootstrap, device } => (Some(bootstrap), None, device),
            Held::Joined {
                registration,
                device,
            } => (None, Some(registration), device),
            _ => return self.setup_failed(ticket, data::Error::InvalidData),
        };
        if key.public_key().ok().as_ref() != Some(&device) {
            return self.registration(ticket, DeviceRegistration::DeviceKeyChanged);
        }
        let staged = match (joined, bootstrap) {
            // The registration of a join was staged with the join.
            (Some(registration), _) => Ok(registration),
            (None, Some(bootstrap)) => self
                .store
                .bootstrap_registration(self.token, bootstrap)
                .and_then(|staged| match staged {
                    // A staged registration keeps the name and the platform
                    // that it was staged with.
                    Some(registration) => Ok(registration.operation),
                    None => {
                        let registration = new_operation().and_then(|operation| {
                            self.store.stage_bootstrap_registration(
                                self.token, operation, bootstrap, name, platform,
                            )
                        })?;
                        self.announce_setup();
                        Ok(registration.operation)
                    }
                }),
            (None, None) => Err(data::Error::InvalidData),
        };
        let registration = match staged {
            Ok(registration) => registration,
            Err(error) => return self.setup_failed(ticket, error),
        };
        let key_state = joined
            .or(bootstrap)
            .and_then(|source| self.setup.key_states.get(&source).cloned());
        self.check_device(
            ticket,
            Going {
                registration,
                key,
                key_state,
                registrations: 0,
                key_creates: 0,
            },
        );
    }

    /// Asks the service for the devices of the account, unless the Store
    /// holds the device as one that must join again.
    fn check_device(&mut self, ticket: Ticket, going: Going) {
        // A new check withdraws the earlier proof in the Store, and with it
        // a review of the pairing that waited.
        self.setup.enrolled = None;
        self.drop_pairing(None);
        match self
            .store
            .inspect_registration(self.token, going.registration)
        {
            Ok(Some(registration)) => match registration.stage {
                Stage::Revoked => return self.registration(ticket, DeviceRegistration::Revoked),
                Stage::JoinRequired | Stage::Cancelled => {
                    return self.registration(ticket, DeviceRegistration::JoinRequired);
                }
                _ => {}
            },
            Ok(None) => return self.setup_failed(ticket, data::Error::InvalidData),
            Err(error) => return self.setup_failed(ticket, error),
        }
        match self
            .store
            .issue_device_status(self.token, going.registration)
        {
            Ok(attempt) => {
                self.announce_setup();
                self.setup_wait(
                    ticket,
                    Effect::Http(http::list_devices()),
                    SetupStep::from(Step::Status { attempt, going }),
                );
            }
            Err(error) => self.setup_failed(ticket, error),
        }
    }

    /// The service listed the devices of the account.
    fn device_listed(
        &mut self,
        ticket: Ticket,
        attempt: StatusAttempt,
        mut going: Going,
        response: &HttpAnswer,
    ) {
        let read = http::read_devices(response.as_answer());
        let result = match &read {
            http::Devices::Listed(devices) => StatusResult::Devices(devices),
            http::Devices::Unauthorized => StatusResult::Unauthorized,
            http::Devices::Unavailable => StatusResult::Unavailable,
        };
        let finished = self.store.finish_device_status(attempt, result);
        self.announce_setup();
        let registration = match finished {
            Ok(registration) => registration,
            // A list that names this device twice, or with a status that the
            // Store does not know, proves nothing.
            Err(data::Error::InvalidData) => {
                return self.registration(ticket, DeviceRegistration::Unavailable);
            }
            Err(error) => return self.setup_failed(ticket, error),
        };
        match registration.stage {
            Stage::ReadyToRegister if going.registrations < REGISTRATIONS => {
                let attempt = match self
                    .store
                    .issue_device_registration(self.token, going.registration)
                {
                    Ok(attempt) => attempt,
                    Err(error) => return self.setup_failed(ticket, error),
                };
                self.announce_setup();
                let request = http::register_device(
                    &attempt.device().id(),
                    attempt.device().as_bytes(),
                    attempt.name(),
                    attempt.platform(),
                    Some(attempt.envelope()),
                    going.key_state.as_ref(),
                );
                let Some(request) = request else {
                    return self.setup_failed(ticket, data::Error::InvalidData);
                };
                going.registrations += 1;
                self.setup_wait(
                    ticket,
                    Effect::Http(request),
                    SetupStep::from(Step::Register { attempt, going }),
                );
            }
            // The service took two registrations and still does not hold
            // the device with its envelope.
            Stage::ReadyToRegister => self.registration(ticket, DeviceRegistration::Unavailable),
            Stage::NeedsEnvelope => {
                let attempt = match self
                    .store
                    .issue_device_envelope(self.token, going.registration)
                {
                    Ok(attempt) => attempt,
                    Err(error) => return self.setup_failed(ticket, error),
                };
                self.announce_setup();
                let Some(request) = http::device_envelope(attempt.device_id()) else {
                    return self.setup_failed(ticket, data::Error::InvalidData);
                };
                self.setup_wait(
                    ticket,
                    Effect::Http(request),
                    SetupStep::from(Step::Envelope { attempt, going }),
                );
            }
            Stage::Revoked => self.registration(ticket, DeviceRegistration::Revoked),
            Stage::JoinRequired | Stage::Cancelled => {
                self.registration(ticket, DeviceRegistration::JoinRequired)
            }
            // The list gave no answer about the device.
            Stage::NeedsStatus if read == http::Devices::Unauthorized => {
                self.registration(ticket, DeviceRegistration::NotSignedIn)
            }
            Stage::NeedsStatus => self.registration(ticket, DeviceRegistration::Unavailable),
            // Only an imported enrollment is inactive, and a setup never
            // registers one.
            Stage::RegistrationUncertain | Stage::Registered | Stage::Inactive => {
                self.setup_failed(ticket, data::Error::InvalidData)
            }
        }
    }

    /// The service answered the registration of the device.
    fn device_registered(
        &mut self,
        ticket: Ticket,
        attempt: RegisterAttempt,
        going: Going,
        response: &HttpAnswer,
    ) {
        let read = http::read_register_device(response.as_answer());
        let result = match read {
            http::Registered::Acknowledged => RegisterResult::Acknowledged,
            http::Registered::InvalidRequest => RegisterResult::InvalidRequest,
            http::Registered::PublicKeyMismatch => RegisterResult::PublicKeyMismatch,
            http::Registered::Revoked => RegisterResult::Revoked,
            http::Registered::Unauthorized => RegisterResult::Unauthorized,
            // The account was reset since the flow obtained its account key,
            // which opens nothing of the account any more; nothing was
            // written. A definitive refusal: the device joins the account as
            // it is now (`DeviceRegistration::JoinRequired`).
            http::Registered::KeyStateChanged => RegisterResult::InvalidRequest,
            http::Registered::Unknown => RegisterResult::Unknown,
        };
        let finished = self.store.finish_device_registration(attempt, result);
        self.announce_setup();
        match finished {
            Err(error) => self.setup_failed(ticket, error),
            Ok(_) if read == http::Registered::Unauthorized => {
                self.registration(ticket, DeviceRegistration::NotSignedIn)
            }
            // An acknowledgement proves nothing: the list is read again, and
            // it also says what became of a registration without an answer.
            Ok(_) => self.check_device(ticket, going),
        }
    }

    /// The service answered the read of the device's envelope.
    fn device_envelope(
        &mut self,
        ticket: Ticket,
        attempt: EnvelopeAttempt,
        going: Going,
        response: &HttpAnswer,
    ) {
        let read = http::read_device_envelope(response.as_answer());
        let result = match &read {
            http::Envelope::Found(bytes) => EnvelopeResult::Envelope(bytes),
            http::Envelope::Missing => EnvelopeResult::Missing,
            http::Envelope::Unauthorized => EnvelopeResult::Unauthorized,
            http::Envelope::Unavailable => EnvelopeResult::Unavailable,
        };
        let finished = self
            .store
            .finish_device_envelope(attempt, result, &going.key);
        self.announce_setup();
        match (finished, read) {
            (Err(error), _) => self.setup_failed(ticket, error),
            // The account key that the envelope holds is wiped here: the
            // Store opens it again for each use.
            (Ok(Some((proof, _))), _) => self.find_domain_key(ticket, going, proof),
            (Ok(None), http::Envelope::Unauthorized) => {
                self.registration(ticket, DeviceRegistration::NotSignedIn)
            }
            (Ok(None), http::Envelope::Unavailable) => {
                self.registration(ticket, DeviceRegistration::Unavailable)
            }
            // The service holds the device without its envelope: the list
            // says whether the device may be registered once more.
            (Ok(None), _) => self.check_device(ticket, going),
        }
    }

    /// Finds or stages the operation of the account's Phi data key and
    /// reads the key.
    fn find_domain_key(&mut self, ticket: Ticket, going: Going, proof: DeviceAuthorization) {
        let staged = self
            .store
            .domain_key_operation(self.token, going.registration);
        let domain = match staged {
            Ok(Some(domain)) => domain,
            Ok(None) => {
                let staged = new_operation().and_then(|operation| {
                    self.store.stage_key_operation(
                        self.token,
                        operation,
                        &proof,
                        &key_effects::Intent::PhiDomain,
                        &going.key,
                    )
                });
                match staged {
                    Ok(operation) => {
                        self.announce_setup();
                        operation.operation
                    }
                    Err(error) => return self.setup_failed(ticket, error),
                }
            }
            Err(error) => return self.setup_failed(ticket, error),
        };
        self.read_domain_key(ticket, going, Checked { proof, domain });
    }

    fn read_domain_key(&mut self, ticket: Ticket, going: Going, checked: Checked) {
        match self
            .store
            .issue_key_read(self.token, checked.domain, &checked.proof)
        {
            Ok(attempt) => {
                self.announce_setup();
                self.setup_wait(
                    ticket,
                    Effect::Http(http::domain_key()),
                    SetupStep::from(Step::DomainRead {
                        attempt,
                        going,
                        checked,
                    }),
                );
            }
            Err(error) => self.setup_failed(ticket, error),
        }
    }

    /// The service answered the read of the account's Phi data key.
    fn domain_read(
        &mut self,
        ticket: Ticket,
        attempt: key_effects::ReadAttempt,
        mut going: Going,
        checked: Checked,
        response: &HttpAnswer,
    ) {
        let read = http::read_domain_key(response.as_answer());
        let result = match &read {
            http::Envelope::Found(bytes) => key_effects::ReadResult::Envelope(bytes),
            http::Envelope::Missing => key_effects::ReadResult::Missing,
            http::Envelope::Unauthorized => key_effects::ReadResult::Unauthorized,
            http::Envelope::Unavailable => key_effects::ReadResult::Unavailable,
        };
        let finished = self.store.finish_key_read(attempt, result, &going.key);
        self.announce_setup();
        let operation = match finished {
            Ok(operation) => operation,
            Err(error) => return self.setup_failed(ticket, error),
        };
        match operation.phase {
            // The Store read the key with the proof of this check.
            key_effects::Phase::Ready => {
                let device = match going.key.public_key() {
                    Ok(device) => device,
                    Err(error) => return self.setup_failed(ticket, data::Error::Key(error)),
                };
                self.setup.enrolled = Some(Enrolled {
                    proof: checked.proof,
                    domain: checked.domain,
                    device,
                });
                self.registration(ticket, DeviceRegistration::Registered);
            }
            // The account has no data key: the Store made one and sealed it
            // with the account key, and the create goes out.
            key_effects::Phase::NeedsWrite if going.key_creates < KEY_CREATES => {
                let attempt =
                    match self
                        .store
                        .issue_key_write(self.token, checked.domain, &checked.proof)
                    {
                        Ok(attempt) => attempt,
                        Err(error) => return self.setup_failed(ticket, error),
                    };
                self.announce_setup();
                // The data key is created, never replaced.
                if attempt.expected().is_some() {
                    return self.setup_failed(ticket, data::Error::InvalidData);
                }
                // With the key state of the account key that the device was
                // registered with, the key is created only on the
                // conditional route bound to it, as the Mac client does.
                let request = match &going.key_state {
                    None => Some(http::put_domain_key(attempt.envelope())),
                    Some(state) => http::put_bound_domain_key(state, attempt.envelope()),
                };
                let Some(request) = request else {
                    let finished = self
                        .store
                        .finish_key_write(attempt, key_effects::WriteResult::Unavailable);
                    self.announce_setup();
                    return match finished {
                        Err(error) => self.setup_failed(ticket, error),
                        Ok(_) => self.registration(ticket, DeviceRegistration::Unavailable),
                    };
                };
                going.key_creates += 1;
                self.setup_wait(
                    ticket,
                    Effect::Http(request),
                    SetupStep::from(Step::DomainWrite {
                        attempt,
                        going,
                        checked,
                    }),
                );
            }
            key_effects::Phase::NeedsWrite => {
                self.registration(ticket, DeviceRegistration::Unavailable)
            }
            // A refused token withdrew the proof of the device in the Store.
            key_effects::Phase::NeedsRead if read == http::Envelope::Unauthorized => {
                self.registration(ticket, DeviceRegistration::NotSignedIn)
            }
            key_effects::Phase::NeedsRead => {
                self.registration(ticket, DeviceRegistration::Unavailable)
            }
            key_effects::Phase::WriteUncertain
            | key_effects::Phase::Missing
            | key_effects::Phase::Contended => self.setup_failed(ticket, data::Error::InvalidData),
        }
    }

    /// The service answered the create of the account's Phi data key.
    fn domain_written(
        &mut self,
        ticket: Ticket,
        attempt: key_effects::WriteAttempt,
        going: Going,
        checked: Checked,
        response: &HttpAnswer,
    ) {
        let (result, stop) = if going.key_state.is_some() {
            // The conditional create: a 404 (an instance without the
            // route) or `key_state_changed` wrote nothing, and nothing falls
            // back to the unconditional create; the registration says that
            // the service is not available, and a later try goes on.
            match http::read_put_bound_domain_key(response.as_answer()) {
                http::BoundWritten::Written => (key_effects::WriteResult::Applied, None),
                http::BoundWritten::Conflict => (key_effects::WriteResult::Conflict, None),
                http::BoundWritten::Unauthorized => (
                    key_effects::WriteResult::Unauthorized,
                    Some(DeviceRegistration::NotSignedIn),
                ),
                http::BoundWritten::RouteMissing | http::BoundWritten::KeyStateChanged => (
                    key_effects::WriteResult::Unavailable,
                    Some(DeviceRegistration::Unavailable),
                ),
                http::BoundWritten::Unavailable => (key_effects::WriteResult::Unavailable, None),
            }
        } else {
            match http::read_put_domain_key(response.as_answer()) {
                http::Written::Applied => (key_effects::WriteResult::Applied, None),
                http::Written::Conflict => (key_effects::WriteResult::Conflict, None),
                http::Written::Unauthorized => (
                    key_effects::WriteResult::Unauthorized,
                    Some(DeviceRegistration::NotSignedIn),
                ),
                http::Written::Unavailable => (key_effects::WriteResult::Unavailable, None),
            }
        };
        let finished = self.store.finish_key_write(attempt, result);
        self.announce_setup();
        match (finished, stop) {
            (Err(error), _) => self.setup_failed(ticket, error),
            (Ok(_), Some(answer)) => self.registration(ticket, answer),
            // No answer to a create is a proof of the key: it is read again,
            // also after a refused create, which another device won.
            (Ok(_), None) => self.read_domain_key(ticket, going, checked),
        }
    }
}
