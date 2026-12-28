//! Phi schema, values, verification and account transactions.
#![forbid(unsafe_code)]

pub mod activation;
pub mod control;
pub mod data;
pub mod digest;
mod durability;
pub mod locking;
pub mod migration;
pub mod migration_activate;
pub mod migration_export;
pub mod migration_import;
pub mod migration_shown;
pub mod pin_allocations;
pub mod pin_evidence;
mod pin_matches;
pub mod pin_repairs;
pub mod schema;
pub mod snapshot;
pub mod values;
pub mod verification;

pub mod windows_legacy;

pub mod windows_export;

pub mod windows_plan;

pub mod windows_sync;

pub mod windows_verify;

pub mod windows_account;
pub mod windows_guest;
