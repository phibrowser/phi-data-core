//! Host messages: the typed form of `include/phi_host.proto` and its strict
//! codec. The types are generated from the schema and checked in.
pub mod convert;
pub mod export;
pub mod presentation;
pub mod schema;
pub mod wire;

#[cfg(test)]
mod tests;
