//! Typed SQL value adapters. These are store internals, not a host mutation API.
//! Column definitions, command transactions and importer validation remain
//! separate: accepting a BLOB storage class does not prove its contents valid.

use phi_core::local_intent::Intents;
use phi_core::numeric::{FiniteReal, RawNumber};
use phi_core::rank::StoredRank;
use phi_core::timestamp::LocalTimestamp;
use rusqlite::types::{FromSql, FromSqlError, FromSqlResult, ToSql, ToSqlOutput, Value, ValueRef};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PinSeedValue(pub phi_core::pin_identity::Seed);
impl ToSql for PinSeedValue {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
        Ok(ToSqlOutput::Owned(Value::Blob(self.0.encode())))
    }
}
impl FromSql for PinSeedValue {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        match value {
            ValueRef::Blob(bytes) => phi_core::pin_identity::Seed::decode(bytes)
                .map(Self)
                .map_err(|e| FromSqlError::Other(Box::new(e))),
            _ => Err(FromSqlError::InvalidType),
        }
    }
}

/// Common-v3 account names are exact UTF-8 BLOBs, not packed UUID bytes. This
/// adapter validates representation only; per-kind admission remains separate.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountNameValue(pub phi_core::ids::AccountName);
impl ToSql for AccountNameValue {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
        Ok(ToSqlOutput::Borrowed(ValueRef::Blob(self.0.as_bytes())))
    }
}
impl FromSql for AccountNameValue {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        match value {
            ValueRef::Blob(bytes) => phi_core::ids::AccountName::from_utf8(bytes)
                .map(Self)
                .map_err(|e| FromSqlError::Other(Box::new(e))),
            _ => Err(FromSqlError::InvalidType),
        }
    }
}

/// Binds a validated date as exact bytes; decodes only the versioned BLOB format.
/// Use `Option<TimestampValue>` for SQL NULL. No integer/REAL/TEXT coercion or
/// "invalid means absent" fallback is allowed, including on optional columns.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TimestampValue(pub LocalTimestamp);

impl ToSql for TimestampValue {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
        Ok(ToSqlOutput::Owned(Value::Blob(self.0.encode())))
    }
}

impl FromSql for TimestampValue {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        match value {
            ValueRef::Blob(bytes) => LocalTimestamp::decode(bytes)
                .map(Self)
                .map_err(|error| FromSqlError::Other(Box::new(error))),
            _ => Err(FromSqlError::InvalidType),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RawNumberValue(pub RawNumber);

impl ToSql for RawNumberValue {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
        Ok(ToSqlOutput::Owned(Value::Blob(self.0.encode())))
    }
}

impl FromSql for RawNumberValue {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        match value {
            ValueRef::Blob(bytes) => RawNumber::decode(bytes)
                .map(Self)
                .map_err(|error| FromSqlError::Other(Box::new(error))),
            _ => Err(FromSqlError::InvalidType),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RealValue(pub FiniteReal);

impl ToSql for RealValue {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
        Ok(ToSqlOutput::Owned(Value::Real(self.0.get())))
    }
}

impl FromSql for RealValue {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        match value {
            ValueRef::Real(number) => FiniteReal::new(number)
                .map(Self)
                .map_err(|error| FromSqlError::Other(Box::new(error))),
            _ => Err(FromSqlError::InvalidType),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RankValue(pub StoredRank);
impl ToSql for RankValue {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
        Ok(ToSqlOutput::Owned(Value::Blob(self.0.encode())))
    }
}

impl FromSql for RankValue {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        match value {
            ValueRef::Blob(bytes) => StoredRank::decode(bytes)
                .map(Self)
                .map_err(|e| FromSqlError::Other(Box::new(e))),
            _ => Err(FromSqlError::InvalidType),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ContentIntentValue(pub Intents);
impl ToSql for ContentIntentValue {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
        self.0
            .encode()
            .map(|bytes| ToSqlOutput::Owned(Value::Blob(bytes)))
            .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))
    }
}
impl FromSql for ContentIntentValue {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        match value {
            ValueRef::Blob(bytes) => Intents::decode(bytes)
                .map(Self)
                .map_err(|e| FromSqlError::Other(Box::new(e))),
            _ => Err(FromSqlError::InvalidType),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MetadataIntentValue(pub phi_core::metadata_intent::Intents);
impl ToSql for MetadataIntentValue {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
        self.0
            .encode()
            .map(|bytes| ToSqlOutput::Owned(Value::Blob(bytes)))
            .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))
    }
}
impl FromSql for MetadataIntentValue {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        match value {
            ValueRef::Blob(bytes) => phi_core::metadata_intent::Intents::decode(bytes)
                .map(Self)
                .map_err(|e| FromSqlError::Other(Box::new(e))),
            _ => Err(FromSqlError::InvalidType),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MetadataSeedValue(pub phi_core::metadata_intent::Seed);
impl ToSql for MetadataSeedValue {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
        Ok(ToSqlOutput::Owned(Value::Blob(self.0.encode())))
    }
}
impl FromSql for MetadataSeedValue {
    fn column_result(value: ValueRef<'_>) -> FromSqlResult<Self> {
        match value {
            ValueRef::Blob(bytes) => phi_core::metadata_intent::Seed::decode(bytes)
                .map(Self)
                .map_err(|e| FromSqlError::Other(Box::new(e))),
            _ => Err(FromSqlError::InvalidType),
        }
    }
}
