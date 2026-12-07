//! Evidence that survives held mapping passes, plus the pinned failure taxonomy.
//! The Store supplies only observations from a current, bound operation.
use super::profile_pause::{Category, PassResult};
use crate::{ids::LocalProfileId, pairing::profiles::Local};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Failure {
    Http(u16),
    Offline,
    SignInExpired,
    Unavailable,
    Locked,
    MappingChanged,
    Contended,
    Malformed,
    DefaultMismatch,
    LastActiveDevice,
}
impl Failure {
    pub fn classification(self) -> (PassResult, Category) {
        use Category::{Offline, Other, ServerError, SignInExpired};
        use PassResult::{Definitive, Transient};
        match self {
            Self::Http(n) => (
                if matches!(n, 0 | 401 | 403 | 408 | 429) || n >= 500 {
                    Transient
                } else {
                    Definitive
                },
                if matches!(n, 401 | 403) {
                    SignInExpired
                } else if matches!(n, 408 | 429) || n >= 500 {
                    ServerError
                } else {
                    Other
                },
            ),
            Self::Offline => (Transient, Offline),
            Self::SignInExpired => (Transient, SignInExpired),
            Self::Unavailable | Self::Locked | Self::MappingChanged | Self::Contended => {
                (Transient, Other)
            }
            Self::Malformed | Self::DefaultMismatch | Self::LastActiveDevice => (Definitive, Other),
        }
    }
}
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Failures {
    definitive: bool,
    transient: bool,
    category: Option<Category>,
}
impl Failures {
    pub fn merge(&mut self, other: &Self) {
        self.definitive |= other.definitive;
        self.transient |= other.transient;
        if self.category.is_none() {
            self.category = other.category;
        }
    }
    pub fn note(&mut self, failure: Failure) {
        let (result, category) = failure.classification();
        self.definitive |= result == PassResult::Definitive;
        self.transient |= result == PassResult::Transient;
        self.category.get_or_insert(category);
    }
    pub fn result(&self) -> PassResult {
        if self.definitive {
            PassResult::Definitive
        } else if self.transient {
            PassResult::Transient
        } else {
            PassResult::Measured
        }
    }
    pub fn category(&self) -> Option<Category> {
        self.category
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Evidence {
    known: BTreeSet<LocalProfileId>,
    view: Option<Arc<()>>,
}
/// One complete validated local set. Incremental results must use the current
/// view; old callbacks cannot insert an identity into a later enumeration.
pub struct Enumerated {
    ids: BTreeSet<LocalProfileId>,
    nonce: Arc<()>,
}
impl Evidence {
    pub fn known(&self) -> &BTreeSet<LocalProfileId> {
        &self.known
    }
    pub fn enumerate(
        &mut self,
        locals: &[LocalProfileId],
    ) -> Result<Enumerated, super::profiles::Error> {
        self.observe(locals, true, &BTreeSet::new(), &BTreeSet::new())?;
        let nonce = Arc::new(());
        self.view = Some(nonce.clone());
        Ok(Enumerated {
            ids: locals.iter().cloned().collect(),
            nonce,
        })
    }
    pub fn lookup(
        &mut self,
        view: &Enumerated,
        local: &LocalProfileId,
        resolved: bool,
    ) -> Result<(), super::profiles::Error> {
        if !self
            .view
            .as_ref()
            .is_some_and(|n| Arc::ptr_eq(n, &view.nonce))
            || !view.ids.contains(local)
        {
            return Err(super::profiles::Error::Stale);
        }
        if resolved {
            self.known.remove(local);
        } else {
            self.known.insert(local.clone());
        }
        Ok(())
    }
    /// Unknown outcomes are absent from both sets. They cannot erase an earlier
    /// 404. Resolution wins when the same pass first saw absence then repaired it.
    pub fn observe(
        &mut self,
        locals: &[LocalProfileId],
        enumerated: bool,
        absent: &BTreeSet<LocalProfileId>,
        resolved: &BTreeSet<LocalProfileId>,
    ) -> Result<(), super::profiles::Error> {
        let union: BTreeSet<_> = self
            .known
            .iter()
            .chain(locals)
            .chain(absent)
            .chain(resolved)
            .cloned()
            .collect();
        let validate = |ids: Vec<LocalProfileId>| {
            super::profiles::Locals {
                assignable: ids
                    .into_iter()
                    .map(|id| Local {
                        is_default: id.as_str() == "Default",
                        id,
                        name: String::new(),
                    })
                    .collect(),
                mappings: BTreeMap::new(),
                pending: BTreeMap::new(),
            }
            .validate()
        };
        validate(locals.to_vec())?;
        validate(union.into_iter().collect())?;
        let mut next = self.known.clone();
        if enumerated {
            let locals: BTreeSet<_> = locals.iter().collect();
            next.retain(|id| locals.contains(id));
        }
        next.extend(absent.iter().cloned());
        next.retain(|id| !resolved.contains(id));
        self.known = next;
        self.view = None;
        Ok(())
    }
}
