#![deny(unsafe_code)]

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ExecError {
    #[error("escopo duplicado: {0}")]
    DuplicateScope(String),
    #[error("escopo não encontrado: {0}")]
    NotFound(String),
    #[error("spec inválida: {0}")]
    InvalidSpec(String),
    #[error("escopo congelado: {0}")]
    Frozen(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Scope {
    Worker,
    Attempt,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScopeSpec {
    pub name: String,
    pub scope: Scope,
    pub env: Vec<(String, String)>,
}

impl ScopeSpec {
    #[must_use]
    pub fn new(name: impl Into<String>, scope: Scope) -> Self {
        Self {
            name: name.into(),
            scope,
            env: Vec::new(),
        }
    }

    #[must_use]
    pub fn with_env(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.env.push((key.into(), value.into()));
        self
    }

    #[must_use]
    pub fn record_hash(&self) -> [u8; 32] {
        let mut h = blake3::Hasher::new_derive_key("arkhe-exec-spec-v1");
        h.update(self.name.as_bytes());
        h.update(&[match self.scope {
            Scope::Worker => 0,
            Scope::Attempt => 1,
        }]);
        for (k, v) in &self.env {
            h.update(&(k.len() as u64).to_le_bytes());
            h.update(k.as_bytes());
            h.update(&(v.len() as u64).to_le_bytes());
            h.update(v.as_bytes());
        }
        *h.finalize().as_bytes()
    }
}

#[derive(Debug)]
pub struct ExecScope {
    pub id: String,
    pub spec: ScopeSpec,
    pub record_hash: [u8; 32],
    pub attempts: u32,
    frozen: bool,
    state: HashMap<String, String>,
}

impl ExecScope {
    pub fn new(id: impl Into<String>, spec: ScopeSpec) -> Result<Self, ExecError> {
        if spec.name.trim().is_empty() {
            return Err(ExecError::InvalidSpec("nome vazio".into()));
        }
        let record_hash = spec.record_hash();
        Ok(Self {
            id: id.into(),
            spec,
            record_hash,
            attempts: 0,
            frozen: false,
            state: HashMap::new(),
        })
    }

    pub fn run_attempt(&mut self) -> Result<u32, ExecError> {
        if self.frozen {
            return Err(ExecError::Frozen(self.id.clone()));
        }
        self.attempts += 1;
        Ok(self.attempts)
    }

    pub fn set(
        &mut self,
        key: impl Into<String>,
        value: impl Into<String>,
    ) -> Result<(), ExecError> {
        if self.frozen {
            return Err(ExecError::Frozen(self.id.clone()));
        }
        self.state.insert(key.into(), value.into());
        Ok(())
    }

    #[must_use]
    pub fn get(&self, key: &str) -> Option<&str> {
        self.state.get(key).map(String::as_str)
    }

    pub fn freeze(&mut self) {
        self.frozen = true;
    }

    #[must_use]
    pub fn is_frozen(&self) -> bool {
        self.frozen
    }

    #[must_use]
    pub fn state_len(&self) -> usize {
        self.state.len()
    }
}

#[derive(Debug, Default)]
pub struct ExecRegistry {
    scopes: HashMap<String, ExecScope>,
}

impl ExecRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.scopes.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.scopes.is_empty()
    }

    pub fn create(&mut self, id: impl Into<String>, spec: ScopeSpec) -> Result<(), ExecError> {
        let id_string = id.into();
        if self.scopes.contains_key(&id_string) {
            return Err(ExecError::DuplicateScope(id_string));
        }
        let scope = ExecScope::new(id_string.clone(), spec)?;
        self.scopes.insert(id_string, scope);
        Ok(())
    }

    pub fn get(&self, id: &str) -> Result<&ExecScope, ExecError> {
        self.scopes
            .get(id)
            .ok_or_else(|| ExecError::NotFound(id.to_string()))
    }

    pub fn get_mut(&mut self, id: &str) -> Result<&mut ExecScope, ExecError> {
        self.scopes
            .get_mut(id)
            .ok_or_else(|| ExecError::NotFound(id.to_string()))
    }

    pub fn remove(&mut self, id: &str) -> Result<ExecScope, ExecError> {
        self.scopes
            .remove(id)
            .ok_or_else(|| ExecError::NotFound(id.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worker_scope_reuses() {
        let mut scope = ExecScope::new("w", ScopeSpec::new("w", Scope::Worker)).unwrap();
        assert_eq!(scope.run_attempt().unwrap(), 1);
        assert_eq!(scope.run_attempt().unwrap(), 2);
        assert_eq!(scope.attempts, 2);
    }

    #[test]
    fn attempt_scope_fresh() {
        let spec = ScopeSpec::new("a", Scope::Attempt);
        let s1 = ExecScope::new("a", spec.clone()).unwrap();
        let s2 = ExecScope::new("a", spec).unwrap();
        assert_eq!(s1.attempts, 0);
        assert_eq!(s2.attempts, 0);
    }

    #[test]
    fn isolation_between_scopes() {
        let mut reg = ExecRegistry::new();
        reg.create("a", ScopeSpec::new("a", Scope::Worker)).unwrap();
        reg.create("b", ScopeSpec::new("b", Scope::Worker)).unwrap();

        reg.get_mut("a").unwrap().set("k", "va").unwrap();
        reg.get_mut("b").unwrap().set("k", "vb").unwrap();

        assert_eq!(reg.get("a").unwrap().get("k"), Some("va"));
        assert_eq!(reg.get("b").unwrap().get("k"), Some("vb"));
    }

    #[test]
    fn invalid_spec_is_fail_closed() {
        let spec = ScopeSpec::new("", Scope::Worker);
        assert!(matches!(
            ExecScope::new("x", spec),
            Err(ExecError::InvalidSpec(_))
        ));
    }

    #[test]
    fn record_hash_deterministic() {
        let a = ScopeSpec::new("name", Scope::Worker);
        let b = ScopeSpec::new("name", Scope::Worker);
        let c = ScopeSpec::new("name", Scope::Attempt);
        assert_eq!(a.record_hash(), b.record_hash());
        assert_ne!(a.record_hash(), c.record_hash());
    }

    #[test]
    fn env_affects_hash() {
        let a = ScopeSpec::new("n", Scope::Worker);
        let b = ScopeSpec::new("n", Scope::Worker).with_env("K", "V");
        assert_ne!(a.record_hash(), b.record_hash());
    }

    #[test]
    fn frozen_rejects_mutations() {
        let mut scope = ExecScope::new("x", ScopeSpec::new("x", Scope::Worker)).unwrap();
        scope.freeze();
        assert!(scope.is_frozen());
        assert!(matches!(scope.set("k", "v"), Err(ExecError::Frozen(_))));
        assert!(matches!(scope.run_attempt(), Err(ExecError::Frozen(_))));
    }

    #[test]
    fn duplicate_scope_rejected() {
        let mut reg = ExecRegistry::new();
        reg.create("dup", ScopeSpec::new("dup", Scope::Worker))
            .unwrap();
        assert!(matches!(
            reg.create("dup", ScopeSpec::new("dup", Scope::Worker)),
            Err(ExecError::DuplicateScope(_))
        ));
    }

    #[test]
    fn remove_returns_scope() {
        let mut reg = ExecRegistry::new();
        reg.create("x", ScopeSpec::new("x", Scope::Worker)).unwrap();
        let removed = reg.remove("x").unwrap();
        assert_eq!(removed.id, "x");
        assert!(reg.is_empty());
    }

    #[test]
    fn env_is_part_of_spec_and_persists() {
        let spec = ScopeSpec::new("n", Scope::Worker)
            .with_env("KEY", "VALUE")
            .with_env("OTHER", "X");
        let scope = ExecScope::new("n", spec).unwrap();
        assert_eq!(scope.spec.env.len(), 2);
        assert_eq!(scope.spec.env[0], ("KEY".into(), "VALUE".into()));
    }
}
