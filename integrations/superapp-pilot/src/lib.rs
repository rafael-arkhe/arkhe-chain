//! Local acceptance pilot. The Rust host is trusted; the WASM guest is not.
use arkhe_verify_core::mmr::{
    verify_inclusion_proof_bytes_checked, InclusionProof, MAX_INCLUSION_PROOF_HASHES,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::OpenOptions,
    io::{Read, Write},
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, RwLock,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use wasmi::{Caller, Config, Engine, Linker, Module, Store, StoreLimits, StoreLimitsBuilder};

pub type Hash = [u8; 32];
pub type Result<T> = std::result::Result<T, String>;
pub const MAX_BYTES: usize = 1024 * 1024;
pub fn hash(b: &[u8]) -> Hash {
    Sha256::digest(b).into()
}
fn bytes(out: &mut Vec<u8>, b: &[u8]) -> Result<()> {
    if b.len() > MAX_BYTES {
        return Err("field too large".into());
    }
    let n = u32::try_from(b.len()).map_err(|_| "length overflow")?;
    out.extend_from_slice(&n.to_be_bytes());
    out.extend_from_slice(b);
    Ok(())
}
fn strings(out: &mut Vec<u8>, v: &[String]) -> Result<()> {
    if v.len() > 64 {
        return Err("too many entries".into());
    }
    out.extend_from_slice(
        &u32::try_from(v.len())
            .map_err(|_| "count overflow")?
            .to_be_bytes(),
    );
    for s in v {
        bytes(out, s.as_bytes())?;
    }
    Ok(())
}
fn verify(k: &Hash, msg: &[u8], sig: &[u8]) -> bool {
    let (Ok(k), Ok(s)) = (VerifyingKey::from_bytes(k), Signature::from_slice(sig)) else {
        return false;
    };
    k.verify_strict(msg, &s).is_ok()
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub publisher: Hash,
    pub bundle_digest: Hash,
    pub imports: Vec<String>,
    pub permissions: Vec<String>,
    pub signature: Vec<u8>,
}
impl Manifest {
    pub fn unsigned_bytes(&self) -> Result<Vec<u8>> {
        let mut o = b"ARKHE:PILOT:MANIFEST:1\0".to_vec();
        bytes(&mut o, &self.publisher)?;
        bytes(&mut o, &self.bundle_digest)?;
        strings(&mut o, &self.imports)?;
        strings(&mut o, &self.permissions)?;
        Ok(o)
    }
    pub fn sign(&mut self, key: &SigningKey) -> Result<()> {
        self.publisher = key.verifying_key().to_bytes();
        self.signature = key.sign(&self.unsigned_bytes()?).to_bytes().to_vec();
        Ok(())
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    pub root: Hash,
    pub count: usize,
    pub epoch: u64,
    pub signature: Vec<u8>,
}
impl Checkpoint {
    pub fn unsigned_bytes(&self) -> Vec<u8> {
        let mut o = b"ARKHE:PILOT:CHECKPOINT:1\0".to_vec();
        o.extend_from_slice(&self.root);
        o.extend_from_slice(&(self.count as u64).to_be_bytes());
        o.extend_from_slice(&self.epoch.to_be_bytes());
        o
    }
    pub fn sign(&mut self, key: &SigningKey) {
        self.signature = key.sign(&self.unsigned_bytes()).to_bytes().to_vec();
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub max_age_seconds: u64,
    pub fuel: u64,
    pub memory_bytes: usize,
    pub allowed_apis: Vec<String>,
}
impl Policy {
    pub fn digest(&self) -> Result<Hash> {
        let mut o = b"ARKHE:PILOT:POLICY:1\0".to_vec();
        o.extend_from_slice(&self.max_age_seconds.to_be_bytes());
        o.extend_from_slice(&self.fuel.to_be_bytes());
        o.extend_from_slice(&(self.memory_bytes as u64).to_be_bytes());
        strings(&mut o, &self.allowed_apis)?;
        Ok(hash(&o))
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustRoot {
    pub publisher_keys: Vec<Hash>,
    pub checkpoint_keys: Vec<Hash>,
    pub gate_keys: Vec<Hash>,
    pub policy: Policy,
}
impl TrustRoot {
    fn fingerprint(&self) -> Result<Hash> {
        Ok(hash(&serde_json::to_vec(self).map_err(|e| e.to_string())?))
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Artifact {
    pub manifest: Manifest,
    pub bundle: Vec<u8>,
    pub checkpoint: Checkpoint,
    pub leaf_index: usize,
    pub proof: InclusionProof,
}
pub trait Clock: Send + Sync {
    fn now(&self) -> u64;
}
pub struct SystemClock;
impl Clock for SystemClock {
    fn now(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("host clock before epoch")
            .as_secs()
    }
}
static NEXT_CLIENT: AtomicU64 = AtomicU64::new(1);
#[derive(Clone)]
pub struct Client {
    trust: Arc<RwLock<TrustRoot>>,
    clock: Arc<dyn Clock>,
    log: PathBuf,
    id: u64,
}
/// Only the trusted host can create or pass this capability. Guest never receives it.
pub struct AdmissionToken {
    artifact: Artifact,
    trust_digest: Hash,
    issued_at: u64,
    expires_at: u64,
    executable: bool,
    client_id: u64,
    consent: Vec<String>,
}
impl AdmissionToken {
    pub fn can_query(&self) -> bool {
        true
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    pub epoch: u64,
    pub api: String,
    pub allowed: bool,
    pub reason: String,
}
impl Client {
    pub fn new(trust: TrustRoot, clock: Arc<dyn Clock>, log: PathBuf) -> Self {
        Self {
            trust: Arc::new(RwLock::new(trust)),
            clock,
            log,
            id: NEXT_CLIENT.fetch_add(1, Ordering::Relaxed),
        }
    }
    pub fn replace_trust(&self, trust: TrustRoot) {
        *self.trust.write().expect("trust lock") = trust;
    }
    pub fn admit(&self, artifact: &Artifact, consent: Vec<String>) -> Result<AdmissionToken> {
        let t = self.trust.read().map_err(|_| "trust lock")?;
        let now = self.clock.now();
        let m = &artifact.manifest;
        let cp = &artifact.checkpoint;
        if artifact.bundle.len() > MAX_BYTES {
            return Err("bundle too large".into());
        }
        if !t.publisher_keys.contains(&m.publisher)
            || !verify(&m.publisher, &m.unsigned_bytes()?, &m.signature)
        {
            return Err("publisher signature not trusted".into());
        }
        if hash(&artifact.bundle) != m.bundle_digest {
            return Err("bundle digest mismatch".into());
        }
        if cp.count == 0
            || cp.count > 1_000_000
            || artifact.proof.hashes.len() > MAX_INCLUSION_PROOF_HASHES
            || artifact.proof.total_leaves != cp.count as u64
            || artifact.proof.leaf_index != artifact.leaf_index as u64
        {
            return Err("MMR limits".into());
        }
        if !t
            .checkpoint_keys
            .iter()
            .any(|k| verify(k, &cp.unsigned_bytes(), &cp.signature))
        {
            return Err("checkpoint signature not trusted".into());
        }
        verify_inclusion_proof_bytes_checked(&m.unsigned_bytes()?, &artifact.proof, &cp.root)
            .map_err(|_| "MMR inclusion invalid".to_string())?;
        if cp.epoch > now {
            return Err("checkpoint in future".into());
        }
        let expires_at = cp
            .epoch
            .checked_add(t.policy.max_age_seconds)
            .ok_or("expiry overflow")?;
        Ok(AdmissionToken {
            artifact: artifact.clone(),
            trust_digest: t.fingerprint()?,
            issued_at: now,
            expires_at,
            executable: now <= expires_at,
            client_id: self.id,
            consent,
        })
    }
    pub fn can_execute(&self, token: &AdmissionToken) -> bool {
        self.validate(token).is_ok()
    }
    pub fn status(&self, token: &AdmissionToken) -> &'static str {
        if self.can_execute(token) {
            "ADMITTED"
        } else {
            "EVIDENCE_DEGRADED"
        }
    }
    fn validate(&self, token: &AdmissionToken) -> Result<()> {
        let t = self.trust.read().map_err(|_| "trust lock")?;
        let now = self.clock.now();
        if token.client_id != self.id {
            return Err("different client".into());
        }
        if token.trust_digest != t.fingerprint()? {
            return Err("trust or policy changed".into());
        }
        if now < token.issued_at || now > token.expires_at || !token.executable {
            return Err("EVIDENCE_DEGRADED: checkpoint expired or clock rollback".into());
        }
        Ok(())
    }
    fn append(&self, event: &Event) -> Result<()> {
        let mut line = serde_json::to_vec(event).map_err(|e| e.to_string())?;
        line.push(b'\n');
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.log)
            .map_err(|e| e.to_string())?;
        file.write_all(&line)
            .and_then(|_| file.sync_all())
            .map_err(|e| e.to_string())
    }
    pub fn call_api(&self, token: &AdmissionToken, api: &str) -> Result<i32> {
        let check = self.validate(token).and_then(|_| {
            let t = self.trust.read().map_err(|_| "trust lock")?;
            if !token.artifact.manifest.permissions.iter().any(|p| p == api) {
                return Err("api not declared".into());
            }
            if !token.consent.iter().any(|p| p == api) {
                return Err("user consent missing".into());
            }
            if !t.policy.allowed_apis.iter().any(|p| p == api) {
                return Err("api denied by policy".into());
            }
            Ok(())
        });
        let event = Event {
            epoch: self.clock.now(),
            api: api.into(),
            allowed: check.is_ok(),
            reason: check
                .as_ref()
                .err()
                .cloned()
                .unwrap_or_else(|| "allowed".into()),
        };
        // Logging failure prevents even allowed calls. No physical device API in pilot.
        self.append(&event)?;
        check?;
        Ok(1)
    }
    pub fn execute_candidate(&self, token: &AdmissionToken, candidate: &[u8]) -> Result<i32> {
        self.validate(token)?;
        if hash(candidate) != token.artifact.manifest.bundle_digest {
            return Err("bundle substituted".into());
        }
        // Execute the immutable owned copy, never reread a URL or path after admission.
        self.execute(token)
    }
    pub fn execute(&self, token: &AdmissionToken) -> Result<i32> {
        self.validate(token)?;
        let policy = self.trust.read().map_err(|_| "trust lock")?.policy.clone();
        let mut config = Config::default();
        config.consume_fuel(true);
        let engine = Engine::new(&config);
        let module = Module::new(&engine, &token.artifact.bundle[..]).map_err(|e| e.to_string())?;
        for import in module.imports() {
            let name = format!("{}.{}", import.module(), import.name());
            if !token.artifact.manifest.imports.contains(&name)
                || !matches!(name.as_str(), "arkhe.camera" | "arkhe.contacts")
            {
                return Err(format!("import not admitted: {name}"));
            }
        }
        struct Host<'a> {
            client: &'a Client,
            token: &'a AdmissionToken,
            limits: StoreLimits,
            log_failed: bool,
        }
        let host = Host {
            client: self,
            token,
            limits: StoreLimitsBuilder::new()
                .memory_size(policy.memory_bytes)
                .table_elements(1024)
                .instances(1)
                .memories(1)
                .tables(1)
                .build(),
            log_failed: false,
        };
        let mut store = Store::new(&engine, host);
        store.limiter(|h| &mut h.limits);
        store.set_fuel(policy.fuel).map_err(|e| e.to_string())?;
        let mut linker = Linker::<Host<'_>>::new(&engine);
        for api in ["camera", "contacts"] {
            linker
                .func_wrap(
                    "arkhe",
                    api,
                    move |mut caller: Caller<'_, Host<'_>>| -> i32 {
                        let h = caller.data();
                        match h.client.call_api(h.token, api) {
                            Ok(v) => v,
                            Err(_) => {
                                caller.data_mut().log_failed = true;
                                -1
                            }
                        }
                    },
                )
                .map_err(|e| e.to_string())?;
        }
        self.validate(token)?;
        let instance = linker
            .instantiate(&mut store, &module)
            .and_then(|p| p.start(&mut store))
            .map_err(|e| e.to_string())?;
        let run = instance
            .get_typed_func::<(), i32>(&store, "run")
            .map_err(|e| e.to_string())?;
        let value = run.call(&mut store, ()).map_err(|e| e.to_string())?;
        if store.data().log_failed {
            return Err("guest API denied; see durable audit".into());
        }
        self.validate(token)?;
        Ok(value)
    }
}
/// Timeout explícito de conexão TCP/TLS para obtenção de artefato HTTP.
pub const ARTIFACT_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
/// Timeout total da requisição HTTP para obtenção de artefato.
pub const ARTIFACT_TOTAL_TIMEOUT: Duration = Duration::from_secs(3);

fn is_forbidden_ipv4(v4: std::net::Ipv4Addr) -> bool {
    v4.is_link_local() || v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast()
}

fn is_forbidden_link_local_or_metadata_host(host: &str) -> bool {
    let normalized = host.trim_end_matches('.');
    if normalized.eq_ignore_ascii_case("metadata.google.internal")
        || normalized.eq_ignore_ascii_case("metadata.goog")
        || normalized.eq_ignore_ascii_case("metadata")
        || normalized.eq_ignore_ascii_case("metadata.aws.internal")
        || normalized.eq_ignore_ascii_case("instance-data")
    {
        return true;
    }
    let bare = normalized
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(normalized);
    match bare.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => is_forbidden_ipv4(v4),
        Ok(std::net::IpAddr::V6(v6)) => {
            if v6.is_unspecified() || v6.is_multicast() {
                return true;
            }
            let segs = v6.segments();
            if (segs[0] & 0xffc0) == 0xfe80 {
                return true;
            }
            // Endpoint IPv6 AWS IMDSv2 (fd00:ec2::254)
            if v6 == std::net::Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254) {
                return true;
            }
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_forbidden_ipv4(v4);
            }
            let is_v4_compat = segs[0] == 0
                && segs[1] == 0
                && segs[2] == 0
                && segs[3] == 0
                && segs[4] == 0
                && segs[5] == 0;
            if is_v4_compat {
                let v4 = std::net::Ipv4Addr::new(
                    (segs[6] >> 8) as u8,
                    (segs[6] & 0xff) as u8,
                    (segs[7] >> 8) as u8,
                    (segs[7] & 0xff) as u8,
                );
                return is_forbidden_ipv4(v4);
            }
            false
        }
        Err(_) => false,
    }
}

fn is_strict_loopback_host(host: &str) -> bool {
    let normalized = host.trim_end_matches('.');
    if normalized.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let bare = normalized
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(normalized);
    match bare.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(v4)) => v4 == std::net::Ipv4Addr::LOCALHOST,
        Ok(std::net::IpAddr::V6(v6)) => v6 == std::net::Ipv6Addr::LOCALHOST,
        Err(_) => false,
    }
}

fn authority_contains_at(url: &str) -> bool {
    if let Some((_, rest)) = url.split_once("://") {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
        return authority.contains('@');
    }
    false
}

/// Valida de forma fail-closed a URL de obtenção do artefato HTTP contra credenciais
/// embutidas (`userinfo`), esquemas inseguros fora de loopback estrito e destinos
/// link-local, multicast, unspecified ou de metadados de nuvem (mesmo sob `https://`).
pub fn validate_artifact_url(url: &str) -> Result<()> {
    if url.is_empty() || url.trim() != url || url.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("FAIL_CLOSED: URL do artefato vazia ou com caracteres de controle".into());
    }
    if authority_contains_at(url) {
        return Err("FAIL_CLOSED: URL do artefato não pode conter credenciais (userinfo)".into());
    }
    let parsed = reqwest::Url::parse(url).map_err(|e| e.to_string())?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("FAIL_CLOSED: URL do artefato não pode conter credenciais (userinfo)".into());
    }
    let scheme = parsed.scheme();
    if scheme != "https" && scheme != "http" {
        return Err("HTTPS required outside loopback".into());
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| "FAIL_CLOSED: URL do artefato sem host".to_string())?;
    if host.trim_end_matches('.').is_empty() {
        return Err("FAIL_CLOSED: URL do artefato sem host".into());
    }
    if is_forbidden_link_local_or_metadata_host(host) {
        return Err("FAIL_CLOSED: destino link-local, multicast ou de metadados proibido".into());
    }
    if scheme == "http" && !is_strict_loopback_host(host) {
        return Err("HTTPS required outside loopback".into());
    }
    Ok(())
}

/// Real HTTP transport with timeout and response bound; no alternate source on failure.
pub fn fetch_artifact(url: &str) -> Result<Artifact> {
    validate_artifact_url(url)?;
    let client = reqwest::blocking::Client::builder()
        .connect_timeout(ARTIFACT_CONNECT_TIMEOUT)
        .timeout(ARTIFACT_TOTAL_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| e.to_string())?;
    let response = client
        .get(url)
        .send()
        .and_then(|r| r.error_for_status())
        .map_err(|e| format!("provider unavailable; no fallback: {e}"))?;
    let max_body = MAX_BYTES * 8;
    if response
        .content_length()
        .is_some_and(|n| n > max_body as u64)
    {
        return Err("response too large".into());
    }
    let mut b = Vec::new();
    response
        .take((max_body + 1) as u64)
        .read_to_end(&mut b)
        .map_err(|e| e.to_string())?;
    if b.len() > max_body {
        return Err("response too large".into());
    }
    serde_json::from_slice(&b).map_err(|e| e.to_string())
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidencePackage {
    pub version: u32,
    pub artifact: Artifact,
    pub policy: Policy,
    pub policy_digest: Hash,
    pub evaluated_at: u64,
    pub decision: String,
    pub consent: Vec<String>,
    pub events: Vec<Event>,
    pub gate_pubkey: Hash,
    pub gate_signature: Vec<u8>,
}
impl EvidencePackage {
    pub fn unsigned_bytes(&self) -> Result<Vec<u8>> {
        let mut o = b"ARKHE:PILOT:PACKAGE:1\0".to_vec();
        let a = &self.artifact;
        o.extend_from_slice(&self.version.to_be_bytes());
        bytes(&mut o, &a.manifest.unsigned_bytes()?)?;
        bytes(&mut o, &a.manifest.signature)?;
        bytes(&mut o, &a.bundle)?;
        bytes(&mut o, &a.checkpoint.unsigned_bytes())?;
        bytes(&mut o, &a.checkpoint.signature)?;
        o.extend_from_slice(&(a.leaf_index as u64).to_be_bytes());
        if a.proof.hashes.len() > 128 || a.proof.hashes.len() != a.proof.directions.len() {
            return Err("proof too long".into());
        }
        bytes(&mut o, a.proof.profile.as_bytes())?;
        o.extend_from_slice(&a.proof.leaf_index.to_be_bytes());
        o.extend_from_slice(&a.proof.total_leaves.to_be_bytes());
        o.extend_from_slice(&(a.proof.hashes.len() as u32).to_be_bytes());
        for (h, dir) in a.proof.hashes.iter().zip(a.proof.directions.iter()) {
            bytes(&mut o, dir.as_bytes())?;
            bytes(&mut o, h)?;
        }
        bytes(&mut o, &self.policy.digest()?)?;
        bytes(&mut o, &self.policy_digest)?;
        o.extend_from_slice(&self.evaluated_at.to_be_bytes());
        bytes(&mut o, self.decision.as_bytes())?;
        strings(&mut o, &self.consent)?;
        if self.events.len() > 1024 {
            return Err("too many events".into());
        }
        o.extend_from_slice(&(self.events.len() as u32).to_be_bytes());
        for e in &self.events {
            o.extend_from_slice(&e.epoch.to_be_bytes());
            bytes(&mut o, e.api.as_bytes())?;
            o.push(u8::from(e.allowed));
            bytes(&mut o, e.reason.as_bytes())?;
        }
        bytes(&mut o, &self.gate_pubkey)?;
        Ok(o)
    }
    pub fn sign(&mut self, key: &SigningKey) -> Result<()> {
        self.gate_pubkey = key.verifying_key().to_bytes();
        self.gate_signature = key.sign(&self.unsigned_bytes()?).to_bytes().to_vec();
        Ok(())
    }
}

/// Reproducible PUBLIC TEST KEYS only. Never use for real trust or private data.
pub mod demo {
    use super::*;
    use arkhe_verify_core::mmr::Mmr;
    pub fn fixture(now: u64) -> (Artifact, TrustRoot, SigningKey) {
        let publisher = SigningKey::from_bytes(&[11; 32]);
        let cp_key = SigningKey::from_bytes(&[22; 32]);
        let gate = SigningKey::from_bytes(&[33; 32]);
        let bundle = wat::parse_str("(module (import \"arkhe\" \"camera\" (func $camera (result i32))) (func (export \"run\") (result i32) call $camera))").unwrap();
        let mut manifest = Manifest {
            publisher: [0; 32],
            bundle_digest: hash(&bundle),
            imports: vec!["arkhe.camera".into()],
            permissions: vec!["camera".into()],
            signature: vec![],
        };
        manifest.sign(&publisher).unwrap();
        let leaves = vec![
            b"previous evidence".to_vec(),
            manifest.unsigned_bytes().unwrap(),
            b"other evidence".to_vec(),
        ];
        let mmr = Mmr::from_raw_leaves(&leaves);
        let root = mmr.root();
        let proof = mmr.generate_proof(1).unwrap();
        let mut checkpoint = Checkpoint {
            root,
            count: leaves.len(),
            epoch: now,
            signature: vec![],
        };
        checkpoint.sign(&cp_key);
        let artifact = Artifact {
            manifest,
            bundle,
            checkpoint,
            leaf_index: 1,
            proof,
        };
        let trust = TrustRoot {
            publisher_keys: vec![publisher.verifying_key().to_bytes()],
            checkpoint_keys: vec![cp_key.verifying_key().to_bytes()],
            gate_keys: vec![gate.verifying_key().to_bytes()],
            policy: Policy {
                max_age_seconds: 300,
                fuel: 100_000,
                memory_bytes: 1024 * 1024,
                allowed_apis: vec!["camera".into()],
            },
        };
        (artifact, trust, gate)
    }
}
