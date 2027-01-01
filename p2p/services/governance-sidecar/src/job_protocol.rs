//! Acoplamento executável de **`ARKHE-JOB-PROTOCOL-v0.1`** no `governance-sidecar` com o
//! `arkhe-warden` (IPC Unix `SO_PEERCRED` e store SQLite WAL append-only `revoked_grants`)
//! e verificação criptográfica Ed25519 independente (`I-09`, `I-10`, `I-12`, `I-15`).

use arkhe_core::{
    hash_domain, AddressCheckEvidence, AddressChecker, CallToken, CallTokenSigner, JobDescriptor,
    JobProtocolEngine, JobProtocolError, JobReceipt, JobReceiptVerifier, RevokedTokenRecord,
    WardenGate, WorkerTerminationProof, ERR_REVOKED_AT_USE,
};
use arkhe_kya_status::{AtomicStatusListRevalidator, AtomicStatusRevalidationError};
use arkhe_warden::{
    decode_warden_line, encode_warden_line, CheckGrantRequest, GrantCheckDecision, GrantDenyReason,
    InitialWardenMode, SqliteWardenStore, WardenCommand, WardenError, WardenResponse,
    DEFAULT_WARDEN_IPC_TIMEOUT, MAX_WARDEN_IPC_LINE_BYTES,
};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const ADDRESS_CHECK_DOMAIN: &str = "ARKHE:JOB-PROTOCOL:v0.1:CHECK_ADDRESS";
const TOKEN_ID_DOMAIN: &str = "ARKHE:JOB-PROTOCOL:v0.1:TOKEN_ID";

/// Verificador fail-closed de `CHECK_ADDRESS` baseado em política explícita de provedores e
/// validação de formato de endereço (`I-09`, `P2P-AC19`).
#[derive(Debug, Clone)]
pub struct AllowlistAddressChecker {
    allowed_endpoints: BTreeMap<String, BTreeSet<String>>,
}

impl AllowlistAddressChecker {
    /// Cria um verificador vazio (fail-closed até que provedores autorizados sejam registrados).
    pub fn new() -> Self {
        Self {
            allowed_endpoints: BTreeMap::new(),
        }
    }

    /// Registra o par `(provider_did, provider_address)` como autorizado em `CHECK_ADDRESS`.
    pub fn allow_provider(&mut self, provider_did: impl Into<String>, address: impl Into<String>) {
        self.allowed_endpoints
            .entry(provider_did.into())
            .or_default()
            .insert(address.into());
    }
}

impl Default for AllowlistAddressChecker {
    fn default() -> Self {
        Self::new()
    }
}

impl AddressChecker for AllowlistAddressChecker {
    fn check_address(
        &self,
        descriptor: &JobDescriptor,
        now_unix: u64,
    ) -> Result<AddressCheckEvidence, JobProtocolError> {
        let addr = descriptor.provider_address.trim();
        let valid_scheme = addr.starts_with("/ip4/")
            || addr.starts_with("/ip6/")
            || addr.starts_with("/dns4/")
            || addr.starts_with("/dns6/")
            || addr.starts_with("https://");
        if !valid_scheme {
            return Err(JobProtocolError::AddressCheckRejected {
                job_id: descriptor.job_id.clone(),
                reason: format!("endereço de provedor inválido ou não roteável: '{addr}'"),
            });
        }

        let Some(allowed_addrs) = self.allowed_endpoints.get(&descriptor.provider_did) else {
            return Err(JobProtocolError::AddressCheckRejected {
                job_id: descriptor.job_id.clone(),
                reason: format!(
                    "provedor '{}' não consta na política de CHECK_ADDRESS",
                    descriptor.provider_did
                ),
            });
        };

        if !allowed_addrs.contains(addr) {
            return Err(JobProtocolError::AddressCheckRejected {
                job_id: descriptor.job_id.clone(),
                reason: format!(
                    "endereço '{addr}' não autorizado para provedor '{}'",
                    descriptor.provider_did
                ),
            });
        }

        let payload = format!(
            "{}|{}|{}|{}",
            descriptor.job_id, descriptor.provider_did, addr, now_unix
        );
        Ok(AddressCheckEvidence {
            job_id: descriptor.job_id.clone(),
            provider_did: descriptor.provider_did.clone(),
            provider_address: addr.to_owned(),
            checked_at: now_unix,
            evidence_digest: hash_domain(ADDRESS_CHECK_DOMAIN, payload.as_bytes()),
        })
    }
}

/// Emissor Ed25519 de `CallToken` e verificador independente de `JobReceipt` e
/// `WorkerTerminationProof` para o `governance-sidecar` (`I-09`, `I-10`, `I-15`).
#[derive(Clone)]
pub struct Ed25519JobProtocolCrypto {
    issuer_id: String,
    issuer_signing_key: SigningKey,
    provider_keys: BTreeMap<String, VerifyingKey>,
}

impl Ed25519JobProtocolCrypto {
    /// Cria o emissor/verificador com a chave do sidecar e registro explícito de chaves públicas
    /// de provedores/workers.
    pub fn new(
        issuer_id: impl Into<String>,
        issuer_signing_key: SigningKey,
        provider_keys: BTreeMap<String, VerifyingKey>,
    ) -> Self {
        Self {
            issuer_id: issuer_id.into(),
            issuer_signing_key,
            provider_keys,
        }
    }

    /// Registra a chave pública Ed25519 de um provedor/worker.
    pub fn register_provider_key(&mut self, provider_did: impl Into<String>, key: VerifyingKey) {
        self.provider_keys.insert(provider_did.into(), key);
    }

    /// Assina um [`JobReceipt`] com a chave Ed25519 do provedor (auxiliar de protocolo/testes).
    pub fn sign_receipt(mut receipt: JobReceipt, provider_key: &SigningKey) -> JobReceipt {
        let digest = receipt.signing_digest();
        let sig = provider_key.sign(digest.as_bytes());
        receipt.provider_signature_hex = hex::encode(sig.to_bytes());
        receipt
    }

    /// Assina uma [`WorkerTerminationProof`] com a chave Ed25519 do worker.
    pub fn sign_termination_proof(
        mut proof: WorkerTerminationProof,
        worker_key: &SigningKey,
    ) -> WorkerTerminationProof {
        let digest = proof.signing_digest();
        let sig = worker_key.sign(digest.as_bytes());
        proof.signature_hex = hex::encode(sig.to_bytes());
        proof
    }
}

fn parse_ed25519_sig_hex(sig_hex: &str) -> Result<Signature, String> {
    let raw = hex::decode(sig_hex).map_err(|e| format!("hex de assinatura inválido: {e}"))?;
    let bytes: [u8; 64] = raw
        .try_into()
        .map_err(|_| "assinatura Ed25519 deve ter exatamente 64 bytes".to_string())?;
    Ok(Signature::from_bytes(&bytes))
}

impl CallTokenSigner for Ed25519JobProtocolCrypto {
    fn issue_token(
        &self,
        descriptor: &JobDescriptor,
        nonce: &str,
        issued_at: u64,
        expires_at: u64,
    ) -> Result<CallToken, JobProtocolError> {
        let token_seed = format!(
            "{}|{}|{}|{}|{}|{}",
            descriptor.job_id,
            descriptor.provider_did,
            descriptor.scope_digest.to_hex(),
            nonce,
            issued_at,
            expires_at
        );
        let token_id = format!(
            "ctok-{}",
            &hash_domain(TOKEN_ID_DOMAIN, token_seed.as_bytes()).to_hex()[..32]
        );
        let mut token = CallToken {
            token_id,
            job_id: descriptor.job_id.clone(),
            provider_did: descriptor.provider_did.clone(),
            scope_digest: descriptor.scope_digest,
            nonce: nonce.to_owned(),
            issued_at,
            expires_at,
            issuer_id: self.issuer_id.clone(),
            issuer_signature_hex: String::new(),
        };
        let digest = token.signing_digest();
        let sig = self.issuer_signing_key.sign(digest.as_bytes());
        token.issuer_signature_hex = hex::encode(sig.to_bytes());
        Ok(token)
    }

    fn verify_token(&self, token: &CallToken) -> Result<(), JobProtocolError> {
        if token.issuer_id != self.issuer_id {
            return Err(JobProtocolError::InvalidCallToken {
                job_id: token.job_id.clone(),
                reason: format!("emissor de call_token não confiável: '{}'", token.issuer_id),
            });
        }
        let sig = parse_ed25519_sig_hex(&token.issuer_signature_hex).map_err(|reason| {
            JobProtocolError::InvalidCallToken {
                job_id: token.job_id.clone(),
                reason,
            }
        })?;
        let digest = token.signing_digest();
        self.issuer_signing_key
            .verifying_key()
            .verify(digest.as_bytes(), &sig)
            .map_err(|_| JobProtocolError::InvalidCallToken {
                job_id: token.job_id.clone(),
                reason: "assinatura Ed25519 do emissor no call_token inválida".to_string(),
            })
    }
}

impl JobReceiptVerifier for Ed25519JobProtocolCrypto {
    fn verify_receipt(
        &self,
        receipt: &JobReceipt,
        expected_token: &CallToken,
        now_unix: u64,
    ) -> Result<(), JobProtocolError> {
        if receipt.job_id != expected_token.job_id || receipt.token_id != expected_token.token_id {
            return Err(JobProtocolError::ReceiptRejectedProviderQuarantined {
                job_id: expected_token.job_id.clone(),
                provider_did: expected_token.provider_did.clone(),
                reason: "recibo não corresponde ao job_id/token_id esperado".to_string(),
            });
        }
        if now_unix > expected_token.expires_at
            || receipt.issued_at < expected_token.issued_at
            || receipt.issued_at > expected_token.expires_at
        {
            return Err(JobProtocolError::ReceiptRejectedProviderQuarantined {
                job_id: expected_token.job_id.clone(),
                provider_did: expected_token.provider_did.clone(),
                reason: "recibo fora da janela temporal do lease".to_string(),
            });
        }

        let Some(provider_vk) = self.provider_keys.get(&receipt.provider_did) else {
            return Err(JobProtocolError::ReceiptRejectedProviderQuarantined {
                job_id: receipt.job_id.clone(),
                provider_did: receipt.provider_did.clone(),
                reason: format!(
                    "chave pública não registrada para provedor '{}'",
                    receipt.provider_did
                ),
            });
        };

        let sig = parse_ed25519_sig_hex(&receipt.provider_signature_hex).map_err(|reason| {
            JobProtocolError::ReceiptRejectedProviderQuarantined {
                job_id: receipt.job_id.clone(),
                provider_did: receipt.provider_did.clone(),
                reason,
            }
        })?;
        let digest = receipt.signing_digest();
        provider_vk.verify(digest.as_bytes(), &sig).map_err(|_| {
            JobProtocolError::ReceiptRejectedProviderQuarantined {
                job_id: receipt.job_id.clone(),
                provider_did: receipt.provider_did.clone(),
                reason: "assinatura Ed25519 do recibo inválida (possível falsificação)".to_string(),
            }
        })
    }

    fn verify_termination_proof(
        &self,
        proof: &WorkerTerminationProof,
        expected_token: &CallToken,
    ) -> Result<(), JobProtocolError> {
        let Some(worker_vk) = self.provider_keys.get(&proof.worker_did) else {
            return Err(JobProtocolError::StopConfirmationRejected {
                job_id: expected_token.job_id.clone(),
                reason: format!(
                    "chave pública não registrada para worker '{}'",
                    proof.worker_did
                ),
            });
        };
        let sig = parse_ed25519_sig_hex(&proof.signature_hex).map_err(|reason| {
            JobProtocolError::StopConfirmationRejected {
                job_id: expected_token.job_id.clone(),
                reason,
            }
        })?;
        let digest = proof.signing_digest();
        worker_vk.verify(digest.as_bytes(), &sig).map_err(|_| {
            JobProtocolError::StopConfirmationRejected {
                job_id: expected_token.job_id.clone(),
                reason: "assinatura Ed25519 da prova de término do worker inválida".to_string(),
            }
        })
    }
}

/// Adaptador [`WardenGate`] respaldado diretamente pelo store SQLite WAL append-only
/// [`SqliteWardenStore`] (`revoked_grants` protegido por triggers `BEFORE UPDATE/DELETE`).
pub struct SqliteWardenJobGate {
    store: Arc<Mutex<SqliteWardenStore>>,
    actor: String,
}

impl SqliteWardenJobGate {
    /// Cria um portão `WardenGate` sobre um [`SqliteWardenStore`] compartilhado.
    pub fn new(store: Arc<Mutex<SqliteWardenStore>>, actor: impl Into<String>) -> Self {
        Self {
            store,
            actor: actor.into(),
        }
    }

    /// Abre um portão `WardenGate` respaldado pelo store SQLite WAL append-only (`revoked_grants`).
    pub fn open_sqlite_wal(
        db_path: impl AsRef<Path>,
        actor: impl Into<String>,
    ) -> Result<Self, WardenError> {
        let store = SqliteWardenStore::open_with_mode(db_path.as_ref(), InitialWardenMode::Open)?;
        Ok(Self::new(Arc::new(Mutex::new(store)), actor))
    }
}

fn map_warden_error(err: WardenError) -> JobProtocolError {
    match err {
        WardenError::Transport(reason) | WardenError::Protocol(reason) => {
            JobProtocolError::WardenUnavailable { reason }
        }
        WardenError::Timeout => JobProtocolError::WardenUnavailable {
            reason: "timeout IPC ao consultar arkhe-warden".to_string(),
        },
        WardenError::Store(reason) => JobProtocolError::WalPersistence { reason },
        other => JobProtocolError::WardenUnavailable {
            reason: other.to_string(),
        },
    }
}

/// Mapeia de forma exaustiva e fail-closed uma decisão `W1` (`GrantCheckDecision`) do
/// `arkhe-warden` para o erro canônico do protocolo de jobs (sem wildcard `_`).
fn map_check_grant_decision(
    decision: GrantCheckDecision,
    grant_id: &str,
    principal: &str,
) -> Result<(), JobProtocolError> {
    match decision {
        GrantCheckDecision::Allow { .. } => Ok(()),
        GrantCheckDecision::Deny {
            reason: GrantDenyReason::WardenHalted,
            detail,
            ..
        } => Err(JobProtocolError::WardenHalted { reason: detail }),
        GrantCheckDecision::Deny {
            reason: GrantDenyReason::GrantRevoked,
            ..
        } => Err(JobProtocolError::TokenRevoked {
            token_id: grant_id.to_owned(),
        }),
        GrantCheckDecision::Deny {
            reason: GrantDenyReason::PrincipalQuarantined,
            ..
        } => Err(JobProtocolError::ProviderQuarantined {
            provider_did: principal.to_owned(),
        }),
    }
}

impl WardenGate for SqliteWardenJobGate {
    fn check_warden_allowance(
        &self,
        grant_id: &str,
        principal: &str,
        action: &str,
        scope: &str,
        now_unix: u64,
    ) -> Result<(), JobProtocolError> {
        let mut store = self
            .store
            .lock()
            .map_err(|_| JobProtocolError::WardenUnavailable {
                reason: "mutex do store SQLite do Warden envenenado".to_string(),
            })?;
        let req = CheckGrantRequest {
            grant_id: grant_id.to_owned(),
            principal: principal.to_owned(),
            action: action.to_owned(),
            scope: scope.to_owned(),
            now_unix: i64::try_from(now_unix).unwrap_or(i64::MAX),
        };
        let decision = store.check_grant(&req).map_err(map_warden_error)?;
        match decision {
            GrantCheckDecision::Allow { .. } => Ok(()),
            GrantCheckDecision::Deny {
                reason: GrantDenyReason::WardenHalted,
                detail,
                ..
            } => Err(JobProtocolError::WardenHalted { reason: detail }),
            GrantCheckDecision::Deny {
                reason: GrantDenyReason::GrantRevoked,
                ..
            } => Err(JobProtocolError::TokenRevoked {
                token_id: grant_id.to_owned(),
            }),
        }
    }

    fn persist_token_revocation(
        &self,
        token_id: &str,
        principal: &str,
        reason: &str,
        now_unix: u64,
    ) -> Result<RevokedTokenRecord, JobProtocolError> {
        let mut store = self
            .store
            .lock()
            .map_err(|_| JobProtocolError::WalPersistence {
                reason: "mutex do store SQLite do Warden envenenado".to_string(),
            })?;
        let rec = store
            .revoke_grant(
                token_id,
                principal,
                reason,
                &self.actor,
                i64::try_from(now_unix).unwrap_or(i64::MAX),
            )
            .map_err(map_warden_error)?;
        Ok(RevokedTokenRecord {
            token_id: rec.grant_id,
            principal: rec.principal,
            reason: rec.reason,
            revoked_at: u64::try_from(rec.revoked_at_unix).unwrap_or(now_unix),
            epoch: rec.epoch,
        })
    }

    fn is_token_revoked(&self, token_id: &str) -> Result<bool, JobProtocolError> {
        let store = self
            .store
            .lock()
            .map_err(|_| JobProtocolError::WalPersistence {
                reason: "mutex do store SQLite do Warden envenenado".to_string(),
            })?;
        store.is_grant_revoked(token_id).map_err(map_warden_error)
    }

    fn engage_warden_halt(&self, reason: &str) -> Result<(), JobProtocolError> {
        let mut store = self
            .store
            .lock()
            .map_err(|_| JobProtocolError::WardenUnavailable {
                reason: "mutex do store SQLite do Warden envenenado".to_string(),
            })?;
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
            .unwrap_or(0);
        store
            .engage_halt(reason, &self.actor, now_unix)
            .map(|_| ())
            .map_err(map_warden_error)
    }
}

/// Adaptador [`WardenGate`] sobre socket Unix autenticado por `SO_PEERCRED` falando o protocolo
/// NDJSON canônico `W1–W3` do daemon `arkhe-warden` (`I-12`, `I-15`).
#[cfg(unix)]
#[derive(Debug, Clone)]
pub struct WardenIpcJobGate {
    socket_path: PathBuf,
    timeout: Duration,
}

#[cfg(unix)]
impl WardenIpcJobGate {
    /// Cria um cliente IPC fail-closed apontando para o socket Unix do daemon `arkhe-warden`.
    pub fn new(socket_path: impl Into<PathBuf>, timeout: Duration) -> Self {
        let effective_timeout = if timeout.is_zero() {
            DEFAULT_WARDEN_IPC_TIMEOUT
        } else {
            timeout
        };
        Self {
            socket_path: socket_path.into(),
            timeout: effective_timeout,
        }
    }

    /// Retorna o caminho configurado do socket Unix do Warden.
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    fn send_command(&self, cmd: &WardenCommand) -> Result<WardenResponse, JobProtocolError> {
        use std::os::unix::net::UnixStream;

        let encoded = encode_warden_line(cmd).map_err(map_warden_error)?;
        let mut stream = UnixStream::connect(&self.socket_path).map_err(|e| {
            JobProtocolError::WardenUnavailable {
                reason: format!(
                    "falha ao conectar ao socket do arkhe-warden {}: {e}",
                    self.socket_path.display()
                ),
            }
        })?;
        let _ = stream.set_read_timeout(Some(self.timeout));
        let _ = stream.set_write_timeout(Some(self.timeout));

        stream
            .write_all(&encoded)
            .and_then(|_| stream.flush())
            .map_err(|e| JobProtocolError::WardenUnavailable {
                reason: format!("falha ao enviar comando IPC ao arkhe-warden: {e}"),
            })?;

        let mut reader = BufReader::new(stream.take((MAX_WARDEN_IPC_LINE_BYTES + 1) as u64));
        let mut buf = Vec::new();
        let n = reader.read_until(b'\n', &mut buf).map_err(|e| {
            JobProtocolError::WardenUnavailable {
                reason: format!("falha ao ler resposta IPC do arkhe-warden: {e}"),
            }
        })?;
        if n == 0 || n > MAX_WARDEN_IPC_LINE_BYTES || !buf.ends_with(b"\n") {
            return Err(JobProtocolError::WardenUnavailable {
                reason: "resposta IPC do arkhe-warden ausente ou malformada (fail-closed)"
                    .to_string(),
            });
        }
        let line = String::from_utf8(buf).map_err(|e| JobProtocolError::WardenUnavailable {
            reason: format!("UTF-8 inválido na resposta do arkhe-warden: {e}"),
        })?;
        decode_warden_line::<WardenResponse>(&line).map_err(map_warden_error)
    }
}

#[cfg(unix)]
impl WardenGate for WardenIpcJobGate {
    fn check_warden_allowance(
        &self,
        grant_id: &str,
        principal: &str,
        action: &str,
        scope: &str,
        now_unix: u64,
    ) -> Result<(), JobProtocolError> {
        let resp = self.send_command(&WardenCommand::CheckGrant(CheckGrantRequest {
            grant_id: grant_id.to_owned(),
            principal: principal.to_owned(),
            action: action.to_owned(),
            scope: scope.to_owned(),
            now_unix: i64::try_from(now_unix).unwrap_or(i64::MAX),
        }))?;
        if !resp.ok {
            return Err(JobProtocolError::WardenUnavailable {
                reason: resp
                    .error
                    .unwrap_or_else(|| format!("erro W1 do arkhe-warden: {}", resp.code)),
            });
        }
        match resp.decision {
            Some(GrantCheckDecision::Allow { .. }) => Ok(()),
            Some(GrantCheckDecision::Deny {
                reason: GrantDenyReason::WardenHalted,
                detail,
                ..
            }) => Err(JobProtocolError::WardenHalted { reason: detail }),
            Some(GrantCheckDecision::Deny {
                reason: GrantDenyReason::GrantRevoked,
                ..
            }) => Err(JobProtocolError::TokenRevoked {
                token_id: grant_id.to_owned(),
            }),
            None => Err(JobProtocolError::WardenUnavailable {
                reason: "resposta W1 do arkhe-warden sem campo decision (fail-closed)".to_string(),
            }),
        }
    }

    fn persist_token_revocation(
        &self,
        token_id: &str,
        principal: &str,
        reason: &str,
        now_unix: u64,
    ) -> Result<RevokedTokenRecord, JobProtocolError> {
        let resp = self.send_command(&WardenCommand::RevokeGrant {
            grant_id: token_id.to_owned(),
            principal: principal.to_owned(),
            reason: reason.to_owned(),
        })?;
        if !resp.ok {
            return Err(JobProtocolError::WalPersistence {
                reason: resp
                    .error
                    .unwrap_or_else(|| format!("erro W2 do arkhe-warden: {}", resp.code)),
            });
        }
        let rec = resp
            .revocation
            .ok_or_else(|| JobProtocolError::WalPersistence {
                reason: "resposta W2 do arkhe-warden sem registro de revogação".to_string(),
            })?;
        Ok(RevokedTokenRecord {
            token_id: rec.grant_id,
            principal: rec.principal,
            reason: rec.reason,
            revoked_at: u64::try_from(rec.revoked_at_unix).unwrap_or(now_unix),
            epoch: rec.epoch,
        })
    }

    fn is_token_revoked(&self, token_id: &str) -> Result<bool, JobProtocolError> {
        let resp = self.send_command(&WardenCommand::CheckGrant(CheckGrantRequest {
            grant_id: token_id.to_owned(),
            principal: "governance-sidecar:verifier".to_owned(),
            action: "arkhe.job.verify_revocation".to_owned(),
            scope: token_id.to_owned(),
            now_unix: 0,
        }))?;
        if !resp.ok {
            return Err(JobProtocolError::WardenUnavailable {
                reason: resp
                    .error
                    .unwrap_or_else(|| format!("erro W1 ao consultar revogação: {}", resp.code)),
            });
        }
        match resp.decision {
            Some(GrantCheckDecision::Allow { .. }) => Ok(false),
            Some(GrantCheckDecision::Deny {
                reason: GrantDenyReason::GrantRevoked,
                ..
            }) => Ok(true),
            Some(GrantCheckDecision::Deny {
                reason: GrantDenyReason::WardenHalted,
                detail,
                ..
            }) => Err(JobProtocolError::WardenHalted { reason: detail }),
            None => Err(JobProtocolError::WardenUnavailable {
                reason: "resposta W1 sem decision ao verificar revogação".to_string(),
            }),
        }
    }

    fn engage_warden_halt(&self, reason: &str) -> Result<(), JobProtocolError> {
        let resp = self.send_command(&WardenCommand::EngageHalt {
            reason: reason.to_owned(),
        })?;
        if !resp.ok {
            return Err(JobProtocolError::WardenUnavailable {
                reason: resp
                    .error
                    .unwrap_or_else(|| format!("erro W3 do arkhe-warden: {}", resp.code)),
            });
        }
        Ok(())
    }
}

/// Adaptador [`WardenGate`] que compõe o portão de governança (`SqliteWardenJobGate` ou
/// `WardenIpcJobGate`) com revalidação atômica obrigatória da W3C Bitstring Status List
/// (`arkhe-kya-status`) no momento exato do aceite (`ADV-SA-04` / `P4-R2`).
///
/// Qualquer mutação concorrente de bit (`0 -> 1`) publicada antes do aceite de despacho ou
/// emissão de token provoca rejeição fail-closed imediata com [`JobProtocolError::RevokedAtUse`]
/// (`REVOKED_AT_USE`), eliminando a janela TOCTOU entre checagem prévia e uso.
pub struct BitstringStatusWardenGate<W, R> {
    inner: W,
    status_revalidator: R,
}

impl<W, R> BitstringStatusWardenGate<W, R>
where
    W: WardenGate,
    R: AtomicStatusListRevalidator,
{
    /// Envolve um `WardenGate` existente com revalidação atômica de W3C Bitstring Status List.
    pub fn new(inner: W, status_revalidator: R) -> Self {
        Self {
            inner,
            status_revalidator,
        }
    }

    /// Retorna referência ao `WardenGate` interno.
    pub fn inner(&self) -> &W {
        &self.inner
    }

    /// Retorna referência ao revalidador atômico de W3C Bitstring Status List.
    pub fn status_revalidator(&self) -> &R {
        &self.status_revalidator
    }
}

impl<W, R> WardenGate for BitstringStatusWardenGate<W, R>
where
    W: WardenGate,
    R: AtomicStatusListRevalidator,
{
    fn check_warden_allowance(
        &self,
        grant_id: &str,
        principal: &str,
        action: &str,
        scope: &str,
        now_unix: u64,
    ) -> Result<(), JobProtocolError> {
        self.inner
            .check_warden_allowance(grant_id, principal, action, scope, now_unix)?;
        match self
            .status_revalidator
            .revalidate_at_use(principal, now_unix)
        {
            Ok(_observation) => Ok(()),
            Err(AtomicStatusRevalidationError::RevokedAtUse {
                subject,
                reason,
                sequence,
            }) => Err(JobProtocolError::RevokedAtUse {
                subject,
                reason: format!("{reason} (sequence={sequence}, action={action})"),
            }),
            Err(AtomicStatusRevalidationError::UnavailableOrInvalid { subject, reason }) => {
                Err(JobProtocolError::WardenUnavailable {
                    reason: format!(
                        "{ERR_REVOKED_AT_USE}: falha fail-closed na revalidação W3C Bitstring Status List para '{subject}' em '{action}': {reason}"
                    ),
                })
            }
        }
    }

    fn persist_token_revocation(
        &self,
        token_id: &str,
        principal: &str,
        reason: &str,
        now_unix: u64,
    ) -> Result<RevokedTokenRecord, JobProtocolError> {
        self.inner
            .persist_token_revocation(token_id, principal, reason, now_unix)
    }

    fn is_token_revoked(&self, token_id: &str) -> Result<bool, JobProtocolError> {
        self.inner.is_token_revoked(token_id)
    }

    fn engage_warden_halt(&self, reason: &str) -> Result<(), JobProtocolError> {
        self.inner.engage_warden_halt(reason)
    }
}

/// Adaptador `WardenGate` encapsulado por dispatch dinâmico (`Box<dyn WardenGate>`) para permitir
/// acoplamento de [`SidecarJobProtocolEngine`] no [`crate::SidecarServer`] independentemente do
/// backend (`WardenIpcJobGate`, `SqliteWardenJobGate` ou testes dedicados).
pub struct BoxedWardenGate(Box<dyn WardenGate>);

impl BoxedWardenGate {
    /// Envolve qualquer implementação `WardenGate + 'static` em um `BoxedWardenGate`.
    pub fn new<W: WardenGate + 'static>(gate: W) -> Self {
        Self(Box::new(gate))
    }
}

impl WardenGate for BoxedWardenGate {
    fn check_warden_allowance(
        &self,
        grant_id: &str,
        principal: &str,
        action: &str,
        scope: &str,
        now_unix: u64,
    ) -> Result<(), JobProtocolError> {
        self.0
            .check_warden_allowance(grant_id, principal, action, scope, now_unix)
    }

    fn persist_token_revocation(
        &self,
        token_id: &str,
        principal: &str,
        reason: &str,
        now_unix: u64,
    ) -> Result<RevokedTokenRecord, JobProtocolError> {
        self.0
            .persist_token_revocation(token_id, principal, reason, now_unix)
    }

    fn is_token_revoked(&self, token_id: &str) -> Result<bool, JobProtocolError> {
        self.0.is_token_revoked(token_id)
    }

    fn engage_warden_halt(&self, reason: &str) -> Result<(), JobProtocolError> {
        self.0.engage_warden_halt(reason)
    }
}

/// Alias ergonômico do motor `ARKHE-JOB-PROTOCOL-v0.1` acoplado ao `governance-sidecar`.
pub type SidecarJobProtocolEngine<W> = JobProtocolEngine<
    AllowlistAddressChecker,
    W,
    Ed25519JobProtocolCrypto,
    Ed25519JobProtocolCrypto,
>;

/// Alias concreto do motor `ARKHE-JOB-PROTOCOL-v0.1` respaldado por [`BoxedWardenGate`] para uso
/// direto no [`crate::SidecarServer`] e no binário `governance-sidecar`.
pub type BoxedSidecarJobProtocolEngine = SidecarJobProtocolEngine<BoxedWardenGate>;

/// Constrói um [`SidecarJobProtocolEngine`] com o mesmo conjunto de chaves Ed25519 para emissão
/// de `CallToken` e verificação independente de `JobReceipt`/`WorkerTerminationProof`.
pub fn build_sidecar_job_engine<W: WardenGate>(
    address_checker: AllowlistAddressChecker,
    warden: W,
    crypto: Ed25519JobProtocolCrypto,
) -> SidecarJobProtocolEngine<W> {
    JobProtocolEngine::new(address_checker, warden, crypto.clone(), crypto)
}
