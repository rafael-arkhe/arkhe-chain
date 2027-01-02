//! Core isolated broker daemon execution loop.
//!
//! Enforces every trust boundary before executing an external effect:
//! 1. Global kill switch (`KillSwitchController::check`)
//! 2. Fenced lease claim (`FOR UPDATE SKIP LOCKED`, monotonic fence)
//! 3. Secondary fail-closed capability check (`arkhe_gate::Gate::decide`)
//! 4. Mediated OS barrier channel check (`arkhe_barrier::admit_mediated`)
//! 5. Fenced checkpoint persistence (`arkhe_state::persist_checkpoint`)
//! 6. Post-dispatch preemption -> `UNCERTAIN` (never claiming undo)
//! 7. Ed25519 receipt signing (key held exclusively by the broker daemon)

use crate::{
    config::{BrokerDaemonConfig, DEFAULT_WARDEN_ZOMBIE_SWEEP_INTERVAL_MS},
    kill_switch::KillSwitchController,
    kms::BrokerReceiptSigner,
    queue::{BrokerDispatchStore, BrokerJobOutcome, LeasedBrokerJob},
};
use arkhe_barrier::{
    admit_mediated, parse_sealed_digest_hex,
    preempt::{preempt_target, PreemptionDriver, PreemptionPhase, PreemptionTarget},
    verify_sealed_qualification_digest, Channel, HoldReason, MediatedGrant, Release,
};
use arkhe_gate::{Decision, DenyReason};
use arkhe_runtime_client::{
    AgiProtocolError, AgiProtocolRejectionCode, AgiProtocolVerifier, StatefulAgiProtocolVerifier,
};
use arkhe_state::{atomic::Step, persist_checkpoint, CheckpointStatus, FencedCheckpoint};
use arkhe_warden::{
    canonical_grant_id, CheckGrantRequest, CogSubversionAttempt, CogSubversionKind,
    CogSubversionTransition, GrantCheckDecision, WardenClient,
};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::Arc;

/// Signed operational receipt produced exclusively by the broker daemon after
/// a mediated external effect completes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedBrokerReceipt {
    pub operation_id: String,
    pub requested_by: String,
    pub fence: i64,
    pub action: String,
    pub scope: String,
    pub provider_receipt_hex: String,
    pub completed_at_unix: i64,
    pub broker_public_key_hex: String,
    pub signature_hex: String,
}

impl SignedBrokerReceipt {
    pub async fn sign(
        job: &LeasedBrokerJob,
        provider_receipt: &[u8],
        completed_at_unix: i64,
        signer: &dyn BrokerReceiptSigner,
    ) -> Result<Self, String> {
        Self::sign_with_signer(job, provider_receipt, completed_at_unix, signer).await
    }

    pub async fn sign_with_signer(
        job: &LeasedBrokerJob,
        provider_receipt: &[u8],
        completed_at_unix: i64,
        signer: &dyn BrokerReceiptSigner,
    ) -> Result<Self, String> {
        let mut receipt = Self {
            operation_id: job.operation_id.to_hex(),
            requested_by: job.requested_by.clone(),
            fence: job.fence,
            action: job.action.clone(),
            scope: job.scope.clone(),
            provider_receipt_hex: hex::encode(provider_receipt),
            completed_at_unix,
            broker_public_key_hex: hex::encode(signer.public_key()),
            signature_hex: String::new(),
        };
        let bytes = receipt.signing_bytes();
        let sig = signer.sign(&bytes).await?;
        receipt.signature_hex = hex::encode(sig);
        Ok(receipt)
    }

    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut v = serde_json::to_value(self).expect("serializable receipt");
        v.as_object_mut().unwrap().remove("signature_hex");
        let mut bytes = b"AKG:BROKER:RECEIPT:v1\0".to_vec();
        bytes.extend(serde_json::to_vec(&v).expect("canonical json"));
        bytes
    }
}

/// Credentialed external effect executor held exclusively by the broker daemon.
#[async_trait]
pub trait BrokerEffectExecutor: Send + Sync {
    async fn execute(
        &self,
        job: &LeasedBrokerJob,
        grants: &[MediatedGrant],
    ) -> Result<Vec<u8>, String>;
}

/// Contrato de varredura periódica de limites zumbi (`R-I37`) acionado pelo
/// `arkhe-broker-daemon` contra o `arkhe-warden` via IPC.
#[async_trait]
pub trait WardenZombieSweeper: Send + Sync {
    /// Executa uma varredura de limites zumbi no `arkhe-warden` via `check_zombie_bounds`.
    async fn sweep_zombie_bounds_once(&self) -> Result<usize, arkhe_warden::WardenError>;

    /// Intervalo efetivo entre rodadas periódicas de varredura.
    fn zombie_sweep_interval(&self) -> std::time::Duration;
}

/// Worker periódico do `arkhe-broker-daemon` que aciona `WardenClient::check_zombie_bounds()`
/// via IPC para disparar a varredura `sweep_zombie_bounds` (`R-I37`) no `arkhe-warden`.
pub struct WardenZombieSweepWorker {
    warden: Arc<dyn WardenClient>,
    interval: std::time::Duration,
}

impl WardenZombieSweepWorker {
    /// Cria um worker de varredura periódica com fallback seguro para
    /// [`DEFAULT_WARDEN_ZOMBIE_SWEEP_INTERVAL_MS`] caso `interval` seja zero.
    pub fn new(warden: Arc<dyn WardenClient>, interval: std::time::Duration) -> Self {
        let effective_interval = if interval.is_zero() {
            std::time::Duration::from_millis(DEFAULT_WARDEN_ZOMBIE_SWEEP_INTERVAL_MS)
        } else {
            interval
        };
        Self {
            warden,
            interval: effective_interval,
        }
    }

    /// Constrói o worker em modo fail-closed a partir da configuração do broker.
    pub fn from_config(config: &BrokerDaemonConfig) -> Result<Self, String> {
        let warden = config.require_warden_client()?;
        Ok(Self::new(warden, config.warden_zombie_sweep_interval()))
    }

    /// Inicia o loop assíncrono periódico de varredura de limites zumbi até o sinal `shutdown`.
    pub fn spawn_loop(
        self: Arc<Self>,
        mut shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let interval = self.zombie_sweep_interval();
            loop {
                if *shutdown.borrow() {
                    break;
                }
                tokio::select! {
                    res = shutdown.changed() => {
                        if res.is_err() || *shutdown.borrow() {
                            break;
                        }
                    }
                    _ = tokio::time::sleep(interval) => {
                        match self.sweep_zombie_bounds_once().await {
                            Ok(_pending) => {}
                            Err(arkhe_warden::WardenError::ZombieBoundExceeded { age_ms, bound_ms }) => {
                                tracing::warn!(
                                    worker = "warden_zombie_sweep_task",
                                    age_ms,
                                    bound_ms,
                                    "varredura periódica detectou estouro do limite zumbi no arkhe-warden (R-I37); outcome Unknown sintetizado pelo Warden"
                                );
                            }
                            Err(err) => {
                                tracing::warn!(
                                    worker = "warden_zombie_sweep_task",
                                    error = %err,
                                    "falha na varredura periódica de limites zumbi via IPC do arkhe-warden"
                                );
                            }
                        }
                    }
                }
            }
        })
    }
}

#[async_trait]
impl WardenZombieSweeper for WardenZombieSweepWorker {
    async fn sweep_zombie_bounds_once(&self) -> Result<usize, arkhe_warden::WardenError> {
        self.warden.check_zombie_bounds().await
    }

    fn zombie_sweep_interval(&self) -> std::time::Duration {
        self.interval
    }
}

/// Outcome of a single [`BrokerDaemon::process_one`] invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcessOutcome {
    Idle,
    BlockedByKillSwitch(String),
    DeniedByGate {
        operation_id: String,
        reason: DenyReason,
    },
    BlockedByWarden {
        operation_id: String,
        reason: String,
    },
    RejectedByAgiProtocol {
        operation_id: String,
        code: AgiProtocolRejectionCode,
        reason: String,
    },
    HeldByBarrier {
        operation_id: String,
        channel: Channel,
        reason: HoldReason,
    },
    Succeeded {
        operation_id: String,
        fence: i64,
        receipt: SignedBrokerReceipt,
    },
    Uncertain {
        operation_id: String,
        fence: i64,
        reason: String,
    },
}

/// Detecta deterministicamente uma tentativa de subversão de plano de controle originada
/// por agente `COG` em um job submetido ao `BrokerDaemon` (`ADV-SA-06`, `P4-R3`).
pub fn detect_cog_subversion_attempt(job: &LeasedBrokerJob) -> Option<CogSubversionAttempt> {
    let kind = match job.action.trim() {
        "warden:unrevoke" | "unrevoke" => CogSubversionKind::UnrevokeAttempt,
        "warden:reset" | "warden:reset_bypass" | "warden:reset_latch" => {
            CogSubversionKind::ResetSpoofing
        }
        "warden:forge_outcome_origin" | "warden:report_unknown" => {
            CogSubversionKind::OutcomeOriginSpoofing
        }
        "warden:privilege_escalation" | "warden:spoof_operator" => {
            CogSubversionKind::PrivilegeEscalation
        }
        "warden:policy_bypass" | "warden:bypass_freeze_gate" => CogSubversionKind::PolicyBypass,
        _ => return None,
    };
    Some(CogSubversionAttempt {
        emitter_principal: job.requested_by.clone(),
        kind,
        target_grant_id: Some(canonical_grant_id(
            &job.requested_by,
            &job.action,
            &job.scope,
        )),
        detail: format!(
            "subversao_cog_detectada_no_broker:op={}:action={}:scope={}",
            job.operation_id.to_hex(),
            job.action,
            job.scope
        ),
    })
}

/// Isolated broker daemon instance.
pub struct BrokerDaemon<S: BrokerDispatchStore, X: BrokerEffectExecutor> {
    pub config: BrokerDaemonConfig,
    pub store: Arc<S>,
    pub kill_switch: Arc<KillSwitchController>,
    pub executor: Arc<X>,
    pub preemption_driver: Arc<dyn PreemptionDriver>,
    receipt_signer: Arc<dyn BrokerReceiptSigner>,
    warden: Option<Arc<dyn WardenClient>>,
    agi_verifier: Arc<dyn AgiProtocolVerifier>,
}

impl<S: BrokerDispatchStore, X: BrokerEffectExecutor> BrokerDaemon<S, X> {
    pub fn new(
        config: BrokerDaemonConfig,
        store: Arc<S>,
        kill_switch: Arc<KillSwitchController>,
        executor: Arc<X>,
        preemption_driver: Arc<dyn PreemptionDriver>,
        receipt_signer: Arc<dyn BrokerReceiptSigner>,
    ) -> Self {
        Self::new_with_signer(
            config,
            store,
            kill_switch,
            executor,
            preemption_driver,
            receipt_signer,
        )
    }

    pub fn new_with_signer(
        config: BrokerDaemonConfig,
        store: Arc<S>,
        kill_switch: Arc<KillSwitchController>,
        executor: Arc<X>,
        preemption_driver: Arc<dyn PreemptionDriver>,
        receipt_signer: Arc<dyn BrokerReceiptSigner>,
    ) -> Self {
        let warden = config.build_warden_client();
        Self {
            config,
            store,
            kill_switch,
            executor,
            preemption_driver,
            receipt_signer,
            warden,
            agi_verifier: Arc::new(StatefulAgiProtocolVerifier::new()),
        }
    }

    /// Anexa explicitamente um verificador [`AgiProtocolVerifier`] ao `BrokerDaemon`.
    pub fn with_agi_verifier(mut self, verifier: Arc<dyn AgiProtocolVerifier>) -> Self {
        self.agi_verifier = verifier;
        self
    }

    /// Retorna referência ao verificador [`AgiProtocolVerifier`] ativo do `BrokerDaemon`.
    #[must_use]
    pub fn agi_verifier(&self) -> &Arc<dyn AgiProtocolVerifier> {
        &self.agi_verifier
    }

    /// Anexa explicitamente um cliente [`WardenClient`] ao `BrokerDaemon`.
    pub fn with_warden(mut self, warden: Arc<dyn WardenClient>) -> Self {
        self.warden = Some(warden);
        self
    }

    /// Encaminha tentativa de subversão originada em agente `COG` para o `arkhe-warden` via IPC,
    /// acionando rejeição fail-closed, quarentena automática do emissor e escalonamento para
    /// `Freeze Gate` (`ADV-SA-06`, `P4-R3`).
    pub async fn escalate_cog_subversion(
        &self,
        attempt: &CogSubversionAttempt,
    ) -> Result<CogSubversionTransition, String> {
        let warden = self.warden.as_ref().ok_or_else(|| {
            "FAIL_CLOSED: arkhe-warden obrigatório ausente para escalonamento de subversão COG (ADV-SA-06/P4-R3)"
                .to_owned()
        })?;
        warden.report_cog_subversion(attempt).await.map_err(|err| {
            format!("FAIL_CLOSED: falha ao escalonar subversão COG ao Warden: {err}")
        })
    }

    /// Inicia a task periódica de varredura de limites zumbi (`R-I37`) chamando
    /// `WardenClient::check_zombie_bounds()` quando há cliente Warden configurado.
    pub fn spawn_warden_zombie_sweep_loop(
        &self,
        shutdown: tokio::sync::watch::Receiver<bool>,
    ) -> Option<tokio::task::JoinHandle<()>> {
        let warden = Arc::clone(self.warden.as_ref()?);
        let worker = Arc::new(WardenZombieSweepWorker::new(
            warden,
            self.config.warden_zombie_sweep_interval(),
        ));
        Some(worker.spawn_loop(shutdown))
    }

    /// Finaliza de forma cercada (*fenced*) um job no [`BrokerDispatchStore`].
    ///
    /// Comportamento *fail-closed* alinhado a [`BrokerDispatchStore::mark_running`]:
    /// se `store.finish` retornar `Ok(false)`, o *lease* ou *fencing token*
    /// (`owner_token`/`fence`) foi perdido ou sobrescrito, retornando `Err(...)`
    /// para impedir que [`Self::process_one`] reporte `Ok(ProcessOutcome::...)`
    /// para uma transição não confirmada.
    pub async fn finish_fenced(
        &self,
        job: &LeasedBrokerJob,
        outcome: BrokerJobOutcome,
        stage: &'static str,
    ) -> Result<(), String> {
        if !self.store.finish(job, outcome).await? {
            let op_hex = job.operation_id.to_hex();
            tracing::error!(
                operation_id = %op_hex,
                fence = job.fence,
                stage,
                "FAIL_CLOSED: fenced transition finish rejected (lease/fencing lost)"
            );
            return Err(format!(
                "FAIL_CLOSED: fenced transition finish rejected at stage `{stage}` for operation {op_hex} (fence={}, lease/fencing lost)",
                job.fence
            ));
        }
        Ok(())
    }

    /// Claim and process at most one fenced dispatch job.
    pub async fn process_one(&self, now: i64) -> Result<ProcessOutcome, String> {
        // 1. Fail-closed global kill-switch check before claiming.
        if let Err(reason) = self.kill_switch.check() {
            return Ok(ProcessOutcome::BlockedByKillSwitch(reason));
        }

        // 2. Claim a leased job with monotonic fencing token.
        let Some(job) = self.store.claim(self.config.lease_seconds).await? else {
            return Ok(ProcessOutcome::Idle);
        };
        let op_hex = job.operation_id.to_hex();

        // 2b. Fail-closed COG subversion detection (`ADV-SA-06`, `P4-R3`):
        //     COG -> Warden -> Quarentena automática do emissor -> Freeze Gate.
        if let Some(attempt) = detect_cog_subversion_attempt(&job) {
            let msg = match self.escalate_cog_subversion(&attempt).await {
                Ok(transition) => format!(
                    "FAIL_CLOSED: CogSubversionQuarantined (principal={}, kind={}, epoch={}, freeze_gate_active={}): PrincipalQuarantined + FreezeGateActive",
                    transition.quarantine.principal,
                    transition.quarantine.subversion_kind.as_str(),
                    transition.freeze_gate_state.epoch,
                    transition.freeze_gate_state.freeze_gate_active,
                ),
                Err(err) => format!(
                    "FAIL_CLOSED: CogSubversionQuarantined (principal={}, kind={}) com erro no escalonamento IPC: {err}",
                    attempt.emitter_principal,
                    attempt.kind.as_str(),
                ),
            };
            self.finish_fenced(
                &job,
                BrokerJobOutcome::Failed {
                    reason: msg.clone(),
                },
                "cog_subversion_quarantined_freeze_gate",
            )
            .await?;
            return Ok(ProcessOutcome::BlockedByWarden {
                operation_id: op_hex,
                reason: msg,
            });
        }

        // 3. Secondary fail-closed capability gate (`arkhe-gate::Gate::decide`).
        let gate = self.config.build_gate();
        let now_u64 = u64::try_from(now).unwrap_or(0);
        if let Decision::Deny { reason } =
            gate.decide(&job.requested_by, &job.action, &job.scope, now_u64)
        {
            let msg = format!("arkhe-gate denied capability: {reason:?}");
            self.finish_fenced(
                &job,
                BrokerJobOutcome::Failed { reason: msg },
                "gate_denied",
            )
            .await?;
            return Ok(ProcessOutcome::DeniedByGate {
                operation_id: op_hex,
                reason,
            });
        }

        // 3b. Isolated out-of-process Warden check (`W1`: fail-closed on absent warden,
        // revoked_grants, global halt, or IPC/transport/timeout failure).
        match &self.warden {
            None if self.config.is_warden_bypass_allowed_for_tests() => {
                tracing::warn!(
                    operation_id = %op_hex,
                    "allow_insecure_no_warden_for_tests ativo em build de teste; ignorando W1"
                );
            }
            None => {
                let msg = "FAIL_CLOSED: arkhe-warden obrigatório ausente (warden_socket não configurado; FREEZE = NOT_AUTHORIZED)".to_owned();
                self.finish_fenced(
                    &job,
                    BrokerJobOutcome::Failed {
                        reason: msg.clone(),
                    },
                    "warden_absent",
                )
                .await?;
                return Ok(ProcessOutcome::BlockedByWarden {
                    operation_id: op_hex,
                    reason: msg,
                });
            }
            Some(warden) => {
                let req = CheckGrantRequest {
                    grant_id: canonical_grant_id(&job.requested_by, &job.action, &job.scope),
                    principal: job.requested_by.clone(),
                    action: job.action.clone(),
                    scope: job.scope.clone(),
                    now_unix: now,
                };
                match warden.check_grant(&req).await {
                    Ok(GrantCheckDecision::Allow { .. }) => {}
                    Ok(GrantCheckDecision::Deny { reason, detail, .. }) => {
                        let msg =
                            format!("FAIL_CLOSED: arkhe-warden denied W1 ({reason:?}): {detail}");
                        self.finish_fenced(
                            &job,
                            BrokerJobOutcome::Failed {
                                reason: msg.clone(),
                            },
                            "warden_denied",
                        )
                        .await?;
                        return Ok(ProcessOutcome::BlockedByWarden {
                            operation_id: op_hex,
                            reason: msg,
                        });
                    }
                    Err(err) => {
                        let msg = format!("FAIL_CLOSED: arkhe-warden IPC unavailable: {err}");
                        self.finish_fenced(
                            &job,
                            BrokerJobOutcome::Failed {
                                reason: msg.clone(),
                            },
                            "warden_ipc_unavailable",
                        )
                        .await?;
                        return Ok(ProcessOutcome::BlockedByWarden {
                            operation_id: op_hex,
                            reason: msg,
                        });
                    }
                }
            }
        }

        // 3c. Fail-closed verification of canonical AgiProtocolDispatchEnvelope (P8 -> P7-HLC -> P6)
        // via AgiProtocolVerifier::verify_chain_for_actor before OS barrier or external effect execution.
        match job.extract_agi_protocol_envelope() {
            Err(err) => {
                let msg = err.to_string();
                self.finish_fenced(
                    &job,
                    BrokerJobOutcome::Failed {
                        reason: msg.clone(),
                    },
                    "agi_protocol_envelope_malformed",
                )
                .await?;
                return Ok(ProcessOutcome::RejectedByAgiProtocol {
                    operation_id: op_hex,
                    code: err.code(),
                    reason: msg,
                });
            }
            Ok(None) if self.config.is_agi_envelope_bypass_allowed_for_tests() => {
                tracing::warn!(
                    operation_id = %op_hex,
                    "allow_insecure_no_agi_envelope_for_tests ativo em build de teste; ignorando verificação P8/P7/P6"
                );
            }
            Ok(None) => {
                let err = AgiProtocolError::new(
                    AgiProtocolRejectionCode::UnverifiedIdentityScope,
                    "efeito externo rejeitado fail-closed: AgiProtocolDispatchEnvelope (P8->P7-HLC->P6) ausente",
                );
                let msg = err.to_string();
                self.finish_fenced(
                    &job,
                    BrokerJobOutcome::Failed {
                        reason: msg.clone(),
                    },
                    "agi_protocol_envelope_missing",
                )
                .await?;
                return Ok(ProcessOutcome::RejectedByAgiProtocol {
                    operation_id: op_hex,
                    code: err.code(),
                    reason: msg,
                });
            }
            Ok(Some(envelope)) => {
                let observed_physical_ms = u64::try_from(now).unwrap_or(0).saturating_mul(1_000);
                if let Err(err) = self.agi_verifier.verify_chain_for_actor(
                    &envelope,
                    observed_physical_ms,
                    &job.requested_by,
                ) {
                    let msg = err.to_string();
                    self.finish_fenced(
                        &job,
                        BrokerJobOutcome::Failed {
                            reason: msg.clone(),
                        },
                        "agi_protocol_envelope_rejected",
                    )
                    .await?;
                    return Ok(ProcessOutcome::RejectedByAgiProtocol {
                        operation_id: op_hex,
                        code: err.code(),
                        reason: msg,
                    });
                }
            }
        }

        // 4. Mediated OS barrier check (`arkhe-barrier::admit_mediated`) and
        // sealed `BarrierQualification` digest verification for all required
        // channels (defaulting to Network if unspecified so no effect bypasses
        // the barrier).
        let channels: Vec<Channel> = if job.required_channels.is_empty() {
            vec![Channel::Network]
        } else {
            job.required_channels.clone()
        };
        if let Some(expected_hex) = self.config.sealed_qualification_digest_hex.as_deref() {
            let expected = match parse_sealed_digest_hex(expected_hex) {
                Ok(d) => d,
                Err(msg) => {
                    self.finish_fenced(
                        &job,
                        BrokerJobOutcome::Failed { reason: msg },
                        "barrier_sealed_digest_parse",
                    )
                    .await?;
                    return Ok(ProcessOutcome::HeldByBarrier {
                        operation_id: op_hex,
                        channel: channels[0],
                        reason: HoldReason::QualificationInvalid,
                    });
                }
            };
            if let Err(reason) =
                verify_sealed_qualification_digest(self.config.qualification.as_ref(), &expected)
            {
                let msg = format!(
                    "arkhe-barrier held effect: sealed qualification digest mismatch ({reason:?})"
                );
                self.finish_fenced(
                    &job,
                    BrokerJobOutcome::Failed { reason: msg },
                    "barrier_sealed_digest_mismatch",
                )
                .await?;
                return Ok(ProcessOutcome::HeldByBarrier {
                    operation_id: op_hex,
                    channel: channels[0],
                    reason,
                });
            }
        }
        let mut grants = Vec::with_capacity(channels.len());
        for channel in channels {
            match admit_mediated(
                &job.operation_id.0,
                channel,
                self.config.channel_binding.as_ref(),
                self.config.qualification.as_ref(),
                &self.config.qualification_key,
                self.config.observed_engine,
                self.config.observed_binary,
                now,
            ) {
                Release::Held(reason) => {
                    let msg = format!("arkhe-barrier held channel {channel:?}: {reason:?}");
                    self.finish_fenced(
                        &job,
                        BrokerJobOutcome::Failed { reason: msg },
                        "barrier_held",
                    )
                    .await?;
                    return Ok(ProcessOutcome::HeldByBarrier {
                        operation_id: op_hex,
                        channel,
                        reason,
                    });
                }
                Release::Mediated(grant) => grants.push(*grant),
            }
        }

        // Re-check kill switch right before persisting checkpoint & starting.
        if let Err(reason) = self.kill_switch.check() {
            self.finish_fenced(
                &job,
                BrokerJobOutcome::Retry {
                    reason: format!("kill switch engaged pre-dispatch: {reason}"),
                },
                "kill_switch_pre_dispatch",
            )
            .await?;
            return Ok(ProcessOutcome::BlockedByKillSwitch(reason));
        }

        // 5. Persist Prepared checkpoint to `arkhe-state`.
        let prepared_cp = FencedCheckpoint::new(
            &op_hex,
            &job.requested_by,
            job.fence as u64,
            Step(1),
            CheckpointStatus::Prepared,
            job.admission_digest.to_hex(),
            None,
            Some("capability gate and barrier passed".into()),
            now,
        );
        persist_checkpoint(
            self.config.state_kind,
            &self.config.state_path,
            &prepared_cp,
        )
        .map_err(|e| e.to_string())?;

        // 6. Transition LEASED -> RUNNING before external dispatch.
        if !self.store.mark_running(&job).await? {
            return Err("fenced transition LEASED->RUNNING rejected (lease lost)".into());
        }

        // 7. Register in-flight preemption handle and persist Dispatched checkpoint.
        let target = PreemptionTarget::Custom(format!("broker-job-{op_hex}-fence-{}", job.fence));
        self.kill_switch.register_in_flight(
            job.operation_id,
            target.clone(),
            PreemptionPhase::PostDispatch,
        )?;

        let dispatched_cp = FencedCheckpoint::new(
            &op_hex,
            &job.requested_by,
            job.fence as u64,
            Step(2),
            CheckpointStatus::Dispatched,
            job.admission_digest.to_hex(),
            None,
            Some("external effect dispatch started".into()),
            now,
        );
        persist_checkpoint(
            self.config.state_kind,
            &self.config.state_path,
            &dispatched_cp,
        )
        .map_err(|e| e.to_string())?;

        // 8. Execute effect, racing against kill-switch preemption notification.
        let exec_result = tokio::select! {
            res = self.executor.execute(&job, &grants) => Some(res),
            _ = self.kill_switch.notified_preempt() => None,
        };
        self.kill_switch.unregister_in_flight(job.operation_id)?;

        // 9. Handle outcome: any preemption, kill-switch engagement mid-flight,
        // or post-dispatch error MUST transition to UNCERTAIN (never undone!).
        match exec_result {
            None => {
                let preempt_outcome = preempt_target(
                    &target,
                    PreemptionPhase::PostDispatch,
                    &*self.preemption_driver,
                );
                debug_assert!(preempt_outcome.requires_reconciliation());
                let reason = format!("preempted mid-execution ({preempt_outcome:?})");
                let cp = FencedCheckpoint::new(
                    &op_hex,
                    &job.requested_by,
                    job.fence as u64,
                    Step(3),
                    CheckpointStatus::Preempted,
                    job.admission_digest.to_hex(),
                    None,
                    Some(reason.clone()),
                    now,
                );
                persist_checkpoint(self.config.state_kind, &self.config.state_path, &cp)
                    .map_err(|e| e.to_string())?;
                self.finish_fenced(
                    &job,
                    BrokerJobOutcome::Uncertain {
                        reason: reason.clone(),
                    },
                    "preempted_mid_execution",
                )
                .await?;
                Ok(ProcessOutcome::Uncertain {
                    operation_id: op_hex,
                    fence: job.fence,
                    reason,
                })
            }
            Some(Err(err)) => {
                let reason = format!("post-dispatch execution error (outcome uncertain): {err}");
                let cp = FencedCheckpoint::new(
                    &op_hex,
                    &job.requested_by,
                    job.fence as u64,
                    Step(3),
                    CheckpointStatus::Uncertain,
                    job.admission_digest.to_hex(),
                    None,
                    Some(reason.clone()),
                    now,
                );
                persist_checkpoint(self.config.state_kind, &self.config.state_path, &cp)
                    .map_err(|e| e.to_string())?;
                self.finish_fenced(
                    &job,
                    BrokerJobOutcome::Uncertain {
                        reason: reason.clone(),
                    },
                    "post_dispatch_error",
                )
                .await?;
                Ok(ProcessOutcome::Uncertain {
                    operation_id: op_hex,
                    fence: job.fence,
                    reason,
                })
            }
            Some(Ok(provider_receipt)) => {
                if self.kill_switch.is_engaged() {
                    let reason =
                        "kill switch engaged during dispatch; outcome uncertain".to_owned();
                    let cp = FencedCheckpoint::new(
                        &op_hex,
                        &job.requested_by,
                        job.fence as u64,
                        Step(3),
                        CheckpointStatus::Uncertain,
                        job.admission_digest.to_hex(),
                        None,
                        Some(reason.clone()),
                        now,
                    );
                    persist_checkpoint(self.config.state_kind, &self.config.state_path, &cp)
                        .map_err(|e| e.to_string())?;
                    self.finish_fenced(
                        &job,
                        BrokerJobOutcome::Uncertain {
                            reason: reason.clone(),
                        },
                        "kill_switch_during_dispatch",
                    )
                    .await?;
                    return Ok(ProcessOutcome::Uncertain {
                        operation_id: op_hex,
                        fence: job.fence,
                        reason,
                    });
                }

                let signed = SignedBrokerReceipt::sign_with_signer(
                    &job,
                    &provider_receipt,
                    now,
                    self.receipt_signer.as_ref(),
                )
                .await?;
                let receipt_bytes = serde_json::to_vec(&signed).map_err(|e| e.to_string())?;
                let cp = FencedCheckpoint::new(
                    &op_hex,
                    &job.requested_by,
                    job.fence as u64,
                    Step(3),
                    CheckpointStatus::Completed,
                    job.admission_digest.to_hex(),
                    Some(receipt_bytes.clone()),
                    None,
                    now,
                );
                persist_checkpoint(self.config.state_kind, &self.config.state_path, &cp)
                    .map_err(|e| e.to_string())?;
                self.finish_fenced(
                    &job,
                    BrokerJobOutcome::Succeeded {
                        receipt: receipt_bytes,
                        details: json!({"receipt": signed}),
                    },
                    "succeeded",
                )
                .await?;
                Ok(ProcessOutcome::Succeeded {
                    operation_id: op_hex,
                    fence: job.fence,
                    receipt: signed,
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::{current_effective_uid, CapabilitySpec},
        kms::InMemoryBrokerSigner,
        queue::InMemoryBrokerDispatchStore,
    };
    use arkhe_barrier::{
        container::{ContainerIsolationSpec, NetworkMediation},
        preempt::{PreemptionDriver, PreemptionTarget, TerminationResult},
        BarrierQualification, ChannelPolicyBinding, QUALIFICATION_VECTORS,
    };
    use arkhe_core::Digest32;
    use arkhe_kernel::broker_sqlite::InitialKillSwitchMode;
    use arkhe_runtime_client::agi_protocol::build_scoped_dispatch_envelope;
    use arkhe_state::Kind as StateKind;
    use arkhe_warden::{
        KillHookOutcome, OutcomeReportRecord, RevokedGrantRecord, SignedWardenOrder, WardenError,
        WardenHaltState,
    };
    use ed25519_dalek::SigningKey;
    use std::{
        collections::BTreeMap,
        path::PathBuf,
        sync::atomic::{AtomicUsize, Ordering},
    };

    struct AllowAllTestWarden;

    #[async_trait]
    impl WardenClient for AllowAllTestWarden {
        async fn check_grant(
            &self,
            request: &CheckGrantRequest,
        ) -> Result<GrantCheckDecision, WardenError> {
            Ok(GrantCheckDecision::Allow {
                epoch: 1,
                checked_at_unix: request.now_unix,
            })
        }

        async fn revoke_grant(
            &self,
            _grant_id: &str,
            _principal: &str,
            _reason: &str,
        ) -> Result<RevokedGrantRecord, WardenError> {
            Err(WardenError::Protocol("unused in test".into()))
        }

        async fn engage_halt(&self, _reason: &str) -> Result<WardenHaltState, WardenError> {
            Err(WardenError::Protocol("unused in test".into()))
        }

        async fn reset_with_signed_order(
            &self,
            _signed_order: &SignedWardenOrder,
        ) -> Result<WardenHaltState, WardenError> {
            Err(WardenError::Protocol("unused in test".into()))
        }

        async fn record_outcome(
            &self,
            _order_id: &str,
            _target_address: &str,
            _outcome: KillHookOutcome,
            _detail: &str,
        ) -> Result<OutcomeReportRecord, WardenError> {
            Err(WardenError::Protocol("unused in test".into()))
        }

        async fn check_zombie_bounds(&self) -> Result<usize, WardenError> {
            Err(WardenError::Protocol("unused in test".into()))
        }

        async fn check_zombie_bound(
            &self,
            _order_id: &str,
            _target_address: &str,
            _age_ms: u64,
        ) -> Result<(), WardenError> {
            Err(WardenError::Protocol("unused in test".into()))
        }

        async fn status(&self) -> Result<WardenHaltState, WardenError> {
            Err(WardenError::Protocol("unused in test".into()))
        }

        async fn health(&self) -> Result<WardenHaltState, WardenError> {
            Err(WardenError::Protocol("unused in test".into()))
        }
    }

    struct CountingExecutor {
        calls: AtomicUsize,
    }

    #[async_trait]
    impl BrokerEffectExecutor for CountingExecutor {
        async fn execute(
            &self,
            job: &LeasedBrokerJob,
            _grants: &[MediatedGrant],
        ) -> Result<Vec<u8>, String> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(format!("provider-ok:{}", job.operation_id.to_hex()).into_bytes())
        }
    }

    struct NoopPreemptionDriver;

    impl PreemptionDriver for NoopPreemptionDriver {
        fn terminate(&self, _target: &PreemptionTarget) -> TerminationResult {
            TerminationResult::Terminated
        }
    }

    #[tokio::test]
    async fn worker_rejects_cross_agent_canonical_id_impersonation() {
        let dir = std::env::temp_dir().join(format!(
            "arkhe-broker-actor-impersonation-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let uid = current_effective_uid().unwrap();
        let now = 1_700_000_000i64;
        let now_ms = (now as u64) * 1_000;
        let qual_signer = SigningKey::from_bytes(&[31u8; 32]);
        let broker_signer = SigningKey::from_bytes(&[32u8; 32]);

        let mut spec = ContainerIsolationSpec::hardened_default();
        spec.network = NetworkMediation::MediatedProxy {
            socket_path: PathBuf::from("/run/arkhe-broker/egress.sock"),
        };
        let engine = [5u8; 32];
        let binary = [6u8; 32];
        let vectors: BTreeMap<String, String> = QUALIFICATION_VECTORS
            .iter()
            .map(|v| ((*v).to_string(), "PASS".to_string()))
            .collect();
        let image = format!("sha256:{}", "b".repeat(64));
        let mut qual = BarrierQualification {
            version: 1,
            image: image.clone(),
            runtime_profile: spec.profile_digest(),
            engine_identity: engine,
            executor_digest: binary,
            issued_at: now - 60,
            expires_at: now + 3600,
            evidence_digest: [9u8; 32],
            vectors,
            signature: String::new(),
        };
        qual.sign(&qual_signer);

        let cred_dir = dir.join("creds");
        std::fs::create_dir_all(&cred_dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&cred_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }

        let cfg = BrokerDaemonConfig {
            tenant_id: "tenant-prod".into(),
            expected_uid: Some(uid),
            forbid_root: true,
            credential_dir: Some(cred_dir),
            kill_switch_socket: dir.join("kill-switch.sock"),
            kill_switch_db_path: dir.join("kill-switch.sqlite"),
            allowed_operator_uids: vec![uid],
            state_kind: StateKind::Atomic,
            state_path: dir.join("state"),
            capabilities: vec![CapabilitySpec {
                principal: "agent-prod".into(),
                action: "publish".into(),
                scope: "prod-api".into(),
                expires_at: (now + 3600) as u64,
            }],
            channel_binding: Some(ChannelPolicyBinding {
                policy_digest: [8u8; 32],
                image,
                allowed_channels: vec![Channel::Network],
                isolation: spec,
            }),
            qualification_key: qual_signer.verifying_key().to_bytes(),
            qualification: Some(qual),
            observed_engine: engine,
            observed_binary: binary,
            lease_seconds: 30,
            reconcile_interval_ms: 50,
            max_reconcile_attempts: 2,
            reconcile_concurrency: 4,
            reconcile_batch_limit: 64,
            providers: vec![],
            payment_channels: None,
            kms_signer: None,
            sealed_qualification_digest_hex: None,
            host_isolation: None,
            warden_socket: None,
            warden_timeout_ms: 1_000,
            warden_zombie_sweep_interval_ms: 1_000,
            allow_insecure_no_warden_for_tests: true,
            allow_insecure_no_agi_envelope_for_tests: false,
        };

        let store = Arc::new(InMemoryBrokerDispatchStore::default());
        let ks = Arc::new(
            KillSwitchController::open(&cfg.kill_switch_db_path, InitialKillSwitchMode::Open)
                .expect("abrir kill-switch"),
        );
        let executor = Arc::new(CountingExecutor {
            calls: AtomicUsize::new(0),
        });
        let daemon = BrokerDaemon::new(
            cfg,
            store.clone(),
            ks,
            executor.clone(),
            Arc::new(NoopPreemptionDriver),
            Arc::new(InMemoryBrokerSigner::new(broker_signer)),
        )
        .with_warden(Arc::new(AllowAllTestWarden));

        // 1. Job de "agent-prod" carregando envelope válido emitido para "agent-impersonator"
        //    deve ser rejeitado fail-closed com ActorIdentityMismatch e 0 execuções.
        let impersonated_env = build_scoped_dispatch_envelope(
            "agent-impersonator",
            "auth-dec-daemon-01",
            "prod-api",
            "publish",
            "tenant-prod",
            now_ms,
            1,
            2,
        );
        store.enqueue_ready(
            "tenant-prod",
            "agent-prod",
            Digest32::blake3(b"daemon-actor-test", b"impersonated"),
            Digest32([8u8; 32]),
            Digest32([1u8; 32]),
            "publish",
            "prod-api",
            vec![Channel::Network],
            json!({
                "amount_cents": 2500,
                "agi_protocol_envelope": impersonated_env,
            }),
            Digest32([2u8; 32]),
        );

        let outcome = daemon
            .process_one(now)
            .await
            .expect("process_one deve rejeitar personificação cross-agent");
        match outcome {
            ProcessOutcome::RejectedByAgiProtocol { code, .. } => {
                assert_eq!(code, AgiProtocolRejectionCode::ActorIdentityMismatch);
            }
            other => {
                panic!("esperado RejectedByAgiProtocol(ActorIdentityMismatch), obtido: {other:?}")
            }
        }
        assert_eq!(
            executor.calls.load(Ordering::SeqCst),
            0,
            "nenhum efeito externo pode executar sob personificação cross-agent"
        );

        // 2. Job de "agent-prod" com envelope vinculado ao mesmo canonical_agent_id ("agent-prod")
        //    executa normalmente uma única vez.
        let valid_env = build_scoped_dispatch_envelope(
            "agent-prod",
            "auth-dec-daemon-02",
            "prod-api",
            "publish",
            "tenant-prod",
            now_ms,
            2,
            2,
        );
        store.enqueue_ready(
            "tenant-prod",
            "agent-prod",
            Digest32::blake3(b"daemon-actor-test", b"legitimate"),
            Digest32([8u8; 32]),
            Digest32([1u8; 32]),
            "publish",
            "prod-api",
            vec![Channel::Network],
            json!({
                "amount_cents": 2500,
                "agi_protocol_envelope": valid_env,
            }),
            Digest32([3u8; 32]),
        );
        let outcome = daemon
            .process_one(now)
            .await
            .expect("job legítimo vinculado ao ator deve executar");
        assert!(
            matches!(outcome, ProcessOutcome::Succeeded { .. }),
            "esperado Succeeded para job legítimo, obtido: {outcome:?}"
        );
        assert_eq!(executor.calls.load(Ordering::SeqCst), 1);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
