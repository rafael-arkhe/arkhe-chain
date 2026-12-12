use crate::agent::{
    AgentContext, AgentVerdict, Evidence, FalsifierPair, Family, InvariantAgent, InvariantId,
    Severity, SubInvariant, Tool, Violation,
};
use arkhe_os_core::types::ArkheHash;

fn sha256(_data: &[u8]) -> ArkheHash {
    // dummy implementation
    ArkheHash([0; 32])
}

// 3.1 `INV_BB_01` — Signature Context Agent (StaticAgent + manual)
pub struct SignatureContextAgent {
    pub falsifiers: FalsifierPair,
    pub authorized_services: Vec<[u8; 20]>,
    pub allowed_recipients: Vec<[u8; 20]>,
}

fn identify_service(_ctx: &AgentContext) -> [u8; 20] {
    [0; 20]
}

fn extract_recipient(_calldata: &[u8]) -> [u8; 20] {
    [0; 20]
}

fn hex(_address: [u8; 20]) -> String {
    String::new()
}

impl InvariantAgent for SignatureContextAgent {
    fn id(&self) -> InvariantId {
        InvariantId(1)
    }
    fn family(&self) -> Family {
        Family::AccessControl
    }
    fn severity(&self) -> Severity {
        Severity::Critical
    }
    fn primary_tool(&self) -> Tool {
        Tool::Manual
    }
    fn falsifiers(&self) -> &FalsifierPair {
        &self.falsifiers
    }
    fn decay_review(&self) -> u64 {
        1_798_761_600
    } // 2027-01-01

    fn evaluate(&self, ctx: &AgentContext) -> AgentVerdict {
        let service = identify_service(ctx);
        if !self.authorized_services.contains(&service) {
            return AgentVerdict::NotApplicable {
                invariant_id: self.id(),
                reason: "requester not in authorized services",
            };
        }

        let recipient = extract_recipient(ctx.calldata);
        if !self.allowed_recipients.contains(&recipient) {
            return AgentVerdict::Violated {
                invariant_id: self.id(),
                violation: Violation {
                    sub_invariant: SubInvariant::Pre,
                    poc_hash: sha256(ctx.calldata),
                    expected: "recipient in allowlist".into(),
                    actual: hex(recipient),
                },
                evidence: vec![Evidence {
                    kind: "calldata",
                    digest: sha256(ctx.calldata),
                }],
                tool_used: Tool::Manual,
                severity: Severity::Critical,
                evaluated_at: ctx.block_timestamp,
            };
        }

        AgentVerdict::Clean {
            invariant_id: self.id(),
            evidence: vec![Evidence {
                kind: "calldata",
                digest: sha256(ctx.calldata),
            }],
            tool_used: Tool::Manual,
            evaluated_at: ctx.block_timestamp,
        }
    }
}

// 3.2 `INV_BB_11` — DvnThreshold Agent (FuzzAgent)
pub struct DvnThresholdAgent {
    pub falsifiers: FalsifierPair,
    pub min_dvn_count: u8,
    pub route_threshold: u128,
}

struct DvnConfig {
    required_dvn_count: u8,
    digest: ArkheHash,
}

fn read_dvn_config(_chain_id: u64, _target_address: [u8; 20]) -> DvnConfig {
    DvnConfig {
        required_dvn_count: 0,
        digest: ArkheHash([0; 32]),
    }
}

fn extract_value(_calldata: &[u8]) -> u128 {
    0
}

impl InvariantAgent for DvnThresholdAgent {
    fn id(&self) -> InvariantId {
        InvariantId(11)
    }
    fn family(&self) -> Family {
        Family::BusinessLogic
    }
    fn severity(&self) -> Severity {
        Severity::Critical
    }
    fn primary_tool(&self) -> Tool {
        Tool::Echidna
    }
    fn falsifiers(&self) -> &FalsifierPair {
        &self.falsifiers
    }
    fn decay_review(&self) -> u64 {
        1_798_761_600
    }

    fn evaluate(&self, ctx: &AgentContext) -> AgentVerdict {
        let cfg = read_dvn_config(ctx.chain_id, ctx.target_address);
        let value = extract_value(ctx.calldata);

        if value < self.route_threshold {
            return AgentVerdict::NotApplicable {
                invariant_id: self.id(),
                reason: "below route threshold",
            };
        }

        if cfg.required_dvn_count < self.min_dvn_count {
            return AgentVerdict::Violated {
                invariant_id: self.id(),
                violation: Violation {
                    sub_invariant: SubInvariant::Post,
                    poc_hash: sha256(ctx.calldata),
                    expected: format!("required_dvn_count >= {}", self.min_dvn_count),
                    actual: format!("required_dvn_count = {}", cfg.required_dvn_count),
                },
                evidence: vec![Evidence {
                    kind: "dvn_config",
                    digest: cfg.digest.clone(),
                }],
                tool_used: Tool::Echidna,
                severity: Severity::Critical,
                evaluated_at: ctx.block_timestamp,
            };
        }

        AgentVerdict::Clean {
            invariant_id: self.id(),
            evidence: vec![Evidence {
                kind: "dvn_config",
                digest: cfg.digest,
            }],
            tool_used: Tool::Echidna,
            evaluated_at: ctx.block_timestamp,
        }
    }
}

// 3.3 `INV_BB_16` — GovernanceTimelock Agent (FuzzAgent)
pub struct GovernanceTimelockAgent {
    pub falsifiers: FalsifierPair,
    pub min_delay: u64,
}

fn extract_proposal_timing(_calldata: &[u8]) -> (u64, u64, u64) {
    (0, 0, 0)
}

fn read_voting_power_at(
    _chain_id: u64,
    _target_address: [u8; 20],
    _pid: u64,
    _sched: u64,
) -> ArkheHash {
    ArkheHash([0; 32])
}

impl InvariantAgent for GovernanceTimelockAgent {
    fn id(&self) -> InvariantId {
        InvariantId(16)
    }
    fn family(&self) -> Family {
        Family::BusinessLogic
    }
    fn severity(&self) -> Severity {
        Severity::Critical
    }
    fn primary_tool(&self) -> Tool {
        Tool::Foundry
    }
    fn falsifiers(&self) -> &FalsifierPair {
        &self.falsifiers
    }
    fn decay_review(&self) -> u64 {
        1_798_761_600
    }

    fn evaluate(&self, ctx: &AgentContext) -> AgentVerdict {
        let (pid, sched, exec) = extract_proposal_timing(ctx.calldata);
        let power = read_voting_power_at(
            ctx.chain_id,
            ctx.target_address,
            pid,
            sched.saturating_sub(1),
        );

        if exec < sched + self.min_delay {
            return AgentVerdict::Violated {
                invariant_id: self.id(),
                violation: Violation {
                    sub_invariant: SubInvariant::Temporal,
                    poc_hash: sha256(ctx.calldata),
                    expected: format!("exec >= sched + {}", self.min_delay),
                    actual: format!("exec = {}, sched = {}", exec, sched),
                },
                evidence: vec![],
                tool_used: Tool::Foundry,
                severity: Severity::Critical,
                evaluated_at: ctx.block_timestamp,
            };
        }

        if exec == sched {
            return AgentVerdict::Violated {
                invariant_id: self.id(),
                violation: Violation {
                    sub_invariant: SubInvariant::Comp,
                    poc_hash: sha256(ctx.calldata),
                    expected: "exec != sched".into(),
                    actual: format!("exec = sched = {}", exec),
                },
                evidence: vec![],
                tool_used: Tool::Foundry,
                severity: Severity::Critical,
                evaluated_at: ctx.block_timestamp,
            };
        }

        AgentVerdict::Clean {
            invariant_id: self.id(),
            evidence: vec![Evidence {
                kind: "voting_power",
                digest: power,
            }],
            tool_used: Tool::Foundry,
            evaluated_at: ctx.block_timestamp,
        }
    }
}

// 3.4 `INV_BB_107` — AgentActionScope Agent (AiAgentSecurity)
pub struct AgentActionScopeAgent {
    pub falsifiers: FalsifierPair,
    pub max_value: u128,
    pub max_actions_per_block: u32,
}

#[derive(PartialEq, Eq)]
enum Target {
    Wildcard,
    Specific,
}

struct Scope {
    target: Target,
    value_limit: u128,
}

fn extract_session_key_scope(_calldata: &[u8]) -> Scope {
    Scope {
        target: Target::Specific,
        value_limit: 0,
    }
}

impl InvariantAgent for AgentActionScopeAgent {
    fn id(&self) -> InvariantId {
        InvariantId(107)
    }
    fn family(&self) -> Family {
        Family::AiAgentSecurity
    }
    fn severity(&self) -> Severity {
        Severity::Critical
    }
    fn primary_tool(&self) -> Tool {
        Tool::Foundry
    }
    fn falsifiers(&self) -> &FalsifierPair {
        &self.falsifiers
    }
    fn decay_review(&self) -> u64 {
        1_793_385_600
    } // 2027-04-30

    fn evaluate(&self, ctx: &AgentContext) -> AgentVerdict {
        let scope = extract_session_key_scope(ctx.calldata);
        if scope.target == Target::Wildcard {
            return AgentVerdict::Violated {
                invariant_id: self.id(),
                violation: Violation {
                    sub_invariant: SubInvariant::Pre,
                    poc_hash: sha256(ctx.calldata),
                    expected: "target != *".into(),
                    actual: "target = *".into(),
                },
                evidence: vec![],
                tool_used: Tool::Foundry,
                severity: Severity::Critical,
                evaluated_at: ctx.block_timestamp,
            };
        }

        if scope.value_limit > self.max_value {
            return AgentVerdict::Violated {
                invariant_id: self.id(),
                violation: Violation {
                    sub_invariant: SubInvariant::Post,
                    poc_hash: sha256(ctx.calldata),
                    expected: format!("value_limit <= {}", self.max_value),
                    actual: format!("value_limit = {}", scope.value_limit),
                },
                evidence: vec![],
                tool_used: Tool::Foundry,
                severity: Severity::Critical,
                evaluated_at: ctx.block_timestamp,
            };
        }

        AgentVerdict::Clean {
            invariant_id: self.id(),
            evidence: vec![],
            tool_used: Tool::Foundry,
            evaluated_at: ctx.block_timestamp,
        }
    }
}

// 3.5 `INV_BB_114` — HybridSignature Agent (PostQuantum)
pub struct HybridSignatureAgent {
    pub falsifiers: FalsifierPair,
}

fn extract_dual_signatures(_calldata: &[u8]) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
    (Some(vec![]), Some(vec![]))
}

fn verify_ed25519(_sig: Vec<u8>, _calldata: &[u8]) -> bool {
    true
}

fn verify_mldsa44(_sig: Vec<u8>, _calldata: &[u8]) -> bool {
    true
}

impl InvariantAgent for HybridSignatureAgent {
    fn id(&self) -> InvariantId {
        InvariantId(114)
    }
    fn family(&self) -> Family {
        Family::PostQuantum
    }
    fn severity(&self) -> Severity {
        Severity::Critical
    }
    fn primary_tool(&self) -> Tool {
        Tool::Halmos
    }
    fn falsifiers(&self) -> &FalsifierPair {
        &self.falsifiers
    }
    fn decay_review(&self) -> u64 {
        1_793_385_600
    }

    fn evaluate(&self, ctx: &AgentContext) -> AgentVerdict {
        let (classical, pqc) = extract_dual_signatures(ctx.calldata);
        if classical.is_none() || pqc.is_none() {
            return AgentVerdict::Violated {
                invariant_id: self.id(),
                violation: Violation {
                    sub_invariant: SubInvariant::Pre,
                    poc_hash: sha256(ctx.calldata),
                    expected: "both signatures present".into(),
                    actual: "one signature missing".into(),
                },
                evidence: vec![],
                tool_used: Tool::Halmos,
                severity: Severity::Critical,
                evaluated_at: ctx.block_timestamp,
            };
        }

        let c_ok = verify_ed25519(classical.unwrap(), ctx.calldata);
        let p_ok = verify_mldsa44(pqc.unwrap(), ctx.calldata);
        if !(c_ok && p_ok) {
            return AgentVerdict::Violated {
                invariant_id: self.id(),
                violation: Violation {
                    sub_invariant: SubInvariant::Step,
                    poc_hash: sha256(ctx.calldata),
                    expected: "both verify".into(),
                    actual: format!("classical={}, pqc={}", c_ok, p_ok),
                },
                evidence: vec![],
                tool_used: Tool::Halmos,
                severity: Severity::Critical,
                evaluated_at: ctx.block_timestamp,
            };
        }

        AgentVerdict::Clean {
            invariant_id: self.id(),
            evidence: vec![],
            tool_used: Tool::Halmos,
            evaluated_at: ctx.block_timestamp,
        }
    }
}
