use arkhe_os_core::types::ArkheHash;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct InvariantId(pub u16); // 01..119

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    AccessControl = 1,
    Ledger = 2,
    BusinessLogic = 3,
    PriceOracle = 4,
    InputValidation = 5,
    Arithmetic = 6,
    ExternalCall = 7,
    InitStorageConfig = 8,
    AccountAbstraction = 9,
    Restaking = 10,
    ReentrancyTransient = 11,
    FlashLoans = 12,
    ZkCircuits = 13,
    MevOrdering = 14,
    Intents = 15,
    Liveness = 16,
    AirdropVesting = 17,
    RwaStablecoin = 18,
    Precompiles = 19,
    AiAgentSecurity = 22,
    ModularDa = 23,
    PostQuantum = 24,
    CrossChainRestaking = 25,
}

#[derive(Hash, Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tool {
    Foundry,
    Echidna,
    Medusa,
    Certora,
    Halmos,
    Slither,
    Aderyn,
    Circom,
    Manual,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone)]
pub struct FalsifierPair {
    pub valid_poc: Poc,
    pub invalid_poc: Poc,
}

#[derive(Debug, Clone)]
pub struct Poc {
    pub input: Vec<u8>,
    pub pre_state: String,
    pub action: String,
    pub expected: String,
    pub poc_hash: ArkheHash,
}

pub struct AgentContext<'a> {
    pub chain_id: u64,
    pub block_number: u64,
    pub block_timestamp: u64,
    pub target_address: [u8; 20],
    pub calldata: &'a [u8],
    pub storage_snapshot: &'a [u8],
}

#[derive(Debug, Clone)]
pub enum AgentVerdict {
    Clean {
        invariant_id: InvariantId,
        evidence: Vec<Evidence>,
        tool_used: Tool,
        evaluated_at: u64,
    },
    Violated {
        invariant_id: InvariantId,
        violation: Violation,
        evidence: Vec<Evidence>,
        tool_used: Tool,
        severity: Severity,
        evaluated_at: u64,
    },
    NotApplicable {
        invariant_id: InvariantId,
        reason: &'static str,
    },
    NotMeasured {
        invariant_id: InvariantId,
        reason: &'static str,
    },
}

#[derive(Debug, Clone)]
pub struct Violation {
    pub sub_invariant: SubInvariant,
    pub poc_hash: ArkheHash,
    pub expected: String,
    pub actual: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubInvariant {
    Pre,
    Step,
    Post,
    Neg,
    Comp,
    Atomic,
    Temporal,
    Aggregate,
}

#[derive(Debug, Clone)]
pub struct Evidence {
    pub kind: &'static str,
    pub digest: ArkheHash,
}

pub trait InvariantAgent {
    fn id(&self) -> InvariantId;
    fn family(&self) -> Family;
    fn severity(&self) -> Severity;
    fn primary_tool(&self) -> Tool;
    fn falsifiers(&self) -> &FalsifierPair;
    fn decay_review(&self) -> u64;

    fn evaluate(&self, ctx: &AgentContext) -> AgentVerdict;

    fn is_fresh(&self, now: u64) -> bool {
        now <= self.decay_review()
    }

    fn compose_with(&self, other: &dyn InvariantAgent) -> Option<CompositeAgent>
    where
        Self: Sized,
    {
        if is_known_composition(self.id(), other.id()) {
            Some(CompositeAgent::new(self.id(), other.id()))
        } else {
            None
        }
    }
}

pub struct CompositeAgent {
    pub a: InvariantId,
    pub b: InvariantId,
}

impl CompositeAgent {
    pub fn new(a: InvariantId, b: InvariantId) -> Self {
        Self { a, b }
    }
}

fn is_known_composition(a: InvariantId, b: InvariantId) -> bool {
    matches!(
        (a.0, b.0),
        (16, 19)
            | (19, 16)
            | (5, 24)
            | (24, 5)
            | (8, 20)
            | (20, 8)
            | (79, 77)
            | (77, 79)
            | (88, 89)
            | (89, 88)
            | (91, 93)
            | (93, 91)
            | (97, 98)
            | (98, 97)
            | (103, 104)
            | (104, 103)
            | (107, 110)
            | (110, 107)
            | (111, 113)
            | (113, 111)
            | (114, 115)
            | (115, 114)
            | (117, 118)
            | (118, 117)
    )
}
