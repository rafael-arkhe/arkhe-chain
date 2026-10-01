use crate::theme::ArkheStatus;

#[derive(Debug, Clone)]
pub struct GateInfo {
    pub id: usize,
    pub name: String,
    pub detail: String,
    pub record_hash: String,
    pub status: ArkheStatus,
}

#[derive(Debug, Clone)]
pub struct WormGraphEventInfo {
    pub timestamp: String,
    pub kind: String,
    pub summary: String,
    pub cid: String,
    pub record_hash: String,
    pub payload: String,
}

#[derive(Debug, Clone)]
pub struct InvariantInfo {
    pub id: String,
    pub statement: String,
    pub category: String,
    pub falsifier: String,
    pub status: ArkheStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CurrentScreen {
    Dashboard,
    Gates,
    WormGraph,
    Invariants,
    Infer,
}

pub struct App {
    pub current_screen: CurrentScreen,
    pub global_status: ArkheStatus,
    pub anchor_did: String,
    pub budget: f64,
    pub current_cost: f64,

    pub gates: Vec<GateInfo>,
    pub wormgraph_events: Vec<WormGraphEventInfo>,
    pub selected_event_idx: usize,
    pub event_detail_expanded: bool,

    pub invariants: Vec<InvariantInfo>,
    pub selected_invariant_idx: usize,
    pub invariant_filter: String,
    pub invariant_detail_expanded: bool,

    pub infer_capability: String,
    pub prompt_input: String,
    pub infer_result: Option<String>,
    pub infer_record_hash: Option<String>,
}

impl App {
    pub fn new() -> Self {
        Self {
            current_screen: CurrentScreen::Dashboard,
            global_status: ArkheStatus::Verified,
            anchor_did: "did:arkhe:anchor-2026-10-01".to_string(),
            budget: 100.0,
            current_cost: 1.80,

            gates: vec![
                GateInfo {
                    id: 0,
                    name: "Assinatura Criptográfica".to_string(),
                    detail: "Ed25519 & BLAKE3".to_string(),
                    record_hash: "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2".to_string(),
                    status: ArkheStatus::Verified,
                },
                GateInfo {
                    id: 1,
                    name: "Verificação Merkle WormGraph".to_string(),
                    detail: "Inclusão verificada".to_string(),
                    record_hash: "b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3".to_string(),
                    status: ArkheStatus::Verified,
                },
                GateInfo {
                    id: 2,
                    name: "Prova ZK Groth16".to_style(),
                    detail: "SNARK verificado".to_string(),
                    record_hash: "c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4".to_string(),
                    status: ArkheStatus::Verified,
                },
                GateInfo {
                    id: 3,
                    name: "Reconstituição Determinística".to_string(),
                    detail: "State hash bate com ledger".to_string(),
                    record_hash: "d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5".to_string(),
                    status: ArkheStatus::Verified,
                },
            ],

            wormgraph_events: vec![
                WormGraphEventInfo {
                    timestamp: "2026-03-30T10:15:00Z".to_string(),
                    kind: "VerifyOk".to_string(),
                    summary: "Artefato verificado com sucesso".to_string(),
                    cid: "bafkr4i3a4f5c8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e".to_string(),
                    record_hash: "9822626ecb93d38a7c8a9b7d4a8b2c1f9822626ecb93d38a7c8a9b7d4a8b2c1f".to_string(),
                    payload: "{\"event\":\"VerifyOk\",\"artifact\":\"core-v1\",\"status\":\"Verified\"}".to_string(),
                },
                WormGraphEventInfo {
                    timestamp: "2026-03-30T10:18:22Z".to_string(),
                    kind: "InferExec".to_string(),
                    summary: "Execução de inferência via LLM".to_string(),
                    cid: "bafkr4i9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c".to_string(),
                    record_hash: "7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a".to_string(),
                    payload: "{\"event\":\"InferExec\",\"model\":\"llama3-8b\",\"prompt_tokens\":120}".to_string(),
                },
            ],
            selected_event_idx: 0,
            event_detail_expanded: false,

            invariants: vec![
                InvariantInfo {
                    id: "INV-AI-08".to_string(),
                    statement: "Ausência de Trust Anchor bloqueia inferências preventivamente".to_string(),
                    category: "Segurança / IA".to_string(),
                    falsifier: "Executar inferência sem DID anchor ativo".to_string(),
                    status: ArkheStatus::Verified,
                },
                InvariantInfo {
                    id: "INV-TUI-01".to_string(),
                    statement: "Estado exibido deve pertencer ao enum ArkheStatus canônico".to_string(),
                    category: "Interface / TUI".to_string(),
                    falsifier: "Exibir estado visual divergente do enum".to_string(),
                    status: ArkheStatus::Verified,
                },
                InvariantInfo {
                    id: "INV-TUI-02".to_string(),
                    statement: "Gate não executado mostra Nonexistent, nunca Verified".to_string(),
                    category: "Interface / TUI".to_string(),
                    falsifier: "Gate sem bundle aparecer como ✓ Verified".to_string(),
                    status: ArkheStatus::Verified,
                },
                InvariantInfo {
                    id: "INV-TUI-03".to_string(),
                    statement: "Custo mostrado antes do Enter que executa a inferência".to_string(),
                    category: "Interface / TUI".to_string(),
                    falsifier: "Executar inferência sem exibir preview de custo".to_string(),
                    status: ArkheStatus::Verified,
                },
                InvariantInfo {
                    id: "INV-TUI-04".to_string(),
                    statement: "record_hash truncado em lista, completo em painel de detalhe".to_string(),
                    category: "Interface / TUI".to_string(),
                    falsifier: "Hash truncado sem opção de expansão forense".to_string(),
                    status: ArkheStatus::Verified,
                },
                InvariantInfo {
                    id: "INV-TUI-05".to_string(),
                    statement: "Cor nunca utilizada isoladamente; símbolo semântico sempre presente".to_string(),
                    category: "Interface / TUI".to_string(),
                    falsifier: "Indicador apenas com cor de fundo sem símbolo".to_string(),
                    status: ArkheStatus::Verified,
                },
            ],
            selected_invariant_idx: 0,
            invariant_filter: String::new(),
            invariant_detail_expanded: false,

            infer_capability: "llm:arkhe-verified".to_string(),
            prompt_input: "Verificar consistência das invariantes de TUI".to_string(),
            infer_result: None,
            infer_record_hash: None,
        }
    }

    pub fn estimated_cost(&self) -> f64 {
        let tokens = self.prompt_input.len() as f64 * 0.25;
        tokens * 0.002
    }

    pub fn execute_infer(&mut self) {
        let cost = self.estimated_cost();
        if self.current_cost + cost <= self.budget {
            self.current_cost += cost;
            let result_str = format!("Inferência executada com sucesso para: '{}'", self.prompt_input);
            let hash = blake3::hash(result_str.as_bytes()).to_hex().to_string();
            self.infer_result = Some(result_str);
            self.infer_record_hash = Some(hash);
        } else {
            self.infer_result = Some("ERRO: Limite de orçamento excedido! (INV-AI-09)".to_string());
            self.infer_record_hash = None;
        }
    }
}

trait ToStyle {
    fn to_style(&self) -> String;
}

impl ToStyle for &str {
    fn to_style(&self) -> String {
        self.to_string()
    }
}
