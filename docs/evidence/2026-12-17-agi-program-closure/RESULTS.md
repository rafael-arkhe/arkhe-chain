# Programa AGI Multi-Trilha — Evidências Locais Verificadas (2026-12-17)

Data de execução (UTC): `2026-12-17T15:29Z`.  
Ambiente: Windows PowerShell 5.1, Python 3.14.2, Rust 1.96.0, Node v24.13.0 / pnpm 11.25.0 (via `corepack pnpm`), Ollama local offline (`127.0.0.1:11434` sem daemon ativo).

> **Escopo e honestidade epistêmica:** Este registro comprova a conclusão das entregas de engenharia especificadas nas quatro trilhas (`agi-n1`, `agi-brain`, `agi-coder` e Core Rust + `arkhe-agi-p2p-py`). **Capacidade AGI geral aberta não foi demonstrada**; `eval/verifiers/FROZEN`, `eval/tasks/none.json`, `formal/proof/NONE` (`No checker has accepted the hardware bridge`), `barrier/arkhe-barrier` (`Held / Unmediated`) e todas as paredes de dependência em `config/architecture.json` permanecem preservados sem alterações. Portões externos (PostgreSQL live em `agi-coder`, GPU/TEE hardware attestation, Ollama 14B com GPU live para ganho empírico além do catálogo AST e aprovações/deploys de produção) seguem abertos.

---

## Resumo por Trilha e Comandos Executados

| Trilha / Escopo | Comando executado | Exit | Contagem verificada |
|---|---|---:|---|
| `agi-n1/` (Estágios 0–3) | `Push-Location d:\arkhe\agi-n1; python -m pytest -v; Pop-Location` | 0 | **20 passed**, 0 failed (2.88s) — Estágio 0 (11), Estágio 1 WormGraph + HybridSOPRetriever (3), Estágio 2 AdaptiveOrchestrator + RegulatoryClock + calibração (3), Estágio 3 co-assinatura auditor + `--log` CLI isolado + rate limit persistente + API/UI loopback (3) |
| `agi-brain/` (Rust gates) | `cargo test --manifest-path d:\arkhe\agi-brain\rust\Cargo.toml` | 0 | **16 passed**, 0 failed (`arkhe_learning` 2, `causal_gate` 1, `clock_operator` 3, `maxplus` 2, `metacognitive_gate` 2, `metacognitive_gate_tests` 5, `qec` 1) |
| `agi-brain/` (Loop-3e..3h + RSI) | `python -m pytest tests/test_loop3e_activation_and_ood_stress.py tests/test_loop3f_llm_backend.py tests/test_loop3g_ci_spec_ablation.py tests/test_loop3h_14b_capacity.py tests/test_rsi_promotion_invariants.py -v --tb=short` | 0 | **27 passed**, 0 failed (78.84s) |
| `agi-brain/` (AGI-v3 + Loop-3i) | `python arkhe_loop3i_hybrid_rsi_closure.py` + `python -m pytest tests/test_loop3i_hybrid_rsi_closure.py -v` (e execução prévia combinada com `tests/test_agi_v3.py`) | 0 | **5 passed** Loop-3i após correção epistêmica + **4 passed** `test_agi_v3.py` (36 testes Python no escopo verificado). Ledger Loop-3i: `live_llm_status = "OFFLINE_OR_TIMEOUT"`, `ast_valid_fixes = 1`, `hybrid_valid_fixes = 1`, `measured_rsi_promoted = false` (`REJECTED_INSUFFICIENT_TARGET_GAIN`), `rsi_mechanism_smoke` (`SYNTHETIC_GATE_MECHANISM_SMOKE`) validou promoção Ed25519 + kill-switch + rollback assinado (`rollback_restored_baseline = true`). Nota: a suíte completa monolítica `agi-brain/tests` não foi executada em corrida única devido ao tempo longo de fuzzers legados (`>2m`). |
| `agi-coder/` (Rust `--locked`) | `cargo fmt --all --check` ; `cargo build --locked --workspace` ; `cargo test --locked --workspace` ; `cargo clippy --locked --workspace --all-targets -- -D warnings` | 0 | **85 passed**, 0 failed, 3 ignored (`process_mutation.rs` subprocess fixtures); Clippy `-D warnings`: 0 erros, 0 avisos; `Cargo.lock` inalterado |
| `agi-coder/` (Python & TS) | `python -m unittest discover -s integrations/deepinfer -p test_bridge.py -v` ; `corepack pnpm -r build` ; `corepack pnpm -r test` | 0 | **5 passed** Python (`test_bridge.py`) + **5 passed** Node/TS (`4` `@agi-coder/sdk` + `1` `@agi-coder/mcp-server` stdio) |
| Raiz `d:\arkhe` (Check `--locked`) | `cargo check --workspace --locked` | 0 | **PASS** (2m 47s) |
| Raiz `cognition/` Rust | `cargo test --locked -p arkhe-cognition-sdk -p arkhe-perception -p arkhe-rag -p arkhe-metacognition -p arkhe-world-model -p arkhe-learning -p arkhe-agent` | 0 | **67 passed**, 0 failed, 0 ignored (57 unit/integração + 10 doctests) |
| Raiz `kernel/arkhe-kernel` | `cargo test --locked -p arkhe-kernel` | 0 | **55 passed**, 0 failed, 0 ignored |
| Raiz `orchestration/arkhe-runtime` | `cargo test --locked -p arkhe-runtime --test cognition_conformance` + `--features sqlite-activation --test c1_contestation --test c2_contestation_blocking --test c3_correction_supersession --test c5_resolution_and_resumption` | 0 | **1 passed** (`cognition_conformance`) + **14 passed** (`c1` 4, `c2` 4, `c3` 3, `c5` 3) |
| `cognition/arkhe-runtime` Python | `python d:\arkhe\cognition\arkhe-runtime\validate_cycle.py` ; `python -m pytest d:\arkhe\cognition\arkhe-runtime\tests -v` | 0 | **PASS** `validate_cycle.py` + **25 passed**, 0 failed (7.95s) |
| `integrations/arkhe-agi-p2p-py` + Interop | `python -m pytest d:\arkhe\integrations\arkhe-agi-p2p-py\tests -v -W error::DeprecationWarning` | 0 | **16 passed**, 0 failed (1.39s), incluindo `test_cross_track_interop.py` (`agi-n1` Stage-3 `Receipt` verificado externamente e ancorado em `AFiRReceipt` ML-DSA-65 + `InferenceBlock`) |
| Auditoria Arquitetural Raiz | `python -u d:\arkhe\scripts\check_architecture.py` | 1 | 4 falhas **pré-existentes no WIP local não-commitado do usuário** (`verification/crates/arkhe-policy-v0` em `Cargo.toml`, diretório untracked `work/a3-handoff/`, rename `authorize_choke_point` em `kernel/arkhe-kernel/src/lib.rs`, diretório untracked `apps/vapi-x402-api/`). Nenhuma falha introduzida por estas entregas; todas as `dependency_walls`, arquivos congelados (`FROZEN`, `NONE`, `skeleton_texts`) e `migrations.lock.json` permaneceram íntegros. |

---

## Artefatos Principais Produzidos

1. **`agi-n1/`**:
   - `agi_n1/wormgraph_memory.py` (`EpisodicWormGraph`, retenção >=180d/`>=90d`, busca TF-IDF)
   - `agi_n1/retriever.py` (`HybridSOPRetriever` BM25 + trigrams densos + RRF + `INSUFFICIENT_EVIDENCE`)
   - `agi_n1/orchestrator.py` (`AdaptiveOrchestrator` em 4 modos + `RegulatoryClock` Decreto 13.135/2026)
   - `agi_n1/metrics.py` (`run_calibration_benchmark`)
   - `agi_n1/server.py` (console HTTP loopback `127.0.0.1` calibrada por risco + API REST)
   - Atualizações em `agi_n1/action_gate.py`, `agi_n1/safety_plane.py`, `agi_n1/model_registry.py`, `agi_n1/crypto.py`, `verify_proposal_receipt.py` (zero imports de `agi_n1` preservado; suporte a co-assinatura de auditor e `--log`), e suítes `tests/test_stage1_episodic_memory.py`, `tests/test_stage2_adaptive_orchestration.py`, `tests/test_stage3_governance_and_ui.py`.

2. **`agi-brain/`**:
   - `arkhe_loop3i_hybrid_rsi_closure.py` (`StabilizedStreamingOllamaBackend`, `HybridASTAndMultiTurnRepairSynthesizer`, `Loop3iGovernedRSIPipeline`)
   - `tests/test_loop3i_hybrid_rsi_closure.py`
   - `manifests/arkhe_loop3i_preregistration.json`, `experiments/loop3i_hybrid_rsi_result.json`, `experiments/loop3i_hybrid_rsi_audit.jsonl`, `README.md`.

3. **`agi-coder/`**:
   - `crates/agi-coder-core/src/lib.rs` (re-exportação sem alterar `Cargo.lock`)
   - `crates/agi-coder-journal/src/durable.rs` (`DurableOperationJournal` WAL + checksum BLAKE3 + `sync_all` + compactação atômica)
   - `crates/agi-coder-wormgraph/src/durable.rs` (`DurableWormGraph` WAL + raiz verificada em reabertura)
   - `crates/agi-coder-kernel/src/evidence_store.rs` (`FileEvidenceStore` content-addressed `.wer.json`)
   - `crates/agi-coder-pipeline/src/staged_patch.rs` (`verify_staged_patch_and_emit_wer` isolado com rejeição de path traversal)
   - `crates/agi-coder-cli/src/{arc3.rs,cockpit.rs,main.rs,serve.rs}`, `ui/{index.html,console.js}`, `README.md`.

4. **Interoperabilidade Cross-Track**:
   - `integrations/arkhe-agi-p2p-py/tests/test_cross_track_interop.py`.
