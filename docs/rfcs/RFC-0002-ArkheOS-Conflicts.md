# ArkheOS - Conflitos Resolvidos (Matriz de Consolidação)
**Data:** 2026-10-31
**Status:** DRAFT

## 1. Conflitos Resolvidos

| ID | Conflito | Variantes | Decisão | Justificativa |
|:---|:---|:---|:---|:---|
| C-01 | Nome da distro | ArkheOS (51x) vs Arkhe OS (40x) vs Arkhe Linux (35x) | **ArkheOS** | Uma palavra, camel case, distintivo |
| C-02 | Número de camadas | 5 vs 7 vs 9 | **7** | 5 insuficiente, 9 excessivo; 7 separa concerns corretamente |
| C-03 | Base técnica | Debian stable vs Trixie vs Alpine vs NixOS vs Silverblue | **Debian 13 (Trixie)** | Maturidade, ecossistema, reproduzibilidade |
| C-04 | Sistema init | systemd (75x) vs OpenRC (1x) | **systemd** | Sandboxing nativa, integração BPF LSM |
| C-05 | Verificador | arkhe-verify.wasm (21x) vs arkhe-verify-wasm (12x) vs arkhe_verify_pqc (3x) | **arkhe-verify.wasm** (arquivo) / **arkhe-verify-wasm** (crate) | Separação clara artefacto/código |
| C-06 | WormGraph | MMR vs WAL simples | **MMR sobre WAL** | WAL para durabilidade, MMR para provas |
| C-07 | Metáfora do verificador | "Display server" vs "notário" | **Notário** | Verificador confirma, não renderiza |
| C-08 | Edições vs Perfis | "Flavors" vs "Perfis de segurança" | **Perfis de segurança** | Mudam políticas do kernel, não o desktop |

## 2. Conflitos em Aberto

| ID | Conflito | Variantes | Status |
|:---|:---|:---|:---|
| O-01 | Assinatura pós-quântica | ML-DSA-44 vs ML-DSA-65 vs ML-DSA-87 | **ML-DSA-65** (recomendado, não decidido) |
| O-02 | TEE preferido | NRAS vs PPCIE vs TDX vs SEV-SNP | **TDX** (recomendado, não decidido) |
| O-03 | GPU TEE | H100 vs H200 vs ambos | **Ambos** (se disponíveis) |
| O-04 | On-chain anchoring | Solana vs Ethereum vs nenhum | **Nenhum** (WormGraph local é suficiente) |
