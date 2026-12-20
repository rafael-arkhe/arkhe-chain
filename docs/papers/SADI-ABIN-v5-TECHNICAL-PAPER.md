# SADI-ABIN v5: Arquitetura de Contenção Criptográfica, Verificação Formal e Governança Democrática para Inteligência Assistida por IA

**Status do manuscrito:** `DRAFT / TECHNICAL PAPER / NOT_HOMOLOGATED_FOR_PRODUCTION`  
**Data:** `2026-12-20`  
**Classificação τ:** `TLC_VERIFIED_SAFETY_AND_LIVENESS_3REQS / REFERENCE_PROTOTYPE_VERIFIED / NOT_HOMOLOGATED_FOR_PRODUCTION`  
**Artefatos reproduzíveis:** [SADI-ABIN-v5-draft.md](file:///d:/arkhe/docs/specs/SADI-ABIN-v5-draft.md) · [sadi-abin-afir-v5.schema.json](file:///d:/arkhe/schemas/sadi-abin-afir-v5.schema.json) · [SadiAbinTopology.tla](file:///d:/arkhe/formal/sadi-abin/SadiAbinTopology.tla) · [SadiAbinConcurrent.tla](file:///d:/arkhe/formal/sadi-abin/SadiAbinConcurrent.tla) · [crates/sadi-abin-afir-verifier](file:///d:/arkhe/crates/sadi-abin-afir-verifier/README.md) · [SADI-ABIN-v5-BENCHMARK-REPORT.md](file:///d:/arkhe/docs/reports/SADI-ABIN-v5-BENCHMARK-REPORT.md)

---

## Resumo

Sistemas de inteligência assistida por IA em agências estatais impõem riscos estruturais à democracia, à privacidade e ao devido processo legal. Este artigo apresenta o **SADI-ABIN v5**, uma arquitetura de referência não autônoma (*multi-agent system* verificado com *human-in-the-loop*) baseada em **dois caminhos independentes** (execução `L1→L7` e auditoria transversal sem dependência de `L6`), **33 invariantes (`I-ABIN-01..33`)**, **registro `AFiR v5`** com assinatura pós-quântica **`ML-DSA-65` (`FIPS 204`)** em envelope **`COSE_Sign1` + CBOR (`RFC 9052 / 9942`)**, *spot checks* verificáveis via **`ECVRF` (`RFC 9381`)**, provas em conhecimento zero **Pedersen + Σ** (PoC sem *trusted setup*), ***crypto-shredding*** (`AES-256-GCM` + `zeroize`), contratos de atestação TEE e proveniência `SLSA/in-toto`, além de separação controle × dados (*CaMeL*). A topologia de coordenação foi verificada exaustivamente em **TLA+/TLC2** até **3 requisições concorrentes sem simetria** (*safety* + *liveness*: `2.896.925` estados gerados, `813.790` distintos, profundidade `23`, `0` erros, `1m20s`). O protótipo de referência em Rust atinge **`42/42` testes aprovados** (`35` unitários + `7` suítes determinísticas de *fuzzing*) com `ML-DSA-65 verify` em **`0.258 ms/op`** (`3.873 ops/s`) e envelope `COSE_Sign1` compacto de **`4.939 B`**.

---

## 1. Introdução e Motivação

O uso de modelos de linguagem e sistemas multiagente em contexto de inteligência estatal não pode depender de autodeclaração de conformidade nem de controles puramente procedimentais. O SADI-ABIN v5 parte de uma premissa explícita: **“AGI autônoma” em inteligência é `[ECHO]`** — o problema real de engenharia é construir **contenção verificável, auditabilidade independente e supervisão humana efetiva** para sistemas de IA atuais e futuros.

As contribuições deste trabalho são:
1. **Arquitetura de dois caminhos** com separação estrita entre geração (agentes não confiáveis em `L6`), verificação determinística (`SafetyLayer` + monitor em TCB separado), decisão humana (`HITL Gate`) e auditoria transversal (`L5/MMR` e log `L7` com âncora externa *digest-only*).
2. **Alinhamento criptográfico e regulatório rigoroso**: correções factuais para `ML-DSA-65` (`3.309 B` assinatura / `1.952 B` chave pública), `RFC 9942/9943` (SCITT), `RFC 9381` (ECVRF), exclusão de segurança nacional na **Decisão (UE) 2026/179** (26/01/2026) e integração conceitual com os **PL 2338/2023** e **PL 6423/2025**.
3. **Verificação formal + protótipo executável + *fuzzing* determinístico** em um mesmo repositório auditável, com limitações honestamente declaradas.

---

## 2. Arquitetura e Invariantes (`I-ABIN-01..33`)

- **Execução (`L1→L7`):** coleta com `AFiR-COLETA` obrigatório mesmo sem uso posterior (`I-ABIN-14`), execução em enclaves TEE (`L2`, `I-ABIN-31`), `SafetyLayer` *fail-closed* com `grant` judicial (`L3`, `I-ABIN-04/05`), catálogo de modelos com `model_digest` e `SLSA/in-toto` (`L4`, `I-ABIN-10`), `MMR` local *append-only* com *crypto-shredding* via `dek_ref` (`L5`, `I-ABIN-32`), agentes *CaMeL* `quarantined` (zero ferramentas) × `privileged` (`L6`, `I-ABIN-30`) e orquestração invocando monitor topológico em TCB separado (`L7`, `I-ABIN-11`).
- **Autonomia determinística (`B02`, `I-ABIN-22`):** função `compute_autonomy_state(u, i, r, c, invariants_ok, budget_ok)` com precedência *fail-closed* (`SAFE_HALT > HUMAN_OVERSIGHT_REQUIRED > REDUCED > NORMAL`).
- **Auditoria transversal:** leitura direta de `L5/MMR` e log `L7` sem passar por `L6` (`I-ABIN-13`), ancoragem *digest-only* em `>= 2` loggers independentes (`I-ABIN-21/24`), seleção pública de *spot checks* via `ECVRF` (`I-ABIN-33`) e verificação sem dados brutos via ZKP (`I-ABIN-28`).
- **Governança multi-institucional (`Conint`):** ANCAI (*ring-fenced*), CCAI (escopo federal limitado — lacuna declarada), ANPD, Auditoria Independente e Sociedade Civil (`I-ABIN-25/29`).

---

## 3. Verificação Formal (TLA+ / TLC2)

Executada com `TLC2 Version 2026.12.16.022133` (`Eclipse Adoptium JDK 21.0.11`):

| Modelo | Estados gerados | Estados distintos | Prof. | Tempo | Erros | Propriedades |
|---|---:|---:|---:|---:|---:|---|
| `SadiAbinTopology.tla` (1 req) | `1.047` | `622` | `9` | `1s` | `0` | `Safety`, `EventuallyTerminal` |
| `SadiAbinConcurrent.tla` (2 reqs, `MaxConcurrentHitl=1`) | `24.669` | `9.556` | `16` | `2s` | `0` | 7/7 *safety* + `EventuallyAllTerminal` + `AuditCatchesUp` |
| `SadiAbinConcurrent3.cfg` (3 reqs, `SYMMETRY Permutations(ReqIds)`) | `495.241` | `138.521` | `23` | `2s` | `0` | 7/7 *safety* (`NoInterference`, `ConsistentGrant`, `IsolatedHitl`, `HitlBounded`, `AuditMonotonicity`, `MmrLengthMatchesLogged`, `Safety`) |
| `SadiAbinConcurrent3Liveness.cfg` (3 reqs, **sem simetria**, `V01`, `MaxConcurrentHitl=1`) | `2.896.925` | `813.790` | `23` | `1m20s` | `0` | **9/9:** 7/7 *safety* + `EventuallyAllTerminal` + `AuditCatchesUp` |

O run `V01` omitiu intencionalmente `SYMMETRY` para preservar solidez matemática da verificação temporal no TLC (`1.627.580` estados distintos no espaço produto verificados em `28s`, probabilidade estimada de colisão `9.2E-8` otimista / `6.3E-9` fingerprints reais; `12` workers, `7282 MB` heap, Eclipse Adoptium `21.0.11`, Windows 11).

Na primeira execução do modelo de 1 requisição, o TLC detectou deadlock nos estados terminais (`SAFE_HALT`/`EXECUTED`/`BLOCKED`), corrigido pela inclusão da ação explícita `Terminal` e justiça fraca `WF_vars(Next)`.

---

## 4. Implementação de Referência e Avaliação Experimental

**Ambiente:** `Intel(R) Core(TM) i7-9750H CPU @ 2.60GHz`, `31.8 GB RAM`, `Windows 11`, `rustc 1.96.0 (ac68faa20 2026-05-25)`, perfil `--release`.

| Fase | Componente | Latência | Throughput | Status |
|---|---|---|---|---|
| Baseline | `verify_afir` (estrutural) / `compute_autonomy_state` / `topology_monitor_2req` | `16.86 µs` / `0.018 µs` / `3.63 µs` | `59.3k` / `55.2M` / `275.1k ops/s` | Real |
| **F1** | `ML-DSA-65` (`ml-dsa 0.1.3`, puro Rust) | `1.096 ms` sign / `0.258 ms` verify | `912.5` / `3.873 ops/s` | Real |
| **F2** | `COSE_Sign1` + CBOR (`coset 0.4.2`, `ciborium 0.2.2`, **`4.939 B`**) | `1.550 ms` wrap / `0.258 ms` unwrap | `645.0` / `3.878 ops/s` | Real |
| **F3** | `ECVRF` (`RFC 9381` suite `0x03`, `80 B`) | `0.137 ms` prove / `0.174 ms` verify / `6.524 µs` *spot check* | `7.277` / `5.732` / `153.3k ops/s` | Real |
| **F4** | `ZKP` Pedersen + Σ (`I-ABIN-06a` / `I-ABIN-16`) | `0.285/0.157 ms` (`06a`); `2.143/1.754 ms` (`16`) | `3.5k`/`6.4k`; `467`/`570 ops/s` | PoC (2/6) |
| **F5** | `KeyStore` (`AES-256-GCM` + `zeroize`) | `1.248 µs` gen / `3.340 µs` enc+dec / `1.606 µs` shred | `801k` / `299k` / `623k ops/s` | Local |
| **F6** | `TEE` + `SLSA/in-toto` | `0.900 µs` attest / `2.230 µs` verify | `1.11M` / `448k ops/s` | Local |

A deduplicação da assinatura `ML-DSA-65` para residir apenas no envelope `COSE_Sign1` reduziu o tamanho do registro de **`15.465 B` para `4.939 B` (`-68,1%`)**. A suíte total executa **`42/42` testes aprovados** (`35` unitários em `0.21s` + `7` testes determinísticos de *fuzzing* em `7.27s`, zero *panics*).

---

## 5. Limitações e Trabalhos Futuros

1. **Verificação formal:** *safety* e *liveness* verificados até 3 requisições concorrentes sem simetria (`V01`, `813.790` estados distintos); `N >= 4` e federação SISBIN permanecem fora do escopo modelado.
2. **Hardware e *supply chain*:** `LocalKeyStore`, `LocalAttestor` e `LocalProvenanceVerifier` são adaptadores locais de validação de contrato; produção exige HSM real (ex.: PKCS#11/CloudHSM), TEE de hardware (AMD SEV-SNP, Intel TDX, AWS Nitro) e verificação Sigstore/`in-toto`.
3. **ZKP:** `2/6` invariantes ZK-provable implementados (`I-ABIN-06a`, `I-ABIN-16`); circuitos para `I-ABIN-20/22/23/27` permanecem em aberto.
4. **Segurança e escala:** requer pentest externo, *coverage-guided fuzzing* (`cargo-fuzz`), análise de *side-channels* e testes de carga com milhões de `AFiR`s.
5. **Marco institucional:** depende da tramitação e regulamentação de `PL 6423/2025` e `PL 2338/2023`.

---

## 6. Conclusão

O **SADI-ABIN v5** demonstra empiricamente que é tecnicamente viável combinar **verificação formal de concorrência**, **assinaturas pós-quânticas (`ML-DSA-65`)**, **envelopes interoperáveis `COSE_Sign1` compactos**, **aleatoriedade verificável (`ECVRF`)**, **provas em conhecimento zero sem *trusted setup*** e ***crypto-shredding*** em um único protótipo de referência em Rust, com baixa latência e transparência epistêmica explícita sobre o que falta para homologação em produção.

## Referências
- **NIST FIPS 204** — *Module-Lattice-Based Digital Signature Standard* (`ML-DSA-65`).
- **RFC 9162** · **RFC 9052** · **RFC 9942** · **RFC 9943** · **RFC 9381**.
- Debenedetti et al. (2025), *Defeating Prompt Injections by Design (CaMeL)*, `arXiv:2503.18813`.
- *TraceFix* (ACM CAIS 2026) · *ZEGA* · *Legitimacy Layer*.
- Brasil: Lei 9.883/1999 · Decreto 11.693/2023 · LGPD (Lei 13.709/2018) · PL 2338/2023 · PL 6423/2025 · Decisão (UE) 2026/179 + Resolução CD/ANPD nº 32/2026.
