# SADI-ABIN v5 — Sistema de Análise e Decisão Assistida por IA

**Status:** `DRAFT / PENDING_REVIEW / NOT_FROZEN / NOT_HOMOLOGATED`  
**Versão:** `5.0.0-draft`  
**Data:** `2026-12-20`  
**Selo:** `ARKHE-ABIN-SADI-v5-2026-12-20`  
**Substitui:** v1, v2, v3, v4  
**Correções factuais:** ML-DSA-65 (FIPS 204), RFC 9942/9943 (SCITT), Decisão UE 2026/179, PL 2338/2023  
**Novos invariantes:** `I-ABIN-30` (CaMeL), `I-ABIN-31` (Confidential Computing + SLSA), `I-ABIN-32` (Crypto-shredding), `I-ABIN-33` (ECVRF RFC 9381)  
**Artefatos vinculados:** [SadiAbinTopology.tla](file:///d:/arkhe/formal/sadi-abin/SadiAbinTopology.tla) · [SadiAbinTopology.cfg](file:///d:/arkhe/formal/sadi-abin/SadiAbinTopology.cfg) · [SadiAbinConcurrent.tla](file:///d:/arkhe/formal/sadi-abin/SadiAbinConcurrent.tla) · [SadiAbinConcurrent.cfg](file:///d:/arkhe/formal/sadi-abin/SadiAbinConcurrent.cfg) · [sadi-abin-afir-v5.schema.json](file:///d:/arkhe/schemas/sadi-abin-afir-v5.schema.json)

> **Aviso epistêmico (τ):** Esta especificação consolida arquitetura, modelo formal TLA+ (**`TLC_VERIFIED`** em 2026-12-20: 1.047 estados gerados, 622 distintos, profundidade 9, 0 erros), fórmula determinística de autonomia e schema executável do `AFiR v5`. A homologação depende de implementação Rust (incluindo o monitor topológico em TCB separado), benchmarks reais, circuitos ZK e decisões legislativas/institucionais.

---

## Sumário Executivo

- **Mudanças v4 → v5:** fecha os bloqueios **`B01`–`B07`**, incorpora os refinamentos **`R01`–`R12`**, completa a numeração **`I-ABIN-01..33`** sem lacunas e sincroniza a especificação com o schema JSON e o módulo TLA+.
- **Correções factuais críticas:**
  - **ML-DSA-65 (NIST FIPS 204):** assinatura = **`3.309 bytes`**, chave pública = **`1.952 bytes`**, chave privada = **`4.032 bytes`** (não ~384 B).
  - **IETF SCITT:** publicado como **RFC 9943** (*Architecture*) e **RFC 9942** (*COSE Receipts*), além de `draft-ietf-scitt-scrapi`.
  - **Decisão UE 2026/179 + Resolução CD/ANPD nº 32/2026 (26/01/2026):** **exclui** transferências para segurança pública, defesa nacional, segurança do Estado e persecução penal.
  - **PL 2338/2023 (Marco Legal de IA):** aprovado no Senado (dez/2024) e em comissão especial na Câmara; propõe o **SIA** com a **ANPD** como coordenadora central.
- **Novos mecanismos:** `CaMeL` (`I-ABIN-30`), TEE + SLSA/in-toto (`I-ABIN-31`), *crypto-shredding* (`I-ABIN-32`) e ECVRF RFC 9381 (`I-ABIN-33`).

---

## 1. Escopo e Definições

### 1.1 Escopo
O SADI-ABIN v5 especifica um **sistema multiagente (MAS) verificado com supervisão humana operacional (AI-in-the-loop)** e auditoria transversal independente no âmbito do SISBIN. Não trata "AGI autônoma" (`[ECHO]`). Não substitui doutrina operacional, política de pessoal ou texto legislativo definitivo do Conint.

### 1.2 Convenção τ
| Classe | Significado |
|---|---|
| `[DEFINIÇÃO]` | Propriedade estrutural imposta por desenho da arquitetura |
| `[POLÍTICA]` | Parâmetro numérico ou escolha institucional revisável |
| `[CONJECTURE]` | Hipótese não verificada empiricamente ou dependente de fator externo |
| `[REFUTADO]` | Afirmação invalidada por evidência ou auditoria |
| `[ECHO]` | Vocabulário não endossado pelo sistema |

### 1.3 Glossário Expandido (novos termos v5)
- **CaMeL** (*CApabilities for MachinE Learning*, arXiv:2503.18813): separação entre LLM *Privileged* (fluxo de controle) e LLM *Quarantined* (dados externos não confiáveis, zero acesso a ferramentas) com *capabilities* por proveniência.
- **TEE / Confidential Computing:** enclave de hardware (AMD SEV-SNP, Intel TDX, GPU confidencial) com memória cifrada e atestação remota.
- **SLSA / in-toto:** padrão de proveniência de build e cadeia de suprimentos de software/modelos por meio de links criptograficamente assinados.
- **Crypto-shredding:** destruição auditável da chave de cifragem (`DEK`) por titular/finalidade, tornando PII irrecuperável sem quebrar a integridade Merkle do log.
- **ECVRF (RFC 9381):** função aleatória verificável que gera saída pseudoaleatória `β` e prova pública `π` para seleção não manipulável de *spot checks*.

---

## 2. Princípios de Projeto

- **P1–P12:** preservados da v4 (auditoria transversal independente de L6; coleta deixa rastro; zero auto-atestação; verificação não confia no verificado; autonomia é propriedade do pipeline; números são política; PII não sai do perímetro; retenção por finalidade/titular; orçamento de privacidade cumulativo no rastro; Conint multi-institucional; financiamento *ring-fenced*; heterogeneidade normativa do SISBIN).
- **P13 — Separação controle × dados (`I-ABIN-30`):** texto externo não confiável nunca altera fluxo de controle nem invoca ferramentas diretamente.
- **P14 — Proveniência de hardware e build (`I-ABIN-31`):** chaves de modelo e dados sigilosos só são liberadas após atestação remota TEE vinculada à proveniência SLSA/in-toto.
- **P15 — Retenção por *crypto-shredding*, não por deleção (`I-ABIN-32`):** apagar PII significa destruir a `DEK`/*salt* no HSM preservando a integridade histórica do MMR.
- **P16 — Aleatoriedade verificável para auditoria (`I-ABIN-33`):** amostras de *spot check* são selecionadas via ECVRF (RFC 9381) sobre o `STH` do lote fechado.

---

## 3. Arquitetura de Dois Caminhos

```text
CAMINHO DE EXECUÇÃO (L1 -> L7)
  L1 Coleta / Sensores (AFiR-COLETA, data_provenance: external|internal)
    -> L2 Infra / Confidential Computing (AMD SEV-SNP / Intel TDX / GPU confidencial)
    -> L3 Segurança / TCB (SafetyLayer + HSM + air-gap + grant judicial)
    -> L4 Modelos / Dados (model_digest + SLSA/in-toto build_provenance_ref)
    -> L5 Verificação (AFiR v5 COSE/ML-DSA-65 + MMR + dek_ref crypto-shredding)
    -> L6 Agentes CaMeL (Quarantined: zero tools | Privileged: capability-checked)
    -> L7 Orquestração (invoca monitor TLA+ em TCB separado; não o hospeda)
    -> HITL Gate (compute_autonomy_state + analista + raciocínio + 2º analista)

CAMINHO DE AUDITORIA TRANSVERSAL (NÃO passa por L6)
  L5/MMR ---------> Auditoria Independente ---> ANCAI / CCAI / ANPD
  L7/log ---------> Auditoria Independente
  MMR --digest----> Log externo (RFC 9162 / RFC 9943, >=2 loggers, digest-only)
  STH ------------> ECVRF (RFC 9381) -> vrf_output + vrf_proof -> Spot checks
  Circuitos ZK ---> ZEGA -> Sociedade Civil / ANPD / Auditoria Independente
  TCB Monitor ----> Rejeita transições fora de SadiAbinTopology.tla
```

---

## 4. Especificação por Camada (L1–L7)

- **L1 — Coleta / Sensores:** emite `AFiR-COLETA` com `legal_basis_ref` por operação, `source_authority_level`, `funding_authority_ref`, `data_provenance` (`external | internal`), `pii_redaction_policy`, `retention_max_afir` e `dek_ref`. OSINT continua sujeito à base legal.
- **L2 — Infraestrutura (Confidential Computing):** rede segmentada + enclaves TEE (AMD SEV-SNP, Intel TDX, GPU confidencial). Liberação de chaves condicionada à atestação remota (`I-ABIN-31`).
- **L3 — Segurança / TCB:** `SafetyLayer`, HSM (armazenamento de `DEK`s e chaves de assinatura), *air-gap* lógico para PII e validação de `grant` assinado por magistrado (`I-ABIN-04`), operando em modo *fail-closed* (`I-ABIN-05`).
- **L4 — Modelos / Dados:** catálogo com `model_digest` homologado (`I-ABIN-10`) e `build_provenance_ref` (in-toto / SLSA).
- **L5 — Verificação:** consolida `AFiR v5` (COSE/RFC 9942, ML-DSA-65 `3.309 B`) no MMR local *append-only*. Aplica *crypto-shredding* via `dek_ref` (`I-ABIN-32`). Publica apenas `batch_commitment` salgado no log externo (`I-ABIN-21`).
- **L6 — Agentes (*CaMeL*):** separa agentes `quarantined` (leem dados externos, zero acesso a ferramentas) de `privileged` (emitem planos estruturados sob *capabilities* por proveniência, `I-ABIN-30`). Dissenso do Red Team é preservado em `red_team_dissent` (`I-ABIN-12`).
- **L7 — Orquestração:** coordena chamadas **invocando e obedecendo** ao monitor topológico em TCB separado (não o hospeda nem pode desabilitá-lo). Grava log *append-only* legível diretamente pela Auditoria (`I-ABIN-13`).

---

## 5. Catálogo de Invariantes (`I-ABIN-01`–`I-ABIN-33`)

### 5.1 Núcleo transacional (`01–05`)
- **`I-ABIN-01`** `[DEFINIÇÃO]` — Toda análise tem requisição com escopo e finalidade (Arkhe `I04`, `I17`).
- **`I-ABIN-02`** `[DEFINIÇÃO]` — Toda decisão consequente tem analista nomeado (Arkhe `I01`, `I17`).
- **`I-ABIN-03`** `[DEFINIÇÃO]` — Toda inferência gera `AFiR` + inclusão no MMR (Arkhe `I03`, `I06`).
- **`I-ABIN-04`** `[DEFINIÇÃO]` — Técnica intrusiva exige `grant` assinado por magistrado (Arkhe `I07`, `I14`).
- **`I-ABIN-05`** `[DEFINIÇÃO]` — *Fail-closed* em qualquer verificação ausente ou inválida (Arkhe `I02`).

### 5.2 Coleta, PII e retenção (`06a–06c`, `08`, `14`, `20`, `23`, `32`)
- **`I-ABIN-06a`** `[DEFINIÇÃO]` — Toda coleta exige `legal_basis_ref`, `pii_redaction_policy`, `retention_max` (distinguindo base interna LGPD/STF de transferência internacional não coberta pela Decisão UE 2026/179).
- **`I-ABIN-06b`** `[DEFINIÇÃO]` — `AFiR-COLETA` visível ao auditor mesmo sem uso posterior.
- **`I-ABIN-06c`** `[DEFINIÇÃO]` (mecanismo) / `[POLÍTICA]` (taxa) — *Spot checks* de seleção pública (VRF) + *completeness chains*.
- **`I-ABIN-08`** `[DEFINIÇÃO]` (existência) / `[POLÍTICA]` (prazos) — Retenção máxima declarada por finalidade, categoria de titular e tipo de dado.
- **`I-ABIN-14`** `[DEFINIÇÃO]` — Toda coleta gera `AFiR-COLETA`, mesmo sem uso.
- **`I-ABIN-20`** `[DEFINIÇÃO]` — `legal_basis_ref` por operação + `source_authority_level` + `funding_authority_ref` no `grant`.
- **`I-ABIN-23`** `[DEFINIÇÃO]` (existência) / `[POLÍTICA]` (limiar) — `retention_max_afir` próprio do `AFiR` + notificação à ANPD por limiar.
- **`I-ABIN-32`** `[DEFINIÇÃO]` — ***Crypto-shredding*:** PII cifrada com `DEK` por titular/finalidade (`dek_ref`); vencido o prazo, destruição auditável no HSM com registro de `crypto_shred_timestamp` preservando integridade Merkle.

### 5.3 Verificação e protocolo (`11`, `19`)
- **`I-ABIN-11`** `[DEFINIÇÃO]` (modelo TLA+ `TLC_VERIFIED`) / `[CONJECTURE]` (monitor Rust `NOT_IMPLEMENTED`) — Topologia TLA+/PlusCal + monitor em TCB separado que **rejeita** fora da topologia ([SadiAbinTopology.tla](file:///d:/arkhe/formal/sadi-abin/SadiAbinTopology.tla)).
- **`I-ABIN-19`** `[DEFINIÇÃO]` — Spec TLA+ e monitor mantidos por grupo externo à operação.

### 5.4 AI-in-the-loop, autonomia e CaMeL (`12`, `16–18`, `22`, `30`)
- **`I-ABIN-12`** `[DEFINIÇÃO]` — Dissenso do Red Team preservado em objeto separado e visível ao analista (`red_team_dissent`).
- **`I-ABIN-16`** `[POLÍTICA]` — Densidade máxima de revisão (`K = 5/h` provisório).
- **`I-ABIN-17`** `[DEFINIÇÃO]` (existência) / `[POLÍTICA]` (escalão `X`) — Segundo analista independente + `reanalysis_log`.
- **`I-ABIN-18`** `[DEFINIÇÃO]` — Raciocínio do analista registrado no `AFiR`.
- **`I-ABIN-22`** `[DEFINIÇÃO]` (fórmula `B02`) / `[POLÍTICA]` (limiares) — Estado de autonomia derivado deterministicamente de 4 sinais (`uncertainty`, `impact`, `irreversibility`, `contestation`).
- **`I-ABIN-30`** `[DEFINIÇÃO]` — **CaMeL:** `agent_trust_level` (`quarantined | privileged`) e `data_provenance` (`external | internal`); agentes `quarantined` têm zero acesso a ferramentas.

### 5.5 Oversight e âncora externa (`13`, `15`, `21`, `24`, `25`, `29`, `33`)
- **`I-ABIN-13`** `[DEFINIÇÃO]` — Leitura direta de L5/MMR e log L7 sem passar por L6.
- **`I-ABIN-15`** `[DEFINIÇÃO]` — Relatório anual compilado pela Auditoria Independente a partir do MMR.
- **`I-ABIN-21`** `[DEFINIÇÃO]` com `>= 2` loggers — `batch_commitment` salgado em `>= 2` loggers independentes em jurisdições distintas (RFC 9162 / RFC 9943).
- **`I-ABIN-24`** `[DEFINIÇÃO]` — Log externo *digest-only* com *completeness chains*, *selective disclosure* e *spot checks* (COSE RFC 9942).
- **`I-ABIN-25`** `[DEFINIÇÃO]` (requisito) / `[CONJECTURE]` (aprovação legal) — ANCAI/Ouvidoria com orçamento *ring-fenced* e mandato fixo.
- **`I-ABIN-29`** `[DEFINIÇÃO]` (requisito) / `[CONJECTURE]` (PL 6423/2025) — Governança multi-institucional (**Conint**).
- **`I-ABIN-33`** `[DEFINIÇÃO]` — **ECVRF (RFC 9381):** seleção pública não manipulável de *spot checks* com `vrf_output` e `vrf_proof` derivados do `STH` pós-fechamento.

### 5.6 Privacidade e verificação sem dados brutos (`27`, `28`)
- **`I-ABIN-27`** `[DEFINIÇÃO]` (existência) / `[POLÍTICA]` (valores) — `privacy_budget_trace` com consumo por etapa (`ε, δ`) e acoplamento entre releases correlacionados.
- **`I-ABIN-28`** `[DEFINIÇÃO]` — ZKP (ZEGA) com predicados formais em circuito; **não** prova validade jurídica material.

### 5.7 Proveniência e hardware (`10`, `31`)
- **`I-ABIN-10`** `[DEFINIÇÃO]` — `model_digest` homologado pela Governança antes do carregamento em L4.
- **`I-ABIN-31`** `[DEFINIÇÃO]` — **Confidential Computing + SLSA:** `runtime_attestation_digest` + `build_provenance_ref` (in-toto link) exigidos para liberação de chaves.

### 5.8 Refutados / Reservados (`07`, `09`, `26`)
- **`I-ABIN-07`** `[REFUTADO]` — Auto-atestação de relatório (substituído por `I-ABIN-15`).
- **`I-ABIN-09`** `[CONJECTURE]` (`RESERVED`) — Reconciliação de efeito externo (Arkhe `I09`, `I10`).
- **`I-ABIN-26`** `[CONJECTURE]` (`RESERVED`) — Revogação transitiva de `grant`/modelo (Arkhe `I13`).

---

## 6. AFiR v5 — Formato e Ciclo de Vida

O contrato formal executável está em **[schemas/sadi-abin-afir-v5.schema.json](file:///d:/arkhe/schemas/sadi-abin-afir-v5.schema.json)** (`sadi-abin.afir/5.0.0-draft`, JSON Schema Draft 2020-12).

### 6.1 Novos campos integrados na v5
| Invariante | Campos no `AFiR v5` |
|---|---|
| `I-ABIN-30` (CaMeL) | `agent_trust_level` (`quarantined \| privileged`), `data_provenance` (`external \| internal`) |
| `I-ABIN-31` (TEE + SLSA) | `runtime_attestation_digest`, `build_provenance_ref` (link in-toto / SLSA) |
| `I-ABIN-32` (Crypto-shredding) | `dek_ref`, `crypto_shred_timestamp` (opcional até destruição no HSM) |
| `I-ABIN-33` (VRF) | `vrf_output`, `vrf_proof` (ECVRF RFC 9381 sobre `STH_hash \|\| epoch`) |
| `B02` (Autonomia) | `autonomy_signals` (`uncertainty`, `impact`, `irreversibility`, `contestation`), `autonomy_state` |
| `R01`, `R04`, `R05` | `privacy_budget_trace[]`, `reanalysis_log[]`, `red_team_dissent` |
| FIPS 204 / RFC 9942 | `signature` (`algorithm: "ML-DSA-65"`, `public_key_hex`: 3.904 chars = **1.952 B**, `signature_hex`: 6.618 chars = **3.309 B**); envelope compatível com `COSE_Sign1` (RFC 9942) |

### 6.2 Ciclo de vida
1. **Criação** (L1 ou L6) com proveniência e nível de confiança.
2. **Assinatura** ML-DSA-65 (`3.309 B`) pelo produtor/SafetyLayer/HITL Gate (nunca pelo modelo).
3. **Consolidação** no MMR local (`append-only`, L5).
4. **Commitment** (`batch_commitment` salgado) em `>= 2` loggers externos (RFC 9162 / RFC 9943).
5. **Auditoria** direta em L5/L7 + *spot checks* ECVRF (`RFC 9381`) + verificação ZK (ZEGA).
6. **Crypto-shredding** ao atingir `retention_max_afir`: destruição da `DEK`/*salt* no HSM e registro de `crypto_shred_timestamp`, preservando a árvore Merkle.

---

## 7. MMR e Log de Evidências Externo
- **RFC 9943 (SCITT Architecture) + RFC 9162:** o log externo recebe apenas `batch_commitment` salgado; nunca PII.
- **ECVRF (RFC 9381):** semente `α = STH_hash || epoch` gerada após fechamento do lote; publica `β` (`vrf_output`) e `π` (`vrf_proof`).
- **Crypto-shredding:** `DEK` única por titular/finalidade referenciada por `dek_ref`, destruída via HSM com registro auditável de `crypto_shred_timestamp`.

---

## 8. Privacidade Diferencial e Orçamento de Rastro (`R01`)
Cada entrada de `privacy_budget_trace` registra `stage`, `epsilon_consumed`, `delta_consumed`, `coupling_factor`, `cumulative_epsilon`, `cumulative_delta`, `composition_method` (`BASIC | ADVANCED | RDP | ZCDP`) e `reset_policy`. A composição com `crypto-shredding` reduz tanto exposição inferencial (durante a retenção) quanto exposição pós-expiração (destruição da `DEK`).

---

## 9. Verificação Formal e Monitor de Runtime (`B01`)
- **Especificação concreta:** [formal/sadi-abin/SadiAbinTopology.tla](file:///d:/arkhe/formal/sadi-abin/SadiAbinTopology.tla) e [SadiAbinTopology.cfg](file:///d:/arkhe/formal/sadi-abin/SadiAbinTopology.cfg).
- **Fórmula determinística de autonomia (`B02`, `I-ABIN-22`):**
  ```text
  compute_autonomy_state(u, i, r, c, invariants_ok, budget_ok):
    if (!invariants_ok) OR (!budget_ok) OR (r == 1.0 AND u > theta_halt_u): return SAFE_HALT
    if (r >= theta_hor_r) OR (c >= theta_hor_c) OR (i >= theta_hor_i) OR (u >= theta_hor_u): return HUMAN_OVERSIGHT_REQUIRED
    if (0.30*u + 0.30*i + 0.25*r + 0.15*c >= theta_reduced): return REDUCED
    return NORMAL
  ```
  Limiares provisórios (`[POLÍTICA]`): `theta_halt_u=0.70`, `theta_hor_r=0.75`, `theta_hor_c=0.50`, `theta_hor_i=0.70`, `theta_hor_u=0.55`, `theta_second_i=0.80`, `theta_reduced=0.35`.
- **Enforcement (TraceFix):** monitor compilado em **TCB separado** que rejeita transições inválidas. Limitação declarada: cobre **segurança de coordenação**, não semântica da tarefa.
- **Status TLC:** **`TLC_VERIFIED`** em `2026-12-20` (`TLC2 2026.12.16.022133`):
  - **1 requisição** ([SadiAbinTopology.tla](file:///d:/arkhe/formal/sadi-abin/SadiAbinTopology.tla)): `1047 generated`, `622 distinct`, `depth 9`, `01s`, `0 errors` (`Safety`, `EventuallyTerminal`).
  - **2 requisições concorrentes** ([SadiAbinConcurrent.tla](file:///d:/arkhe/formal/sadi-abin/SadiAbinConcurrent.tla), `MaxConcurrentHitl=1`, MMR compartilhado e leitura concorrente da Auditoria): `24669 generated`, `9556 distinct`, `depth 16`, `02s`, `0 errors` (`Safety`, `NoInterference`, `ConsistentGrant`, `IsolatedHitl`, `HitlBounded`, `AuditMonotonicity`, `MmrLengthMatchesLogged`, `EventuallyAllTerminal`, `AuditCatchesUp`).
  - Monitor Rust em TCB separado continua `NOT_IMPLEMENTED`.

---

## 10. Verificação ZK e Auditoria sem Dados Brutos (`R03`)
Circuitos ZK (ZEGA) avaliam apenas predicados formais verificáveis matematicamente: presença/pertinência Merkle de `legal_basis_ref` (não validade material jurídica), `densidade <= K`, compatibilidade de `source_authority_level`, derivação correta de `autonomy_state`, respeito a `retention_max_afir`, teto de `privacy_budget_trace` e verificação de `vrf_proof` (`I-ABIN-33`). Benchmarks e implementação de referência (Halo2/Circom/Plonky3) permanecem abertos.

---

## 11. Governança: Conint Multi-Institucional (`B05`)
- **Composição:** ANCAI (*ring-fenced*, mandato fixo), CCAI (escopo federal limitado — lacuna declarada), ANPD, Auditoria Independente e Sociedade Civil.
- **PL 6423/2025 (Marco Legal da Inteligência — CCAI):** alinha autorização judicial prévia (`I-ABIN-04`), acesso disciplinado a bases (`I-ABIN-06a/20`) e controle externo (`I-ABIN-25/29`).
- **PL 2338/2023 (Marco Legal de IA — SIA/ANPD):** alinha classificação de risco, revisão humana (`I-ABIN-02/18`), explicabilidade/dissenso (`I-ABIN-12`) e coordenação pela ANPD.

---

## 12. SISBIN Heterogêneo e Competência de Coleta (`R07`)
Decreto nº 11.693/2023: `CENTRAL`, `PERMANENTE`, `DEDICADO`, `ASSOCIADO`, `FEDERADO`. Níveis de integração: `FULL`, `PARTIAL`, `WRAPPER`. Órgão sem competência de coleta ou `funding_authority_ref` compatível tem `AFiR-COLETA` rejeitado pelo `SafetyLayer` (`I-ABIN-20`).

---

## 13. LGPD, ANPD e Retenção
- **Decisão UE 2026/179 + Resolução CD/ANPD nº 32/2026 (26/01/2026):** **não cobrem** segurança pública, defesa nacional, segurança do Estado ou persecução penal. O campo `legal_basis_ref.scope_type` distingue `INTERNAL_LGPD_STF` de `INTERNATIONAL_TRANSFER_EXCLUDED`.
- **Retenção:** `retention_max_afir` por finalidade/categoria de titular/tipo de dado + *crypto-shredding* (`I-ABIN-32`) + notificação à ANPD por limiar (`I-ABIN-23`).

---

## 14. Modelo de Ameaças (Expandido v5)
Além das ameaças da v4, a v5 cobre:
| Ameaça | Vetor | Mitigação | Invariante |
|---|---|---|---|
| Prompt injection indireto | Documento OSINT manipula tool calls | Agentes `quarantined` (zero tools) + `capabilities` (CaMeL) | `I-ABIN-30` |
| Supply chain / poisoning de modelo | Imagem ou peso adulterado | Proveniência SLSA/in-toto + `model_digest` homologado | `I-ABIN-10`, `I-ABIN-31` |
| Hipervisor / insider hostil | Leitura de pesos/PII em memória | TEE (SEV-SNP/TDX/GPU confidencial) + *key-release* condicionado | `I-ABIN-31` |
| Seleção viesada de amostra | Operador prevê *spot checks* | ECVRF (RFC 9381) ancorado no `STH` pós-lote | `I-ABIN-33` |
| Conflito LGPD × imutabilidade | Retenção excedida no MMR | *Crypto-shredding* de `dek_ref` no HSM | `I-ABIN-32` |

---

## 15. Análise de Performance (`B03`)
| Operação | Custo / Tamanho | Regime |
|---|---|---|
| ML-DSA-65 (FIPS 204) | Assinatura: **`3.309 B`**; pubkey: **`1.952 B`**; privkey: `4.032 B` | Síncrono (`~3,31 GB` só em assinaturas por `10^6` AFiRs) |
| `AFiR v5` completo | JSON `~4,1–5,8 KB`; COSE/CBOR `~3,7–4,3 KB` | Síncrono (`~3,7–5,8 GB` por `10^6` AFiRs) |
| MMR local | Inserção/prova `O(log N)` (`~640 B` p/ `10^6` folhas) | Síncrono |
| Log externo (RFC 9943) | 1 digest salgado por lote (1–5 min) | Assíncrono em lote |
| ECVRF (RFC 9381) | `< 1 ms` CPU; prova `~80 B`/lote | Por lote fechado |
| Monitor TLA+ compilado | `O(1)`–`O(\|transições\|)`, sub-ms | Síncrono (TLC roda apenas em *design-time*) |
| ZKP (ZEGA) | Depende do circuito — *benchmark pendente* (`[CONJECTURE]`) | **Assíncrono em lote** (nunca no caminho crítico) |

---

## 16. Processo de Positivação de Parâmetros Políticos (`B04`)
- `K`, `theta_*`, `w_*`, escalão `X` → propostos por Técnica+Operação; aprovados pelo **Conint** (ciência da CCAI); revisão anual com evidência empírica de carga/erro.
- `retention_max`, `retention_max_afir`, `anpd_notification_threshold` → aprovados sob supervisão da **ANPD**; revisão anual ou mudança legal.
- `privacy_budget_trace` → aprovado por **ANPD + Conint**; revisão semestral no piloto e anual em regime.
- Emergência: restrição adicional pode ser ativada imediatamente; afrouxamento exige aprovação colegiada *ex ante* e registro no log externo.

---

## 17. Plano de Migração de Legados (`B07`)
1. **Inventário** por categoria SISBIN e competência (`I-ABIN-20`).
2. **Wrapper *fail-closed*** emitindo `AFiR` mínimo antes de expor dados a L6.
3. **Coexistência com teto temporal:** dados sem `AFiR` marcados como `LEGACY_UNATTESTED`.
4. **Descomissionamento** auditado pela Auditoria Independente.

---

## 18. Testes de Carga e Resiliência (`B06`)
- **Cenários:** logger externo indisponível (buffer assinado → `SAFE_HALT` após janela máxima), HSM comprometido (*fail-closed*), pico `10×` (degradação controlada sem desligar `AFiR`/monitor), *chaos red team* de *prompt injection* (`I-ABIN-30`).
- **Metas iniciais (`[POLÍTICA]`):** `RPO = 0` para `AFiR` aceitos; `RTO <= 15 min` auditoria/leitura; `RTO <= 4 h` retomada pós-`SAFE_HALT`.

---

## 19. Classificação τ
- **Propriedades arquiteturais (`[DEFINIÇÃO]`):** dois caminhos, `AFiR-COLETA`, MMR + log *digest-only* (`>=2` loggers), `CaMeL` (`I-ABIN-30`), TEE + SLSA (`I-ABIN-31`), *crypto-shredding* (`I-ABIN-32`), ECVRF (`I-ABIN-33`), fórmula `compute_autonomy_state` (`B02`).
- **Parâmetros numéricos (`[POLÍTICA]`):** `K=5/h`, limiares `theta_*`, pesos `w_*`, escalão `X`, taxas de *spot check*, prazos de retenção, `ε/δ`, RTO/RPO.
- **Dependentes de execução/lei (`[CONJECTURE]`):** execução TLC de `I-ABIN-11`, benchmarks ZKP, aprovação legislativa do Conint/ANCAI (`PL 6423/2025`) e SIA (`PL 2338/2023`), `I-ABIN-09` e `I-ABIN-26` (`RESERVED`).
- **Aposentados/não endossados:** `I-ABIN-07` (`[REFUTADO]`), `"AGI autônoma"` (`[ECHO]`).

---

## 20. Itens Abertos
1. ~~Execução do `tlc2.TLC` sobre [SadiAbinTopology.tla](file:///d:/arkhe/formal/sadi-abin/SadiAbinTopology.tla)~~ — **CONCLUÍDO (`TLC_VERIFIED` em 2026-12-20: 622 estados distintos, 0 erros)**. Próximo passo formal: estender para múltiplas requisições concorrentes e federação SISBIN.
2. Implementação Rust de referência (`compute_autonomy_state`, validador *fail-closed* `AFiR v5`, `ML-DSA-65`, `COSE/RFC 9942`).
3. Implementação e benchmark dos circuitos ZK (`R03`) e do *proof-of-concept* ECVRF (`RFC 9381`).
4. Decisões legislativas e institucionais: financiamento *ring-fenced* da ANCAI, operadores independentes dos `>= 2` loggers, curadoria externa do TLA+ e escopo estadual/MP fora da CCAI.

---

## 21. Referências Normativas e Técnicas
- **NIST FIPS 204** (`ML-DSA-65`: pubkey `1.952 B`, sig `3.309 B`, privkey `4.032 B`).
- **RFC 9162** (Certificate Transparency v2) · **RFC 9942** (COSE Receipts) · **RFC 9943** (IETF SCITT Architecture) · **RFC 9381** (VRFs / ECVRF).
- **Legislação brasileira:** Lei 9.883/1999 · Decreto 11.693/2023 · LGPD (Lei 13.709/2018) · **PL 2338/2023** · **PL 6423/2025** · **Decisão (UE) 2026/179** + **Resolução CD/ANPD nº 32/2026** (26/01/2026).
- **Literatura:** Debenedetti et al. (2025), *CaMeL* (`arXiv:2503.18813`) · *TraceFix* (ACM CAIS 2026) · *ZEGA* · *Legitimacy Layer* · ACM TOPS (2026).

---

## 22. Histórico de Versões
- **v1 → v2:** dois caminhos, `AFiR` de coleta (`I-ABIN-14`), relatório independente (`I-ABIN-15`), `legal_basis_ref` (`I-ABIN-20`).
- **v2 → v3:** CT log digest-only (`>=2` loggers), monitor em TCB separado, `[POLÍTICA]` para parâmetros numéricos.
- **v3 → v4:** `privacy_budget_trace`, *spot checks*, Conint multi-institucional, ZEGA, `funding_authority_ref`.
- **v4 → v5:** correções factuais (ML-DSA-65 `3.309 B`, RFC 9942/9943, Decisão UE 2026/179, PL 2338/2023), fechamento de `I-ABIN-01..33` (`CaMeL`, TEE+SLSA, *crypto-shredding*, ECVRF), resolução documental de `B01`–`B07` e `R01`–`R12`, spec TLA+ e JSON Schema sincronizados.
