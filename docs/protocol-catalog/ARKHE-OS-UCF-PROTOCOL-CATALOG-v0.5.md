# ARKHE-OS-UCF-PROTOCOL-CATALOG-v0.5

Catálogo normativo de protocolos da cadeia Arkhe-OS. v0.5 emitido em 2026-12-30 (sessão `950ebeb3`), incorporando o registro operacional do upgrade da plataforma e a recuperação append-only das entradas do protocolo nº 10 perdidas na reciclagem do sandbox; v0.4, v0.3, v0.2 e v0.1 permanecem imutáveis como registro.

Princípio de registro: nenhum protocolo registrado constitui autorização de implementação. Autorização é sempre ato do operador soberano (AGI.go: "O agente pode propor uma ação. Não pode transformar sua própria proposta em autorização.").

## 1. Protocolos e diretrizes registradas

| # | Protocolo | Trace | Tipo | Veredito da interpretação | Estados epistêmicos | Decisões abertas |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | AACA-AGI-GRADE-MERGE-PROTOCOL-v1.1-draft | não catalogado | Protocolo de merge/avaliação | Interpretado | contrato especificado | — |
| 2 | Diretiva "full refactor" | `a847841b` | Comando mestre do operador | Executado | executado na sessão própria | — |
| 3 | ARKHE-OS-WSS-INTEGRATION-CONTRACT-v0.1-draft | `32ca7551` | Contrato de integração WSS | Interpretado | contrato especificado | implementação/freeze: NOT_AUTHORIZED |
| 4 | UCF v0.3 | `da1071ca` | Framework normativo (10 planos) | Interpretado; 5 lacunas fechadas | framework especificado | catálogo entregue (v0.1) |
| 5 | Diretiva "merge all architecture" | `83f07194` | Comando do operador | Executado integralmente | executado | — |
| 6 | AGI.go | `d811fc1b` | Proposta arquitetural | Interpretado | `IMPLEMENTATION NOT AUTHORIZED` | autorização de ARKHE-AGI-GO-ARCHITECTURE-v0.1 |
| 7 | ARKHE-ANDROID-OTA-INTEGRATION-PATCH-v0.1 | `6e94cbe7` | Proposta arquitetural (OTA) | Interpretado; G-A1..G-A6 fechadas; máquina verificada (16 PASS) | `IMPLEMENTATION_NOT_AUTHORIZED` | **D1: plataforma alvo — PENDING_HUMAN_AUTHORIZATION** |
| 8 | ARKHE-ANDROID17-AIDL-CONTRACT-COMPILATION-BASELINE-v0.1 | `42294903` | Baseline AIDL (Android 17 QPR2) | Interpretado; pin **externamente verificado**; C001..C010 PASS; AX-1..AX-4 | `AIDL_CONTRACT_STATIC_VERIFIED`, `AIDL_COMPILATION_NOT_RUN` | grafo Soong + compilação em checkout real |
| 9 | ARKHE-ANDROID17-BINDER-IDENTITY-DELEGATION-AND-REVOCATION-CONTRACT-v0.1 | `8f2d9697` | Contrato normativo (identidade Binder, delegação, revogação) | Interpretado; 5 requisitos normativos elevados (NR-1..NR-5); **SPT-Txn resolvido por direção do operador**; motor de decisão de referência 25/25 PASS (20 testes AND-NT simulados); reconciliação de códigos × ArkheError entregue; ID-G1..G6 registradas | `IDENTITY_RESOLUTION=SPECIFIED`, `SPT_TXN_BINDING=SPECIFIED` (decisão), `AND_NT_001=SPECIFIED_SIMULATED_PASS`, `IMPLEMENTATION_NOT_AUTHORIZED` | B01 perfil criptográfico; B05 autoridade de revogação; B11 IDs canônicos |
| 10 | ARKHE-WINDOWS11-INTEGRATION-CONTRACT-v0.2 | `950ebeb3` | Baseline técnico + contrato de integração (Windows 11 nativo + WSL2) | Interpretado; **motor de decisão de referência 52/52 PASS** (34 testes especificados simulados ao nível-especificação + 10 checagens estáticas + 8 propriedades fail-closed); escada E0–E3 com **E2 BLOCKED / E3 NOT SUPPORTED**; lacunas WIN-G1..G6 registradas | `CONTRACT_STATUS=SPECIFIED_DRAFT`, `WIN_SPEC_ENGINE=52/52 SPEC_SIM_PASS`, `TEST_PLAN=SPECIFIED_NOT_EXECUTED`, `IMPLEMENTATION=NOT_AUTHORIZED`, `PRIVILEGED_EXECUTION=BLOCKED`, `FREEZE=NOT_AUTHORIZED` | **D-W1** edição/build do Windows; **D-W2** identidade e transporte WSL; **D-W3** catálogo E1 — todas `PENDING_OPERATOR_DECISION` |

Diretrizes permanentes da cadeia (acumulativas, nenhuma revogada): validação de AGI como condição de terminação; app altamente funcional como segunda condição; site público (https://arkhe-governance-ncgq.zai-ai.site).

## 2. Convergência estrutural observada

```
intenção (AACA / OTA server / agente / operador Windows-WSL)
   → gate de autorização (Arkhe-OS / P1 Admission / ActionGate)
      → identidade resolvida por serviço confiável (nunca do payload:
        Binder caller → SPT-Txn; Windows → Access Token; WSL → GUEST_ASSERTED)
      → SPT-Txn assinado (vínculo sujeito/audience/operação/transação/
        argument_digest/cadeia) — revogação autoritativa SÍNCRONA
        (fail-closed: desconhecido ⇒ INDETERMINATE)
      → cadeia de delegação validada em cada salto (atenuação child ⊆ pai)
      → contenção ANTES da execução (Job Object / cgroups verificados;
        execução sem contenção não é execução autorizada)
      → executor NATIVO (update_engine / AGI.go P4 / Windows Execution Adapter)
      → evidência (Intent record → observation → Effect Receipt →
        reconciliation — digests, nunca segredos)
         → finalidade (COMPLETED | COMPENSATED | FAILED) — evidência ≠ finalidade;
           UNCONFIRMED/PENDING ≠ FAILED
```

Regras comuns verificadas nos protocolos 4, 6, 7, 8, 9 e **10**: observação ≠ validação ≠ autorização; identidade ≠ autoridade; timeout ≠ falha; assinatura válida ≠ validade corrente; aprendizado/delegação não ampliam autoridade; indeterminação nunca autoriza; contenção não estabelecida = execução não liberada (protocolo 10, regra crítica da Seção 4.2).

A cadeia agora cobre três superfícies de execução nativas (Android OTA, runtime Binder Android, Windows 11 + WSL2) sob a mesma gramática de governança.

## 3. Artefatos do catálogo

| Artefato | Conteúdo |
| --- | --- |
| `ARKHE-AGI-GO-ADJUDICATION-d811fc1b.md` | Adjudicação AGI.go |
| `ARKHE-ANDROID-OTA-INTEGRATION-PATCH-v0.1-ADJUDICATION.md` | Adjudicação OTA (G-A1..G-A6, D1) |
| `validate_android_ota_state_machine.py` | Máquina OTA: 18 estados, 16 checagens PASS |
| `ARKHE-ANDROID17-AIDL-CONTRACT-COMPILATION-BASELINE-v0.1-ADJUDICATION.md` | Adjudicação AIDL (pin verificado, AX-1..AX-4) |
| `validate_aidl_contract_baseline.py` + `arkhe-android17-aidl-baseline/` | Contrato AIDL: C001..C010 PASS, árvore draft, inventário SHA-256 |
| `ARKHE-ANDROID17-BINDER-IDENTITY-DELEGATION-AND-REVOCATION-CONTRACT-v0.1-ADJUDICATION.md` | Adjudicação Binder/identidade (NR-1..NR-5, decisão SPT-Txn, ID-G1..G6, reconciliação B11) |
| `validate_binder_identity_contract.py` | Motor de decisão de referência: 25/25 PASS (AND-NT-001..020 simulados) |
| `ARKHE-WINDOWS11-INTEGRATION-CONTRACT-v0.2-ADJUDICATION.md` | Adjudicação Windows11/WSL2 (escada E0–E3, WIN-G1..G6, D-W1..D-W3 pendentes) |
| `validate_windows11_execution_contract.py` | Motor de decisão de referência: 52/52 PASS (WIN-T001..T018, WSL-T001..T008, GOV-T001..T008 simulados + estática + propriedades) |
| `upgrade-950ebeb3.json` | Registro operacional do upgrade (14 majors + 52 minors, Prisma 7, correções de empacotamento, revalidação) |
| `wormgraph-snapshot.jsonl` | Snapshot do ledger WORM |

## 4. Registro no ledger

Entradas das sessões anexadas ao WormGraph canônico (`scripts/arkhe-contracts/governance/wormgraph.jsonl`) com verificação fail-closed da cadeia de hashes. Estado: **15 eventos**, head `sha256:a8a22d37…`, verificação integral a cada append.

Nota de reciclagem: a reciclagem do sandbox entre turnos perdeu as escritas locais das entradas seq 12–13 (protocolo nº 10 + catálogo v0.4). A cadeia append-only as readmitiu como seq 13–14 após o evento operacional `deployment_upgraded` (seq 12); nada existente foi reescrito e a verificação de hashes passou integralmente. As cópias dos artefatos no repositório GitHub (`docs/protocol-catalog/`) não foram afetadas.

## 5. Estado da cadeia

- **Upgrade operacional executado (trace `950ebeb3`)**: 14 majors + 52 minors em 82 pacotes declarados (544 instalados); Prisma 6 → 7 via driver adapter libsql (Prisma 8 excluído: `prisma generate` removido na v8 — exigiria reescrita da camada de dados); correções de empacotamento (require relativo do runtime Prisma 7; excludes do rsync ancorados à raiz, restaurando `POST /api/v12/tests/run`); revalidação 159/159 + 18/18 + 13/13 + 12/12; certificação **AGI_VALIDATED preservada**; site reimplantado com todas as rotas 200. Detalhe: `upgrade-950ebeb3.json`.
- **Decisões abertas do operador**: D1 (plataforma alvo, protocolo 7); autorização de `ARKHE-AGI-GO-ARCHITECTURE-v0.1` (protocolo 6); ambiente para compilação AIDL/Soong (protocolo 8); B01 perfil criptográfico SPT-Txn e B05 autoridade de revogação (protocolo 9); **D-W1 (edição/build Windows), D-W2 (identidade/transporte WSL), D-W3 (catálogo E1) — protocolo 10**.
- Trabalho autorizado em vigor: especificação, contratos, validadores, verificação estática e simulação de semântica de decisão — todos executados nos protocolos 7, 8, 9 e 10.
- Nenhuma implementação Android/Go/Windows iniciada; nenhum build AOSP executado; nenhuma modificação de kernel; nenhum driver Windows autorizado; testes de dispositivo e homologação não executados; E2 bloqueado; E3 não suportado; freeze não autorizado.
