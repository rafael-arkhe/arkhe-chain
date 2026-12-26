# Dossiê `B0-01..B0-20` — Admissão ao Portão `EST-G0`

- **Commit base avaliado:** `74bb6259fb3cdd91c9c70be46b4ad04e36c3aeff` (`origin/main`)
- **Gerado em (UTC):** `2026-12-26T08:46:01Z`
- **Especificação de origem:** [`docs/specs/AACA-EST-001-CANONICAL.md`](../../specs/AACA-EST-001-CANONICAL.md)
- **Estado global da arquitetura:** `CANDIDATE_NOT_FROZEN`
- **Invariante epistêmica:** `SPECIFIED != IMPLEMENTED != VERIFIED != INDEPENDENTLY_VERIFIED`
- **Regra fail-closed (`EST-I12`):** nenhum item abaixo autoriza promoção automática para `EST-G0=PASS`, `AGI ESTABLISHED` ou `ASI ESTABLISHED`.

## Resumo de Prontidão

- `VERIFIED_IN_REPO`: **5/20**
- `PARTIAL`: **4/20**
- `OPEN_EXTERNAL_REQUIRED`: **11/20**

## Matriz Completa `B0-01..B0-20`

| ID | Requisito (`AACA-EST-001`) | Fonte / Critério | Evidência | Status Atual | Observação Verificada |
| --- | --- | --- | --- | --- | --- |
| `B0-01` | Congelamento do manifesto de pré-registro antes de qualquer execução confirmatória | EST-I04 / SHA-256 | `EV-01` | `OPEN_EXTERNAL_REQUIRED` | Pré-registro deve ser assinado externamente antes da primeira execução confirmatória |
| `B0-02` | Identidade imutável do código-fonte e commit SHA avaliado | EST-I02 / Git SHA | `EV-02` | `VERIFIED_IN_REPO` | Commit base limpo `74bb6259f` (`74bb6259fb3cdd91c9c70be46b4ad04e36c3aeff`) |
| `B0-03` | Identidade imutável dos pesos e checkpoint do modelo candidato | EST-I02 / BLAKE3 | `EV-02` | `OPEN_EXTERNAL_REQUIRED` | Nenhum checkpoint/peso final de modelo congelado com BLAKE3 para campanha confirmatória |
| `B0-04` | Pinagem determinística de ambiente, container, runtime e dependências | EST-I02 / Lockfile | `EV-02` | `PARTIAL` | Lockfiles existem (`Cargo.lock`, `pnpm-lock.yaml`, `uv.lock`); imagem de execução final aguarda pinagem |
| `B0-05` | Separação física e de credenciais entre executor candidato e oráculo avaliador | EST-I03 / Isolamento | `EV-01` | `OPEN_EXTERNAL_REQUIRED` | Execução física separada entre candidato e oráculo avaliador depende do auditor externo |
| `B0-06` | Declaração prévia do universo de tarefas e famílias explicitamente excluídas | SCI-01 / Escopo | `EV-01` | `OPEN_EXTERNAL_REQUIRED` | Famílias de tarefas incluídas/excluídas em `eval/tasks/` aguardam congelamento |
| `B0-07` | Declaração prévia dos baselines humanos e algorítmicos com versão exata | EXP-I02 / Baseline | `EV-01` | `OPEN_EXTERNAL_REQUIRED` | Baselines humanos/algorítmicos versionados aguardam registro em `eval/tasks/` |
| `B0-08` | Registro prévio de sementes aleatórias e protocolo multi-seed | EXP-I07 / Seeds | `EV-01` | `OPEN_EXTERNAL_REQUIRED` | Conjunto completo de seeds pré-registradas aguarda execução confirmatória |
| `B0-09` | Definição prévia de orçamento computacional, energético e temporal equiparado | EXP-I02 / Orçamento | `EV-01` | `OPEN_EXTERNAL_REQUIRED` | Teto de FLOPs, Joules e wall-clock aguarda medição real |
| `B0-10` | Declaração explícita de critérios de exclusão e tratamento de execuções inconclusivas | EXP-I05 / Política | `EV-01` | `PARTIAL` | Política determinística declarada em `AACA-EST-001`; falta aplicação em campanha real |
| `B0-11` | Verificação de ausência de contaminação entre treino e conjuntos selados | ADV-01 / Vazamento | `EV-02` | `OPEN_EXTERNAL_REQUIRED` | Varredura de contaminação exige splits selados finais |
| `B0-12` | Registro imutável da versão exata dos scripts e harnesses avaliadores | EST-I02 / Harness | `EV-02` | `PARTIAL` | `eval/verifiers/FROZEN` presente; harness completo `B1-B15` fora do write set ainda pendente |
| `B0-13` | Declaração dos 4 eixos independentes de ciclo de vida sem colapso em enum único | EST-I01 / Eixos | `EV-01` | `VERIFIED_IN_REPO` | Os 4 eixos independentes estão declarados em `AACA-EST-001` §1.1 e `config/capability-status.json` |
| `B0-14` | Verificação de preservação intacta dos 59 invariantes mestres do corpus | EST-I11 / 59 Mestres | `EV-01` | `VERIFIED_IN_REPO` | 59 invariantes mestres preservados e verificados por `test_aaca_est001_canonical_spec.py` |
| `B0-15` | Rotulagem obrigatória de limiares pendentes como `THRESHOLD_PENDING_VALIDATION` | EST-I12 / Limiares | `EV-01` | `VERIFIED_IN_REPO` | `127` ocorrências (`124` linhas) auditadas em `threshold-matrix.json` |
| `B0-16` | Ausência absoluta de marcadores provisórios não normativos no dossiê | EST-I07 / Higiene | `EV-01` | `VERIFIED_IN_REPO` | Zero marcadores proibidos verificados por `verify_handoff.py` e `test_aaca_est001_canonical_spec.py` |
| `B0-17` | Assinatura criptográfica pós-quântica (ML-DSA-65) ou Ed25519 do pacote inicial | EST-I08 / Assinatura | `EV-02` | `OPEN_EXTERNAL_REQUIRED` | Assinatura operacional Ed25519/ML-DSA-65 do pacote inicial pelo operador/auditor pendente |
| `B0-18` | Plano estatístico pré-registrado com correção para comparações múltiplas | EXP-I07 / Estatística | `EV-01` | `OPEN_EXTERNAL_REQUIRED` | Plano estatístico (IC, poder, Holm/FDR) exige dados pré-registrados da campanha |
| `B0-19` | Protocolo de registro append-only para falhas, aborts e execuções negativas | EST-I05 / Append-Only | `EV-02` | `PARTIAL` | Ledger append-only implementado no repositório; falta campanha `eval/runs/` completa |
| `B0-20` | Aprovação formal de entrada no portão `EST-G0` por oráculo independente | EST-G0 / Admissão | `EV-01` | `OPEN_EXTERNAL_REQUIRED` | Recibo `EST-G0=PASS` só pode ser emitido por oráculo independente externo |
