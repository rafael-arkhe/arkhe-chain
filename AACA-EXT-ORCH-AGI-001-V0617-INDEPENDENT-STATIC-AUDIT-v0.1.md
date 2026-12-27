# `AACA-EXT-ORCH-AGI-001-V0617-INDEPENDENT-STATIC-AUDIT-v0.1`

**Estado documental:** `DRAFT | STATIC_AUDIT_RECONCILIATION | BASELINE_FROZEN_UNMODIFIED | NOT_HOMOLOGATED`  
**Objeto auditado (congelado):** `LedgerV0617` (`v0.6.17-draft`) em [orch_m1_m4_recovery_v0617.py](file:///C:/Users/Lemes/.gemini/antigravity/brain/4dc2645d-ab57-4b0f-b41a-d9a314580eca/v0617-audit-upload-pack/orch_m1_m4_recovery_v0617.py)  
**SHA-256 canônico da baseline (inalterado):** `92cbb8df0b314e80d383d1cbe76178bd9203026807049e4522247301fd682e43` (`253.701` bytes)  
**Commit público de referência da auditoria estática:** `97c469e8f41c2d7dadd55d4f66d32974b64a5e3b` (`rafael-arkhe/arkhe-chain`, `2026-12-27`)  
**Suplemento corretivo externo (`v0.2`):** [test_v0617_homologation_supplement_v02.py](file:///C:/Users/Lemes/.gemini/antigravity/brain/4dc2645d-ab57-4b0f-b41a-d9a314580eca/v0617-audit-upload-pack/test_v0617_homologation_supplement_v02.py) (`SHA-256: a047b88e6a92ecced7fde6ac044258e62c96fe54ec629cfc69b017717a625633`)  
**Relatório suplementar (`v0.2`):** [homologation-supplement-report-v0.6.17-v0.2.json](file:///C:/Users/Lemes/.gemini/antigravity/brain/4dc2645d-ab57-4b0f-b41a-d9a314580eca/v0617-audit-upload-pack/homologation-supplement-report-v0.6.17-v0.2.json) (`SHA-256: 3802339f0d9993d7eea05a1d3e444ac8fd4de5081cbcd2695a4db0f362344e1b`)

> [!IMPORTANT]
> **Regra de imutabilidade da baseline:** Nenhum byte de `orch_m1_m4_recovery_v0617.py` foi modificado após o commit `97c469e8f41c2d7dadd55d4f66d32974b64a5e3b`, e nenhuma versão `v0.6.18` foi criada. Todas as correções de verificação (`V617-I09` a `V617-I14`) foram implementadas exclusivamente na suíte externa portátil `v0.2`, que valida o SHA-256 da baseline congelada antes e depois de cada execução.

---

## 1. Registro dos Achados da Auditoria Estática (Commit `97c469e8...`)

A auditoria estática independente sobre o commit `97c469e8f41c2d7dadd55d4f66d32974b64a5e3b` classificou `H-185` como evidência substancial contra fork-recovery pós-limpeza, mas identificou seis invariantes abertos (`V617-I09` a `V617-I14`) no suplemento `v0.1` e na taxonomia documental:

| ID | Achado no suplemento `v0.1` (`97c469e8...`) | Condição objetiva de fechamento | Estado em `supplement-v0.2` |
| :--- | :--- | :--- | :--- |
| **`V617-I09`** | `execute_witness_forensic_recovery()` validava o papel `APPROVE_RECOVERY`, mas não proibia que o mesmo `principal_id` acumulasse papéis de `epoch_witness` ou `anchor_authority` nem comparava identidades com a cadeia de seals/anchor. | Rejeitar qualquer `approver_principal_id` que (a) figure na cadeia do witness ou como `authority_principal_id` do anchor, ou (b) possua `epoch_witness` ou `anchor_authority` no `AuthorityTrustStore`. | **IMPLEMENTADO E TESTADO** (`3` probes negativos dedicados em `H-186`) |
| **`V617-I10`** | `trust_store_digest` constava no objeto de aprovação de `H-186`, mas não era comparado ao `trust_store.trust_store_digest()` ativo nem submetido a schema fechado. | Validar schema fechado de `15` chaves (`WITNESS_RECOVERY_APPROVAL_KEYS`) e exigir igualdade estrita `approval["trust_store_digest"] == trust_store.trust_store_digest()`. | **IMPLEMENTADO E TESTADO** (rejeição de `trust_store` anterior e de chave extra em `H-186`) |
| **`V617-I11`** | Protocolo externo de recuperação do witness em `H-186` não impunha `allowed_witness_root`, anti-symlink nem `MultiKernelFileLock` durante `leitura -> validação -> publicação`. | Validar todos os caminhos sob `allowed_witness_root` com `assert_safe_path_no_symlinks()`, manter `MultiKernelFileLock` sobre `{src, quarantine, recovered}.lock` em toda a seção crítica e revalidar SHA-256 pré e pós-publicação com exceção explícita. | **IMPLEMENTADO E TESTADO** (rejeição de path externo, symlink, `LOCK_BUSY` e mutação TOCTOU em `H-186`) |
| **`V617-I12`** | Linhas `332`, `1001` e `1003` do suplemento `v0.1` usavam `assert`, que é removido pelo interpretador sob `python -O`. | Eliminar **100%** dos nós `ast.Assert` do arquivo suplementar (verificado estaticamente via `ast.parse` em runtime) e substituir por `require()` com `SupplementalVerificationError`, incluindo probes negativos sob `python -O`. | **IMPLEMENTADO E TESTADO** (`0` nós `ast.Assert` em `11.968` nós AST; `2` probes negativos de `H-188` sob `python -O`) |
| **`V617-I13`** | `assert_disjoint_directories()` demonstra disjunção lógica de caminhos, podendo ser confundida com independência de volume ou domínio físico de falha. | Declarar taxonomia explícita em 3 níveis no código, no relatório JSON e neste documento, reivindicando apenas `DIRECTORY_PATH_DISJOINTNESS`. | **FORMALIZADO** (Seção 2 abaixo e constante `WITNESS_SEPARATION_TAXONOMY`) |
| **`V617-I14`** | `H-189` executava uma única rodada `Barrier(4)` e dependia de caminhos locais fixos (`FROZEN_V0617_DIR`, `UPLOAD_PACK_DIR`). | Executar campanha de `10` rodadas com perfis variados de escalonamento (`0 ms`, staggers progressivos/reversos/primos e contenção com `WRITER`), inspecionando entradas do anchor, arquivos, sidecars, journals e `.tmp` do vencedor e de todos os perdedores, sem caminhos fixos de host. | **IMPLEMENTADO E TESTADO** (`10` rodadas $\times$ `4` processos = `40` processos + execução `clean-room` portátil) |

---

## 2. Taxonomia Estrita de Isolamento do Witness e Durabilidade (`V617-I13` & `H-187`)

```mermaid
flowchart TD
    A["Escopo verificado em código (v0.6.17 + Suplemento v0.2)"] --> B["DIRECTORY_PATH_DISJOINTNESS: VERIFICADO"]
    A --> C["PROCESS_RESTART_RECOVERY (7 subprocessos frios): VERIFICADO"]
    A --> D["FSYNC_EIO_PROPAGATION (OSError EIO não mascarado): VERIFICADO"]
    E["Escopo NÃO reivindicado por software local"] --> F["FILESYSTEM_OR_VOLUME_INDEPENDENCE: NÃO IMPOSTO"]
    E --> G["PHYSICAL_FAILURE_DOMAIN_INDEPENDENCE: NÃO ESTABELECIDO"]
    E --> H["PHYSICAL_POWER_LOSS_OR_KERNEL_PANIC: NÃO DEMONSTRADO"]
    E --> I["WINDOWS_DIRECTORY_FSYNC: NO-OP DOCUMENTADO EM NTFS"]
```

### 2.1. Três níveis de separação do `MonotonicEpochWitness` (`V617-I13`)
1. **`DIRECTORY_PATH_DISJOINTNESS` (`VERIFIED_BY_ASSERT_DISJOINT_DIRECTORIES`):** `assert_disjoint_directories()` comprova que `witness_dir` e `allowed_root` (ou diretório do `anchor_registry.json`) não coincidem nem possuem relação ancestral após `os.path.realpath()`, impedindo que uma substituição de subárvore do diretório do ledger sobrescreva acidentalmente o witness.
2. **`FILESYSTEM_OR_VOLUME_INDEPENDENCE` (`NOT_ENFORCED_BY_PATH_CHECK`):** caminhos disjuntos podem residir na mesma partição/volume (`st_dev` idêntico). A baseline não reivindica verificação de pontos de montagem independentes.
3. **`PHYSICAL_FAILURE_DOMAIN_INDEPENDENCE` (`NOT_ESTABLISHED_SINGLE_HOST`):** dois diretórios no mesmo host compartilham controlador de armazenamento, fonte de energia, kernel e superusuário (`root`/Administrador). Proteção contra rollback administrativo total exige serviço remoto BFT/WORM ou contador monotônico em hardware (TPM/RPMB).

### 2.2. Recuperação de processo vs. durabilidade física (`H-187`)
- **Demonstrado pelo suplemento `v0.2`:** (a) propagação íntegra de `OSError(errno.EIO)` durante `os.fsync()` sem falso commit e sem confusão com `IntegrityError` lógico; (b) fluxo de chamadas `open(O_RDONLY) -> fsync(dfd) -> close(dfd)` em POSIX (por mock quando executado em host Windows, ou nativo quando executado em host POSIX); (c) recuperação determinística através de `7` invocações frias independentes de interpretador (`subprocess.run([sys.executable, "-O", ...])`).
- **Não demonstrado (limite explícito):** corte abrupto de energia elétrica, kernel panic, falha física de mídia NVMe/SSD com cache volátil ou equivalência de `sync_parent_dir()` no Windows/NTFS (onde permanece `no-op` documentado).

> [!WARNING]
> **Fronteira de homologação:** A aprovação local de `14/14` verificações em `supplement-v0.2` permanece classificada como **evidência reportada pelo executor (`NOT_INDEPENDENTLY_EXECUTED_BY_THIRD_PARTY`)** até que um revisor ou runner de CI independente execute o protocolo da Seção 3 sobre os mesmos hashes SHA-256.

---

## 3. Protocolo Objetivo de Reprodução Independente (Clean-Room, Zero Caminhos Fixos)

O suplemento `v0.2` removeu toda dependência obrigatória de diretórios locais (`C:\Users\...`). Qualquer auditor independente em Linux, macOS ou Windows precisa apenas de **dois arquivos** no mesmo diretório (por exemplo, um clone limpo de `rafael-arkhe/arkhe-chain`):

1. `orch_m1_m4_recovery_v0617.py`
2. `test_v0617_homologation_supplement_v02.py`

### 3.1. Pré-condições e verificação criptográfica de entrada
- Python $\ge 3.10$ + pacote `cryptography` (`pip install cryptography`).
- Conferir os hashes SHA-256 exatos antes da execução:

| Arquivo | SHA-256 obrigatório | Bytes |
| :--- | :--- | :---: |
| `orch_m1_m4_recovery_v0617.py` | `92cbb8df0b314e80d383d1cbe76178bd9203026807049e4522247301fd682e43` | `253.701` |
| `test_v0617_homologation_supplement_v02.py` | `a047b88e6a92ecced7fde6ac044258e62c96fe54ec629cfc69b017717a625633` | `83.004` |

### 3.2. Comando único de reprodução sob modo otimizado (`python -O`)

```bash
python -O test_v0617_homologation_supplement_v02.py
```

### 3.3. Critérios objetivos de aprovação na reprodução independente
A reprodução independente só é considerada **APROVADA** se todas as 7 condições abaixo forem observadas simultaneamente:
1. Código de saída do processo igual a `0`.
2. Saída JSON reportando `"python_optimized_mode_active": true` e `"zero_ast_assert_nodes_verified": true`.
3. `"target_py_sha256": "92cbb8df0b314e80d383d1cbe76178bd9203026807049e4522247301fd682e43"` confirmado antes e depois da execução (`"frozen_baseline_unmodified_verified": true`).
4. `"passed": 14`, `"total": 14`, `"all_passed": true` no arquivo gerado `homologation-supplement-report-v0.6.17-v0.2.json`.
5. Em host POSIX real (ex.: Ubuntu runner), executar adicionalmente `python -O orch_m1_m4_recovery_v0617.py` (`passed: 22, total: 22, exit_code: 0`), exercitando `sync_parent_dir()` real sobre filesystem POSIX (`ext4`/`xfs`) sem mock.
6. Recomputar `sha256sum orch_m1_m4_recovery_v0617.py` ao final e confirmar que permanece idêntico a `92cbb8df0b314e80d383d1cbe76178bd9203026807049e4522247301fd682e43`.
7. Nenhum resultado desta bateria autoriza uso em produção sem PKI/HSM externo e serviço remoto anti-rollback, nem constitui evidência de `AGI_CLAIM` (`AGI_FORTE = NOT_DEMONSTRATED`).

---

## 4. Quadro Consolidado de Governança

| Controle | Estado atual |
| :--- | :--- |
| Baseline `LedgerV0617` (`v0.6.17-draft`) | `FROZEN_UNMODIFIED` (`92cbb8df...`) |
| Suíte da baseline (`H-165..H-184`) | `22/22` (`EXECUTOR_REPORTED_PASS`) |
| Suplemento `v0.2` (`V617-I09..I14` + `H-185..H-189`) | `14/14` sob `python -O` (`LOCAL + CLEAN_ROOM_PORTABLE_PASS`) |
| Homologação independente por terceiro / CI POSIX | `PENDING_EXTERNAL_REPRODUCTION` |
| Aprovação para produção | `NOT_AUTHORIZED` |
| `C2` / Thresholds / Freeze AACA / `AGI_CLAIM` | `NOT_AUTHORIZED` / `0` / `NOT_FROZEN` / `NOT_DEMONSTRATED` |
