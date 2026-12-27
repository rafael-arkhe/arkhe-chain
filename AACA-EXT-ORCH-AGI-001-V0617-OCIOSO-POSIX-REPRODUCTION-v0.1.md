# `AACA-EXT-ORCH-AGI-001-V0617-OCIOSO-POSIX-REPRODUCTION-v0.1`

**Estado documental:** `DRAFT | CROSS_PLATFORM_EXTERNAL_POSIX_RUNNER_VERIFIED | BASELINE_FROZEN_UNMODIFIED | PENDING_AUDITOR_ADJUDICATION`  
**Objeto reproduzido (congelado):** `LedgerV0617` (`v0.6.17-draft`) em [orch_m1_m4_recovery_v0617.py](./orch_m1_m4_recovery_v0617.py) (`SHA-256: 92cbb8df0b314e80d383d1cbe76178bd9203026807049e4522247301fd682e43`, `253.701` bytes)  
**Suplemento portátil reproduzido (`v0.2`):** [test_v0617_homologation_supplement_v02.py](./test_v0617_homologation_supplement_v02.py) (`SHA-256: a047b88e6a92ecced7fde6ac044258e62c96fe54ec629cfc69b017717a625633`, `83.004` bytes)  
**Commit público baixado pelo runner remoto:** `6d73d63098d2d75640b06539da911dac043e6e46` (merge do PR `#2764` em `rafael-arkhe/arkhe-chain`)  
**Pacote de evidências da execução remota (`Task #203`):** [POSIX-REPRO-MANIFEST.sha256](./ocioso-posix-repro-task203/POSIX-REPRO-MANIFEST.sha256) e [posix-reproduction-summary-v0.6.17.json](./ocioso-posix-repro-task203/posix-reproduction-summary-v0.6.17.json)

> [!IMPORTANT]
> **Imutabilidade estrita da baseline:** Nenhum byte de `orch_m1_m4_recovery_v0617.py` ou de `test_v0617_homologation_supplement_v02.py` foi modificado. Nenhuma versão `v0.6.18` foi criada. O container remoto Linux/POSIX baixou os artefatos diretamente via HTTPS a partir do commit público `6d73d63098d2d75640b06539da911dac043e6e46`, validou `SUPPLEMENT-V02-MANIFEST.sha256` antes e depois da execução e confirmou preservação integral dos hashes SHA-256.

---

## 1. Ambiente Remoto Linux/POSIX (`OCIOSO Task #203`)

A reprodução multiplataforma foi executada em container Linux isolado via API `OCIOSO` (`modo="ci"`, `id=203`, `aparelho_id=123`, `codigo_saida=0`, `cobrado_cent=0`, tempo total de parede `34,752 s`), eliminando o viés de execução restrita a Windows 11 / estação local:

| Parâmetro do Runner | Valor Observado em [posix-reproduction-summary-v0.6.17.json](./ocioso-posix-repro-task203/posix-reproduction-summary-v0.6.17.json) |
| :--- | :--- |
| **Tarefa OCIOSO** | `id=203` (`tipo="computador"`, `modo="ci"`, `aparelho_id=123`, `imagem="python:3.12-slim"`) |
| **Kernel / Arquitetura** | `Linux bc8c9b51411b 6.18.63 #1-NixOS SMP PREEMPT_DYNAMIC Tue Nov 10 18:07:06 UTC 2026 x86_64 GNU/Linux` |
| **Distribuição / `glibc`** | `Debian GNU/Linux 13 (trixie)` (`DEBIAN_VERSION_FULL=13.8`), `glibc 2.41` |
| **Python / `cryptography`** | `Python 3.12.16` (`[GCC 14.2.0]`), `cryptography 51.0.1` |
| **Semântica POSIX** | `os.name="posix"`, `multiprocessing` `start_method="fork"`, `CPU_COUNT=4` |
| **Filesystem do container** | `overlay` (`overlayfs`, `98G`, montado em `/`) |
| **Probe POSIX nativo sem mock** | `NATIVE_POSIX_DIR_FSYNC_AND_FCNTL_VERIFIED=True` (`open(O_RDONLY) -> os.fsync(dfd) -> os.close(dfd)` + `fcntl.flock`) |

---

## 2. Protocolo Executado e Resultados Observados

Todos os passos abaixo estão integralmente registrados em [task.log](./ocioso-posix-repro-task203/task.log) e [task.json](./ocioso-posix-repro-task203/task.json):

1. **Download direto do GitHub (`6d73d63098d2d75640b06539da911dac043e6e46`):** obtenção via HTTPS dos cinco arquivos publicados no merge do PR `#2764` (`SUPPLEMENT-V02-MANIFEST.sha256`, `orch_m1_m4_recovery_v0617.py`, `test_v0617_homologation_supplement_v02.py`, `AACA-EXT-ORCH-AGI-001-V0617-INDEPENDENT-STATIC-AUDIT-v0.1.md` e `homologation-supplement-report-v0.6.17-v0.2.json`).
   - *Nota de proveniência:* em `main`, o commit subsequente `8b4bb65330af3255235b5d3a0571449cebf184ce` substituiu URIs locais de estação de trabalho por caminhos relativos `./...` apenas no documento Markdown de auditoria estática, mantendo `orch_m1_m4_recovery_v0617.py` (`92cbb8df...`) e `test_v0617_homologation_supplement_v02.py` (`a047b88e...`) 100% idênticos byte a byte.
2. **Verificação criptográfica pré-execução:** `sha256sum -c SUPPLEMENT-V02-MANIFEST.sha256` retornou `4/4 OK` (`exit_code=0`).
3. **Probe nativo POSIX sem mock:** execução real de `sync_parent_dir()` sobre descritor de diretório `O_RDONLY` com `os.fsync(dfd)` e bloqueio exclusivo de kernel via `fcntl.flock` (`NATIVE_POSIX_DIR_FSYNC_AND_FCNTL_VERIFIED=True`).
4. **Suíte da baseline congelada sob modo otimizado (`python3 -O orch_m1_m4_recovery_v0617.py`):**
   - `22/22 PASSED`, `exit_code=0`, `duration_sec=21.768` ([posix-baseline-report-v0.6.17.json](./ocioso-posix-repro-task203/posix-baseline-report-v0.6.17.json)).
5. **Suíte suplementar `v0.2` em `clean-room` sob modo otimizado (`python3 -O test_v0617_homologation_supplement_v02.py`):**
   - `14/14 PASSED`, `exit_code=0`, `duration_sec=8.369` ([posix-supplement-v02-report-v0.6.17.json](./ocioso-posix-repro-task203/posix-supplement-v02-report-v0.6.17.json)).
   - `"python_optimized_mode_active": true`, `"zero_ast_assert_nodes_verified": true` (`0` nós `ast.Assert` em `11.968` nós AST), `10` rodadas escalonadas $	imes$ `4` processos = `40` processos em `H-189`, `8` cenários anti-fork pós-limpeza em `H-185`, `8` subverificações de endurecimento de `H-186` (`V617-I09/I10/I11`) e `7` subprocessos frios em `H-187`.
6. **Verificação criptográfica pós-execução:** `sha256sum -c SUPPLEMENT-V02-MANIFEST.sha256` retornou `4/4 OK` (`exit_code=0`), confirmando:
   - `cleanroom_post_baseline_sha256 = 92cbb8df0b314e80d383d1cbe76178bd9203026807049e4522247301fd682e43`
   - `cleanroom_post_supplement_v02_sha256 = a047b88e6a92ecced7fde6ac044258e62c96fe54ec629cfc69b017717a625633`

---

## 3. Manifesto SHA-256 dos Artefatos Publicados (`ocioso-posix-repro-task203/`)

| Arquivo | SHA-256 | Papel |
| :--- | :--- | :--- |
| [posix-baseline-report-v0.6.17.json](./ocioso-posix-repro-task203/posix-baseline-report-v0.6.17.json) | `7f2a6176aebf8392263bedc945f4589d6091dd1574dc0bfe422f4a9793495ab2` | Relatório JSON `22/22` da baseline congelada em Linux x86_64 (`python3 -O`) |
| [posix-reproduction-summary-v0.6.17.json](./ocioso-posix-repro-task203/posix-reproduction-summary-v0.6.17.json) | `053c35bb3b8324294635cd1764a18854cd424b6f5e437216ef67beaa9f98e5e5` | Sumário consolidado do ambiente POSIX, hashes pré/pós e durações |
| [posix-supplement-v02-report-v0.6.17.json](./ocioso-posix-repro-task203/posix-supplement-v02-report-v0.6.17.json) | `b9b1faf3623c28ae66d360cbd2bccaaaab5a8a12579cd0f7b226dae1d048a05b` | Relatório JSON `14/14` do suplemento `v0.2` em `clean-room` POSIX (`python3 -O`) |
| [quote.json](./ocioso-posix-repro-task203/quote.json) | `9fbe58abfdee6067c03677f6b2be953c243601bc05b5cb0f09012d7a7eea818d` | Cotação prévia da execução `modo="ci"` na plataforma OCIOSO |
| [task.json](./ocioso-posix-repro-task203/task.json) | `ae53e022282e23317b931bd85b7e1dfe564d1845774d33657c93ea9e4edc84da` | Registro completo da `Task #203` retornado pela API OCIOSO (sem credenciais) |
| [task.log](./ocioso-posix-repro-task203/task.log) | `1e1ea70981c4f8d42bfe0a766b8c289e2126b4013692adba2f2bc16ad743e2dc` | Log integral de stdout da `Task #203` |
| [POSIX-REPRO-MANIFEST.sha256](./ocioso-posix-repro-task203/POSIX-REPRO-MANIFEST.sha256) | `a4673725bc6ce5a68245bb6e376977aebc8377c4e7fe21a140033b2a9955c33f` | Manifesto SHA-256 dos 6 artefatos acima |

---

## 4. Ressalvas Técnicas Residuais e Fronteiras Epistemológicas

> [!WARNING]
> **Distinção obrigatória de autoridade e escopo físico:**
> 1. **`CROSS_PLATFORM_EXTERNAL_POSIX_RUNNER_VERIFIED` $
eq$ adjudicação cega por terceiro humano:** embora a execução tenha ocorrido em infraestrutura Linux/POSIX externa (`OCIOSO Task #203`) baixando diretamente o commit público do GitHub, o job foi disparado pela conta do projeto; a homologação formal permanece `PENDING_AUDITOR_ADJUDICATION`.
> 2. **`overlayfs` vs. falha física de energia (`PHYSICAL_POWER_LOSS_OR_KERNEL_PANIC = NOT_DEMONSTRATED`):** o container remoto executou chamadas reais `os.fsync(dfd)` em diretórios POSIX e `fcntl.flock` sem mock, mas sobre filesystem `overlay` (`overlayfs`). Esta evidência não demonstra sobrevivência a perda abrupta de energia elétrica, `kernel panic` ou cache volátil de controlador NVMe sobre partições físicas dedicadas `ext4`/`xfs`.
> 3. **Ressalvas estáticas residuais do suplemento `v0.2` (registradas na revisão do PR `#2764`):**
>    - Em `H-186`, a varredura da cauda do witness utiliza `except Exception:` amplo ao classificar linhas finais corrompidas para truncamento forense.
>    - Em `H-186`, a abertura baseada em caminho (`path`) vs. validação por `fd`/`fstat` protege contra escritores cooperativos sob `MultiKernelFileLock`, mas não elimina TOCTOU contra processos externos não cooperativos do mesmo `UID` que ignorem locks.
>    - Em `H-188`, o verificador de manifesto assume entradas relativas benignas e não impõe guarda dedicada contra caminhos absolutos ou `..` caso receba um manifesto não confiável.

| Controle de Governança | Estado Atual |
| :--- | :--- |
| `BASELINE_V0617` (`orch_m1_m4_recovery_v0617.py`) | `FROZEN_UNMODIFIED` (`92cbb8df...`) |
| `SUPPLEMENT_V02` (`test_v0617_homologation_supplement_v02.py`) | `FROZEN_UNMODIFIED` (`a047b88e...`) |
| Reprodução Windows 11 (`Python 3.14.2 -O`) + Linux x86_64 POSIX (`Python 3.12.16 -O`) | `22/22` baseline + `14/14` suplemento `v0.2` (`VERIFIED`) |
| Homologação formal por auditor independente | `PENDING_AUDITOR_ADJUDICATION` |
| `PHYSICAL_POWER_LOSS_OR_KERNEL_PANIC` | `NOT_DEMONSTRATED` |
| `PRODUCTION_APPROVAL` / `C2` / `FREEZE` | `NOT_AUTHORIZED` |
| `APPROVED_THRESHOLDS` / `H0 / MITNC-1.0` | `0` / `PENDING` |
| `agi_claim_status` / `AGI_FORTE` | `NOT_AUTHORIZED_BY_FINITE_BENCHMARK` / `NOT_DEMONSTRATED` |
