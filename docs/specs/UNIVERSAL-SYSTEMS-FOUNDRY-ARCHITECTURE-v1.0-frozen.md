# UNIVERSAL-SYSTEMS-FOUNDRY-ARCHITECTURE-v1.0-frozen

- **Versão:** `v1.0-frozen` (Fase 0 congelada)
- **Estado:** `PHASE_0_FROZEN | SPECIFICATION_ONLY | PRE_F1_IMPLEMENTATION`
- **Documento complementar:** [`UNIVERSAL-SYSTEMS-FOUNDRY-CONTRACTS-v1.0-frozen.md`](./UNIVERSAL-SYSTEMS-FOUNDRY-CONTRACTS-v1.0-frozen.md)
- **Schemas normativos:** [`schemas/usf/`](../../schemas/usf/) (`registry.json` + 9 schemas Draft 2020-12 fechados + `usf.common.v1`)
- **Suíte de validação da Fase 0:** [`tests/test_usf_phase0_schemas.py`](../../tests/test_usf_phase0_schemas.py)

> **Aviso epistêmico:** Este documento congela exclusivamente a especificação arquitetural e os contratos da **Fase 0** antes de qualquer implementação `F1`. Ele **não** declara que os 25 laboratórios, o `Execution Broker`, o `Policy Engine` ou a UI já estão implementados, executados em produção ou homologados.

---

## 0. Fronteira de Não-Duplicação com `ARKHE-MODEL-FOUNDRY-001`

A **Universal Systems Foundry (USF)** e a **`ARKHE-MODEL-FOUNDRY-001`** ocupam domínios estritamente disjuntos no monorepo `rafael-arkhe/arkhe-chain`:

| Dimensão | Universal Systems Foundry (`USF`) | `ARKHE-MODEL-FOUNDRY-001` |
|---|---|---|
| **Domínio** | Engenharia, isolamento, composição e verificação de **25 classes de sistemas computacionais** (`LAB-01..LAB-25`: OS, DB, VM, compilador, filesystem, rede, hipervisor etc.) | Crescimento progressivo e qualificação de **modelos de IA** (`Seed Model Passport` `P8`, `GrowthCertificate`, `TransformationContract`) |
| **Artefatos canônicos** | `docs/specs/UNIVERSAL-SYSTEMS-FOUNDRY-*-v1.0-frozen.md` e `schemas/usf/*.schema.json` (`urn:usf:schema:*`) | `cognition/arkhe-runtime/arkhe_runtime/model_foundry_assurance.py` e `model_foundry_growth.py` |
| **Regra de não-duplicação** | **MUST NOT** redefinir passaportes de modelo, contratos de crescimento progressivo ou vetores `V(M)` de `ARKHE-MODEL-FOUNDRY-001` | **MUST NOT** redefinir `UCC`, `PC`, `EC`, `AC`, `EVC`, `usf.event.v1` ou manifestos `LAB-01..LAB-25` |

Qualquer integração futura entre um laboratório USF e um pipeline de `ARKHE-MODEL-FOUNDRY-001` deverá ocorrer exclusivamente por fronteiras contratuais explícitas (`Port Contract` + `Artifact Contract`), sem duplicação de schemas ou código.

---

## 1. Visão, Escopo e Vocabulário Normativo

### 1.1 Missão
Construir um ambiente de engenharia computacional unificado (`One Foundry. Multiple Systems. Explicit Boundaries`) no qual seja possível projetar, implementar em laboratórios isolados, conectar por contratos tipados, executar sob sandbox *fail-closed*, observar, testar, registrar proveniência e substituir componentes de 25 classes de sistemas computacionais sem reescrever a plataforma.

### 1.2 Princípio de Compartilhamento
- **Compartilhar:** contratos (`schemas/usf/`), identidade (`Principal`), catálogo (`LAB-01..LAB-25`), orquestração, observabilidade, UI unificada e modelo de evidências (`EVC`).
- **Não compartilhar automaticamente:** memória, estado mutável, privilégios, processos, bancos internos, chaves privadas ou mecanismos de consenso.

### 1.3 Vocabulário Normativo
- `MUST` / `MUST NOT`: requisito ou proibição obrigatória.
- `SHOULD`: recomendação forte com exceção explicitamente justificada.
- `MAY`: comportamento opcional.
- `Specified` ≠ `Implemented` ≠ `Verified` ≠ `Homologated`: estados epistêmicos distintos e não intercambiáveis (`USF-I10`).

---

## 2. Modelo Arquitetural — 8 Planos Contíguos (`P0..P7`) + Plano Transversal

O fechamento da lacuna arquitetural da `v0.1-draft` formaliza explicitamente o plano **`P1 — HostBridge & SandboxAdapter`** entre `P0` e `P2`, eliminando a descontinuidade entre substrato físico do host e substrato computacional dos laboratórios.

| Plano | Nome Canônico | Responsabilidade Normativa |
|---|---|---|
| **P7** | **Unified Workbench** | Navegação global, editor, grafo de conexões, terminal, inspetor e UI de evidências. Nunca é autoridade de segurança ou persistência (`USF-I15`). |
| **P6** | **Orchestration & Artifact Lifecycle** | Projetos, `Build Orchestrator`, `Dependency Resolver`, `Artifact Registry`, workflows e máquina de estados (`LC`). |
| **P5** | **Execution & Simulation** | `Execution Broker`, coordenação de workers, VMs, emuladores, contêineres e perfis de simulação (`EC`). |
| **P4** | **Systems & Services** | Laboratórios de sistemas e serviços: OS, Database, File System, Web Server, Browser, Blockchain, Game Engine. |
| **P3** | **Language & Developer Toolchain** | Linguagens, compiladores, shell, gerenciador de pacotes, editor, IDE e VCS. |
| **P2** | **Computational Substrate** | Modelos de CPU, memória, escalonador, eventos, I/O, relógio e abstrações de recursos consumidas pelos laboratórios. |
| **P1** | **HostBridge & SandboxAdapter** *(formalizado na v1.0-frozen)* | **Fronteira obrigatória de mediação e contenção entre a Foundry (`P2..P6`) e o host (`P0`).** Divide-se em dois subcomponentes normativos: **(a) `HostBridge`**, que expõe adaptadores tipados e de menor privilégio para acesso controlado a armazenamento, rede, relógio e toolchains do host declarados na coluna `B` do manifesto; **(b) `SandboxAdapter`**, que aplica isolamento obrigatório (seccomp/Landlock, contêiner *rootless*, microVM ou isolado WASM), impõe `timeout_ms` e `resource_budget` do `EC` e executa terminação *fail-closed* (`KILL_FAIL_CLOSED`) com emissão de `EVC` `FAIL` em qualquer violação. |
| **P0** | **Host & Physical Substrate** | Sistema operacional do host, hardware físico, armazenamento subjacente, interfaces de rede, dispositivos e toolchains externos instalados no host. |
| **Transversal** | **Security, Policy & Evidence Plane** | `Identity Service`, `Policy Engine` (*fail-closed*), `Contract Validator`, `Evidence Store` e trilha de eventos (`usf.event.v1`). |

### 2.1 Regras Normativas do Plano `P1` (`HostBridge & SandboxAdapter`)
1. Nenhum laboratório (`P2..P4`) ou worker (`P5`) **MUST** acessar recursos de `P0` diretamente sem mediação pelo `P1 HostBridge`.
2. Toda execução iniciada pelo `Execution Broker` (`P5`) **MUST** declarar `sandbox_adapter_profile.plane = "P1"` no `Execution Contract (EC)`.
3. Em caso de indisponibilidade, erro de configuração ou falha do `P1 SandboxAdapter`, o `Execution Broker` **MUST** abortar em modo *fail-closed* (nunca realizar *fallback* para execução não isolada em `P0`).
4. Qualquer violação de `timeout_ms` ou `resource_budget` detectada pelo `P1 SandboxAdapter` **MUST** encerrar imediatamente o workload (`KILL_FAIL_CLOSED`), preservar a contenção do host (`USF-I08`) e emitir um `EVC` com `result: "FAIL"` (Cenário 13).

---

## 3. Contratos Fundamentais (Resumo)

A especificação normativa completa e os 9 schemas JSON Draft 2020-12 fechados (`additionalProperties: false`) com `$id` em URN canônica (`urn:usf:schema:*`) residem em [`UNIVERSAL-SYSTEMS-FOUNDRY-CONTRACTS-v1.0-frozen.md`](./UNIVERSAL-SYSTEMS-FOUNDRY-CONTRACTS-v1.0-frozen.md) e [`schemas/usf/`](../../schemas/usf/):

1. `usf.contract.ucc.v1` — Universal Component Contract (`UCC`), com fechamento normativo de `USF-I02`.
2. `usf.contract.pc.v1` — Port Contract (`PC`).
3. `usf.contract.ec.v1` — Execution Contract (`EC`).
4. `usf.contract.ac.v1` — Artifact Contract (`AC`).
5. `usf.contract.evc.v1` — Evidence Contract (`EVC`).
6. `usf.contract.policy-decision.v1` — Policy Decision (`ALLOW`, `DENY`, `INDETERMINATE_FAIL_CLOSED`).
7. `usf.contract.lifecycle-transition.v1` — Lifecycle Transition (`LC` e substituição compatível `USF-I16`).
8. `usf.event.v1` — Evento auditável encadeado com `sequence_no` monotônico.
9. `usf.lab.manifest.v1` — Manifesto de laboratório (`LAB-01..LAB-25`) com dependências `B`, `H`, `S` e `I`.

---

## 4. Invariantes Arquiteturais (`USF-I01..USF-I18`)

| ID | Invariante | Condição Verificável | Mecanismo Primário de Enforcement |
|---|---|---|---|
| `USF-I01` | Isolamento | Nenhum laboratório acessa recursos de outro sem autorização explícita | `P1 SandboxAdapter` + `Policy Engine` |
| `USF-I02` | Menor privilégio e lastro epistêmico | Permissões concedidas ⊆ aprovadas; `epistemic_claim: "VERIFIED"` em `UCC` exige `evidence_refs` com `minItems: 1` | `Policy Engine` + JSON Schema `usf.contract.ucc.v1` |
| `USF-I03` | Identidade estável | IDs opacos nunca são reutilizados para outra entidade | `Identity Service` + registro imutável |
| `USF-I04` | Proveniência | Todo artefato executável registra `source_digest` e `build_process` | `Artifact Contract (AC)` + `Build Orchestrator` |
| `USF-I05` | Integridade | Digest verificado = digest esperado antes do uso | `Artifact Store` (CAS) + `Execution Broker` |
| `USF-I06` | Contratos explícitos | Toda conexão satisfaz `TypeMatch ∧ SchemaCompatible ∧ PolicyAllowed` | `Contract Validator` + `usf.contract.pc.v1` |
| `USF-I07` | Compatibilidade | Dependências e versões verificadas antes da integração | `Dependency Resolver` + lockfile |
| `USF-I08` | Contenção de falhas | Falha em laboratório/worker nunca concede privilégios nem corrompe outros projetos | `P1 SandboxAdapter` + isolamento de processo/FS |
| `USF-I09` | Evidência vinculada | `EVC` vincula `subject_digest`, `inputs_digest`, `outputs_digest` e `environment` | `Evidence Store` + `usf.contract.evc.v1` |
| `USF-I10` | Estado honesto | Declarações não verificadas nunca aparecem como `VERIFIED` ou `HOMOLOGATED` | `UCC` + `LC` + separação de UI |
| `USF-I11` | Execução autorizada | Toda execução gerenciada passa pelo `Execution Broker` com `Policy Decision` válida | `Execution Broker` + `usf.contract.ec.v1` |
| `USF-I12` | Reprodutibilidade declarada | Limites de reprodução e ambiente são explicitamente registrados | `AC.build_process` + `EVC.limitations` |
| `USF-I13` | Auditabilidade | Operações relevantes emitem `usf.event.v1` encadeados e ordenados | `Event Store` com `sequence_no` monotônico |
| `USF-I14` | Fail-closed | Falha ou indisponibilidade do `Policy Engine` resulta em negação | `usf.contract.policy-decision.v1` (`INDETERMINATE_FAIL_CLOSED`) |
| `USF-I15` | Separação de planos | A UI (`P7`) nunca é autoridade de segurança nem acessa armazenamento diretamente | API Gateway + `Policy Engine` no backend |
| `USF-I16` | Integridade de estado e substituição | Transições respeitam o `LC`; substituições incompatíveis de componente são rejeitadas *fail-closed* | `Lifecycle Engine` + `usf.contract.lifecycle-transition.v1` |
| `USF-I17` | Não interferência | Um laboratório não altera silenciosamente o estado de outro | Isolamento de armazenamento + `P1` |
| `USF-I18` | Revogabilidade | Credenciais, aprovações e artefatos são revogáveis sem apagar o histórico | `Identity Service` + `Evidence Store` append-only |

---

## 5. Matriz de Dependências dos 25 Laboratórios (`LAB-01..LAB-25`)

### 5.1 Tipos de Dependência
- **`B` — Baseline host dependency:** dependência do host (`P0`) mediada obrigatoriamente pelo **`P1 HostBridge`** na v1.0.
- **`H` — Hard dependency:** dependência obrigatória intra-Foundry no perfil declarado; o grafo de build `G_build` **MUST** ser um DAG acíclico.
- **`S` — Soft dependency:** integração recomendada, substituível por contrato.
- **`I` — Interoperability:** conexão por `Port Contract` sem dependência de implementação.

### 5.2 Matriz Principal (com Coluna `B` Explícita)

| ID | Laboratório | Classe | Coluna `B` — Dependência Baseline do Host (`P0` via `P1`) | Dependências `H` (Intra-Foundry) | Integrações `S / I` |
|---|---|---|---|---|---|
| `LAB-01` | Operating System | Sistema | `P0` host + `P1` HostBridge/SandboxAdapter | `LAB-12`, `LAB-23`, `LAB-24` | `LAB-11`, `LAB-22`, `LAB-25` |
| `LAB-02` | Database | Persistência | `P0` host + `P1` HostBridge (storage/relógio) | `LAB-12` | `LAB-21`, `LAB-04` |
| `LAB-03` | Virtual Machine | Execução | `P0` host + `P1` SandboxAdapter | `LAB-11` (ou backend de execução equivalente) | `LAB-06`, `LAB-23`, `LAB-24` |
| `LAB-04` | Web Server | Serviço | `P0` host + `P1` HostBridge (sockets controlados) | `LAB-21` | `LAB-02`, `LAB-08` |
| `LAB-05` | Game Engine | Engine | `P0` host + `P1` HostBridge (framebuffer/relógio) | `LAB-17` | `LAB-03`, `LAB-16`, `LAB-24` |
| `LAB-06` | Compiler | Toolchain | `P0` host + `P1` HostBridge (toolchain bootstrap) | `LAB-07` (ou linguagem de implementação existente) | `LAB-03`, `LAB-14`, `LAB-20` |
| `LAB-07` | Programming Language | Linguagem | `P0` host + `P1` HostBridge (runtime bootstrap) | *(nenhuma `H` intra-Foundry)* | `LAB-06`, `LAB-15`, `LAB-19` |
| `LAB-08` | Browser | Aplicação | `P0` host + `P1` HostBridge (rede/renderização) | `LAB-17`, `LAB-21` | `LAB-04`, `LAB-02` |
| `LAB-09` | Blockchain | Sistema distribuído | `P0` host + `P1` HostBridge (rede/storage) | `LAB-21`, `LAB-10` (implementação criptográfica aprovada) | `LAB-02`, `LAB-12` |
| `LAB-10` | Encryption Algorithm | Criptografia experimental | `P0` host + `P1` HostBridge (harness de testes isolado) | *(nenhuma `H` intra-Foundry)* | `LAB-09`, `LAB-01`, `LAB-02` |
| `LAB-11` | CPU Emulator | Simulação | `P0` host + `P1` SandboxAdapter (modelo de ISA definido) | *(nenhuma `H` intra-Foundry)* | `LAB-03`, `LAB-22` |
| `LAB-12` | File System | Persistência | `P0` host + `P1` HostBridge (interface de blocos/armazenamento) | *(nenhuma `H` intra-Foundry)* | `LAB-01`, `LAB-02`, `LAB-13` |
| `LAB-13` | Container Runtime | Execução | `P0` host + `P1` SandboxAdapter (isolamento de namespaces/cgroups) | *(nenhuma `H` intra-Foundry)* | `LAB-01`, `LAB-12`, `LAB-23` |
| `LAB-14` | Package Manager | Toolchain | `P0` host + `P1` HostBridge (CAS/verificação de digests) | `LAB-12` | `LAB-06`, `LAB-20` |
| `LAB-15` | Shell | Interface de comando | `P0` host + `P1` HostBridge (adaptador de processos do host) | `LAB-01` (ou adaptador de processos via `P1`) | `LAB-07`, `LAB-14`, `LAB-19` |
| `LAB-16` | Window Manager | Interface gráfica | `P0` host + `P1` HostBridge (superfície gráfica isolada) | `LAB-17` | `LAB-18`, `LAB-19`, `LAB-05` |
| `LAB-17` | GUI Toolkit | Interface gráfica | `P0` host + `P1` HostBridge (backend gráfico do host) | *(nenhuma `H` intra-Foundry)* | `LAB-16`, `LAB-18`, `LAB-19` |
| `LAB-18` | Text Editor | Aplicação | `P0` host + `P1` HostBridge (interface de terminal/gráfica) | `LAB-17` (ou interface de terminal via `P1`) | `LAB-07`, `LAB-20` |
| `LAB-19` | IDE | Ferramenta integrada | `P0` host + `P1` HostBridge (IPC/sessões de build) | `LAB-18`, `LAB-06` (ou adaptador de linguagem) | `LAB-14`, `LAB-15`, `LAB-20` |
| `LAB-20` | Version Control System | Gestão de fontes | `P0` host + `P1` HostBridge (armazenamento de objetos) | `LAB-12` | `LAB-06`, `LAB-14`, `LAB-19` |
| `LAB-21` | Network Protocol | Comunicação | `P0` host + `P1` HostBridge (interface de rede controlada) | *(nenhuma `H` intra-Foundry)* | `LAB-02`, `LAB-04`, `LAB-08`, `LAB-09` |
| `LAB-22` | OS Kernel in Assembly | Sistema de baixo nível | `P0` host + `P1` HostBridge (assembler/linker) | `LAB-11` (para simulação inicial) | `LAB-23`, `LAB-24`, `LAB-12` |
| `LAB-23` | Scheduler | Gestão de execução | `P0` host + `P1` SandboxAdapter (modelo de processos e relógio) | *(nenhuma `H` intra-Foundry)* | `LAB-01`, `LAB-03`, `LAB-13`, `LAB-25` |
| `LAB-24` | Memory Allocator | Gestão de memória | `P0` host + `P1` SandboxAdapter (região de memória isolada) | *(nenhuma `H` intra-Foundry)* | `LAB-01`, `LAB-03`, `LAB-05`, `LAB-23` |
| `LAB-25` | Hypervisor | Virtualização | `P0` host + `P1` SandboxAdapter (virtualização do host ou simulação) | *(nenhuma `H` intra-Foundry)* | `LAB-03`, `LAB-11`, `LAB-23`, `LAB-24` |

### 5.3 Dependências Circulares
O `Dependency Resolver` **MUST** detectar e rejeitar ciclos em `G_build` antes de iniciar builds ou workflows. Ciclos de interoperabilidade em tempo de execução (`I`) são permitidos apenas como conexões explícitas entre serviços com inicialização e encerramento determinísticos, nunca como ciclos obrigatórios de construção.

---

## 6. Modelo de Armazenamento, Identidade e Threat Model

### 6.1 Separação de Armazenamento
Três domínios lógicos com interfaces, permissões e políticas de retenção separadas:
1. **Metadata Store:** projetos, contratos, permissões, estados e referências (consistência transacional).
2. **Artifact Store:** código-fonte, binários, imagens, pacotes e snapshots (endereçamento por conteúdo `SHA-256`).
3. **Evidence Store:** `EVC`, relatórios, logs, assinaturas e trilha `usf.event.v1` (append-only e proteção contra adulteração).

### 6.2 Controles de Segurança Não Negociáveis
1. Nenhum worker recebe acesso irrestrito ao host `P0`.
2. Nenhum laboratório acessa diretamente o banco interno da plataforma.
3. Nenhum componente altera o estado de outro sem `Port Contract` e `Policy Decision`.
4. Nenhum resultado é confiável apenas por ter sido produzido por um worker interno.
5. Nenhuma chave privada é compartilhada entre laboratórios por padrão.
6. Nenhuma falha de autorização resulta em concessão implícita (*fail-closed*).
7. Nenhum painel da UI (`P7`) substitui uma decisão do `Policy Engine`.

---

## 7. Critérios de Aceitação (`AC-01..AC-16`) e Cenários Adversariais (14/14)

| ID | Critério | Evidência Esperada |
|---|---|---|
| `AC-01` | 25 laboratórios possuem identidade canônica (`LAB-01..LAB-25`) | `usf.lab.manifest.v1` validado |
| `AC-02` | Todo laboratório possui perfil de execução sobre `P1` | `usf.contract.ec.v1` |
| `AC-03` | Dependências `B`, `H`, `S`, `I` classificadas sem ciclos de build | Grafo DAG validado |
| `AC-04` | `UCC` e `PC` versionados e fechados (`additionalProperties: false`) | Suíte `Draft202012Validator` |
| `AC-05` | Estados de lifecycle e substituição explícitos (`USF-I16`) | `usf.contract.lifecycle-transition.v1` |
| `AC-06` | A UI (`P7`) não é autoridade de segurança | `usf.contract.policy-decision.v1` no backend |
| `AC-07` | Toda execução passa pelo `Execution Broker` e `P1` | Testes de bypass e contenção |
| `AC-08` | Artefatos endereçados por conteúdo (`SHA-256`) | `usf.contract.ac.v1` |
| `AC-09` | Evidências vinculam artefato, entradas, ambiente e terminação | `usf.contract.evc.v1` |
| `AC-10` | Falhas e estouro de quota/timeout são contidos *fail-closed* | Cenário 13 (`EC` -> `EVC` `FAIL`) |
| `AC-11` | API distingue falha operacional e negação de política | Testes de erro e `INDETERMINATE_FAIL_CLOSED` |
| `AC-12` | UI (`P7`) oferece navegação coerente sem elevar privilégios | Testes de interação |
| `AC-13` | Operações relevantes geram `usf.event.v1` com `sequence_no` monotônico | Cenário 14 (rejeição de replay/fora de ordem) |
| `AC-14` | Revogação é propagada sem apagar histórico | Testes de credenciais e evidências |
| `AC-15` | MVP (`Compiler` + `VM`/`CPU Emulator` + `File System`/`Database`) tem fluxo ponta a ponta | Relatório de integração (Fase `F1+`) |
| `AC-16` | Reprodução independente é possível por verificador externo | Relatório de terceiro |

Os **14/14 cenários adversariais normativos** estão formalizados na Seção 9 de [`UNIVERSAL-SYSTEMS-FOUNDRY-CONTRACTS-v1.0-frozen.md`](./UNIVERSAL-SYSTEMS-FOUNDRY-CONTRACTS-v1.0-frozen.md).

---

## 8. Registro de Congelamento da Fase 0 (`v1.0-frozen`)

| Lacuna da Auditoria `v0.1-draft` | Status na `v1.0-frozen` | Evidência |
|---|---|---|
| 1. Completar os 9 JSON Schemas Draft 2020-12 (`additionalProperties: false`) | **FECHADA** | `schemas/usf/*.schema.json` (9 contratos + `usf.common.v1`) |
| 2. Fechar lacuna `USF-I02` em `UCC` (`epistemic_claim == "VERIFIED"` => `evidence_refs` com `minItems: 1`) | **FECHADA** | `schemas/usf/usf.contract.ucc.v1.schema.json` + testes negativos |
| 3. Resolução determinística offline de `$ref` (`urn:usf:schema:*` + `referencing.Registry`) | **FECHADA** | `schemas/usf/registry.json` + suíte zero-rede |
| 4. Completar 14/14 cenários adversariais (`AC-01..AC-16`, incluindo Cenários 13 e 14) | **FECHADA** | Seção 9 de `UNIVERSAL-SYSTEMS-FOUNDRY-CONTRACTS-v1.0-frozen.md` |
| 5. Formalizar `P1` (`HostBridge & SandboxAdapter`) e explicitar coluna `B` na matriz | **FECHADA** | Seções 2 e 5.2 deste documento |
