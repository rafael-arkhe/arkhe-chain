# ARKHE OS v2 — RFC EXAUSTIVO

**RFC-0001: ArkheOS — Distro Linux de Verificação**
**Data:** 2026-10-31
**Status:** DRAFT para revisão
**Autor:** Arquiteto de Sistemas
**Base:** 31 iterações de design consolidadas

---

## Sumário Executivo

ArkheOS é uma distribuição Linux cuja função primária não é executar aplicações, mas **provar que as aplicações fizeram o que dizem ter feito**. É uma resposta ao problema da confiança em software: como um terceiro, sem acesso ao produtor, pode verificar que um sistema executou exatamente o que foi autorizado, com os componentes que deveria ter, produzindo os resultados que afirma ter produzido.

A tese central: **evidência > afirmação**. Cada componente do sistema carrega prova criptográfica da sua origem, autorização e execução. O sistema inteiro é verificável offline, por qualquer terceiro, sem confiança no produtor.

---

## 1. Contexto e Motivação

### 1.1 O Problema

O software moderno opera num regime de confiança cega. Instalamos pacotes, executamos binários, e confiamos que:
- O binário corresponde ao código-fonte publicado
- O código-fonte não foi adulterado no pipeline de build
- O sistema executou apenas o que foi autorizado
- Os resultados não foram alterados após produção

Nenhuma destas afirmações é verificável na prática por um terceiro independente.

### 1.2 O Contexto Regulatório Brasileiro

O Banco Central do Brasil publicou em 2025-2026 um arcabouço regulatório para ativos virtuais que torna a verificação técnica não opcional:

| Normativo | Conteúdo | Implicação para ArkheOS |
|:---|:---|:---|
| Resolução BCB 520/2025 | Constituição e funcionamento de prestadores de serviços de ativos virtuais | Requer autorização, governança, controles internos |
| IN BCB 701/2026 | Certificação técnica independente para autorização | Prova de reservas, segregação de ativos, governança |
| Resolução BCB 589/2026 | Altera 520/2025 — dados sobre saldos, custódia, provas de reservas, staking | Demonstrações verificáveis de reservas obrigatórias |
| Lei 14.478/2022 | Marco legal de criptoativos no Brasil | Base legal para exigências técnicas |
| Decreto 11.563/2023 | Regulamenta Lei 14.478 | Procedimentos operacionais |

A Resolução 589/2026 é particularmente relevante: exige "demonstrações verificáveis, na forma de provas de reservas de ativos virtuais mantidos, discriminadas por ativo virtual". Isto não é uma promessa — é uma prova matemática verificável por terceiros.

ArkheOS é a infraestrutura técnica que produz estas provas.

### 1.3 O Contexto Tecnológico

Tecnologias maduras tornam ArkheOS construível hoje:

| Tecnologia | Estado | Uso em ArkheOS |
|:---|:---|:---|
| ostree | Maduro | Sistema de ficheiros imutável, atualizações atómicas |
| mkosi | Maduro | Construção de imagens de sistema |
| Landlock LSM | No kernel ≥5.13 | Sandbox de filesystem por processo |
| Sigstore | Maduro | Assinatura e transparency log |
| ML-DSA (FIPS 204) | Padronizado NIST 2024 | Assinatura pós-quântica |
| Reproducible builds | Política Debian 14 | Build bit-a-bit verificável |
| Hyperledger Besu | Maduro | Cliente Ethereum enterprise (BNDES membro) |
| TPM 2.0 | Hardware ubíquo | Raiz de confiança de boot |

---

## 2. Arquitetura

### 2.1 Visão Geral — 7 Camadas

```
┌──────────────────────────────────────────────────────────────────────┐
│  L6 — APLICAÇÕES E ONBOARDING                                        │
│  domains/ (pix, gguf, jobs, gov, depin, bugbounty, memory)          │
│  arkhe-kya (passaporte de agente, ICP-Brasil)                       │
├──────────────────────────────────────────────────────────────────────┤
│  L5 — INTERFACES                                                     │
│  arkhe-cli · arkhe-tui · arkhe-mcp-server · arkhe-intra             │
├──────────────────────────────────────────────────────────────────────┤
│  L4 — VERIFICAÇÃO E PROVENIÊNCIA                                     │
│  arkhe-verify-host · arkhe-verify.wasm · C2PA · Sigstore · in-toto  │
├──────────────────────────────────────────────────────────────────────┤
│  L3 — BASE IMUTÁVEL                                                  │
│  composefs/erofs · ostree A/B · systemd sandboxed · BPF LSM         │
├──────────────────────────────────────────────────────────────────────┤
│  L2 — KERNEL ARKHE (TCB)                                             │
│  ContainmentGate · OperationJournal · WormGraph (MMR)               │
│  arkhe-core (BLAKE3, CBOR, Ed25519)                                  │
├──────────────────────────────────────────────────────────────────────┤
│  L1 — BOOT CHAIN                                                     │
│  UEFI Secure Boot · shim → GRUB → UKI · dm-verity · TPM 2.0         │
├──────────────────────────────────────────────────────────────────────┤
│  L0 — HARDWARE TRUST ROOT                                            │
│  TPM 2.0 · TEE (NRAS, PPCIE, TDX, SEV-SNP) · GPU TEE               │
└──────────────────────────────────────────────────────────────────────┘
```

### 2.2 Regra de Dependência

**L_n só pode depender de L_{n-1} e inferiores.** Nenhuma camada pode circular. A fronteira crítica é L2→L3: o Kernel Arkhe é o TCB (Trusted Computing Base). Tudo acima de L2 é substituível sem comprometer a segurança do sistema.

### 2.3 Componentes por Camada

#### L0 — Hardware Trust Root

| Componente | Função | Invariante |
|:---|:---|:---|
| TPM 2.0 | Raiz de confiança de boot, selagem de chaves | INV-OS-01 |
| TEE (NRAS/PPCIE/TDX/SEV-SNP) | Atestação de execução remota | INV-OS-02 |
| GPU TEE (H100/H200) | Atestação de workload de IA | INV-OS-03 |

**Falsificador:** Se um atacante bootar kernel modificado sem detecção pelo PCR, a atestação remota aceita estado comprometido.

#### L1 — Boot Chain

```
UEFI Secure Boot
    ↓ (verifica assinatura do shim)
shim (assinado Microsoft + ArkheOS)
    ↓ (verifica GRUB)
GRUB 2.12 (assinado ArkheOS)
    ↓ (verifica kernel + initramfs + cmdline como UKI)
UKI (Unified Kernel Image)
    ↓ (dm-verity verifica rootfs)
composefs/erofs rootfs
    ↓ (switch_root)
systemd
```

**Arquivos:**
- `/boot/vmlinuz-arkhe-6.12+` — kernel LTS com hardening
- `/boot/initramfs-arkhe.img` — initramfs musl static (~8 MB)
- `/boot/arkhe.base.km` — modelo de Kripke serializado (tar.zst)

**Invariantes:**
| ID | Enunciado | Falsificador |
|:---|:---|:---|
| INV-OS-04 | Kernel modificado → boot falha | Boot com kernel adulterado aceite |
| INV-OS-05 | dm-verity falha → rootfs não monta | Rootfs adulterado montado |
| INV-OS-06 | Trust anchor ausente → modo recovery | Boot normal sem trust anchor |

#### L2 — Kernel Arkhe (TCB)

O núcleo fiduciário. Três subsistemas:

| Subsistema | Função | Invariante |
|:---|:---|:---|
| ContainmentGate | Autoriza/nega transições protegidas | INV-KERNEL-01 |
| OperationJournal | Exactly-once por OperationId | INV-KERNEL-02 |
| WormGraph (MMR) | Ledger append-only com provas de inclusão | INV-KERNEL-03 |

**Primitivos (arkhe-core):**
- BLAKE3 com domain separation (`0x00` leaf, `0x01` node)
- CBOR canónico (RFC 8949 §4.2.1)
- Ed25519 (RFC 8032)
- MMRProfile v1 (bagging right-to-left, prefixo de tamanho total)

**Falsificador:** Se o ContainmentGate aceitar transição sem evidência válida, todo o sistema é comprometido. É o único componente que não pode falhar aberto.

#### L3 — Base Imutável

| Componente | Função |
|:---|:---|
| composefs/erofs | Rootfs read-only, content-addressed |
| ostree A/B | Atualizações atômicas com rollback |
| systemd (units sandboxed) | `ProtectSystem=strict`, `NoNewPrivileges`, `PrivateTmp` |
| BPF LSM | Políticas de segurança sem módulos out-of-tree |
| Landlock | Sandbox de filesystem por processo |

**Filesystem:**
```
/           composefs (read-only, dm-verity)
/usr        imutável, assinado
/etc        overlayfs (persistente)
/var        overlayfs (persistente)
/arkhe      WormGraph mount (FUSE, append-only)
```

#### L4 — Verificação e Proveniência

| Componente | Função | Estado |
|:---|:---|:---|
| arkhe-verify-host | Carregador confiável | PENDING |
| arkhe-verify.wasm | Verificador portátil (browser/Node) | LEMMA local |
| GGUF gates (G0-G3) | Sanitização → Hash → Assinatura → Rekor | LEMMA local |
| C2PA | Proveniência de conteúdo multimodal | CONJECTURE |
| in-toto/SLSA | Proveniência de build | CONJECTURE |
| Golden vectors | Vetores de teste Rust↔TypeScript | LEMMA local |

**Pipeline de verificação (4 gates):**
```
Gate 0 — Sanitização: limites, formato, CVEs conhecidos
Gate 1 — Hash SHA-256/BLAKE3: streaming, nunca carrega artefacto inteiro
Gate 2 — Assinatura Sigstore: bundle v0.3, Fulcio, identity policy
Gate 3 — Rekor inclusion: checkpoint, SET, Merkle proof
```

**Invariante central:** `VerifyAndLoad ⇒ SignatureValid ∧ RekorEntryBindsToThisWasm ∧ Instantiate(same_bytes)`

#### L5 — Interfaces

| Componente | Função | Estado |
|:---|:---|:---|
| arkhe-cli | CLI unificada | LEMMA local |
| arkhe-tui | Interface terminal (5 ecrãs) | PENDING |
| arkhe-mcp-server | Servidor MCP para agentes/LLMs | PENDING |
| arkhe-intra | Portal web de auditoria | PENDING |

**Regra de UI (INV-UI-01):** A UI não decide; mostra o que o kernel decidiu. Nunca colapsar PENDING em VERIFIED.

#### L6 — Aplicações e Onboarding

| Pacote | Domínio | Dependências | Estado |
|:---|:---|:---|:---|
| arkhe-pix | Pagamentos (recibo verificável) | arkhe-verify.wasm | CONJECTURE |
| arkhe-gguf | Modelos de IA | 4 gates + trust root | LEMMA local |
| arkhe-kya | Passaporte de agente (ICP-Brasil) | @kya-brasil/core, ZK | LEMMA local |
| arkhe-jobs | Agregação de vagas | APIs públicas → gate | PENDING |
| arkhe-gov | Editais, BACALE, CIN | DOU, SouGov | PENDING |
| arkhe-depin | TEE, slashing, MMR portátil | NRAS, PPCIE | PENDING |
| arkhe-bugbounty | Triagem HackenProof | MCP + LLM untrusted | THEOREM (19 testes) |
| arkhe-memory | Memória episódica com trajetória | WormGraph | PENDING |

---

## 3. Matriz de Conflitos entre Variantes

### 3.1 Conflitos Resolvidos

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

### 3.2 Conflitos em Aberto

| ID | Conflito | Variantes | Status |
|:---|:---|:---|:---|
| O-01 | Assinatura pós-quântica | ML-DSA-44 vs ML-DSA-65 vs ML-DSA-87 | **ML-DSA-65** (recomendado, não decidido) |
| O-02 | TEE preferido | NRAS vs PPCIE vs TDX vs SEV-SNP | **TDX** (recomendado, não decidido) |
| O-03 | GPU TEE | H100 vs H200 vs ambos | **Ambos** (se disponíveis) |
| O-04 | On-chain anchoring | Solana vs Ethereum vs nenhum | **Nenhum** (WormGraph local é suficiente) |

---

## 4. Decisões de Arquitetura (ADRs)

### ADR-0001: Distro Linux como Unidade de Implantação

**Status:** Aceite
**Contexto:** Um sistema de verificação precisa ser instalável, atualizável e auditável em contextos distintos.
**Decisão:** Empacotar como distribuição Linux completa, não como aplicação standalone.
**Consequências:**
- + Reprodutibilidade de implantação
- + Auditoria de terceiros viável
- + Atualizações atômicas via ostree
- - Maior complexidade inicial
- - Requer manutenção de distro

### ADR-0002: 7 Camadas com TCB em L2

**Status:** Aceite
**Contexto:** Múltiplos modelos de camadas (5, 7, 9) coexistiam sem justificativa.
**Decisão:** 7 camadas, com Kernel Arkhe (ContainmentGate, OperationJournal, WormGraph) como TCB em L2.
**Consequências:**
- + Separação clara de concerns
- + TCB mínimo e auditável
- + Camadas superiores substituíveis
- - Interface L2→L3 é crítica e deve ser estável

### ADR-0003: Debian 13 (Trixie) como Base

**Status:** Aceite
**Contexto:** Múltiplas bases candidatas (Debian, Alpine, NixOS, Silverblue).
**Decisão:** Debian 13 (Trixie) com systemd, composefs/erofs para imutabilidade.
**Consequências:**
- + Ecossistema maduro
- + Reproducible builds como política (Debian 14)
- + Integração systemd nativa
- - Não é imutável por padrão (requer composefs/erofs)

### ADR-0004: systemd como Init

**Status:** Aceite
**Contexto:** systemd vs OpenRC vs runit.
**Decisão:** systemd com sandboxing nativo (ProtectSystem, NoNewPrivileges, PrivateTmp).
**Consequências:**
- + Sandboxing por unidade nativa
- + Integração BPF LSM
- + cgroup v2 para isolamento
- - Maior superfície de ataque que OpenRC

### ADR-0005: Sigstore para Assinatura e Transparency

**Status:** Aceite
**Contexto:** Assinatura de pacotes e verificação de proveniência.
**Decisão:** Sigstore (Fulcio + Rekor) com bundle v0.3.
**Consequências:**
- + Chave efémera, sem gestão de chaves longas
- + Transparency log público
- + Verificação offline possível com checkpoint
- - Dependência de infraestrutura externa (mitigado por checkpoint)

### ADR-0006: WormGraph como Ledger Append-Only

**Status:** Aceite
**Contexto:** Registo de eventos do sistema com provas de inclusão.
**Decisão:** WormGraph com MMR (Merkle Mountain Range) sobre WAL.
**Consequências:**
- + Provas de inclusão O(log n)
- + Verificação offline por terceiros
- + Append-only garantido por construção
- - MMR mais complexo que lista simples

### ADR-0007: arkhe-verify.wasm como Verificador Portátil

**Status:** Aceite
**Contexto:** Verificação deve ser possível em browser, Node.js, e host nativo.
**Decisão:** Verificador compilado para WASM, com host nativo (arkhe-verify-host) como raiz de confiança.
**Consequências:**
- + Portabilidade total
- + Mesmo código em todos os ambientes
- + Isolamento por construção WASM
- - Overhead de WASM vs nativo

### ADR-0008: Perfis de Segurança (não "Edições")

**Status:** Aceite
**Contexto:** Termo "edições" ou "flavors" sugere mudanças cosméticas.
**Decisão:** Chamar-lhes "perfis de segurança" — mudam políticas do kernel, não o desktop.
**Consequências:**
- + Clareza sobre o que muda entre perfis
- + Alinhado com prática SELinux
- - Menos familiar para utilizadores de distro

---

## 5. Perfis de Segurança

| Perfil | Capacidades | Caso de Uso |
|:---|:---|:---|
| **Observer** | Apenas leitura, verificação offline, sem execução | Auditor externo, regulador |
| **Writer** | Escrita no WormGraph, sem instalação de pacotes, assinatura obrigatória | Operador de nó |
| **Validator** | Verificação de pacotes, instalação via arkhe-pkg, Rekor binding check | CI/CD, desenvolvedor |
| **Custody** | Chaves em HSM/TPM, multi-sig 2-of-3, Shamir GF(2^8) | Custodiante de ativos |
| **Bridge** | Federado entre múltiplos operadores, WormGraph sync | Consórcio, federação |

**Nota:** Bridge requer 7 operadores reais. Atualmente: 0.

---

## 6. Pipeline de Verificação

### 6.1 Os 4 Gates

```
┌─────────────┐     ┌─────────────┐     ┌─────────────┐     ┌─────────────┐
│   GATE 0    │────→│   GATE 1    │────→│   GATE 2    │────→│   GATE 3    │
│ Sanitização │     │    Hash     │     │  Assinatura │     │   Rekor     │
│             │     │             │     │             │     │  Inclusion  │
│ • Limites   │     │ • SHA-256   │     │ • Sigstore  │     │ • Checkpoint│
│ • Formato   │     │ • BLAKE3    │     │ • Fulcio    │     │ • SET       │
│ • CVEs      │     │ • Streaming │     │ • Policy    │     │ • Merkle    │
└─────────────┘     └─────────────┘     └─────────────┘     └─────────────┘
       │                   │                   │                   │
       ↓                   ↓                   ↓                   ↓
  ┌─────────────────────────────────────────────────────────────────────────┐
  │                     VerifyAndLoad ⇒ Execute                             │
  │  Invariante: SignatureValid ∧ RekorEntryBindsToThisWasm ∧               │
  │              Instantiate(same_bytes)                                    │
  └─────────────────────────────────────────────────────────────────────────┘
```

### 6.2 Falhas

Qualquer gate falha → artefacto rejeitado, evento registado no WormGraph, nunca executa.

### 6.3 CVE Conhecida

**CVE-2024-53267:** Rekor entry misbinding. Mitigado por verificação de checkpoint + SET (Signed Entry Timestamp). Teste de mutação: 10/10 mutações killed em arkhe-verify-self-demo.

---

## 7. Build Reproduzível

### 7.1 Política

Toda release ArkheOS deve ser reproduzível bit-a-bit. Dois builders independentes, mesmo toolchain, mesmo ambiente, devem produzir binários idênticos.

### 7.2 Ferramentas

| Ferramenta | Função |
|:---|:---|
| strip-nondeterminism | Remove timestamps, ordens não determinísticas |
| reprotest | Testa reproduzibilidade em ambiente controlado |
| diffoscope | Debug de diferenças entre builds |
| mkosi | Construção de imagens de sistema |
| ostree | Commits imutáveis do filesystem |
| SOURCE_DATE_EPOCH | Timestamp determinístico |

### 7.3 Contexto

Debian 14 "Forky" torna builds reproduzíveis obrigatórios. ArkheOS adota a mesma política desde o início.

---

## 8. Estado de Implementação

### 8.1 Implementado e Testado

| Componente | Testes | Estado |
|:---|:---:|:---|
| arkhe-ai-verify | 12 | LEMMA |
| arkhe-ai-context | 4 | LEMMA |
| arkhe-ai-routing | 6 | LEMMA |
| arkhe-ai-core | 4 | LEMMA |
| arkhe-os-wormgraph (WAL) | 1+ | LEMMA |
| arkhe-kya-status | 5 | LEMMA |
| arkhe-crypto-sharing | ? | LEMMA |
| arkhe-bugbounty | 19 | THEOREM |
| arkhe-verify-self-demo | 19 | LEMMA |

### 8.2 Especificado, Não Implementado

| Componente | Camada | Complexidade |
|:---|:---:|:---|
| arkhe-verify-host | L4 | Alta |
| arkhe-gate (daemon D-Bus) | L2 | Média |
| arkhe-boot | L1 | Média |
| arkhe-pkg | L4 | Alta |
| arkhe-intra | L5 | Alta |
| arkhe-mcp-server | L5 | Média |
| arkhe-wormgraph (MMR completo) | L2 | Média |

### 8.3 Bloqueado

| Componente | Bloqueio |
|:---|:---|
| Programa Solana | sol_blake3 inativo na mainnet |
| WormGraph MMR completo | Em progresso |
| Rede de testemunhas | 0 operadores externos |
| Governança 4/7 | Requer 7 operadores reais |

---

## 9. Roadmap

| Fase | Semanas | Entrega | Esforço |
|:---|:---:|:---|:---:|
| D0 | 1-3 | arkhe-verify-host com testes negativos | 60h |
| D1 | 4-6 | Kernel executável (gate + MMR + canon) | 80h |
| D2 | 7-9 | Boot verificado (UKI + Sigstore) | 60h |
| D3 | 10-13 | Package manager fiduciário | 80h |
| D4 | 14-16 | Interface mínima (CLI + MCP + TUI) | 60h |
| D5 | 17-20 | ISO bootável reproduzível | 80h |
| D6 | 21-24 | Primeira aplicação de domínio | 60h |
| **TOTAL** | **24 semanas** | | **480h** |

---

## 10. Invariantes Globais

```
INV-OS-01: Nenhum pacote executa sem VerifyAndLoad PASS
INV-OS-02: Toda transição protegida produz WorkerExecutionRecord
INV-OS-03: O WormGraph é append-only; nada é editado, apenas superseded
INV-OS-04: A UI mostra o que o kernel decidiu; nunca decide por si
INV-OS-05: O estado de cada componente é honesto (THEOREM/PENDING/CONJECTURE)
INV-OS-06: Trust anchor ausente → sistema entra em modo recovery
INV-OS-07: Boot é determinístico para a mesma ISO (SOURCE_DATE_EPOCH fixo)
INV-OS-08: Build reproduzível bit-a-bit verificado em CI antes de release
```

---

## 11. Análise de Riscos

| Risco | Probabilidade | Impacto | Mitigação |
|:---|:---:|:---:|:---|
| sigstore-verify API instável | Média | Alto | Pin versão 0.7.0, testar cedo (D0) |
| MMR mais complexo que o previsto | Média | Médio | Começar com MMR simples, otimizar depois |
| Boot em hardware real falha | Alta | Alto | Testar em QEMU primeiro, múltiplos hardwares |
| Reproduzibilidade bit-a-bit difícil | Alta | Médio | SOURCE_DATE_EPOCH, testar em CI |
| Falta de tempo do mantenedor | Alta | Alto | Focar em D0-D3, delegar D4-D6 |
| Regulamentação muda | Média | Médio | Arquitetura flexível, ADRs versionados |

---

## 12. Relação com Regulamentação Brasileira

| Requisito Regulatório | Como ArkheOS Atende |
|:---|:---|
| Prova de reservas (Res. 589/2026) | WormGraph registra custódia com provas MMR |
| Certificação técnica (IN 701/2026) | Build reproduzível + verificação offline |
| Governança e controles (Res. 520/2025) | Perfis de segurança com capacidades explícitas |
| Segregação de ativos | ContainmentGate com políticas por domínio |
| Auditoria independente | Perfil Observer para terceiros verificarem |
| Proteção de dados (LGPD) | arkhe-kya com ICP-Brasil, minimização por design |

---

## 13. Apêndices

### Apêndice A: Primitivos Criptográficos

| Primitivo | Especificação | Uso |
|:---|:---|:---|
| BLAKE3 | RFC 7693 | Hash de conteúdo, MMR |
| SHA-256 | FIPS 180-4 | Hash de compatibilidade |
| Ed25519 | RFC 8032 | Assinatura clássica |
| ML-DSA-65 | FIPS 204 | Assinatura pós-quântica |
| CBOR canónico | RFC 8949 §4.2.1 | Serialização determinística |
| MMR | MMRProfile v1 | Provas de inclusão |

### Apêndice B: Referências

| Referência | Título |
|:---|:---|
| RFC 7693 | BLAKE3 |
| RFC 8032 | Ed25519 |
| RFC 8949 | CBOR |
| FIPS 180-4 | SHA-256 |
| FIPS 204 | ML-DSA |
| Resolução BCB 520/2025 | Serviços de ativos virtuais |
| IN BCB 701/2026 | Certificação técnica |
| Resolução BCB 589/2026 | Provas de reservas |
| Lei 14.478/2022 | Marco legal cripto |
| Debian Reproducible Builds | Política de build |

### Apêndice C: Glossário

| Termo | Definição |
|:---|:---|
| TCB | Trusted Computing Base — componentes que não podem falhar |
| MMR | Merkle Mountain Range — estrutura de provas de inclusão |
| WAL | Write-Ahead Log — log de durabilidade |
| UKI | Unified Kernel Image — kernel+initramfs+cmdline assinados |
| TEE | Trusted Execution Environment — execução atestada |
| Rekor | Transparency log do Sigstore |
| SET | Signed Entry Timestamp — prova de inclusão no Rekor |

---

*RFC-0001 ArkheOS v2 — Documento de arquitetura consolidado a partir de 31 iterações de design. Próxima revisão: após implementação da Fase D0.*
