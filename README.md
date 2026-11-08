# Arkhe OS — Sistema Operativo Zero-Trust & Servidor MCP de IA

[![Rust](https://img.shields.io/badge/Rust-1.87.0-orange.svg)](https://www.rust-lang.org/)
[![License](https://img.shields.io/badge/license-AGPL--3.0-blue.svg)](LICENSE)
[![Security](https://img.shields.io/badge/Security-Zero--Trust%20%7C%20PQC%20FIPS%20204-green.svg)](docs/SECURITY.md)
[![Platform](https://img.shields.io/badge/Platform-PC%20%7C%20Mobile%20(Android%2FiOS)-purple.svg)](docs/GETTING_STARTED.md)

**Arkhe OS** é uma plataforma de infraestrutura determinística e de grau militar para execução segura de modelos e contextos de Inteligência Artificial via o protocolo **MCP (Model Context Protocol)**. Concebido em Rust 1.87 com foco em **Zero-Trust**, **Criptografia Pós-Quântica (PQC)** e **Provas de Conhecimento Zero (ZK-SNARKs)**, o Arkhe OS oferece uma arquitetura dividida em 5 camadas estritas, otimizada para execução em alta performance tanto em servidores/PCs quanto em dispositivos móveis (Android e iOS).

---

## 🏛️ Arquitetura do Sistema (5 Camadas)

O Arkhe é estruturado de forma modular e hierárquica para garantir isolamento e verificação formal:

```
┌─────────────────────────────────────────────────────────────────┐
│ Camada 4 — Experimentos e Prototipagem                          │
│ (ventoy, hubble-ml, experiments)                                │
├─────────────────────────────────────────────────────────────────┤
│ Camada 3 — Extensões e Ferramentas                              │
│ (code-review, web4, dotnet, domains, governance, pea, mobile, ffi) │
├─────────────────────────────────────────────────────────────────┤
│ Camada 2 — Servidor MCP de IA (Fail-Closed)                     │
│ (ai-core, ai-context, ai-routing, ai-verify, ai-mcp)             │
├─────────────────────────────────────────────────────────────────┤
│ Camada 1 — Sistema Operativo                                   │
│ (os-core, os-config, os-modules, os-build, os-boot, os-verify)  │
├─────────────────────────────────────────────────────────────────┤
│ Camada 0 — Fundamentos Criptográficos                           │
│ (crypto-sharing, logos-blend, ipv7)                             │
└─────────────────────────────────────────────────────────────────┘
```

| Camada | Descrição | Principais Componentes |
|---|---|---|
| **Camada 0 — Fundamentos** | Primitivas criptográficas puras sem dependências do Arkhe OS. | BLAKE3, Groth16 (BLS12-381), Shamir SS (GF256), IPv7 wire protocol. |
| **Camada 1 — Sistema Operativo** | Orquestrador do SO, integridade, atestação hardware e boot. | `arkhe-os-core`, `arkhe-os-verify`, `arkhe-consensus-tpm`, `arkhe-iso`. |
| **Camada 2 — Servidor MCP IA** | Engine de contexto de IA com garantia de segurança *fail-closed*. | `arkhe-ai-core`, `arkhe-ai-mcp`, `arkhe-ai-context`, `arkhe-ai-routing`. |
| **Camada 3 — Extensões** | Módulos de aplicação, interop e bindings multiplataforma. | `arkhe-mobile` (C-ABI/FFI), `arkhe-ffi`, `arkhe-web4`, `arkhe-code-review`, `arkhe-dotnet`. |
| **Camada 4 — Experimentos** | Protótipos e utilitários de boot USB / machine learning edge. | `arkhe-ventoy`, `arkhe-hubble-ml`, `arkhe-experiments`. |

---

## 🔒 Garantias de Segurança e Performance

- **Atropelamento Quântico Resistente**: Implementação de **ML-DSA** (NIST FIPS 204) para assinaturas digitais pós-quânticas e **BLAKE3** para hashing criptográfico de alta velocidade.
- **Verificação ZK (Zero-Knowledge)**: Provas **Groth16** sobre a curva BLS12-381 para atestação de integridade de estado e identidade sem vazamento de dados.
- **Hardware Trust Anchor**: Atestação de PCRs via **TPM 2.0** com identificadores no padrão `arkhe:node-*`.
- **Modo Fail-Closed de IA**: Roteamento e contextos de IA que cancelam a execução imediatamente caso haja violação de invariante ou sanitização de entrada.
- **Baixa Pegada de Memória (Low Footprint)**: Consumo mantido abaixo de **20 MB de RSS**, ideal para computação de borda e dispositivos móveis.
- **Build Determinístico**: Suporte nativo a `SOURCE_DATE_EPOCH` para reprodutibilidade bit-a-bit de binários e imagens ISO.

---

## 🚀 Guia de Início Rápido (Quickstart)

### Pré-requisitos
- Rust **1.87.0** ou superior (`rustup default 1.87.0`)
- Bash, C toolchain (`gcc` / `clang`), `pkg-config`, `libssl-dev`

### Compilar e Executar no PC
```bash
# Clone do repositório
git clone https://github.com/arkhe-os/arkhe.git
cd arkhe

# Verificar o projeto
cargo check --workspace

# Compilar binários de produção no PC
bash scripts/build-pc.sh release native

# Executar o Kernel do Arkhe OS (Porta 8080)
./target/release/arkhe-os

# Em outro terminal, executar o Servidor MCP de IA (Porta 8081)
./target/release/arkhe-mcp
```

### Instalar no Sistema PC (Linux / macOS / Windows)
```bash
# Executar instalador automatizado para PC
bash scripts/install-pc.sh
```

### Executar via Docker Compose
```bash
docker compose up -d
curl http://localhost:8080/health
curl http://localhost:8081/health
```

---

## 📱 Execução e Instalação em Dispositivos Móveis (Android & iOS)

O Arkhe OS possui suporte nativo para dispositivos móveis através da biblioteca C-ABI FFI `arkhe-mobile`.

### Compilação Cross-Platform Móvel
```bash
# Compila bibliotecas estáticas (.a) e dinâmicas (.so) para Android e iOS
bash scripts/build-mobile.sh
```

### Instalação no Android (Termux & NDK)
```bash
# No Termux ou ambiente Android NDK
bash scripts/install-mobile.sh
```

### Exemplo de Integração C/C++ / Swift / Kotlin
```c
#include "arkhe_mobile.h"

// Inicializar runtime Arkhe no dispositivo móvel
char* config = "{\"trust_anchor\":\"arkhe:mobile-node-2026\",\"max_memory_mb\":16,\"enable_pqc\":true}";
char* res = arkhe_mobile_init(config);
printf("Arkhe Init: %s\n", res);
arkhe_mobile_free_string(res);

// Executar requisição MCP no celular
char* mcp_res = arkhe_mobile_execute_mcp("Analisar contexto seguro");
printf("MCP Res: %s\n", mcp_res);
arkhe_mobile_free_string(mcp_res);
```

Para detalhes detalhados sobre compilação APK/iOS Xcode framework, consulte [docs/MOBILE_INSTALLATION.md](docs/MOBILE_INSTALLATION.md).

---

## 📚 Documentação Técnica Complementar

- [**Arquitetura Detalhada**](docs/ARCHITECTURE.md)
- [**Especificação de Extensões e Formatos do Corpus**](docs/EXTENSOES_E_FORMATOS.md)
- [**Pesquisa e Avaliação: Implementação de Mais Linguagens**](docs/research-multi-language-bindings.md)
- [**Modelo de Ameaças e Segurança Zero-Trust**](docs/SECURITY.md)
- [**Guia de Instalação para PC / Servidor**](docs/PC_INSTALLATION.md)
- [**Guia de Instalação para Dispositivos Móveis (Android / iOS)**](docs/MOBILE_INSTALLATION.md)
- [**Especificação das APIs REST e Protocolo MCP**](docs/API_REFERENCE.md)

---

## 🧪 Testes e Validação de Meta-Invariantes

```bash
# Executar suite completa de testes
cargo test --workspace

# Executar verificações arquiteturais e de auditoria
bash architecture/test.sh
bash architecture/verify-reference.sh
bash scripts/score-audit.sh
bash scripts/verify-meta-invariants.sh
bash scripts/ci/check-internal-consistency.sh
```

---

## 📄 Licença

Distribuído sob a GNU Affero General Public License versão 3. Veja `LICENSE`. Uma licença comercial está disponível com o titular do copyright.
