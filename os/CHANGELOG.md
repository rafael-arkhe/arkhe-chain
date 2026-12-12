# Changelog — Arkhe OS

Todas as alterações notáveis neste projeto serão documentadas neste arquivo.

O formato é baseado em [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
e este projeto adere ao [Versioning Semântico](https://semver.org/spec/v2.0.0.html).

---

## [v0.1.0] - Unreleased / Initial Release

### 🚀 Novidades
- **Arquitetura em 5 Camadas**: Implementação inicial das 5 camadas do Arkhe OS em Rust 1.87.0.
- **Camada 0 (Fundamentos)**: Primitivas ZK Groth16 (BLS12-381), Shamir Secret Sharing, e protocolo wire IPv7.
- **Camada 1 (Sistema Operacional)**: Kernel core, atestação hardware TPM 2.0 (`arkhe:node-*`), boot determinístico e Wormgraph.
- **Camada 2 (Servidor MCP de IA)**: Engine MCP fail-closed com validação de contextos e roteamento seguro.
- **Camada 3 (Extensões & FFI)**: Suporte cross-platform PC e Mobile (Android/iOS) via FFI e C-ABI (`arkhe-mobile`).
- **Automação de CI/CD**: Workflows GitHub Actions para CI (`ci.yml`), Release (`release.yml`), e Publicação (`publish.yml`).

### 🛡️ Segurança & Integridade
- Atestação pós-quântica ML-DSA (FIPS 204) e hashing BLAKE3.
- Invariante de meta-verificação e verificação de completude arquitetural (`scripts/verify-meta-invariants.sh`).
