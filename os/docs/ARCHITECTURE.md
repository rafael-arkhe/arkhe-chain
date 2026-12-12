# Especificação Arquitetural do Arkhe OS

## 1. Visão Geral da Arquitetura

O Arkhe OS é concebido sob um modelo de **segurança em camadas (Defense in Depth)** com fronteiras unidirecionais rígidas de dependência. Cada camada apenas consome serviços das camadas inferiores, impedindo acoplamento circular ou vazamento de estado não verificado.

```
┌─────────────────────────────────────────────────────────┐
│ Camada 4: Experimentos & ML (hubble-ml, ventoy)        │
└───────────────┬─────────────────────────────────────────┘
                │
┌───────────────▼─────────────────────────────────────────┐
│ Camada 3: Extensões & Interfaces (mobile, web4, dotnet) │
└───────────────┬─────────────────────────────────────────┘
                │
┌───────────────▼─────────────────────────────────────────┐
│ Camada 2: Servidor MCP de IA Fail-Closed               │
└───────────────┬─────────────────────────────────────────┘
                │
┌───────────────▼─────────────────────────────────────────┐
│ Camada 1: Kernel & Orquestrador SO                      │
└───────────────┬─────────────────────────────────────────┘
                │
┌───────────────▼─────────────────────────────────────────┐
│ Camada 0: Criptografia Pura & Primitivas                │
└─────────────────────────────────────────────────────────┘
```

---

## 2. Detalhamento das Camadas

### Camada 0 — Fundamentos Criptográficos
- **`arkhe-crypto-sharing`**: Esquema de compartilhamento de segredos de Shamir sobre o corpo finito GF(256).
- **`arkhe-logos-blend`**: Engine de estado determinístico e roteamento de blends de provas de conhecimento zero utilizando a curva **BLS12-381** e o sistema de provador **Groth16**.
- **`arkhe-ipv7`**: Formato de pacotes de rede de próxima geração com integridade criptográfica empacotada por padrão (`IPv7Packet`).

### Camada 1 — Sistema Operacional
- **`arkhe-os-core`**: Ponto de entrada do serviço e orquestração do Kernel Arkhe.
- **`arkhe-os-config`**: Validação determinística de configurações de sistema e orquestração.
- **`arkhe-os-modules`**: Gerenciador de módulos isolados do SO.
- **`arkhe-os-boot`**: Sequência de boot seguro com verificação de assinaturas de estágios.
- **`arkhe-os-verify`**: Mecanismo de verificação de invariants e portas de integridade de 4 estágios.
- **`arkhe-os-wormgraph`**: Grafo de proveniência de dados imutável para auditoria de operações.
- **`arkhe-consensus-tpm`**: Atestação de PCRs via hardware TPM 2.0.
- **`arkhe-iso` / `arkhe-image-builder`**: Geradores de imagens ISO bootáveis e artefatos de sistema.

### Camada 2 — Servidor MCP de IA (Fail-Closed)
- **`arkhe-ai-core`**: Core da engine de inferência e gestão de modelos.
- **`arkhe-ai-context`**: Limites e enquadramento de janelas de contexto para LLMs.
- **`arkhe-ai-routing`**: Roteador estatístico e seguro de requisições de IA.
- **`arkhe-ai-verify`**: Verificador de sanidade e ausência de injeção em prompts.
- **`arkhe-ai-mcp`**: Implementação do protocolo MCP (Model Context Protocol) com resposta fail-closed sob anomalia.

### Camada 3 — Extensões e Interfaces Cross-Platform
- **`arkhe-mobile`**: Binding C-ABI/FFI para execução em Android (JNI/Termux) e iOS (Swift).
- **`arkhe-ffi`**: C-ABI e bridge FFI unificado (Diplomat/C-ABI) para geração automática de bindings multi-linguagem (C, C++, Python, C#/.NET, Go).
- **`arkhe-code-review`**: Analisador estático de código acoplado à IA.
- **`arkhe-web4`**: Nó de rede descentralizado para comunicação peer-to-peer.
- **`arkhe-dotnet`**: Interop para ambientes executáveis .NET CLR.
- **`arkhe-domains` / `arkhe-governance` / `arkhe-pea`**: Módulos de domínio, governança zero-trust e políticas corporativas.

### Camada 4 — Experimentos
- **`arkhe-ventoy`**: Utilitário para integração com mídias de boot Ventoy.
- **`arkhe-hubble-ml`**: Protótipos de machine learning de borda.

---

## 3. Limites de Recursos e Performance

| Métrica | Limite Tolerável | Mecanismo de Garantia |
|---|---|---|
| **Consumo de Memória (RSS)** | < 20 MB no PC / < 15 MB no Mobile | Desalocação e zeroize explícito |
| **Tempo de Boot Kernel** | < 150 ms | Compilação estática em Rust e inicialização lazy |
| **Verificação de Hash (BLAKE3)** | > 3.5 GB/s por core | Otimização SIMD nativa do blake3 |
| **Latência de Resposta MCP** | < 5 ms overhead | Servidor assíncrono Tokio / Axum |

---

## 4. Reprodutibilidade e Build Determinístico

Toda a compilação do Arkhe OS pode utilizar a variável de ambiente `SOURCE_DATE_EPOCH` (padrão `1787836800`).
Isso garante que a compilação gere hashes de saída idênticos independentemente da máquina ou do momento de compilação.

---

## 5. Suporte a Extensões e Formatos do Corpus

O Arkhe OS reconhece e valida um catálogo canônico de extensões em 10 categorias cruciais para operabilidade (P0), integração (P1), rigor formal (P2), distribuição (P3) e análise em escala (P4). Para a especificação exata de cada extensão, ponto de ligação arquitetural e falsificador associado, consulte [**Especificação de Extensões e Formatos do Corpus**](EXTENSOES_E_FORMATOS.md).
