# 03 — Especificação das Telas da Web Dashboard

## S1 — Visão Geral (Overview)

**Descrição:** Apresenta o veredicto global do sistema e métricas consolidadas em tempo real. Exibe status da trust anchor, resultado do pipeline de verificação recente e integridade dos invariantes sem interação ou filtros.

**Wireframe ASCII:**
```
┌─────────────────────────────────────────────────────────────────────────┐
│ ARKHE OS         [Buscar...]      Anchor: arkhe:anchor123   [ Verified ]│
├──────────────┬──────────────────────────────────────────────────────────┤
│ Visão Geral  │  ┌────────────────────────────────────────────────────┐  │
│ Artefatos    │  │ VEREDICTO GLOBAL:  ✓ VERIFIED                      │  │
│ Verificação  │  │ Âncora: arkhe:anchor123 · Última checagem: há 2min   │  │
│ WormGraph    │  └────────────────────────────────────────────────────┘  │
│ Invariantes  │  ┌──────────────────┬──────────────────┬──────────────┐  │
│ Inferência   │  │ Gates: 4/4 ✓     │ Invariantes: 16  │ Eventos: 1.2K│  │
│ Governança   │  └──────────────────┴──────────────────┴──────────────┘  │
└──────────────┴──────────────────────────────────────────────────────────┘
```

---

## S2 — Artefatos (Artifacts)

**Descrição:** Lista filtrável de artefatos (SquashFS, modelos de IA, pacotes). Permite filtrar por estado canônico e executar ações de re-inspeção, verificação manual ou exportação de prova de inclusão.

**Wireframe ASCII:**
```
┌─────────────────────────────────────────────────────────────────────────┐
│ Artefatos               [Filtrar por status: Todos ▾]   [+ Verificar]   │
├─────────────────────────────────────────────────────────────────────────┤
│ Nome                   Tipo        Tamanho   Estado     Ações           │
├─────────────────────────────────────────────────────────────────────────┤
│ llama3-8b.safetensors  AI-Model    4.6 GB    ✓ Verified [Inspecionar]   │
│ core-base.squashfs     Module      1.2 GB    ✓ Verified [Exportar]      │
│ qwen-1.5b.gguf         AI-Model    1.8 GB    ⚠ Partial  [Re-verificar] │
│ untrusted.bin          Package     500 MB    ✗ Failed   [Ver Prova]     │
└─────────────────────────────────────────────────────────────────────────┘
```

---

## S3 — Verificação (Verification Pipeline)

**Descrição:** Exibe a execução em tempo real do pipeline de 4 gates (Sanitização, Hash, Assinatura, Inclusão). Mostra progresso por etapa, hashes intermediários e veredicto final indiscutível ao término.

**Wireframe ASCII:**
```
┌─────────────────────────────────────────────────────────────────────────┐
│ Verificação: llama3-8b.safetensors                 Hash: 3a4f5c8a...    │
├─────────────────────────────────────────────────────────────────────────┤
│ Gate 0 · Sanitização  [====================] 100%  ✓ Verified (35 KV) │
│ Gate 1 · Hash BLAKE3  [====================] 100%  ✓ Verified (4.6 GB)│
│ Gate 2 · Assinatura   [====================] 100%  ✓ Verified (Sig)   │
│ Gate 3 · Inclusão     [====================] 100%  ✓ Verified (Rekor) │
├─────────────────────────────────────────────────────────────────────────┤
│ Veredicto Final: ✓ VERIFIED                record_hash: 9822626e...     │
└─────────────────────────────────────────────────────────────────────────┘
```

---

## S4 — WormGraph Explorer

**Descrição:** Visualizador do registro append-only de eventos do WormGraph. Filtra eventos por tipo (`Boot`, `VerifyOk`, `VerifyFail`), expandindo cada registro para exibir o payload bruto e a prova de inclusão criptográfica.

**Wireframe ASCII:**
```
┌─────────────────────────────────────────────────────────────────────────┐
│ WormGraph Ledger                 [Filtro: Todos os eventos ▾]           │
├─────────────────────────────────────────────────────────────────────────┤
│ Timestamp            Tipo        CID          Payload Truncado          │
├─────────────────────────────────────────────────────────────────────────┤
│ 2025-02-28 14:22:01  VerifyOk    bafkr4i...   artifact: llama3-8b...    │
│ 2025-02-28 14:20:00  Boot        bafkr2a...   trust_anchor: arkhe...   │
│ 2025-02-28 14:15:33  VerifyFail  bafkr7x...   reason: hash_mismatch     │
├─────────────────────────────────────────────────────────────────────────┤
│ [▸ Expandir Prova de Inclusão Merkle Auditável]                         │
└─────────────────────────────────────────────────────────────────────────┘
```

---

## S5 — Invariantes (System Invariants)

**Descrição:** Tabela viva dos 16+ invariantes do sistema com status em tempo real. Permite filtragem por categoria (Safety, Auditability, Governance) e expansão do falsificador associado a cada regra.

**Wireframe ASCII:**
```
┌─────────────────────────────────────────────────────────────────────────┐
│ Invariantes do Sistema           [Categoria: Safety ▾]                  │
├─────────────────────────────────────────────────────────────────────────┤
│ ID          Enunciado                     Status     Falsificador       │
├─────────────────────────────────────────────────────────────────────────┤
│ INV-AI-08   Sem anchor inferência bloqueia  ✓ Verified  Tentar s/ anchor  │
│ INV-AI-09   Custo > budget bloqueia antes   ✓ Verified  Exceder orçamento │
│ INV-AI-10   Modelo não-verified s/ tráfego  ✓ Verified  Injetar tráfego   │
│ INV-EXEC-04 Falha de escopo é fail-closed   ✓ Verified  Simular falha ISO │
└─────────────────────────────────────────────────────────────────────────┘
```

---

## S6 — Inferência Verificável (Inference Engine)

**Descrição:** Interface para envio de prompts e seleção de capacidade. Exibe a estimativa detalhada de custos e a verificação do orçamento antes da execução (`INV-AI-09`), retornando o resultado assinado e o `record_hash`.

**Wireframe ASCII:**
```
┌─────────────────────────────────────────────────────────────────────────┐
│ Inferência Verificável                                                   │
├─────────────────────────────────────────────────────────────────────────┤
│ Prompt: [ Descreva o estado atual dos invariantes de segurança... ]      │
├─────────────────────────────────────────────────────────────────────────┤
│ Modelo: llama3-8b (✓ Verified)   ·   Capabilities: [Code, Reasoning]    │
│ Custo Estimado: $0.02            ·   Orçamento Disponível: $10.00        │
│ status_custo: OK (Dentro do orçamento)               [Executar Prompt]  │
├─────────────────────────────────────────────────────────────────────────┤
│ Resposta: Os invariantes INV-AI-08 e INV-AI-09 estão ativos...          │
│ record_hash: 7c8a9b7d4a8b2c1f...                                        │
└─────────────────────────────────────────────────────────────────────────┘
```

---

## S7 — Governança (Quorum & Proposals)

**Descrição:** Exibe o estado atual do quórum de aprovação (4/7) do sistema. Apresenta propostas abertas, histórico de votação assinado e status de execução de mudanças de políticas do Arkhe OS.

**Wireframe ASCII:**
```
┌─────────────────────────────────────────────────────────────────────────┐
│ Governança do Sistema                               Quórum Ativo: 4/7  │
├─────────────────────────────────────────────────────────────────────────┤
│ Propostas Abertas:                                                      │
│ #PROP-89: Atualizar chave de trust anchor em validator-02              │
│ Status: ◐ Pending (3/7 assinaturas)                 [Assinar Proposta]  │
├─────────────────────────────────────────────────────────────────────────┤
│ Histórico de Votação:                                                   │
│ #PROP-88: Alterar orçamento padrão de inferência    ✓ Verified (5/7)   │
└─────────────────────────────────────────────────────────────────────────┘
```
