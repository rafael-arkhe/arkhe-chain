# 04 — Especificação das Telas Mobile (Mobile Monitor)

## M1 — Tela de Estado (System Status)

**Descrição:** Apresenta o veredicto global do sistema, identificador da trust anchor e timestamp da última verificação. Ocupa 60% da área do ecrã para rápida visualização pelo operador móvel.

**Wireframe ASCII:**
```
┌─────────────────────────┐
│ ARKHE OS          [🔔]  │
├─────────────────────────┤
│                         │
│   ✓ VERIFIED            │
│                         │
│   Anchor: arkhe:anchor  │
│   Última: há 2 min      │
│                         │
├─────────────────────────┤
│ Gates: 4/4              │
│ Invariantes: 16/16      │
├─────────────────────────┤
│ [Início] [Artefatos]    │
└─────────────────────────┘
```

---

## M2 — Artefatos Recentes (Recent Artifacts)

**Descrição:** Exibe os últimos 5 artefatos verificados ou submetidos com seu status semântico e timestamp relativo. Permite navegação rápida ou cópia do hash por toque.

**Wireframe ASCII:**
```
┌─────────────────────────┐
│ Artefatos Recentes      │
├─────────────────────────┤
│ ✓ llama3-8b.safetensors │
│   há 2 min · Verified   │
│                         │
│ ⚠ qwen-1.5b.gguf        │
│   há 10 min · Partial   │
│                         │
│ ✗ invalid-mod.squashfs  │
│   há 1h · Failed        │
├─────────────────────────┤
│ [Início] [Artefatos]    │
└─────────────────────────┘
```

---

## M3 — Central de Alertas (Alert Center)

**Descrição:** Exibe exclusivamente eventos críticos e falhas de verificação (`Failed`, `Blocked`) que requerem atenção imediata do operador, com diagnóstico direto da causa.

**Wireframe ASCII:**
```
┌─────────────────────────┐
│ Alertas Críticos    (2) │
├─────────────────────────┤
│ ✗ FALHA DE HASH         │
│   invalid-mod.squashfs  │
│   Motivo: Digest        │
│                         │
│ 🔒 EXECUÇÃO BLOQUEADA   │
│   Prompt sem budget     │
│   Motivo: INV-AI-09     │
├─────────────────────────┤
│ [Início] [Alertas]      │
└─────────────────────────┘
```

---

## M4 — Painel de Ações Rápidas (Quick Actions)

**Descrição:** Interface com botões de toque simplificados para disparar nova verificação remota, abrir sessão espelhada no Web Dashboard ou contatar o operador responsável.

**Wireframe ASCII:**
```
┌─────────────────────────┐
│ Ações Rápidas           │
├─────────────────────────┤
│ ┌─────────────────────┐ │
│ │  Verificar Novo     │ │
│ └─────────────────────┘ │
│ ┌─────────────────────┐ │
│ │  Abrir no Web       │ │
│ └─────────────────────┘ │
│ ┌─────────────────────┐ │
│ │  Contatar Operador  │ │
│ └─────────────────────┘ │
├─────────────────────────┤
│ [Início] [Ações]        │
└─────────────────────────┘
```
