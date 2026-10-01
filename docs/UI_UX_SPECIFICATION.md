# Interface e Design para o Arkhe OS — Web/Dashboard, Mobile e CLI

A arquitectura de informação do Arkhe OS tem três superfícies distintas, cada uma com um regime de uso diferente. A mesma disciplina que o corpus impõe ao código aplica-se à UI: **o status tem de ser honesto, o fail-closed tem de ser visível, e cada elemento deve poder falhar de forma diagnosticável**.

---

## 1. Web/Dashboard — O Terminal de Verificação

### 1.1 Princípio arquitectural: veredicto primeiro, evidência depois

O padrão dominante em interfaces de verificação criptográfica é a **divulgação progressiva**: o veredicto aparece primeiro, os detalhes técnicos só quando pedidos. Um issue de design no SafeLens documenta exactamente isto:

> *"Simplify verification UX by replacing multiple separate verification cards with one concise, decision-first component for execution safety. Today, users must mentally combine policy proof, consensus verification, and simulation sections. We should present the strict minimum first, then allow expansion for concise supporting details."*

O problema que resolve é claro: *"Current UI exposes too many technical details up front. This increases cognitive load and makes it harder to answer the core question quickly: 'Is this safe to sign right now?'"*

Aplicado ao Arkhe OS, isto traduz-se numa **hierarquia de informação em três níveis**:

| Nível | Conteúdo | Regra |
|:---|:---|:---|
| **Colapsado (default)** | Veredicto + 3-4 linhas de estado | Sempre visível, sem interacção |
| **Expandido (1 clique)** | Detalhes de alto sinal: transferências, aprovações, mudanças de configuração | Concise, sem internals raw |
| **Forense (2 cliques)** | `record_hash`, provas de inclusão, detalhes de consenso, reason codes | Para auditores, não para operadores |

A regra de produto do SafeLens aplica-se directamente: *"Do not demote `Safe Policy` or `Simulation effects` behind the details toggle in normal desktop verification flows. Keep those two sections visible by default, and keep technical verification internals in `Show details`."*

### 1.2 Indicadores de estado — semântica tri-state

O SafeLens define uma taxonomia de estado que o Arkhe OS deve adoptar:

> *"Use consistent tri-state mapping: **check**: verified and consistent; **warning**: partial/missing/stale data or unusual but not strictly invalid behavior; **error**: verification failure, trust-boundary break, or clearly dangerous outcome."*

Esta taxonomia mapeia directamente para o `ArkheStatus` do corpus:

| ArkheStatus | Cor | Ícone | UI |
|:---|:---|:---|:---|
| `Verified` | Verde | ✓ | Confirmado |
| `Partial` | Amarelo | ⚠ | Dados parciais/stale |
| `Failed` | Vermelho | ✗ | Falha de verificação |
| `Nonexistent` | Cinza | ○ | Não encontrado |
| `Pending` | Azul | ◐ | Em curso |
| `Blocked` | Roxo | 🔒 | Bloqueado por política |

**Regra fail-closed visual:** se uma verificação não correu, o estado **não pode aparecer como silenciosamente aprovado**. O SafeLens exige: *"If execution RPC/simulation is missing, show explicit warning in collapsed view ('Simulation not performed'). If consensus/root linkage fails, collapsed verdict must become 'Do not sign'."*

Isto é o `INV-META-01` aplicado à UI: um indicador que diz "✓" sem poder falhar não é um indicador.

### 1.3 Layout — o "centro de operações"

O padrão visual dominante em dashboards de verificação criptográfica é o **terminal de modo escuro industrial de alta densidade**, com:

- Barra de navegação esquerda orientada ao desenvolvedor, separando camadas de protocolo (Visão Geral, Módulos, Transações, Alertas de Segurança, Governança)
- Blocos de monitorização em tempo real no centro
- Métricas densas (transações totais, valor bloqueado, contratos activos, estado da rede)

Para o Arkhe OS, isto traduz-se em:

```
┌─────────────────────────────────────────────────────────────────────┐
│ ARKHE OS        [busca]        [Anchor: did:arkhe:...]  [status]   │
├──────────────┬──────────────────────────────────────────────────────┤
│              │  ┌────────────────────────────────────────────────┐  │
│  Visão Geral │  │  VEREDICTO: ✅ VERIFIED                        │  │
│  Módulos     │  │  Gates: 4/4 · Última verificação: há 2 min      │  │
│  WormGraph   │  │  Anchor: did:arkhe:anchor · Budget: $98.20     │  │
│  Invariantes │  └────────────────────────────────────────────────┘  │
│  Governança  │                                                       │
│  Config      │  ┌──────────────────────┬──────────────────────┐     │
│              │  │  Gates (colapsado)    │  Invariantes (live)   │     │
│              │  │  Gate 0: ✓           │  INV-AI-01: ✓        │     │
│              │  │  Gate 1: ✓           │  INV-AI-07: ✓        │     │
│              │  │  Gate 2: ⚠ (stub)    │  INV-AI-08: ✓        │     │
│              │  │  Gate 3: ⚠ (stub)    │  INV-AI-10: ✓        │     │
│              │  └──────────────────────┴──────────────────────┘     │
│              │                                                       │
│              │  ┌────────────────────────────────────────────────┐  │
│              │  │  WormGraph (últimos 10 eventos)                │  │
│              │  │  [Boot] 14:22 · [Verify OK] 14:23 · [Sign] ... │  │
│              │  │  CIDs: bafkr4i...                              │  │
│              │  └────────────────────────────────────────────────┘  │
└──────────────┴──────────────────────────────────────────────────────┘
```

### 1.4 Tipografia e cor

O corpus usa **JetBrains Mono** para dados (hashes, CIDs, timestamps) e **Inter** para UI. Para a Web:

| Elemento | Fonte | Tamanho | Cor |
|:---|:---|:---|:---|
| Hashes e CIDs | JetBrains Mono | 12px | `#7ec8e3` (azul dim) |
| Veredicto | Inter | 24px bold | Verde/Amarelo/Vermelho |
| Labels | Inter | 11px uppercase | `#6b8299` (muted) |
| Corpo | Inter | 14px | `#e5eef6` (fg) |
| Timestamps | JetBrains Mono | 10px | `#3d5066` (dim) |

**Regra de acessibilidade:** cor nunca sozinha — símbolo + texto + cor. O guia CLI da Anthropic é explícito: *"Don't rely on color alone (use symbols too). Provide high contrast (test with various terminals). Support color blindness (red/green alternatives)."*

### 1.5 Componentes específicos

**GateStatusRow** — uma linha por gate, com ícone, nome, detalhe, e `record_hash` truncado:

```
Gate 0 · Sanitização      ✓   1.2 GB · 35 KV · 338 tensores    9822626e…
Gate 1 · Hash             ✓   SHA-256: 3a4f5c8a…                7c8a9b7d…
Gate 2 · Assinatura       ⚠   Stub (sem bundle Sigstore)        4a8b2c1f…
Gate 3 · Inclusão         ⚠   Stub (sem prova Rekor)             b2c3d4e5…
```

**InvariantTable** — tabela de invariantes com status live. Cada linha tem `INV-ID`, enunciado, e um indicador verde/amarelo/vermelho. Clicar abre um painel lateral com o falsificador correspondente.

**WormGraph viewer** — lista de eventos com `CID`, tipo, timestamp, e payload truncado. Filtrável por tipo de evento (`Boot`, `VerifyOk`, `VerifyFail`, `IdentityDisruption`). O `record_hash` de cada evento é copiável com um clique.

**InferencePanel** — para o `arkhe-ai-core`. Input de prompt, selecção de capability, preferência de routing, e output com `record_hash`. O painel mostra o custo estimado **antes** da execução (fail-closed visual).

---

## 2. Mobile — O Modo de Monitorização

### 2.1 O princípio que muda tudo

A distinção fundamental é documentada pela Designpixil:

> *"Desktop dashboard users are in task mode — they're actively working with data, taking actions, running reports. Mobile dashboard users are in monitoring mode — they're checking whether something needs attention, not working on it. The question a mobile dashboard user is trying to answer: 'Is everything OK, and is there anything that needs my attention right now?'"*

Aplicado ao Arkhe OS: **mobile não é desktop encolhido**. É uma superfície diferente, com um propósito diferente. O utilizador móvel quer saber: *"o sistema está VERIFIED?"*, não *"qual é o hash do Gate 2?"*.

### 2.2 Arquitectura de divulgação progressiva

O modelo de quatro níveis mapeia directamente para o Arkhe:

| Nível | Conteúdo | Tempo |
|:---|:---|:---|
| **1 — Primário** | Veredicto + status do anchor + última verificação | < 3 segundos |
| **2 — Secundário** | 3-4 métricas: gates OK, invariantes activos, eventos recentes | < 10 segundos |
| **3 — Detalhe** | Toque numa métrica → vista completa com gates, invariantes, WormGraph | < 30 segundos |
| **4 — Acção** | Botão para iniciar verificação ou navegar para desktop | 1 toque |

**Regra:** *"Everything else — secondary metrics, detailed charts, full data tables — is available through navigation, not on the primary view."*

### 2.3 Layout mobile

```
┌─────────────────────┐
│ ARKHE OS      [🔔]  │
├─────────────────────┤
│                     │
│   ✅ VERIFIED       │
│                     │
│   Anchor: did:arkhe │
│   Última: há 2 min  │
│                     │
├─────────────────────┤
│  Gates: 4/4         │
│  Invariantes: 10/10 │
│  Eventos: 1.247     │
├─────────────────────┤
│  [Verificar agora]  │
├─────────────────────┤
│  ── Recentes ──     │
│  ✓ arkhe.gguf       │
│     há 2 min        │
│  ⚠ qwen-1.5b        │
│     há 10 min       │
└─────────────────────┘
│  Início · Modelos · Registos · Config │
└─────────────────────┘
```

### 2.4 Toque e plataforma

Os guias são categóricos:

> *"Never set touch targets below 44×44pt on iOS or 48×48dp on Android."*

> *"Never use hover-dependent interactions on touch-primary interfaces."*

> *"Never apply iOS Human Interface Guidelines patterns on Android (and vice versa)."*

Para o Arkhe OS: navegação inferior (bottom tab bar) com 4-5 tabs, nunca hover states, targets de 48px mínimo. O modo Expert não existe em mobile — a complexidade não cabe.

### 2.5 O que NÃO mostrar em mobile

- Tabelas de 10+ colunas
- Gráficos de linha complexos
- Filtros avançados
- `record_hash` completo (só truncado, com opção de copiar)
- Detalhes de todos os gates simultaneamente

A regra: *"Desktop: 10 metrics; Mobile: Top 3-4."*

---

## 3. CLI — A Interface Canónica

### 3.1 O contexto determina o design

O primeiro passo é classificar o tipo de ferramenta:

| Tipo | Características | Abordagem |
|:---|:---|:---|
| **Interactive TUI** | Utilizador observa e escolhe | Design visual completo, animação OK |
| **Progress Reporter** | Longo, utilizador espera | Spinners, barras de progresso |
| **Output Generator** | Resultados são piped/parsed | Mínimo styling, machine-readable default |
| **Log Streamer** | Output contínuo, scannable | Prefixos scannable, cores por nível |
| **One-shot Utility** | Corre rápido, sai | Quase-zero styling, velocidade |

O `arkhe-ai` CLI é uma **one-shot utility** com subcomandos (`verify`, `infer`, `invariants`, `formats`). O design deve ser minimal: sem spinners desnecessários, output legível, exit codes claros.

### 3.2 Estrutura de comandos

O princípio REST-like do System.CommandLine aplica-se:

> *"Think of what the application expects on the command line as similar to what a REST API server expects in the URL. If a command has subcommands, the command should function as an area or grouping for subcommands, rather than specifying an action."*

Estrutura para o Arkhe:

```
arkhe-ai <área> <acção> [opções]

arkhe-ai verify <path>          # verificar artefacto
arkhe-ai infer <prompt>         # inferência verificável
arkhe-ai invariants             # listar invariantes
arkhe-ai formats                # listar formatos suportados
arkhe-ai config show            # mostrar configuração
arkhe-ai config set <key> <val> # definir configuração
```

### 3.3 Cores e símbolos

| Semântica | Cor | Símbolo | Exemplo |
|:---|:---|:---|:---|
| Sucesso | Verde | ✓ | `✓ Verificação concluída` |
| Erro | Vermelho | ✗ | `✗ Formato desconhecido` |
| Warning | Amarelo | ⚠ | `⚠ Bundle Sigstore ausente` |
| Info | Azul/Cyan | ℹ | `ℹ Usando cache de …` |
| Comando | Cyan | `$` | `$ arkhe-ai verify …` |

**Regra:** *"Respect NO_COLOR and piped output. Detect non-TTY output and disable colors."*

### 3.4 Output formatting

Para verificação, o output default deve ser **legível por humanos**; `--json` para machine-readable:

```bash
$ arkhe-ai verify model.safetensors
✓ Gate 0 · Sanitização       1.2 GB · 35 KV · 338 tensores
✓ Gate 1 · Hash              SHA-256: 3a4f5c8a9b7d6e3f…
⚠ Gate 2 · Assinatura        Stub (bundle ausente)
⚠ Gate 3 · Inclusão          Stub (sem prova Rekor)
────────────────────────────────────────────────
Status: PARTIAL
record_hash: 9822626ecb93d38a…
```

```bash
$ arkhe-ai verify model.safetensors --json
{
  "status": "PARTIAL",
  "artifact_digest": "3a4f5c8a9b7d6e3f…",
  "gates": [
    {"gate_id": 0, "name": "Sanitização", "status": "VERIFIED"},
    {"gate_id": 1, "name": "Hash", "status": "VERIFIED"},
    {"gate_id": 2, "name": "Assinatura", "status": "NONEXISTENT"},
    {"gate_id": 3, "name": "Inclusão", "status": "NONEXISTENT"}
  ],
  "record_hash": "9822626ecb93d38a…"
}
```

### 3.5 Progresso e spinners

Para operações longas (ex: `arkhe-ai verify` em artefactos grandes), usar barras de progresso determinadas:

```
[████████████░░░░░░░░] 60% | 720/1200 MB | 2.4 MB/s | ETA: 33s
```

Para operações indeterminadas (ex: chamada de inferência), usar spinner discreto:

```
⠋ A verificar assinatura…
```

**Regra:** *"When output is piped, use ASCII for Windows compatibility; match your tool's personality."*

### 3.6 Exit codes

O contrato de exit codes é parte da interface:

| Código | Significado |
|:---|:---|
| `0` | Sucesso (VERIFIED) |
| `1` | Falha de verificação (FAILED) |
| `2` | Erro de utilização (formato desconhecido, argumento inválido) |
| `3` | Erro de I/O |
| `4` | Trust anchor ausente (fail-closed) |

Isto permite scripting: `arkhe-ai verify model.safetensors && echo "OK" || echo "FALHOU"`.

### 3.7 Help text

Estrutura obrigatória:

```
USAGE
  arkhe-ai <command> [options]

COMMANDS
  verify        Verifica um artefacto (safetensors, GGUF, …)
  infer         Executa inferência verificável
  invariants    Lista os invariantes do sistema
  formats       Lista formatos suportados
  config        Gere a configuração

OPTIONS
  -h, --help    Mostra ajuda
  -v, --version Mostra versão
  --json        Output em JSON

EXAMPLES
  # Verificar um modelo
  arkhe-ai verify model.safetensors

  # Inferência com budget
  arkhe-ai --budget 10 infer "Olá, Arkhe"
```

---

## 4. Princípios transversais

### 4.1 Consistência de estado

O mesmo `ArkheStatus` que aparece no dashboard tem de aparecer na CLI, no mobile, e nos logs. Não pode haver tradução. O contrato é o `ArkheStatus` enum — seis variantes, sem ambiguidade.

### 4.2 Fail-closed visual

Qualquer operação que não correu tem de ser **visivelmente marcada como não-corrida**. O SafeLens é explícito: *"Missing simulation is explicit and cannot appear as a silent pass."*

No Arkhe OS: se o Gate 2 (assinatura) é um stub, a UI **não pode** mostrar "✓ Assinatura verificada" — tem de mostrar "⚠ Stub (não implementado)".

### 4.3 Auditabilidade

Cada `record_hash` apresentado na UI tem de ser copiável e verificável. O utilizador pode colar o hash num explorador de WormGraph e ver o evento completo.

### 4.4 Performance da UI

O dashboard não pode bloquear à espera de queries pesadas. O padrão é: **carregar skeleton, depois preencher**. Para o WormGraph (que pode ter milhares de eventos), paginação ou streaming.

---

## 5. Selo

| Afirmação | Status |
|:---|:---|
| Divulgação progressiva (veredicto → detalhe) é o padrão | ✅ VERIFIED — SafeLens, Mint Web3 |
| Taxonomia tri-state é suficiente para verificação | ✅ VERIFIED — SafeLens |
| Mobile é modo de monitorização, não task mode | ✅ VERIFIED — Designpixil |
| Touch targets ≥ 44px iOS / 48px Android | ✅ VERIFIED — touch-ui skill |
| CLI deve respeitar NO_COLOR | ✅ VERIFIED — cli-ux-patterns |
| Exit codes são parte da interface | ✅ VERIFIED — cli-ux-patterns |
| Fail-closed visual é obrigatório | ✅ VERIFIED — SafeLens |
| `record_hash` copiável em toda a UI | ⚠️ PARTIAL — spec, não implementado |
