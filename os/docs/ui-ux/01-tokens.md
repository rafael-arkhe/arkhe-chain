# 01 — Tokens Visuais e Regras de Estilização

## 1. Paleta de Cores (12 Cores Fixas)

| Categoria | Token CSS | Valor Hex | Aplicação |
|:---|:---|:---|:---|
| Fundo | `--arkhe-bg` | `#0a0a1a` | Fundo principal da aplicação |
| Fundo | `--arkhe-surface` | `#0d1117` | Painéis, cards e superfícies |
| Bordas | `--arkhe-border` | `#1c2128` | Divisores e bordas padrão |
| Bordas | `--arkhe-border-hi` | `#30363d` | Bordas com foco ou destaque |
| Texto | `--arkhe-fg` | `#e6edf3` | Texto principal e títulos |
| Texto | `--arkhe-muted` | `#8b949e` | Texto secundário e descrições |
| Texto | `--arkhe-dim` | `#484f58` | Rótulos pequenos, timestamps e placeholders |
| Semântica | `--arkhe-verified` | `#3fb950` | Estado `Verified` (Verificado) |
| Semântica | `--arkhe-partial` | `#d29922` | Estado `Partial` (Parcial) |
| Semântica | `--arkhe-failed` | `#f85149` | Estado `Failed` (Falhou) |
| Semântica | `--arkhe-pending` | `#58a6ff` | Estado `Pending` (Em curso) |
| Acento | `--arkhe-accent` | `#79c0ff` | Hashes, CIDs, links e destaques interativos |

### Regra de Ouro Semântica
Cor nunca é utilizada isoladamente. Cada estado semântico possui obrigatoriamente um símbolo associado:
- `Verified`: Verde (`#3fb950`) + Símbolo `✓`
- `Partial`: Amarelo (`#d29922`) + Símbolo `⚠`
- `Failed`: Vermelho (`#f85149`) + Símbolo `✗`
- `Nonexistent`: Cinza (`#484f58`) + Símbolo `○`
- `Pending`: Azul (`#58a6ff`) + Símbolo `◐`
- `Blocked`: Roxo/Acento (`#8a63d2`) + Símbolo `🔒`

## 2. Tipografia

### UI General (Inter)
- **Pesos:** 400 (Regular), 500 (Medium), 600 (Semi-Bold).
- **Escala de Tamanhos:** 11px (labels), 12px (secundário), 14px (corpo), 16px (subtítulos), 24px (títulos/veredicto).

### Dados e Criptografia (JetBrains Mono)
- **Pesos:** 400 (Regular), 500 (Medium).
- **Escala de Tamanhos:** 10px (timestamps), 11px (tabelas de dados), 12px (hashes/CIDs), 14px (terminal/CLI).
- **Obrigatório:** `font-variant-numeric: tabular-nums` para alinhamento vertical de hashes.

## 3. Espaçamento

Escala estrita de 4px (valores intermediários são proibidos):
`4px`, `8px`, `12px`, `16px`, `24px`, `32px`, `48px`.

## 4. Hierarquia de Geometria (Bordas e Sombras)

- **Painéis e Cards:** `border-radius: 8px`.
- **Botões e Inputs:** `border-radius: 4px`.
- **Badges e Chips:** `border-radius: 2px`.
- **Blur Máximo:** `backdrop-filter: blur(N)` com $N \le 8\text{px}$.
- **Sombras:** Blur máximo de `16px` (`box-shadow: 0 4px 16px rgba(0,0,0,0.4)`). Proibidas sombras decorativas dispersas.

## 5. Motion e Animações

- **Feedback Imediato (Hover, Foco):** 80ms.
- **Transição de Estado Semântico:** 150ms.
- **Abertura/Expansão de Painel:** 200ms.
- **Limite:** Nenhuma animação ou transição pode exceder 200ms.

## 6. Proibições Visuais
- Proibido gradiente com violeta dominantes (`#8b5cf6`, `#a855f7`, `#7c3aed`).
- Proibido uso de emojis em cabeçalhos de seção (emojis permitidos apenas como símbolos de estado `✓ ⚠ ✗ ◐ 🔒 ○`).
