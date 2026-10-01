# 07 — Falsificadores do Design UI/UX

O design de interface do Arkhe OS é auditável e verificável. Cada decisão de design possui um falsificador direto. Se qualquer falsificador for acionado, o design é considerado **inválido**.

## Tabela de Falsificadores

| ID | Regra / Enunciado | Falsificador (Condição de Falha) |
|:---|:---|:---|
| `INV-DESIGN-01` | Todo estado exibido deve pertencer estritamente ao enum de 6 valores canônicos (`Verified`, `Partial`, `Failed`, `Nonexistent`, `Pending`, `Blocked`). | Aparição de termos como "OK", "Success", "Error" ou "Good" em qualquer superfície. |
| `INV-DESIGN-02` | Zero gradientes com violeta dominantes (`#8b5cf6`, `#a855f7`, `#7c3aed`). | Presença de `#8b5cf6` ou tons similares como cor primária ou de fundo. |
| `INV-DESIGN-03` | Valor máximo de `backdrop-filter: blur(N)` é 8px. | Declaração CSS com `blur(N)` onde $N > 8\text{px}$. |
| `INV-DESIGN-04` | Raios de borda variam por hierarquia (painéis 8px, botões 4px, badges 2px). | Uniformização de `border-radius` entre 12px e 16px em todos os elementos. |
| `INV-DESIGN-05` | Emojis são permitidos apenas como símbolos semânticos de estado (`✓ ⚠ ✗ ◐ 🔒 ○`). | Presença de emojis decorativos em cabeçalhos, títulos ou botões. |
| `INV-DESIGN-06` | Cada tela descrita na especificação possui no máximo 150 palavras de texto explicativo. | Contagem de palavras da descrição de qualquer tela superior a 150 palavras. |
| `INV-DESIGN-07` | Cada componente no inventário possui no máximo 80 palavras de texto explicativo. | Contagem de palavras da descrição de qualquer componente superior a 80 palavras. |
| `INV-DESIGN-08` | Cada fluxo de interação possui no máximo 5 passos estritos. | Qualquer fluxo de interação apresentando 6 ou mais passos. |
| `INV-DESIGN-09` | A estimativa de custo deve ser exibida e validada **antes** da execução da inferência (`INV-AI-09`). | Permitir execução de inferência sem exibição e validação prévia de custo. |
| `INV-DESIGN-10` | Um gate ou verificação não executada deve obrigatoriamente aparecer como `Nonexistent`, jamais `Verified`. | Exibição de símbolo `✓` ou aprovação em etapas stub/não executadas. |

## Matriz de Validação
Qualquer auditor ou suite de testes automatizados pode validar estes critérios inspecionando os arquivos em `docs/ui-ux/` e garantindo conformidade absoluta com esta tabela.
