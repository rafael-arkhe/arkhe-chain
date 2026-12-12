# 02 — Inventário de Componentes Essenciais

## 1. `<StatusBadge>`
**Propósito:** Exibe um estado do `ArkheStatus` de forma padronizada, associando cor e símbolo semântico.

| Prop | Tipo | Obrigatório | Padrão | Descrição |
|:---|:---|:---|:---|:---|
| `status` | `ArkheStatus` | Sim | — | Estado do enum canônico |
| `showLabel` | `boolean` | Não | `true` | Exibe o texto traduzido do estado |
| `size` | `'sm' \| 'md'` | Não | `'md'` | Tamanho do badge |

**Estados:** `Verified`, `Partial`, `Failed`, `Nonexistent`, `Pending`, `Blocked`. Cor e ícone derivam exclusivamente do estado.

**Exemplo:**
```tsx
<StatusBadge status="Verified" showLabel={true} size="md" />
```

---

## 2. `<GateRow>`
**Propósito:** Apresenta uma linha de verificação do pipeline com nome, detalhes, hash e estado atual.

| Prop | Tipo | Obrigatório | Padrão | Descrição |
|:---|:---|:---|:---|:---|
| `gateId` | `number` | Sim | — | Índice do gate (0 a 3) |
| `name` | `string` | Sim | — | Nome da etapa de verificação |
| `detail` | `string` | Sim | — | Métrica ou detalhe técnico |
| `recordHash` | `string` | Sim | — | Hash de registro truncado |
| `status` | `ArkheStatus` | Sim | — | Resultado da etapa |

**Estados:** Renderiza o status da etapa com indicativo visual e ação de expansão forense ao clicar.

**Exemplo:**
```tsx
<GateRow gateId={1} name="Hash SHA-256" detail="1.2 GB" recordHash="3a4f5c8a..." status="Verified" />
```

---

## 3. `<InvariantCell>`
**Propósito:** Exibe o status de execução contínua de uma regra invariante do sistema e seu falsificador.

| Prop | Tipo | Obrigatório | Padrão | Descrição |
|:---|:---|:---|:---|:---|
| `id` | `string` | Sim | — | Identificador (ex: `INV-AI-08`) |
| `statement` | `string` | Sim | — | Enunciado da regra |
| `falsifier` | `string` | Sim | — | Condição de falsificação |
| `status` | `ArkheStatus` | Sim | — | Estado atual da verificação |

**Estados:** Destaque em verde para `Verified` e vermelho para `Failed` ou `Blocked`.

**Exemplo:**
```tsx
<InvariantCell id="INV-AI-08" statement="Sem trust anchor bloqueia" falsifier="Inferir sem anchor" status="Verified" />
```

---

## 4. `<WormEvent>`
**Propósito:** Representa um evento individual append-only gravado no WormGraph.

| Prop | Tipo | Obrigatório | Padrão | Descrição |
|:---|:---|:---|:---|:---|
| `kind` | `string` | Sim | — | Tipo do evento gravado |
| `timestamp` | `string` | Sim | — | Data/hora ISO no fuso UTC |
| `cid` | `string` | Sim | — | Identificador de conteúdo |
| `payloadPreview` | `string` | Sim | — | Resumo dos dados |
| `onExpand` | `() => void` | Não | — | Callback para auditoria forense |

**Estados:** Padrão colapsado de linha única; expande para prova de inclusão.

**Exemplo:**
```tsx
<WormEvent kind="VerifyOk" timestamp="2025-02-28T14:22:00Z" cid="bafkr4i..." payloadPreview="Artefato verificado" />
```

---

## 5. `<CostPreview>`
**Propósito:** Exibe estimativa de custo de inferência e compara com o orçamento antes da execução.

| Prop | Tipo | Obrigatório | Padrão | Descrição |
|:---|:---|:---|:---|:---|
| `cost` | `number` | Sim | — | Custo estimado em créditos |
| `budget` | `number` | Sim | — | Orçamento disponível |
| `exceeds` | `boolean` | Sim | — | Flag de estouro de limite |

**Estados:** Exibe texto em vermelho se `exceeds == true`, indicando bloqueio preventivo (`INV-AI-09`).

**Exemplo:**
```tsx
<CostPreview cost={12.50} budget={10.00} exceeds={true} />
```

---

## 6. `<PromptField>`
**Propósito:** Campo de entrada para prompts com contagem dinâmica e estimativa de tokens.

| Prop | Tipo | Obrigatório | Padrão | Descrição |
|:---|:---|:---|:---|:---|
| `value` | `string` | Sim | — | Conteúdo textual do prompt |
| `onChange` | `(val: string) => void` | Sim | — | Callback de alteração |
| `maxTokens` | `number` | Sim | — | Limite máximo de tokens |
| `estimate` | `number` | Sim | — | Estimativa atual de tokens |

**Estados:** Alerta visual na borda caso a estimativa se aproxime do limite estipulado.

**Exemplo:**
```tsx
<PromptField value={prompt} onChange={setPrompt} maxTokens={4096} estimate={128} />
```

---

## 7. `<HashChip>`
**Propósito:** Apresenta hash criptográfico truncado em fonte monoespaçada com botão de cópia rápida.

| Prop | Tipo | Obrigatório | Padrão | Descrição |
|:---|:---|:---|:---|:---|
| `hash` | `string` | Sim | — | Digest criptográfico completo |
| `algorithm` | `string` | Não | `'BLAKE3'` | Algoritmo de hash utilizado |
| `copyable` | `boolean` | Não | `true` | Ativa cópia para transferência |

**Estados:** Nível colapsado truncado; exibe feedback de "Copiado" por 800ms ao clicar.

**Exemplo:**
```tsx
<HashChip hash="9822626ecb93d38a7c8a9b7d4a8b2c1f" algorithm="BLAKE3" />
```

---

## 8. `<ScopeIndicator>`
**Propósito:** Indica visualmente o escopo de execução ativo (`Worker` ou `Attempt`) e seu estado.

| Prop | Tipo | Obrigatório | Padrão | Descrição |
|:---|:---|:---|:---|:---|
| `scope` | `'Worker' \| 'Attempt'` | Sim | — | Nível de isolamento do escopo |
| `attempts` | `number` | Sim | — | Contagem de tentativas |
| `frozen` | `boolean` | Sim | — | Estado de congelamento do escopo |

**Estados:** Ícone de cadeado e indicador `Blocked` caso `frozen == true`.

**Exemplo:**
```tsx
<ScopeIndicator scope="Worker" attempts={1} frozen={false} />
```

---

## 9. `<AnchorStatus>`
**Propósito:** Informa a presença, validade e identificador DID da trust anchor configurada no sistema.

| Prop | Tipo | Obrigatório | Padrão | Descrição |
|:---|:---|:---|:---|:---|
| `did` | `string` | Sim | — | Identificador da anchor (`arkhe:...`) |
| `present` | `boolean` | Sim | — | Estado de presença da anchor |

**Estados:** Se `present == false`, exibe o estado `Blocked` e oculta a capacidade de inferência.

**Exemplo:**
```tsx
<AnchorStatus did="arkhe:anchor:v1:pubkey123" present={true} />
```

---

## 10. `<ExitCodeHint>`
**Propósito:** Exibe no CLI o código de saída numérico esperado antes da execução de um comando.

| Prop | Tipo | Obrigatório | Padrão | Descrição |
|:---|:---|:---|:---|:---|
| `command` | `string` | Sim | — | Nome do comando executado |
| `expectedExitCode` | `number` | Sim | — | Código retornado (0 a 4) |

**Estados:** Formatação monoespaçada com cor correspondente ao status da operação.

**Exemplo:**
```tsx
<ExitCodeHint command="arkhe verify" expectedExitCode={0} />
```
