# 06 — Fluxos de Interação Principais

Cada fluxo possui no máximo 5 passos estritos para garantir objetividade e clareza.

---

## Fluxo 1 — Verificação de Artefato

**Propósito:** Submeter e validar um artefato através do pipeline de 4 gates.

```
[1. Selecionar Artefato] ──> [2. Executar 4 Gates] ──> [3. Gerar Digest & Proof] ──> [4. Gravar no WormGraph] ──> [5. Exibir Veredicto]
```

1. **Seleção:** Operador seleciona o arquivo ou executa `arkhe verify <path>`.
2. **Execução:** O sistema executa em sequência os Gates 0 (Sanitização), 1 (Hash), 2 (Assinatura) e 3 (Inclusão).
3. **Geração:** É calculado o `record_hash` da verificação.
4. **Registro:** O resultado é gravado em evento append-only no WormGraph.
5. **Veredicto:** A UI exibe o estado final (`Verified`, `Partial` ou `Failed`).

---

## Fluxo 2 — Inferência Verificável

**Propósito:** Processar prompt de IA com validação prévia de orçamento e trust anchor.

```
[1. Digitar Prompt] ──> [2. Verificar Anchor & Budget] ──> [3. Bloquear se Exceder] ──> [4. Processar Modelo] ──> [5. Retornar com Record Hash]
```

1. **Entrada:** Usuário digita o prompt no Web ou CLI.
2. **Checagem:** Sistema valida a presença da trust anchor (`INV-AI-08`) e calcula estimativa de custo.
3. **Validação:** Se custo > orçamento disponível, a execução é bloqueada em `Blocked` (`INV-AI-09`).
4. **Execução:** Se aprovado, a inferência é executada pelo modelo verificado (`INV-AI-10`).
5. **Resultado:** Resposta é entregue com seu `record_hash` criptográfico.

---

## Fluxo 3 — Auditoria Forense no WormGraph

**Propósito:** Investigar um evento ou falha de verificação no ledger.

```
[1. Acessar WormGraph] ──> [2. Filtrar por CID/Tipo] ──> [3. Expandir Detalhes] ──> [4. Validar Prova Merkle] ──> [5. Exportar Prova]
```

1. **Acesso:** Auditor navega até o WormGraph Explorer na Web Dashboard.
2. **Filtro:** Aplica filtro por tipo de evento (`VerifyFail`, `VerifyOk`) ou busca por CID.
3. **Expansão:** Clica no evento para revelar o nível de divulgação forense (2 cliques).
4. **Validação:** Revisa a prova de inclusão e os hashes dos blocos.
5. **Exportação:** Exporta a prova criptográfica para validação externa.

---

## Fluxo 4 — Resposta a Alerta de Falha

**Propósito:** Identificar e tratar falha de verificação via monitoramento móvel.

```
[1. Receber Notificação] ──> [2. Abrir Alertas] ──> [3. Inspecionar Causa] ──> [4. Isolar Artefato] ──> [5. Disparar Re-inspeção]
```

1. **Notificação:** Operador recebe alerta visual/push no Mobile Monitor.
2. **Abertura:** Acessa a tela M3 (Alertas Críticos).
3. **Inspeção:** Examina o motivo da falha (ex: `hash_mismatch` no Gate 1).
4. **Isolamento:** Marca o artefato como isolado para impedir tráfego.
5. **Ação:** Dispara re-inspeção ou notifica a equipe via botão de ação rápida.

---

## Fluxo 5 — Votação e Quórum de Governança

**Propósito:** Aprovar alteração crítica de política no sistema por quórum 4/7.

```
[1. Criar Proposta] ──> [2. Coletar Assinaturas] ──> [3. Validar Quórum 4/7] ──> [4. Aplicar Política] ──> [5. Registrar no WormGraph]
```

1. **Proposta:** Operador submete proposta de alteração na tela S7.
2. **Coleta:** Membros autorizados assinam digitalmente a proposta.
3. **Quórum:** O sistema contabiliza as assinaturas até atingir o quórum de 4/7.
4. **Aplicação:** A nova política entra em vigor no Arkhe OS.
5. **Registro:** A decisão e suas assinaturas são gravadas imutavelmente no WormGraph.
