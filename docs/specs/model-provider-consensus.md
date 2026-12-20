# ModelProvider Unificado e Roteador de Consenso

Estado: contrato canônico de interface (`arkhe-cognition-sdk`) para unificar provedores de modelo e rotear propostas multi-família para `arkhe_core::review::ReviewDecision` sem I/O de rede, sem chaves e sem autoridade de execução.

## 1. Campos comparáveis do consenso

Famílias distintas de modelos (ex.: Ollama/Llama, Anthropic/Claude, Gemini, OpenAI) serializam JSON, ordenação de chaves e prosa explicativa de forma diferente. Comparar `parsed_json` bruto ou texto livre gera falso `Disagreement`.

A igualdade de proposta para consenso considera **exclusivamente** os campos estruturados e normalizados de `ComparableProposal`:

| Campo | Tipo | Regra de normalização e igualdade |
|---|---|---|
| `proposal_digest` | `Digest32` | Igualdade exata de bytes (digest canônico da proposta alvo). |
| `supports_proposal` | `bool` | Igualdade booleana exata (apoia ou rejeita a proposta). |
| `action_class` | `String` | Igualdade após `trim()` e conversão para ASCII minúsculo (ex.: `"triage:low"`, `"ncm:level:1"`). |

Campos **explicitamente excluídos** da igualdade de consenso:
- `output_payload` / `parsed_json` bruto e qualquer texto explicativo ou justificativa livre;
- `confidence_bps` (avaliada apenas contra o limiar mínimo da política, nunca por igualdade exata entre modelos);
- latência, contagem de tokens, `execution_id` e metadados de transporte.

## 2. Política de `RemoteSnapshot`, `FinishReason` e diversidade de `model_family`

### Fixação de pesos (`WeightPin`) e `RemoteSnapshot`
- `WeightPin::LocalDigest(Digest32)`: pesos locais fixados por digest criptográfico verificado.
- `WeightPin::RemoteSnapshot { provider, model_id, snapshot_id }`: inferência remota via API sem atestação local de pesos.
- Toda proposta com `WeightPin::RemoteSnapshot` (ou com o sinalizador `unattested_remote_inference = true`) é tratada como `unattested_remote_inference`.
- **Bloqueio de `AutoAccept`:** quando a ação for protegida (`protected_action = true`) ou a política exigir digest local (`require_local_digest = true`), a presença de qualquer proposta com `RemoteSnapshot` / `unattested_remote_inference` bloqueia `AutoAccept` e rebaixa a decisão de forma *fail-closed* para `ReviewRequired` (`ReviewReason::UncalibratedPolicy`).

### Diversidade obrigatória de `model_family` (anti-*echo chamber*)
- O identificador `model_family` é normalizado com `trim()` e ASCII minúsculo; valores vazios falham fechados (`ReviewRequired`).
- Múltiplas propostas originadas da mesma `model_family` contam como **no máximo 1 voto efetivo** para o quórum de consenso.
- Se propostas da mesma `model_family` divergirem nos campos comparáveis, o roteador registra `ReviewReason::Disagreement` e retorna `ReviewRequired`.
- O quórum exige `distinct_families >= min_distinct_families` (padrão `>= 2`). Se o número de famílias distintas for insuficiente, o roteador retorna `ReviewRequired` (`ReviewReason::UncalibratedPolicy`).

### Fechamento de `FinishReason`
- `FinishReason` é um enum fechado: `Stop | Length | Filtered | Other` (sem comparação de `String` crua como `"stop"` que diverge entre provedores como Anthropic e Gemini).
- Qualquer proposta com `finish_reason != FinishReason::Stop` (truncamento `Length`, filtragem `Filtered` ou `Other`) bloqueia `AutoAccept` e rebaixa a decisão para `ReviewRequired` (`ReviewReason::Ambiguity`).

## 3. Fronteira selada

O roteador de consenso (`ConsensusReviewRouter`) é uma função pura, síncrona e determinística sobre `&[ModelProposal] -> arkhe_core::review::ReviewDecision`, com as seguintes invariantes de fronteira:

- `holds_keys = false`: não detém, lê ou manipula chaves de assinatura.
- `writes_evidence = false`: não grava em WormGraph, banco de dados ou fila de revisão.
- `releases_effect = false`: não executa efeitos externos e não substitui `ContainmentGate`.
- **Zero LLM na função de decisão:** nenhuma chamada a modelo, rede ou relógio ocorre durante a agregação de consenso. A decisão emitida é apenas um insumo roteado que continua sujeito à verificação independente de `ContainmentGate::authorize_routed_admitted`.
