# Vetores golden do núcleo v1

A partir da raiz do workspace, execute:

```powershell
cargo run --offline -p arkhe-core --example golden-vectors-v1 | Set-Content -Encoding utf8 golden-vectors-v1.json
cargo test --offline -p arkhe-core --test golden_vectors
python scripts/generate_core_conformance_vectors.py --check
cargo test --offline -p arkhe-core --example golden-vectors-v1
```

O exportador calcula CBOR canônico e digests de objeto separados por domínio com
`arkhe-core`. Antes de emitir qualquer JSON, compara cada resultado contra as
fixtures Python independentes em `tests/golden_vectors.json` e
`tests/classification_vectors.json`, além de `tests/core_conformance_vectors.json`.
Este último arquivo é reproduzível com `scripts/generate_core_conformance_vectors.py`.
Componentes desconhecidos, IDs duplicados e
divergências de referência abortam a exportação. As fixtures independentes não são atualizadas.
A saída é determinística e não contém carimbo de tempo de geração.

Escopo: `WorkIntent`, `WorkerExecutionRecord` (incluindo classificação opcional e
10.000 referências de evidência) e o `MatchSummary` v1 proposto para o Unity. Cada linha
possui `expected: ACCEPT|REJECT` e `status: READY` após validação bem-sucedida.
Rejeições possuem um `rejection_reason` descritivo e nenhum `expected_output`.
O exportador verifica rejeições via desserialização tipada e, para `MatchSummary`,
validação explícita de limites de versão/sobrevivência antes da codificação. Ele não usa
pânico do codificador CBOR genérico como resultado de rejeição.

`WorkIntent` e `WER` agora rejeitam campos JSON desconhecidos no nível superior. A análise JSON de WER
rejeita confiança fora de `0..10000` (`null`/ausente permanecem aceitos). Código Rust
que constrói WER diretamente ainda precisa impor o intervalo semântico por si mesmo; esta
mudança valida a desserialização, não toda construção possível em memória.

`MatchSummary` espelha os campos em `MatchSubmissionGate.cs` do Unity, com nomes JSON
`snake_case` e todos os cinco compromissos de 32 bytes codificados como byte strings CBOR. Domínio:
`AKG:MATCH_SUMMARY:v1\0`. Isso define uma referência proposta de codificação do núcleo; não
implementa `ICanonicalMatchCodec` do Unity nem alinha o resumo separado de replay do backend.
Os campos do resumo têm tamanho fixo; nenhum campo `events` ou resumo de payload grande
é introduzido. `WER-large-refs-10k` fornece em vez disso a referência de estresse de array.
Nenhum marshaling C#↔WASM ou execução em heap é estabelecido por essas verificações Rust/Python.

Esses vetores verificam compatibilidade de serialização e digest para entradas
concretas. Eles não estabelecem identidade de executor, autorização, aplicação de política
em runtime nem execução correta. Esta exportação do núcleo não reivindica conformidade com
o esquema separado de vetores MMR, que exige uma referência de perfil MMR.
