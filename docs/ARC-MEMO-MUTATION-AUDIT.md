# Auditoria de mutação direcionada: verificação de memo

Experimento local; não constitui CI, cobertura exaustiva de mutação nem prova de corretude.
Onze mutantes de primeira ordem selecionados foram executados contra os nove testes originais
de memo. Os códigos-fonte foram restaurados após cada mutante, com digests SHA-256 idênticos
antes e depois tanto para `memo_reconciliation.rs` quanto para `reconciliation.rs`.

## Observações iniciais

Oito execuções direcionadas falharam em uma asserção conforme esperado. Três testes selecionados
continuaram passando mesmo com sua mutação correspondente:

| Mutação | Resultado no teste selecionado | Suíte original completa de memo |
| --- | --- | --- |
| Contornar camada de memo bruto na verificação | Teste positivo de correspondência continuou passando | Teste existente de substituição de memo bruto detectou o contorno |
| Remover unicidade de índice de log | Teste de ABI malformado/quadro duplicado continuou passando | Sobreviveu |
| Remover limite de tamanho em bytes da evidência | Teste de perfil inválido/superdimensionado só de zeros continuou passando | Sobreviveu |

O primeiro resultado é esperado: a correspondência bem-sucedida em entradas válidas não precisa
detectar a remoção de um caminho de rejeição de ataque. Não se trata de um teste ausente na suíte,
pois o caso negativo existente detecta esse contorno. Testes positivos continuam úteis para
verificação de compatibilidade/regressão.

Os outros dois casos eram lacunas reais de cobertura. Duplicar um evento `BeforeMemo` também
viola a cardinalidade de quadros, de modo que outra verificação mascarou a remoção da guarda de
unicidade. Uma string de bytes superdimensionada composta apenas de zeros é JSON inválido, de modo
que a rejeição do parser mascarou a remoção da guarda de tamanho em bytes.

Outros mutantes selecionados cobriram derivação de prefixo de referência (uma regressão de
comportamento, não uma remoção de proteção), comparação de referência de fatura, vinculação de
transferência derivada, validação de hash de calldata, remetente do recibo, ID de rede, perfil de
evidência e altura finalizada reportada. Um teste com várias asserções demonstra apenas a detecção
do mutante escolhido, não a discriminação independente de cada guarda afirmada.

## Refinamento

Dois novos testes foram mantidos ao lado de todos os nove testes originais:

- `duplicate_index_on_unrecognized_event_is_rejected` adiciona um log do mesmo emissor
  com assinatura não reconhecida compartilhando um índice existente. As contagens de quadros
  permanecem inalteradas, isolando a unicidade de índice.
- `oversized_valid_rpc_json_is_rejected_by_size_bound` estende uma resposta RPC real válida
  com espaços em branco JSON válidos além do limite de tamanho. O parsing permanece válido,
  isolando a guarda de tamanho.

Ambos os testes falharam quando sua guarda específica foi removida e passaram no código-fonte
original. O contorno de memo bruto também foi reexecutado contra o teste negativo existente,
que falhou conforme esperado. Nenhuma alteração no verificador de produção foi necessária; apenas
a suíte de testes foi reforçada.

## Evidências retidas

> **Nota de escopo/arquivo:** os caminhos abaixo sob `output/` referem-se a artefatos locais efêmeros gerados durante o experimento e não versionados neste repositório; mantidos como referência em texto (`code span`) para rastreabilidade histórica sem links relativos quebrados.

- Onze execuções iniciais e hashes de código-fonte: `output/arc-memo-mutation/7250c818157a4533ac5f380301d36d09/summary.json`.
- Sobrevivente de teste positivo capturado pela suíte completa: `output/arc-memo-mutation/7250c818157a4533ac5f380301d36d09/bypass-memo-layer-on-positive-test-whole-memo-suite.log`.
- Resultados direcionados refinados e hashes de código-fonte: `output/arc-memo-mutation/0299c77b084942e58c02570c2c2601d5/summary.json`.
- Falha na mutação de unicidade: `output/arc-memo-mutation/0299c77b084942e58c02570c2c2601d5/skip-log-index-uniqueness.log`.
- Falha na mutação de limite de tamanho: `output/arc-memo-mutation/0299c77b084942e58c02570c2c2601d5/skip-evidence-size-bound.log`.
- Suíte de memo restaurada: `output/arc-memo-mutation/0299c77b084942e58c02570c2c2601d5/restored.log`.
- Suíte completa do crate após refinamento: `output/arc-memo-mutation/0299c77b084942e58c02570c2c2601d5/full-suite.log`.

O executor é `output/arc-memo-mutation/run.py`. Ele classifica falhas de compilação ou
testes selecionados ausentes como inconclusivos, não como mutantes abatidos, e repete toda a
suíte de memo para sobreviventes direcionados. Não o execute concorrentemente com edições de
código-fonte ou builds: ele altera temporariamente os códigos-fonte ativos e restaura os bytes
exatos salvos.

Esta campanha não testa mutações combinadas, independência universal entre camadas,
todos os ramos do decodificador, autenticação externa de origem, armazenamento durável ou
ancoragem. Ela fornece evidência finita e reproduzível para os casos selecionados de guarda e regressão.
