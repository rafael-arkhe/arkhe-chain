# Auditoria direcionada de mutação: verificação de memo

Experimento local, não CI, cobertura exaustiva de mutação ou prova de correção.
Onze mutantes de primeira ordem selecionados foram executados contra os nove testes originais de memo.
Os códigos-fonte foram restaurados após cada mutante, com digests SHA-256 correspondentes antes/depois
tanto para `memo_reconciliation.rs` quanto para `reconciliation.rs`.

## Observações iniciais

Oito execuções direcionadas falharam em uma asserção conforme esperado. Três testes selecionados
continuaram passando com sua mutação correspondente:

| Mutação | Resultado no teste selecionado | Toda a suíte original de memo |
| --- | --- | --- |
| Ignorar camada de memo bruto em `verify` | Teste positivo de correspondência continuou passando | Teste existente de substituição de memo bruto detectou o bypass |
| Remover unicidade de índice de log | Teste de ABI malformada/frame duplicado continuou passando | Sobreviveu |
| Remover limite de tamanho em bytes da evidência | Teste de perfil inválido/tamanho excessivo todo-zero continuou passando | Sobreviveu |

O primeiro resultado é esperado: correspondência bem-sucedida em entradas válidas não precisa
detectar a remoção de um caminho de rejeição de ataque. Isso não é um teste ausente na suíte,
pois o caso negativo existente detecta esse bypass. Testes positivos continuam úteis
para verificação de compatibilidade/regressão.

Os outros dois eram lacunas reais de cobertura. Duplicar um evento `BeforeMemo` também
viola a cardinalidade de frames, de modo que outra verificação mascarou a guarda de unicidade removida.
Uma string de bytes toda-zero acima do limite é JSON inválido, de modo que a rejeição do parser
mascarou a guarda de tamanho em bytes removida.

Outros mutantes selecionados cobriram derivação de prefixo de referência (uma regressão de comportamento,
não uma remoção de proteção), comparação de referência de fatura, vínculo de transferência derivada,
validação de hash de calldata, remetente do recibo, ID de rede, perfil de evidência e altura finalizada reportada.
Um teste contendo várias asserções demonstra apenas a detecção do mutante escolhido, não discriminação independente de cada guarda verificada.

## Refinamento

Dois novos testes foram mantidos ao lado de todos os nove testes originais:

- `duplicate_index_on_unrecognized_event_is_rejected` adiciona um log do mesmo emissor
  com uma assinatura não reconhecida compartilhando um índice existente. As contagens de frames permanecem
  inalteradas, isolando a unicidade de índice.
- `oversized_valid_rpc_json_is_rejected_by_size_bound` estende uma resposta RPC real válida
  com espaços em branco JSON legais além do limite de tamanho. O parsing permanece válido,
  isolando a guarda de tamanho.

Ambos os testes falharam quando sua guarda específica foi removida e passaram no código-fonte original.
O bypass de memo bruto também foi reexecutado contra o teste negativo existente, que falhou como esperado.
Nenhuma alteração no verificador de produção foi necessária; apenas a suíte de testes foi fortalecida.

## Evidências retidas

- [Onze execuções iniciais e hashes de código-fonte](../output/arc-memo-mutation/7250c818157a4533ac5f380301d36d09/summary.json).
- [Sobrevivente de teste positivo capturado pela suíte completa](../output/arc-memo-mutation/7250c818157a4533ac5f380301d36d09/bypass-memo-layer-on-positive-test-whole-memo-suite.log).
- [Resultados direcionados refinados e hashes de código-fonte](../output/arc-memo-mutation/0299c77b084942e58c02570c2c2601d5/summary.json).
- [Falha da mutação de unicidade](../output/arc-memo-mutation/0299c77b084942e58c02570c2c2601d5/skip-log-index-uniqueness.log).
- [Falha da mutação de limite de tamanho](../output/arc-memo-mutation/0299c77b084942e58c02570c2c2601d5/skip-evidence-size-bound.log).
- [Suíte de memo restaurada](../output/arc-memo-mutation/0299c77b084942e58c02570c2c2601d5/restored.log).
- [Suíte completa do crate após refinamento](../output/arc-memo-mutation/0299c77b084942e58c02570c2c2601d5/full-suite.log).

O executor é `output/arc-memo-mutation/run.py`. Ele classifica falhas de compilação ou
testes selecionados ausentes como inconclusivos, não mutantes mortos, e repete toda a
suíte de memo para sobreviventes direcionados. Não o execute concorrentemente com edições de código
ou builds: ele altera temporariamente fontes ativos e restaura os bytes exatos salvos.

Esta campanha não testa mutações combinadas, independência universal de camadas,
todo ramo de decodificador, autenticação externa de fontes, armazenamento durável ou ancoragem.
Ela fornece evidência finita e reproduzível para os casos selecionados de guarda/regressão.
