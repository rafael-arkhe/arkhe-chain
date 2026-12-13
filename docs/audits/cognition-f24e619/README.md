# Evidência do piloto de inferência local — f24e619

Commit de origem: `f24e619dc566ab7790d9df5dcc1b4d78bb1ae95a`.
Árvore de origem: `6a9f30fb0bf73873f0bf69c3e8e5f724f4ec4918`.
PR de origem: https://github.com/rafael-arkhe/arkhe-chain/pull/11

## Resultados observados

- 37 testes Python de controle passaram no código-fonte final exato, incluindo seis novos testes do piloto.
- Qwen3-0.6B Q8_0 servido pelo `llama.cpp` oficial `b12282` em CPU local.
- 18 requisições reais de inferência concluídas, com zero erros de transporte.
- Condição de regra explícita: 0/6 acertos exatos.
- Indução apenas por exemplos: 0/6 acertos exatos.
- Transferência de redação: 0/6 acertos exatos.
- Código-fonte, pesos e binário do servidor inalterados antes/depois do piloto.
- O servidor foi encerrado após a avaliação. Não é um serviço implantado.

Um código de saída zero do piloto significa conclusão operacional e aprovação das verificações de identidade.
Não significa sucesso cognitivo. A pontuação exata exige uma resposta contendo apenas um número inteiro
e motivo de término `stop`. Há tanto erros de raciocínio quanto violações de formato de saída.
Nenhum reparo posterior de resposta ou alteração de pontuação foi aplicado.
Exemplo: para `y=2*x+1`, `x=5`, esperado `11`, a resposta na condição de regra explícita foi `5`.
Para os exemplos `1->3`, `2->5`, `3->7`, o modelo inferiu `x+2` e respondeu `7` para `5`.

Esta é uma única família de tarefas afins com seis itens por condição. Ela não pode estabelecer
generalidade ampla, aprendizado persistente, retenção, atualização de pesos ou ganho cognitivo
devido à Arkhe. O modelo externo não é uma inteligência treinada pela Arkhe.
O piloto não invoca o livro-razão de auditoria delegada nem sela um recibo de inferência.

## Tentativas retidas sem seleção

`cognitive-pilot-5628c76`: código-fonte inicial
`5628c76877e1a99b7d541600b59cab6e486d7fd1`, 18 erros de conexão recusada (`connection-refused`).
Servidor e cliente executaram em sessões de execução isoladas separadas.

`cognitive-pilot-5628c76-live`: mesmo código-fonte inicial, servidor/cliente colocalizados,
18 requisições concluídas, zero erros de transporte, 0/6 acertos exatos por condição.

`cognitive-evidence-f24e619`: código-fonte final baseado diretamente na `main` atual,
excluindo alterações de recuperação não relacionadas do PR. Prompts, tarefas, modelo,
limites de geração e pontuação idênticos. 18 requisições concluídas, zero erros de transporte,
0/6 acertos exatos por condição. Nenhum ajuste de protocolo após os resultados.

## Como auditar este código

Leia o documento de origem `docs/cognitive-pilot.md` para invariantes e limites.
O `backend.json` final registra invocação, revisão oficial do modelo, hash do arquivo compactado,
hashes dos arquivos binários/runtime, commit de origem e códigos de saída. `tests.log` é a execução bruta
de 37 testes. `server.log` é a saída final do servidor. O diretório final `pilot/`
contém manifesto, eventos brutos de início/término, requisições, rótulos esperados,
respostas, erros, latências e pontuações. Fixtures de testes unitários são explicitamente
sintéticos e permanecem separados dos registros reais de inferência.

Recalcule cada pontuação: `finish_reason == "stop"` e
`answer.strip() == expected`. Exija 18 inícios únicos e términos correspondentes.
Recalcule os hashes de arquivos do resumo. Verifique se toda flag de identidade do resumo é verdadeira.
`SHA256SUMS.json` cobre os bytes originais dos artefatos. Confie em seus valores apenas através
do commit de evidência publicado ou outra cópia confiável. Este é um registro gerado no host,
não atestação remota nem certificado assinado de forma independente.

Os seis novos controles cognitivos foram executados localmente no código-fonte exato. O workflow existente
do GitHub não descobre esses seis novos testes, e o CI não deve ser representado como avaliação de modelo ao vivo.
Nenhuma nova lógica Rust é introduzida aqui.
