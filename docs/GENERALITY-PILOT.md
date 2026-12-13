# Piloto de generalidade: harness contábil e broker delimitado de fixtures

Atualização 2026-10-26: [envelope local assinado WER/MMR e provedor GGUF estrito opt-in](EVIDENCE-ENVELOPE.md).
A CLI ao vivo de B agora recusa o Ollama em modo estrito e exige explicitamente
`--allow-observed-total` para esse provedor. Execuções históricas não assinadas e seu
escopo `POSTCHECK_ONLY` abaixo são preservados; nenhum registro anterior é promovido.

Implementado em 2026-10-26. Contabilidade, agendamento, um broker de ferramentas com adaptador confiável
e um executor scriptado de fixtures estão disponíveis. Esta não é uma campanha implementada
de agentes de três braços. Nenhum piloto de capacidade foi executado.

## Execução

Apenas biblioteca padrão do Python. Comandos a partir da raiz do repositório:

```powershell
python -m unittest discover -s scripts/tests -p test_generality_pilot.py -v
python scripts/generality_pilot.py --tasks tasks.json --output schedule.json
python scripts/generality_pilot.py --tasks tasks.json --records records.json --schedule schedule.json --output report.json
python -m unittest discover -s scripts/tests -p test_tool_broker.py -v
```

A criação de saída é exclusiva: relatórios existentes não podem ser sobrescritos. A entrada de tarefas
é um array JSON de objetos com `id` único e um `axis`. Ela não deve conter
respostas quando usada para agendar execuções. Os registros são entrada confiável de observador/avaliador,
não alegações aceitas diretamente do candidato:

```json
{
  "task_id": "task-001",
  "arm": "A",
  "attempt": 1,
  "status": "FAILURE",
  "reason": "timeout",
  "tokens": 120,
  "tool_calls": 2,
  "wall_seconds": 30
}
```

Ao validar contra uma agenda, cada registro deve adicionalmente carregar seu
`schedule_index` baseado em zero. Todos os registros primários devem aparecer na ordem agendada;
uma nova tentativa por falha externa segue imediatamente seu primário. O relatório retém
o digest da agenda e a seed. Isso valida a ordem dos registros fornecidos, não a cronologia
real de execução contra um observador malicioso. Entradas legadas sem agenda
permanecem suportadas e reportam explicitamente `schedule_validation=NOT_VERIFIED`.
A contabilidade rotulada como piloto exige uma agenda; isso não autentica proveniência.

## Executor de fixtures executado

Use um novo diretório de saída para cada execução:

```powershell
python scripts/generality_pilot.py --tasks tests/evaluation/broker-fixture-tasks.json --seed 20261026 --output output/broker-fixture-schedule.json
python scripts/run_pilot.py --tasks tests/evaluation/broker-fixture-tasks.json --schedule output/broker-fixture-schedule.json --limits tests/evaluation/broker-fixture-limits.json --output-dir output/broker-fixture-run
```

`run_pilot.py` usa o MESMO adaptador scriptado de fixture em A, B e C, portanto os rótulos
de braço são apenas rótulos de agendamento. As fixtures exercitam sucesso, respostas incorretas,
esgotamento de orçamento de chamadas e abandono, não cognição. Não há chamada de modelo;
o uso de tokens é zero e `token_meter=NO_MODEL_CALLS`. Cada tarefa/braço recebe um broker
novo com limites idênticos. Um avaliador no lado do host compara o resultado final da ferramenta
com a resposta da fixture. Esta não é uma avaliação humana independente ou cega.

O broker expõe apenas `add` inteiro delimitado e `lookup` por instância, executando
em processos worker Python fixos novos com timeouts de subprocesso. Ele nunca executa
comandos de candidatos. A inicialização do worker conta no tempo de parede. Prazos são verificados
na admissão e na conclusão; isso não interrompe preventivamente código arbitrário de adaptador Python.
Chamadas de ferramenta não podem acessar dados de lookup de outro broker por esta API. O processo host
ainda detém todos os dados: trata-se de separação de API, não de uma sandbox de segurança.
Nenhuma memória aprendida congelada nem isolamento real de adaptadores A/B/C foi qualificado.

A API de reserva de tokens é EXCLUSIVA DO HOST para futuros adaptadores confiáveis de provedor.
A admissão reserva um limite superior; a liquidação usa o uso medido confiável e
não pode sofrer replay. Reservas não liquidadas impedem conclusão bem-sucedida. Um
adaptador que reporta estouro preserva seu custo e falha no orçamento. A reserva
por si só não consegue forçar um provedor de modelo arbitrário a obedecer ao teto. Contagens de
tokens fornecidas pelo candidato nunca devem ser tratadas como autoritativas. Não exponha este objeto
Python, a API de liquidação ou o sistema de arquivos do host a agentes não confiáveis.

O executor persiste seu manifesto inicial e registros concluídos incrementalmente em
`records.jsonl`; exceções do host abortam sem um relatório concluído. Um diretório parcial
é uma execução incompleta, não uma execução bem-sucedida. Não há retomada automática
nem nova tentativa de infraestrutura no executor de fixtures. Novas tentativas continuam suportadas
pelo contrato de entrada contábil. Nenhuma garantia de durabilidade com fsync em queda é reivindicada.

Uma execução primária é exigida para cada tarefa/braço. Apenas `INVALID` com motivo
`infra` ou `runner_bug` permite uma substituição. Tentativas originais e seus custos
permanecem no relatório. Timeout do agente, limite de tokens/ferramentas e abandono devem ser
`FAILURE`. `pass@k` secundário não é implementado deliberadamente; ele requer um protocolo separado
de amostragem. `Pass@1` não exige inerentemente temperatura zero. Congele
configurações de amostragem para todos os braços e registre-as em um futuro manifesto de campanha.

Os relatórios distinguem tarefas atribuídas, tarefas finais utilizáveis, tentativas brutas, tentativas
inválidas e inválidos não resolvidos. Taxas de sucesso por tarefas atribuídas expõem dados ausentes;
contrastes pareados contam explicitamente pares excluídos por falha externa. Falhas externas
podem ser informativas, logo taxas de casos completos por si sós não constituem uma conclusão suficiente
de campanha. Todo relatório atual permanece `INCONCLUSIVE`, com comparação humana,
WER nativo e ancoragem no WormGraph explicitamente marcados como não implementados.
SHA-256 identifica essas entradas JSON; não é CBOR canônico Arkhe, digest WER,
compromisso assinado nem prova de execução. Artefatos armazenados podem conter IDs privados
de tarefas e não devem ser publicados automaticamente.

O relatório adota por padrão `phase=fixture`; o relatório histórico original da fixture v1
usou `phase=pilot`, o que foi um erro de rotulagem. Ele é preservado como saída
histórica, não reescrito. `decision_reason=confirmatory_inference_not_implemented`
deixa claro que `INCONCLUSIVE` não é um intervalo de confiança calculado. Contraste
`gain_pp=null` significa ausência de pares utilizáveis, não ganho zero; variância é nula abaixo de dois
pares. Hashes de entrada permitem verificar esses arquivos locais, mas não são assinaturas.

## Correções estatísticas à v4 colada

A expressão `(z*s/delta)^2` estima precisão de uma média sob aproximação;
ela não dimensiona um piloto para precisão do desvio-padrão. Não há
garantia geral de que 30–50 tarefas heterogêneas estabilizem a variância. Use um plano
de amostragem de piloto e inspecione incerteza e cobertura de domínio.

Para diferenças pareadas `D = Arkhe - human`, uma expressão de planejamento de não inferioridade
por aproximação normal é `n ~= (z_(1-alpha)+z_(1-beta))^2 * Var(D) / (delta+m)^2`,
onde `delta` é a diferença esperada com sinal e `delta > -m`. O fator dois para
grupos independentes de mesmo tamanho não pode ser anexado quando a variância já descreve
diferenças pareadas. Desfechos binários, agrupamento por família de tarefas, humanos repetidos e
múltiplas hipóteses exigem um cálculo específico ao desenho. Esta
aproximação está documentada, não implementada como calculadora confirmatória.

Não inferioridade não exige universalmente mais amostras do que superioridade:
o tamanho necessário depende da distância até a fronteira nula escolhida e da variância.
Pontuações humanas não podem ser assumidas conhecidas sem incerteza. Um protocolo humano congelado
e observações humanas reais são necessários antes de calcular diferenças Arkhe-humano.

Referências: [NIST paired observations](https://www.itl.nist.gov/div898/handbook/prc/section3/prc311.htm),
[NIST variance inference](https://www.itl.nist.gov/div898/handbook/eda/section3/eda358.htm).

## Trabalho pendente antes de um piloto real

- Estender o broker de fixtures embutido com adaptadores reais de provedor A/B/C, medição confiável
  de tokens e tetos impostos pelo provedor. Qualificar o encerramento por tempo de parede para
  esses adaptadores; os workers delimitados de ferramentas atuais não são um executor geral de agentes.
- Congelar identidades de modelo, fontes, prompts, amostragem, ferramentas, memória e avaliador.
  Limpar o estado temporário por tarefa; fornecer a cada tarefa de B a mesma memória aprendida congelada.
- Isolar candidatos de gabaritos, registros de avaliação, outros braços e credenciais
  do host usando o perfil de execução qualificado existente. Ordem aleatória e
  novos objetos Python não constituem isolamento de sandbox.
- Avaliar fora do candidato com avaliação independente e cega, retendo separadamente
  observações assinadas. Verificar o uso de orçamento em vez de confiar nos candidatos.
- Integrar admissão nativa de WER, persistência no WormGraph e checkpoints verificados
  de forma independente usando seus contratos existentes. Não substituir por hashes JSON customizados.
- Adquirir tarefas reservadas (held-out) e observações humanas. Pré-registrar regras de dados ausentes,
  comparações primárias, política de multiplicidade, margens de consequência e regras de parada.
- Adicionar um smoke multi-tarefa de três braços (sem avaliação) para validar o protocolo antes
  de qualquer piloto; depois executar o piloto e congelar decisões confirmatórias antes de abrir
  um conjunto held-out novo.

Testes de código estabelecem apenas o comportamento local do harness; eles não estabelecem eficácia
do aprendiz, identidade de executor/modelo, replicação independente nem AGI.

## Braço A: adaptador smoke local do Ollama

`scripts/ollama_arm_a.py` faz uma requisição real ao modelo local sem ferramentas, memória
aprendida ou gabaritos. Este é um adaptador de linha de base, não a linha de base completa
com uso de ferramentas nem uma campanha A/B/C. Ele verifica a tag/digest do modelo em `config/ollama.json`
antes e depois da geração contra o servidor local confiável. Isso
não é atestação criptográfica de execução e não elimina corridas de troca de tag.
Nenhum modelo é baixado. Nenhum registro WER ou WormGraph é fabricado.

```powershell
python -m unittest discover -s scripts/tests -p test_ollama_arm_a.py -v
python scripts/ollama_arm_a.py --prompt-file tests/evaluation/arm-a-smoke-prompt.txt --output-dir output/arm-a-smoke --max-tokens 1024 --max-output-tokens 64 --max-wall-clock 45 --allow-observed-total
python scripts/ollama_arm_a.py --prompt-file tests/evaluation/arm-a-smoke-cpu-prompt.txt --output-dir output/arm-a-smoke-cpu --max-tokens 1024 --max-output-tokens 64 --max-wall-clock 180 --allow-observed-total --device-placement cpu
```

`--device-placement cpu` adiciona `num_gpu: 0` às opções da requisição e registra
`device_placement_requested`. O servidor pode ignorar opções da requisição, portanto trata-se de um
pedido, não de uma atestação de onde a inferência executou. O registro portanto também
carrega uma observação de `nvidia-smi` antes e depois da geração: estado da GPU
consistente com o posicionamento solicitado é evidência, não prova, e a ausência de
`nvidia-smi` é registrada, nunca fatal. O padrão do provedor e CPU são perfis de
execução diferentes; congele um posicionamento de forma idêntica entre braços futuros.

Cada execução cria um novo diretório e congela um manifesto (modelo e digest, limites,
digest do prompt, teto de saída, seed/temperatura/contexto de amostragem, modo raw, posicionamento
solicitado) antes de executar; a requisição retornada é verificada contra ele após a
geração, e divergência falha a execução como `ManifestMismatch`. A requisição usa
`raw=true` (sem template de modelo), temperatura fixa zero, seed e
tamanho de contexto, e `num_predict` para um teto de saída do provedor. Prompting raw difere
de prompting chat; congele a mesma escolha entre braços futuros. Em modo raw determinístico,
uma diferença de um byte no prompt (uma quebra de linha final) muda toda a
continuação; fixtures de smoke são fixadas por `prompt_sha256`. O uso do provedor
é lido de `prompt_eval_count + eval_count`, nunca analisado da prosa gerada.
`token_meter=OLLAMA_SERVER_REPORTED` carrega `token_meter_class=PROVIDER_REPORTED`.
O executor de fixtures reporta `NO_MODEL_CALLS`; as demais classes são
`HOST_METERED` (contagem no lado do host) e `CANDIDATE_REPORTED` (contagens fornecidas
pelo candidato, nunca autoritativas).
A resposta bruta retida do provedor e o digest exato da requisição permitem inspeção.
Contagens são relatórios do servidor local, não medições verificadas de forma independente
de tokenizador/hardware. Truncamento de contexto não foi qualificado de forma independente.

**Admissão estrita de prompt+saída não é suportada.** O teto de saída do Ollama não é um
teto sobre entrada total mais saída. O adaptador adota recusa por padrão, antes de acesso
de rede; `--allow-observed-total` habilita explicitamente um smoke com
`total_token_cap=POSTCHECK_ONLY`. Ele reserva o orçamento restante, liquida o
uso reportado pelo servidor, preserva qualquer estouro e falha no orçamento. Este modo
não pode sustentar uma campanha que reivindique um teto rígido de tokens totais. Ele não está
intencionalmente conectado ao executor contábil de três braços como braço comparável de capacidade.

O host envolve o trabalho HTTP em um subprocesso encerrável com o prazo restante de
tempo de parede do broker. Encerrar o cliente não garante que a geração no lado do provedor
pare. Em timeout ou falha de provedor/protocolo, a reserva permanece não resolvida;
`usage_complete=false` distingue uso desconhecido de zero. Fechar uma requisição liquidada
com sucesso também verifica o prazo do broker. Uma requisição que termina por causa do
limite de comprimento de geração falha mesmo que contenha uma resposta parcial. Nenhuma nova tentativa
automática ocorre, e não há avaliação nem conclusão de capacidade. A saída usa
`phase=adapter_smoke`, não `pilot` ou fixture sintética.

Contratos oficiais do provedor consultados em 2026-10-26:
[API generate e campos de uso](https://docs.ollama.com/api/generate),
[parâmetros de geração](https://docs.ollama.com/modelfile).

### Validação local, 2026-10-26

O adaptador tem dezessete testes unitários (liquidação confiável de uso, uso ausente/inválido,
estouro total, timeout, falha de limite de saída, divergência de digest, validação de endpoint
local, recusa em modo estrito, parâmetros de requisição do provedor,
solicitações de posicionamento de dispositivo, classificação de medidor de tokens, observação de estado de GPU e
verificação de manifesto congelado). As suítes contábil e de broker/executor têm dez e
doze testes respectivamente.

Diagnóstico do host, 2026-10-26: a GPU é uma GTX 1660 Ti (Turing, 6 GB) com driver
581.29/CUDA 13.0, e o Ollama 0.40.11 instalado serve por meio de um runner
`llama-server-cuda_v13`. O carregamento do modelo tem sucesso, mas o aquecimento quebra dentro de
`ggml-cuda` em `cudaFuncGetAttributes` ("CUDA error: shared object initialization
failed"; veja `output/arm-a-ollama-server-20261026.err.log`) e `llama-server` sai com
`0xc0000409`. Inferência em GPU portanto não está qualificada neste host. Nenhuma alteração de driver,
servidor ou modelo foi feita. Uma sonda direta ao servidor com `num_gpu: 0` completou
em CPU (carga fria 34,1 s, depois 5 tokens de saída em 0,54 s com `done_reason=stop`
e contagens completas de uso), o que motivou a opção de posicionamento em CPU por requisição.

Cinco tentativas reais de smoke de integração foram preservadas, não selecionadas como retentativas
de benchmark nem usadas em qualquer pontuação de capacidade:

- `output/arm-a-smoke-20261026/record.json`: prazo de 45 segundos atingido durante
  carga fria; execução falhou, tokens medidos indisponíveis, reserva retida.
- `output/arm-a-smoke-180s-20261026/record.json`: prazo maior de integração;
  provedor falhou após aproximadamente 37 segundos na falha de aquecimento CUDA acima.
- `output/arm-a-smoke-cpu-20261026/record.json`: posicionamento CPU, prompt original `2+2`.
  A chamada ao provedor teve sucesso e 77 tokens foram liquidados, mas a geração
  terminou no teto `num_predict` e o orçamento foi rejeitado como `token_limit`,
  conforme especificado, mesmo havendo texto de resposta presente.
- `output/arm-a-smoke-cpu2-20261026/record.json`: posicionamento CPU com uma fixture
  que acidentalmente carregava uma quebra de linha final; 72 tokens liquidados e o orçamento
  foi novamente rejeitado como `token_limit`. A execução não foi retentada nessa fixture.
- `output/arm-a-smoke-cpu3-20261026/record.json`: posicionamento CPU com a
  fixture exata em bytes `tests/evaluation/arm-a-smoke-cpu-prompt.txt`.
  `execution_status=COMPLETED_UNGRADED`: `done_reason=stop`, 13 tokens liquidados
  (8 prompt + 5 saída), tempo de parede 2,3 s quente, `usage_complete=true`,
  `device_placement_requested=cpu` registrado.
- `output/arm-a-smoke-cpu4-20261026/record.json`: repetição sob o manifesto congelado
  com verificação de manifesto pós-geração e observação de posicionamento.
  `execution_status=COMPLETED_UNGRADED`: 13 tokens liquidados, recarga fria incluída
  em 36,1 s de parede, `token_meter_class=PROVIDER_REPORTED`, e `nvidia-smi` mostra
  a GPU em ~1,3 GiB sem alocação de dispositivo do tamanho do modelo antes e depois —
  consistente com, mas não prova de, o posicionamento em CPU solicitado.

Todas as tentativas de smoke são desenvolvimento de adaptador, não dados de campanha: na contabilidade
de campanha cada uma delas seria `INVALID` com motivo `adapter_development`
e nunca entraria em um denominador de capacidade. Os smokes bem-sucedidos provam o
adaptador, não o modelo.

Insumos de planejamento deste host, todos CONJECTURA até serem medidos dentro do piloto:
a geração em CPU foi observada em torno de 9 tokens de saída/segundo com carga fria de ~34 s,
logo um piloto de 50 tarefas em três braços com tentativa única a cerca de 25 s por execução leva
cerca de duas horas de geração. A variância execução a execução de prompts idênticos em bytes no
mesmo braço sob temperatura zero precisa ser medida no piloto antes de
congelar `pass@1` como métrica primária; a fixture com quebra de linha final mostra que
temperatura zero não substitui fixação exata de prompt em bytes.

O servidor Ollama instalado foi iniciado em segundo plano para essas tentativas e deixado em execução.
Nenhum download de modelo, substituição de modelo, mudança de driver ou alegação de sucesso foi feita.
Geração ao vivo bem-sucedida com uso completo reportado pelo servidor está validada apenas para
o smoke com posicionamento em CPU; o caminho GPU permanece com falha neste host, e
nenhuma avaliação foi executada, logo nada aqui é resultado de capacidade. Congelamento de manifesto,
verificação de requisição e observação de posicionamento agora fazem parte de cada
registro smoke do braço A. O próximo artefato é o adaptador B no mesmo broker, posicionamento
e congelamento de manifesto — admissão `ContainmentGate`, registros WER nativos, ancoragem
WormGraph e `CitationVerifier`, com tempo de parede dividido em geração e
verificação — depois o adaptador C e um teste de isolamento entre braços. O adaptador
ainda não é suficiente por si só para estimar `Var(D)` pareado com humanos, calibrar
margens de consequência ou executar um piloto válido de três braços.

## Ponte nativa de desenvolvimento B/C

`orchestration/arkhe-runtime/examples/pilot_evidence.rs` usa os componentes nativos EXISTENTES
`WorkIntent`, CBOR canônico, `WorkerExecutionRecord`, `ContainmentGate`,
`DevPolicyResolver` e `WormGraph` em memória. Ele não altera seus contratos.
`scripts/arkhe_arm_bc.py` invoca esse binário pré-compilado antes da geração para um
preflight local `Simulate` e novamente após a geração para criar o WER nativo.
A compilação ocorre fora do orçamento da tarefa. Preflight, geração e
pós-verificação nativa compartilham um único orçamento de tempo de parede, com durações de estágios
concluídos reportadas separadamente. O provedor permanece com solicitação em CPU e `POSTCHECK_ONLY` para
tokens totais, sob as mesmas limitações do braço A.

```powershell
cargo test --locked -p arkhe-runtime --example pilot_evidence
cargo build --locked -p arkhe-runtime --example pilot_evidence
python -m unittest discover -s scripts/tests -p test_arkhe_arm_bc.py -v
python scripts/arkhe_arm_bc.py --arm C --prompt-file tests/evaluation/arm-a-smoke-cpu-prompt.txt --bridge-exe target/debug/examples/pilot_evidence.exe --output-dir output/arm-c-native-smoke --allow-observed-total
python scripts/arkhe_arm_bc.py --arm B --prompt-file tests/evaluation/arm-a-smoke-cpu-prompt.txt --memory-file tests/evaluation/arm-b-smoke-memory.txt --bridge-exe target/debug/examples/pilot_evidence.exe --output-dir output/arm-b-native-smoke --allow-observed-total
```

B exige um snapshot de memória fornecido pelo chamador; C rejeita qualquer argumento `--memory-file`.
O snapshot é lido uma única vez para texto sob posse do host e persistido na saída junto
com a tarefa e o prompt composto. O prefixo de memória é explicitamente contexto não confiável,
não uma defesa contra injeção de prompt. Nenhum processo de aprendizado é implicado por um
snapshot. O exemplo sintético é apenas uma fixture de integração. Saídas de snapshot
podem ser privadas; não as publique automaticamente.

O manifesto congela modelo/configuração, limites, amostragem, posicionamento, digests de prompt e
memória e o hash do binário da ponte nativa. Seu digest é vinculado aos parâmetros nativos
de intenção. A pós-verificação deve produzir o mesmo digest de intenção do preflight;
mudanças na resposta mudam o digest do WER. A entrada do worker vincula a intenção nativa;
a saída do worker vincula os bytes da resposta com domínio explícito. Digests CBOR nativos e WER
são produzidos pelo Rust, não reimplementados em Python. Atestação do runtime do host e do código-fonte
Python não estão implementadas. Hashes locais por si sós não estabelecem
execução confiável.

A ponte registra uma observação de host NÃO ASSINADA sob política `DEV_UNPROTECTED`.
Intenções protegidas e parada de emergência são rejeitadas. A política não autoriza
inferência em rede nem certifica conformidade com o orçamento Python. Um `Simulate ALLOW`
é apenas a decisão real da política nativa de desenvolvimento. A pós-verificação anexa e
relê um envelope no `WormGraph` em memória existente; o processo então encerra.
Artefatos JSON retêm os objetos nativos, mas admissão durável, assinatura autenticada de
worker, provas MMR e checkpoints autenticados externamente NÃO estão
integrados. `persisted=false` e `wormgraph_anchor=NOT_INTEGRATED` tornam isso explícito.
Na validação inicial da ponte nenhum verificador de citações ou avaliador de corretude estava
conectado. B agora possui o diagnóstico lexical descrito abaixo; nenhum avaliador de corretude está
integrado. Esta permanece uma ponte parcial B/C, não "Arkhe completo" nem um piloto
qualificado de três braços.

Os testes nativos cobrem vínculo canônico WER/intenção, identidade dependente de memória,
rejeição de ação protegida e parada de emergência, e uso indevido de C/preflight. Testes Python
cobrem preflight antes da geração, separação de memória na API, vínculo de manifesto,
preservação da geração após falha de pós-verificação e registro de falha de orçamento.
Eles estabelecem comportamento de API, não isolamento de segurança entre agentes.

### Validação B/C, 2026-10-26

Quatro testes nativos da ponte e cinco testes Python B/C passaram localmente. Os testes existentes
de contabilidade (10), broker/executor de fixtures (12) e adaptador do braço A (17) também passaram.
O exemplo nativo foi compilado com as dependências travadas existentes do workspace.

- `output/arm-c-native-smoke-20261026/record.json`: `COMPLETED_UNGRADED`, 13
  tokens reportados pelo provedor liquidados, aproximadamente 36,0 s no total (0,67 s preflight,
  35,0 s geração incluindo carga fria, 0,22 s pós-verificação nativa). O WER nativo
  e o CBOR estão retidos em `native-evidence.json`. Sem admissão assinada ou durável.
- `output/arm-b-native-smoke-20261026/record.json`: preflight permitido, geração
  atingiu seu teto de saída. `FAILURE/token_limit` com 96 tokens liquidados e nenhum artefato
  nativo de pós-verificação. A memória fornecida era sintética, não experiência aprendida.

Essas tentativas de desenvolvimento não foram adicionadas a denominadores de campanha. A falha de B
é preservada; não houve retentativa automática nem seleção de melhor resposta.
O registro histórico de falha de B contém apenas durações de estágios concluídos; o código agora
também registra duração para estágio com falha e emite explicitamente `native_wer=NOT_CREATED`
até que um WER tenha sido efetivamente criado. Artefatos históricos não são reescritos.

## B exato em bytes e smoke de protocolo multi-tarefa

`tests/evaluation/arm-b-byteexact-memory-v2.txt` contém exatamente
`Reply with the single word OK.` sem quebra de linha final. É contexto sintético,
não experiência aprendida nem tarefa held-out. A execução de desenvolvimento v2 de B usa 256 tokens
de saída e orçamento pós-verificação de 2048 tokens totais, explicitamente diferente da
execução histórica falha de 64 tokens de saída. Trata-se de uma nova configuração de desenvolvimento,
não de uma retentativa bem-sucedida para substituir uma pontuação primária de capacidade.

`output/arm-b-byteexact-v2-20261026/record.json` concluiu sem avaliação com 128
tokens reportados pelo provedor, um WER nativo não assinado e releitura em memória. A
resposta gerada contém explicação além da única palavra solicitada. Nenhuma
conclusão de corretude decorre da conclusão da execução.

`scripts/abc_protocol_smoke.py` executa cinco IDs de tarefa entre A/B/C em uma ordem
congelada com seed, sequencialmente e sem avaliação. A fixture REPETE intencionalmente
o mesmo prompt cinco vezes: ela testa agendamento, orçamentos novos por execução e
contabilidade de artefatos, não cinco capacidades, diversidade de tarefas ou transferência. B recebe
o mesmo snapshot sintético congelado em cada execução; A/C não recebem memória. Nenhum braço
recebe resultado de outro braço via entrada do adaptador. Todos os adaptadores rodam no mesmo
host confiável, logo esta não é uma fronteira qualificada de segurança entre braços. Testes de API
não podem estabelecer que um agente malicioso não consiga ler arquivos do host.

```powershell
python -m unittest discover -s scripts/tests -p test_abc_protocol_smoke.py -v
python scripts/abc_protocol_smoke.py --fixture tests/evaluation/abc-development-smoke-v1.json --bridge-exe target/debug/examples/pilot_evidence.exe --output-dir output/abc-protocol-smoke
```

O novo diretório guarda a fixture/configuração/agenda completa congelada, registros incrementais
e um subdiretório exclusivo por execução agendada. Falhas são retidas uma única vez,
sem retentativas. O relatório conta execuções concluídas sem avaliação e com falha,
não sucessos em uma tarefa. Ele sempre permanece `INCONCLUSIVE` para capacidade.
O harness contábil comum de `SUCCESS`/`FAILURE` deliberadamente não recebe rótulos inventados
de corretude para essas execuções não avaliadas. O teto de tokens totais permanece uma
pós-verificação e não existe checkpoint autenticado.

### Reprodução de digests e artefatos privados

A identidade nativa de memória é `BLAKE3(UTF8("AKG:PILOT:MEMORY:v1") || 0x00 || UTF8(memory))`;
o separador é um byte NUL. Identidades de prompt e resposta usam os prefixos
`AKG:PILOT:PROMPT:v1` e `AKG:PILOT:ANSWER:v1`, cada um seguido pelo mesmo byte NUL.
A nova saída nativa inclui esses domínios em `digest_contract`. Memória vazia
portanto tem um digest BLAKE3 separado por domínio, não SHA-256 de bytes vazios.
WER e WorkIntent mantêm seus contratos canônicos nativos existentes.

`digest(value)` em Python é SHA-256 de JSON determinístico (UTF-8, chaves ordenadas,
separadores compactos, sem NaN). Seus digests de string incluem bytes de aspas JSON: o
SHA-256 para a string JSON `""` também difere do SHA-256 de zero bytes. Nenhum dos
dois tipos deve ser comparado diretamente com um digest BLAKE3 nativo separado por domínio.
O wrapper B/C registra `input_snapshot` e `input_snapshot_sha256`; isso vincula
o objeto salvo de tarefa/memória/prompt composto para reprodução local. Não
atesta o runtime nem transforma memória fornecida pelo chamador em memória aprendida.

Prompts, snapshots de memória, respostas geradas e TODAS as respostas do provedor (incluindo
saída parcial em falha de orçamento) podem ser privados. Eles permanecem locais; nenhuma
publicação automática ou redação está implementada. Saída parcial é apenas diagnóstica e
não contorna falha de orçamento. Os artefatos originais de falha permanecem inalterados.

### Execução concluída de protocolo, 2026-10-26

`output/abc-protocol-smoke-20261026/report.json` registra 15 execuções atribuídas,
14 concluídas sem avaliação e uma falha por limite de tokens de saída. A e C concluíram 5/5;
B concluiu 4/5. Todas as 15 execuções têm uso reportado pelo servidor totalmente liquidado:
A=65, B=793 e C=65 tokens, incluindo a execução falha de B. Nenhuma seleção best-of
ou retentativa foi realizada. A fixture comum usou teto de 256 tokens de saída, posicionamento
CPU solicitado, orçamento pós-verificação de 2048 tokens totais e prazo de 90 segundos.

Os cinco IDs de tarefa repetem um prompt e não demonstram diversidade de tarefas. B
variou na conclusão apesar de texto/configuração fixos; temperatura zero não
estabelece repetibilidade. Todos os resultados permanecem no relatório diagnóstico.

Todos os 15 registros corresponderam à sua ordem agendada congelada. As nove exportações nativas B/C
das execuções concluídas foram regeneradas a partir de snapshots/manifestos salvos em novos
processos; digests WER e de memória coincidiram, assim como os digests de snapshot em Python.
`local-reproduction.json` registra explicitamente que a MESMA implementação nativa
foi usada e que isso NÃO constituiu avaliação independente nem verificação de checkpoint.

Três testes do executor de protocolo, dezessete testes do adaptador de provedor, cinco testes do adaptador B/C
e quatro testes nativos da ponte passaram após as alterações (29 testes relevantes).
Os testes de protocolo também verificam entradas de memória em nível de API, ausência de retentativa automática,
retenção de custo de falha e recusa em sobrescrever saídas existentes. Isolamento de segurança,
assinatura autenticada de worker e integração durável de checkpoints permanecem pendentes.

## Diagnósticos lexicais de citação em B

B agora invoca o `arkhe_rag::citation::OverlapVerifier` nativo EXISTENTE após
geração bem-sucedida. A resposta completa é tratada como UMA reivindicação atribuída pelo host
contra o snapshot completo de memória congelada (`evidence_id=frozen-memory`).
Isso não extrai reivindicações factuais individuais nem exige citações produzidas pelo modelo.
A/C não recebem a memória de B. O modo habilitado é congelado no manifesto de B
e nos parâmetros nativos de intenção antes da geração. Relatórios nativos ausentes
impedem B de declarar verificação concluída.

O verificador verifica presença literal sensível a maiúsculas/minúsculas de entidades e sobreposição
Jaccard de palavras-chave no limiar existente de 0,5. As saídas são `PASS_LEXICAL`, `FAIL_LEXICAL`
ou `NOT_EVALUATED` para resposta/memória vazias. Reivindicações vazias não podem passar vacuosamente.
O diagnóstico é salvo como `citation-report.json` e incluído na evidência nativa.
Seu digest separado por domínio (prefixo `AKG:PILOT:CITATION-REPORT:v1` seguido por NUL,
então codificação canônica nativa do relatório) é incluído na nota de incerteza existente do WER,
vinculando essa observação não assinada sem alterar o esquema do WER. Nenhuma referência de evidência
é apresentada falsamente como admitida de forma independente.

Isso NÃO é implicação semântica, verificação de verdade, pontuação de capacidade nem uma
nova regra de autorização. Os testes mostram explicitamente a limitação: uma frase e sua
negação podem ambas obter `PASS_LEXICAL` contra a mesma fonte. Uma rejeição lexical não
transforma `COMPLETED_UNGRADED` em falha avaliada, nem um `ALLOW` do
gate de desenvolvimento certifica a resposta. Uma falha de orçamento na geração continua impedindo
pós-verificação e nunca recebe resultado fabricado de citação. Texto de relatório e respostas
brutas podem conter dados privados; aplica-se o tratamento local existente.

O modo fica desabilitado por padrão na ponte nativa para que exportações arquivadas sem
campo de citação mantenham sua identidade anterior. O wrapper Python atual de B
o exige explicitamente. C rejeita modo de citação com memória de B. Artefatos históricos
são preservados; novos manifestos identificam o binário nativo alterado.

## Fronteira medida de isolamento do host e detalhamento de uso

`scripts/probe_smoke_isolation.py` verifica apenas sentinelas sintéticos temporários.
Processos filhos Python do host com diretórios de trabalho separados para A/B/C conseguem ler o
sentinela uns dos outros por caminho absoluto. O resultado salvo
`output/smoke-isolation-probe-20261026.json` é portanto `NOT_ISOLATED`, NÃO uma
qualificação bem-sucedida de sandbox. Esta é uma sonda de privilégios confiáveis de processos do host,
não evidência de que o modelo recebeu ferramentas de sistema de arquivos. Nenhum registro real de braço
foi acessado. Testes de roteamento de API estabelecem que A/C não recebem memória de B
como argumentos de adaptador; eles não podem estabelecer confidencialidade de sistema de arquivos.

A execução existente de 15 execuções também foi decomposta sem nova inferência usando
`scripts/analyze_protocol_usage.py`. `output/abc-protocol-usage-20261026.json`
retém custos de falha com saída parcial, verifica contagens do provedor contra liquidação do broker
e deixa `cost_per_success` nulo porque nenhuma avaliação foi realizada:

| Braço | Tokens de prompt | Tokens de saída | Total | Segundos de geração | Segundos preflight + nativo |
| --- | ---: | ---: | ---: | ---: | ---: |
| A | 40 | 25 | 65 | 8.65 | 0 |
| B | 125 | 668 | 793 | 68.50 | 1.65 |
| C | 40 | 25 | 65 | 8.38 | 2.52 |

A razão observada de tokens B/A é 12,2, incluindo a execução falha de B. O gate nativo
e o verificador não fazem chamada de modelo, logo contribuem com tempo de parede, não tokens
de modelo. Estas são contagens e durações observadas, não preços monetários nem benefício
medido. Cinco prompts repetidos expõem variação, mas não identificam sua causa
nem fornecem uma estimativa confiável de variância geral de capacidade.

```powershell
python -m unittest discover -s scripts/tests -p test_smoke_diagnostics.py -v
python scripts/probe_smoke_isolation.py --output output/isolation-probe.json
python scripts/analyze_protocol_usage.py --records output/abc-protocol-smoke-20261026/records.jsonl --output output/protocol-usage.json
```

### Validação da integração de citações, 2026-10-26

- `output/arm-b-citation-smoke-20261026/record.json`: uma nova geração real de B
  atingiu o limite de 256 tokens de saída. Todos os 281 tokens foram liquidados. Pós-verificação
  de citação NÃO foi realizada e nenhum WER foi fabricado; saída parcial foi retida.
- `output/arm-b-citation-reanalysis-20261026/report.json`: a exportação concluída v2 exata em bytes
  de B foi reanalisada separadamente com o novo verificador nativo, SEM nova
  inferência. Resultado `FAIL_LEXICAL`: a entidade `Frozen` na resposta estava ausente
  do snapshot de memória citado. Este é o contrato restrito do verificador real,
  não uma determinação de verdade ou implicação semântica. A reanálise tem seu próprio
  manifesto, intenção e WER não assinado; ela não reescreve a execução de origem nem
  alega que o novo diagnóstico rodou durante a requisição original.

`scripts/recheck_bc_citations.py` exige uma origem B concluída sem avaliação e verifica
seus vínculos de prompt/memória/modelo antes da reanálise. Snapshots de origem e saídas
permanecem artefatos locais privados sob o mesmo tratamento dos demais registros de smoke.
A reanálise usa a mesma implementação nativa e não é avaliação independente,
checkpoint autenticado nem atestação de execução.

```powershell
python scripts/recheck_bc_citations.py --source-dir output/arm-b-byteexact-v2-20261026 --bridge-exe target/debug/examples/pilot_evidence.exe --output-dir output/citation-reanalysis
python -m unittest discover -s scripts/tests -p test_recheck_bc_citations.py -v
```

Validação direcionada atual: sete testes nativos da ponte, seis testes do adaptador B/C,
três testes de protocolo, três testes diagnósticos de uso/isolamento e três testes de reanálise
passaram (22 no total). Isolamento real de processos do host NÃO foi alcançado: a sonda
documenta a fronteira ausente em vez de classificá-la como teste bem-sucedido.

## Reivindicações explícitas e chunks reais de origem

Correção a uma auditoria colada posteriormente: `frozen-memory` era um ID de evidência,
não seu texto. A verificação existente de resposta inteira fornecia a memória real do chamador
como `Evidence.text`. Sua rejeição de `Frozen` foi causada pela verificação da resposta
contra aquele texto de memória, não pela comparação com o identificador. A memória e as
reivindicações eram conteúdo sintético de desenvolvimento, e o verificador permanecia heurístico.

O exemplo nativo separado `pilot_retrieval_citations` agora aceita reivindicações JSON
explícitas e chunks reais de origem com tenant/leitores fornecidos pelo host, digests esperados
de conteúdo e referências de origem. Ele chama `authorized_retrieval` existente
antes de invocar `OverlapVerifier`. Uma reivindicação só pode citar um ID de chunk autorizado.
Conteúdo idêntico de chunk não transfere autorização para outro ID de chunk ou
tenant. IDs não autorizados falham; texto autorizado adulterado falha em modo fechado. Listas
vazias de reivindicações e campos extras no nível superior de resposta/metadados são rejeitados.
Andaime de prompt fica fora desta interface estruturada de reivindicações.

Isso não repara NER em prosa arbitrária. A heurística existente de capitalização
pode classificar mal adjetivos e ainda tem limitações conhecidas. Ignorar silenciosamente
maiúsculas iniciais de frase também ocultaria entidades reais como `Sydney`. Os
novos testes preservam a detecção dessa entidade em vez de adicionar uma exceção específica
de fixture para `Frozen`. Reivindicações explícitas evitam tratar metadados de prompt como reivindicações
factuais apenas quando o chamador efetivamente fornece a interface estruturada.

`scripts/run_retrieval_citation_smoke.py` lê o parágrafo do provedor em
`integration/arkhe-ollama/README.md`, registra o SHA-256 bruto da fonte e cria
um trecho unido por espaços com o domínio nativo existente de digest de chunk. Sua
origem e ponte são fixadas em um novo manifesto. O README local é texto de origem,
não verdade externa verificada independentemente. Duas reivindicações DE AUTORIA DO HOST são verificadas,
sem chamada de modelo:

- O parágrafo literal da fonte: `PASS_LEXICAL`.
- O mesmo parágrafo com `Ollama` alterado para `UnlistedVendor`: `FAIL_LEXICAL`,
  entidade `UnlistedVendor` ausente do texto citado.

Resultados: `output/retrieval-citation-smoke-20261026/report.json`. Cinco testes nativos
cobrem reivindicações explícitas, nomes no início de frase, integridade ACL/conteúdo, aliases
cross-tenant com mesmo conteúdo e respostas malformadas/vazias. Um teste Python cobre extração
de fonte com CRLF e separação entre ID e texto de evidência. Todos os seis passaram. Este é um
diagnóstico estruturado separado: ele ainda NÃO é o adaptador ao vivo de recuperação/geração de
reivindicações JSON do modelo B, nem uma avaliação de precisão/revocação ou implicação.

```powershell
cargo test --locked -p arkhe-runtime --example pilot_retrieval_citations
cargo build --locked -p arkhe-runtime --example pilot_retrieval_citations
python scripts/run_retrieval_citation_smoke.py --bridge-exe target/debug/examples/pilot_retrieval_citations.exe --output-dir output/retrieval-citation-smoke
```

## Sonda real de sistema de arquivos em contêiner

`scripts/probe_container_arm_isolation.py` executa três contêineres temporários na
conexão rootless existente do Podman `arkhe-runtime`. Ele resolve a imagem Node instalada
para um ID imutável e usa `--pull=never`; nenhuma imagem é baixada.
Cada contêiner tem seu próprio `tmpfs`, `rootfs` somente leitura, sem montagens do host, sem rede,
UID/GID 65534, capabilities removidas e `no-new-privileges` solicitado.

Todos os três sentinelas de origem precisam ser lidos positivamente dentro de seus próprios contêineres
em execução antes que leituras entre braços contem. Com A/B/C ativos concorrentemente, A→B,
B→A e C→B retornaram cada um `ENOENT` para o caminho absoluto do sentinela alvo. As
capabilities efetivas observadas foram zero. A inspeção de configuração confirmou
rede `none`, `rootfs` somente leitura e nenhuma montagem bind/volume do host para cada contêiner.
Todos os contêineres temporários foram removidos em seguida. Nenhum arquivo real de modelo ou registro
foi exposto a este teste.

A primeira tentativa com limite de recursos falhou antes de iniciar porque o runtime remoto
não conseguiu abrir `memory.max` do cgroup. Seu relatório salvo permanece `INCOMPLETE`.
As sondas v2 somente de sistema de arquivos e v3 de três braços usam explicitamente cgroups desabilitados;
elas NÃO impõem orçamentos de memória/CPU/processos. Estes eram processos sintéticos confiáveis
delimitados, não execução de agente não confiável. O resultado v3 está salvo em
`output/container-arm-isolation-filesystem-v3-20261026.json` como
`filesystem_probe=PASSED` e `sandbox_qualified_for_pilot=false`. Isso não
estabelece resistência a fuga de contêiner, isolamento de segredos, qualificação de syscalls,
contenção no lado do provedor nem integração nos adaptadores atuais executados no host.

```powershell
python scripts/probe_container_arm_isolation.py --output output/container-filesystem-probe.json
```

A sonda original em Python no host permanece `NOT_ISOLATED`; os adaptadores de modelo ainda rodam
nesse host. Antes de um piloto com agentes não confiáveis, os adaptadores reais e o broker
de orçamento precisam ser colocados atrás de uma fronteira qualificada de execução com limites
de recursos impostos. Uma sonda sintética aprovada de arquivos em contêiner não é essa fronteira.

## B ao vivo: recuperação autorizada -> reivindicações do modelo -> verificação lexical nativa

`scripts/arkhe_b_retrieval.py` agora executa este fluxo local de desenvolvimento:

1. Congelar configuração, corpus, consulta, limites e hashes dos binários nativos.
2. Usar `authorized_retrieval` para verificar ACLs e digests de chunks em Rust; ranquear apenas
   texto autorizado com o `Bm25Index` existente. Recusar geração quando não houver resultados.
3. Compor o prompt do modelo apenas a partir dos chunks selecionados e congelá-lo com o esquema
   JSON de resposta antes do preflight nativo `Simulate`. O esquema exige
   reivindicações não vazias e restringe IDs de citação às fontes selecionadas.
4. Fazer uma chamada real ao Ollama. Analisar independentemente sua resposta JSON real em
   Rust e verificar reivindicações contra a mesma seleção congelada de recuperação autorizada.
5. Criar o WER nativo não assinado e o envelope em memória. O digest canônico
   do relatório lexical é vinculado na nota de incerteza do WER. Os digests de intenção
   do preflight nativo e da pós-verificação devem coincidir.

O relatório lexical é produzido pelo auxiliar de recuperação no mesmo pipeline confiável do host,
não recalculado pela ponte WER. O registro nativo declara explicitamente
`citation_report_trust=HOST_SUPPLIED_NOT_REVERIFIED_IN_BRIDGE` nesse perfil inicial;
a ponte então verificava apenas o formato e a representação apenas de inteiros.
O perfil posterior de recálculo nativo é descrito abaixo. Nenhum deles é atestação independente,
recibo autenticado de worker ou admissão durável. Formatação JSON não é
verificação factual; o verificador nativo ainda rejeita saída malformada de reivindicações.

`tests/evaluation/live-retrieval-local-corpus-v1.json` contém trechos reais de READMEs locais
com hashes de origem e um chunk sintético de controle de outro tenant. O corpus
e as ACLs são confiados ao chamador, não estabelecidos por autoridade externa. O contexto é
recuperado, não memória aprendida. O modelo não pode fornecer ACLs de origem, identidade do ator
nem digests esperados. Recuperação e verificação compartilham o orçamento de tempo de parede, com
estágios cronometrados separadamente. `max_tool_calls=0` significa nenhuma ferramenta dinâmica emitida pelo modelo,
não zero chamadas de subprocesso do host. Tokens totais permanecem `POSTCHECK_ONLY`, explicitamente
habilitados por opt-in. Os adaptadores atuais ainda rodam no host.

```powershell
cargo build --locked -p arkhe-runtime --example pilot_evidence --example pilot_retrieval_citations
python scripts/arkhe_b_retrieval.py --corpus tests/evaluation/live-retrieval-local-corpus-v1.json --query "Which model does the local Ollama provider use?" --bridge-exe target/debug/examples/pilot_evidence.exe --retrieval-exe target/debug/examples/pilot_retrieval_citations.exe --output-dir output/B-live-retrieval --allow-observed-total
python -m unittest discover -s scripts/tests -p test_arkhe_b_retrieval.py -v
```

### Execução real, 2026-10-26

`output/arm-b-live-retrieval-20261026/record.json` concluiu `UNGRADED` com 143
tokens reportados pelo provedor, todos liquidados, em cerca de 51,0 segundos. O modelo gerou:

> The local Ollama provider uses the north-mini-code-1.0:latest model.

Ele citou o chunk recuperado do provedor. O ID e o texto privados do sentinela de outro tenant
permaneceram ausentes do prompt congelado do modelo. Esta é uma observação concreta de ACL/roteamento,
não qualificação de sandbox. O trecho de origem, a resposta real, o esquema de formato,
o relatório lexical, o WER nativo e os tempos estão retidos localmente.

O resultado lexical foi `FAIL_LEXICAL`: sobreposição Jaccard 0,3913 ficou abaixo do limiar
inalterado de 0,5 ao comparar a reivindicação curta com o parágrafo de origem mais longo.
Nenhuma substituição de entidade foi rejeitada nesta execução. Isso expõe uma limitação de
comprimento/sobreposição, não uma constatação semântica de que a reivindicação do modelo seja falsa. O limiar
não foi alterado para fazer o exemplo passar. Conclusão é separada de suporte lexical
e de corretude da tarefa; `semantic_entailment=NOT_MEASURED` e
`capability_demonstrated=false` permanecem explícitos.

Validação direcionada: 8 testes nativos de evidência, 6 testes nativos de recuperação/citação,
3 testes do adaptador de recuperação ao vivo, 18 testes de provedor, 6 testes B/C, 1 teste de extração
de fonte e 3 testes de protocolo passaram (45 no total). Os testes cobrem recuperação antes do modelo,
entrada apenas do texto selecionado no prompt, passagem da resposta real ao verificador,
vínculo de origem/esquema, vínculo de relatório externo no WER, preservação da geração
em falha de pós-verificação e regressões dos adaptadores existentes.

O caminho local de recuperação B está integrado e exercitado uma vez. Nenhum estudo de precisão/revocação,
NLI semântica, benchmark avaliado, comparação de capacidade entre braços, replicação independente
ou piloto qualificado decorre disso. A frente de contêiner/limite de recursos
deliberadamente não foi alterada nesta etapa. A maturidade é `LEMMA` para o perfil local testado:
JSONs salvos por si sós não atendem aos requisitos de CI remota do repositório para `THEOREM`.
Artefatos anteriores e seu escopo original são preservados.

## Recálculo nativo e correção da interpretação de reserva

A distinção a seguir é obrigatória ao ler eventos do broker:

```json
{"event":"tokens_reserved","grant":0,"upper_bound":4096}
```

`grant` é o ID da reserva, começando em zero. Ele NÃO é a quantidade de tokens.
`upper_bound` é a quantidade reservada. O broker incrementa seu saldo reservado
ANTES de iniciar o worker do provedor e liquida esse mesmo ID depois. Alterar
`grant` de 0 para 4096 alteraria um identificador, não adicionaria uma reserva. Um teste
direcionado inspeciona o estado do broker a partir do callback do subprocesso e observa o saldo
reservado completo antes da execução. Outros testes cobrem superadmissão, reservas não liquidadas,
liquidação de uso único e preservação de estouros reportados.

Reserva não implica pré-pagamento nem teto de prompt+saída imposto pelo provedor.
Ela controla admissão/contabilidade local. A limitação existente `POSTCHECK_ONLY`
permanece: `num_predict` do provedor limita a saída; o adaptador não conhece uma
contagem total de tokens de prompt medida de forma independente antes da inferência. O modo estrito
de teto total continua recusando antes de HTTP e não é relaxado por esta mudança.

A comparação de digest do modelo contra o catálogo local já executa antes E depois da
geração. Testes rejeitam tanto um pin inicial ausente/divergente quanto deriva pós-geração.
Essas são observações do servidor local, não atestação de pesos em hardware nem um
medidor independente de tokens. Nenhuma assinatura de serviço é criada por este pipeline.

### Relatório de citação recalculado na ponte WER

O verificador estruturado agora é compartilhado em
`orchestration/arkhe-runtime/examples/support/retrieval_citations.rs`; ambas as CLIs nativas
compilam essa implementação. O adaptador B ao vivo envia o contexto completo de citação
(tenant, sujeito, chunks, consulta, `top_k`) no preflight e na pós-verificação. O
digest canônico de contexto separado por domínio, usando o prefixo
`AKG:PILOT:CITATION-CONTEXT:v1` mais NUL, é vinculado nos parâmetros de `WorkIntent`.
O contexto não pode incluir um campo `response_json`: a pós-verificação usa a resposta exata
já vinculada pelo registro nativo do worker. O preflight exige resultados autorizados.

Na pós-verificação a ponte reexecuta autorização, validação de digest de chunks, seleção BM25,
análise da resposta e `OverlapVerifier`. Ela compara o resultado completo
contra o relatório do auxiliar. Contexto ausente, relatório ausente, veredito alterado
ou divergência entre resposta e relatório é rejeitado antes da criação do WER/evidência. O WER
vincula o digest recalculado do relatório em sua nota existente de incerteza.

O novo status é `RECOMPUTED_IN_BRIDGE_SAME_IMPLEMENTATION`, deliberadamente não sendo uma
reivindicação de verificação independente. Ele detecta divergência chamador/relatório sob as
premissas de confiança do host; não remove bugs de código compartilhado, não prova fatos, não atesta
o modelo, não fornece assinatura nem qualifica a sandbox. O modo lexical de resposta inteira
permanece um caminho separado de desenvolvimento. Artefatos históricos mantêm seu
status original `HOST_SUPPLIED_NOT_REVERIFIED_IN_BRIDGE` e não são reescritos.

### Validação real, 2026-10-26

`output/arm-b-native-reverified-20261026/record.json` concluiu sem avaliação com 143
tokens reportados pelo servidor em aproximadamente 42,5 segundos. Todos os tokens foram liquidados.
O auxiliar e a ponte concordaram exatamente em `FAIL_LEXICAL`; o limiar permaneceu inalterado.
O sentinela privado de outro tenant permaneceu ausente do prompt salvo do modelo.
O registro nativo declara `RECOMPUTED_IN_BRIDGE_SAME_IMPLEMENTATION`.

A exportação foi então reproduzida em outro processo nativo. Uma segunda chamada controlada
alterou o veredito do auxiliar para `PASS_LEXICAL` mantendo a origem real
e a resposta; a ponte rejeitou com código de saída diferente de zero e sem saída WER. Isso
não usou chamada de modelo e não reescreveu a execução original. Evidência:
`output/bridge-reverification-validation-20261026/report-tamper-probe.json`.

`scripts/validate_pilot_reverification.py` salva os comandos exatos de validação local,
logs de stdout/stderr, códigos de saída, hashes dos arquivos de código-fonte/teste listados e uma
verificação pós-execução de que esses arquivos permaneceram inalterados. Este é um manifesto local
delimitado de código-fonte, não um fechamento completo de dependências nem atestação de runtime. Todos os cinco
comandos passaram:

- Suíte de broker/fixtures: 12 testes.
- Suíte do adaptador de provedor: 20 testes, incluindo reserva pré-worker e deriva de catálogo.
- Adaptador de recuperação B ao vivo: 3 testes.
- Adaptador legado B/C: 6 testes.
- Exemplos nativos: 16 testes na ponte e 6 na CLI verificadora. Seis testes compartilhados
  do verificador executam em ambos os binários; não são casos de teste independentes.

Logs e resumo: `output/bridge-reverification-validation-20261026/`.

```powershell
python scripts/validate_pilot_reverification.py --output-dir output/native-reverification-validation
```

Exportações JSON/CBOR salvas permanecem em disco após os processos encerrarem; o `WormGraph` em memória
em si não permanece. Esses arquivos locais não constituem admissão transacional
durável, armazenamento confiável append-only, WERs assinados nem checkpoints autenticados.
Essas capacidades permanecem não implementadas neste perfil de smoke.

## Segunda implementação: verificação cruzada lexical em Python e de exportação não assinada

`scripts/python_citation_crosscheck.py` implementa as regras lexicais separadamente
com tokenização regex em Python, conjuntos e Jaccard racional exato. Ele não
invoca o verificador Rust, Rust/WASM/FFI nem o modelo para calcular seu resultado.
O contrato de stopwords/entidades é intencionalmente compartilhado; trata-se de diversidade de implementação,
não de um método semântico desenhado de forma independente nem de autor independente.

A cobertura inicial é explicitamente ASCII. Reivindicações não-ASCII ou evidência selecionada,
caracteres de controle não suportados, metadados extras de reivindicação e perfis tipados de WER
não suportados falham em modo fechado como não suportados/divergentes em vez de presumir equivalência
de tabelas Unicode entre Rust e Python. A ferramenta rejeita chaves JSON duplicadas.
Ela codifica independentemente o relatório e o WER não assinado suportado usando CBOR
determinístico e a referência BLAKE3 em Python puro existente. Verifica o digest do relatório,
os bytes CBOR e o digest do WER, o vínculo de digest do relatório na nota e o vínculo resposta-saída.
Isso verifica consistência de artefatos não assinados, NÃO sua autenticidade. Uma exportação
não assinada totalmente reescrita e autoconsistente não é autenticada por este procedimento.
Decisões BM25/ACL, verdade da fonte, identidade do modelo, assinaturas e implicação semântica
estão fora do escopo da verificação cruzada lexical.

`output/python-citation-crosscheck-final-20261026.json` reproduziu o desfecho `FAIL_LEXICAL`
da reivindicação real, razão exata 9/23 = 0.391304347826087, digest nativo do relatório
`899fd3cfe6026f383f4f2f6f36fe181e333de37440818166136b177e9b2c5bdc` e
codificação/digest WER não assinado sem computação lexical em Rust. O artefato anterior
de verificação cruzada é preservado sob seu hash de origem original.

`scripts/differential_citation_crosscheck.py` executa o verificador nativo como um comparador
caixa-preta separado em 10 casos projetados e 64 casos com seed. Em
`output/python-rust-citation-differential-20261026/report.json`, todos os 74 coincidiram,
incluindo detalhes de classe de erro/entidade e pontuações quando o erro nativo fornece
uma. Entradas por caso e ambos os resultados estão retidos. Não houve chamadas de modelo.
Os casos retêm explicitamente limitações compartilhadas: negação pode passar e presença
de numerais é baseada em substring. Concordância não corrige esses defeitos heurísticos.

Oito testes de verificação cruzada cobrem a exportação golden nativa real, pontuação racional,
codificação booleana CBOR, rejeição de veredito/digest/WER alterado, recusa de Unicode,
campos JSON duplicados/extras e a limitação conhecida de negação. A exportação golden
em `tests/evaluation/python-citation-reference-export-v1` origina-se do
smoke local real não avaliado de B, não de um novo conjunto de dados de capacidade.

```powershell
python scripts/python_citation_crosscheck.py --export-dir output/arm-b-native-reverified-20261026 --output output/python-crosscheck.json
python scripts/differential_citation_crosscheck.py --native-exe target/debug/examples/pilot_retrieval_citations.exe --output-dir output/citation-differential
python -m unittest discover -s scripts/tests -p test_python_citation_crosscheck.py -v
```

### Guarda opcional em B ao vivo

`arkhe_b_retrieval.py --python-crosscheck` congela o perfil habilitado e os hashes
de código-fonte Python no manifesto. Após a criação nativa do WER, verifica a resposta
salva, a evidência selecionada e a exportação dentro do mesmo orçamento de tempo de parede. Uma
divergência ou entrada não suportada bloqueia a conclusão deste perfil, preserva
a geração e qualquer WER nativo já criado e grava um diagnóstico. Ele nunca
rerrotula um WER previamente criado como inexistente. Um resultado correspondente adiciona
`cross_implementation_agreement=MATCHED_ASCII_LEXICAL_PROFILE` ao registro externo.

O campo nativo permanece `RECOMPUTED_IN_BRIDGE_SAME_IMPLEMENTATION` porque isso
descreve com precisão a própria ponte Rust. Ele não é promovido silenciosamente a um
rótulo sem qualificação `INDEPENDENTLY_VERIFIED`. O resultado Python é um artefato separado
de escopo definido, com `organizational_independence=false`, autenticidade não assinada não
verificada, `semantic_entailment=NOT_MEASURED` e `capability_demonstrated=false`.
Nenhum gate confiável autoriza mais ações por causa de concordância entre implementações.

Execução real: `output/arm-b-python-crosschecked-20261026/record.json` concluiu
sem avaliação com 143 tokens reportados pelo provedor em cerca de 40,3 segundos. Python e Rust
coincidiram na falha lexical e nos compromissos de exportação. Esta é uma execução local de desenvolvimento,
não um avaliador independente, replicação organizacional ou teste de capacidade.

```powershell
python scripts/arkhe_b_retrieval.py --corpus tests/evaluation/live-retrieval-local-corpus-v1.json --query "Which model does the local Ollama provider use?" --bridge-exe target/debug/examples/pilot_evidence.exe --retrieval-exe target/debug/examples/pilot_retrieval_citations.exe --output-dir output/B-python-crosschecked --allow-observed-total --python-crosscheck
```

Logs de validação estão retidos em `output/python-citation-validation-20261026/`.
Todos os seis comandos passaram, com fontes listadas inalteradas: broker 12, provedor 20,
B ao vivo 5, B/C legado 6 e verificação cruzada Python 8 testes; exemplos nativos executam 16
e 6 testes, com seis testes compartilhados repetidos entre binários. Nenhuma CI remota ou
rótulo mais forte de maturidade é inferido a partir dessas execuções locais.

A interpretação da reserva de tokens permanece inalterada: `grant` 0 é um identificador,
`upper_bound` é o valor reservado, e a reserva pré-worker já é testada.
Nem a segunda implementação lexical nem bytes coincidentes de relatório adicionam um teto
rígido de prompt+saída imposto pelo provedor, atestação de hardware, verificação semântica,
sandbox qualificada, assinatura ou checkpoint durável autenticado.

## Entrega para revisão externa, não independência organizacional simulada

`output/citation-external-review-20261026/external-review.zip` está pronto para um
revisor fora do autor/equipe original que não tenha visto as fontes anteriores nem
a conversa. APENAS esse ZIP é o artefato de entrega. Seu conteúdo público em allowlist
inclui uma especificação autônoma do perfil ASCII, 75 casos sem resposta,
esquema de resultado, template de submissão, instruções de revisão conceitual e hashes
de arquivos. Ele não contém nem código-fonte de implementação anterior nem o gabarito
privado. Os casos incluem as 74 entradas diferenciais anteriores e um par real de
reivindicação/origem gerado por modelo; IDs opacos embaralhados não carregam rótulo de veredito. Reutilizar casos
não os torna um benchmark secreto de capacidade nem uma amostra independente.

A especificação em `specs/evaluation/ASCII-LEXICAL-EXTERNAL-REVIEW-v1.md` define
limites de tokens, entidades/substrings exatas, ambos os conjuntos de stopwords, cardinalidades e
o limiar sem fornecer uma implementação. Ela exige explicitamente uma
crítica de adequação conceitual e contraexemplos adversariais junto com a
conformidade. Ela foi documentada pelo organizador original; isso não constitui por si só
uma especificação de autoria independente. Um revisor deve declarar acesso a
código anterior ou a esta conversa, e não reivindicar cegueira retrospectivamente.

`prepare_external_citation_review.py` mantém as saídas esperadas e a proveniência
em um diretório `private/` separado, excluído do ZIP. Não distribua esse
diretório, as saídas de autoteste do organizador nem o repositório ao revisor
cego. Nenhum revisor foi contatado e nenhum artefato foi publicado por esta tarefa.

`grade_external_citation_review.py` lê o JSONL de resultados submetidos e calcula o hash do
código-fonte/arquivo fornecido como bytes opacos. Ele NUNCA executa nem extrai código
do revisor. Ele rejeita hashes divergentes de especificação/casos, hashes alterados de pacote/fonte,
linhas duplicadas ou malformadas e reporta IDs ausentes/extras/diferentes sem
reduzir o denominador fixo. O manifesto retornado registra identidade do revisor,
organização e declarações de acesso a código-fonte, mas essas são declarações não verificadas.
Mesmo concordância completa mantém `organizational_independence_verified=false` e
`production_trust_field_modified=false` até avaliação humana independente. A
revisão conceitual não é pontuada automaticamente.

Seis testes locais passaram, cobrindo separação de pacote, não execução de código-fonte, promoção
falsa de independência, preservação do denominador, submissões malformadas e
adulteração. Um `ORGANIZER_SELF_TEST` explicitamente rotulado com respostas de referência
copiadas atingiu 75/75 apenas para validar a infraestrutura de avaliação. Ele NÃO é uma terceira
implementação nem revisão externa. Seu relatório é mantido separadamente em
`output/citation-external-review-selftest-20261026/`. Implementação externa real,
revisão e independência organizacional verificada permanecem pendentes.

```powershell
python scripts/prepare_external_citation_review.py --output-dir output/external-review-package
python -m unittest discover -s scripts/tests -p test_external_citation_review.py -v
python scripts/grade_external_citation_review.py --package-dir output/external-review-package --responses reviewer-results.jsonl --submission reviewer-submission.json --implementation-file reviewer-source.zip --output output/reviewer-conformance.json
```

As frentes de orçamento de tokens e assinatura não foram alteradas pela preparação desta
entrega. A reserva já ocorre antes da inferência; admissão total de prompt+saída imposta
pelo provedor é um requisito separado não satisfeito. Repetir reserva
e liquidação ou renomear `POSTCHECK_ONLY` não pode satisfazê-lo. WERs assinados igualmente precisam
de um assinante explicitamente confiável e política de verificação, não de uma promoção
autodeclarada de confiança. Uma terceira implementação por si só não habilita nenhuma dessas propriedades nem prova
suporte semântico/AGI.
