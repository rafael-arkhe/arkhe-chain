# Piloto de inferência cognitiva v1

Este piloto abre um caminho de inferência sem conta em nuvem. Ele avalia um modelo
local, não um modelo treinado pela Arkhe. A auditoria delegada existente permanece um
fluxo fixo separado. Nenhum resultado de inferência concede permissão ou submete uma
transação. Não há execução de ferramentas, treinamento, experimento de retenção ou
medição de ganho cognitivo da Arkhe nesta versão.

## Invariantes, ameaças, imposição e verificação

| Propriedade | Falha | Imposição | Verificação |
| --- | --- | --- | --- |
| Commit e árvore de origem limpos e idênticos antes/depois | Atribuição incorreta de origem | Validação Git | Manifesto e resumo |
| Rótulos esperados excluídos das requisições ao modelo | Vazamento de resposta | Construtor de requisição recebe apenas o texto do prompt | Alterar rótulos deixa o payload idêntico |
| Toda tentativa iniciada é visível | Viés de sobrevivência | Anexar eventos de início/término e fazer flush de cada um | Exigir 18 registros finalizados para execução completa |
| Limites fixos de geração | Comparações injustas | 128 tokens, seed 17, temperatura 0, uma chamada/item, timeout de 60 segundos | Inspecionar requisições registradas |
| Somente endpoint local | Gasto inesperado em nuvem ou transmissão de dados | IPv4 loopback exato, HTTP, porta explícita, sem credenciais, redirecionamentos ou proxies | Testes de rejeição de endpoint |
| Arquivos fixados | Substituição acidental de modelo/servidor | SHA-256 antes e depois | Pins da CLI e resumo |

A identidade do servidor em execução é atestada pelo operador. Calcular hash de arquivos não prova
que um processo carregou esses arquivos. Bibliotecas compartilhadas, template de chat, hardware
e runtime podem afetar os resultados. Isso não é atestação remota nem garantia de
reprodutibilidade bit a bit. Processos locais podem ler os arquivos de avaliação, portanto esta
não é uma fronteira de isolamento adversarial. Eventos de início permitem detectar uma execução
interrompida, não durabilidade sob perda de energia. Um resumo ausente significa execução incompleta.

## Protocolo restrito pré-registrado

18 requisições independentes sem estado, seis por condição, em ordem fixa:

1. Regra afim explícita: linha de base aritmética/de instrução.
2. Apenas exemplos: inferir a regra afim mais simples a partir de três exemplos.
3. Transferência: mesma regra/exemplos/consulta, com redação de etiqueta de encomenda.

Regras: `(a,b) = (2,1), (3,2), (4,-1)`. Entradas de exemplo: 1, 2, 3.
Entradas reservadas de consulta: 5, 7. Todas são declaradas em código antes da pontuação ao vivo.
São sondas sintéticas, não um benchmark secreto. Os rótulos são gerados
deterministicamente por aritmética, separadamente das requisições. Cada resposta deve ser
uma string de inteiro exata após remover espaços nas bordas, com motivo de término `stop`.
Respostas truncadas, malformadas e com falha permanecem incorretas no denominador.
JSON bruto da resposta, prompts, rótulos, latências e erros são retidos.

Isso mede indução restrita de regras few-shot e uma sonda de transferência de redação.
Não estabelece melhoria por experiência, aprendizado de pesos, retenção de memória,
independência do pré-treinamento ou generalidade ampla. Tamanho amostral de seis
por condição não sustenta uma alegação forte de capacidade. As condições têm o mesmo
teto de saída, mas os comprimentos de tokens de entrada diferem e devem ser incluídos na análise de custo.

## Backend local fixado

- Release `b12282` do `llama.cpp`, arquivo oficial Ubuntu x64.
- SHA-256 do arquivo: `26f7e67260769ea02db1972b0536cc881b5f13fc30a1caecd8cb3f070c9d5200`.
- Modelo: `Qwen/Qwen3-0.6B-GGUF`, revisão `23749fefcc72300e3a2ad315e1317431b06b590a`.
- Arquivo: `Qwen3-0.6B-Q8_0.gguf`, 639446688 bytes.
- SHA-256 dos pesos: `9465e63a22add5354d9bb4b99e90117043c7124007664907259bd16d043bb031`.
- Metadados de licença do modelo: Apache-2.0. Preserve a licença upstream ao distribuir.

Baixe dos repositórios oficiais, verifique o digest do arquivo antes de
extrair e mantenha os arquivos de runtime fora do checkout. Inicie o servidor
extraído com o arquivo de modelo exato, apenas em loopback:

```sh
llama-server -m /absolute/runtime/Qwen3-0.6B-Q8_0.gguf --alias arkhe-pilot \
  --host 127.0.0.1 --port 8087 -c 2048 -t 2 -ngl 0 --jinja
```

Registre o comando do servidor, o log de inicialização e o SHA-256 do binário. Execute a partir de um commit
de origem limpo usando Python 3.12+, sem dependência Python de terceiros:

```sh
python -B -m unittest discover -s tests -p test_cognitive_pilot.py -v
python -B scripts/cognitive_pilot.py --model arkhe-pilot \
  --weights /absolute/runtime/Qwen3-0.6B-Q8_0.gguf \
  --weights-sha256 9465e63a22add5354d9bb4b99e90117043c7124007664907259bd16d043bb031 \
  --server-binary /absolute/runtime/llama-server \
  --server-sha256 SHA256_OF_EXTRACTED_BINARY --output /absolute/evidence/fresh-run
```

Saída zero significa que a execução terminou sem erros de transporte e as verificações de identidade
passaram. Não significa que todas as respostas estiveram corretas. Inspecione `summary.json`.

## Como auditar este código

Verifique `identity` para imposição de código-fonte limpo, `validate_endpoint` e `infer`
para restrições de rede, `cases` para as tarefas declaradas, `payload` para separação de
rótulos e limites fixos, e `run` para registros, hashes e denominadores.
Recalcule pontuações exatas a partir dos eventos finalizados em `attempts.jsonl`. Confirme que existem
18 inícios e 18 términos com IDs únicos correspondentes. Verifique todas as flags de identidade.
Compare o commit/árvore do manifesto com o código-fonte publicado. Hashes de arquivos estabelecem
integridade apenas em relação a uma cópia confiável do resumo.

Para estudos posteriores, congele tarefas retidas separadas de múltiplas famílias e compare o
mesmo modelo isoladamente, com ferramentas e com o sistema Arkhe completo sob orçamentos explícitos
de tokens/tempo/ferramentas. Teste memória com reinicializações de sessão e ablação. Teste
aprendizado de pesos apenas com treinamento real, avaliação em conjunto retido e medições de esquecimento.
O Inspect pode hospedar avaliações locais/compatíveis com OpenAI:

- https://inspect.aisi.org.uk/providers
- https://github.com/ggml-org/llama.cpp/tree/b12282/tools/server
- https://huggingface.co/Qwen/Qwen3-0.6B-GGUF/tree/23749fefcc72300e3a2ad315e1317431b06b590a
