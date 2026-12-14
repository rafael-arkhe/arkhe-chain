# Arkhe × Ollama (provedor local)

O provedor local utiliza a API HTTP instalada do Ollama e o modelo local existente `north-mini-code-1.0:latest`. O arquivo `config/ollama.json` fixa o digest instalado; um modelo ausente ou alterado falha de forma fechada (*fail closed*). Nenhum modelo é baixado automaticamente.

## Uso a partir da raiz do repositório

```bash
python scripts/ollama.py status
python scripts/ollama.py chat "Explique a arquitetura Arkhe em português."
python scripts/ollama.py triage report.json High Triaged
```

Comandos equivalentes via gerenciador de pacotes: `pnpm ollama:status`, `pnpm ollama:chat -- "prompt"` e `pnpm ollama:triage -- report.json High Triaged`.
O inicializador usa `C:/Users/Lemes/AppData/Local/Programs/Ollama/ollama.exe` nesta conta Windows, inicia `serve` em modo oculto apenas quando necessário e reutiliza um servidor já ativo. Os logs gerados permanecem no diretório ignorado `ops/local`, mantendo o serviço Ollama em execução para requisições subsequentes.

Defina `ARKHE_OLLAMA_EXE` para outro binário e `ARKHE_OLLAMA_CONFIG` para outra configuração ao invocar Rust diretamente; o inicializador Python aceita `--config`. Origem local, modelo/digest, timeout, contexto e limites de saída são configurados em `config/ollama.json`. A origem padrão é `http://127.0.0.1:11434`. Esta integração aceita apenas loopback, desabilita redirecionamentos, proxies e retentativas e não habilita ferramentas (*tools*). O modelo ocupa 18 GB: o primeiro carregamento/geração nesta máquina pode levar minutos.

## Fronteira de análise do Arkhe

`arkhe-bugbounty::ollama::OllamaAnalyzer` implementa `LlmAnalyzer`. Ele solicita um schema JSON, faz o parsing e limita o resultado de forma independente, verificando se o modelo sustenta a proposta do chamador. Um resultado divergente ou malformado produz erro, nunca um registro de worker bem-sucedido. O texto do relatório é serializado em uma mensagem de usuário não confiável separada com um identificador de fronteira inédito. Esse identificador é apenas formatação; ele não constitui garantia contra injeção de prompt.

Um WER candidato aceito vincula o digest do relatório, o digest dos parâmetros, a identidade do modelo, o digest da resposta/avaliação e a confiança. `MODULE_ID` é `ollama-triage-v1`. Novos registros definem `module_version` como `<adapter-version>+model.<model-digest>`. O registro independente `TrustedWorkerKey` deve aprovar exatamente essa versão; um modelo diferente exige um vínculo revisado. Evidências antigas não são reescritas. `output_digest` permanece sendo o digest da proposta exigido pelo `ContainmentGate`; o digest do artefato de análise e os detalhes do modelo também são cobertos pela pré-imagem do WER. A governança precisa aprovar explicitamente esse módulo. Nenhuma lista de permissão de política é expandida pela instalação do provedor, e a confiança do modelo nunca concede autoridade. Um hook opcional `AnalysisAttestor` pode chamar um serviço de assinatura confiável e preparar um recibo destacado. Sem atestador, o WER permanece não assinado; `SignedWorkerVerifier` rejeitará a admissão sem um recibo válido autorizado. O comando CLI `triage` imprime apenas dados `UNTRUSTED_PROPOSAL` e nunca grava no HackenProof nem no WormGraph.

O `TriageExecutor` existente pode receber este analisador no lugar de um stub. O uso em produção ainda exige signatário/custódia configurados, admissão verificada e governança. As credenciais/codec do HackenProof e a reconciliação de resultados externos permanecem separadas.

## Verificação

```bash
cargo test -p arkhe-ollama -p arkhe-bugbounty --test client --test ollama --locked
```

Os testes padrão usam uma fixture HTTP para timeouts, digests alterados, respostas truncadas, ferramentas inesperadas, avaliações malformadas, divergências e vínculos WER. A inferência real é controlada por feature explícita que exige um modelo disponível:

```bash
# Defina ARKHE_OLLAMA_CONFIG como caminho absoluto para config/ollama.json.
cargo test -p arkhe-ollama --features ollama-integration --test ollama_live --locked -- --nocapture
```

A sonda de fronteira de bugbounty executa uma inferência real e reutiliza o registro candidato em quatro checagens determinísticas de infraestrutura: evidência admitida ausente, falha/registro de execução, retentativa concluída e conflito de parâmetros. Política, escopo, admissão e escritas upstream são explicitamente sintéticos; ela não invoca a API real do HackenProof nem avalia holdout ou acurácia semântica.

```powershell
$env:ARKHE_OLLAMA_CONFIG=(Resolve-Path config/ollama.json).Path
cargo test -p arkhe-bugbounty --features ollama-integration --test triage actual_ollama_analysis_obeys_admission_failure_retry_and_conflict_boundaries --locked -- --nocapture
```

## Limites do provedor local

Temperatura zero e modelo fixado não garantem saída repetível entre hardwares, runtimes, concorrência ou nonces inéditos de prompt. JSON Schema restringe formato, não veracidade factual. Fronteiras com nonce não bloqueiam toda injeção. O analisador atual avalia a proposta de severidade/estado do chamador; ele não gera nova severidade, não ativa política de classificação nem autoriza escrita.

Loopback não prova ausência de egresso: o daemon local pode estar comprometido ou configurado para encaminhar requisições. Este cliente rejeita sufixos conhecidos de modelos em nuvem, metadados de modelos remotos e entradas duplicadas no catálogo. Ele verifica o digest da tag antes e depois da inferência para detectar deriva observável; as checagens de API não equivalem a atestado atômico de pesos. Aplique desabilitação de nuvem e restrições de egresso na fronteira de serviço/implantação para relatórios sensíveis. Nenhuma alegação de isolamento de telemetria/rede ou computação confidencial é feita aqui.

Nenhuma ferramenta é passada à inferência, e chamadas de ferramenta retornadas falham de forma fechada. O escopo do programa é obtido pelo `TriageExecutor` antes da análise usando pins MCP revisados de forma independente. `search_comments` e `get_attachments` não são adicionados silenciosamente à lista de permissão. Não ocorre fallback de modelo auxiliar, download ou troca de modelo; qualquer rota desse tipo exige avaliação separada e vínculos de worker aprovados por modelo antes da ativação.

Referências de API: https://docs.ollama.com/api/chat e https://docs.ollama.com/capabilities/structured-outputs. Uma resposta JSON válida é saída não confiável de modelo, não prova de que um relatório está correto ou de que uma ação foi autorizada.
