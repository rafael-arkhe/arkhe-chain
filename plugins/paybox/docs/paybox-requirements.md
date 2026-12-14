# Guia de desenvolvimento de plugins PayBox

## Visão geral

Construa um servidor MCP padrão em TypeScript, empacote-o em um único `plugin.mjs`
e depois faça upload, configure e teste no portal de desenvolvedores. Você pode
instalar sua própria versão verificada de forma privada enquanto aguarda revisão.
A publicação para outros usuários exige aprovação manual de cada versão. Plugins
podem ler APIs e propor transações; o PayBox cuida da seleção de carteira,
políticas, aprovação e assinatura.

Comece com o starter `echo` abaixo e depois experimente os
[exemplos funcionais](#exemplos-funcionais). A conformidade local prova
compatibilidade de protocolo; testes hospedados provam a configuração de tempo de
execução; um plugin instalado exercitado por um agente prova a jornada do usuário.
Essas verificações são independentes. Este guia não afirma que um teste local
comprove pagamento ou execução em produção.

Se você estiver usando um agente de codificação, entregue a ele o
[guia de agente para plugins do hackathon](./paybox-skill.md) e descreva o que
deseja construir. O guia do agente referencia estes requisitos, os arquivos
starter e os exemplos.

## Acesso e elegibilidade

Use **Register with PayBox** com sua conta PayBox existente. Sessões de
desenvolvedor duram até três dias; sair revoga a sessão. Todas as ações do portal
de desenvolvedores usam essa sessão sem verificação adicional de passkey. Quando
o KYC da MoonPay for exigido, o portal exibe um selo de elegibilidade: o e-mail
da sua conta PayBox deve coincidir com o e-mail usado no KYC da MoonPay, portanto
conclua a verificação MoonPay se necessário e selecione **Recheck**. A
elegibilidade verificada desbloqueia o espaço de submissão. Quando o KYC não for
exigido, o espaço de submissão abre imediatamente após o login. Você pode compilar
e executar a conformidade local a qualquer momento.

Você pode submeter um projeto. O hackathon abre na sexta-feira, 16 de outubro às
8h, e encerra no sábado, 17 de outubro às 20h no horário de Nova York. Antes do
prazo, você pode enviar uma nova versão e submetê-la para revisão. Após o prazo,
ainda é possível visualizar e testar o projeto e editar acesso de rede, variáveis
e segredos. Não é possível enviar outro arquivo, submeter ou retirar uma versão,
nem excluir sua inscrição após o prazo.

## Capacidades e limites

| Capacidade | Como funciona |
|---|---|
| Leitura de dados | Retorna texto e saída estruturada validada por esquema a partir de uma ferramenta MCP padrão. |
| APIs externas | Usa HTTPS para hosts de rede configurados com exatidão. Adiciona credenciais de API como cabeçalhos intermediados por host. |
| Transações EVM | Retorna uma chamada não assinada em uma rede suportada; o PayBox monta e simula a transação. |
| Transações Solana | Retorna uma transação legada/v0 recente sem assinatura construída para o endereço público da carteira selecionada pelo usuário. |
| Teste privado | Após a submissão para revisão, seu projeto aparece na sua lista de plugins PayBox. Ative-o lá para testar em privado. |
| Distribuição pública | Cada nova versão de código exige aprovação manual. Proprietários podem atualizar hosts de rede, variáveis e credenciais de API sem reenviar código. |
| Interface customizada | Código hospedado não pode fornecer UI executável; o PayBox renderiza sua própria interface. |
| Estado persistente | Não dependa de memória ou disco entre execuções: cada operação usa um sandbox novo. |
| x402 | Propõe uma requisição HTTP paga na Base ou Solana; o PayBox valida a solicitação de pagamento e a conclui com sua aprovação. |

## Copie os arquivos do starter

Release do starter **1.0.2**. Os [checksums dos arquivos](./plugin-starter/v1.0.2/manifest.json) identificam esta release.

Crie uma pasta `my-plugin` e copie estes arquivos de texto puro nos caminhos abaixo.
Salve cada arquivo sem o sufixo `.txt`. Não é necessário ter conta PayBox nem
acesso a repositório. A ferramenta de exemplo fica em `src/plugin.ts`; os demais
arquivos fornecem a configuração de build e a verificação local.

| Arquivo a criar | Finalidade |
|---|---|
| [src/paybox.ts](./plugin-starter/v1.0.2/src/paybox.ts.txt) | Construtores de propostas de transação, esquemas de saída e conversão exata de valores. |
| [src/plugin.ts](./plugin-starter/v1.0.2/src/plugin.ts.txt) | Ferramenta `echo` de exemplo; substitua pelas suas ferramentas. |
| [package.json](./plugin-starter/v1.0.2/package.json.txt) | Dependências fixadas e comandos. |
| [tsconfig.json](./plugin-starter/v1.0.2/tsconfig.json.txt) | Configurações do TypeScript. |
| [pnpm-lock.yaml](./plugin-starter/v1.0.2/pnpm-lock.yaml.txt) | Instalação reproduzível de dependências. |
| [pnpm-workspace.yaml](./plugin-starter/v1.0.2/pnpm-workspace.yaml.txt) | Permite a etapa de instalação do esbuild. |
| [.gitignore](./plugin-starter/v1.0.2/gitignore.txt) | Exclui dependências e saída de build. |
| [paybox-plugin.json](./plugin-starter/v1.0.2/paybox-plugin.json.txt) | Nome da ferramenta de amostra e argumentos para verificação. |
| [scripts/conformance.mjs](./plugin-starter/v1.0.2/scripts/conformance.mjs.txt) | Verifica a compatibilidade MCP do plugin empacotado. |
| [starter-version.json](./plugin-starter/v1.0.2/starter-version.json.txt) | Versões do starter e do protocolo, toolchain de referência. |
| [scripts/process.mjs](./plugin-starter/v1.0.2/scripts/process.mjs.txt) | Ciclo de vida limitado de processos filhos e cancelamento. |
| [scripts/report.mjs](./plugin-starter/v1.0.2/scripts/report.mjs.txt) | Relatórios JSON estáveis e checagens de ambiente. |
| [scripts/schema.mjs](./plugin-starter/v1.0.2/scripts/schema.mjs.txt) | Validação JSON Schema de entrada/saída. |
| [scripts/test.mjs](./plugin-starter/v1.0.2/scripts/test.mjs.txt) | Executa checagem de tipos, builds reproduzíveis e conformidade. |

Ambientes suportados: macOS e Linux com Node.js 24 e `pnpm` 11.11.0. A CI usa
Node.js 24.21.0 em ambos os sistemas; usuários Windows devem usar WSL2. Fixe a
mesma versão patch do Node para builds reproduzíveis. Windows nativo não é suportado.

Para atualizar, copie a nova release para uma pasta separada, transfira seu
código-fonte e configuração de amostra, revise alterações de dependências e
execute todas as verificações novamente. Substitua todos os arquivos de ferramenta
em conjunto; não misture releases do starter.

Use a toolchain de referência:

```bash
cd my-plugin
pnpm install --frozen-lockfile
pnpm test
```

Edite `src/plugin.ts` para adicionar ferramentas MCP padrão. Atualize
`paybox-plugin.json` com um nome de ferramenta de amostra bem-sucedido e seus
argumentos antes de testar. Substitua `my-plugin` em `package.json` e `src/plugin.ts`
pelo nome do seu plugin.

| Comando | O que faz |
|---|---|
| `pnpm dev` | Inicia o servidor em código-fonte via stdio para um host MCP local. |
| `pnpm build` | Empacota código-fonte e dependências em `dist/plugin.mjs`. |
| `pnpm conformance` | Descobre ferramentas e executa a chamada de amostra configurada contra o bundle existente. |
| `pnpm test` | Executa checagem de tipos, compila duas vezes exigindo bytes idênticos e depois executa conformidade. |

## Entenda o resultado

A conformidade imprime um único relatório JSON e encerra com código 0 em sucesso ou
1 em falha. Execute `pnpm --silent conformance` para consumir apenas o relatório
JSON. A saída padrão (`stdout`) de `pnpm --silent test` também é um único relatório
JSON; diagnósticos de checagem de tipos e build vão para `stderr`. Ambos os
comandos encerram com código diferente de zero em falha ou cancelamento.

Todo relatório inclui `reportVersion: 1`, `starterVersion`, `protocolVersion`,
versão real de Node/plataforma/arquitetura em `toolchain` e `durationMs`. Uma
execução aprovada também reporta `sampleCall` com o nome da ferramenta e seu status.

Um resultado aprovado contém `status: "passed"`, `artifact.bytes`, `artifact.sha256`
e `discoveredToolCount`. Uma falha contém `status: "failed"`, `code` e uma
`message` concisa; não imprime `stdout`, `stderr` ou payloads de erro do plugin.
Ferramentas de build podem imprimir seus próprios diagnósticos antes do relatório final.

| Código de falha | Próximo passo |
|---|---|
| `environment_invalid` | Execute as verificações com Node.js 24. |
| `schema_invalid` | Corrija a declaração autocontida de JSON Schema 2020-12; referências remotas não são buscadas. |
| `arguments_invalid` / `result_invalid` | Alinhe os argumentos de amostra ou a saída estruturada ao esquema declarado. |
| `cancelled` | A verificação foi interrompida; execute novamente. |
| `config_invalid` | Corrija a ferramenta de amostra e os argumentos JSON em `paybox-plugin.json`. |
| `artifact_invalid` | Gere um `dist/plugin.mjs` UTF-8 não vazio com no máximo 10 MiB. |
| `typecheck_failed` / `build_failed` | Corrija o código-fonte ou o build usando a saída anterior do compilador. |
| `build_not_deterministic` | Remova entradas variáveis do build; entradas idênticas devem produzir bytes idênticos. |
| `startup_failed` | Verifique importações e inicialização; todas as dependências de pacote devem estar empacotadas. |
| `protocol_invalid` | Emita JSON MCP delimitado por quebra de linha em `stdout`, com IDs correspondentes e `resultType: "complete"`. |
| `tool_catalog_invalid` | Corrija metadados da ferramenta, formatos de esquema, paginação ou `x-mcp-header` não suportado. |
| `limit_exceeded` | Reduza o tamanho ou a contagem indicada na mensagem. |
| `timeout` | Conclua cada operação em até 10 segundos. |
| `tool_failed` | Corrija a chamada de amostra selecionada; ela retornou um erro MCP ou JSON-RPC. |
| `local_check_failed` | Verifique arquivos locais, permissões e ferramentas de build instaladas. |

## O que é verificado

Cada página de descoberta e chamada de amostra pode executar em um processo novo,
portanto não dependa de memória persistente entre chamadas. Chamadas hospedadas têm
orçamento de 10 segundos, e um tempo aprovado localmente não garante aprovação no
ambiente hospedado. Mantenha chamadas de ferramenta curtas. Escreva logs em
`stderr`; `stdout` é reservado para mensagens MCP.

| Verificação local | Limite |
|---|---:|
| Bundle | 10 MiB, UTF-8, nomeado `plugin.mjs` |
| `stdout` total por operação | 256 KiB |
| `stderr` total por operação | 16 KiB |
| Duração da operação | 10 segundos |
| Páginas de lista de ferramentas / total de ferramentas | 16 / 256 |
| Esquema combinado de entrada e saída por ferramenta | 64 KiB |
| Nome da ferramenta / cursor de paginação | 128 bytes / 1 KiB |
| Argumentos JSON de amostra | 64 KiB |
| Blocos de conteúdo de resultado | 128 |

As verificações validam seus argumentos de amostra e saída estruturada contra o
JSON Schema declarado sem buscar referências externas nem alterar valores. Adicione
seus próprios testes para comportamentos importantes e erros das ferramentas; a
aprovação cobre apenas a chamada de amostra configurada.

## Execução local e execução hospedada

Execute o starter e os comandos locais apenas para código escrito por você ou em
que você confie. A chamada de amostra realmente executa seu código e pode alterar
um sistema externo. Testes locais rodam com as permissões do seu sistema
operacional; eles não são o sandbox de segurança do PayBox.

O sucesso local não testa acesso de rede hospedado, credenciais intermediadas,
aprovação, assinatura ou execução de transações. Plugins hospedados recebem apenas
suas variáveis de ambiente não sensíveis configuradas e a autoridade de rede
aprovada. Configure credenciais de API como cabeçalhos intermediados no portal;
nunca empacote segredos nem espere que credenciais do ambiente local estejam
disponíveis em produção.

## Submeter projeto

Envie o arquivo `plugin.mjs` compilado pelo portal de desenvolvedores. Se um envio
for interrompido, selecione o arquivo e tente novamente.

Após `pnpm test` passar, envie apenas `dist/plugin.mjs` no
[portal de desenvolvedores](./). Não envie source maps, arquivos `.env`,
`node_modules` ou credenciais. Qualquer alteração no código-fonte exige recompilar
e retestar o artefato submetido.

Uploads são salvos para teste privado; apenas fazer upload não inscreve seu projeto
no hackathon. O PayBox descobre automaticamente suas ferramentas e mostra o
resultado no portal. Depois que as verificações passarem, aceite os Termos e
Condições do MoonPay Hackathon e selecione **Submit Project** para concluir sua
inscrição. Um novo upload precisa passar por suas próprias verificações. Se uma
verificação falhar por falta de configurações, configure o plugin e selecione
**Run checks again** após 30 segundos. Isso inicia uma nova execução limitada para
o mesmo upload.

O preflight nunca chama uma ferramenta nem injeta credenciais intermediadas. Seu
módulo ainda executa durante inicialização e descoberta, incluindo qualquer
atividade de rede permitida por sua configuração. Mantenha a descoberta livre de
efeitos colaterais; falhas da plataforma podem ser repetidas em até três tentativas.

Passar nas verificações não submete seu projeto nem concede aprovação de segurança.

## Teste suas ferramentas no PayBox

Depois que as verificações de sandbox passarem, abra **Test** e selecione
**Load tools**. Isso descobre apenas as ferramentas do upload exibido. Selecione
uma, insira um objeto JSON compatível com o esquema de entrada e clique em
**Run test**.

Um teste de ferramenta usa acesso real de rede configurado e credenciais
intermediadas e pode modificar dados em um serviço externo. Cada execução exige um
clique explícito. O PayBox nunca repete automaticamente uma chamada de ferramenta;
um resultado incerto significa que você deve verificar o provedor antes de decidir
executar novamente. Propostas de transação são exibidas apenas como dados: este
console não aprova, assina nem transmite transações.

Listas de ferramentas expiram após 10 minutos. Carregue as ferramentas novamente
após alterar o upload ou as configurações, inclusive rotação de credenciais.
Chamadas de plugin, testes hospedados e verificações compartilham uma cota por
usuário de uma inicialização por segundo e 1.000 inicializações em janela móvel de
24 horas. O portal exibe seus limites atuais. A validação de transação mantém seu
limite separado de uma validação ativa e 30 por hora. Os resultados são exibidos
apenas na página atual. Saídas contendo o valor literal de uma credencial
intermediada configurada são retidas.

## Validar uma proposta de transação

Se um teste de ferramenta bem-sucedido retornar um `io.paybox/transactionProposal`
declarado, selecione uma de suas carteiras PayBox ativas e escolha
**Validate transaction**. O PayBox verifica o resultado do teste e simula a
proposta para exibir uma prévia. A carteira selecionada fornece apenas seu endereço
público; nenhuma aprovação é criada e nada é assinado ou transmitido.

A validação possui uma cota separada de uma validação ativa e 30 por hora. Cada
resultado pode ser validado uma vez, em até cinco minutos e antes da expiração da
proposta. Alterar o upload ou as configurações exige um novo resultado de
ferramenta. Se uma validação aceita falhar ou seu desfecho ficar indisponível,
execute a ferramenta explicitamente novamente para obter uma nova proposta; lembre-se
de que a própria ferramenta pode ter efeitos colaterais externos. O sucesso da
simulação não estabelece segurança econômica nem garante execução futura.

## Propostas de pagamento x402

Retorne uma solicitação de pagamento x402 por meio da mesma propriedade
`io.paybox/transactionProposal` usada para transações EVM e Solana. Declare essa
propriedade no esquema de saída da ferramenta. Exemplo (substitua a expiração por
um timestamp UTC recente):

```json
{
  "content": [{ "type": "text", "text": "Proposed a paid search" }],
  "structuredContent": {
    "io.paybox/transactionProposal": {
      "version": "1",
      "kind": "x402",
      "expiresAt": "2026-10-14T17:04:00Z",
      "chain": "eip155:8453",
      "request": {
        "url": "https://api.example.com/search",
        "method": "POST",
        "body": { "query": "weather" }
      },
      "payment": {
        "asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        "maxAmount": "50000"
      }
    }
  }
}
```

`maxAmount` é uma string decimal positiva nas menores unidades do ativo: `50000`
equivale a 0,05 USDC. Os trilhos de pagamento suportados são USDC na Base
(`eip155:8453`) e na Solana (`solana:mainnet`, mint
`EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v`). A expiração deve ocorrer em até
cinco minutos. As requisições usam HTTPS na porta 443, `GET` sem corpo ou `POST`
com no máximo 64 KiB de JSON. Endpoints de pagamento hospedados devem usar um host
de rede configurado; plugins remotos usam sua origem conectada. Cabeçalhos
customizados e injeção de credenciais não são suportados nessas requisições de
pagamento. Não coloque segredos na URL nem no corpo.

O PayBox busca o desafio 402 ao vivo e verifica seu ativo e valor contra a proposta.
O usuário revisa o pagamento e o PayBox o envia com uma carteira elegível antes de
repetir o endpoint. Verifique o status resultante do pagamento e do serviço antes
de tentar outro pagamento.

A invocação do sandbox termina antes da aprovação. Consulte o ID de requisição
retornado; não execute o plugin novamente para concluir o pagamento. A resposta
terminal inclui o status do pagamento e a resposta do serviço. Uma falha do serviço
não significa necessariamente que o pagamento falhou: inspecione ambos antes de
tentar novamente. O plugin não é retomado automaticamente; um agente pode passar a
resposta paga para uma chamada subsequente do plugin.

A validação de desenvolvedor envia a requisição não paga e exibe uma prévia pública
de pagamento. Ela nunca cria aprovação, assina, transmite ou paga, e não comprova
sucesso do serviço pago. A requisição HTTP não paga ainda pode produzir efeitos no
lado do provedor. Cotas de execução de plugin se aplicam; o limite de valor da
proposta é separado da quantidade de chamadas do plugin.

## Exemplos funcionais

Cada arquivo abaixo substitui integralmente o `src/plugin.ts` do starter. Mantenha
as dependências fixadas e as ferramentas de build. Salve o arquivo referenciado sem
`.txt`, substitua `paybox-plugin.json` pela amostra correspondente e execute
`pnpm test`. Construa pastas/bundles separados para plugins distintos. Nenhuma
dessas verificações locais assina ou envia transações em blockchain.

| Exemplo | Código-fonte | Amostra `paybox-plugin.json` | Configuração hospedada |
|---|---|---|---|
| Echo | Starter acima | `{"tool":"echo","arguments":{"message":"hello paybox"}}` | Sem rede ou carteira. |
| API pública | [repository-info.ts](./plugin-starter/examples/repository-info.ts.txt) | `{"tool":"repository_info","arguments":{}}` | Adicione o host `api.github.com`. Lê dados ao vivo do GitHub; limites de taxa ou indisponibilidade podem falhar a verificação. |
| Proposta Base ETH | [base-transfer.ts](./plugin-starter/examples/base-transfer.ts.txt) | `{"tool":"propose_base_transfer","arguments":{"recipient":"0x1111111111111111111111111111111111111111","amountWei":"0"}}` | Selecione uma carteira compatível com Base para validação. A amostra de valor zero serve apenas para construção; requisitos de gas e simulação continuam valendo. |
| Proposta x402 | [x402-request.ts](./plugin-starter/examples/x402-request.ts.txt) | `{"tool":"propose_paid_request","arguments":{"endpoint":"https://api.example.com/paid","maxAmount":"50000"}}` | Substitua o endpoint ilustrativo por um endpoint Base-USDC x402 real e configure seu host antes da validação hospedada. `50000` USDC atômicos = máximo de 0,05 USDC. |

O exemplo Base aceita wei inteiro, não ETH: 1 ETH = 10^18 wei. Uma proposta não é
um recibo. Retorná-la não transfere fundos nem garante que a simulação passe. O
exemplo x402 apenas constrói um envelope localmente; `api.example.com` não é um
provedor de pagamento real e nunca é consultado por esse exemplo.

### Helpers de proposta

O starter inclui `src/paybox.ts`. Use seu esquema de saída e retorne o resultado do
construtor diretamente da sua ferramenta MCP:

```ts
import { atomicAmount, evmOutputSchema, proposeEvm } from "./paybox.js";

server.registerTool("transfer", {
  inputSchema: z.object({ recipient: z.string(), amountEth: z.string() }).strict(),
  outputSchema: evmOutputSchema,
}, async ({ recipient, amountEth }) => proposeEvm({
  chain: "eip155:8453",
  to: recipient,
  value: atomicAmount(amountEth, 18),
}));
```

Use `proposeSolana({ transactionBase64 })` com `solanaOutputSchema`, ou
`proposeX402({ chain, url, maxAmount })` com `x402OutputSchema`. O helper x402
seleciona o ativo USDC suportado para Base ou Solana; `maxAmount` é USDC atômico.
`atomicAmount("0.001", 6)` retorna `"1000"` sem arredondamento de ponto flutuante.
Os helpers fornecem o envelope de saída, a versão e a expiração de quatro minutos.
Passe `expiresAt` quando a cotação de um provedor expirar antes; os helpers nunca
estendem esse valor. Eles validam o envelope localmente e não assinam, submetem,
pagam ou selecionam carteira. O contrato bruto abaixo continua suportado.

### Moeda nativa, tokens e swaps

`proposeEvm` propõe uma chamada EVM. `value` é o valor em moeda nativa em wei
(ETH na Base), não um valor ERC-20. Não existe campo `token`, `transfer` ou `swap`
na proposta; campos desconhecidos são rejeitados.

| Ação | `to` | `value` | `data` |
|---|---|---|---|
| Transferência nativa de ETH na Base | Destinatário | Valor de ETH em wei | `0x` |
| Transferência ERC-20 | Contrato do token | `0` | `transfer(recipient, amount)` codificado em ABI nas unidades atômicas do token |
| Swap | Contrato de roteador ou protocolo | Entrada nativa quando exigida pelo protocolo; caso contrário `0` | Chamada de swap montada pelo provedor ou codificada em ABI, incluindo token, valor, destinatário e restrições de slippage |

Uma transferência pode ir para a mesma carteira, e um swap pode enviar sua saída
para outra carteira. As instruções do contrato determinam a ação; comparar
remetente e destinatário não classifica a operação. Títulos e descrições de plugins
são rótulos não confiáveis.

Por exemplo, com `viem` empacotado no seu plugin, uma transferência de USDC na Base
pode usar o helper de proposta existente. Adicione a dependência exata com
`pnpm add --save-exact viem@2.51.3` e codifique a chamada dentro da ferramenta:

```ts
import { encodeFunctionData, erc20Abi } from "viem";
import { atomicAmount, proposeEvm } from "./paybox.js";

const data = encodeFunctionData({
  abi: erc20Abi,
  functionName: "transfer",
  args: [recipient, BigInt(atomicAmount(amountUsdc, 6))],
});
return proposeEvm({
  chain: "eip155:8453",
  to: "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
  value: "0",
  data,
});
```

Aqui `recipient` é um endereço EVM validado (`0x${string}` em TypeScript),
`amountUsdc` é uma string decimal e USDC usa seis casas decimais: `"1.25"` vira
`1250000` unidades atômicas. A carteira ainda precisa de moeda nativa para taxas de
rede. Use o contrato implantado e o número de casas decimais corretos para cada
token e cadeia.

Um swap pode exigir primeiro uma autorização (`allowance`) ERC-20. A v1 aceita uma
transação por proposta, sem vetor de transações separadas de aprovação/swap. Se
uma transação adicional de autorização for necessária, proponha-a separadamente,
aguarde confirmação e então obtenha uma nova cotação/proposta de swap. O PayBox não
adiciona aprovações de token, não obtém cotações de swap nem escolhe slippage para
propostas genéricas. Transferências e swaps de tokens na Solana pertencem da mesma
forma às instruções de programa da transação não assinada; `proposeSolana` não as
adiciona nem as classifica.

A janela de transação exibe rede, remetente e detalhes brutos da transação; em EVM
também mostra o destino e o valor nativo em wei. Ela não fornece resumo decodificado
de transferência ERC-20, autorização ou variação de ativos em swap. Simulação
bem-sucedida ou recibo de rede bem-sucedido, isoladamente, não provam que os
valores pretendidos de token foram movimentados. Não descreva texto do plugin como
uma prévia de token ou swap verificada pelo PayBox.

### Seleção de carteira do usuário

O usuário ou seu agente escolhe a carteira pelo PayBox. Para Open Plugins
instalados, defina `use_plugin.wallet_id` junto com `plugin_id`, `tool_id` e
`input`. Obtenha o ID e o endereço público na lista de carteiras concedidas pelo
conector. O PayBox verifica se a carteira está disponível para o usuário e não
envia seu ID ao código do plugin. Havendo apenas uma carteira compatível, o campo
pode ser omitido; com múltiplas carteiras, ele é obrigatório. Um plugin não pode
escolher entre elas.

Na construção para Solana, o agente fornece o endereço público da carteira
escolhida como argumento `sender` da ferramenta quando o esquema exigir. O PayBox
verifica se o signatário codificado corresponde à carteira selecionada. Nunca
forneça chaves privadas. A validação no portal de desenvolvedores usa seu seletor
de carteiras próprias e a mesma verificação de remetente.

### Contrato de transação

Declare `io.paybox/transactionProposal` inline no esquema de saída da ferramenta e
retorne-o em `structuredContent`. Não coloque proposta em um resultado `isError`.
Defina `version: "1"` e `expiresAt` em UTC RFC3339 com segundos inteiros dentro de
cinco minutos (por exemplo,
`new Date(Date.now() + 240000).toISOString().replace(/\.\d{3}Z$/, "Z")`).

- EVM: `kind: "evm"`, `chain: "eip155:<chain ID>"` canônico e
  `transaction: {to, value, data}`. `to` é um endereço hex de 20 bytes, `value` é
  wei decimal sem sinal, `data` é calldata hex de comprimento par. Apenas uma
  chamada; a rede selecionada deve estar disponível no PayBox.
- Solana: `kind: "solana"`, `chain: "solana:mainnet"` e
  `transaction: {transactionBase64}`. Use Base64 canônico com preenchimento, no
  máximo 1.232 bytes decodificados, exatamente um signatário obrigatório que também
  seja o pagador de taxa (`fee payer`) e um slot de assinatura vazio. O PayBox
  substitui o `recentBlockhash` antes da simulação. Um placeholder zerado ou hash
  antigo é aceito; não peça um blockhash ao usuário ou ao agente. Nenhuma chamada
  RPC do plugin ou host de rede é necessária para preparação do blockhash. Apenas
  legada/v0; sem durable nonce, pré-assinatura, signatários extras ou patrocinador.
  Obtenha o endereço público do usuário como argumento da ferramenta ao construir
  uma transação de provedor; o PayBox o verifica contra a carteira escolhida para a
  requisição real. Nunca peça chave privada.
- x402: `kind: "x402"`, cadeia mainnet Base ou Solana,
  `request: {url, method, body?}` e `payment: {asset, maxAmount}`. Apenas ativos
  USDC exatos, HTTPS na porta 443, `GET` sem corpo ou `POST` com até 64 KiB de
  JSON. `maxAmount` é um inteiro positivo em unidades atômicas de USDC. Sem
  cabeçalhos customizados nem segredos em URLs/corpos. Consulte
  [Propostas de pagamento x402](#propostas-de-pagamento-x402) para o ciclo de vida
  de pagamento, ativos suportados e comportamento de validação.

Não inclua IDs de carteira, chaves de assinatura, modos de aprovação, assinaturas,
URLs RPC ou instruções de transmissão na proposta. O resumo da ferramenta não é
confiável; o PayBox verifica os bytes retornados e monta seu próprio plano.

### Preparação de blockhash na Solana

Ao construir uma transação não assinada com `@solana/web3.js`, use um placeholder
em vez de buscar um blockhash. Por exemplo, dentro de uma ferramenta que já recebe
os argumentos públicos `sender`, `recipient` e o inteiro `amountLamports`:

```ts
import { PublicKey, SystemProgram, Transaction } from "@solana/web3.js";

const from = new PublicKey(sender);
const transaction = new Transaction({
  feePayer: from,
  recentBlockhash: "11111111111111111111111111111111",
}).add(SystemProgram.transfer({
  fromPubkey: from,
  toPubkey: new PublicKey(recipient),
  lamports: BigInt(amountLamports),
}));
const proposal = {
  version: "1", kind: "solana", chain: "solana:mainnet",
  expiresAt: new Date(Date.now() + 240000).toISOString().replace(/\.\d{3}Z$/, "Z"),
  transaction: {
    transactionBase64: transaction.serialize({
      requireAllSignatures: false, verifySignatures: false,
    }).toString("base64"),
  },
} as const;
```

Retorne `proposal` em `structuredContent["io.paybox/transactionProposal"]`. Este é
um trecho de construção para um plugin que usa esse SDK; empacote sua dependência
junto ao plugin. O PayBox preserva as instruções, contas e valor, fornece um
blockhash recente e simula a transação antes da aprovação. Payloads legados/v0 sem
assinatura construídos por provedor passam pela mesma preparação. Payloads
pré-assinados são rejeitados antes de qualquer reescrita. Imediatamente antes da
assinatura, o PayBox atualiza o blockhash e resimula as mesmas instruções.
Propostas EVM atualizam seu nonce e reverificam a execução sem elevar os limites
de taxa aprovados. O `expiresAt` original da proposta continua valendo. Uma vez
iniciada a assinatura, o PayBox congela a transação preparada para que retentativas
não possam criar outro pagamento. Se a proposta expirar ou as taxas excederem o
limite, verifique o status da requisição anterior antes de solicitar nova proposta.

### Execução pelo PayBox

Quando uma ferramenta instalada propõe uma transação EVM ou Solana, o PayBox abre
sua janela de transação. Revise os detalhes, aprove quando exigido e submeta. O
PayBox valida a transação antes de assinar, depois transmite e confirma na rede.
Um payload assinado isoladamente nunca conta como sucesso de execução.

Consulte o ID de requisição retornado. `pending_confirmation` significa que o
resultado da transmissão ainda está sendo reconciliado; `success` inclui o hash da
transação confirmada. Uma transação falha ou com desfecho desconhecido deve ser
verificada antes de pedir nova proposta. Repetir a submissão para a mesma
requisição não cria outra transação. A validação no console de desenvolvedores
permanece restrita à simulação.

## Configurar rede e segredos

Em **Test & configure**, adicione apenas os nomes de host exatos que suas
ferramentas consultam; curingas, cadeias de redirecionamento e destinos arbitrários
não fazem parte do contrato de rede. Mantenha chamadas de rede fora da
inicialização do módulo e da descoberta de ferramentas. Use requisições limitadas
(por exemplo, timeout de quatro segundos em `fetch`) para que inicialização do
sandbox e trabalho caibam em dez segundos.

Em **Variables & Secrets**, escolha *Environment variable* para configuração não
sensível em `process.env`. Para uma chave de API, escolha *Secret* e especifique o
hostname de destino, o nome do cabeçalho e o valor (incluindo `Bearer ` se
necessário). O PayBox adiciona esse cabeçalho às requisições enviadas ao host
escolhido. Seu plugin faz uma requisição comum a esse host e não lê o segredo de
`process.env`. Nunca registre em log nem retorne segredos. Teste no portal para
confirmar o envio do cabeçalho; execuções locais não o incluem.

Fazer upload ou alterar configurações invalida o contexto de teste anterior.
Recarregue as ferramentas e execute novamente a amostra específica. Plugins
instalados mantêm sua versão de código e usam os hosts de rede, variáveis e
segredos mais recentes do proprietário em novas chamadas, inclusive após submissão
ou publicação. Proprietários podem rotacionar chaves de API expiradas ou adicionar
hosts ausentes sem enviar outro bundle nem fazer nova submissão. Alterações de
código exigem nova versão antes do prazo do hackathon e revisão pública. As
gravações de configuração usam sua sessão autenticada de desenvolvedor; nenhuma
verificação extra de passkey é exigida. Se sua sessão expirar ou você sair, entre
novamente antes de salvar. Edições de configuração não consomem tentativas de
upload/submissão. Cada plugin pode configurar até 16 hosts de rede e 16 credenciais
intermediadas.

## Usar seu plugin por meio de um agente

1. Submeta seu projeto verificado para revisão. Ele aparece em **Unofficial plugins**
   na sua conta PayBox; ative-o lá para testar em privado.
2. Conecte seu agente/host MCP à mesma conta PayBox. Use `discover_plugins` e
   `get_plugin` para obter as ferramentas e esquemas atuais do plugin instalado.
3. Invoque a ferramenta por meio de `use_plugin` usando os identificadores e o
   esquema descobertos. Não adivinhe o identificador nem presuma que seja o nome do
   seu projeto.
4. Para uma ferramenta de dados, verifique o resultado estruturado retornado. Para
   uma proposta, revise a solicitação no PayBox, escolha a carteira e conclua a
   aprovação/assinatura exigida. Acompanhe o ID de requisição retornado até um
   status terminal; o sucesso da ferramenta isoladamente não equivale ao sucesso da
   transação. Inspecione o recibo ou a falha antes de tentar novamente.
5. Para x402, o sandbox encerra antes do pagamento. Uma resposta paga chega por meio
   da solicitação PayBox; processá-la posteriormente exige uma nova chamada explícita
   do plugin. Não execute novamente a ferramenta de pagamento apenas para consultá-la.
6. Uma versão pendente fica disponível apenas para você, não publicamente. Atualizar
   um plugin aprovado exige nova revisão; instalações existentes permanecem na
   versão aceita até serem atualizadas.

## Antes de submeter

- Compile e teste seu `plugin.mjs` e faça upload antes de sábado às 20h no horário
  de Nova York.
- Adicione cada hostname de rede consultado pelas suas ferramentas. Adicione
  variáveis não sensíveis e segredos por host em **Variables & Secrets**.
- Execute as verificações hospedadas e uma chamada de ferramenta de amostra. Se a
  ferramenta propuser uma transação, valide sua prévia com uma de suas carteiras.
- Aceite os termos do hackathon e selecione **Submit Project** antes do prazo. Seu
  projeto permanece visível depois, e você ainda pode atualizar suas configurações.
