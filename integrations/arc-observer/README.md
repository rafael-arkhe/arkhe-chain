# Observador da Arc Testnet

Captura somente leitura usando o RPC público publicado `https://rpc.testnet.arc.io`.
Nenhuma conta de indexador, carteira, pedido de faucet, chave privada ou submissão de transação
é necessária. Apenas o chain ID `5042002` é aceito. Esta é uma demonstração delimitada de
integração de evento único, não um histórico completo de conta nem serviço de produção.

## Reproduzir

A partir de `D:\arkhe`, use novos diretórios de saída:

```powershell
python -m unittest discover -s integrations/arc-observer -p 'test_*.py' -v
python integrations/arc-observer/arc_capture.py output/arc-capture-new --lookback 32
cargo run --locked -p arkhe-verify-core --example arc_reconciliation -- observe output/arc-capture-new/transfer.json output/arc-observation-new
cargo run --locked -p arkhe-verify-core --example arc_reconciliation -- verify output/arc-observation-new/bundle.json output/arc-observation-new/local-trust.json
```

## Contrato de observação

### Semântica de referência da reconciliação v1

Este é um perfil de referência explícita, não um fallback por valor/contraparte:

| Dados fornecidos | Comportamento |
| --- | --- |
| Fatura possui referência vazia | Entrada inválida de perfil; rejeitada |
| Transferência possui referência vazia; conjunto de faturas vazio | Unmatched |
| Transferência possui referência vazia; faturas possuem referências não vazias | Sem correspondência de referência; Unmatched |
| Transferência e fatura compartilham uma referência não vazia | Avaliar pagador, recebedor, janela temporal e valor |
| Referência/partes/janela correspondentes, recebimento menor que a fatura | Partial |
| Referência/partes/janela correspondentes, recebimento maior que a fatura | Excess |
| Mais de um candidato | Ambiguous; não escolher automaticamente um |

Rejeitar uma referência vazia de fatura não afirma que a fatura seja falsa,
ilegal ou tentativa de fabricação. Significa que este perfil carece da chave de correlação
que exige. Uma transferência pode permanecer não associada sem ser inválida.
O experimento sintético forneceu explicitamente a MESMA referência não vazia em ambos
os lados de uma entrada derivada. Nunca ignorou a referência ausente e nunca
fez correspondência apenas por valor/partes. Nenhuma correspondência de baixa confiança é implementada.
Alterar esse comportamento exigiria uma regra versionada separadamente e testes.

- Capturar o chain ID, a cabeça finalizada, um intervalo delimitado de logs do emissor nativo,
  o recibo da transação selecionada e o bloco selecionado. Reter exatamente os corpos de resposta
  com parâmetros de requisição e digests SHA-256 em `capture.json`.
- Usar apenas o emissor EIP-7708 `0xfffffffffffffffffffffffffffffffffffffffe`
  em 18 casas decimais. Não adicionar logs espelho ERC-20 de `0x3600...0000` a este fluxo.
  Deduplicar entregas idênticas por hash de bloco, hash de transação e índice de log;
  rejeitar duplicatas conflitantes. Eventos de igual valor em índices diferentes permanecem
  movimentações separadas.
- Normalizar para microunidades inteiras de USDC apenas quando exatamente representáveis. Registrar
  exclusões sub-micro, mint/burn e fora de faixa suportada em `excluded.json`, em vez
  de arredondar ou tratar mint/burn como recebimentos de clientes. O perfil atual
  não consegue representar todo valor de precisão nativa.
- Exigir recibo bem-sucedido, presença exata do log selecionado e hash/número de bloco
  correspondentes. Limitar o evento selecionado à altura finalizada reportada pelo RPC.
  Não há regra arbitrária de confirmação N+K nem fallback para `latest`.
- Manter o custo total de gás da transação (`gasUsed * effectiveGasPrice`) separado
  em unidades nativas, com seu pagador e resto de conversão. Nunca deduzir essa taxa
  do principal transferido nem alocá-la uma vez por log.
- Deixar `reference` vazia: um `Transfer` simples não tem referência de fatura. Nenhuma fatura
  sintética é criada para uma transação pública capturada. O exemplo importa a
  observação com um conjunto vazio de faturas, produzindo `Unmatched`.

A string de origem compromete o SHA-256 do manifesto de captura. O verificador Rust puro
compromete essa string como entrada, mas não abre nem autentica o arquivo de captura.
O manifesto retém metadados/finalidade RPC e taxas fora do esquema atual de `Transfer`;
esses campos não são verificados de forma independente pela verificação offline de MMR.
Observação TLS de RPC, hashes de corpo de resposta e consistência entre respostas não são
um certificado de consenso verificado de forma independente nem prova de autenticidade de fatura.
O arquivo de confiança local é gerado junto com o pacote apenas para demonstração.
Verificadores reais devem provisionar checkpoints confiáveis de forma independente.

O exemplo usa `Simulate` para evitar implicar autorização. Nenhum caminho de pagamento
`ContainmentGate`, append durável no PgWormGraph ou âncora externa de transparência é usado.
Evidência off-chain de referência, autenticação independente de origem e admissão em
produção permanecem trabalho adicional de integração.

## Observação ao vivo executada

A [captura retida](../../output/arc-live-capture-02/capture.json) cobre os blocos
68612115–68612146: 490 logs brutos, 466 movimentações elegíveis e 24 exclusões de precisão/escopo.
Uma movimentação de 16,17 USDC de teste foi selecionada:

`0x0f6bcb84a6064f3f4cb7c6cce91dee496fa277ad26b23a35d3b7d782e607fe5e`, índice de log 0.

Seu recibo/bloco foram verificados pelo script de captura. O
[pacote exportado](../../output/arc-live-observation-01/bundle.json) foi verificado localmente,
produzindo [Unmatched](../../output/arc-live-observation-01/verify.log). Isso confirma
comportamento ao vivo de leitura/normalização/empacotamento/verificação, não correspondência correta a uma fatura real.
A primeira tentativa Python recebeu HTTP 403 com o user agent padrão do `urllib`; a
captura teve sucesso após identificar o cliente como `ArkheArcObserver/0.1`.

Os sete testes locais do adaptador usam fixtures sintéticas de eventos para exercitar entrega
duplicada, exclusão de espelho ERC-20, movimentações distintas de igual valor, precisão,
mint/burn, logs malformados e consistência de recibo/bloco. Eles não substituem
evidência ao vivo nem estabelecem autenticidade de origem.

## Referências primárias

- [Rede e RPC](https://docs.arc.io/arc/references/connect-to-arc).
- [Emissor USDC e semântica de taxas](https://docs.arc.io/arc/references/usdc-system-events).
- [Finalidade de transação na Arc](https://docs.arc.io/integrate/wallets/transaction-lifecycle).

A Arc confirma transações sem contador probabilístico de confirmações; o
observador registra a observação finalizada do RPC, não verificação independente de consenso.
O histórico de testnet pré-Zero5 usa eventos legados e está fora de escopo.

## Experimento controlado de correspondência

O exemplo adicional `arc_observation_matching` usa a observação RPC real retida
junto com uma fatura deliberadamente fabricada e referência off-chain.
Preserva os bytes originais da transferência e exporta um sidecar marcado
`synthetic: true`. A referência é adicionada apenas a uma entrada derivada de correspondência, e
sua string de origem compromete o sidecar sob um domínio BLAKE3 dedicado. A
fatura também é marcada como sintética; o worker registra explicitamente a origem mista.
O núcleo não analisa/autentica de forma independente esse sidecar de referência.

```powershell
cargo run --locked -p arkhe-verify-core --example arc_observation_matching -- output/arc-live-capture-02/transfer.json output/arc-matching-new
```

O predicado e o verificador existentes não foram alterados para acomodar a demonstração.
Suas asserções explícitas e verificação local de pacote estabeleceram:

| Caso | Resultado |
| --- | --- |
| Observação original sem faturas | Unmatched |
| Fatura sintética e referência externa sintética, campos exatos | Matched |
| Valor da fatura aumentado em uma microunidade, pacote coerente reconstruído | Partial |
| Recebedor da fatura alterado, pacote coerente reconstruído | Unmatched |
| Referência vazia da fatura | Entrada inválida, rejeitada |
| Valor de pacote já confirmado alterado sem reconstruir compromissos | Rejected |

O caso de valor é `Partial` sob a regra v1, não `Unmatched`. Alterações coerentes de cenário
exercitam classificação; corromper um pacote confirmado exercita rejeição de
integridade. Nenhum dos dois é um experimento de mutação de código.

[Resultados e digest de origem](../../output/arc-live-matching-01/results.json),
[associação sintética](../../output/arc-live-matching-01/synthetic-association.json),
[verificação válida via CLI](../../output/arc-live-matching-01/matched-verify.log) e
[rejeição via CLI adulterada, saída 1](../../output/arc-live-matching-01/tampered-verify.log)
estão retidos. Isso demonstra correspondência controlada sobre uma transferência observada;
não estabelece uma fatura real, referência fornecida por cliente, obrigação autêntica,
prova de consenso ou checkpoint externo confiável de forma independente.

## Captura de memo

O mecanismo documentado de Memo da Arc é uma chamada wrapper
`memo(address,bytes,bytes32,bytes)` em
`0x5294E9927c3306DcBaDb03fe70b92e01cCede505`, emitindo eventos indexados `BeforeMemo` e
`Memo` ao redor da chamada alvo. Não se assume que seja um método de token USDC
`transferWithMemo`. Veja [memos de transação na Arc](https://docs.arc.io/arc/concepts/transaction-memos)
e [o tutorial/ABI oficial](https://docs.arc.io/arc/tutorials/send-usdc-with-transaction-memo).

O leitor opcional de memo usa `pycryptodome 3.23.0` para Ethereum Keccak-256 (não
SHA3-256). Ele já estava disponível no ambiente de execução; o leitor base
apenas de transferências continua usando somente a biblioteca padrão.

```powershell
python -m pip install -r integrations/arc-observer/requirements-memo.txt
python integrations/arc-observer/arc_memos.py output/arc-memo-new --lookback 4096
python -m unittest discover -s integrations/arc-observer -p 'test_*.py' -v
```

O leitor de memo busca chunks delimitados de 256 blocos sob uma cabeça finalizada reportada
pelo RPC, para no primeiro chunk não vazio e retém as respostas. Chamadas wrapper diretas
direcionadas a `transfer()` de USDC só podem ser estruturalmente associadas se remetente,
proveniência de eventos, frame ordenado, movimentação nativa única englobada e hash de
calldata reconstruído concordarem. Outros padrões/aninhados/multi-movimentação são retidos sem
associação automática. Bytes dinâmicos têm comprimento/offset/preenchimento verificados e delimitados.
Respostas 429 de RPC público têm retentativas delimitadas respeitando `Retry-After` numérico até
dez segundos; a varredura também espaça consultas de chunks. Uma varredura inicial atingiu 429;
a execução retida subsequente concluiu com esses controles.

O [relatório de memo ao vivo](../../output/arc-memo-capture-02/memos.json) encontrou um evento
nos blocos 68610133–68610388 após varrer 13 chunks. A transação
`0x0fad27c8645d2e093959695f95b72c9dd6a1fe577b1f9eee8be7de6ebb5b79a0`
possui índice de log de memo 13, associado ao índice de log de movimentação 11 sob as verificações
suportadas de transferência direta. Seu índice de memo é 795769. Origem e finalidade permanecem
observações RPC, não provas independentes de consenso.

O leitor NÃO preenche `Transfer.reference`, não fabrica fatura, não atribui
pontuação de confiança nem altera a regra de correspondência v1. `MemoId` e bytes de memo são metadados
do chamador; mapeamento específico de fatura por aplicação e evidência autenticada ainda
seriam necessários. O sidecar decodificado em Python não é usado como autoridade pelo Rust.
O novo [perfil offline de memo em Rust](../../docs/ARC-MEMO-RECONCILIATION.md)
consome independentemente as respostas brutas arquivadas e deriva uma referência com `memoId`
completo. Isso adiciona verificação estrutural, não autenticação de RPC/consenso.

Existem agora 15 testes Python locais: os sete testes de captura base mais oito testes de memo
cobrindo vínculo de chamada direta, divergência de calldata, múltiplas movimentações, ordenação
de frame, ABI/emissor malformado, divergência de remetente/alvo, evidência entre transações
e memos ausentes. Esses testes de fixture são separados da captura ao vivo retida.
