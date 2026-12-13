# Arc → Arkhe: protótipo de reconciliação offline

Esta biblioteca/exemplo opt-in observa registros de transferência fornecidos. Ela não
autoriza pagamentos, não consulta a Arc, não alega autenticidade de fatura nem executa ações.
A fixture é inteiramente sintética, incluindo hashes, horários e documentos.

O verificador puro verifica quatro condições independentes:

1. O `WorkIntent` e a regra fornecidos correspondem às expectativas retidas independentemente.
2. Os compromissos de `OperationId`, entrada, decisão e `WorkerExecutionRecord` concordam.
3. Um predicado independente e finito de correspondência reproduz a decisão.
4. O registro exato pertence ao índice especificado no checkpoint `arkhe-mmr@1` aceito,
   usando o digest de perfil e o verificador de provas existentes.

A entrada canônica é a estrutura tipada `Input` (ID de operação, regra, transferência,
sequência de faturas) codificada com o codificador determinístico existente sob novos
separadores de domínio. Projeções existentes de `WER`/`WorkIntent` e perfis MMR não mudam.
IDs de fatura devem ser estritamente crescentes; valores monetários são micro-unidades inteiras
de USDC. A regra suportada exige referência exata, pagador, beneficiário e janela temporal
inclusiva. Múltiplos candidatos resultam em `Ambiguous`. Um único candidato resulta em `Matched`,
`Partial` ou `Excess` conforme o valor; nenhum candidato resulta em `Unmatched`. Estas são
classificações por evento, não saldos agregados de fatura nem conclusões contábeis.

Bytes exatos do documento são comprometidos e fornecidos, mas seu conteúdo não é analisado
nem autenticado: a correspondência avalia os campos tipados da fatura. O significado, a autoria
e a consistência do documento com esses campos permanecem não verificados.
`observed_at` é evidência fornecida, não um carimbo de tempo confiável.

## Executar

A partir de `D:\arkhe`, escolha um novo diretório de saída:

```powershell
cargo test --locked -p arkhe-verify-core --test arc_reconciliation
cargo run --locked -p arkhe-verify-core --example arc_reconciliation -- demo output/arc-reconciliation-demo
cargo run --locked -p arkhe-verify-core --example arc_reconciliation -- verify output/arc-reconciliation-demo/bundle.json output/arc-reconciliation-demo/demo-trust.json
```

O exemplo recusa sobrescrever um diretório existente. Seu arquivo de confiança é um
checkpoint sintético local, gerado junto com o pacote apenas para a demonstração.
Para uso real, um verificador deve provisionar confiança de forma independente; aceitar a raiz
e a intenção esperada de um atacante nada prova sobre proveniência confiável.
O verificador não autentica emissão de checkpoint, atualidade, consistência entre checkpoints
ou ancoragem externa de transparência.

Os testes cobrem substituição de documento/valor/operação, checkpoint incorreto, prova/perfil
malformado e uma decisão forjada com hashes internamente consistentes e pertinência válida que
é rejeitada pela reexecução do predicado. A verificação somente-leitura é repetível. Ela não
consome uma prova, não previne replay, não previne reutilização de fatura entre casos nem
substitui um journal persistente.

## Integração remanescente

O [observador Arc somente-leitura](../integrations/arc-observer/README.md) separado agora
captura uma observação limitada em Testnet real, retém respostas brutas, normaliza o fluxo
nativo e o empacota por meio do comando de exemplo `observe`. O resultado executado é
`Unmatched` porque nenhuma fatura/referência foi fornecida. Metadados de finalidade e gás
permanecem em seu manifesto de captura, fora do escopo de autenticação de origem da prova
offline. As afirmações abaixo descrevem trabalho de produção ainda necessário, não a ausência
do novo caminho limitado de leitura.

Um adaptador de captura Arc de produção deve normalizar representações nativas/ERC-20 sem
dupla contagem, converter unidades explicitamente, reter respostas de origem e qualificar
a origem/finalidade das observações. Uma referência não faz parte de um evento `Transfer`
comum de USDC e requer uma origem evidenciada separadamente. O gás deve ser registrado
separadamente do principal transferido. Nenhuma transação de testnet foi submetida por este
protótipo ou observador; o observador leu uma transação pública existente.

A fixture MMR local não é um acréscimo de produção em `PgWormGraph` e não tem âncora externa.
Admissão durável, captura autenticada, distribuição de checkpoints e ingestão Arc de produção
permanecem trabalho separado de integração. Nenhuma alegação legal, fiscal, de entrega, de
posição exclusiva de mercado ou de disposição a pagar decorre desta demonstração.

## Evidência de mutação direcionada

A guarda de reexecução do predicado foi removida anteriormente em uma execução controlada;
o teste de decisão forjada falhou com o mutante e passou após restauração exata byte a byte.
Três mutações adicionais de guarda foram então exercitadas localmente:

- Ignorar a inclusão MMR é detectado por `untrusted_checkpoint_rejected`.
- Remover a comparação de digest de intenção/entrada inicialmente sobreviveu ao teste original
  de substituição de documento, pois outras verificações ainda rejeitaram aquela entrada.
- Remover a comparação de `OperationId` da mesma forma sobreviveu ao teste original.

Dois testes adicionais isolam essas últimas vinculações reconstruindo a decisão, os digests de
worker e o checkpoint sintético. A fixture de operação estrangeira também atualiza o digest de
intenção esperado, restando apenas a divergência de `OperationId`. Ambos detectam seus mutantes
direcionados. A confiança sintética de fixture é construída deliberadamente para isolamento;
isso não modela um atacante alterando a confiança real do host. O código-fonte do verificador
foi restaurado byte a byte após cada experimento.

Sobreviventes iniciais e resultados finais são retidos separadamente:

- [Resultados iniciais](../output/arc-reconciliation-mutation/a1adba7c476b42daa2230bedcf172875/summary.json).
- [Resultados dos testes isolados](../output/arc-reconciliation-mutation/b7fbd168991d426cbea29332b75a1e90/summary.json).
- [Saída completa da suíte restaurada](../output/arc-reconciliation-mutation/b7fbd168991d426cbea29332b75a1e90/full-suite.log).

A auditoria cobre quatro guardas específicas quando combinada ao experimento anterior de
predicado. Não constitui uma pontuação exaustiva de mutação nem prova de que quatro condições
amplas de verificação sejam universalmente independentes. Esses experimentos mutam o código-fonte
temporariamente; não os execute concorrentemente com outras edições ou builds.
