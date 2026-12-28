# Consumo offline de memo em Rust

O perfil opt-in `arkhe/arc-direct-memo-evidence/v1` consome respostas RPC brutas arquivadas,
e não o status decodificado do leitor Python nem seu `confidence_score`.
Ele suporta um quadro wrapper EOA Memo direto mirando `transfer()` de USDC com uma
movimentação nativa e seu espelho ERC-20. Quadros ou movimentações aninhados ou múltiplos
falham de forma fail-closed. O predicado ordinário de reconciliação v1 e as identidades
existentes de `WorkIntent`, `WER` e `MMR` permanecem inalterados.

## O que o verificador Rust verifica

1. Envelopes JSON-RPC limitados para chain ID, recibo, bloco e cabeça finalizada;
   apenas o chain ID de Testnet `5042002` é suportado por este protótipo.
2. Recibo bem-sucedido, alvo Memo direto, hash/número de bloco consistentes, a transação
   em seu índice de bloco fornecido e proveniência correspondente por log.
3. Exatamente um `BeforeMemo`/`Memo`/`Transfer` nativo/espelho ERC-20, com índices de log
   únicos e ordenados e o mesmo índice de quadro de memo.
4. Decodificação ABI estrita e limitada, endereços indexados, deslocamento/comprimento de
   bytes dinâmicos e preenchimento com zeros. Remetente, alvo USDC, valor nativo e espelho
   devem concordar. Valores nativos devem converter exatamente para micro-USDC; mint/burn e
   IDs zerados são rejeitados.
5. O Keccak-256 Ethereum do calldata reconstruído de `transfer(payee, amount)` em USDC é igual
   ao `callDataHash` emitido. `RustCrypto sha3 0.10.8` está fixado em `Cargo.lock`;
   a implementação usa `Keccak256`, não `Sha3_256`.
6. Uma `Transfer` determinística é derivada com referência `arc-memo-id:0x` seguida pelos
   64 caracteres hexadecimais COMPLETOS de `memoId`. Nenhum prefixo, corte UTF-8 ou
   interpretação do texto do memo como ID de fatura é realizado.
7. A origem da transferência compromete os bytes exatos de resposta da evidência sob um novo
   domínio. O pacote de reconciliação deve conter exatamente essa transferência derivada.
   As vinculações ordinárias de intenção/worker/entrada, a reexecução do predicado e a
   inclusão MMR confiável são então verificadas pelo verificador existente.

O `memoId` capturado é
`0x3837656331313461306600000000000000000000000000000000000000000000`.
O prefixo legível por humanos `87ec114a0f` é seu ASCII decodificado, não seu valor hex bruto.
A carga útil do memo é `MeshPort #142`. Nenhuma das strings estabelece uma dívida comercial.

## Reprodução

Use novos diretórios de saída. Nenhuma chamada RPC, chave ou pagamento é feito por este exemplo:

```powershell
cargo test --locked -p arkhe-verify-core --test memo_reconciliation
cargo run --locked -p arkhe-verify-core --example arc_memo_reconciliation -- demo output/arc-memo-capture-02 output/arc-memo-rust-new
cargo run --locked -p arkhe-verify-core --example arc_memo_reconciliation -- verify output/arc-memo-rust-new/matched/bundle.json output/arc-memo-rust-new/matched/local-trust.json
```

A demonstração localiza os arquivos de resposta brutos por meio do manifesto de captura,
verifica seus valores SHA-256 e os decodifica de forma independente em Rust. Nomes de arquivo
e tamanhos de leitura são restritos. Hashes de arquivo estabelecem consistência com aquele
manifesto fornecido, não autenticidade do próprio manifesto. Os bytes públicos de resposta bruta
existentes também foram mantidos como fixtures offline de regressão em `tests/fixtures/arc-memo`.

O exemplo constrói uma fatura SINTÉTICA explícita com referência, pagador, beneficiário, valor
e janela temporal exatos derivados. Ele produz:

| Caso | Resultado |
| --- | --- |
| Memo real arquivado + fatura sintética correspondente | `Matched` |
| Valor da fatura aumentado em uma micro-unidade | `Partial` |
| Referência de fatura diferente | `Unmatched` |
| Beneficiário de fatura diferente | `Unmatched` |
| Sem fatura | `Unmatched` |
| ID bruto do memo alterado após o compromisso do pacote | Rejeitado |

A transação de memo correspondida transporta 2 USDC de valor de teste. Trata-se de uma transação
diferente da observação anterior não referenciada de 16,17 USDC. Ambas são observações públicas
em Testnet; nenhuma fatura é um documento comercial real.

## Evidências e limites

> **Nota de escopo/arquivo:** os caminhos abaixo sob `output/` referem-se a artefatos locais efêmeros gerados durante o experimento e não versionados neste repositório; mantidos como referência em texto (`code span`) para rastreabilidade histórica sem links relativos quebrados.

Resultados do experimento (`output/arc-memo-rust-01/results.json`),
observação derivada (`output/arc-memo-rust-01/observation.json`) e
saída de testes locais (`output/arc-memo-rust-01/tests.log`) foram retidos localmente na execução original.

Consumo de resposta bruta, derivação determinística de referência e reconciliação estão
implementados. Identidade da origem, assinaturas de consenso, ancestralidade/atualidade da cabeça,
emissão de checkpoint e autenticidade de fatura NÃO são autenticadas de forma independente.
A finalidade permanece reportada pelo RPC. O checkpoint local / expectativas confiáveis gerados
junto a cada pacote de exemplo constituem confiança demonstrativa, não autoridade distribuída
independente. Uma origem maliciosa pode fabricar um histórico RPC autoconsistente.

Os campos declarados da fatura, a autoria do documento e o mapeamento de negócio ainda exigem
autoridade externa. Este perfil faz uma alegação precisa de consistência, não uma pontuação de
alta/baixa confiança. Ele não autoriza pagamentos, não previne replay, não persiste em
`PgWormGraph` nem ancora externamente. Uma [auditoria de mutação direcionada](ARC-MEMO-MUTATION-AUDIT.md)
subsequente exercitou onze mutantes selecionados e reteve dois novos testes após encontrar lacunas
de cobertura na unicidade de índice e na rejeição por tamanho de resposta. Todos os nove testes
originais permanecem. Nenhuma alegação universal de corretude ou demanda comercial é feita.

Um [adaptador durável PgWormGraph](ARC-MEMO-PERSISTENCE.md) separado agora armazena o pacote,
o envelope de observação e o checkpoint do grafo atomicamente, com evidência local real de
queda/recuperação de processo. O verificador puro de memo em si continua sem realizar escritas
em banco de dados ou ancoragem externa; o adaptador mantém as mesmas limitações de origem e
fatura sintética.
