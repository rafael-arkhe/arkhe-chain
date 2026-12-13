# Consumo offline de memo em Rust

O perfil opt-in `arkhe/arc-direct-memo-evidence/v1` consome respostas RPC brutas
arquivadas, não o status decodificado pelo leitor Python nem seu `confidence_score`.
Ele suporta um frame direto de wrapper Memo de EOA direcionado a `transfer()` de USDC com
uma movimentação nativa e seu espelho ERC-20. Frames ou movimentações aninhados ou múltiplos
falham em modo fechado (fail-closed). O predicado comum de reconciliação v1 e as identidades existentes de `WorkIntent`,
`WER` e `MMR` permanecem inalterados.

## O que o verificador Rust valida

1. Envelopes JSON-RPC delimitados para chain ID, recibo, bloco e cabeça finalizada;
   apenas o chain ID de Testnet `5042002` é suportado por este protótipo.
2. Recibo bem-sucedido, alvo Memo direto, hash/número de bloco consistentes, a
   transação no índice de bloco informado e proveniência correspondente por log.
3. Exatamente um `BeforeMemo`/`Memo`/Transfer nativo/espelho ERC-20, com índices de log
   únicos e ordenados e o mesmo índice de frame de memo.
4. Decodificação ABI estrita e delimitada, endereços indexados, offset/comprimento de bytes dinâmicos
   e preenchimento com zeros. Remetente, alvo USDC, valor nativo e espelho concordam. Valores
   nativos devem converter exatamente para micro-USDC; mint/burn e IDs zerados são rejeitados.
5. O Ethereum Keccak-256 do calldata reconstruído de USDC `transfer(payee, amount)`
   é igual ao `callDataHash` emitido. RustCrypto `sha3 0.10.8` está fixado em `Cargo.lock`;
   a implementação usa `Keccak256`, não `Sha3_256`.
6. Um `Transfer` determinístico é derivado com referência
   `arc-memo-id:0x` seguido por TODOS os 64 caracteres hexadecimais de `memoId`. Nenhum prefixo,
   recorte UTF-8 ou interpretação do texto do memo como ID de fatura é realizado.
7. A origem da transferência compromete os bytes exatos das respostas de evidência sob um novo
   domínio. O pacote de reconciliação deve conter exatamente essa transferência derivada.
   Os vínculos comuns de intent/worker/entrada, a reexecução do predicado e a inclusão confiável na MMR
   são então verificados pelo verificador existente.

O `memoId` capturado é
`0x3837656331313461306600000000000000000000000000000000000000000000`.
O prefixo legível por humanos `87ec114a0f` é seu ASCII decodificado, não seu valor hexadecimal bruto.
O payload do memo é `MeshPort #142`. Nenhuma das strings estabelece uma dívida comercial.

## Reprodução

Use novos diretórios de saída. Nenhuma chamada RPC, chave ou pagamento é realizado por este exemplo:

```powershell
cargo test --locked -p arkhe-verify-core --test memo_reconciliation
cargo run --locked -p arkhe-verify-core --example arc_memo_reconciliation -- demo output/arc-memo-capture-02 output/arc-memo-rust-new
cargo run --locked -p arkhe-verify-core --example arc_memo_reconciliation -- verify output/arc-memo-rust-new/matched/bundle.json output/arc-memo-rust-new/matched/local-trust.json
```

A demonstração localiza arquivos brutos de resposta pelo manifesto de captura, verifica seus
valores SHA-256 e os decodifica de forma independente em Rust. Nomes de arquivos e tamanhos de leitura
são restritos. Hashes de arquivo estabelecem consistência com o manifesto fornecido,
não autenticidade do próprio manifesto. Bytes públicos brutos de resposta existentes também foram
retidos como fixtures offline de regressão em `tests/fixtures/arc-memo`.

O exemplo constrói uma fatura explicitamente SINTÉTICA com a referência derivada exata,
pagador, recebedor, valor e janela temporal. Ele produz:

| Caso | Resultado |
| --- | --- |
| Memo real arquivado + fatura sintética correspondente | Matched |
| Valor da fatura aumentado em uma microunidade | Partial |
| Referência da fatura diferente | Unmatched |
| Recebedor da fatura diferente | Unmatched |
| Sem fatura | Unmatched |
| ID bruto do memo alterado após o commit do pacote | Rejected |

A transação de memo correspondida transporta 2 USDC de valor de teste. Ela é uma transação
diferente da observação anterior não referenciada de 16,17 USDC. Ambas são observações públicas
de Testnet; nenhuma fatura é um documento comercial real.

## Evidências e limites

[Resultados do experimento](../output/arc-memo-rust-01/results.json),
[observação derivada](../output/arc-memo-rust-01/observation.json) e
[saída dos testes locais](../output/arc-memo-rust-01/tests.log) estão retidos.

Consumo de resposta bruta, derivação determinística de referência e reconciliação
estão implementados. Identidade de origem, assinaturas de consenso, ancestralidade/atualidade da cabeça,
emissão de checkpoint e autenticidade da fatura NÃO são autenticados de forma independente.
A finalidade permanece reportada via RPC. O checkpoint local e as expectativas confiáveis gerados
junto com cada pacote de exemplo são confiança de demonstração, não autoridade distribuída de forma
independente. Uma fonte maliciosa pode fabricar um histórico RPC autoconsistente.

Os campos declarados da fatura, a autoria do documento e o mapeamento de negócio ainda exigem
autoridade externa. Este perfil faz uma reivindicação precisa de consistência, não uma
pontuação de alta/baixa confiança. Ele não autoriza pagamentos, não previne replay, não persiste
no PgWormGraph nem ancora externamente. Uma [auditoria de mutação direcionada](ARC-MEMO-MUTATION-AUDIT.md) posterior
exercitou onze mutantes selecionados e reteve dois novos testes após encontrar lacunas de cobertura
em unicidade de índices e rejeição de tamanho de resposta. Todos os nove testes originais
permanecem. Nenhuma reivindicação de corretude universal ou demanda comercial é feita.

Um [adaptador durável PgWormGraph](ARC-MEMO-PERSISTENCE.md) separado agora armazena o
pacote, o envelope de observação e o checkpoint do grafo atomicamente, com evidência local real de
queda/recuperação de processo. O verificador puro de memo em si continua sem realizar
escritas em banco de dados ou ancoragem externa; o adaptador mantém as mesmas limitações de origem e
fatura sintética.
