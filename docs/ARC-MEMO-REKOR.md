# Checkpoint de memo ancorado no Rekor público

Um checkpoint MMR durável real foi submetido ao Rekor público em 2026-10-23.
O pacote combinado agora verifica o Rekor e as evidências originais de MMR/memo
offline. Nenhuma migração de banco de dados nem caminho de admissão/pagamento foi alterado.

## Resultado observado

- [Entrada pública](https://rekor.sigstore.dev/api/v1/log/entries/108e9186e8c5677af076356d2c0c7075f0d7cddd02eeb52964bbd8219609d6772f84b48367ee9ed5).
- `logIndex` global: `3418197865`; índice de prova do shard: `3296293603`.
- Tamanho da árvore do checkpoint assinado: `3296294542`; tempo integrado assinado: `1792753326`.
- SHA-256 do artefato: `e8cc818b9edee7b12e6eb358a361394708513f74613cd3cf61fc15120b089442`.
- [Pacote](../output/arc-memo-rekor-01/bundle.json),
  [resposta bruta](../output/arc-memo-rekor-01/rekor-create-response.json),
  [relatório](../output/arc-memo-rekor-01/report.json),
  [testes offline](../output/arc-memo-rekor-01/offline-tests.log),
  [auditoria de arquitetura](../output/arc-memo-rekor-01/architecture.log).

Origem: exportação PostgreSQL de `memo-postgres-audit-8cfd83aa088742daac03a176160a3713`.
Contém um memo real da Arc Testnet e uma **fatura sintética**. O resultado é
`Matched` para `synthetic-memo-invoice`; a autenticidade da fatura não é estabelecida.

## Formato e confiança independente

`arkhe/memo-rekor/v1` contém `durable_export`, `signer_public_key` e
`sigstore_bundle`. Os bytes originais do pacote e a prova local de MMR são retidos.
O artefato assinado é este array JSON UTF-8, sem quebra de linha final:

```text
["arkhe/memo-graph-checkpoint/v1", tenant_id, stream_id, root_lowercase_hex, leaf_count, profile_digest]
```

O Rekor recebe **apenas o seu SHA-256**, uma assinatura destacada ECDSA P-256 e uma
chave pública efêmera, usando `hashedrekord/0.0.1`. Nenhuma fatura, identificador de tenant,
resposta RPC bruta, credencial de banco de dados ou chave privada é enviada. A chave privada
não é persistida. Os recibos são salvos no diretório de exportação, ainda não em
uma tabela de âncoras no PostgreSQL.

Dois arquivos devem chegar separadamente do pacote não confiável:

1. `trusted_root.json`: obtido usando `@sigstore/tuf@4.0.2` fixado, partindo
   da raiz de bootstrap embutida do cliente oficial e de um cache limpo. O
   cliente oficial verifica rotações de raiz, assinaturas de metadados, versões,
   expiração e digest de alvo. Os metadados de cache são retidos em `tuf-cache/`.
2. `policy.json`: SHA-256 exato da raiz, compromisso do checkpoint, SHA-256 do SPKI do assinante
   e janela aceita de tempo integrado. Destinatários devem obter/aprovar essa
   política por um canal independente autenticado. A política adjacente de demonstração
   registra as escolhas desta execução; adjacência por si só não autentica o emissor
   nem o checkpoint pretendido pelo destinatário.

A verificação offline nunca atualiza o TUF nem aceita política embutida no
pacote. O adaptador seleciona exatamente o ID do log Rekor e a URL da instância pública
a partir da raiz fixada. Exige tanto SET quanto prova de inclusão Merkle com um
checkpoint assinado. O pacote oficial `@sigstore/verify@4.1.2` executa a verificação
criptográfica. Verificações adicionais do adaptador vinculam a chave pública do corpo Rekor,
o digest da mensagem, a raiz de prova declarada e o tamanho da árvore, além de rejeitar inteiros inseguros.

Os índices global e local de shard do Rekor v1 diferem intencionalmente: o SET autentica
o primeiro, enquanto o checkpoint/prova de inclusão autentica o segundo.
Após a verificação externa, o adaptador invoca o binário nativo Rust
`memo_persistence verify`, usando o checkpoint de grafo autenticado. O Rust verifica
o hash do pacote, a prova MMR, a derivação bruta do memo e a reexecução da reconciliação.
O perfil Fulcio existente permanece separado e continua rejeitando chaves simples.

## Reproduzir

Use uma versão suportada do Node (nesta execução: Node 24.19.0 empacotado) e o lockfile da raiz:

```powershell
pnpm install --frozen-lockfile
cargo build -p arkhe-wormgraph --example memo_persistence --locked
node integrations/cosign/memo-rekor-cli.mjs verify output/arc-memo-rekor-01/bundle.json output/arc-memo-rekor-01/trusted_root.json output/arc-memo-rekor-01/policy.json target/debug/examples/memo_persistence.exe
pnpm --filter @arkhe/sigstore-verifier test
```

Para uma nova submissão pública explicitamente pretendida (novo diretório obrigatório):

```powershell
node integrations/cosign/memo-rekor-cli.mjs anchor PATH_TO_EXPORT.json NEW_OUTPUT_DIRECTORY target/debug/examples/memo_persistence.exe
```

`anchor` verifica a exportação, atualiza o TUF, salva os arquivos de checkpoint/política/submissão
e publica. Ele consulta até dez vezes por inclusão, se necessário.
Investigue submissões com falha ou ambíguas antes de tentar novamente: uma entrada aceita no log
é pública e permanente. `verify` não precisa de rede nem banco de dados e emite sucesso
somente depois que ambas as camadas passam.

## Evidências de teste e limites

A suíte do pacote passou **31 testes**, incluindo **19 testes de âncora de memo**, com
acesso de rede negado. O comando compilou o verificador nativo a partir do código-fonte.
A auditoria de arquitetura passou: 27 crates Rust, 7 pacotes Node, 17 migrações imutáveis.

- Prova MMR modificada passa no Rekor e depois falha no Rust. Bytes de pacote modificados também.
- Hash irmão Rekor alterado, assinatura de checkpoint, SET, índice global/de shard,
  tempo, log ID, corpo ou assinatura do artefato são rejeitados.
- Remover a prova ou o SET é rejeitado. Raiz de prova/tamanho de árvore divergentes são rejeitados.
- Substituição de raiz, autoridade removida, pin de assinante incorreto e tempo inválido são rejeitados.
- A verificação positiva completa da CLI também executa com sockets negados.

Estes são testes de adulteração, não uma auditoria exaustiva de mutação. Esta MMR ao vivo tem uma
folha; a suíte anterior de PostgreSQL testou separadamente provas de três folhas e checkpoints
mais antigos. Fixtures e proveniência estão em `integrations/cosign/test/fixtures/memo-rekor/`.

O Rekor estabelece inclusão de um compromisso assinado sob um checkpoint de log
autenticado e a asserção assinada de tempo integrado do log. Ele não prova
dados verdadeiros/completos/mais recentes do operador, autenticidade da fatura, autenticidade do RPC Arc,
consenso/ancestralidade, identidade nomeada do operador nem consistência entre checkpoints.
Um operador ainda pode publicar raízes conflitantes. Nenhuma identidade Fulcio/OIDC nem
TSA RFC 3161 é reivindicada para o assinante efêmero. Monitoramento/testemunho,
distribuição de política aos destinatários, autenticação de origem e demanda comercial
permanecem trabalho separado.

Referências: [cliente TUF oficial](https://github.com/sigstore/sigstore-js/tree/main/packages/tuf),
[verificador oficial](https://github.com/sigstore/sigstore-js/tree/main/packages/verify),
[Rekor](https://docs.sigstore.dev/logging/overview/),
[hashed records](https://docs.sigstore.dev/logging/sign-upload/).
