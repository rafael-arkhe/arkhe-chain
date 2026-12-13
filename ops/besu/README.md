# B0: ancoragem local de checkpoint

Este experimento segue o tutorial oficial QBFT de quatro validadores:
https://docs.besu-eth.org/private-networks/tutorials/qbft/

Ele fixa `hyperledger/besu:26.7.1` e rejeita versões reportadas abaixo de 26.7.1.
Isso não estabelece que esse mínimo permaneça suficiente para implantações futuras.
Operadores de produção devem manter separadamente sua linha de base de segurança atual.

## Reproduzir

Pré-requisitos: Docker ou Podman, role de runtime PostgreSQL 16 migrada, Node 24,
toolchain Rust/WASM e `wasm-pack`. Execute a partir da raiz do repositório:

```
npm install --prefix ops/local/besu-tools --no-save --package-lock=false ethers@6.16.0 solc@0.8.30
cargo build -p arkhe-bugbounty --locked
cargo test -p arkhe-bugbounty --features postgres-integration --locked
wasm-pack build verification/crates/arkhe-verify-wasm --target nodejs --out-dir pkg --locked
python scripts/besu_b0.py up
```

Defina `ARKHE_TEST_DATABASE_URL` para testes de persistência. O tenant dedicado de fixture
sintética B0 adota por padrão `bugbounty-b0-local`; sobrescreva com `ARKHE_B0_TENANT`.
Defina `DATABASE_URL` e `ARKHE_TENANT_ID` para o tenant real persistido na exportação:

```
target/debug/export_checkpoint ops/local/besu-b0/checkpoint.json
python scripts/besu_b0.py anchor --checkpoint ops/local/besu-b0/checkpoint.json
python scripts/besu_b0.py stop
```

Binários Windows usam `.exe`. Para Docker adicione `--engine docker` aos comandos Python;
o Podman usa por padrão a conexão `arkhe-runtime`.

## O que é verificado

O exportador serializa contra appends do WormGraph usando um advisory lock por tenant,
lê hashes de registro por posição persistente de append, constrói uma MMR e persiste seu
checkpoint na tabela append-only de checkpoints. Exporta uma prova e bytes canônicos
do checkpoint. Posições de registros existentes são atribuídas uma única vez por migração aditiva;
todos os escritores subsequentes devem usar os métodos de admissão do grafo e o lock compartilhado.

O script de ancoragem reproduz independentemente a codificação do checkpoint, verifica seu
digest BLAKE3 separado por domínio, verifica a inclusão MMR usando o módulo WASM real
e rejeita uma folha alterada. Em seguida verifica a versão reportada do Besu e os
quatro validadores, implanta `AnchorRegistry`, ancora o digest do checkpoint, aguarda
um recibo bem-sucedido, relê o digest e verifica regras de retentativa/conflito/proprietário.
O contrato armazena o digest do checkpoint, **não** uma raiz MPT Ethereum ou WER.
É um registro por tenant/stream. A verificação MMR permanece offline.

O RPC é publicado apenas em `localhost:18545`. A carteira privada de teste, chaves dos nós,
checkpoint e recibos ficam em armazenamento local ignorado pelo git ou no volume nomeado do contêiner.
A carteira é uma conta descartável de teste, nunca uma credencial de produção.
Pare os quatro validadores após o uso; seu volume é preservado.

## Limites

Validadores locais em um único host não demonstram quatro organizações independentes.
B0 prova a mecânica de ancoragem para fixtures persistidas, não verificação em produção,
interoperabilidade HackenProof, B1 multi-log, B2 consórcio, B3 Ed25519 on-chain,
B4 privacidade Tessera, promoção C2PA nem conformidade de implantação.
O workflow dedicado do GitHub está configurado; um PASS local não é execução remota.

## Evidência de execução local

Resultados locais (incluindo falhas retidas antes das execuções corrigidas) estão em
`docs/evidence/local/2026-10-17/arkhe-bugbounty-persistence/RESULTS.md`.
Uma execução B0 aprovada contém endereço real de contrato, hash de transação e número
de bloco; seu checkpoint é construído a partir de quatro WERs sintéticos persistidos de fixture.
O checkpoint e o recibo são copiados ao lado desses resultados sem chaves de carteira.
A evidência não promove a crate, C2PA ou um consórcio para prontidão de produção.
