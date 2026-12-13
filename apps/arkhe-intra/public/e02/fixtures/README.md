# Fixtures de demonstração E02 (artefatos reais, recibos sintéticos)

Dois artefatos existentes neste repositório, comprometidos com `arkhe-mmr@1`,
2 folhas, referência no índice 0.

## Folhas (artefatos reais do repositório)

| Folha | kind | subject (BLAKE3-256 dos bytes do arquivo) | origem |
|---|---|---|---|
| `stage10-gguf/bundle.json` | `gguf-supply-chain` | `4accface05c07750535ad33c7ffa0c16337ada8aa95cdcbd366b040d934c8676` | `output/stage10-gguf/bundle.json` |
| `stage8-detection.json` | `stage8-alert` | `5be927f338c62f0ad34e70950dac2442e87f736ca6c908c0dd4972bc55a1c96e` | `output/stage8-detection.json` |

O `producer` de cada folha é a chave pública de laboratório do próprio perfil do artefato
(chave de builder de `output/stage10-gguf/trust.lab.json`; chave de fixture de laboratório do Stage 8).
Os rótulos são `synthetic-poc` porque ambos os perfis de origem são sintéticos de laboratório;
os digests, chaves e bytes são reais e reproduzíveis a partir deste repositório.

## Recibos (sintéticos)

O pagador, assinaturas e slots de `ref.json`/`anchor.json` são sintéticos: o
faucet da devnet respondeu HTTP 429 duas vezes em 2026-10-23, portanto nenhuma âncora on-chain
foi publicada ainda (spec §9: não retentar após 429). Tudo o que os
recibos afirmam é consistente com o dataset, logo todos os três motores
(WASM no navegador, Node no servidor, CLI) verificam `VERIFIED` contra esses arquivos —
mas a alegação de ancoragem em si não é real até que os recibos acima sejam
substituídos por recibos `getTransaction` capturados de uma conta devnet com saldo.

## Verificar

```
node scripts/e02_verify.mjs --receipt apps/arkhe-intra/public/e02/fixtures/ref.json --anchor apps/arkhe-intra/public/e02/fixtures/anchor.json --dataset apps/arkhe-intra/public/e02/fixtures/dataset.json
```

Os mesmos arquivos carregam na página `/verificar/e02` ("Carregar demonstração")
e verificam localmente no navegador via `arkhe-verify-wasm`.

## Regenerar

```
node scripts/e02_anchor.mjs dataset --out apps/arkhe-intra/public/e02/fixtures/dataset.json \
  --artifact apps/arkhe-intra/public/e02/fixtures/artifacts/stage10-gguf.json \
  --artifact apps/arkhe-intra/public/e02/fixtures/artifacts/stage8-alert.json
# recibos reais, assim que a conta de âncora tiver saldo:
node scripts/e02_anchor.mjs anchor --keypair <seed.txt> --dataset apps/arkhe-intra/public/e02/fixtures/dataset.json \
  --out apps/arkhe-intra/public/e02/fixtures --artifact apps/arkhe-intra/public/e02/fixtures/artifacts/stage10-gguf.json
```
