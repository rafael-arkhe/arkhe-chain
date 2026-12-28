# Guia Complementar em pt-BR — Pacote Selado `specs/mmr/`

> **Aviso de não normatividade:** este documento é um guia complementar em português do Brasil (pt-BR) destinado à leitura e navegação. Ele **não é normativo** e **não substitui** os artefatos originais em inglês listados em [`specs/mmr/MANIFEST.sha256`](../../specs/mmr/MANIFEST.sha256). Os arquivos selados permanecem inalterados byte a byte para preservar a integridade criptográfica do selo SHA-256 verificado automaticamente pelo `ptbr_guard.py`.

## Visão geral do pacote selado

O diretório `specs/mmr/` congela a especificação normativa do **perfil MMR v1** (Merkle Mountain Range) da Arkhe, juntamente com o esquema JSON de vetores dourados (`golden-vectors-v1.schema.json`), scripts de geração/verificação e os casos de teste de referência em Rust e Python.

## Mapa dos documentos selados (`specs/mmr/MANIFEST.sha256`)

| Arquivo selado | SHA-256 registrado | Escopo principal |
|---|---|---|
| [`specs/mmr/README.md`](../../specs/mmr/README.md) | `3d48bb9064f7c8be8de4d8cdcdb1bc2e11de4c34b83a241db43185f22e7a2a1d` | Visão geral do pacote MMR, estrutura de diretórios e instruções de validação |
| [`specs/mmr/docs/EXECUTION.md`](../../specs/mmr/docs/EXECUTION.md) | `be6368ee04961c2f1a53c773710f320c6136a29a14b3ff96f10eaa24d6ebd04a` | Procedimento de execução e registro dos resultados de verificação dos vetores |
| [`specs/mmr/spec/mmr-profile-v1.md`](../../specs/mmr/spec/mmr-profile-v1.md) | `c2a03091bda8cfa89a70b7c17bdbaf0cbc9a92627367eb199eb4abbec67359e1` | Especificação normativa do perfil MMR v1 (domínios BLAKE3, indexação, picos e provas de inclusão) |

## Artefatos técnicos complementares no mesmo manifesto

Além dos documentos Markdown, o mesmo `MANIFEST.sha256` sela:
- `specs/mmr/spec/mmr-profile-v1.json` — representação estruturada em JSON do perfil v1;
- `specs/mmr/schemas/golden-vectors-v1.schema.json` — esquema dos vetores dourados;
- `specs/mmr/scripts/generate_vectors.py`, `specs/mmr/tests/golden_vectors.json`, `specs/mmr/tests/golden_vectors.rs` e `specs/mmr/tests/verify_mmr_vectors.py` — geração e validação cruzada dos vetores.

## Verificação de integridade

Para conferir localmente os checksums dos documentos e artefatos selados:

```bash
(cd specs/mmr && sha256sum -c MANIFEST.sha256)
```

Na governança automatizada, `specs/mmr/MANIFEST.sha256` está registrado em `sealedManifestPaths` no arquivo `.github/ptbr-guard.json`, garantindo que a isenção de idioma só seja aceita enquanto o hash SHA-256 permanecer íntegro.
