# Guia Complementar em pt-BR — Pacote Selado `specs/akg/`

> **Aviso de não normatividade:** este documento é um guia complementar em português do Brasil (pt-BR) destinado à leitura e navegação. Ele **não é normativo** e **não substitui** os artefatos originais em inglês listados em [`specs/akg/MANIFEST.sha256`](../../specs/akg/MANIFEST.sha256). Os arquivos selados permanecem inalterados byte a byte para preservar a integridade criptográfica do selo SHA-256 verificado automaticamente pelo `ptbr_guard.py`.

## Visão geral do pacote selado

O diretório `specs/akg/` congela a especificação normativa do **AKG (Arkhe Knowledge Graph)**, incluindo o snapshot normativo consolidado, o fechamento de formato de fio (`AKG-CBOR-v1`), a resolução de políticas, o registro de domínios, auditorias de propagação de achados e digests de política, o gate de congelamento B0.2 e o esquema de vetores de conformidade B1.

## Mapa dos documentos selados (`specs/akg/MANIFEST.sha256`)

| Arquivo selado | SHA-256 registrado | Escopo principal |
|---|---|---|
| [`specs/akg/README.md`](../../specs/akg/README.md) | `a02ffa0953a3d23ecf86fc044db21be7c7a9fda8fb8e3825c7ef5c214bb29202` | Índice do pacote AKG, artefatos congelados e comandos de auditoria |
| [`specs/akg/docs/01-Consolidated-Normative-Snapshot.md`](../../specs/akg/docs/01-Consolidated-Normative-Snapshot.md) | `4f5bb2fc5619b3b43c31876fab3fe7afd2f3f93e51eae775a7c409e63391416e` | Snapshot normativo consolidado do modelo de dados e invariantes do AKG |
| [`specs/akg/docs/02-Wire-Closure-Patch-v3.md`](../../specs/akg/docs/02-Wire-Closure-Patch-v3.md) | `4eac4005fc3a2fa5c6f1b170429f1590b5d2314fb6e617478b179f437a596bd2` | Fechamento do formato de serialização em fio (v3) e regras de codificação canônica |
| [`specs/akg/docs/03-VerificationMethod-Subtypes-Clarification.md`](../../specs/akg/docs/03-VerificationMethod-Subtypes-Clarification.md) | `72f6f952677d078725792c9d3ff6751af4436254a790b3afe269adfe646c2759` | Esclarecimento dos subtipos de `VerificationMethod` |
| [`specs/akg/docs/04-PolicyResolutionProfile.md`](../../specs/akg/docs/04-PolicyResolutionProfile.md) | `b5bc7dc892f5885408f380d0144fd4c64d9750026137bfd0f728d7f417d46d9e` | Perfil de resolução de políticas e precedência |
| [`specs/akg/docs/05-Appendix-B0.2-Field-Classification-Matrix.md`](../../specs/akg/docs/05-Appendix-B0.2-Field-Classification-Matrix.md) | `4fe890ea6e055283eb3986992c32f0904ea6dad6d44c481566d811021f8c317f` | Matriz de classificação de campos do apêndice B0.2 |
| [`specs/akg/docs/06-Domain-Registry-v1.md`](../../specs/akg/docs/06-Domain-Registry-v1.md) | `db5ce50ef9e12bae577e10b099695cbf58c641d7d07ff0e49840abd1fc530650` | Registro de domínios de separação criptográfica (v1) |
| [`specs/akg/docs/07-FindingPropagationAudit.md`](../../specs/akg/docs/07-FindingPropagationAudit.md) | `675deed2525cef73d3d69712c6860577dd1ee8d20146505a505a802d669fd4c8` | Auditoria de propagação de achados de verificação |
| [`specs/akg/docs/08-PolicyDigestPropagationAudit.md`](../../specs/akg/docs/08-PolicyDigestPropagationAudit.md) | `91446c93c418fb4167f09cb8074206274f68e06f6ae2f5009bab153c025f9a89` | Auditoria de propagação de digests de política |
| [`specs/akg/docs/09-B0.2-Freeze-Gate.md`](../../specs/akg/docs/09-B0.2-Freeze-Gate.md) | `1ffa1f7c54ba0f89b956be049ab03731285aac14b4527ea5253468d233e2bc8e` | Critérios e evidências do gate de congelamento B0.2 |
| [`specs/akg/docs/10-B1-Conformance-Vector-Schema-DRAFT.md`](../../specs/akg/docs/10-B1-Conformance-Vector-Schema-DRAFT.md) | `12fb6695d0a830bd3f04612370c57c972137356cf0bd70b3167e627c553cafb8` | Rascunho do esquema de vetores de conformidade B1 |

## Verificação de integridade

Para verificar localmente que nenhum artefato selado foi alterado:

```bash
(cd specs/akg && sha256sum -c MANIFEST.sha256)
```

Na governança automatizada, `specs/akg/MANIFEST.sha256` está registrado em `sealedManifestPaths` no arquivo `.github/ptbr-guard.json`. Qualquer modificação em um documento selado faz o `ptbr_guard.py` emitir erro de integridade `[sealed-manifest]`.
