# arkhe-verify — Fase 1

`arkhe-verify` é a superfície portátil de verificação do Arkhe.

Ele não substitui IDEs, GitHub, Cosign, Docker ou Kubernetes. Ele fornece um
núcleo único de verificação e o expõe por meio de adaptadores finos:

- Núcleo nativo Rust
- CLI
- WASM
- Servidor MCP
- GitHub Action
- Ponte Cosign/Sigstore

## Fronteira de confiança

O núcleo Rust é puro e determinístico: sem rede, sem sistema de arquivos, sem
relógio ambiente, sem resolução mutável de política.

Adaptadores fornecem bytes; o núcleo os verifica.

`SameCanonicalInputs => SameVerificationResult`

## Gates da Fase 1

1. vetores golden estáticos são consumidos, nunca regenerados na CI;
2. nativo e WASM devem concordar em cada vetor golden;
3. entradas desconhecidas/inválidas falham em modo fechado;
4. MCP é um adaptador fino, não autoridade semântica;
5. Cosign/Sigstore são pontes de integração, não fontes semânticas do Arkhe;
6. WormGraph é substrato de evidências, não superfície de IDE/usuário.

## Workspace unificado

Crates nativas pertencem ao workspace Cargo raiz. O adaptador MCP fica em
`integrations/verify-mcp`, Cosign em `integrations/cosign` e exemplos Kubernetes
em `ops/verification`. Compile a partir da raiz do repositório:

```powershell
cargo test -p arkhe-verify-core --locked
pnpm verify:wasm
pnpm build:adapters
pnpm test:adapters
```

O contrato estático permanece `verification/tests/golden_vectors.json`. Vetores `CANDIDATE`
mantêm seu status original; integração não os congela silenciosamente.
Resultados executados atuais estão registrados em [status raiz](../docs/STATUS.md).

O [conjunto golden v1 de interoperabilidade Gravit](interop/gravit-golden-v1/README.md)
fornece oito casos fixados de aceitação/rejeição para inclusão RFC 6962, Ed25519 e
o perfil proposto de quórum de testemunhas, com uma especificação independente de leitor.
Execute `python verification/interop/gravit-golden-v1/verify.py` a partir da raiz do workspace.

## Perfil de laboratório Stage 10

A [PoC de cadeia de suprimentos GGUF](../docs/STAGE10-GGUF.md) adiciona validação de subconjunto binário,
digests duplos de artefato, assinaturas fixadas de builder e inclusão RFC 6962 contra um
checkpoint local assinado. Execute `arkhe-verify verify-gguf-artifact` com arquivos de artefato,
pacote e política confiável separadamente. Este perfil não implementa
verificação Sigstore/Fulcio; o `verify-gguf` existente apenas canoniza JSON.
Para pacotes reais de assinatura de mensagem Sigstore, o [adaptador Sigstore](../integrations/cosign/README.md)
combina inspeção GGUF em Rust com o verificador oficial para cadeias Fulcio,
identidade/emissor exatos, CT SCTs, carimbos de tempo autenticados e inclusão/checkpoints Rekor.
