# AKG-IDENTITY-0001 v0.1 — Nós de evidência de identidade respaldados por Thurin

Status: **RASCUNHO — código integrado, harnesses Kani pendentes de execução** (`cargo kani`
indisponível no ambiente de autoria; ver §7).

Módulo: `arkhe_wormgraph::identity` (`src/identity.rs`)
Doutrina-mãe: identidade responde *quem detém esta chave*; nunca responde
*o que essa chave pode fazer*. A autorização permanece no `ContainmentGate` e no
`IntentBinding`:

```
ProtectedTransitionAllowed ⇒ VerificationCompleted ∧ IdentityProven
```

Este documento especifica apenas a entrada `IdentityProven`.

## 1. Escopo

Ancorar uma declaração on-chain verificada do [Thurin.id](https://docs.thurin.id/)
(chave PGP ↔ endereço Ethereum ↔ provas sociais bidirecionais) como um envelope
de evidência no WormGraph, atestado por um verificador Ed25519 do lado Arkhe.

Não objetivos:

- Nenhuma imposição de autorização, política ou papel. Registros do Thurin
  (`thurin.affiliation`, `thurin.successor`, …) são espelhados como declarações;
  consumi-los como algo mais forte está fora de escopo.
- Nenhuma criptografia PGP neste módulo. A leitura da declaração e os resultados
  da checagem de provas sociais chegam como entradas não confiáveis do leitor
  (`eth_call` + verificação client-side em openpgp.js, conforme a documentação do
  Thurin: o contrato não verifica assinaturas PGP; os leitores o fazem).

## 2. Modelo de dados

| Tipo | Papel |
|:---|:---|
| `ThurinClaimReadout` | Resultado não confiável de `eth_call`: endereço, índice do registro, bytes da chave em ASCII armor, fingerprint, registros brutos |
| `ProofCheck` | Uma checagem bidirecional client-side (`proof@thurin.id` notation ∥ linha `thurin-id=openpgp4fpr:FPR` na plataforma) mais seu veredito |
| `SocialProof` | Prova registrada: provedor, identificador de conta, `bidirectional_digest` |
| `ThurinRecord` | Registro espelhado: nome, `value_digest` |
| `IdentityNode` | O payload de evidência (projeção §4) |
| `identity_envelope` | Encapsula um nó em um `EvidenceEnvelope` |

Os provedores espelham o conjunto de provas do Thurin: GitHub, DNS, Farcaster, Mastodon, Codeberg.

## 3. Fronteira de admissão

`IdentityNode::admit(readout, checks, verifier_key, now)` falha fechado (fail-closed):
endereço malformado (`0x` + 40 hex) ou fingerprint (40/64 hex, v4/v6), conjunto de
provas vazio ou qualquer `ProofCheck.verified == false` recusa o nó. Em caso de
sucesso, cada campo armazenado é derivado das entradas (digests) ou definido pelo
verificador (`verified_at = now`, assinatura Ed25519 sobre os bytes canônicos sem
assinatura). O nó nunca armazena timestamps declarados pela cadeia.

Separação de domínio (BLAKE3 via `Digest32::blake3`):

```
AKG:IDENTITY:BIDIRECTIONAL:v1\0   provider tag ∥ notation ∥ 0x00 ∥ platform
AKG:IDENTITY:PROOFBUNDLE:v1\0     concat of bidirectional digests
AKG:IDENTITY:ARMORED:v1\0         armoredKey(address, index) bytes
AKG:IDENTITY:RECORDVALUE:v1\0     per-record raw value
AKG:IDENTITY:SUBJECT:v1\0         fingerprint ∥ address
AKG:IDENTITY:v1\0                 object digest (CanonicalEncode)
```

## 4. Codificação canônica

`CanonicalEncode` (AKG-CBOR-v1) com projeção não assinada cobrindo todos os campos
exceto `verifier_signature` — hashes identificam conteúdo, a admissão estabelece
proveniência. Novos campos do tipo bytes registrados em `canonical.rs` de `arkhe-core`:
`armored_key_digest`, `bidirectional_digest`, `value_digest`, `proof_digest`,
`verifier_public_key`, `verifier_signature`. Nenhuma codificação de campo existente
é alterada.

## 5. Invariante

`IdentityNode::invariant_holds(node, readout, checks, expected_verifier, now)`
re-deriva tudo a partir das mesmas entradas não confiáveis mais a chave do roster
de governança:

1. **WellFormed** — formatos de endereço e fingerprint.
2. **ClaimBinding** — fingerprint, endereço e `registry_index` iguais aos da
   leitura: o nó nomeia exatamente a declaração que resume.
3. **ArmoredBinding** — `armored_key_digest == BLAKE3(ARMORED, readout.armored_key)`.
4. **ProofsVerified** — ≥ 1 checagem, todas verificadas, cada prova registrada
   corresponde às suas linhas de evidência (provedor, conta, digest recalculado).
5. **ProofBundleBinding** — `proof_digest` corresponde ao pacote recalculado.
6. **RecordsBinding** — registros espelhados correspondem exatamente à leitura.
7. **Freshness** — `verified_at <= now`.
8. **VerifierBinding** — `verifier_public_key` igual à chave esperada no roster.
9. **SignatureValid** — assinatura Ed25519 sobre os bytes canônicos não assinados verifica.

(A cláusula 2 foi adicionada depois que um teste de propriedade com semente mostrou
que uma troca de fingerprint/índice com formato válido passava pelas oito cláusulas
originais — a re-derivação no lado do leitor deve vincular o nó à declaração exata,
e não apenas aos digests.)

*"Se o nó de identidade existe no WormGraph, a prova foi verificada contra a chave
e a conta em `verified_at`"* concretiza-se da seguinte forma: o nó só é gravado via
`admit`, `admit` só produz nós que satisfazem a invariante, e o endereçamento por
conteúdo do WormGraph (`record_hash == payload_digest`, recusa de hash idêntico com
envelope diferente) fixa o payload a partir de então.

## 6. Ancoragem de envelope

```
kind          = "ArkheIdentityNode"
record_hash   = node.digest()
payload_digest= node.digest()
subject       = BLAKE3(SUBJECT, fingerprint ∥ address)
causal_parents= fornecidos pelo chamador (nó anterior para o mesmo sujeito:
                rotação de chaves / cadeias thurin.successor)
```

## 7. Obrigações de prova

Testes concretos (`cargo test -p arkhe-wormgraph identity` — aprovados):
solidez da admissão, taxonomia fail-closed, detecção de adulteração por cláusula,
determinismo de digest e sensibilidade à entrada, vinculação de envelope,
idempotência de ancoragem no WormGraph e recusa de colisão, além de testes de
propriedade com semente (512 mutações de entrada, 512 corrupções de nó, gerador
determinístico `xorshift64*`, sem novas dependências): toda mutação semântica de
entrada ou é recusada por `admit` ou gera um nó que viola a invariante contra o
contexto íntegro; toda corrupção de nó com semente é detectada.

Harnesses Kani (`#[cfg(kani)]`, `cargo kani -p arkhe-wormgraph` — escritos,
**ainda não executados** neste ambiente; Kani não está instalado aqui):

- `admit_is_sound_and_fails_closed` — seletor simbólico de adulteração sobre as
  entradas não confiáveis; `Ok(node) ⇒ nó satisfaz a invariante contra o contexto
  íntegro ∧ tamper == None`, e toda adulteração é rejeitada.
- `tampered_nodes_violate_the_invariant` — cada desvio no nível do nó (digest
  trocado, timestamp futuro, assinatura corrompida, chave estrangeira, prova
  removida) é capturado.
- `envelope_binds_identity_payload` — `record_hash == payload_digest ==
  node.digest()`.

Projeto dos harnesses: artefatos criptográficos são concretos (executados de forma
concreta sob Kani); o espaço simbólico é o seletor de adulteração. Isso prova a
lógica de admissão, não PGP ou Ed25519 em si.

## 8. Limites honestos (τ)

| Afirmação | τ |
|:---|:---|
| Declarações/provas do Thurin comportam-se conforme descrito | LEMA — segundo docs.thurin.id (contracts.md, guides/proofs.md, records.md, crops.md), não executado independentemente contra a mainnet |
| `admit`/`invariant_holds` são sólidos e fail-closed sobre as entradas modeladas | LEMA após a execução dos harnesses Kani; atualmente respaldado por testes concretos e de propriedade com semente |
| Este módulo fornece à Arkhe a primitiva de identidade ausente | CONJECTURA até que um consumidor de governança resolva principais por meio dele |
| Registros (`thurin.affiliation` etc.) carregam papéis | Apenas declaração — sem imposição, sem quórum; a imposição permanece na Arkhe |
| Compatibilidade do modelo de chaves PGP ↔ Ed25519/BLAKE3 | O Thurin é centrado em PGP; o nó calcula digests do material PGP com BLAKE3 e atesta com Ed25519, mas não há tentativa de unificação dos modelos de chaves |

**Dependência documentada:** este nó prova que *um verificador* leu a cadeia e
verificou as provas em `verified_at` — não que o verificador estivesse autorizado,
nem que a cadeia seja verdadeira. A autorização de verificadores é papel do roster
(AKG-IDENTITY-0002, `roster.rs`, consumidor `identity_proven`); a autorização de
transições permanece sob responsabilidade do `ContainmentGate`. A autoridade do
roster gênese é fora de banda por projeto.
