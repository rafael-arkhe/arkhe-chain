# AKG-IDENTITY-0003 v0.1 — Vinculação de identidade (AKG-IDBIND v1)

Status: **RASCUNHO — código e testes integrados (D2), sem chaves de produção.**

Módulo: `arkhe_wormgraph::binding` (`src/binding.rs`).
Documentos complementares: AKG-IDENTITY-0002 (o `GovernanceRoster` que autoriza a
chave Arkhe) e [ARKHE-ARQUITETURA-COMPLETA §4.3](../../../docs/ARKHE-ARQUITETURA-COMPLETA.md).

> Uma vinculação prova que os detentores de uma chave do roster Arkhe e de uma
> chave externa (Nostr ou Radicle) assinaram ambos a mesma declaração. Ela não
> prova que sejam a mesma pessoa e não concede nenhuma permissão: o que o papel
> pode fazer é decidido a jusante (`ContainmentGate`). Sem uma vinculação vigente,
> uma chave externa é apenas uma `ProviderIdentity`.

## 1. Objeto

```text
IdentityBinding {               // AKG-CBOR-v1, todas as chaves sempre presentes
  version: 1
  arkhe_key: bytes(32)          // Ed25519, deve ser uma entrada do roster
  external_kind: "nostr-npub" | "radicle-did-key"
  external_id: bytes(32)        // chave BIP-340 x-only | chave Ed25519
  role: "publisher" | "delegate" | "seed" | "witness"
  scope: text                   // ex.: "arkhe-e02", um RID
  valid_from: uint, valid_until: uint | null     // segundos Unix declarados, inclusivo
}
binding_digest = BLAKE3("AKG:IDBIND:v1\0" || CBOR(binding))
```

## 2. Duas assinaturas (posse bidirecional)

| Lado | Assinatura | Mensagem |
|---|---|---|
| Arkhe | Ed25519 | `"AKG:IDBIND-SIG:v1\0" || binding_digest` |
| Radicle | Ed25519 por `external_id` | `"AKG:IDBIND-EXT:v1\0" || binding_digest` (domínio distinto; `external_id == arkhe_key` rejeitado) |
| Nostr | BIP-340 sobre o id de evento NIP-01 | evento kind 30078 (NIP-78), pubkey = `external_id`, exatamente uma tag `["d","akg-idbind:<binding_digest hex>"]`, conteúdo ≤ 1024 bytes |

Usar um evento Nostr significa que qualquer assinador Nostr comum (extensão,
bunker) consegue produzir a prova. O id é recalculado a partir da serialização
NIP-01; strings com caracteres de controle diferentes de `\n \r \t \b \f` são
rejeitadas em vez de inferidas. Uma assinatura composta apenas por zeros é
reportada como `ExternalProofMissing`.

## 3. Vigência

`binding_in_force(signed, revocations, roster, parent_roster, at)` retorna o papel
somente se, nesta ordem:

1. o roster for verificado (quórum, sucessão);
2. ambas as assinaturas forem verificadas;
3. a chave Arkhe for uma entrada do roster que cubra tanto `valid_from` quanto `at`;
4. `valid_from <= at <= valid_until`;
5. nenhuma revogação **verificada** para esse digest tiver `revoked_at <= at`.

## 4. Revogação

`BindingRevocation { binding_digest, revoked_at, reason, signer, signature }`,
digest `BLAKE3("AKG:IDBIND-REVOKE:v1\0" || CBOR(core))`, Ed25519 sobre
`"AKG:IDBIND-REVOKE-SIG:v1\0" || digest`. A própria chave Arkhe da vinculação ou
qualquer membro do roster ativo em `revoked_at` pode revogar: a revogação apenas
remove autoridade. Efetiva a partir de `revoked_at`; usos anteriores permanecem
atribuíveis. Revogações com signatário desconhecido, assinatura quebrada ou outro
digest não têm autoridade e são ignoradas. A chave externa não pode revogar
(questão em aberto).

## 5. Ancoragem

`binding_envelope` e `revocation_envelope` produzem `EvidenceEnvelope`s:
`record_hash` = digest da vinculação (ou digest da revogação), `payload_digest` =
`BLAKE3("AKG:IDBIND-SIGNED:v1\0" || CBOR(signed))`, `subject` compartilhado por
todas as vinculações de uma mesma identidade externa, `causal_parents` da
revogação = digest da vinculação. A folha MMR é `SignedBinding::canonical_bytes`.

## 6. Evidências

| Verificação | Onde |
|---|---|
| CBOR, digests e ids NIP-01 iguais a uma referência independente em Python stdlib | `scripts/generate_identity_binding_vectors.py`, `tests/identity_binding_vectors.json` |
| Fixtures assinadas determinísticas a partir de sementes públicas de TESTE | `examples/idbind-vectors.rs` (`--check`), `tests/identity_binding_*.json` |
| Provas externas ausentes/estrangeiras/movidas/adulteradas, lado Arkhe, janelas do roster, janelas da vinculação, revogações, inclusão MMR | `tests/binding.rs` (9 testes) |
| Evento Nostr aceito pelo crate independente `nostr` 0.44.8; evento adulterado rejeitado | `integration/arkhe-p2p/tests/idbind_nostr.rs` |

```powershell
cargo test --offline --locked -p arkhe-wormgraph --test binding
cargo run --offline -p arkhe-wormgraph --example idbind-vectors -- --check
cd scripts; python generate_identity_binding_vectors.py --check
cargo test --offline --locked --manifest-path integration/arkhe-p2p/Cargo.toml --test idbind_nostr
```

## 7. Limites

- As fixtures usam sementes públicas de TESTE. O registro de confiança de
  governança não está provisionado; nenhuma chave real Arkhe existe, portanto
  nenhuma vinculação de produção foi realizada.
- Vincular o publicador real E02 (`npub16azl5…`) exige que o detentor daquela
  chave assine o modelo de evento com seu próprio assinador Nostr, além de uma
  chave de roster provisionada.
- Os horários são declarados, não confiáveis. A propagação de revogações é uma
  questão de distribuição (D4/D6), não resolvida aqui.
- Adiciona `k256 0.13.4` (Rust puro, `schnorr`) ao lockfile principal do workspace.
