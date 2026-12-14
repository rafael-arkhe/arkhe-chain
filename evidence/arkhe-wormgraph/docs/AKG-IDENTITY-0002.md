# AKG-IDENTITY-0002 v0.1 — Roster de verificadores e admissão de evidências de identidade

Status: **RASCUNHO — código integrado, harness Kani pendente de execução** (ver §6).

Módulo: `arkhe_wormgraph::roster` (`src/roster.rs`)
Documento complementar: AKG-IDENTITY-0001 (o `IdentityNode` autorizado por este roster).

> O `IdentityNode` prova que *uma chave* leu a cadeia e verificou as provas
> sociais em `verified_at`. Ele não prova que a chave estava *autorizada* a
> declarar isso. A confiança no verificador é uma decisão de governança, não uma
> propriedade criptográfica do nó. Este documento formaliza essa decisão.

## 1. Modelo

- `RosterEntry { verifier_public_key, role, valid_from, valid_until }`
  com `covers(at)` definindo uma janela fechada (expiração `None` = sem término).
- `VerifierRole` = `Operator | Auditor | Regulator` — declarações de função,
  nunca permissões; o que um papel pode fazer é decidido a jusante
  (`ContainmentGate`, `ReviewRouter`).
- `GovernanceRoster { version, quorum_threshold, entries, approvals }`,
  domínio `CanonicalEncode` `AKG:ROSTER:v1\0`, projeção não assinada exclui
  `approvals`.
- `RosterApproval` = assinatura Ed25519 de um membro do roster sobre os bytes
  canônicos não assinados do roster.

## 2. Autoridade e sucessão

- **O gênese é uma âncora de confiança fora de banda**: `genesis(entries, quorum,
  approvals)` exige que cada signatário seja uma das entradas sendo admitidas
  (autoancorado). Quem configura o gênese decide o conjunto inicial de autoridade;
  nada neste módulo deriva ou valida essa escolha.
- **A sucessão é on-chain**: `succeed(entries, quorum, approvals, now)` exige um
  quórum dos membros do roster *anterior* ativos em `now`; a nova versão é
  `parent.version + 1`. Chaves removidas deixam de resolver; novas chaves passam
  a valer a partir de `valid_from`.
- `verify(parent, now)` re-deriva tudo o que um leitor de um roster armazenado
  precisa verificar: entradas bem formadas (sem chaves duplicadas, janelas
  consistentes), assinaturas de aprovação válidas, signatários no conjunto de
  autoridade (o próprio roster no gênese, o roster pai na sucessão), sem
  signatários duplicados, quórum atingido, sucessão de versão. Violações são
  enumeradas em `RosterViolation` e falham fechadas (fail-closed).

## 3. Ancoragem

```
kind           = "ArkheGovernanceRoster"
record_hash    = roster.digest()
payload_digest = roster.digest()
subject        = BLAKE3(AKG:ROSTER:LINEAGE:v1\0, "arkhe-verifier-roster")
causal_parents = [digest do roster da versão anterior]
```

Um sujeito, uma linhagem: o WormGraph mantém o histórico completo de emendas, e o
pai de cada versão é alcançável por meio de `causal_parents`. Consumidores
reconstroem a cadeia (`version == parent.version + 1` imposto) em vez de confiar
na última versão isoladamente.

## 4. `identity_proven` — o consumidor

```
identity_proven(node, readout, checks, roster, parent_roster, now)
  → Result<VerifierRole, IdentityProvenanceError>
```

1. `roster.verify(parent_roster, now)` — roster inválido recusa tudo.
2. `roster.entry_for(node.verifier_public_key)` — **chave ausente ⇒
   `NotInRoster`**: um nó assinado por alguém fora do roster nada prova, por mais
   bem formado que esteja.
3. `entry.covers(now)` — verificador expirado ou ainda não ativo ⇒
   `MembershipWindow`.
4. `node.invariant_holds(readout, checks, resolved_key, now)` — a invariante da
   AKG-IDENTITY-0001, agora verificada contra a chave resolvida pelo roster.
5. Retorna o `VerifierRole` do verificador. Conceder autorização a partir desse
   papel é tarefa do `ContainmentGate`:

```
ProtectedTransitionAllowed ⇒ VerificationCompleted ∧ IdentityProven
```

## 5. Relação com a AKG-IDENTITY-0001 (dependência documentada)

`IdentityNode` isolado: *alguém assinou*. Com este roster: *um verificador
autorizado e ativo assinou, e a invariante completa vale*. Nenhum dos dois jamais
afirma que *o signatário pode agir* — papéis nomeiam função; a política decide a
ação. O nó tampouco substitui a verificação da cadeia: ele atesta que um
verificador leu a declaração em `verified_at`; um consumidor sempre pode reler a
cadeia por conta própria (opção 2 na revisão) — o roster torna isso uma escolha,
não uma necessidade.

## 6. Obrigações de prova

Testes concretos (aprovados): admissão de quórum no gênese e taxonomia fail-closed
(abaixo do quórum, signatário estrangeiro, assinatura corrompida), sucessão
(quórum do roster anterior, encadeamento de versão, chaves removidas deixam de
resolver), `identity_proven` ponta a ponta — **incluindo os casos negativos: um nó
assinado fora do roster é rejeitado (`NotInRoster`) e um nó de um verificador
expirado é rejeitado (`MembershipWindow`)** — nó adulterado recusado pelo
consumidor, vinculação de envelope de linhagem e testes de propriedade com semente
(512 rodadas: `resolve` ≡ janela de filiação; 256 rodadas: toda corrupção de
roster com semente recusada).

Kani (escrito, não executado no ambiente de autoria):
`resolve_is_exactly_the_membership_window` — `at: i64` totalmente simbólico, sem
criptografia no caminho: `resolve(k1, at) ⇔ at ≥ 100`,
`resolve(k2, at) ⇔ 200 ≤ at ≤ 300`, chave ausente sempre `None`.

## 7. Limites honestos (τ)

| Afirmação | τ |
|:---|:---|
| Lógica de quórum/sucessão do roster é fail-closed sobre as entradas modeladas | LEMA após a execução do Kani; atualmente testes concretos + testes de propriedade com semente |
| `identity_proven` recusa nós fora do roster e de verificadores expirados | LEMA — testes negativos aprovados |
| Autoridade do gênese é legítima | CONJECTURA — fora de banda por projeto; este módulo não pode nem deve decidi-la |
| Papéis concedem permissões | REFUTADO por projeto — apenas declarações; imposição ocorre a jusante |
| Verificação completa da cadeia de emendas a cada consumo | A API recebe `parent_roster`; percorrer a linhagem completa no WormGraph é tarefa do chamador (não implementada) — PENDENTE |
