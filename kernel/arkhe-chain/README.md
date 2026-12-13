# arkhe-chain

**Site de apresentação (GitHub Pages):** compilado a partir de [`site/`](site/) — esperado em <https://rafael-arkhe.github.io/arkhe-chain/> após ativação do Pages (Settings → Pages → GitHub Actions). Veja [`site/README.md`](site/README.md).

**arkhe-chain** é um nó local que estende uma ponta (tip). A admissão é `ArkheNode::ingest`. O payload da transação é CBOR canônico de `DecisionVerdict` no domínio `AKG:VERDICT:v1`.

Não existe tipo `ArkheChain` nem função `ingest_transaction`. A crate **não está homologada**. Os gates **A3** e **A4** permanecem **PENDENTES** (uma terceira pessoa precisa reexecutar no commit publicado). O histórico completo de gates, logs e itens em aberto estão em [docs/homologacao.md](docs/homologacao.md) — não resumidos aqui.

## Publicação

| Espelho | Localização |
| --- | --- |
| GitHub | <https://github.com/rafael-arkhe/arkhe-chain> |
| Hashtree | `htree://npub16azl5mr3qp2tf6duv0z6uh2ky4cvp60gj30yhnm0882k420c5a6shjzett/arkhe-chain` |
| Hashtree (web) | <https://git.iris.to/#/npub16azl5mr3qp2tf6duv0z6uh2ky4cvp60gj30yhnm0882k420c5a6shjzett/arkhe-chain> |
| Radicle (espelho enxuto) | `rad:zC1r1HgkAcmHm8fLCqaNugjny8i1` — pode ficar defasado em relação ao monorepo e não incluir os artefatos mais recentes do gate **A1** |

O `Cargo.toml` desta crate herda versão, edição e licença do workspace Arkhe. Os testes abaixo são executados a partir da raiz do workspace, não de um clone isolado do layout autônomo do GitHub.

## Compilar e testar

A partir da raiz do workspace Arkhe:

```text
cargo test -p arkhe-chain -- --test-threads=1
```

**Último gate A1 documentado** (15 de novembro de 2026): [docs/gate-2026-11-15-a1-tree.log](docs/gate-2026-11-15-a1-tree.log) — saída 0, **236** aprovados, **0** falhas, **0** ignorados; árvore **T** no commit `076c9459a8f60117a3883a45b020312598c49009`. O registro de homologação e o log são artefatos **T′** no branch que os contém.

Após **C2** e **C1** (`tests/c2_canonical_vote.rs`, `tests/c1_reorg.rs`), o branch de desenvolvimento reporta **253** aprovados localmente com o mesmo comando; ainda **não há log A1 publicado** para esse tamanho de suíte. Logs incrementais no Windows (ex.: 217 testes) não são a fonte de verdade de A1 — veja [docs/homologacao.md](docs/homologacao.md).

## Status dos gates (resumo)

| ID | Status | Notas |
| --- | --- | --- |
| A1 | Registrado (**T**) | 236/0/0 em `076c9459`; SHA256 do log em [homologacao.md](docs/homologacao.md) |
| A3 | **PENDENTE** | Reexecução por terceiros em **T′** publicado; `arkhen` nesta máquina não fecha A3 |
| A4 | **PENDENTE** | Reexecução por terceiros na raiz publicada quando aplicável |
| C1 | **τ: VERIFIED (REFUTED)** | `tests/c1_reorg.rs` + job C1 na CI: irmão permanece `Fork`; quórum/`canonical_commit_verdict` não substituem a ponta; sem caminho de reorg ao vivo |
| C2 | LEMMA parcial | `CanonicalVote` + `consensus::bft_commit` e `ArkheNode::canonical_commit_verdict` (ponte v4→veredito) testados na CI via `.github/workflows/arkhe-chain-gate.yml`; **Precommit v4** ao vivo e ponta inalterados; **CanonicalVote no fio** ainda PENDENTE |
| F1 | Aberto | ELF convidado, `image_id` de 32 bytes, chave de verificação |
| F2 | Aberto | Nenhum pagamento Bitcoin declarado pela crate; `broadcast` permanece `false` |
| F3 | Aberto | `settled` permanece `false`; confirmação não entra no arquivo |
| KMS | Aberto | Sem custódia HSM; veja [docs/seguranca_chaves.md](docs/seguranca_chaves.md) |
| Testnet | Andaime | `testnet/` — não homologada; veja [docs/testnet.md](docs/testnet.md) |

Detalhes e logs históricos: [docs/homologacao.md](docs/homologacao.md).

## Documentação

- [Registro de gates](docs/homologacao.md)
- [Admissão](docs/admissao.md)
- [Atestados](docs/atestados.md)
- [Estado e snapshot](docs/estado.md)
- [Ponta, fork e finalidade](docs/consenso.md)
- [Sincronização](docs/sincronizacao.md)
- [Prova e âncora](docs/liquidacao.md)
- [Endurecimento de chaves e contingência](docs/seguranca_chaves.md)
- [Erros](docs/erros.md)
- [Regras (A/P/R/R4)](docs/regras.md)
- [Remediação de auditoria](docs/audit-remediation.md)
- [Testnet local (andaime)](docs/testnet.md) — `testnet/`; não homologada

## Limites que o código mantém

- Todo envio exige Ed25519 e ML-DSA-65. Campo vazio, tamanho diferente de 3309 bytes, assinatura inválida ou chave ausente não movimenta saldo.
- Um bloco irmão de outro proponente, com o mesmo pai e altura, retorna `Fork` e não substitui a ponta.
- Dois blocos distintos do mesmo proponente na mesma altura retornam `Equivocation`.
- `finality` é profundidade local. No caminho ao vivo, `ArkheNode::bft_commit` conta apenas a rodada mais alta e passa somente com mais de dois terços dos validadores, peso 1 cada, no hash canônico; assinaturas de rede usam `AKG:CHAIN:PRECOMMIT:v4` (rodada, parte única igual ao hash do bloco, identificador `arkhe-chain`). O módulo `consensus` também define `CanonicalVote` e um `consensus::bft_commit` puro para verificações de quórum em teste (**C2**); esse caminho não é o protocolo ao vivo, e o comportamento de precommit em produção na ponta permanece inalterado.
- `submit_proof_and_bridge_assets` retorna `VerifierAbsent`. `image_id` definido não carrega. `verifyProof` no contrato retorna `false`.
- Âncora aceita tem 37 bytes, `ARKHE` seguido por `state_root`. `broadcast` permanece `false`.
- `cite_ethereum_execution` cita bloco de execução informado pelo chamador e armazena essa citação. Outra citação na mesma altura é `EthereumConflict`. `confirm_ethereum_execution` confirma apenas quando um cliente retorna o mesmo hash. Sem cliente, a resposta é `RpcAbsent`. `settled` permanece `false` e a confirmação não entra no arquivo.
- `accepted_peers` lista os validadores do nó. Não há descoberta de pares na rede.

## Testnet

Andaime e higiene para uma devnet local estão em [docs/testnet.md](docs/testnet.md) e `testnet/README.md`. Executar scripts de testnet não homologa a crate.
