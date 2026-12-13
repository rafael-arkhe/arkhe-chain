# Remediação de auditoria

Notas portadas do tip público `607551fa` / `1182b4ff` (`rafael-arkhe/arkhe-chain`). Elas descrevem o que o monorepo local já impõe. Elas não homologam o crate.

| Invariante | Onde | Evidência |
| --- | --- | --- |
| Veredito admitido corresponde à política local `chain-v1` | `validate_transfer_policy` em `src/state.rs` | `fabricated_policy_metadata_is_refused_in_ingest_and_import` |
| Altura confirmada no snapshot é uma alegação, não um certificado | `open` reexecuta `bft_commit` | `a_claimed_commit_without_votes_is_refused_without_rewriting`, `advancing_a_claimed_commit_past_its_certificate_is_refused` |
| Voto posterior não destrói certificado confirmado | `store_precommit` congela altura ≤ `committed` | `a_later_round_preserves_the_committed_certificate_across_restart` |
| Substituição de snapshot falha sem apagar o destino | `persist::write_atomic` (`create_new`, `sync_all`, `TempPath::persist`) | `a_stale_temporary_file_cannot_be_followed_or_truncated` |
| Mais de 1.000 votos distintos cabem no arquivo | decodificador limitado pelos bytes presentes | `more_than_one_thousand_distinct_votes_persist_and_reopen` |
| Bloco já canônico em um percurso de sincronização não aborta a lista | `import_synced` | `r4_a_synced_reimport_of_an_already_canonical_block_is_not_a_failed_walk` |

## Política

Esta versão autoriza apenas `chain-v1` / regra `transfer` / evento `chain-transfer`. Metadados de política na carga útil do remetente não instalam outra política. Saldo, assinatura, nonce e parada (halt) continuam sendo aplicados. Não existe autoridade de política assinada nem serviço de veredito.

## Persistência

Limite de snapshot de 64 MiB. O teto fixo de 1.000 votos foi removido; a alocação do decodificador acompanha o que cabe nos bytes. Um `.arkhe-tmp` órfão bloqueia a escrita até ser removido. O diretório pai não passa por `fsync`: a durabilidade da entrada de diretório sob perda de energia permanece uma limitação explícita.

## Consenso

O protocolo permite propostas concorrentes e mantém o primeiro tip. O quórum não elege proponente, não avança rodada e não converge após partição. BFT completo, Groth16, liquidação e custódia HSM permanecem em aberto em [homologacao.md](homologacao.md). Regras A/P/R: [regras.md](regras.md).

## Como reexecutar

```bash
cargo test -p arkhe-chain --test audit_regressions --test devnet_rules -- --test-threads=1
```

```bash
python kernel/arkhe-chain/scripts/audit_gate.py --output ../arkhe-gate-result
```

Isso não fecha A3 nem marca homologação. `audit_gate` exige um `kernel/arkhe-chain` limpo e grava o manifesto fora do monorepo.
