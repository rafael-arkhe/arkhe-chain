# Evidências de despacho legado autenticado e journal durável

Proposta de origem: https://github.com/rafael-arkhe/arkhe/pull/3
Commit: c774f1cf2e1f1d00c10ed3ccdeb7a949288caba8
CI: https://github.com/rafael-arkhe/arkhe/actions/runs/40180552021 (sucesso)

Observado no Windows com Rust 1.96.0, usando `--locked`:

- `tests.txt`: 15 testes aprovados de broker/journal, um auxiliar filho ignorado. O
  teste pai de queda invoca explicitamente esse auxiliar em um subprocesso, observa
  saída de processo 86 após um marcador sincronizado de efeito externo, depois reabre o journal
  e verifica `UNCERTAIN` sem um segundo despacho.
- `snapshot-tests.txt`: os mesmos 15 testes passam a partir do snapshot isolado de revisão.
- `runtime-check.txt`: o `arkhe-runtime` real com `sqlite-dispatch` compila.
- `host-factory-check.txt`: a fábrica exata de runtime compila no snapshot.
- `policy-regression.txt`: nove testes de política passam; duas propriedades usam 10.000
  requisições permitidas geradas cada.
- `clippy.txt`: a biblioteca do kernel e os três alvos selecionados de teste de broker/journal
  passam no Clippy com avisos negados. Esta é uma verificação de escopo restrito, não todos os alvos do workspace.
- `github-run.json` e `public-artifacts/`: execução Linux bem-sucedida, pacote OIDC
  público e logs, incluindo os mesmos 15 testes de broker/journal e testes nativos de
  política. O WASM de produção admitido aceita o controle positivo e rejeita
  15 ataques. Testes de journal executam nativamente; não executam dentro do WASM.
- `independent-offline-verification.json`: WASM baixado e pacote verificados
  offline localmente usando o snapshot de confiança Cosign TUF adquirido separadamente, identidade
  exata do novo workflow e hash fixado do WASM; controle positivo e 15 ataques
  executados novamente. Digest do arquivo ZIP e todas as 16 entradas do manifesto de release coincidem.

ID do artefato público: 12594018161. SHA-256 do ZIP:
`e6255fb3e6d7c737c5bd1693f6faf15a383566e3f75da53ac25f83f721e1bce1`.
SHA-256 do WASM:
`c4d406396711c594c14c9694b06a3b76102b14297eac7e72494d0b1fc1c6e6e5`.
O snapshot independente de confiança incluído documenta a entrada desta execução; um destinatário
deve obter raízes através de sua própria configuração confiável/aquisição autenticada.

Reproduzir a partir de `source/` no arquivo compactado:

```sh
cargo test --locked -p arkhe-kernel --features sqlite-broker --test authenticated_dispatch --test broker_durable --test action_broker
cargo test --locked -p arkhe-verify-core --test policy_compatibility --test policy_adversarial
cargo check --locked -p arkhe-host-dispatch
```

A fábrica de produção instala um contexto de política autenticado sob controle do operador
ao redor do resolver existente. Seus caminhos regulares de gate/broker então impõem prova
e preservam os requisitos internos de governança. Requisições não assinadas, executores
e journals não suportados falham em modo fechado. Chamadores existentes devem usar essa fábrica/perfil
configurado; isto não é evidência de uma implantação em produção atualizada. O snapshot
inclui a ligação do runtime de produção como referência, enquanto o pequeno pacote `host-dispatch`
compila a fábrica sem serviços HTTP/PostgreSQL não relacionados.

Para efeitos SQL locais, uma única transação SQLite efetua commit de efeito, recibo, operação
e nonce consumido, ou desfaz todos juntos. O callback do host deve usar apenas SQL
local. O despacho externo reserva de forma durável primeiro e nunca retenta trabalho incerto
automaticamente; nenhuma atomicidade distribuída ou alegação de exactly-once do provedor é feita.
Pagamentos AP2 autenticados permanecem bloqueados até que mandato fechado e consumo de nonce
sejam combinados. A evidência anterior de assinatura pública permanece separada;
os novos metadados de CI registram o status da execução desta proposta.

`source-manifest.json` calcula o hash do snapshot revisado; cada blob Git em stage foi
verificado contra ele antes do commit. O manifesto do arquivo compactado calcula independentemente o hash de cada
arquivo de código-fonte/evidência empacotado. Esses hashes identificam bytes; eles não substituem
confiança do operador nem autenticam este arquivo local por si sós.
