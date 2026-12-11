# Testnet local do arkhe-chain

Estrutura base em `testnet/`. **Não homologada.** Não há descoberta automática de pares. Dois processos com `--seal` em paralelo podem gerar fork: apenas um nó deve selar.

Chaves privadas residem apenas em `testnet/local/` (ignorado pelo Git). Não copie essas chaves para o repositório. A ponta pública de referência `rafael-arkhe/arkhe-chain` em `1182b4ff` publica chaves em `testnet/keys/`; este monorepo adota a higiene oposta.

## Layout

```text
testnet/
  node1.env.example … observer.env.example
  peers.txt.example
  peers.docker.txt.example
  docker-compose.yml
  docker/Dockerfile
  scripts/          # gen-keys, init-local, start-node, collect-peers, write-peers-docker,
                    # status, faucet-tx, send-attest, check-status, run-local,
                    # run-background, stop-background, smoke-local, clean-local
  systemd/          # unidade de exemplo; não executada aqui
  local/            # gerado: genesis.txt, peers.txt, keys/, data/, inbox/, *.env, *.log
```

O gênese (`local/genesis.txt`) segue o formato do operador:

- `validator <id> <ed25519 hex>`
- `account <id> <ed25519 hex> [mldsa65 hex]`
- linhas em branco e iniciadas por `#` são ignoradas

`genesis-alloc` recebe a oferta inicial no código (`GENESIS_SUPPLY`). Contas de faucet utilizam Ed25519 + ML-DSA-65.

## 1. Gerar chaves e gênese

Na raiz do monorepo Arkhe:

```powershell
.\kernel\arkhe-chain\testnet\scripts\gen-keys.ps1
```

```bash
kernel/arkhe-chain/testnet/scripts/gen-keys.sh
```

Ou:

```text
cargo run -p arkhe-chain --example testnet_gen_keys
```

Isso cria `local/genesis.txt`, `local/keys/*.key`, `local/inbox/`, `local/node1.env` … `local/observer.env` e um `local/peers.txt` ainda sem multiendereços. O selador (`node1`) recebe `ARKHE_INBOX`.

Verificar o BLAKE3:

```text
cargo run -p arkhe-chain -- --show-genesis --genesis kernel/arkhe-chain/testnet/local/genesis.txt
cargo run -p arkhe-chain -- --show-peers --genesis kernel/arkhe-chain/testnet/local/genesis.txt
```

## 2. Inicialização nativa (recomendada no Windows)

1. Inicie cada nó uma vez com `-Once` / `--once` para gravar o anúncio. Nesse modo os scripts **não** passam `--seal` (mempool vazio retornaria `MempoolEmpty`):

```powershell
.\kernel\arkhe-chain\testnet\scripts\start-node.ps1 -Node node1 -Once
.\kernel\arkhe-chain\testnet\scripts\start-node.ps1 -Node node2 -Once
.\kernel\arkhe-chain\testnet\scripts\start-node.ps1 -Node node3 -Once
.\kernel\arkhe-chain\testnet\scripts\start-node.ps1 -Node observer -Once
```

Atalho: `.\kernel\arkhe-chain\testnet\scripts\init-local.ps1` (`gen-keys` se ausente, `show-genesis`, anúncio `--once`, `collect-peers`). `run-local.ps1` executa apenas anúncio + coleta.

2. Colete os multiendereços (caso ainda não tenha sido feito):

```powershell
.\kernel\arkhe-chain\testnet\scripts\collect-peers.ps1
```

3. Inicie os nós de forma persistente (apenas `node1` possui `ARKHE_SEAL=1` e `--inbox`). `ARKHE_TIME=now` resolve para o tempo Unix na inicialização (timestamp do bloco 1; depois `parent+1`):

```powershell
.\kernel\arkhe-chain\testnet\scripts\start-node.ps1 -Node node1
# outros terminais:
.\kernel\arkhe-chain\testnet\scripts\start-node.ps1 -Node node2
.\kernel\arkhe-chain\testnet\scripts\start-node.ps1 -Node node3
.\kernel\arkhe-chain\testnet\scripts\start-node.ps1 -Node observer
```

Ou em segundo plano (seguidores primeiro, depois selador):

```powershell
.\kernel\arkhe-chain\testnet\scripts\run-background.ps1
.\kernel\arkhe-chain\testnet\scripts\check-status.ps1
.\kernel\arkhe-chain\testnet\scripts\stop-background.ps1
```

Cada processo imprime `listen …` e linhas de `--status` quando o estado muda. O selador lê `local/inbox/*.txs` e `*.ops` uma vez por segundo e sela o que estiver aguardando se todos os pares nomeados responderam.

## 3. Status

```powershell
.\kernel\arkhe-chain\testnet\scripts\status.ps1 -Node node1
```

Equivalente:

```text
cargo run -p arkhe-chain -- --status --data <ARKHE_DATA> --genesis <ARKHE_GENESIS>
```

Saída: `height`, `committed`, `tip`, `mempool`, `forks`, `genesis`.

## 4. Transação de faucet / transferência

Grava um arquivo na caixa de entrada (inbox) do selador (renomeação atômica para `*.txs`):

```powershell
.\kernel\arkhe-chain\testnet\scripts\faucet-tx.ps1 -Nonce 0 -Recipient alice -Value 100
```

O log de `node1` exibe `inbox <name>.txs ingested <n>` (ou `rejected`). O remetente é `genesis-alloc`. O payload é um `DecisionVerdict` Allow em CBOR no domínio utilizado pelos testes. O nonce deve ser o próximo do remetente.

`--inbox` é aceito apenas com `--seal` e sem `--once`. Quem puder gravar no diretório pode submeter; não há outra autenticação.

## 4.1. Fluxo de atestados no inbox

`testnet_gen_keys` cria as contas `testnet-{root,requester,author,evaluator,approver}` e as linhas `grant` correspondentes. Sem o papel Executor: na crate local a execução é feita pelo selador via `AttestOp::Execute` (`submit_execution`), e não por um quinto atestado no inbox.

```powershell
.\kernel\arkhe-chain\testnet\scripts\send-attest.ps1 -Run 1
```

Isso grava `local/inbox/flow-1.ops` (quatro atestados; renomeação atômica). O selador os admite no próximo bloco se os pares responderam. A avaliação vem com `passed: true` porque a ferramenta a grava assim; nada é realmente avaliado.

## 5. Docker Compose

```text
cargo build -p arkhe-chain
kernel/arkhe-chain/testnet/scripts/gen-keys.sh
docker compose -f kernel/arkhe-chain/testnet/docker-compose.yml up
```

O Compose monta o monorepo e executa o binário de `target/debug` ou `target/release`. Portas: 19001–19004. Parar e remover:

```text
docker compose -f kernel/arkhe-chain/testnet/docker-compose.yml down
```

No Docker, as linhas de `peers.txt` devem usar o hostname do serviço (`node1`, `node2`, …) ou IP da bridge, não apenas `127.0.0.1` do host. No `.env` montado pelo compose, utilize `ARKHE_LISTEN=/ip4/0.0.0.0/tcp/…` (o `gen-keys` nativo grava `127.0.0.1`). Após executar `collect-peers` nativamente:

```powershell
.\kernel\arkhe-chain\testnet\scripts\write-peers-docker.ps1
```

## 6. Smoke local (não homologa)

```powershell
.\kernel\arkhe-chain\testnet\scripts\smoke-local.ps1
```

Inicia em segundo plano, envia uma transferência de faucet e um fluxo de 4 atestados via inbox, aguarda acordo nas alturas 1 e 2 e depois para. Encerra com `PASS: local smoke (transfer + attest admit). Not homologation.` — não fecha A3 nem marca a testnet como homologada. Sem Executor: a execução continua sendo `submit_execution` do selador, fora deste smoke.

## Limites honestos

- Sem Kademlia/mDNS: apenas `--peer` / `--peer-file`.
- Sem eleição de proponente: `--seal` em mais de um processo pode gerar fork.
- `bft_commit` não move a ponta; não há `CanonicalVote`.
- Liquidação (Groth16 / transmissão Bitcoin / Ethereum `settled`) permanece recusada na crate.
- Esta pasta não fecha A3 nem marca a cadeia como homologada.
- Ponta pública alinhada para documentação: `1182b4ff` (`rafael-arkhe/arkhe-chain`). Portes locais: `--inbox`, selagem com `attest_pool`, layout `testnet/`, `Admission("policy")`, certificado de commit preservado na reabertura, regras A/P/R em [regras.md](regras.md), smoke com replay/halt/catch-up/restart. Sem commit de chaves e sem papel `executor`.
- Evidência de gate fora do checkout: `python kernel/arkhe-chain/scripts/audit_gate.py --output ../arkhe-gate-result` (exige `kernel/arkhe-chain` limpo).
