# Estado e snapshot

Idioma: Português (canônico) | [English](../../../docs/en/protocol/estado.md)

> **Consolidação canônica:** a fonte canônica em pt-BR deste documento reside em [`docs/estado.md`](../../../docs/estado.md).

A conta gênese é `genesis-alloc`. A oferta inicial é `100_000_000`. O débito e o crédito de uma transferência acontecem juntos, ou nenhum dos dois acontece.

A folha da MMR é `tx.record()`, hash `AKG:CHAIN:TXREC:v1` sobre a transação canônica completa, incluindo o payload. A fronteira é `arkhe_verify_core::rbb::mmr::Frontier`. `mmr_root` retorna essa raiz bruta.

`state_root` é um compromisso separado, domínio `AKG:CHAIN:STATE:v1`, sobre a raiz MMR, contagem, saldos e nonces. Chaves de conta não entram nesse compromisso. O cabeçalho do bloco armazena `state_root`. Na importação, o estado reproduzido deve coincidir com esse campo e com `mmr_count`.

Quando o registro de atestados possui ao menos uma folha, o domínio passa a ser `AKG:CHAIN:STATE:v2` e o compromisso também cobre a raiz e a contagem desse registro. O estado com registro vazio mantém o compromisso v1, byte a byte. `mmr_count` continua contando apenas transações. Os detalhes estão em [atestados.md](atestados.md).

## Arquivo

`ArkheNode::open` reproduz a cadeia a partir do gênese. `new` sem caminho permanece apenas em memória.

O arquivo gravado sem caminhada pausada é `AKGCHNS7`: altura, tip, picos MMR, saldos, nonces, blocos, mempool, chaves Ed25519, chaves ML-DSA, blocos irmãos, precommits com rodada e citações de blocos de execução. O arquivo termina com o BLAKE3 de 32 bytes do gênese. `AKGCHNS8` adiciona tip anunciado, cursor e corpos já verificados quando a sincronização atinge o limite. A importação que conclui o processo limpa esse cursor. `AKGCHNS9` adiciona altura confirmada por quórum. Essa altura no arquivo é uma alegação: `open` executa `bft_commit` novamente com os votos já verificados; sem quórum, o arquivo não abre e não é reescrito. `AKGCHN10` une essa altura ao cursor de sincronização. `AKGCHNS6` ainda abre; precommit nesse arquivo não tem rodada e retorna como rodada 0. `AKGCHNS5` ainda abre e carrega citações vazias. `AKGCHNS1`, `AKGCHNS2`, `AKGCHNS3` e `AKGCHNS4` retornam `Snapshot`. `ArkheNode::open` ainda abre um arquivo sem esses 32 bytes, e a próxima gravação armazena o hash de quem abriu. O processo `arkhe-chain` não adota esse arquivo: ele retorna `Genesis` e não reescreve. Outro BLAKE3 retorna `Genesis` em ambos os caminhos, e o arquivo não é reescrito.

Uma divergência em altura, tip, picos, saldos, nonces ou chaves também retorna `Snapshot`. Um precommit com assinatura alterada não abre, e o arquivo não é reescrito. Uma falha de gravação na selagem não move tip, saldo ou mempool. Uma falha de gravação ao armazenar um precommit remove esse precommit da memória.

Importação e selagem reproduzem a fila. O que não se aplica mais é descartado. O próximo nonce permanece.
