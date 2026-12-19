# M1-A Threat Model v2.4.0-draft

- **Documento:** `THREAT_MODEL.md`
- **Versão:** `v2.4.0-draft`
- **Especificação Pareada:** `M1-A BeliefState Core Contract v2.4.0-draft` / `M1-A HOMOLOGATION MASTER MATRIX v1.3-draft`
- **Status:** `NOT_FROZEN` | `SPECIFICATION_REVIEWED` | `NOT_IMPLEMENTED` | `RATTLE / AnTT NOT_RUN`

---

## 1. Premissas do Adversário

O modelo de ameaças M1-A considera um adversário capaz de:
- Submeter propostas malformadas, conflitantes ou com origem forjada à interface de `m1a-log`.
- Provocar quedas abruptas de energia ou `SIGKILL` em qualquer ponto entre escritas de WAL, log e âncora.
- Manipular arquivos no diretório de dados entre operações (substituição por symlink, truncamento, troca de âncora por versão anterior, inserção de frames WAL retransmitidos).
- Tentar executar dois processos escritores simultâneos sobre o mesmo diretório de dados.

Fora de escopo neste estágio (tratado em camadas externas): comprometimento do kernel do SO em execução ativa ou extração física de memória RAM.

---

## 2. Catálogo de Ameaças e Mitigações Normativas

| ID | Ameaça | Vetor de Ataque | Mitigação Normativa | Invariantes | Testes Alvo |
| --- | --- | --- | --- | --- | --- |
| `TM-01` | **Rollback de âncora ou log** | Substituir `commit.anchor` por versão anterior (`anchor_seq` menor) ou truncar a cauda do log | Verificação de monotonicidade de `anchor_seq` e `wal_seq` contra log/WAL; validação integral `1..=N` e `TrustedAnchorCursor` | `M1A-I2`, `M1A-I4`, `WAL-I1` | `T-041..T-052`, `T-125..T-136` |
| `TM-02` | **Symlink / TOCTOU / Path Traversal** | Substituir arquivo de âncora, WAL ou checkpoint por symlink para fora da raiz ou usar `..` | Rejeição explícita de symlinks (`O_NOFOLLOW`), validação de contenção na raiz canônica e descritores fixados em `m1a-store` | `ARC-07`, `M1A-I7` | `T-065..T-078` |
| `TM-03` | **Replay de WAL ou `release_id`** | Reenviar frame WAL antigo ou reutilizar `ReleaseId` já consumido para duplicar efeito ou liberar TX confirmada | Encadeamento criptográfico `prev_frame_tag`, sequência estrita `wal_seq`, conjunto persistido `used_release_ids` e regra `CannotReleaseCommittedTx` | `WAL-I1..WAL-I8`, `TX-I5` | `T-079..T-098` |
| `TM-04` | **Forjamento de origem ou desvio de política `M0`** | Submeter mutação com identidade/origem não autorizada ou alterar política raiz sem consenso | Política raiz `M0` imutável identificada por `policy_root` SHA-256 em `m0-root-policy`, verificada em toda validação e recuperação | `M0-I1..M0-I6` | `T-053..T-064` |
| `TM-05` | **Corrupção parcial / bit-rot / escrita rasgada** | Crash no meio de escrita de frame WAL, entrada de log ou arquivo de âncora | Framing delimitado com digest SHA-256, substituição atômica da âncora (`temp -> fsync -> rename -> dir fsync`) e fail-closed em corrupção no meio da cadeia | `M1A-I4`, `M1A-I8`, `WAL-I3`, `TX-I4` | `T-099..T-112`, `T-125..T-136` |
| `TM-06` | **Ambiguidade de serialização (ACJP)** | Explorar chaves duplicadas, floats (`-0.0`, `NaN`), espaços extras ou Unicode não normalizado para criar dois hashes para a mesma semântica | Perfil estrito ACJP em `m1a-crypto` rejeitando floats, chaves duplicadas, chaves fora de ordem e UTF-8 não NFC | `M1A-I3`, `ARC-04` | `T-025..T-040` |
| `TM-07` | **Não determinismo ou canal lateral de I/O na projeção** | Projeção consultar disco, rede, relógio ou entropia causando divergência entre réplicas/recuperação | `m1a-projection` isolada com zero dependências de I/O (`ARC-03`), uso estrito de `BTreeMap` e verificação mecânica em teste consumidor | `ARC-03`, `M1A-I5` | `T-001..T-024`, `T-113..T-124` |
| `TM-08` | **Corrida de múltiplos escritores** | Dois processos abrirem o mesmo store simultaneamente e intercalarem frames WAL/âncoras | `exclusive_write_lock` obrigatório em `m1a-store` adquirido antes de qualquer escrita ou recuperação | `TX-I1`, `ARC-08` | `T-065..T-078`, `T-099..T-112` |
| `TM-09` | **Checkpoint envenenado** | Gravar checkpoint com `state_root` adulterado esperando pular verificação do log | Checkpoint vinculado a `(anchor_seq, log_head_digest, state_root, policy_root)` e nunca aceito sem validação integral `1..=N` | `M1A-I6`, `ARC-09` | `T-137..T-148` |
| `TM-10` | **Colusão de quórum autodeclarado (`P0-11`)** | Witnesses sob mesma organização, operador, infraestrutura, CA ou domínio de controle simularem quórum independente | Derivação autenticada de `M0` no epoch normativo cobrindo as 6 dimensões (identidade, organização, operador administrativo, infraestrutura, autoridade de emissão de chave, domínio de controle), rejeitando fail-closed qualquer ausência ou ambiguidade | `M0-I7` | `T-053..T-064` |
| `TM-11` | **Bypass de revogação via relógio autodeclarado (`P0-12`)** | Witness revogado retrodatar `sig.timestamp` para aparentar assinatura anterior à revogação | Revogação avaliada exclusivamente via `anchor_authority_epoch` resolvido em `M0` histórico — nunca `sig.timestamp` | `M0-I8` | `T-053..T-064`, `T-152` |
| `TM-12` | **Equivocação de witness e fork no mesmo `seq` (`P0-13`)** | Witness assinar duas âncoras conflitantes no mesmo `seq` para induzir divergência entre nós | Política explícita de não-equivocação (`WitnessEquivocation`) e resolução determinística fail-closed (`ForkDetected` -> `HaltedFailClosed`) sem heurística de chegada ou relógio | `M0-I9`, `M1A-I1` | `T-134`, `T-149`, `T-CRASH-09` |
| `TM-13` | **Promoção indevida de evento órfão ou divergência pré-`fsync(dir)` (`P0-14`, `P0-15`)** | Crash entre `events.log` (`EVENT_SYNCED`) e `rename(temp, commit.anchor)` ou antes de `fsync(dir)` induzir promoção implícita de órfão ou dessincronização de `anchor_history.log` | Ponto de linearização único em `commit.anchor`, `anchor_history.log` estritamente pós-linearização, proibição de promoção implícita de órfãos e distinção `last_committed_seq` vs `last_valid_frame_seq` | `M1A-I4`, `M1A-I6` | `T-127..T-130`, `T-CRASH-01..09` |

---

## 3. Critério de Encerramento de Ameaças

Uma ameaça só muda de estado após:
1. Implementação do mecanismo nas Fases 2–5;
2. Execução com 100% PASS dos testes falsificáveis correspondentes na `TEST_MATRIX.md`;
3. Validação independente externa (Portão 8.3: `PENDING_INDEPENDENT_REPRODUCTION`).
