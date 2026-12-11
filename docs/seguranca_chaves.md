# Blindagem de chaves privadas (KMS/HSM) e contingência de governança

Este documento lista requisitos de custódia que esta crate ainda não atende. O processo do nó mantém a chave Ed25519 do proponente em memória. Não há HSM, não há lista k-de-n e não há imunidade a intervenção. Um administrador pode interromper a publicação. Com o código atual, ele não consegue autorizar uma liberação sozinho, pois esta crate não autoriza liberações.

---

## 1. Princípios fundamentais

1. **Sem chave mestra nem backdoor:**
   O protocolo Arkhe não possui chaves administrativas globais (*god keys*), backdoors ou papéis capazes de sobrescrever regras de consenso, reverter blocos ou movimentar fundos unilateralmente.
2. **Governança como código (*code-as-law*):**
   A governança é exercida apenas por meio de vereditos criptográficos de conformidade (`DecisionVerdict` no domínio canônico `AKG:VERDICT:v1`) e validação de blocos acordada entre os validadores da rede.
3. **Fail-closed sob qualquer ambiguidade:**
   Qualquer anomalia de assinatura, problema de integridade de snapshot, formato de prova ZK ou configuração de contingência força o nó a rejeitar a transação ou interromper o avanço do estado (`FAIL_CLOSED:`), impedindo a aceitação silenciosa de dados inválidos.
4. **Isolamento de segredos e não exportabilidade:**
   Atualmente o nó mantém o signatário Ed25519 na memória do processo. Custódia em HSM ou KMS é um requisito de ambiente ainda não validado, não uma propriedade desta crate.

---

## 2. Criptografia híbrida e requisitos de chaves

Conforme especificado em `docs/admissao.md` e `docs/consenso.md`, o `arkhe-chain` opera sob um modelo dual:

| Papel da chave | Algoritmo | Tamanho de chave / assinatura | Domínio de assinatura | Função no protocolo |
| --- | --- | --- | --- | --- |
| **Proponente / validador** | Ed25519 | Chave: 32 bytes<br>Assinatura: 64 bytes | `AKG:CHAIN:PROPOSER:v1`<br>`AKG:CHAIN:PRECOMMIT:v4` | Assinaturas de blocos canônicos e atestados locais de precommit. `v4` vincula rodada, parte única e `arkhe-chain`. `v3`, `v2` e `v1` apenas reabrem arquivos antigos. Identidade de rede libp2p. |
| **Transação (remetente)** | Ed25519 | Chave: 32 bytes<br>Assinatura: 64 bytes | `AKG:CHAIN:SENDER:v1` | Assinatura sobre o `subject` da transação (`nonce`, `sender`, `recipient`, `value`, `signature_mldsa`). |
| **Resistência quântica (ML-DSA)** | ML-DSA-65 (FIPS 204) | Chave: 1952 bytes<br>Assinatura: 3309 bytes | `AKG:CHAIN:MLDSA65:v1` | Assinatura pós-quântica sobre os dados da transação (`nonce`, `sender`, `recipient`, `value`). |
| **Governança EVM / ponte** | Conta Ethereum / multisig | Endereço: 20 bytes | N/A (chamadas EVM) | Atualizações do contrato verificador ZK (`setVerifier`) em `ArkheValidityBridge.sol`. |

---

## 3. Blindagem de chaves privadas (KMS / HSM)

Para garantir que operadores ou terceiros não possam coagir ou extrair credenciais criptográficas, todo ambiente de nó validador e sistema de governança em produção deve atender aos seguintes requisitos de blindagem:

### 3.1. Requisitos de hardware e módulo de segurança
- **Certificação FIPS:** Uso obrigatório de módulos de segurança em hardware certificados sob **FIPS 140-2/140-3 Nível 3 ou Nível 4** (ou Common Criteria EAL 4+).
- **Material não exportável:**
  - Todas as chaves assimétricas devem ser geradas dentro do enclave de segurança via gerador de números aleatórios em hardware (TRNG).
  - Os atributos de chave devem proibir exportação em texto plano (*wrap* desabilitado ou restrito a esquemas de quórum M-de-N com compartilhamento de segredo de Shamir).
- **Operação de assinatura isolada:**
  - O nó validador solicita a assinatura enviando apenas a mensagem canônica pré-formatada no domínio específico do Arkhe.
  - O enclave criptográfico valida as restrições de formato antes de computar a assinatura.
- **Suporte pós-quântico em KMS:**
  - Para chaves ML-DSA-65 (FIPS 204), quando o KMS em nuvem não oferecer primitivas pós-quânticas nativas em silício, utilizar módulo criptográfico baseado em isolamento em Computação Confidencial (como AWS Nitro Enclaves, AMD SEV-SNP ou Intel SGX) com atestação remota criptografada, de modo que o material semente nunca seja exposto ao sistema operacional hospedeiro.

### 3.2. Separação de funções e controles de acesso (IAM / RBAC)
- Privilégio mínimo: a identidade de execução do processo `ArkheNode` possui apenas permissão `kms:Sign` no ARN de sua chave específica de validador.
- Políticas de KMS imutáveis protegidas contra exclusão imediata (*Key Deletion Protection* com quarentena obrigatória de 30 dias).
- Permissões administrativas diretas desabilitadas para contas individuais de usuários em ambientes de produção.

---

## 4. Descentralização que o código ainda não entrega

Para garantir que o desenvolvimento de código e a governança não sejam capturados ou paralisados por entidades únicas, aplicam-se os seguintes pilares:

### 4.1. Conjunto distribuído de validadores
- **Diversidade jurisdicional e geográfica:**
  - Os validadores registrados em `validators` devem ser operados por organizações independentes em jurisdições legais distintas.
  - Nenhum operador isolado pode controlar a maioria dos validadores ativos.
- **Imunidade a reorgs e forks:**
  - Conforme a arquitetura do `arkhe-chain`, um bloco irmão vindo de outro proponente é registrado como `Fork` e **nunca substitui a ponta canônica adotada**.
  - Proponentes que tentarem blocos divergentes na mesma altura são marcados com `Equivocation`.
- **Sem quórum unilateral:**
  - `bft_commit` só passa quando a rodada mais alta do hash canônico excede dois terços dos validadores configurados. Um novo precommit exige parte única igual ao hash do bloco e identificador `arkhe-chain`. A ponta não se move. Não há `CanonicalVote`.

### 4.2. Governança de código-fonte e processo de release
- **Multiassinatura para alterações de código:**
  - Commits em repositórios canônicos e releases de software exigem assinaturas criptográficas Ed25519/GPG de pelo menos M-de-N mantenedores independentes.
- **Auditoria e homologação reproduzível:**
  - O dossiê `docs/homologacao.md` registra que uma segunda pessoa ainda não reexecutou o gate e que checkout isolado não é o comando de teste. A marca de homologação não foi concedida.
- **Distribuição descentralizada de código e estado:**
  - Espelhamento permanente em protocolos imutáveis descentralizados (como Hashtree/Nostr via `htree://` e git peer-to-peer), eliminando pontos únicos de censura em plataformas centralizadas.

### 4.3. Governança de contrato inteligente (ponte)
- Em `contracts/ArkheValidityBridge.sol`, o parâmetro `governance` é imutável (`address public immutable governance`).
- O endereço de governança deve ser um contrato multisig (por exemplo, Gnosis Safe com timelock) mantido por entidades descentralizadas com quórum mínimo qualificado.
- A única prerrogativa do endereço de governança é atualizar o contrato verificador ZK (`setVerifier`), auditável via `VerifierUpdated`. Não existem métodos para resgatar ou modificar retroativamente blocos liquidados (`settledBlocks`).

---

## 5. Política de contingência e modos de falha (fail-closed)

A continuidade operacional e a proteção de ativos apoiam-se em regras rígidas de contingência:

### 5.1. Parada de emergência determinística (`emergency.halt`)
- **Mecanismo:** Definido via `arkhe-chain.properties` (`emergency.halt=true`).
- **Comportamento:**
  - Bloqueio total e imediato de novas admissões no mempool (`ingest`), proposta e selagem de blocos (`propose_and_seal_block`) e adoção de blocos externos (`import_block`).
  - Estado, saldos e registros MMR permanecem 100% preservados e inalterados.
- **Fail-closed em configuração inválida:**
  - Se o arquivo de propriedades estiver corrompido, removido ou definido com valor diferente de `true` ou `false`, `load_emergency_halt` retorna `HaltConfig` e o nó entra em parada preventiva (`inner.emergency_halt = true`).

### 5.2. Contingência de liquidação ZK e falhas de RPC
- Quando uma prova de liquidação é submetida sem um verificador Groth16 ativo ou quando o transporte RPC está indisponível:
  - O protocolo aciona `hold_for_absent_verifier`, criando uma `SettlementContingency` em memória.
  - A ancoragem Bitcoin permanece local (`broadcast = false`), nenhum saldo muda e nenhum recibo espúrio é forjado (`receipt = None`).
  - A contingência aguarda resolução descentralizada sem comprometer o ledger local.

### 5.3. Rotação de chaves sob suspeita de comprometimento
1. **Identificação e isolamento:**
   Em caso de suspeita de vazamento de uma chave de validador, o operador deve revogar imediatamente o acesso KMS/HSM e notificar o conjunto de validadores.
2. **Substituição sem ruptura de consenso:**
   - A substituição do conjunto de validadores é refletida na inicialização do nó com a nova configuração de chaves públicas autorizadas.
   - Tentativas da chave antiga de assinar blocos na cadeia atual são descartadas pelos nós atualizados (`NotProposer` ou `BadProposerSignature`).
3. **Persistência segura:**
   O arquivo gravado atualmente é `AKGCHNS7`. `AKGCHNS6` e `AKGCHNS5` continuam abrindo. Arquivo adulterado que não reproduza o estado retorna `ChainError::Snapshot`.

---

## 6. Resumo de conformidade

Este texto não garante imunidade. O que a crate faz hoje é recusar assinatura ausente, exigir mais de dois terços dos validadores na rodada mais alta de `bft_commit` e parar quando `emergency.halt` estiver ativo. HSM, FIPS 140, Nitro, SGX e multisig de release não estão neste repositório.
