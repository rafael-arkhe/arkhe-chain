# Arkhe CRM Bridge — protocolo v2

CLI local com contrato canônico versionado, assinatura Ed25519 do produtor,
autorização por organização/origem/objeto/campo, checkpoints assinados e
armazenamento transacional SQLite com controle de replay. Reutiliza o MMR de
`arkhe-verify-core`. O CLI não expõe servidor HTTP. Há um entregador REST
exclusivo para sandbox com intenção de escrita assinada e reconciliação, mas
nenhum acesso ao Salesforce foi executado nesta entrega. Um
[candidato Apex para sandbox](salesforce/README.md) está preparado, sem deploy
ou execução de testes na plataforma.

[Integração, CI, outbox e recuperação](salesforce/docs/OPERATIONS.md) descreve
os comandos `sign-write`/`prepare-write`, autenticação JWT e o repositório dedicado.

## Executar

Na raiz do workspace, com PowerShell 7 e Rust:

```powershell
& ./integration/arkhe-crm-bridge/scripts/demo.ps1
cargo test -p arkhe-crm-bridge-cli
cargo clippy -p arkhe-crm-bridge-cli --all-targets --no-deps -- -D warnings
```

A demo cria um diretório temporário com chaves aleatórias de produtor e Bridge,
política, evento, requisição assinada, banco e prova. Executa assinatura,
ancoragem, verificação offline, repetição exata e exportação, comparando as
respostas. As chaves geradas são de demonstração. O CLI pode ser usado assim:

```powershell
# Diretório de trabalho separado, com política e evento v2 preparados.
arkhe-crm-bridge-cli keygen --secret producer.key
arkhe-crm-bridge-cli keygen --secret bridge.key
arkhe-crm-bridge-cli sign --input event.json --secret producer.key > request.json
arkhe-crm-bridge-cli anchor --input request.json --database bridge.db --witness bridge.witness.json --policy policy.json --secret bridge.key > proof.json
arkhe-crm-bridge-cli verify --proof proof.json --policy policy.json
arkhe-crm-bridge-cli export --event-id evt-1 --database bridge.db --witness bridge.witness.json --policy policy.json > recovered.json
```

`keygen` imprime a chave pública e recusa sobrescrever arquivos. A política
contém chaves públicas e concessões; deve ser distribuída por canal confiável.
Em operação real, produtor e Bridge possuem chaves privadas distintas em
processos separados. Consulte a demo para construir a política e os timestamps
de emissão/expiração; a fixture v2 usa tempos fixos somente para testes.

## Comportamento

- JSON serve como transporte; assinaturas usam bytes binários canônicos v2.
- Somente produtores cadastrados e campos explicitamente concedidos são aceitos.
- Checkpoint vincula log, raiz, tamanho, política, horário e checkpoint anterior.
- Evento, chave de replay e resposta são gravados numa única transação SQLite.
- Retry idêntico recupera a resposta original; conteúdo diferente com o mesmo
  event_id é rejeitado. `export` recupera resposta após falha de entrega.
- Verificação offline valida evidência histórica na data do checkpoint; não
  constitui autorização para executar uma nova escrita no CRM.

## Documentação e limites

[Contrato e modelo de confiança](docs/PROTOCOL-V2.md) especifica bytes, assinaturas,
escopos, validade e replay. [Desenho do gate Salesforce](docs/SALESFORCE-GATE-DESIGN.md)
documenta aprovação prévia e a matriz de validação necessária em sandbox.

As provas autenticam declarações de chaves autorizadas; não demonstram que o
valor seja verdadeiro. Um bundle isolado não garante completude, ausência de
fork ou checkpoint mais recente. A proteção contra rollback completo do banco
SQLite utiliza o contrato `ExternalCheckpointWitness` (`src/witness.rs`), integrado
a `Store::open_with_witness` e diretamente ao binário `arkhe-crm-bridge-cli` (`anchor` e
`export`) via `FileCheckpointWitness` para validar monotonicidade `(epoch, root_hash)` na
inicialização e a cada ancoragem. Por padrão, os subcomandos `anchor` e `export` operam em
modo fail-closed exigindo `--witness <CAMINHO>` ou a variável de ambiente
`ARKHE_CRM_WITNESS_PATH` (em arquivo independente do banco SQLite), sem fallback
silencioso para `Store::open`, falhando com `ERR_WITNESS_REQUIRED` quando ausentes e com
`ERR_ROLLBACK_DETECTED` em caso de regressão de época ou divergência de raiz. A abertura
sem testemunha externa só é permitida em desenvolvimento local mediante opt-in explícito
`--allow-unwitnessed-dev` (que emite aviso estruturado `WARN_WITNESS_OMITTED` em `stderr`
e é rejeitado se combinado com `--witness` ou `ARKHE_CRM_WITNESS_PATH`).
Rotação/revogação e migração de políticas também exigem trabalho adicional.

Histórico é revalidado por reconstrução dos prefixos MMR a cada inserção, com
custo quadrático; apropriado para validação local e pilotos pequenos. Chaves
em arquivo e dados em texto claro não são um serviço de custódia ou criptografia
em repouso. No Windows, use diretórios com ACLs restritas para segredos.

## Evidência local

Testes cobrem vetores congelados, adulteração de campos assinados, autorização,
validade, replay conflitante, recuperação após reabrir banco, rollback com
falha SQL injetada, concorrência de retries e corrupção do histórico. A demo
executa os comandos reais. Nenhum teste ou deploy Salesforce foi realizado.

Os formatos v1 e v2 são incompatíveis. A biblioteca mantém o protótipo v1 para
referência; o CLI não aceita sua prova nem importa automaticamente seu diário.

## Fluxo E2E Salesforce CRM Bridge

```mermaid
flowchart LR
    PROD[Produtor Ed25519] -->|Evento canônico v2| BR[arkhe-crm-bridge SQLite + MMR]
    BR -->|Replay conflitante / campo não autorizado| REJ1[FAIL_CLOSED / REJECTED_CONFLICTING_REPLAY / REJECTED_UNAUTHORIZED_FIELD]
    BR -->|Checkpoint assinado + aprovação curta| SF[Salesforce Arkhe_Write_Approval__c]
    SF -->|Before Trigger FOR UPDATE| GATE[Validação org/campo/valor/versão/prazo]
    GATE -->|Ausente, expirado ou divergente| REJ2[addError / REJECTED_EXPIRED_APPROVAL]
    GATE -->|Aprovado na mesma transação| REC[Outbox Queueable + Receipt Receiver OAuth]
```

