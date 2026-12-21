# Salesforce Arkhe — operação e critérios de liberação

Estado em 25/10/2026: implementação local e pipeline preparados; nenhuma org,
credencial, agenda Apex ou implantação remota foi provisionada por esta entrega.
O diretório dedicado gerado tem `sfdx-project.json` na raiz e inclui `native/`
com apenas as três crates necessárias ao verificador. O snapshot original no
Arkhe não deve ser promovido por um segundo pipeline concorrente.

## Ambientes e GitHub

QA de integração: Full Sandbox, ou Partial Copy com dados representativos e
anonimizados. Inventariar data do refresh, versão de API, Flows/triggers,
picklists, validações e perfis. O tipo da sandbox não é inferido por seu alias:
`Organization.IsSandbox` é conferido antes de qualquer escrita. Sandbox não é
um substituto de evidência de operação produtiva.

Criar o repositório privado `salesforce-arkhe-integration` no proprietário real
da equipe e conectar o repositório local. Não há remote fictício configurado.
Proteger `main`, exigir revisão, CI offline e job sandbox; restringir alterações
de `.github/workflows` a mantenedores. Não conceder secrets a código de forks.

Configurar três GitHub Environments:

| Environment | Uso | Proteção |
|---|---|---|
| `validation-qa` | Check-only e testes contra QA | Acesso apenas a colaboradores confiáveis; principal dedicado |
| `integration-qa` | Deploy manual após merge | Required reviewers e branches de deploy restritas a main |
| `production` | Validação e quick deploy do mesmo job | Required reviewers, main e aceite operacional do commit |

Em cada environment: secrets `SF_JWT_KEY`, `SF_CLIENT_ID`, `SF_USERNAME`; variável
`SF_INSTANCE_URL` com URL HTTPS explícita da org. Configurar aplicação OAuth
compatível com JWT bearer, certificado público e usuário preautorizado na org.
A chave privada fica exclusivamente no secret do runner/cofre, com rotação e
revogação ensaiadas. O runner usa chave temporária com permissão 0600 e apaga
o diretório no encerramento normal. Não usar o usuário administrativo pessoal.

O workflow de promoção verifica pela API do GitHub a existência de reviewers
obrigatórios, a proteção ativa da branch `main` e um job QA bem-sucedido para o
SHA exato de `main`. Use `scripts/provision_github_governance.py` para provisionar
ou auditar (`--verify-only`) a proteção de `main`, os três environments e os secrets
(`SF_JWT_KEY`, `SF_CLIENT_ID`, `SF_USERNAME`) e variável (`SF_INSTANCE_URL`).
A disponibilidade dessas proteções depende do plano/configuração GitHub (HTTP 422
em repositórios privados sem plano suportado; HTTP 403 com token sem permissão de
administração): se a API não comprovar proteção, a promoção falha. O YAML sozinho
não cria Environment nem proteção. Produção também exige `SF_PRODUCTION_ACCEPTED_COMMIT`
igual ao SHA revisado. Não configurar esse aceite antes dos ensaios operacionais abaixo.

`.github/workflows/salesforce-crm-bridge.yml`: parser Apex, XML estrutural, testes Python/Rust, Clippy e
check-only QA com RunLocalTests. `.github/workflows/salesforce-promote.yml`: acionamento manual,
backup de metadados, nova validação, cobertura por componente e deploy do
mesmo conteúdo. Sandbox usa `project deploy start --dry-run`; produção usa
`project deploy validate` e `quick` com o ID retornado. Jobs pendentes e cobertura
ausente não são aprovados. Não executar testes e probes de concorrência juntos.

## Escrita Rust → Salesforce

O produtor captura `SystemModstamp` do Lead via REST e assina uma intenção
adicional; não há alteração do contrato v2 ou dos vetores congelados.
Os bytes da intenção são os quatro textos enquadrados por u64be(length)||UTF-8:
domínio `arkhe.crm.salesforce.write.v1`, hash canônico do evento v2, hash do
checkpoint v2 e versão esperada em UTC com três casas de milissegundos e `Z`.
A assinatura Ed25519 pertence ao mesmo produtor autorizado pelo evento.
O hash da intenção é persistido em `Request_Hash__c`; não é o hash do JSON.

```powershell
cargo build --manifest-path native/Cargo.toml -p arkhe-crm-bridge-cli --locked
# Ancorar e exportar no Bridge com testemunha externa obrigatória (--witness ou ARKHE_CRM_WITNESS_PATH):
native/target/debug/arkhe-crm-bridge-cli anchor --input private/request.json --database private/bridge.db --witness private/bridge.witness.json --policy private/policy.json --secret private/bridge.key
native/target/debug/arkhe-crm-bridge-cli export --event-id evt-1 --database private/bridge.db --witness private/bridge.witness.json --policy private/policy.json
# Assinar no processo do produtor, com a versão efetivamente observada:
native/target/debug/arkhe-crm-bridge-cli sign-write --proof private/proof.json --policy private/policy.json --expected-version 2026-10-25T12:00:00.123Z --secret private/producer.key
# Salvar stdout como private/intent.json, preservando UTF-8.
python scripts/deliver_write.py --org validate-sandbox --intent private/intent.json --policy private/policy.json --bridge-bin native/target/debug/arkhe-crm-bridge-cli --journal private/delivery.sqlite
# Recuperação após timeout ou reinício, sem mutação:
python scripts/deliver_write.py --org validate-sandbox --intent private/intent.json --policy private/policy.json --bridge-bin native/target/debug/arkhe-crm-bridge-cli --journal private/delivery.sqlite --reconcile-only
```

Nos subcomandos `anchor` e `export` de `arkhe-crm-bridge-cli`, a proteção contra rollback
do SQLite é fail-closed por padrão: o operador DEVE fornecer `--witness <caminho>` ou
configurar `ARKHE_CRM_WITNESS_PATH` apontando para um arquivo independente do banco
`bridge.db` (armazenado fora do volume do SQLite). Não há fallback silencioso para
`Store::open`: ausente a testemunha, o comando falha imediatamente; em caso de snapshot
antigo ou divergência de raiz MMR, o binário encerra com código de saída diferente de
zero contendo `ERR_ROLLBACK_DETECTED`. A flag `--allow-unwitnessed-dev` destina-se
exclusivamente a desenvolvimento local isolado, é proibida em produção e é rejeitada
caso seja combinada com `--witness` ou `ARKHE_CRM_WITNESS_PATH`.

No Windows, o executável pode exigir o sufixo `.exe`. A política e o binário
devem vir de origem confiável. O processo emissor precisa de OAuth/API, acesso
ao Lead/campos e `Arkhe_Bridge_Issuer`. Esse permission set não concede acesso
ao Lead automaticamente. Comparação de versão nunca é refeita com uma versão
mais nova para contornar conflito: exige nova decisão assinada do produtor.

O entregador verifica bundle, assinatura da intenção, escopo/org e validade;
grava intenção pendente em SQLite antes da primeira mutação; procura aprovação
por event_id e compara seu conteúdo imutável antes de tentar criar. A escrita
é PATCH do campo aprovado; o trigger decide e consome na mesma transação.
Depois lê aprovação e Lead. Uma resposta perdida é reconciliada sem reemitir
uma aprovação já consumida. Um valor posteriormente alterado não é reaplicado.
No-op não é contado como consumo. Os únicos escopos são LeadSource e os quatro
campos de laboratório, com texto de até 255 caracteres ou null.

O diário contém valores de negócio: proteger diretório/ACL, backup e retenção.
Não publicar bundle, diário, keyfiles ou logs de dados em Git/artefatos públicos.
Perder o diário exige reconciliação operacional usando a prova e a aprovação;
não recriar automaticamente aprovações expiradas. `--reconcile-only` requer o
diário original e permanece somente leitura remota.

## Outbox, OAuth de saída e ordem de execução

O Flow ativo `Arkhe_Consumed_Approval_Outbox` cria uma `Arkhe_Delivery__c` quando
Consumed_At passa de null para preenchido. A aprovação é consumida pelo gate
no after update do Lead; o Flow roda dentro da atualização da aprovação. Nada
é enviado antes do commit. Se uma falha posterior rejeita a escrita, aprovação
e outbox precisam reverter juntas. O teste de sucesso parcial passou a exigir
outbox somente para o Lead salvo; essa asserção ainda depende de execução na org.

`ArkheDeliverySchedule` inicia Batch com scope 50; cada lote enfileira um
Queueable com AllowsCallouts. A consulta seleciona Pending/Retry vencidos;
o Queueable faz um único POST e só depois atualiza o estado. Cinco tentativas
levam a Dead; retries esperam 1, 4, 9 e 16 minutos. Jobs podem ser duplicados:
o receptor DEVE deduplicar por event_id e comparar request_hash/checkpoint_hash.
Não se promete entrega exatamente uma vez. Falha após aceite remoto e antes
do DML local exige retry idempotente.

Contrato: POST `/v1/receipts`, JSON `{schema:1,events:[{event_id,request_hash,
checkpoint_hash,consumed_at}]}`. HTTP 204 significa aceite durável de TODOS os
eventos. Qualquer outro status ou timeout mantém retry/Dead. O receptor não
recebe valores de Lead nem tokens no payload. Uma implementação de referência
leve em Python (`receipt-receiver/server.py`, com `POST /oauth/token`,
`POST /v1/receipts`, persistência SQLite e deduplicação idempotente HTTP 204 por
`event_id` com verificação de conflito de hashes) está disponível no repositório;
o provisionamento de host HTTPS/TLS e segredos de org continua responsabilidade
operacional do ambiente alvo.

Configurar External Credential OAuth 2.0 com principal dedicado e grant
adequado ao provedor (preferencialmente client credentials quando suportado),
scope restrito a receipts, segredo no armazenamento de credenciais Salesforce
e acesso ao principal apenas para o usuário que agenda o Batch. Gerar a Named
Credential moderna que referencia esse External Credential já configurado:

```powershell
python scripts/configure_receipt.py --endpoint https://SEU_HOST --external-credential Arkhe_Receipt_OAuth
sf project deploy start --source-dir environment-config --target-org validate-sandbox
```

Autenticar o principal e ensaiar 204, 401/403, timeout, rotação, revogação e
reentrega. Só então agendar explicitamente `ArkheDeliverySchedule` com nome
único e cron aprovado. Nenhum schedule é criado pelo deploy. Future não foi
adicionado: este caso requer jobs rastreáveis, Queueable e recuperação durável.

## Blueprint E2E, SLA/RPO-RTO, custódia e SLO da outbox

### Diagrama de sequência E2E

O fluxo completo ponta a ponta conecta a assinatura do produtor, a ancoragem no Bridge
(protegida por `ExternalCheckpointWitness`), a emissão de `Arkhe_Write_Approval__c`,
o gate transacional no Trigger do Lead, a outbox assíncrona e a confirmação idempotente
no Receipt Receiver:

```mermaid
sequenceDiagram
    autonumber
    participant Produtor as Produtor (Ed25519)
    participant Bridge as Arkhe CRM Bridge<br/>(SQLite + ExternalCheckpointWitness)
    participant Deliver as deliver_write.py<br/>(delivery.sqlite)
    participant Approval as Salesforce<br/>Arkhe_Write_Approval__c
    participant Trigger as Salesforce Trigger<br/>(Lead + Flow Outbox)
    participant Batch as ArkheDeliverySchedule<br/>(Batch + Queueable)
    participant Receiver as Receipt Receiver<br/>(/oauth/token, /v1/receipts)

    Produtor->>Bridge: Request assinado v2 (event_id, org, campo, valor)
    Bridge->>Bridge: Valida monotonicidade (epoch, root_hash) na testemunha externa
    alt Rollback ou divergência detectada
        Bridge-->>Produtor: Rejeição fail-closed (ERR_ROLLBACK_DETECTED)
    else Estado monotônico íntegro
        Bridge->>Bridge: Grava evento + checkpoint na transação SQLite e registra na testemunha
        Bridge-->>Produtor: Bundle v2 + prova MMR
    end

    Produtor->>Deliver: sign-write (WriteIntent com SystemModstamp esperado)
    Deliver->>Deliver: Verifica bundle/intenção e persiste pendente em delivery.sqlite
    Deliver->>Approval: Cria Arkhe_Write_Approval__c (Event_Id__c único, Request_Hash__c)
    Deliver->>Trigger: PATCH Lead (campo aprovado)
    Trigger->>Approval: SELECT ... FOR UPDATE, revalida escopo/versão/prazo e marca Consumed_At
    Trigger->>Trigger: Flow Arkhe_Consumed_Approval_Outbox cria Arkhe_Delivery__c (mesma transação)
    Trigger-->>Deliver: Commit atômico Lead + consumo + outbox

    Batch->>Batch: Consulta Arkhe_Delivery__c (Pending/Retry vencidos, scope 50)
    Batch->>Receiver: POST /oauth/token (External Credential OAuth 2.0)
    Receiver-->>Batch: Access token com escopo restrito a receipts
    Batch->>Receiver: POST /v1/receipts {schema:1, events:[...]} (sem PII de Lead)
    alt Aceite durável (HTTP 204)
        Receiver-->>Batch: HTTP 204 (deduplicado por event_id)
        Batch->>Batch: Marca Arkhe_Delivery__c como Delivered
    else Erro HTTP / timeout
        Receiver-->>Batch: 4xx/5xx ou timeout
        Batch->>Batch: Agenda retry (1, 4, 9, 16 min) até 5 tentativas -> Dead + alerta
    end
```

### Contrato CLI da testemunha externa (`anchor` e `export`)

Os subcomandos `anchor` e `export` do binário `arkhe-crm-bridge-cli` operam em
modo **fail-closed** por padrão contra rollback completo do banco SQLite:

- `--witness <CAMINHO>` (ou variável de ambiente `ARKHE_CRM_WITNESS_PATH`, com
  precedência para `--witness`): ativa `FileCheckpointWitness` em arquivo
  independente do SQLite via `Store::open_with_witness`. Qualquer regressão de
  época ou divergência de `root_hash` encerra o processo com código diferente de
  zero e mensagem contendo `ERR_ROLLBACK_DETECTED`.
- Ausência de `--witness` e `ARKHE_CRM_WITNESS_PATH`: rejeitada imediatamente
  com `ERR_WITNESS_REQUIRED`, sem fallback silencioso para `Store::open`.
- `--allow-unwitnessed-dev`: opt-in explícito restrito a desenvolvimento local
  quando nenhuma testemunha externa estiver configurada (emite aviso estruturado
  `WARN_WITNESS_OMITTED` em `stderr`); **proibido** em QA e produção e rejeitado
  em modo fail-closed caso seja combinado com `--witness` ou
  `ARKHE_CRM_WITNESS_PATH`.

```powershell
# Produção / QA (obrigatório usar testemunha em volume independente do SQLite):
arkhe-crm-bridge-cli anchor --input private/request.json --database private/bridge.db --witness /var/lib/arkhe-witness/bridge.witness.json --policy private/policy.json --secret private/bridge.key > private/proof.json
arkhe-crm-bridge-cli export --event-id evt-1 --database private/bridge.db --witness /var/lib/arkhe-witness/bridge.witness.json --policy private/policy.json > private/recovered.json

# Alternativa via variável de ambiente:
$env:ARKHE_CRM_WITNESS_PATH = "/var/lib/arkhe-witness/bridge.witness.json"
arkhe-crm-bridge-cli export --event-id evt-1 --database private/bridge.db --policy private/policy.json > private/recovered.json
```

### Tabela formal de RPO e RTO

| Componente | RPO alvo | Mecanismo de proteção de dados | RTO alvo | Procedimento de recuperação |
|---|---|---|---|---|
| Banco SQLite do Bridge (`bridge.db` + WAL) | `<= 60 s` | Backup contínuo de segmentos WAL + registro monotônico em `ExternalCheckpointWitness` (falha fechada `ERR_ROLLBACK_DETECTED` em caso de snapshot antigo) | `<= 15 min` | Restaurar snapshot WAL mais recente, reconciliar `(epoch, root_hash)` com a testemunha externa e o CRM antes de retomar ancoragem |
| Diário de entrega (`delivery.sqlite`) | `<= 60 s` | Backup WAL criptografado fora do host primário | `<= 15 min` | Restaurar diário e executar `deliver_write.py --reconcile-only` contra `Arkhe_Write_Approval__c` e `Lead` |
| Banco SQLite do Receipt Receiver | `<= 60 s` | Backup WAL + armazenamento durável de recibos deduplicados | `<= 15 min` | Restaurar banco e permitir reentrega idempotente (HTTP 204) a partir da outbox Salesforce |
| Metadados e registros Salesforce (`Arkhe_Write_Approval__c`, `Arkhe_Delivery__c`, Apex/Flow) | `0` (commit transacional) | Commit nativo Salesforce + backup obrigatório `evidence/predeploy` antes de promoção | `<= 30 min` | Suspender emissor/schedule e reimplantar `evidence/predeploy` ou commit anterior via `salesforce-promote.yml` |

### Política de retenção e custódia de chaves

- **Retenção de dados:**
  - `bridge.db` (eventos v2, provas MMR e checkpoints assinados): retenção mínima de **5 anos** em armazenamento com controle de acesso restrito e verificação periódica de integridade.
  - `delivery.sqlite` (diário com valores de negócio): mascaramento ou expurgo de valores de campo após **90 dias** do aceite final, preservando apenas identificadores de auditoria (`event_id`, hashes e timestamps) em conformidade com a LGPD.
  - Banco do `receipt-receiver` (recibos deduplicados sem PII de Lead): retenção de **5 anos** alinhada à trilha de auditoria do Bridge.
  - Logs operacionais (`ARKHE_METRICS`, `ARKHE_GATE_TRACE` e evidências de pipeline): retenção de **90 dias** em cofre de artefatos restrito, sem valores sensíveis em texto claro.
- **Custódia, segregação e rotação de chaves:**
  - Chaves privadas Ed25519 do produtor e do Bridge são **estritamente segregadas** em processos e cofres distintos (KMS/HSM ou cofre corporativo); nunca armazenar chaves em Git ou em volumes compartilhados sem ACL `0600`.
  - A chave privada JWT do Salesforce (`SF_JWT_KEY`) e as credenciais OAuth do receptor permanecem exclusivamente em GitHub Environment Secrets / External Credentials da org, materializadas apenas em diretório temporário `0600` e apagadas ao término do job.
  - **Rotação programada:** a cada **90 dias** para chaves Ed25519 e certificados JWT/OAuth, com procedimento explícito de migração de política (`policy_hash`) e janela de sobreposição validada em QA.
  - **Revogação emergencial:** prazo máximo de **1 hora** a partir da detecção de comprometimento, suspendendo imediatamente o emissor e o `ArkheDeliverySchedule`, revogando o certificado na Connected App / External Credential e publicando nova política assinada.

### SLO de drenagem da outbox (alinhado ao `prometheus-alerts.yml`)

| Indicador / SLO | Meta operacional | Janela / Regra de alerta (`receipt-receiver/deploy/prometheus-alerts.yml`) | Severidade e ação |
|---|---|---|---|
| Latência de drenagem normal da outbox (1ª tentativa) | `p99 <= 5 min` após commit do consumo | Backoff de retry configurado em 1, 4, 9 e 16 min (máximo de 5 tentativas; drenagem completa `<= 35 min`) | Investigar backlog do `ArkheDeliverySchedule` (scope 50) e latência HTTP do receptor |
| Taxa de eventos em fila `Dead` ou conflito de hash | `0` eventos / janela de 5 min | `ArkheReceiptDeadLetterAlert`: `increase(arkhe_receipt_dead_letter_alerts_total[5m]) > 0` (`for: 0m`) | `critical`: acionar plantão imediato, inspecionar fila `Dead` e reconciliar `event_id` / hashes |
| Falhas de autenticação OAuth no receptor | `<= 10` falhas / janela de 5 min | `ArkheReceiptOAuthFailureSpike`: `increase(arkhe_receipt_oauth_auth_failures_total[5m]) > 10` (`for: 2m`) | `warning`: verificar rotação da External Credential OAuth 2.0 e validade do token |
| Integridade de contrato / proteção contra PII | `0` lotes rejeitados por campos inesperados / 10 min | `ArkheReceiptForbiddenPayloadRejected`: `increase(arkhe_receipt_rejected_total{reason="forbidden_or_missing_event_fields"}[10m]) > 0` (`for: 0m`) | `critical`: suspender `ArkheDeliverySchedule` e auditar serializador da outbox contra vazamento de PII |

## Aceite na org e recuperação

1. Executar check-only QA e guardar JSON, JUnit e cobertura. Confirmar todos os
   asserts, incluindo sucesso parcial/Flow e mocks de callout.
2. Criar trace flags limitadas para o usuário de teste. Guardar logs completos
   com ARKHE_METRICS e ARKHE_GATE_TRACE em armazenamento restrito. Verificar CPU,
   heap e consultas do lote 200×5 com automações reais; cobertura não é headroom.
3. Com candidato implantado somente em QA, executar race-sandbox.py e
   security-probe.py com dois usuários reais e fixtures sintéticas. IDs devem
   ser da mesma org. Correlacionar request_id com logs e demonstrar os intervalos
   de servidor: a barreira dos clientes sozinha não comprova contenção.
4. Ensaiar escrita pelo entregador, perda de resposta após POST/PATCH, rollback
   por Flow/trigger posterior e reconciliação após restart. Validar precisão de
   SystemModstamp e null no roundtrip REST. Remover ou mascarar dados sensíveis.
5. Ensaiar receptor OAuth, drenagem da outbox, fila `Dead` e alertas definidos em
   `receipt-receiver/deploy/prometheus-alerts.yml`, confirmando aderência aos alvos
   formais de RPO/RTO, retenção, custódia de chaves e SLO estabelecidos na seção
   [Blueprint E2E, SLA/RPO-RTO, custódia e SLO da outbox](#blueprint-e2e-slarpo-rto-custódia-e-slo-da-outbox).

Antes de promover, o script recupera metadados Arkhe existentes em
`evidence/predeploy`. Falha no backup interrompe a promoção. Para primeira
instalação sem nenhum componente existente, um erro NothingRetrieved deve ser
resolvido documentando a baseline vazia e preparando um backup de baseline
apropriado; não ignorar cegamente erros de retrieve.

Rollback: suspender primeiro emissor e agenda de entrega; registrar SHA e job
ID; consultar `sf project deploy report` se o deploy foi interrompido. Restaurar
em QA o backup predeploy ou commit anterior, validar e promover pela mesma
proteção. Uma instalação inicial pode exigir desativar o Flow adicional; não
apagar objetos, aprovações, eventos ou diário para simular rollback. Aprovações
consumidas e recibos externos permanecem histórico: correção de valor requer
um novo evento assinado, não desfazer o consumo. Recuperar bancos a partir de
backup exige reconciliar o CRM e a testemunha externa antes de retomar emissão.
Este procedimento está documentado, mas ainda não foi ensaiado em org.

## Referências oficiais

- CLI sandbox versus produção: https://developer.salesforce.com/docs/platform/salesforce-cli-reference/guide/cli_reference_project_deploy_validate.html
- Named Credentials: https://developer.salesforce.com/docs/platform/named-credentials/guide/get-started.html
- Segredos de External Credentials: https://developer.salesforce.com/docs/platform/named-credentials/guide/nc-populate-external-credentials.html
- Queueable e callouts de triggers: https://trailhead.salesforce.com/content/learn/modules/apex_triggers/apex_triggers_intro
