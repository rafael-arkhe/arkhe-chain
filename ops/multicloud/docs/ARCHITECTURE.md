# Arquitetura e decisões

## ADR-001 — três planos

Data Plane HTTP pode executar em AWS/Azure, usando imagens por digest e issuer
OIDC comum. Serviços com bancos, filas ou histórico exigem estratégias próprias;
não se assume que todo arkhe-ask ou Keycloak seja stateless. A sessão HTTP não
deve depender do filesystem efêmero de um pod. Secret externo configura cada
serviço. Os charts não desativam autenticação nem habilitam dev-header.

Para sincronização declarativa e rotação periódica de segredos sem expor valores
literais em `values*.yaml`, o chart `arkhe-service` suporta o **External Secrets
Operator** (`external-secrets.io/v1beta1` `ExternalSecret`) quando
`externalSecrets.enabled=true` (desabilitado por padrão para retrocompatibilidade).
O manifesto gerado aplica `creationPolicy: Owner`, `deletionPolicy: Retain` e
`refreshInterval` configurável, validando em modo fail-closed o `secretStoreRef`,
as chaves em `data` e a correspondência exata entre
`externalSecrets.targetSecretName` e `configSecret`. Os provedores suportados via
`ClusterSecretStore`/`SecretStore` são:

* **HashiCorp Vault** (autenticação Kubernetes/JWT no cluster);
* **AWS Secrets Manager** via **IRSA** (IAM Roles for Service Accounts no EKS);
* **Azure Key Vault** via **Workload Identity** (identidade federada no AKS).

Terraform provisiona a base. Git/Argo CD reconcilia manifests. Terraform também
é declarativo; a escolha GitOps se deve à reconciliação contínua de Kubernetes,
não a uma suposta natureza imperativa do Terraform.

Evidence é append-only. A réplica contém exportações verificáveis; não é uma
read replica SQL nem um novo ramo causal. Mudar de provider preserva o mesmo
tenant/stream/prefixo, e um escritor único precisa ser garantido por fencing.

## ADR-002 — hub-and-spoke

Instale Argo CD em um hub com acesso às APIs privadas EKS/AKS. Registre os dois
clusters com credenciais mínimas; não versione secrets de acesso a clusters.
Adapte `gitops/projects/arkhe.yaml.example` para repositório e APIs exatos.
O ApplicationSet seleciona cluster secrets com labels:

```yaml
arkhe.io/plane: data
arkhe.io/cloud: aws # ou azure
```

Adicione annotations ao secret cadastrado no hub:

```yaml
arkhe.io/repo-url: https://github.com/OWNER/REPO.git
arkhe.io/revision: COMMIT_SHA
arkhe.io/image-repository: YOUR_REGISTRY/arkhe-ask
arkhe.io/image-digest: sha256:IMAGE_DIGEST
arkhe.io/config-secret: arkhe-ask-runtime
```

O template usa Go templates e missingkey=error; ausência de configuração falha.
O exemplo gera uma Application por cluster para uma instância HTTP. Para Gateway
e arkhe-ask simultâneos, instancie ApplicationSets com nomes e annotations próprios
ou adicione um matrix generator de serviços. A imagem de Gateway não é inventada.
AWS e Azure têm valores específicos; a sobreposição declarativa de Control Plane
usa Kustomize e precisa ser integrada a Applications com o mesmo fan-out.
O ConfigMap de contrato não assina nem carrega uma política: publique o payload
SignedPolicyBundle real, configure trust store no runtime e verifique a admissão.
Self-heal de manifests não substitui verificação criptográfica de políticas.

## ADR-003 — cópia imutável e ancoragem

O replicador autentica manifestos Ed25519, valida escopo e cadeia, copia objetos
ausentes, verifica SHA-256 na leitura de retorno e só publica recibo após os gates.
O gate Rust reutiliza o perfil MMR e SignedCheckpoint existentes. O gate Sigstore
usa Cosign e TrustedRoot pinado, exigindo bundle com inclusão e checkpoint.
Rekor prova inclusão de artefatos em um log; não oferece armazenamento dos blocos,
consenso entre clouds, recuperação dos envelopes ou fencing do escritor.

O exportador `PgWormGraph::export_replica_snapshot` usa uma transação repeatable-read
para checkpoint, journal WormGraph, envelopes e conteúdos conhecidos. ReplicaBundle
assina também epoch e o conteúdo completo. O gate nativo oferece ReplicaReader após
validar integridade e MMR. O OperationJournal dos demais serviços e bancos não é
automaticamente coberto por esse perfil; agendamento continua uma integração.
O armazenamento contém versões/retention; configure IAM para impedir substituição
de nomes e deleção. Object Lock sem escrita condicional ainda permite novas versões
de uma mesma chave no S3; o protocolo exige chaves por conteúdo e upload condicional.

## ADR-004 — failover antes de consenso

Root separado `infra/environments/routing` cria Cloudflare LB. Healthcheck é um
recurso Monitor separado sondando `/readyz` (readiness), com consecutive_down=3;
`retries` trata timeout imediato, não significa três intervalos. O tempo de
convergência precisa ser medido. `active_active_reads=true` usa `dynamic_latency`
(ou `geo` via variável validada) com `adaptive_routing` (`failover_across_pools=true`)
e `location_strategy`; `false` mantém pools por prioridade (`off`).
O fallback recebe tráfego até se estiver unhealthy quando todos falham: o cliente
deve tratar erro/indisponibilidade. Origins precisam de TLS e ingress válidos.
O plano Cloudflare precisa incluir recursos/intervalos usados. O provider 4.52.0
é pinado pelo schema validado; atualizar para v5 exige migração de schema.

O LB não elege writer. Saúde HTTP não prova atualidade nem integridade das evidências.
O fence implementado usa uma autoridade PostgreSQL comum, locks transacionais e
login distinto por writer. Triggers validam e persistem epoch em cada INSERT de
evidências/objetos/checkpoints/packages. A promoção CAS espera os writes admitidos,
rejeita snapshot incompleto e impede o login anterior de escrever após o commit.
Isso não permite promover dois bancos independentes: particionar a autoridade
torna escrita/promoção indisponíveis. Não se usa Object Lock como eleição de líder.
Verifique o último prefixo autorizado e RPO tolerável, faça fencing do escritor AWS,
promova com epoch/lease do mecanismo real, teste escrita/append e retorno da AWS
como réplica. Em partição sem fencing verificável, o Evidence Plane recusa promoção.
CometBFT/consenso fica adiado até validar esse fluxo em ambiente real.

## ADR-005 — escopo multi-cloud (AWS + Azure ativos; GCP sob gatilho de demanda)

O escopo ativo de infraestrutura em `ops/multicloud/infra/` cobre exclusivamente
dois provedores em produção/validação contínua: **AWS (`modules/aws-eks`)** e
**Azure (`modules/azure-aks`)**, complementados por `modules/evidence-storage`
(S3 Object Lock + Azure Blob immutability) e `modules/global-lb` (Cloudflare LB).
Os charts Helm (`ops/multicloud/charts/arkhe-service/values-{aws,azure}.yaml`),
os fluxos de replicação/fencing do Evidence Plane e o workflow
`.github/workflows/multicloud-validate.yml` refletem esse par ativo.

O suporte a **Google Cloud Platform (`gcp-gke`)** permanece **explicitamente fora
de escopo nesta fase** e adiado sob gatilho objetivo de demanda, para evitar
código IaC morto, sem testes em ambiente real, sem revisão de segurança contínua
e sujeito a deriva de schema.

A introdução futura de um módulo `ops/multicloud/infra/modules/gcp-gke` só será
aprovada quando **todos** os critérios objetivos abaixo forem atendidos:

1. **Demanda contratual ou regulatória verificável:** cliente ou requisito de
   residência/soberania de dados exigindo operação nativa em GCP com escopo e
   SLA formalizados.
2. **Paridade de CI e IaC:** pipeline dedicado executando `terraform fmt -check`,
   `terraform validate`, `helm lint`/`helm template` com `values-gcp.yaml` e
   testes de contrato equivalentes aos de AWS e Azure, sem credenciais hardcoded.
3. **Paridade de admissão e identidade:** integração com Workload Identity
   Federation (GKE) e Sigstore Policy Controller com identidades OIDC exatas
   (sem wildcards/regex), preservando o contrato fail-closed do ADR-001/ADR-002.
4. **Paridade do Evidence Plane:** adaptador verificado para Cloud Storage com
   escritas condicionais, retenção imutável (Bucket Lock), verificação SHA-256
   em leitura de retorno e ensaio de failover com fencing do escritor ativo
   (ADR-003 e ADR-004).

Enquanto esses gatilhos não forem satisfeitos, a superfície de borda ativa
(incluindo `ops/enterprise/Caddyfile` e `ops/otel/envoy.yaml`) mantém políticas
defensivas explícitas de `Cache-Control`, cabeçalhos de segurança, limites de
corpo/cabeçalhos, timeouts de rota e bloqueio de endpoints internos de métricas
verificados pela suíte de contratos em `ops/multicloud/tests/`.

### Política Declarativa de Cache CDN e Procedimento Determinístico de Purge

O módulo `ops/multicloud/infra/modules/global-lb/main.tf` (consumido por
`ops/multicloud/infra/environments/routing/main.tf`) declara o ruleset Cloudflare
`resource "cloudflare_ruleset" "cdn_cache"` na fase `http_request_cache_settings`
(`enable_cdn_cache_rules=true` por padrão), alinhado às diretivas de borda de
`ops/enterprise/Caddyfile`:

1. **Fallback fail-closed:** qualquer rota do `hostname` fora de
   `cdn_immutable_prefixes` recebe `cache = false` (`eligible=false`) com
   `browser_ttl.mode = "respect_origin"`.
2. **Ativos estáticos imutáveis (`/assets/*`):** apenas os prefixos declarados em
   `cdn_immutable_prefixes` recebem `cache = true` com `edge_ttl` e `browser_ttl`
   de `31536000` segundos (`Cache-Control: public, max-age=31536000, immutable`).
   A validação Terraform bloqueia qualquer prefixo sobreposto a `/api`.
3. **Bypass obrigatório para APIs (`/api/*`):** avaliado por último no
   Cloudflare Ruleset Engine para prevalecer sobre regras anteriores, aplicando
   `cache = false` (`eligible=false`) e respeitando `Cache-Control: no-store` da
   origem.

**Procedimento determinístico de purge por tag ou prefixo (sem `purge_everything` cego):**

1. Obter o contrato ativo a partir do output Terraform `cdn_cache_policy`:
   ```bash
   terraform -chdir=ops/multicloud/infra/environments/routing output -json cdn_cache_policy
   ```
2. Executar purge seletivo por **prefixo** (`prefixes`) ou por **tag** (`tags`,
   em planos Enterprise com cabeçalho `Cache-Tag`) usando token com permissão
   mínima `Zone:Cache Purge:Purge` no endpoint
   `POST https://api.cloudflare.com/client/v4/zones/${ZONE_ID}/purge_cache`:
   ```bash
   # Purge determinístico por prefixo de ativos imutáveis
   curl -fsS -X POST "https://api.cloudflare.com/client/v4/zones/${CLOUDFLARE_ZONE_ID}/purge_cache" \
     -H "Authorization: Bearer ${CLOUDFLARE_API_TOKEN}" \
     -H "Content-Type: application/json" \
     --data '{"prefixes":["'"${ARKHE_HOSTNAME}"'/assets/"]}'

   # Purge determinístico por tag de release (quando Cache-Tag estiver habilitado)
   curl -fsS -X POST "https://api.cloudflare.com/client/v4/zones/${CLOUDFLARE_ZONE_ID}/purge_cache" \
     -H "Authorization: Bearer ${CLOUDFLARE_API_TOKEN}" \
     -H "Content-Type: application/json" \
     --data '{"tags":["arkhe-assets","arkhe-release"]}'
   ```
3. **Verificação pós-purge obrigatória:** confirmar `Cache-Control: no-store` e
   `CF-Cache-Status: DYNAMIC` (ou `BYPASS`) em `/api/*`, e revalidação controlada
   (`MISS` seguido de `HIT`) apenas em `/assets/*`.

### Roteamento Estável de Shards/Workers (Consistent Hashing)

Para distribuição determinística de chaves entre shards ou workers sem
rebalanceamento em cascata (típico de `hash(key) % N`), o utilitário enxuto
`ops/multicloud/scripts/consistent_hash.py` disponibiliza **Rendezvous Hashing
(HRW)** (`ConsistentHashRouter`, `rendezvous_select`) e **Jump Consistent
Hashing** (`jump_consistent_hash`), garantindo zero migração lateral entre nós
pré-existentes e redistribuição proporcional a `1/(N+1)` ao adicionar um nó.

## Referências primárias consultadas em 26/10/2026

* [Argo CD Cluster Generator](https://argo-cd.readthedocs.io/en/stable/operator-manual/applicationset/Generators-Cluster/)
* [S3 conditional writes](https://docs.aws.amazon.com/AmazonS3/latest/userguide/conditional-writes.html)
* [Azure Blob Python upload](https://learn.microsoft.com/en-us/azure/storage/blobs/storage-blob-upload-python)
* [Cosign verification](https://docs.sigstore.dev/cosign/verifying/verify/)
* [Cosign verify-blob implementation](https://github.com/sigstore/cosign/blob/main/cmd/cosign/cli/verify/verify_blob.go)
* [Cloudflare LB schema 4.52.0](https://github.com/cloudflare/terraform-provider-cloudflare/blob/v4.52.0/docs/resources/load_balancer.md)
