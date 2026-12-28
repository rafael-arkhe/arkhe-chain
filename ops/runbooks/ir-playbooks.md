# Playbooks de Resposta a Incidentes (IR) — SOC / Falco (`ops/prometheus/soc-security-rules.yml`)

Este documento versionado define os playbooks canônicos de resposta a incidentes (IR) para os alertas de segurança em runtime (Falco/SIEM + Prometheus) do ecossistema Arkhe em `ops/prometheus/soc-security-rules.yml`, roteados pelo Alertmanager para o canal dedicado `oncall-soc` (`soc-webhook-critical` / `soc-webhook-warning`).

A paridade entre cada alerta `ArkheSocFalco*`, sua anotação `runbook_url` e sua seção correspondente neste documento é verificada em modo *fail-closed* por `ops/multicloud/scripts/check_cloud_security_soc.py`.

---

## Matriz de Severidade, Metas de MTTD/MTTR e Papéis

| Severidade | Classificação | Exemplos de Eventos | Meta MTTD | Contenção Automática (`ir_quarantine_forensics.py`) | MTTR Completo | Canal / Receiver Alertmanager |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **SEV-1** | Crítico | Shell em container, leitura de segredos, escrita em binários de sistema, escalação de privilégio, remoção/adulteração de logs de auditoria ou evidências `V1`/`H5` (`PB-IR-06`), exfiltração de IA bloqueada pelo DLP de egress (`PB-IR-07`), queda de `falco-exporter`, quarentena L10 ativa (`PB-IR-05`), falha de prontidão do Safety Sidecar (`PB-IR-05`) | `<= 5m` | `<= 5m` (`300s`) | `<= 30m` | `oncall-soc` (`soc-webhook-critical`) |
| **SEV-2** | Alto | Conexões egress inesperadas (`>= 3` em 5m), pico de vetos/erros do Safety Sidecar (`>= 5` em 5m, `PB-IR-05`), pico de rejeições de segurança/isolamento RAG (`>= 10` em 5m, `PB-IR-07`), anomalia de rede sem evidência de comprometimento de credenciais | `<= 15m` | `<= 15m` (`900s`) | `<= 2h` | `oncall-soc` (`soc-webhook-warning`) |
| **SEV-3** | Médio | Tentativas bloqueadas por NetworkPolicy/admissão sem impacto operacional, ajustes de baseline Falco | `<= 60m` | `<= 30m` (`1800s`) | `<= 24h` | `oncall-soc` (`soc-webhook-warning`) |

> **Contenção Automática vs MTTR Completo:** O teto `PLAYBOOK_CONTAINMENT_CEILING_SECONDS` em `ops/multicloud/scripts/ir_quarantine_forensics.py` (`SEV-1: 300s / 5m`, `SEV-2: 900s / 15m`, `SEV-3: 1800s / 30m`) governa exclusivamente a janela de **contenção automática fail-closed** (isolamento de rede / `emergency.halt=true` / quarentena L10). O **MTTR Completo** (`SEV-1: 30m`, `SEV-2: 2h`, `SEV-3: 24h`) cobre o ciclo integral até erradicação, rotação de credenciais e restauração validada do serviço.

### Papéis e Responsabilidades

- **Incident Commander (IC):** Coordena a ponte de incidente, classifica/reclassifica a severidade (`SEV-1`/`SEV-2`/`SEV-3`), autoriza quarentena/rotação de segredos e comunica partes interessadas.
- **SOC Analyst (`oncall-soc`):** Executa triagem inicial dentro da meta de MTTD, correlaciona eventos Falco/SIEM, conduz preservação forense e valida indicadores de comprometimento (IoCs).
- **SRE / Platform On-Call (`oncall-sre`):** Executa ações de contenção em Kubernetes/infraestrutura (NetworkPolicy de quarentena, cordon/drain, rotação de credenciais e reconstrução imutável de workloads) preservando a continuidade segura (*fail-closed*).

---

## Ciclo Completo de Resposta a Incidentes

1. **Triagem:** Confirmar alerta, identificar `k8s_ns_name`, `k8s_pod_name`, `rule`, `category`, `cmdline` e correlacionar com deploys ou manutenções autorizadas. Nunca silenciar alertas críticos antes da confirmação documental.
2. **Contenção / Quarentena:** Isolar o pod suspeito sem destruí-lo imediatamente (aplicar `NetworkPolicy` *deny-all* de quarentena, rotular o pod com `arkhe.io/quarantine=true` para exclusão imediata de todas as políticas de permissão via `matchExpressions` e remover o pod dos endpoints de `Service` via `app.kubernetes.io/name-`).
3. **Coleta Forense:** Preservar logs do container e do Falco, árvore de processos, conexões abertas, digest da imagem e snapshot do filesystem/volumes antes de encerrar o pod. Registrar hashes SHA-256 dos artefatos coletados.
4. **Erradicação / Rotação:** Encerrar o pod comprometido, reconstruir a carga apenas a partir de imagem assinada com digest imutável verificado, revogar e rotacionar tokens de ServiceAccount, segredos de aplicação e chaves potencialmente expostas.
5. **Pós-Incidente:** Conduzir revisão *blameless* em até 48h úteis para SEV-1 (ou 5 dias úteis para SEV-2), medir MTTD/MTTR reais, atualizar regras Falco/NetworkPolicy e registrar ações preventivas rastreáveis.

### Contrato de Labels de Quarentena Fail-Closed

Em Kubernetes, políticas de permissão (`NetworkPolicy`, `CiliumNetworkPolicy` e `AuthorizationPolicy`) compõem-se de forma **aditiva** (união das regras). Para evitar semântica *fail-open* durante a quarentena:

- **Exclusão obrigatória em políticas de permissão (`arkhe.io/quarantine != "true"`):** todos os templates de permissão L3/L4/L7 do chart `arkhe-service` (`<name>-allow-explicit`, `<name>-cilium-l7` — política unificada Cilium L7 + mTLS `STRICT` quando `ciliumL7.enabled=true` —, `<name>-l7-allow-explicit`, `<name>-mesh-mtls` — emitida apenas quando `serviceMesh.provider=cilium` e `ciliumL7.enabled=false` — e `<name>-server`) devem declarar `matchExpressions: [{ key: arkhe.io/quarantine, operator: NotIn, values: ["true"] }]`.
- **Retenção em políticas *default-deny*:** `<name>-default-deny` e `<name>-l7-default-deny` permanecem selecionando `app.kubernetes.io/name: <name>` sem exclusão, garantindo bloqueio integral enquanto o pod mantiver o label da aplicação.
- **Desconexão de endpoints de `Service`:** `ops/multicloud/scripts/ir_quarantine_forensics.py` aplica a `NetworkPolicy` *deny-all* (`arkhe.io/quarantine=true`), rotula o pod com `arkhe.io/quarantine=true` e remove o seletor de roteamento (`kubectl label pod <pod> -n <ns> app.kubernetes.io/name- arkhe.io/quarantined-app=<service> --overwrite`), preservando a rastreabilidade forense em `arkhe.io/quarantined-app` e registrando o passo em `containment_actions`.

---

## ArkheSocFalcoShellInContainer

- **Severidade:** `SEV-1` (`critical` / `pager: oncall-soc` / `soc-webhook-critical`)
- **Metas:** `MTTD <= 5m` | `MTTR <= 30m`
- **Regra Falco / Alerta:** `Arkhe Terminal Shell in Container` (`increase(falco_events_total{rule="Arkhe Terminal Shell in Container"}[5m]) >= 1`, `for: 0m`)
- **Categoria:** `runtime-execution` (MITRE ATT&CK: Execution)
- **1. Triagem:**
  1. Inspecione os logs do Falco para `k8s_ns_name`, `k8s_pod_name`, `user`, `proc.name`, `proc.pname` e `proc.cmdline`.
  2. Verifique na auditoria da API do Kubernetes (`kubectl-audit` / CloudTrail / AKS Audit) se houve `pods/exec` autorizado com ticket de mudança aprovado.
- **2. Contenção / Quarentena:**
  1. Se não houver mudança autorizada, aplique imediatamente isolamento de rede ao pod (label de quarentena com NetworkPolicy `ingress: []` e `egress: []`) e remova-o dos seletores de Service.
  2. Mantenha o pod em execução isolada durante a coleta forense; não execute `kubectl delete pod` antes de preservar evidências.
- **3. Coleta Forense:**
  1. Capture logs do pod (`kubectl logs --timestamps`), descrição do pod (incluindo `imageID` digest), eventos Falco correlacionados e registros de auditoria `pods/exec`.
  2. Registre artefatos com hash SHA-256 no repositório seguro de evidências.
- **4. Erradicação / Rotação:**
  1. Encerre o pod comprometido e recrie o workload a partir do digest imutável validado.
  2. Rotacione o token de ServiceAccount e quaisquer segredos montados no pod.
- **5. Pós-Incidente:**
  1. Endureça políticas RBAC (`pods/exec` bloqueado em produção) e valide imagem distroless/sem shell para o serviço afetado.

---

## ArkheSocFalcoSensitiveSecretRead

- **Severidade:** `SEV-1` (`critical` / `pager: oncall-soc` / `soc-webhook-critical`)
- **Metas:** `MTTD <= 5m` | `MTTR <= 30m`
- **Regra Falco / Alerta:** `Arkhe Read Sensitive Secrets or Credentials` (`increase(falco_events_total{rule="Arkhe Read Sensitive Secrets or Credentials"}[5m]) >= 1`, `for: 0m`)
- **Categoria:** `credential-access` (MITRE ATT&CK: Credential Access)
- **1. Triagem:**
  1. Identifique o arquivo acessado (`fd.name`, ex.: `/etc/shadow`, `/var/run/secrets/kubernetes.io/serviceaccount/token`, `/etc/arkhe/secrets/*`, `/root/.ssh/*`) e o processo leitor (`proc.name`, `proc.cmdline`).
  2. Correlacione com alertas simultâneos de `ArkheSocFalcoShellInContainer` ou `ArkheSocFalcoUnexpectedEgress`.
- **2. Contenção / Quarentena:**
  1. Isole imediatamente o pod via NetworkPolicy *deny-all* para impedir exfiltração das credenciais lidas.
  2. Revogue sessões ativas associadas ao ServiceAccount ou credenciais montadas no container.
- **3. Coleta Forense:**
  1. Preserve eventos Falco, logs de auditoria da API Kubernetes usando o ServiceAccount afetado e logs de acesso a cofres de segredos / bancos de dados.
- **4. Erradicação / Rotação:**
  1. Rotacione imediatamente todas as credenciais, tokens, chaves de API e certificados acessíveis pelo pod (assumindo comprometimento total do segredo).
  2. Recrie o pod com imagem limpa e confirme que `automountServiceAccountToken: false` esteja aplicado onde o acesso à API não é necessário.
- **5. Pós-Incidente:**
  1. Audite escopo de segredos montados por namespace e reduza permissões ao mínimo privilégio.

---

## ArkheSocFalcoSystemBinaryWrite

- **Severidade:** `SEV-1` (`critical` / `pager: oncall-soc` / `soc-webhook-critical`)
- **Metas:** `MTTD <= 5m` | `MTTR <= 30m`
- **Regra Falco / Alerta:** `Arkhe Write Below System Binary Dir` (`increase(falco_events_total{rule="Arkhe Write Below System Binary Dir"}[5m]) >= 1`, `for: 0m`)
- **Categoria:** `persistence` (MITRE ATT&CK: Persistence)
- **1. Triagem:**
  1. Identifique o caminho modificado (`fd.name` sob `/bin`, `/sbin`, `/usr/bin`, `/usr/sbin`, `/usr/local/bin`, `/usr/local/sbin`) e o processo autor (`proc.name`, `proc.cmdline`).
  2. Verifique se o container violou a política de `readOnlyRootFilesystem: true`.
- **2. Contenção / Quarentena:**
  1. Isole o pod imediatamente com NetworkPolicy *deny-all* e, caso haja suspeita de escape de container ou montagem `hostPath`, execute isolamento de host (*Endpoint Isolation*): aplique `kubectl cordon <node>`, taint `arkhe.io/endpoint-quarantine=true:NoSchedule` e a `CiliumClusterwideNetworkPolicy` `host-quarantine-<node>` (`ingress: []`, egress restrito a `kube-apiserver` e coleta forense).
- **3. Coleta Forense:**
  1. Preserve o diff do filesystem do container (camada overlay), o digest da imagem original e os eventos Falco completos.
  2. Calcule o hash SHA-256 do binário alterado para varredura em outros nós/containers.
- **4. Erradicação / Rotação:**
  1. Elimine o pod comprometido (e substitua o nó se houver indício de comprometimento de host).
  2. Reimplante exclusivamente a partir de imagem assinada verificada e rotacione credenciais expostas ao workload.
- **5. Pós-Incidente:**
  1. Enforce `readOnlyRootFilesystem: true` e `runAsNonRoot: true` no Helm chart / Pod Security Admission.

---

## ArkheSocFalcoUnexpectedEgress

- **Severidade:** `SEV-2` (`warning` / `pager: oncall-soc` / `soc-webhook-warning`)
- **Metas:** `MTTD <= 15m` | `MTTR <= 2h`
- **Regra Falco / Alerta:** `Arkhe Unexpected Egress Connection` (`increase(falco_events_total{rule="Arkhe Unexpected Egress Connection"}[5m]) >= 3`, `for: 1m`)
- **Categoria:** `network-egress` (MITRE ATT&CK: Exfiltration / Command and Control)
- **1. Triagem:**
  1. Extraia dos eventos Falco o destino (`connection=%fd.name`), porta remota, `proc.name` e `proc.cmdline`.
  2. Compare com as portas permitidas em `arkhe_allowed_egress_ports` e com a `NetworkPolicy` ativa do namespace (`ops/multicloud/charts/arkhe-service/templates/network-policy.yaml`).
  3. Se houver correlação com leitura de segredos ou shell, promova imediatamente para **SEV-1**.
- **2. Contenção / Quarentena:**
  1. Confirme que a `NetworkPolicy` default-deny está bloqueando o tráfego de saída inesperado; caso contrário, aplique quarentena ao pod imediatamente.
  2. Bloqueie o IP/domínio de destino malicioso no firewall de egress / DNS corporativo se confirmado como não autorizado.
- **3. Coleta Forense:**
  1. Preserve logs de fluxo de rede (VPC Flow Logs / Azure NSG Flow Logs), consultas DNS do CoreDNS e eventos Falco da janela de 30 minutos anterior ao alerta.
- **4. Erradicação / Rotação:**
  1. Se a conexão for maliciosa, siga o fluxo de erradicação SEV-1 (encerramento após coleta, redeploy imutável e rotação de segredos).
  2. Se for nova dependência legítima, registre exceção explícita e restrita (CIDR/porta específicos) via PR revisado na `NetworkPolicy` e em `arkhe-runtime-rules.yaml`.
- **5. Pós-Incidente:**
  1. Valide ausência de desvios com `python3 ops/multicloud/scripts/check_cloud_security_soc.py`.

---

## ArkheSocFalcoPrivilegeEscalation

- **Severidade:** `SEV-1` (`critical` / `pager: oncall-soc` / `soc-webhook-critical`)
- **Metas:** `MTTD <= 5m` | `MTTR <= 30m`
- **Regra Falco / Alerta:** `Arkhe Container Privilege Escalation` (`increase(falco_events_total{rule="Arkhe Container Privilege Escalation"}[5m]) >= 1`, `for: 0m`)
- **Categoria:** `privilege-escalation` (MITRE ATT&CK: Privilege Escalation)
- **1. Triagem:**
  1. Verifique no evento Falco se o disparo veio de binário privilegiado (`sudo`, `su`, `doas`, `nsenter`, `chroot`) ou syscall de elevação para UID `0` (`setuid`/`setgid`/`setresuid`/`setresgid`).
  2. Audite o `securityContext` do pod (`allowPrivilegeEscalation`, `privileged`, `capabilities`).
- **2. Contenção / Quarentena:**
  1. Isole o pod com NetworkPolicy *deny-all* e execute isolamento de host (*Endpoint Isolation*) no nó hospedeiro imediatamente: `kubectl cordon <node>`, taint `arkhe.io/endpoint-quarantine=true:NoSchedule` e `CiliumClusterwideNetworkPolicy` `host-quarantine-<node>` (`ingress: []`, egress restrito ao plano de controle `kube-apiserver` e coleta forense) para prevenir movimentação lateral no host.
- **3. Coleta Forense:**
  1. Capture logs do kernel (`dmesg` / `auditd` do nó), eventos Falco, árvore de processos do pod e manifesto completo do pod/nó antes de drenar.
- **4. Erradicação / Rotação:**
  1. Encerre o pod, drene e recicle o nó hospedeiro afetado caso haja qualquer evidência de execução com UID 0 ou `nsenter`.
  2. Rotacione todas as credenciais acessíveis pelo pod e pelo nó (incluindo identidades IAM/Managed Identity associadas ao node pool).
- **5. Pós-Incidente:**
  1. Garanta `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]` e políticas de admissão restritas (`restricted` PSS) no cluster.

---

## ArkheSocFalcoExporterDown

- **Severidade:** `SEV-1` (`critical` / `pager: oncall-soc` / `soc-webhook-critical`)
- **Metas:** `MTTD <= 5m` | `MTTR <= 30m`
- **Regra Falco / Alerta:** `ArkheSocFalcoExporterDown` (`up{job="falco-exporter"} == 0`, `for: 2m`)
- **Categoria:** `telemetry-blindspot` (MITRE ATT&CK: Defense Evasion — Impair Defenses)
- **1. Triagem:**
  1. Verifique se a indisponibilidade do target `falco-exporter` (`instance`) decorre de falha operacional (crashloop, OOM, falha de rede/DNS) ou possível tentativa de evasão/desativação deliberada da telemetria de segurança.
  2. Inspecione o status dos pods do DaemonSet `falco` e `falco-exporter`, bem como logs do Prometheus (`ops/prometheus/prometheus.yml`).
- **2. Contenção / Quarentena:**
  1. Enquanto a detecção Falco estiver cega (`telemetry-blindspot`), suspenda promoções/deploys não emergenciais e monitore logs de auditoria da API Kubernetes e fluxo de rede diretamente.
  2. Se houver indício de encerramento malicioso do agente Falco em um nó específico, aplique `kubectl cordon <node>`, taint `arkhe.io/endpoint-quarantine=true:NoSchedule` e a `CiliumClusterwideNetworkPolicy` `host-quarantine-<node>` preservando `kube-apiserver` e coleta forense, acionando investigação SEV-1 de comprometimento de host.
- **3. Coleta Forense:**
  1. Capture eventos Kubernetes do DaemonSet `falco-exporter`, logs anteriores (`kubectl logs --previous`) e auditoria de mutações em DaemonSets/ConfigMaps/NetworkPolicies no namespace de segurança.
- **4. Erradicação / Rotação:**
  1. Restaure o `falco-exporter` e o agente Falco a partir dos manifestos canônicos versionados e confirme retorno de `up{job="falco-exporter"} == 1` no Prometheus.
  2. Valide emissão de evento sintético de teste ou métrica `falco_events_total` confirmando retomada da visibilidade.
- **5. Pós-Incidente:**
  1. Documente a duração exata do ponto cego, audite eventos da janela sem cobertura nos logs de infraestrutura e ajuste limites de recursos/alertas preventivos do DaemonSet.

---

## PB-IR-05: Quarentena L10 e Safety Sidecar

- **Alertas Cobertos (`ops/prometheus/soc-security-rules.yml`, grupo `arkhe-soc-security`):**
  - `ArkheSocL10QuarantineActive` (`arkhe_jules_daemon_l10_quarantine_active == 1`, `for: 1m`, `SEV-1` / `critical`, `mitre_atlas_tactic="impact"`)
  - `ArkheSocSafetySidecarUnhealthy` (`arkhe_safety_sidecar_health_ready == 0`, `for: 1m`, `SEV-1` / `critical`)
  - `ArkheSocSafetySidecarVetoSpike` (`increase(arkhe_safety_sidecar_decisions_total{decision=~"veto|error"}[5m]) >= 5`, `for: 1m`, `SEV-2` / `warning`)
- **Metas:**
  - `SEV-1` (`ArkheSocL10QuarantineActive`, `ArkheSocSafetySidecarUnhealthy`): `MTTD <= 5m` | `Contenção Automática <= 5m (300s)` | `MTTR Completo <= 30m`
  - `SEV-2` (`ArkheSocSafetySidecarVetoSpike`): `MTTD <= 15m` | `Contenção Automática <= 15m (900s)` | `MTTR Completo <= 2h`
- **Categoria:** `l10-quarantine` (`mitre_atlas_tactic="impact"`) / `safety-sidecar-availability` / `safety-sidecar-veto` (governança fail-closed `arkhe-jules-daemon` + Safety Sidecar em `quadratic-agi`)
- **1. Triagem:**
  1. Confirme qual métrica disparou (`arkhe_jules_daemon_l10_quarantine_active`, `arkhe_safety_sidecar_health_ready` ou `arkhe_safety_sidecar_decisions_total{decision=~"veto|error"}`) e identifique `instance`, `k8s_ns_name`, `k8s_pod_name` e `decision`.
  2. Verifique se a quarentena L10 foi acionada por violação de política/invariante, veto consecutivo do Safety Sidecar ou degradação de prontidão do sidecar.
  3. Caso `ArkheSocSafetySidecarVetoSpike` ocorra em conjunto com `ArkheSocL10QuarantineActive` ou `ArkheSocSafetySidecarUnhealthy`, promova imediatamente o incidente para **SEV-1**.
- **2. Contenção / Quarentena (Fail-Closed):**
  1. Confirme que o `arkhe-jules-daemon` permanece em modo *fail-closed* (nenhuma ação autônoma ou promoção de modelo executada enquanto `arkhe_jules_daemon_l10_quarantine_active == 1` ou `arkhe_safety_sidecar_health_ready == 0`).
  2. Não desabilite nem contorne o Safety Sidecar para restaurar disponibilidade; se necessário, isole o pod com NetworkPolicy *deny-all* ou acione `ir_quarantine_forensics.py --mode runtime` (`emergency.halt=true`).
- **3. Preservação de Recibos e Logs Forenses:**
  1. Preserve os logs completos do `arkhe-jules-daemon` e do Safety Sidecar (com timestamps UTC), recibos epistêmicos/AFiR recentes, decisões `veto`/`error` e estado da quarentena L10 antes de qualquer reinício de container.
  2. Gere o pacote forense com cadeia de custódia SHA-256 via `ops/multicloud/scripts/ir_quarantine_forensics.py` garantindo sanitização de segredos e validação via `--verify-bundle`. Para alertas sem coordenadas Kubernetes (`k8s_ns_name`/`k8s_pod_name`) identificados apenas por `instance` (`PB-IR-05` e `ArkheSocFalcoExporterDown`), a CLI aceita o escopo `AlertTargetScope.RUNTIME_INSTANCE` (`target_scope="runtime_instance"`) em `--mode dry-run` e `--mode runtime` (rejeitando `--mode kubernetes` em modo *fail-closed* quando não há identificação de pod).
- **4. Validação de Quarentena L10 e Reabilitação Controlada:**
  1. Identifique e corrija a causa raiz (política/entrada malformada, falha de dependência do sidecar ou tentativa de contorno).
  2. Restaure o Safety Sidecar a partir de artefato assinado e verifique `arkhe_safety_sidecar_health_ready == 1` estável antes de autorizar a saída da quarentena L10.
  3. A reabilitação do `arkhe-jules-daemon` (retorno de `arkhe_jules_daemon_l10_quarantine_active == 0`) exige aprovação explícita do Incident Commander e validação de que o portão fail-closed continua rejeitando entradas inválidas.
- **5. Pós-Incidente:**
  1. Registre MTTD, tempo de contenção automática e MTTR completo na revisão *blameless*.
  2. Adicione regressão correspondente na suíte de contenção/telemetria caso o gatilho decorra de falha de validação ou falso positivo.
- **Coleta Prometheus em Loopback CG-7 (`ops/prometheus/prometheus.yml`):**
  - `ops/prometheus/prometheus.yml` declara jobs de scrape dedicados em *loopback* para `arkhe-jules-daemon` (`127.0.0.1:9100`, métrica `arkhe_jules_daemon_l10_quarantine_active`) e `arkhe-jules-safety-sidecar` (`127.0.0.1:9101`, métricas `arkhe_safety_sidecar_health_ready` e `arkhe_safety_sidecar_decisions_total`), preservando o invariante de isolamento **CG-7** (`serve_loopback_metrics` em `quadratic-agi/arkhe-jules/crates/arkhe-jules-safety-sidecar/src/ipc.rs`, sem abertura de sockets externos).
  - Durante a triagem e contenção de incidentes baseados em `instance`, acione `ir_quarantine_forensics.py` em `--mode runtime` (com `--runtime-state-dir`) ou `--mode dry-run` e valide o pacote forense com `--verify-bundle`.

---

## ArkheSocAiCostHarvestingSpike

- **Severidade:** `SEV-2` (`warning` / `pager: oncall-soc` / `soc-webhook-warning`)
- **Metas:** `MTTD <= 15m` | `MTTR <= 2h`
- **Regra Prometheus:** `increase(arkhe_gateway_tenant_tokens_total[5m]) >= 100000`, `for: 1m`
- **Categoria:** `ai-cost-harvesting` (MITRE ATLAS: `Impact` / `AML.T0029` / Cost Harvesting; `mitre_atlas="AML.T0029"`, `mitre_atlas_tactic="impact"`)
- **1. Triagem:** Confirmar `tenant_id`, volume de tokens reservados vs liquidados (`H5 <-> FS` `in-flight`/`consumed`) e época dual (`policy_epoch` + `safety_plane_epoch`).
- **2. Contenção:** Validar escalonamento `L1 -> L2` (corte de `max_tokens` e HTTP 429) e, em abuso persistente, confirmar acionamento do caminho canônico `L4 -> RING 6 (R1–R9)`.
- **3. Coleta Forense:** Preservar trilha imutável `FS -> H5 + V1` e métricas `/metrics` do gateway.
- **4. Recuperação:** Após janela limpa e reconciliação validada (`R8` fresh + `R9` valid), executar downgrade explícito `L2 -> L1 -> L0`.

---

## ArkheSocAiDenialOfServiceSaturation

- **Severidade:** `SEV-1` (`critical` / `pager: oncall-soc` / `soc-webhook-critical`)
- **Metas:** `MTTD <= 5m` | `MTTR <= 30m`
- **Regra Prometheus:** `increase(arkhe_gateway_quota_rejections_total[5m]) >= 20`, `for: 1m`
- **Categoria:** `ai-dos-saturation` (MITRE ATLAS: `Impact` / `AML.T0029` / Denial of AI Service; `mitre_atlas="AML.T0029"`, `mitre_atlas_tactic="impact"`)
- **1. Triagem:** Identificar `tenant_id`, `reason` (`tenant_concurrency_limit_exceeded`, `tenant_async_job_limit_exceeded`, `tenant_token_budget_exceeded`) e `trace_level` (`L2`/`L4`/`L5`).
- **2. Contenção:** Confirmar semáforos por tenant ativos em SSE, WebSocket e `/v1/serving/jobs`, bloqueando abuso persistente via `L4 -> RING 6 (R1–R9)` e, sob `TW4/TW5 severe`, `FS -> R6 -> H5 + L5 + V1`.
- **3. Coleta Forense:** Preservar recibos `V1`, eventos `GOV2 -> {TW4, TW5}` e registros de jobs interrompidos.
- **4. Recuperação:** Reentrada obrigatória `R3/R4 -> G0` somente após `R8` (`fresh`) e `R9` (`valid`), com downgrade progressivo `L2 -> L1 -> L0`.

---

## ArkheSocRagChaffPoisoningSpike

- **Severidade:** `SEV-2` (`warning` / `pager: oncall-soc` / `soc-webhook-warning`)
- **Metas:** `MTTD <= 15m` | `MTTR <= 2h`
- **Regra Prometheus:** `increase(arkhe_rag_chaff_rejections_total[5m]) >= 10`, `for: 1m`
- **Categoria:** `rag-chaff-poisoning` (MITRE ATLAS: `Impact` / `AML.T0043` / Spamming AI System with Chaff Data & RAG Poisoning; `mitre_atlas="AML.T0043"`, `mitre_atlas_tactic="impact"`)
- **1. Triagem:** Inspecionar `tenant_id`, hashes de conteúdo duplicados/quase-duplicados e métricas de entropia/densidade rejeitadas pelo `TenantChaffGuard` em `arkhe-rag`.
- **2. Contenção:** Confirmar rejeição *fail-closed* dos lotes de spam sem mutação do índice `Bm25Index` e preservar âncora `FS -> H5 + V1`.
- **3. Coleta Forense:** Preservar digests BLAKE3 dos lotes bloqueados e logs de ingestão do tenant.
- **4. Recuperação:** Auditar origem da ingestão, rotacionar credenciais comprometidas do tenant e validar retomada limpa da janela de ingestão.

---

## ArkheSocIndicatorRemovalDetected

- **Playbook:** `PB-IR-06` — Remoção de Indicadores e Adulteração de Evidências (MITRE ATLAS: `Defense Evasion` / `Indicator Removal`)
- **Severidade:** `SEV-1` (`critical` / `pager: oncall-soc` / `soc-webhook-critical`)
- **Metas:** `MTTD <= 5m` | `Contenção Automática <= 5m (300s)` | `MTTR Completo <= 30m`
- **Regra Falco / Alerta:** `Arkhe Audit Log or Evidence Tampering` (`increase(falco_events_total{rule="Arkhe Audit Log or Evidence Tampering"}[5m]) >= 1`, `for: 0m`)
- **Categoria:** `defense_evasion` (`mitre_atlas_tactic="defense_evasion"`, `mitre_atlas_technique="indicator_removal"`)
- **1. Triagem:**
  1. Inspecione imediatamente o evento Falco para `k8s_ns_name`, `k8s_pod_name`, `container`, `file=%fd.name`, `syscall=%evt.type`, `proc=%proc.name` e `cmdline=%proc.cmdline`.
  2. Identifique quais ativos sensíveis de auditoria ou prova foram atingidos em `arkhe_audit_evidence_paths` (`/var/log/arkhe`, `*.wal`, `*-wal`, `*.sqlite-wal`, `witness*.db`, `/var/lib/arkhe/evidence`, `/var/lib/arkhe/v1`, `/var/lib/arkhe/h5`).
  3. Correlacione com alertas simultâneos de `ArkheSocFalcoShellInContainer`, `ArkheSocFalcoPrivilegeEscalation` ou `ArkheSocFalcoExporterDown`.
- **2. Contenção Imediata (TRACE `L4 -> L5` / Quarentena Fail-Closed):**
  1. Acione escalonamento imediato **TRACE `L4 -> L5`** em modo *fail-closed* (`emergency.halt=true` via `ops/multicloud/scripts/ir_quarantine_forensics.py --mode runtime`) e aplique isolamento total de rede ao pod (`NetworkPolicy` *deny-all* com `ingress: []` e `egress: []`, label `arkhe.io/quarantine=true` e desconexão dos endpoints de `Service` via `app.kubernetes.io/name-`).
  2. **Não execute `kubectl delete pod`** nem reinicie o container antes de concluir a preservação prioritária de snapshot e memória.
- **3. Coleta Forense (Preservação Prioritária de Snapshot/Memória e Integridade `V1`/`H5`):**
  1. Execute **preservação prioritária de snapshot do filesystem/volumes** (incluindo camada overlay, `/var/log/arkhe`, volumes SQLite/WAL e diretórios `V1`/`H5`) e **captura de memória/árvore de processos e sockets** do pod isolado antes de qualquer ação destrutiva.
  2. Execute **verificação de integridade `V1`/`H5`**, conferindo raízes de prova, recibos AFiR/WormGraph, checksums SHA-256/BLAKE3 e consistência do banco `witness*.db` e arquivos `*.wal`/`*.sqlite-wal` contra réplicas imutáveis remotas.
  3. Gere e valide o pacote forense com cadeia de custódia SHA-256 via `ops/multicloud/scripts/ir_quarantine_forensics.py --verify-bundle`.
- **4. Erradicação / Rotação:**
  1. Somente após confirmar preservação integral de snapshot/memória e auditoria `V1`/`H5`, encerre o pod comprometido e recrie o workload exclusivamente a partir de imagem assinada com digest imutável verificado.
  2. Rotacione tokens de ServiceAccount, chaves de assinatura e credenciais expostas ao workload; restaure bancos `witness*.db` e evidências `V1`/`H5` apenas a partir de backups íntegros verificados.
- **5. Pós-Incidente:**
  1. Conduza revisão *blameless* em até 48h úteis, documentando a janela de exposição de evidências e eventuais lacunas de trilha de auditoria.
  2. Reforce montagens *append-only* / envio contínuo remoto de logs e valide a cadeia completa com `python3 ops/multicloud/scripts/check_cloud_security_soc.py`.

---

## ArkheSocAiEgressDlpExfiltrationDetected

- **Playbook:** `PB-IR-07` — Exfiltração de IA via Egress DLP e Violação de Isolamento RAG (extensão operacional de `PB-IR-04` / MITRE ATLAS: `Exfiltration` / `AML.T0024` / `TW4/TW5 -> L5`)
- **Severidade:** `SEV-1` (`critical` / `pager: oncall-soc` / `soc-webhook-critical`)
- **Metas:** `MTTD <= 5m` | `Contenção Automática <= 5m (300s)` | `MTTR Completo <= 30m`
- **Regra Prometheus:** `increase(arkhe_serving_egress_dlp_blocks_total[5m]) >= 1`, `for: 0m`
- **Categoria:** `ai-exfiltration` (`mitre_atlas="AML.T0024"`, `mitre_atlas_tactic="exfiltration"`)
- **1. Triagem:**
  1. Confirme os labels de baixa cardinalidade `reason` (`canary_token_detected`, `credential_detected`, `markdown_exfil_url`, `receipt_chain_invalid`, `dual_epoch_mismatch`) e `tripwire` (`TW4`/`TW5`) em `/metrics` do `arkhe-serving-gateway` (sem exposição de PII/segredos literais nos labels).
  2. Correlacione o `v1_evidence_id` e o `h5_anchor_digest` nos logs estruturados do gateway com sessões ativas, `policy_epoch` e `safety_plane_epoch`.
  3. Verifique correlação simultânea com `ArkheSocRagSecurityCollectionSpike`, `ArkheSocFalcoUnexpectedEgress` ou `ArkheSocFalcoSensitiveSecretRead`.
- **2. Contenção Imediata (TRACE `L2/L3 -> L5` / Quarentena Fail-Closed):**
  1. Valide o bloqueio *fail-closed* imediato no stream SSE (`HTTP 403` / evento `error` com zero vazamento do payload) e o escalonamento `TW4/TW5 -> L5` (`FS -> R6 -> H5 + L5 + V1`).
  2. Acione contenção TRACE progressiva **L2** (throttling / redução de `max_tokens`), **L3** (revogação de credenciais e sessões do agente/cliente) e **L5** (`emergency.halt=true` via `ops/multicloud/scripts/ir_quarantine_forensics.py --mode runtime` e isolamento `NetworkPolicy` *deny-all* com label `arkhe.io/quarantine=true` quando aplicável).
  3. **Não execute `kubectl delete pod`** antes de concluir a coleta forense sanitizada.
- **3. Coleta Forense (Trilha Imutável `FS -> R6 -> H5 + L5 + V1`):**
  1. Preserve o log de evidências `V1` (`v1_evidence_log`), o estado transacional `H5 <-> FS` (`in_flight` / `consumed`), métricas `/metrics` e logs redigidos (sem segredos/canários literais).
  2. Gere e valide o pacote forense com cadeia de custódia SHA-256 via `ops/multicloud/scripts/ir_quarantine_forensics.py --verify-bundle`.
- **4. Erradicação / Rotação:**
  1. Rotacione imediatamente quaisquer credenciais, tokens canário disparados e chaves de sessão potencialmente alvo de exfiltração.
  2. Revise a allowlist `GOV1` (`gov1_allowed_markdown_hosts`) e políticas DLP antes de autorizar reentrada controlada (`R8` fresh + `R9` valid) — L5 é estado absorvente (Ring 3/6 v5): downgrade controlado aplica-se exclusivamente a L2 -> L1 -> L0; a saída de L5 exige auditoria forense V1/H5 e reentrada/reprovisionamento completo via Ring 6 (R1–R9).
- **5. Pós-Incidente:**
  1. Conduza revisão *blameless* em até 48h úteis, incorpore novos padrões de evasão/canários à suíte `test_serving_gateway.py` e valide a cadeia SOC com `python3 ops/multicloud/scripts/check_cloud_security_soc.py`.

---

## ArkheSocRagSecurityCollectionSpike

- **Playbook:** `PB-IR-07` — Violação de Isolamento Row-Level e Coleta Indevida no RAG (extensão operacional de `PB-IR-04` / MITRE ATLAS: `Collection` / `AML.T0037`)
- **Severidade:** `SEV-2` (`warning` / `pager: oncall-soc` / `soc-webhook-warning`)
- **Metas:** `MTTD <= 15m` | `Contenção Automática <= 15m (900s)` | `MTTR Completo <= 2h`
- **Regra Prometheus:** `increase(arkhe_rag_security_rejections_total[5m]) >= 10`, `for: 1m`
- **Categoria:** `rag-collection-violation` (`mitre_atlas="AML.T0037"`, `mitre_atlas_tactic="collection"`)
- **1. Triagem:**
  1. Confirme o incremento de `arkhe_rag_security_rejections_total` em `GET /metrics` do `arkhe-ask` (sem vazamento de `tenant_id`, tokens ou consultas nos labels Prometheus).
  2. Audite nos logs internos autorizados a distribuição dos motivos de descarte *fail-closed* de `filter_authorized_chunks` (cross-tenant, `clearance_level` insuficiente, ACL de papel, expiração TTL ou tombstone LGPD).
  3. Caso o pico de `Collection` ocorra em conjunto com `ArkheSocAiEgressDlpExfiltrationDetected`, promova imediatamente o incidente para **SEV-1** (`TRACE L5`).
- **2. Contenção (TRACE `L2/L3`, escalonamento para `L5` em abuso persistente):**
  1. Confirme que todos os chunks não autorizados foram descartados *fail-closed* antes da geração/citação e aplique contenção TRACE **L2** (throttling de consultas) e **L3** (revogação de sessões/credenciais do chamador anômalo).
  2. Em tentativa persistente de sondagem cross-tenant ou evasão de ACL, escale para **L5** (`emergency.halt=true` via `ir_quarantine_forensics.py --mode runtime`).
- **3. Coleta Forense:**
  1. Preserve contadores `/metrics`, logs de auditoria do `arkhe-ask`/`arkhe-rag` e trilha imutável `FS -> H5 + V1`, gerando bundle verificado via `ir_quarantine_forensics.py --verify-bundle`.
- **4. Erradicação / Recuperação:**
  1. Corrija papéis/claims mal configurados ou revogue credenciais comprometidas, confirme integridade dos filtros row-level e execute downgrade explícito `L3 -> L2 -> L1 -> L0`.
- **5. Pós-Incidente:**
  1. Registre MTTD/MTTR na revisão *blameless* e valide regressões em `apps/arkhe-ask/tests/telemetry.rs` e `cognition/arkhe-rag/tests/adversarial.rs`.

---

## ArkheSocFalcoDiscoveryDetected

- **Severidade:** `SEV-2` (`warning` / `pager: oncall-soc` / `soc-webhook-warning`)
- **Metas:** `MTTD <= 15m` | `Contenção Automática <= 15m (900s)` | `MTTR Completo <= 2h`
- **Regra Falco / Alerta:** `Arkhe Cloud Metadata or K8s Discovery` (`increase(falco_events_total{rule="Arkhe Cloud Metadata or K8s Discovery"}[5m]) >= 1`, `for: 0m`)
- **Categoria:** `discovery` (MITRE ATLAS: `Discovery` — IMDS `169.254.169.254` / `fd00:ec2::254`, API Kubernetes e enumeração de endpoints de modelos)
- **1. Triagem:**
  1. Inspecione o evento Falco para `k8s_ns_name`, `k8s_pod_name`, `container`, `connection=%fd.name`, `proc=%proc.name` e `cmdline=%proc.cmdline`.
  2. Identifique se houve tentativa de acesso ao serviço de metadados de instância (`169.254.169.254` / `fd00:ec2::254`, `/latest/meta-data`, `/metadata/instance`) ou enumeração não autorizada da API Kubernetes (`6443`, `/api/v1/namespaces`) e endpoints de modelos (`/v1/models`).
  3. Se houver correlação com leitura de segredos (`ArkheSocFalcoSensitiveSecretRead`), shell em container (`ArkheSocFalcoShellInContainer`) ou remoção de indicadores (`ArkheSocIndicatorRemovalDetected`), promova imediatamente para **SEV-1**.
- **2. Contenção / Quarentena:**
  1. Confirme que a `NetworkPolicy` *default-deny* e o bloqueio de IMDSv1 (`http_put_response_hop_limit=1` / IMDSv2 obrigatório) impediram a obtenção de credenciais temporárias de nuvem.
  2. Se a origem for não autorizada ou persistente, aplique quarentena ao pod via `ops/multicloud/scripts/ir_quarantine_forensics.py` (`arkhe.io/quarantine=true`, `NetworkPolicy` `ingress: []`/`egress: []` e remoção de `app.kubernetes.io/name-`) sem destruir o pod antes da coleta forense.
- **3. Coleta Forense:**
  1. Preserve eventos Falco, logs de auditoria da API Kubernetes (`kubectl-audit` / CloudTrail / AKS Audit), VPC/NSG Flow Logs e snapshot de processos/sockets do pod.
  2. Gere e valide o pacote forense com cadeia de custódia SHA-256 via `ops/multicloud/scripts/ir_quarantine_forensics.py --verify-bundle`.
- **4. Erradicação / Rotação:**
  1. Caso haja qualquer indício de resposta bem-sucedida do IMDS ou da API Kubernetes, revogue e rotacione imediatamente credenciais IAM/IRSA/Workload Identity e tokens de ServiceAccount associados ao pod/nó.
  2. Restaure o workload a partir de imagem assinada verificada com `automountServiceAccountToken: false` quando o acesso à API Kubernetes não for requerido.
- **5. Pós-Incidente:**
  1. Endureça regras de egress da `NetworkPolicy` bloqueando explicitamente `169.254.169.254/32` e `fd00:ec2::254/128`, revise RBAC do ServiceAccount e valide conformidade com `python3 ops/multicloud/scripts/check_cloud_security_soc.py`.

---

## PB-IR-08: Notificação Regulatória de Incidentes Graves (G-06)

- **Escopo Regulatório e Epistêmico:** Procedimento operacional canônico (fonte única) para o controle **G-06** / **EU AI Act Art. 55(1)(c)** e espelhamento **NIST AI RMF `MANAGE 4`** (rastreamento, documentação e notificação sem demora injustificada de incidentes graves e medidas corretivas ao EU AI Office, autoridades nacionais competentes, ANPD/Controlador quando houver dados pessoais sob LGPD e implantadores *downstream*). Este runbook constitui evidência técnica de engenharia (`legal_certification_claimed = false`) e não substitui parecer jurídico formal (`docs/AI-SECURITY-CONTROLS.md`).
- **Severidade Aplicável:** `SEV-1` (obrigatório) e `SEV-2` escalado quando houver indício de impacto sistêmico, comprometimento de integridade ou violação de direitos fundamentais.
- **Critérios Objetivos de Disparo (Incidente Grave):**
  1. Acionamento de contenção **SEV-1 / TRACE L4–L5** (`ArkheSocL10QuarantineActive`, `ArkheSocSafetySidecarUnhealthy` ou `emergency.halt=true`) com impacto operacional relevante ou suspeita de contorno de governança (`ActionGate`/`SafetyPlane`).
  2. Exfiltração confirmada ou bloqueada de credenciais/dados sensíveis via egress DLP (`PB-IR-07` / `ArkheSocAiEgressDlpExfiltrationDetected`) ou vazamento cross-tenant no RAG.
  3. Remoção ou adulteração de logs de auditoria e evidências criptográficas `V1`/`H5` (`PB-IR-06` / `ArkheSocIndicatorRemovalDetected`) ou comprometimento de integridade/assinatura de artefatos de modelo em produção.
  4. Qualquer evento com dano grave à saúde, segurança, direitos fundamentais ou interrupção crítica de infraestrutura atribuível a falha do modelo GPAI ou de seus controles *fail-closed*.
- **Prazos de Notificação (SLA):**
  - **Contenção Automática Fail-Closed:** `<= 5m` (`300s`, conforme matriz SEV-1).
  - **Escalação Interna ao Jurídico/DPO e Incident Commander:** `<= 1h` após confirmação da classificação SEV-1/incidente grave.
  - **Notificação Inicial ao EU AI Office / Autoridade Competente:** `<= 24h` (`notification_sla_hours = 24`) sem demora injustificada, contendo resumo factual, escopo técnico, digests afetados e medidas de contenção já aplicadas (e notificação à ANPD/Controlador quando envolver dados pessoais sob LGPD).
  - **Notificação aos Implantadores *Downstream*:** `<= 24h` via GitHub Security Advisory e canal contratual registrado em `docs/compliance/eu-ai-act-gpai-package.json`, informando artefatos/digests revogados, limitações temporárias e instruções de mitigação.
  - **Relatório Técnico Complementar e Pós-Incidente:** em até `48h` úteis (revisão *blameless* e envio de atualização forense consolidada ao regulador e partes afetadas).
- **Responsabilidades de Escalação Humana:**
  1. **Incident Commander (IC):** Declara incidente grave, coordena ponte de crise, aprova a nota técnica sanitizada (sem segredos ou PII) e acompanha o cumprimento do SLA de `24h`.
  2. **SOC Analyst (`oncall-soc`):** Executa triagem (`MTTD <= 5m`), preserva evidências `V1`/`H5` e gera o pacote forense com cadeia de custódia SHA-256 via `ops/multicloud/scripts/ir_quarantine_forensics.py --verify-bundle`.
  3. **SRE / Platform On-Call (`oncall-sre`):** Mantém o isolamento *fail-closed* (`NetworkPolicy` *deny-all*, quarentena L10, revogação de credenciais e digests) e conduz a reconstrução a partir de artefatos assinados — preservando L5 como estado absorvente (saída apenas mediante auditoria forense e reprovisionamento completo via Ring 6).
  4. **Jurídico / DPO:** Avalia o enquadramento regulatório (EU AI Act Art. 55(1)(c)/Art. 73 e LGPD quando aplicável) e protocola a notificação formal junto ao EU AI Office, autoridades nacionais competentes e ANPD quando aplicável.
- **Roteiro de Ensaio Verificável (*Tabletop Drill*):**
  1. **Validação de contrato e integridade de evidências:** execute `python3 scripts/check_eu_ai_act_gpai.py --check --json` e `python3 scripts/check_nist_ai_rmf_matrix.py` confirmando `status == "PASS"` e integridade dos blocos `provider_deployer_boundary`, `downstream_information_package`, `serious_incident_notification` e paridade NIST `MANAGE 4`.
  2. **Simulação de contenção e cadeia forense:** execute `python3 ops/multicloud/scripts/ir_quarantine_forensics.py --mode dry-run` (e valide a suíte automatizada `ops/multicloud/tests/test_ir_tabletop_chaos.py`) confirmando geração do pacote forense SHA-256 sanitizado e tempos abaixo do teto `PLAYBOOK_CONTAINMENT_CEILING_SECONDS`.
  3. **Ensaio de recuperação determinística:** execute `python3 scripts/security_recovery_drill.py` confirmando backup/restore íntegro e verificação criptográfica.
  4. **Simulação de notificação regulatória e *downstream*:** registre em ata *tabletop* o preenchimento do template de notificação inicial (`incident_id`, timestamp UTC de detecção, critérios disparados, digest afetado, ações de contenção e horários simulados de envio ao EU AI Office e aos implantadores *downstream* dentro da janela de `24h`).
