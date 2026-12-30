# ARKHE-WINDOWS11-INTEGRATION-CONTRACT-v0.2 — ADJUDICAÇÃO

| Campo | Valor |
| --- | --- |
| Protocolo | ARKHE-WINDOWS11-INTEGRATION-CONTRACT-v0.2 (baseline técnico v0.2, Windows 11 nativo + WSL2) |
| Trace de submissão | `950ebeb3` (gateway: `950ebeb3-bd27-4615-a8c5-cc99f844c5ab`) |
| Sequência na cadeia | Protocolo nº 10 do catálogo |
| Relação | Primeiro protocolo da cadeia no domínio Windows. Materializa o nível `execute` como execução controlada: escada E0–E3 com **E2 BLOCKED** e **E3 NOT SUPPORTED**. Espelha no domínio Windows a linhagem Android (OTA Patch nº 7 → AIDL nº 8 → Binder nº 9) e responde à diretriz de execução controlada herdada do contrato WSS (nº 3) e do AGI.go (nº 6). |
| Adjudicação | 2026-12-30, executor: agente Arkhe (interpretação e verificação de especificação) |
| Veredito-síntese | `REGISTERED` · `INTERPRETATION_ACCEPTED` · **motor de decisão de referência executado: 52/52 checagens PASS** (10 estáticas + 18 WIN + 8 WSL + 8 GOV + 8 propriedades estruturais) · lacunas **WIN-G1..G6** registradas · decisões **D-W1..D-W3 mantidas PENDING_OPERATOR_DECISION** · `IMPLEMENTATION=NOT_AUTHORIZED` confirmado |

Princípio aplicado (AGI.go): o agente não transforma proposta em autorização. O próprio artefato já se auto-carimba `SPECIFIED_DRAFT` / `IMPLEMENTATION=NOT_AUTHORIZED` / `PRIVILEGED_EXECUTION=BLOCKED` / `FREEZE=NOT_AUTHORIZED`; esta adjudicação **confirma esses carimbos e não eleva nenhum**. A declaração de encerramento do documento permanece íntegra: não há código gerado, patch instalado, serviço criado ou teste executado em ambiente Windows.

---

## 1. Interpretação (o que o contrato estabelece)

1. **Dois domínios de execução, uma autoridade comum.** Windows nativo (Service SID, tokens, Named Pipes, ACLs, Job Objects, TPM) e WSL2 (UID/GID Unix, namespaces, cgroups) permanecem domínios de identidade distintos, federados pelo plano de governança. A regra central é declarada e correta: *não há equivalência presumida entre UID Linux, SID Windows, PID e `ArkhePrincipal`* — a identidade é resolvida em cada domínio e vinculada por relação explícita (WIN-I14/I15).
2. **A escada E0–E3 é a resposta normativa ao nível `execute`.** E0 observação; E1 execução restrita allowlisted com SPT-Txn válido; E2 efeitos privilegiados **bloqueados** no baseline; **E3 não existe** ("Um token válido não transforma um pedido de shell em uma operação autorizada"). Isto fecha a ambiguidade do nível `execute` da mesma forma que o contrato WSS (nº 3) a abriu.
3. **Sete invariantes novos** (WIN-I11 Execution Allowlist, I12 Argument Integrity, I13 Resource Bound, I14 Host/Guest Separation, I15 No Implicit Host Authority, I16 Effect Receipt, I17 Recovery Independence) completam WIN-I01..I10 sem contradizê-los.
4. **Honestidade epistêmica declarada.** A identidade WSL é classificada `GUEST_ASSERTED` salvo evidência adicional; o modo de rede espelhada é opção de conectividade, não garantia de identidade; `.wslconfig` é limite do ambiente, não prova de contenção por tarefa; Measured Boot não comprova integridade contínua de processos; a API Windows Baseline Protection (preview, audit-only) é explicitamente recusada como autoridade de atestação.
5. **Epistêmica de finalidade preservada.** O ciclo de vida separa `EXECUTION_UNCONFIRMED` e `RECEIPT_PENDING` de `EXECUTION_FAILED`; declara a janela inevitável entre efeito real e persistência do receipt; exige **intenção durável antes da execução** e reconciliação de resultados desconhecidos — coerente com ACKNOWLEDGED ≠ finality e timeout → UNCONFIRMED ≠ FAILED (UCF v0.3 / OTA-012).
6. **Superfície de execução estruturada, nunca textual.** `ExecutionRequest` tipado, `executable_ref` resolvido por catálogo confiável, argument_digest vinculando autorização aos argumentos concretos, receipt com digests (stdout/stderr nunca registrados integralmente — podem conter segredos).

## 2. Verificação mecânica ao nível-especificação (executada nesta adjudicação)

Foi construído um **motor de decisão de referência** (`validate_windows11_execution_contract.py`) implementando as regras 1–9 do SPT-Txn Windows (Seção 3.2), a regra de autoridade cruzada host/guest (Seção 5.4), a escada de autoridade (Seção 9), a ordem do ciclo de vida com contenção-antes-da-execução (Seção 4.2/6) e as oito regras de recuperação — e os 34 testes especificados foram **simulados** contra ele, mais 10 checagens estáticas do artefato e 8 propriedades estruturais:

```
C001..C010 (consistência estática): 10/10 PASS
  10 planos · 16 módulos · 17 invariantes · 25 ameaças · 34 testes
  24 estados (13 avanço + 11 falha) · SPT-Txn 19 campos ·
  ExecutionRequest 13 / ExecutionReceipt 16 campos ·
  evidência somente-digests · terminais = COMPLETED + 11 falha
WIN-T001..T018 (simulação nível-especificação): 18/18 PASS
  001 SID declarado ≠ token real → rejeitar        010 digest divergente → não executar
  002 sem captura de identidade → INDETERMINATE     011 assinatura inválida → não executar
  003 audience divergente → negado                  012 injection tratado como DADO (argv)
  004 PID reutilizado → identidades distintas       013 nenhuma elevação além do token
  005 token expirado → rejeitar                     014 Job não criado → não executar
  006 impersonation sem revert → violação           015 escape de limites → escopo contido
  007 SecurityDelegation → rejeitado                016 timeout → escopo autorizado encerrado
  008 privilégio excessivo → conformidade falha     017 filho fora do Job → contido/rejeitado
  009 fora da allowlist → não executar              018 cancelamento → terminal com receipt
WSL-T001..T008: 8/8 PASS
  001 UID falsificado → rejeitar        005 efeito Windows de origem WSL: sem capability
  002 distro não registrada → rejeitar      → negado; com capability Windows independente
  003 executável não autorizado → rejeitar  → concede apenas op allowlisted (Seção 5.4)
  004 acesso ao host → sem autoridade   006 bridge indisponível → INDETERMINATE
  007 distro reiniciada → EXECUTION_UNCONFIRMED ≠ FAILED + reconciliação
  008 cgroups ausentes → contenção não alegada, execução protegida recusada
GOV-T001..T008: 8/8 PASS
  001 revogado em sessão ativa → negado   005 argument_digest divergente → rejeitar
  002 replay → rejeitar                   006 Ledger indisponível antes da intenção
  003 profundidade de delegação → rejeitar    durável → NÃO executar
  004 capability de outro domínio → rejeitar  007 Ledger indisponível após efeito →
  RECEIPT_PENDING + reconciliação, nunca COMPLETED
                                          008 receipt adulterado → verificação falha
Propriedades estruturais: 8/8 PASS
  P1 INDETERMINATE nunca executa (WIN-I08)   P5 E2 BLOCKED / E3 NOT SUPPORTED
  P2 contenção ANTES de EXECUTION_STARTED    P6 função de decisão total (3 resultados)
  P3 falha de identidade/capability/         P7 intenção durável antes do efeito
     revogação → nenhum processo             P8 receipt contém apenas digests (WIN-I16)
  P4 declaração WSL nunca concede autoridade Windows (WIN-I14/I15)
Veredito: 52/52 ALL CHECKS PASSED
```

**Limites honestos:** Named Pipes, Job Objects, tokens, impersonation, TPM Quotes e cgroups são **booleanos de simulação** — nenhuma API nativa é chamada, nenhuma criptografia real é usada, nada roda em Windows ou WSL2. O motor demonstra que a semântica especificada é **autoconsistente, total e testável**, e que os 34 casos produzem exatamente os resultados exigidos pela Seção 7. Nenhum carimbo de execução em ambiente real é emitido: `TEST_PLAN=SPECIFIED_NOT_EXECUTED` e `HOMOLOGATION=NOT_ESTABLISHED` **permanecem**.

## 3. Coerência cruzada com os protocolos anteriores

| Contrato v0.2 | Linhagem na cadeia |
| --- | --- |
| WIN-I05 Identity Is Not Authority | AGI-GO-I01 → A-I05 (OTA) → AIDL-I05 → ID-I02 (Binder) → agora separação identidade↔autoridade no domínio Windows |
| WIN-I08 Fail Closed + regra 9 (revogação indisponível → INDETERMINATE) | ID-I07 / AND-NT-014: indeterminação nunca autoriza; mesma função de decisão da Seção 2.4 do protocolo nº 9 |
| `EXECUTION_UNCONFIRMED` / `RECEIPT_PENDING` ≠ `EXECUTION_FAILED` | OTA-012 e G-A1 (timeout ≠ falha confirmada); BOOT_SUCCESSFUL não-terminal — mesma disciplina epistêmica |
| Intent record → observation → receipt → reconciliation | Contrato E-effect-receipt (fechamento UCF v0.3) e BinderAuditRecord — evidência ≠ finalidade |
| `idempotency_key` + deduplicação de nonce | Idempotência UCF (chave de domínio com prefixo de comprimento) e replay protection do nº 9 |
| `argument_digest` | Vínculo sujeito/audience/operação/args do SPT-Txn Binder — agora com digest por domínio de execução |
| WIN-I14/I15 (fronteira host/guest) | Gateway do nº 9 não é o principal; OTA cross-domain — declaração de guest jamais vira autoridade de host |
| E1 allowlist + catálogo | Allowlist de operações do OTA; catálogo E1 pendente espelha D1 do protocolo nº 7 |
| WIN-I17 Recovery Independence | WIN-I01/I10 e a regra OTA de não bloquear boot/recuperação nativa |

A cadeia agora cobre **três superfícies de execução nativas** (update_engine/Android, runtime Binder/Android, Windows 11 + WSL2) sob uma única gramática de governança — convergência estrutural confirmada em um novo domínio.

## 4. Lacunas WIN-G1..G6 (texto normativo proposto para a v0.3)

**WIN-G1 — Autoridade de revogação do domínio Windows.** A regra 9 define o efeito da indisponibilidade (INDETERMINATE), mas não define **quem é a autoridade revogadora** no domínio Windows (equivalente ao B05 do protocolo nº 9): fonte autoritativa, orçamento síncrono por chamada protegida, cache de negação (negativo cacheável; positivo jamais). Proposta: espelhar ID-G1/G2 — uma consulta autoritativa por decisão protegida, negação cacheável, INDETERMINATE repetido nunca justifica enfraquecer o fail-closed.

**WIN-G2 — Catálogo E1.** O §12.3 declara o bloqueio, mas a v0.3 precisa definir: lista fechada de `operation_id`+`operation_version` (evitar "tudo protegido" ou "nada protegido"), limites concretos de CPU/memória/tempo/processos/saída por operação, critério de reversibilidade e processo de homologação de nova operação (audit → enforcement).

**WIN-G3 — Security Descriptor do Named Pipe.** A Seção 4.1 exige "Security Descriptor explícito" sem especificá-lo: SDDL/DACL concreto por pipe, contagem de instâncias, rejeição de conexão remota, e o nível de impersonation **por operação** (`SecurityIdentification` para identificar; `SecurityImpersonation` apenas quando a operação exige agir em nome do cliente; `SecurityDelegation` proibido — já decidido).

**WIN-G4 — Caminho de elevação de `GUEST_ASSERTED`.** A classificação é honesta, mas a v0.3 deve escolher: (a) que evidência adicional elevaria a identidade WSL a `VERIFIED_IN_SCOPE` (atestação de guest, binding de sessão WSL→instância, evidência de kernel guest) ou (b) declarar permanentemente não-elevável. Sem essa definição, auditorias não sabem se `GUEST_ASSERTED` é estado transitório ou terminal.

**WIN-G5 — Esquema do IntentRecord e procedimento de reconciliação.** A Seção 6 exige intenção durável antes do efeito, mas não especifica o registro: campos, digest encadeado ao receipt, deduplicação por `idempotency_key`, janela de reconciliação e transição `RECEIPT_PENDING` → `RECOVERY_REQUIRED` vs `QUARANTINED`. Proposta: IntentRecord contendo apenas referências e digests (mesma disciplina da Seção 3.3), reconciliado por comparação intent↔receipt↔observação.

**WIN-G6 — Schemas dos perfis.** `resource_profile_ref`, `environment_profile_ref`, `working_directory_ref` e o mapeamento para Job Objects (CPU rate, memory, process count, IO) e cgroups v2 (unidades, hierarquia, verificação de efetividade) não estão definidos; WIN-I13 (Resource Bound) não é verificável sem eles. O contrato já declara corretamente que `.wslconfig` não é prova de contenção por tarefa — o schema deve exigir verificação de limites **efetivos** no guest.

## 5. Decisões pendentes do operador (registradas, não resolvidas pelo agente)

| ID | Decisão (§12 do contrato) | Estado |
| --- | --- | --- |
| D-W1 | Edição e build do Windows: APIs, políticas e mecanismos de segurança efetivamente disponíveis | `PENDING_OPERATOR_DECISION` |
| D-W2 | Identidade e transporte WSL: autenticação do guest sem confundir declaração de UID com identidade verificada | `PENDING_OPERATOR_DECISION` |
| D-W3 | Catálogo E1: operações concretas permitidas e limites aplicados (vinculado a WIN-G2) | `PENDING_OPERATOR_DECISION` |

Conforme a meta-regra AGI.go, nenhuma destas pode ser fechada por escolha do agente. A recomendação do próprio documento é registrada e endossada como ordem de trabalho: **fechar o contrato host/guest e a matriz de autorização antes do executor**; homologar identidade e contenção em modo de teste; só então liberar E1 para um catálogo pequeno de operações reversíveis.

## 6. Veredito e carimbos

| Carimbo | Estado |
| --- | --- |
| `REGISTERED` / `INTERPRETATION_ACCEPTED` | **CONFIRMADOS** |
| `WIN_SPEC_ENGINE` | **52/52 SPEC_SIM_PASS** (novo carimbo desta adjudicação; semântica autoconsistente e total) |
| `CONTRACT_STATUS=SPECIFIED_DRAFT` | **MANTIDO** (auto-carimbo do artefato) |
| Escada de autoridade | `E0 OBSERVATION` · `E1 SPECIFIED (allowlisted, restricted)` · `E2 BLOCKED` · `E3 NOT SUPPORTED` — **MANTIDOS** |
| `TEST_PLAN` | `SPECIFIED_NOT_EXECUTED` — **MANTIDO** (nenhum teste em ambiente Windows/WSL real) |
| `IMPLEMENTATION=NOT_AUTHORIZED` / `WINDOWS_DRIVER=NOT_AUTHORIZED` / `KERNEL_MODIFICATION=NOT_AUTHORIZED` / `PRIVILEGED_EXECUTION=BLOCKED` / `HOMOLOGATION=NOT_ESTABLISHED` / `FREEZE=NOT_AUTHORIZED` | **MANTIDOS** |
| `D-W1..D-W3` | `PENDING_OPERATOR_DECISION` |
| Lacunas | `WIN-G1..G6` registradas (texto normativo proposto na Seção 4) |

**Próximos artefatos recomendados (nenhum autorizado sem decisão do operador):** autoridade de revogação do domínio Windows (WIN-G1, família B05 do nº 9); catálogo E1 mínimo reversível (D-W3/WIN-G2); perfil criptográfico unificado do SPT-Txn (fecha B01 do nº 9 e a assinatura do token Windows — mesma família de contrato); esquema de reconciliação IntentRecord↔Receipt (WIN-G5). O contrato define o comportamento exigido — e, como o próprio baseline declara, **nada foi executado, instalado ou homologado em Windows**.
