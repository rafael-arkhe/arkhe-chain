---
reversibility: reversible
confidence_p: 0.85
premortem_failure_modes:
  - "Deriva silenciosa de escopo em que PRs futuros adicionam permissão nativeMessaging ou promovem CTRL-EXT-LIMIT-01..06 no Trust Monitor UI sem fechar os Gates G0–G5; mitigado por scope_freeze.mjs e pelo guarda de CI em architecture-registry.toml."
  - "Atraso prolongado na conclusão da Onda 2 (integrador) e E2E Playwright (G0–G5), postergando indefinidamente os controles de SO/HSM/egress (G6–G13); mitigado pelo gatilho temporal explícito de revisão e critérios objetivos de desbloqueio."
  - "Interpretação equivocada por auditores ou usuários de que a extensão extension-only oferece isolamento de SO ou custódia em HSM; mitigado mantendo CTRL-EXT-LIMIT-01..06 permanentemente em NOT_ENFORCEABLE_IN_SCOPE (EXTERNAL_DEPENDENCY) no Trust Monitor UI."
second_order_effects:
  - "Concentra 100% da capacidade de engenharia no fechamento verificável de Onda 1, Onda 2 (integrador), CI fail-closed e E2E Playwright (G0–G5), reduzindo retrabalho entre superfícies WebExtensions e nativa de SO."
  - "Adia a entrega do Arkhe Browser Desktop e dos controles de nível de SO/HSM/egress (G6–G13), exigindo que ambientes com requisitos de custódia em hardware ou isolamento de kernel utilizem controles externos de endpoint até pós-G5."
steelman_alternative: "Construir o Native OS Companion e o casco Arkhe Browser Desktop em paralelo à Onda 1 permitiria entregar isolamento de processo, custódia em HSM/TPM e bloqueio de egress fora do navegador (Gates G6–G13) mais cedo; essa alternativa venceria caso já existisse uma base extension-only 100% fechada com integrador Onda 2 e E2E Playwright estáveis, ou caso um cliente corporativo homologado bloqueasse adoção sem G6–G13 imediatos."
revisit_trigger: "Conclusão criptograficamente verificada de todos os pré-requisitos G0–G5 (Onda 1, Onda 2 integrador, CI fail-closed verde e E2E Playwright G0–G5 com hashes SHA-256 runtime) ou revisão obrigatória em 2027-03-31."
---

# ADR-032 — Congelamento de Escopo em Arkhe Browser Extension (`extension-only`) e Diferimento do Companion/Desktop para Pós-G5

Status: Aceito
Data: 2026-12-29
Escopo: GLOBAL
strategic_scope: institutional
Reversibilidade: 2-way

## Contexto

O desenvolvimento do **Arkhe AGI Browser** sob o contrato normativo `ARKHE-AGI-BROWSER-SECURITY-CONTRACT-v0.1` (`CTRL-BASE-001` e `CTRL-I08`) está estruturado em ondas incrementais sobre a base **WebExtensions MV3** (`browser/arkhe-agi-browser/`), cobrindo os Gates **G0–G5** (núcleo *Trust Layer*, manifestos MV3/Firefox, *Trust Monitor UI*, integrador de Onda 2, CI *fail-closed* e E2E Playwright em navegador real).

Por restrição arquitetural da própria plataforma WebExtensions, seis categorias de controle de segurança (**`CTRL-EXT-LIMIT-01..06`**) não podem ser impostas por uma extensão pura:

1. `CTRL-EXT-LIMIT-01`: isolamento de processo no sistema operacional (SO) — Gates diferidos `G6–G7`.
2. `CTRL-EXT-LIMIT-02`: custódia criptográfica em hardware / HSM — Gates diferidos `G8–G9`.
3. `CTRL-EXT-LIMIT-03`: bloqueio de egress de rede fora do navegador — Gate diferido `G10`.
4. `CTRL-EXT-LIMIT-04`: imposição de política gerenciada corporativa — Gate diferido `G11`.
5. `CTRL-EXT-LIMIT-05`: proteção de persistência em nível de SO / kernel — Gate diferido `G12`.
6. `CTRL-EXT-LIMIT-06`: prevenção de exfiltração por aplicativos externos — Gate diferido `G13`.

Abrir simultaneamente uma nova superfície nativa de sistema operacional (**Native OS Companion** via `nativeMessaging` e **Arkhe Browser Desktop**) antes de concluir e verificar 100% da base *extension-only* fragmentaria o esforço de engenharia, ampliaria a superfície de ataque (IPC nativo, instaladores de SO, privilégios locais) e criaria risco de *security theater* caso controles dependentes de SO fossem tratados como parcialmente ativos antes da conclusão dos Gates G0–G5.

## Contexto Geopolítico, Histórico e de Sistemas de Poder

1. **Exposição geopolítica e conflito de leis:** extensões WebExtensions MV3 distribuídas em lojas controladas por fornecedores de navegadores (Chrome Web Store, Microsoft Edge Add-ons, Mozilla Add-ons) operam sob termos de serviço e jurisdições majoritariamente norte-americanas, enquanto o futuro Companion nativo com acesso a HSM/TPM e políticas corporativas cruza controles de exportação de criptografia e conformidade local (`LGPD`/`GDPR`). Congelar o escopo inicial em `extension-only` com código aberto, zero dependências externas e verificação offline reduz a dependência de binários nativos assinados por certificados proprietários de SO antes de estabilizar o núcleo.
2. **Filosofia política e sistemas de poder:** o poder de veto sobre a abertura da superfície nativa (G6–G13) é exercido de forma objetiva e verificável por evidência criptográfica de fechamento de G0–G5 (`evaluatePostG5UnfreezeEligibility` em `browser/arkhe-agi-browser/scope_freeze.mjs`) e pelo guarda de CI em `architecture-registry.toml`, impedindo captura por pressão comercial ou promoção unilateral sem provas runtime.
3. **Precedentes históricos:** na história de infraestruturas de segurança de navegadores e clientes criptográficos (extensões *native messaging* comprometidas, agentes de endpoint com privilégio excessivo e ferramentas de uso dual), abrir superfícies privilegiadas de SO antes de endurecer o núcleo *sandboxed* historicamente gerou escalada de privilégios e regressões de confiança difíceis de conter.
4. **Dinâmica sociológica e antropológica:** equipes sob pressão de entrega tendem a declarar controles planejados ou parcialmente integrados como "ativos" para encerrar marcos. Travar `CTRL-EXT-LIMIT-01..06` em `NOT_ENFORCEABLE_IN_SCOPE` (`EXTERNAL_DEPENDENCY`) no Trust Monitor UI alinha incentivos de operadores e auditores à transparência epistêmica (`CTRL-BASE-001`).

| Dimensão | Exposição e Atores / Jurisdições | Mecanismo de Falha ou Captura | Mitigação Arquitetural / Limite Assumido |
| --- | --- | --- | --- |
| **Jurisdição e Conflito de Leis** | Lojas de extensões (US) e regulações de proteção de dados/custódia (`BR`/`EU`/`US`). | Remoção unilateral em loja ou divergência normativa sobre custódia local de chaves. | Núcleo ESM autossuficiente instalável offline, sem telemetria oculta e com limites `CTRL-EXT-LIMIT-01..06` declarados explicitamente. |
| **Adversários Estatais e Captura Institucional** | Operadores de endpoint privilegiados, MDM hostil ou coerção sobre instaladores nativos de SO. | Adulteração silenciosa de persistência local ou desativação forçada da extensão sem aviso. | Reconhecimento explícito em `CTRL-EXT-LIMIT-04/05` (`NOT_ENFORCEABLE_IN_SCOPE`) evitando falsa garantia de resistência a adversário com acesso root no SO. |
| **Sanções, Controles de Exportação e Cadeia de Suprimentos** | Dependências npm de terceiros, assinaturas de código de SO (Apple Notarization / Microsoft Authenticode) e SDKs proprietários de HSM. | Comprometimento de cadeia de suprimentos ou bloqueio de assinatura de binários nativos. | Zero dependências externas em `browser/arkhe-agi-browser/` (somente APIs nativas do Node.js) e diferimento controlado do Companion nativo para pós-G5. |
| **Dinâmica Macro-Histórica e Assimetria de Poder** | Assimetria entre grandes fabricantes de navegadores/SO e projetos abertos de auditoria verificável. | *Lock-in* precoce em APIs proprietárias de SO antes de consolidar contratos abertos portáteis. | Priorização de contratos WebExtensions MV3 portáteis (Chromium + Firefox) com verificação determinística e revisão explícita pós-G5. |

## Decisão

1. **Congelamento explícito de escopo em `extension_only` (Gates G0–G5):**
   - O escopo ativo do **Arkhe AGI Browser** permanece congelado exclusivamente em **Arkhe Browser Extension (`extension_only`)** até a conclusão verificada de:
     - **Onda 1** (módulos base `browser/arkhe-agi-browser/` sem dependências externas);
     - **Onda 2 (integrador)**;
     - **CI *fail-closed* verde**;
     - **E2E Playwright em navegador real (Gates G0–G5)**.
2. **Diferimento explícito de Companion e Desktop (Gates G6–G13):**
   - O **Native OS Companion** (`nativeMessaging` / host nativo) e o **Arkhe Browser Desktop** (controles de nível de SO, HSM/TPM e egress fora do navegador — Gates **G6–G13**) ficam formalmente marcados como **`DEFERRED_POST_G5`**.
3. **Travamento permanente pré-G5 de `CTRL-EXT-LIMIT-01..06` no Trust Monitor UI:**
   - Os seis controles `CTRL-EXT-LIMIT-01..06` devem permanecer permanentemente em `control_state = "NOT_ENFORCEABLE_IN_SCOPE"` e `audit_state = "EXTERNAL_DEPENDENCY"` no Trust Monitor UI (`CTRL-I08`), sem `evidence_hash`, sem `verification_method` e sem contagens agregadas mistas.
4. **Imposição mecânica *fail-closed* em código e CI:**
   - O módulo `browser/arkhe-agi-browser/scope_freeze.mjs` (`ARKHE-BROWSER-SCOPE-FREEZE-v1`) impõe *fail-closed* o congelamento pré-G5 (`assertPreG5ExtensionOnlyScope`, `assertTrustMonitorExtensionOnlyLimits`, `evaluatePostG5UnfreezeEligibility`, `assertGateAuthorizedInScope`), validado pela suíte `browser/arkhe-agi-browser/tests/scope_freeze.test.mjs` (`SF-T001..SF-T008`).
   - O registro `[excluded_integrations.arkhe-browser-native-companion]` em `architecture-registry.toml` bloqueia em CI (`scripts/check_architecture_registry.py`) a introdução prematura de pacotes ou código `arkhe-browser-companion` / `arkhe-browser-desktop` fora dos caminhos normativos autorizados até a revisão formal pós-G5.

## Alternativas Rejeitadas

- **Desenvolver Native OS Companion e Arkhe Browser Desktop em paralelo à Onda 1:** rejeitada porque abre uma nova superfície nativa de sistema operacional (IPC `nativeMessaging`, empacotamento por SO, privilégios locais) antes de fechar 100% da base *extension-only*, aumentando o risco de regressão, conflito entre PRs paralelos e atraso no fechamento de G0–G5.
- **Documentar o congelamento apenas em Markdown sem trava executável nem guarda de CI:** rejeitada por violar `CTRL-BASE-001` (*Documentary-to-Enforcement Separation*), permitindo que PRs futuros promovam `CTRL-EXT-LIMIT-01..06` ou habilitem `nativeMessaging` silenciosamente.

## Premissas & Incertezas

- **Premissas verificadas:** o modelo WebExtensions MV3 (Chromium/Firefox) com permissões mínimas (`activeTab`, `storage`) é suficiente para entregar e validar integralmente os Gates G0–G5; os seis limites `CTRL-EXT-LIMIT-01..06` são estruturalmente inaplicáveis em modo `extension_only` e já estão modelados em `CTRL-BASE-001` e `CTRL-I08`.
- **Incertezas declaradas:** o prazo exato para estabilizar a suíte E2E Playwright em ambientes Chromium e Firefox de CI e os requisitos específicos de custódia HSM/egress dos primeiros pilotos corporativos pós-G5 ainda precisam ser medidos após o fechamento da Onda 2.

## Tensões / Paradoxos Aceitos

- **Foco total no fechamento verificável da base `extension-only` (G0–G5) vs. entrega antecipada do Arkhe Browser Desktop e controles de SO/HSM/egress (G6–G13):** aceitamos conscientemente postergar o Arkhe Browser Desktop e os controles de nível de SO/HSM/egress (Gates G6–G13) para garantir que 100% da base da extensão seja fechada, integrada e validada em CI *fail-closed* e Playwright E2E antes de abrir qualquer nova superfície nativa de SO.

## Critério de Falsificação / Gatilho de Revisão

- **Critério de falsificação:** descoberta de que algum requisito obrigatório dos Gates G0–G5 seja tecnicamente impossível em WebExtensions MV3 sem `nativeMessaging`, ou falha das travas *fail-closed* (`scope_freeze.mjs` / `architecture-registry.toml`) em bloquear promoção indevida de `CTRL-EXT-LIMIT-01..06` ou código Companion/Desktop prematuro.
- **Gatilho de revisão:** comprovação criptográfica (`evaluatePostG5UnfreezeEligibility` retornando `eligible: true`) de conclusão de Onda 1, Onda 2 (integrador), CI *fail-closed* e E2E Playwright para todos os Gates G0–G5, ou revisão obrigatória de calendário em `2027-03-31`.

## Responsável pela Revisão

- **Equipe responsável:** Arquitetura Arkhe AGI Browser & Segurança de Extensões (`browser/arkhe-agi-browser/` e governança `architecture-registry.toml`), com revisão obrigatória no fechamento de G5 ou em cadência trimestral.

## Consequências

- **Positivas:** foco total em fechar 100% da base `extension-only` (Onda 1, Onda 2 integrador, CI *fail-closed* e E2E Playwright G0–G5) antes de abrir nova superfície nativa de SO; eliminação de *security theater* no Trust Monitor UI com `CTRL-EXT-LIMIT-01..06` travados em `NOT_ENFORCEABLE_IN_SCOPE` (`EXTERNAL_DEPENDENCY`); imposição automática em CI e testes unitários.
- **Negativas / Riscos:** posterga o **Arkhe Browser Desktop** e os controles de nível de SO/HSM/egress (**Gates G6–G13**) até a conclusão verificada de G5.
- **Impacto cross-repo:** restrito a `rafael-arkhe/arkhe-chain` (`browser/arkhe-agi-browser/`, `docs/adr/` e `architecture-registry.toml`); sem impacto em ABIs Solidity, schemas Protobuf, workspaces Cargo/pnpm/uv ou repositórios satélites.

## Análise Estrutural, Pre-mortem e Vieses

- **Premissas de primeiros princípios:** uma WebExtension executa dentro do sandbox do navegador sem privilégios de kernel, sem acesso direto a HSM/TPM e sem visibilidade de tráfego ou processos externos ao navegador (fato verificado); portanto, qualquer garantia de G6–G13 exige um componente nativo separado que só deve ser introduzido após estabilizar a fundação G0–G5.
- **Steelman da melhor alternativa rejeitada (anti-viés de confirmação):** iniciar o Native OS Companion junto com a Onda 1 reduziria o tempo total até a disponibilidade dos controles G6–G13 (isolamento de processo, HSM e bloqueio de egress) para organizações reguladas; essa abordagem venceria se a base *extension-only* já estivesse madura e coberta por E2E Playwright ou se houvesse bloqueio contratual imediato exigindo HSM nativo antes de G5.
- **Pre-mortem (inversão — assuma que esta decisão falhou em 12 meses):**
  1. **Erosão silenciosa do congelamento** (probabilidade estimada: `35%`): um contribuidor adiciona `nativeMessaging` ou promove `CTRL-EXT-LIMIT-01..06` no Trust Monitor UI sem revisar o ADR. Mitigação: testes adversariais `SF-T002..SF-T004` e bloqueio em `architecture-registry.toml`.
  2. **Congelamento perpétuo por atraso em E2E Playwright** (probabilidade estimada: `30%`): instabilidade em testes E2E atrasa G5 indefinidamente, travando o roadmap desktop. Mitigação: gatilho explícito de revisão em `2027-03-31` e critérios objetivos por gate (`G0..G5`).
  3. **Falsa percepção de cobertura pelo usuário final** (probabilidade estimada: `20%`): consumidores confundem `ENFORCED_VERIFIED` da extensão com proteção de SO. Mitigação: contagens separadas sem total agregado misto e badge explícito `NOT_ENFORCEABLE_IN_SCOPE` (`EXTERNAL_DEPENDENCY`) em `CTRL-I08`.
- **Efeitos de segunda ordem e incentivos (teoria dos jogos):** ao bloquear mecanicamente G6–G13 até evidência SHA-256 runtime de G0–G5 (rejeitando métodos documentais/mock/estáticos), os incentivos da equipe alinham-se à entrega de testes reais de integração e E2E Playwright em vez de abrir novas frentes arquiteturais inacabadas.
- **Gatilho objetivo de revisão:** aprovação verificada de `evaluatePostG5UnfreezeEligibility` (todos os 4 pré-requisitos + `G0..G5` com hashes SHA-256 runtime válidos) para abrir ADR sucessor autorizando G6–G13, ou revisão em `2027-03-31`.

## Validação e Testes Consumidores

- `node --check browser/arkhe-agi-browser/scope_freeze.mjs`
- `node --test --test-reporter=spec browser/arkhe-agi-browser/tests/scope_freeze.test.mjs` (`SF-T001..SF-T008` — falham imediatamente se `scope_freeze.mjs` for removido ou qualquer trava *fail-closed* for enfraquecida)
- `python3 scripts/check_architecture.py`
- `python3 scripts/check_adr_epistemic.py`
- `python3 scripts/check_architecture_registry.py --repo-root . --repo rafael-arkhe/arkhe-chain`
- `python3 scripts/check_pt_br_locale.py`
- `python3 -m unittest scripts/tests/test_check_architecture.py scripts/tests/test_check_adr_epistemic.py scripts/tests/test_architecture_registry.py -v`
