---
reversibility: reversible
confidence_p: 0.85
premortem_failure_modes:
  - "Expansão silenciosa de arquivos .kt fora do escopo mobile Android isolado (ex.: serviços backend ou ferramentas CLI em Kotlin), fragmentando o inventário oficial LANG-001..015; mitigado pelo bloqueio fail-closed em scripts/check_formal_lockfile.py e ci_supply_chain_guard.py com allowlist exata de 5 caminhos."
  - "Descompasso entre os stubs JNI Kotlin em p2p/mobile/app e a ponte Rust p2p/mobile/native/src/jni_bridge.rs por ausência de build Gradle Android no CI Linux padrão; mitigado mantendo a lógica criptográfica e MMR exclusivamente nos crates Rust testados em CI (arkhe-mobile-mmr e arkhe-mobile-verify)."
  - "Permissão implícita de dependências Gradle não verificadas por hash fora da fronteira F6; mitigado restringindo os 5 arquivos .kt a cascos finos de inicialização Android/JNI sem introdução de nova lógica de consenso ou criptografia em Kotlin."
second_order_effects:
  - "Preserva a viabilidade do cliente móvel Android (Expo/React Native em mobile/arkhe-field e ponte StrongBox/JNI de ADR-016 em p2p/mobile) sem promover Kotlin a linguagem geral do inventário LANG-001..015."
  - "Impõe custo explícito de governança (novo ADR + revisão de segurança) para qualquer tentativa futura de adicionar um 6º arquivo .kt ou expandir o escopo móvel."
steelman_alternative: "Remover completamente os 5 arquivos .kt (e arquivar mobile/arkhe-field/android e p2p/mobile/app fora do baseline v0.1) eliminaria 100% do código Kotlin do repositório e simplificaria o inventário de linguagens; essa alternativa venceria se o cliente móvel Android e a integração StrongBox da ADR-016 fossem formalmente descontinuados ou movidos para um repositório mobile dedicado."
revisit_trigger: "Extração do cliente móvel Android para repositório dedicado (rafael-arkhe/arkhe-mobile), adoção de Android 17 StrongBox em produção com CI Gradle dedicado, ou revisão anual obrigatória em 2027-12-30."
---

# ADR-033 — Admissão Excepcional e Isolada de 5 Arquivos Kotlin (`.kt`) em Escopo Mobile Android (`LANG-001..015`)

Status: Aceito
Data: 2026-12-30
Escopo: GLOBAL (Mobile Android / P2P)
strategic_scope: institutional
Reversibilidade: 2-way

## Contexto

O inventário oficial de linguagens do ecossistema Arkhe (**`LANG-001..015`**) restringe o baseline poliglota aos ecossistemas auditados com toolchain determinística e fronteira de proveniência **`F6` (`LANG-I06`)** verificável em CI. A linguagem **Kotlin (`.kt`)** não integra o inventário geral `LANG-001..015`.

Entretanto, a auditoria de baseline poliglota identificou exatamente **5 arquivos `.kt`** em `rafael-arkhe/arkhe-chain`, distribuídos em duas superfícies móveis Android estritamente delimitadas:

1. **Casco Android Expo / React Native (`mobile/arkhe-field/android/`):**
   - `mobile/arkhe-field/android/app/src/main/java/space/safecore/arkhe/field/MainActivity.kt`
   - `mobile/arkhe-field/android/app/src/main/java/space/safecore/arkhe/field/MainApplication.kt`
2. **Ponte JNI Android StrongBox / MMR Local (`p2p/mobile/app/`, derivada da [`ADR-016`](ADR-016-mobile-mmr-strongbox.md)):**
   - `p2p/mobile/app/src/main/java/space/arkhe/mobile/attestation/StrongBoxAttestation.kt`
   - `p2p/mobile/app/src/main/java/space/arkhe/mobile/mmr/LocalMmr.kt`
   - `p2p/mobile/app/src/main/java/space/arkhe/mobile/wer/MobileWerManager.kt`

Sem uma decisão arquitetural explícita e verificada por CI, a presença desses 5 arquivos viola a disciplina do inventário `LANG-001..015` e abre precedente para proliferação não controlada de código JVM/Kotlin fora de escopo.

## Contexto Geopolítico, Histórico e de Sistemas de Poder

1. **Exposição geopolítica e conflito de leis:** o ecossistema Android/Gradle depende de SDKs, assinaturas de aplicativo e elementos seguros de hardware (StrongBox / Titan M2) governados por fornecedores sob jurisdição norte-americana. Isolar os 5 arquivos `.kt` como adaptadores finos de borda — mantendo toda a lógica criptográfica, MMR e verificação determinística em Rust auditável (`p2p/crates/l3-evidence/arkhe-mobile-mmr` e `arkhe-mobile-verify`) — reduz o *lock-in* jurisdicional e facilita portabilidade futura.
2. **Filosofia política e sistemas de poder:** exceções ao inventário oficial não podem existir por omissão silenciosa; a autoridade de admissão exige registro público em ADR e bloqueio mecânico *fail-closed* em CI, impedindo que qualquer contribuição unilateral introduza linguagens fora de `LANG-001..015`.
3. **Precedentes históricos:** repositórios poliglotas sem lista fechada de exceções historicamente acumulam código não auditado em linguagens periféricas que escapam de scanners SAST, SBOM e políticas de lockfile (`LANG-I06`).
4. **Dinâmica sociológica e antropológica:** manter a lista exata de 5 caminhos no verificador de CI cria fricção explícita e visível para qualquer tentativa de expandir o uso de Kotlin sem justificativa formal e sem pipeline Gradle/lockfile completo.

| Dimensão | Exposição e Atores / Jurisdições | Mecanismo de Falha ou Captura | Mitigação Arquitetural / Limite Assumido |
| --- | --- | --- | --- |
| **Jurisdição e Conflito de Leis** | SDK Android / Google Play / KeyMint (US) vs. requisitos locais de custódia. | Restrições de distribuição móvel ou mudança unilateral em APIs KeyMint/StrongBox. | Camada Kotlin restrita a 5 adaptadores finos; núcleo de verificação permanece 100% em Rust portátil. |
| **Adversários Estatais e Captura Institucional** | Comprometimento de cadeia de build Gradle ou substituição silenciosa de stubs JNI. | Injeção de código fora do escopo auditado por CI Linux padrão. | Lista fechada (allowlist exata de 5 caminhos) auditada em CI; proibição estrita de novos arquivos `.kt` sem ADR. |
| **Sanções, Controles de Exportação e Cadeia de Suprimentos** | Dependências JVM/Maven de terceiros e wrappers Gradle. | Deriva de proveniência (`F6`/`LANG-I06`) em builds Android não travados por hash. | Nenhuma nova biblioteca criptográfica ou de consenso permitida em Kotlin; verificação de lockfiles ativa em CI. |
| **Dinâmica Macro-Histórica e Assimetria de Poder** | Assimetria entre plataformas móveis fechadas e infraestrutura verificável aberta. | Captura progressiva do núcleo do protocolo por código específico de plataforma móvel. | Fronteira estrita de escopo mobile isolado com gatilho objetivo de extração para repositório dedicado. |

## Decisão

1. **Admissão excepcional estrita (escopo fechado):** admitir excepcionalmente, no baseline v0.1 de `rafael-arkhe/arkhe-chain`, **exclusivamente** os 5 arquivos `.kt` móveis Android listados na seção *Contexto* (`mobile/arkhe-field/android/...` e `p2p/mobile/app/...`).
2. **Proibição *fail-closed* de expansão:** Kotlin **não** é promovido ao inventário geral `LANG-001..015`. Qualquer arquivo `.kt` adicional fora desses 5 caminhos exatos — ou a remoção deste ADR sem remoção prévia dos 5 arquivos — deve falhar o CI imediatamente (*fail-closed*).
3. **Contrato de isolamento técnico:**
   - Os arquivos em `mobile/arkhe-field/android/` limitam-se ao ciclo de vida padrão do Expo / React Native (`MainActivity`, `MainApplication`).
   - Os arquivos em `p2p/mobile/app/` limitam-se a *bindings* JNI/DTOs para a ponte Rust (`p2p/mobile/native/src/jni_bridge.rs`) e custódia StrongBox especificada na `ADR-016`; toda lógica de MMR e verificação criptográfica permanece nos crates Rust (`arkhe-mobile-mmr`, `arkhe-mobile-verify`).
4. **Enforçamento mecânico em CI:** a lista exata dos 5 caminhos e a existência deste ADR são verificadas automaticamente por `scripts/check_formal_lockfile.py` (executado em `.github/workflows/governance-meta-gate.yml`) e espelhadas no guarda centralizado `rafael-arkhe/arkhe:tools/scripts/ci_supply_chain_guard.py`.

## Alternativas Rejeitadas

- **Remover/arquivar os 5 arquivos `.kt` fora do baseline v0.1:** rejeitada no momento porque quebraria o projeto Android existente em `mobile/arkhe-field/android/` e deixaria órfãos `p2p/mobile/app/build.gradle.kts` e a ponte JNI Rust `p2p/mobile/native/src/jni_bridge.rs` vinculada à `ADR-016`.
- **Promover Kotlin irrestritamente para o inventário `LANG-001..015`:** rejeitada por ampliar a superfície poliglota sem necessidade fora do cliente Android e sem pipeline CI Gradle/JVM com lockfiles de hash em todos os módulos.
- **Ignorar arquivos `.kt` no verificador de inventário:** rejeitada por violar a política *fail-closed* e permitir proliferação silenciosa de linguagens não governadas.

## Premissas & Incertezas

- **Premissas verificadas:** os 5 arquivos `.kt` existem exclusivamente em superfícies móveis Android (`mobile/arkhe-field/android/` e `p2p/mobile/app/`), não contêm lógica de consenso e totalizam ~166 linhas de código de integração Android/JNI.
- **Incertezas declaradas:** a evolução futura do cliente móvel pode exigir um repositório dedicado (`rafael-arkhe/arkhe-mobile`) com CI Android/Gradle próprio e verificação de checksums Gradle (`verification-metadata.xml`).

## Tensões / Paradoxos Aceitos

- **Pureza do inventário poliglota vs. continuidade da integração Android/StrongBox:** aceitar uma exceção estritamente enumerada de 5 arquivos preserva a coerência com a `ADR-016` e o cliente `arkhe-field`, ao custo de manter uma allowlist fechada e auditada em CI até eventual extração para repositório mobile dedicado.

## Critério de Falsificação / Gatilho de Revisão

- **Critério de falsificação:** tentativa recorrente de adicionar novos arquivos `.kt` fora dos 5 caminhos registrados, ou divergência entre `p2p/mobile/app` e `p2p/mobile/native/src/jni_bridge.rs` sem testes Android em CI.
- **Gatilho de revisão:** criação de repositório mobile dedicado (`rafael-arkhe/arkhe-mobile`), ativação de CI Android/Gradle com `gradle/verification-metadata.xml`, ou revisão obrigatória em `2027-12-30`.

## Responsável pela Revisão

- **Equipe responsável:** Arquitetura Core, Segurança Mobile & Cadeia de Suprimentos (`governance-meta-gate` / `p2p` / `mobile`), com revisão anual ou por marco de release mobile.

## Consequências

- **Positivas:** restaura conformidade formal e auditável com `LANG-001..015` sem destruir artefatos móveis vinculados à `ADR-016`; bloqueia automaticamente qualquer arquivo `.kt` não registrado em CI.
- **Negativas / Riscos:** exige atualização formal de ADR e do verificador caso o escopo móvel Android cresça dentro deste monorepo.
- **Impacto cross-repo:** a allowlist exata dos 5 caminhos para `rafael-arkhe/arkhe-chain` é sincronizada com o guarda centralizado `rafael-arkhe/arkhe:tools/scripts/ci_supply_chain_guard.py`; demais repositórios da federação mantêm 0 arquivos `.kt` admitidos.

## Análise Estrutural, Pre-mortem e Vieses

- **Premissas de primeiros princípios:** toda exceção de linguagem em um monorepo de alta garantia precisa ser enumerada por caminho exato e verificada mecanicamente; exceções implícitas equivalem a ausência de política.
- **Steelman da melhor alternativa rejeitada:** deletar `mobile/arkhe-field/android` e `p2p/mobile/app` reduziria imediatamente o número de linguagens do repositório para zero `.kt`, mas destruiria o ponto de entrada Android do `arkhe-field` e o contrato JNI documentado na `ADR-016` antes da existência de um repositório mobile substituto.
- **Pre-mortem (12 meses):**
  1. **Causa provável 1 (45%):** desenvolvedores adicionam novos arquivos `.kt` no cliente móvel sem atualizar o contrato ou adicionar lockfiles Gradle — mitigado pela falha imediata em `scripts/check_formal_lockfile.py`.
  2. **Causa provável 2 (35%):** deriva entre a allowlist em `arkhe-chain` e `arkhe:ci_supply_chain_guard.py` — mitigado por testes unitários em ambos os repositórios.
  3. **Causa provável 3 (20%):** obsolescência dos stubs Android sem pipeline Gradle ativo — mitigado pelo gatilho de revisão em `2027-12-30`.
- **Efeitos de segunda ordem e incentivos:** ao tornar visível o limite de 5 arquivos `.kt`, incentiva a extração limpa do app móvel para um repositório dedicado caso o desenvolvimento Android se torne ativo, preservando o monorepo principal enxuto.
- **Gatilho objetivo de revisão:** abertura de PR com necessidade de 6º arquivo `.kt` ou data-limite `2027-12-30`.

## Validação e Testes Consumidores

- `python3 scripts/check_formal_lockfile.py`
- `python3 -m unittest scripts/tests/test_governance_meta_gate.py -v`
- `python3 scripts/check_adr_epistemic.py`
- `python3 scripts/check_architecture.py`
