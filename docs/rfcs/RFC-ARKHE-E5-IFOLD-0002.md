# RFC-ARKHE-E5-IFOLD-0002
## Produtor de Evidências Interfold E3 — Especificação de Pesquisa v0.2

**Status:** Nota de Pesquisa (Research Note)
**Maturidade:** Experimental
**Status de implementação:** NÃO AGENDADO (NOT SCHEDULED)
**Roadmap Arkhe:** E5 — Evidência de Computação (Compute Evidence)
**Linguagem normativa (RFC 2119):** `DEVE` (`MUST`), `NÃO DEVE` (`MUST NOT`), `DEVERIA` (`SHOULD`), `NÃO DEVERIA` (`SHOULD NOT`), `PODE` (`MAY`)
**Substitui:** rascunho de pesquisa v0.1

> **Nota sobre semântica normativa (RFC 2119):** As palavras-chave **DEVE** (`MUST`), **NÃO DEVE** (`MUST NOT`), **DEVERIA** (`SHOULD`), **NÃO DEVERIA** (`SHOULD NOT`) e **PODE** (`MAY`) neste documento devem ser interpretadas conforme descrito na RFC 2119, preservando integralmente a força normativa da especificação original.

---

## 1. Propósito

`InterfoldE3EvidenceProducer` define como o Arkhe poderia, em uma futura implementação E5, ingerir evidências de uma Interfold E3 sem tornar a Interfold parte do P0 nem tratar a rede como uma raiz de confiança autoritativa.

O produtor converte:

\[
ExternalInterfoldEvidence
\rightarrow
EvidenceBundle
\]

preservando a evidência exata do protocolo e separando:

\[
ObservedFact
\neq
TrustDecision
\]

O produtor **NÃO DEVE** (`MUST NOT`) modificar o kernel P0 do Arkhe.

---

## 2. Não objetivos (Non-goals)

O produtor **NÃO DEVE** (`MUST NOT`) afirmar que:

- uma Interfold E3 é inerentemente confiável;
- implantação em mainnet implica maturidade de segurança;
- um programa registrado é automaticamente confiável;
- uma prova aceita on-chain também foi verificada de forma independente off-chain;
- endereços Ethereum distintos representam atores econômicos distintos;
- a implementação ou governança atual da Interfold é imutável;
- evidências RISC Zero e OpenVM possuem campos de identidade intercambiáveis;
- uma E3 falha representa uma execução bem-sucedida.

Evidências da Interfold **DEVERIAM** (`SHOULD`) portar inicialmente:

`TrustTier::Experimental`.

---

# 3. Regra central de aceitação

Uma execução **PODE** (`MAY`) ser classificada como evidência bem-sucedida apenas se todas as verificações exigidas pela política forem bem-sucedidas.

### IF-E3-001 — Identidade da E3

O produtor **DEVE** (`MUST`) vincular a evidência a uma tupla única contendo pelo menos:

`chain_id + interfold_contract + e3_id`.

A mutação de qualquer componente **DEVE** (`MUST`) invalidar o vínculo.

### IF-E3-002 — Preservação raw-first (bruto primeiro)

O produtor **DEVE** (`MUST`) preservar a evidência exata obtida externamente antes da normalização semântica.

Para cada objeto bruto relevante para segurança:

\[
RawEvidenceDigest = H(ExactBytes)
\]

Representações resserializadas ou normalizadas **NÃO DEVEM** (`MUST NOT`) substituir a evidência bruta.

### IF-E3-003 — Identidade desconhecida crítica para segurança

Um verificador, implementação, sistema de prova, identidade de programa ou configuração criptográfica desconhecida **DEVE** (`MUST`) falhar de modo fechado (*fail closed*) sempre que a política ativa exigir que essa identidade seja conhecida.

---

# 4. Proveniência de evidências de cadeia (Chain evidence provenance)

Este é um novo requisito de primeira classe na v0.2.

### IF-CHAIN-001 — Proveniência de RPC

Todo fato derivado da cadeia **DEVE** (`MUST`) registrar como foi obtido.

Metadados mínimos:

| Campo | Tipo | Propósito |
|---|---|---|
| `rpc_evidence_mode` | enum | modelo de confiança usado para leituras na cadeia |
| `observed_block_number` | u64 | bloco consultado |
| `observed_block_hash` | bytes32 | referência canônica do bloco |
| `finality_status` | enum | observed/finalized/etc. |
| `rpc_sources` | list | provedores consultados, se aplicável |

### IF-CHAIN-002 — Modos de evidência

Uma política **DEVE** (`MUST`) escolher explicitamente um perfil de verificação de cadeia, tal como:

`SingleRPC`
`RPCQuorum`
`StateProofAnchored`
`LightClientVerified`

Esta RFC **não** impõe um perfil específico hoje.

### IF-CHAIN-003 — Estado histórico

Se a verificação exigir estado de contrato em um bloco histórico, o produtor **DEVE** (`MUST`) obter um resultado de estado histórico autenticado ou declarar que a evidência depende de um provedor RPC com capacidade de arquivo (*archive-capable*).

Ele **NÃO DEVE** (`MUST NOT`) substituir silenciosamente o estado histórico pelo estado atual.

### IF-CHAIN-004 — Perfil de prova de estado

Se a política selecionada utilizar provas de estado Ethereum, o estado relevante para segurança **DEVE** (`MUST`) ser verificado contra a raiz de estado (*state root*) autenticada do bloco correspondente.

Uma resposta RPC forjada inconsistente com o cabeçalho finalizado confiável **DEVE** (`MUST`) falhar.

---

# 5. Finalidade Ethereum

### IF-FIN-001

O produtor **DEVE** (`MUST`) distinguir:

`Observed`

de:

`Finalized`.

### IF-FIN-002

Finalidade insuficiente **DEVERIA** (`SHOULD`) normalmente produzir:

`PendingFinality`

em vez de invalidade da evidência.

### IF-FIN-003

A regra de finalidade aplicada **DEVE** (`MUST`) ser registrada por meio de `PolicyRef`.

Nenhum número fixo de confirmações é normativo nesta RFC de pesquisa.

---

# 6. Modelo de verificador duplo (Dual verifier model)

Esta é a maior correção em relação à v0.1.

Existem duas identidades de verificação distintas.

## 6.1 Verificador de protocolo

O verificador de texto cifrado em nível de protocolo associado à E3.

### IF-VER-001

O produtor **DEVE** (`MUST`) registrar a identidade do verificador de protocolo vinculada à E3 no momento da requisição.

Os dados obrigatórios **DEVERIAM** (`SHOULD`) incluir:

- endereço do verificador;
- hash de código ou identidade de implementação;
- discriminador do sistema de prova;
- bloco de configuração;
- campos de identidade específicos do verificador.

### IF-VER-002

Uma alteração posterior do verificador global de protocolo **NÃO DEVE** (`MUST NOT`), por si só, invalidar uma E3 existente cujo vínculo histórico permaneça válido.

Formalmente:

\[
GlobalVerifierChanged
\land
E3HistoricalBindingPreserved
\Rightarrow
NotInvalidByChangeAlone
\]

---

## 6.2 Verificador de recibo do programa

O programa E3 pode ter seu próprio verificador de recibo/prova.

### IF-VER-003

O produtor **DEVE** (`MUST`) registrar de forma independente a identidade do verificador em nível de programa.

### IF-VER-004

Para uma saída de texto cifrado aceita, a identidade relevante é o verificador de programa efetivo **no bloco em que essa saída foi aceita**, e não meramente sua identidade atual.

### IF-VER-005

Um verificador de programa alterado após uma aceitação bem-sucedida **NÃO DEVE** (`MUST NOT`) invalidar retroativamente essa saída aceita.

### IF-VER-006

Se a evidência alegar uma identidade de verificador diferente da identidade realmente efetiva para aquele programa no momento da aceitação, a verificação **DEVE** (`MUST`) falhar.

---

# 7. Discriminação do sistema de prova

### IF-PROOF-001

`ProofSystem` **DEVE** (`MUST`) ser uma união explicitamente discriminada (*discriminated union*).

Conceitualmente:

```text
ProofSystem =
    RiscZero {
        verifier,
        image_id,
        receipt_or_seal_ref
    }
  | OpenVM {
        verifier,
        image_id,
        exe_commit,
        vm_commit,
        receipt_or_seal_ref
    }
  | Unknown {
        identifier
    }
```

### IF-PROOF-002

Campos exclusivos do OpenVM **NÃO DEVEM** (`MUST NOT`) ser exigidos de evidências RISC Zero.

### IF-PROOF-003

Evidências RISC Zero **NÃO DEVEM** (`MUST NOT`) ser interpretadas através do perfil de verificação OpenVM.

### IF-PROOF-004

Sistemas de prova desconhecidos **DEVEM** (`MUST`) falhar sob políticas que exijam evidências de execução reconhecidas de forma independente.

---

# 8. Força de verificação

Aceitação on-chain e verificação independente de prova são fatos distintos.

### IF-PROOF-005

O produtor **DEVE** (`MUST`) reportar um modo de verificação.

No mínimo:

`ChainAccepted`

ou

`IndependentlyVerified`.

### IF-PROOF-006

`ChainAccepted` significa apenas que o caminho on-chain relevante aceitou a prova/saída sob sua implementação e estado vigentes à época.

Ele **NÃO DEVE** (`MUST NOT`) ser representado como reverificado criptograficamente de forma independente.

### IF-PROOF-007

`IndependentlyVerified` **PODE** (`MAY`) ser emitido apenas quando o Arkhe ou um verificador aprovado tiver efetivamente reexecutado a verificação correspondente da prova de forma independente.

A política **DEVE** (`MUST`) declarar qual modo é suficiente.

---

# 9. Identidade de programa e adaptadores

Um adaptador genérico da Interfold é insuficiente para a semântica de programa.

### IF-PROG-001

O produtor **DEVE** (`MUST`) identificar o contrato exato do programa E3.

### IF-PROG-002

O registro do programa e a aprovação de confiança do Arkhe **DEVEM** (`MUST`) ser fatos separados:

\[
RegisteredProgram
\nRightarrow
ArkheTrustedProgram
\]

### IF-PROG-003

Todo programa cujo estado semântico seja interpretado pelo Arkhe **DEVERIA** (`SHOULD`) possuir um adaptador de programa Arkhe versionado.

Conceito de exemplo:

`InterfoldProgramAdapter::CRISP_vX`

### IF-PROG-004

Um adaptador de programa **DEVE** (`MUST`) ser vinculado a uma combinação em lista de permissão (*allowlist*) tal como:

`chain + program address + code hash + adapter version`.

Inspeção ad-hoc em tempo de execução **NÃO DEVE** (`MUST NOT`) substituir esse vínculo em um perfil de confiança de produção.

---

# 10. Vínculo de raiz de entrada (Input-root binding)

Isto se torna uma invariante semântica obrigatória do programa.

### IF-ROOT-001

Onde uma alegação de execução depender de entradas submetidas específicas, o produtor **DEVE** (`MUST`) vincular:

- a raiz de entrada comprometida na evidência de execução/prova;
- a raiz canônica da árvore de entradas mantida pelo programa.

### IF-ROOT-002

A aceitação pelo verificador genérico de protocolo Interfold **NÃO DEVE** (`MUST NOT`) ser interpretada como prova de que essa comparação de raiz em nível de programa ocorreu.

### IF-ROOT-003

Um programa **PODE** (`MAY`) satisfazer o vínculo de raiz de entrada apenas se seu adaptador de programa Arkhe estiver na allowlist como aplicador da comparação exigida.

### IF-ROOT-004

Se o programa relevante não impuser objetivamente o vínculo de raiz exigido:

`VerificationDecision = Reject`

para perfis que afirmem proveniência da computação.

### IF-ROOT-005

Como eventos genéricos da Interfold podem não reconstruir todas as entradas submetidas, o produtor **NÃO DEVE** (`MUST NOT`) alegar reconstrução de entradas a menos que o adaptador específico do programa disponha de evidência suficiente para fazê-lo.

---

# 11. Comitê, roster e agregador

Estes são conceitos distintos.

### IF-COM-001

O produtor **DEVE** (`MUST`) preservar o tamanho e as identidades do comitê.

### IF-COM-002

O produtor **DEVE** (`MUST`) preservar separadamente o tamanho e as identidades do roster DKG.

### IF-COM-003

O limiar (*threshold*) **DEVE** (`MUST`) ser interpretado em relação ao roster definido por aquela implantação/perfil, e não automaticamente contra o tamanho total do comitê.

### IF-COM-004

O produtor **NÃO DEVE** (`MUST NOT`) declarar “10 de 19” quando a estrutura relevante de decifragem for um roster de 14 exigindo 10 cotas (*shares*).

Metadados de perfil observados podem ser representados como:

`committee_n = 19`
`roster_h = 14`
`threshold_required = 10`

mas esses valores **DEVEM** (`MUST`) ser observações versionadas, não constantes atemporais do Arkhe.

### IF-COM-005

O agregador ativo responsável por formar/selecionar o roster **DEVE** (`MUST`) ser registrado quando recuperável.

### IF-COM-006

Relatórios assinados de prontidão (*readiness reports*) usados na formação do roster **DEVERIAM** (`SHOULD`) ser preservados ou referenciados como evidência bruta quando disponíveis.

### IF-COM-007

O roster resultante **DEVE** (`MUST`) ser vinculado à E3.

A mutação da composição do roster **DEVE** (`MUST`) invalidar a evidência correspondente.

---

# 12. Sorteio (Sortition) e aleatoriedade

### IF-SORT-001

O produtor **DEVE** (`MUST`) registrar a identidade real do provedor de aleatoriedade para a implantação relevante.

### IF-SORT-002

O Arkhe **NÃO DEVE** (`MUST NOT`) inferir globalmente:

`InterfoldRandomness = ChainlinkVRF`.

### IF-SORT-003

Se uma implantação for comprovadamente baseada em Chainlink VRF, esse fato **PODE** (`MAY`) ser normalizado como:

`RandomnessProvider::ChainlinkVRF`.

### IF-SORT-004

Para implantações onde o provedor não possa ser estabelecido, o fato **DEVE** (`MUST`) permanecer `Unknown`.

A política determina a aceitação.

---

# 13. Máquina de estados bruta do protocolo

O Arkhe deve preservar o estado do protocolo, não inventar um.

### IF-STATE-001

O estado bruto da Interfold E3 **DEVE** (`MUST`) preservar o valor numérico do enum do protocolo.

O vocabulário observado atualmente pode incluir:

`None`
`Requested`
`CommitteeFinalized`
`KeyPublished`
`CiphertextReady`
`Complete`
`Failed`

mas o mapeamento numérico **DEVE** (`MUST`) estar vinculado à ABI/versão de implementação a partir da qual foi interpretado.

### IF-STATE-002

O produtor **DEVE** (`MUST`) preservar os valores numéricos brutos de `FailureReason`.

### IF-STATE-003

Rótulos legíveis por humanos do ciclo de vida Arkhe **PODEM** (`MAY`) ser derivados separadamente.

Por exemplo:

```text
ArkheDerivedPhase::WaitingForInputs
ArkheDerivedPhase::Computing
```

mas **NÃO DEVEM** (`MUST NOT`) ser apresentados como estados nativos da Interfold.

### IF-STATE-004

Valores de enum desconhecidos **DEVEM** (`MUST`) permanecer representáveis como valores brutos desconhecidos e **NÃO DEVEM** (`MUST NOT`) receber silenciosamente semântica conhecida.

---

# 14. Evidência de falha

### IF-FAIL-001

E3s com estado `Failed` **NÃO DEVEM** (`MUST NOT`) produzir evidência de execução bem-sucedida.

### IF-FAIL-002

E3s com falha **PODEM** (`MAY`) produzir `FailureEvidence`.

### IF-FAIL-003

A evidência de falha **DEVE** (`MUST`) reter:

- código bruto de falha;
- versão/ABI do protocolo;
- bloco da falha;
- transação/evento relevante;
- interpretação derivada legível por humanos, se conhecida.

---

# 15. Identidade de proxy e implementação

### IF-IMPL-001

O produtor **DEVERIA** (`SHOULD`) registrar a identidade de implementação em:

1. requisição;
2. aceitação do texto cifrado;
3. publicação do texto plano/decifragem.

### IF-IMPL-002

Alterações de implementação **DEVEM** (`MUST`) ser registradas como achados (*findings*).

### IF-IMPL-003

Se uma implementação observada em uma fase crítica para segurança estiver fora da allowlist ativa:

`PolicyDecision = Reject`.

### IF-IMPL-004

Uma mera mudança de implementação **NÃO DEVE** (`MUST NOT`) ter semântica fixa universalmente codificada (*hard-coded*); a política ativa decide se essa transição é aceita.

---

# 16. Política de verificador mock

Listas de permissão (*allowlisting*) são primárias.

### IF-MOCK-001

Políticas de nível de produção **DEVEM** (`MUST`) manter identidades de verificadores explicitamente aceitas.

Estas **PODEM** (`MAY`) vincular:

`address + code hash + proof-system identity + image ID`.

### IF-MOCK-002

Identidades mock conhecidas **DEVEM** (`MUST`) também ser negadas como defesa em profundidade.

### IF-MOCK-003

Um manifesto de release declarando `mocks=false` **NÃO DEVE** (`MUST NOT`) sobrepor uma identidade contraditória de verificador on-chain.

### IF-MOCK-004

Um verificador com código/identidade desconhecida **NÃO DEVE** (`MUST NOT`) tornar-se confiável meramente por não estar na lista de negação (*denylist*) de mocks.

Portanto:

\[
Allowlist
>
Denylist
\]

para estabelecimento de confiança.

---

# 17. Modelo de resultado de verificação

O enum único da v0.1 é substituído por dimensões ortogonais.

Conceitualmente:

```text
VerificationAssessment {
    protocol_validity,
    finality,
    policy_status,
    independent_verification,
    findings[]
}
```

Dimensões possíveis:

### Validade de protocolo

`Valid`
`Invalid`
`Unknown`

### Finalidade

`Finalized`
`Pending`
`Reorged`
`Unknown`

### Política

`Allowed`
`Rejected`
`Unsupported`

### Verificação de prova

`ChainAccepted`
`IndependentlyVerified`
`NotPerformed`

### Achados (Findings)

Múltiplos achados **PODEM** (`MAY`) coexistir:

- `MockVerifier`
- `InputRootMismatch`
- `ProgramNotAllowed`
- `InsufficientFinality`
- `UnknownProofSystem`
- `ImplementationChanged`
- `VerifierIdentityMismatch`
- etc.

### IF-RESULT-001

A decisão final **DEVE** (`MUST`) ser derivada deterministicamente a partir dessas dimensões sob um `PolicyRef` versionado.

---

# 18. Modelo de campos

Uma implementação futura **DEVERIA** (`SHOULD`) usar um esquema amplamente equivalente a:

| Grupo | Campos representativos | Fonte |
|---|---|---|
| identidade E3 | chain ID, contrato, E3 ID | cadeia |
| contexto de bloco | blocos de requisição/aceitação/finalização | cadeia |
| implementação | proxy + identidade de implementação | estado histórico |
| verificador de protocolo | endereço, hash de código, configuração | estado da E3 |
| verificador de programa | verificador efetivo na aceitação | estado histórico do programa |
| sistema de prova | RISC0/OpenVM/... | verificador/programa |
| programa | endereço, hash de código, registro | cadeia/registro de programa |
| vínculo de entrada | raiz de entrada da prova, raiz da árvore do programa | prova + estado do programa |
| comitê | identidades/hash | protocolo |
| roster | identidades/hash | protocolo |
| agregador | identidade/evidência de prontidão | formação do roster |
| aleatoriedade | provedor + semente/referência | sorteio (sortition) |
| DKG | provas/âncoras/IDs de configuração | protocolo |
| computação | saída cifrada/prova | publicação de computação |
| decifragem | saída em texto plano/prova | protocolo |
| DA | referência/resultado de disponibilidade | subsistema DA |
| economia | parâmetros de bond/taxa/colateral | estado da implantação |
| estado | enum bruto da E3 + motivo de falha | protocolo |
| proveniência RPC | fonte/perfil/provas | infraestrutura do verificador |

---

# 19. Ambientes de teste

O corpus **DEVE** (`MUST`) distinguir três categorias.

### A. Fixtures de cadeia real

Capturadas de implantações reais.

Estas **PODEM** (`MAY`) estabelecer evidência histórica real.

### B. Fixtures determinísticas de fork local

Necessárias para mutações envolvendo estado histórico de contratos, alterações de verificador, atualizações de implementação e observações forjadas da cadeia.

### C. Fixtures sintéticas em nível de bytes

Adequadas apenas para testes de mutação de parser/hash/envelope de prova.

### IF-TEST-001

Fixtures sintéticas ou de verificador mock **NÃO DEVEM** (`MUST NOT`) ser rotuladas como `VerifiedProductionEvidence`.

---

# 20. Vetores negativos obrigatórios

Os seguintes tornam-se casos mínimos normativos:

| ID | Mutação | Resultado exigido |
|---|---|---|
| TV-001 | `chain_id` incorreto | Reject |
| TV-002 | E3 ID incorreto | Reject |
| TV-003 | contrato Interfold incorreto | Reject |
| TV-004 | divergência no verificador de protocolo | Reject |
| TV-005 | verificador de protocolo mock conhecido | Reject |
| TV-006 | verificador de protocolo desconhecido sob política estrita | Reject |
| TV-007 | divergência no verificador de programa no bloco de aceitação | Reject |
| TV-008 | verificador de programa alterado **após** aceitação | Aceitar se o vínculo histórico for válido |
| TV-009 | verificador global de protocolo alterado após requisição | Aceitar se o vínculo da E3 for válido |
| TV-010 | discriminador de sistema de prova incorreto | Reject |
| TV-011 | RISC0 image ID incorreto | Reject |
| TV-012 | compromissos de identidade OpenVM incorretos | Reject |
| TV-013 | divergência na raiz de entrada da prova | Reject |
| TV-014 | divergência na raiz de entrada do programa on-chain | Reject |
| TV-015 | programa sem comportamento de vínculo de raiz na allowlist | Reject |
| TV-016 | comitê incorreto | Reject |
| TV-017 | roster DKG incorreto | Reject |
| TV-018 | metadados de limiar incorretos | Reject |
| TV-019 | evidência incorreta de agregador/roster | Reject/PolicyFailure |
| TV-020 | E3 `Failed` apresentada como sucesso | Reject |
| TV-021 | E3 falha representada como `FailureEvidence` | Aceitar como evidência de falha |
| TV-022 | finalidade insuficiente | PendingFinality |
| TV-023 | resposta RPC forjada para cadeia finalizada | Reject sob perfil de cadeia autenticada |
| TV-024 | implementação fora da allowlist | Reject |
| TV-025 | manifesto declara non-mock enquanto cadeia mostra mock | Reject |
| TV-026 | estado histórico substituído pelo estado atual | Reject |
| TV-027 | evidência bruta alterada após normalização | Reject |
| TV-028 | prova aceita on-chain mas não reverificada de forma independente | `ChainAccepted`, nunca `IndependentlyVerified` |

---

# 21. Vetores positivos

Corpus positivo mínimo:

`PV-001` — E3 historicamente válida sob implantação RISC Zero reconhecida.

`PV-002` — futura E3 OpenVM reconhecida.

`PV-003` — verificador de protocolo alterado globalmente após requisição enquanto o verificador vinculado à E3 permaneceu válido.

`PV-004` — verificador de programa alterado após saída já aceita.

`PV-005` — evidência válida em todos os demais aspectos aguardando finalidade.

`PV-006` — E3 falha representada corretamente como evidência de falha.

`PV-007` — mesma evidência reverificada de forma independente, promovendo apenas sua dimensão de verificação de prova de `ChainAccepted` para `IndependentlyVerified`.

---

# 22. Rastreabilidade de requisitos para vetores

Uma RFC normativa deverá eventualmente fornecer uma matriz legível por máquina, por exemplo:

| Requisito | Positivo | Negativo |
|---|---|---|
| IF-VER-001 | PV-001 | TV-004 |
| IF-VER-004 | PV-004 | TV-007 |
| IF-PROOF-005 | PV-001 | TV-028 |
| IF-ROOT-001 | PV-001 | TV-013, TV-014 |
| IF-COM-002 | PV-001 | TV-017 |
| IF-FIN-002 | PV-005 | TV-022 |
| IF-MOCK-001 | PV-001 | TV-005 |
| IF-CHAIN-004 | — | TV-023 |
| IF-FAIL-002 | PV-006 | TV-020 |

Uma implementação futura **DEVERIA** (`SHOULD`) falhar a CI se um `DEVE` (`MUST`) normativo não tiver cobertura correspondente.

---

# 23. Identidade do produtor

O próprio adaptador **DEVE** (`MUST`) ser vinculado à versão.

Conceitualmente:

```text
ProducerContract {
    producer_kind,
    producer_version,
    supported_deployments,
    supported_program_adapters,
    supported_proof_systems,
    chain_evidence_profile,
    trust_policy_version
}
```

### IF-PRODUCER-001

Evidências históricas **DEVEM** (`MUST`) ser avaliadas sob uma versão explícita de produtor e política.

Uma release posterior do Arkhe **NÃO DEVE** (`MUST NOT`) reinterpretar silenciosamente evidências antigas.

---

# 24. Observações de mainnet não são constantes de protocolo

Quaisquer valores observados tais como:

- mínimo do comitê;
- tamanho do roster;
- limiar (threshold);
- bond FOLD;
- colateral sUSDS;
- token de taxa;
- implementação do verificador;
- conjunto de programas registrados;

**DEVEM** (`MUST`) carregar contexto observacional tal como:

`network + block_number/hash + deployment/version`.

Eles **NÃO DEVEM** (`MUST NOT`) tornar-se constantes permanentes do produtor genérico.

---

# 25. Classificação de confiança

Classificação inicial proposta:

```text
ProducerKind: InterfoldE3
ProducerMaturity: Research
SourceTrustTier: Experimental
ImplementationStatus: NotImplemented
ProductDependency: None
```

A promoção **DEVE** (`MUST`) ser uma decisão de política separada.

---

# 26. Gate de segurança para uma implementação futura

Uma implementação futura precisaria de pelo menos:

\[
RawEvidenceBinding
\]

\[
ChainEvidenceAuthentication
\]

\[
HistoricalStateVerification
\]

\[
DualVerifierBinding
\]

\[
ProofSystemDiscrimination
\]

\[
ProgramAdapterBinding
\]

\[
InputRootBinding
\]

\[
CommitteeAndRosterBinding
\]

\[
FinalityVerification
\]

\[
FailureStateHandling
\]

\[
NegativeVectorsPass
\]

\[
CrossImplementationParity
\]

antes que o próprio produtor pudesse ser considerado pronto.

Mesmo assim:

\[
ProducerReady
\nRightarrow
SourceProductionTrusted
\]

---

# 27. Disposição

Concordo com a recomendação mais forte de sua auditoria:

> **Arquive esta RFC; não a implemente agora.**

Seu valor hoje é evitar redescobertas futuras e garantir que, se a Interfold se tornar comercial ou tecnicamente relevante, o Arkhe já possua um mapa preciso da fronteira de confiança.

Ela não deve entrar no caminho crítico de:

\[
P0
\rightarrow
MMR
\rightarrow
AuthorizationProof
\rightarrow
EvidenceBundle
\rightarrow
C2PA
\]

Nem deve a proposta de marketing do Arkhe se expandir hoje para “provar como foi processado”.

A narrativa imediata do produto deve permanecer:

\[
\boxed{
Origin
\rightarrow
Evidence
\rightarrow
PortableProof
}
\]

enquanto a Interfold permanece uma **candidata de pesquisa E5**, não uma dependência ou capacidade principal.

Esta v0.2 é substancialmente mais sólida que a v0.1 porque deixa de tratar “verificação Interfold” como uma verdade monolítica. Ela modela explicitamente a cadeia de confiança:

\[
ChainObservation
\rightarrow
HistoricalImplementation
\rightarrow
ProtocolVerifier
\rightarrow
ProgramVerifier
\rightarrow
ProgramSemantics
\rightarrow
InputBinding
\rightarrow
ExecutionProof
\rightarrow
Finality
\rightarrow
ArkhePolicyDecision
\]

Esse é o nível em que um produtor de evidências do Arkhe deverá eventualmente operar.
