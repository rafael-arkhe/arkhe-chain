# AKG-RFC-0003: Transport and Anonymity Profiles

**Versão:** 0.1.0
**Status:** PROPOSAL
**Dependências:** AKG-RFC-0001 v0.1.1; AKG-RFC-0002 v1.0.0; `tor-arkhe.md` v1.1
**Autor:** Arkhe Core

---

## 1. Resumo e Princípios Fundamentais

Esta RFC define como os nós da rede Arkhe declaram, atestam e auditam seus perfis de conectividade de transporte e privacidade (incluindo o uso opcional ou restrito da rede Tor), sem transformar metadados de rede em identificadores de rastreamento.

Ela operacionaliza a proveniência quadridimensional exigida pela **AKG-RFC-0002** através de atestados canônicos e determinísticos:
- `NetworkPathAttestation` (`networkPathId`)
- `EnvironmentAttestation` (`environmentId`)
- `EntityAttestation` (`entityId`)

> **Regra de Ouro:** Perfis de transporte provam restrições de provisionamento e propriedades de isolamento, nunca a identidade intrínseca de uma pessoa, IP ou host físico. Falha de transporte é falha de conectividade, nunca de validade evidencial (I-TOR-06 / I-BIS-07).

---

## 2. Invariantes de Transporte e Anonimato (I-TAP)

- **I-TAP-01:** Perfis descrevem restrições de provisionamento e políticas de isolamento, não identidade de agentes.
- **I-TAP-02:** `networkPathId` nunca identifica circuito Tor, IP, relay individual, fingerprint de nó ou identificador de sessão.
- **I-TAP-03:** `environmentId` descreve uma configuração reproduzível e verificável (ex.: imagem imutável, digest de enclave TEE), nunca um hardware ou host único.
- **I-TAP-04:** `entityId` identifica uma entidade governada ou pool descentralizado de validadores, nunca um indivíduo ou endpoint de rede.
- **I-TAP-05:** Indisponibilidade de transporte não altera o estado lógico de verificação nem degrada o status de evidências armazenadas (I-BIS-07).
- **I-TAP-06:** Metadados temporais estão sujeitos a políticas de domínio (`batching`, `jitter`, `delay`) definidas em `evidenceMetadataPolicy` (I-TOR-07).
- **I-TAP-07:** Auditorias de conformidade de transporte não podem exigir nem induzir a desanonimização de participantes.

---

## 3. Perfis Canônicos de Transporte

| Perfil | Descrição e Regras | Efeito de Isolamento |
|---|---|---|
| `TOR_ONLY` | Conexões externas restritas exclusivamente a Onion Services; sem saídas diretas; sem DNS externo. | Isolamento máximo; tráfego nó-a-nó e cliente-nó via Onion |
| `TOR_OPTIONAL` | Tor utilizado preferencialmente; conexão direta permitida caso a política do domínio autorize. | Padrão flexível para nós públicos |
| `DIRECT` | Conexão TCP/QUIC direta sem passagem pela rede Tor. | Máxima performance; zero anonimato de transporte |
| `EXIT_PERMITTED` | Tráfego roteado via Tor com saída para a internet comum via Exit Nodes. | Exceção auditável; requer E2EE compulsório |
| `AIR_GAPPED` | Sem interfaces de rede físicas ou virtuais ativas; sincronização via mídia removível segura (sneakernet). | Máxima segurança física para raízes de confiança |

---

## 4. Schemas e Binding dos Atestados de Provisão

Todos os atestados utilizam o mesmo mecanismo de binding criptográfico da AKG-RFC-0002: serialização determinística em CBOR (RFC 8949 Core Deterministic Profile) do payload desprovido do campo `signature`, gerando o `canonicalPayloadDigest` via BLAKE3 e assinado via **ML-DSA-65**. O identificador do atestado (`attestationId`) é o CIDv1 do hash BLAKE3 do objeto assinado completo.

### 4.1 NetworkPathAttestation

```json
{
  "attestationVersion": 1,
  "attestationId": "cid:network-path-tor-only-v1",
  "profile": "TOR_ONLY",
  "constraints": {
    "allowDirectConnection": false,
    "allowExitNodes": false,
    "dnsResolution": "DISABLED",
    "circuitIsolation": "PER_ROLE",
    "circuitReuse": false,
    "metadataMinimization": true
  },
  "provisioning": {
    "provisionerEntityId": "cid:provisioner",
    "provisioningHash": "blake3:iac-hash",
    "configurationCid": "cid:torrc-firewall",
    "issuedAt": 1762100000,
    "validUntil": 1764788400
  },
  "binding": {
    "canonicalPayloadDigest": "blake3:...",
    "signatureAlgorithm": "ML-DSA-65",
    "signature": "..."
  }
}
```

#### Campos Expressamente Proibidos (Fail-Closed)
É estritamente proibida a inclusão dos seguintes campos no payload:
- `ipAddress`, `directIp`
- `onionAddress` (anunciado em camada de gossip, nunca no atestado estático de provisão)
- `relayFingerprint`, `guardFingerprint`
- `circuitId`, `streamId`
- `geographicLocation`, `countryCode`
- `hostName`, `operatorName`

#### Invariantes de NetworkPath (I-TAP-NB)
- **I-TAP-NB1:** `canonicalPayloadDigest` cobre exatamente os bytes CBOR do atestado sem `binding.signature`.
- **I-TAP-NB2:** `attestationId` cobre o objeto assinado completo.
- **I-TAP-NB3:** `profile` pertence ao enum canônico fechado (`DIRECT`, `TOR_ONLY`, `TOR_OPTIONAL`, `EXIT_PERMITTED`, `AIR_GAPPED`).
- **I-TAP-NB4:** `constraints` não pode conter variáveis voláteis ou identificadores de sessão efêmeros.
- **I-TAP-NB5:** `provisioningHash` compromete a receita declarativa de infraestrutura como código (IaC) e regras de firewall (nftables).
- **I-TAP-NB6:** `validUntil` é interpretado dinamicamente pelo avaliador; nunca muta o atestado histórico.

### 4.2 EnvironmentAttestation

```json
{
  "attestationVersion": 1,
  "attestationId": "cid:env-arkhe-sandbox-v2.1",
  "environmentClass": "SANDBOX",
  "measurement": {
    "kind": "IMAGE_OR_ENCLAVE_MEASUREMENT",
    "digest": "blake3:...",
    "measurementAlgorithm": "BLAKE3"
  },
  "isolation": {
    "filesystem": "READ_ONLY",
    "network": "TOR_ONLY",
    "processIsolation": "NAMESPACE",
    "secretAccess": "DENIED"
  },
  "provisioning": {
    "provisionerEntityId": "cid:provisioner",
    "configurationCid": "cid:sandbox-config",
    "issuedAt": 1762100000,
    "validUntil": 1764788400
  },
  "binding": {
    "canonicalPayloadDigest": "blake3:...",
    "signatureAlgorithm": "ML-DSA-65",
    "signature": "..."
  }
}
```

#### Invariantes de Environment (I-TAP-EB)
- **I-TAP-EB1:** `measurement.digest` compromete o estado imutável da imagem do container ou quote do enclave TEE.
- **I-TAP-EB2:** `secretAccess != "DENIED"` desqualifica categoricamente a evidência de elegibilidade para Classe A.
- **I-TAP-EB3:** `environmentId` identifica a classe de configuração, permitindo anonimato coletivo (*anonymity sets*).
- **I-TAP-EB4:** Múltiplos nós independentes podem e devem compartilhar o mesmo `environmentId` quando executam a mesma versão homologada de sandbox.
- **I-TAP-EB5:** Qualquer atualização na sandbox gera um novo `environmentId`.

### 4.3 EntityAttestation

```json
{
  "attestationVersion": 1,
  "attestationId": "cid:entity-verifier-pool-alpha",
  "entityClass": "VERIFIER_POOL",
  "governance": {
    "policyCid": "cid:entity-policy",
    "keyRotationPolicyCid": "cid:key-rotation-policy",
    "membershipProofCid": "cid:membership-proof",
    "validUntil": 1764788400
  },
  "binding": {
    "canonicalPayloadDigest": "blake3:...",
    "signatureAlgorithm": "ML-DSA-65",
    "signature": "..."
  }
}
```

#### Invariantes de Entity (I-TAP-XB)
- **I-TAP-XB1:** `entityId` é uma credencial de governança coletiva ou institucional, nunca uma identidade de pessoa física.
- **I-TAP-XB2:** `membershipProofCid` utiliza provas de conhecimento zero (ZKP) ou assinaturas de anel/grupo para evitar vazamento dos membros do pool.
- **I-TAP-XB3:** Rotação de chaves operacionais não altera a identidade da entidade governada.
- **I-TAP-XB4:** `entityClass` pertence ao enum fechado (`VERIFIER_POOL`, `FOUNDATION`, `AUDITOR_COLLECTIVE`, `INDIVIDUAL_OPERATOR`).

---

## 5. Isolamento Estrito de Circuitos por Papel Funcional (I-TOR-08 / I-TAP-C)

Em conformidade com a regra **I-TOR-08**, quando operando sob os perfis `TOR_ONLY` ou `TOR_OPTIONAL`, o nó DEVE instanciar e isolar circuitos Tor independentes para cada papel funcional ativo:

```text
+-----------------------------------------------------------------+
|                       ARKHE NODE DAEMON                         |
+-----------------------------------------------------------------+
        │                     │                     │
        ▼                     ▼                     ▼
 [RECEIVE_ROLE]        [RESOLVE_ROLE]        [PUBLISH_ROLE]
  Dedicated Circuit     Dedicated Circuit     Dedicated Circuit
  Onion Listener        Onion / SOCKS Fetch   Gossip / Push
  IsolateDestAddr       IsolateSOCKSAuth      IsolateDestAddr
```

### Regras de Isolamento (I-TAP-C):
- **I-TAP-C1:** Nenhum circuito Tor pode ser compartilhado entre papéis funcionais distintos.
- **I-TAP-C2:** Circuitos efêmeros não persistem após a conclusão da sessão lógica.
- **I-TAP-C3:** Falha ou saturação de latência em um papel não afeta o pipeline dos demais papéis.
- **I-TAP-C4:** O reuso de um mesmo circuito de recepção para emissão ou resolução de atestados constitui violação de perfil e rebaixa a elegibilidade da evidência produzida.

---

## 6. Matriz de Elegibilidade e Regras de Assessment

O motor de `IntegrationAssessment` (AKG-RFC-0002 §6) consome os atestados e aplica as seguintes regras determinísticas para qualificar evidências:

### 6.1 Matriz de Elegibilidade por Perfil

| Perfil | Elegibilidade Classe A | Condições Mandatórias de Validação | Tratamento de Falha |
|---|---|---|---|
| `TOR_ONLY` | **Sim (Padrão Ouro)** | `allowDirectConnection=false`, `allowExitNodes=false`, `dnsResolution=DISABLED`, `circuitIsolation=PER_ROLE`, `secretAccess=DENIED` | Rebaixado para Classe B ou Rejeitado |
| `TOR_OPTIONAL` | **Condicional** | Evidência gerada e publicada sob restrições idênticas a `TOR_ONLY` comprovadas no atestado de sessão. | Rebaixado para Classe B |
| `DIRECT` | **Condicional** | Exige ambiente com Enclave Seguro (TEE atestado), firewall com egress filtrado e autorização explícita na política. | Rebaixado para Classe B |
| `EXIT_PERMITTED` | **Não por padrão** | Criptografia de payload ponta-a-ponta (E2EE) comprovada; requer cláusula de exceção na política de quórum. | Rebaixado para Classe B / C |
| `AIR_GAPPED` | **Condicional (Raízes/Chaves)** | Hashes duplos de integridade e atestado de custódia física imutável. | Rebaixado para Classe C |

### 6.2 Regras do Avaliador de Elegibilidade (I-TAP-A)

- **I-TAP-A1:** O perfil de transporte por si só não concede aprovação; ele condiciona a elegibilidade dos atestados.
- **I-TAP-A2:** Atestados expirados (`validUntil < now`) provocam o rebaixamento dinâmico (`DOWNGRADE`) da evidência para Classe B ou C, mantendo o record histórico intacto (I-VR-10 / I-VR-E1).
- **I-TAP-A3:** Ambientes que não garantam isolamento de credenciais (`secretAccess != "DENIED"`) são imediatamente e categoricamente rejeitados (`REJECT("SECRET_ACCESS_NOT_DENIED")`).
- **I-TAP-A4:** Falhas temporárias de transporte nunca rebaixam a classificação epistêmica de um record já emitido e verificado (I-BIS-07).
- **I-TAP-A5:** Toda reclassificação ou rebaixamento ocorre na avaliação do assessment, preservando os bytes canônicos originais do `VerificationRecord`.

---

## 7. Descoberta e Gossip sob Tor (I-TOR-10)

Para preservar a privacidade de rede e evitar que o DHT se torne um oráculo observacional:
1. Em `TOR_ONLY`, o daemon desativa a participação no DHT global (`dhtParticipant: false`).
2. A descoberta inicial é ancorada em *Bootstrap Onions* autenticados (publicados em canais fora da rede Tor: repositório Git assinado, IPFS, ou transações de ancoragem Bitcoin/CAL).
3. Após o bootstrap, a propagação de nós e de atestados ocorre exclusivamente através de tópicos fechados de GossipSub via Onion Services locais, utilizando chaves de tópicos periodicamente rotacionadas.
4. Anúncios de peer contêm apenas o endereço `.onion` e os CIDs dos atestados de provisão, omitindo categoricamente qualquer menção a endereços IP ou portas diretas (I-TOR-05).

---

## 8. Tratamento de Indisponibilidade de Rede (I-TAP-U)

Em alinhamento direto com o **I-BIS-07** da AKG-RFC-0002:

```text
SE o circuito Tor cair ou o serviço Onion ficar temporariamente indisponível:
    1. O VerificationRecord permanece válido e íntegro no armazenamento local.
    2. O IntegrationAssessment mantém o último veredito válido no cache.
    3. Nenhuma transição para UNVERIFIED, INSUFFICIENT, CONTESTED ou EXPIRED é gerada por perda de link.
    4. A rotina de publicação aguarda o restabelecimento do circuito de forma assíncrona.
    5. No restabelecimento, o record é propagado com seu observedAt original estritamente preservado.
```

---

## 9. Vetores de Teste Normativos (TAP)

| Vetor | Perfil / Cenário | Validação de Atestado | Resultado no Assessment |
|---|---|---|---|
| **TAP-01** | `TOR_ONLY` com DNS bloqueado e isolamento por papel | Atestado íntegro e assinado | `CLASS_A_ELIGIBLE` |
| **TAP-02** | `TOR_ONLY` com DNS externo ativo (`dnsResolution != DISABLED`) | Atestado inválido por violação de restrição | `DOWNGRADE` (Não elegível para Classe A) |
| **TAP-03** | Múltiplos nós compartilhando o mesmo `environmentId` | Imagem/sandbox idêntica | Válido; conjunto de anonimato preservado |
| **TAP-04** | `networkPathId` contendo endereço IP ou identificador de relay | Violação de formato | `REJECT` imediato por vazamento de topologia |
| **TAP-05** | Compartilhamento de circuito entre recepção e publicação | Violação de I-TOR-08 | `DOWNGRADE` para Classe B |
| **TAP-06** | Circuito cai antes da transmissão do record | Falha transitória de transporte | Record preservado; status lógico inalterado |
| **TAP-07** | Transmissão de record 12 horas após `observedAt` | Retransmissão com batching | Válido; `observedAt` preservado e aceito |
| **TAP-08** | Auditor externo exige endereço IP ou fingerprint de relay | Requisito ilegal segundo o protocolo | Auditoria rejeitada; protocolo não desanonimiza |

---

## 10. Conclusão e Próximos Passos

A **AKG-RFC-0003** complementa a infraestrutura iniciada pela **AKG-RFC-0001** e pela **AKG-RFC-0002**, permitindo que sistemas autônomos, agentes e validadores operem com privacidade de transporte militar sem comprometer em um único byte a rastreabilidade, auditabilidade ou imutabilidade do plano de evidência Arkhe.
