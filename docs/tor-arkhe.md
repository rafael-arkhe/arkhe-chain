# Tor e Arkhe

**Versão:** v1.1
**Data:** 2026-11-03
**Status:** PROPOSAL
**Changelog v1.1:** Perfis de transporte (`DIRECT / TOR_OPTIONAL / TOR_ONLY / EXIT_PERMITTED`); Invariantes I-TOR-07 (metadados evidenciais), I-TOR-08 (isolamento de circuito), I-TOR-09 (DNS sob Tor), I-TOR-10 (DHT sob Tor); correção da diferenciação onion-only vs. exit na tabela de riscos; `dhtParticipant: false` como default no perfil `TOR_ONLY`; política explícita de metadados de evidência.

---

## 1. Princípio

```text
Tor protege o caminho.
Arkhe prova o evento.
```

A rede Tor pode integrar o Arkhe como **camada de transporte anônimo opcional**, não como raiz de confiança. Ela é útil para proteger quem acessa, publica ou observa a rede; não substitui receipts, MMR, governança nem validação de capacidade.

Tor pode ocultar endereço IP, localização aproximada e padrão de conexão. Ele não prova que uma inferência ocorreu, que um modelo foi executado ou que uma decisão de governança é legítima. Essas propriedades continuam pertencendo estritamente ao plano de evidência do Arkhe.

---

## 2. Papel do Tor

| Função | Tor no Arkhe | Observações |
|---|---|---|
| Transporte anônimo | Sim | Camada de transporte opcional |
| Acesso a onion services | Sim | Comunicação direta nó-a-nó e cliente-nó |
| Publicação de manifesto/receipt | Sim, com cautela | Sujeito a políticas de metadados |
| Descoberta de peers | Parcial | Limitado em `TOR_ONLY` (GossipSub fechado) |
| Raiz de confiança | Não | Epistemicamente nulo |
| Substituto de AFiR | Não | Não substitui recibos criptográficos |
| Substituto de MMR | Não | Estrutura de dados preservada intacta |
| Prova de identidade | Não | Endereço onion não é identidade Arkhe |
| Proteção contra payload vazado | Não | Exige criptografia ponta-a-ponta (E2EE) |
| Proteção de metadados do plano de evidência | Não | Sujeito a I-TOR-07 |

---

## 3. Arquitetura Recomendada

```text
Aplicação / Agente
        ↓
    Arkhe SDK
        ↓
Tor SOCKS / Onion Service
        ↓
libp2p / HTTP / gRPC / WSS
        ↓
       TCP
        ↓
   Tor network
        ↓
    Internet
```

O Arkhe trata Tor como um **transport profile**:

```json
{
  "transportProfile": "TOR_ONLY",
  "onionService": true,
  "socks5": "127.0.0.1:9050",
  "directConnections": "DISABLED",
  "exitConnections": "DENIED",
  "dns": "TOR_RESOLVED_ONLY",
  "dhtParticipant": false,
  "circuitIsolation": {
    "inference": true,
    "receiptPublication": true,
    "checkpointWatching": true,
    "gossip": true
  },
  "evidencePlane": "UNCHANGED",
  "evidenceMetadataPolicy": {
    "batchReceipts": true,
    "delayPublications": "OPTIONAL",
    "timestampGranularity": "DOMAIN_POLICY"
  }
}
```

---

## 4. Perfis de Transporte

| Perfil | Uso | Padrão |
|---|---|---|
| `DIRECT` | Rede aberta, sem Tor | Não recomendado para participantes sensíveis |
| `TOR_OPTIONAL` | Tor quando disponível; conexão direta permitida | Padrão para nós públicos |
| `TOR_ONLY` | Nenhuma conexão direta; apenas onion services | Padrão para participantes sensíveis |
| `EXIT_PERMITTED` | Tor com saída para internet comum | Exceção auditável |

### Regras dos Perfis
- `TOR_ONLY` não usa exit nodes para tráfego Arkhe nó-a-nó.
- `EXIT_PERMITTED` exige criptografia ponta a ponta (E2EE) irrestrita.
- `TOR_ONLY` desabilita qualquer resolução DNS externa (`dns: "TOR_RESOLVED_ONLY"` / I-TOR-09).
- `TOR_ONLY` desabilita participação direta no DHT por padrão (`dhtParticipant: false` / I-TOR-10).
- Perfis são formalmente declarados no manifesto do nó e são auditáveis.

---

## 5. Escopo de Tráfego

### 5.1 O que pode passar pelo Tor

| Tráfego | Pode usar Tor? | Observações |
|---|---|---|
| Requisição de inference | Sim | Anonimato de cliente/origem |
| Resposta de inference | Sim | Ressalva de fingerprint de tamanho (§7) |
| Download de chunks | Sim, com custo alto | Latência elevada; throughput reduzido |
| Publicação de receipt | Sim | Requer política de metadados temporais (I-TOR-07) |
| Anúncio de manifest | Sim | Minimiza correlação de infraestrutura |
| GossipSub | Sim, com limitações | Em tópicos fechados com chaves rotativas |
| Checkpoint anchor | Sim | Observação passiva e publicação de âncoras |
| Settlement on-chain | Depende da wallet/rede | Depende do suporte a SOCKS5 da rede externa |

### 5.2 O que NÃO deve passar pelo Tor

| Tráfego | Motivo |
|---|---|
| Chave privada | Nunca; chaves nunca trafegam em rede sob nenhuma hipótese |
| Payload não criptografado | Tor não cifra ponta a ponta por si só |
| Dados sensíveis sem E2EE | Exit node (em `EXIT_PERMITTED`) pode observar tráfego em texto claro |
| Assinatura de governança sem política | Pode expor padrão de decisão e timing temporal |

Tor protege o transporte, mas não substitui criptografia ponta a ponta. O Arkhe já separa evidência de payload: receipts carregam hashes e assinaturas, não prompts nem outputs.

---

## 6. Onion Services no Arkhe

Um nó Arkhe pode expor endpoints dedicados:

```text
arkhe-node.onion
├── HTTP/gRPC inference endpoint
├── Receipt announcement endpoint
├── Manifest/chunk endpoint
└── Checkpoint watcher endpoint
```

### Vantagens:
- Nó recebe inference sem revelar seu endereço IP.
- Cliente acessa serviços sem revelar localização física ou de rede.
- Watchers observam checkpoints com menor exposição e sem identificação de IP.
- Publicadores distribuem manifests com menor correlação de identidade de infraestrutura.

### Limitações:
- Latência maior; throughput menor.
- Descoberta P2P descentralizada fica mais restrita (mitigada por bootstrap onions e gossip fechado).
- Alguns relays da rede podem ser hostis ou monitorados.
- O endereço onion não constitui uma identidade persistente verificável por si só (I-TOR-02).

---

## 7. Integração com libp2p

No Arkhe, Tor deve atuar como uma camada de transporte sob o libp2p, não como substituição do DHT:

```text
libp2p transport:
├── TCP direto
├── QUIC direto
├── WebSocket
└── Tor SOCKS / Onion
```

A descoberta continua podendo usar DHT e GossipSub, mas o nó precisa evitar vazar seu endereço real em anúncios. Em `TOR_ONLY`, o padrão obrigatório é **não participar do DHT** (I-TOR-10):

```json
{
  "peerAnnouncement": {
    "onionAddress": "abcdef...onion",
    "announceDirectIp": false,
    "announceRelay": false,
    "dhtParticipant": false
  }
}
```

*Nota de implementação:* O libp2p define multiaddrs `/onion3`, mas o transporte nativo sobre Tor é experimental. A abordagem pragmática e robusta é a execução de um Onion Service local terminando em um listener local (loopback), com anúncio do endereço `.onion` via canais de gossip ou bootstrap directory.

---

## 8. Evidência Permanece Intacta

Mesmo sobre Tor, o fluxo evidencial do Arkhe permanece imutável e independente:

```text
input_hash
  → inference
  → output_hash
  → AFiR receipt
  → MobileWER
  → MMR append
  → checkpoint
  → WormGraph Evidential
```

O Tor pode ocultar **quem** enviou ou recebeu; o Arkhe continua provando **o que aconteceu** e **qual artefato/versionamento está envolvido**.

---

## 9. Metadados Evidenciais — Fora do Escopo de Tor

Esta é a limitação central declarada explicitamente pelo sistema:

Receipts, MMR appends e checkpoints carregam timestamps e padrão temporal de publicação. Um observador que assiste ao fluxo de receipts de um nó obtém um sinal comportamental — quando ele publica, com que frequência, em que ritmo diverge ou ancora. Esse sinal é gerado acima do transporte e sobrevive inteiramente ao Tor.

**Consequência:** Transporte anônimo + evidência pública = anonimato de rede com padrão de comportamento exposto. A política de mitigação (batching, jitter, atraso deliberado, granulação temporal e padding de tamanho) é decisão de domínio configurada em `evidenceMetadataPolicy`, não uma propriedade automática do transporte.

---

## 10. Análise de Riscos e Mitigações

| Risco | Modo | Declaração / Mitigação |
|---|---|---|
| Guard/relay hostil | Onion-only | Rotação regular de circuitos; múltiplos caminhos independentes |
| Exit node observa tráfego | Exit-permitted | Criptografia ponta a ponta (E2EE) obrigatória; perfil como exceção auditável |
| Circuito global correlacionável | Ambos | Isolamento estrito de circuito por papel funcional (I-TOR-08) |
| Resolução DNS fora do Tor | Ambos | `TOR_RESOLVED_ONLY` / Bloqueio absoluto de DNS externo (I-TOR-09) |
| Onion address vinculada a identidade | Ambos | Separação estrita entre chaves de rede e chaves de identidade (ML-DSA-65) |
| Correlação temporal | Ambos | Políticas de batching, jitter e atraso de publicação |
| DHT como oráculo de observação | Ambos | `dhtParticipant: false` em `TOR_ONLY` (I-TOR-10); descoberta por gossip fechado |
| DHT vaza endereço real | Ambos | Proibição de anúncio de IP direto quando em perfil anônimo (I-TOR-05) |
| Fingerprint de tamanho | Ambos | E2EE esconde conteúdo, não volume; padding e limitação de chunks |
| Metadados evidenciais | Ambos | Tráfego gerado acima do transporte; governado por política de domínio (I-TOR-07) |
| Latência inviabiliza inferência | Ambos | Uso de Tor para mensagens de controle/manifests; modelo híbrido para chunks |
| Falsa sensação de anonimato | Ambos | Tor não protege metadados aplicacionais nem semântica de evidência |

**Distinção Fundamental de Modos:**
- **Onion-Only (cliente → Tor → onion do nó):** Não utiliza nenhum exit node. A superfície de ataque limita-se a guard/relays e análise de tráfego/tempo.
- **Exit (cliente → Tor → internet comum):** Introduz o exit node como potencial interceptor em texto claro, exigindo E2EE mandatório. `EXIT_PERMITTED` é uma exceção auditável, nunca o padrão.

---

## 11. Invariantes Normativos (I-TOR)

- **I-TOR-01:** Tor é transporte opcional, não raiz de confiança.
- **I-TOR-02:** Onion address não é identidade Arkhe.
- **I-TOR-03:** Evidência Arkhe permanece válida com ou sem Tor.
- **I-TOR-04:** Payload sensível exige criptografia ponta a ponta (E2EE) independente.
- **I-TOR-05:** Nenhum anúncio deve vazar IP direto quando o perfil é `TOR_ONLY`.
- **I-TOR-06:** Falha de Tor é falha de conectividade, não de validade evidencial.
- **I-TOR-07:** Metadados do plano de evidência (timestamps, ritmo de publicação, tamanho de receipts) estão fora do escopo de proteção de Tor. A política de publicação de evidência (batching, atraso, granulação temporal) é decisão de domínio, não propriedade automática do transporte.
- **I-TOR-08:** Quando o perfil é `TOR_ONLY` ou `TOR_OPTIONAL`, tráfego de papéis distintos (inferência, publicação de receipt, checkpoint watching, gossip) DEVE usar circuitos isolados.
- **I-TOR-09:** Nenhuma resolução DNS de peers DEVE ocorrer fora do Tor quando o perfil é `TOR_ONLY`. Endereços `.onion` são isentos por construção.
- **I-TOR-10:** Em `TOR_ONLY`, `dhtParticipant` DEVE ser `false` por padrão. A descoberta deve ocorrer por GossipSub de onion addresses em tópicos fechados, com chaves de tópico rotativas.

---

## 12. Casos de Uso

### 12.1 Usuário em Rede Hostil
```text
Usuário → Tor → Arkhe onion node → inference
```
Protege localização física e tráfego de acesso. Não protege o padrão temporal de publicação de receipts emitidos pelo nó (sujeito a I-TOR-07).

### 12.2 Publicador de Modelo
```text
Publisher → Tor onion → Manifest / Chunks
```
Reduz correlação entre identidade pública do publicador e infraestrutura de servidores. Chunks volumosos utilizam canal direto ou tolerância explícita de latência.

### 12.3 Watcher de Checkpoints
```text
Watcher → Tor → Checkpoint topic
```
Permite monitorar divergência e validar consistência de MMR sem expor o endereço de rede do observador. Opera em circuito isolado do tráfego de inferência (I-TOR-08).

### 12.4 Governança Sensível
```text
Governance participant → Tor → Arkhe
```
Reduz a exposição de rede e metadados topológicos de votantes, mas não substitui identidade governada, credenciais de quórum ou assinaturas canônicas.

---

## 13. Regra Final

> **Tor protege o caminho; Arkhe prova o evento.**
> Tor não anonimiza metadados gerados pelo plano de evidência. Em `TOR_ONLY`, o nó não usa exit nodes, não resolve DNS externo, não participa do DHT público e isola circuitos por papel funcional. A falha de transporte nunca é falha de validade: a evidência permanece válida com ou sem Tor.

A divisão axiomática de camadas:
```text
Tor = privacidade de transporte de rede
Arkhe = provenance, integridade e governança
Bitcoin / CAL = ancoragem externa imutável
Quórum humano = decisão soberana
```
