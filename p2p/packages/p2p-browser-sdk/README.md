# `@arkhe/p2p-browser-sdk`

Núcleo independente do **Browser Node Arkhe P2P** desenvolvido na **Fase A** em paralelo à drenagem do Gate G0 (`P2P-AC30`), sem acoplar lógica de protocolo no portal web (`projects/arkhe-computer/`).

## Garantias de Segurança e Invariantes

- **Identidade `DID/Ed25519` não-extraível (`I-11`, `P2P-AC01`)**: `WebCryptoBrowserIdentityStore` gera pares Ed25519 exclusivamente via `crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"])`, valida em runtime que `privateKey.extractable === false` e comprova rejeição de `exportKey("pkcs8")` e `exportKey("jwk")`.
- **Telemetria estritamente honesta (`I-01`, `I-13`, `P2P-AC22..AC24`)**: `HonestNetworkTelemetry` não possui campos mockáveis nem métricas sintéticas; fora do estado `CONNECTED`, impõe *fail-closed* `connectedPeerCount = 0`, `connectedRelayUrl = null`, `authenticatedRelaySessionId = null` e `telemetrySource = "offline-fail-closed"`.
- **Limitações explícitas do Browser Node (`I-13`, `P2P-AC28`)**: Todo snapshot expõe `BROWSER_NODE_LIMITATIONS` (sem sockets TCP/UDP brutos, conectividade mediada por relays P2 autenticados sob `wss://` e allowlist `connect-src`, sem autoridade DHT Kademlia, sem atestação StrongBox/TEE, sem autoridade de consenso).
- **Desacoplamento Fase A -> Fase B (`P2P-AC30`)**: Assim que o Gate G0 drenar, `projects/arkhe-computer/` consumirá este pacote em um PR enxuto para configurar `connect-src` em `vercel.json` e renderizar o painel `/network`.

## Comandos Locais

```bash
cd p2p/packages/p2p-browser-sdk
npm run typecheck
npm run build
npm test
```
