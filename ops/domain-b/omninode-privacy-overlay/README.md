# Overlay de Privacidade do OmniNode (Domínio B — Tor + WireGuard)

Este diretório contém exclusivamente os manifestos operacionais de **Domínio B** para acoplar o `omninode-service` aos sidecars oficiais `tor` e `wireguard` sob política *fail-closed* anti-vazamento de IP/DNS (`I-06`, `P2P-AC13..AC15`).

## Arquitetura (Domínio B apenas)

- **Sidecar `wireguard` (`wg0`):** estabelece o túnel cifrado de camada 3 na interface `wg0` (`UDP/51820`), sem expor portas de entrada em clearnet.
- **Sidecar `tor` (`127.0.0.1:9050`):** expõe proxy SOCKS5 exclusivamente em *loopback* com isolamento de circuitos (`IsolateClientAddr`, `IsolateDestAddr`, `IsolateDestPort`) e `DNSPort 0`.
- **Verificador Rust em `omninode-service` (`PrivacyOverlayPolicy` + `OverlayProbe`):**
  - Substitui o dialer TCP direto quando `OMNINODE_PRIVACY_MODE != standard`.
  - Valida `OMNINODE_ALLOW_CLEARNET_FALLBACK=false` (rejeita inicialização se ativado fora de `standard`).
  - Executa sonda SOCKS5 real em `127.0.0.1:9050` (`P2P-AC13`) e inspeção da interface `wg0` via `/sys/class/net/wg0/{operstate,flags}` (`P2P-AC14`).
  - Bloqueia qualquer fallback clearnet (`I-06`, `P2P-AC15`) e degrada `/readyz` para `503` imediatamente em caso de queda do sidecar.
- **Verificador de handshake KYA/BSL (`--require-kya-handshake` / `OMNINODE_REQUIRE_KYA_HANDSHAKE=true`):**
  - Instancia `KyaStatusAdmissionVerifier` no bootstrap e falha fechado caso `OMNINODE_KYA_TRUSTED_PRINCIPALS`, `OMNINODE_KYA_EXPECTED_AUDIENCE` ou `OMNINODE_KYA_REQUIRED_ACTION` estejam ausentes.

## Manifestos incluídos

- `k8s/deployment.yaml`: `Deployment` no namespace `arkhe-domain-b` com os containers `omninode`, `tor` e `wireguard` compartilhando o mesmo *network namespace* do Pod.
- `k8s/network-policy.yaml`: `NetworkPolicy` `default-deny` (Ingress/Egress vazios) combinada com regra explícita que libera apenas saída `UDP/51820` para o endpoint WireGuard configurado, bloqueando DNS clearnet (`53`) e qualquer saída clearnet direta.
- `systemd/arkhe-omninode-wg.service`, `systemd/arkhe-omninode-tor.service`, `systemd/arkhe-omninode.service`: unidades `systemd` com `BindsTo=` e `Requires=` para encerramento imediato (*fail-closed*) caso qualquer sidecar caia.

## Validação local

```bash
cargo test -p omninode-service --test privacy_overlay_guard --locked
python3 scripts/check_sensitive_port_exposure.py
```
