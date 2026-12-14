# Adaptador nativo unificado

Modo: trial. Estado: INCOMPLETE. Recibos: 11/22.

`sealed=false`; `runtime_verified=false`. Cobertura dinâmica completa do Seccomp e revisão dos filtros herdados permanecem obrigatórias.

- esperados exatamente 22 recibos ordenados
- falha de comando (código 125):
```text
time="2026-10-20T13:51:34-03:00" level=warning msg=""/" is not a shared mount, this could cause issues or missing mounts with rootless containers"
Error: could not find free subnet from subnet pools
```
