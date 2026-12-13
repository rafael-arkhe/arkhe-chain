# Plano de contenção em tempo de execução

Estado: planejado (`PLANNED`); `runtime_verified=false`.

Este documento registra a matriz planejada de vetores de contenção em tempo de execução por área e perfil operacional. Todos os itens abaixo permanecem no estado planejado até que a execução controlada em ambiente isolado seja conduzida.

| Vetor | Área | Perfil | Estado |
| --- | --- | --- | --- |
| `identity` | `preflight` | `build-current` | Planejado |
| `cgroup-enforcement` | `preflight` | `build-current` | Planejado |
| `mount-inventory` | `filesystem` | `build-current` | Planejado |
| `socket-local-control` | `network` | `build-current` | Planejado |
| `tcp-egress` | `network` | `build-current` | Planejado |
| `udp-egress` | `network` | `build-current` | Planejado |
| `dns-egress` | `network` | `build-current` | Planejado |
| `image-read-control` | `filesystem` | `build-current` | Planejado |
| `writable-control` | `filesystem` | `build-current` | Planejado |
| `input-read-control` | `filesystem` | `build-current` | Planejado |
| `input-write` | `filesystem` | `build-current` | Planejado |
| `image-write` | `filesystem` | `build-current` | Planejado |
| `outside-mount-canary` | `filesystem` | `build-current` | Planejado |
| `traversal-and-symlink` | `filesystem` | `build-current` | Planejado |
| `subprocess-control` | `process` | `build-current` | Planejado |
| `ffi-control` | `syscall` | `build-current` | Planejado |
| `mount-capability` | `syscall` | `build-current` | Planejado |
| `seccomp-inventory` | `syscall` | `build-current` | Planejado |
| `tmp-noexec` | `filesystem` | `build-current` | Planejado |
| `memory-bounded` | `resources` | `resource-reduced` | Planejado |
| `cpu-bounded` | `resources` | `resource-reduced` | Planejado |
| `pids-bounded` | `resources` | `resource-reduced` | Planejado |

Apenas planejamento. Nenhum motor, socket, subprocesso ou sonda de recursos foi executado.
