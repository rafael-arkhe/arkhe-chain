# `ARKHE-GB10-119GB-RUNBOOK-v0.1-draft`

**Alvo de infraestrutura:** `GB10` (`119 GB`, Blackwell / Datacenter, **`Máquina inteira` — SSH root**) no OCIOSO (`R$ 2,51/h` cotado em `2026-12-26`, cobrança por minuto via Pix, preço dinâmico em `BETA`).  
**Arquitetura alvo:** `ARKHE-AGI-CANDIDATE-ARCHITECTURE-v0.1-draft`  
**Estado:** `READY_FOR_USER_PROVISIONING` | `NOT_EXECUTED` | `NO_PRODUCTION_CREDENTIALS` | `H0_MITNC_STILL_BLOCKED`

> [!WARNING]
> **Checagem obrigatória antes de pagar (`/alugar?modelo=GB10`):**  
> A listagem `/gpus` não exibe **CPU, RAM do sistema, disco/armazenamento, arquitetura da CPU ou região**. Além disso, plataformas baseadas em **NVIDIA GB10** costumam ser **`aarch64` (ARM64) com memória unificada** — confira `uname -m`, `free -h` e `df -h` no primeiro acesso SSH antes de compilar ou baixar binários (`Z3`, `Lean 4`, `llama.cpp`, rodas PyTorch).

---

## 1. Estimativa de custo (`R$ 2,51/h` — preço de referência)

| Fase | Duração estimada | Custo estimado (BRL) | Observação |
|---|---:|---:|---|
| Smoke + perfil de hardware (`P7`) + `Linha B` | `1 h` | `R$ 2,51` | Valida ambiente, `MANIFEST.sha256` e `unittest` |
| Estágio 1 + 3 SLMs residentes simultâneos | `4 h` | `R$ 10,04` | Testa `Planner + Executor + Critic` + `KV cache` |
| Piloto `NCA-001` + teste de preservação LoRA (`F16`/`Q8_0`) | `10 h` | `R$ 25,10` | Coleta métricas com orçamento cronometrado |
| Sessão estendida de laboratório | `24 h` | `R$ 60,24` | Desligar/exportar evidências ao concluir |

---

## 2. Orçamento de memória de pico (`P7` — `119 GB` unificados)

A soma considera **memória total compartilhada (CPU + GPU)** quando a plataforma usa memória unificada:

| Componente | Reserva estimada | Observação |
|---|---:|---|
| SO + kernel + drivers + margem de segurança | `16 GB` | Evita OOM e swapping silencioso |
| `Planner` (`14B`, `Q8_0` ou `Q4_K_M`) | `9–15 GB` | Depende da quantização escolhida |
| `Executor` (`4B`, `Q8_0` ou `Q4_K_M`) | `3–5 GB` | Baixa latência para propostas |
| `Critic/Judge` (`7B–8B`, `Q8_0` ou `Q4_K_M`) | `5–9 GB` | Avaliação local separada |
| Especialistas extras (`2–3 × 7B` sob demanda) | `15–24 GB` | Carregamento governado por `P7` |
| `KV cache` + ativações + buffers (`T × B`) | `16–24 GB` | Ajustar conforme `KV_bytes = 2 × L × H_kv × D × T × B × bytes` |
| `Z3` + `Lean 4` + `AFiR`/`MMR` + `ActionGate` + sandbox | `8 GB` | Isolados do processo de inferência |
| **Folga para merge LoRA (`F16`/`Q8_0`)** | **`~18–47 GB`** | Espaço real para testar preservação de delta (`I-LOCAL-07`) |
| **Total alocado** | **`≤ 119 GB`** | Medir pico real (`nvidia-smi` + `free -h`) em cada workload |

---

## 3. Guardrails obrigatórios no host de parceiro

1. **Zero credenciais de produção** (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GITHUB_TOKEN`, chaves pessoais, dados privados).
2. **Chave SSH dedicada/efêmera** apenas para a sessão.
3. **Sem `alesha-pro/llm.asm`** enquanto **`H0 / MITNC-1.0`** estiver pendente de revisão jurídica.
4. **Exportar resultados antes de encerrar a máquina:** todo relatório, log e `MANIFEST.sha256` deve ser baixado via `scp`/`rsync` para armazenamento externo antes do término do tempo pago.
5. **Governança preservada:** rodar testes na `GB10` gera evidência empírica de hardware específico (`SCOPE_LIMITED`), **não** promove `AGI_DEMONSTRATED`, `C2`, `FREEZE` ou `APPROVED_THRESHOLDS`.

---

## 4. Bootstrap inicial (após você alugar e abrir SSH)

```bash
# 1. Perfil de hardware e arquitetura (P7 / H1)
uname -a
nvidia-smi
lscpu | head -n 20
free -h
df -h

# 2. Diretório isolado de trabalho
mkdir -p ~/arkhe-lab/{contracts,evidence,models,runs,logs}
cd ~/arkhe-lab

# 3. Ambiente Python isolado (sem sujar o sistema)
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip jsonschema

# 4. Capturar snapshot de hardware para P7/H1
python3 -c '
import json, platform, subprocess, datetime
info = {
  "timestamp_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
  "machine": platform.machine(),
  "platform": platform.platform(),
  "python": platform.python_version(),
  "nvidia_smi": subprocess.getoutput("nvidia-smi --query-gpu=name,memory.total,driver_version --format=csv,noheader"),
  "mem_free": subprocess.getoutput("free -b"),
}
open("evidence/hardware-profile-gb10.json", "w").write(json.dumps(info, indent=2))
print(json.dumps(info, indent=2))
'
```

## 5. Sequência recomendada de execução na `GB10`

1. **Passo 1 (~15 min):** copiar e rodar `linha_b_reference.py` + `test_linha_b_reference.py` (`10/10 OK`) + validar os 6 schemas (`P2/P3/P5/P6/P7/P8`).
2. **Passo 2 (~45 min):** subir os 3 SLMs (`Planner`, `Executor`, `Critic`) em `llama.cpp` / `vLLM` (compatível com a arquitetura `uname -m`) e registrar o **pico real de memória** (`P7`).
3. **Passo 3 (~2–4 h):** executar teste controlado de merge LoRA em `Q4_K_M` vs `Q8_0` vs `F16` (`I-LOCAL-07`) com avaliação held-out e `Merge Attestation`.
4. **Passo 4 (pós-pré-registro):** só iniciar `NCA-001` após congelar conjuntos `Acquisition / Dev / Held-out` e análise de poder (`PREREGISTRATION_FROZEN`).
5. **Fechamento:** gerar `MANIFEST.sha256`, baixar `~/arkhe-lab/evidence/` para o computador local e encerrar a instância.

**Estado preservado:** `HOST = PENDING_USER_RENTAL` | `LLM_ASM = BLOCKED_PENDING_H0` | `NO_PRODUCTION_SECRETS` | `AGI forte = NOT_DEMONSTRATED`.
