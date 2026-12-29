# Ambiente Containerizado de Simulação Aérea 3D (`ops/aerial-sim`)

Este diretório provisiona um ambiente containerizado reproduzível (Docker e Docker Compose) executando **`learnsyslab/gym-pybullet-drones`** em física 3D headless (`PyBullet DIRECT`) — com perfil opcional **`px4-sitl`** para **`PX4-Autopilot` SITL** — destinado a testes determinísticos de trajetória 3D, controle **PID / Angle** e injeção de falha de enlace (*failsafe* com corte imediato de empuxo).

## Segurança e Guardrails do Container

- **Imagem base pinada por digest SHA-256:** `mirror.gcr.io/library/python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2`.
- **Dependência upstream pinada por commit SHA-40:** `learnsyslab/gym-pybullet-drones` no commit `cb844bf22426e1ccbc3011a14c61f87e4887978f`.
- **Execução não-root e sem segredos:** usuário dedicado `arkhe` (UID `10001`), build multi-stage sem compiladores no estágio final, `read_only: true`, `cap_drop: [ALL]` e `no-new-privileges:true` no Compose.
- **Portas opcionais restritas a loopback:** o perfil `px4-sitl` vincula portas MAVLink/lockstep exclusivamente em `127.0.0.1`.
- **Nota de segurança física (bancada FPV/robótica aérea):** esta simulação 3D valida a lógica de controle e *failsafe* em software; em hardware real permanecem obrigatórias todas as travas de bancada (hélices removidas, *smoke stopper*, antena VTX conectada e teste real de *failsafe* desligando o rádio).

## Contrato de Entrada e Saída de Episódio

O contrato *fail-closed* está definido em [`contract.py`](contract.py) e documentado no esquema [`episode-contract.schema.json`](episode-contract.schema.json) (`schema_version = "arkhe.aerial_sim.episode.v1"`):

- **Entrada (`EpisodeInputContract`):** `seed` fixo, `control_mode` (`pid` ou `angle`), `trajectory` (`hover`, `circle`, `waypoints`), `drone_model` (`cf2x`, `cf2p`), `physics` (`pyb`, `pyb_drag`, `pyb_gnd`), frequências `sim_freq_hz` e `ctrl_freq_hz` (múltiplo exato), `steps`, `initial_xyz`, `target_altitude_m`, `circle_radius_m`, `max_tilt_rad` e `link_loss_step` opcional.
- **Saída (`EpisodeOutputContract`):** telemetria passo a passo (`TelemetrySample`), métricas de erro de posição e inclinação máxima, resumo verificável de *failsafe* (`FailsafeSummary`, incluindo `thrust_cutoff_verified`, `cutoff_latency_steps` e `max_rpm_after_link_loss`) e digest determinístico `episode_sha256`.

## Uso com Docker e Docker Compose

```bash
# 1. Construir a imagem multi-stage pinada por digest SHA-256
docker compose -f ops/aerial-sim/docker-compose.aerial-sim.yml build aerial-sim

# 2. Validar o contrato de entrada/saída dentro do container
docker compose -f ops/aerial-sim/docker-compose.aerial-sim.yml run --rm aerial-sim \
  /workspace/ops/aerial-sim/contract.py --self-check

# 3. Executar episódio determinístico com injeção de perda de enlace no passo 48
mkdir -p ops/aerial-sim/output
docker compose -f ops/aerial-sim/docker-compose.aerial-sim.yml run --rm aerial-sim \
  /workspace/ops/aerial-sim/run_episode.py \
  --seed 42 --mode pid --trajectory hover --steps 96 --link-loss-step 48 \
  --output /output/link-loss-report.json

# 4. Rodar a suíte de testes de integração 3D completa dentro do container
docker compose -f ops/aerial-sim/docker-compose.aerial-sim.yml run --rm aerial-sim \
  -m unittest /workspace/scripts/tests/test_aerial_sim.py -v
```

### Perfil Opcional `px4-sitl`

```bash
# Requer checkout local do PX4-Autopilot apontado por ARKHE_PX4_SRC_DIR
ARKHE_PX4_SRC_DIR=/caminho/para/PX4-Autopilot \
  docker compose -f ops/aerial-sim/docker-compose.aerial-sim.yml --profile px4-sitl up -d px4-sitl
```

## Trade-offs

- **Prós:** física 3D completa com `PyBullet` e API compatível com evolução futura para aprendizado por reforço e autonomia (`aerial_gym_simulator`).
- **Contras:** build e execução mais pesados do que um harness headless puramente analítico; por isso, a suíte de CI rápida valida contrato, hardening e máquina de estados *fail-closed* em Python stdlib, enquanto os testes de integração 3D completos executam dentro do container `Dockerfile.aerial-sim`.
