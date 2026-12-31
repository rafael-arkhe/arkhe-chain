# Reality Compiler (`python/reality_compiler/`)

Implementação canônica única do Reality Compiler (`REALITY-COMPILER-ARCHITECTURE-v0.1-draft`) em `rafael-arkhe/arkhe-chain`, sem dependências externas obrigatórias (`stdlib-only`).

O catálogo normativo `CANONICAL_RC_CATALOG` (`RC-M01..M12`, `RC-I01..I16`, `RC-T001..T016`, `RC-AC01..AC25`) é definido em [`ir_contracts.py`](./ir_contracts.py) e reexportado por [`__init__.py`](./__init__.py).

## Catálogo de Perfis `RealityIR.Physical` — Domínio EMW (Frentes 1–7)

### Frentes 1–4 — Ativas e Protegidas por Gate `python -O` no CI

Os perfis executáveis e validadores fail-closed das Frentes 1–4 estão implementados em `python/reality_compiler/` e executam sob `python -O` no job `reality-compiler-tests` de [`.github/workflows/python-monorepo-ci.yml`](../../.github/workflows/python-monorepo-ci.yml):

| Frente(s) | Escopo / Perfil `RealityIR.Physical` | Módulo(s) | Suíte(s) de Teste (`python -O`) |
| --- | --- | --- | --- |
| Frentes 1–2 | Auditor multiescala EMW (`.s2p` / CST/FEM, passividade, RL, RAB, Rozanov) e metamateriais THz PCM AIST (`emw_thz_pcm_aist`) | `emw_multiscale_auditor.py`, `emw_thz_contracts.py` | `tests/test_emw_multiscale_auditor.py`, `tests/test_emw_thz_pcm_aist_vvuq.py` |
| Frentes 3–4 | Spintrônica e magnônica (`emw_spintronics_magnonics` — MSP/EOSP, SAF/SFM, FMR/VVUQ) | `emw_spintronics_contracts.py` | `tests/test_emw_spintronics_vvuq.py` |

Comando canônico de verificação local e em CI (fail-closed com `assert` desativado):

```bash
PYTHONPATH=python python -O -m pytest -v python/reality_compiler/tests/test_emw_*.py
```

### Frentes 5–7 — Adiadas (Sem Perfil Executável em `arkhe-chain`)

- **Status atual:** não há módulos executáveis, comparadores VVUQ ou testes em `python/reality_compiler/` para as Frentes 5–7.
- **Critério de ativação:** os perfis executáveis e o comparador VVUQ das Frentes 5–7 **aguardam a consolidação SSOT em `arkhe-os` e a demanda concreta de ingestão em `RealityIR.Physical`** por um consumidor de pipeline em `arkhe-chain`.
- **Trade-off registrado:** a ativação imediata do gate `python -O` protege integralmente as Frentes 1–4 já executáveis em `arkhe-chain`, mantendo temporariamente a assimetria estrutural entre Frentes 1–4 (validadas em `arkhe-os` e executáveis em `arkhe-chain`) e Frentes 5–7 (restritas a contratos estáticos em `arkhe-os` até o surgimento de consumidor de ingestão).
