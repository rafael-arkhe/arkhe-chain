# Reality Compiler (`python/reality_compiler/`)

Implementação canônica única do Reality Compiler (`REALITY-COMPILER-ARCHITECTURE-v0.1-draft`) em `rafael-arkhe/arkhe-chain`, sem dependências externas obrigatórias (`stdlib-only`).

O catálogo normativo `CANONICAL_RC_CATALOG` (`RC-M01..M12`, `RC-I01..I16`, `RC-T001..T016`, `RC-AC01..AC25`) é definido em [`ir_contracts.py`](./ir_contracts.py) e reexportado por [`__init__.py`](./__init__.py).

## Catálogo de Perfis `RealityIR.Physical` — Domínio EMW (6/6 Famílias Canônicas: Frentes 1–11)

### Frentes 1–11 — Ativas e Protegidas por Gate `python -O` no CI

Os perfis executáveis e validadores fail-closed das Frentes 1–11 estão implementados em `python/reality_compiler/` e executam sob `python -O` no job `reality-compiler-tests` de [`.github/workflows/python-monorepo-ci.yml`](../../.github/workflows/python-monorepo-ci.yml):

| Frente(s) | Escopo / Perfil `RealityIR.Physical` | Módulo(s) | Suíte(s) de Teste (`python -O`) |
| --- | --- | --- | --- |
| Frentes 1–2 e 8 | Auditor multiescala EMW (`.s2p` / CST/FEM, passividade, RL, RAB, Rozanov, EMW-I05 / FCN@CAs) e metamateriais THz PCM AIST (`emw_thz_pcm_aist`) | `emw_multiscale_auditor.py`, `emw_thz_contracts.py` | `tests/test_emw_multiscale_auditor.py`, `tests/test_emw_thz_pcm_aist_vvuq.py` |
| Frentes 3–4 | Spintrônica e magnônica (`emw_spintronics_magnonics` — MSP/EOSP, SAF/SFM, FMR/VVUQ) | `emw_spintronics_contracts.py` | `tests/test_emw_spintronics_vvuq.py` |
| Frentes 5–7 | Antena MTM banda Ka (`ARKHE-EMW-KABAND-MTM-ANTENNA-v0.1`, Frente 5), altermagnetos C4 sem planos de espelho e CDW histerética em grafeno romboédrico hexacamada (`ARKHE-EMW-CORRELATED-PHASES-v0.1`, Frentes 6–7) — perfil `emw_kaband_correlated_phases` | `emw_kaband_correlated_contracts.py` | `tests/test_emw_kaband_correlated_vvuq.py` |
| Frentes 9–11 | Tomografia THz por metassuperfícies (Frente 9), guias/anéis poliméricos THz (`abstract-only`, Frente 10) e QCL THz monomodo sintonizado por `VO2` (Frente 11) — contrato monolítico `ARKHE-EMW-THZ-TOMOGRAPHY-PHOTONICS-v0.1` (`THZ-TP-I01..I06`), perfil `emw_thz_tomography_photonics` | `emw_thz_tomography_photonics_contracts.py` | `tests/test_emw_thz_tomography_photonics_vvuq.py` |

Comando canônico de verificação local e em CI (fail-closed com `assert` desativado):

```bash
PYTHONPATH=python python -O -m pytest -v python/reality_compiler/tests/test_emw_*.py
```

### Alinhamento ao Par Modular SSOT em `arkhe-os` (Frentes 5–7)

- **Frente 5 (`FRONT_5_KA_BAND_MTM_ANTENNA`):** emite `contract_id = "ARKHE-EMW-KABAND-MTM-ANTENNA-v0.1"` (`EMW_KABAND_MTM_ANTENNA_CONTRACT_ID`).
- **Frentes 6–7 (`FRONT_6_C4_MIRRORLESS_ALTERMAGNET`, `FRONT_7_RHOMBOHEDRAL_HEXALAYER_CDW`):** emitem `contract_id = "ARKHE-EMW-CORRELATED-PHASES-v0.1"` (`EMW_CORRELATED_PHASES_CONTRACT_ID`).
- O mapeamento explícito por frente é mantido em `FRONT_TO_CANONICAL_CONTRACT_ID` e resolvido de forma fail-closed por `canonical_contract_id_for_front(front)` (alias `resolve_canonical_contract_id(front)`) em `emw_kaband_correlated_contracts.py`.
- **Período de depreciação:** o símbolo legado `EMW_KABAND_CORRELATED_CONTRACT_ID` (do contrato monolítico removido do SSOT em `arkhe-os`) não consta em `__all__`, emite `DeprecationWarning` ao ser importado/acessado externamente via `__getattr__` (PEP 562) e retorna a tupla imutável `EMW_KABAND_CORRELATED_CONTRACT_IDS = ("ARKHE-EMW-KABAND-MTM-ANTENNA-v0.1", "ARKHE-EMW-CORRELATED-PHASES-v0.1")`.

### Alinhamento ao Contrato Monolítico SSOT em `arkhe-os` (Frentes 9–11)

- **Frentes 9–11 (`FRONT_9_THZ_METASURFACE_TOMOGRAPHY`, `FRONT_10_THZ_POLYMER_WAVEGUIDE_RING`, `FRONT_11_VO2_TUNED_THZ_QCL`):** todas emitem `contract_id = "ARKHE-EMW-THZ-TOMOGRAPHY-PHOTONICS-v0.1"` (`EMW_THZ_TOMOGRAPHY_PHOTONICS_CONTRACT_ID`), alinhadas ao contrato único `ARKHE-EMW-THZ-TOMOGRAPHY-PHOTONICS-v0.1.json` (`THZ-TP-I01..I06`) mantido em `arkhe-os`.
- **Período de depreciação:** os símbolos legados `EMW_THZ_TOMOGRAPHY_CONTRACT_ID` e `EMW_THZ_WAVEGUIDE_QCL_CONTRACT_ID` (do par modular removido do SSOT em `arkhe-os`) não constam em `__all__`, emitem `DeprecationWarning` ao serem importados/acessados externamente via `__getattr__` (PEP 562) e retornam `EMW_THZ_TOMOGRAPHY_PHOTONICS_CONTRACT_ID`.

## Validador Cruzado `D02` × `AACA-QNB-EXPERIMENT-MATRIX-v0.1`

- **Módulo (`stdlib-only`, zero `assert`):** [`aaca_qnb_matrix_validator.py`](./aaca_qnb_matrix_validator.py) cruza perfis físicos/estatísticos do domínio `D02` com a matriz normativa fechada `AACA-QNB-EXPERIMENT-MATRIX-v0.1.json` (subdomínios `QNB-01..QNB-08` e bancadas `QNB-BENCH-01..QNB-BENCH-08`) publicada em `rafael-arkhe/arkhe-os`, impondo `QNB-I03` (modelos nulos clássicos obrigatórios), `QNB-I04` (não-equivalência a emaranhamento), `QNB-I05` (envelope `D02`), `QNB-I07` (replicação multi-laboratório) e preservação fail-closed de `IMPLEMENTATION = NOT_APPLICABLE`, `SPECIFICATION = NOT_FROZEN` e `authority_eligible = False`.
- **Suíte consumidora de paridade (`python -O`):** [`tests/test_aaca_qnb_matrix_parity.py`](./tests/test_aaca_qnb_matrix_parity.py) (com espelho canônico em `fixtures/aaca_qnb_experiment_matrix_v0_1.fixture.json`).

