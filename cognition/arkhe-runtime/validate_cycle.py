"""Print one nominal cycle, one critical cycle, and the consolidation check."""

from __future__ import annotations

import numpy as np
from arkhe_runtime.embodiment import SimulatedBody
from arkhe_runtime.lifelong import measure_trunk_transfer
from arkhe_runtime.orchestrator import AgenticCognitiveCycle

NOMINAL = {
    "cpu_usage": 35.0,
    "network_latency": 25.0,
    "active_connections": 150,
    "memory_usage": 45.0,
}
CRITICAL = {
    "cpu_usage": 96.0,
    "network_latency": 450.0,
    "active_connections": 950,
    "memory_usage": 89.5,
}


def _show(title: str, report: dict) -> None:
    print(f"-> {title}")
    print(f"   ancora: {report['cognitive_anchor']}")
    print(f"   meta:   {report['goal']['goal']} ({report['goal']['source']})")
    print(
        f"   acao:   {report['plan']['selected_action']}  valor={report['plan']['selected_value']:.2f}"
    )
    print(f"   subobjetivos: {report['plan']['subgoals']}")
    print(f"   etica:  {report['ethics']['verdict']} {report['ethics']['reasons']}")
    print(
        f"   afeto:  valencia={report['affect']['valence']:.3f} "
        f"excitacao={report['affect']['arousal']:.3f}"
    )
    print(f"   erro de predicao: {report['prediction_error']:.6f}")
    print(f"   social: {report['social']['act']}")
    print(
        f"   aprendizado: {report['lifelong']['status']} "
        f"delta={report['lifelong']['delta_norm']:.4f} "
        f"perda_recompensa={report['lifelong']['reward_loss']:.4f} "
        f"recompensa={report['cycle_reward']:.4f}"
    )
    print(f"   alpha: {report['meta']['alpha']}")
    print(f"   latente: {len(report['latent_state_vector'])} dims")
    print(f"   proximo estado simulado: {report['predicted_next_telemetry']}")
    print()


def main() -> None:
    cycle = AgenticCognitiveCycle(body=SimulatedBody())
    print("=== CICLO COGNITIVO ===\n")
    _show("nominal", cycle.step(NOMINAL))
    _show(
        "nominal com par em distress e sensor novo",
        cycle.step(
            NOMINAL,
            peers=[{"id": "peer-a", "load": 0.93, "action": "DISTRESS_SIGNAL"}],
            modalities={"vision": np.ones(12) * 1.5},
        ),
    )
    _show("estresse critico", cycle.step(CRITICAL))

    transfer = measure_trunk_transfer()
    print("=== CONTEUDO DO CODIGO E LEITURA ===")
    print(f"   R2 linear do codigo para CPU:        {transfer['code_r2_cpu']:.4f}")
    print(f"   R2 kernel do codigo para CPU:        {transfer['code_r2_cpu_nonlinear']:.4f}")
    print(f"   R2 linear do codigo para conexoes:   {transfer['code_r2_connections']:.4f}")
    print(
        f"   R2 kernel do codigo para conexoes:   {transfer['code_r2_connections_nonlinear']:.4f}"
    )
    print(f"   canal preservado, tronco congelado: {transfer['kept_channel_preserved']:.4f}")
    print(f"   canal preservado, encoder novo:     {transfer['kept_channel_scratch']:.4f}")
    print(f"   canal ortogonal, tronco congelado:  {transfer['orthogonal_preserved']:.4f}")
    print(f"   canal ortogonal, encoder novo:      {transfer['orthogonal_scratch']:.4f}")


if __name__ == "__main__":
    main()
