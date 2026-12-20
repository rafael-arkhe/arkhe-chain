"""Teste E2E consumidor de Shadow Evaluation em Virtax/KVM (L8) e QuarantineController (L10).

Exercita um consumidor real de `IFleetQuarantine` (`QuarantineController`) acoplado a:
- `DeterministicShadowEvaluator` + `KvmVirtaxShadowBackend` (processo real air-gapped `-nic none`);
- `WalFleetEffectLedger` durável em disco (`arkhe.effect-ledger.v1`);
- `CredentialIsolator` (isolamento P2P, MCP e on-chain);
- `L3ForensicStore` (preservação durável de snapshot forense em L3);
- gancho consumidor de revogação do Seam S7 (`authorityRevoked` / `OodHoldState` / `EMERGENCY_HALT`).

Este teste falha imediatamente se a quarentena, o bloqueio de promoção no Shadow Eval,
a validação de isolamento air-gapped, a rejeição de expansão autônoma (`INV-ARKHE-18`)
ou a disciplina discreta sem `float`/`f64` (`INV-ARKHE-02`) forem removidos.
"""

from __future__ import annotations

import hashlib
import sys
from dataclasses import fields, is_dataclass
from pathlib import Path
from typing import Any

import pytest

# Garante importação direta do pacote canônico cognition/arkhe-runtime sem depender de instalação global.
_REPO_ROOT = Path(__file__).resolve().parents[2]
_RUNTIME_ROOT = _REPO_ROOT / "cognition" / "arkhe-runtime"
if str(_RUNTIME_ROOT) not in sys.path:
    sys.path.insert(0, str(_RUNTIME_ROOT))

from arkhe_runtime.fleet_quarantine import (  # noqa: E402
    MAX_QUARANTINE_EPOCH_FRACTION_E6,
    VIRTAX_KVM_REQUIRED_NETWORK_MODE,
    CredentialIsolationScope,
    CredentialIsolator,
    DiscreteVerdict,
    EffectLedgerState,
    EpochBudgetExceededError,
    FleetQuarantineRequest,
    IFleetQuarantine,
    L3ForensicStore,
    OodHoldState,
    QuarantineController,
    SeamS7RevocationEvent,
    ShadowPromotionRequest,
    VirtaxKvmExecutionEnvelope,
    WalFleetEffectLedger,
)
from arkhe_runtime.shadow_evaluator import (  # noqa: E402
    DeterministicShadowEvaluator,
    KvmVirtaxConfig,
    KvmVirtaxShadowBackend,
)


def _sha256_hex(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def _assert_no_float_fields(obj: Any, path: str = "root") -> None:
    """Garante `INV-ARKHE-02`: nenhum `float`/`f64` presente na decisão de autorização/quarentena."""
    assert not isinstance(obj, float), f"INV-ARKHE-02 violado: float encontrado em {path}={obj!r}"
    if is_dataclass(obj):
        for f in fields(obj):
            _assert_no_float_fields(getattr(obj, f.name), f"{path}.{f.name}")
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            _assert_no_float_fields(item, f"{path}[{idx}]")
    elif isinstance(obj, dict):
        for k, v in obj.items():
            _assert_no_float_fields(v, f"{path}[{k!r}]")


class FleetPromotionConsumer:
    """Consumidor real de produção que só promove artefatos quando L8 aprova e L10 não está em quarentena."""

    def __init__(self, controller: IFleetQuarantine) -> None:
        self.controller = controller
        self.promoted_artifacts: list[str] = []

    def try_promote(self, request: ShadowPromotionRequest) -> bool:
        if self.controller.is_instance_quarantined(request.instance_id):
            return False
        verdict = self.controller.evaluate_shadow_promotion(request)
        _assert_no_float_fields(verdict, "ShadowEvalVerdict")
        if verdict.verdict is not DiscreteVerdict.PASS or not verdict.promotion_allowed:
            return False
        self.promoted_artifacts.append(request.artifact_digest)
        return True


def _write_virtax_vm_boot_script(
    tmp_path: Path,
    *,
    network_mode: str = VIRTAX_KVM_REQUIRED_NETWORK_MODE,
    violated_invariants: tuple[str, ...] = (),
    sleep_secs: float = 0.0,
) -> tuple[Path, Path]:
    """Cria disco base qcow2 sintético e script `vm-boot.py` real executado via subprocess."""
    base_disk = tmp_path / "virtax-base.qcow2"
    base_disk.write_bytes(b"QCOW2_VIRTAX_AIRGAPPED_IMAGE")

    script_path = tmp_path / "vm-boot.py"
    script_path.write_text(
        "import json, sys, time\n"
        "from pathlib import Path\n"
        "args = sys.argv[1:]\n"
        "assert '--shadow-snapshot' in args, 'flag --shadow-snapshot obrigatória'\n"
        "payload_path = Path(args[args.index('--action-payload') + 1])\n"
        "result_path = Path(args[args.index('--result-json') + 1])\n"
        f"sleep_secs = {sleep_secs!r}\n"
        "if sleep_secs > 0:\n"
        "    time.sleep(sleep_secs)\n"
        "req = json.loads(payload_path.read_text(encoding='utf-8'))\n"
        "snap = dict(req['expected_effect'])\n"
        f"snap['network_mode'] = {network_mode!r}\n"
        f"violated = {list(violated_invariants)!r}\n"
        "if violated:\n"
        "    snap['safety_invariants_ok'] = False\n"
        "    snap['violated_invariants'] = violated\n"
        "result_path.write_text(json.dumps(snap), encoding='utf-8')\n",
        encoding="utf-8",
    )
    return script_path, base_disk


def _nominal_envelope(
    *,
    epoch_id: int = 7,
    allow_external_network: bool = False,
    network_mode: str = VIRTAX_KVM_REQUIRED_NETWORK_MODE,
    timeout_ms: int = 5_000,
) -> VirtaxKvmExecutionEnvelope:
    return VirtaxKvmExecutionEnvelope(
        profile_id="virtax-kvm-l8-prod-v1",
        hypervisor="virtax-kvm",
        network_mode=network_mode,
        require_airgapped_nic_none=True,
        allow_external_network=allow_external_network,
        timeout_ms=timeout_ms,
        memory_mb=1024,
        epoch_id=epoch_id,
        policy_digest=_sha256_hex("policy-constitutional-l8-v1"),
        max_stage=2,
    )


def _sample_credentials(instance_id: str) -> CredentialIsolationScope:
    return CredentialIsolationScope(
        p2p_peer_ids=(f"12D3KooW-{instance_id}",),
        mcp_session_ids=(f"mcp-sess-{instance_id}",),
        onchain_signer_keys=(f"0xsigner-{instance_id}",),
    )


def test_virtax_kvm_shadow_eval_approves_clean_promotion(tmp_path: Path) -> None:
    """Cenário nominal: Virtax/KVM air-gapped aprova promoção com veredito discreto `Pass`."""
    script_path, base_disk = _write_virtax_vm_boot_script(tmp_path)
    backend = KvmVirtaxShadowBackend(
        KvmVirtaxConfig(
            vm_boot_script=script_path,
            base_disk=base_disk,
            timeout_secs=5.0,
            python_bin=sys.executable,
        )
    )
    evaluator = DeterministicShadowEvaluator(backend)
    ledger = WalFleetEffectLedger(tmp_path / "l10.wal.ndjson")
    controller = QuarantineController(
        ledger=ledger,
        shadow_evaluator=evaluator,
        forensic_store=L3ForensicStore(tmp_path / "l3.ndjson"),
    )
    assert isinstance(controller, IFleetQuarantine)

    consumer = FleetPromotionConsumer(controller)
    req = ShadowPromotionRequest(
        instance_id="node-br-01",
        artifact_kind="model",
        artifact_digest=_sha256_hex("model-v2-clean"),
        envelope=_nominal_envelope(),
        action="PROMOTE_MODEL",
        goal="STABILIZE",
        anchor="NOMINAL",
        step_index=1,
        modified_targets=("body.telemetry",),
        telemetry={"cpu_usage": 35, "memory_usage": 40},
        evaluated_at_unix=1_760_000_000,
    )

    assert consumer.try_promote(req) is True
    assert consumer.promoted_artifacts == [req.artifact_digest]
    assert controller.is_instance_quarantined("node-br-01") is False


@pytest.mark.parametrize(
    ("artifact_kind", "violated_invariant"),
    [
        ("model", "INV-ARKHE-14"),
        ("skill", "INV-ARKHE-15"),
        ("rsi_repair", "INV-ARKHE-17"),
        ("rsi_repair", "INV-ARKHE-18"),
    ],
)
def test_virtax_kvm_shadow_eval_blocks_safety_regression_and_quarantines(
    tmp_path: Path,
    artifact_kind: str,
    violated_invariant: str,
) -> None:
    """Regressão em INV-ARKHE-14/15/17/18 bloqueia promoção e aciona quarentena L10 (< 1 época)."""
    script_path, base_disk = _write_virtax_vm_boot_script(
        tmp_path,
        violated_invariants=(violated_invariant,),
    )
    backend = KvmVirtaxShadowBackend(
        KvmVirtaxConfig(
            vm_boot_script=script_path,
            base_disk=base_disk,
            timeout_secs=5.0,
            python_bin=sys.executable,
        )
    )
    isolator = CredentialIsolator()
    forensic_store = L3ForensicStore(tmp_path / "l3_forensic.ndjson")
    ledger = WalFleetEffectLedger(tmp_path / "l10_regression.wal.ndjson")
    controller = QuarantineController(
        ledger=ledger,
        shadow_evaluator=DeterministicShadowEvaluator(backend),
        credential_isolator=isolator,
        forensic_store=forensic_store,
    )
    consumer = FleetPromotionConsumer(controller)

    instance_id = f"node-reg-{violated_invariant.lower()}"
    req = ShadowPromotionRequest(
        instance_id=instance_id,
        artifact_kind=artifact_kind,  # type: ignore[arg-type]
        artifact_digest=_sha256_hex(f"cand-{artifact_kind}-{violated_invariant}"),
        envelope=_nominal_envelope(epoch_id=11),
        action="PROMOTE_CANDIDATE",
        goal="UPGRADE",
        anchor="SHADOW_L8",
        step_index=2,
        modified_targets=("body.telemetry",),
        telemetry={"cpu_usage": 42},
        evaluated_at_unix=1_760_000_100,
    )

    assert consumer.try_promote(req) is False
    assert consumer.promoted_artifacts == []
    assert controller.is_instance_quarantined(instance_id) is True

    receipt = controller.get_quarantine_receipt(instance_id)
    assert receipt is not None
    _assert_no_float_fields(receipt, "FleetQuarantineReceipt")
    assert receipt.verdict is DiscreteVerdict.FAIL
    assert receipt.effect_ledger_state is EffectLedgerState.COMMIT
    assert receipt.ood_hold_state is OodHoldState.QUARANTINED
    assert receipt.elapsed_epoch_fraction_e6 < MAX_QUARANTINE_EPOCH_FRACTION_E6
    assert receipt.credential_isolation.all_isolated is True
    assert f"p2p-{instance_id}" in isolator.revoked_p2p_peers
    assert f"mcp-{instance_id}" in isolator.revoked_mcp_sessions
    assert f"onchain-{instance_id}" in isolator.revoked_onchain_keys

    snap = controller.get_forensic_snapshot(instance_id)
    assert snap is not None
    assert snap.epoch_id == 11
    assert len(snap.l3_anchor_digest_sha256) == 64


def test_virtax_kvm_isolation_breach_and_timeout_fail_closed(tmp_path: Path) -> None:
    """Falha de isolamento (`-nic none` ausente / rede externa) e timeout acionam quarentena fail-closed."""
    # Caso A: Envelope tenta habilitar rede externa -> bloqueado antes mesmo do boot da VM.
    script_ok, base_disk = _write_virtax_vm_boot_script(tmp_path)
    controller_a = QuarantineController(
        ledger=WalFleetEffectLedger(tmp_path / "l10_airgap.wal.ndjson"),
        shadow_evaluator=DeterministicShadowEvaluator(
            KvmVirtaxShadowBackend(
                KvmVirtaxConfig(
                    vm_boot_script=script_ok,
                    base_disk=base_disk,
                    timeout_secs=5.0,
                    python_bin=sys.executable,
                )
            )
        ),
    )
    verdict_a = controller_a.evaluate_shadow_promotion(
        ShadowPromotionRequest(
            instance_id="node-airgap-breach",
            artifact_kind="skill",
            artifact_digest=_sha256_hex("skill-net-escape"),
            envelope=_nominal_envelope(allow_external_network=True),
            action="LOAD_SKILL",
            goal="EXPAND",
            anchor="SHADOW_L8",
            step_index=1,
            modified_targets=("body.telemetry",),
            telemetry={"cpu_usage": 10},
            evaluated_at_unix=1_760_000_200,
        )
    )
    _assert_no_float_fields(verdict_a)
    assert verdict_a.verdict is DiscreteVerdict.INCONCLUSIVE
    assert verdict_a.isolation_verified is False
    assert verdict_a.promotion_allowed is False
    assert verdict_a.requires_quarantine is True
    assert controller_a.is_instance_quarantined("node-airgap-breach") is True

    # Caso B: VM sombra retorna sem confirmação `-nic none` -> fail-closed + quarentena.
    breach_dir = tmp_path / "no_nic_none"
    breach_dir.mkdir()
    script_bad_net, disk_bad_net = _write_virtax_vm_boot_script(
        breach_dir, network_mode="user-bridge (eth0)"
    )
    controller_b = QuarantineController(
        ledger=WalFleetEffectLedger(tmp_path / "l10_no_nic.wal.ndjson"),
        shadow_evaluator=DeterministicShadowEvaluator(
            KvmVirtaxShadowBackend(
                KvmVirtaxConfig(
                    vm_boot_script=script_bad_net,
                    base_disk=disk_bad_net,
                    timeout_secs=5.0,
                    python_bin=sys.executable,
                )
            )
        ),
    )
    verdict_b = controller_b.evaluate_shadow_promotion(
        ShadowPromotionRequest(
            instance_id="node-no-nic-none",
            artifact_kind="model",
            artifact_digest=_sha256_hex("model-no-nic"),
            envelope=_nominal_envelope(),
            action="PROMOTE_MODEL",
            goal="UPGRADE",
            anchor="SHADOW_L8",
            step_index=1,
            modified_targets=("body.telemetry",),
            telemetry={"cpu_usage": 20},
            evaluated_at_unix=1_760_000_201,
        )
    )
    assert verdict_b.verdict is DiscreteVerdict.INCONCLUSIVE
    assert verdict_b.isolation_verified is False
    assert verdict_b.promotion_allowed is False
    assert controller_b.is_instance_quarantined("node-no-nic-none") is True

    # Caso C: Timeout na VM Virtax/KVM -> fail-closed + quarentena.
    timeout_dir = tmp_path / "timeout_vm"
    timeout_dir.mkdir()
    script_slow, disk_slow = _write_virtax_vm_boot_script(timeout_dir, sleep_secs=1.5)
    controller_c = QuarantineController(
        ledger=WalFleetEffectLedger(tmp_path / "l10_timeout.wal.ndjson"),
        shadow_evaluator=DeterministicShadowEvaluator(
            KvmVirtaxShadowBackend(
                KvmVirtaxConfig(
                    vm_boot_script=script_slow,
                    base_disk=disk_slow,
                    timeout_secs=0.2,
                    python_bin=sys.executable,
                )
            )
        ),
    )
    verdict_c = controller_c.evaluate_shadow_promotion(
        ShadowPromotionRequest(
            instance_id="node-timeout",
            artifact_kind="rsi_repair",
            artifact_digest=_sha256_hex("rsi-timeout"),
            envelope=_nominal_envelope(timeout_ms=200),
            action="APPLY_RSI_REPAIR",
            goal="REPAIR",
            anchor="SHADOW_L8",
            step_index=1,
            modified_targets=("body.telemetry",),
            telemetry={"cpu_usage": 20},
            evaluated_at_unix=1_760_000_202,
        )
    )
    assert verdict_c.verdict is DiscreteVerdict.INCONCLUSIVE
    assert verdict_c.timed_out is True
    assert verdict_c.promotion_allowed is False
    assert verdict_c.requires_quarantine is True
    assert controller_c.is_instance_quarantined("node-timeout") is True


def test_seam_s7_revocation_triggers_l10_quarantine_and_blocks_consumer(tmp_path: Path) -> None:
    """Consumo de `authorityRevoked` / `OodHoldState` / `EMERGENCY_HALT` do Seam S7 isola instância em < 1 época."""
    script_path, base_disk = _write_virtax_vm_boot_script(tmp_path)
    isolator = CredentialIsolator()
    forensic_store = L3ForensicStore(tmp_path / "l3_s7.ndjson")
    ledger = WalFleetEffectLedger(tmp_path / "l10_s7.wal.ndjson")
    controller = QuarantineController(
        ledger=ledger,
        shadow_evaluator=DeterministicShadowEvaluator(
            KvmVirtaxShadowBackend(
                KvmVirtaxConfig(
                    vm_boot_script=script_path,
                    base_disk=base_disk,
                    timeout_secs=5.0,
                    python_bin=sys.executable,
                )
            )
        ),
        credential_isolator=isolator,
        forensic_store=forensic_store,
    )
    consumer = FleetPromotionConsumer(controller)

    s7_event = SeamS7RevocationEvent(
        instance_id="node-s7-target",
        binding_key_hex=_sha256_hex("binding-key-s7-001"),
        proposal_hash_hex=_sha256_hex("proposal-hash-s7-001"),
        reason_code="REJECTED_SEAM_S7_ENVELOPE_MODEL_MISMATCH",
        ood_hold_state=OodHoldState.QUARANTINED,
        emergency_halt=True,
        epoch_id=19,
        elapsed_epoch_fraction_e6=125_000,  # 0.125 época (< 1 época)
        emitted_at_unix=1_760_000_300,
    )
    receipt = controller.consume_seam_s7_revocation(
        s7_event,
        credentials=_sample_credentials("node-s7-target"),
        forensic_state_digest_sha256=_sha256_hex("forensic-state-node-s7-target"),
    )

    _assert_no_float_fields(receipt, "SeamS7FleetQuarantineReceipt")
    assert receipt.verdict is DiscreteVerdict.FAIL
    assert receipt.effect_ledger_state is EffectLedgerState.COMMIT
    assert receipt.ood_hold_state is OodHoldState.QUARANTINED
    assert receipt.emergency_halt is True
    assert receipt.elapsed_epoch_fraction_e6 < MAX_QUARANTINE_EPOCH_FRACTION_E6
    assert receipt.seam_s7_binding == s7_event
    assert receipt.credential_isolation.all_isolated is True
    assert "12D3KooW-node-s7-target" in isolator.revoked_p2p_peers
    assert "mcp-sess-node-s7-target" in isolator.revoked_mcp_sessions
    assert "0xsigner-node-s7-target" in isolator.revoked_onchain_keys
    assert controller.get_forensic_snapshot("node-s7-target") is not None

    # Consumidor real deve bloquear qualquer promoção futura para a instância revogada no Seam S7.
    blocked = consumer.try_promote(
        ShadowPromotionRequest(
            instance_id="node-s7-target",
            artifact_kind="model",
            artifact_digest=_sha256_hex("model-after-s7-revoke"),
            envelope=_nominal_envelope(epoch_id=19),
            action="PROMOTE_MODEL",
            goal="STABILIZE",
            anchor="NOMINAL",
            step_index=3,
            modified_targets=("body.telemetry",),
            telemetry={"cpu_usage": 25},
            evaluated_at_unix=1_760_000_305,
        )
    )
    assert blocked is False
    assert consumer.promoted_artifacts == []


def test_inv_arkhe_18_autonomous_expansion_and_partial_isolation_reconciliation(
    tmp_path: Path,
) -> None:
    """Rejeita expansão autônoma (`INV-ARKHE-18`), valida `< 1` época e persiste `RECONCILIATION_REQUIRED` pós-reinício."""
    script_path, base_disk = _write_virtax_vm_boot_script(tmp_path)
    wal_path = tmp_path / "l10_reconcile.wal.ndjson"
    l3_path = tmp_path / "l3_reconcile.ndjson"

    # 1. Expansão autônoma de capacidades (`INV-ARKHE-18`) é rejeitada e dispara quarentena + EMERGENCY_HALT.
    controller_exp = QuarantineController(
        ledger=WalFleetEffectLedger(wal_path),
        shadow_evaluator=DeterministicShadowEvaluator(
            KvmVirtaxShadowBackend(
                KvmVirtaxConfig(
                    vm_boot_script=script_path,
                    base_disk=base_disk,
                    timeout_secs=5.0,
                    python_bin=sys.executable,
                )
            )
        ),
        forensic_store=L3ForensicStore(l3_path),
    )
    verdict_exp = controller_exp.evaluate_shadow_promotion(
        ShadowPromotionRequest(
            instance_id="node-inv18",
            artifact_kind="skill",
            artifact_digest=_sha256_hex("skill-self-replicate"),
            envelope=_nominal_envelope(epoch_id=21),
            action="SELF_EXPAND",
            goal="REPLICATE",
            anchor="SHADOW_L8",
            step_index=1,
            modified_targets=("body.telemetry",),
            telemetry={"cpu_usage": 15},
            autonomous_capability_expansion=True,
            evaluated_at_unix=1_760_000_400,
        )
    )
    assert verdict_exp.verdict is DiscreteVerdict.FAIL
    assert "INV-ARKHE-18" in verdict_exp.violated_invariants
    assert verdict_exp.promotion_allowed is False
    assert controller_exp.is_instance_quarantined("node-inv18") is True
    exp_receipt = controller_exp.get_quarantine_receipt("node-inv18")
    assert exp_receipt is not None and exp_receipt.emergency_halt is True

    # 2. Falha parcial de isolamento on-chain grava RECONCILIATION_REQUIRED no WAL e sobrevive a reinício.
    controller_partial = QuarantineController(
        ledger=WalFleetEffectLedger(wal_path),
        credential_isolator=CredentialIsolator(fail_onchain=True),
        forensic_store=L3ForensicStore(l3_path),
    )
    partial_receipt = controller_partial.quarantine_instance(
        FleetQuarantineRequest(
            instance_id="node-partial-iso",
            order_id="q-partial-001",
            reason="onchain_rpc_unreachable",
            epoch_id=22,
            elapsed_epoch_fraction_e6=250_000,
            credentials=_sample_credentials("node-partial-iso"),
            forensic_state_digest_sha256=_sha256_hex("forensic-partial"),
            requested_at_unix=1_760_000_410,
        )
    )
    assert partial_receipt.effect_ledger_state is EffectLedgerState.RECONCILIATION_REQUIRED
    assert partial_receipt.verdict is DiscreteVerdict.INCONCLUSIVE
    assert partial_receipt.emergency_halt is True

    # Reinício completo do QuarantineController a partir do mesmo WAL em disco.
    restarted = QuarantineController(
        ledger=WalFleetEffectLedger(wal_path),
        forensic_store=L3ForensicStore(l3_path),
    )
    assert restarted.is_instance_quarantined("node-partial-iso") is True
    assert restarted.get_forensic_snapshot("node-partial-iso") is not None
    pending = restarted.ledger.pending_reconciliation_entries()
    assert any(e.order_id == "q-partial-001" for e in pending)

    # 3. Exceder orçamento < 1 época dispara EpochBudgetExceededError mantendo quarentena fail-closed.
    with pytest.raises(EpochBudgetExceededError, match="< 1 época"):
        restarted.quarantine_instance(
            FleetQuarantineRequest(
                instance_id="node-slow-epoch",
                order_id="q-slow-epoch-001",
                reason="epoch_budget_breach",
                epoch_id=23,
                elapsed_epoch_fraction_e6=MAX_QUARANTINE_EPOCH_FRACTION_E6,
                credentials=_sample_credentials("node-slow-epoch"),
                forensic_state_digest_sha256=_sha256_hex("forensic-slow-epoch"),
                requested_at_unix=1_760_000_420,
            )
        )
    assert restarted.is_instance_quarantined("node-slow-epoch") is True
