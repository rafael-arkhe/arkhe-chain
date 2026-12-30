"""Testes consumidores fail-closed para `arkhe_rf.dashboard`."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

from arkhe_rf import dashboard as rf_dashboard
from arkhe_rf.dashboard_contract import (
    MetricStatus,
    SurveillanceMode,
    resolve_surveillance_source,
)


class _FakeContainer:
    def __init__(self, st: _FakeStreamlit) -> None:
        self._st = st

    def __enter__(self) -> _FakeContainer:
        return self

    def __exit__(self, *args: Any) -> bool:
        return False

    def container(self) -> _FakeContainer:
        return self


class _FakeStreamlit:
    """Stub determinístico do Streamlit para testar `run_streamlit` sem servidor web."""

    def __init__(
        self,
        *,
        start_clicked: bool = False,
        source_mode: str = "manifest",
        manifest_path: str = "",
        synthetic_opt_in: bool = False,
        synthetic_seed: int = 42,
    ) -> None:
        self.start_clicked = start_clicked
        self.source_mode = source_mode
        self.manifest_path = manifest_path
        self.synthetic_opt_in = synthetic_opt_in
        self.synthetic_seed = synthetic_seed
        self.errors: list[str] = []
        self.warnings: list[str] = []
        self.infos: list[str] = []
        self.writes: list[str] = []
        self.charts: list[dict[str, Any]] = []

    def set_page_config(self, **kwargs: Any) -> None:
        return None

    def title(self, text: str) -> None:
        self.writes.append(text)

    def caption(self, text: str) -> None:
        self.writes.append(text)

    def number_input(self, label: str, **kwargs: Any) -> Any:
        if "seed" in label.lower():
            return self.synthetic_seed
        return kwargs.get("value", 0.0)

    def slider(self, label: str, *args: Any, **kwargs: Any) -> Any:
        if len(args) >= 3:
            return args[2]
        return kwargs.get("value", 0.5)

    def selectbox(self, label: str, options: list[str], **kwargs: Any) -> str:
        return self.source_mode

    def text_input(self, label: str, value: str = "", **kwargs: Any) -> str:
        return self.manifest_path

    def checkbox(self, label: str, value: bool = False, **kwargs: Any) -> bool:
        return self.synthetic_opt_in

    def empty(self) -> _FakeContainer:
        return _FakeContainer(self)

    def button(self, label: str, **kwargs: Any) -> bool:
        return self.start_clicked

    def error(self, text: str) -> None:
        self.errors.append(str(text))

    def warning(self, text: str) -> None:
        self.warnings.append(str(text))

    def info(self, text: str) -> None:
        self.infos.append(str(text))

    def write(self, text: str) -> None:
        self.writes.append(str(text))

    def line_chart(self, data: dict[str, Any]) -> None:
        self.charts.append(data)


def test_arkhe_rf_dashboard_requires_explicit_start_and_manifest(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """`arkhe-rf/dashboard.py` não pode auto-executar (`or True`) nem operar sem fonte explícita."""
    # 0. Inspeção estática garante que `or True` foi removido.
    source_text = Path(rf_dashboard.__file__).read_text(encoding="utf-8")
    assert "or True" not in source_text

    # 1. Sem clique explícito em "Iniciar vigilância", nenhuma captura deve ser instanciada.
    capture_calls: list[dict[str, Any]] = []

    class _ExplodingCapture:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            capture_calls.append(kwargs)
            raise AssertionError("AntSDRCapture não deve iniciar sem ação explícita do usuário.")

    st_idle = _FakeStreamlit(start_clicked=False, source_mode="manifest", manifest_path="")
    monkeypatch.setitem(sys.modules, "streamlit", st_idle)
    monkeypatch.setattr(rf_dashboard, "AntSDRCapture", _ExplodingCapture)

    idle_payload = rf_dashboard.run_streamlit(max_frames=1)
    assert capture_calls == []
    assert idle_payload is not None
    assert idle_payload.status is MetricStatus.UNAVAILABLE
    assert st_idle.charts == []

    # 2. Com clique explícito, mas sem manifesto e sem modo sintético confirmado -> fail-closed UNAVAILABLE.
    st_missing_manifest = _FakeStreamlit(
        start_clicked=True,
        source_mode="manifest",
        manifest_path="",
    )
    monkeypatch.setitem(sys.modules, "streamlit", st_missing_manifest)
    missing_payload = rf_dashboard.run_streamlit(max_frames=1)
    assert capture_calls == []
    assert missing_payload is not None
    assert missing_payload.status is MetricStatus.UNAVAILABLE
    assert st_missing_manifest.errors
    assert any("UNAVAILABLE" in err for err in st_missing_manifest.errors)
    assert st_missing_manifest.charts == []

    # 3. Modo sintético sem opt-in explícito -> fail-closed UNAVAILABLE.
    st_unconfirmed_synth = _FakeStreamlit(
        start_clicked=True,
        source_mode="synthetic",
        synthetic_opt_in=False,
        synthetic_seed=7,
    )
    monkeypatch.setitem(sys.modules, "streamlit", st_unconfirmed_synth)
    unconfirmed_payload = rf_dashboard.run_streamlit(max_frames=1)
    assert unconfirmed_payload is not None
    assert unconfirmed_payload.status is MetricStatus.UNAVAILABLE
    assert st_unconfirmed_synth.errors
    assert st_unconfirmed_synth.charts == []

    # 4. Modo sintético explicitamente rotulado com seed fixa -> exibe aviso de demonstração e executa.
    st_synth = _FakeStreamlit(
        start_clicked=True,
        source_mode="synthetic",
        synthetic_opt_in=True,
        synthetic_seed=42,
    )
    monkeypatch.setitem(sys.modules, "streamlit", st_synth)
    monkeypatch.undo()
    monkeypatch.setitem(sys.modules, "streamlit", st_synth)
    synth_payload = rf_dashboard.run_streamlit(max_frames=1)
    assert synth_payload is not None
    assert synth_payload.status is MetricStatus.AVAILABLE
    assert "seed=42" in synth_payload.source_uri
    assert st_synth.warnings
    assert any("DEMONSTRAÇÃO" in warn for warn in st_synth.warnings)
    assert len(st_synth.charts) >= 3

    # 5. Manifesto explícito válido -> resolve como AVAILABLE e executa sem aviso de demo sintética.
    manifest_file = tmp_path / "dataset_manifest.json"
    manifest_file.write_text(
        json.dumps(
            {
                "dataset_id": "starlink-capture-20261229",
                "source_uri": "file:///data/starlink-capture-20261229.iq",
                "seed": 11,
            }
        ),
        encoding="utf-8",
    )
    st_manifest = _FakeStreamlit(
        start_clicked=True,
        source_mode="manifest",
        manifest_path=str(manifest_file),
    )
    monkeypatch.setitem(sys.modules, "streamlit", st_manifest)
    manifest_payload = rf_dashboard.run_streamlit(max_frames=1)
    assert manifest_payload is not None
    assert manifest_payload.status is MetricStatus.AVAILABLE
    assert manifest_payload.source_uri == "file:///data/starlink-capture-20261229.iq"
    assert not st_manifest.errors
    assert len(st_manifest.charts) >= 3


def test_detector_rejects_anonymous_gaussian_noise_without_manifest_or_explicit_opt_in() -> None:
    """`_build_demo_detector` não deve treinar em ruído gaussiano anônimo por padrão."""
    with pytest.raises(ValueError, match="FAIL_CLOSED"):
        rf_dashboard._build_demo_detector()

    cfg, payload = resolve_surveillance_source(
        mode=SurveillanceMode.SYNTHETIC,
        synthetic_opt_in=True,
        synthetic_seed=123,
    )
    assert cfg is not None
    assert payload.status is MetricStatus.AVAILABLE
    assert cfg.synthetic_seed == 123
    assert cfg.demo_warning is not None
