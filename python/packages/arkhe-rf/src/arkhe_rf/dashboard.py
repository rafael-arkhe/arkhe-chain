"""
Dashboard RF — monitoramento em tempo real sob postura fail-closed.

Modo CLI (sempre disponível): tabela textual frame-a-frame com SNR,
picos e confiança Doppler.
Modo Streamlit (se `streamlit` estiver instalado): exige acionamento explícito
e seleção de manifesto/dataset ou modo sintético explicitamente rotulado com
seed fixa e aviso de demonstração.
"""

from __future__ import annotations

import argparse
import json
import time
from pathlib import Path

import numpy as np

from . import config as _config
from .capture import AntSDRCapture
from .dashboard_contract import (
    KpiDefinition,
    MetricPayload,
    MetricStatus,
    SurveillanceMode,
    format_unavailable_message,
    resolve_surveillance_source,
    utc_now_iso,
)
from .doppler import DopplerTracker
from .elf_loop import ELFLoop
from .features import extract_features
from .gps_sync import GPSSync

__all__ = ["run_cli", "run_streamlit", "run_multimodal_cli", "main"]

DASHBOARD_DEFINITION_VERSION = "1.0.0"

RF_DASHBOARD_KPIS: tuple[KpiDefinition, ...] = (
    KpiDefinition(
        kpi_id="rf.snr_db",
        label="RF SNR",
        unit="dB",
        source_uri="arkhe-rf://capture/snr",
        definition_version=DASHBOARD_DEFINITION_VERSION,
        window_utc="realtime",
    ),
    KpiDefinition(
        kpi_id="rf.doppler_offset_khz",
        label="Desvio Doppler",
        unit="kHz",
        source_uri="arkhe-rf://capture/doppler",
        definition_version=DASHBOARD_DEFINITION_VERSION,
        window_utc="realtime",
    ),
    KpiDefinition(
        kpi_id="elf.schumann_fundamental",
        label="Amplitude Fundamental Schumann 7.83 Hz",
        unit="arb",
        source_uri="arkhe-rf://elf/schumann",
        definition_version=DASHBOARD_DEFINITION_VERSION,
        window_utc="realtime",
    ),
)


def _header() -> str:
    return (
        f"{'frame':>6} | {'SNR(dB)':>8} | {'peaks':>5} | "
        f"{'offset(kHz)':>11} | {'slope(kHz/s)':>12} | {'R2':>6} | confiança"
    )


def _row(frame: int, feat: dict, state) -> str:
    return (
        f"{frame:>6} | {feat['snr_db']:>8.2f} | {feat['num_peaks']:>5} | "
        f"{feat['peak_freq_offset'] / 1e3:>+11.3f} | "
        f"{state.slope_khz_per_s:>+12.3f} | {state.r_squared:>6.3f} | "
        f"{state.confidence}"
    )


def run_cli(
    center_freq: float,
    sample_rate: float,
    duration: float,
    dwell_s: float,
    sim_mode: bool = True,
) -> None:
    """Monitora um alvo e imprime uma tabela viva de vigilância RF."""
    print(_header())
    print("-" * len(_header()))

    tracker = DopplerTracker(
        window_size=_config.DOPPLER_TRACKER_WINDOW,
        slope_min_hz=_config.DOPPLER_SLOPE_MIN_HZ_S,
        slope_max_hz=_config.DOPPLER_SLOPE_MAX_HZ_S,
        r_squared_min=_config.DOPPLER_R_SQUARED_MIN,
    )

    with AntSDRCapture(
        center_freq=center_freq,
        sample_rate=sample_rate,
        bandwidth=min(_config.BANDWIDTH_DEFAULT_HZ, sample_rate),
        duration=duration,
        sim_mode=sim_mode,
    ) as sdr:
        start = time.time()
        frame = 0
        while time.time() - start < dwell_s:
            iq = sdr.capture()
            feat = extract_features(iq, sample_rate=sdr.sample_rate, center_freq=sdr.center_freq)
            state = tracker.update(feat["peak_freq"] - sdr.center_freq, frame)
            frame += 1
            print(_row(frame, feat, state), flush=True)


def run_streamlit(max_frames: int = 10_000, **kwargs) -> MetricPayload:
    """Dashboard Streamlit fail-closed (requer `pip install streamlit`)."""
    del kwargs
    try:
        import streamlit as st  # type: ignore
    except ImportError:
        raise ImportError(
            "Streamlit não instalado. Use `pip install streamlit` ou o modo CLI (sem --streamlit)."
        ) from None

    st.set_page_config(page_title="ARKHE RF/ELF", layout="wide")
    st.title("ARKHE RF/ELF — Observatório Multi-Domínio")
    st.caption(f"Última verificação (UTC): {utc_now_iso()}")

    center = st.number_input("Frequência central (MHz)", min_value=300.0, max_value=6000.0, value=1992.5)
    sr = st.number_input("Taxa de amostragem (MSPS)", min_value=0.5, max_value=61.44, value=20.0)
    dur = st.slider("Janela do frame (s)", 0.1, 5.0, 0.5)

    source_mode = st.selectbox(
        "Modo de fonte de dados",
        [
            SurveillanceMode.MANIFEST.value,
            SurveillanceMode.HARDWARE.value,
            SurveillanceMode.SYNTHETIC.value,
        ],
    )
    manifest_path = st.text_input("Caminho do manifesto/dataset JSON", value="")
    synthetic_opt_in = st.checkbox(
        "Confirmar modo sintético rotulado para demonstração (seed fixa)",
        value=False,
    )
    synthetic_seed = int(st.number_input("Seed determinística (modo sintético)", min_value=0, value=42))

    snr_h: list[float] = []
    offset_h: list[float] = []
    sch_h: list[float] = []
    err_h: list[float] = []
    chart_ph = st.empty()

    if not st.button("Iniciar vigilância"):
        idle_payload = MetricPayload(
            status=MetricStatus.UNAVAILABLE,
            source_uri="arkhe-rf://surveillance/idle",
            definition_version=DASHBOARD_DEFINITION_VERSION,
            window_utc="realtime",
            fetched_at=utc_now_iso(),
            kpis=RF_DASHBOARD_KPIS,
            error="Vigilância aguardando início explícito pelo operador.",
        )
        st.info("Vigilância parada. Selecione a fonte e clique em 'Iniciar vigilância'.")
        return idle_payload

    source_config, source_payload = resolve_surveillance_source(
        mode=source_mode,
        manifest_path=manifest_path,
        synthetic_opt_in=synthetic_opt_in,
        synthetic_seed=synthetic_seed,
        definition_version=DASHBOARD_DEFINITION_VERSION,
        window_utc="realtime",
        kpis=RF_DASHBOARD_KPIS,
    )
    if source_config is None or not source_payload.is_available:
        st.error(format_unavailable_message(source_payload, "Fonte de vigilância RF/ELF"))
        return source_payload

    if source_config.demo_warning:
        st.warning(source_config.demo_warning)

    sim_mode = source_config.mode is not SurveillanceMode.HARDWARE
    capture_seed = (
        source_config.synthetic_seed
        if source_config.mode is SurveillanceMode.SYNTHETIC
        else int((source_config.manifest or {}).get("seed", 0))
    )

    with (
        AntSDRCapture(
            center_freq=center * 1e6,
            sample_rate=sr * 1e6,
            bandwidth=min(_config.BANDWIDTH_DEFAULT_HZ, sr * 1e6),
            duration=dur,
            sim_mode=sim_mode,
            seed=capture_seed,
        ) as sdr,
        ELFLoop(seed=capture_seed if capture_seed is not None else 0) as elf,
        GPSSync() as gps,
    ):
        for idx in range(max_frames):
            feat = extract_features(
                sdr.capture(),
                sample_rate=sdr.sample_rate,
                center_freq=sdr.center_freq,
            )
            gps_time = gps.get_pps_timestamp()
            elf_sig = elf.capture(duration=dur, gps_time=gps_time)
            sfeat = elf.extract_schumann_features(elf_sig)
            snr_h.append(feat["snr_db"])
            offset_h.append(feat["peak_freq_offset"] / 1e3)
            sch_h.append(sfeat["amp_fundamental"])
            with chart_ph.container():
                st.write(
                    f"frame {idx} [{source_config.source_uri}]: RF SNR={feat['snr_db']:.1f} dB "
                    f"offset={offset_h[-1]:+.2f} kHz | "
                    f"ELF 7.83Hz amp={sfeat['amp_fundamental']:.3f} "
                    f"f_est={sfeat['frequency_est_hz']:.2f} Hz"
                )
                st.line_chart({"SNR": snr_h[-100:]})
                st.line_chart({"Doppler": offset_h[-100:]})
                st.line_chart({"Schumann_7.83": sch_h[-100:]})
                if err_h:
                    st.line_chart({"AE err": err_h[-100:]})

    return MetricPayload(
        status=MetricStatus.AVAILABLE,
        source_uri=source_config.source_uri,
        definition_version=DASHBOARD_DEFINITION_VERSION,
        window_utc="realtime",
        fetched_at=utc_now_iso(),
        data={
            "mode": source_config.mode.value,
            "frames_captured": len(snr_h),
            "last_snr_db": snr_h[-1] if snr_h else None,
            "last_offset_khz": offset_h[-1] if offset_h else None,
            "last_schumann_amp": sch_h[-1] if sch_h else None,
        },
        kpis=RF_DASHBOARD_KPIS,
    )


def run_multimodal_cli(
    center_freq: float,
    sample_rate: float,
    duration: float,
    dwell_s: float,
    sim_mode: bool = True,
    show_ae: bool = True,
    every: int = 5,
    manifest_path: str | Path | None = None,
    allow_synthetic_demo: bool = False,
    synthetic_seed: int = 0,
) -> None:
    """Monitora RF+ELF simultaneamente; exige manifesto ou modo sintético explícito para o autoencoder."""
    gps = GPSSync()
    detector = (
        _build_demo_detector(
            manifest_path=manifest_path,
            allow_synthetic_demo=allow_synthetic_demo,
            seed=synthetic_seed,
        )
        if show_ae
        else None
    )
    print(f"GPS: {gps.describe()}")
    print("grupo | RF SNR | picos | ELF 7.83 | f_est      | coerência | err AE")
    print("-" * 78)

    with (
        AntSDRCapture(
            center_freq=center_freq,
            sample_rate=sample_rate,
            bandwidth=min(_config.BANDWIDTH_DEFAULT_HZ, sample_rate),
            duration=duration,
            sim_mode=sim_mode,
        ) as sdr,
        ELFLoop(seed=synthetic_seed) as elf,
    ):
        start = time.time()
        frame = 0
        while time.time() - start < dwell_s:
            frame += 1
            if frame % every:
                continue
            gps_time = gps.get_pps_timestamp()
            rfeat = extract_features(
                sdr.capture(),
                sample_rate=sdr.sample_rate,
                center_freq=sdr.center_freq,
            )
            esig = elf.capture(duration=duration, gps_time=gps_time)
            efeat = elf.extract_schumann_features(esig)
            coherent = gps.within_tolerance(gps_time, elf.last_timestamps[0])

            err_str, alert = "", ""
            if detector is not None:
                res = detector.detect(
                    rfeat["feature_vector"][None, :],
                    efeat["feature_vector"][None, :],
                )
                err_str = f"{res['err_total'][0]:.4f}"
                if res["is_anomaly"][0]:
                    alert = " *** ANOMALIA TEMPORAL ***"
            print(
                f"{frame:>5} | {rfeat['snr_db']:5.1f} | {rfeat['num_peaks']:4d} | "
                f"{efeat['amp_fundamental']:7.3f} | "
                f"{efeat['frequency_est_hz']:7.2f} Hz | "
                f"{'ok' if coherent else 'FORA':>9} | {err_str:>7}{alert}",
                flush=True,
            )


def _build_demo_detector(
    normal_n: int = 240,
    epochs: int = 160,
    seed: int = 0,
    *,
    manifest_path: str | Path | None = None,
    allow_synthetic_demo: bool = False,
):
    """Constrói o autoencoder apenas a partir de manifesto explícito ou demo sintética confirmada."""
    if manifest_path is None and not allow_synthetic_demo:
        raise ValueError(
            "FAIL_CLOSED: treinamento com ruído gaussiano anônimo bloqueado. "
            "Informe `manifest_path` explícito ou habilite `allow_synthetic_demo=True` "
            "com `seed` determinística."
        )

    from .autoencoder import ReconstructionAnomalyDetector

    if manifest_path is not None:
        manifest_file = Path(manifest_path)
        if not manifest_file.is_file():
            raise ValueError(f"FAIL_CLOSED: manifesto não encontrado: {manifest_file}")
        payload = json.loads(manifest_file.read_text(encoding="utf-8"))
        rf_rows = payload.get("rf_features")
        elf_rows = payload.get("elf_features")
        if not rf_rows or not elf_rows:
            raise ValueError("FAIL_CLOSED: manifesto deve conter 'rf_features' e 'elf_features' não vazios.")
        rf = np.asarray(rf_rows, dtype=np.float32)
        elf = np.asarray(elf_rows, dtype=np.float32)
    else:
        rng = np.random.default_rng(seed)
        rf = rng.standard_normal((normal_n, _config.RF_FEATURE_DIM))
        elf = rng.standard_normal((normal_n, _config.ELF_FEATURE_DIM))

    det = ReconstructionAnomalyDetector(
        rf_dim=_config.RF_FEATURE_DIM,
        elf_dim=_config.ELF_FEATURE_DIM,
        latent_dim=_config.AE_LATENT_DIM,
    )
    det.fit(rf, elf, epochs=epochs, batch_size=32, verbose=0)
    return det


def main(argv=None) -> int:
    """Ponto de entrada: `python -m arkhe_rf.dashboard`."""
    ap = argparse.ArgumentParser(prog="arkhe_rf.dashboard", description=__doc__)
    ap.add_argument(
        "--target", choices=[t["name"] for t in _config.STARLINK_DTC_TARGETS], default="DOWNLINK_PCS"
    )
    ap.add_argument("--sample-rate", type=float, default=_config.SAMPLE_RATE_DEFAULT)
    ap.add_argument("--duration", type=float, default=0.5)
    ap.add_argument("--dwell", type=float, default=_config.DWELL_TIME_PER_TARGET_S)
    ap.add_argument("--real", action="store_true", help="força backend SoapySDR real")
    ap.add_argument("--sim", dest="sim", action="store_true")
    ap.add_argument("--streamlit", action="store_true")
    ap.add_argument("--elf", action="store_true", help="modo multi-modal: RF + ELF + autoencoder")
    ap.add_argument("--manifest", type=str, default=None, help="caminho de manifesto JSON explícito")
    ap.add_argument(
        "--allow-synthetic-demo",
        action="store_true",
        help="habilita explicitamente modo sintético de demonstração com seed fixa",
    )
    ap.add_argument("--seed", type=int, default=42, help="seed fixa para modo sintético")
    args = ap.parse_args(argv)

    target = next(t for t in _config.STARLINK_DTC_TARGETS if t["name"] == args.target)
    target_freq = float(str(target["freq"]))
    if args.streamlit:
        payload = run_streamlit()
        return 0 if payload.is_available else 1
    if args.elf:
        run_multimodal_cli(
            center_freq=target_freq,
            sample_rate=args.sample_rate,
            duration=args.duration,
            dwell_s=args.dwell,
            sim_mode=not args.real,
            manifest_path=args.manifest,
            allow_synthetic_demo=args.allow_synthetic_demo,
            synthetic_seed=args.seed,
        )
        return 0

    run_cli(
        center_freq=target_freq,
        sample_rate=args.sample_rate,
        duration=args.duration,
        dwell_s=args.dwell,
        sim_mode=not args.real,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
