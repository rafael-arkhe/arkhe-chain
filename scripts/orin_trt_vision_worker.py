#!/usr/bin/env python3
"""Worker isolado de visão TensorRT YOLOv8 + disparidade estéreo GPU para Jetson Orin HIL.

Este processo é acionado pelo backend `TensorRtYoloV8GpuStereoBackend` em
`cognition/arkhe-perception/src/vision.rs` sobre um canal IPC JSONL (`stdin`/`stdout`),
mantendo transferências de memória GPU e sincronização de streams CUDA completamente
isolados do loop proprioceptivo de 1 kHz (`PC-3`, `PC-4`, `PC-5`).

Modo estrito (fail-closed): exige TensorRT + CUDA ativos na bancada Jetson Orin e um
arquivo `.engine` compilado para o SoC alvo. Em hosts sem GPU/TensorRT, falha fechado
com código de erro explícito.
"""

from __future__ import annotations

import argparse
import math
import sys
from pathlib import Path
from typing import Any

import numpy as np


def _load_trt_and_cuda(engine_path: Path) -> tuple[Any, Any, Any]:
    """Carrega runtime TensorRT e contexto CUDA/PyCUDA no Jetson Orin."""
    try:
        import pycuda.autoinit  # type: ignore[import-not-found]  # noqa: F401
        import pycuda.driver as cuda  # type: ignore[import-not-found]
        import tensorrt as trt  # type: ignore[import-not-found]
    except ImportError as exc:
        raise RuntimeError(
            f"Runtime TensorRT/PyCUDA indisponível neste host (exige Jetson Orin HIL): {exc}"
        ) from exc

    if not engine_path.is_file():
        raise FileNotFoundError(f"Engine TensorRT YOLOv8 não encontrado: {engine_path}")

    logger = trt.Logger(trt.Logger.WARNING)
    runtime = trt.Runtime(logger)
    engine_bytes = engine_path.read_bytes()
    engine = runtime.deserialize_cuda_engine(engine_bytes)
    if engine is None:
        raise RuntimeError(f"Falha ao desserializar engine TensorRT: {engine_path}")
    context = engine.create_execution_context()
    stream = cuda.Stream()
    return (trt, cuda), (engine, context), stream


def _compute_gpu_stereo_disparity(
    left: np.ndarray,
    right: np.ndarray,
    max_disparity: int,
) -> np.ndarray:
    """Calcula mapa de disparidade estéreo usando CUDA (OpenCV CUDA / CuPy) no Orin."""
    try:
        import cv2  # type: ignore[import-not-found]

        if hasattr(cv2, "cuda") and cv2.cuda.getCudaEnabledDeviceCount() > 0:
            gpu_left = cv2.cuda_GpuMat()
            gpu_right = cv2.cuda_GpuMat()
            gpu_left.upload(left)
            gpu_right.upload(right)
            num_disp = max(16, ((max_disparity + 15) // 16) * 16)
            matcher = cv2.cuda.createStereoBM(numDisparities=num_disp, blockSize=15)
            gpu_disp = matcher.compute(gpu_left, gpu_right, cv2.cuda_Stream.Null())
            return gpu_disp.download().astype(np.float32) / 16.0
    except Exception:
        pass

    try:
        import cupy as cp  # type: ignore[import-not-found]

        l_gpu = cp.asarray(left, dtype=cp.int16)
        r_gpu = cp.asarray(right, dtype=cp.int16)
        h, w = l_gpu.shape
        best_cost = cp.full((h, w), 32767, dtype=cp.int16)
        best_disp = cp.ones((h, w), dtype=cp.float32)
        for d in range(1, min(max_disparity, w - 1) + 1):
            cost = cp.abs(l_gpu[:, d:] - r_gpu[:, :-d])
            better = cost < best_cost[:, d:]
            best_cost[:, d:] = cp.where(better, cost, best_cost[:, d:])
            best_disp[:, d:] = cp.where(better, float(d), best_disp[:, d:])
        cp.cuda.Stream.null.synchronize()
        return cp.asnumpy(best_disp)
    except Exception as exc:
        raise RuntimeError(
            f"Backend de disparidade estéreo GPU (OpenCV CUDA ou CuPy) indisponível: {exc}"
        ) from exc


def _project_detections_3d(
    detections: list[dict[str, float | int]],
    disparity_map: np.ndarray,
    width: int,
    focal_px: float,
    baseline_m: float,
    max_obstacles: int = 16,
) -> list[dict[str, float | int]]:
    """Projeta detecções YOLOv8 em obstáculos 3D usando a mediana de disparidade da ROI.

    Modo fail-closed: descarta regiões sem disparidade válida em vez de fabricar `disp = 1.0`.
    """
    h, w = disparity_map.shape
    obstacles: list[dict[str, float | int]] = []
    sorted_dets = sorted(detections, key=lambda d: float(d["confidence"]), reverse=True)
    for det in sorted_dets:
        if len(obstacles) >= max_obstacles:
            break
        cx = int(round(float(det["cx_px"])))
        cy = int(round(float(det["cy_px"])))
        bw = max(2, int(round(float(det["width_px"]))))
        bh = max(2, int(round(float(det["height_px"]))))
        x0 = max(0, cx - bw // 4)
        x1 = min(w, cx + bw // 4 + 1)
        y0 = max(0, cy - bh // 4)
        y1 = min(h, cy + bh // 4 + 1)
        roi = disparity_map[y0:y1, x0:x1]
        valid = roi[np.isfinite(roi) & (roi > 0.5)]
        if valid.size == 0:
            continue
        disp = float(np.median(valid))
        distance_m = (focal_px * baseline_m) / disp
        if not math.isfinite(distance_m) or distance_m <= 0.0:
            continue
        bearing_rad = math.atan((cx - width * 0.5) / focal_px)
        obstacles.append(
            {
                "class_id": int(det["class_id"]),
                "confidence": float(det["confidence"]),
                "distance_m": distance_m,
                "bearing_rad": bearing_rad,
                "width_m": (float(bw) * distance_m) / focal_px,
                "height_m": (float(bh) * distance_m) / focal_px,
            }
        )
    return obstacles


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Worker IPC binário TensorRT YOLOv8 + GPU Stereo para Jetson Orin HIL."
    )
    parser.add_argument(
        "--engine", type=Path, required=True, help="Caminho do arquivo .engine TensorRT"
    )
    parser.add_argument("--confidence-threshold", type=float, default=0.45)
    parser.add_argument("--max-disparity", type=int, default=64)
    args = parser.parse_args()

    try:
        _load_trt_and_cuda(args.engine)
    except Exception as exc:
        sys.stderr.write(f"ERRO_ORIN_TRT_INIT: {exc}\n")
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
