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
import base64
import json
import math
import sys
import time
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


def _run_trt_yolov8_inference(
    trt_mod: Any,
    cuda_mod: Any,
    engine: Any,
    context: Any,
    stream: Any,
    left_luma: np.ndarray,
    conf_threshold: float,
) -> list[dict[str, float | int]]:
    """Executa inferência YOLOv8 no TensorRT em formato NCHW float32 sobre stream CUDA dedicado."""
    h, w = left_luma.shape
    rgb = np.stack([left_luma, left_luma, left_luma], axis=0).astype(np.float32) / 255.0
    host_input = np.ascontiguousarray(rgb[np.newaxis, :, :, :])

    input_name = engine.get_tensor_name(0)
    output_name = engine.get_tensor_name(1)
    out_shape = tuple(context.get_tensor_shape(output_name))
    host_output = np.empty(out_shape, dtype=np.float32)

    d_input = cuda_mod.mem_alloc(host_input.nbytes)
    d_output = cuda_mod.mem_alloc(host_output.nbytes)
    try:
        context.set_tensor_address(input_name, int(d_input))
        context.set_tensor_address(output_name, int(d_output))
        cuda_mod.memcpy_htod_async(d_input, host_input, stream)
        context.execute_async_v3(stream_handle=stream.handle)
        cuda_mod.memcpy_dtoh_async(host_output, d_output, stream)
        stream.synchronize()
    finally:
        d_input.free()
        d_output.free()

    # Decodificação padrão YOLOv8: [1, 4 + num_classes, num_anchors]
    preds = np.squeeze(host_output, axis=0)
    if preds.ndim == 2 and preds.shape[0] < preds.shape[1]:
        preds = preds.T
    detections: list[dict[str, float | int]] = []
    for row in preds:
        if row.shape[0] < 5:
            continue
        cx, cy, bw, bh = float(row[0]), float(row[1]), float(row[2]), float(row[3])
        class_scores = row[4:]
        class_id = int(np.argmax(class_scores))
        confidence = float(class_scores[class_id])
        if confidence < conf_threshold or not math.isfinite(confidence):
            continue
        detections.append(
            {
                "class_id": class_id + 1,
                "confidence": min(max(confidence, 0.0), 1.0),
                "cx_px": min(max(cx, 0.0), float(w - 1)),
                "cy_px": min(max(cy, 0.0), float(h - 1)),
                "width_px": max(bw, 1.0),
                "height_px": max(bh, 1.0),
            }
        )
    return detections


def _project_detections_3d(
    detections: list[dict[str, float | int]],
    disparity_map: np.ndarray,
    width: int,
    focal_px: float,
    baseline_m: float,
    max_obstacles: int = 16,
) -> list[dict[str, float | int]]:
    """Projeta detecções YOLOv8 em obstáculos 3D usando a mediana de disparidade da ROI."""
    h, w = disparity_map.shape
    obstacles: list[dict[str, float | int]] = []
    sorted_dets = sorted(detections, key=lambda d: float(d["confidence"]), reverse=True)
    for det in sorted_dets[:max_obstacles]:
        cx = int(round(float(det["cx_px"])))
        cy = int(round(float(det["cy_px"])))
        bw = max(2, int(round(float(det["width_px"]))))
        bh = max(2, int(round(float(det["height_px"]))))
        x0 = max(0, cx - bw // 4)
        x1 = min(w, cx + bw // 4 + 1)
        y0 = max(0, cy - bh // 4)
        y1 = min(h, cy + bh // 4 + 1)
        roi = disparity_map[y0:y1, x0:x1]
        valid = roi[roi > 0.5]
        disp = float(np.median(valid)) if valid.size > 0 else 1.0
        distance_m = (focal_px * baseline_m) / max(disp, 0.5)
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
        description="Worker IPC TensorRT YOLOv8 + GPU Stereo para Jetson Orin HIL."
    )
    parser.add_argument(
        "--engine", type=Path, required=True, help="Caminho do arquivo .engine TensorRT"
    )
    parser.add_argument("--confidence-threshold", type=float, default=0.45)
    parser.add_argument("--max-disparity", type=int, default=64)
    args = parser.parse_args()

    try:
        (trt_mod, cuda_mod), (engine, context), stream = _load_trt_and_cuda(args.engine)
    except Exception as exc:
        sys.stderr.write(f"ERRO_ORIN_TRT_INIT: {exc}\n")
        return 2

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        t0 = time.monotonic_ns()
        try:
            req = json.loads(line)
            w = int(req["width"])
            h = int(req["height"])
            focal_px = float(req["focal_px"])
            baseline_m = float(req["baseline_m"])
            left_bytes = base64.b64decode(req["left_luma_b64"])
            right_bytes = base64.b64decode(req["right_luma_b64"])
            left = np.frombuffer(left_bytes, dtype=np.uint8).reshape((h, w))
            right = np.frombuffer(right_bytes, dtype=np.uint8).reshape((h, w))

            disp_map = _compute_gpu_stereo_disparity(left, right, args.max_disparity)
            dets = _run_trt_yolov8_inference(
                trt_mod,
                cuda_mod,
                engine,
                context,
                stream,
                left,
                args.confidence_threshold,
            )
            obstacles = _project_detections_3d(dets, disp_map, w, focal_px, baseline_m)
            elapsed_ns = time.monotonic_ns() - t0
            resp = {
                "ok": True,
                "backend": "tensorrt-yolov8-gpu-stereo",
                "hardware_accelerated": True,
                "inference_ns": elapsed_ns,
                "obstacles": obstacles,
            }
        except Exception as exc:
            resp = {
                "ok": False,
                "error": str(exc),
            }
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
