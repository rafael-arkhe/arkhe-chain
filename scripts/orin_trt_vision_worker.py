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


class GpuStereoMatcher:
    """Matcher de disparidade estéreo GPU com pré-alocação persistente de StereoBM e GpuMat."""

    def __init__(self, max_disparity: int) -> None:
        self.max_disparity = max_disparity
        self._cv2: Any = None
        self._matcher: Any = None
        self._gpu_left: Any = None
        self._gpu_right: Any = None
        self._stream: Any = None
        self._init_opencv_cuda()

    def _init_opencv_cuda(self) -> None:
        try:
            import cv2  # type: ignore[import-not-found]

            if hasattr(cv2, "cuda") and cv2.cuda.getCudaEnabledDeviceCount() > 0:
                num_disp = max(16, ((self.max_disparity + 15) // 16) * 16)
                self._cv2 = cv2
                self._matcher = cv2.cuda.createStereoBM(numDisparities=num_disp, blockSize=15)
                self._gpu_left = cv2.cuda_GpuMat()
                self._gpu_right = cv2.cuda_GpuMat()
                self._stream = cv2.cuda_Stream.Null()
        except Exception:
            self._cv2 = None
            self._matcher = None

    def compute(self, left: np.ndarray, right: np.ndarray) -> np.ndarray:
        """Calcula mapa de disparidade estéreo reutilizando buffers CUDA e StereoBM pré-alocados."""
        if self._matcher is not None and self._gpu_left is not None and self._gpu_right is not None:
            self._gpu_left.upload(left)
            self._gpu_right.upload(right)
            gpu_disp = self._matcher.compute(self._gpu_left, self._gpu_right, self._stream)
            return gpu_disp.download().astype(np.float32) / 16.0

        try:
            import cupy as cp  # type: ignore[import-not-found]

            l_gpu = cp.asarray(left, dtype=cp.int16)
            r_gpu = cp.asarray(right, dtype=cp.int16)
            h, w = l_gpu.shape
            best_cost = cp.full((h, w), 32767, dtype=cp.int16)
            best_disp = cp.zeros((h, w), dtype=cp.float32)
            for d in range(1, min(self.max_disparity, w - 1) + 1):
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


def _apply_nms_iou(
    boxes_xyxy: np.ndarray,
    scores: np.ndarray,
    iou_threshold: float,
    max_detections: int = 64,
) -> np.ndarray:
    """Aplica Non-Maximum Suppression (NMS) por IoU vetorizado em NumPy."""
    if boxes_xyxy.shape[0] == 0:
        return np.empty((0,), dtype=np.int64)

    order = np.argsort(scores)[::-1]
    x1 = boxes_xyxy[:, 0]
    y1 = boxes_xyxy[:, 1]
    x2 = boxes_xyxy[:, 2]
    y2 = boxes_xyxy[:, 3]
    areas = np.maximum(0.0, x2 - x1) * np.maximum(0.0, y2 - y1)

    keep: list[int] = []
    while order.size > 0 and len(keep) < max_detections:
        i = int(order[0])
        keep.append(i)
        if order.size == 1:
            break
        rest = order[1:]
        xx1 = np.maximum(x1[i], x1[rest])
        yy1 = np.maximum(y1[i], y1[rest])
        xx2 = np.minimum(x2[i], x2[rest])
        yy2 = np.minimum(y2[i], y2[rest])

        inter_w = np.maximum(0.0, xx2 - xx1)
        inter_h = np.maximum(0.0, yy2 - yy1)
        inter = inter_w * inter_h
        union = areas[i] + areas[rest] - inter
        iou = np.where(union > 0.0, inter / union, 0.0)
        order = rest[iou <= iou_threshold]

    return np.asarray(keep, dtype=np.int64)


def decode_yolov8_predictions(
    raw_output: np.ndarray,
    width: int,
    height: int,
    conf_threshold: float,
    iou_threshold: float = 0.45,
    max_detections: int = 64,
) -> list[dict[str, float | int]]:
    """Decodifica saídas YOLOv8 de forma vetorizada em NumPy com NMS por IoU."""
    preds = np.squeeze(raw_output, axis=0) if raw_output.ndim == 3 else raw_output
    if preds.ndim != 2:
        return []
    if preds.shape[0] < preds.shape[1]:
        preds = preds.T
    if preds.shape[1] < 5 or preds.shape[0] == 0:
        return []

    class_scores = preds[:, 4:]
    class_ids = np.argmax(class_scores, axis=1)
    confidences = class_scores[np.arange(preds.shape[0]), class_ids]
    valid_mask = np.isfinite(confidences) & (confidences >= conf_threshold)
    if not np.any(valid_mask):
        return []

    filtered = preds[valid_mask]
    filtered_ids = class_ids[valid_mask]
    filtered_conf = np.clip(confidences[valid_mask], 0.0, 1.0)

    cx = np.clip(filtered[:, 0], 0.0, float(max(width - 1, 0)))
    cy = np.clip(filtered[:, 1], 0.0, float(max(height - 1, 0)))
    bw = np.maximum(filtered[:, 2], 1.0)
    bh = np.maximum(filtered[:, 3], 1.0)

    finite_boxes = np.isfinite(cx) & np.isfinite(cy) & np.isfinite(bw) & np.isfinite(bh)
    if not np.any(finite_boxes):
        return []
    cx = cx[finite_boxes]
    cy = cy[finite_boxes]
    bw = bw[finite_boxes]
    bh = bh[finite_boxes]
    filtered_ids = filtered_ids[finite_boxes]
    filtered_conf = filtered_conf[finite_boxes]

    half_w = bw * 0.5
    half_h = bh * 0.5
    boxes_xyxy = np.stack([cx - half_w, cy - half_h, cx + half_w, cy + half_h], axis=1)
    keep = _apply_nms_iou(boxes_xyxy, filtered_conf, iou_threshold, max_detections=max_detections)

    detections: list[dict[str, float | int]] = []
    for idx in keep:
        detections.append(
            {
                "class_id": int(filtered_ids[idx]) + 1,
                "confidence": float(filtered_conf[idx]),
                "cx_px": float(cx[idx]),
                "cy_px": float(cy[idx]),
                "width_px": float(bw[idx]),
                "height_px": float(bh[idx]),
            }
        )
    return detections


class TrtYoloV8Runner:
    """Executor TensorRT YOLOv8 com buffers CUDA pré-alocados e reutilizados entre frames."""

    def __init__(
        self,
        cuda_mod: Any,
        engine: Any,
        context: Any,
        stream: Any,
        iou_threshold: float = 0.45,
    ) -> None:
        self._cuda = cuda_mod
        self._engine = engine
        self._context = context
        self._stream = stream
        self._iou_threshold = iou_threshold
        self._input_name = engine.get_tensor_name(0)
        self._output_name = engine.get_tensor_name(1)

        in_shape = tuple(int(d) for d in context.get_tensor_shape(self._input_name))
        out_shape = tuple(int(d) for d in context.get_tensor_shape(self._output_name))
        self._input_shape: tuple[int, ...] | None = None
        self._host_input: np.ndarray | None = None
        self._host_output: np.ndarray | None = None
        self._d_input: Any = None
        self._d_output: Any = None

        if all(d > 0 for d in in_shape) and all(d > 0 for d in out_shape):
            self._allocate_buffers(in_shape, out_shape)

    def _allocate_buffers(
        self,
        in_shape: tuple[int, ...],
        out_shape: tuple[int, ...],
    ) -> None:
        self.close()
        self._host_input = np.empty(in_shape, dtype=np.float32)
        self._host_output = np.empty(out_shape, dtype=np.float32)
        self._d_input = self._cuda.mem_alloc(self._host_input.nbytes)
        self._d_output = self._cuda.mem_alloc(self._host_output.nbytes)
        self._context.set_tensor_address(self._input_name, int(self._d_input))
        self._context.set_tensor_address(self._output_name, int(self._d_output))
        self._input_shape = in_shape

    def close(self) -> None:
        if self._d_input is not None:
            self._d_input.free()
            self._d_input = None
        if self._d_output is not None:
            self._d_output.free()
            self._d_output = None

    def infer(
        self,
        left_luma: np.ndarray,
        conf_threshold: float,
    ) -> list[dict[str, float | int]]:
        """Executa inferência YOLOv8 reutilizando buffers CUDA pré-alocados."""
        h, w = left_luma.shape
        target_in_shape = (1, 3, h, w)
        if self._input_shape != target_in_shape or self._d_input is None or self._d_output is None:
            out_shape = tuple(int(d) for d in self._context.get_tensor_shape(self._output_name))
            self._allocate_buffers(target_in_shape, out_shape)

        assert self._host_input is not None
        assert self._host_output is not None
        norm = left_luma.astype(np.float32) * (1.0 / 255.0)
        self._host_input[0, 0, :, :] = norm
        self._host_input[0, 1, :, :] = norm
        self._host_input[0, 2, :, :] = norm

        self._cuda.memcpy_htod_async(self._d_input, self._host_input, self._stream)
        self._context.execute_async_v3(stream_handle=self._stream.handle)
        self._cuda.memcpy_dtoh_async(self._host_output, self._d_output, self._stream)
        self._stream.synchronize()

        return decode_yolov8_predictions(
            self._host_output,
            width=w,
            height=h,
            conf_threshold=conf_threshold,
            iou_threshold=self._iou_threshold,
        )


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
        if valid.size == 0:
            continue
        disp = float(np.median(valid))
        distance_m = (focal_px * baseline_m) / disp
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
        (_trt_mod, cuda_mod), (engine, context), stream = _load_trt_and_cuda(args.engine)
        stereo_matcher = GpuStereoMatcher(args.max_disparity)
        trt_runner = TrtYoloV8Runner(cuda_mod, engine, context, stream)
    except Exception as exc:
        sys.stderr.write(f"ERRO_ORIN_TRT_INIT: {exc}\n")
        return 2

    try:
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

                disp_map = stereo_matcher.compute(left, right)
                dets = trt_runner.infer(left, args.confidence_threshold)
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
    finally:
        trt_runner.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
