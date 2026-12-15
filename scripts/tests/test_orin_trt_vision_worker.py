"""Testes unitários do worker TensorRT YOLOv8 + disparidade estéreo GPU (`orin_trt_vision_worker.py`)."""

from __future__ import annotations

import importlib.util
import sys
import types
import unittest
from pathlib import Path
from typing import Any

import numpy as np

WORKER_PATH = Path(__file__).resolve().parents[1] / "orin_trt_vision_worker.py"
SPEC = importlib.util.spec_from_file_location("orin_trt_vision_worker", WORKER_PATH)
assert SPEC is not None and SPEC.loader is not None
WORKER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(WORKER)


class _FakeDeviceBuffer:
    def __init__(self, address: int, nbytes: int) -> None:
        self.address = address
        self.nbytes = nbytes
        self.freed = False

    def __int__(self) -> int:
        return self.address

    def free(self) -> None:
        self.freed = True


class _FakeCudaModule:
    def __init__(self) -> None:
        self.alloc_calls: list[int] = []
        self.buffers: list[_FakeDeviceBuffer] = []
        self.htod_calls = 0
        self.dtoh_calls = 0
        self.next_output: np.ndarray | None = None

    def mem_alloc(self, nbytes: int) -> _FakeDeviceBuffer:
        self.alloc_calls.append(nbytes)
        buf = _FakeDeviceBuffer(0x1000 + len(self.buffers) * 0x1000, nbytes)
        self.buffers.append(buf)
        return buf

    def memcpy_htod_async(self, _dst: Any, _src: np.ndarray, _stream: Any) -> None:
        self.htod_calls += 1

    def memcpy_dtoh_async(self, dst: np.ndarray, _src: Any, _stream: Any) -> None:
        self.dtoh_calls += 1
        if self.next_output is not None:
            dst[...] = self.next_output


class _FakeStream:
    def __init__(self) -> None:
        self.handle = 1234
        self.sync_calls = 0

    def synchronize(self) -> None:
        self.sync_calls += 1


class _FakeEngine:
    def get_tensor_name(self, idx: int) -> str:
        return "images" if idx == 0 else "output0"


class _FakeContext:
    def __init__(self, in_shape: tuple[int, ...], out_shape: tuple[int, ...]) -> None:
        self._shapes = {"images": in_shape, "output0": out_shape}
        self.addresses: dict[str, int] = {}
        self.exec_calls = 0

    def get_tensor_shape(self, name: str) -> tuple[int, ...]:
        return self._shapes[name]

    def set_tensor_address(self, name: str, addr: int) -> None:
        self.addresses[name] = addr

    def execute_async_v3(self, stream_handle: int) -> None:
        assert stream_handle == 1234
        self.exec_calls += 1


class OrinTrtVisionWorkerTests(unittest.TestCase):
    def test_trt_runner_reuses_preallocated_cuda_buffers_across_frames(self) -> None:
        cuda_mod = _FakeCudaModule()
        engine = _FakeEngine()
        context = _FakeContext((1, 3, 48, 64), (1, 6, 8))
        stream = _FakeStream()

        # Saída sintética com uma detecção válida.
        raw_out = np.zeros((1, 6, 8), dtype=np.float32)
        raw_out[0, :, 0] = [32.0, 24.0, 12.0, 14.0, 0.9, 0.1]
        cuda_mod.next_output = raw_out

        runner = WORKER.TrtYoloV8Runner(cuda_mod, engine, context, stream)
        # Pré-alocado na inicialização: exatamente 2 chamadas a mem_alloc (input e output).
        self.assertEqual(len(cuda_mod.alloc_calls), 2)

        frame = np.full((48, 64), 120, dtype=np.uint8)
        for _ in range(5):
            dets = runner.infer(frame, conf_threshold=0.45)
            self.assertEqual(len(dets), 1)
            self.assertEqual(dets[0]["class_id"], 1)

        # Nenhuma realocação CUDA nos 5 quadros subsequentes.
        self.assertEqual(len(cuda_mod.alloc_calls), 2)
        self.assertEqual(context.exec_calls, 5)
        self.assertEqual(stream.sync_calls, 5)
        self.assertTrue(all(not buf.freed for buf in cuda_mod.buffers))

        runner.close()
        self.assertTrue(all(buf.freed for buf in cuda_mod.buffers))

    def test_gpu_stereo_matcher_reuses_stereobm_and_gpumat(self) -> None:
        created_matchers = 0
        created_gpumats = 0

        class _FakeGpuMat:
            def __init__(self) -> None:
                nonlocal created_gpumats
                created_gpumats += 1
                self.data: np.ndarray | None = None

            def upload(self, arr: np.ndarray) -> None:
                self.data = arr

            def download(self) -> np.ndarray:
                assert self.data is not None
                return self.data

        class _FakeStereoBM:
            def compute(self, left: _FakeGpuMat, _right: _FakeGpuMat, _stream: Any) -> _FakeGpuMat:
                out = _FakeGpuMat()
                assert left.data is not None
                out.data = np.full(left.data.shape, 160, dtype=np.int16)
                return out

        fake_cuda = types.SimpleNamespace(
            getCudaEnabledDeviceCount=lambda: 1,
            createStereoBM=lambda **kwargs: (_increment_matcher(), _FakeStereoBM())[1],
        )

        def _increment_matcher() -> None:
            nonlocal created_matchers
            created_matchers += 1

        fake_cv2 = types.SimpleNamespace(
            cuda=fake_cuda,
            cuda_GpuMat=_FakeGpuMat,
            cuda_Stream=types.SimpleNamespace(Null=lambda: object()),
        )

        prev_cv2 = sys.modules.get("cv2")
        sys.modules["cv2"] = fake_cv2  # type: ignore[assignment]
        try:
            matcher = WORKER.GpuStereoMatcher(max_disparity=64)
            self.assertEqual(created_matchers, 1)
            self.assertEqual(created_gpumats, 2)

            left = np.zeros((16, 16), dtype=np.uint8)
            right = np.zeros((16, 16), dtype=np.uint8)
            for _ in range(3):
                disp = matcher.compute(left, right)
                self.assertEqual(disp.shape, (16, 16))
                self.assertAlmostEqual(float(disp[0, 0]), 10.0, places=4)

            self.assertEqual(created_matchers, 1)
        finally:
            if prev_cv2 is None:
                sys.modules.pop("cv2", None)
            else:
                sys.modules["cv2"] = prev_cv2

    def test_vectorized_yolov8_decode_applies_iou_nms_to_suppress_duplicates(self) -> None:
        # Formato [1, 4 + 2 classes, 8 anchors]
        raw = np.zeros((1, 6, 8), dtype=np.float32)
        # Duas caixas altamente sobrepostas (IoU > 0.8) para o mesmo objeto.
        raw[0, :, 0] = [100.0, 100.0, 40.0, 60.0, 0.92, 0.05]
        raw[0, :, 1] = [102.0, 101.0, 40.0, 60.0, 0.78, 0.10]
        # Uma caixa distinta sem sobreposição.
        raw[0, :, 2] = [300.0, 200.0, 30.0, 50.0, 0.10, 0.85]
        # Uma detecção NaN / inválida que deve ser descartada.
        raw[0, :, 3] = [150.0, 150.0, 20.0, 20.0, float("nan"), 0.0]

        dets = WORKER.decode_yolov8_predictions(
            raw,
            width=640,
            height=480,
            conf_threshold=0.45,
            iou_threshold=0.45,
        )
        self.assertEqual(len(dets), 2)
        self.assertAlmostEqual(float(dets[0]["confidence"]), 0.92, places=4)
        self.assertEqual(int(dets[0]["class_id"]), 1)
        self.assertAlmostEqual(float(dets[1]["confidence"]), 0.85, places=4)
        self.assertEqual(int(dets[1]["class_id"]), 2)

    def test_project_detections_3d_returns_empty_without_valid_disparity(self) -> None:
        dets = [
            {
                "class_id": 1,
                "confidence": 0.95,
                "cx_px": 100.0,
                "cy_px": 80.0,
                "width_px": 20.0,
                "height_px": 40.0,
            }
        ]
        # Mapa de disparidade sem valores válidos (> 0.5): não pode fabricar disp = 1.0.
        empty_disp = np.zeros((160, 200), dtype=np.float32)
        obstacles_empty = WORKER._project_detections_3d(
            dets, empty_disp, width=200, focal_px=525.0, baseline_m=0.12
        )
        self.assertEqual(obstacles_empty, [])

        # Com disparidade válida (10 px), projeta distância correta: (525 * 0.12) / 10 = 6.3 m.
        valid_disp = np.full((160, 200), 10.0, dtype=np.float32)
        obstacles_valid = WORKER._project_detections_3d(
            dets, valid_disp, width=200, focal_px=525.0, baseline_m=0.12
        )
        self.assertEqual(len(obstacles_valid), 1)
        self.assertAlmostEqual(float(obstacles_valid[0]["distance_m"]), 6.3, places=4)


if __name__ == "__main__":
    unittest.main()
