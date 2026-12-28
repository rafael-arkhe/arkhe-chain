"""Testes de contrato para `scripts/orin_trt_vision_worker.py` (SHM zero-copy, reuso CUDA, GpuStereoMatcher, NMS e disparidade fail-closed)."""

from __future__ import annotations

import hashlib
import importlib.util
import mmap
import os
import struct
import sys
import tempfile
import types
import unittest
from pathlib import Path
from typing import Any

try:
    import numpy as np
except ModuleNotFoundError:
    np = None  # type: ignore[assignment]

WORKER_PATH = Path(__file__).resolve().parents[1] / "orin_trt_vision_worker.py"
SPEC = importlib.util.spec_from_file_location("orin_trt_vision_worker", WORKER_PATH)
assert SPEC is not None and SPEC.loader is not None
worker: Any = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(worker)


class FakeDevicePtr(int):
    """Ponteiro CUDA sintético com método `.free()` para auditar ciclo de vida."""

    def __new__(cls, addr: int):
        obj = super().__new__(cls, addr)
        obj.freed = False
        return obj

    def free(self) -> None:
        self.freed = True


class FakeCudaStream:
    def __init__(self) -> None:
        self.handle = 0x1234
        self.sync_calls = 0

    def synchronize(self) -> None:
        self.sync_calls += 1


class FakeCudaModule:
    """Stub determinístico de pycuda.driver para auditar alocações persistentes."""

    def __init__(self) -> None:
        self.pagelocked_calls = 0
        self.mem_alloc_calls = 0
        self.htod_calls = 0
        self.dtoh_calls = 0

    def pagelocked_empty(self, shape, dtype):
        self.pagelocked_calls += 1
        return np.zeros(shape, dtype=dtype)

    def mem_alloc(self, nbytes: int):
        self.mem_alloc_calls += 1
        return FakeDevicePtr(0x10000 + self.mem_alloc_calls * 0x1000)

    def memcpy_htod_async(self, dst, src, stream) -> None:
        self.htod_calls += 1

    def memcpy_dtoh_async(self, dst, src, stream) -> None:
        self.dtoh_calls += 1
        dst.fill(0.0)
        dst[0, :, 0] = [320.0, 240.0, 100.0, 120.0, 0.91, 0.05]


class FakeTrtEngine:
    def __init__(self) -> None:
        self._names = ["images", "output0"]

    def get_tensor_name(self, idx: int) -> str:
        return self._names[idx]


class FakeTrtContext:
    def __init__(self) -> None:
        self.addresses: dict[str, int] = {}
        self.execute_calls = 0

    def get_tensor_shape(self, name: str):
        return (1, 3, 480, 640) if name == "images" else (1, 6, 10)

    def set_tensor_address(self, name: str, addr: int) -> None:
        self.addresses[name] = addr

    def execute_async_v3(self, stream_handle: int) -> None:
        self.execute_calls += 1


class TestShmProtocolStdlib(unittest.TestCase):
    """Testes de contrato do protocolo binário SHM/IPC (`ARKV`/`ARKQ`/`ARKR`) em Python stdlib sem `numpy`."""

    def test_shm_header_roundtrip_without_numpy(self) -> None:
        width, height = 16, 8
        frame_len = width * height
        slot_stride = worker.SHM_HEADER_STRUCT.size + frame_len * 2
        self.assertEqual(worker.SHM_HEADER_BYTES, 64)
        left_bytes = bytes([42] * frame_len)
        right_bytes = bytes([84] * frame_len)

        with tempfile.TemporaryFile() as tmp:
            tmp.truncate(slot_stride * 2)
            mm = mmap.mmap(
                tmp.fileno(), slot_stride * 2, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE
            )
            try:
                slot_idx = 1
                base = slot_idx * slot_stride
                worker.SHM_HEADER_STRUCT.pack_into(
                    mm,
                    base,
                    worker.SHM_MAGIC,
                    worker.SHM_PROTOCOL_VERSION,
                    2,
                    slot_stride,
                    77,
                    width,
                    height,
                    520.0,
                    0.12,
                    frame_len,
                    frame_len,
                    slot_idx,
                    0,
                    0,
                    0,
                    0,
                )
                mm[base + 64 : base + 64 + frame_len] = left_bytes
                mm[base + 64 + frame_len : base + 64 + 2 * frame_len] = right_bytes

                meta, left_view, right_view = worker.read_shm_slot_bytes(mm, slot_idx, slot_stride)
                try:
                    self.assertEqual(meta["frame_id"], 77)
                    self.assertEqual(meta["width"], width)
                    self.assertEqual(meta["height"], height)
                    self.assertAlmostEqual(meta["focal_px"], 520.0, places=3)
                    self.assertAlmostEqual(meta["baseline_m"], 0.12, places=4)
                    self.assertEqual(meta["slot_index"], slot_idx)
                    self.assertEqual(len(left_view), frame_len)
                    self.assertEqual(len(right_view), frame_len)
                    self.assertEqual(left_view[0], 42)
                    self.assertEqual(right_view[0], 84)
                finally:
                    left_view.release()
                    right_view.release()

                # Cabeçalho corrompido (assinatura mágica inválida) deve falhar fechado.
                mm[base : base + 4] = b"BAD!"
                with self.assertRaises(ValueError):
                    worker.unpack_shm_header(mm, base)
            finally:
                mm.close()

    def test_ipc_request_arkq_roundtrip_and_invalid_magic(self) -> None:
        raw = worker.pack_ipc_req(slot_index=1, frame_id=987654321)
        self.assertEqual(len(raw), 16)
        self.assertEqual(raw[:4], b"ARKQ")
        self.assertEqual(worker.unpack_ipc_req(raw), (1, 987654321))

        with self.assertRaises(ValueError):
            worker.unpack_ipc_req(b"NOPE" + raw[4:])

    def test_ipc_response_arkr_and_obstacle_layout_without_numpy(self) -> None:
        hdr = worker.pack_ipc_resp_header(
            status=0, hw_accel=1, obstacle_count=1, inference_ns=12_345_678
        )
        obs = worker.IPC_OBSTACLE_STRUCT.pack(2, 0.88, 2.5, -0.1, 0.5, 1.2)
        self.assertEqual(len(hdr), 24)
        self.assertEqual(len(obs), 24)
        self.assertEqual(worker.unpack_ipc_resp_header(hdr), (0, 1, 1, 12_345_678))
        magic, status, hw, count, ns = struct.unpack("<4sIIIQ", hdr)
        self.assertEqual((magic, status, hw, count, ns), (b"ARKR", 0, 1, 1, 12_345_678))

        with self.assertRaises(ValueError):
            worker.unpack_ipc_resp_header(b"BADR" + hdr[4:])

    def test_shm_header_rejects_invalid_magic_and_dimensions_fail_closed(self) -> None:
        buf = bytearray(worker.SHM_HEADER_BYTES + 64)
        worker.SHM_HEADER_STRUCT.pack_into(
            buf,
            0,
            b"BAD!",
            worker.SHM_PROTOCOL_VERSION,
            2,
            len(buf),
            1,
            4,
            4,
            520.0,
            0.12,
            16,
            16,
            0,
            0,
            0,
            0,
            0,
        )
        with self.assertRaises(ValueError):
            worker.read_shm_slot_bytes(memoryview(buf), 0, len(buf))

        # Magic válido, mas dimensões inconsistentes (left_len < width * height).
        worker.SHM_HEADER_STRUCT.pack_into(
            buf,
            0,
            worker.SHM_MAGIC,
            worker.SHM_PROTOCOL_VERSION,
            2,
            len(buf),
            2,
            8,
            8,
            520.0,
            0.12,
            4,
            4,
            0,
            0,
            0,
            0,
            0,
        )
        with self.assertRaises(ValueError):
            worker.read_shm_slot_bytes(memoryview(buf), 0, len(buf))

    def test_open_shm_mapping_rejects_traversal_symlink_and_truncated_size(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            shm_dir = Path(tmpdir)
            valid_size = worker.SHM_HEADER_BYTES + 128

            # 1. Travessia de caminho e nomes POSIX SHM malformados devem falhar fechado.
            invalid_names = [
                "",
                "/",
                ".",
                "..",
                "/..",
                "../etc/passwd",
                "/../etc/passwd",
                "//etc/passwd",
                "sub/segment",
                "sub\\segment",
                "arkhe..vis",
                "arkhe\x00vis",
                "arkhe vis",
                "a" * (worker.SHM_NAME_MAX_LEN + 1),
            ]
            for bad_name in invalid_names:
                with self.subTest(bad_name=bad_name):
                    with self.assertRaises(ValueError):
                        worker.open_shm_mapping(bad_name, valid_size, shm_dir=shm_dir)

            # 2. Tamanho inválido (<= 0, bool ou < SHM_HEADER_BYTES) deve falhar fechado.
            for bad_size in (0, -1, True, worker.SHM_HEADER_BYTES - 1):
                with self.subTest(bad_size=bad_size):
                    with self.assertRaises(ValueError):
                        worker.open_shm_mapping("/arkhe_vis_real_0", bad_size, shm_dir=shm_dir)

            # 3. Symlink deve ser rejeitado via O_NOFOLLOW (OSError/ELOOP).
            target_file = shm_dir / "arkhe_vis_real_0"
            target_file.write_bytes(b"\x00" * valid_size)
            symlink_file = shm_dir / "arkhe_vis_link_0"
            os.symlink(target_file, symlink_file)
            with self.assertRaises(OSError):
                worker.open_shm_mapping("/arkhe_vis_link_0", valid_size, shm_dir=shm_dir)

            # 4. Arquivo não regular (diretório) deve ser rejeitado via fstat (S_ISREG).
            subdir = shm_dir / "arkhe_vis_dir_0"
            subdir.mkdir()
            with self.assertRaises(ValueError):
                worker.open_shm_mapping("/arkhe_vis_dir_0", valid_size, shm_dir=shm_dir)

            # 5. Arquivo truncado (st_size < shm_size) deve falhar fechado.
            truncated_file = shm_dir / "arkhe_vis_trunc_0"
            truncated_file.write_bytes(b"\x00" * (valid_size - 1))
            with self.assertRaises(ValueError):
                worker.open_shm_mapping("/arkhe_vis_trunc_0", valid_size, shm_dir=shm_dir)

            # 6. Arquivo regular válido com tamanho suficiente deve mapear zero-copy com sucesso.
            fd, mm = worker.open_shm_mapping("/arkhe_vis_real_0", valid_size, shm_dir=shm_dir)
            try:
                self.assertEqual(len(mm), valid_size)
            finally:
                mm.close()
                os.close(fd)

    def test_unpack_shm_header_and_slot_reject_nonfinite_and_oob_slot(self) -> None:
        width, height = 4, 4
        frame_len = width * height
        slot_stride = worker.SHM_HEADER_BYTES + frame_len * 2
        buf = bytearray(slot_stride * 2)

        def _pack_slot(
            slot_idx: int,
            *,
            slot_count: int = 2,
            stride: int = slot_stride,
            focal_px: float = 520.0,
            baseline_m: float = 0.12,
            header_slot: int | None = None,
        ) -> None:
            worker.SHM_HEADER_STRUCT.pack_into(
                buf,
                slot_idx * slot_stride,
                worker.SHM_MAGIC,
                worker.SHM_PROTOCOL_VERSION,
                slot_count,
                stride,
                42,
                width,
                height,
                focal_px,
                baseline_m,
                frame_len,
                frame_len,
                slot_idx if header_slot is None else header_slot,
                0,
                0,
                0,
                0,
            )

        # 1. Calibração não-finita ou não-positiva deve ser rejeitada em unpack_shm_header e read_shm_slot_bytes.
        for bad_focal in (float("nan"), float("inf"), float("-inf"), 0.0, -520.0):
            with self.subTest(bad_focal=bad_focal):
                _pack_slot(0, focal_px=bad_focal)
                with self.assertRaises(ValueError):
                    worker.unpack_shm_header(buf, 0)
                with self.assertRaises(ValueError):
                    worker.read_shm_slot_bytes(memoryview(buf), 0, slot_stride)

        for bad_baseline in (float("nan"), float("inf"), float("-inf"), 0.0, -0.12):
            with self.subTest(bad_baseline=bad_baseline):
                _pack_slot(0, baseline_m=bad_baseline)
                with self.assertRaises(ValueError):
                    worker.unpack_shm_header(buf, 0)
                with self.assertRaises(ValueError):
                    worker.read_shm_slot_bytes(memoryview(buf), 0, slot_stride)

        # 2. Metadados de slot inválidos no cabeçalho (slot_count == 0, header_slot >= slot_count, stride curto).
        _pack_slot(0, slot_count=0)
        with self.assertRaises(ValueError):
            worker.unpack_shm_header(buf, 0)

        _pack_slot(0, slot_count=2, header_slot=2)
        with self.assertRaises(ValueError):
            worker.unpack_shm_header(buf, 0)

        _pack_slot(0, stride=worker.SHM_HEADER_BYTES + frame_len)
        with self.assertRaises(ValueError):
            worker.unpack_shm_header(buf, 0)

        # 3. Limites de slot_index (negativo, OOB, stride inválido/divergente, divergência de slot_index).
        _pack_slot(0)
        _pack_slot(1)
        for bad_slot in (-1, 2, 99):
            with self.subTest(bad_slot=bad_slot):
                with self.assertRaises(ValueError):
                    worker.read_shm_slot_bytes(memoryview(buf), bad_slot, slot_stride)

        with self.assertRaises(ValueError):
            worker.read_shm_slot_bytes(memoryview(buf), 0, worker.SHM_HEADER_BYTES - 1)
        with self.assertRaises(ValueError):
            worker.read_shm_slot_bytes(memoryview(buf), 0, slot_stride + 16)

        # slot_index 1 dentro do buffer, mas slot_count do cabeçalho declara apenas 1 slot.
        _pack_slot(1, slot_count=1, header_slot=0)
        with self.assertRaises(ValueError):
            worker.read_shm_slot_bytes(memoryview(buf), 1, slot_stride)

        # Divergência entre slot_index requisitado (0) e header_slot (1).
        _pack_slot(0, slot_count=2, header_slot=1)
        with self.assertRaises(ValueError):
            worker.read_shm_slot_bytes(memoryview(buf), 0, slot_stride)

        # Offset fora dos limites em unpack_shm_header.
        with self.assertRaises(ValueError):
            worker.unpack_shm_header(buf, -1)
        with self.assertRaises(ValueError):
            worker.unpack_shm_header(buf, len(buf) - worker.SHM_HEADER_BYTES + 1)

        # Verifica que read_shm_slot também aplica os mesmos limites quando numpy está presente.
        prev_np = worker.np
        worker.np = types.SimpleNamespace(
            uint8="u1",
            frombuffer=lambda *args, **kwargs: None,
        )
        try:
            with self.assertRaises(ValueError):
                worker.read_shm_slot(memoryview(buf), -1, slot_stride)
            with self.assertRaises(ValueError):
                worker.read_shm_slot(memoryview(buf), 2, slot_stride)
        finally:
            worker.np = prev_np

    def test_verify_engine_sha256_rejects_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir_str:
            tmp_dir = Path(tmp_dir_str)
            engine_path = tmp_dir / "yolov8n.engine"
            payload = b"arkhe-tensorrt-engine-bytes" * 4096
            engine_path.write_bytes(payload)
            expected = hashlib.sha256(payload).hexdigest()

            # Digest exato (e maiúsculo com prefixo 0x) deve ser aceito.
            self.assertEqual(worker.verify_engine_sha256(engine_path, expected), expected)
            self.assertEqual(
                worker.verify_engine_sha256(engine_path, f"0x{expected.upper()}"), expected
            )

            # Digest divergente deve falhar fechado em verify_engine_sha256 e em _load_trt_and_cuda.
            wrong = ("a" if expected[0] != "a" else "b") + expected[1:]
            with self.assertRaises(ValueError):
                worker.verify_engine_sha256(engine_path, wrong)
            with self.assertRaises(ValueError):
                worker._load_trt_and_cuda(engine_path, wrong)

            # Digests malformados ou todo-zero devem falhar fechado.
            for bad_digest in ("", "1234", "z" * 64, "0" * 64):
                with self.subTest(bad_digest=bad_digest):
                    with self.assertRaises(ValueError):
                        worker.verify_engine_sha256(engine_path, bad_digest)

            # Symlink para .engine deve ser rejeitado por O_NOFOLLOW.
            symlink_engine = tmp_dir / "symlink.engine"
            symlink_engine.symlink_to(engine_path)
            with self.assertRaises(OSError):
                worker.verify_engine_sha256(symlink_engine, expected)


@unittest.skipIf(np is None, "optional hardware dependency 'numpy' not installed")
class OrinTrtVisionWorkerTests(unittest.TestCase):
    def test_read_shm_slot_zero_copy_from_mmap(self) -> None:
        width, height = 16, 8
        frame_len = width * height
        slot_stride = worker.SHM_HEADER_STRUCT.size + frame_len * 2
        left_bytes = bytes([42] * frame_len)
        right_bytes = bytes([84] * frame_len)

        with tempfile.TemporaryFile() as tmp:
            tmp.truncate(slot_stride * 2)
            mm = mmap.mmap(
                tmp.fileno(), slot_stride * 2, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE
            )
            try:
                slot_idx = 1
                base = slot_idx * slot_stride
                worker.SHM_HEADER_STRUCT.pack_into(
                    mm,
                    base,
                    worker.SHM_MAGIC,
                    worker.SHM_PROTOCOL_VERSION,
                    2,
                    slot_stride,
                    77,
                    width,
                    height,
                    520.0,
                    0.12,
                    frame_len,
                    frame_len,
                    slot_idx,
                    0,
                    0,
                    0,
                    0,
                )
                mm[base + 64 : base + 64 + frame_len] = left_bytes
                mm[base + 64 + frame_len : base + 64 + 2 * frame_len] = right_bytes

                meta, left_img, right_img = worker.read_shm_slot(mm, slot_idx, slot_stride)
                self.assertEqual(meta["frame_id"], 77)
                self.assertEqual(meta["width"], width)
                self.assertEqual(meta["height"], height)
                self.assertAlmostEqual(meta["focal_px"], 520.0, places=3)
                self.assertAlmostEqual(meta["baseline_m"], 0.12, places=4)
                self.assertEqual(left_img.shape, (height, width))
                self.assertEqual(right_img.shape, (height, width))
                self.assertEqual(int(left_img[0, 0]), 42)
                self.assertEqual(int(right_img[0, 0]), 84)
                # Libera visões NumPy zero-copy antes de fechar o mapeamento mmap.
                del left_img, right_img
            finally:
                mm.close()

    def test_trt_session_reuses_pinned_and_device_buffers_across_frames(self) -> None:
        fake_cuda = FakeCudaModule()
        fake_engine = FakeTrtEngine()
        fake_context = FakeTrtContext()
        fake_stream = FakeCudaStream()
        session = worker.TrtYoloV8Session(
            cuda_mod=fake_cuda,
            engine=fake_engine,
            context=fake_context,
            stream=fake_stream,
            input_shape=(1, 3, 480, 640),
        )
        # Alocação ocorre exatamente uma vez por binding (1 input + 1 output).
        self.assertEqual(fake_cuda.pagelocked_calls, 2)
        self.assertEqual(fake_cuda.mem_alloc_calls, 2)

        sample_frame = np.full((480, 640), 128, dtype=np.uint8)
        for _ in range(5):
            dets = session.infer(sample_frame, conf_threshold=0.45)
            self.assertEqual(len(dets), 1)
            self.assertAlmostEqual(float(dets[0]["confidence"]), 0.91, places=3)

        # Nenhuma nova alocação CUDA ou pagelocked durante o loop de inferência.
        self.assertEqual(fake_cuda.pagelocked_calls, 2)
        self.assertEqual(fake_cuda.mem_alloc_calls, 2)
        self.assertEqual(fake_cuda.htod_calls, 5)
        self.assertEqual(fake_cuda.dtoh_calls, 5)
        self.assertEqual(fake_context.execute_calls, 5)
        self.assertEqual(fake_stream.sync_calls, 5)

        session.close()
        self.assertTrue(session.d_input.freed)
        self.assertTrue(session.d_output.freed)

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

        def _increment_matcher() -> None:
            nonlocal created_matchers
            created_matchers += 1

        fake_cuda = types.SimpleNamespace(
            getCudaEnabledDeviceCount=lambda: 1,
            createStereoBM=lambda **kwargs: (_increment_matcher(), _FakeStereoBM())[1],
        )
        fake_cv2 = types.SimpleNamespace(
            cuda=fake_cuda,
            cuda_GpuMat=_FakeGpuMat,
            cuda_Stream=types.SimpleNamespace(Null=lambda: object()),
        )

        prev_cv2 = sys.modules.get("cv2")
        sys.modules["cv2"] = fake_cv2  # type: ignore[assignment]
        try:
            matcher = worker.GpuStereoMatcher(max_disparity=64)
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

    def test_vectorized_yolov8_decoder_applies_iou_nms_and_threshold(self) -> None:
        # Formato YOLOv8 (1, 4 + 2_classes, 10_candidates):
        raw = np.zeros((1, 6, 10), dtype=np.float32)
        raw[0, :, 0] = [320.0, 240.0, 100.0, 100.0, 0.90, 0.05]
        raw[0, :, 1] = [325.0, 242.0, 100.0, 100.0, 0.75, 0.05]
        raw[0, :, 2] = [100.0, 100.0, 60.0, 60.0, 0.05, 0.80]
        raw[0, :, 3] = [500.0, 400.0, 50.0, 50.0, 0.20, 0.10]

        dets = worker.decode_yolov8_predictions_nms(
            raw,
            frame_width=640,
            frame_height=480,
            conf_threshold=0.45,
            iou_threshold=0.45,
        )
        self.assertEqual(len(dets), 2)
        self.assertEqual(dets[0]["class_id"], 1)
        self.assertAlmostEqual(float(dets[0]["confidence"]), 0.90, places=3)
        self.assertEqual(dets[1]["class_id"], 2)
        self.assertAlmostEqual(float(dets[1]["confidence"]), 0.80, places=3)

    def test_project_detections_3d_fail_closed_without_valid_disparity(self) -> None:
        disparity_invalid = np.zeros((480, 640), dtype=np.float32)
        detections = [
            {
                "class_id": 1,
                "confidence": 0.95,
                "cx_px": 250.0,
                "cy_px": 215.0,
                "width_px": 100.0,
                "height_px": 130.0,
            }
        ]
        obstacles = worker._project_detections_3d(
            detections,
            disparity_invalid,
            width=640,
            focal_px=520.0,
            baseline_m=0.12,
        )
        # Sem disparidade válida (> 0.5 px), não deve fabricar distância com disp=1.0.
        self.assertEqual(obstacles, [])

        disparity_valid = np.zeros((480, 640), dtype=np.float32)
        disparity_valid[150:280, 200:300] = 20.0
        obstacles_valid = worker._project_detections_3d(
            detections,
            disparity_valid,
            width=640,
            focal_px=520.0,
            baseline_m=0.12,
        )
        self.assertEqual(len(obstacles_valid), 1)
        expected_dist = (520.0 * 0.12) / 20.0
        self.assertAlmostEqual(float(obstacles_valid[0]["distance_m"]), expected_dist, places=3)

    def test_binary_response_packing_layout(self) -> None:
        hdr = worker.IPC_RESP_HEADER_STRUCT.pack(worker.IPC_RESP_MAGIC, 0, 1, 1, 12_345_678)
        obs = worker.IPC_OBSTACLE_STRUCT.pack(2, 0.88, 2.5, -0.1, 0.5, 1.2)
        self.assertEqual(len(hdr), 24)
        self.assertEqual(len(obs), 24)
        magic, status, hw, count, ns = struct.unpack("<4sIIIQ", hdr)
        self.assertEqual((magic, status, hw, count, ns), (b"ARKR", 0, 1, 1, 12_345_678))


if __name__ == "__main__":
    unittest.main()
