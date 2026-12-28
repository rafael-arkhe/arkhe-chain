#!/usr/bin/env python3
"""Worker isolado de visão TensorRT YOLOv8 + disparidade estéreo GPU para Jetson Orin HIL.

Este processo é acionado pelo backend `TensorRtYoloV8GpuStereoBackend` em
`cognition/arkhe-perception/src/vision.rs` sobre um anel duplo em memória compartilhada
POSIX (`mmap`) com notificações binárias em `stdin`/`stdout` (zero Base64, zero JSONL),
mantendo transferências GPU e streams CUDA isolados do loop proprioceptivo de 1 kHz (`PC-3`, `PC-4`, `PC-5`).

Modo estrito (fail-closed): exige TensorRT + CUDA ativos na bancada Jetson Orin e um
arquivo `.engine` compilado para o SoC alvo. Em hosts sem GPU/TensorRT, falha fechado
com código de erro explícito.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import math
import mmap
import os
import re
import stat
import struct
import sys
import time
from pathlib import Path
from typing import Any

try:
    import numpy as np
except ModuleNotFoundError:
    np = None  # type: ignore[assignment]

SHM_MAGIC = b"ARKV"
SHM_PROTOCOL_VERSION = 1
SHM_HEADER_STRUCT = struct.Struct("<4sIIIQHHffIIIIIII")
SHM_HEADER_BYTES = SHM_HEADER_STRUCT.size  # 64 bytes
DEFAULT_SHM_DIR = Path("/dev/shm")
SHM_NAME_MAX_LEN = 255
SHM_NAME_PATTERN = re.compile(r"^[A-Za-z0-9._-]+$")

IPC_READY_MAGIC = b"ARK0"
IPC_REQ_MAGIC = b"ARKQ"
IPC_REQ_STRUCT = struct.Struct("<4sIQ")  # 16 bytes
IPC_RESP_MAGIC = b"ARKR"
IPC_RESP_HEADER_STRUCT = struct.Struct("<4sIIIQ")  # 24 bytes
IPC_OBSTACLE_STRUCT = struct.Struct("<Ifffff")  # 24 bytes
MAX_OBSTACLES = 16

# Contrato fail-closed de nome SHM plano (sem `/`, `\` ou `..`) e digest SHA-256.
SHM_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$")
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
ENGINE_HASH_CHUNK_BYTES = 64 * 1024


def validate_shm_name(shm_name: str) -> str:
    """Valida e normaliza o nome de segmento POSIX SHM sob invariantes fail-closed.

    Invariantes de fronteira (complexidade `O(1)` limitada por `SHM_NAME_MAX_LEN = 255`):
    - Aceita no máximo uma barra inicial (`/`) compatível com `shm_open` (`vision.rs`);
      rejeita barras duplicadas (`//`), separadores internos (`/` ou `\\`), bytes NUL,
      segmentos especiais (`.` ou `..`), sequências de travessia (`..`), string vazia
      ou comprimento superior a `SHM_NAME_MAX_LEN`.
    - Restringe os caracteres restantes ao conjunto seguro de `SHM_NAME_RE`.

    Retorna o nome base sem a barra inicial ou levanta `ValueError` em modo fail-closed.
    """
    if not isinstance(shm_name, str) or not shm_name:
        raise ValueError("FAIL_CLOSED: nome de segmento shm vazio ou inválido")
    if "\x00" in shm_name:
        raise ValueError("FAIL_CLOSED: nome de segmento shm contém byte NUL")
    trimmed = shm_name[1:] if shm_name.startswith("/") else shm_name
    if not trimmed or len(trimmed) > SHM_NAME_MAX_LEN:
        raise ValueError(
            f"FAIL_CLOSED: nome de segmento shm fora dos limites (1..={SHM_NAME_MAX_LEN}): {shm_name!r}"
        )
    if (
        trimmed in {".", ".."}
        or ".." in trimmed
        or "/" in trimmed
        or "\\" in trimmed
        or SHM_NAME_RE.fullmatch(trimmed) is None
    ):
        raise ValueError(f"FAIL_CLOSED: nome de segmento shm inválido: {shm_name!r}")
    return trimmed


def verify_engine_sha256(engine_path: Path, expected_sha256: str) -> str:
    """Verifica o digest SHA-256 do arquivo `.engine` em blocos de 64 KiB (O(B) tempo, O(1) espaço).

    Pré-requisitos de contrato:
    - `expected_sha256` deve conter 64 dígitos hexadecimais não nulos;
    - `engine_path` deve ser arquivo regular (sem symlink via `O_NOFOLLOW`) e casar em tempo constante.
    """
    if not isinstance(expected_sha256, str):
        raise ValueError("FAIL_CLOSED: expected_engine_sha256 deve ser string hexadecimal")
    normalized = expected_sha256.strip().lower()
    if normalized.startswith("0x"):
        normalized = normalized[2:]
    if not SHA256_HEX_RE.fullmatch(normalized) or normalized == "0" * 64:
        raise ValueError(
            "FAIL_CLOSED: expected_engine_sha256 inválido "
            f"(esperados 64 hex não nulos): {expected_sha256!r}"
        )
    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(str(engine_path), open_flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"FAIL_CLOSED: artefato TensorRT não é arquivo regular: {engine_path}")
    except Exception:
        os.close(fd)
        raise

    hasher = hashlib.sha256()
    with os.fdopen(fd, "rb", buffering=0) as fp:
        while True:
            chunk = fp.read(ENGINE_HASH_CHUNK_BYTES)
            if not chunk:
                break
            hasher.update(chunk)
    actual = hasher.hexdigest()
    if not hmac.compare_digest(actual, normalized):
        raise ValueError(
            f"FAIL_CLOSED: divergência de SHA-256 no engine TensorRT '{engine_path}': "
            f"esperado {normalized}, obtido {actual}"
        )
    return actual


def validate_shm_slot_bounds(
    slot_index: int,
    slot_stride: int,
    buffer_len: int,
    *,
    slot_count: int | None = None,
) -> int:
    """Valida limites de índice, stride e capacidade do buffer SHM em modo fail-closed.

    Invariantes de fronteira (complexidade `O(1)` em tempo e `O(1)` em espaço extra):
    - `slot_index`, `slot_stride`, `buffer_len` e `slot_count` (quando informado) devem ser
      inteiros (não booleanos).
    - `slot_index >= 0`, `slot_stride >= SHM_HEADER_BYTES` e `buffer_len >= SHM_HEADER_BYTES`.
    - Quando `slot_count` é fornecido: `slot_count > 0` e `slot_index < slot_count`.
    - O intervalo `[offset, offset + slot_stride)` com `offset = slot_index * slot_stride`
      deve caber integralmente em `[0, buffer_len)`.

    Retorna o deslocamento em bytes (`offset`) ou levanta `ValueError` em modo fail-closed.
    """
    if (
        isinstance(slot_index, bool)
        or not isinstance(slot_index, int)
        or isinstance(slot_stride, bool)
        or not isinstance(slot_stride, int)
        or isinstance(buffer_len, bool)
        or not isinstance(buffer_len, int)
    ):
        raise ValueError("Parâmetros de limites de slot shm devem ser inteiros")
    if slot_index < 0:
        raise ValueError(f"slot_index negativo rejeitado: {slot_index}")
    if slot_stride < SHM_HEADER_BYTES:
        raise ValueError(
            f"slot_stride insuficiente para cabeçalho shm: {slot_stride} < {SHM_HEADER_BYTES}"
        )
    if buffer_len < SHM_HEADER_BYTES:
        raise ValueError(
            f"Buffer shm insuficiente para cabeçalho: {buffer_len} < {SHM_HEADER_BYTES}"
        )
    if slot_count is not None:
        if isinstance(slot_count, bool) or not isinstance(slot_count, int) or slot_count <= 0:
            raise ValueError(f"slot_count inválido no cabeçalho shm: {slot_count!r}")
        if slot_index >= slot_count:
            raise ValueError(
                f"slot_index fora dos limites do anel shm: {slot_index} >= {slot_count}"
            )
    offset = slot_index * slot_stride
    if offset + slot_stride > buffer_len:
        raise ValueError(
            f"Slot shm fora dos limites do buffer: offset={offset}, "
            f"slot_stride={slot_stride}, buffer_len={buffer_len}"
        )
    return offset


def _require_numpy() -> Any:
    """Garante fail-closed que `numpy` está disponível antes de operações de tensor/GPU."""
    if np is None:
        raise RuntimeError(
            "Dependência opcional 'numpy' indisponível neste host para inferência/estéreo GPU."
        )
    return np


def pack_ipc_req(slot_index: int, frame_id: int) -> bytes:
    """Empacota uma notificação binária `ARKQ` (16 bytes) em Python stdlib."""
    return IPC_REQ_STRUCT.pack(IPC_REQ_MAGIC, slot_index, frame_id)


def unpack_ipc_req(data: bytes | bytearray | memoryview) -> tuple[int, int]:
    """Desempacota e valida uma notificação binária `ARKQ` (16 bytes) em Python stdlib."""
    if len(data) != IPC_REQ_STRUCT.size:
        raise ValueError(
            f"Tamanho inválido de requisição IPC: {len(data)} != {IPC_REQ_STRUCT.size}"
        )
    magic, slot_index, frame_id = IPC_REQ_STRUCT.unpack(data)
    if magic != IPC_REQ_MAGIC:
        raise ValueError(f"Assinatura mágica IPC ARKQ inválida: {magic!r}")
    return int(slot_index), int(frame_id)


def pack_ipc_resp_header(
    status: int,
    hw_accel: int,
    obstacle_count: int,
    inference_ns: int,
) -> bytes:
    """Empacota cabeçalho binário `ARKR` (24 bytes) em Python stdlib."""
    return IPC_RESP_HEADER_STRUCT.pack(
        IPC_RESP_MAGIC, status, hw_accel, obstacle_count, inference_ns
    )


def unpack_ipc_resp_header(data: bytes | bytearray | memoryview) -> tuple[int, int, int, int]:
    """Desempacota e valida cabeçalho binário `ARKR` (24 bytes) em Python stdlib."""
    if len(data) != IPC_RESP_HEADER_STRUCT.size:
        raise ValueError(
            f"Tamanho inválido de cabeçalho ARKR: {len(data)} != {IPC_RESP_HEADER_STRUCT.size}"
        )
    magic, status, hw_accel, obstacle_count, inference_ns = IPC_RESP_HEADER_STRUCT.unpack(data)
    if magic != IPC_RESP_MAGIC:
        raise ValueError(f"Assinatura mágica IPC ARKR inválida: {magic!r}")
    return int(status), int(hw_accel), int(obstacle_count), int(inference_ns)


def unpack_shm_header(
    mm: bytes | bytearray | mmap.mmap | memoryview,
    offset: int = 0,
) -> dict[str, Any]:
    """Lê e valida o cabeçalho binário fixo `ARKV` (64 bytes) sem depender de `numpy`.

    Pré-requisitos fail-closed (O(1)):
    - `offset >= 0` e `offset + SHM_HEADER_BYTES <= len(mm)`;
    - `magic == SHM_MAGIC` e `version == SHM_PROTOCOL_VERSION`;
    - `slot_count > 0` e `0 <= slot_index < slot_count`;
    - `focal_px > 0` finito e `baseline_m > 0` finito;
    - `expected_len = width * height > 0`, `left_len >= expected_len`, `right_len >= expected_len`;
    - `stride >= SHM_HEADER_BYTES + 2 * expected_len`.
    """
    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
        raise ValueError(f"FAIL_CLOSED: offset de cabeçalho shm inválido: {offset!r}")
    view = memoryview(mm)
    try:
        if offset + SHM_HEADER_BYTES > len(view):
            raise ValueError(
                f"FAIL_CLOSED: buffer shm insuficiente para cabeçalho ARKV em offset={offset} (len={len(view)})"
            )
        (
            magic,
            version,
            slot_count,
            stride,
            frame_id,
            width,
            height,
            focal_px,
            baseline_m,
            left_len,
            right_len,
            header_slot,
            flags,
            _r0,
            _r1,
            _r2,
        ) = SHM_HEADER_STRUCT.unpack_from(view, offset)
    finally:
        view.release()

    if magic != SHM_MAGIC or version != SHM_PROTOCOL_VERSION:
        raise ValueError(f"Cabeçalho binário shm inválido (magic={magic!r}, version={version})")
    slot_count_i = int(slot_count)
    stride_i = int(stride)
    header_slot_i = int(header_slot)
    if slot_count_i <= 0 or header_slot_i >= slot_count_i:
        raise ValueError(
            "FAIL_CLOSED: slot_index/slot_count inválidos no cabeçalho shm "
            f"(slot_index={header_slot_i}, slot_count={slot_count_i})"
        )
    focal_val = float(focal_px)
    baseline_val = float(baseline_m)
    if not math.isfinite(focal_val) or focal_val <= 0.0:
        raise ValueError(f"FAIL_CLOSED: focal_px inválido no cabeçalho shm: {focal_val!r}")
    if not math.isfinite(baseline_val) or baseline_val <= 0.0:
        raise ValueError(f"FAIL_CLOSED: baseline_m inválido no cabeçalho shm: {baseline_val!r}")
    expected_len = int(width) * int(height)
    if expected_len == 0 or left_len < expected_len or right_len < expected_len:
        raise ValueError("Dimensões do quadro estéreo incompatíveis com cabeçalho shm")
    min_stride = SHM_HEADER_BYTES + 2 * expected_len
    if stride_i < min_stride:
        raise ValueError(f"FAIL_CLOSED: stride shm insuficiente ({stride_i} < {min_stride})")

    return {
        "frame_id": frame_id,
        "width": int(width),
        "height": int(height),
        "focal_px": focal_val,
        "baseline_m": baseline_val,
        "slot_count": slot_count_i,
        "slot_stride": stride_i,
        "slot_index": header_slot_i,
        "flags": int(flags),
        "left_len": int(left_len),
        "right_len": int(right_len),
    }


def _validate_shm_slot_layout(
    view: memoryview,
    slot_index: int,
    slot_stride: int,
) -> tuple[dict[str, Any], int, int, int]:
    """Valida limites do slot, cabeçalho `ARKV` e deslocamentos dos planos estéreo em `O(1)`."""
    offset = validate_shm_slot_bounds(slot_index, slot_stride, len(view))
    meta = unpack_shm_header(view, offset)
    validate_shm_slot_bounds(
        slot_index,
        slot_stride,
        len(view),
        slot_count=meta["slot_count"],
    )
    if meta["slot_index"] != slot_index:
        raise ValueError(
            f"FAIL_CLOSED: divergência de slot_index entre requisição ({slot_index}) "
            f"e cabeçalho shm ({meta['slot_index']})"
        )
    if meta["slot_stride"] != slot_stride:
        raise ValueError(
            f"FAIL_CLOSED: divergência de slot_stride entre worker ({slot_stride}) "
            f"e cabeçalho shm ({meta['slot_stride']})"
        )
    expected_len = meta["width"] * meta["height"]
    left_off = offset + SHM_HEADER_BYTES
    right_off = left_off + expected_len
    if right_off + expected_len > offset + slot_stride or right_off + expected_len > len(view):
        raise ValueError("Buffer shm truncado para o quadro estéreo declarado")
    return meta, left_off, right_off, expected_len


def read_shm_slot_bytes(
    mm: mmap.mmap | memoryview,
    slot_index: int,
    slot_stride: int,
) -> tuple[dict[str, Any], memoryview, memoryview]:
    """Lê cabeçalho `ARKV` (64 bytes) e retorna fatias `memoryview` zero-copy em Python stdlib.

    Pré-requisitos fail-closed (O(1) tempo e espaço):
    - `0 <= slot_index < slot_count` e `slot_index == meta["slot_index"]`;
    - `slot_stride >= SHM_HEADER_BYTES + 2 * expected_len` e `slot_stride == meta["slot_stride"]`;
    - `slot_index * slot_stride + slot_stride <= len(mm)`.
    """
    view = memoryview(mm)
    try:
        meta, left_off, right_off, expected_len = _validate_shm_slot_layout(
            view, slot_index, slot_stride
        )
        left_view = view[left_off : left_off + expected_len]
        right_view = view[right_off : right_off + expected_len]
    finally:
        view.release()
    return meta, left_view, right_view


def _load_trt_and_cuda(
    engine_path: Path,
    expected_engine_sha256: str,
) -> tuple[Any, Any, Any]:
    """Carrega runtime TensorRT e contexto CUDA/PyCUDA no Jetson Orin após validar SHA-256 do `.engine`."""
    verify_engine_sha256(engine_path, expected_engine_sha256)
    try:
        import pycuda.autoinit  # type: ignore[import-not-found]  # noqa: F401
        import pycuda.driver as cuda  # type: ignore[import-not-found]
        import tensorrt as trt  # type: ignore[import-not-found]
    except ImportError as exc:
        raise RuntimeError(
            f"Runtime TensorRT/PyCUDA indisponível neste host (exige Jetson Orin HIL): {exc}"
        ) from exc

    logger = trt.Logger(trt.Logger.WARNING)
    runtime = trt.Runtime(logger)
    engine_bytes = engine_path.read_bytes()
    engine = runtime.deserialize_cuda_engine(engine_bytes)
    if engine is None:
        raise RuntimeError(f"Falha ao desserializar engine TensorRT: {engine_path}")
    context = engine.create_execution_context()
    stream = cuda.Stream()
    return (trt, cuda), (engine, context), stream


def open_shm_mapping(
    shm_name: str,
    shm_size: int,
    *,
    shm_dir: Path = DEFAULT_SHM_DIR,
) -> tuple[int, mmap.mmap]:
    """Abre e mapeia em modo leitura zero-copy o segmento POSIX `<shm_dir>/<nome>` (fail-closed).

    Pré-requisitos de contrato:
    - `shm_name` deve satisfazer `validate_shm_name` (nome plano sem traversal);
    - `shm_size >= SHM_HEADER_BYTES`;
    - abertura com `O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK` seguida de `fstat`
      exigindo `S_ISREG` e `st_size >= shm_size`.
    """
    if isinstance(shm_size, bool) or not isinstance(shm_size, int) or shm_size < SHM_HEADER_BYTES:
        raise ValueError(
            f"FAIL_CLOSED: shm_size inválido: {shm_size!r} (mínimo {SHM_HEADER_BYTES} bytes)"
        )
    trimmed = validate_shm_name(shm_name)
    shm_path = shm_dir / trimmed
    open_flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    fd = os.open(str(shm_path), open_flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"FAIL_CLOSED: segmento shm não é arquivo regular: {shm_path}")
        if st.st_size < shm_size:
            raise ValueError(
                f"FAIL_CLOSED: segmento shm truncado (st_size={st.st_size} < shm_size={shm_size})"
            )
        mm = mmap.mmap(fd, shm_size, mmap.MAP_SHARED, mmap.PROT_READ)
    except Exception:
        os.close(fd)
        raise
    return fd, mm


def read_shm_slot(
    mm: mmap.mmap | memoryview,
    slot_index: int,
    slot_stride: int,
) -> tuple[dict[str, Any], np.ndarray, np.ndarray]:
    """Lê cabeçalho binário fixo (64 bytes) e cria visões NumPy zero-copy dos planos estéreo."""
    numpy_mod = _require_numpy()
    view = memoryview(mm)
    try:
        meta, left_off, right_off, expected_len = _validate_shm_slot_layout(
            view, slot_index, slot_stride
        )
    finally:
        view.release()

    width = meta["width"]
    height = meta["height"]
    left = numpy_mod.frombuffer(
        mm, dtype=numpy_mod.uint8, count=expected_len, offset=left_off
    ).reshape((height, width))
    right = numpy_mod.frombuffer(
        mm, dtype=numpy_mod.uint8, count=expected_len, offset=right_off
    ).reshape((height, width))
    return meta, left, right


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


def _nms_xyxy(
    boxes_xyxy: np.ndarray,
    scores: np.ndarray,
    iou_threshold: float = 0.45,
    max_detections: int = MAX_OBSTACLES,
) -> list[int]:
    """Aplica Non-Maximum Suppression (NMS) vetorizado por IoU em NumPy."""
    if boxes_xyxy.shape[0] == 0:
        return []
    x1 = boxes_xyxy[:, 0]
    y1 = boxes_xyxy[:, 1]
    x2 = boxes_xyxy[:, 2]
    y2 = boxes_xyxy[:, 3]
    areas = np.maximum(0.0, x2 - x1) * np.maximum(0.0, y2 - y1)
    order = np.argsort(scores)[::-1]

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

        inter = np.maximum(0.0, xx2 - xx1) * np.maximum(0.0, yy2 - yy1)
        denom = areas[i] + areas[rest] - inter
        iou = np.where(denom > 0.0, inter / denom, 0.0)
        order = rest[iou <= iou_threshold]
    return keep


def decode_yolov8_predictions_nms(
    host_output: np.ndarray,
    frame_width: int,
    frame_height: int,
    conf_threshold: float,
    iou_threshold: float = 0.45,
    max_detections: int = MAX_OBSTACLES,
) -> list[dict[str, float | int]]:
    """Decodifica tensores YOLOv8 `[1, 4+C, N]` de forma vetorizada em NumPy com NMS por IoU."""
    preds = np.squeeze(host_output, axis=0) if host_output.ndim == 3 else host_output
    if preds.ndim != 2:
        return []
    if preds.shape[0] < preds.shape[1]:
        preds = preds.T
    if preds.shape[1] < 5 or preds.shape[0] == 0:
        return []

    class_scores = preds[:, 4:]
    class_ids = np.argmax(class_scores, axis=1)
    confidences = class_scores[np.arange(preds.shape[0]), class_ids]
    finite_mask = np.isfinite(confidences) & np.all(np.isfinite(preds[:, :4]), axis=1)
    keep_mask = finite_mask & (confidences >= conf_threshold)
    if not np.any(keep_mask):
        return []

    filtered = preds[keep_mask]
    filtered_conf = np.clip(confidences[keep_mask], 0.0, 1.0)
    filtered_cls = class_ids[keep_mask]

    cx = np.clip(filtered[:, 0], 0.0, float(max(frame_width - 1, 0)))
    cy = np.clip(filtered[:, 1], 0.0, float(max(frame_height - 1, 0)))
    bw = np.maximum(filtered[:, 2], 1.0)
    bh = np.maximum(filtered[:, 3], 1.0)

    boxes_xyxy = np.stack(
        [cx - 0.5 * bw, cy - 0.5 * bh, cx + 0.5 * bw, cy + 0.5 * bh],
        axis=1,
    )

    kept_indices = _nms_xyxy(
        boxes_xyxy,
        filtered_conf,
        iou_threshold=iou_threshold,
        max_detections=max_detections,
    )
    detections: list[dict[str, float | int]] = []
    for idx in kept_indices:
        detections.append(
            {
                "class_id": int(filtered_cls[idx]) + 1,
                "confidence": float(filtered_conf[idx]),
                "cx_px": float(cx[idx]),
                "cy_px": float(cy[idx]),
                "width_px": float(bw[idx]),
                "height_px": float(bh[idx]),
            }
        )
    return detections


class TrtYoloV8Session:
    """Sessão persistente TensorRT com buffers host `pagelocked` e buffers CUDA pré-alocados."""

    def __init__(
        self,
        cuda_mod: Any,
        engine: Any,
        context: Any,
        stream: Any,
        input_shape: tuple[int, ...] | None = None,
    ) -> None:
        self._cuda = cuda_mod
        self._engine = engine
        self._context = context
        self._stream = stream

        self.input_name = engine.get_tensor_name(0)
        self.output_name = engine.get_tensor_name(1)
        resolved_in = tuple(
            int(d) for d in (input_shape or context.get_tensor_shape(self.input_name))
        )
        resolved_out = tuple(int(d) for d in context.get_tensor_shape(self.output_name))
        self.input_shape = resolved_in
        self.output_shape = resolved_out

        # Pré-alocação única de memória pinned (pagelocked) no host e buffers CUDA persistentes.
        self.host_input = cuda_mod.pagelocked_empty(self.input_shape, dtype=np.float32)
        self.host_output = cuda_mod.pagelocked_empty(self.output_shape, dtype=np.float32)
        self.d_input = cuda_mod.mem_alloc(self.host_input.nbytes)
        self.d_output = cuda_mod.mem_alloc(self.host_output.nbytes)

        self._context.set_tensor_address(self.input_name, int(self.d_input))
        self._context.set_tensor_address(self.output_name, int(self.d_output))
        self._closed = False

    def infer(
        self,
        left_luma: np.ndarray,
        conf_threshold: float,
        iou_threshold: float = 0.45,
    ) -> list[dict[str, float | int]]:
        """Executa inferência reutilizando os buffers pinned/CUDA sem alocações por quadro."""
        h, w = left_luma.shape
        norm = left_luma.astype(np.float32) * (1.0 / 255.0)
        self.host_input[0, 0, :, :] = norm
        self.host_input[0, 1, :, :] = norm
        self.host_input[0, 2, :, :] = norm

        self._cuda.memcpy_htod_async(self.d_input, self.host_input, self._stream)
        self._context.execute_async_v3(stream_handle=self._stream.handle)
        self._cuda.memcpy_dtoh_async(self.host_output, self.d_output, self._stream)
        self._stream.synchronize()

        return decode_yolov8_predictions_nms(
            self.host_output,
            frame_width=w,
            frame_height=h,
            conf_threshold=conf_threshold,
            iou_threshold=iou_threshold,
        )

    def close(self) -> None:
        """Libera buffers CUDA persistentes uma única vez no encerramento."""
        if self._closed:
            return
        self._closed = True
        if hasattr(self.d_input, "free"):
            self.d_input.free()
        if hasattr(self.d_output, "free"):
            self.d_output.free()


def _project_detections_3d(
    detections: list[dict[str, float | int]],
    disparity_map: np.ndarray,
    width: int,
    focal_px: float,
    baseline_m: float,
    max_obstacles: int = MAX_OBSTACLES,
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


def encode_binary_response(
    obstacles: list[dict[str, float | int]],
    *,
    hardware_accelerated: bool,
    inference_ns: int,
    error: str | None = None,
) -> bytes:
    """Codifica resposta binária (`ARKR`) compatível com `TensorRtYoloV8GpuStereoBackend`."""
    if error is not None:
        err_bytes = error.encode("utf-8")[:4096]
        header = IPC_RESP_HEADER_STRUCT.pack(
            IPC_RESP_MAGIC, 1, 0, len(err_bytes), max(0, int(inference_ns))
        )
        return header + err_bytes

    capped = obstacles[:MAX_OBSTACLES]
    header = IPC_RESP_HEADER_STRUCT.pack(
        IPC_RESP_MAGIC,
        0,
        1 if hardware_accelerated else 0,
        len(capped),
        max(0, int(inference_ns)),
    )
    chunks = [header]
    for obs in capped:
        chunks.append(
            IPC_OBSTACLE_STRUCT.pack(
                int(obs["class_id"]),
                float(obs["confidence"]),
                float(obs["distance_m"]),
                float(obs["bearing_rad"]),
                float(obs["width_m"]),
                float(obs["height_m"]),
            )
        )
    return b"".join(chunks)


def _read_exact(stream: Any, size: int) -> bytes:
    buf = bytearray()
    while len(buf) < size:
        chunk = stream.read(size - len(buf))
        if not chunk:
            return bytes(buf)
        buf.extend(chunk)
    return bytes(buf)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Worker IPC binário TensorRT YOLOv8 + GPU Stereo para Jetson Orin HIL."
    )
    parser.add_argument(
        "--engine", type=Path, required=True, help="Caminho do arquivo .engine TensorRT"
    )
    parser.add_argument(
        "--expected-engine-sha256",
        type=str,
        required=True,
        help="Digest SHA-256 hexadecimal (64 chars) esperado do arquivo .engine TensorRT",
    )
    parser.add_argument("--confidence-threshold", type=float, default=0.45)
    parser.add_argument("--max-disparity", type=int, default=64)
    parser.add_argument("--shm-name", type=str, required=True, help="Nome do segmento POSIX shm")
    parser.add_argument("--shm-size", type=int, required=True, help="Tamanho total do segmento shm")
    parser.add_argument("--slot-stride", type=int, required=True, help="Stride em bytes por slot")
    args = parser.parse_args()

    try:
        (_trt_mod, cuda_mod), (engine, context), stream = _load_trt_and_cuda(
            args.engine, args.expected_engine_sha256
        )
        stereo_matcher = GpuStereoMatcher(args.max_disparity)
        session = TrtYoloV8Session(cuda_mod, engine, context, stream)
        shm_fd, shm_map = open_shm_mapping(args.shm_name, args.shm_size)
    except Exception as exc:
        sys.stderr.write(f"ERRO_ORIN_TRT_INIT: {exc}\n")
        return 2

    stdin_bin = sys.stdin.buffer
    stdout_bin = sys.stdout.buffer
    # Sinaliza prontidão ao processo Rust após mapear SHM e pré-alocar buffers CUDA.
    stdout_bin.write(IPC_READY_MAGIC)
    stdout_bin.flush()
    left = None
    right = None
    try:
        while True:
            raw_req = _read_exact(stdin_bin, IPC_REQ_STRUCT.size)
            if len(raw_req) == 0:
                break
            if len(raw_req) < IPC_REQ_STRUCT.size:
                break
            t0 = time.monotonic_ns()
            try:
                req_magic, slot_index, _frame_id = IPC_REQ_STRUCT.unpack(raw_req)
                if req_magic != IPC_REQ_MAGIC:
                    raise ValueError(f"Assinatura IPC inválida: {req_magic!r}")
                meta, left, right = read_shm_slot(shm_map, slot_index, args.slot_stride)
                disp_map = stereo_matcher.compute(left, right)
                dets = session.infer(left, args.confidence_threshold)
                obstacles = _project_detections_3d(
                    dets, disp_map, meta["width"], meta["focal_px"], meta["baseline_m"]
                )
                elapsed_ns = time.monotonic_ns() - t0
                payload = encode_binary_response(
                    obstacles,
                    hardware_accelerated=True,
                    inference_ns=elapsed_ns,
                )
            except Exception as exc:
                elapsed_ns = time.monotonic_ns() - t0
                payload = encode_binary_response(
                    [],
                    hardware_accelerated=False,
                    inference_ns=elapsed_ns,
                    error=str(exc),
                )
            finally:
                left = None
                right = None
            stdout_bin.write(payload)
            stdout_bin.flush()
    finally:
        left = None
        right = None
        session.close()
        shm_map.close()
        os.close(shm_fd)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
