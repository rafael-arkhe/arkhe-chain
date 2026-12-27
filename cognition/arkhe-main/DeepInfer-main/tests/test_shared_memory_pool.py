"""Testes de consumidor/regressão fail-closed para SharedTorchMemoryPool e SharedMemory.

Exercita `deepinfer/shared_memory.py` e `free_multi_modal_pool_handles` (`deepinfer/ve/schema.py`)
para validar proteção contra:
- alocação acima de `total_bytes` (falha fechada imediata sem hang infinito);
- timeout em `alloc()` quando o pool está esgotado;
- ABA use-after-free com contador monotônico `generation`;
- aquisição de `self.lock` em `_validate_handle()`;
- permissão POSIX `0o600` em `SharedMemory`;
- chamada condicional a `PLATFORM.unpin_host_memory` somente quando `pin_host_memory` teve sucesso.
"""

from __future__ import annotations

import math
import os
import sys
import time
import types
from typing import Any

import pytest


def _install_minimal_stubs_if_needed() -> None:
    """Instala stubs mínimos de numpy/torch/posix_ipc apenas em hosts sem essas dependências."""
    try:
        import numpy  # noqa: F401
    except ImportError:

        class _StubArray:
            def __init__(self, data: Any) -> None:
                self._data = data

            def __getitem__(self, idx: Any) -> Any:
                return self._data[idx]

            def __setitem__(self, idx: Any, value: Any) -> None:
                if isinstance(idx, slice):
                    vals = value._data if isinstance(value, _StubArray) else list(value)
                    self._data[idx] = vals
                else:
                    self._data[idx] = value

            def __len__(self) -> int:
                return len(self._data)

        np_mod = types.ModuleType("numpy")
        np_mod.ndarray = _StubArray
        np_mod.uint8 = "uint8"
        np_mod.frombuffer = lambda buf, dtype=None: _StubArray(buf)
        np_mod.arange = lambda start, stop=None: _StubArray(list(range(start))) if stop is None else _StubArray(list(range(start, stop)))
        sys.modules["numpy"] = np_mod

    try:
        import torch  # noqa: F401
    except ImportError:

        class _StubDtype:
            def __init__(self, name: str, itemsize: int) -> None:
                self.name = name
                self.itemsize = itemsize

        class _StubTensor:
            def __init__(self, data: Any, dtype: _StubDtype, offset: int = 0, length: int | None = None) -> None:
                self._data = data
                self.dtype = dtype
                self._offset = offset
                self._length = len(data) if length is None else length
                self._shared = False

            def share_memory_(self) -> _StubTensor:
                self._shared = True
                return self

            def numpy(self) -> Any:
                return self._data

            def is_shared(self) -> bool:
                return self._shared

            def is_pinned(self) -> bool:
                return False

            def data_ptr(self) -> int:
                return id(self._data) + self._offset

            def narrow(self, dim: int, start: int, length: int) -> _StubTensor:
                assert dim == 0
                return _StubTensor(self._data, self.dtype, offset=self._offset + start, length=length)

            def view(self, *args: Any) -> _StubTensor:
                if len(args) == 1 and isinstance(args[0], _StubDtype):
                    return _StubTensor(self._data, args[0], offset=self._offset, length=self._length)
                return self

        class _StubEvent:
            def record(self) -> None:
                pass

            def synchronize(self) -> None:
                pass

        torch_mod = types.ModuleType("torch")
        torch_mod.dtype = _StubDtype
        torch_mod.uint8 = _StubDtype("uint8", 1)
        torch_mod.int8 = _StubDtype("int8", 1)
        torch_mod.int32 = _StubDtype("int32", 4)
        torch_mod.int64 = _StubDtype("int64", 8)
        torch_mod.float32 = _StubDtype("float32", 4)
        torch_mod.full = lambda shape, fill, dtype=None: _StubTensor(
            sys.modules["numpy"].ndarray([fill] * math.prod(shape)),
            dtype or torch_mod.int64,
        )
        torch_mod.from_numpy = lambda arr: _StubTensor(arr, torch_mod.uint8)
        torch_mod.cuda = types.SimpleNamespace(Event=_StubEvent)
        sys.modules["torch"] = torch_mod

    try:
        import posix_ipc  # noqa: F401
    except ImportError:
        posix_mod = types.ModuleType("posix_ipc")
        posix_mod.O_CREX = 0x1
        posix_mod.SharedMemory = object
        sys.modules["posix_ipc"] = posix_mod


_install_minimal_stubs_if_needed()

import torch

from deepinfer import shared_memory as shared_memory_mod
from deepinfer.shared_memory import BlockHandle, SharedMemory, SharedTorchMemoryPool
from deepinfer.ve.schema import free_multi_modal_pool_handles


class _FakePlatform:
    def __init__(self, *, fail_pin: bool = False) -> None:
        self.fail_pin = fail_pin
        self.pin_calls = 0
        self.unpin_calls: list[int] = []

    def pin_host_memory(self, tensor: Any) -> None:
        self.pin_calls += 1
        if self.fail_pin:
            raise RuntimeError("pin_host_memory unavailable on CPU host")

    def unpin_host_memory(self, ptr: int) -> None:
        self.unpin_calls.append(ptr)


def _make_pool(
    monkeypatch: pytest.MonkeyPatch,
    *,
    total_bytes: int = 256,
    max_blocks: int = 16,
    align: int = 64,
    fail_pin: bool = False,
) -> tuple[SharedTorchMemoryPool, _FakePlatform]:
    platform = _FakePlatform(fail_pin=fail_pin)
    monkeypatch.setattr(shared_memory_mod, "PLATFORM", platform)
    pool = SharedTorchMemoryPool(total_bytes=total_bytes, max_blocks=max_blocks, align=align)
    return pool, platform


def test_pool_rejects_oversized_alloc_and_stale_handle_aba(monkeypatch: pytest.MonkeyPatch) -> None:
    """Teste consumidor fail-closed: rejeita alocação oversized e handle ABA obsoleto via schema."""
    pool, _ = _make_pool(monkeypatch, total_bytes=256, max_blocks=16, align=64)
    try:
        # 1. Alocação acima de total_bytes (direta e via arredondamento de alinhamento) falha imediatamente.
        t0 = time.monotonic()
        with pytest.raises((MemoryError, ValueError)):
            pool.alloc(512, timeout_s=0.05)
        with pytest.raises((MemoryError, ValueError)):
            pool.alloc(257, timeout_s=0.05)
        assert (time.monotonic() - t0) < 0.05

        # 2. Ciclo ABA determinístico: aloca h1 e um bloco sentinela (evita coalescência),
        # libera h1 via free_multi_modal_pool_handles e realoca h2 exatamente no mesmo (block_id, offset, nbytes).
        h1 = pool.alloc(64, timeout_s=0.1)
        guard = pool.alloc(64, timeout_s=0.1)
        assert h1.generation >= 1

        free_multi_modal_pool_handles(
            {"handle": {"images_raw": (h1, (16,), torch.float32)}},
            pool=pool,
        )

        h2 = pool.alloc(64, timeout_s=0.1)
        assert h2.block_id == h1.block_id
        assert h2.offset == h1.offset
        assert h2.nbytes == h1.nbytes
        assert h2.generation > h1.generation

        # 3. Reusar o handle antigo h1 em free_multi_modal_pool_handles ou get_buffer_slice deve falhar fechado.
        with pytest.raises(ValueError, match="generation"):
            free_multi_modal_pool_handles(
                {"handle": {"images_raw": (h1, (16,), torch.float32)}},
                pool=pool,
            )

        with pytest.raises(ValueError, match="generation"):
            pool.get_buffer_slice(h1)

        # 4. O bloco vivo h2 (e o sentinela) permanecem íntegros e podem ser liberados legitimamente.
        _ = pool.get_buffer_slice(h2)
        free_multi_modal_pool_handles(
            {"handle": {"images_raw": (h2, (16,), torch.float32)}},
            pool=pool,
        )
        pool.free(guard)
    finally:
        pool.close()


def test_pool_alloc_times_out_when_exhausted(monkeypatch: pytest.MonkeyPatch) -> None:
    pool, _ = _make_pool(monkeypatch, total_bytes=256, max_blocks=16, align=64)
    try:
        held = pool.alloc(256, timeout_s=0.1)
        t0 = time.monotonic()
        with pytest.raises(TimeoutError):
            pool.alloc(64, timeout_s=0.04)
        elapsed = time.monotonic() - t0
        assert elapsed >= 0.03
        assert elapsed < 0.5

        with pytest.raises(ValueError, match="timeout_s"):
            pool.alloc(64, timeout_s=-1.0)
        with pytest.raises(ValueError, match="timeout_s"):
            pool.alloc(64, timeout_s=float("nan"))

        pool.free(held)
    finally:
        pool.close()


def test_validate_handle_acquires_pool_lock(monkeypatch: pytest.MonkeyPatch) -> None:
    pool, _ = _make_pool(monkeypatch, total_bytes=256, max_blocks=16, align=64)
    try:
        handle = pool.alloc(64, timeout_s=0.1)
        real_lock = pool.lock
        events: list[str] = []

        class _CountingLock:
            def __enter__(self) -> None:
                events.append("enter")
                real_lock.acquire()

            def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
                real_lock.release()
                events.append("exit")

        pool.lock = _CountingLock()
        pool._validate_handle(handle)
        assert events == ["enter", "exit"]

        pool.lock = real_lock
        pool.free(handle)
    finally:
        pool.close()


def test_block_handle_rejects_invalid_fields() -> None:
    with pytest.raises(ValueError, match="block_id"):
        BlockHandle(block_id=-1, offset=0, nbytes=64, generation=1)
    with pytest.raises(ValueError, match="offset"):
        BlockHandle(block_id=0, offset=-1, nbytes=64, generation=1)
    with pytest.raises(ValueError, match="nbytes"):
        BlockHandle(block_id=0, offset=0, nbytes=0, generation=1)
    with pytest.raises(ValueError, match="generation"):
        BlockHandle(block_id=0, offset=0, nbytes=64, generation=-1)
    with pytest.raises(ValueError, match="generation"):
        BlockHandle(block_id=0, offset=0, nbytes=64, generation=True)  # type: ignore[arg-type]


def test_posix_shared_memory_uses_0o600_mode(monkeypatch: pytest.MonkeyPatch) -> None:
    recorded: dict[str, Any] = {}

    class _FakePosixShm:
        def __init__(self, name: str, flags: int = 0, mode: int | None = None) -> None:
            recorded["name"] = name
            recorded["flags"] = flags
            recorded["mode"] = mode
            self.fd = 42
            self.size = 128

        def close_fd(self) -> None:
            recorded["closed"] = True

        def unlink(self) -> None:
            recorded["unlinked"] = True

    monkeypatch.setattr(shared_memory_mod.posix_ipc, "SharedMemory", _FakePosixShm)
    monkeypatch.setattr(os, "ftruncate", lambda fd, size: recorded.update(ftruncate=(fd, size)))

    shm = SharedMemory("/deepinfer_hardened_shm", create=True, size=128)
    try:
        assert recorded["mode"] == 0o600
        assert recorded["ftruncate"] == (42, 128)
    finally:
        shm.close()


def test_pool_unpins_only_when_pin_succeeded(monkeypatch: pytest.MonkeyPatch) -> None:
    pool_ok, plat_ok = _make_pool(monkeypatch, total_bytes=256, max_blocks=8, align=64, fail_pin=False)
    assert pool_ok._is_pinned is True
    pool_ok.close()
    assert plat_ok.pin_calls == 1
    assert len(plat_ok.unpin_calls) == 1
    assert pool_ok._is_pinned is False

    pool_fail, plat_fail = _make_pool(monkeypatch, total_bytes=256, max_blocks=8, align=64, fail_pin=True)
    assert pool_fail._is_pinned is False
    pool_fail.close()
    assert plat_fail.pin_calls == 1
    assert plat_fail.unpin_calls == []
