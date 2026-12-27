"""Testes unitários de SharedMemory (/dev/shm explícito) e SharedTorchMemoryPool (anti-ABA e fail-closed)."""

from __future__ import annotations

import os
import stat
import threading
import time
from typing import Any

import pytest
import torch

import deepinfer.shared_memory as shm_mod
from deepinfer.shared_memory import (
    DEFAULT_SHM_MODE,
    SHM_DIR,
    BlockHandle,
    SharedMemory,
    SharedTorchMemoryPool,
)
from deepinfer.ve.schema import free_multi_modal_pool_handles


class _RecordingPlatform:
    """Plataforma fake para testar pin/unpin de host memory sem GPU."""

    def __init__(self, fail_on_pin: bool = False, pin_return: bool | None = None) -> None:
        self.fail_on_pin = fail_on_pin
        self.pin_return = pin_return
        self.pinned_ptrs: list[int] = []
        self.unpinned_ptrs: list[int] = []

    def pin_host_memory(self, tensor: torch.Tensor) -> bool | None:
        if self.fail_on_pin:
            raise RuntimeError("simulated pin_host_memory failure")
        self.pinned_ptrs.append(tensor.data_ptr())
        return self.pin_return

    def unpin_host_memory(self, ptr: int) -> None:
        self.unpinned_ptrs.append(ptr)


class _CountingLock:
    """Envolve um lock real contabilizando aquisições para verificar sincronização."""

    def __init__(self, inner: Any) -> None:
        self._inner = inner
        self.acquire_count = 0

    def __enter__(self) -> _CountingLock:
        self._inner.__enter__()
        self.acquire_count += 1
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> Any:
        return self._inner.__exit__(exc_type, exc_val, exc_tb)


@pytest.mark.ci
@pytest.mark.ci_npu
def test_pool_rejects_oversized_alloc_and_stale_handle_aba(monkeypatch: pytest.MonkeyPatch) -> None:
    """Teste consumidor fail-closed: rejeita alocação oversized e detecta reutilização ABA de handles antigos."""
    platform = _RecordingPlatform()
    monkeypatch.setattr(shm_mod, "PLATFORM", platform)

    pool = SharedTorchMemoryPool(total_bytes=256, max_blocks=16, align=64)
    try:
        # 1. Alocação maior que a capacidade total falha imediatamente (fail-closed, sem spin infinito).
        start = time.monotonic()
        with pytest.raises(MemoryError, match="exceeds pool capacity"):
            pool.alloc(257, timeout_s=5.0)
        assert time.monotonic() - start < 0.5

        with pytest.raises(MemoryError, match="exceeds pool capacity"):
            pool.alloc(512, timeout_s=0.1)

        # 2. Cenário ABA com barreira adjacente: mesmo (block_id, offset, nbytes) realocado após free recebe nova generation.
        h1 = pool.alloc(64, timeout_s=0.5)
        h_barrier = pool.alloc(64, timeout_s=0.5)
        assert h1.generation >= 1
        t1 = pool.get_tensor(h1, (16,), dtype=torch.float32)
        t1.fill_(1.0)
        free_multi_modal_pool_handles(
            {"handle": {"images_raw": (h1, (16,), torch.float32)}},
            pool=pool,
        )

        h2 = pool.alloc(64, timeout_s=0.5)
        assert h2.block_id == h1.block_id
        assert h2.offset == h1.offset
        assert h2.nbytes == h1.nbytes
        assert h2.generation > h1.generation

        t2 = pool.get_tensor(h2, (16,), dtype=torch.float32)
        t2.fill_(2.0)

        # Handle antigo (h1) deve ser rejeitado por generation mismatch em leitura, free() e schema helper.
        with pytest.raises(ValueError, match="generation mismatch"):
            pool.get_buffer_slice(h1)
        with pytest.raises(ValueError, match="generation mismatch"):
            pool.get_tensor(h1, (16,), dtype=torch.float32)
        with pytest.raises(ValueError, match="generation mismatch"):
            pool.free(h1)
        with pytest.raises(ValueError, match="generation mismatch"):
            free_multi_modal_pool_handles(
                {"handle": {"images_raw": (h1, (16,), torch.float32)}},
                pool=pool,
            )

        # Bloco vivo h2 permanece íntegro e pode ser liberado normalmente.
        assert torch.all(pool.get_tensor(h2, (16,), dtype=torch.float32) == 2.0)
        free_multi_modal_pool_handles(
            {"handle": {"images_raw": (h2, (16,), torch.float32)}},
            pool=pool,
        )
        pool.free(h_barrier)

        # 3. Cenário ABA com exact-fit (bloco 0 inteiro): handle forjado/antigo também é rejeitado.
        h_full_1 = pool.alloc(256, timeout_s=0.5)
        pool.free(h_full_1)
        h_full_2 = pool.alloc(256, timeout_s=0.5)
        assert (h_full_2.block_id, h_full_2.offset, h_full_2.nbytes) == (
            h_full_1.block_id,
            h_full_1.offset,
            h_full_1.nbytes,
        )
        assert h_full_2.generation > h_full_1.generation

        forged_default_gen = BlockHandle(h_full_2.block_id, h_full_2.offset, h_full_2.nbytes)
        with pytest.raises(ValueError, match="generation mismatch"):
            pool.free(h_full_1)
        with pytest.raises(ValueError, match="generation mismatch"):
            pool.get_buffer_slice(forged_default_gen)

        pool.free(h_full_2)
    finally:
        pool.close()


@pytest.mark.ci
@pytest.mark.ci_npu
def test_pool_alloc_timeout_fail_closed_and_concurrent_wakeup(monkeypatch: pytest.MonkeyPatch) -> None:
    """alloc() falha com TimeoutError quando o pool está cheio e acorda quando memória é liberada."""
    monkeypatch.setattr(shm_mod, "PLATFORM", _RecordingPlatform())
    pool = SharedTorchMemoryPool(total_bytes=128, max_blocks=8, align=64)
    try:
        with pytest.raises(ValueError, match="timeout_s"):
            pool.alloc(64, timeout_s=-0.1)
        with pytest.raises(ValueError, match="timeout_s"):
            pool.alloc(64, timeout_s=float("nan"))
        with pytest.raises(ValueError, match="timeout_s"):
            pool.alloc(64, timeout_s=float("inf"))

        h_all = pool.alloc(128, timeout_s=0.5)

        t0 = time.monotonic()
        with pytest.raises(TimeoutError):
            pool.alloc(64, timeout_s=0.0)
        assert time.monotonic() - t0 < 0.2

        t1 = time.monotonic()
        with pytest.raises(TimeoutError):
            pool.alloc(64, timeout_s=0.05)
        elapsed = time.monotonic() - t1
        assert 0.04 <= elapsed < 0.5

        def _release_soon() -> None:
            time.sleep(0.03)
            pool.free(h_all)

        releaser = threading.Thread(target=_release_soon, daemon=True)
        releaser.start()
        h_next = pool.alloc(64, timeout_s=1.0)
        releaser.join(timeout=1.0)
        assert h_next.nbytes == 64
        pool.free(h_next)
    finally:
        pool.close()


@pytest.mark.ci
@pytest.mark.ci_npu
def test_validate_handle_acquires_pool_lock(monkeypatch: pytest.MonkeyPatch) -> None:
    """_validate_handle() deve adquirir self.lock ao inspecionar metadados compartilhados."""
    monkeypatch.setattr(shm_mod, "PLATFORM", _RecordingPlatform())
    pool = SharedTorchMemoryPool(total_bytes=256, max_blocks=8, align=64)
    try:
        counting_lock = _CountingLock(pool.lock)
        pool.lock = counting_lock

        h = pool.alloc(64, timeout_s=0.5)
        before = counting_lock.acquire_count

        pool._validate_handle(h)
        assert counting_lock.acquire_count == before + 1

        _ = pool.get_buffer_slice(h)
        assert counting_lock.acquire_count == before + 2

        _ = pool.get_tensor(h, (16,), dtype=torch.float32)
        assert counting_lock.acquire_count == before + 3

        pool.free(h)
    finally:
        pool.close()


@pytest.mark.ci
@pytest.mark.ci_npu
def test_block_handle_rejects_invalid_fields() -> None:
    """BlockHandle valida invariantes de block_id, offset, nbytes e generation."""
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


@pytest.mark.ci
@pytest.mark.ci_npu
def test_shared_memory_explicit_dev_shm_mode_0600_and_creator_unlink() -> None:
    """SharedMemory abre /dev/shm via os.open com mode=0o600, valida nomes e restringe unlink ao criador."""
    for bad_name in ("", ".", "..", "../escape", "nested/name", "bad\x00name"):
        with pytest.raises(ValueError, match="Invalid SharedMemory name"):
            SharedMemory(name=bad_name, create=True, size=64)

    creator = SharedMemory(create=True, size=4096)
    shm_path = os.path.join(SHM_DIR, creator.name)
    try:
        assert creator.is_creator is True
        assert os.path.exists(shm_path)
        file_mode = stat.S_IMODE(os.stat(shm_path).st_mode)
        assert file_mode == DEFAULT_SHM_MODE == 0o600

        assert creator.buf is not None
        creator.buf[:5] = b"arkhe"

        reader = SharedMemory(name=creator.name, create=False)
        try:
            assert reader.is_creator is False
            assert reader.size == 4096
            assert reader.buf is not None
            assert bytes(reader.buf[:5]) == b"arkhe"

            # Não-criador não deve remover o segmento em /dev/shm.
            reader.unlink()
            assert os.path.exists(shm_path)
        finally:
            reader.close()
            assert reader.buf is None
    finally:
        creator.close()
        creator.unlink()
        # unlink() repetido é idempotente.
        creator.unlink()

    assert not os.path.exists(shm_path)


@pytest.mark.ci
@pytest.mark.ci_npu
def test_pool_close_with_live_view_without_disown_mapping(monkeypatch: pytest.MonkeyPatch) -> None:
    """Pool fecha sem _disown_mapping mesmo com tensor view ainda viva, desvinculando /dev/shm."""
    assert not hasattr(SharedTorchMemoryPool, "_disown_mapping")

    platform = _RecordingPlatform()
    monkeypatch.setattr(shm_mod, "PLATFORM", platform)

    pool = SharedTorchMemoryPool(total_bytes=256, max_blocks=8, align=64)
    shm_path = os.path.join(SHM_DIR, pool._buffer_shm.name)
    assert os.path.exists(shm_path)

    handle, live_tensor = pool.alloc_tensor((16,), dtype=torch.float32, timeout_s=0.5)
    live_tensor.fill_(42.0)

    # Fecha o pool mantendo uma view de tensor viva (antes disparava BufferError -> _disown_mapping).
    pool.close()
    assert not os.path.exists(shm_path)
    assert pool._is_pinned is False
    assert len(platform.unpinned_ptrs) == 1

    # Pool fechado falha de forma fechada em novas operações.
    with pytest.raises(RuntimeError, match="closed"):
        pool.alloc(64, timeout_s=0.1)
    with pytest.raises(RuntimeError, match="closed"):
        pool.free(handle)

    # A view ainda viva segue legível até ser coletada.
    assert float(live_tensor[0].item()) == 42.0
    del live_tensor


@pytest.mark.ci
@pytest.mark.ci_npu
def test_pool_is_pinned_guard_on_pin_failure_and_double_close(monkeypatch: pytest.MonkeyPatch) -> None:
    """Guarda _is_pinned impede unpin sem pin bem-sucedido e evita unpin duplicado em close()."""
    failing_platform = _RecordingPlatform(fail_on_pin=True)
    monkeypatch.setattr(shm_mod, "PLATFORM", failing_platform)

    before_entries = set(os.listdir(SHM_DIR))
    with pytest.raises(RuntimeError, match="simulated pin_host_memory failure"):
        SharedTorchMemoryPool(total_bytes=256, max_blocks=8, align=64)

    # Nenhum unpin indevido e nenhum arquivo vazado em /dev/shm.
    assert failing_platform.unpinned_ptrs == []
    assert set(os.listdir(SHM_DIR)) == before_entries

    unpinned_platform = _RecordingPlatform(fail_on_pin=False, pin_return=False)
    monkeypatch.setattr(shm_mod, "PLATFORM", unpinned_platform)
    unpinned_pool = SharedTorchMemoryPool(total_bytes=256, max_blocks=8, align=64)
    assert unpinned_pool._is_pinned is False
    unpinned_pool.close()
    assert unpinned_platform.unpinned_ptrs == []

    ok_platform = _RecordingPlatform(fail_on_pin=False)
    monkeypatch.setattr(shm_mod, "PLATFORM", ok_platform)
    pool = SharedTorchMemoryPool(total_bytes=256, max_blocks=8, align=64)
    assert pool._is_pinned is True
    assert len(ok_platform.pinned_ptrs) == 1

    pool.close()
    pool.close()
    assert pool._is_pinned is False
    assert len(ok_platform.unpinned_ptrs) == 1
    assert ok_platform.unpinned_ptrs == ok_platform.pinned_ptrs
