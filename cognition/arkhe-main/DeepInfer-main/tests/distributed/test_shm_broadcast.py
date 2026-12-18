# SPDX-License-Identifier: Apache-2.0
# Derived from vLLM; modified by DeepSeek.

from __future__ import annotations

import io
import logging
import multiprocessing
import os
import pickle
import random
import sys
import time
import types
from collections.abc import Callable
from multiprocessing import shared_memory
from typing import Any

import numpy as np
import pytest
import torch
import torch.distributed as dist

from deepinfer import environ
from deepinfer.distributed.shm_broadcast import (
    FRAME_HEADER_SIZE,
    MessageQueue,
    RestrictedUnpickler,
    ShmRingBuffer,
    pack_authenticated_frame,
)
from deepinfer.utils import get_ip, get_open_port


@pytest.mark.ci
@pytest.mark.ci_npu
@pytest.mark.parametrize("already_unlinked", [False, True])
def test_shm_ring_buffer_cleanup(already_unlinked: bool) -> None:
    buffer = ShmRingBuffer(n_reader=1, max_chunk_bytes=32, max_chunks=2)
    name = buffer.shared_memory.name
    if already_unlinked:
        buffer.shared_memory.unlink()

    # Call directly so an exception fails the test instead of being ignored by __del__.
    buffer.__del__()
    buffer.__del__()

    assert buffer.shared_memory.buf is None
    with pytest.raises(FileNotFoundError):
        shared_memory.SharedMemory(name=name)


def update_environment_variables(envs: dict[str, str]) -> None:
    for k, v in envs.items():
        if k in os.environ and os.environ[k] != v:
            print(f"Overwriting environment variable {k} from '{os.environ[k]}' to '{v}'")
        os.environ[k] = v


def get_arrays(n: int, seed: int = 0) -> list[np.ndarray]:
    np.random.seed(seed)
    sizes = np.random.randint(1, 10_000, n)
    # on average, each array will have 5k elements
    # with int64, each array will have 40kb
    return [np.random.randint(1, 100, i) for i in sizes]


def distributed_run(fn: Callable[[dict[str, str]], None], world_size: int) -> None:
    master_port = str(get_open_port())
    processes = []
    for rank in range(world_size):
        env = {
            "RANK": str(rank),
            "LOCAL_RANK": str(rank),
            "WORLD_SIZE": str(world_size),
            "LOCAL_WORLD_SIZE": str(world_size),
            "MASTER_ADDR": "localhost",
            "MASTER_PORT": master_port,
        }
        p = multiprocessing.Process(target=fn, args=(env,))
        processes.append(p)
        p.start()

    deadline = time.monotonic() + 120
    try:
        for p in processes:
            p.join(timeout=max(0, deadline - time.monotonic()))
        assert all(not p.is_alive() for p in processes), "Shared-memory broadcast timed out"
        for p in processes:
            assert p.exitcode == 0
    finally:
        for p in processes:
            if p.is_alive():
                p.kill()
            p.join()


def worker_fn_wrapper(fn: Callable[[], None]) -> Callable[[dict[str, str]], None]:
    # `multiprocessing.Process` cannot accept environment variables directly
    # so we need to pass the environment variables as arguments
    # and update the environment variables in the function
    def wrapped_fn(env: dict[str, str]) -> None:
        update_environment_variables(env)
        dist.init_process_group(backend="gloo")
        fn()

    return wrapped_fn


@worker_fn_wrapper
def worker_fn() -> None:
    rank = dist.get_rank()
    if rank == 0:
        port = get_open_port()
        ip = get_ip()
        dist.broadcast_object_list([ip, port], src=0)
    else:
        recv = [None, None]
        dist.broadcast_object_list(recv, src=0)
        ip, port = recv

    writer_rank = 2
    # max_chunk_bytes = 40KB (≈ the average size of one array), max_chunks = 2
    broadcaster = MessageQueue.create_from_process_group(dist.group.WORLD, 40 * 1024, 2, writer_rank)
    if rank == writer_rank:
        seed = random.randint(0, 1000)
        dist.broadcast_object_list([seed], writer_rank)
    else:
        recv = [None]
        dist.broadcast_object_list(recv, writer_rank)
        seed = recv[0]  # type: ignore

    dist.barrier()

    # in case we find a race condition
    # print the seed so that we can reproduce the error
    print(f"Rank {rank} got seed {seed}")
    # test broadcasting with about 400MB of data
    N = 10_000
    if rank == writer_rank:
        arrs = get_arrays(N, seed)
        for x in arrs:
            broadcaster.broadcast_object(x)
            time.sleep(random.random() / 1000)
    else:
        arrs = get_arrays(N, seed)
        for x in arrs:
            y = broadcaster.broadcast_object(None)
            assert np.array_equal(x, y)
            time.sleep(random.random() / 1000)

    print("torch distributed passed the test!")


@pytest.mark.ci
@pytest.mark.ci_npu
def test_shm_broadcast() -> None:
    """Correctness of MessageQueue shared-memory broadcast of a ~400MB random array across 4 processes (gloo)."""
    distributed_run(worker_fn, 4)


class _EvalPayload:
    def __init__(self, expr: str) -> None:
        self.expr = expr

    def __reduce__(self) -> tuple[Any, tuple[str]]:
        return (eval, (self.expr,))


class _OsSystemPayload:
    def __init__(self, cmd: str) -> None:
        self.cmd = cmd

    def __reduce__(self) -> tuple[Any, tuple[str]]:
        return (os.system, (self.cmd,))


def _close_mq(mq: MessageQueue) -> None:
    if mq.local_socket is not None:
        mq.local_socket.close(linger=0)
    if mq.remote_socket is not None:
        mq.remote_socket.close(linger=0)
    if mq.buffer is not None:
        mq.buffer.__del__()


@pytest.mark.ci
@pytest.mark.ci_npu
def test_message_queue_rejects_unauthenticated_and_arbitrary_pickle(tmp_path: Any) -> None:
    """Verify HMAC-SHA256 frame authentication and RestrictedUnpickler allowlisting fail closed."""
    sentinel_file = tmp_path / "pwned.txt"

    # 1. Valid allowlisted payloads round-trip cleanly (inline shm + overflow socket).
    writer = MessageQueue(n_reader=1, n_local_reader=1, local_reader_ranks=[0], max_chunk_bytes=512, max_chunks=4)
    reader = MessageQueue.create_from_handle(writer.export_handle(), rank=0)
    try:
        writer.wait_until_ready()
        reader.wait_until_ready()

        # Inline shm payload: tuple, dict, torch.Size, torch.dtype, contiguous and non-contiguous numpy arrays.
        small_arr = np.arange(12, dtype=np.int32).reshape(3, 4)[:, ::2]
        small_msg = ("execute_model_step", {"is_prompt": True, "size": torch.Size([2, 3]), "dtype": torch.bfloat16, "arr": small_arr})
        writer.enqueue(small_msg)
        received = reader.dequeue(timeout=5.0)
        assert received[0] == "execute_model_step"
        assert received[1]["size"] == torch.Size([2, 3])
        assert received[1]["dtype"] == torch.bfloat16
        assert np.array_equal(received[1]["arr"], small_arr)

        # Overflow local ZMQ socket payload (> max_chunk_bytes).
        large_arr = np.arange(512, dtype=np.int64)
        writer.enqueue(large_arr)
        received_large = reader.dequeue(timeout=5.0)
        assert np.array_equal(received_large, large_arr)
    finally:
        _close_mq(reader)
        _close_mq(writer)

    # 2. Tampered HMAC tag in shared memory is rejected before unpickling.
    writer = MessageQueue(n_reader=1, n_local_reader=1, local_reader_ranks=[0], max_chunk_bytes=512, max_chunks=2)
    reader = MessageQueue.create_from_handle(writer.export_handle(), rank=0)
    try:
        writer.wait_until_ready()
        reader.wait_until_ready()

        payload = pickle.dumps(("stop", {}), protocol=pickle.HIGHEST_PROTOCOL)
        tampered = bytearray(pack_authenticated_frame(payload, writer._auth_key))
        tampered[FRAME_HEADER_SIZE - 1] ^= 0xFF
        with writer.acquire_write(timeout=5.0) as buf:
            buf[0] = 0
            buf[1 : len(tampered) + 1] = tampered
        with pytest.raises(ValueError, match="HMAC"):
            reader.dequeue(timeout=5.0)
    finally:
        _close_mq(reader)
        _close_mq(writer)

    # 3. Unauthenticated raw pickle frame (no header/MAC) is rejected without executing builtins.eval.
    writer = MessageQueue(n_reader=1, n_local_reader=1, local_reader_ranks=[0], max_chunk_bytes=512, max_chunks=2)
    reader = MessageQueue.create_from_handle(writer.export_handle(), rank=0)
    try:
        writer.wait_until_ready()
        reader.wait_until_ready()

        raw_evil = pickle.dumps(_EvalPayload(f"open({str(sentinel_file)!r}, 'w').write('x')"), protocol=pickle.HIGHEST_PROTOCOL)
        with writer.acquire_write(timeout=5.0) as buf:
            buf[0] = 0
            buf[1 : len(raw_evil) + 1] = raw_evil
        with pytest.raises(ValueError, match="Invalid MessageQueue frame header"):
            reader.dequeue(timeout=5.0)
        assert not sentinel_file.exists()
    finally:
        _close_mq(reader)
        _close_mq(writer)

    # 4. Tampered HMAC tag on local overflow socket is rejected.
    writer = MessageQueue(n_reader=1, n_local_reader=1, local_reader_ranks=[0], max_chunk_bytes=64, max_chunks=2)
    reader = MessageQueue.create_from_handle(writer.export_handle(), rank=0)
    try:
        writer.wait_until_ready()
        reader.wait_until_ready()

        payload = pickle.dumps(b"x" * 128, protocol=pickle.HIGHEST_PROTOCOL)
        tampered = bytearray(pack_authenticated_frame(payload, writer._auth_key))
        tampered[-1] ^= 0x01
        with writer.acquire_write(timeout=5.0) as buf:
            buf[0] = 1
        writer.local_socket.send(bytes(tampered))
        with pytest.raises(ValueError, match="HMAC"):
            reader.dequeue(timeout=5.0)
    finally:
        _close_mq(reader)
        _close_mq(writer)

    # 5. Even with a valid HMAC, arbitrary pickle globals (builtins.eval and os.system) are rejected.
    writer = MessageQueue(n_reader=1, n_local_reader=1, local_reader_ranks=[0], max_chunk_bytes=1024, max_chunks=4)
    reader = MessageQueue.create_from_handle(writer.export_handle(), rank=0)
    try:
        writer.wait_until_ready()
        reader.wait_until_ready()

        writer.enqueue(_EvalPayload(f"open({str(sentinel_file)!r}, 'w').write('eval')"))
        with pytest.raises(pickle.UnpicklingError, match="Disallowed pickle global"):
            reader.dequeue(timeout=5.0)
        assert not sentinel_file.exists()

        writer.enqueue(_OsSystemPayload(f"touch {sentinel_file}"))
        with pytest.raises(pickle.UnpicklingError, match="Disallowed pickle global"):
            reader.dequeue(timeout=5.0)
        assert not sentinel_file.exists()
    finally:
        _close_mq(reader)
        _close_mq(writer)

    # 6. Direct RestrictedUnpickler check for non-allowlisted symbols.
    evil_bytes = pickle.dumps(_OsSystemPayload("echo never"))
    with pytest.raises(pickle.UnpicklingError, match="Disallowed pickle global"):
        RestrictedUnpickler(io.BytesIO(evil_bytes)).load()


@pytest.mark.ci
@pytest.mark.ci_npu
def test_message_queue_remote_bind_policy_and_log_redaction(
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Verify remote socket binding is disabled by default, rejects wildcards, and omits secrets from logs."""
    # Remote readers disabled by default.
    monkeypatch.delenv("DEEPINFER_MQ_ALLOW_REMOTE", raising=False)
    monkeypatch.delenv("DEEPINFER_MQ_BIND_HOST", raising=False)
    environ.rearm_all()
    with pytest.raises(RuntimeError, match="DEEPINFER_MQ_ALLOW_REMOTE"):
        MessageQueue(n_reader=1, n_local_reader=0, local_reader_ranks=[])

    # Wildcard bind host is rejected even when remote is enabled.
    monkeypatch.setenv("DEEPINFER_MQ_ALLOW_REMOTE", "1")
    monkeypatch.setenv("DEEPINFER_MQ_BIND_HOST", "*")
    environ.rearm_all()
    with pytest.raises(ValueError, match="Wildcard"):
        MessageQueue(n_reader=1, n_local_reader=0, local_reader_ranks=[])

    # Explicit bind host works and auth_key is redacted from Handle repr and INFO logs.
    monkeypatch.setenv("DEEPINFER_MQ_ALLOW_REMOTE", "1")
    monkeypatch.setenv("DEEPINFER_MQ_BIND_HOST", "127.0.0.1")
    environ.rearm_all()
    fixed_key = b"\xab" * 32
    with caplog.at_level(logging.INFO, logger="deepinfer.distributed.shm_broadcast"):
        writer = MessageQueue(n_reader=1, n_local_reader=0, local_reader_ranks=[], auth_key=fixed_key)
    handle = writer.export_handle()
    assert handle.connect_ip == "127.0.0.1"
    assert "auth_key" not in repr(handle)
    assert fixed_key.hex() not in caplog.text
    assert repr(fixed_key) not in caplog.text

    reader = MessageQueue.create_from_handle(handle, rank=0)
    try:
        writer.wait_until_ready()
        reader.wait_until_ready()
        writer.enqueue({"ok": True})
        assert reader.dequeue(timeout=5.0) == {"ok": True}

        # Tampered remote ZMQ frame is rejected.
        writer.remote_socket.send(b"tampered-remote-frame")
        with pytest.raises(ValueError):
            reader.dequeue(timeout=5.0)
    finally:
        _close_mq(reader)
        _close_mq(writer)


@pytest.mark.ci
@pytest.mark.ci_npu
def test_worker_base_slave_rpc_allowlist(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verify WorkerBase._dispatch_slave_rpc enforces the explicit RPC method allowlist."""
    # Stub heavy optional CUDA extension modules so deepinfer.worker.base can be imported on CPU-only hosts.
    stub_modules = [
        "deepinfer._C",
        "deepinfer._C.engine",
        "deepinfer.model_executor.parallel_utils.parallel_state",
        "deepinfer.model_executor.parallel_utils.userbuffer",
        "deepinfer.model_executor.utils",
        "deepinfer.worker.cache_engine",
        "deepinfer.worker.model_runner",
        "deepinfer.worker.runtime_config",
    ]
    for mod_name in stub_modules:
        if mod_name not in sys.modules:
            stub = types.ModuleType(mod_name)
            for attr in (
                "clone_and_zero_states_and_blocks",
                "set_engram_lookup_table",
                "PG",
                "cp_broadcast_object",
                "init_parallel_groups",
                "userbuffer",
                "set_random_seed",
                "CacheEngine",
                "ModelRunner",
                "configure_worker_environment",
                "configure_worker_kernels",
            ):
                setattr(stub, attr, lambda *args, **kwargs: None)
            monkeypatch.setitem(sys.modules, mod_name, stub)

    monkeypatch.delitem(sys.modules, "deepinfer.worker.base", raising=False)
    from deepinfer.worker.base import ALLOWED_SLAVE_RPC_METHODS, WorkerBase

    called: list[tuple[str, dict[str, Any]]] = []

    class _DummyWorker(WorkerBase):
        def __init__(self) -> None:
            pass

        def load_model(self, skip_load: bool = False) -> str:
            called.append(("load_model", {"skip_load": skip_load}))
            return "loaded"

        def dangerous_method(self) -> str:
            called.append(("dangerous_method", {}))
            return "pwned"

    worker = _DummyWorker()
    assert "load_model" in ALLOWED_SLAVE_RPC_METHODS
    assert worker._dispatch_slave_rpc("load_model", {"skip_load": True}) == "loaded"
    assert called == [("load_model", {"skip_load": True})]

    for bad_method in ("dangerous_method", "__init__", "init_dist", "eval", 123):
        with pytest.raises(ValueError, match="Disallowed slave worker RPC method"):
            worker._dispatch_slave_rpc(bad_method, {})

    with pytest.raises(TypeError, match="Expected dict kwargs"):
        worker._dispatch_slave_rpc("load_model", ["not-a-dict"])
