# SPDX-License-Identifier: Apache-2.0
# Derived from vLLM; modified by DeepSeek.

from __future__ import annotations

import logging
import multiprocessing
import os
import pickle
import random
import time
from collections.abc import Callable
from multiprocessing import shared_memory
from typing import Any
from unittest.mock import MagicMock, patch

import numpy as np
import pytest
import torch
import torch.distributed as dist

from deepinfer import envs
from deepinfer.distributed.mq_codec import (
    MessageAuthError,
    MessageCodecError,
    TypedMessageCodec,
    frame_message,
    generate_auth_key,
)
from deepinfer.distributed.shm_broadcast import Handle, MessageQueue, ShmRingBuffer
from deepinfer.model_executor.parallel_utils.communication_op import TensorMetadata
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


_EXPLOIT_EXECUTED = False


def _mark_exploit_executed() -> str:
    global _EXPLOIT_EXECUTED
    _EXPLOIT_EXECUTED = True
    return "pwned"


class _PickleExploit:
    def __reduce__(self) -> tuple[Callable[[], str], tuple[()]]:
        return (_mark_exploit_executed, ())


@pytest.mark.ci
@pytest.mark.ci_npu
def test_message_queue_rejects_unauthenticated_and_arbitrary_pickle() -> None:
    """Consumer security test: MessageQueue must reject unauthenticated frames and arbitrary pickle callables."""
    global _EXPLOIT_EXECUTED
    _EXPLOIT_EXECUTED = False

    auth_key = generate_auth_key()
    codec = TypedMessageCodec()
    writer = MessageQueue(
        n_reader=2,
        n_local_reader=1,
        local_reader_ranks=[1],
        max_chunk_bytes=512,
        max_chunks=4,
        connect_ip="127.0.0.1",
        auth_key=auth_key,
    )
    handle = writer.export_handle()
    local_reader = MessageQueue.create_from_handle(handle, rank=1)
    remote_reader = MessageQueue.create_from_handle(handle, rank=2)

    # Complete XPUB/SUB handshake so sockets are ready.
    writer.local_socket.recv()
    writer.local_socket.send(b"READY")
    assert local_reader.local_socket.recv() == b"READY"
    writer.remote_socket.recv()
    writer.remote_socket.send(b"READY")
    assert remote_reader.remote_socket.recv() == b"READY"

    try:
        # 1. Valid typed payloads (worker RPC, InputMetadata non-tensors, TensorMetadata, np.ndarray) round-trip cleanly.
        rpc_payload = (
            "clone_and_zero_states_and_blocks_on_default_stream",
            {
                "clone_states": np.array([1, 2, 3], dtype=np.int32),
                "clone_blocks": np.array([[4, 5], [6, 7]], dtype=np.int32)[::1, ::-1],
                "zero_states": np.array([], dtype=np.int32),
            },
        )
        writer.enqueue(rpc_payload)
        for reader in (local_reader, remote_reader):
            method, kwargs = reader.dequeue(timeout=2.0)
            assert method == rpc_payload[0]
            assert np.array_equal(kwargs["clone_states"], rpc_payload[1]["clone_states"])
            assert np.array_equal(kwargs["clone_blocks"], rpc_payload[1]["clone_blocks"])
            assert np.array_equal(kwargs["zero_states"], rpc_payload[1]["zero_states"])

        metadata_payload = [
            ("hidden_states", TensorMetadata(torch.bfloat16, torch.Size([2, 16, 128]))),
            ("is_prompt", True),
            ("num_reqs", 4),
            ("nested", {"empty": {}, "vit_attn_cu_seqlens": [16, 32], "ratio": 0.5, "none": None}),
        ]
        writer.enqueue(metadata_payload)
        for reader in (local_reader, remote_reader):
            decoded = reader.dequeue(timeout=2.0)
            assert isinstance(decoded[0][1], TensorMetadata)
            assert decoded[0][1].dtype == torch.bfloat16
            assert decoded[0][1].size == torch.Size([2, 16, 128])
            assert decoded[1:] == metadata_payload[1:]

        # 2. Overflow payload (> max_chunk_bytes) over local_socket and remote_socket.
        large_arr = np.arange(512, dtype=np.int64)
        writer.enqueue(large_arr)
        for reader in (local_reader, remote_reader):
            assert np.array_equal(reader.dequeue(timeout=2.0), large_arr)

        # 3. Unauthenticated raw pickle payload injected directly into remote_socket must fail-closed.
        crafted_pickle = pickle.dumps(_PickleExploit(), protocol=pickle.HIGHEST_PROTOCOL)
        writer.remote_socket.send(crafted_pickle)
        with pytest.raises(MessageAuthError):
            remote_reader.dequeue(timeout=2.0)
        assert not _EXPLOIT_EXECUTED

        # 4. Tampered HMAC tag on a validly encoded frame must fail-closed before decode.
        valid_frame = bytearray(frame_message(codec.encode({"ok": True}), auth_key))
        valid_frame[20] ^= 0xFF
        writer.remote_socket.send(bytes(valid_frame))
        with pytest.raises(MessageAuthError):
            remote_reader.dequeue(timeout=2.0)

        # 5. Even if an attacker possessed the HMAC key and framed raw pickle bytes, typed codec rejects it without executing.
        framed_pickle = frame_message(crafted_pickle, auth_key)
        writer.remote_socket.send(framed_pickle)
        with pytest.raises(MessageCodecError):
            remote_reader.dequeue(timeout=2.0)
        assert not _EXPLOIT_EXECUTED

        # 6. Unauthenticated raw pickle injected into shared memory slot must fail-closed.
        with writer.acquire_write(timeout=2.0) as buf:
            buf[0] = 0
            buf[1 : len(crafted_pickle) + 1] = crafted_pickle
        with pytest.raises(MessageAuthError):
            local_reader.dequeue(timeout=2.0)
        assert not _EXPLOIT_EXECUTED

        # 7. Encoder itself rejects arbitrary callables and object-dtype numpy arrays.
        with pytest.raises(MessageCodecError):
            writer.enqueue(_PickleExploit())
        with pytest.raises(MessageCodecError):
            writer.enqueue(np.array([_PickleExploit()], dtype=object))
    finally:
        for mq in (writer, local_reader, remote_reader):
            if mq.local_socket is not None:
                mq.local_socket.close(linger=0)
            if mq.remote_socket is not None:
                mq.remote_socket.close(linger=0)


@pytest.mark.ci
@pytest.mark.ci_npu
def test_message_queue_explicit_bind_host_and_redacted_handle_logs(caplog: pytest.LogCaptureFixture) -> None:
    """MessageQueue binds remote_socket to an explicit interface and redacts secrets from INFO logs."""
    auth_key = generate_auth_key()
    bound_endpoints: list[str] = []

    class _FakeSocket:
        def setsockopt(self, *args: Any, **kwargs: Any) -> None:
            pass

        def bind(self, addr: str) -> None:
            bound_endpoints.append(addr)

        def close(self, *args: Any, **kwargs: Any) -> None:
            pass

    fake_ctx = MagicMock()
    fake_ctx.socket.side_effect = lambda *_args, **_kwargs: _FakeSocket()

    with (
        patch("deepinfer.distributed.shm_broadcast.Context.instance", return_value=fake_ctx),
        caplog.at_level(logging.INFO, logger="deepinfer.distributed.shm_broadcast"),
    ):
        mq = MessageQueue(
            n_reader=2,
            n_local_reader=1,
            local_reader_ranks=[1],
            max_chunk_bytes=256,
            max_chunks=2,
            connect_ip="127.0.0.1",
            auth_key=auth_key,
        )

    assert len(bound_endpoints) == 2
    assert all(not ep.startswith("tcp://*:") for ep in bound_endpoints)
    assert bound_endpoints[1].startswith("tcp://127.0.0.1:")

    handle = mq.export_handle()
    assert handle.buffer_handle is not None
    shm_name = handle.buffer_handle[3]
    rendered = repr(handle)
    assert auth_key.hex() not in rendered
    assert shm_name not in rendered
    assert "<redacted>" in rendered

    info_text = "\n".join(rec.getMessage() for rec in caplog.records if rec.levelno == logging.INFO)
    assert auth_key.hex() not in info_text
    assert shm_name not in info_text

    # Wildcard bind host is explicitly rejected.
    with (
        patch.object(envs, "DEEPINFER_MQ_BIND_HOST", "*"),
        patch("deepinfer.distributed.shm_broadcast.Context.instance", return_value=fake_ctx),
        pytest.raises(ValueError, match="wildcard"),
    ):
        MessageQueue(
            n_reader=1,
            n_local_reader=0,
            local_reader_ranks=[],
            connect_ip="127.0.0.1",
            auth_key=auth_key,
        )

    # Handle without valid auth_key is rejected fail-closed.
    bad_handle = Handle(connect_ip="127.0.0.1", local_reader_ranks=[], remote_subscribe_port=12345, auth_key=b"")
    with pytest.raises(MessageAuthError):
        MessageQueue.create_from_handle(bad_handle, rank=1)


@pytest.mark.ci
@pytest.mark.ci_npu
def test_worker_slave_loop_rejects_non_allowlisted_methods() -> None:
    """WorkerBase.start_slave_worker_loop rejects dunder, private, and non-allowlisted method names."""
    from deepinfer.worker.base import ALLOWED_SLAVE_WORKER_METHODS, WorkerBase, validate_worker_method

    for allowed in ALLOWED_SLAVE_WORKER_METHODS:
        assert validate_worker_method(allowed) == allowed

    for disallowed in ("__init__", "__class__", "_init_torch", "os.system", "eval", ""):
        with pytest.raises(ValueError, match="Disallowed worker RPC method"):
            validate_worker_method(disallowed)

    worker = WorkerBase.__new__(WorkerBase)
    with (
        patch("deepinfer.worker.base.set_pdeathsig"),
        patch("deepinfer.worker.base.cp_broadcast_object", return_value=("__init__", {})),
        pytest.raises(ValueError, match="Disallowed worker RPC method"),
    ):
        worker.start_slave_worker_loop()
