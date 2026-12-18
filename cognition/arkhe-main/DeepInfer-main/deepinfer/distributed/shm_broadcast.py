# SPDX-License-Identifier: Apache-2.0
# Derived from vLLM; modified by DeepSeek.

import hashlib
import hmac
import io
import os
import pickle
import secrets
import struct
import time
from collections.abc import Generator
from contextlib import contextmanager, suppress
from dataclasses import dataclass, field
from multiprocessing import shared_memory
from typing import Any
from unittest.mock import patch

import torch
import torch.distributed as dist
from torch.distributed import ProcessGroup
from zmq import (  # type: ignore
    IPV6,  # type: ignore
    SUB,
    SUBSCRIBE,
    XPUB,
    XPUB_VERBOSE,
    Context,
)

from deepinfer import envs
from deepinfer.logger import init_logger
from deepinfer.utils import get_open_port, is_valid_ipv6_address

logger = init_logger(__name__)

FRAME_MAGIC = b"DIMQ"
FRAME_VERSION = 1
FRAME_PREFIX_STRUCT = struct.Struct(">4sBI")
HMAC_KEY_SIZE = 32
HMAC_TAG_SIZE = 32
FRAME_HEADER_SIZE = FRAME_PREFIX_STRUCT.size + HMAC_TAG_SIZE

ALLOWED_PICKLE_GLOBALS: frozenset[tuple[str, str]] = frozenset(
    {
        # Safe builtin data constructors
        ("builtins", "bytearray"),
        ("builtins", "bytes"),
        ("builtins", "complex"),
        ("builtins", "frozenset"),
        ("builtins", "range"),
        ("builtins", "set"),
        ("builtins", "slice"),
        # NumPy 2.x and 1.x array/scalar reconstruction
        ("numpy", "dtype"),
        ("numpy", "ndarray"),
        ("numpy._core.multiarray", "_reconstruct"),
        ("numpy._core.multiarray", "scalar"),
        ("numpy._core.numeric", "_frombuffer"),
        ("numpy.core.multiarray", "_reconstruct"),
        ("numpy.core.multiarray", "scalar"),
        ("numpy.core.numeric", "_frombuffer"),
        # PyTorch metadata types
        ("torch", "Size"),
        ("torch", "bfloat16"),
        ("torch", "bool"),
        ("torch", "complex64"),
        ("torch", "complex128"),
        ("torch", "float16"),
        ("torch", "float32"),
        ("torch", "float64"),
        ("torch", "float8_e4m3fn"),
        ("torch", "float8_e4m3fnuz"),
        ("torch", "float8_e5m2"),
        ("torch", "float8_e5m2fnuz"),
        ("torch", "int16"),
        ("torch", "int32"),
        ("torch", "int64"),
        ("torch", "int8"),
        ("torch", "uint16"),
        ("torch", "uint32"),
        ("torch", "uint64"),
        ("torch", "uint8"),
        # DeepInfer distributed metadata types
        ("deepinfer.model_executor.parallel_utils.communication_op", "TensorMetadata"),
        ("deepinfer.model_executor.input_metadata.input_metadata", "InputMetadata"),
        ("deepinfer.model_executor.input_metadata.input_metadata", "InputMetadataV4"),
        ("deepinfer.model_executor.input_metadata.input_metadata", "InputMetadataVL"),
        ("deepinfer.model_executor.input_metadata.input_metadata", "InputMetadataV4VL"),
        ("deepinfer.model_executor.input_metadata.prepare_tensor_input_zos", "DecodeInputsZOS"),
        ("deepinfer.model_executor.input_metadata.prepare_tensor_input_zos", "CommonDecodeBuffersZOS"),
    }
)


class RestrictedUnpickler(pickle.Unpickler):
    """Unpickler restricted to an explicit allowlist of safe data constructors."""

    def find_class(self, module: str, name: str) -> Any:
        if (module, name) not in ALLOWED_PICKLE_GLOBALS:
            raise pickle.UnpicklingError(f"Disallowed pickle global: {module}.{name}")
        return super().find_class(module, name)


def restricted_loads(payload: bytes) -> Any:
    """Deserialize pickle payload using RestrictedUnpickler."""
    return RestrictedUnpickler(io.BytesIO(payload)).load()


def _validate_auth_key(auth_key: bytes) -> None:
    if not isinstance(auth_key, bytes) or len(auth_key) != HMAC_KEY_SIZE:
        raise ValueError(f"MessageQueue auth_key must be {HMAC_KEY_SIZE} bytes")


def pack_authenticated_frame(payload: bytes, auth_key: bytes) -> bytes:
    """Wrap serialized payload with versioned header and HMAC-SHA256 tag."""
    _validate_auth_key(auth_key)
    prefix = FRAME_PREFIX_STRUCT.pack(FRAME_MAGIC, FRAME_VERSION, len(payload))
    tag = hmac.new(auth_key, prefix + payload, hashlib.sha256).digest()
    return prefix + tag + payload


def unpack_authenticated_frame(
    raw_frame: bytes | memoryview,
    auth_key: bytes,
    *,
    allow_trailing: bool = False,
) -> bytes:
    """Verify frame header and HMAC-SHA256 tag in constant time before returning payload."""
    _validate_auth_key(auth_key)
    if len(raw_frame) < FRAME_HEADER_SIZE:
        raise ValueError("Truncated MessageQueue frame")

    prefix = bytes(raw_frame[: FRAME_PREFIX_STRUCT.size])
    magic, version, payload_len = FRAME_PREFIX_STRUCT.unpack(prefix)
    if magic != FRAME_MAGIC or version != FRAME_VERSION:
        raise ValueError("Invalid MessageQueue frame header")

    expected_total = FRAME_HEADER_SIZE + payload_len
    if allow_trailing:
        if expected_total > len(raw_frame):
            raise ValueError("Invalid MessageQueue frame length")
    elif expected_total != len(raw_frame):
        raise ValueError("Invalid MessageQueue frame length")

    tag = bytes(raw_frame[FRAME_PREFIX_STRUCT.size : FRAME_HEADER_SIZE])
    payload = bytes(raw_frame[FRAME_HEADER_SIZE:expected_total])
    expected_tag = hmac.new(auth_key, prefix + payload, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected_tag):
        raise ValueError("Invalid MessageQueue frame HMAC")

    return payload


def _format_tcp_addr(host: str, port: int) -> str:
    if is_valid_ipv6_address(host):
        return f"tcp://[{host}]:{port}"
    return f"tcp://{host}:{port}"


class ShmRingBuffer:
    def __init__(
        self,
        n_reader: int,
        max_chunk_bytes: int,
        max_chunks: int,
        name: str | None = None,
    ) -> None:
        """
        A shared memory ring buffer implementation for broadcast communication.
        Essentially, it is a queue where only one will `enqueue` and multiple
        will `dequeue`. The max size of each item, together with the max number
        of items that can be stored in the buffer are known in advance.
        In this case, we don't need to synchronize the access to
         the buffer.

        Buffer memory layout:
                  data                                 metadata
                    |                                      |
                    | (current_idx)                        | (current_idx)
                    v                                      v
        +-------------------------------+----------------------------------------+
        | chunk0 | chunk1 | ... | chunk | metadata0 | metadata1 | ... | metadata |
        +-------------------------------+----------------------------------------+
        | max_chunks x max_chunk_bytes  | max_chunks x (1 + n_reader) bytes      |

        metadata memory layout: each byte is a flag, the first byte is the written
        flag, and the rest are reader flags. The flags are set to 0 by default.
        +--------------+--------------+--------------+-----+--------------+
        | written_flag | reader0_flag | reader1_flag | ... | readerN_flag |
        +--------------+--------------+--------------+-----+--------------+

        The state of metadata is as follows:

        (case 1) 0???...???: the block is not written yet, cannot read, can write
        (case 2) 1000...000: the block is just written, can read, cannot write
        (case 3) 1???...???: the block is written and read by some readers, can read if not read, cannot write
        (case 4) 1111...111: the block is written and read by all readers, cannot read, can write

        State transition for readers:

        When a reader finds a block that it can read (case 2 or 3), it can yield the block for caller to read.
        Only after the caller finishes reading the block, the reader can mark the block as read.
        Readers only mark the block as read (from 0 to 1), the writer marks the block as ready to read (from 1 to 0).

        State transition for writer:

        When the writer writes to a block (case 1 or 4), it first resets the written flag to 0, converting either case
        to case 1. Then it can yield the block for caller to write. After the caller finishes writing the block, the writer
        can reset the reader flags to 0, and mark the block as written (from 0 to 1).
        NOTE: the order is important here, first reset the reader flags (so that we are still in case 1), then mark the
        block as written. The state transition is atomic. If we do it in the reverse order, it will go through case 3
        and then back to case 2, and readers might read the intermediate case 3, which is not correct.

        During creation, `name` is None and the buffer is created. We can pass the
        created object to other processes by pickling it. The other processes will
        get the name of the shared memory and open it, so that they can access the
        same shared memory buffer.
        """
        self.n_reader = n_reader
        self.metadata_size = 1 + n_reader
        self.max_chunk_bytes = max_chunk_bytes
        self.max_chunks = max_chunks
        self.total_bytes_of_buffer = (self.max_chunk_bytes + self.metadata_size) * self.max_chunks
        self.data_offset = 0
        self.metadata_offset = self.max_chunk_bytes * self.max_chunks

        if name is None:
            # we are creating a buffer
            self.is_creator = True
            self.shared_memory = shared_memory.SharedMemory(create=True, size=self.total_bytes_of_buffer)
            # initialize the metadata section to 0
            with memoryview(self.shared_memory.buf[self.metadata_offset :]) as metadata_buffer:
                torch.frombuffer(metadata_buffer, dtype=torch.uint8).fill_(0)
        else:
            # we are opening an existing buffer
            self.is_creator = False
            # fix to https://stackoverflow.com/q/62748654/9191338
            # Python incorrectly tracks shared memory even if it is not
            # created by the process. The following patch is a workaround.
            with patch("multiprocessing.resource_tracker.register", lambda *args, **kwargs: None):
                try:
                    self.shared_memory = shared_memory.SharedMemory(name=name)
                    assert self.shared_memory.size == self.total_bytes_of_buffer
                except FileNotFoundError:
                    # we might deserialize the object in a different node
                    # in this case, this object is not used,
                    # and we should suppress the error
                    pass

    def handle(self) -> tuple[int, int, int, str]:
        return (self.n_reader, self.max_chunk_bytes, self.max_chunks, self.shared_memory.name)

    def __reduce__(self) -> tuple[type["ShmRingBuffer"], tuple[int, int, int, str]]:
        return (self.__class__, self.handle())

    def __del__(self) -> None:
        if hasattr(self, "shared_memory"):
            self.shared_memory.close()
            if self.is_creator:
                # Another process or an earlier cleanup may have unlinked it.
                with suppress(FileNotFoundError):
                    self.shared_memory.unlink()

    @contextmanager
    def get_data(self, current_idx: int) -> Generator[memoryview, None, None]:
        start = self.data_offset + current_idx * self.max_chunk_bytes
        end = start + self.max_chunk_bytes
        with memoryview(self.shared_memory.buf[start:end]) as buf:
            yield buf

    @contextmanager
    def get_metadata(self, current_idx: int) -> Generator[memoryview, None, None]:
        start = self.metadata_offset + current_idx * self.metadata_size
        end = start + self.metadata_size
        with memoryview(self.shared_memory.buf[start:end]) as buf:
            yield buf


@dataclass
class Handle:
    connect_ip: str
    local_reader_ranks: list[int] = field(default_factory=list)

    buffer_handle: tuple[int, int, int, str] | None = None
    local_subscribe_port: int | None = None
    remote_subscribe_port: int | None = None
    auth_key: bytes = field(default_factory=lambda: secrets.token_bytes(HMAC_KEY_SIZE), repr=False)


class MessageQueue:
    def __init__(
        self,
        n_reader: int,  # number of all readers
        n_local_reader: int,  # number of local readers through shared memory
        local_reader_ranks: list[int] | None = None,
        max_chunk_bytes: int = 1024 * 1024 * 10,
        max_chunks: int = 10,
        connect_ip: str | None = None,
        auth_key: bytes | None = None,
    ) -> None:
        if local_reader_ranks is None:
            local_reader_ranks = list(range(n_local_reader))
        else:
            assert len(local_reader_ranks) == n_local_reader
        self.n_local_reader = n_local_reader
        self.n_remote_reader = n_remote_reader = n_reader - n_local_reader

        if auth_key is None:
            auth_key = secrets.token_bytes(HMAC_KEY_SIZE)
        else:
            _validate_auth_key(auth_key)
        self._auth_key = auth_key

        bind_host: str | None = None
        if n_remote_reader > 0:
            if not envs.DEEPINFER_MQ_ALLOW_REMOTE:
                raise RuntimeError(
                    "Remote MessageQueue readers are disabled by default; "
                    "set DEEPINFER_MQ_ALLOW_REMOTE=1 and DEEPINFER_MQ_BIND_HOST to an explicit host address."
                )
            bind_host = envs.DEEPINFER_MQ_BIND_HOST.strip()
            if not bind_host or bind_host == "*":
                raise ValueError(
                    "Wildcard or empty DEEPINFER_MQ_BIND_HOST is not permitted for MessageQueue remote_socket; "
                    "configure an explicit host address."
                )

        if connect_ip is None:
            connect_ip = bind_host if bind_host is not None else "127.0.0.1"

        context = Context.instance()

        if n_local_reader > 0:
            # for local readers, we will:
            # 1. create a shared memory ring buffer to communicate small data
            # 2. create a publish-subscribe socket to communicate large data
            self.buffer = ShmRingBuffer(n_local_reader, max_chunk_bytes, max_chunks)

            # XPUB is very similar to PUB,
            # except that it can receive subscription messages
            # to confirm the number of subscribers
            self.local_socket = context.socket(XPUB)
            # set the verbose option so that we can receive every subscription
            # message. otherwise, we will only receive the first subscription
            # see http://api.zeromq.org/3-3:zmq-setsockopt for more details
            self.local_socket.setsockopt(XPUB_VERBOSE, True)
            local_subscribe_port = get_open_port()
            socket_addr = f"tcp://127.0.0.1:{local_subscribe_port}"
            logger.debug("Binding to %s", socket_addr)
            self.local_socket.bind(socket_addr)

            self.current_idx = 0

        else:
            self.buffer = None  # type: ignore
            local_subscribe_port = None
            self.local_socket = None
            self.current_idx = -1

        if n_remote_reader > 0:
            assert bind_host is not None
            # for remote readers, we will:
            # create a publish-subscribe socket to communicate large data
            self.remote_socket = context.socket(XPUB)
            self.remote_socket.setsockopt(XPUB_VERBOSE, True)
            remote_subscribe_port = get_open_port()
            if is_valid_ipv6_address(bind_host):
                self.remote_socket.setsockopt(IPV6, 1)
            socket_addr = _format_tcp_addr(bind_host, remote_subscribe_port)
            logger.debug("Binding remote socket to %s", socket_addr)
            self.remote_socket.bind(socket_addr)

        else:
            remote_subscribe_port = None
            self.remote_socket = None

        self._is_writer = True
        self._is_local_reader = False
        self._is_remote_reader = False
        self.local_reader_rank = -1  # only meaningful for local readers

        self.handle = Handle(
            connect_ip=connect_ip,
            local_reader_ranks=local_reader_ranks,
            buffer_handle=self.buffer.handle() if self.buffer is not None else None,
            local_subscribe_port=local_subscribe_port,
            remote_subscribe_port=remote_subscribe_port,
            auth_key=self._auth_key,
        )

        logger.info("DeepInfer message queue communication handle: %s", self.handle)

    def export_handle(self) -> Handle:
        return self.handle

    @staticmethod
    def create_from_handle(handle: Handle, rank: int) -> "MessageQueue":
        _validate_auth_key(handle.auth_key)
        self = MessageQueue.__new__(MessageQueue)
        self.handle = handle
        self._auth_key = handle.auth_key
        self._is_writer = False

        context = Context.instance()

        if rank in handle.local_reader_ranks:
            assert handle.buffer_handle is not None
            self.buffer = ShmRingBuffer(*handle.buffer_handle)
            self.current_idx = 0
            self.local_reader_rank = handle.local_reader_ranks.index(rank)
            self._is_local_reader = True
            self._is_remote_reader = False

            self.local_socket = context.socket(SUB)
            self.local_socket.setsockopt_string(SUBSCRIBE, "")
            socket_addr = f"tcp://127.0.0.1:{handle.local_subscribe_port}"
            logger.debug("Connecting to %s", socket_addr)
            self.local_socket.connect(socket_addr)

            self.remote_socket = None
        else:
            self.buffer = None  # type: ignore
            self.current_idx = -1
            self.local_reader_rank = -1
            self._is_local_reader = False
            self._is_remote_reader = True

            self.local_socket = None

            self.remote_socket = context.socket(SUB)
            self.remote_socket.setsockopt_string(SUBSCRIBE, "")
            if is_valid_ipv6_address(handle.connect_ip):
                self.remote_socket.setsockopt(IPV6, 1)
            assert handle.remote_subscribe_port is not None
            socket_addr = _format_tcp_addr(handle.connect_ip, handle.remote_subscribe_port)
            logger.debug("Connecting to %s", socket_addr)
            self.remote_socket.connect(socket_addr)

        return self

    def wait_until_ready(self) -> None:
        """This is a collective operation. All processes (including the
        readers and the writer) should call this function.
        """
        if self._is_writer:
            # wait for subscription messages from all readers, then send a
            # message to confirm the publish channel is working
            for n_reader, socket in (
                (self.n_local_reader, self.local_socket),
                (self.n_remote_reader, self.remote_socket),
            ):
                for _ in range(n_reader):
                    socket.recv()
                if n_reader > 0:
                    socket.send(b"READY")
        elif self._is_local_reader:
            # wait for the writer to send a message
            assert self.local_socket.recv() == b"READY"
        elif self._is_remote_reader:
            # wait for the writer to send a message
            assert self.remote_socket.recv() == b"READY"

    @staticmethod
    def _spin_wait(start_time: float, n_warning: int, timeout: float | None = None) -> int:
        """自旋等待一轮：让出 CPU、按间隔打 debug 日志、超时抛 TimeoutError。返回更新后的 n_warning。"""
        os.sched_yield()
        elapsed = time.monotonic() - start_time
        if elapsed > envs.DEEPINFER_RINGBUFFER_WARNING_INTERVAL * n_warning:
            logger.debug("No available shared memory block after %.1f seconds", elapsed)
            n_warning += 1
        if timeout is not None and elapsed > timeout:
            raise TimeoutError
        return n_warning

    @contextmanager
    def acquire_write(self, timeout: float | None = None) -> Generator[memoryview, None, None]:
        assert self._is_writer, "Only writers can acquire write"
        start_time = time.monotonic()
        n_warning = 1
        while True:
            with self.buffer.get_metadata(self.current_idx) as metadata_buffer:
                read_count = sum(metadata_buffer[1:])
                written_flag = metadata_buffer[0]
                if written_flag and read_count != self.buffer.n_reader:
                    # this block is written and not read by all readers
                    # for writers, `self.current_idx` is the next block to write
                    # if this block is not ready to write,
                    # we need to wait until it is read by all readers
                    n_warning = self._spin_wait(start_time, n_warning, timeout)
                    continue
                # found a block that is either
                # (1) not written
                # (2) read by all readers

                # mark the block as not written
                metadata_buffer[0] = 0
                # let caller write to the buffer
                with self.buffer.get_data(self.current_idx) as buf:
                    yield buf

                # caller has written to the buffer
                # NOTE: order is important here
                # first set the read flags to 0
                # then set the written flag to 1
                # otherwise, the readers may think they already read the block
                for i in range(1, self.buffer.n_reader + 1):
                    # set read flag to 0, meaning it is not read yet
                    metadata_buffer[i] = 0
                # mark the block as written
                metadata_buffer[0] = 1
                self.current_idx = (self.current_idx + 1) % self.buffer.max_chunks
                break

    @contextmanager
    def acquire_read(self, timeout: float | None = None) -> Generator[memoryview, None, None]:
        assert self._is_local_reader, "Only readers can acquire read"
        start_time = time.monotonic()
        n_warning = 1
        while True:
            with self.buffer.get_metadata(self.current_idx) as metadata_buffer:
                read_flag = metadata_buffer[self.local_reader_rank + 1]
                written_flag = metadata_buffer[0]
                if not written_flag or read_flag:
                    # this block is either
                    # (1) not written
                    # (2) already read by this reader

                    # for readers, `self.current_idx` is the next block to read
                    # if this block is not ready,
                    # we need to wait until it is written
                    n_warning = self._spin_wait(start_time, n_warning, timeout)
                    continue
                # found a block that is not read by this reader
                # let caller read from the buffer
                with self.buffer.get_data(self.current_idx) as buf:
                    yield buf

                # caller has read from the buffer
                # set the read flag
                metadata_buffer[self.local_reader_rank + 1] = 1
                self.current_idx = (self.current_idx + 1) % self.buffer.max_chunks
                break

    def enqueue(self, obj: Any, timeout: float | None = None) -> None:
        """Write to message queue with optional timeout (in seconds)"""
        assert self._is_writer, "Only writers can enqueue"
        serialized_obj = pickle.dumps(obj, protocol=pickle.HIGHEST_PROTOCOL)
        frame = pack_authenticated_frame(serialized_obj, self._auth_key)
        if self.n_local_reader > 0:
            # first byte of the chunk is the overflow flag; the authenticated frame is stored
            # inline if it fits, otherwise it is sent through the local socket
            overflow = len(frame) >= self.buffer.max_chunk_bytes
            with self.acquire_write(timeout) as buf:
                buf[0] = overflow
                if not overflow:
                    buf[1 : len(frame) + 1] = frame
            if overflow:
                self.local_socket.send(frame)
        if self.n_remote_reader > 0:
            self.remote_socket.send(frame)

    def dequeue(self, timeout: float | None = None) -> Any:
        """Read from message queue with optional timeout (in seconds)"""
        if self._is_local_reader:
            payload: bytes | None = None
            with self.acquire_read(timeout) as buf:
                overflow = buf[0] == 1
                if not overflow:
                    payload = unpack_authenticated_frame(buf[1:], self._auth_key, allow_trailing=True)
            if overflow:
                payload = unpack_authenticated_frame(self.local_socket.recv(), self._auth_key, allow_trailing=False)
            assert payload is not None
            return restricted_loads(payload)
        elif self._is_remote_reader:
            payload = unpack_authenticated_frame(self.remote_socket.recv(), self._auth_key, allow_trailing=False)
            return restricted_loads(payload)
        else:
            raise RuntimeError("Only readers can dequeue")

    def broadcast_object(self, obj: Any = None) -> Any:
        if self._is_writer:
            self.enqueue(obj)
            return obj
        else:
            return self.dequeue()

    @staticmethod
    def create_from_process_group(
        pg: ProcessGroup,
        max_chunk_bytes: int,
        max_chunks: int,
        writer_rank: int = 0,
    ) -> "MessageQueue":
        group_rank = dist.get_rank(pg)
        group_world_size = dist.get_world_size(pg)
        global_ranks = dist.get_process_group_ranks(pg)

        # assume the group does not cross nodes, so every reader is a local reader
        n_reader = group_world_size - 1
        local_reader_ranks = [i for i in range(group_world_size) if i != writer_rank]
        buffer_io: MessageQueue
        if group_rank == writer_rank:
            buffer_io = MessageQueue(
                n_reader=n_reader,
                n_local_reader=n_reader,
                local_reader_ranks=local_reader_ranks,
                max_chunk_bytes=max_chunk_bytes,
                max_chunks=max_chunks,
            )
            dist.broadcast_object_list([buffer_io.export_handle()], src=global_ranks[writer_rank], group=pg)
        else:
            recv = [None]
            dist.broadcast_object_list(recv, src=global_ranks[writer_rank], group=pg)
            handle = recv[0]  # type: ignore
            buffer_io = MessageQueue.create_from_handle(handle, group_rank)
        buffer_io.wait_until_ready()
        return buffer_io
