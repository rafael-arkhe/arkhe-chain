# SPDX-License-Identifier: Apache-2.0
"""Typed data-only codec and HMAC-SHA256 authenticated framing for MessageQueue."""

from __future__ import annotations

import hashlib
import hmac
import importlib
import math
import secrets
import struct
from typing import Any, Protocol

try:
    import numpy as np
except ImportError:  # pragma: no cover - optional in minimal test environments
    np = None  # type: ignore[assignment]

try:
    import torch
except ImportError:  # pragma: no cover - optional in minimal test environments
    torch = None  # type: ignore[assignment]

AUTH_KEY_BYTES = 32
AUTH_SCHEME = "hmac-sha256"
FRAME_MAGIC = b"DIMQ"
FRAME_VERSION = 1
MAX_CODEC_DEPTH = 64

_FRAME_PREFIX_STRUCT = struct.Struct(">4sBQ")
_FRAME_PREFIX_SIZE = _FRAME_PREFIX_STRUCT.size  # 13 bytes
_FRAME_MAC_SIZE = hashlib.sha256().digest_size  # 32 bytes
_FRAME_HEADER_SIZE = _FRAME_PREFIX_SIZE + _FRAME_MAC_SIZE  # 45 bytes

_INT64_MIN = -(1 << 63)
_INT64_MAX = (1 << 63) - 1

_TAG_NONE = 0x00
_TAG_BOOL = 0x01
_TAG_INT64 = 0x02
_TAG_BIGINT = 0x03
_TAG_FLOAT = 0x04
_TAG_STR = 0x05
_TAG_BYTES = 0x06
_TAG_BYTEARRAY = 0x07
_TAG_LIST = 0x08
_TAG_TUPLE = 0x09
_TAG_DICT = 0x0A
_TAG_SET = 0x0B
_TAG_FROZENSET = 0x0C
_TAG_NDARRAY = 0x10
_TAG_NP_SCALAR = 0x11
_TAG_TORCH_DTYPE = 0x12
_TAG_TORCH_SIZE = 0x13
_TAG_TENSOR_METADATA = 0x14

_U8 = struct.Struct(">B")
_U16 = struct.Struct(">H")
_U32 = struct.Struct(">I")
_U64 = struct.Struct(">Q")
_I64 = struct.Struct(">q")
_F64 = struct.Struct(">d")

_tensor_metadata_cls: type[Any] | None = None


class MessageCodecError(ValueError):
    """Raised when encoding or decoding a MessageQueue payload violates the typed schema."""


class MessageAuthError(ValueError):
    """Raised when a MessageQueue frame fails integrity or authenticity verification."""


class MessageCodec(Protocol):
    """Protocol for data-only MessageQueue payload codecs."""

    def encode(self, obj: Any) -> bytes:
        """Encode a supported data-only Python object into bytes."""
        ...

    def decode(self, data: bytes | bytearray | memoryview) -> Any:
        """Decode bytes produced by `encode` into data-only Python objects."""
        ...


def generate_auth_key() -> bytes:
    """Generate a cryptographically secure 32-byte authentication key."""
    return secrets.token_bytes(AUTH_KEY_BYTES)


def parse_auth_key(raw: str | bytes) -> bytes:
    """Validate and normalize a 32-byte key from raw bytes or a 64-char hex string."""
    if isinstance(raw, bytes):
        key = raw
    elif isinstance(raw, str):
        try:
            key = bytes.fromhex(raw.strip())
        except ValueError as exc:
            raise MessageAuthError("Invalid hex-encoded MessageQueue authentication key") from exc
    else:
        raise MessageAuthError(f"Unsupported authentication key type: {type(raw).__name__}")

    if len(key) != AUTH_KEY_BYTES:
        raise MessageAuthError(f"MessageQueue authentication key must be {AUTH_KEY_BYTES} bytes, got {len(key)}")
    return key


def frame_message(payload: bytes, auth_key: bytes) -> bytes:
    """Wrap an encoded payload in an HMAC-SHA256 authenticated frame."""
    key = parse_auth_key(auth_key)
    if not isinstance(payload, (bytes, bytearray, memoryview)):
        raise MessageCodecError(f"Frame payload must be bytes-like, got {type(payload).__name__}")
    payload_bytes = bytes(payload)
    prefix = _FRAME_PREFIX_STRUCT.pack(FRAME_MAGIC, FRAME_VERSION, len(payload_bytes))
    mac = hmac.new(key, prefix, hashlib.sha256)
    mac.update(payload_bytes)
    return prefix + mac.digest() + payload_bytes


def unframe_message(
    raw: bytes | bytearray | memoryview,
    auth_key: bytes,
    *,
    allow_trailing: bool = False,
) -> bytes:
    """Verify HMAC-SHA256 tag in constant time and return the inner payload bytes."""
    key = parse_auth_key(auth_key)
    view = memoryview(raw)
    if len(view) < _FRAME_HEADER_SIZE:
        raise MessageAuthError("Truncated MessageQueue frame: missing header or HMAC tag")

    magic, version, payload_len = _FRAME_PREFIX_STRUCT.unpack_from(view, 0)
    if magic != FRAME_MAGIC:
        raise MessageAuthError("Invalid MessageQueue frame magic")
    if version != FRAME_VERSION:
        raise MessageAuthError(f"Unsupported MessageQueue frame version: {version}")

    frame_end = _FRAME_HEADER_SIZE + payload_len
    if frame_end > len(view):
        raise MessageAuthError("Truncated MessageQueue frame: payload exceeds buffer length")
    if not allow_trailing and frame_end != len(view):
        raise MessageAuthError("Invalid MessageQueue frame: unexpected trailing bytes")

    prefix = bytes(view[:_FRAME_PREFIX_SIZE])
    received_mac = bytes(view[_FRAME_PREFIX_SIZE:_FRAME_HEADER_SIZE])
    payload = bytes(view[_FRAME_HEADER_SIZE:frame_end])

    expected_mac = hmac.new(key, prefix, hashlib.sha256)
    expected_mac.update(payload)
    if not hmac.compare_digest(expected_mac.digest(), received_mac):
        raise MessageAuthError("MessageQueue frame authentication failed: invalid HMAC-SHA256 tag")
    return payload


def _get_tensor_metadata_cls() -> type[Any]:
    global _tensor_metadata_cls
    if _tensor_metadata_cls is None:
        module = importlib.import_module("deepinfer.model_executor.parallel_utils.communication_op")
        _tensor_metadata_cls = module.TensorMetadata
    return _tensor_metadata_cls


def _is_tensor_metadata(obj: Any) -> bool:
    cls = type(obj)
    return cls.__name__ == "TensorMetadata" and cls.__module__ == "deepinfer.model_executor.parallel_utils.communication_op"


def _resolve_torch_dtype(name: str) -> Any:
    if torch is None:
        raise MessageCodecError("Cannot decode torch.dtype: torch is not installed")
    if not name or name.startswith("_") or not name.isascii() or not name.isidentifier():
        raise MessageCodecError(f"Invalid torch.dtype name: {name!r}")
    dtype = getattr(torch, name, None)
    if not isinstance(dtype, torch.dtype):
        raise MessageCodecError(f"Disallowed or unknown torch.dtype: {name!r}")
    return dtype


def _validate_numpy_dtype(dtype_str: str) -> Any:
    if np is None:
        raise MessageCodecError("Cannot decode numpy data: numpy is not installed")
    try:
        dt = np.dtype(dtype_str)
    except Exception as exc:
        raise MessageCodecError(f"Invalid numpy dtype: {dtype_str!r}") from exc
    if dt.hasobject or dt.kind == "O":
        raise MessageCodecError(f"Disallowed numpy object dtype: {dtype_str!r}")
    return dt


class TypedMessageCodec:
    """Typed, data-only binary codec for DeepInfer MessageQueue broadcasts."""

    def __init__(self, max_depth: int = MAX_CODEC_DEPTH) -> None:
        self.max_depth = max_depth

    def encode(self, obj: Any) -> bytes:
        out = bytearray()
        self._encode_value(obj, out, depth=0)
        return bytes(out)

    def decode(self, data: bytes | bytearray | memoryview) -> Any:
        view = memoryview(data)
        value, offset = self._decode_value(view, 0, depth=0)
        if offset != len(view):
            raise MessageCodecError(f"Unexpected trailing bytes after decoded payload ({len(view) - offset} bytes)")
        return value

    def _encode_value(self, obj: Any, out: bytearray, depth: int) -> None:
        if depth > self.max_depth:
            raise MessageCodecError(f"Maximum codec nesting depth ({self.max_depth}) exceeded")

        if obj is None:
            out.append(_TAG_NONE)
            return

        obj_type = type(obj)
        if obj_type is bool:
            out.append(_TAG_BOOL)
            out.append(1 if obj else 0)
            return

        if obj_type is int:
            if _INT64_MIN <= obj <= _INT64_MAX:
                out.append(_TAG_INT64)
                out.extend(_I64.pack(obj))
            else:
                raw_int = obj.to_bytes((obj.bit_length() + 8) // 8, "big", signed=True)
                out.append(_TAG_BIGINT)
                out.extend(_U32.pack(len(raw_int)))
                out.extend(raw_int)
            return

        if obj_type is float:
            out.append(_TAG_FLOAT)
            out.extend(_F64.pack(obj))
            return

        if obj_type is str:
            raw = obj.encode("utf-8")
            out.append(_TAG_STR)
            out.extend(_U32.pack(len(raw)))
            out.extend(raw)
            return

        if obj_type is bytes:
            out.append(_TAG_BYTES)
            out.extend(_U32.pack(len(obj)))
            out.extend(obj)
            return

        if obj_type is bytearray:
            out.append(_TAG_BYTEARRAY)
            out.extend(_U32.pack(len(obj)))
            out.extend(obj)
            return

        if _is_tensor_metadata(obj):
            out.append(_TAG_TENSOR_METADATA)
            self._encode_value(obj.dtype, out, depth + 1)
            self._encode_value(obj.size, out, depth + 1)
            return

        if torch is not None and isinstance(obj, torch.dtype):
            dtype_name = str(obj).removeprefix("torch.")
            raw_name = dtype_name.encode("ascii")
            out.append(_TAG_TORCH_DTYPE)
            out.extend(_U16.pack(len(raw_name)))
            out.extend(raw_name)
            return

        if torch is not None and isinstance(obj, torch.Size):
            out.append(_TAG_TORCH_SIZE)
            out.extend(_U32.pack(len(obj)))
            for dim in obj:
                out.extend(_I64.pack(int(dim)))
            return

        if obj_type is list:
            out.append(_TAG_LIST)
            out.extend(_U32.pack(len(obj)))
            for item in obj:
                self._encode_value(item, out, depth + 1)
            return

        if obj_type is tuple:
            out.append(_TAG_TUPLE)
            out.extend(_U32.pack(len(obj)))
            for item in obj:
                self._encode_value(item, out, depth + 1)
            return

        if obj_type is dict:
            out.append(_TAG_DICT)
            out.extend(_U32.pack(len(obj)))
            for k, v in obj.items():
                self._encode_value(k, out, depth + 1)
                self._encode_value(v, out, depth + 1)
            return

        if obj_type is set:
            out.append(_TAG_SET)
            out.extend(_U32.pack(len(obj)))
            for item in obj:
                self._encode_value(item, out, depth + 1)
            return

        if obj_type is frozenset:
            out.append(_TAG_FROZENSET)
            out.extend(_U32.pack(len(obj)))
            for item in obj:
                self._encode_value(item, out, depth + 1)
            return

        if np is not None and obj_type is np.ndarray:
            if obj.dtype.hasobject or obj.dtype.kind == "O":
                raise MessageCodecError("Object-dtype numpy arrays are not permitted in MessageQueue")
            orig_shape = obj.shape
            arr = np.ascontiguousarray(obj) if obj.ndim > 0 and not obj.flags.c_contiguous else obj
            dtype_bytes = arr.dtype.str.encode("utf-8")
            raw_arr = arr.tobytes()
            out.append(_TAG_NDARRAY)
            out.extend(_U16.pack(len(dtype_bytes)))
            out.extend(dtype_bytes)
            out.extend(_U32.pack(len(orig_shape)))
            for dim in orig_shape:
                out.extend(_U64.pack(int(dim)))
            out.extend(_U64.pack(len(raw_arr)))
            out.extend(raw_arr)
            return

        if np is not None and isinstance(obj, np.generic):
            if obj.dtype.hasobject or obj.dtype.kind == "O":
                raise MessageCodecError("Object-dtype numpy scalars are not permitted in MessageQueue")
            dtype_bytes = obj.dtype.str.encode("utf-8")
            raw_scalar = obj.tobytes()
            out.append(_TAG_NP_SCALAR)
            out.extend(_U16.pack(len(dtype_bytes)))
            out.extend(dtype_bytes)
            out.extend(_U32.pack(len(raw_scalar)))
            out.extend(raw_scalar)
            return

        raise MessageCodecError(f"Unsupported type for MessageQueue typed codec: {obj_type.__module__}.{obj_type.__qualname__}")

    @staticmethod
    def _unpack(view: memoryview, offset: int, fmt: struct.Struct) -> tuple[tuple[Any, ...], int]:
        end = offset + fmt.size
        if end > len(view):
            raise MessageCodecError("Truncated MessageQueue payload")
        return fmt.unpack_from(view, offset), end

    @staticmethod
    def _read_bytes(view: memoryview, offset: int, length: int) -> tuple[bytes, int]:
        end = offset + length
        if length < 0 or end > len(view):
            raise MessageCodecError("Truncated MessageQueue payload")
        return bytes(view[offset:end]), end

    def _decode_value(self, view: memoryview, offset: int, depth: int) -> tuple[Any, int]:
        if depth > self.max_depth:
            raise MessageCodecError(f"Maximum codec nesting depth ({self.max_depth}) exceeded")
        (tag,), offset = self._unpack(view, offset, _U8)

        if tag == _TAG_NONE:
            return None, offset

        if tag == _TAG_BOOL:
            (b,), offset = self._unpack(view, offset, _U8)
            if b not in (0, 1):
                raise MessageCodecError(f"Invalid boolean byte: {b}")
            return bool(b), offset

        if tag == _TAG_INT64:
            (val,), offset = self._unpack(view, offset, _I64)
            return val, offset

        if tag == _TAG_BIGINT:
            (length,), offset = self._unpack(view, offset, _U32)
            raw_int, offset = self._read_bytes(view, offset, length)
            return int.from_bytes(raw_int, "big", signed=True), offset

        if tag == _TAG_FLOAT:
            (val,), offset = self._unpack(view, offset, _F64)
            return val, offset

        if tag == _TAG_STR:
            (length,), offset = self._unpack(view, offset, _U32)
            raw, offset = self._read_bytes(view, offset, length)
            try:
                return raw.decode("utf-8"), offset
            except UnicodeDecodeError as exc:
                raise MessageCodecError("Invalid UTF-8 string in payload") from exc

        if tag == _TAG_BYTES:
            (length,), offset = self._unpack(view, offset, _U32)
            raw, offset = self._read_bytes(view, offset, length)
            return raw, offset

        if tag == _TAG_BYTEARRAY:
            (length,), offset = self._unpack(view, offset, _U32)
            raw, offset = self._read_bytes(view, offset, length)
            return bytearray(raw), offset

        if tag == _TAG_LIST:
            (count,), offset = self._unpack(view, offset, _U32)
            items = []
            for _ in range(count):
                item, offset = self._decode_value(view, offset, depth + 1)
                items.append(item)
            return items, offset

        if tag == _TAG_TUPLE:
            (count,), offset = self._unpack(view, offset, _U32)
            items = []
            for _ in range(count):
                item, offset = self._decode_value(view, offset, depth + 1)
                items.append(item)
            return tuple(items), offset

        if tag == _TAG_DICT:
            (count,), offset = self._unpack(view, offset, _U32)
            result: dict[Any, Any] = {}
            for _ in range(count):
                k, offset = self._decode_value(view, offset, depth + 1)
                v, offset = self._decode_value(view, offset, depth + 1)
                result[k] = v
            return result, offset

        if tag == _TAG_SET:
            (count,), offset = self._unpack(view, offset, _U32)
            items_set = set()
            for _ in range(count):
                item, offset = self._decode_value(view, offset, depth + 1)
                items_set.add(item)
            return items_set, offset

        if tag == _TAG_FROZENSET:
            (count,), offset = self._unpack(view, offset, _U32)
            items_list = []
            for _ in range(count):
                item, offset = self._decode_value(view, offset, depth + 1)
                items_list.append(item)
            return frozenset(items_list), offset

        if tag == _TAG_NDARRAY:
            (dtype_len,), offset = self._unpack(view, offset, _U16)
            dtype_raw, offset = self._read_bytes(view, offset, dtype_len)
            try:
                dtype_str = dtype_raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise MessageCodecError("Invalid UTF-8 numpy dtype string") from exc
            dt = _validate_numpy_dtype(dtype_str)

            (ndim,), offset = self._unpack(view, offset, _U32)
            shape = []
            for _ in range(ndim):
                (dim,), offset = self._unpack(view, offset, _U64)
                shape.append(dim)
            (data_len,), offset = self._unpack(view, offset, _U64)
            expected_len = math.prod(shape) * dt.itemsize if shape else dt.itemsize
            if data_len != expected_len:
                raise MessageCodecError(f"NumPy array byte length mismatch: expected {expected_len}, got {data_len}")
            arr_end = offset + data_len
            if arr_end > len(view):
                raise MessageCodecError("Truncated NumPy array payload")
            arr = np.frombuffer(view[offset:arr_end], dtype=dt).reshape(tuple(shape)).copy()
            return arr, arr_end

        if tag == _TAG_NP_SCALAR:
            (dtype_len,), offset = self._unpack(view, offset, _U16)
            dtype_raw, offset = self._read_bytes(view, offset, dtype_len)
            try:
                dtype_str = dtype_raw.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise MessageCodecError("Invalid UTF-8 numpy scalar dtype string") from exc
            dt = _validate_numpy_dtype(dtype_str)
            (data_len,), offset = self._unpack(view, offset, _U32)
            if data_len != dt.itemsize:
                raise MessageCodecError(f"NumPy scalar byte length mismatch: expected {dt.itemsize}, got {data_len}")
            raw_scalar, offset = self._read_bytes(view, offset, data_len)
            return np.frombuffer(raw_scalar, dtype=dt)[0], offset

        if tag == _TAG_TORCH_DTYPE:
            (name_len,), offset = self._unpack(view, offset, _U16)
            raw_name, offset = self._read_bytes(view, offset, name_len)
            try:
                name = raw_name.decode("ascii")
            except UnicodeDecodeError as exc:
                raise MessageCodecError("Invalid ASCII torch.dtype name") from exc
            return _resolve_torch_dtype(name), offset

        if tag == _TAG_TORCH_SIZE:
            if torch is None:
                raise MessageCodecError("Cannot decode torch.Size: torch is not installed")
            (ndim,), offset = self._unpack(view, offset, _U32)
            dims = []
            for _ in range(ndim):
                (dim,), offset = self._unpack(view, offset, _I64)
                dims.append(dim)
            return torch.Size(dims), offset

        if tag == _TAG_TENSOR_METADATA:
            dtype, offset = self._decode_value(view, offset, depth + 1)
            size, offset = self._decode_value(view, offset, depth + 1)
            if torch is None or not isinstance(dtype, torch.dtype) or not isinstance(size, torch.Size):
                raise MessageCodecError("Invalid TensorMetadata fields")
            tensor_metadata_cls = _get_tensor_metadata_cls()
            return tensor_metadata_cls(dtype, size), offset

        raise MessageCodecError(f"Unknown MessageQueue codec tag: 0x{tag:02x}")
