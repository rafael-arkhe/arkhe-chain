# SPDX-License-Identifier: Apache-2.0
"""Typed data-only codec and HMAC-SHA256 authenticated framing contract for MessageQueue."""

from __future__ import annotations

from typing import Any, Protocol

AUTH_KEY_BYTES = 32
AUTH_SCHEME = "hmac-sha256"
FRAME_MAGIC = b"DIMQ"
FRAME_VERSION = 1
MAX_CODEC_DEPTH = 64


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
    raise NotImplementedError


def parse_auth_key(raw: str | bytes) -> bytes:
    """Validate and normalize a 32-byte key from raw bytes or a 64-char hex string."""
    raise NotImplementedError


def frame_message(payload: bytes, auth_key: bytes) -> bytes:
    """Wrap an encoded payload in an HMAC-SHA256 authenticated frame."""
    raise NotImplementedError


def unframe_message(
    raw: bytes | bytearray | memoryview,
    auth_key: bytes,
    *,
    allow_trailing: bool = False,
) -> bytes:
    """Verify HMAC-SHA256 tag in constant time and return the inner payload bytes."""
    raise NotImplementedError


class TypedMessageCodec:
    """Typed, data-only binary codec for DeepInfer MessageQueue broadcasts."""

    def encode(self, obj: Any) -> bytes:
        raise NotImplementedError

    def decode(self, data: bytes | bytearray | memoryview) -> Any:
        raise NotImplementedError
