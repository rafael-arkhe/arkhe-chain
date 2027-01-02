#!/usr/bin/env python3
"""
v0.6.16 Primitives — Cryptography, Path Provenance, Atomic I/O & OS Kernel Locks.

Provides:
  - Asymmetric Ed25519 per-principal signing & public-key verification
    (AuthorityTrustStore holds public keys + role grants + active status only;
     private keys stay inside PrincipalSigner instances).
    Scope honesty: ED25519_PER_PRINCIPAL_LOCAL_TRUST_STORE_NOT_EXTERNAL_PKI_OR_HSM.
  - Strict path provenance & full-ancestor symlink rejection under allowed_root.
  - Crash-atomic exclusive file publish via os.link() (no exists->replace TOCTOU)
    and atomic replace via os.replace() + parent directory fsync on POSIX.
  - Cross-platform OS kernel file lock (msvcrt.locking on Windows, fcntl.flock on
    POSIX) without unlinking lockfiles (eliminating stat->unlink TOCTOU and
    deadlocks from crashed processes).
"""

import ctypes
import ctypes.util
import errno
import hashlib
import json
import os
import re
import sys
import tempfile
import time
import uuid
from collections.abc import Callable, Iterable
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .contracts import (
    ANCHOR_DEPLOYMENT_SCOPE as ANCHOR_DEPLOYMENT_SCOPE,
)
from .contracts import (
    AUTHORITY_SCOPE,
    BLOCKED_NETWORK_FILESYSTEM_PREFIXES,
    BLOCKED_NETWORK_FILESYSTEM_TYPES,
    NETWORK_FILESYSTEM_UNSUPPORTED_FAIL_CLOSED,
    NFS_UNSUPPORTED_FAIL_CLOSED,
    OPERATION_ROLES,
    PRINCIPAL_ALREADY_REGISTERED,
    PRINCIPAL_ALREADY_REVOKED,
    PRINCIPAL_REVOKED_REUSE_FORBIDDEN,
    VALID_ROLES,
    AdjudicationError,
    FaultInjectedError,
    IntegrityError,
)
from .contracts import (
    DEFAULT_MAX_JSON_BYTES as DEFAULT_MAX_JSON_BYTES,
)
from .contracts import (
    DEFAULT_MAX_JSON_DEPTH as DEFAULT_MAX_JSON_DEPTH,
)
from .contracts import (
    JSON_DOS_LIMIT_EXCEEDED as JSON_DOS_LIMIT_EXCEEDED,
)

HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z", re.ASCII)
SAFE_ID_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9._:-]{0,127}\Z", re.ASCII)
_JSON_DEPTH_TOKEN_RE = re.compile(r'\\.|["{}\[\]]', re.DOTALL)
_O_BIN = getattr(os, "O_BINARY", 0)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
UNSUPPORTED_NETWORK_FS_TYPES: tuple[str, ...] = ("nfs", "cifs", "smb", "smbfs")


def is_nonneg_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and v >= 0


def is_pos_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and v > 0


def is_hex64(v) -> bool:
    return isinstance(v, str) and bool(HEX64_RE.fullmatch(v))


def validate_identifier(val: str, field_name: str = "id") -> str:
    if not isinstance(val, str) or not SAFE_ID_RE.fullmatch(val):
        raise IntegrityError(f"INVALID_IDENTIFIER ({field_name}={val!r})")
    return val


def canonical_json(obj) -> str:
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    )


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise IntegrityError(f"DUPLICATE_JSON_KEY_REJECTED ({key!r})")
        out[key] = value
    return out


def _reject_non_json_constant(token: str) -> Any:
    raise IntegrityError(f"NON_JSON_CONSTANT_REJECTED ({token!r})")


def _assert_json_max_depth(text: str, max_depth: int) -> None:
    """Valida a profundidade estrutural JSON em O(n) e pilha O(1) antes de `json.loads()`."""
    in_string = False
    depth = 0
    for match in _JSON_DEPTH_TOKEN_RE.finditer(text):
        tok = match.group(0)
        if in_string:
            if tok == '"':
                in_string = False
            continue
        if tok == '"':
            in_string = True
        elif tok == "{" or tok == "[":
            depth += 1
            if depth > max_depth:
                raise IntegrityError(
                    f"{JSON_DOS_LIMIT_EXCEEDED}: JSON_MAX_DEPTH_EXCEEDED (depth={depth} > {max_depth})"
                )
        elif tok == "}" or tok == "]":
            if depth > 0:
                depth -= 1


def strict_json_loads(
    raw: str | bytes | bytearray,
    max_bytes: int = DEFAULT_MAX_JSON_BYTES,
    max_depth: int = DEFAULT_MAX_JSON_DEPTH,
) -> Any:
    """Desserialização JSON estrita (F0.1): rejeita chaves duplicadas, NaN/Infinity e excesso de bytes/profundidade."""
    if not is_pos_int(max_bytes):
        raise IntegrityError(f"{JSON_DOS_LIMIT_EXCEEDED}: INVALID_JSON_MAX_BYTES ({max_bytes!r})")
    if not is_pos_int(max_depth):
        raise IntegrityError(f"{JSON_DOS_LIMIT_EXCEEDED}: INVALID_JSON_MAX_DEPTH ({max_depth!r})")

    if isinstance(raw, (bytes, bytearray)):
        raw_len = len(raw)
        if raw_len > max_bytes:
            raise IntegrityError(
                f"{JSON_DOS_LIMIT_EXCEEDED}: JSON_PAYLOAD_TOO_LARGE ({raw_len} > {max_bytes})"
            )
        try:
            text = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise IntegrityError("INVALID_JSON_UTF8") from exc
    elif isinstance(raw, str):
        if len(raw) > max_bytes:
            raise IntegrityError(
                f"{JSON_DOS_LIMIT_EXCEEDED}: JSON_PAYLOAD_TOO_LARGE ({len(raw)} > {max_bytes})"
            )
        try:
            encoded_len = len(raw.encode("utf-8", errors="strict"))
        except UnicodeEncodeError as exc:
            raise IntegrityError("INVALID_JSON_UTF8") from exc
        if encoded_len > max_bytes:
            raise IntegrityError(
                f"{JSON_DOS_LIMIT_EXCEEDED}: JSON_PAYLOAD_TOO_LARGE ({encoded_len} > {max_bytes})"
            )
        text = raw
    else:
        raise IntegrityError(f"INVALID_JSON_INPUT_TYPE ({type(raw).__name__})")

    _assert_json_max_depth(text, max_depth)

    try:
        return json.loads(
            text,
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_constant=_reject_non_json_constant,
        )
    except IntegrityError:
        raise
    except RecursionError as exc:
        raise IntegrityError(
            f"{JSON_DOS_LIMIT_EXCEEDED}: JSON_MAX_DEPTH_EXCEEDED (> {max_depth})"
        ) from exc
    except json.JSONDecodeError as exc:
        raise IntegrityError(f"INVALID_JSON_SYNTAX ({exc})") from exc


def canonical_bytes(obj) -> bytes:
    return canonical_json(obj).encode("utf-8")


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha256_json(obj) -> str:
    return sha256_bytes(canonical_bytes(obj))


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


# ---------------------------------------------------------------------------
# Ed25519 Per-Principal Signer & Public-Key Trust Store (I-5)
# ---------------------------------------------------------------------------

TRUST_STORE_SEALED_ERROR = "TRUST_STORE_SEALED_IMMUTABLE"
PRINCIPAL_ALREADY_REGISTERED_ERROR = "PRINCIPAL_ALREADY_REGISTERED"
PRINCIPAL_REACTIVATION_FORBIDDEN_ERROR = "PRINCIPAL_REACTIVATION_FORBIDDEN"


class TrustStoreMutationError(IntegrityError):
    """Levantada em tentativa fail-closed de reativação/sobrescrita de principal ou mutação de trust store selado."""


class PrincipalSigner:
    """Holds an individual principal's Ed25519 private key (never stored in Ledger)."""

    def __init__(self, principal_id: str, role: str, private_key: Ed25519PrivateKey):
        validate_identifier(principal_id, "principal_id")
        if role not in VALID_ROLES:
            raise AdjudicationError(f"UNKNOWN_ROLE ({role})")
        self.principal_id = principal_id
        self.role = role
        self._sk = private_key

    @classmethod
    def generate(cls, principal_id: str, role: str) -> "PrincipalSigner":
        return cls(principal_id, role, Ed25519PrivateKey.generate())

    @classmethod
    def from_private_hex(cls, principal_id: str, role: str, priv_hex: str) -> "PrincipalSigner":
        return cls(
            principal_id, role, Ed25519PrivateKey.from_private_bytes(bytes.fromhex(priv_hex))
        )

    def private_key_hex(self) -> str:
        return self._sk.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        ).hex()

    def public_key_hex(self) -> str:
        raw = self._sk.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        return raw.hex()

    def sign_obj(self, domain_tag: str, obj: dict) -> str:
        msg = domain_tag.encode("utf-8") + b"\x00" + canonical_bytes(obj)
        return self._sk.sign(msg).hex()


class AuthorityTrustStore:
    """
    Verifies principal signatures using Ed25519 public keys ONLY.
    Enforces per-operation role grants, revocation status, no silent overwrite/reactivation,
    and strict immutability once sealed by the segment's first anchor.
    """

    def __init__(self, records: dict[str, dict] | None = None):
        self._records: dict[str, dict] = {}
        self._sealed: bool = False
        if records:
            for pid, rec in records.items():
                self.register_principal(
                    principal_id=pid,
                    public_key_hex=rec["public_key_hex"],
                    roles=rec["roles"],
                    active=rec.get("active", True),
                    revoked_at_anchor_seq=rec.get("revoked_at_anchor_seq"),
                )

    @property
    def is_sealed(self) -> bool:
        """Indica se o trust store já foi selado após a primeira âncora do segmento."""
        return self._sealed

    def seal(self) -> None:
        """Sela o trust store tornando-o estritamente imutável no segmento corrente."""
        self._sealed = True

    def register_principal(
        self,
        principal_id: str,
        public_key_hex: str,
        roles: Iterable[str],
        active: bool = True,
        revoked_at_anchor_seq: int | None = None,
    ) -> None:
        if self._sealed:
            raise TrustStoreMutationError(
                f"{TRUST_STORE_SEALED_ERROR} (register_principal={principal_id!r})"
            )
        validate_identifier(principal_id, "principal_id")
        if principal_id in self._records:
            existing = self._records[principal_id]
            if not existing["active"] or existing.get("revoked_at_anchor_seq") is not None:
                raise TrustStoreMutationError(
                    f"{PRINCIPAL_REVOKED_REUSE_FORBIDDEN}/{PRINCIPAL_REACTIVATION_FORBIDDEN_ERROR} ({principal_id})"
                )
            raise TrustStoreMutationError(f"{PRINCIPAL_ALREADY_REGISTERED} ({principal_id})")
        if not isinstance(public_key_hex, str) or not HEX64_RE.fullmatch(public_key_hex):
            raise IntegrityError(f"INVALID_ED25519_PUBKEY_HEX ({principal_id})")
        role_set = sorted(set(roles))
        if not role_set or any(r not in VALID_ROLES for r in role_set):
            raise IntegrityError(f"INVALID_PRINCIPAL_ROLES ({principal_id}: {role_set})")
        if not isinstance(active, bool):
            raise IntegrityError("ACTIVE_FLAG_MUST_BE_BOOL")
        if revoked_at_anchor_seq is not None and not is_nonneg_int(revoked_at_anchor_seq):
            raise IntegrityError("INVALID_REVOKED_AT_ANCHOR_SEQ")
        if active and revoked_at_anchor_seq is not None:
            raise IntegrityError("ACTIVE_PRINCIPAL_CANNOT_HAVE_REVOKED_AT_ANCHOR_SEQ")
        # Validate point decoding upfront
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex))
        except Exception as exc:
            raise IntegrityError(f"INVALID_ED25519_PUBKEY_BYTES ({principal_id})") from exc
        self._records[principal_id] = {
            "principal_id": principal_id,
            "public_key_hex": public_key_hex,
            "roles": role_set,
            "active": active,
            "revoked_at_anchor_seq": revoked_at_anchor_seq,
        }

    def revoke_principal(
        self,
        principal_id: str,
        revoked_at_anchor_seq: int | None = None,
    ) -> None:
        if self._sealed and revoked_at_anchor_seq is None:
            raise TrustStoreMutationError(
                f"{TRUST_STORE_SEALED_ERROR} (revoke_principal={principal_id!r})"
            )
        if principal_id not in self._records:
            raise IntegrityError(f"UNKNOWN_PRINCIPAL ({principal_id})")
        if revoked_at_anchor_seq is not None and not is_nonneg_int(revoked_at_anchor_seq):
            raise IntegrityError("INVALID_REVOKED_AT_ANCHOR_SEQ")
        existing = self._records[principal_id]
        if not existing["active"] or existing.get("revoked_at_anchor_seq") is not None:
            raise IntegrityError(f"{PRINCIPAL_ALREADY_REVOKED} ({principal_id})")
        self._records[principal_id] = {
            "principal_id": existing["principal_id"],
            "public_key_hex": existing["public_key_hex"],
            "roles": list(existing["roles"]),
            "active": False,
            "revoked_at_anchor_seq": revoked_at_anchor_seq,
        }

    def to_dict(self) -> dict:
        return {
            "schema": "aaca-trust-store-v0.6.16",
            "authority_scope": AUTHORITY_SCOPE,
            "principals": {k: dict(v) for k, v in sorted(self._records.items())},
        }

    def to_dict_at_epoch(self, anchor_seq: int) -> dict:
        """Reconstrói o snapshot determinístico do trust store na época histórica informada."""
        if not is_nonneg_int(anchor_seq):
            raise IntegrityError(f"INVALID_ANCHOR_SEQ ({anchor_seq!r})")
        principals_at_epoch: dict[str, dict] = {}
        for k, rec in sorted(self._records.items()):
            revoked_seq = rec.get("revoked_at_anchor_seq")
            if not rec["active"] and revoked_seq is not None and anchor_seq < revoked_seq:
                principals_at_epoch[k] = {
                    "principal_id": rec["principal_id"],
                    "public_key_hex": rec["public_key_hex"],
                    "roles": list(rec["roles"]),
                    "active": True,
                    "revoked_at_anchor_seq": None,
                }
            else:
                principals_at_epoch[k] = {
                    "principal_id": rec["principal_id"],
                    "public_key_hex": rec["public_key_hex"],
                    "roles": list(rec["roles"]),
                    "active": rec["active"],
                    "revoked_at_anchor_seq": revoked_seq,
                }
        return {
            "schema": "aaca-trust-store-v0.6.16",
            "authority_scope": AUTHORITY_SCOPE,
            "principals": principals_at_epoch,
        }

    def trust_store_digest(self) -> str:
        return sha256_json(self.to_dict())

    def trust_store_digest_at_epoch(self, anchor_seq: int) -> str:
        """Retorna o digest do trust store na época histórica informada."""
        return sha256_json(self.to_dict_at_epoch(anchor_seq))

    def verify_action_signature(
        self,
        operation: str,
        principal_id: str,
        claimed_role: str,
        domain_tag: str,
        signed_payload: dict,
        signature_hex: str,
    ) -> None:
        self.verify_action_signature_at_epoch(
            operation=operation,
            principal_id=principal_id,
            claimed_role=claimed_role,
            domain_tag=domain_tag,
            signed_payload=signed_payload,
            signature_hex=signature_hex,
            anchor_seq=None,
        )

    def verify_action_signature_at_epoch(
        self,
        operation: str,
        principal_id: str,
        claimed_role: str,
        domain_tag: str,
        signed_payload: dict,
        signature_hex: str,
        anchor_seq: int | None = None,
    ) -> None:
        """Verifica assinatura Ed25519 considerando a época de revogação do principal.

        - Quando `anchor_seq is None` (escrita corrente): qualquer principal revogado falha fechado.
        - Quando `anchor_seq` é fornecido (replay histórico): assinaturas com
          `anchor_seq < revoked_at_anchor_seq` permanecem válidas; assinaturas com
          `anchor_seq >= revoked_at_anchor_seq` (ou revogação sem época) falham fechado.
        """
        if anchor_seq is not None and not is_nonneg_int(anchor_seq):
            raise AdjudicationError(f"INVALID_ANCHOR_SEQ ({anchor_seq!r})")
        allowed_roles = OPERATION_ROLES.get(operation)
        if not allowed_roles:
            raise AdjudicationError(f"UNKNOWN_OPERATION ({operation})")
        if not isinstance(principal_id, str) or principal_id not in self._records:
            raise AdjudicationError(f"UNKNOWN_PRINCIPAL ({principal_id!r})")
        rec = self._records[principal_id]
        if not rec["active"]:
            revoked_seq = rec.get("revoked_at_anchor_seq")
            if anchor_seq is None or revoked_seq is None or anchor_seq >= revoked_seq:
                raise AdjudicationError(f"REVOKED_PRINCIPAL ({principal_id})")
        if claimed_role not in allowed_roles or claimed_role not in rec["roles"]:
            raise AdjudicationError(
                f"UNAUTHORIZED_ROLE ({principal_id} with role={claimed_role!r} cannot {operation})"
            )
        if not isinstance(signature_hex, str) or len(signature_hex) != 128:
            raise AdjudicationError("MALFORMED_ED25519_SIGNATURE_HEX")
        try:
            sig_bytes = bytes.fromhex(signature_hex)
        except ValueError as exc:
            raise AdjudicationError("NON_HEX_ED25519_SIGNATURE") from exc
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(rec["public_key_hex"]))
        msg = domain_tag.encode("utf-8") + b"\x00" + canonical_bytes(signed_payload)
        try:
            pub.verify(sig_bytes, msg)
        except InvalidSignature as exc:
            raise AdjudicationError(
                f"ED25519_SIGNATURE_INVALID ({principal_id} on {operation})"
            ) from exc


# ---------------------------------------------------------------------------
# Path Provenance & Full Ancestor Symlink Rejection (H-160 / H-169)
# ---------------------------------------------------------------------------


def _iter_path_prefixes(path_abs: str) -> Iterable[str]:
    drive, tail = os.path.splitdrive(path_abs)
    parts = [p for p in tail.split(os.sep) if p]
    cur = drive + os.sep if drive else os.sep
    yield cur
    for part in parts:
        cur = os.path.join(cur, part)
        yield cur


def assert_safe_path_no_symlinks(
    path: str, allowed_root: str | None = None, label: str = "path"
) -> str:
    """
    Validates that `path` is a non-empty absolute path with NO symlinks in ANY
    existing path component (including intermediate directories) and resides
    strictly inside `allowed_root` when specified.
    """
    if not isinstance(path, str) or not path or "\x00" in path:
        raise IntegrityError(f"INVALID_PATH_STRING ({label})")
    if not os.path.isabs(path):
        raise IntegrityError(f"PATH_MUST_BE_ABSOLUTE ({label}: {path})")
    norm = os.path.normpath(path)
    for prefix in _iter_path_prefixes(norm):
        if os.path.lexists(prefix) and os.path.islink(prefix):
            raise IntegrityError(f"SYMLINK_COMPONENT_REJECTED ({label}: {prefix})")
    if allowed_root is not None:
        if not isinstance(allowed_root, str) or not os.path.isabs(allowed_root):
            raise IntegrityError("ALLOWED_ROOT_MUST_BE_ABSOLUTE")
        norm_root = os.path.normpath(allowed_root)
        for rprefix in _iter_path_prefixes(norm_root):
            if os.path.lexists(rprefix) and os.path.islink(rprefix):
                raise IntegrityError(f"SYMLINK_IN_ALLOWED_ROOT ({rprefix})")
        real_root = os.path.normcase(os.path.realpath(norm_root))
        real_target = os.path.normcase(os.path.realpath(norm))
        try:
            common = os.path.commonpath([real_root, real_target])
        except ValueError as exc:
            raise IntegrityError(f"PATH_OUTSIDE_ALLOWED_ROOT ({label})") from exc
        if common != real_root:
            raise IntegrityError(f"PATH_OUTSIDE_ALLOWED_ROOT ({label}: {norm})")
    return norm


def assert_distinct_paths(paths_with_labels: Iterable[tuple[str, str]]) -> None:
    seen: dict[str, str] = {}
    for label, p in paths_with_labels:
        canon = os.path.normcase(os.path.realpath(os.path.normpath(p)))
        if canon in seen:
            raise IntegrityError(
                f"PATH_COLLISION_DETECTED ({label} collides with {seen[canon]}: {p})"
            )
        seen[canon] = label


# ---------------------------------------------------------------------------
# Atomic & Durable File Operations
# ---------------------------------------------------------------------------


def write_all_fd(fd: int, data: bytes) -> None:
    view = memoryview(data)
    sent = 0
    while sent < len(view):
        n = os.write(fd, view[sent:])
        if n <= 0:
            raise OSError("short write returned <= 0")
        sent += n


if os.name != "nt":
    import fcntl


def sync_parent_dir(path: str) -> None:
    """Sincroniza o diretório pai em POSIX (O(1)) com contrato fail-closed de durabilidade.

    Contrato operacional (G5/G9/V617-I12):
      - Em `darwin` (macOS APFS), deve invocar `fcntl.fcntl(dfd, fcntl.F_FULLFSYNC)` quando
        `getattr(fcntl, "F_FULLFSYNC", None) is not None`, com fallback explícito para
        `os.fsync(dfd)` caso a constante não esteja exposta pelo runtime.
      - Nos demais sistemas POSIX (ex.: Linux ext4/XFS), invoca `os.fsync(dfd)`.
      - Em Windows (`os.name != "posix"`), permanece no-op documentado.
      - Invariante de pacote (`V617-I12`): zero nós `ast.Assert` em todo `ledger_v0616/*.py`,
        garantindo preservação integral sob `python -O`.
    """
    if os.name != "posix":
        return
    parent = os.path.dirname(os.path.abspath(path))
    dfd = os.open(parent, os.O_RDONLY)
    try:
        if sys.platform == "darwin":
            fullfsync = getattr(fcntl, "F_FULLFSYNC", None)
            if fullfsync is not None:
                fcntl.fcntl(dfd, fullfsync)
                return
        os.fsync(dfd)
    finally:
        os.close(dfd)


def write_atomic_exclusive_link(path: str, data: bytes) -> None:
    """
    Crash-atomic exclusive creation: writes temp file -> fsync -> os.link(tmp, path)
    -> unlink(tmp) -> sync_parent_dir. Never overwrites an existing target.
    Rejeita symlinks no alvo e em diretórios ancestrais (fail-closed).
    """
    norm_path = assert_safe_path_no_symlinks(
        os.path.abspath(path), label="write_atomic_exclusive_link"
    )
    parent = os.path.dirname(norm_path)
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".arkhe-excl-", suffix=".tmp", dir=parent)
    try:
        try:
            write_all_fd(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        if os.path.islink(norm_path):
            raise IntegrityError(
                f"SYMLINK_COMPONENT_REJECTED (write_atomic_exclusive_link: {norm_path})"
            )
        os.link(tmp_path, norm_path)
    finally:
        if os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
    sync_parent_dir(norm_path)


def write_atomic_replace(path: str, data: bytes) -> None:
    """Crash-atomic replacement: temp file -> fsync -> os.replace -> sync_parent_dir.

    Rejeita symlinks no alvo e em diretórios ancestrais (fail-closed).
    """
    norm_path = assert_safe_path_no_symlinks(os.path.abspath(path), label="write_atomic_replace")
    parent = os.path.dirname(norm_path)
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".arkhe-rep-", suffix=".tmp", dir=parent)
    replaced = False
    try:
        try:
            write_all_fd(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        if os.path.islink(norm_path):
            raise IntegrityError(f"SYMLINK_COMPONENT_REJECTED (write_atomic_replace: {norm_path})")
        os.replace(tmp_path, norm_path)
        replaced = True
        sync_parent_dir(norm_path)
    finally:
        if not replaced and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def write_append_fsync(
    path: str,
    data: bytes,
    inject_partial_write: bool = False,
    inject_fsync_error: bool = False,
    allowed_root: str | None = None,
) -> None:
    """Anexa bytes de forma durável com `fsync` e rejeição fail-closed de symlinks.

    Contrato de erro esperado:
      - Levanta `IntegrityError` (`SYMLINK_COMPONENT_REJECTED`,
        `PATH_OUTSIDE_ALLOWED_ROOT` ou `INVALID_PATH_STRING`) quando `path`
        (ou qualquer diretório ancestral) for symlink, escapar de `allowed_root`
        ou falhar com `ELOOP` via `os.O_NOFOLLOW`.
      - Levanta `FaultInjectedError` apenas quando `inject_partial_write` ou
        `inject_fsync_error` estiverem explicitamente habilitados em teste.
    """
    if not isinstance(path, str) or not path or "\x00" in path:
        raise IntegrityError("INVALID_PATH_STRING (write_append_fsync)")
    norm_path = assert_safe_path_no_symlinks(
        os.path.abspath(path),
        allowed_root=allowed_root,
        label="write_append_fsync",
    )
    created = not os.path.lexists(norm_path)
    flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | _O_BIN | _O_NOFOLLOW
    try:
        fd = os.open(norm_path, flags, 0o600)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise IntegrityError(
                f"SYMLINK_COMPONENT_REJECTED (write_append_fsync: {norm_path})"
            ) from exc
        raise
    try:
        if inject_partial_write:
            half = max(1, len(data) // 2)
            write_all_fd(fd, data[:half])
            os.fsync(fd)
            raise FaultInjectedError("INJECTED_PARTIAL_APPEND_WRITE")
        write_all_fd(fd, data)
        if inject_fsync_error:
            raise FaultInjectedError("INJECTED_APPEND_FSYNC_ERROR")
        os.fsync(fd)
    finally:
        os.close(fd)
    if created:
        sync_parent_dir(norm_path)


def unlink_and_sync(path: str) -> None:
    if os.path.lexists(path):
        os.unlink(path)
        sync_parent_dir(path)


# ---------------------------------------------------------------------------
# Cross-Platform OS Kernel File Lock (H-143)
# ---------------------------------------------------------------------------

if os.name == "nt":
    import msvcrt

    def _os_try_lock(fd: int) -> bool:
        os.lseek(fd, 0, os.SEEK_SET)
        try:
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            return True
        except OSError:
            return False

    def _os_unlock(fd: int) -> None:
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
else:

    def _os_try_lock(fd: int) -> bool:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except OSError:
            return False

    def _os_unlock(fd: int) -> None:
        fcntl.flock(fd, fcntl.LOCK_UN)


_NFS_SUPER_MAGIC = 0x6969
_SMB_SUPER_MAGIC = 0x517B
_SMB2_SUPER_MAGIC = 0xFE534D42
_CIFS_SUPER_MAGIC = 0xFF534D42
_BLOCKED_STATFS_MAGIC_TO_FS: dict[int, str] = {
    _NFS_SUPER_MAGIC: "nfs",
    _SMB_SUPER_MAGIC: "smb",
    _SMB2_SUPER_MAGIC: "smb2",
    _CIFS_SUPER_MAGIC: "cifs",
}


def _detect_filesystem_type(path: str) -> str | None:
    """Detecta o tipo de filesystem POSIX via `statfs` (Linux) e `/proc/mounts`."""
    if os.name != "posix":
        return None
    probe = os.path.abspath(path)
    while not os.path.exists(probe):
        parent = os.path.dirname(probe)
        if parent == probe:
            break
        probe = parent
    if not os.path.exists(probe):
        return None

    if sys.platform.startswith("linux"):
        try:
            libc_name = ctypes.util.find_library("c") or "libc.so.6"
            libc = ctypes.CDLL(libc_name, use_errno=True)
            buf = ctypes.create_string_buffer(256)
            if libc.statfs(os.fsencode(probe), buf) == 0:
                f_type = ctypes.c_ulong.from_buffer(buf).value & 0xFFFFFFFF
                if f_type in _BLOCKED_STATFS_MAGIC_TO_FS:
                    return _BLOCKED_STATFS_MAGIC_TO_FS[f_type]
        except OSError:
            pass

        try:
            real_probe = os.path.realpath(probe)
            best_mount = ""
            best_fs: str | None = None
            with open("/proc/mounts", encoding="utf-8") as mf:
                for line in mf:
                    parts = line.split()
                    if len(parts) < 3:
                        continue
                    mnt = parts[1].replace("\\040", " ")
                    fs_type = parts[2]
                    if (
                        real_probe == mnt
                        or mnt == "/"
                        or real_probe.startswith(mnt.rstrip("/") + "/")
                    ) and len(mnt) >= len(best_mount):
                        best_mount = mnt
                        best_fs = fs_type
            return best_fs
        except OSError:
            return None
    return None


def assert_local_durable_filesystem(
    path: str,
    fs_type_detector: Callable[[str], str | None] | None = None,
) -> None:
    """Falha fechado (`NOT_ESTABLISHED`) quando o caminho reside em filesystem de rede bloqueado (NFS/SMB/CIFS)."""
    detector = fs_type_detector if fs_type_detector is not None else _detect_filesystem_type
    fs_type = detector(path)
    if not isinstance(fs_type, str):
        return
    fs_norm = fs_type.strip().lower()
    if (
        fs_norm in BLOCKED_NETWORK_FILESYSTEM_TYPES
        or fs_norm.startswith(UNSUPPORTED_NETWORK_FS_TYPES)
        or any(fs_norm.startswith(prefix) for prefix in BLOCKED_NETWORK_FILESYSTEM_PREFIXES)
    ):
        if fs_norm.startswith("nfs"):
            raise IntegrityError(
                f"{NETWORK_FILESYSTEM_UNSUPPORTED_FAIL_CLOSED}: "
                f"{NFS_UNSUPPORTED_FAIL_CLOSED} "
                f"(NETWORK_FS_UNSUPPORTED_FAIL_CLOSED; {path}: fs_type={fs_type}; "
                f"status=NOT_ESTABLISHED)"
            )
        raise IntegrityError(
            f"{NETWORK_FILESYSTEM_UNSUPPORTED_FAIL_CLOSED} "
            f"(NETWORK_FS_UNSUPPORTED_FAIL_CLOSED; {path}: fs_type={fs_type}; "
            f"status=NOT_ESTABLISHED)"
        )


# Alias temporário de compatibilidade interna para chamadores legados.
assert_not_nfs_filesystem = assert_local_durable_filesystem


class KernelFileLock:
    """
    OS-kernel-managed file lock on a persistent `.lock` file.
    - Never unlinks `.lock`, eliminating the stat()->unlink() TOCTOU race.
    - Kernel automatically releases the lock if the holding OS process crashes.
    - Verifies no symlinks, rejects NFS and SMB/CIFS filesystems fail-closed,
      and checks (st_dev, st_ino) stability after locking.
    - Byte [0, 1) is reserved exclusively for kernel locking; diagnostic owner
      metadata is written at offset >= 16 only while holding the lock.
    """

    def __init__(
        self,
        lock_path: str,
        timeout_sec: float = 5.0,
        fs_type_detector: Callable[[str], str | None] | None = None,
    ):
        self.lock_path = lock_path
        self.timeout_sec = float(timeout_sec)
        if fs_type_detector is not None and not callable(fs_type_detector):
            raise IntegrityError("FS_TYPE_DETECTOR_MUST_BE_CALLABLE")
        self._fs_type_detector = fs_type_detector
        self._fd: int | None = None
        self._dev_ino: tuple[int, int] | None = None
        self.token: str | None = None

    def __enter__(self) -> "KernelFileLock":
        assert_safe_path_no_symlinks(os.path.abspath(self.lock_path), label="lock_path")
        parent = os.path.dirname(os.path.abspath(self.lock_path))
        os.makedirs(parent, exist_ok=True)
        assert_local_durable_filesystem(parent, fs_type_detector=self._fs_type_detector)
        deadline = time.monotonic() + max(0.0, self.timeout_sec)

        while True:
            fd = os.open(self.lock_path, os.O_CREAT | os.O_RDWR | _O_BIN, 0o600)
            if _os_try_lock(fd):
                try:
                    st_fd = os.fstat(fd)
                    st_path = os.lstat(self.lock_path)
                    if os.path.islink(self.lock_path) or (st_fd.st_dev, st_fd.st_ino) != (
                        st_path.st_dev,
                        st_path.st_ino,
                    ):
                        _os_unlock(fd)
                        os.close(fd)
                        if time.monotonic() >= deadline:
                            raise IntegrityError(f"LOCK_IDENTITY_RACE ({self.lock_path})")
                        time.sleep(0.005)
                        continue
                    self._fd = fd
                    self._dev_ino = (st_fd.st_dev, st_fd.st_ino)
                    self.token = uuid.uuid4().hex
                    meta = json.dumps(
                        {"pid": os.getpid(), "token": self.token}, allow_nan=False
                    ).encode("utf-8")
                    os.lseek(fd, 16, os.SEEK_SET)
                    write_all_fd(fd, meta.ljust(96, b" "))
                    return self
                except Exception as exc:
                    try:
                        _os_unlock(fd)
                    except OSError:
                        pass
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                    self._fd = None
                    raise IntegrityError(f"LOCK_ACQUIRE_FAILED ({self.lock_path})") from exc
            os.close(fd)
            if time.monotonic() >= deadline:
                raise IntegrityError(f"LOCK_BUSY ({self.lock_path})")
            time.sleep(0.005)

    def __exit__(self, exc_type, exc, tb) -> None:
        if self._fd is not None:
            fd = self._fd
            self._fd = None
            try:
                st_cur = os.lstat(self.lock_path)
                if (st_cur.st_dev, st_cur.st_ino) != self._dev_ino:
                    raise IntegrityError(f"LOCK_REPLACED_WHILE_HELD ({self.lock_path})")
            finally:
                try:
                    _os_unlock(fd)
                finally:
                    os.close(fd)


class MultiKernelFileLock:
    """
    Acquires multiple `KernelFileLock` instances in strict canonical
    lexicographical path order to prevent deadlocks across multi-path
    operations (e.g., source + quarantine + destination recovery), and
    releases them in reverse order.
    """

    def __init__(self, lock_paths: Iterable[str], timeout_sec: float = 5.0):
        by_canon: dict[str, str] = {}
        for p in lock_paths:
            ap = os.path.abspath(p)
            ck = os.path.normcase(ap) if os.name == "nt" else ap
            by_canon[ck] = ap
        self._ordered_paths = [by_canon[k] for k in sorted(by_canon.keys())]
        self.timeout_sec = float(timeout_sec)
        self._acquired: list = []

    def __enter__(self) -> "MultiKernelFileLock":
        self._acquired = []
        try:
            for lp in self._ordered_paths:
                lk = KernelFileLock(lp, self.timeout_sec)
                lk.__enter__()
                self._acquired.append(lk)
            return self
        except Exception:
            for lk in reversed(self._acquired):
                try:
                    lk.__exit__(None, None, None)
                except Exception:
                    pass
            self._acquired = []
            raise

    def __exit__(self, exc_type, exc, tb) -> None:
        first_err: BaseException | None = None
        while self._acquired:
            lk = self._acquired.pop()
            try:
                lk.__exit__(exc_type, exc, tb)
            except BaseException as err:
                if first_err is None:
                    first_err = err
        if first_err is not None and exc is None:
            raise first_err
