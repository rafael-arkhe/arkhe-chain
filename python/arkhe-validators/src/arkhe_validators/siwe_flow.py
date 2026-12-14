"""siwe_flow.py — SIWE (EIP-4361) com verificação real via eth_account.

BLOCO 509 v69 (vetado) — C7/C8:
  * Autenticação descentralizada REAL: assinatura personal_sign recuperada por
    eth_account, comparada ao endereço declarado. Nada de "recovery simulado".
  * Nonce emitido pelo servidor, uso único, TTL de 5 min.
  * Fora de escopo (rejeitado): Flask/flask_sock (flask_sock ausente no
    ambiente), gRPC, rede.

Uso em selftest: cria um keypair fresco, assina, verifica, e prova que o
módulo REJEITA assinatura alheia e reuso de nonce.
"""

import secrets
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urlparse

from eth_account import Account
from eth_account.messages import SignableMessage, encode_defunct
from eth_keys.exceptions import BadSignature
from eth_utils.exceptions import ValidationError

DOMAIN = "catedral.os"
CHAIN_ID = 8453
VERSION = 1
NONCE_TTL_S = 300


def _parse_iso_utc(value: str) -> datetime | None:
    """Faz parse de timestamp ISO-8601 com fuso horário e converte para UTC."""
    if not isinstance(value, str) or not value or value != value.strip():
        return None
    normalized = f"{value[:-1]}+00:00" if value.endswith("Z") else value
    try:
        parsed = datetime.fromisoformat(normalized)
    except (ValueError, TypeError):
        return None
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return None
    return parsed.astimezone(timezone.utc)


def _is_valid_uri(
    uri: str,
    expected_domain: str,
    expected_uri: str | None = None,
) -> bool:
    """Valida URI EIP-4361: esquema HTTP(S), sem userinfo e domínio esperado."""
    if not isinstance(uri, str) or not uri or uri != uri.strip():
        return False
    parsed = urlparse(uri)
    try:
        _ = parsed.port
    except ValueError:
        return False
    if parsed.username is not None or parsed.password is not None:
        return False
    if parsed.scheme not in ("http", "https"):
        return False
    if not parsed.hostname:
        return False

    expected_domain_lower = expected_domain.lower()
    if ":" in expected_domain:
        if parsed.netloc.lower() != expected_domain_lower:
            return False
    elif parsed.hostname.lower() != expected_domain_lower:
        return False

    if expected_uri is not None:
        if (
            not isinstance(expected_uri, str)
            or not expected_uri
            or expected_uri != expected_uri.strip()
        ):
            return False
        parsed_expected = urlparse(expected_uri)
        try:
            _ = parsed_expected.port
        except ValueError:
            return False
        if (
            parsed_expected.username is not None
            or parsed_expected.password is not None
            or parsed_expected.scheme not in ("http", "https")
            or not parsed_expected.hostname
        ):
            return False
        return uri == expected_uri

    return parsed.scheme == "https"


@dataclass
class SiweMessage:
    """Mensagem no formato EIP-4361 (SIWE)."""

    address: str
    uri: str
    nonce: str
    issued_at: str | None = None
    domain: str = DOMAIN
    version: int = VERSION
    chain_id: int = CHAIN_ID
    statement: str | None = None
    expiration_time: str | None = None
    not_before: str | None = None
    request_id: str | None = None
    resources: list[str] = field(default_factory=list)

    def to_message(self) -> str:
        lines = [
            f"{self.domain} wants you to sign in with your Ethereum account:",
            self.address,
            "",
        ]
        if self.statement:
            lines += [self.statement, ""]
        lines += [
            f"URI: {self.uri}",
            f"Version: {self.version}",
            f"Chain ID: {self.chain_id}",
            f"Nonce: {self.nonce}",
            f"Issued At: {self.issued_at or ''}",
        ]
        if self.expiration_time:
            lines.append(f"Expiration Time: {self.expiration_time}")
        if self.not_before:
            lines.append(f"Not Before: {self.not_before}")
        if self.request_id:
            lines.append(f"Request ID: {self.request_id}")
        if self.resources:
            lines += ["Resources:"] + [f"- {r}" for r in self.resources]
        return "\n".join(lines)

    def message_hash(self) -> SignableMessage:
        return encode_defunct(text=self.to_message())


class SiweSessionStore:
    """Emitte nonces (uso único, TTL) e valida sessões."""

    def __init__(self) -> None:
        self._nonces: dict[str, float] = {}
        self.sessions: dict[str, dict] = {}

    def issue_nonce(self) -> str:
        nonce = secrets.token_urlsafe(12)[:16]
        self._nonces[nonce] = time.time()
        return nonce

    def consume_nonce(self, nonce: str) -> bool:
        issued = self._nonces.pop(nonce, None)
        if issued is None:
            return False
        return (time.time() - issued) < NONCE_TTL_S

    def _has_valid_nonce(self, nonce: str) -> bool:
        issued = self._nonces.get(nonce)
        if issued is None:
            return False
        if (time.time() - issued) >= NONCE_TTL_S:
            self._nonces.pop(nonce, None)
            return False
        return True

    def verify(
        self,
        message: SiweMessage,
        signature: str,
        expected_domain: str = DOMAIN,
        expected_uri: str | None = None,
        expected_chain_id: int = CHAIN_ID,
        expected_version: int = VERSION,
    ) -> bool:
        if message.domain != expected_domain:
            return False
        if (
            not isinstance(message.version, int)
            or isinstance(message.version, bool)
            or message.version != expected_version
        ):
            return False
        if (
            not isinstance(message.chain_id, int)
            or isinstance(message.chain_id, bool)
            or message.chain_id != expected_chain_id
        ):
            return False
        if not _is_valid_uri(message.uri, expected_domain, expected_uri):
            return False

        now = datetime.now(timezone.utc)
        if message.expiration_time is not None:
            exp = _parse_iso_utc(message.expiration_time)
            if exp is None or exp <= now:
                return False
        if message.not_before is not None:
            nbf = _parse_iso_utc(message.not_before)
            if nbf is None or nbf > now:
                return False

        if not isinstance(message.address, str) or not message.address:
            return False
        if not self._has_valid_nonce(message.nonce):
            return False

        try:
            recovered = Account.recover_message(message.message_hash(), signature=signature)
        except (BadSignature, ValidationError, ValueError, TypeError, IndexError):
            return False

        if recovered.lower() != message.address.lower():
            return False

        return self.consume_nonce(message.nonce)

    def create_session(self, address: str, ttl: int = 3600) -> str | None:
        session_id = secrets.token_hex(16)
        self.sessions[session_id] = {
            "address": address,
            "created_at": time.time(),
            "expires_at": time.time() + ttl,
        }
        return session_id

    def session_address(self, session_id: str) -> str | None:
        session = self.sessions.get(session_id)
        if session and time.time() < session["expires_at"]:
            return session["address"]
        self.sessions.pop(session_id, None)
        return None

    def authenticate(
        self,
        message: SiweMessage,
        signature: str,
        expected_domain: str = DOMAIN,
        expected_uri: str | None = None,
        expected_chain_id: int = CHAIN_ID,
        expected_version: int = VERSION,
    ) -> str | None:
        if not self.verify(
            message,
            signature,
            expected_domain=expected_domain,
            expected_uri=expected_uri,
            expected_chain_id=expected_chain_id,
            expected_version=expected_version,
        ):
            return None
        return self.create_session(message.address)


def now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S.000Z", time.gmtime())


def selftest() -> None:
    print("=== SIWE SELFTEST (EIP-4361 + eth_account, real) ===")

    store = SiweSessionStore()
    alice = Account.create()
    mallory = Account.create()

    nonce = store.issue_nonce()
    msg = SiweMessage(
        address=alice.address,
        uri="https://catedral.os/",
        nonce=nonce,
        issued_at=now_iso(),
        statement="Sign in to Catedral OS",
        expiration_time="2099-01-01T00:00:00Z",
        not_before="2000-01-01T00:00:00Z",
    )
    signed = alice.sign_message(msg.message_hash())
    sig_hex = signed.signature.hex()

    recovered = Account.recover_message(msg.message_hash(), signature=sig_hex)
    print(f"[SIW] recovered={recovered[:10]}... expected={alice.address[:10]}...")
    assert recovered.lower() == alice.address.lower()

    session = store.authenticate(msg, sig_hex)
    assert session is not None
    assert store.session_address(session) == alice.address
    print("[SIW] alice authenticated, session issued")

    same = SiweMessage(
        address=alice.address,
        uri="https://catedral.os/",
        nonce=nonce,
        issued_at=now_iso(),
        statement="Sign in to Catedral OS",
    )
    assert store.authenticate(same, alice.sign_message(same.message_hash()).signature.hex()) is None
    assert store.consume_nonce(nonce) is False
    print("[SIW] nonce single-use enforced (replay rejected)")

    nonce2 = store.issue_nonce()
    forged = SiweMessage(
        address=alice.address,
        uri="https://catedral.os/",
        nonce=nonce2,
        issued_at=now_iso(),
    )
    signed_m = mallory.sign_message(forged.message_hash())
    assert store.authenticate(forged, signed_m.signature.hex()) is None
    assert store.authenticate(forged, "not-valid-hex") is None
    assert store.authenticate(forged, "0x1234") is None
    assert store.authenticate(forged, "") is None
    print("[SIW] forged and malformed signatures rejected without burning nonce")

    valid_after_forged = store.authenticate(
        forged, alice.sign_message(forged.message_hash()).signature.hex()
    )
    assert valid_after_forged is not None
    assert store.session_address(valid_after_forged) == alice.address
    print("[SIW] valid nonce preserved after invalid signatures and consumed on valid auth")

    nonce3 = store.issue_nonce()
    phish = SiweMessage(
        address=alice.address,
        uri="https://evil.example/",
        nonce=nonce3,
        issued_at=now_iso(),
        domain="evil.example",
    )
    signed_a = alice.sign_message(phish.message_hash())
    assert store.authenticate(phish, signed_a.signature.hex()) is None
    print("[SIW] phishing domain rejected (origin binding enforced)")

    exp_msg = SiweMessage(
        address=alice.address,
        uri="https://catedral.os/",
        nonce=store.issue_nonce(),
        issued_at="2000-01-01T00:00:00Z",
        domain=DOMAIN,
        chain_id=CHAIN_ID,
        expiration_time="2000-01-01T00:00:00Z",
    )
    assert (
        store.authenticate(exp_msg, alice.sign_message(exp_msg.message_hash()).signature.hex())
        is None
    )
    print("[SIW] expired message rejected")

    nbf_msg = SiweMessage(
        address=alice.address,
        uri="https://catedral.os/",
        nonce=store.issue_nonce(),
        issued_at=now_iso(),
        domain=DOMAIN,
        chain_id=CHAIN_ID,
        not_before="2099-01-01T00:00:00Z",
    )
    assert (
        store.authenticate(nbf_msg, alice.sign_message(nbf_msg.message_hash()).signature.hex())
        is None
    )
    print("[SIW] future not_before message rejected")

    for bad_ts in ("not-a-timestamp", "", "2099-01-01T00:00:00"):
        bad_exp = SiweMessage(
            address=alice.address,
            uri="https://catedral.os/",
            nonce=store.issue_nonce(),
            issued_at=now_iso(),
            expiration_time=bad_ts,
        )
        assert (
            store.authenticate(bad_exp, alice.sign_message(bad_exp.message_hash()).signature.hex())
            is None
        )
        bad_nbf = SiweMessage(
            address=alice.address,
            uri="https://catedral.os/",
            nonce=store.issue_nonce(),
            issued_at=now_iso(),
            not_before=bad_ts,
        )
        assert (
            store.authenticate(bad_nbf, alice.sign_message(bad_nbf.message_hash()).signature.hex())
            is None
        )
    print("[SIW] malformed, empty, and naive timestamps rejected")

    for bad_uri in (
        "https://untrusted.example/",
        "http://catedral.os/",
        "https://user:pass@catedral.os/",
        "https://user@catedral.os/",
        "javascript:alert(1)",
        "ftp://catedral.os/",
    ):
        uri_msg = SiweMessage(
            address=alice.address,
            uri=bad_uri,
            nonce=store.issue_nonce(),
            issued_at=now_iso(),
            domain=DOMAIN,
            chain_id=CHAIN_ID,
        )
        assert (
            store.authenticate(uri_msg, alice.sign_message(uri_msg.message_hash()).signature.hex())
            is None
        )
    print("[SIW] untrusted, non-HTTPS, userinfo, and non-HTTP(S) URIs rejected")

    custom_uri_msg = SiweMessage(
        address=alice.address,
        uri="http://catedral.os/login",
        nonce=store.issue_nonce(),
        issued_at=now_iso(),
        domain=DOMAIN,
        chain_id=CHAIN_ID,
    )
    custom_sig = alice.sign_message(custom_uri_msg.message_hash()).signature.hex()
    assert (
        store.authenticate(custom_uri_msg, custom_sig, expected_uri="https://catedral.os/login")
        is None
    )
    assert (
        store.authenticate(custom_uri_msg, custom_sig, expected_uri="http://catedral.os/login")
        is not None
    )
    print("[SIW] explicit expected_uri binding enforced")

    wrong_chain = SiweMessage(
        address=alice.address,
        uri="https://catedral.os/",
        nonce=store.issue_nonce(),
        issued_at=now_iso(),
        domain=DOMAIN,
        chain_id=999999,
    )
    assert (
        store.authenticate(
            wrong_chain, alice.sign_message(wrong_chain.message_hash()).signature.hex()
        )
        is None
    )
    wrong_version = SiweMessage(
        address=alice.address,
        uri="https://catedral.os/",
        nonce=store.issue_nonce(),
        issued_at=now_iso(),
        domain=DOMAIN,
        version=2,
    )
    assert (
        store.authenticate(
            wrong_version, alice.sign_message(wrong_version.message_hash()).signature.hex()
        )
        is None
    )
    print("[SIW] wrong chain_id and version rejected")

    assert store.session_address("bogus") is None
    print("=== SIWE SELFTEST PASSED ===")


if __name__ == "__main__":
    selftest()
