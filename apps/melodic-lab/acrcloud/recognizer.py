#!/usr/bin/env python3
"""
ACRCloud Python SDK Recognizer implementation.
Reference: https://github.com/acrcloud/acrcloud_sdk_python
"""

import base64
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

try:
    import requests
except ImportError:
    requests = None

log = logging.getLogger("acrcloud")

MAX_ACRCLOUD_RESPONSE_BYTES = 2 * 1024 * 1024


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Bloqueia qualquer redirecionamento HTTP 3xx para impedir SSRF e vazamento de Authorization."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(
            req.full_url,
            code,
            f"HTTP redirect {code} blocked by anti-SSRF policy",
            headers,
            fp,
        )


def _validate_acrcloud_host(host: str) -> str:
    """Valida e normaliza o host do ACRCloud com política anti-SSRF fail-closed."""
    if not isinstance(host, str):
        raise ValueError("Host ACRCloud inválido: esperado texto")

    raw = host.strip()
    if not raw or any(ch.isspace() or ord(ch) < 0x20 for ch in raw):
        raise ValueError("Host ACRCloud inválido: vazio ou contém caracteres de controle")

    candidate = raw if "://" in raw else f"https://{raw}"
    parsed = urllib.parse.urlsplit(candidate)

    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("Host ACRCloud inválido: credenciais embutidas (user:pass@) bloqueadas")

    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ValueError("Host ACRCloud inválido: path, query ou fragmento não permitidos")

    hostname = (parsed.hostname or "").strip().lower()
    if not hostname or "%" in hostname:
        raise ValueError("Host ACRCloud inválido: hostname ausente ou com zone-id")

    # Valida porta quando presente
    _ = parsed.port

    is_loopback = hostname == "localhost"
    if not is_loopback:
        try:
            ip = ipaddress.ip_address(hostname)
        except ValueError:
            if ".." in hostname or hostname.endswith(".local") or hostname.endswith(".internal"):
                raise ValueError(f"Host ACRCloud bloqueado por política anti-SSRF: {hostname}")
        else:
            mapped = getattr(ip, "ipv4_mapped", None)
            effective_ip = mapped if mapped is not None else ip
            is_loopback = effective_ip.is_loopback
            if not is_loopback and (
                effective_ip.is_link_local
                or effective_ip.is_private
                or effective_ip.is_unspecified
                or effective_ip.is_multicast
                or effective_ip.is_reserved
            ):
                raise ValueError(f"Endereço IP bloqueado por política anti-SSRF: {effective_ip}")

    scheme = parsed.scheme.lower()
    if scheme == "https":
        pass
    elif scheme == "http" and is_loopback:
        pass
    else:
        raise ValueError(
            f"Esquema '{scheme}' bloqueado para host ACRCloud (HTTPS obrigatório fora de loopback)"
        )

    return f"{scheme}://{parsed.netloc}"


def _read_limited_response(resp, max_bytes: int = MAX_ACRCLOUD_RESPONSE_BYTES) -> str:
    """Lê resposta HTTP com teto estrito de bytes para evitar exaustão de memória."""
    data = resp.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"Resposta ACRCloud excedeu o limite de {max_bytes} bytes")
    return data.decode("utf-8", errors="replace")


def _build_egress_opener() -> urllib.request.OpenerDirector:
    """Constrói opener urllib sem redirecionamentos e sem herdar proxy de ambiente."""
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectHandler())


def _send_acrcloud_request(req: urllib.request.Request, timeout: int | float) -> str:
    """Executa requisição HTTP sem redirecionamentos e com leitura limitada de resposta."""
    opener = _build_egress_opener()
    try:
        with opener.open(req, timeout=timeout) as resp:
            return _read_limited_response(resp, MAX_ACRCLOUD_RESPONSE_BYTES)
    except urllib.error.HTTPError as e:
        if 300 <= e.code < 400:
            return json.dumps(
                {
                    "status": {
                        "code": e.code,
                        "msg": f"HTTP redirect {e.code} blocked",
                        "version": "1.0",
                    }
                }
            )
        try:
            err_body = _read_limited_response(e, MAX_ACRCLOUD_RESPONSE_BYTES)
        except Exception as read_err:
            return json.dumps(
                {"status": {"code": 3000, "msg": f"Http Error: {read_err}", "version": "1.0"}}
            )
        return err_body or json.dumps({"status": {"code": e.code, "msg": str(e), "version": "1.0"}})
    except Exception as e:
        return json.dumps({"status": {"code": 3000, "msg": f"Http Error: {e}", "version": "1.0"}})


class ACRCloudRecognizeType:
    ACR_OPT_REC_AUDIO = 0
    ACR_OPT_REC_HUMMING = 1
    ACR_OPT_REC_BOTH = 2


class ACRCloudRecognizer:
    """
    Official Python SDK client for ACRCloud audio recognition service.
    Supports classic HMAC signing and modern OpenAPI JWT Bearer tokens.
    Conforms to https://github.com/acrcloud/acrcloud_sdk_python API.
    """

    def __init__(self, config: dict):
        self.host = config.get("host", "api.acrcloud.com")
        self.access_key = config.get("access_key", "")
        self.access_secret = config.get("access_secret", "")
        self.token = config.get("token", "")
        self.timeout = config.get("timeout", 15)
        self.recognize_type = config.get("recognize_type", ACRCloudRecognizeType.ACR_OPT_REC_AUDIO)

    def _generate_hmac_signature(
        self, http_method: str, http_uri: str, data_type: str, timestamp: str
    ) -> str:
        signature_version = "1"
        string_to_sign = (
            f"{http_method}\n"
            f"{http_uri}\n"
            f"{self.access_key}\n"
            f"{data_type}\n"
            f"{signature_version}\n"
            f"{timestamp}"
        )
        sign = base64.b64encode(
            hmac.new(
                self.access_secret.encode("ascii"),
                string_to_sign.encode("ascii"),
                digestmod=hashlib.sha1,
            ).digest()
        ).decode("ascii")
        return sign

    def recognize_by_file(
        self,
        file_path: str | Path,
        start_seconds: int = 0,
        rec_length: int = 15,
    ) -> str:
        """
        Recognize audio by local file path.
        Returns a JSON-encoded string matching ACRCloud response format.
        """
        path = Path(file_path)
        if not path.exists():
            return json.dumps(
                {
                    "status": {
                        "code": 2005,
                        "msg": f"File does not exist: {file_path}",
                        "version": "1.0",
                    },
                }
            )

        file_size = os.path.getsize(path)
        with open(path, "rb") as f:
            sample_bytes = min(1_000_000, file_size)
            sample = f.read(sample_bytes)

        return self.recognize_by_filebuffer(
            sample, start_seconds=start_seconds, rec_length=rec_length
        )

    def recognize_by_filebuffer(
        self,
        file_buffer: bytes,
        start_seconds: int = 0,
        rec_length: int = 15,
    ) -> str:
        """
        Recognize audio by raw bytes buffer.
        """
        http_method = "POST"
        http_uri = "/v1/identify"
        try:
            base_url = _validate_acrcloud_host(self.host)
        except ValueError as e:
            return json.dumps(
                {"status": {"code": 3000, "msg": f"Invalid ACRCloud host: {e}", "version": "1.0"}}
            )
        req_url = f"{base_url}{http_uri}"

        # 1. OpenAPI JWT Bearer token authentication
        if self.token and not self.access_key:
            boundary = f"----ACRCloudBoundary{int(time.time())}"
            body = (
                (
                    f"--{boundary}\r\n"
                    f'Content-Disposition: form-data; name="sample"; filename="sample.wav"\r\n'
                    f"Content-Type: audio/wav\r\n\r\n"
                ).encode()
                + file_buffer
                + f"\r\n--{boundary}--\r\n".encode()
            )

            req = urllib.request.Request(
                req_url,
                data=body,
                headers={
                    "Authorization": f"Bearer {self.token}",
                    "Content-Type": f"multipart/form-data; boundary={boundary}",
                },
                method=http_method,
            )
            return _send_acrcloud_request(req, timeout=self.timeout)

        # 2. Classic HMAC-SHA1 identification
        if not self.access_key or not self.access_secret:
            return json.dumps(
                {
                    "status": {
                        "code": 2004,
                        "msg": "Missing access_key or access_secret or token",
                        "version": "1.0",
                    },
                }
            )

        timestamp = str(int(time.time()))
        sign = self._generate_hmac_signature(http_method, http_uri, "audio", timestamp)

        boundary = f"----ACRCloudBoundary{int(time.time())}"
        fields = {
            "access_key": self.access_key,
            "sample_bytes": str(len(file_buffer)),
            "timestamp": timestamp,
            "signature": sign,
            "data_type": "audio",
            "signature_version": "1",
        }

        body_parts = []
        for k, v in fields.items():
            body_parts.append(
                f'--{boundary}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode()
            )
        body_parts.append(
            f'--{boundary}\r\nContent-Disposition: form-data; name="sample"; filename="sample.wav"\r\nContent-Type: audio/wav\r\n\r\n'.encode()
            + file_buffer
            + f"\r\n--{boundary}--\r\n".encode()
        )
        full_body = b"".join(body_parts)

        req = urllib.request.Request(
            req_url,
            data=full_body,
            headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
            method=http_method,
        )
        return _send_acrcloud_request(req, timeout=self.timeout)
