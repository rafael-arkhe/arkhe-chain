#!/usr/bin/env python3
"""
arkhe_melodic_pipeline.py — Pipeline de autoria e similaridade melódica.
Caso: Ben Jor × Rod Stewart.

Versão 11 · 10 out 2026
"""

import argparse
import base64
import hashlib
import hmac
import importlib.util
import ipaddress
import json
import logging
import math
import os
import random
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
import unicodedata
import urllib.parse
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import Any

try:
    import requests

    RequestException = requests.exceptions.RequestException
except ImportError:
    requests = None

    class RequestException(Exception):
        response = None


try:
    import acoustid
except ImportError:
    acoustid = None

try:
    import musicbrainzngs

    musicbrainzngs.set_useragent("ArkhePipeline", "1.0", "https://arkhe.dev")
except ImportError:
    musicbrainzngs = None

try:
    from acrcloud.recognizer import (
        MAX_ACRCLOUD_RESPONSE_BYTES,
        ACRCloudRecognizer,
        _validate_acrcloud_host,
    )
except ImportError:
    ACRCloudRecognizer = None
    MAX_ACRCLOUD_RESPONSE_BYTES = 2 * 1024 * 1024

    def _validate_acrcloud_host(host: str) -> str:
        import ipaddress
        import urllib.parse

        if not isinstance(host, str):
            raise ValueError("Host ACRCloud inválido: esperado texto")
        raw = host.strip()
        if not raw or any(ch.isspace() or ord(ch) < 0x20 for ch in raw):
            raise ValueError("Host ACRCloud inválido: vazio ou contém caracteres de controle")
        candidate = raw if "://" in raw else f"https://{raw}"
        parsed = urllib.parse.urlsplit(candidate)
        if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
            raise ValueError("Host ACRCloud inválido: credenciais embutidas bloqueadas")
        if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
            raise ValueError("Host ACRCloud inválido: path, query ou fragmento não permitidos")
        hostname = (parsed.hostname or "").strip().lower()
        if not hostname or "%" in hostname:
            raise ValueError("Host ACRCloud inválido: hostname ausente")
        _ = parsed.port
        is_loopback = hostname == "localhost"
        if not is_loopback:
            try:
                ip = ipaddress.ip_address(hostname)
            except ValueError:
                if (
                    ".." in hostname
                    or hostname.endswith(".local")
                    or hostname.endswith(".internal")
                ):
                    raise ValueError(f"Host ACRCloud bloqueado: {hostname}")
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
                    raise ValueError(f"IP bloqueado por política anti-SSRF: {effective_ip}")
        scheme = parsed.scheme.lower()
        if scheme != "https" and not (scheme == "http" and is_loopback):
            raise ValueError(f"Esquema '{scheme}' bloqueado para host ACRCloud")
        return f"{scheme}://{parsed.netloc}"


try:
    from clapback_embed import PIPELINE_VERSION as CLAP_PIPELINE_VERSION
    from clapback_embed import embed_file as clap_embed_file
except ImportError:
    clap_embed_file = None
    CLAP_PIPELINE_VERSION = "unavailable"

try:
    from music21 import chord as m21_chord
    from music21 import converter as m21_converter
    from music21 import note as m21_note
except ImportError:
    m21_converter = None
    m21_chord = None

CONFIG = {
    "acoustid_api_key": os.getenv("ACOUSTID_API_KEY", ""),
    "acrcloud_host": os.getenv("ACRCLOUD_HOST", "api.acrcloud.com"),
    "acrcloud_access_key": os.getenv("ACRCLOUD_ACCESS_KEY", ""),
    "acrcloud_access_secret": os.getenv("ACRCLOUD_ACCESS_SECRET", ""),
    "acrcloud_token": os.getenv("ACRCLOUD_TOKEN", ""),
    "deezer_base": "https://api.deezer.com",
    "cache_db": os.getenv("ARKHE_CACHE_DB", "arkhe_cache.sqlite"),
    "cache_ttl_seconds": 2_592_000,
    "min_acoustid_score": 0.9,
    "min_similarity_score": 0.5,
    "http_timeout": 15,
    "retry_max_attempts": 5,
    "retry_backoff_base": 1.5,
    "demucs_timeout": 600,
    "basic_pitch_timeout": 300,
    "calibration_fraction": 0.5,
}

# Incrementar quando extract_skyline/smith_waterman mudarem: invalida o cache "sw:".
MELODIC_ALGO_VERSION = "2"

ISRC_PATTERN = re.compile(r"^[A-Z]{2}[A-Z0-9]{3}\d{7}$")
MAX_DEEZER_RESPONSE_BYTES = 1 * 1024 * 1024
ALLOWED_DEEZER_HOSTS = frozenset({"api.deezer.com"})


def _validate_deezer_base(base_url: str) -> str:
    """Valida e normaliza a URL base do Deezer com política anti-SSRF fail-closed."""
    if not isinstance(base_url, str):
        raise ValueError("URL base do Deezer inválida: esperado texto")

    raw = base_url.strip()
    if not raw or any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
        raise ValueError("URL base do Deezer inválida: vazia ou contém caracteres de controle")
    if "://" not in raw:
        raise ValueError("URL base do Deezer inválida: esquema explícito obrigatório")

    parsed = urllib.parse.urlsplit(raw)
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("URL base do Deezer inválida: credenciais embutidas bloqueadas")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ValueError("URL base do Deezer inválida: path, query ou fragmento não permitidos")

    hostname = (parsed.hostname or "").strip().lower()
    if not hostname or "%" in hostname:
        raise ValueError("URL base do Deezer inválida: hostname ausente ou com zone-id")

    _ = parsed.port

    is_loopback = hostname == "localhost"
    if not is_loopback:
        try:
            ip = ipaddress.ip_address(hostname)
        except ValueError:
            if ".." in hostname or hostname.endswith(".local") or hostname.endswith(".internal"):
                raise ValueError(f"Host Deezer bloqueado por política anti-SSRF: {hostname}")
        else:
            mapped = getattr(ip, "ipv4_mapped", None)
            effective_ip = mapped if mapped is not None else ip
            is_loopback = effective_ip.is_loopback
            if not is_loopback:
                raise ValueError(f"IP bloqueado por política anti-SSRF: {effective_ip}")

    scheme = parsed.scheme.lower()
    if is_loopback:
        if scheme not in ("http", "https"):
            raise ValueError(f"Esquema '{scheme}' bloqueado para URL base do Deezer")
    else:
        if scheme != "https" or hostname not in ALLOWED_DEEZER_HOSTS:
            raise ValueError(
                f"URL base do Deezer fora da allowlist anti-SSRF: {scheme}://{hostname}"
            )

    return f"{scheme}://{parsed.netloc}"


def _validate_isrc(isrc: str) -> str:
    """Normaliza (uppercase/strip de hífens) e valida ISRC contra ISO 3901 estrito."""
    if not isinstance(isrc, str):
        raise ValueError("ISRC inválido: esperado texto")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in isrc):
        raise ValueError("ISRC inválido: contém caracteres de controle")
    raw = isrc.strip()
    if not raw or any(ch.isspace() for ch in raw):
        raise ValueError("ISRC inválido: vazio ou contém espaços internos")
    if any(ch in raw for ch in ("/", "\\", "?", "#", "%", "@")):
        raise ValueError("ISRC inválido: caracteres reservados de URL bloqueados")
    normalized = raw.replace("-", "").upper()
    if not ISRC_PATTERN.fullmatch(normalized):
        raise ValueError(f"ISRC fora do padrão ISO 3901: {isrc!r}")
    return normalized


_normalize_and_validate_isrc = _validate_isrc


ALLOWED_CALIBRATION_PAIR_KEYS = frozenset(
    {"label", "midi_a", "midi_b", "audio_a", "audio_b", "name_a", "name_b"}
)
REQUIRED_CALIBRATION_LABELS = frozenset({"positive", "negative"})

log = logging.getLogger("arkhe")


def _normalize_utf8_nfc_str(value: str) -> str:
    """Valida UTF-8 estrito (rejeita surrogates isolados) e normaliza em Unicode NFC."""
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError(f"String inválida para UTF-8 estrito: {exc}") from exc
    return unicodedata.normalize("NFC", value)


def normalize_nfc_structure(obj: Any) -> Any:
    """Normaliza recursivamente estruturas JSON segundo o contrato UTF-8 -> NFC -> JCS.

    Contrato normativo (F0.1/F0.2):
    - Validação UTF-8 estrita e normalização Unicode NFC em chaves e strings;
    - Rejeição fail-closed de colisão de chaves após normalização NFC;
    - Rejeição fail-closed de floats não finitos (NaN, +Inf, -Inf).
    """
    if obj is None or isinstance(obj, bool):
        return obj
    if isinstance(obj, int):
        return obj
    if isinstance(obj, float):
        if not math.isfinite(obj):
            raise ValueError(
                f"Valor numérico não finito proibido em serialização canônica: {obj!r}"
            )
        return 0.0 if obj == 0.0 else obj
    if isinstance(obj, str):
        return _normalize_utf8_nfc_str(obj)
    if isinstance(obj, (list, tuple)):
        return [normalize_nfc_structure(item) for item in obj]
    if isinstance(obj, dict):
        normalized: dict[str, Any] = {}
        for raw_key, raw_val in obj.items():
            if not isinstance(raw_key, str):
                raise ValueError(
                    f"Chave JSON deve ser string UTF-8, recebido: {type(raw_key).__name__}"
                )
            norm_key = _normalize_utf8_nfc_str(raw_key)
            if norm_key in normalized:
                raise ValueError(f"Colisão de chave após normalização NFC: {norm_key!r}")
            normalized[norm_key] = normalize_nfc_structure(raw_val)
        return normalized
    raise TypeError(f"Tipo não suportado em serialização canônica JSON: {type(obj).__name__}")


def _reject_non_finite_json_constant(token: str) -> Any:
    """Rejeita constantes JSON não finitas (NaN, Infinity, -Infinity) sob F0.1."""
    raise ValueError(f"Constante JSON não finita proibida sob F0.1: {token!r}")


def _strict_json_object_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Rejeita chaves duplicadas e colisões pós-NFC ao decodificar objetos JSON (F0.1)."""
    result: dict[str, Any] = {}
    for raw_key, raw_val in pairs:
        norm_key = _normalize_utf8_nfc_str(raw_key)
        if norm_key in result:
            raise ValueError(
                f"Chave JSON duplicada ou colisão pós-NFC proibida sob F0.1: {norm_key!r}"
            )
        result[norm_key] = raw_val
    return result


def is_strict_int(v: Any) -> bool:
    """Valida inteiro estrito sob contrato F0.1/F0.2, rejeitando ``bool``.

    Em Python ``bool`` é subclasse de ``int`` (``isinstance(True, int) is True``);
    campos inteiros de governança e MMR (``leaf_index``, ``leaf_count``,
    ``peak_index``, ``peaks[].height``) devem rejeitar booleanos em modo fail-closed.
    """
    return isinstance(v, int) and not isinstance(v, bool)


def is_strict_finite_number(v: Any) -> bool:
    """Valida número finito estrito sob contrato F0.1/F0.2, rejeitando ``bool`` e não finitos.

    Aceita apenas ``int`` ou ``float`` (excluindo ``bool``) com ``math.isfinite(v)`` verdadeiro,
    bloqueando ``NaN``, ``+Infinity`` e ``-Infinity`` em escores e parâmetros numéricos.
    """
    return not isinstance(v, bool) and isinstance(v, (int, float)) and math.isfinite(v)


def loads_strict_json(raw: str) -> Any:
    """Decodifica JSON em modo fail-closed sob contrato F0.1/F0.2 (UTF-8 -> NFC -> JCS).

    Contrato normativo (F0.1/F0.2):
    - rejeita entrada que não seja string UTF-8 estrita (incluindo surrogates isolados);
    - rejeita constantes não finitas (NaN, Infinity, -Infinity) e overflow para infinito;
    - rejeita chaves duplicadas e colisões de chaves após normalização Unicode NFC;
    - normaliza recursivamente chaves e strings para Unicode NFC.
    """
    if not isinstance(raw, str):
        raise ValueError(f"Entrada JSON deve ser string UTF-8, recebido: {type(raw).__name__}")
    try:
        raw.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError(f"Entrada JSON inválida para UTF-8 estrito: {exc}") from exc
    parsed = json.loads(
        raw,
        parse_constant=_reject_non_finite_json_constant,
        object_pairs_hook=_strict_json_object_pairs_hook,
    )
    return normalize_nfc_structure(parsed)


_loads_strict_json = loads_strict_json


def _dumps_strict_json(
    obj: Any,
    *,
    indent: int | None = None,
    sort_keys: bool = True,
    separators: tuple[str, str] | None = (",", ":"),
) -> str:
    """Serializa JSON em modo fail-closed sob disciplina F0.1 (UTF-8 -> NFC -> JCS, allow_nan=False)."""
    normalized = normalize_nfc_structure(obj)
    dump_kwargs: dict[str, Any] = {
        "sort_keys": sort_keys,
        "ensure_ascii": False,
        "allow_nan": False,
    }
    if indent is not None:
        dump_kwargs["indent"] = indent
    elif separators is not None:
        dump_kwargs["separators"] = separators
    return json.dumps(normalized, **dump_kwargs)


def canonical(obj: Any) -> str:
    """Serialização canônica (UTF-8 -> NFC -> JCS / RFC 8785, allow_nan=False).

    Rejeita valores não finitos (NaN/Infinity), strings UTF-8 inválidas e
    colisões de chaves após normalização Unicode NFC.
    """
    return _dumps_strict_json(obj, sort_keys=True, separators=(",", ":"))


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


class ContentCache:
    """Cache endereçado por hash de conteúdo."""

    SCHEMA = """
    CREATE TABLE IF NOT EXISTS cache (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL,
        created_at TEXT NOT NULL
    );
    """

    def __init__(self, db_path: str, ttl_seconds: int | float | None = None):
        resolved_ttl = CONFIG["cache_ttl_seconds"] if ttl_seconds is None else ttl_seconds
        if (
            isinstance(resolved_ttl, bool)
            or not isinstance(resolved_ttl, (int, float))
            or not math.isfinite(resolved_ttl)
            or resolved_ttl < 0
        ):
            raise ValueError("ttl_seconds deve ser um número finito e não negativo")
        self.db_path = db_path
        self.ttl_seconds = float(resolved_ttl)
        self.conn = sqlite3.connect(db_path)
        self.conn.execute(self.SCHEMA)
        self.conn.commit()

    @staticmethod
    def _normalize_now(now_utc: datetime | None) -> datetime:
        if now_utc is None:
            return datetime.now(UTC)
        if now_utc.tzinfo is None:
            return now_utc.replace(tzinfo=UTC)
        return now_utc.astimezone(UTC)

    @staticmethod
    def _parse_created_at(created_at: str) -> datetime | None:
        if not isinstance(created_at, str) or not created_at.strip():
            return None
        try:
            dt = datetime.fromisoformat(created_at)
        except ValueError:
            return None
        if dt.tzinfo is None:
            return dt.replace(tzinfo=UTC)
        return dt.astimezone(UTC)

    def _is_expired(self, created_at: str, now_utc: datetime) -> bool:
        created_dt = self._parse_created_at(created_at)
        if created_dt is None:
            return True
        return (now_utc - created_dt).total_seconds() > self.ttl_seconds

    def get(self, key: str, now_utc: datetime | None = None) -> dict | None:
        row = self.conn.execute(
            "SELECT value, created_at FROM cache WHERE key = ?",
            (key,),
        ).fetchone()
        if row is None:
            return None
        now = self._normalize_now(now_utc)
        if self._is_expired(row[1], now):
            self.conn.execute("DELETE FROM cache WHERE key = ?", (key,))
            self.conn.commit()
            return None
        parsed = _loads_strict_json(row[0])
        if not isinstance(parsed, dict):
            raise ValueError("Entrada em ContentCache inválida: esperado objeto JSON (dict)")
        return parsed

    def purge_expired(self, now_utc: datetime | None = None) -> int:
        """Remove entradas expiradas do cache SQLite e retorna a quantidade removida."""
        now = self._normalize_now(now_utc)
        rows = self.conn.execute("SELECT key, created_at FROM cache").fetchall()
        expired_keys = [key for key, created_at in rows if self._is_expired(created_at, now)]
        if expired_keys:
            self.conn.executemany(
                "DELETE FROM cache WHERE key = ?",
                [(key,) for key in expired_keys],
            )
            self.conn.commit()
        return len(expired_keys)

    def set(self, key: str, value: dict):
        self.conn.execute(
            "INSERT OR REPLACE INTO cache (key, value, created_at) VALUES (?, ?, ?)",
            (key, canonical(value), datetime.now(UTC).isoformat()),
        )
        self.conn.commit()

    @staticmethod
    def hash_file(path: Path) -> str:
        return sha256_file(path)

    @staticmethod
    def hash_text(text: str) -> str:
        return sha256_text(text)

    def close(self):
        self.conn.close()


class RateLimiter:
    """Limitador centralizado por host com retry exponencial."""

    def __init__(self, min_interval: float = 1.0):
        self.min_interval = min_interval
        self._last_call = {}

    def wait(self, host: str):
        now = time.time()
        last = self._last_call.get(host, 0)
        delta = now - last
        if delta < self.min_interval:
            time.sleep(self.min_interval - delta)
        self._last_call[host] = time.time()

    def retry(self, fn, host: str, max_attempts: int = None):
        """Executa fn com retry em erros transitórios."""
        max_attempts = max_attempts or CONFIG["retry_max_attempts"]
        last_exc = None

        for attempt in range(max_attempts):
            self.wait(host)
            try:
                return fn()
            except RequestException as e:
                retry_after = None
                if e.response is not None:
                    retry_after = e.response.headers.get("Retry-After")
                if retry_after:
                    time.sleep(float(retry_after))
                last_exc = e
            except Exception as e:
                exc_name = type(e).__name__
                if exc_name in (
                    "NetworkError",
                    "MusicBrainzError",
                    "AcoustidError",
                    "AcoustidAPIError",
                ):
                    last_exc = e
                else:
                    raise

            sleep_time = CONFIG["retry_backoff_base"] ** attempt
            log.warning(
                "Retry %d/%d para %s após %.1fs: %s",
                attempt + 1,
                max_attempts,
                host,
                sleep_time,
                last_exc,
            )
            time.sleep(sleep_time)

        raise RuntimeError(f"Falha após {max_attempts} tentativas: {last_exc}")


LIMITER = RateLimiter(min_interval=1.0)


@dataclass
class RecordingInfo:
    mbid: str
    title: str
    artist: str
    isrcs: list = field(default_factory=list)
    iswcs: list = field(default_factory=list)
    composers: list = field(default_factory=list)
    release_date: str | None = None


def resolve_musicbrainz(
    title: str,
    artist: str,
    year: int | None = None,
    cache: ContentCache | None = None,
) -> RecordingInfo:
    """Resolve uma gravação no MusicBrainz por título e artista."""
    if musicbrainzngs is None:
        raise RuntimeError("musicbrainzngs não instalado")

    cache_key = f"mb:{title.lower()}:{artist.lower()}:{year or ''}"
    if cache:
        cached = cache.get(cache_key)
        if cached:
            return RecordingInfo(**cached)

    query = f'recording:"{title}" AND artist:"{artist}"'
    if year:
        query += f" AND date:{year}"

    result = LIMITER.retry(
        lambda: musicbrainzngs.search_recordings(query=query, limit=10),
        "musicbrainz",
    )

    recordings = result.get("recording-list", [])
    if not recordings:
        raise ValueError(f"Nenhuma gravação encontrada: {title} / {artist}")

    best = None
    for rec in recordings:
        score = int(rec.get("ext:score", 0))
        if score >= 90:
            best = rec
            break
    if best is None:
        best = recordings[0]

    mbid = best["id"]
    title_found = best.get("title", "")
    artist_found = ""
    for ac in best.get("artist-credit", []):
        if isinstance(ac, dict):
            artist_found = ac.get("artist", {}).get("name", "")
            break

    detail = LIMITER.retry(
        lambda: musicbrainzngs.get_recording_by_id(
            mbid, includes=["isrcs", "work-rels", "artist-rels"]
        ),
        "musicbrainz",
    )

    rec_detail = detail.get("recording", {})
    isrcs = []
    for isrc_obj in rec_detail.get("isrc-list", []):
        if isinstance(isrc_obj, dict) and "id" in isrc_obj:
            isrcs.append(isrc_obj["id"])

    composers = []
    works = rec_detail.get("work-relation-list", [])
    for wr in works:
        work = wr.get("work", {})
        for ar in work.get("artist-relation-list", []):
            if ar.get("type") == "composer":
                artist_info = ar.get("artist", {})
                composers.append(artist_info.get("name", ""))

    iswcs = []
    for wr in works:
        work = wr.get("work", {})
        for iswc_obj in work.get("iswc-list", []):
            if isinstance(iswc_obj, dict):
                iswcs.append(iswc_obj.get("iswc", ""))

    info = RecordingInfo(
        mbid=mbid,
        title=title_found,
        artist=artist_found,
        isrcs=isrcs,
        iswcs=iswcs,
        composers=[c for c in composers if c],
        release_date=best.get("first-release-date"),
    )

    if cache:
        cache.set(cache_key, asdict(info))

    return info


def lookup_deezer_isrc(isrc: str, cache: ContentCache | None = None) -> dict | None:
    """Consulta a API do Deezer por ISRC com validação anti-SSRF, ISO 3901 e teto de resposta."""
    if not isrc:
        return None

    try:
        normalized_isrc = _validate_isrc(isrc)
        base_url = _validate_deezer_base(CONFIG.get("deezer_base", ""))
    except ValueError as e:
        log.warning("Deezer rejeitado por validação fail-closed (%s): %s", isrc, e)
        return None

    cache_key = f"deezer:{normalized_isrc}"
    if cache:
        cached = cache.get(cache_key)
        if cached:
            return cached

    if requests is None:
        log.warning("Deezer indisponível: biblioteca requests não instalada")
        return None

    url = f"{base_url}/track/isrc:{normalized_isrc}"
    try:
        resp = LIMITER.retry(
            lambda: requests.get(
                url,
                timeout=CONFIG["http_timeout"],
                allow_redirects=False,
                stream=True,
            ),
            "deezer",
        )
        try:
            status_code = getattr(resp, "status_code", 200)
            if 300 <= status_code < 400:
                raise ValueError(
                    f"Redirecionamento HTTP {status_code} bloqueado por política anti-SSRF"
                )
            if status_code < 200 or status_code >= 400:
                raise ValueError(f"Status HTTP inválido do Deezer: {status_code}")

            chunks: list[bytes] = []
            total = 0
            for chunk in resp.iter_content(chunk_size=65536):
                if not chunk:
                    continue
                total += len(chunk)
                if total > MAX_DEEZER_RESPONSE_BYTES:
                    raise ValueError(
                        f"Resposta Deezer excedeu o limite de {MAX_DEEZER_RESPONSE_BYTES} bytes"
                    )
                chunks.append(chunk)
            data = _loads_strict_json(b"".join(chunks).decode("utf-8"))
        finally:
            if hasattr(resp, "close"):
                resp.close()
    except Exception as e:
        log.warning("Deezer falhou para %s: %s", normalized_isrc, e)
        return None

    if not isinstance(data, dict) or "error" in data:
        log.warning(
            "Deezer erro: %s", data.get("error") if isinstance(data, dict) else "payload inválido"
        )
        return None

    artist = data.get("artist") if isinstance(data.get("artist"), dict) else {}
    album = data.get("album") if isinstance(data.get("album"), dict) else {}
    result = {
        "deezer_id": data.get("id"),
        "title": data.get("title"),
        "artist": artist.get("name"),
        "album": album.get("title"),
        "isrc": data.get("isrc"),
    }

    if cache:
        cache.set(cache_key, result)

    return result


@dataclass
class AcoustIDResult:
    fingerprint: str
    duration: float
    recordings: list = field(default_factory=list)


def fingerprint_acoustid(
    audio_path: Path,
    cache: ContentCache | None = None,
) -> AcoustIDResult:
    """Gera fingerprint e faz lookup no AcoustID."""
    if acoustid is None:
        raise RuntimeError("pyacoustid não instalado")

    file_hash = ContentCache.hash_file(audio_path)
    cache_key = f"acoustid:{file_hash}"
    if cache:
        cached = cache.get(cache_key)
        if cached:
            return AcoustIDResult(**cached)

    try:
        duration, fp = acoustid.fingerprint_file(str(audio_path))
    except acoustid.FingerprintGenerationError as e:
        raise RuntimeError(f"Fingerprint falhou: {e}")

    if isinstance(fp, bytes):
        fp = fp.decode("utf-8", errors="replace")

    result = LIMITER.retry(
        lambda: acoustid.lookup(CONFIG["acoustid_api_key"], fp, duration),
        "acoustid",
    )

    recordings = []
    for rec in result.get("results", []):
        score = rec.get("score", 0)
        for r in rec.get("recordings", []):
            recordings.append(
                {
                    "id": r.get("id"),
                    "title": r.get("title"),
                    "score": score,
                    "artists": [a.get("name") for a in r.get("artists", [])],
                }
            )

    out = AcoustIDResult(
        fingerprint=fp,
        duration=duration,
        recordings=recordings,
    )

    if cache:
        cache.set(cache_key, asdict(out))

    return out


def gate_acoustid(
    result: AcoustIDResult,
    expected_mbids: list[str],
    min_score: float = None,
) -> bool:
    if not expected_mbids:
        return False

    if min_score is None:
        min_score = CONFIG["min_acoustid_score"]

    found = {rec["id"] for rec in result.recordings if rec.get("score", 0) >= min_score}
    return bool(found & set(expected_mbids))


@dataclass
class ACRCloudResult:
    status: str
    recordings: list = field(default_factory=list)
    error: str | None = None


def acrcloud_identify(
    audio_path: Path,
    cache: ContentCache | None = None,
) -> ACRCloudResult:
    if not CONFIG.get("acrcloud_access_key") and not CONFIG.get("acrcloud_token"):
        return ACRCloudResult(
            status="skipped",
            error="ACRCloud não configurado",
        )

    file_hash = ContentCache.hash_file(audio_path)
    cache_key = f"acrcloud:{file_hash}"
    if cache:
        cached = cache.get(cache_key)
        if cached:
            return ACRCloudResult(**cached)

    # Utilizar SDK oficial acrcloud.recognizer se disponível
    if ACRCloudRecognizer is not None:
        try:
            recognizer = ACRCloudRecognizer(
                {
                    "host": CONFIG["acrcloud_host"],
                    "access_key": CONFIG.get("acrcloud_access_key", ""),
                    "access_secret": CONFIG.get("acrcloud_access_secret", ""),
                    "token": CONFIG.get("acrcloud_token", ""),
                    "timeout": CONFIG.get("http_timeout", 15),
                }
            )
            res_str = recognizer.recognize_by_file(audio_path, start_seconds=0)
            result = _loads_strict_json(res_str)
            if not isinstance(result, dict):
                raise ValueError("Resposta ACRCloud inválida: esperado objeto JSON (dict)")
            status = result.get("status", {})
            if status.get("code") == 0:
                recordings = []
                for m in result.get("metadata", {}).get("music", []):
                    recordings.append(
                        {
                            "title": m.get("title"),
                            "artists": [a.get("name") for a in m.get("artists", [])],
                            "score": m.get("score"),
                            "acrid": m.get("acrid"),
                        }
                    )
                out = ACRCloudResult(status="ok", recordings=recordings)
                if cache:
                    cache.set(cache_key, asdict(out))
                return out
            return ACRCloudResult(
                status="error",
                error=status.get("msg", f"code={status.get('code', -1)}"),
            )
        except Exception as e:
            log.warning("ACRCloudRecognizer falhou: %s", e)
            return ACRCloudResult(status="error", error=str(e))

    def _post_acrcloud_json(
        *,
        headers: dict[str, str] | None = None,
        files: list | None = None,
        data: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        base_url = _validate_acrcloud_host(CONFIG["acrcloud_host"])
        resp = LIMITER.retry(
            lambda: requests.post(
                f"{base_url}/v1/identify",
                headers=headers,
                files=files,
                data=data,
                timeout=CONFIG["http_timeout"],
                allow_redirects=False,
                stream=True,
            ),
            "acrcloud",
        )
        try:
            status_code = getattr(resp, "status_code", 200)
            if 300 <= status_code < 400:
                raise ValueError(
                    f"Redirecionamento HTTP {status_code} bloqueado por política anti-SSRF"
                )
            chunks: list[bytes] = []
            total = 0
            for chunk in resp.iter_content(chunk_size=65536):
                if not chunk:
                    continue
                total += len(chunk)
                if total > MAX_ACRCLOUD_RESPONSE_BYTES:
                    raise ValueError(
                        f"Resposta ACRCloud excedeu o limite de {MAX_ACRCLOUD_RESPONSE_BYTES} bytes"
                    )
                chunks.append(chunk)
            parsed = _loads_strict_json(b"".join(chunks).decode("utf-8"))
            if not isinstance(parsed, dict):
                raise ValueError("Resposta ACRCloud inválida: esperado objeto JSON (dict)")
            return parsed
        finally:
            if hasattr(resp, "close"):
                resp.close()

    # Autenticação via OpenAPI Bearer Token (JWT) quando SDK não está disponível
    if CONFIG.get("acrcloud_token") and not CONFIG.get("acrcloud_access_key"):
        if requests is None:
            return ACRCloudResult(status="error", error="requests não instalado")
        try:
            with open(audio_path, "rb") as f:
                sample = f.read(1_000_000)
            headers = {"Authorization": f"Bearer {CONFIG['acrcloud_token']}"}
            files = [("sample", (audio_path.name, sample, "audio/wav"))]
            result = _post_acrcloud_json(headers=headers, files=files)
            status = result.get("status", {})
            if status.get("code", -1) != 0:
                return ACRCloudResult(
                    status="error",
                    error=status.get("msg", f"code={status.get('code', -1)}"),
                )
            recordings = []
            for m in result.get("metadata", {}).get("music", []):
                recordings.append(
                    {
                        "title": m.get("title"),
                        "artists": [a.get("name") for a in m.get("artists", [])],
                        "score": m.get("score"),
                        "acrid": m.get("acrid"),
                    }
                )
            out = ACRCloudResult(status="ok", recordings=recordings)
            if cache:
                cache.set(cache_key, asdict(out))
            return out
        except Exception as e:
            return ACRCloudResult(status="error", error=str(e))

    http_method = "POST"
    http_uri = "/v1/identify"
    data_type = "audio"
    signature_version = "1"
    timestamp = str(int(time.time()))

    string_to_sign = (
        http_method
        + "\n"
        + http_uri
        + "\n"
        + CONFIG["acrcloud_access_key"]
        + "\n"
        + data_type
        + "\n"
        + signature_version
        + "\n"
        + timestamp
    )

    sign = base64.b64encode(
        hmac.new(
            CONFIG["acrcloud_access_secret"].encode("ascii"),
            string_to_sign.encode("ascii"),
            digestmod=hashlib.sha1,
        ).digest()
    ).decode("ascii")

    with open(audio_path, "rb") as f:
        sample = f.read(1_000_000)

    files = [("sample", (audio_path.name, sample, "audio/wav"))]
    data = {
        "access_key": CONFIG["acrcloud_access_key"],
        "sample_bytes": len(sample),
        "timestamp": timestamp,
        "signature": sign,
        "data_type": data_type,
        "signature_version": signature_version,
    }

    try:
        result = _post_acrcloud_json(files=files, data=data)
    except Exception as e:
        return ACRCloudResult(status="error", error=str(e))

    status = result.get("status", {})
    code = status.get("code", -1)

    if code != 0:
        return ACRCloudResult(
            status="error",
            error=status.get("msg", f"code={code}"),
        )

    recordings = []
    for m in result.get("metadata", {}).get("music", []):
        recordings.append(
            {
                "title": m.get("title"),
                "artists": [a.get("name") for a in m.get("artists", [])],
                "score": m.get("score"),
                "acrid": m.get("acrid"),
            }
        )

    out = ACRCloudResult(status="ok", recordings=recordings)
    if cache:
        cache.set(cache_key, asdict(out))

    return out


def clap_embed(
    audio_path: Path,
    cache: ContentCache | None = None,
) -> list | None:
    """Gera embedding CLAP de 512 dimensões."""
    if clap_embed_file is None:
        log.warning("clapback-embed não instalado; estágio 4b pulado")
        return None

    model_dir = os.getenv("CLAPBACK_MODEL_DIR", "")

    file_hash = ContentCache.hash_file(audio_path)
    cache_key = f"clap:{file_hash}"
    if cache:
        cached = cache.get(cache_key)
        if cached:
            return cached.get("embedding")

    try:
        vector = clap_embed_file(str(audio_path), model_dir=model_dir)
    except Exception as e:
        log.warning("CLAP falhou: %s", e)
        return None

    if cache:
        cache.set(cache_key, {"embedding": list(vector)})

    return list(vector)


def cosine_similarity(a: list, b: list) -> float:
    """Similaridade de cosseno entre dois vetores L2-normalizados."""
    if not a or not b or len(a) != len(b):
        return 0.0

    norm_a = sum(x * x for x in a) ** 0.5
    norm_b = sum(x * x for x in b) ** 0.5
    if norm_a == 0 or norm_b == 0:
        return 0.0

    dot = sum(x * y for x, y in zip(a, b))
    return max(-1.0, min(1.0, dot / (norm_a * norm_b)))


def extract_skyline(midi_path: Path, overlap_ratio: float = 0.5) -> list[int]:
    """
    Contorno monofónico da voz mais aguda (skyline).

    Em cada onset emite o pitch mais agudo que inicia nesse instante, a menos
    que uma nota mais aguda sustentada o cubra: o novo onset só fica escondido
    se a nota mais aguda ainda soar por mais de `overlap_ratio` da duração da
    nova nota. Sobreposições curtas (jitter/quantização do MIDI) não escondem
    nada. Acordes contam pelo pitch mais agudo; notas partidas em tie (p. ex.
    ao cruzar uma barra de compasso) são fundidas antes.
    """
    events = []  # (onset, fim, pitch)
    if m21_converter is not None:
        try:
            score = m21_converter.parse(str(midi_path))
            flat = score.flatten()
            try:
                flat = flat.stripTies()
            except Exception:
                pass
            for el in flat.notes:
                if isinstance(el, m21_note.Note):
                    pitches = [int(el.pitch.midi)]
                elif m21_chord is not None and isinstance(el, m21_chord.Chord):
                    pitches = [int(p.midi) for p in el.pitches]
                else:
                    continue
                onset = round(float(el.offset), 3)
                end = onset + max(float(el.duration.quarterLength), 0.0)
                events.extend((onset, end, p) for p in pitches)
        except Exception:
            events = []

    # Fallback embutido para ficheiros MIDI Type 0/1 sem music21
    if not events:
        try:
            data = midi_path.read_bytes()
            if len(data) >= 14 and data[:4] == b"MThd":
                division = int.from_bytes(data[12:14], "big") or 480
                active_notes = {}
                idx = 14
                while idx < len(data):
                    if data[idx : idx + 4] != b"MTrk":
                        break
                    trk_len = int.from_bytes(data[idx + 4 : idx + 8], "big")
                    trk_data = data[idx + 8 : idx + 8 + trk_len]
                    idx += 8 + trk_len
                    p = 0
                    cur_tick = 0
                    last_status = 0
                    while p < len(trk_data):
                        delta = 0
                        while p < len(trk_data):
                            b = trk_data[p]
                            p += 1
                            delta = (delta << 7) | (b & 0x7F)
                            if not (b & 0x80):
                                break
                        cur_tick += delta
                        if p >= len(trk_data):
                            break
                        status = trk_data[p]
                        if status & 0x80:
                            last_status = status
                            p += 1
                        else:
                            status = last_status
                        cmd = status & 0xF0
                        if cmd in (0x80, 0x90):
                            pitch = trk_data[p]
                            vel = trk_data[p + 1]
                            p += 2
                            if cmd == 0x90 and vel > 0:
                                active_notes[pitch] = cur_tick
                            elif pitch in active_notes:
                                start = active_notes.pop(pitch)
                                onset = round(start / division, 3)
                                end = round(cur_tick / division, 3)
                                events.append((onset, end, pitch))
                        elif cmd in (0xA0, 0xB0, 0xE0):
                            p += 2
                        elif cmd in (0xC0, 0xD0):
                            p += 1
                        elif status == 0xFF:
                            p += 1
                            meta_len = trk_data[p] if p < len(trk_data) else 0
                            p += 1 + meta_len
                        elif status in (0xF0, 0xF7):
                            sys_len = trk_data[p] if p < len(trk_data) else 0
                            p += 1 + sys_len
        except Exception:
            pass

    if not events:
        return []

    events.sort()
    skyline = []
    active = []  # (fim, pitch) de notas iniciadas antes e ainda a soar
    i = 0
    while i < len(events):
        t = events[i][0]
        group = []
        while i < len(events) and events[i][0] == t:
            group.append(events[i])
            i += 1
        active = [(e, p) for (e, p) in active if e > t]
        top_new = max(p for (_, _, p) in group)
        new_end = max(e for (_, e, p) in group if p == top_new)
        covered = any(p > top_new and (e - t) > overlap_ratio * (new_end - t) for (e, p) in active)
        if not covered:
            skyline.append(top_new)
        active.extend((e, p) for (_, e, p) in group)

    return skyline


_PITCH_NAMES = ["C", "C#", "D", "D#", "E", "F", "F#", "G", "G#", "A", "A#", "B"]


def _midi_pitch_name(pitch: int) -> str:
    octave = (pitch // 12) - 1
    return f"{_PITCH_NAMES[pitch % 12]}{octave}"


def extract_skyline_notes(midi_path: Path, overlap_ratio: float = 0.5) -> list[dict]:
    """Extrai notas estruturadas do contorno skyline para visualização no cliente."""
    events: list[tuple[float, float, int]] = []
    if m21_converter is not None:
        try:
            score = m21_converter.parse(str(midi_path))
            flat = score.flatten()
            try:
                flat = flat.stripTies()
            except Exception:
                pass
            for el in flat.notes:
                if isinstance(el, m21_note.Note):
                    pitches = [int(el.pitch.midi)]
                elif m21_chord is not None and isinstance(el, m21_chord.Chord):
                    pitches = [int(p.midi) for p in el.pitches]
                else:
                    continue
                onset = round(float(el.offset), 3)
                end = onset + max(float(el.duration.quarterLength), 0.25)
                events.extend((onset, end, p) for p in pitches)
        except Exception:
            events = []

    if not events:
        try:
            data = midi_path.read_bytes()
            if len(data) >= 14 and data[:4] == b"MThd":
                division = int.from_bytes(data[12:14], "big") or 480
                active_notes: dict[int, int] = {}
                idx = 14
                while idx < len(data):
                    if data[idx : idx + 4] != b"MTrk":
                        break
                    trk_len = int.from_bytes(data[idx + 4 : idx + 8], "big")
                    trk_data = data[idx + 8 : idx + 8 + trk_len]
                    idx += 8 + trk_len
                    p = 0
                    cur_tick = 0
                    last_status = 0
                    while p < len(trk_data):
                        delta = 0
                        while p < len(trk_data):
                            b = trk_data[p]
                            p += 1
                            delta = (delta << 7) | (b & 0x7F)
                            if not (b & 0x80):
                                break
                        cur_tick += delta
                        if p >= len(trk_data):
                            break
                        status = trk_data[p]
                        if status & 0x80:
                            last_status = status
                            p += 1
                        else:
                            status = last_status
                        cmd = status & 0xF0
                        if cmd in (0x80, 0x90) and p + 1 < len(trk_data):
                            pitch = trk_data[p]
                            vel = trk_data[p + 1]
                            p += 2
                            if cmd == 0x90 and vel > 0:
                                active_notes[pitch] = cur_tick
                            elif pitch in active_notes:
                                start = active_notes.pop(pitch)
                                onset = round(start / division, 3)
                                end = round(max(cur_tick, start + division // 4) / division, 3)
                                events.append((onset, end, pitch))
                        elif cmd in (0xA0, 0xB0, 0xE0):
                            p += 2
                        elif cmd in (0xC0, 0xD0):
                            p += 1
                        elif status == 0xFF and p + 1 < len(trk_data):
                            p += 1
                            meta_len = trk_data[p]
                            p += 1 + meta_len
                        elif status in (0xF0, 0xF7) and p < len(trk_data):
                            sys_len = trk_data[p]
                            p += 1 + sys_len
        except Exception:
            pass

    if not events:
        return []

    events.sort()
    notes: list[dict] = []
    active: list[tuple[float, int]] = []
    i = 0
    while i < len(events):
        t = events[i][0]
        group = []
        while i < len(events) and events[i][0] == t:
            group.append(events[i])
            i += 1
        active = [(e, p) for (e, p) in active if e > t]
        top_new = max(p for (_, _, p) in group)
        new_end = max(e for (_, e, p) in group if p == top_new)
        covered = any(p > top_new and (e - t) > overlap_ratio * (new_end - t) for (e, p) in active)
        if not covered:
            notes.append(
                {
                    "pitch": top_new,
                    "pitchName": _midi_pitch_name(top_new),
                    "onset": round(t, 3),
                    "duration": round(max(new_end - t, 0.25), 3),
                }
            )
        active.extend((e, p) for (_, e, p) in group)

    return notes


def intervals_from_pitches(pitches: list[int]) -> list[int]:
    """Converte pitches em intervalos."""
    return [pitches[i + 1] - pitches[i] for i in range(len(pitches) - 1)]


def smith_waterman(
    a: list[int],
    b: list[int],
    tolerance: int = 1,
) -> tuple[float, int]:
    """Tolerância ±1 semitom, retorna score e comprimento alinhado."""
    if not a or not b:
        return 0.0, 0

    m, n = len(a), len(b)
    match_score = 2
    mismatch_score = -1
    gap_score = -1

    H = [[0] * (n + 1) for _ in range(m + 1)]
    max_score = 0
    max_len = 0
    len_matrix = [[0] * (n + 1) for _ in range(m + 1)]

    for i in range(1, m + 1):
        for j in range(1, n + 1):
            if abs(a[i - 1] - b[j - 1]) <= tolerance:
                diag = H[i - 1][j - 1] + match_score
                diag_len = len_matrix[i - 1][j - 1] + 1
            else:
                diag = H[i - 1][j - 1] + mismatch_score
                diag_len = len_matrix[i - 1][j - 1] + 1

            up = H[i - 1][j] + gap_score
            left = H[i][j - 1] + gap_score

            H[i][j] = max(0, diag, up, left)

            if H[i][j] == diag:
                len_matrix[i][j] = diag_len
            elif H[i][j] == up:
                len_matrix[i][j] = len_matrix[i - 1][j]
            else:
                len_matrix[i][j] = len_matrix[i][j - 1]

            if H[i][j] > max_score:
                max_score = H[i][j]
                max_len = len_matrix[i][j]

    # Normalizado pela sequência mais curta (cobertura), não pelo comprimento
    # alinhado: caso contrário um único intervalo coincidente daria score 1.0.
    normalized = max_score / (match_score * min(m, n))
    return min(normalized, 1.0), max_len


def melodic_similarity(
    midi_a: Path,
    midi_b: Path,
    cache: ContentCache | None = None,
) -> dict:
    """Compara duas melodias com Smith-Waterman sobre intervalos."""
    key_a = ContentCache.hash_file(midi_a)
    key_b = ContentCache.hash_file(midi_b)
    cache_key = f"sw:{MELODIC_ALGO_VERSION}:{key_a}:{key_b}"
    if cache:
        cached = cache.get(cache_key)
        if cached:
            return cached

    skyline_a = extract_skyline(midi_a)
    skyline_b = extract_skyline(midi_b)

    intervals_a = intervals_from_pitches(skyline_a)
    intervals_b = intervals_from_pitches(skyline_b)

    score, aligned_len = smith_waterman(intervals_a, intervals_b, tolerance=1)

    result = {
        "score": score,
        "aligned_length": aligned_len,
        "skyline_a_length": len(skyline_a),
        "skyline_b_length": len(skyline_b),
        "intervals_a_length": len(intervals_a),
        "intervals_b_length": len(intervals_b),
    }

    if cache:
        cache.set(cache_key, result)

    return result


def validate_calibration_pairs(raw: Any) -> list[dict]:
    """Valida o schema fechado de calibration_pairs.json em modo fail-closed (UTF-8 -> NFC)."""
    if not isinstance(raw, list) or not raw:
        raise ValueError("calibration_pairs inválido: esperado uma lista JSON não vazia de pares")

    validated: list[dict] = []

    for idx, item in enumerate(raw):
        if not isinstance(item, dict):
            raise ValueError(f"calibration_pairs[{idx}] inválido: esperado objeto JSON (dict)")

        normalized_item: dict[str, Any] = {}
        for raw_key, raw_val in item.items():
            if not isinstance(raw_key, str):
                raise ValueError(
                    f"calibration_pairs[{idx}] inválido: chaves devem ser strings UTF-8"
                )
            norm_key = _normalize_utf8_nfc_str(raw_key)
            if norm_key in normalized_item:
                raise ValueError(
                    f"calibration_pairs[{idx}] inválido: colisão de chave pós-NFC {norm_key!r}"
                )
            normalized_item[norm_key] = raw_val

        unknown_keys = sorted(set(normalized_item) - ALLOWED_CALIBRATION_PAIR_KEYS)
        if unknown_keys:
            raise ValueError(
                f"calibration_pairs[{idx}] inválido: chaves desconhecidas {unknown_keys!r}"
            )

        label = normalized_item.get("label")
        if not isinstance(label, str):
            raise ValueError(
                f"calibration_pairs[{idx}] inválido: 'label' deve ser 'positive' ou 'negative'"
            )
        norm_label = _normalize_utf8_nfc_str(label)
        if norm_label not in REQUIRED_CALIBRATION_LABELS:
            raise ValueError(
                f"calibration_pairs[{idx}] inválido: 'label' deve ser 'positive' ou 'negative'"
            )
        normalized_item["label"] = norm_label

        for side_primary, side_compat in (("midi_a", "audio_a"), ("midi_b", "audio_b")):
            present_keys = [k for k in (side_primary, side_compat) if k in normalized_item]
            if not present_keys:
                raise ValueError(
                    f"calibration_pairs[{idx}] inválido: chave obrigatória '{side_primary}' ausente"
                )
            for key_name in present_keys:
                path_val = normalized_item[key_name]
                if not isinstance(path_val, str) or not path_val.strip():
                    raise ValueError(
                        f"calibration_pairs[{idx}] inválido: '{key_name}' deve ser um caminho não vazio"
                    )
                normalized_item[key_name] = _normalize_utf8_nfc_str(path_val)

        for opt_name_key in ("name_a", "name_b"):
            if opt_name_key in normalized_item:
                name_val = normalized_item[opt_name_key]
                if not isinstance(name_val, str) or not name_val.strip():
                    raise ValueError(
                        f"calibration_pairs[{idx}] inválido: '{opt_name_key}' deve ser uma string não vazia"
                    )
                normalized_item[opt_name_key] = _normalize_utf8_nfc_str(name_val)

        validated.append(normalized_item)

    return validated


def load_calibration_pairs_json(raw: str) -> list[dict[str, Any]]:
    """Carrega e valida calibration_pairs.json em modo fail-closed (F0.1 + Gate A-G0).

    Garante decodificação JSON estrita (sem NaN/Infinity, sem chaves duplicadas e sem
    colisões pós-NFC) antes de aplicar validate_calibration_pairs().
    """
    return validate_calibration_pairs(_loads_strict_json(raw))


def _pair_paths(pair: dict) -> tuple[Path, Path]:
    """Caminhos MIDI de um par (chaves midi_a/midi_b; audio_a/audio_b por compat.)."""
    return (
        Path(pair.get("midi_a") or pair["audio_a"]),
        Path(pair.get("midi_b") or pair["audio_b"]),
    )


def _canonical_work_id(path: Path | str) -> str:
    """Identificador canônico de obra (UTF-8 -> NFC + os.path.normpath) para Gate A-G0."""
    return os.path.normpath(_normalize_utf8_nfc_str(str(path)))


def calibrate_threshold(
    pairs: list[dict],
    cache: ContentCache | None = None,
    fraction: float = None,
    alpha: float = 0.05,
    seed: int = 0,
) -> dict:
    """
    Calibração pelo método dos negativos.

    Os pares negativos (obras sem relação) definem a distribuição nula do
    score. O limiar é o k-ésimo menor score de uma fração dos negativos, com
    k = ceil((n+1)(1-alpha)); a regra de decisão é `score > limiar`. Sob
    permutabilidade entre os negativos de calibração e os futuros negativos,
    isso limita a taxa de falso positivo a alpha (quantil conformal), sem
    assumir distribuição normal.
    """
    if fraction is None:
        fraction = CONFIG["calibration_fraction"]

    positives = [p for p in pairs if p.get("label") == "positive"]
    negatives = [p for p in pairs if p.get("label") == "negative"]

    def invalid(reason: str) -> dict:
        return {
            "threshold": CONFIG["min_similarity_score"],
            "calibration_valid": False,
            "alpha": alpha,
            "alpha_guaranteed": False,
            "reason": reason,
            "n_positives": len(positives),
            "n_negatives": len(negatives),
        }

    if not positives or not negatives:
        return invalid("pares insuficientes (positivos ou negativos ausentes)")
    if len(negatives) < 2:
        return invalid("um único negativo: impossível separar calibração e validação")

    negatives = sorted(
        negatives,
        key=lambda p: tuple(_canonical_work_id(w) for w in _pair_paths(p)),
    )

    # Particionamento por componentes conexos das obras (midi_a/midi_b) para evitar
    # vazamento de grupo entre calibração e validação.
    parent: dict[str, str] = {}

    def find(work: str) -> str:
        root = work
        while parent[root] != root:
            root = parent[root]
        while parent[work] != root:
            nxt = parent[work]
            parent[work] = root
            work = nxt
        return root

    def union(work_a: str, work_b: str) -> None:
        parent.setdefault(work_a, work_a)
        parent.setdefault(work_b, work_b)
        root_a, root_b = find(work_a), find(work_b)
        if root_a != root_b:
            if root_a < root_b:
                parent[root_b] = root_a
            else:
                parent[root_a] = root_b

    for pair in negatives:
        work_a, work_b = (_canonical_work_id(p) for p in _pair_paths(pair))
        union(work_a, work_b)

    groups_by_root: dict[str, list[dict]] = {}
    for pair in negatives:
        root = find(_canonical_work_id(_pair_paths(pair)[0]))
        groups_by_root.setdefault(root, []).append(pair)

    components = [groups_by_root[root] for root in sorted(groups_by_root)]
    if len(components) < 2:
        return invalid("REJECTED_LEAKAGE: obras compartilhadas impedem split disjunto")

    random.Random(seed).shuffle(components)

    n = len(negatives)
    target_cal = min(max(1, int(n * fraction)), n - 1)
    cal_neg: list[dict] = []
    val_neg: list[dict] = []
    for idx, comp in enumerate(components):
        remaining = len(components) - idx - 1
        if not cal_neg:
            cal_neg.extend(comp)
        elif not val_neg and remaining == 0:
            val_neg.extend(comp)
        elif len(cal_neg) < target_cal and (len(cal_neg) + len(comp) <= n - 1):
            cal_neg.extend(comp)
        else:
            val_neg.extend(comp)

    cal_works = {_canonical_work_id(w) for p in cal_neg for w in _pair_paths(p)}
    val_works = {_canonical_work_id(w) for p in val_neg for w in _pair_paths(p)}
    if not cal_neg or not val_neg or (cal_works & val_works):
        return invalid("REJECTED_LEAKAGE: obras compartilhadas impedem split disjunto")

    n_cal = len(cal_neg)

    def score(pair: dict) -> float:
        a, b = _pair_paths(pair)
        return melodic_similarity(a, b, cache)["score"]

    cal_scores = sorted(score(p) for p in cal_neg)
    k = math.ceil(round((n_cal + 1) * (1 - alpha), 9))
    guaranteed = k <= n_cal
    threshold = cal_scores[k - 1] if guaranteed else cal_scores[-1]

    pos_scores = [score(p) for p in positives]
    neg_scores = [score(p) for p in val_neg]

    tp = sum(1 for s in pos_scores if s > threshold)
    fn = len(pos_scores) - tp
    fp = sum(1 for s in neg_scores if s > threshold)
    tn = len(neg_scores) - fp

    recall = tp / len(pos_scores)
    fpr = fp / len(neg_scores)
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0.0

    return {
        "threshold": threshold,
        "calibration_valid": guaranteed and len(neg_scores) > 0,
        "alpha": alpha,
        "alpha_guaranteed": guaranteed,
        "seed": seed,
        "n_positives": len(positives),
        "n_negatives": n,
        "n_calibration": n_cal,
        "n_validation_negatives": len(neg_scores),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "fpr": fpr,
        "recall": recall,
        "precision": precision,
        "f1": f1,
        "val_scores": (
            [{"label": "positive", "score": s} for s in pos_scores]
            + [{"label": "negative", "score": s} for s in neg_scores]
        ),
    }


def separate_vocals(
    audio_path: Path,
    out_dir: Path,
    timeout: int | None = None,
) -> Path | None:
    timeout = timeout or CONFIG["demucs_timeout"]
    if importlib.util.find_spec("demucs") is None:
        log.warning("demucs não instalado; separação de stems indisponível")
        return None

    cmd = [
        sys.executable,
        "-m",
        "demucs",
        "--two-stems=vocals",
        "-o",
        str(out_dir),
        str(audio_path),
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        log.warning("Demucs excedeu %ss em %s", timeout, audio_path.name)
        return None
    if proc.returncode != 0:
        log.warning("Demucs falhou (rc=%s): %s", proc.returncode, proc.stderr[-300:])
        return None

    candidates = sorted(Path(out_dir).rglob("vocals.wav"))
    preferred = [c for c in candidates if c.parent.name == audio_path.stem]
    chosen = (preferred or candidates or [None])[0]
    if chosen is None:
        log.warning("Demucs terminou sem produzir vocals.wav")
    return chosen


def transcribe_to_midi(
    audio_path: Path,
    out_dir: Path,
    timeout: int | None = None,
) -> Path | None:
    timeout = timeout or CONFIG["basic_pitch_timeout"]
    exe = shutil.which("basic-pitch")
    if exe is None:
        log.warning("basic-pitch não encontrado no PATH")
        return None

    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    try:
        proc = subprocess.run(
            [exe, str(out_dir), str(audio_path)], capture_output=True, text=True, timeout=timeout
        )
    except subprocess.TimeoutExpired:
        log.warning("basic-pitch excedeu %ss em %s", timeout, audio_path.name)
        return None
    if proc.returncode != 0:
        log.warning("basic-pitch falhou (rc=%s): %s", proc.returncode, proc.stderr[-300:])
        return None

    midi = out_dir / f"{audio_path.stem}_basic_pitch.mid"
    if not midi.exists():
        log.warning("basic-pitch não produziu %s", midi.name)
        return None
    return midi


def extract_melody_midi(
    audio_path: Path,
    work_dir: Path,
    separate: bool = True,
) -> dict:
    work_dir = Path(work_dir)
    info = {"midi": None, "source": None, "separation": "not_requested" if not separate else None}
    source_audio = audio_path

    if separate:
        vocals = separate_vocals(audio_path, work_dir / "demucs")
        if vocals is not None:
            source_audio, info["source"], info["separation"] = vocals, "vocals", "ok"
        else:
            info["separation"] = "unavailable_or_failed"
    if info["source"] is None:
        info["source"] = "mix"

    info["midi"] = transcribe_to_midi(source_audio, work_dir / "midi" / audio_path.stem)
    return info


def detect_versions() -> dict:
    packages = [
        "musicbrainzngs",
        "pyacoustid",
        "clapback-embed",
        "music21",
        "demucs",
        "basic-pitch",
        "requests",
    ]
    versions = {}
    for pkg in packages:
        try:
            versions[pkg] = version(pkg)
        except PackageNotFoundError:
            versions[pkg] = None
    return versions


def build_manifest(targets: list[dict], config: dict, versions: dict) -> dict:
    return {
        "generated_at": datetime.now(UTC).isoformat(),
        "targets": targets,
        "config": {
            k: v
            for k, v in config.items()
            if k
            not in (
                "acoustid_api_key",
                "acrcloud_access_key",
                "acrcloud_access_secret",
                "acrcloud_token",
            )
        },
        "versions": versions,
        "clap_pipeline_version": CLAP_PIPELINE_VERSION,
    }


def _is_midi_path(path: Path | None) -> bool:
    return path is not None and path.suffix.lower() in (".mid", ".midi")


def _emit_progress(
    enabled: bool,
    stage: str,
    status: str,
    progress: int | None = None,
    detail: str | None = None,
    score: int | None = None,
) -> None:
    if not enabled:
        return
    payload: dict[str, object] = {"stage": stage, "status": status}
    if progress is not None:
        payload["progress"] = progress
    if detail is not None:
        payload["detail"] = detail
    if score is not None:
        payload["score"] = score
    print(f"ARKHE_PROGRESS:{_dumps_strict_json(payload)}", file=sys.stderr, flush=True)


def main():
    parser = argparse.ArgumentParser(description="Arkhe Melodic Pipeline v11")
    parser.add_argument("--audio-a", type=Path, help="Áudio do alvo A")
    parser.add_argument("--audio-b", type=Path, help="Áudio do alvo B")
    parser.add_argument(
        "--midi-a", type=Path, default=None, help="Arquivo MIDI pré-transcrito do alvo A"
    )
    parser.add_argument(
        "--midi-b", type=Path, default=None, help="Arquivo MIDI pré-transcrito do alvo B"
    )
    parser.add_argument("--title-a", default="Alvo A")
    parser.add_argument("--artist-a", default="")
    parser.add_argument("--year-a", type=int, default=None)
    parser.add_argument("--title-b", default="Alvo B")
    parser.add_argument("--artist-b", default="")
    parser.add_argument("--year-b", type=int, default=None)
    parser.add_argument("--out", type=Path, default=Path("arkhe_report.json"))
    parser.add_argument(
        "--notes-out",
        type=Path,
        default=None,
        help="Arquivo JSON opcional com notas extraídas dos alvos A e B",
    )
    parser.add_argument(
        "--progress-json",
        action="store_true",
        help="Emite linhas ARKHE_PROGRESS JSON estruturadas no stderr",
    )
    parser.add_argument(
        "--skip-identity",
        action="store_true",
        help="Pula estágios 1–4 (MusicBrainz, Deezer, AcoustID, ACRCloud): sem rede/chaves",
    )
    parser.add_argument("--skip-melody", action="store_true", help="Pula o estágio 5 (melodia)")
    parser.add_argument(
        "--no-separation", action="store_true", help="Não usa Demucs; transcreve a mistura completa"
    )
    parser.add_argument(
        "--work-dir",
        type=Path,
        default=None,
        help="Diretório de trabalho (stems/MIDI); default: temporário",
    )
    parser.add_argument(
        "--calibration-pairs",
        type=Path,
        default=None,
        help="JSON: lista de {label, midi_a, midi_b} (MIDI, não áudio)",
    )
    parser.add_argument("--alpha", type=float, default=0.05, help="Taxa de falso positivo alvo")
    parser.add_argument("--verbose", "-v", action="store_true")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
    )

    cache = ContentCache(CONFIG["cache_db"], ttl_seconds=CONFIG["cache_ttl_seconds"])
    purged = cache.purge_expired()
    if purged:
        log.info("Cache SQLite: %d entrada(s) expirada(s) removida(s)", purged)
    tmp_ctx = None
    exit_code = 0
    progress_enabled = bool(args.progress_json)

    try:
        if not args.audio_a or not args.audio_a.exists():
            log.error("Áudio A não encontrado: %s", args.audio_a)
            return 1
        if not args.audio_b or not args.audio_b.exists():
            log.error("Áudio B não encontrado: %s", args.audio_b)
            return 1

        _emit_progress(progress_enabled, "sha256", "running", 35, "Calculando SHA-256 dos arquivos")
        sha_a = ContentCache.hash_file(args.audio_a)
        sha_b = ContentCache.hash_file(args.audio_b)
        _emit_progress(progress_enabled, "sha256", "completed", 100, "Concluído")

        both_midi = _is_midi_path(args.audio_a) and _is_midi_path(args.audio_b)
        acr_configured = bool(
            CONFIG.get("acrcloud_token")
            or (CONFIG.get("acrcloud_access_key") and CONFIG.get("acrcloud_access_secret"))
        )
        acoustid_configured = bool(CONFIG.get("acoustid_api_key"))

        identity = {"status": "skipped" if (args.skip_identity or both_midi) else "ok"}
        rec_a = rec_b = None
        deezer_a = deezer_b = None
        gate_a = gate_b = False
        acr_a = acr_b = None

        if not args.skip_identity and not both_midi:
            if musicbrainzngs is not None and args.title_a and args.artist_a:
                try:
                    log.info("Estágio 1: Resolver identidade (MusicBrainz)")
                    rec_a = resolve_musicbrainz(args.title_a, args.artist_a, args.year_a, cache)
                except Exception as e:
                    log.warning("MusicBrainz A indisponível: %s", e)
            if musicbrainzngs is not None and args.title_b and args.artist_b:
                try:
                    rec_b = resolve_musicbrainz(args.title_b, args.artist_b, args.year_b, cache)
                except Exception as e:
                    log.warning("MusicBrainz B indisponível: %s", e)

            if requests is not None:
                log.info("Estágio 2: Cruzar metadados (Deezer)")
                deezer_a = (
                    lookup_deezer_isrc(rec_a.isrcs[0], cache) if rec_a and rec_a.isrcs else None
                )
                deezer_b = (
                    lookup_deezer_isrc(rec_b.isrcs[0], cache) if rec_b and rec_b.isrcs else None
                )

            if acoustid is not None and acoustid_configured:
                try:
                    log.info("Estágio 3: Fingerprint AcoustID")
                    if not _is_midi_path(args.audio_a):
                        fp_a = fingerprint_acoustid(args.audio_a, cache)
                        gate_a = gate_acoustid(fp_a, [rec_a.mbid]) if rec_a else False
                    if not _is_midi_path(args.audio_b):
                        fp_b = fingerprint_acoustid(args.audio_b, cache)
                        gate_b = gate_acoustid(fp_b, [rec_b.mbid]) if rec_b else False
                except Exception as e:
                    log.warning("AcoustID indisponível: %s", e)

            if acr_configured:
                _emit_progress(progress_enabled, "acrcloud", "running", 40, "Consultando ACRCloud")
                log.info("Estágio 4: ACRCloud Identification")
                acr_a = (
                    ACRCloudResult(status="skipped", error="Entrada MIDI")
                    if _is_midi_path(args.audio_a)
                    else acrcloud_identify(args.audio_a, cache)
                )
                acr_b = (
                    ACRCloudResult(status="skipped", error="Entrada MIDI")
                    if _is_midi_path(args.audio_b)
                    else acrcloud_identify(args.audio_b, cache)
                )
                top_score = None
                for acr_item in (acr_a, acr_b):
                    if acr_item and acr_item.recordings:
                        s = acr_item.recordings[0].get("score")
                        if isinstance(s, (int, float)):
                            top_score = int(s) if top_score is None else max(top_score, int(s))
                acr_status = (
                    "completed"
                    if (acr_a and acr_a.status == "ok") or (acr_b and acr_b.status == "ok")
                    else "error"
                    if (acr_a and acr_a.status == "error") or (acr_b and acr_b.status == "error")
                    else "skipped"
                )
                detail = (
                    f"Identificado · {top_score}/100"
                    if acr_status == "completed" and top_score is not None
                    else "Concluído"
                    if acr_status == "completed"
                    else (acr_a.error if acr_a and acr_a.error else None)
                    or (acr_b.error if acr_b and acr_b.error else "Sem correspondência")
                )
                _emit_progress(progress_enabled, "acrcloud", acr_status, 100, detail, top_score)
            else:
                acr_a = ACRCloudResult(status="skipped", error="ACRCloud não configurado")
                acr_b = ACRCloudResult(status="skipped", error="ACRCloud não configurado")
                if not acoustid_configured and rec_a is None and rec_b is None:
                    identity = {"status": "skipped"}
                _emit_progress(progress_enabled, "acrcloud", "skipped", 100, "Não configurado")
        else:
            acr_a = ACRCloudResult(
                status="skipped",
                error="Entrada MIDI" if both_midi else "Identidade pulada",
            )
            acr_b = ACRCloudResult(
                status="skipped",
                error="Entrada MIDI" if both_midi else "Identidade pulada",
            )
            _emit_progress(
                progress_enabled,
                "acrcloud",
                "skipped",
                100,
                "Pulado (MIDI)" if both_midi else "Não configurado",
            )
            log.info("Estágios 1–4 pulados")

        log.info("Estágio 4b: CLAP embeddings")
        clap_a = None if _is_midi_path(args.audio_a) else clap_embed(args.audio_a, cache)
        clap_b = None if _is_midi_path(args.audio_b) else clap_embed(args.audio_b, cache)
        clap_sim = cosine_similarity(clap_a, clap_b) if clap_a and clap_b else None

        melodic = {"status": "skipped"}
        extracted_notes_a: list[dict] = []
        extracted_notes_b: list[dict] = []

        if not args.skip_melody:
            log.info("Estágio 5: Demucs → basic-pitch → Smith-Waterman")
            if args.work_dir:
                work = args.work_dir
                work.mkdir(parents=True, exist_ok=True)
            else:
                tmp_ctx = tempfile.TemporaryDirectory(prefix="arkhe_")
                work = Path(tmp_ctx.name)

            sep = not args.no_separation
            a_is_midi = (args.midi_a is not None and args.midi_a.exists()) or _is_midi_path(
                args.audio_a
            )
            b_is_midi = (args.midi_b is not None and args.midi_b.exists()) or _is_midi_path(
                args.audio_b
            )

            if a_is_midi and b_is_midi:
                _emit_progress(progress_enabled, "demucs", "skipped", 100, "Pulado (MIDI)")
                _emit_progress(progress_enabled, "basic_pitch", "skipped", 100, "Pulado (MIDI)")
            else:
                if sep:
                    _emit_progress(progress_enabled, "demucs", "running", 25, "Separando vocais A")
                else:
                    _emit_progress(progress_enabled, "demucs", "skipped", 100, "Mix direto")

            if args.midi_a and args.midi_a.exists():
                ext_a = {"midi": args.midi_a, "source": "midi_direct", "separation": "not_needed"}
            elif _is_midi_path(args.audio_a):
                ext_a = {"midi": args.audio_a, "source": "midi_direct", "separation": "not_needed"}
            else:
                if sep:
                    vocals_a = separate_vocals(args.audio_a, work / "a" / "demucs")
                    if vocals_a is not None:
                        src_a, source_a, sep_a = vocals_a, "vocals", "ok"
                    else:
                        src_a, source_a, sep_a = args.audio_a, "mix", "unavailable_or_failed"
                    _emit_progress(progress_enabled, "demucs", "running", 65, "Separando vocais B")
                else:
                    src_a, source_a, sep_a = args.audio_a, "mix", "not_requested"
                ext_a = {"midi": None, "source": source_a, "separation": sep_a, "_src": src_a}

            if args.midi_b and args.midi_b.exists():
                ext_b = {"midi": args.midi_b, "source": "midi_direct", "separation": "not_needed"}
            elif _is_midi_path(args.audio_b):
                ext_b = {"midi": args.audio_b, "source": "midi_direct", "separation": "not_needed"}
            else:
                if sep:
                    vocals_b = separate_vocals(args.audio_b, work / "b" / "demucs")
                    if vocals_b is not None:
                        src_b, source_b, sep_b = vocals_b, "vocals", "ok"
                    else:
                        src_b, source_b, sep_b = args.audio_b, "mix", "unavailable_or_failed"
                    demucs_ok = ext_a.get("separation") == "ok" or sep_b == "ok"
                    _emit_progress(
                        progress_enabled,
                        "demucs",
                        "completed" if demucs_ok else "skipped",
                        100,
                        "Vocais isolados" if demucs_ok else "Demucs indisponível (usando mix)",
                    )
                else:
                    src_b, source_b, sep_b = args.audio_b, "mix", "not_requested"
                ext_b = {"midi": None, "source": source_b, "separation": sep_b, "_src": src_b}

            if not (a_is_midi and b_is_midi):
                _emit_progress(
                    progress_enabled, "basic_pitch", "running", 30, "Transcrevendo áudio para MIDI"
                )
                if "_src" in ext_a:
                    ext_a["midi"] = transcribe_to_midi(
                        ext_a["_src"], work / "a" / "midi" / args.audio_a.stem
                    )
                _emit_progress(
                    progress_enabled, "basic_pitch", "running", 70, "Transcrevendo alvo B para MIDI"
                )
                if "_src" in ext_b:
                    ext_b["midi"] = transcribe_to_midi(
                        ext_b["_src"], work / "b" / "midi" / args.audio_b.stem
                    )
                if ext_a["midi"] is None or ext_b["midi"] is None:
                    _emit_progress(
                        progress_enabled,
                        "basic_pitch",
                        "error",
                        100,
                        "basic-pitch indisponível no servidor",
                    )
                else:
                    _emit_progress(progress_enabled, "basic_pitch", "completed", 100, "Concluído")

            def side(ext):
                m = ext["midi"]
                return {
                    "source": ext["source"],
                    "separation": ext["separation"],
                    "midi_sha256": ContentCache.hash_file(m) if m else None,
                    "skyline_length": len(extract_skyline(m)) if m else 0,
                }

            melodic = {"status": "ok", "a": side(ext_a), "b": side(ext_b)}

            if ext_a["midi"] is None or ext_b["midi"] is None:
                melodic["status"] = "failed"
                melodic["reason"] = (
                    "Transcrição MIDI indisponível: verifique se basic-pitch está instalado no servidor "
                    "ou envie arquivos .mid/.midi diretamente."
                )
                _emit_progress(
                    progress_enabled, "smith_waterman", "error", 100, "MIDI indisponível"
                )
                exit_code = 3
            else:
                _emit_progress(
                    progress_enabled,
                    "smith_waterman",
                    "running",
                    50,
                    "Executando alinhamento Smith-Waterman",
                )
                extracted_notes_a = extract_skyline_notes(ext_a["midi"])
                extracted_notes_b = extract_skyline_notes(ext_b["midi"])
                sim = melodic_similarity(ext_a["midi"], ext_b["midi"], cache)
                melodic["similarity"] = sim

                calibration = None
                if args.calibration_pairs:
                    pairs = load_calibration_pairs_json(
                        args.calibration_pairs.read_text(encoding="utf-8")
                    )
                    calibration = calibrate_threshold(pairs, cache, alpha=args.alpha)
                melodic["calibration"] = calibration

                if calibration and calibration["calibration_valid"]:
                    melodic["decision"] = (
                        "above_threshold"
                        if sim["score"] > calibration["threshold"]
                        else "below_threshold"
                    )
                else:
                    melodic["decision"] = "uncalibrated"
                if sim["skyline_a_length"] < 8 or sim["skyline_b_length"] < 8:
                    melodic["warning"] = "skyline curto (<8 notas): score pouco informativo"
                _emit_progress(progress_enabled, "smith_waterman", "completed", 100, "Concluído")

        versions = detect_versions()

        def target(title, artist, year, rec, deezer, gate, acr, audio_sha):
            return {
                "title": title,
                "artist": artist,
                "year": year,
                "mbid": rec.mbid if rec else None,
                "isrcs": rec.isrcs if rec else None,
                "iswcs": rec.iswcs if rec else None,
                "composers": rec.composers if rec else None,
                "deezer": deezer,
                "acoustid_gate": bool(gate),
                "acrcloud": asdict(acr) if acr else None,
                "sha256": audio_sha,
            }

        report = {
            "generated_at": datetime.now(UTC).isoformat(),
            "identity_stage": identity,
            "target_a": target(
                args.title_a,
                args.artist_a,
                args.year_a,
                rec_a,
                deezer_a,
                gate_a,
                acr_a,
                sha_a,
            ),
            "target_b": target(
                args.title_b,
                args.artist_b,
                args.year_b,
                rec_b,
                deezer_b,
                gate_b,
                acr_b,
                sha_b,
            ),
            "similarity": {
                "clap_cosine": clap_sim,
                "clap_available": clap_a is not None and clap_b is not None,
                "melodic": melodic,
            },
            "manifest": build_manifest(
                targets=[
                    {"id": "A", "title": args.title_a, "artist": args.artist_a},
                    {"id": "B", "title": args.title_b, "artist": args.artist_b},
                ],
                config=CONFIG,
                versions=versions,
            ),
            "script_sha256": ContentCache.hash_file(Path(__file__)),
        }

        report["report_hash"] = ContentCache.hash_text(canonical(report))

        args.out.write_text(json.dumps(report, indent=2, ensure_ascii=False, allow_nan=False))
        if args.notes_out is not None:
            args.notes_out.write_text(
                json.dumps(
                    {"notes_a": extracted_notes_a, "notes_b": extracted_notes_b},
                    indent=2,
                    ensure_ascii=False,
                    allow_nan=False,
                )
            )
        log.info("Relatório gravado: %s", args.out)
        log.info("report_hash: %s", report["report_hash"])

        return exit_code

    finally:
        cache.close()
        if tmp_ctx is not None:
            tmp_ctx.cleanup()


if __name__ == "__main__":
    sys.exit(main())
