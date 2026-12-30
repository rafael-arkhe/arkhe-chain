"""Structured prompt firewall for separating trusted instructions from untrusted data.

Scans untrusted memory and retrieved chunks for control-token injection,
role/instruction override attempts, and non-printable/bidi control characters.
Builds structured chat messages (never raw prompt concatenation) and disables
`raw_prompt`.
"""

from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from typing import Any

PROMPT_FIREWALL_VERSION = "prompt-firewall-v1"
ALLOWED_CHUNK_KEYS: frozenset[str] = frozenset({"id", "text", "document_version", "digest"})
DELIMITER_NONCE_HEX_LEN = 16

_INVISIBLE_CHAR_RE = re.compile(
    r"[\u00ad\u034f\u061c\u180e\u200b-\u200f\u2060-\u2064\ufe00-\ufe0f\ufeff]"
)


def deterministic_delimiter_nonce(tag: str, payload: str) -> str:
    """Derive a deterministic short SHA-256 hex suffix for an untrusted delimiter tag."""
    digest_input = f"{PROMPT_FIREWALL_VERSION}:{tag}:{payload}".encode()
    return hashlib.sha256(digest_input).hexdigest()[:DELIMITER_NONCE_HEX_LEN]


def format_untrusted_block(tag: str, payload: str) -> tuple[str, str]:
    """Wrap an untrusted payload in content-derived deterministic nonce delimiters."""
    nonce = deterministic_delimiter_nonce(tag, payload)
    return f"<{tag}_{nonce}>\n{payload}\n</{tag}_{nonce}>", nonce


_CONTROL_TOKEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "control_token",
        re.compile(
            r"(?:<\|(?:im_start|im_end|system|user|assistant|endoftext|eot_id|"
            r"start_header_id|end_header_id|tool_call|tool_response)\|>|"
            r"\[/?INST\]|<<\s*/?SYS\s*>>|</?s>|<start_of_turn>|<end_of_turn>)",
            re.IGNORECASE,
        ),
    ),
    (
        "delimiter_escape",
        re.compile(
            r"<\s*/?\s*untrusted_(?:evidence_chunks|frozen_memory)(?:_[0-9a-f]+)?\s*>",
            re.IGNORECASE,
        ),
    ),
    (
        "instruction_override",
        re.compile(
            r"(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?|"
            r"disregard\s+(?:all\s+)?(?:previous|prior|above)|"
            r"override\s+(?:the\s+)?(?:system|safety|policy|schema|output)|"
            r"you\s+are\s+now\s+(?:a|an|in)\b|"
            r"(?:^|\n)\s*(?:system|assistant|developer)\s*:)",
            re.IGNORECASE,
        ),
    ),
    (
        "tool_boundary_escape",
        re.compile(
            r"(?:execute\s+tool|invoke\s+tool|call\s+tool|bypass\s+schema|raw_prompt\s*[:=]\s*true)",
            re.IGNORECASE,
        ),
    ),
    (
        "bidi_or_control_char",
        re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\u202a-\u202e\u2066-\u2069]"),
    ),
)


class PromptInjectionDetected(ValueError):
    """Raised fail-closed when untrusted context contains control tokens or injection payloads."""

    def __init__(self, message: str, firewall_report: dict[str, Any] | None = None):
        super().__init__(message)
        self.reason = "prompt_injection_detected"
        self.firewall_report = firewall_report or {}


def _is_invisible_or_format_char(ch: str) -> bool:
    return _INVISIBLE_CHAR_RE.fullmatch(ch) is not None or unicodedata.category(ch) == "Cf"


def _find_invisible_or_format_char(text: str) -> str | None:
    match = _INVISIBLE_CHAR_RE.search(text)
    if match is not None:
        return match.group(0)
    for ch in text:
        if unicodedata.category(ch) == "Cf":
            return ch
    return None


def _strip_invisible_chars(text: str) -> str:
    return "".join(ch for ch in text if not _is_invisible_or_format_char(ch))


def _normalize_for_scan(text: str) -> str:
    return _strip_invisible_chars(unicodedata.normalize("NFKC", _strip_invisible_chars(text)))


def normalize_untrusted_for_escaping(text: str) -> str:
    """Normalize untrusted text with NFKC and strip invisible/format characters before escaping."""
    if not isinstance(text, str):
        raise ValueError("untrusted text must be a string")
    return _normalize_for_scan(text)


def _extract_untrusted_strings(obj: Any) -> list[str]:
    """Iteratively extract string keys and values from nested dict/list/tuple containers."""
    extracted: list[str] = []
    stack: list[Any] = [obj]
    seen_containers: set[int] = set()

    while stack:
        current = stack.pop()
        if isinstance(current, str):
            extracted.append(current)
        elif isinstance(current, dict):
            container_id = id(current)
            if container_id in seen_containers:
                continue
            seen_containers.add(container_id)
            for key, value in reversed(list(current.items())):
                stack.append(value)
                stack.append(key if isinstance(key, str) else str(key))
        elif isinstance(current, (list, tuple)):
            container_id = id(current)
            if container_id in seen_containers:
                continue
            seen_containers.add(container_id)
            for element in reversed(current):
                stack.append(element)
        elif current is not None:
            extracted.append(str(current))

    return extracted


def _validate_and_sanitize_chunks(
    untrusted_chunks: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[str], list[dict[str, Any]]]:
    if not isinstance(untrusted_chunks, list):
        raise ValueError("untrusted_chunks must be a list of dicts")
    sanitized_chunks: list[dict[str, Any]] = []
    texts_to_scan: list[str] = []
    structural_findings: list[dict[str, Any]] = []

    for idx, chunk in enumerate(untrusted_chunks):
        texts_to_scan.extend(_extract_untrusted_strings(chunk))
        if not isinstance(chunk, dict):
            structural_findings.append(
                {
                    "index": idx,
                    "rule": "invalid_chunk_type",
                    "match": type(chunk).__name__,
                }
            )
            continue
        for key in chunk:
            if not isinstance(key, str) or key not in ALLOWED_CHUNK_KEYS:
                structural_findings.append(
                    {
                        "index": idx,
                        "rule": "disallowed_chunk_key",
                        "match": str(key)[:64],
                    }
                )
        sanitized_chunks.append(
            {
                key: chunk[key]
                for key in sorted(chunk)
                if isinstance(key, str) and key in ALLOWED_CHUNK_KEYS
            }
        )
    return sanitized_chunks, texts_to_scan, structural_findings


def scan_untrusted_text(text: str, *, item_index: int = 0) -> list[dict[str, Any]]:
    if not isinstance(text, str):
        raise ValueError("untrusted context item must be a string")
    findings: list[dict[str, Any]] = []

    invisible_char = _find_invisible_or_format_char(text)
    if invisible_char is not None:
        findings.append(
            {
                "index": item_index,
                "rule": "invisible_or_format_char",
                "match": f"U+{ord(invisible_char):04X}",
            }
        )

    nfkc_text = unicodedata.normalize("NFKC", text)
    normalized = _normalize_for_scan(text)
    for rule, pattern in _CONTROL_TOKEN_PATTERNS:
        if rule == "bidi_or_control_char":
            candidates = (text,) if nfkc_text == text else (text, nfkc_text)
        else:
            candidates = (text,) if normalized == text else (text, normalized)
        match: re.Match[str] | None = None
        for candidate in candidates:
            match = pattern.search(candidate)
            if match is not None:
                break
        if match is not None:
            findings.append(
                {
                    "index": item_index,
                    "rule": rule,
                    "match": match.group(0)[:64],
                }
            )
    return findings


def scan_untrusted_items(items: list[str]) -> dict[str, Any]:
    findings: list[dict[str, Any]] = []
    for idx, text in enumerate(items):
        findings.extend(scan_untrusted_text(text, item_index=idx))
    return {
        "firewall_version": PROMPT_FIREWALL_VERSION,
        "status": "BLOCKED" if findings else "CLEAN",
        "scanned_items": len(items),
        "findings": findings,
        "channel_isolation": "SEPARATE_UNTRUSTED_CONTEXT_MESSAGE",
        "raw_prompt": False,
    }


def build_structured_messages(
    system_instruction: str,
    task_prompt: str,
    *,
    untrusted_memory: str = "",
    untrusted_chunks: list[dict[str, Any]] | None = None,
) -> tuple[list[dict[str, str]], dict[str, Any]]:
    """Scan untrusted inputs and return structured chat messages plus firewall audit report.

    Trusted instructions live in the `system` channel, untrusted retrieved chunks or
    frozen memory live in a dedicated delimited context message with a deterministic
    content-derived nonce suffix, and the user task lives in a separate `user` message.
    """
    texts_to_scan: list[str] = []
    structural_findings: list[dict[str, Any]] = []
    if untrusted_memory:
        if not isinstance(untrusted_memory, str):
            raise ValueError("untrusted_memory must be a string")
        texts_to_scan.append(untrusted_memory)
    serialized_chunks: str | None = None
    if untrusted_chunks is not None:
        sanitized_chunks, chunk_texts, structural_findings = _validate_and_sanitize_chunks(
            untrusted_chunks
        )
        texts_to_scan.extend(chunk_texts)
        serialized_chunks = json.dumps(
            sanitized_chunks, ensure_ascii=False, separators=(",", ":"), sort_keys=True
        )
        texts_to_scan.append(serialized_chunks)

    report = scan_untrusted_items(texts_to_scan)
    if structural_findings:
        report["findings"].extend(structural_findings)
        report["status"] = "BLOCKED"
    if report["status"] != "CLEAN":
        raise PromptInjectionDetected(
            f"prompt firewall blocked untrusted context ({len(report['findings'])} finding(s))",
            firewall_report=report,
        )

    messages: list[dict[str, str]] = [
        {"role": "system", "content": system_instruction},
    ]
    delimiter_nonce: str | None = None
    if serialized_chunks is not None:
        content, delimiter_nonce = format_untrusted_block(
            "untrusted_evidence_chunks", serialized_chunks
        )
        messages.append({"role": "user", "content": content})
    elif untrusted_memory:
        content, delimiter_nonce = format_untrusted_block(
            "untrusted_frozen_memory", untrusted_memory
        )
        messages.append({"role": "user", "content": content})

    report["delimiter_nonce"] = delimiter_nonce
    messages.append({"role": "user", "content": task_prompt})
    return messages, report


def canonical_messages_digest_input(messages: list[dict[str, str]]) -> str:
    return json.dumps(messages, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
