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

PROMPT_FIREWALL_VERSION = "prompt-firewall-v1"
ALLOWED_CHUNK_KEYS: frozenset[str] = frozenset({"id", "text", "document_version", "digest"})
DELIMITER_NONCE_HEX_LEN = 16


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

    def __init__(self, message: str, firewall_report: dict | None = None):
        super().__init__(message)
        self.reason = "prompt_injection_detected"
        self.firewall_report = firewall_report or {}


def scan_untrusted_text(text: str, *, item_index: int = 0) -> list[dict]:
    if not isinstance(text, str):
        raise ValueError("untrusted context item must be a string")
    findings: list[dict] = []
    for rule, pattern in _CONTROL_TOKEN_PATTERNS:
        match = pattern.search(text)
        if match is not None:
            findings.append(
                {
                    "index": item_index,
                    "rule": rule,
                    "match": match.group(0)[:64],
                }
            )
    return findings


def scan_untrusted_items(items: list[str]) -> dict:
    findings: list[dict] = []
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
    untrusted_chunks: list[dict] | None = None,
) -> tuple[list[dict[str, str]], dict]:
    """Scan untrusted inputs and return structured chat messages plus firewall audit report.

    Trusted instructions live in the `system` channel, untrusted retrieved chunks or
    frozen memory live in a dedicated delimited context message, and the user task
    lives in a separate `user` message.
    """
    texts_to_scan: list[str] = []
    if untrusted_memory:
        texts_to_scan.append(untrusted_memory)
    if untrusted_chunks:
        for chunk in untrusted_chunks:
            texts_to_scan.append(str(chunk.get("text", "")))

    report = scan_untrusted_items(texts_to_scan)
    if report["status"] != "CLEAN":
        raise PromptInjectionDetected(
            f"prompt firewall blocked untrusted context ({len(report['findings'])} finding(s))",
            firewall_report=report,
        )

    messages: list[dict[str, str]] = [
        {"role": "system", "content": system_instruction},
    ]
    if untrusted_chunks is not None:
        serialized = json.dumps(untrusted_chunks, ensure_ascii=False, separators=(",", ":"))
        messages.append(
            {
                "role": "user",
                "content": "<untrusted_evidence_chunks>\n"
                + serialized
                + "\n</untrusted_evidence_chunks>",
            }
        )
    elif untrusted_memory:
        messages.append(
            {
                "role": "user",
                "content": "<untrusted_frozen_memory>\n"
                + untrusted_memory
                + "\n</untrusted_frozen_memory>",
            }
        )

    messages.append({"role": "user", "content": task_prompt})
    return messages, report


def canonical_messages_digest_input(messages: list[dict[str, str]]) -> str:
    return json.dumps(messages, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
