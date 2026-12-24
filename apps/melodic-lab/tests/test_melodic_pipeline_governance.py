"""Testes de consumidor para governança de TTL do ContentCache e calibração conformal."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import re
import unicodedata
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

MELODIC_LAB_DIR = Path(__file__).resolve().parents[1]
PIPELINE_PATH = MELODIC_LAB_DIR / "arkhe_melodic_pipeline.py"

SENSITIVE_CONFIG_KEYS = frozenset(
    {
        "acoustid_api_key",
        "acrcloud_access_key",
        "acrcloud_access_secret",
        "acrcloud_token",
    }
)

MELODIC_LAB_SECRET_SCAN_ARTIFACTS = (
    "arkhe_config.json",
    "arkhe_report.json",
    "README.md",
)

BLOCKED_SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "jwt_token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
    (
        "non_empty_json_credential",
        re.compile(
            r'"(?:acoustid_api_key|acrcloud_token|acrcloud_access_key|acrcloud_access_secret)"'
            r'\s*:\s*"[^"\s][^"]*"'
        ),
    ),
    (
        "readme_acoustid_inline_key",
        re.compile(r"(?i)acoustid[^\n]*chave\s+`[A-Za-z0-9_-]{6,}`"),
    ),
    (
        "readme_acrcloud_subject_id",
        re.compile(r"(?i)\bsubject\s+`?\d{5,}`?"),
    ),
)

# Digests SHA-256 de identificadores/credenciais expostos anteriormente, evitando
# versionar os valores em texto claro no próprio teste.
BLOCKED_SECRET_TOKEN_SHA256: dict[str, str] = {
    "44504264cee8c7b2b2a35d746b4175d36a87eb5a5e468ce5df71c1ae4327b0ab": "exposed_acoustid_api_key",
    "c741c25901d67ffc3aac532db0905bed6890485ba5cfad6f1a2b66aaaaaf7c43": "exposed_acrcloud_subject",
}


def _load_pipeline_module():
    spec = importlib.util.spec_from_file_location("arkhe_melodic_pipeline", PIPELINE_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_content_cache_enforces_ttl_and_purge_expired(tmp_path: Path) -> None:
    """Falha imediatamente se o TTL de ContentCache ou purge_expired forem removidos."""
    pipeline = _load_pipeline_module()

    assert pipeline.CONFIG["cache_ttl_seconds"] == 2_592_000

    db_path = tmp_path / "cache.sqlite"
    cache = pipeline.ContentCache(str(db_path), ttl_seconds=60)
    try:
        base_now = datetime(2026, 10, 10, 12, 0, 0, tzinfo=UTC)

        # Insere entrada válida e entrada expirada diretamente com timestamps controlados.
        cache.conn.execute(
            "INSERT OR REPLACE INTO cache (key, value, created_at) VALUES (?, ?, ?)",
            (
                "fresh_key",
                json.dumps({"score": 0.91}),
                (base_now - timedelta(seconds=30)).isoformat(),
            ),
        )
        cache.conn.execute(
            "INSERT OR REPLACE INTO cache (key, value, created_at) VALUES (?, ?, ?)",
            (
                "expired_key",
                json.dumps({"score": 0.12}),
                (base_now - timedelta(seconds=61)).isoformat(),
            ),
        )
        cache.conn.commit()

        assert cache.get("fresh_key", now_utc=base_now) == {"score": 0.91}
        assert cache.get("expired_key", now_utc=base_now) is None

        # A leitura expirada deve remover a linha da tabela SQLite.
        remaining_expired = cache.conn.execute(
            "SELECT COUNT(*) FROM cache WHERE key = ?",
            ("expired_key",),
        ).fetchone()[0]
        assert remaining_expired == 0

        # Insere novas entradas expiradas + timestamp corrompido (fail-closed) para purge_expired.
        cache.conn.executemany(
            "INSERT OR REPLACE INTO cache (key, value, created_at) VALUES (?, ?, ?)",
            [
                (
                    "stale_1",
                    json.dumps({"score": 0.2}),
                    (base_now - timedelta(seconds=120)).isoformat(),
                ),
                (
                    "stale_2",
                    json.dumps({"score": 0.3}),
                    (base_now - timedelta(days=31)).isoformat(),
                ),
                ("corrupt_ts", json.dumps({"score": 0.4}), "timestamp-invalido"),
            ],
        )
        cache.conn.commit()

        purged = cache.purge_expired(now_utc=base_now)
        assert purged == 3
        assert cache.purge_expired(now_utc=base_now) == 0

        keys = [
            row[0] for row in cache.conn.execute("SELECT key FROM cache ORDER BY key").fetchall()
        ]
        assert keys == ["fresh_key"]
    finally:
        cache.close()


def test_calibrate_threshold_prevents_work_group_leakage_and_validates_schema(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Falha imediatamente se a validação fail-closed ou o isolamento de grupos forem removidos."""
    pipeline = _load_pipeline_module()

    # 1. Validação fail-closed de schema em calibration_pairs.json.
    real_pairs = json.loads(
        (MELODIC_LAB_DIR / "calibration_pairs.json").read_text(encoding="utf-8")
    )
    validated_real = pipeline.validate_calibration_pairs(real_pairs)
    assert len(validated_real) == len(real_pairs)

    invalid_payloads = [
        None,
        {},
        [],
        ["nao-e-objeto"],
        [{"midi_a": "a.mid", "midi_b": "b.mid"}],  # label ausente
        [{"label": "invalido", "midi_a": "a.mid", "midi_b": "b.mid"}],  # label inválido
        [{"label": "negative", "midi_a": "a.mid"}],  # midi_b ausente
        [{"label": "negative", "midi_b": "b.mid"}],  # midi_a ausente
        [{"label": "negative", "midi_a": "", "midi_b": "b.mid"}],  # path vazio
        [{"label": "positive", "midi_a": "a.mid", "midi_b": "   "}],  # path apenas espaços
    ]
    for payload in invalid_payloads:
        with pytest.raises(ValueError):
            pipeline.validate_calibration_pairs(payload)

    # 2. Isolamento por componentes conexos de obras (sem vazamento entre cal_neg e val_neg).
    pairs_multi_component = pipeline.validate_calibration_pairs(
        [
            {"label": "positive", "midi_a": "pos_a.mid", "midi_b": "pos_b.mid"},
            # Componente conexo 1: cadeia w1 -- w2 -- w3 -- w4 (3 pares compartilhando obras)
            {"label": "negative", "midi_a": "w1.mid", "midi_b": "w2.mid"},
            {"label": "negative", "midi_a": "w2.mid", "midi_b": "w3.mid"},
            {"label": "negative", "midi_a": "w3.mid", "midi_b": "w4.mid"},
            # Componente conexo 2: isolado
            {"label": "negative", "midi_a": "w5.mid", "midi_b": "w6.mid"},
            # Componente conexo 3: isolado
            {"label": "negative", "midi_a": "w7.mid", "midi_b": "w8.mid"},
        ]
    )

    for seed in range(10):
        evaluated_pairs: list[tuple[str, str]] = []

        def fake_similarity(midi_a: Path, midi_b: Path, cache=None) -> dict:
            pair_key = (str(midi_a), str(midi_b))
            evaluated_pairs.append(pair_key)
            score = 0.95 if pair_key == ("pos_a.mid", "pos_b.mid") else 0.15
            return {"score": score}

        monkeypatch.setattr(pipeline, "melodic_similarity", fake_similarity)
        result = pipeline.calibrate_threshold(
            pairs_multi_component,
            cache=None,
            fraction=0.5,
            alpha=0.25,
            seed=seed,
        )

        n_cal = result["n_calibration"]
        n_pos = result["n_positives"]
        n_val_neg = result["n_validation_negatives"]
        assert n_cal > 0
        assert n_val_neg > 0
        assert n_cal + n_val_neg == 5

        cal_pairs = evaluated_pairs[:n_cal]
        val_neg_pairs = evaluated_pairs[n_cal + n_pos :]
        assert len(val_neg_pairs) == n_val_neg

        cal_works = {work for pair in cal_pairs for work in pair}
        val_works = {work for pair in val_neg_pairs for work in pair}
        assert cal_works.isdisjoint(val_works), (
            f"Vazamento de obra detectado no seed={seed}: {cal_works & val_works}"
        )

    # 3. Fail-closed quando todos os negativos pertencem a um único componente conexo.
    pairs_single_component = pipeline.validate_calibration_pairs(
        [
            {"label": "positive", "midi_a": "pos_a.mid", "midi_b": "pos_b.mid"},
            {"label": "negative", "midi_a": "shared.mid", "midi_b": "obra_1.mid"},
            {"label": "negative", "midi_a": "shared.mid", "midi_b": "obra_2.mid"},
            {"label": "negative", "midi_a": "obra_2.mid", "midi_b": "obra_3.mid"},
        ]
    )
    rejected = pipeline.calibrate_threshold(pairs_single_component, cache=None, alpha=0.05, seed=0)
    assert rejected["calibration_valid"] is False
    assert rejected["reason"] == "REJECTED_LEAKAGE: obras compartilhadas impedem split disjunto"


def test_no_committed_secrets_in_melodic_lab_artifacts() -> None:
    """Falha imediatamente se segredos ou identificadores expostos retornarem aos artefatos."""
    violations: list[str] = []

    for rel_path in MELODIC_LAB_SECRET_SCAN_ARTIFACTS:
        artifact_path = MELODIC_LAB_DIR / rel_path
        assert artifact_path.exists(), f"Artefato esperado ausente: {rel_path}"
        content = artifact_path.read_text(encoding="utf-8")

        for pattern_name, pattern in BLOCKED_SECRET_PATTERNS:
            if pattern.search(content):
                violations.append(f"{rel_path}: padrão bloqueado detectado ({pattern_name})")

        for token in set(re.findall(r"[A-Za-z0-9_-]{6,}", content)):
            digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
            if digest in BLOCKED_SECRET_TOKEN_SHA256:
                label = BLOCKED_SECRET_TOKEN_SHA256[digest]
                violations.append(f"{rel_path}: credencial/identificador exposto ({label})")

    config_data = json.loads((MELODIC_LAB_DIR / "arkhe_config.json").read_text(encoding="utf-8"))
    for key in sorted(SENSITIVE_CONFIG_KEYS):
        value = config_data.get(key)
        if value not in (None, ""):
            violations.append(f"arkhe_config.json: campo sensível '{key}' deve permanecer vazio")

    report_data = json.loads((MELODIC_LAB_DIR / "arkhe_report.json").read_text(encoding="utf-8"))
    manifest_config = report_data.get("manifest", {}).get("config", {})
    leaked_manifest_keys = sorted(SENSITIVE_CONFIG_KEYS & set(manifest_config.keys()))
    if leaked_manifest_keys:
        violations.append(
            f"arkhe_report.json: manifest.config não deve conter chaves sensíveis: {leaked_manifest_keys}"
        )

    assert not violations, "Segredos versionados detectados em apps/melodic-lab:\n- " + "\n- ".join(
        violations
    )


def test_canonical_enforces_utf8_nfc_jcs_rejects_nan_and_nfc_key_collisions() -> None:
    """Falha se canonical() emitir NaN/Infinity, divergir NFC vs NFD ou aceitar colisão pós-NFC."""
    pipeline = _load_pipeline_module()

    nfc_title = unicodedata.normalize("NFC", "extração_café")
    nfd_title = unicodedata.normalize("NFD", "extração_café")
    assert nfc_title != nfd_title

    nfc_key = unicodedata.normalize("NFC", "título")
    nfd_key = unicodedata.normalize("NFD", "título")
    assert nfc_key != nfd_key

    # 1. Equivalência estrita UTF-8 -> NFC -> JCS entre NFC e NFD (chaves, valores e listas).
    payload_nfc = {nfc_key: nfc_title, "nested": [{"obra": nfc_title}]}
    payload_nfd = {nfd_key: nfd_title, "nested": [{"obra": nfd_title}]}
    canon_nfc = pipeline.canonical(payload_nfc)
    canon_nfd = pipeline.canonical(payload_nfd)
    assert canon_nfc == canon_nfd
    assert pipeline.sha256_text(canon_nfc) == pipeline.sha256_text(canon_nfd)

    # 2. Rejeição fail-closed de valores não finitos (NaN, +Inf, -Inf) — inclusive aninhados.
    for bad_payload in (
        {"score": float("nan")},
        {"score": float("inf")},
        {"score": float("-inf")},
        {"nested": [1.0, float("nan")]},
    ):
        with pytest.raises(ValueError):
            pipeline.canonical(bad_payload)

    # 3. Rejeição fail-closed de colisão de chaves após normalização NFC.
    with pytest.raises(ValueError):
        pipeline.canonical({nfc_key: 1, nfd_key: 2})

    # 4. Rejeição fail-closed de string UTF-8 inválida (surrogate isolado).
    with pytest.raises(ValueError):
        pipeline.canonical({"bad": "\ud800"})


def test_content_cache_rejects_non_finite_ttl_and_enforces_purge_expired(tmp_path: Path) -> None:
    """Falha se ContentCache aceitar NaN/+Inf/-Inf como TTL, evitando bypass de purge_expired."""
    pipeline = _load_pipeline_module()

    db_path = tmp_path / "cache_non_finite.sqlite"
    for invalid_ttl in (float("nan"), float("inf"), float("-inf"), -1, -0.5, True, False, "60"):
        with pytest.raises(ValueError):
            pipeline.ContentCache(str(db_path), ttl_seconds=invalid_ttl)

    # Garante que TTL finito válido continua aplicando expiração e purge_expired.
    cache = pipeline.ContentCache(str(db_path), ttl_seconds=30.0)
    try:
        now = datetime(2026, 10, 10, 12, 0, 0, tzinfo=UTC)
        cache.conn.execute(
            "INSERT OR REPLACE INTO cache (key, value, created_at) VALUES (?, ?, ?)",
            ("old_entry", json.dumps({"score": 0.5}), "2000-01-01T00:00:00+00:00"),
        )
        cache.conn.commit()
        assert cache._is_expired("2000-01-01T00:00:00+00:00", now) is True
        assert cache.purge_expired(now_utc=now) == 1
    finally:
        cache.close()


def test_calibrate_threshold_rejects_nfc_nfd_work_group_leakage_and_unknown_keys() -> None:
    """Falha se calibrate_threshold vazar obras NFC/NFD ou schema aceitar chaves fora da allowlist."""
    pipeline = _load_pipeline_module()

    assert pipeline.ALLOWED_CALIBRATION_PAIR_KEYS == frozenset(
        {"label", "midi_a", "midi_b", "audio_a", "audio_b", "name_a", "name_b"}
    )
    assert pipeline.REQUIRED_CALIBRATION_LABELS == frozenset({"positive", "negative"})

    # 1. Rejeição de chaves desconhecidas, placeholders e name_a/name_b vazios em validate_calibration_pairs.
    invalid_schema_payloads = [
        [
            {
                "label": "negative",
                "midi_a": "a.mid",
                "midi_b": "b.mid",
                "rogue_untyped": "TODO",
            }
        ],
        [
            {
                "label": "positive",
                "midi_a": "a.mid",
                "midi_b": "b.mid",
                "name_a": "   ",
            }
        ],
        [
            {
                "label": "positive",
                "midi_a": "a.mid",
                "midi_b": "b.mid",
                "name_b": 123,
            }
        ],
        [
            {
                "label": "negative",
                "midi_a": "a.mid",
                "midi_b": "b.mid",
                unicodedata.normalize("NFC", "café"): "x",
                unicodedata.normalize("NFD", "café"): "y",
            }
        ],
    ]
    for payload in invalid_schema_payloads:
        with pytest.raises(ValueError):
            pipeline.validate_calibration_pairs(payload)

    # 2. Normalização NFC em validate_calibration_pairs preserva equivalência.
    work_nfc = unicodedata.normalize("NFC", "canção_1.mid")
    work_nfd = unicodedata.normalize("NFD", "canção_1.mid")
    assert work_nfc != work_nfd

    validated_nfd = pipeline.validate_calibration_pairs(
        [
            {
                "label": "negative",
                "midi_a": work_nfd,
                "midi_b": "obra_2.mid",
                "name_a": unicodedata.normalize("NFD", "Canção 1"),
            }
        ]
    )
    assert validated_nfd[0]["midi_a"] == work_nfc
    assert validated_nfd[0]["name_a"] == unicodedata.normalize("NFC", "Canção 1")

    # 3. Fail-closed em calibrate_threshold() mesmo recebendo pares brutos NFC vs NFD.
    raw_nfc_nfd_pairs = [
        {"label": "positive", "midi_a": "pos_a.mid", "midi_b": "pos_b.mid"},
        {"label": "negative", "midi_a": work_nfc, "midi_b": "obra_2.mid"},
        {"label": "negative", "midi_a": work_nfd, "midi_b": "obra_3.mid"},
    ]
    rejected = pipeline.calibrate_threshold(raw_nfc_nfd_pairs, cache=None, alpha=0.05, seed=0)
    assert rejected["calibration_valid"] is False
    assert rejected["reason"] == "REJECTED_LEAKAGE: obras compartilhadas impedem split disjunto"
