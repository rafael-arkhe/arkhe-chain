"""Testes de consumidor para governança de TTL do ContentCache e calibração conformal."""

from __future__ import annotations

import importlib.util
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

MELODIC_LAB_DIR = Path(__file__).resolve().parents[1]
PIPELINE_PATH = MELODIC_LAB_DIR / "arkhe_melodic_pipeline.py"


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
