"""Testa a atestacao de progresso. A prova e a FALHA apos cada violacao.

    python -I test_attest.py

Cobre o que uma credencial de aluno precisa resistir:
  - alterar a confianca depois de ver o veredito (o ataque que mata calibracao)
  - promover um erro a acerto
  - apagar uma tentativa ruim
  - reordenar o historico
  - forjar a raiz de confianca
  - provar inclusao de uma tentativa sem revelar as outras
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import os
import re
import sys
import types
import unittest
from pathlib import Path

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = Path(HERE).resolve().parents[1]
CURRICULUM_PATH = REPO_ROOT / "docs" / "learning" / "AI-CURRICULUM-SDE.md"
for _extra_path in (
    HERE,
    str(REPO_ROOT / "python" / "arkhe-attestation" / "src"),
    str(REPO_ROOT / "python" / "arkhe-native" / "python"),
):
    if os.path.isdir(_extra_path) and _extra_path not in sys.path:
        sys.path.insert(0, _extra_path)


def _install_pure_python_test_doubles() -> tuple[bool, bool]:
    """Injeta dubles deterministas apenas nos testes quando `arkhe_native` esta ausente."""
    has_real_native = False
    has_real_blake3 = False
    has_real_attestation = False
    try:
        import arkhe_native  # noqa: F401

        has_real_native = True
        has_real_blake3 = True
    except (ModuleNotFoundError, ImportError):
        for _mod_name in [
            m for m in sys.modules if m == "arkhe_native" or m.startswith("arkhe_native.")
        ]:
            sys.modules.pop(_mod_name, None)
        try:
            import blake3

            def _hash_hex(data: bytes) -> str:
                return blake3.blake3(data).hexdigest()

            has_real_blake3 = True
        except ModuleNotFoundError:

            def _hash_hex(data: bytes) -> str:
                return hashlib.sha256(data).hexdigest()

        class _StubMmrV2:
            def __init__(self) -> None:
                self._leaves: list[bytes] = []

            def append(self, leaf: bytes) -> None:
                self._leaves.append(bytes(leaf))

            def root_hex(self) -> str:
                return _hash_hex(b"|".join(self._leaves))

            def inclusion_proof(self, idx: int) -> dict:
                raise NotImplementedError("inclusion_proof requer arkhe_native compilado")

        def _stub_verify_mmr_v2_inclusion(*_args, **_kwargs) -> bool:
            raise NotImplementedError("verify_mmr_v2_inclusion requer arkhe_native compilado")

        native_mod = types.ModuleType("arkhe_native")
        native_mod.MmrV2 = _StubMmrV2
        native_mod.blake3_hex = _hash_hex
        native_mod.verify_mmr_v2_inclusion = _stub_verify_mmr_v2_inclusion
        sys.modules["arkhe_native"] = native_mod

    if has_real_native:
        try:
            import arkhe_attestation  # noqa: F401

            has_real_attestation = True
        except (ModuleNotFoundError, ImportError):
            pass

    if not has_real_attestation:
        for _mod_name in [
            m for m in sys.modules if m == "arkhe_attestation" or m.startswith("arkhe_attestation.")
        ]:
            sys.modules.pop(_mod_name, None)
        att_mod = types.ModuleType("arkhe_attestation")
        att_mod.BUNDLE_VERSION = 1

        class _StubAttestation:
            def __init__(self, **kwargs) -> None:
                self.name = kwargs.get("name", "")
                self.item_count = kwargs.get("item_count", 0)
                self.falsifier_count = kwargs.get("falsifier_count", 0)
                self.status = kwargs.get("status", "")
                self.artifact_hash = kwargs.get("artifact_hash", "")
                self.tree_commit = kwargs.get("tree_commit", "")
                self.counterexamples_executed = kwargs.get("counterexamples_executed", 0)
                self.record_hash = kwargs.get("record_hash", "")

            def compute_digest(self) -> str:
                payload = json.dumps(
                    {
                        "name": self.name,
                        "item_count": self.item_count,
                        "falsifier_count": self.falsifier_count,
                        "status": self.status,
                        "artifact_hash": self.artifact_hash,
                        "tree_commit": self.tree_commit,
                        "counterexamples_executed": self.counterexamples_executed,
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8")
                return hashlib.sha256(payload).hexdigest()

            def to_dict(self) -> dict:
                return {
                    "name": self.name,
                    "item_count": self.item_count,
                    "falsifier_count": self.falsifier_count,
                    "status": self.status,
                    "artifact_hash": self.artifact_hash,
                    "tree_commit": self.tree_commit,
                    "counterexamples_executed": self.counterexamples_executed,
                    "record_hash": self.record_hash,
                }

        class _StubSignedAttestation:
            def __init__(
                self,
                attestation: _StubAttestation,
                public_key: bytes,
                signature: bytes,
            ) -> None:
                self.attestation = attestation
                self.public_key = public_key
                self.signature = signature

            @classmethod
            def sign_ed25519(
                cls,
                att: _StubAttestation,
                _sec_key: bytes,
                pub_key: bytes,
            ) -> _StubSignedAttestation:
                sig = hashlib.sha256(pub_key + b"|" + att.compute_digest().encode("utf-8")).digest()
                return cls(att, pub_key, sig)

            def to_dict(self) -> dict:
                return {
                    "attestation": self.attestation.to_dict(),
                    "public_key": self.public_key.hex(),
                    "signature": self.signature.hex(),
                }

            @classmethod
            def from_dict(cls, data: dict) -> _StubSignedAttestation:
                if not isinstance(data, dict):
                    raise ValueError("signed_attestation invalido")
                att_data = data.get("attestation")
                if not isinstance(att_data, dict):
                    raise ValueError("attestation ausente")
                try:
                    pub = bytes.fromhex(data["public_key"])
                    sig = bytes.fromhex(data["signature"])
                except (KeyError, TypeError, ValueError) as exc:
                    raise ValueError("chave ou assinatura invalida") from exc
                return cls(_StubAttestation(**att_data), pub, sig)

        def _stub_evaluate_signed(env: _StubSignedAttestation, *, trusted_keys=None):
            if not trusted_keys or env.public_key not in trusted_keys:
                return types.SimpleNamespace(allowed=False)
            if env.attestation.status != "verified":
                return types.SimpleNamespace(allowed=False)
            expected_digest = env.attestation.compute_digest()
            if not hmac.compare_digest(env.attestation.record_hash, expected_digest):
                return types.SimpleNamespace(allowed=False)
            expected_sig = hashlib.sha256(
                env.public_key + b"|" + expected_digest.encode("utf-8")
            ).digest()
            return types.SimpleNamespace(allowed=hmac.compare_digest(env.signature, expected_sig))

        _key_counter = [0]

        def _stub_generate_ed25519_keypair():
            _key_counter[0] += 1
            sec = hashlib.sha256(f"stub-sec-{_key_counter[0]}".encode()).digest()
            pub = hashlib.sha256(b"stub-pub-" + sec).digest()
            return pub, sec

        att_mod.Attestation = _StubAttestation
        att_mod.SignedAttestation = _StubSignedAttestation
        att_mod.evaluate_signed = _stub_evaluate_signed
        att_mod.generate_ed25519_keypair = _stub_generate_ed25519_keypair
        sys.modules["arkhe_attestation"] = att_mod

    return has_real_blake3, has_real_attestation


HAS_REAL_BLAKE3, HAS_REAL_ATTESTATION = _install_pure_python_test_doubles()

_ATTEST_IMPORT_ERROR: ImportError | None = None
try:
    import attest_progress as A  # noqa: E402
    import scheduler as S  # noqa: E402
    from arkhe_native import MmrV2, verify_mmr_v2_inclusion  # noqa: E402
except ImportError as exc:  # pragma: no cover - exercitado apenas fora do ambiente nativo
    A = None  # type: ignore[assignment]
    S = None  # type: ignore[assignment]
    MmrV2 = None  # type: ignore[assignment]
    verify_mmr_v2_inclusion = None  # type: ignore[assignment]
    _ATTEST_IMPORT_ERROR = exc

REQUIRED_INTERVALS = ("D+1", "D+3", "D+7", "D+21")
EXPECTED_MODULES = tuple(f"{i:02d}" for i in range(1, 14))
MODULE_HEADING_RE = re.compile(r"^###\s+Módulo\s+(\d{2})\b.*$", re.MULTILINE)
CLAUSE_PATTERNS = {
    "cadencia_espacada": re.compile(
        r"^-\s+\*\*Cadência de repetição espaçada\b[^*]*:\*\*\s*(.+)$",
        re.MULTILINE,
    ),
    "recordacao_ativa_erro_nomeado": re.compile(
        r"^-\s+\*\*Recordação ativa por `erro_nomeado`:\*\*\s*(.+)$",
        re.MULTILINE,
    ),
    "checkpoint_feynman": re.compile(
        r"^-\s+\*\*Checkpoint Feynman:\*\*\s*(.+)$",
        re.MULTILINE,
    ),
    "tensoes_paradoxos": re.compile(
        r"^-\s+\*\*Tensões e paradoxos arquiteturais:\*\*\s*(.+)$",
        re.MULTILINE,
    ),
}
LEADERSHIP_HEADING = "## Liderança Epistêmica & Post-mortem sem Culpa"
LEADERSHIP_CLAUSE_PATTERNS = {
    "fato_vs_hipotese": re.compile(
        r"^-\s+\*\*Separação fato vs\. hipótese:\*\*\s*(.+)$",
        re.MULTILINE,
    ),
    "dissenso_produtivo": re.compile(
        r"^-\s+\*\*Registro de dissenso produtivo e alternativa minoritária:\*\*\s*(.+)$",
        re.MULTILINE,
    ),
    "dono_mitigacao_risco_residual": re.compile(
        r"^-\s+\*\*Dono de mitigação e risco residual explícito:\*\*\s*(.+)$",
        re.MULTILINE,
    ),
    "gatilho_escalonamento": re.compile(
        r"^-\s+\*\*Gatilho de escalonamento:\*\*\s*(.+)$",
        re.MULTILINE,
    ),
}

from specs import SPECS  # noqa: E402

_passed, _failed = [], []


def validate_curriculum_rubric(text: str) -> list[str]:
    """Valida a seção operacional e as 4 cláusulas obrigatórias nos 13 módulos."""
    errors: list[str] = []

    if "## Protocolo operacional:" not in text:
        errors.append("seção operacional ausente em AI-CURRICULUM-SDE.md")

    header = text.split("## Os 13 módulos", 1)[0]
    for interval in REQUIRED_INTERVALS:
        if interval not in header:
            errors.append(f"intervalo {interval} ausente na seção operacional")
    if "`erro_nomeado`" not in header:
        errors.append("protocolo de recordação ativa por `erro_nomeado` ausente no cabeçalho")
    if "Checkpoint Feynman" not in header:
        errors.append("schema de Checkpoint Feynman ausente no cabeçalho")
    if "Rubrica de tensões e paradoxos arquiteturais" not in header:
        errors.append("rubrica de tensões e paradoxos arquiteturais ausente no cabeçalho")

    matches = list(MODULE_HEADING_RE.finditer(text))
    found_modules = [m.group(1) for m in matches]
    missing_modules = [mod for mod in EXPECTED_MODULES if mod not in found_modules]
    if missing_modules:
        errors.append(f"módulos sem checkpoint: {', '.join(missing_modules)}")
    if len(found_modules) != len(set(found_modules)):
        errors.append("módulos duplicados na seção de checkpoints")

    for idx, match in enumerate(matches):
        mod_id = match.group(1)
        start = match.end()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(text)
        body = text[start:end]

        for clause_name, pattern in CLAUSE_PATTERNS.items():
            clause_match = pattern.search(body)
            if not clause_match or len(clause_match.group(1).strip()) < 20:
                errors.append(f"Módulo {mod_id}: cláusula '{clause_name}' ausente ou vazia")
                continue
            clause_text = clause_match.group(1)
            if clause_name == "cadencia_espacada":
                for interval in REQUIRED_INTERVALS:
                    if interval not in clause_text:
                        errors.append(
                            f"Módulo {mod_id}: intervalo {interval} ausente na cadência espaçada"
                        )
            elif clause_name == "checkpoint_feynman":
                if "contraexemplo" not in clause_text.lower():
                    errors.append(
                        f"Módulo {mod_id}: Checkpoint Feynman deve exigir contraexemplo concreto"
                    )

    return errors


def validate_epistemic_leadership_protocol(text: str) -> list[str]:
    """Valida a seção de Liderança Epistêmica & Post-mortem sem Culpa e suas 4 cláusulas."""
    errors: list[str] = []
    heading_match = re.search(
        rf"^{re.escape(LEADERSHIP_HEADING)}\s*$",
        text,
        flags=re.MULTILINE,
    )
    if heading_match is None:
        return [f"seção '{LEADERSHIP_HEADING}' ausente em AI-CURRICULUM-SDE.md"]

    after = text[heading_match.end() :]
    next_heading = re.search(r"^##\s+", after, flags=re.MULTILINE)
    section_body = after[: next_heading.start()] if next_heading else after

    for clause_name, pattern in LEADERSHIP_CLAUSE_PATTERNS.items():
        clause_match = pattern.search(section_body)
        if not clause_match or len(clause_match.group(1).strip()) < 20:
            errors.append(f"Liderança Epistêmica: cláusula '{clause_name}' ausente ou insuficiente")
    return errors


def test_curriculum_rubric(curriculum_path: Path = CURRICULUM_PATH) -> None:
    """Teste consumidor fail-closed para as 4 cláusulas dos 13 módulos do currículo."""
    text = curriculum_path.read_text(encoding="utf-8")
    errors = validate_curriculum_rubric(text)
    assert not errors, "Rubrica do currículo inválida:\n- " + "\n- ".join(errors)

    # Casos negativos (fail-closed): remover qualquer cláusula, marco ou módulo deve falhar.
    without_feynman = re.sub(
        r"^-\s+\*\*Checkpoint Feynman:\*\*.*$",
        "",
        text,
        count=1,
        flags=re.MULTILINE,
    )
    assert validate_curriculum_rubric(without_feynman), (
        "validador deve falhar ao remover Checkpoint Feynman"
    )

    mod01_match = re.search(r"^###\s+Módulo\s+01\b", text, flags=re.MULTILINE)
    assert mod01_match is not None
    mod01_idx = mod01_match.start()
    without_d21 = text[:mod01_idx] + re.sub(
        r"(-\s+\*\*Cadência de repetição espaçada\b[^*]*:\*\*[^\n]*)",
        lambda m: m.group(1).replace("D+21", "D+XX"),
        text[mod01_idx:],
        count=1,
    )
    assert validate_curriculum_rubric(without_d21), (
        "validador deve falhar ao remover intervalo D+21"
    )

    without_mod13 = text.split("\n### Módulo 13", 1)[0]
    assert validate_curriculum_rubric(without_mod13), "validador deve falhar ao remover o Módulo 13"


def check(name, cond, detail=""):
    (_passed if cond else _failed).append(name)
    print(f"  {'PASS' if cond else 'FAIL'}  {name}" + (f"  — {detail}" if detail else ""))


def build():
    if _ATTEST_IMPORT_ERROR is not None:
        raise _ATTEST_IMPORT_ERROR
    bank, fp = A.build_bank(os.path.join(HERE, "exercises", "exercises.json"))
    nodes, attempts, leaves = A.run_session(bank, fp, 48)
    ovb, _tree, pub_hex = A.build_ovb(bank, fp, nodes, attempts, leaves, seed=99)
    return ovb, leaves, pub_hex


class TestSpacedActiveRecall(unittest.TestCase):
    """Testes consumidores de repetição espaçada e recordação ativa por falso_aprovado."""

    def _make_bank(self):
        by_spec = {s["id"]: s for s in SPECS}
        return [
            {
                "item_id": "item-mastered",
                "spec": "clamp",
                "source": by_spec["clamp"]["source"],
                "correto": True,
                "tipo": "baseline",
                "erro_nomeado": None,
                "budget": 2000,
            },
            {
                "item_id": "item-falso-aprovado",
                "spec": "clamp",
                "source": (
                    "def clamp(n, lo, hi):\n"
                    "    if n < lo:\n"
                    "        return 0\n"
                    "    if n > hi:\n"
                    "        return hi\n"
                    "    return n"
                ),
                "correto": False,
                "tipo": "spec_fraca",
                "erro_nomeado": "constante 0 no lugar de lo",
                "budget": 2000,
            },
            {
                "item_id": "item-unseen",
                "spec": "binary_search",
                "source": by_spec["binary_search"]["source"],
                "correto": True,
                "tipo": "baseline",
                "erro_nomeado": None,
                "budget": 2000,
            },
        ]

    def test_falso_aprovado_requeued_before_mastered_items(self):
        bank = self._make_bank()
        sched = S.SpacedRepetitionScheduler(bank)

        # Item dominado passa pelo Feynman Gate duas vezes e ganha estabilidade/intervalo alto.
        valid_witness = S.FeynmanGateResult(passed=True, reason="testemunha_invariante_valida")
        s1 = sched.record_outcome(
            "item-mastered", step=0, acertou=True, reject_reason=None, feynman_result=valid_witness
        )
        s2 = sched.record_outcome(
            "item-mastered", step=1, acertou=True, reject_reason=None, feynman_result=valid_witness
        )
        self.assertGreater(s2.stability, s1.stability)
        self.assertGreater(s2.due_step, 3)

        # Item com falso_aprovado tem estabilidade penalizada e entra na janela imediata de recordacao ativa.
        initial_stability = sched.cards["item-falso-aprovado"].stability
        penalized = sched.record_outcome(
            "item-falso-aprovado",
            step=2,
            acertou=False,
            reject_reason="falso_aprovado",
            feynman_result=None,
        )
        self.assertLess(penalized.stability, initial_stability)
        self.assertEqual(penalized.falso_aprovado_count, 1)
        self.assertEqual(penalized.last_error_kind, "falso_aprovado")
        self.assertLessEqual(penalized.due_step - 2, S.ACTIVE_RECALL_WINDOW)
        self.assertFalse(penalized.consolidated)

        # Na janela de recordacao ativa, o item com falso_aprovado deve ser re-selecionado antes de itens dominados.
        picked = sched.select_next(step=penalized.due_step)
        self.assertEqual(picked["item_id"], "item-falso-aprovado")

    def test_deterministic_selection_without_random_choice(self):
        bank = self._make_bank()
        s_a = S.SpacedRepetitionScheduler(bank)
        s_b = S.SpacedRepetitionScheduler(bank)
        seq_a = [s_a.select_next(step=k)["item_id"] for k in range(3)]
        seq_b = [s_b.select_next(step=k)["item_id"] for k in range(3)]
        self.assertEqual(seq_a, seq_b)


class TestFeynmanGate(unittest.TestCase):
    """Testes consumidores do Feynman Gate executável contra specs.py e exercícios de paradoxo."""

    def _buggy_clamp_item(self):
        return {
            "item_id": "item-clamp-bug",
            "spec": "clamp",
            "source": (
                "def clamp(n, lo, hi):\n"
                "    if n < lo:\n"
                "        return 0\n"
                "    if n > hi:\n"
                "        return hi\n"
                "    return n"
            ),
            "correto": False,
            "tipo": "paradoxo_tensao",
            "erro_nomeado": "piso fixo 0 viola intervalo deslocado",
            "budget": 2000,
        }

    def test_attempt_without_counterexample_cannot_promote_stability(self):
        item = self._buggy_clamp_item()
        sched = S.SpacedRepetitionScheduler([item])
        initial_stability = sched.cards[item["item_id"]].stability

        gate_missing = S.verify_feynman_counterexample(item, None)
        self.assertFalse(gate_missing.passed)

        state = sched.record_outcome(
            item["item_id"],
            step=0,
            acertou=True,
            reject_reason=None,
            feynman_result=gate_missing,
        )
        self.assertLessEqual(state.stability, initial_stability)
        self.assertFalse(state.feynman_passed)
        self.assertFalse(state.consolidated)

        # Mesmo com contraexemplo falso (nao refuta o candidato), nao pode promover nem consolidar.
        fake_ce = {
            "invariant_violated": "tenta usar entrada onde candidato concorda com a spec",
            "args": [-3, 0, 10],
            "expected": 0,
        }
        gate_fake = S.verify_feynman_counterexample(item, fake_ce)
        self.assertFalse(gate_fake.passed)
        state2 = sched.record_outcome(
            item["item_id"],
            step=1,
            acertou=True,
            reject_reason=None,
            feynman_result=gate_fake,
        )
        self.assertLessEqual(state2.stability, initial_stability)
        self.assertFalse(state2.consolidated)

    def test_valid_executable_counterexample_promotes_and_consolidates(self):
        item = self._buggy_clamp_item()
        sched = S.SpacedRepetitionScheduler([item])
        valid_ce = {
            "invariant_violated": "quando lo != 0 e n < lo, retornar 0 viola n in [lo, hi]",
            "args": [1, 2, 5],
            "expected": 2,
        }
        gate_ok = S.verify_feynman_counterexample(item, valid_ce)
        self.assertTrue(gate_ok.passed)
        self.assertEqual(gate_ok.expected, 2)
        self.assertEqual(gate_ok.observed, 0)

        prev_stability = sched.cards[item["item_id"]].stability
        for step in range(3):
            st = sched.record_outcome(
                item["item_id"],
                step=step,
                acertou=True,
                reject_reason=None,
                feynman_result=gate_ok,
            )
            self.assertGreater(st.stability, prev_stability)
            prev_stability = st.stability
        self.assertTrue(sched.is_consolidated(item["item_id"]))

    def test_paradox_tension_exercises_exist_in_bank(self):
        bank, _ = A.build_bank(os.path.join(HERE, "exercises", "exercises.json"))
        paradoxes = [i for i in bank if i["tipo"] == "paradoxo_tensao"]
        self.assertGreaterEqual(len(paradoxes), 2)


def main():
    ovb, leaves, trusted_pub = build()
    root_hex = ovb["mmr_root"]

    print("baseline")
    r = A.verify(ovb, trusted_keys=[trusted_pub])
    check("bundle intacto verifica", r["ok"], f"{r['nodes_verified']} tentativas")
    check("identidade confere", r["identity_ok"])
    check("cabecalho da sessao selado no no genese confere", r["header_bound_ok"])
    check("mmr_root confere", r["mmr_root_ok"])
    check("node_id recomputa", r["node_ids_recomputed_ok"])
    check("cadeia de pais intacta", r["parent_chain_ok"])
    check("compromissos de resposta conferem", r["answer_commitments_ok"])
    check("calibracao recomputada confere", r["calibration_ok"])
    check("calibration_summary recomputado confere", r["calibration_recomputed_ok"])
    check("bijecao attempts <-> wormgraph_nodes confere", r["attempts_bijection_ok"])
    check("bijecao Feynman + card_state confere", r["feynman_bijection_ok"])
    check("card_state selado nos nos confere", r["card_state_bound_ok"])
    check("feynman_counterexample selado nos nos confere", r["feynman_counterexample_bound_ok"])
    check("retention_methods recomputado confere", r["retention_recomputed_ok"])
    check("memorization_cue coerente com MEMORIZATION_CUES", r["memorization_cues_ok"])
    check("curiosity_hypotheses e review_closable conferem", r["curiosity_hypotheses_ok"])
    check("assinatura confiavel vinculada confere", r["signature_ok"])
    check(
        "calibracao foi medida, nao zerada",
        ovb["calibration_summary"]["samples"] > 0,
        f"ECE={ovb['calibration_summary']['ece']}",
    )

    print("\nviolacao 1: inflar a confianca depois de ver o veredito")
    t = copy.deepcopy(ovb)
    nd = next(x for x in t["wormgraph_nodes"] if json.loads(x["content"])["confianca"] < 1.0)
    c = json.loads(nd["content"])
    c["confianca"] = 1.0
    nd["content"] = A.canon(c)
    nd["state_id"] = A.h(nd["content"])
    nd["node_id"] = A.build_node(
        nd["state_id"],
        nd["intent_id"],
        nd["verdict"],
        nd["transition_id"],
        nd["reject_reason"],
        nd["parent_ids"],
        nd["timestamp"],
        nd["content"],
    )["node_id"]
    t["agent_identity"] = A.canonical_identity(
        t["wormgraph_nodes"],
        bundle_version=t["bundle_version"],
        subject=t["subject"],
        policy=t["policy"],
        exercise_bank_fingerprint=t["exercise_bank_fingerprint"],
        bank_items=t["bank_items"],
    )
    r = A.verify(t, trusted_keys=[trusted_pub])
    check("verificacao FALHA", not r["ok"])
    check(
        "  o compromisso denuncia",
        not r["answer_commitments_ok"],
        "intent_id nao bate com o commit recomputado",
    )

    print("\nviolacao 2: promover um erro a acerto")
    t = copy.deepcopy(ovb)
    for nd in t["wormgraph_nodes"]:
        if nd["verdict"] == "Reject":
            nd["verdict"] = "Allow"
            nd["reject_reason"] = None
            break
    r = A.verify(t, trusted_keys=[trusted_pub])
    check("verificacao FALHA", not r["ok"])
    check("  node_id nao recomputa", not r["node_ids_recomputed_ok"])

    print("\nviolacao 3: apagar uma tentativa ruim")
    t = copy.deepcopy(ovb)
    t["wormgraph_nodes"] = [nd for nd in t["wormgraph_nodes"] if nd["verdict"] == "Allow"]
    t["agent_identity"] = A.canonical_identity(
        t["wormgraph_nodes"],
        bundle_version=t["bundle_version"],
        subject=t["subject"],
        policy=t["policy"],
        exercise_bank_fingerprint=t["exercise_bank_fingerprint"],
        bank_items=t["bank_items"],
    )
    r = A.verify(t, trusted_keys=[trusted_pub])
    check("verificacao FALHA", not r["ok"])
    check("  cadeia de pais quebra", not r["parent_chain_ok"])

    print("\nviolacao 4: reordenar o historico")
    t = copy.deepcopy(ovb)
    n = t["wormgraph_nodes"]
    n[2], n[9] = n[9], n[2]
    t["agent_identity"] = A.canonical_identity(
        n,
        bundle_version=t["bundle_version"],
        subject=t["subject"],
        policy=t["policy"],
        exercise_bank_fingerprint=t["exercise_bank_fingerprint"],
        bank_items=t["bank_items"],
    )
    r = A.verify(t, trusted_keys=[trusted_pub])
    check("verificacao FALHA", not r["ok"])

    print("\nviolacao 5: forjar o trust_root como a chave do criador")
    t = copy.deepcopy(ovb)
    t["trust_root_id"] = A.CREATOR_KEY_ID
    r = A.verify(t, trusted_keys=[trusted_pub])
    check("verificacao FALHA (INV-CONSCIOUSNESS-04)", not r["ok"])
    check("  erro nomeia o invariante", any("CONSCIOUSNESS-04" in e for e in r.get("errors", [])))

    print("\nviolacao 6: mexer no array `attempts` sem tocar nos nos")
    t = copy.deepcopy(ovb)
    t["attempts"][3]["confianca"] = 0.5
    r = A.verify(t, trusted_keys=[trusted_pub])
    check("verificacao FALHA", not r["ok"])
    check("  attempts deixa de bater com os nos", not r["attempts_match_nodes"])

    print("\nprova de inclusao: provar uma tentativa sem mostrar as outras")
    idx = 7
    tree = MmrV2()
    for leaf in leaves:
        tree.append(leaf)
    proof = tree.inclusion_proof(idx)
    check(
        "prova valida verifica",
        verify_mmr_v2_inclusion(
            leaves[idx],
            proof["leaf_index"],
            proof["total_leaves"],
            proof["hashes"],
            proof["directions"],
            root_hex,
            proof["profile"],
        ),
    )
    check(
        "leaf forjado e rejeitado",
        not verify_mmr_v2_inclusion(
            b"tentativa inventada",
            proof["leaf_index"],
            proof["total_leaves"],
            proof["hashes"],
            proof["directions"],
            root_hex,
            proof["profile"],
        ),
    )
    check(
        "prova contra raiz errada e rejeitada",
        not verify_mmr_v2_inclusion(
            leaves[idx],
            proof["leaf_index"],
            proof["total_leaves"],
            proof["hashes"],
            proof["directions"],
            A.h("outra raiz"),
            proof["profile"],
        ),
    )
    size = len(proof["hashes"])
    check(
        "prova e logaritmica, nao linear",
        size < len(leaves) // 2,
        f"{size} hashes para {len(leaves)} tentativas",
    )
    blob = json.dumps(proof)
    leaked = [
        nd for i, nd in enumerate(ovb["wormgraph_nodes"]) if i != idx and nd["content"][:40] in blob
    ]
    check("a prova nao revela o conteudo de outra tentativa", not leaked)

    print("\nviolacao 7: forja completa, recomputando tudo em cascata")
    print("  (o mesmo limite de DryRun do corvo-arkhe, nao falha de codigo)")
    t = copy.deepcopy(ovb)
    # Tem de ser um no que era REJECT, senao a "forja" nao muda nada e o
    # teste passa por engano -- foi o que aconteceu na primeira versao, que
    # pegou o indice 4 fixo e ele ja era um acerto.
    target = next(i for i, x in enumerate(t["wormgraph_nodes"]) if x["verdict"] == "Reject")
    nd = t["wormgraph_nodes"][target]
    c = json.loads(nd["content"])
    assert c["resposta"] != c["gabarito"], "o no escolhido ja era acerto"
    c["resposta"] = c["gabarito"]
    nd["content"] = A.canon(c)
    nd["state_id"] = A.h(nd["content"])
    commit = A.h(A.DOM_ATTEMPT, c["nonce"], c["resposta"], f"{c['confianca']:.2f}")
    nd["intent_id"] = A.h(A.DOM_ATTEMPT, c["item_id"], commit)
    nd["verdict"] = "Allow"
    nd["reject_reason"] = None
    prev = None
    for x in t["wormgraph_nodes"]:
        x["parent_ids"] = [prev] if prev else []
        x["node_id"] = A.build_node(
            x["state_id"],
            x["intent_id"],
            x["verdict"],
            x["transition_id"],
            x["reject_reason"],
            x["parent_ids"],
            x["timestamp"],
            x["content"],
        )["node_id"]
        prev = x["node_id"]
    for a, x in zip(t["attempts"], t["wormgraph_nodes"]):
        if a["k"] == target:
            a["resposta"] = c["resposta"]
            a["answer_commit"] = commit
            a["acertou"] = True
            a["verdict"] = "Allow"
            a["reject_reason"] = None
        a["node_id"] = x["node_id"]
    new_tree = MmrV2()
    for x in t["wormgraph_nodes"]:
        new_tree.append(x["node_id"].encode("utf-8"))
    t["mmr_root"] = new_tree.root_hex()
    t["agent_identity"] = A.canonical_identity(
        t["wormgraph_nodes"],
        bundle_version=t["bundle_version"],
        subject=t["subject"],
        policy=t["policy"],
        exercise_bank_fingerprint=t["exercise_bank_fingerprint"],
        bank_items=t["bank_items"],
    )
    t["trust_root_id"] = "rekor:dryrun:" + A.h(t["mmr_root"])
    t["calibration_summary"] = A.calibration(t["attempts"])
    t["signatures"] = [A.h(f"selfsig|{t['agent_identity']}")]
    r_signed = A.verify(t, trusted_keys=[trusted_pub])
    check("a forja completa FALHA com assinatura obrigatoria", not r_signed["ok"])
    t["signed_attestation"] = None
    r = A.verify(t, require_signature=False)
    check(
        "a forja completa PASSA offline sem assinatura",
        r["ok"],
        "esperado: DryRun sem assinatura nao tem ancora externa",
    )
    check(
        "mas a identidade mudou, e e isso que denuncia",
        t["agent_identity"] != ovb["agent_identity"],
    )
    print("  -> Mesma conclusao de sempre: a verificacao offline prova")
    print("     CONSISTENCIA INTERNA. Pra credencial valer pra terceiro, o")
    print("     agent_identity tem de ser publicado num log de transparencia")
    print("     no fim da sessao, por quem nao e o aluno.")

    print("\nrubrica do curriculo (AI-CURRICULUM-SDE.md)")
    try:
        test_curriculum_rubric()
        check("rubrica dos 13 modulos e 4 clausulas valida", True)
    except AssertionError as exc:
        check("rubrica dos 13 modulos e 4 clausulas valida", False, str(exc))

    print("\nrepeticao espacada, recordacao ativa, Feynman Gate e verify fail-closed (unittest)")
    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    unit_result = unittest.TextTestRunner(verbosity=2).run(suite)
    check(
        "TestSpacedActiveRecall + TestFeynmanGate + TestAttestProgress passam",
        unit_result.wasSuccessful(),
        f"{unit_result.testsRun} testes, {len(unit_result.failures)} falhas, {len(unit_result.errors)} erros",
    )

    print()
    print(f"{len(_passed)} passaram, {len(_failed)} falharam")
    for f in _failed:
        print(f"  FALHOU: {f}")
    return 1 if _failed else 0


class TestAttestProgress(unittest.TestCase):
    """Testes consumidores fail-closed para `attest_progress.verify`."""

    @staticmethod
    def _build_signed_ovb():
        ovb, _leaves, trusted_pub = build()
        return ovb, trusted_pub

    def test_verify_accepts_intact_bundle(self):
        ovb, trusted_pub = self._build_signed_ovb()
        report = A.verify(ovb, trusted_keys=[trusted_pub])
        self.assertTrue(report["ok"])
        self.assertTrue(report["header_bound_ok"])
        self.assertTrue(report["calibration_ok"])
        self.assertTrue(report["calibration_recomputed_ok"])
        self.assertTrue(report["attempts_bijection_ok"])
        self.assertTrue(report["attempts_match_nodes"])
        self.assertTrue(report["feynman_bijection_ok"])
        self.assertTrue(report["card_state_bound_ok"])
        self.assertTrue(report["feynman_counterexample_bound_ok"])
        self.assertTrue(report["retention_recomputed_ok"])
        self.assertTrue(report["memorization_cues_ok"])
        self.assertTrue(report["curiosity_hypotheses_ok"])
        self.assertTrue(report["signature_ok"])

    def test_verify_rejects_forged_calibration_summary(self):
        ovb, trusted_pub = self._build_signed_ovb()
        baseline = A.verify(ovb, trusted_keys=[trusted_pub])
        self.assertTrue(baseline["ok"], f"baseline deveria verificar: {baseline}")
        self.assertTrue(baseline.get("calibration_ok"))

        forged = copy.deepcopy(ovb)
        forged["calibration_summary"]["ece"] = 0.0
        forged["calibration_summary"]["mean_gap"] = 0.0
        forged["calibration_summary"]["falsos_aprovados"] = 0
        forged["calibration_summary"]["brier_score"] = 0.0
        r = A.verify(forged, trusted_keys=[trusted_pub])
        self.assertFalse(r["ok"])
        self.assertFalse(r.get("calibration_ok", True))
        self.assertFalse(r.get("calibration_recomputed_ok", True))

        missing = copy.deepcopy(ovb)
        del missing["calibration_summary"]
        r_missing = A.verify(missing, trusted_keys=[trusted_pub])
        self.assertFalse(r_missing["ok"])
        self.assertFalse(r_missing.get("calibration_ok", True))
        self.assertFalse(r_missing.get("calibration_recomputed_ok", True))

        drift = copy.deepcopy(ovb)
        drift["calibration_summary"]["ece"] = round(drift["calibration_summary"]["ece"] + 2e-4, 6)
        r_drift = A.verify(drift, trusted_keys=[trusted_pub])
        self.assertFalse(r_drift["ok"])
        self.assertFalse(r_drift.get("calibration_ok", True))
        self.assertFalse(r_drift.get("calibration_recomputed_ok", True))

    def test_verify_rejects_attempts_node_mismatch(self):
        ovb, trusted_pub = self._build_signed_ovb()

        empty_attempts = copy.deepcopy(ovb)
        empty_attempts["attempts"] = []
        r_empty = A.verify(empty_attempts, trusted_keys=[trusted_pub])
        self.assertFalse(r_empty["ok"])
        self.assertFalse(r_empty["attempts_match_nodes"])
        self.assertFalse(r_empty["attempts_bijection_ok"])

        truncated = copy.deepcopy(ovb)
        truncated["attempts"] = truncated["attempts"][:-1]
        r_trunc = A.verify(truncated, trusted_keys=[trusted_pub])
        self.assertFalse(r_trunc["ok"])
        self.assertFalse(r_trunc["attempts_match_nodes"])
        self.assertFalse(r_trunc["attempts_bijection_ok"])

        swapped = copy.deepcopy(ovb)
        swapped["attempts"][0], swapped["attempts"][1] = (
            swapped["attempts"][1],
            swapped["attempts"][0],
        )
        r_swap = A.verify(swapped, trusted_keys=[trusted_pub])
        self.assertFalse(r_swap["ok"])
        self.assertFalse(r_swap["attempts_match_nodes"])
        self.assertFalse(r_swap["attempts_bijection_ok"])

        wrong_node_id = copy.deepcopy(ovb)
        wrong_node_id["attempts"][0]["node_id"] = A.h("node-id-forjado")
        r_node_id = A.verify(wrong_node_id, trusted_keys=[trusted_pub])
        self.assertFalse(r_node_id["ok"])
        self.assertFalse(r_node_id["attempts_bijection_ok"])

        forged_verdict = copy.deepcopy(ovb)
        target = next(i for i, a in enumerate(forged_verdict["attempts"]) if not a["acertou"])
        forged_verdict["attempts"][target]["acertou"] = True
        forged_verdict["attempts"][target]["verdict"] = "Allow"
        forged_verdict["attempts"][target]["reject_reason"] = None
        r_verdict = A.verify(forged_verdict, trusted_keys=[trusted_pub])
        self.assertFalse(r_verdict["ok"])
        self.assertFalse(r_verdict["attempts_bijection_ok"])

        recomputed_attempt_only = copy.deepcopy(ovb)
        att = recomputed_attempt_only["attempts"][0]
        att["confianca"] = 0.5 if att["confianca"] != 0.5 else 1.0
        att["answer_commit"] = A.h(
            A.DOM_ATTEMPT, att["nonce"], att["resposta"], f"{att['confianca']:.2f}"
        )
        r_recomp = A.verify(recomputed_attempt_only, trusted_keys=[trusted_pub])
        self.assertFalse(r_recomp["ok"])
        self.assertFalse(r_recomp["attempts_bijection_ok"])

    def test_verify_fails_closed_without_trusted_bound_signature(self):
        ovb, trusted_pub = self._build_signed_ovb()

        unsigned = copy.deepcopy(ovb)
        unsigned["signed_attestation"] = None
        r_none = A.verify(unsigned, trusted_keys=[trusted_pub])
        self.assertFalse(r_none["ok"])
        self.assertFalse(r_none["signature_ok"])

        r_no_keys = A.verify(ovb)
        self.assertFalse(r_no_keys["ok"])
        self.assertFalse(r_no_keys["signature_ok"])

        r_empty_keys = A.verify(ovb, trusted_keys=[])
        self.assertFalse(r_empty_keys["ok"])
        self.assertFalse(r_empty_keys["signature_ok"])

        other_pub, other_sec = A.generate_ed25519_keypair()
        untrusted = copy.deepcopy(ovb)
        untrusted_att = A.sign_progress_attestation(
            untrusted["wormgraph_nodes"],
            untrusted["agent_identity"],
            untrusted["mmr_root"],
            other_sec,
            other_pub,
        )
        untrusted["signed_attestation"] = untrusted_att.to_dict()
        r_untrusted = A.verify(untrusted, trusted_keys=[trusted_pub])
        self.assertFalse(r_untrusted["ok"])
        self.assertFalse(r_untrusted["signature_ok"])

        # Assinatura valida da chave confiavel, mas vinculada a outro mmr_root/agent_identity
        pub_m, sec_m = A.generate_ed25519_keypair()
        mismatched = copy.deepcopy(ovb)
        wrong_att = A.sign_progress_attestation(
            mismatched["wormgraph_nodes"],
            A.h("identidade-diferente"),
            A.h("raiz-diferente"),
            sec_m,
            pub_m,
        )
        mismatched["signed_attestation"] = wrong_att.to_dict()
        r_mismatch = A.verify(mismatched, trusted_keys=[pub_m.hex()])
        self.assertFalse(r_mismatch["ok"])
        self.assertFalse(r_mismatch["signature_ok"])

    def test_verify_preserves_ovb_json_without_signed_attestation(self):
        ovb_path = os.path.join(HERE, "progress", "ovb.json")
        with open(ovb_path, encoding="utf-8") as fh:
            ovb = json.load(fh)
        if ovb.get("signed_attestation") is not None:
            # Modo padrao (fail-closed) rejeita bundle assinado sem trusted_keys.
            report_no_keys = A.verify(ovb)
            self.assertFalse(report_no_keys["ok"])
            self.assertFalse(report_no_keys["signature_ok"])
            if HAS_REAL_ATTESTATION:
                pub_hex = ovb["signed_attestation"]["public_key"]
                report_signed = A.verify(ovb, trusted_keys=[pub_hex])
                self.assertTrue(report_signed["signature_ok"])
                self.assertTrue(report_signed["calibration_ok"])
                self.assertTrue(report_signed["calibration_recomputed_ok"])
                self.assertTrue(report_signed["attempts_bijection_ok"])
                self.assertTrue(report_signed["feynman_bijection_ok"])
                self.assertTrue(report_signed["card_state_bound_ok"])
                self.assertTrue(report_signed["feynman_counterexample_bound_ok"])
                self.assertTrue(report_signed["retention_recomputed_ok"])
                self.assertTrue(report_signed["memorization_cues_ok"])
                self.assertTrue(report_signed["curiosity_hypotheses_ok"])
        unsigned = copy.deepcopy(ovb)
        unsigned["signed_attestation"] = None
        # Modo padrao (fail-closed) rejeita bundle sem signed_attestation.
        report_default = A.verify(unsigned)
        self.assertFalse(report_default["ok"])
        self.assertFalse(report_default["signature_ok"])
        # Opt-out explicito (require_signature=False) preserva auditoria estrutural offline.
        report_offline = A.verify(unsigned, require_signature=False)
        self.assertTrue(report_offline["signature_ok"])
        if HAS_REAL_BLAKE3:
            self.assertTrue(report_offline["calibration_ok"])
            self.assertTrue(report_offline["calibration_recomputed_ok"])
            self.assertTrue(report_offline["attempts_bijection_ok"])
            self.assertTrue(report_offline["feynman_bijection_ok"])
            self.assertTrue(report_offline["card_state_bound_ok"])
            self.assertTrue(report_offline["feynman_counterexample_bound_ok"])
            self.assertTrue(report_offline["retention_recomputed_ok"])
            self.assertTrue(report_offline["memorization_cues_ok"])
            self.assertTrue(report_offline["curiosity_hypotheses_ok"])

    def test_verify_rejects_forged_retention_and_feynman_fields(self):
        ovb, trusted_pub = self._build_signed_ovb()
        baseline = A.verify(ovb, trusted_keys=[trusted_pub])
        self.assertTrue(baseline["ok"], f"baseline deveria verificar: {baseline}")
        self.assertTrue(baseline["retention_recomputed_ok"])
        self.assertTrue(baseline["feynman_bijection_ok"])

        # 1. Forjar retention_methods.feynman_passed
        forged_feynman_count = copy.deepcopy(ovb)
        forged_feynman_count["retention_methods"]["feynman_passed"] = 999
        r1 = A.verify(forged_feynman_count, trusted_keys=[trusted_pub])
        self.assertFalse(r1["ok"])
        self.assertFalse(r1["retention_recomputed_ok"])

        # 2. Forjar retention_methods.consolidated_items
        forged_consolidated_count = copy.deepcopy(ovb)
        forged_consolidated_count["retention_methods"]["consolidated_items"] = 999
        r2 = A.verify(forged_consolidated_count, trusted_keys=[trusted_pub])
        self.assertFalse(r2["ok"])
        self.assertFalse(r2["retention_recomputed_ok"])

        # 3. Forjar retention_methods.percent ou remover retention_methods
        forged_percent = copy.deepcopy(ovb)
        forged_percent["retention_methods"]["percent"] = 0.0
        r3a = A.verify(forged_percent, trusted_keys=[trusted_pub])
        self.assertFalse(r3a["ok"])
        self.assertFalse(r3a["retention_recomputed_ok"])

        missing_rm = copy.deepcopy(ovb)
        del missing_rm["retention_methods"]
        r3b = A.verify(missing_rm, trusted_keys=[trusted_pub])
        self.assertFalse(r3b["ok"])
        self.assertFalse(r3b["retention_recomputed_ok"])

        # 4. Mutar attempts[0].feynman_gate_passed em divergencia com node.content
        forged_attempt_feynman = copy.deepcopy(ovb)
        forged_attempt_feynman["attempts"][0]["feynman_gate_passed"] = not forged_attempt_feynman[
            "attempts"
        ][0]["feynman_gate_passed"]
        r4 = A.verify(forged_attempt_feynman, trusted_keys=[trusted_pub])
        self.assertFalse(r4["ok"])
        self.assertFalse(r4["feynman_bijection_ok"])

        # 5. Forjar card_state.consolidated=True sem feynman_gate_passed=True
        forged_consolidated_no_gate = copy.deepcopy(ovb)
        idx_no_gate = next(
            i
            for i, a in enumerate(forged_consolidated_no_gate["attempts"])
            if not a["feynman_gate_passed"]
        )
        forged_consolidated_no_gate["attempts"][idx_no_gate]["card_state"]["consolidated"] = True
        forged_consolidated_no_gate["attempts"][idx_no_gate]["card_state"]["stability"] = (
            S.CONSOLIDATION_STABILITY_THRESHOLD + 1.0
        )
        r5 = A.verify(forged_consolidated_no_gate, trusted_keys=[trusted_pub])
        self.assertFalse(r5["ok"])
        self.assertFalse(r5["feynman_bijection_ok"])

        # 6. Forjar card_state.consolidated=True com stability abaixo do limiar
        forged_consolidated_low_stab = copy.deepcopy(ovb)
        idx_with_gate = next(
            i
            for i, a in enumerate(forged_consolidated_low_stab["attempts"])
            if a["feynman_gate_passed"]
        )
        forged_consolidated_low_stab["attempts"][idx_with_gate]["card_state"]["stability"] = (
            S.CONSOLIDATION_STABILITY_THRESHOLD - 0.5
        )
        forged_consolidated_low_stab["attempts"][idx_with_gate]["card_state"]["consolidated"] = True
        r6 = A.verify(forged_consolidated_low_stab, trusted_keys=[trusted_pub])
        self.assertFalse(r6["ok"])
        self.assertFalse(r6["feynman_bijection_ok"])

    def test_verify_rejects_forged_card_state_counterexample_and_retention_flags(self):
        ovb, trusted_pub = self._build_signed_ovb()
        baseline = A.verify(ovb, trusted_keys=[trusted_pub], require_signature=True)
        self.assertTrue(baseline["ok"], f"baseline deveria verificar: {baseline}")
        self.assertTrue(baseline["card_state_bound_ok"])
        self.assertTrue(baseline["feynman_counterexample_bound_ok"])
        self.assertTrue(baseline["retention_recomputed_ok"])

        # Mutacao A: forjar card_state.stability=99.0 + consolidated=True mantendo consistencia local
        mut_a = copy.deepcopy(ovb)
        idx_a = next(
            i
            for i, a in enumerate(mut_a["attempts"])
            if a["feynman_gate_passed"] and not a["card_state"]["consolidated"]
        )
        mut_a["attempts"][idx_a]["card_state"]["stability"] = 99.0
        mut_a["attempts"][idx_a]["card_state"]["consolidated"] = True
        mut_a["retention_methods"]["consolidated_items"] = len(
            {a["item_id"] for a in mut_a["attempts"] if a["card_state"]["consolidated"]}
        )
        ra = A.verify(mut_a, trusted_keys=[trusted_pub], require_signature=True)
        self.assertFalse(ra["ok"])
        self.assertFalse(ra["card_state_bound_ok"])

        # Mutacao A2: alterar apenas card_state.stability em card ja consolidado
        mut_a2 = copy.deepcopy(ovb)
        idx_a2 = next(
            i for i, a in enumerate(mut_a2["attempts"]) if a["card_state"]["consolidated"]
        )
        mut_a2["attempts"][idx_a2]["card_state"]["stability"] = 99.0
        ra2 = A.verify(mut_a2, trusted_keys=[trusted_pub], require_signature=True)
        self.assertFalse(ra2["ok"])
        self.assertFalse(ra2["card_state_bound_ok"])

        # Mutacao B: forjar feynman_counterexample em tentativa valida
        mut_b = copy.deepcopy(ovb)
        idx_b = next(
            i for i, a in enumerate(mut_b["attempts"]) if a["feynman_counterexample"] is not None
        )
        mut_b["attempts"][idx_b]["feynman_counterexample"] = {
            "invariant_violated": "FAKE",
            "args": [],
        }
        rb = A.verify(mut_b, trusted_keys=[trusted_pub], require_signature=True)
        self.assertFalse(rb["ok"])
        self.assertFalse(rb["feynman_counterexample_bound_ok"])

        # Mutacao C1: zerar flags booleanas de retention_methods (mantendo active_count/percent coerentes)
        mut_c1 = copy.deepcopy(ovb)
        mut_c1["retention_methods"]["active_recall_falso_aprovado"] = False
        mut_c1["retention_methods"]["feynman_gate"] = False
        mut_c1["retention_methods"]["paradox_tension_exercises"] = False
        mut_c1["retention_methods"]["active_count"] = 1
        mut_c1["retention_methods"]["percent"] = 25.0
        rc1 = A.verify(mut_c1, trusted_keys=[trusted_pub], require_signature=True)
        self.assertFalse(rc1["ok"])
        self.assertFalse(rc1["retention_recomputed_ok"])

        # Mutacao C2: zerar todas as 4 flags booleanas de retention_methods (mesmo adulterando policy)
        mut_c2 = copy.deepcopy(ovb)
        mut_c2["policy"] = "none"
        for key in A.RETENTION_METHOD_KEYS:
            mut_c2["retention_methods"][key] = False
        mut_c2["retention_methods"]["active_count"] = 0
        mut_c2["retention_methods"]["percent"] = 0.0
        rc2 = A.verify(mut_c2, trusted_keys=[trusted_pub], require_signature=True)
        self.assertFalse(rc2["ok"])
        self.assertFalse(rc2["retention_recomputed_ok"])

    def test_verify_rejects_forged_header_and_attempt_metadata(self):
        self.assertEqual(A.SUPPORTED_POLICIES, ("spaced",))
        ovb, trusted_pub = self._build_signed_ovb()
        baseline = A.verify(ovb, trusted_keys=[trusted_pub], require_signature=True)
        self.assertTrue(baseline["ok"], f"baseline deveria verificar: {baseline}")
        self.assertTrue(baseline["header_bound_ok"])

        # 1. Reatribuicao, omissao ou invalidacao de ovb["subject"] sem re-assinatura
        mut_subject = copy.deepcopy(ovb)
        mut_subject["subject"] = "aluno:forjado:outro"
        r_subject = A.verify(mut_subject, trusted_keys=[trusted_pub], require_signature=True)
        self.assertFalse(r_subject["ok"])
        self.assertFalse(r_subject["identity_ok"])
        self.assertFalse(r_subject["header_bound_ok"])
        self.assertFalse(r_subject["signature_ok"])

        missing_subject = copy.deepcopy(ovb)
        del missing_subject["subject"]
        r_subj_missing = A.verify(
            missing_subject, trusted_keys=[trusted_pub], require_signature=True
        )
        self.assertFalse(r_subj_missing["ok"])
        self.assertFalse(r_subj_missing["header_bound_ok"])

        empty_subject = copy.deepcopy(ovb)
        empty_subject["subject"] = "   "
        r_empty_subject = A.verify(
            empty_subject, trusted_keys=[trusted_pub], require_signature=True
        )
        self.assertFalse(r_empty_subject["ok"])
        self.assertFalse(r_empty_subject["header_bound_ok"])

        # 2. Forjamento de ovb["exercise_bank_fingerprint"] e ovb["bank_items"]
        mut_fp = copy.deepcopy(ovb)
        mut_fp["exercise_bank_fingerprint"] = "0" * 64
        r_fp = A.verify(mut_fp, trusted_keys=[trusted_pub], require_signature=True)
        self.assertFalse(r_fp["ok"])
        self.assertFalse(r_fp["identity_ok"])
        self.assertFalse(r_fp["header_bound_ok"])
        self.assertFalse(r_fp["signature_ok"])

        bad_fp = copy.deepcopy(ovb)
        bad_fp["exercise_bank_fingerprint"] = "not-a-hex64"
        r_bad_fp = A.verify(bad_fp, trusted_keys=[trusted_pub], require_signature=True)
        self.assertFalse(r_bad_fp["ok"])
        self.assertFalse(r_bad_fp["header_bound_ok"])

        mut_bank_items = copy.deepcopy(ovb)
        mut_bank_items["bank_items"] = ovb["bank_items"] + 1
        r_bank_items = A.verify(mut_bank_items, trusted_keys=[trusted_pub], require_signature=True)
        self.assertFalse(r_bank_items["ok"])
        self.assertFalse(r_bank_items["identity_ok"])
        self.assertFalse(r_bank_items["header_bound_ok"])
        self.assertFalse(r_bank_items["signature_ok"])

        bad_bank_items = copy.deepcopy(ovb)
        bad_bank_items["bank_items"] = 0
        r_bad_bank_items = A.verify(
            bad_bank_items, trusted_keys=[trusted_pub], require_signature=True
        )
        self.assertFalse(r_bad_bank_items["ok"])
        self.assertFalse(r_bad_bank_items["header_bound_ok"])

        bool_bank_items = copy.deepcopy(ovb)
        bool_bank_items["bank_items"] = True
        r_bool_bank_items = A.verify(
            bool_bank_items, trusted_keys=[trusted_pub], require_signature=True
        )
        self.assertFalse(r_bool_bank_items["ok"])
        self.assertFalse(r_bool_bank_items["header_bound_ok"])

        # 3. Omissao de ovb["policy"] (bypass em _retention_matches) ou policy=None
        mut_no_policy = copy.deepcopy(ovb)
        del mut_no_policy["policy"]
        r_no_policy = A.verify(mut_no_policy, trusted_keys=[trusted_pub], require_signature=True)
        self.assertFalse(r_no_policy["ok"])
        self.assertFalse(r_no_policy["header_bound_ok"])
        self.assertFalse(r_no_policy["retention_recomputed_ok"])

        none_policy = copy.deepcopy(ovb)
        none_policy["policy"] = None
        r_pol_none = A.verify(none_policy, trusted_keys=[trusted_pub], require_signature=True)
        self.assertFalse(r_pol_none["ok"])
        self.assertFalse(r_pol_none["header_bound_ok"])
        self.assertFalse(r_pol_none["retention_recomputed_ok"])

        # 4. Apagamento/troca de attempts[i]["erro_nomeado"] (incluindo "" com cue != None)
        idx_err = next(
            i
            for i, a in enumerate(ovb["attempts"])
            if a.get("erro_nomeado") and a.get("memorization_cue") is not None
        )
        mut_err_empty = copy.deepcopy(ovb)
        mut_err_empty["attempts"][idx_err]["erro_nomeado"] = ""
        r_err_empty = A.verify(mut_err_empty, trusted_keys=[trusted_pub], require_signature=True)
        self.assertFalse(r_err_empty["ok"])
        self.assertFalse(r_err_empty["attempts_bijection_ok"])
        self.assertFalse(r_err_empty["memorization_cue_bound_ok"])

        mut_err_none = copy.deepcopy(ovb)
        mut_err_none["attempts"][idx_err]["erro_nomeado"] = None
        r_err_none = A.verify(mut_err_none, trusted_keys=[trusted_pub], require_signature=True)
        self.assertFalse(r_err_none["ok"])
        self.assertFalse(r_err_none["attempts_bijection_ok"])
        self.assertFalse(r_err_none["memorization_cue_bound_ok"])

        mut_err_swap = copy.deepcopy(ovb)
        mut_err_swap["attempts"][idx_err]["erro_nomeado"] = "erro_forjado_sem_reassinatura"
        r_err_swap = A.verify(mut_err_swap, trusted_keys=[trusted_pub], require_signature=True)
        self.assertFalse(r_err_swap["ok"])
        self.assertFalse(r_err_swap["attempts_bijection_ok"])

        # Simetria direta: erro_nomeado vazio/nulo com memorization_cue preenchido deve falhar.
        fake_cue = {"chunk_cue": "c", "invariant": "i", "minimal_counterexample": "m"}
        self.assertFalse(
            A._memorization_cue_bound_valid(
                {"erro_nomeado": None, "memorization_cue": fake_cue},
                {
                    "erro_nomeado": None,
                    "memorization_cue_hash": A._memorization_cue_hash(fake_cue),
                },
            )
        )

        # 5. Forjamento ou remocao de attempts[i]["feynman_gate_reason"]
        mut_reason = copy.deepcopy(ovb)
        mut_reason["attempts"][0]["feynman_gate_reason"] = "motivo_forjado"
        r_reason = A.verify(mut_reason, trusted_keys=[trusted_pub], require_signature=True)
        self.assertFalse(r_reason["ok"])
        self.assertFalse(r_reason["attempts_bijection_ok"])
        self.assertFalse(r_reason["feynman_bijection_ok"])

        missing_reason = copy.deepcopy(ovb)
        del missing_reason["attempts"][0]["feynman_gate_reason"]
        r_reason_missing = A.verify(
            missing_reason, trusted_keys=[trusted_pub], require_signature=True
        )
        self.assertFalse(r_reason_missing["ok"])
        self.assertFalse(r_reason_missing["attempts_bijection_ok"])
        self.assertFalse(r_reason_missing["feynman_bijection_ok"])

    def test_curriculum_doc_reflects_spaced_scheduler(self):
        text = CURRICULUM_PATH.read_text(encoding="utf-8")
        self.assertNotIn("rng.choice(pool)", text)
        self.assertNotIn("sem escalonador FSRS/SM-2", text)
        self.assertIn("SpacedRepetitionScheduler", text)

    def test_curriculum_rubric_passes(self):
        test_curriculum_rubric()


class TestDomainCoverage(unittest.TestCase):
    """Testes consumidores para cobertura 100% dos 3 tópicos restantes do domínio."""

    def test_memorization_cues_cover_all_named_errors(self):
        exercises_path = os.path.join(HERE, "exercises", "exercises.json")
        bank, _ = A.build_bank(exercises_path)
        errors = S.validate_bank_memorization_cues(bank)
        self.assertEqual(errors, [], f"erros de cobertura de MemorizationCue no banco: {errors}")

        with open(exercises_path, encoding="utf-8") as fh:
            raw_items = json.load(fh)["exercicios"]
        raw_errors = S.validate_bank_memorization_cues(raw_items)
        self.assertEqual(
            raw_errors, [], f"erros de cobertura de MemorizationCue no exercises.json: {raw_errors}"
        )

        sched = S.SpacedRepetitionScheduler(bank)
        named_items = [item for item in bank if item.get("erro_nomeado")]
        self.assertGreater(len(named_items), 0)
        for item in named_items:
            cue = sched.get_cue_for_item(item["item_id"])
            self.assertIsInstance(cue, S.MemorizationCue)
            self.assertGreaterEqual(len(cue.chunk_cue.strip()), 8)
            self.assertGreaterEqual(len(cue.invariant.strip()), 8)
            self.assertGreaterEqual(len(cue.minimal_counterexample.strip()), 8)

        # Caso negativo (fail-closed): erro_nomeado sem cue deve falhar a validação.
        unmapped = [{"item_id": "item-unmapped", "erro_nomeado": "classe_inedita_sem_cue: exemplo"}]
        self.assertTrue(
            S.validate_bank_memorization_cues(unmapped),
            "validador deve falhar quando erro_nomeado não possui MemorizationCue",
        )

    def test_curiosity_anomaly_hook_triggers_on_paradox_false_approval(self):
        bank = [
            {
                "item_id": "item-paradox",
                "spec": "clamp",
                "source": (
                    "def clamp(n, lo, hi):\n"
                    "    if n < lo:\n"
                    "        return 0\n"
                    "    if n > hi:\n"
                    "        return hi\n"
                    "    return n"
                ),
                "correto": False,
                "tipo": "paradoxo_tensao",
                "erro_nomeado": (
                    "paradoxo de atalho: piso fixo 0 passa na spec com lo=0 mas viola lo deslocado"
                ),
                "budget": 2000,
            },
            {
                "item_id": "item-spec-fraca",
                "spec": "clamp",
                "source": (
                    "def clamp(n, lo, hi):\n"
                    "    if n < lo:\n"
                    "        return 0\n"
                    "    if n > hi:\n"
                    "        return hi\n"
                    "    return n"
                ),
                "correto": False,
                "tipo": "spec_fraca",
                "erro_nomeado": "retorno fixo: devolve sempre 0",
                "budget": 2000,
            },
            {
                "item_id": "item-bug-comum",
                "spec": "clamp",
                "source": (
                    "def clamp(n, lo, hi):\n"
                    "    if n > lo:\n"
                    "        return lo\n"
                    "    if n > hi:\n"
                    "        return hi\n"
                    "    return n"
                ),
                "correto": False,
                "tipo": "ache_o_bug",
                "erro_nomeado": "comparacao invertida: < virou >",
                "budget": 2000,
            },
        ]
        sched = S.SpacedRepetitionScheduler(bank)
        self.assertTrue(sched.can_close_review())

        # falso_aprovado em ache_o_bug não abre hipótese de anomalia.
        sched.record_outcome(
            "item-bug-comum", step=0, acertou=False, reject_reason="falso_aprovado"
        )
        self.assertNotIn("item-bug-comum", sched.open_hypotheses)
        self.assertTrue(sched.can_close_review())

        # falso_aprovado em paradoxo_tensao abre hipótese e bloqueia encerramento da revisão.
        sched.record_outcome("item-paradox", step=1, acertou=False, reject_reason="falso_aprovado")
        self.assertIn("item-paradox", sched.open_hypotheses)
        prompt = sched.open_hypotheses["item-paradox"]
        self.assertIsInstance(prompt, S.CuriosityAnomalyPrompt)
        self.assertFalse(prompt.resolved)
        self.assertFalse(sched.can_close_review("item-paradox"))
        self.assertFalse(sched.can_close_review())

        # falso_aprovado em spec_fraca também abre hipótese.
        sched.record_outcome(
            "item-spec-fraca", step=2, acertou=False, reject_reason="falso_aprovado"
        )
        self.assertIn("item-spec-fraca", sched.open_hypotheses)
        self.assertEqual(len(sched.pending_hypotheses()), 2)

        # Fail-closed: tentar encerrar sem pergunta falsificável ou sem experimento mínimo falha.
        with self.assertRaises(ValueError):
            sched.resolve_hypothesis("item-paradox", "sem interrogacao", "testar clamp(1, 2, 5)")
        with self.assertRaises(ValueError):
            sched.resolve_hypothesis("item-paradox", "Por que lo != 0 quebra return 0?", "curto")
        self.assertFalse(sched.can_close_review("item-paradox"))

        # Resolução válida desbloqueia cada hipótese e permite encerrar a revisão.
        resolved_p = sched.resolve_hypothesis(
            "item-paradox",
            "Se lo > 0 e n < lo, retornar 0 viola n in [lo, hi]?",
            "Executar clamp(1, 2, 5) e comparar saída observada (0) com esperada (2).",
        )
        self.assertTrue(resolved_p.resolved)
        self.assertTrue(resolved_p.is_complete())
        self.assertTrue(sched.can_close_review("item-paradox"))
        self.assertFalse(sched.can_close_review())

        sched.resolve_hypothesis(
            "item-spec-fraca",
            "Qual caso ausente na spec permite sobreviver return 0?",
            "Adicionar caso clamp(-1, 4, 4) -> 4 e verificar refutação imediata.",
        )
        self.assertTrue(sched.can_close_review())
        self.assertEqual(sched.pending_hypotheses(), [])

    def test_curriculum_includes_epistemic_leadership_protocol(self):
        text = CURRICULUM_PATH.read_text(encoding="utf-8")
        errors = validate_epistemic_leadership_protocol(text)
        self.assertEqual(errors, [], f"protocolo de Liderança Epistêmica inválido: {errors}")

        # Casos negativos (fail-closed): remover a seção ou qualquer uma das 4 cláusulas deve falhar.
        without_section = text.replace(LEADERSHIP_HEADING, "## Seção Removida")
        self.assertTrue(
            validate_epistemic_leadership_protocol(without_section),
            "validador deve falhar ao remover a seção de Liderança Epistêmica",
        )

        for clause_name, pattern in LEADERSHIP_CLAUSE_PATTERNS.items():
            mutated = pattern.sub("", text, count=1)
            self.assertTrue(
                validate_epistemic_leadership_protocol(mutated),
                f"validador deve falhar ao remover a cláusula '{clause_name}'",
            )

    def test_run_session_emits_memorization_cues_and_curiosity_hypotheses_into_ovb(self):
        exercises_path = os.path.join(HERE, "exercises", "exercises.json")
        bank, fp = A.build_bank(exercises_path)

        session_open = A.run_session(
            bank, fp, 80, seed=99, resolve_curiosity=False, return_scheduler=True
        )
        self.assertEqual(
            len(session_open),
            4,
            "run_session(..., return_scheduler=True) deve retornar (nodes, attempts, leaves, scheduler)",
        )
        nodes_open, attempts_open, leaves_open, sched_open = session_open
        self.assertIsInstance(sched_open, S.SpacedRepetitionScheduler)

        # 1. Toda tentativa deve registrar memorization_cue coerente com MEMORIZATION_CUES.
        named_attempts = [a for a in attempts_open if a.get("erro_nomeado")]
        baseline_attempts = [a for a in attempts_open if not a.get("erro_nomeado")]
        self.assertGreater(len(named_attempts), 0)
        self.assertGreater(len(baseline_attempts), 0)
        for a in named_attempts:
            self.assertIn(A.ATTEMPT_MEMORIZATION_CUE_KEY, a)
            expected_cue = S.get_memorization_cue(a["erro_nomeado"])
            self.assertIsNotNone(expected_cue)
            self.assertEqual(a["memorization_cue"], expected_cue.to_dict())
        for a in baseline_attempts:
            self.assertIn(A.ATTEMPT_MEMORIZATION_CUE_KEY, a)
            self.assertIsNone(a["memorization_cue"])

        # 2. run_session(80, seed=99, resolve_curiosity=False) abre 2 anomalias (passos 45 e 78).
        pending = sched_open.pending_hypotheses()
        self.assertEqual(len(pending), 2)
        self.assertEqual([p.triggered_at_step for p in pending], [45, 78])
        self.assertTrue(all(p.tipo == "paradoxo_tensao" for p in pending))
        self.assertFalse(sched_open.can_close_review())
        self.assertEqual(
            len(A.collect_curiosity_hypotheses(sched_open)),
            2,
        )

        ovb_open, _tree_open, pub_open = A.build_ovb(
            bank, fp, nodes_open, attempts_open, leaves_open, seed=99
        )
        self.assertFalse(ovb_open["review_closable"])
        report_open = A.verify(ovb_open, trusted_keys=[pub_open])
        self.assertTrue(report_open["memorization_cues_ok"])
        self.assertTrue(report_open["curiosity_hypotheses_ok"])
        self.assertFalse(report_open["review_closure_ok"])
        self.assertFalse(report_open["ok"])

        # Sessao com resolucao completa: review_closable=True e verify() OK.
        nodes, attempts, leaves, sched = A.run_session(
            bank, fp, 80, seed=99, resolve_curiosity=True, return_scheduler=True
        )
        self.assertTrue(sched.can_close_review())
        ovb, _tree, pub_hex = A.build_ovb(bank, fp, nodes, attempts, leaves, seed=99)
        self.assertTrue(ovb["review_closable"])
        report = A.verify(ovb, trusted_keys=[pub_hex])
        self.assertTrue(report["ok"], f"OVB intacto deveria verificar: {report}")
        self.assertTrue(report["memorization_cues_ok"])
        self.assertTrue(report["curiosity_hypotheses_ok"])

        # Negativo 1: remover/corromper memorization_cue em erro_nomeado deve falhar verify().
        bad_cue = copy.deepcopy(ovb)
        idx_named = next(i for i, a in enumerate(bad_cue["attempts"]) if a.get("erro_nomeado"))
        bad_cue["attempts"][idx_named]["memorization_cue"] = None
        r_bad_cue = A.verify(bad_cue, trusted_keys=[pub_hex])
        self.assertFalse(r_bad_cue["ok"])
        self.assertFalse(r_bad_cue["memorization_cues_ok"])

        # Negativo 2: memorization_cue forjado (chunk_cue alterado) deve falhar verify().
        forged_cue = copy.deepcopy(ovb)
        forged_cue["attempts"][idx_named]["memorization_cue"]["chunk_cue"] = "cue forjado"
        r_forged_cue = A.verify(forged_cue, trusted_keys=[pub_hex])
        self.assertFalse(r_forged_cue["ok"])
        self.assertFalse(r_forged_cue["memorization_cues_ok"])

        # Negativo 3: forjar review_closable=True com hipoteses pendentes deve falhar verify().
        forged_closable = copy.deepcopy(ovb_open)
        forged_closable["review_closable"] = True
        r_closable = A.verify(forged_closable, trusted_keys=[pub_open])
        self.assertFalse(r_closable["ok"])
        self.assertFalse(r_closable["curiosity_hypotheses_ok"])

        # Negativo 4: forjar resolved=True sem pergunta falsificavel/experimento minimo deve falhar.
        forged_resolved = copy.deepcopy(ovb_open)
        for h_item in forged_resolved["curiosity_hypotheses"]["hypotheses"]:
            h_item["resolved"] = True
        forged_resolved["curiosity_hypotheses"]["pending"] = []
        forged_resolved["curiosity_hypotheses"]["pending_count"] = 0
        forged_resolved["curiosity_hypotheses"]["can_close_review"] = True
        forged_resolved["review_closable"] = True
        r_forged_res = A.verify(forged_resolved, trusted_keys=[pub_open])
        self.assertFalse(r_forged_res["ok"])
        self.assertFalse(r_forged_res["curiosity_hypotheses_ok"])

        # Negativo 5: descartar silenciosamente curiosity_hypotheses deve falhar verify().
        dropped_hyps = copy.deepcopy(ovb)
        dropped_hyps["curiosity_hypotheses"] = {
            "can_close_review": True,
            "total_count": 0,
            "resolved_count": 0,
            "pending_count": 0,
            "pending": [],
            "hypotheses": [],
        }
        dropped_hyps["review_closable"] = True
        r_dropped = A.verify(dropped_hyps, trusted_keys=[pub_hex])
        self.assertFalse(r_dropped["ok"])
        self.assertFalse(r_dropped["curiosity_hypotheses_ok"])

        # 3. progress/ovb.json persistido tambem deve conter curiosity_hypotheses e review_closable.
        ovb_path = os.path.join(HERE, "progress", "ovb.json")
        with open(ovb_path, encoding="utf-8") as fh:
            persisted = json.load(fh)
        for field in A.OVB_CURIOSITY_FIELDS:
            self.assertIn(field, persisted)
        self.assertIsInstance(persisted["curiosity_hypotheses"], dict)
        self.assertGreaterEqual(persisted["curiosity_hypotheses"]["total_count"], 2)
        self.assertEqual(
            persisted["review_closable"],
            persisted["curiosity_hypotheses"]["can_close_review"],
        )
        self.assertTrue(
            all("memorization_cue" in att for att in persisted["attempts"]),
            "todas as tentativas em progress/ovb.json devem registrar memorization_cue",
        )

    def test_ovb_blocks_verified_status_when_curiosity_hypotheses_unresolved(self):
        exercises_path = os.path.join(HERE, "exercises", "exercises.json")
        bank, fp = A.build_bank(exercises_path)

        # 1. Sessão com hipóteses de curiosidade não resolvidas (seed=99, 80 tentativas -> passos 45 e 78).
        nodes_open, attempts_open, leaves_open = A.run_session(
            bank, fp, 80, seed=99, resolve_curiosity=False
        )
        ovb_open, _tree_open, pub_open = A.build_ovb(
            bank, fp, nodes_open, attempts_open, leaves_open, seed=99
        )

        # Wiring de memorization_cue em todas as tentativas com erro_nomeado.
        named_attempts = [a for a in ovb_open["attempts"] if a.get("erro_nomeado")]
        self.assertGreater(len(named_attempts), 0)
        for att in named_attempts:
            self.assertIsInstance(att.get("memorization_cue"), dict)
            self.assertIn("chunk_cue", att["memorization_cue"])
            self.assertIn("invariant", att["memorization_cue"])
            self.assertIn("minimal_counterexample", att["memorization_cue"])

        # Wiring de curiosity_hypotheses e bloqueio fail-closed do status verified.
        curiosity_open = ovb_open.get("curiosity_hypotheses")
        self.assertIsInstance(curiosity_open, dict)
        self.assertFalse(curiosity_open["can_close_review"])
        self.assertEqual(curiosity_open["pending_count"], 2)
        self.assertEqual(len(curiosity_open["pending"]), 2)
        self.assertEqual(ovb_open["status"], A.STATUS_REVIEW_BLOCKED_OPEN_HYPOTHESES)
        self.assertEqual(
            ovb_open["signed_attestation"]["attestation"]["status"],
            A.STATUS_REVIEW_BLOCKED_OPEN_HYPOTHESES,
        )

        report_open = A.verify(ovb_open, trusted_keys=[pub_open])
        self.assertFalse(report_open["ok"])
        self.assertTrue(report_open["memorization_cue_bound_ok"])
        self.assertTrue(report_open["curiosity_hypotheses_ok"])
        self.assertFalse(report_open["review_closure_ok"])

        # 2. Fail-closed adversarial: tentar forjar status='verified' com hipóteses pendentes falha.
        forged_status = copy.deepcopy(ovb_open)
        forged_pub, forged_sec = A.generate_ed25519_keypair()
        forged_att = A.sign_progress_attestation(
            forged_status["wormgraph_nodes"],
            forged_status["agent_identity"],
            forged_status["mmr_root"],
            forged_sec,
            forged_pub,
            status=A.STATUS_VERIFIED,
        )
        forged_status["status"] = A.STATUS_VERIFIED
        forged_status["signed_attestation"] = forged_att.to_dict()
        forged_status["signatures"] = [forged_att.signature.hex()]
        report_forged = A.verify(forged_status, trusted_keys=[forged_pub.hex()])
        self.assertFalse(report_forged["ok"])
        self.assertFalse(report_forged["review_closure_ok"])

        # Forjar curiosity_hypotheses.can_close_review=True sem fechar nos nós também falha.
        forged_summary = copy.deepcopy(forged_status)
        forged_summary["curiosity_hypotheses"]["can_close_review"] = True
        forged_summary["curiosity_hypotheses"]["pending_count"] = 0
        forged_summary["curiosity_hypotheses"]["pending"] = []
        report_forged_summary = A.verify(forged_summary, trusted_keys=[forged_pub.hex()])
        self.assertFalse(report_forged_summary["ok"])
        self.assertFalse(report_forged_summary["curiosity_hypotheses_ok"])
        self.assertFalse(report_forged_summary["review_closure_ok"])

        # 3. Sessão em que StudentModel submete (falsifiable_question, minimal_experiment) fecha anomalias.
        nodes_closed, attempts_closed, leaves_closed = A.run_session(
            bank, fp, 80, seed=99, resolve_curiosity=True
        )
        ovb_closed, _tree_closed, pub_closed = A.build_ovb(
            bank, fp, nodes_closed, attempts_closed, leaves_closed, seed=99
        )
        curiosity_closed = ovb_closed["curiosity_hypotheses"]
        self.assertTrue(curiosity_closed["can_close_review"])
        self.assertGreaterEqual(curiosity_closed["total_count"], 2)
        self.assertEqual(curiosity_closed["pending_count"], 0)
        self.assertEqual(curiosity_closed["resolved_count"], curiosity_closed["total_count"])
        for hyp in curiosity_closed["hypotheses"]:
            self.assertTrue(hyp["resolved"])
            self.assertIn("?", hyp["falsifiable_question"])
            self.assertGreaterEqual(len(hyp["minimal_experiment"].strip()), 10)
        self.assertEqual(ovb_closed["status"], A.STATUS_VERIFIED)
        self.assertEqual(
            ovb_closed["signed_attestation"]["attestation"]["status"],
            A.STATUS_VERIFIED,
        )

        report_closed = A.verify(ovb_closed, trusted_keys=[pub_closed])
        self.assertTrue(report_closed["ok"], f"OVB resolvido deveria verificar: {report_closed}")
        self.assertTrue(report_closed["memorization_cue_bound_ok"])
        self.assertTrue(report_closed["curiosity_hypotheses_ok"])
        self.assertTrue(report_closed["review_closure_ok"])

        # 4. Adulterar memorization_cue em uma tentativa falha memorization_cue_bound_ok.
        tampered_cue = copy.deepcopy(ovb_closed)
        idx_cue = next(
            i for i, a in enumerate(tampered_cue["attempts"]) if a["memorization_cue"] is not None
        )
        tampered_cue["attempts"][idx_cue]["memorization_cue"]["chunk_cue"] = "FORJADO"
        report_tampered = A.verify(tampered_cue, trusted_keys=[pub_closed])
        self.assertFalse(report_tampered["ok"])
        self.assertFalse(report_tampered["memorization_cue_bound_ok"])


if __name__ == "__main__":
    if "--only-curriculum" in sys.argv[1:]:
        try:
            test_curriculum_rubric()
        except AssertionError as exc:
            print(f"FAIL  test_curriculum_rubric  — {exc}", file=sys.stderr)
            sys.exit(1)
        print("PASS  test_curriculum_rubric  — 13 módulos e 4 cláusulas verificados")
        sys.exit(0)
    sys.exit(main())
