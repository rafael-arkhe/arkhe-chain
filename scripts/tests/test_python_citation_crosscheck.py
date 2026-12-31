import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1]))
import python_citation_crosscheck as checker

FIXTURE = (
    Path(__file__).resolve().parents[2] / "tests/evaluation/python-citation-reference-export-v1"
)


class CrosscheckTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "export"
        shutil.copytree(FIXTURE, self.root)

    def edit(self, name, change):
        path = self.root / name
        value = json.loads(path.read_text(encoding="utf-8"))
        change(value)
        path.write_text(json.dumps(value), encoding="utf-8")

    def test_actual_native_export_matches_score_report_digest_and_wer(self):
        result = checker.check_export(self.root)
        self.assertEqual(result["agreement"], "MATCHED")
        self.assertEqual(result["claims"][0]["error_kind"], "PolarityMismatch")
        self.assertEqual(result["claims"][0]["claim_negations"], 0)
        self.assertEqual(result["claims"][0]["evidence_negations"], 1)
        self.assertTrue(result["unsigned_wer_encoding_and_digest_matched"])
        self.assertFalse(result["production_trust_field_modified"])

    def test_altered_native_verdict_is_rejected(self):
        self.edit("citation-report.json", lambda r: r.update(status="PASS_LEXICAL"))
        with self.assertRaises(ValueError):
            checker.check_export(self.root)

    def test_altered_worker_is_rejected_even_if_lexical_report_matches(self):
        self.edit(
            "native-evidence.json", lambda r: r["worker_record"].update(module_version="altered")
        )
        with self.assertRaises(ValueError):
            checker.check_export(self.root)

    def test_report_digest_tampering_is_rejected(self):
        self.edit("native-evidence.json", lambda r: r.update(citation_report_digest="0" * 64))
        with self.assertRaises(ValueError):
            checker.check_export(self.root)

    def test_unicode_is_unsupported_not_silently_compared(self):
        self.edit("retrieval.json", lambda r: r["chunks"][0].update(text="São Paulo"))
        with self.assertRaises(checker.UnsupportedProfile):
            checker.check_export(self.root)

    def test_duplicate_keys_and_extra_claim_metadata_are_rejected(self):
        with self.assertRaises(ValueError):
            checker.strict_json('{"x":1,"x":2}')

        def change(r):
            answer = json.loads(r["answer"])
            answer["claims"][0]["hidden"] = "metadata"
            r["answer"] = json.dumps(answer)

        self.edit("generation.json", change)
        with self.assertRaises(ValueError):
            checker.check_export(self.root)

    def test_boolean_cbor_is_not_integer_encoding(self):
        self.assertEqual(checker.cbor(False), bytes.fromhex("f4"))
        self.assertEqual(checker.cbor(True), bytes.fromhex("f5"))
        self.assertNotEqual(checker.cbor(True), checker.cbor(1))

    def test_polarity_mismatch_is_rejected_and_matching_polarity_passes(self):
        inverted = checker.lexical(
            {"text": "transfer is not prohibited by policy", "evidence_id": "p"},
            {"p": "transfer is prohibited by policy"},
        )
        self.assertEqual(inverted["status"], "FAIL_LEXICAL")
        self.assertEqual(inverted["error_kind"], "PolarityMismatch")
        self.assertEqual(inverted["claim_negations"], 1)
        self.assertEqual(inverted["evidence_negations"], 0)

        sydney_inverted = checker.lexical(
            {"text": "Sydney has not 5 offices.", "evidence_id": "s"},
            {"s": "Sydney has 5 offices."},
        )
        self.assertEqual(sydney_inverted["status"], "FAIL_LEXICAL")
        self.assertEqual(sydney_inverted["error_kind"], "PolarityMismatch")

        aligned = checker.lexical(
            {"text": "transfer is not prohibited by policy", "evidence_id": "p"},
            {"p": "transfer is not prohibited by policy"},
        )
        self.assertEqual(aligned["status"], "PASS_LEXICAL")
        self.assertIsNone(aligned["error_kind"])

    def test_nli_v2_report_profile_validates_digest_scores_and_rejects_tampering(self):
        nli_digest = "b" * 64
        v2_report = {
            "phase": "structured_citation_diagnostic",
            "verifier": "arkhe_rag::citation::NliEntailmentVerifier",
            "nli_model_digest": nli_digest,
            "status": "FAIL_ENTAILMENT",
            "scope": "EXPLICIT_CLAIMS_VS_AUTHORIZED_TEXT_CHUNKS",
            "claims": [
                {
                    "status": "FAIL_ENTAILMENT",
                    "evidence_id": "provider",
                    "entailment_label": "contradiction",
                    "entailment_bps": 100,
                    "contradiction_bps": 9700,
                    "neutral_bps": 200,
                    "reason": 'SemanticContradiction { claim: "..." }',
                }
            ],
            "authorized_chunks": ["provider"],
            "authorized_content_digests": 2,
            "semantic_entailment": "FAIL_ENTAILMENT",
            "source_factual_validity": "NOT_VERIFIED",
            "host_supplied_acl_and_digest_trust": True,
            "capability_demonstrated": False,
        }
        report_digest = checker.b3(
            b"AKG:PILOT:CITATION-REPORT:v1\0" + checker.cbor(v2_report)
        ).hex()
        (self.root / "citation-report.json").write_text(json.dumps(v2_report), encoding="utf-8")
        (self.root / "manifest.json").write_text(
            json.dumps(
                {
                    "nli_model_digest": nli_digest,
                    "sampling": {"raw_prompt": False},
                }
            ),
            encoding="utf-8",
        )

        def update_native(native):
            native["citation_report"] = v2_report
            native["citation_report_digest"] = report_digest
            worker = native["worker_record"]
            worker["uncertainty_note"] = (
                f"unsigned host observation; lexical_citation_report={report_digest}"
            )
            projection = {
                k: worker[k]
                for k in (
                    "module_id",
                    "module_version",
                    "input_digest",
                    "output_digest",
                    "evidence_refs",
                    "confidence_bps",
                    "uncertainty_note",
                    "execution_id",
                )
            }
            projection["input_digest"] = bytes(worker["input_digest"])
            projection["output_digest"] = bytes(worker["output_digest"])
            projection["evidence_refs"] = [bytes(v) for v in worker["evidence_refs"]]
            if worker.get("operation") is not None:
                projection["operation"] = worker["operation"]
            encoded = checker.cbor(projection)
            native["worker_cbor_hex"] = encoded.hex()
            native["worker_digest"] = checker.b3(b"AKG:WER:v1\0" + encoded).hex()

        self.edit("native-evidence.json", update_native)
        result = checker.check_export(self.root)
        self.assertEqual(result["profile"], "ASCII_LEXICAL_AND_NLI_ENTAILMENT_V2")
        self.assertEqual(result["agreement"], "MATCHED")
        self.assertEqual(result["nli_model_digest"], nli_digest)
        self.assertEqual(result["semantic_entailment"], "FAIL_ENTAILMENT")

        # Tampering manifest nli_model_digest must fail validation.
        self.edit("manifest.json", lambda m: m.update(nli_model_digest="c" * 64))
        with self.assertRaises(ValueError):
            checker.check_export(self.root)

    def _write_v2_export(self, nli_digest, manifest_obj):
        v2_report = {
            "phase": "structured_citation_diagnostic",
            "verifier": "arkhe_rag::citation::NliEntailmentVerifier",
            "nli_model_digest": nli_digest,
            "status": "FAIL_ENTAILMENT",
            "scope": "EXPLICIT_CLAIMS_VS_AUTHORIZED_TEXT_CHUNKS",
            "claims": [
                {
                    "status": "FAIL_ENTAILMENT",
                    "evidence_id": "provider",
                    "entailment_label": "contradiction",
                    "entailment_bps": 100,
                    "contradiction_bps": 9700,
                    "neutral_bps": 200,
                    "reason": 'SemanticContradiction { claim: "..." }',
                }
            ],
            "authorized_chunks": ["provider"],
            "authorized_content_digests": 2,
            "semantic_entailment": "FAIL_ENTAILMENT",
            "source_factual_validity": "NOT_VERIFIED",
            "host_supplied_acl_and_digest_trust": True,
            "capability_demonstrated": False,
        }
        report_digest = checker.b3(
            b"AKG:PILOT:CITATION-REPORT:v1\0" + checker.cbor(v2_report)
        ).hex()
        (self.root / "citation-report.json").write_text(json.dumps(v2_report), encoding="utf-8")
        (self.root / "manifest.json").write_text(json.dumps(manifest_obj), encoding="utf-8")

        def update_native(native):
            native["citation_report"] = v2_report
            native["citation_report_digest"] = report_digest
            worker = native["worker_record"]
            worker["uncertainty_note"] = (
                f"unsigned host observation; lexical_citation_report={report_digest}"
            )
            projection = {
                k: worker[k]
                for k in (
                    "module_id",
                    "module_version",
                    "input_digest",
                    "output_digest",
                    "evidence_refs",
                    "confidence_bps",
                    "uncertainty_note",
                    "execution_id",
                )
            }
            projection["input_digest"] = bytes(worker["input_digest"])
            projection["output_digest"] = bytes(worker["output_digest"])
            projection["evidence_refs"] = [bytes(v) for v in worker["evidence_refs"]]
            if worker.get("operation") is not None:
                projection["operation"] = worker["operation"]
            encoded = checker.cbor(projection)
            native["worker_cbor_hex"] = encoded.hex()
            native["worker_digest"] = checker.b3(b"AKG:WER:v1\0" + encoded).hex()

        self.edit("native-evidence.json", update_native)

    def test_strict_json_enforces_f01_nonfinite_overflow_nfc_and_surrogates(self):
        cases = [
            ("positive_float_overflow", '{"score": 1e309}'),
            ("negative_float_overflow", '{"score": -1e309}'),
            ("nan_constant", '{"score": NaN}'),
            ("infinity_constant", '{"score": Infinity}'),
            ("nfc_nfd_key_collision", '{"caf\\u00e9": 1, "cafe\\u0301": 2}'),
            ("escaped_high_surrogate_value", '{"bad": "\\ud800"}'),
            ("escaped_low_surrogate_value", '{"bad": "\\udfff"}'),
            ("escaped_surrogate_key", '{"\\ud800": 1}'),
            ("raw_surrogate_str", '{"bad": "\ud800"}'),
            ("invalid_utf8_bytes", b'{"bad": "\xff"}'),
        ]
        for label, payload in cases:
            with self.subTest(case=label):
                with self.assertRaises(ValueError):
                    checker.strict_json(payload)

        # Valid UTF-16 surrogate pair decodes to valid Unicode scalar value.
        self.assertEqual(
            checker.strict_json('{"emoji": "\\ud83d\\ude00"}'), {"emoji": "\U0001f600"}
        )

    def test_matches_native_rejects_nonfinite_score_and_surrogate_claim(self):
        claim = {"text": "alpha", "evidence_id": "e1"}
        expected = {
            "status": "FAIL_LEXICAL",
            "error_kind": "InsufficientSupport",
            "evidence_id": "e1",
            "jaccard_score": 0.25,
        }
        for label, reason in [
            ("overflow_score", 'InsufficientSupport { claim: "alpha", score: 1e309 }'),
            ("negative_overflow_score", 'InsufficientSupport { claim: "alpha", score: -1e309 }'),
            ("surrogate_claim", 'InsufficientSupport { claim: "\\ud800", score: 0.25 }'),
        ]:
            with self.subTest(case=label):
                observed = {
                    "status": "FAIL_LEXICAL",
                    "evidence_id": "e1",
                    "reason": reason,
                }
                self.assertFalse(checker.matches_native(expected, observed, claim))

    def test_nli_v2_rejects_all_zero_digest_and_non_false_raw_prompt(self):
        zero_digest = "0" * 64
        self.assertFalse(checker._is_sha256_hex(zero_digest))
        self._write_v2_export(
            zero_digest,
            {"nli_model_digest": zero_digest, "sampling": {"raw_prompt": False}},
        )
        with self.assertRaises(ValueError):
            checker.check_export(self.root)

        valid_digest = "b" * 64
        bad_manifests = [
            (
                "raw_prompt_true",
                {"nli_model_digest": valid_digest, "sampling": {"raw_prompt": True}},
            ),
            ("string_true", {"nli_model_digest": valid_digest, "sampling": {"raw_prompt": "true"}}),
            (
                "string_false",
                {"nli_model_digest": valid_digest, "sampling": {"raw_prompt": "false"}},
            ),
            ("int_one", {"nli_model_digest": valid_digest, "sampling": {"raw_prompt": 1}}),
            ("int_zero", {"nli_model_digest": valid_digest, "sampling": {"raw_prompt": 0}}),
            ("none_value", {"nli_model_digest": valid_digest, "sampling": {"raw_prompt": None}}),
            ("missing_key", {"nli_model_digest": valid_digest, "sampling": {}}),
            ("missing_sampling", {"nli_model_digest": valid_digest}),
            ("non_dict_sampling", {"nli_model_digest": valid_digest, "sampling": "disabled"}),
            ("none_sampling", {"nli_model_digest": valid_digest, "sampling": None}),
        ]
        for label, bad_manifest in bad_manifests:
            with self.subTest(case=label):
                self._write_v2_export(valid_digest, bad_manifest)
                with self.assertRaises(ValueError):
                    checker.check_export(self.root)


if __name__ == "__main__":
    unittest.main()
