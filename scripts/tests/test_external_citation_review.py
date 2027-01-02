import ast
import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1]))
from grade_external_citation_review import (
    _is_placeholder_identifier,
    grade,
    parse,
    validate_submission_metadata,
)
from prepare_external_citation_review import PUBLIC_FILES, prepare


class ExternalReviewTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.package = self.root / "package"
        prepare(self.package)
        self.implementation = self.root / "submitted.py"
        self.implementation.write_text(
            'raise RuntimeError("must not execute reviewer code")\n', encoding="utf-8"
        )
        self.responses = self.root / "responses.jsonl"
        self.responses.write_bytes((self.package / "private/answers.jsonl").read_bytes())
        self.submission = self.root / "submission.json"
        manifest = json.loads((self.package / "public/submission.json").read_text())
        manifest.update(
            submission_kind="ORGANIZER_SELF_TEST",
            reviewer_id="fixture",
            organization="organizer",
            implementation_sha256=hashlib.sha256(self.implementation.read_bytes()).hexdigest(),
            no_prior_implementation_access=False,
            organization_independent_of_original_authors=False,
        )
        self.submission.write_text(json.dumps(manifest), encoding="utf-8")

    def grade(self):
        return grade(self.package, self.responses, self.submission, self.implementation)

    def test_public_archive_has_no_answers_or_implementation(self):
        with zipfile.ZipFile(self.package / "external-review.zip") as archive:
            self.assertEqual(set(archive.namelist()), PUBLIC_FILES)
            rows = [json.loads(line) for line in archive.read("cases.jsonl").splitlines()]
            self.assertEqual(len(rows), 75)
            self.assertTrue(all(set(r) == {"case_id", "claim", "evidence"} for r in rows))
            self.assertFalse(
                any("private" in n or n.endswith((".py", ".rs")) for n in archive.namelist())
            )

    def test_matching_selftest_is_not_external_independence_or_code_execution(self):
        result = self.grade()
        self.assertEqual(result["conformance"], "MATCHED")
        self.assertEqual(result["matched_cases"], 75)
        self.assertFalse(result["organizational_independence_verified"])
        self.assertFalse(result["reviewer_code_executed"])
        self.assertEqual(result["submission_kind"], "ORGANIZER_SELF_TEST")

    def test_declared_independence_does_not_verify_it(self):
        value = json.loads(self.submission.read_text())
        value.update(
            submission_kind="EXTERNAL_REVIEW",
            no_prior_implementation_access=True,
            organization_independent_of_original_authors=True,
        )
        self.submission.write_text(json.dumps(value))
        result = self.grade()
        self.assertTrue(result["reviewer_claims_organization_independence"])
        self.assertFalse(result["organizational_independence_verified"])
        self.assertFalse(result["production_trust_field_modified"])

    def test_changed_answer_and_missing_answer_do_not_reduce_denominator(self):
        rows = [json.loads(line) for line in self.responses.read_text().splitlines()]
        rows[0]["verdict"]["status"] = (
            "FAIL_LEXICAL" if rows[0]["verdict"]["status"] == "PASS_LEXICAL" else "PASS_LEXICAL"
        )
        rows.pop()
        self.responses.write_text("".join(json.dumps(r) + "\n" for r in rows))
        result = self.grade()
        self.assertEqual(result["conformance"], "MISMATCH")
        self.assertEqual(result["expected_cases"], 75)
        self.assertEqual(result["matched_cases"], 73)
        self.assertEqual(len(result["missing_case_ids"]), 1)

    def test_duplicate_and_boolean_cardinality_are_invalid(self):
        rows = self.responses.read_text().splitlines()
        self.responses.write_text("\n".join(rows + [rows[0]]) + "\n")
        with self.assertRaises(ValueError):
            self.grade()
        value = json.loads(rows[0])
        value["verdict"]["jaccard_numerator"] = True
        self.responses.write_text(json.dumps(value) + "\n" + "\n".join(rows[1:]) + "\n")
        with self.assertRaises(ValueError):
            self.grade()

    def test_public_package_and_source_tampering_are_rejected(self):
        self.implementation.write_text("changed")
        with self.assertRaises(ValueError):
            self.grade()
        with (self.package / "public/PROFILE.md").open("a") as stream:
            stream.write("changed")
        with self.assertRaises(ValueError):
            self.grade()

    def test_grader_remains_self_contained_without_tool_broker_import(self):
        script_path = Path(__file__).parents[1] / "grade_external_citation_review.py"
        tree = ast.parse(script_path.read_text(encoding="utf-8"))
        imported_modules = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported_modules.update(alias.name.split(".")[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported_modules.add(node.module.split(".")[0])
        self.assertNotIn("tool_broker", imported_modules)

    def test_strict_json_parse_rejects_f01_overflow_nfc_and_surrogates(self):
        self.assertEqual(
            parse('{"a": 1, "b": "caf\\u00e9", "c": [1.25, true, null]}'),
            {"a": 1, "b": "café", "c": [1.25, True, None]},
        )
        self.assertEqual(parse(b'{"ok": true}'), {"ok": True})
        for bad_payload in (
            None,
            123,
            b'{"a": "\xff"}',
            '{"x": NaN}',
            '{"x": Infinity}',
            '{"x": -Infinity}',
            '{"x": 1e309}',
            '{"x": -1e309}',
            '{"a": 1, "a": 2}',
            '{"caf\\u00e9": 1, "cafe\\u0301": 2}',
            '{"café": 1, "cafe\u0301": 2}',
            '{"a": "\\ud800"}',
            '["\\udfff"]',
            '{"\\ud800": 1}',
            '{"a": "\ud800"}',
        ):
            with self.subTest(payload=bad_payload):
                with self.assertRaises(ValueError):
                    parse(bad_payload)

    def test_grade_rejects_nfc_duplicate_key_and_surrogate_in_submission_or_responses(self):
        self.submission.write_text('{"caf\\u00e9": 1, "cafe\\u0301": 2}', encoding="utf-8")
        with self.assertRaises(ValueError):
            self.grade()

        manifest = json.loads((self.package / "public/submission.json").read_text())
        manifest.update(
            submission_kind="ORGANIZER_SELF_TEST",
            reviewer_id="fixture",
            organization="organizer",
            implementation_sha256=hashlib.sha256(self.implementation.read_bytes()).hexdigest(),
            no_prior_implementation_access=False,
            organization_independent_of_original_authors=False,
        )
        self.submission.write_text(json.dumps(manifest), encoding="utf-8")

        rows = self.responses.read_text(encoding="utf-8").splitlines()
        bad_row = rows[0].replace('"PASS_LEXICAL"', '"\\ud800"', 1)
        if bad_row == rows[0]:
            bad_row = rows[0].replace('"FAIL_LEXICAL"', '"\\ud800"', 1)
        self.responses.write_text(bad_row + "\n" + "\n".join(rows[1:]) + "\n", encoding="utf-8")
        with self.assertRaises(ValueError):
            self.grade()

    def test_parse_and_grade_reject_strict_json_f01_violations(self):
        for label, payload in (
            ("ieee754_overflow", '{"v": 1e309}'),
            ("nfc_collision", '{"caf\u00e9": 1, "cafe\u0301": 2}'),
            ("lone_surrogate", '{"s": "\\ud800"}'),
        ):
            with self.subTest(target="parse", case=label):
                with self.assertRaises(ValueError):
                    parse(payload)

        base_submission = self.submission.read_text(encoding="utf-8")
        self.assertTrue(base_submission.endswith("}"))
        for label, extra_fields in (
            ("ieee754_overflow", ', "v": 1e309'),
            ("nfc_collision", ', "caf\u00e9": 1, "cafe\u0301": 2'),
            ("lone_surrogate", ', "s": "\\ud800"'),
        ):
            with self.subTest(target="grade", case=label):
                self.submission.write_text(
                    base_submission[:-1] + extra_fields + "}", encoding="utf-8"
                )
                with self.assertRaises(ValueError):
                    self.grade()

    def test_non_object_submission_raises_value_error_and_cli_exits_2_invalid_submission(self):
        script_path = Path(__file__).parents[1] / "grade_external_citation_review.py"
        for idx, raw_payload in enumerate(("[]", '"str"', "123")):
            with self.subTest(payload=raw_payload):
                parsed = json.loads(raw_payload)
                with self.assertRaises(ValueError):
                    validate_submission_metadata(parsed)

                self.submission.write_text(raw_payload, encoding="utf-8")
                with self.assertRaises(ValueError):
                    self.grade()

                output_path = self.root / f"invalid-submission-{idx}.json"
                proc = subprocess.run(
                    [
                        sys.executable,
                        str(script_path),
                        "--package-dir",
                        str(self.package),
                        "--responses",
                        str(self.responses),
                        "--submission",
                        str(self.submission),
                        "--implementation-file",
                        str(self.implementation),
                        "--output",
                        str(output_path),
                    ],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 2, msg=proc.stderr)
                self.assertTrue(output_path.is_file())
                report = json.loads(output_path.read_text(encoding="utf-8"))
                self.assertEqual(report["conformance"], "INVALID_SUBMISSION")
                self.assertFalse(report["reviewer_code_executed"])
                self.assertFalse(report["organizational_independence_verified"])

    def test_invalid_reviewer_id_and_organization_are_rejected(self):
        base = json.loads(self.submission.read_text(encoding="utf-8"))
        non_string_values = (True, 123, ["a"], {"b": 1})
        whitespace_values = ("", "   ", "\t\n")
        placeholder_values = ("TODO", "TBD", "N/A", "placeholder", "xxx")

        for placeholder in placeholder_values:
            with self.subTest(helper_placeholder=placeholder):
                self.assertTrue(_is_placeholder_identifier(placeholder))

        for field in ("reviewer_id", "organization"):
            for bad_value in (*non_string_values, *whitespace_values, *placeholder_values):
                with self.subTest(field=field, value=bad_value):
                    mutated = dict(base)
                    mutated[field] = bad_value
                    with self.assertRaises(ValueError):
                        validate_submission_metadata(mutated)
                    self.submission.write_text(json.dumps(mutated), encoding="utf-8")
                    with self.assertRaises(ValueError):
                        self.grade()

    def test_organizer_self_test_rejects_contradictory_independence_flags(self):
        base = json.loads(self.submission.read_text(encoding="utf-8"))
        cases = (
            (True, False),
            (False, True),
            (True, True),
        )
        for no_prior_access, org_independent in cases:
            with self.subTest(
                no_prior_implementation_access=no_prior_access,
                organization_independent_of_original_authors=org_independent,
            ):
                mutated = dict(base)
                mutated.update(
                    submission_kind="ORGANIZER_SELF_TEST",
                    no_prior_implementation_access=no_prior_access,
                    organization_independent_of_original_authors=org_independent,
                )
                with self.assertRaises(ValueError):
                    validate_submission_metadata(mutated)
                self.submission.write_text(json.dumps(mutated), encoding="utf-8")
                with self.assertRaises(ValueError):
                    self.grade()

    def test_validate_submission_metadata_rejects_non_dict_and_cli_fails_closed(self):
        for payload in ([], "not-an-object", 123, True, None):
            with self.subTest(target="validate_submission_metadata", payload=payload):
                with self.assertRaises(ValueError):
                    validate_submission_metadata(payload)

            with self.subTest(target="grade", payload=payload):
                self.submission.write_text(json.dumps(payload), encoding="utf-8")
                with self.assertRaises(ValueError):
                    self.grade()

        self.submission.write_text("[]", encoding="utf-8")
        report_path = self.root / "non-dict-report.json"
        proc = subprocess.run(
            [
                sys.executable,
                "-O",
                str(Path(__file__).parents[1] / "grade_external_citation_review.py"),
                "--package-dir",
                str(self.package),
                "--responses",
                str(self.responses),
                "--submission",
                str(self.submission),
                "--implementation-file",
                str(self.implementation),
                "--output",
                str(report_path),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 2, proc.stderr)
        report = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertEqual(report["conformance"], "INVALID_SUBMISSION")
        self.assertFalse(report["reviewer_code_executed"])
        self.assertFalse(report["organizational_independence_verified"])

    def test_validate_submission_metadata_rejects_non_str_empty_and_placeholder_identities(self):
        base = json.loads(self.submission.read_text(encoding="utf-8"))
        invalid_values = (
            None,
            123,
            True,
            ["alice"],
            {"id": "alice"},
            "",
            "   ",
            "\t\n",
            "TODO",
            "TBD",
            "TBA",
            "N/A",
            "NA",
            "WIP",
            "WIP: preencher",
            "placeholder",
            "unknown",
            "none",
            "null",
            "anonymous",
            "anon",
            "redacted",
            "pending",
            "pendente",
            "test",
            "teste",
            "---",
            "???",
            "...",
            "aaaa",
            "[TODO]",
            "<TBD>",
        )
        for field in ("reviewer_id", "organization"):
            for bad in invalid_values:
                candidate = dict(base)
                candidate[field] = bad
                with self.subTest(field=field, bad=bad):
                    with self.assertRaises(ValueError):
                        validate_submission_metadata(candidate)

        for reviewer_id, organization in (
            ("fixture", "organizer"),
            ("ana", "bob"),
            ("ext-01", "Universidade de São Paulo"),
            ("João Silva", "Instituto Arkhe"),
        ):
            candidate = dict(base)
            candidate["reviewer_id"] = reviewer_id
            candidate["organization"] = organization
            with self.subTest(valid=(reviewer_id, organization)):
                self.assertEqual(validate_submission_metadata(candidate), candidate)

    def test_validate_submission_metadata_rejects_organizer_selftest_claiming_independence(self):
        base = json.loads(self.submission.read_text(encoding="utf-8"))
        base["submission_kind"] = "ORGANIZER_SELF_TEST"
        contradictory_pairs = (
            (True, False),
            (False, True),
            (True, True),
        )
        for no_prior, org_indep in contradictory_pairs:
            candidate = dict(base)
            candidate["no_prior_implementation_access"] = no_prior
            candidate["organization_independent_of_original_authors"] = org_indep
            with self.subTest(no_prior=no_prior, org_indep=org_indep):
                with self.assertRaises(ValueError):
                    validate_submission_metadata(candidate)
                self.submission.write_text(json.dumps(candidate), encoding="utf-8")
                with self.assertRaises(ValueError):
                    self.grade()

        valid_external = dict(base)
        valid_external["submission_kind"] = "EXTERNAL_REVIEW"
        valid_external["no_prior_implementation_access"] = True
        valid_external["organization_independent_of_original_authors"] = True
        self.assertEqual(validate_submission_metadata(valid_external), valid_external)

    def test_ci_workflow_enforces_external_citation_review_suite(self):
        workflow_path = (
            Path(__file__).resolve().parents[2] / ".github" / "workflows" / "python-monorepo-ci.yml"
        )
        content = workflow_path.read_text(encoding="utf-8")
        self.assertIn(
            "python -O -m pytest --noconftest -q scripts/tests/test_external_citation_review.py",
            content,
        )
        for watched_path in (
            "scripts/grade_external_citation_review.py",
            "scripts/prepare_external_citation_review.py",
            "scripts/tests/test_external_citation_review.py",
        ):
            self.assertIn(watched_path, content)


if __name__ == "__main__":
    unittest.main()
