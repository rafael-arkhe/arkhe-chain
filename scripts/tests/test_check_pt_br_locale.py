"""Testes unitários para scripts/check_pt_br_locale.py."""

from __future__ import annotations

import contextlib
import io
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import check_pt_br_locale as locale_guard  # noqa: E402

EXPECTED_F1_F6_MODULES: tuple[str, ...] = (
    "cognition/arkhe-runtime/arkhe_runtime/experiment_contract.py",
    "cognition/arkhe-runtime/arkhe_runtime/agi_eval_protocol.py",
    "cognition/arkhe-runtime/arkhe_runtime/cognitive_candidate_pipeline.py",
    "cognition/arkhe-runtime/arkhe_runtime/viability_observatory.py",
    "cognition/arkhe-runtime/arkhe_runtime/operational_governance.py",
    "cognition/arkhe-runtime/arkhe_runtime/independent_assurance.py",
)

EXPECTED_INTRA_MODULES: tuple[str, ...] = (
    "apps/arkhe-intra/lib/bench.mjs",
    "apps/arkhe-intra/lib/evaluation-artifacts.mjs",
    "apps/arkhe-intra/lib/evaluation-core.mjs",
    "apps/arkhe-intra/lib/evaluation-worker.mjs",
    "apps/arkhe-intra/lib/evaluations.mjs",
)


def test_scans_f1_f6_and_intra_evaluation_modules_for_ptbr() -> None:
    default_paths = [ROOT / rel for rel in locale_guard.DEFAULT_TARGETS]
    collected = locale_guard.collect_files(default_paths)
    collected_rel = {path.relative_to(ROOT).as_posix() for path in collected}

    for rel in EXPECTED_F1_F6_MODULES:
        assert rel in collected_rel, f"Módulo F1-F6 ausente em collect_files: {rel}"
    for rel in EXPECTED_INTRA_MODULES:
        assert rel in collected_rel, f"Módulo arkhe-intra ausente em collect_files: {rel}"

    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        mjs_dir = root / "intra"
        mjs_dir.mkdir()
        mjs_clean = mjs_dir / "evaluation-ok.mjs"
        mjs_clean.write_text(
            "export const MSG = 'Indicador funcional auditável em pt-BR.';\n",
            encoding="utf-8",
        )
        assert locale_guard.collect_files([mjs_dir]) == [mjs_clean]
        assert locale_guard.main([str(mjs_dir)]) == 0

        pt_pt_term = "fich" + "eiro"
        mjs_pt_pt = mjs_dir / "evaluation-ptpt.mjs"
        mjs_pt_pt.write_text(
            f"export const ERR = 'Falha ao abrir o {pt_pt_term}';\n",
            encoding="utf-8",
        )
        stderr_pt_pt = io.StringIO()
        with contextlib.redirect_stderr(stderr_pt_pt):
            assert locale_guard.main([str(mjs_pt_pt)]) == 1
        assert "termo pt-PT proibido" in stderr_pt_pt.getvalue()
        assert pt_pt_term in stderr_pt_pt.getvalue()

        sentience_term = "senci" + "ência"
        py_anthro = root / "f1_anthro.py"
        py_anthro.write_text(
            f'STATUS = "Evidência de {sentience_term} no runtime"\n',
            encoding="utf-8",
        )
        stderr_py_anthro = io.StringIO()
        with contextlib.redirect_stderr(stderr_py_anthro):
            assert locale_guard.main([str(py_anthro)]) == 1
        assert "termo antropomórfico proibido" in stderr_py_anthro.getvalue()
        assert sentience_term in stderr_py_anthro.getvalue()

        phenom_term = "consci" + "ência fenomenal"
        mjs_anthro = root / "evaluation-anthro.mjs"
        mjs_anthro.write_text(
            f"export const LABEL = `Selo de {phenom_term}`;\n",
            encoding="utf-8",
        )
        stderr_mjs_anthro = io.StringIO()
        with contextlib.redirect_stderr(stderr_mjs_anthro):
            assert locale_guard.main([str(mjs_anthro)]) == 1
        assert "termo antropomórfico proibido" in stderr_mjs_anthro.getvalue()
        assert phenom_term in stderr_mjs_anthro.getvalue()


class CheckPtBrLocaleTests(unittest.TestCase):
    def test_real_repository_default_targets_exist_and_pass(self) -> None:
        self.assertEqual(
            locale_guard.DEFAULT_TARGETS,
            (
                "kernel/arkhe-chain/src/main.rs",
                "kernel/arkhe-chain/src/error.rs",
                *EXPECTED_F1_F6_MODULES,
                *EXPECTED_INTRA_MODULES,
            ),
        )
        for rel in locale_guard.DEFAULT_TARGETS:
            target = ROOT / rel
            self.assertTrue(
                target.is_file(),
                f"Alvo padrão ausente no repositório: {rel}",
            )

        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
            exit_code = locale_guard.main([])

        self.assertEqual(exit_code, 0, stderr.getvalue())
        self.assertEqual(stderr.getvalue(), "")
        self.assertIn("OK:", stdout.getvalue())

    def test_scans_f1_f6_and_intra_evaluation_modules_for_ptbr_unittest(self) -> None:
        test_scans_f1_f6_and_intra_evaluation_modules_for_ptbr()

    def test_missing_target_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            missing = Path(td) / "inexistente.rs"
            with self.assertRaises(FileNotFoundError):
                locale_guard.collect_files([missing])

            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                exit_code = locale_guard.main([str(missing)])

            self.assertEqual(exit_code, 1)
            self.assertEqual(stdout.getvalue(), "")
            self.assertIn("ERRO:", stderr.getvalue())
            self.assertIn("alvos inexistentes", stderr.getvalue())
            self.assertIn(str(missing), stderr.getvalue())

    def test_empty_target_directory_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            empty_dir = Path(td) / "vazio"
            empty_dir.mkdir()
            with self.assertRaises(ValueError):
                locale_guard.collect_files([empty_dir])

            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                exit_code = locale_guard.main([str(empty_dir)])

            self.assertEqual(exit_code, 1)
            self.assertEqual(stdout.getvalue(), "")
            self.assertIn("ERRO:", stderr.getvalue())
            self.assertIn("nenhum arquivo elegível", stderr.getvalue())

    def test_directory_without_scannable_extensions_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "README.md").write_text("documento pt-BR\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                locale_guard.collect_files([root])

            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                exit_code = locale_guard.main([str(root)])

            self.assertEqual(exit_code, 1)
            self.assertIn("ERRO:", stderr.getvalue())
            self.assertIn("nenhum arquivo elegível", stderr.getvalue())

    def test_forbidden_pt_pt_term_fails_and_clean_file_passes(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bad_file = Path(td) / "bad.rs"
            bad_term = "fich" + "eiro"
            bad_file.write_text(
                f'fn msg() -> &\'static str {{ "abra o {bad_term}" }}\n',
                encoding="utf-8",
            )
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                self.assertEqual(locale_guard.main([str(bad_file)]), 1)
            self.assertIn("ERRO:", stderr.getvalue())
            self.assertIn(bad_term, stderr.getvalue())

            good_file = Path(td) / "good.rs"
            good_file.write_text(
                'fn msg() -> &\'static str { "abra o arquivo" }\n',
                encoding="utf-8",
            )
            stdout = io.StringIO()
            with contextlib.redirect_stdout(stdout):
                self.assertEqual(locale_guard.main([str(good_file)]), 0)
            self.assertIn("OK:", stdout.getvalue())

    def test_bench_pt_pt_expressions_fail_closed_and_pt_br_passes(self) -> None:
        forbidden_cases = (
            ("Memória " + "partilhada", "partilhada"),
            ("TLC " + "por correr", "por correr"),
            ("O TLC " + "não correu", "não correu"),
            ("O Podman " + "só corre com qualificação assinada.", "só corre"),
            ("Reject · regra " + "em falta", "em falta"),
            ("Ret" + "oma", "Ret" + "oma"),
            ("Por " + "emitir", "Por " + "emitir"),
            ("Por " + "gravar", "Por " + "gravar"),
            ("Por " + "registrar", "Por " + "registrar"),
        )
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            for idx, (sample, expected_match) in enumerate(forbidden_cases):
                bad_mjs = root / f"bench-bad-{idx}.mjs"
                bad_mjs.write_text(
                    f"export const LINE = '{sample}';\n",
                    encoding="utf-8",
                )
                stderr = io.StringIO()
                with contextlib.redirect_stderr(stderr):
                    exit_code = locale_guard.main([str(bad_mjs)])
                self.assertEqual(exit_code, 1, f"Deveria bloquear termo pt-PT: {sample}")
                self.assertIn("termo pt-PT proibido", stderr.getvalue())
                self.assertIn(expected_match, stderr.getvalue())

            good_mjs = root / "bench-good.mjs"
            good_mjs.write_text(
                "\n".join(
                    (
                        "export const CH = ['Memória compartilhada', 'Held', 'Unmediated'];",
                        "export const SCREEN = {",
                        "  path: 'retoma',",
                        "  title: 'Retomada',",
                        "  line: 'Pendente de emissão',",
                        "  extra: 'Pendente de gravação · Pendente de registro',",
                        "  formal: 'TLC não executado · O TLC não foi executado',",
                        "  gate: 'Reject · regra ausente · Qualificação ausente',",
                        "  preview: 'O Podman só executa com qualificação assinada.',",
                        "};",
                    )
                )
                + "\n",
                encoding="utf-8",
            )
            stdout = io.StringIO()
            stderr = io.StringIO()
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                exit_code = locale_guard.main([str(good_mjs)])
            self.assertEqual(exit_code, 0, stderr.getvalue())
            self.assertIn("OK:", stdout.getvalue())


if __name__ == "__main__":
    unittest.main()
