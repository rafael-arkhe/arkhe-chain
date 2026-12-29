import contextlib
import io
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[2]
for _extra_dir in (
    REPO_ROOT / "scripts",
    REPO_ROOT / "ops" / "multicloud" / "scripts",
    REPO_ROOT / "packaging" / "core" / "deploy" / "cloud",
):
    _extra_str = str(_extra_dir)
    if _extra_str not in sys.path:
        sys.path.insert(0, _extra_str)

import backup_restore_verify  # noqa: E402
import strict_io  # noqa: E402
import validate_cloud_manifests  # noqa: E402
from live_runtime import wait_ready  # noqa: E402
from postgres_conformance import SECURITY_GATES, discover_sql_files  # noqa: E402


class PostgresReadinessTests(unittest.TestCase):
    def test_unix_only_initialization_server_cannot_satisfy_readiness(self):
        probes = []

        def probe(command, **kwargs):
            probes.append(command)
            tcp = "-h" in command and command[command.index("-h") + 1] == "127.0.0.1"
            # The temporary server would accept Unix sockets immediately.
            code = 1 if tcp and len(probes) == 1 else 0
            return subprocess.CompletedProcess(command, code)

        with (
            patch("live_runtime.subprocess.run", side_effect=probe),
            patch("live_runtime.time.sleep"),
        ):
            wait_ready(["docker"])
        self.assertEqual(len(probes), 2)
        self.assertTrue(all("-h" in command for command in probes))

    def test_unavailable_database_remains_a_bounded_failure(self):
        with (
            patch(
                "live_runtime.subprocess.run", return_value=subprocess.CompletedProcess([], 1)
            ) as probe,
            patch("live_runtime.time.sleep"),
        ):
            with self.assertRaises(RuntimeError):
                wait_ready(["docker"])
        self.assertEqual(probe.call_count, 60)

    def test_postgres_conformance_discovers_all_migrations_and_three_security_gates(self):
        sql_root = Path(__file__).resolve().parents[2] / "storage/sql"
        migrations, gates = discover_sql_files(sql_root)
        expected_migrations = sorted((sql_root / "migrations").glob("*.sql"))
        self.assertGreaterEqual(len(expected_migrations), 24)
        self.assertEqual(migrations, expected_migrations)
        self.assertEqual([g.name for g in gates], list(SECURITY_GATES))
        self.assertEqual(len(gates), 3)

    def test_postgres_conformance_fails_closed_on_missing_migrations_or_gates(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "migrations").mkdir()
            (root / "tests/postgres16").mkdir(parents=True)
            with self.assertRaises(SystemExit):
                discover_sql_files(root)
            (root / "migrations/001_init.sql").write_text("-- init\n", encoding="utf-8")
            with self.assertRaises(SystemExit):
                discover_sql_files(root)


class BackupRestoreVerificationTests(unittest.TestCase):
    def test_cli_self_test_passes_end_to_end(self):
        script = Path(__file__).resolve().parents[1] / "backup_restore_verify.py"
        with tempfile.TemporaryDirectory() as tmp:
            report_path = Path(tmp) / "self-test-report.json"
            proc = subprocess.run(
                [sys.executable, str(script), "--self-test", "--output-report", str(report_path)],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["mode"], "self-test")
            self.assertTrue(all(payload["checks"].values()))
            self.assertTrue(report_path.is_file())
            self.assertEqual(json.loads(report_path.read_text(encoding="utf-8")), payload)

    def test_sqlite_backup_and_restore_happy_path_and_manifest_contract(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source_db = root / "source.sqlite"
            backup_file = root / "snapshot.sqlite"
            manifest_file = root / "manifest.json"
            report = backup_restore_verify.run_sqlite_verify(
                source_path=source_db,
                backup_path=backup_file,
                manifest_path=manifest_file,
                work_dir=root / "work",
                min_rows=5,
                seed_smoke=True,
            )
            self.assertTrue(report.ok)
            self.assertEqual(report.source_rows, 5)
            self.assertEqual(report.restored_rows, 5)
            self.assertEqual(report.tables_verified, 2)
            manifest = backup_restore_verify.load_manifest(manifest_file)
            self.assertEqual(manifest.schema, backup_restore_verify.MANIFEST_SCHEMA)
            self.assertEqual(manifest.backup_sha256, report.backup_sha256)
            self.assertEqual(manifest.total_rows, 5)

    def test_restore_fails_closed_on_corrupted_backup_checksum(self):
        script = Path(__file__).resolve().parents[1] / "backup_restore_verify.py"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            backup_file = root / "snapshot.sqlite"
            manifest_file = root / "manifest.json"
            backup_restore_verify.run_sqlite_verify(
                source_path=root / "source.sqlite",
                backup_path=backup_file,
                manifest_path=manifest_file,
                work_dir=root / "work",
                min_rows=5,
                seed_smoke=True,
            )
            corrupted = bytearray(backup_file.read_bytes())
            corrupted[len(corrupted) // 2] ^= 0xFF
            backup_file.write_bytes(bytes(corrupted))

            proc = subprocess.run(
                [
                    sys.executable,
                    str(script),
                    "--engine",
                    "sqlite",
                    "--mode",
                    "restore-only",
                    "--backup-file",
                    str(backup_file),
                    "--manifest",
                    str(manifest_file),
                    "--work-dir",
                    str(root / "work"),
                ],
                check=False,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("FAIL_CLOSED: CHECKSUM_MISMATCH", proc.stderr)

    def test_restore_fails_closed_on_empty_or_truncated_backup(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            backup_file = root / "snapshot.sqlite"
            manifest_file = root / "manifest.json"
            backup_restore_verify.run_sqlite_verify(
                source_path=root / "source.sqlite",
                backup_path=backup_file,
                manifest_path=manifest_file,
                work_dir=root / "work",
                min_rows=5,
                seed_smoke=True,
            )
            original = backup_file.read_bytes()

            truncated = root / "truncated.sqlite"
            truncated.write_bytes(original[: max(1, len(original) // 3)])
            with self.assertRaises(backup_restore_verify.FailClosedVerificationError) as ctx_trunc:
                backup_restore_verify.run_sqlite_restore_only(
                    backup_path=truncated,
                    manifest_path=manifest_file,
                    work_dir=root / "work",
                )
            self.assertEqual(ctx_trunc.exception.code, "SIZE_MISMATCH")

            empty = root / "empty.sqlite"
            empty.write_bytes(b"")
            with self.assertRaises(backup_restore_verify.FailClosedVerificationError) as ctx_empty:
                backup_restore_verify.run_sqlite_restore_only(
                    backup_path=empty,
                    manifest_path=manifest_file,
                    work_dir=root / "work",
                )
            self.assertEqual(ctx_empty.exception.code, "EMPTY_BACKUP")

    def test_restore_fails_closed_on_incomplete_restore_row_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            backup_file = root / "snapshot.sqlite"
            manifest_file = root / "manifest.json"
            backup_restore_verify.run_sqlite_verify(
                source_path=root / "source.sqlite",
                backup_path=backup_file,
                manifest_path=manifest_file,
                work_dir=root / "work",
                min_rows=5,
                seed_smoke=True,
            )
            manifest_data = json.loads(manifest_file.read_text(encoding="utf-8"))
            manifest_data["tables"][0]["row_count"] += 2
            manifest_data["total_rows"] += 2
            manifest_file.write_text(json.dumps(manifest_data, indent=2), encoding="utf-8")

            with self.assertRaises(backup_restore_verify.FailClosedVerificationError) as ctx:
                backup_restore_verify.run_sqlite_restore_only(
                    backup_path=backup_file,
                    manifest_path=manifest_file,
                    work_dir=root / "work",
                )
            self.assertEqual(ctx.exception.code, "RESTORE_PARITY_MISMATCH")

    def test_postgres_engine_verify_and_fail_closed_before_pg_restore(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            backup_file = root / "pg.dump"
            manifest_file = root / "pg-manifest.json"
            invocations: list[list[str]] = []

            def fake_run(command, **kwargs):
                invocations.append(list(command))
                exe = command[0]
                if exe == "pg_dump":
                    out_path = Path(command[command.index("--file") + 1])
                    out_path.write_bytes(b"PGDMP-synthetic-custom-archive-v1")
                    return subprocess.CompletedProcess(command, 0, stdout="", stderr="")
                if exe == "psql":
                    sql = command[-1]
                    if "information_schema.tables" in sql:
                        return subprocess.CompletedProcess(
                            command, 0, stdout="arkhe_backup_smoke_receipts\n", stderr=""
                        )
                    if "row_to_json" in sql:
                        return subprocess.CompletedProcess(
                            command,
                            0,
                            stdout='{"receipt_id":"rcpt-001","seq_no":1}\n',
                            stderr="",
                        )
                    return subprocess.CompletedProcess(command, 0, stdout="", stderr="")
                if exe == "pg_restore":
                    return subprocess.CompletedProcess(command, 0, stdout="", stderr="")
                raise AssertionError(f"Comando inesperado: {command}")

            with patch("backup_restore_verify.subprocess.run", side_effect=fake_run):
                report = backup_restore_verify.run_postgres_verify(
                    source_url="postgresql://postgres:secret_ci_pw@127.0.0.1:5432/arkhe_src",
                    admin_url="postgresql://postgres:secret_ci_pw@127.0.0.1:5432/postgres",
                    backup_path=backup_file,
                    manifest_path=manifest_file,
                    min_rows=1,
                )

            self.assertTrue(report.ok)
            self.assertEqual(report.source_rows, 1)
            self.assertEqual(report.restored_rows, 1)
            manifest_text = manifest_file.read_text(encoding="utf-8")
            self.assertNotIn("secret_ci_pw", manifest_text)
            self.assertTrue(any(cmd[0] == "pg_restore" for cmd in invocations))
            self.assertTrue(any("DROP DATABASE IF EXISTS" in cmd[-1] for cmd in invocations))

            # Corrompe o dump e garante rejeição fail-closed ANTES de chamar pg_restore ou psql
            backup_file.write_bytes(b"PGDMP-corrupted-custom-archive-v1")
            invocations.clear()
            with patch("backup_restore_verify.subprocess.run", side_effect=fake_run):
                with self.assertRaises(backup_restore_verify.FailClosedVerificationError) as ctx:
                    backup_restore_verify.run_postgres_restore_only(
                        admin_url="postgresql://postgres:secret_ci_pw@127.0.0.1:5432/postgres",
                        backup_path=backup_file,
                        manifest_path=manifest_file,
                    )
            self.assertEqual(ctx.exception.code, "CHECKSUM_MISMATCH")
            self.assertEqual(invocations, [])

    def test_load_manifest_rejects_duplicate_keys_nfc_nan_unknown_fields_and_nonhex_sha256(self):
        self.assertEqual(
            backup_restore_verify.TABLE_SNAPSHOT_ALLOWED_KEYS,
            frozenset({"name", "row_count", "content_sha256"}),
        )
        self.assertEqual(
            backup_restore_verify.BACKUP_MANIFEST_ALLOWED_KEYS,
            frozenset(
                {
                    "schema",
                    "engine",
                    "created_at_utc",
                    "backup_filename",
                    "backup_format",
                    "backup_bytes",
                    "checksum_algorithm",
                    "backup_sha256",
                    "source_target",
                    "total_rows",
                    "tables",
                }
            ),
        )
        self.assertEqual(backup_restore_verify.SHA256_HEX_RE.pattern, r"^[0-9a-fA-F]{64}$")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            backup_file = root / "snapshot.sqlite"
            manifest_file = root / "manifest.json"
            backup_restore_verify.run_sqlite_verify(
                source_path=root / "source.sqlite",
                backup_path=backup_file,
                manifest_path=manifest_file,
                work_dir=root / "work",
                min_rows=5,
                seed_smoke=True,
            )
            valid_text = manifest_file.read_text(encoding="utf-8")
            valid_dict = json.loads(valid_text)

            # 1. Chave duplicada literal em campo válido
            dup_literal_file = root / "dup-literal.json"
            dup_literal_text = valid_text.replace(
                '"engine": "sqlite",',
                '"engine": "postgres",\n  "engine": "sqlite",',
                1,
            )
            self.assertNotEqual(dup_literal_text, valid_text)
            dup_literal_file.write_text(dup_literal_text, encoding="utf-8")
            with self.assertRaises(backup_restore_verify.FailClosedVerificationError) as ctx_dup:
                backup_restore_verify.load_manifest(dup_literal_file)
            self.assertEqual(ctx_dup.exception.code, "INVALID_MANIFEST")
            self.assertIsInstance(ctx_dup.exception.__cause__, strict_io.StrictDuplicateKeyError)

            # 2. Chave duplicada equivalente em normalização Unicode NFC
            dup_nfc_file = root / "dup-nfc.json"
            dup_nfc_text = valid_text.replace(
                '"engine": "sqlite",',
                '"engine": "sqlite",\n  "caf\\u00e9": 1,\n  "cafe\\u0301": 2,',
                1,
            )
            dup_nfc_file.write_text(dup_nfc_text, encoding="utf-8")
            with self.assertRaises(backup_restore_verify.FailClosedVerificationError) as ctx_nfc:
                backup_restore_verify.load_manifest(dup_nfc_file)
            self.assertEqual(ctx_nfc.exception.code, "INVALID_MANIFEST")
            self.assertIsInstance(ctx_nfc.exception.__cause__, strict_io.StrictDuplicateKeyError)

            # 3. Constantes numéricas não finitas (NaN e Infinity)
            for constant in ("NaN", "Infinity"):
                nonfinite_file = root / f"nonfinite-{constant.lower()}.json"
                nonfinite_text = valid_text.replace(
                    '"total_rows": 5,',
                    f'"total_rows": {constant},',
                    1,
                )
                self.assertNotEqual(nonfinite_text, valid_text)
                nonfinite_file.write_text(nonfinite_text, encoding="utf-8")
                with self.assertRaises(backup_restore_verify.FailClosedVerificationError) as ctx_nf:
                    backup_restore_verify.load_manifest(nonfinite_file)
                self.assertEqual(ctx_nf.exception.code, "INVALID_MANIFEST")
                self.assertIsInstance(
                    ctx_nf.exception.__cause__, strict_io.StrictNonFiniteNumberError
                )

            # 4. Campo extra desconhecido na raiz do manifesto (additionalProperties: false)
            extra_root_file = root / "extra-root.json"
            extra_root_dict = json.loads(valid_text)
            extra_root_dict["unexpected_field"] = "forbidden"
            extra_root_file.write_text(json.dumps(extra_root_dict, indent=2), encoding="utf-8")
            with self.assertRaises(backup_restore_verify.FailClosedVerificationError) as ctx_root:
                backup_restore_verify.load_manifest(extra_root_file)
            self.assertEqual(ctx_root.exception.code, "INVALID_MANIFEST")

            # 5. Campo extra desconhecido em entrada de tabela (additionalProperties: false)
            extra_table_file = root / "extra-table.json"
            extra_table_dict = json.loads(valid_text)
            extra_table_dict["tables"][0]["unexpected_table_field"] = True
            extra_table_file.write_text(json.dumps(extra_table_dict, indent=2), encoding="utf-8")
            with self.assertRaises(backup_restore_verify.FailClosedVerificationError) as ctx_tbl:
                backup_restore_verify.load_manifest(extra_table_file)
            self.assertEqual(ctx_tbl.exception.code, "INVALID_MANIFEST")

            # 6. Digest de 64 caracteres não hexadecimais em backup_sha256 e content_sha256
            nonhex_backup_file = root / "nonhex-backup.json"
            nonhex_backup_dict = json.loads(valid_text)
            nonhex_backup_dict["backup_sha256"] = "g" * 64
            nonhex_backup_file.write_text(
                json.dumps(nonhex_backup_dict, indent=2), encoding="utf-8"
            )
            with self.assertRaises(backup_restore_verify.FailClosedVerificationError) as ctx_bhex:
                backup_restore_verify.load_manifest(nonhex_backup_file)
            self.assertEqual(ctx_bhex.exception.code, "INVALID_MANIFEST")

            nonhex_table_file = root / "nonhex-table.json"
            nonhex_table_dict = json.loads(valid_text)
            nonhex_table_dict["tables"][0]["content_sha256"] = "z" * 64
            nonhex_table_file.write_text(json.dumps(nonhex_table_dict, indent=2), encoding="utf-8")
            with self.assertRaises(backup_restore_verify.FailClosedVerificationError) as ctx_thex:
                backup_restore_verify.load_manifest(nonhex_table_file)
            self.assertEqual(ctx_thex.exception.code, "INVALID_MANIFEST")

            # 7. Digest hexadecimal válido em maiúsculas deve ser aceito e normalizado
            upper_hex_file = root / "upper-hex.json"
            upper_hex_dict = json.loads(valid_text)
            upper_hex_dict["backup_sha256"] = valid_dict["backup_sha256"].upper()
            upper_hex_dict["tables"][0]["content_sha256"] = valid_dict["tables"][0][
                "content_sha256"
            ].upper()
            upper_hex_file.write_text(json.dumps(upper_hex_dict, indent=2), encoding="utf-8")
            loaded_upper = backup_restore_verify.load_manifest(upper_hex_file)
            self.assertEqual(loaded_upper.backup_sha256, valid_dict["backup_sha256"].lower())
            self.assertEqual(
                loaded_upper.tables[0].content_sha256,
                valid_dict["tables"][0]["content_sha256"].lower(),
            )

    def test_validate_cloud_manifests_rejects_duplicate_keys_and_nan_in_migrations_lock(self):
        real_lock_text = (REPO_ROOT / "config" / "migrations.lock.json").read_text(encoding="utf-8")
        self.assertIn('"schema_version": 2,', real_lock_text)

        adversarial_cases = (
            (
                "duplicate_key",
                real_lock_text.replace(
                    '"schema_version": 2,',
                    '"schema_version": 1,\n  "schema_version": 2,',
                    1,
                ),
            ),
            (
                "nan_constant",
                real_lock_text.replace(
                    '"schema_version": 2,',
                    '"schema_version": 2,\n  "nan_probe": NaN,',
                    1,
                ),
            ),
        )

        for label, mutated_text in adversarial_cases:
            with self.subTest(case=label):
                with tempfile.TemporaryDirectory() as tmp:
                    tmp_root = Path(tmp)
                    lock_path = tmp_root / "config" / "migrations.lock.json"
                    lock_path.parent.mkdir(parents=True, exist_ok=True)
                    lock_path.write_text(mutated_text, encoding="utf-8")

                    stderr_buf = io.StringIO()
                    stdout_buf = io.StringIO()
                    with (
                        patch.object(validate_cloud_manifests, "REPO_ROOT", tmp_root),
                        patch.object(
                            validate_cloud_manifests,
                            "check_container_rust_toolchain_parity",
                            return_value=[],
                        ),
                        contextlib.redirect_stderr(stderr_buf),
                        contextlib.redirect_stdout(stdout_buf),
                    ):
                        rc = validate_cloud_manifests.main()

                    self.assertEqual(rc, 1, msg=f"Caso {label} deveria falhar fechado.")
                    self.assertIn("invalid config/migrations.lock.json:", stderr_buf.getvalue())

    def test_validate_postgres_pooler_netpol_allows_revenue_analytics_refresh_only_on_rw(self):
        def _build_pooler_netpol(
            netpol_name: str, pooler_name: str, peers_6432: list[dict]
        ) -> dict:
            return {
                "apiVersion": "networking.k8s.io/v1",
                "kind": "NetworkPolicy",
                "metadata": {
                    "name": netpol_name,
                    "namespace": "arkhe-verify-cloud",
                },
                "spec": {
                    "podSelector": {
                        "matchLabels": {"cnpg.io/poolerName": pooler_name},
                    },
                    "policyTypes": ["Ingress", "Egress"],
                    "ingress": [
                        {
                            "from": peers_6432,
                            "ports": [{"protocol": "TCP", "port": 6432}],
                        },
                        {
                            "from": [
                                {
                                    "namespaceSelector": {
                                        "matchLabels": {"kubernetes.io/metadata.name": "monitoring"}
                                    }
                                }
                            ],
                            "ports": [{"protocol": "TCP", "port": 9127}],
                        },
                    ],
                    "egress": [
                        {
                            "to": [
                                {
                                    "podSelector": {
                                        "matchLabels": {"cnpg.io/cluster": "arkhe-postgres"}
                                    }
                                }
                            ],
                            "ports": [{"protocol": "TCP", "port": 5432}],
                        },
                        {
                            "to": [
                                {
                                    "namespaceSelector": {
                                        "matchLabels": {
                                            "kubernetes.io/metadata.name": "kube-system"
                                        }
                                    },
                                    "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}},
                                }
                            ],
                            "ports": [
                                {"protocol": "UDP", "port": 53},
                                {"protocol": "TCP", "port": 53},
                            ],
                        },
                    ],
                },
            }

        api_peer = {"podSelector": {"matchLabels": {"app": "arkhe-verify-api"}}}
        refresh_peer = {"podSelector": {"matchLabels": {"app": "arkhe-revenue-analytics-refresh"}}}

        rw_allowed_apps = ("arkhe-verify-api", "arkhe-revenue-analytics-refresh")

        # 1. Pooler rw aceita arkhe-verify-api + arkhe-revenue-analytics-refresh na porta TCP 6432
        rw_netpol = _build_pooler_netpol(
            "arkhe-postgres-pooler-netpol",
            "arkhe-postgres-pooler-rw",
            [api_peer, refresh_peer],
        )
        self.assertEqual(
            validate_cloud_manifests._validate_postgres_pooler_netpol(
                rw_netpol,
                netpol_name="arkhe-postgres-pooler-netpol",
                pooler_name="arkhe-postgres-pooler-rw",
                allowed_6432_apps=rw_allowed_apps,
            ),
            [],
        )

        # 2. Pooler ro rejeita arkhe-revenue-analytics-refresh na porta TCP 6432
        ro_netpol = _build_pooler_netpol(
            "arkhe-postgres-pooler-ro-netpol",
            "arkhe-postgres-pooler-ro",
            [api_peer, refresh_peer],
        )
        ro_errors = validate_cloud_manifests._validate_postgres_pooler_netpol(
            ro_netpol,
            netpol_name="arkhe-postgres-pooler-ro-netpol",
            pooler_name="arkhe-postgres-pooler-ro",
        )
        self.assertTrue(
            any("exclusively to podSelector app: arkhe-verify-api" in e for e in ro_errors),
            msg=f"Esperado bloqueio de arkhe-revenue-analytics-refresh no pooler ro, obtido: {ro_errors}",
        )

        # 3. Pooler rw continua exigindo arkhe-verify-api (refresh sozinho falha fechado)
        rw_only_refresh = _build_pooler_netpol(
            "arkhe-postgres-pooler-netpol",
            "arkhe-postgres-pooler-rw",
            [refresh_peer],
        )
        rw_missing_api_errors = validate_cloud_manifests._validate_postgres_pooler_netpol(
            rw_only_refresh,
            netpol_name="arkhe-postgres-pooler-netpol",
            pooler_name="arkhe-postgres-pooler-rw",
            allowed_6432_apps=rw_allowed_apps,
        )
        self.assertTrue(
            any(
                "must allow ingress TCP 6432 from podSelector app: arkhe-verify-api" in e
                for e in rw_missing_api_errors
            ),
            msg=f"Esperado erro por ausência de arkhe-verify-api no pooler rw, obtido: {rw_missing_api_errors}",
        )

        # 4. Pooler rw rejeita peers não autorizados e seletores cross-namespace
        rogue_peer = {"podSelector": {"matchLabels": {"app": "rogue-client"}}}
        cross_ns_refresh_peer = {
            "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "other"}},
            "podSelector": {"matchLabels": {"app": "arkhe-revenue-analytics-refresh"}},
        }
        for label, bad_peer in (("rogue", rogue_peer), ("cross_ns", cross_ns_refresh_peer)):
            with self.subTest(case=label):
                bad_rw = _build_pooler_netpol(
                    "arkhe-postgres-pooler-netpol",
                    "arkhe-postgres-pooler-rw",
                    [api_peer, bad_peer],
                )
                errs = validate_cloud_manifests._validate_postgres_pooler_netpol(
                    bad_rw,
                    netpol_name="arkhe-postgres-pooler-netpol",
                    pooler_name="arkhe-postgres-pooler-rw",
                    allowed_6432_apps=rw_allowed_apps,
                )
                self.assertTrue(
                    any("must restrict TCP 6432 exclusively to podSelector" in e for e in errs),
                    msg=f"Caso {label} deveria falhar fechado, obtido: {errs}",
                )

        # 5. Manifesto real postgres-ha.yaml passa sem erros
        postgres_ha_path = (
            REPO_ROOT / "packaging" / "core" / "deploy" / "cloud" / "postgres-ha.yaml"
        )
        self.assertEqual(
            validate_cloud_manifests.check_postgres_ha_multi_az_parity(postgres_ha_path),
            [],
        )


class PostgresNetworkPolicyValidationTests(unittest.TestCase):
    @staticmethod
    def _build_pooler_netpol(
        *,
        name: str,
        pooler_name: str,
        ingress_6432_peers: list[dict],
    ) -> dict:
        return {
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": name, "namespace": "arkhe-verify-cloud"},
            "spec": {
                "podSelector": {"matchLabels": {"cnpg.io/poolerName": pooler_name}},
                "policyTypes": ["Ingress", "Egress"],
                "ingress": [
                    {
                        "from": ingress_6432_peers,
                        "ports": [{"protocol": "TCP", "port": 6432}],
                    },
                    {
                        "from": [
                            {
                                "namespaceSelector": {
                                    "matchLabels": {
                                        "kubernetes.io/metadata.name": "monitoring",
                                    }
                                }
                            }
                        ],
                        "ports": [{"protocol": "TCP", "port": 9127}],
                    },
                ],
                "egress": [
                    {
                        "to": [
                            {"podSelector": {"matchLabels": {"cnpg.io/cluster": "arkhe-postgres"}}}
                        ],
                        "ports": [{"protocol": "TCP", "port": 5432}],
                    },
                    {
                        "to": [
                            {
                                "namespaceSelector": {
                                    "matchLabels": {
                                        "kubernetes.io/metadata.name": "kube-system",
                                    }
                                },
                                "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}},
                            }
                        ],
                        "ports": [
                            {"protocol": "UDP", "port": 53},
                            {"protocol": "TCP", "port": 53},
                        ],
                    },
                ],
            },
        }

    @staticmethod
    def _build_analytics_refresh_netpol() -> dict:
        return {
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {
                "name": "arkhe-revenue-analytics-refresh-netpol",
                "namespace": "arkhe-verify-cloud",
            },
            "spec": {
                "podSelector": {"matchLabels": {"app": "arkhe-revenue-analytics-refresh"}},
                "policyTypes": ["Ingress", "Egress"],
                "ingress": [],
                "egress": [
                    {
                        "to": [
                            {
                                "podSelector": {
                                    "matchLabels": {
                                        "cnpg.io/poolerName": "arkhe-postgres-pooler-rw"
                                    }
                                }
                            }
                        ],
                        "ports": [{"protocol": "TCP", "port": 6432}],
                    },
                    {
                        "to": [
                            {
                                "namespaceSelector": {
                                    "matchLabels": {
                                        "kubernetes.io/metadata.name": "kube-system",
                                    }
                                },
                                "podSelector": {"matchLabels": {"k8s-app": "kube-dns"}},
                            }
                        ],
                        "ports": [
                            {"protocol": "UDP", "port": 53},
                            {"protocol": "TCP", "port": 53},
                        ],
                    },
                ],
            },
        }

    def test_pooler_netpol_allows_analytics_refresh_only_on_rw_and_keeps_ro_exclusive(self):
        rw_netpol = self._build_pooler_netpol(
            name="arkhe-postgres-pooler-netpol",
            pooler_name="arkhe-postgres-pooler-rw",
            ingress_6432_peers=[
                {"podSelector": {"matchLabels": {"app": "arkhe-verify-api"}}},
                {"podSelector": {"matchLabels": {"app": "arkhe-revenue-analytics-refresh"}}},
            ],
        )
        rw_errors = validate_cloud_manifests._validate_postgres_pooler_netpol(
            rw_netpol,
            netpol_name="arkhe-postgres-pooler-netpol",
            pooler_name="arkhe-postgres-pooler-rw",
            allowed_6432_apps=("arkhe-verify-api", "arkhe-revenue-analytics-refresh"),
        )
        self.assertEqual(rw_errors, [])

        ro_netpol = self._build_pooler_netpol(
            name="arkhe-postgres-pooler-ro-netpol",
            pooler_name="arkhe-postgres-pooler-ro",
            ingress_6432_peers=[
                {"podSelector": {"matchLabels": {"app": "arkhe-verify-api"}}},
            ],
        )
        ro_errors = validate_cloud_manifests._validate_postgres_pooler_netpol(
            ro_netpol,
            netpol_name="arkhe-postgres-pooler-ro-netpol",
            pooler_name="arkhe-postgres-pooler-ro",
        )
        self.assertEqual(ro_errors, [])

        ro_with_analytics = self._build_pooler_netpol(
            name="arkhe-postgres-pooler-ro-netpol",
            pooler_name="arkhe-postgres-pooler-ro",
            ingress_6432_peers=[
                {"podSelector": {"matchLabels": {"app": "arkhe-verify-api"}}},
                {"podSelector": {"matchLabels": {"app": "arkhe-revenue-analytics-refresh"}}},
            ],
        )
        ro_reject_errors = validate_cloud_manifests._validate_postgres_pooler_netpol(
            ro_with_analytics,
            netpol_name="arkhe-postgres-pooler-ro-netpol",
            pooler_name="arkhe-postgres-pooler-ro",
        )
        self.assertTrue(
            any(
                "6432" in err and "arkhe-postgres-pooler-ro-netpol" in err
                for err in ro_reject_errors
            ),
            msg=f"Pooler ro deveria rejeitar arkhe-revenue-analytics-refresh, obtido: {ro_reject_errors}",
        )

    def test_pooler_netpol_fails_closed_on_unauthorized_pod_selector_on_6432(self):
        rw_rogue = self._build_pooler_netpol(
            name="arkhe-postgres-pooler-netpol",
            pooler_name="arkhe-postgres-pooler-rw",
            ingress_6432_peers=[
                {"podSelector": {"matchLabels": {"app": "arkhe-verify-api"}}},
                {"podSelector": {"matchLabels": {"app": "arkhe-revenue-analytics-refresh"}}},
                {"podSelector": {"matchLabels": {"app": "unauthorized-worker"}}},
            ],
        )
        rw_errors = validate_cloud_manifests._validate_postgres_pooler_netpol(
            rw_rogue,
            netpol_name="arkhe-postgres-pooler-netpol",
            pooler_name="arkhe-postgres-pooler-rw",
            allowed_6432_apps=("arkhe-verify-api", "arkhe-revenue-analytics-refresh"),
        )
        self.assertTrue(
            any("6432" in err for err in rw_errors),
            msg=f"Pooler rw deveria rejeitar podSelector não autorizado na porta 6432: {rw_errors}",
        )

        ro_rogue = self._build_pooler_netpol(
            name="arkhe-postgres-pooler-ro-netpol",
            pooler_name="arkhe-postgres-pooler-ro",
            ingress_6432_peers=[
                {"podSelector": {"matchLabels": {"app": "arkhe-verify-api"}}},
                {"podSelector": {"matchLabels": {"app": "unauthorized-reader"}}},
            ],
        )
        ro_errors = validate_cloud_manifests._validate_postgres_pooler_netpol(
            ro_rogue,
            netpol_name="arkhe-postgres-pooler-ro-netpol",
            pooler_name="arkhe-postgres-pooler-ro",
        )
        self.assertTrue(
            any("6432" in err for err in ro_errors),
            msg=f"Pooler ro deveria rejeitar podSelector não autorizado na porta 6432: {ro_errors}",
        )

    def test_analytics_refresh_netpol_requires_strict_isolation_and_egress(self):
        missing_errors = validate_cloud_manifests._validate_analytics_refresh_netpol(None)
        self.assertTrue(
            any("arkhe-revenue-analytics-refresh-netpol" in err for err in missing_errors),
            msg=f"Ausência da NetworkPolicy deveria falhar fechado: {missing_errors}",
        )

        valid_netpol = self._build_analytics_refresh_netpol()
        self.assertEqual(
            validate_cloud_manifests._validate_analytics_refresh_netpol(valid_netpol),
            [],
        )

        with self.subTest("rejects_non_empty_ingress"):
            mutated = self._build_analytics_refresh_netpol()
            mutated["spec"]["ingress"] = [
                {
                    "from": [{"podSelector": {"matchLabels": {"app": "arkhe-verify-api"}}}],
                    "ports": [{"protocol": "TCP", "port": 8080}],
                }
            ]
            errs = validate_cloud_manifests._validate_analytics_refresh_netpol(mutated)
            self.assertTrue(any("ingress" in err.lower() for err in errs), msg=str(errs))

        with self.subTest("rejects_missing_policy_types"):
            mutated = self._build_analytics_refresh_netpol()
            mutated["spec"]["policyTypes"] = ["Egress"]
            errs = validate_cloud_manifests._validate_analytics_refresh_netpol(mutated)
            self.assertTrue(any("policyTypes" in err for err in errs), msg=str(errs))

        with self.subTest("rejects_egress_to_ro_pooler"):
            mutated = self._build_analytics_refresh_netpol()
            mutated["spec"]["egress"][0]["to"][0]["podSelector"]["matchLabels"][
                "cnpg.io/poolerName"
            ] = "arkhe-postgres-pooler-ro"
            errs = validate_cloud_manifests._validate_analytics_refresh_netpol(mutated)
            self.assertTrue(any("arkhe-postgres-pooler-rw" in err for err in errs), msg=str(errs))

        with self.subTest("rejects_forbidden_egress_port"):
            mutated = self._build_analytics_refresh_netpol()
            mutated["spec"]["egress"].append(
                {
                    "to": [{"ipBlock": {"cidr": "0.0.0.0/0"}}],
                    "ports": [{"protocol": "TCP", "port": 443}],
                }
            )
            errs = validate_cloud_manifests._validate_analytics_refresh_netpol(mutated)
            self.assertTrue(any("forbidden" in err or "443" in err for err in errs), msg=str(errs))

        with self.subTest("rejects_missing_dns_tcp_53"):
            mutated = self._build_analytics_refresh_netpol()
            mutated["spec"]["egress"][1]["ports"] = [{"protocol": "UDP", "port": 53}]
            errs = validate_cloud_manifests._validate_analytics_refresh_netpol(mutated)
            self.assertTrue(any("DNS" in err and "53" in err for err in errs), msg=str(errs))

    def test_postgres_ha_manifest_passes_multi_az_and_requires_analytics_refresh_netpol(self):
        pg_ha_path = REPO_ROOT / "packaging" / "core" / "deploy" / "cloud" / "postgres-ha.yaml"
        self.assertEqual(
            validate_cloud_manifests.check_postgres_ha_multi_az_parity(pg_ha_path),
            [],
        )
        try:
            import yaml  # type: ignore[import-untyped]
        except ImportError:
            return

        docs = [
            doc
            for doc in yaml.safe_load_all(pg_ha_path.read_text(encoding="utf-8"))
            if isinstance(doc, dict)
            and not (
                doc.get("kind") == "NetworkPolicy"
                and (doc.get("metadata") or {}).get("name")
                == "arkhe-revenue-analytics-refresh-netpol"
            )
        ]
        with tempfile.TemporaryDirectory() as tmp:
            without_netpol = Path(tmp) / "postgres-ha-no-analytics-netpol.yaml"
            without_netpol.write_text(
                yaml.safe_dump_all(docs, sort_keys=False),
                encoding="utf-8",
            )
            errs = validate_cloud_manifests.check_postgres_ha_multi_az_parity(without_netpol)
            self.assertTrue(
                any("arkhe-revenue-analytics-refresh-netpol" in err for err in errs),
                msg=f"Esperado erro ao remover arkhe-revenue-analytics-refresh-netpol: {errs}",
            )


if __name__ == "__main__":
    unittest.main()
