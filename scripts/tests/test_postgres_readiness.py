from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from live_runtime import wait_kafka_ready, wait_ready
from postgres_conformance import SECURITY_GATES, discover_sql_files


class PostgresReadinessTests(unittest.TestCase):
    def test_unix_only_initialization_server_cannot_satisfy_readiness(self):
        probes = []

        def probe(command, **kwargs):
            probes.append(command)
            tcp = '-h' in command and command[command.index('-h') + 1] == '127.0.0.1'
            # The temporary server would accept Unix sockets immediately.
            code = 1 if tcp and len(probes) == 1 else 0
            return subprocess.CompletedProcess(command, code)

        with patch('live_runtime.subprocess.run', side_effect=probe), patch('live_runtime.time.sleep'):
            wait_ready(['docker'])
        self.assertEqual(len(probes), 2)
        self.assertTrue(all('-h' in command for command in probes))

    def test_unavailable_database_remains_a_bounded_failure(self):
        with patch('live_runtime.subprocess.run', return_value=subprocess.CompletedProcess([], 1)) as probe, patch('live_runtime.time.sleep'):
            with self.assertRaises(RuntimeError):
                wait_ready(['docker'])
        self.assertEqual(probe.call_count, 60)

    def test_kafka_readiness_retries_then_succeeds(self):
        calls = [subprocess.CompletedProcess([], 1), subprocess.CompletedProcess([], 0)]
        with patch('live_runtime.subprocess.run', side_effect=calls) as probe, patch('live_runtime.time.sleep'):
            wait_kafka_ready(['docker'])
        self.assertEqual(probe.call_count, 2)

    def test_unavailable_kafka_remains_a_bounded_failure(self):
        with patch('live_runtime.subprocess.run', return_value=subprocess.CompletedProcess([], 1)) as probe, patch('live_runtime.time.sleep'):
            with self.assertRaises(RuntimeError):
                wait_kafka_ready(['docker'])
        self.assertEqual(probe.call_count, 60)

    def test_postgres_conformance_discovers_all_migrations_and_three_security_gates(self):
        sql_root = Path(__file__).resolve().parents[2] / 'storage/sql'
        migrations, gates = discover_sql_files(sql_root)
        self.assertEqual(len(migrations), 19)
        self.assertEqual([g.name for g in gates], list(SECURITY_GATES))
        self.assertEqual(len(gates), 3)

    def test_postgres_conformance_fails_closed_on_missing_migrations_or_gates(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'migrations').mkdir()
            (root / 'tests/postgres16').mkdir(parents=True)
            with self.assertRaises(SystemExit):
                discover_sql_files(root)
            (root / 'migrations/001_init.sql').write_text('-- init\n', encoding='utf-8')
            with self.assertRaises(SystemExit):
                discover_sql_files(root)


if __name__ == '__main__':
    unittest.main()
