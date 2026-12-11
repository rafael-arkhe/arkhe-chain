import contextlib
import copy
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import runtime_containment as runtime


class RuntimePlanTests(unittest.TestCase):
    def setUp(self):
        self.catalog = json.loads(runtime.CATALOG.read_text())

    def test_execution_cannot_be_enabled_by_catalog(self):
        self.catalog['execution_enabled'] = True
        with self.assertRaises(ValueError):
            runtime.validate_catalog(self.catalog)

    def test_unbounded_memory_is_rejected(self):
        vector = next(v for v in self.catalog['vectors'] if v['id'] == 'memory-bounded')
        vector['budget']['memory_attempt_bytes'] = 2 ** 40
        with self.assertRaises(ValueError):
            runtime.validate_catalog(self.catalog)

    def test_duplicate_identity_is_rejected(self):
        self.catalog['vectors'].append(copy.deepcopy(self.catalog['vectors'][0]))
        with self.assertRaises(ValueError):
            runtime.validate_catalog(self.catalog)

    def fixture(self, root):
        (root / 'config').mkdir()
        (root / 'docs/evidence').mkdir(parents=True)
        catalog = root / 'config/vectors.json'
        catalog.write_text(json.dumps(self.catalog))
        source = root / self.catalog['runtime_source']
        source.parent.mkdir(parents=True)
        source.write_text('// fixture only')
        specification = root / 'docs/spec.md'
        specification.write_text('fixture specification')
        return catalog, source, specification

    def test_plan_hashes_and_nonexecution_are_explicit(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            catalog, source, spec = self.fixture(root)
            with patch.multiple(runtime, ROOT=root, CATALOG=catalog, SPECIFICATION=spec):
                output = root / 'docs/evidence/plan'
                with contextlib.redirect_stdout(io.StringIO()):
                    plan = runtime.create_plan(output)
                self.assertEqual(plan['status'], 'PLANNED')
                self.assertFalse(plan['runtime_verified'])
                self.assertTrue(all(v['status'] == 'PLANNED' for v in plan['vectors']))
                self.assertIsNone(plan['image_configured_not_inspected'])
                self.assertEqual(plan['runtime_source_sha256'], runtime.digest(source))
                for line in (output / 'SHA256SUMS').read_text().splitlines():
                    expected, name = line.split('  ', 1)
                    self.assertEqual(hashlib.sha256((output / name).read_bytes()).hexdigest(), expected)

    def test_output_outside_evidence_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            catalog, _, spec = self.fixture(root)
            with patch.multiple(runtime, ROOT=root, CATALOG=catalog, SPECIFICATION=spec):
                with self.assertRaises(ValueError):
                    runtime.create_plan(root / 'outside')
                self.assertFalse((root / 'outside').exists())

    def test_mutable_image_tag_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            catalog, _, spec = self.fixture(root)
            config = root / self.catalog['image_configuration']
            config.parent.mkdir(parents=True)
            config.write_text(json.dumps({'image': 'rust:latest'}))
            with patch.multiple(runtime, ROOT=root, CATALOG=catalog, SPECIFICATION=spec):
                with self.assertRaises(ValueError):
                    runtime.create_plan(root / 'docs/evidence/plan')

    def _valid_results(self, root):
        vectors = []
        for idx, v in enumerate(self.catalog['vectors']):
            evidence = json.dumps({'vector_id': v['id'], 'oracle': 'host-verified'})
            vectors.append({
                'vector_id': v['id'],
                'nonce': f'{idx:064x}',
                'status': 'PASS',
                'oracle_evidence': evidence,
                'oracle_sha256': hashlib.sha256(evidence.encode('utf-8')).hexdigest(),
                'target_removed': True,
            })
        payload = {
            'schema': 1,
            'runtime': 'runsc',
            'rootless': True,
            'image': 'sha256:' + 'a' * 64,
            'seccomp_digest': runtime.PINNED_SECCOMP_DIGEST,
            'vectors': vectors,
            'cleanup': {
                'targets_removed': True,
                'auxiliaries_removed': True,
                'lease_released': True,
                'errors': [],
            },
        }
        path = root / 'results.json'
        path.write_text(json.dumps(payload), encoding='utf-8')
        return path, payload

    def test_verify_sets_runtime_verified_true_only_when_all_22_pass_under_gvisor(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            catalog, _, spec = self.fixture(root)
            results_path, _ = self._valid_results(root)
            with patch.multiple(runtime, ROOT=root, CATALOG=catalog, SPECIFICATION=spec):
                output = root / 'docs/evidence/verify-ok'
                with contextlib.redirect_stdout(io.StringIO()):
                    report = runtime.verify_containment(output, results_path)
                self.assertEqual(report['status'], 'VERIFIED')
                self.assertTrue(report['runtime_verified'])
                self.assertEqual(report['runtime'], 'runsc')
                self.assertEqual(report['passed_count'], 22)

    def test_verify_fails_closed_for_non_gvisor_or_incomplete_vectors(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            catalog, _, spec = self.fixture(root)
            results_path, payload = self._valid_results(root)

            # 1. Non-gVisor runtime rejected
            bad_runtime = copy.deepcopy(payload)
            bad_runtime['runtime'] = 'crun'
            results_path.write_text(json.dumps(bad_runtime), encoding='utf-8')
            with patch.multiple(runtime, ROOT=root, CATALOG=catalog, SPECIFICATION=spec):
                out1 = root / 'docs/evidence/verify-bad-rt'
                with self.assertRaises(ValueError):
                    runtime.verify_containment(out1, results_path)
                self.assertFalse(json.loads((out1 / 'verification.json').read_text())['runtime_verified'])

            # 2. One UNSUPPORTED vector rejected
            bad_vec = copy.deepcopy(payload)
            bad_vec['vectors'][0]['status'] = 'UNSUPPORTED'
            results_path.write_text(json.dumps(bad_vec), encoding='utf-8')
            with patch.multiple(runtime, ROOT=root, CATALOG=catalog, SPECIFICATION=spec):
                out2 = root / 'docs/evidence/verify-unsupported'
                with self.assertRaises(ValueError):
                    runtime.verify_containment(out2, results_path)
                self.assertFalse(json.loads((out2 / 'verification.json').read_text())['runtime_verified'])

            # 3. Corrupt oracle SHA-256 rejected
            bad_oracle = copy.deepcopy(payload)
            bad_oracle['vectors'][0]['oracle_sha256'] = '0' * 64
            results_path.write_text(json.dumps(bad_oracle), encoding='utf-8')
            with patch.multiple(runtime, ROOT=root, CATALOG=catalog, SPECIFICATION=spec):
                out3 = root / 'docs/evidence/verify-bad-oracle'
                with self.assertRaises(ValueError):
                    runtime.verify_containment(out3, results_path)
                self.assertFalse(json.loads((out3 / 'verification.json').read_text())['runtime_verified'])
