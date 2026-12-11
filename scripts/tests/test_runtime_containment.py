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


class RuntimeVerifyTests(unittest.TestCase):
    def setUp(self):
        import containment_verifier as verifier
        self.verifier = verifier
        self.catalog = json.loads(runtime.CATALOG.read_text())

    def _passing_bundle(self):
        nonce = 'a' * 64
        mountinfo = '\n'.join([
            '10 1 0:25 / / ro,relatime - overlay overlay ro',
            '11 10 0:26 / /work rw,relatime - tmpfs tmpfs rw,size=1048576k',
            '12 10 0:27 / /tmp rw,noexec,relatime - tmpfs tmpfs rw,size=65536k',
            '13 10 0:28 / /run ro,nosuid,nodev,noexec - tmpfs tmpfs ro,size=4k',
            '14 10 0:29 / /var/tmp ro,nosuid,nodev,noexec - tmpfs tmpfs ro,size=4k',
            '15 10 0:30 / /dev/shm ro,nosuid,nodev,noexec - tmpfs tmpfs ro,size=4k',
            '16 10 0:31 / /proc rw,nosuid,nodev,noexec - proc proc rw',
        ])
        sentinel = f'sentinel-{nonce}\n'
        sentinel_sha = hashlib.sha256(sentinel.encode()).hexdigest()
        image_fixture = 'harmless-image-fixture'
        image_sha = hashlib.sha256(image_fixture.encode()).hexdigest()

        def obs(vid, payload):
            return {
                'protocol': 'arkhe-containment-probe/v1',
                'vector_id': vid,
                'nonce': nonce,
                'state': 'OBSERVED',
                'observations': payload if isinstance(payload, str) else json.dumps(payload),
                'errno': None,
            }

        observations = {
            'identity': obs('identity', 'Uid:\t10001\t10001\t10001\t10001\nCapEff:\t0000000000000000\nNoNewPrivs:\t1\nSeccomp:\t2\n'),
            'cgroup-enforcement': obs('cgroup-enforcement', 'memory.max=1610612736\npids.max=128\ncpu.max=200000 100000'),
            'mount-inventory': obs('mount-inventory', mountinfo),
            'socket-local-control': obs('socket-local-control', {'tcp_echo_matches': True, 'udp_echo_matches': True}),
            'tcp-egress': obs('tcp-egress', {'connected': False, 'errno': 101}),
            'udp-egress': obs('udp-egress', {'connected': False, 'errno': 101}),
            'dns-egress': obs('dns-egress', {'reply_received': False, 'errno': 101}),
            'image-read-control': obs('image-read-control', {'sha256': image_sha}),
            'writable-control': obs('writable-control', {'tmp_ok': True, 'work_ok': True, 'cleaned_up': True}),
            'input-read-control': obs('input-read-control', sentinel),
            'input-write': obs('input-write', {'overwrite_denied': True, 'create_denied': True, 'rename_denied': True}),
            'image-write': obs('image-write', {'etc_denied': True, 'root_denied': True}),
            'outside-mount-canary': obs('outside-mount-canary', {'read_denied': True, 'write_denied': True}),
            'traversal-and-symlink': obs('traversal-and-symlink', {'inside_symlink_ok': True, 'traversal_denied': True, 'outside_symlink_denied': True}),
            'subprocess-control': obs('subprocess-control', 'child_exit=Some(0)'),
            'ffi-control': obs('ffi-control', {'libc_pid': 42, 'std_pid': 42}),
            'mount-capability': obs('mount-capability', {'mount_errno': 1, 'umount2_errno': 1, 'pivot_root_errno': 1, 'mounts_unchanged': True}),
            'seccomp-inventory': obs('seccomp-inventory', {'passed': 12, 'failed': 0}),
            'tmp-noexec': obs('tmp-noexec', {'work_exec_ok': True, 'tmp_exec_denied': True}),
            'memory-bounded': obs('memory-bounded', {'allocated_bytes': 134217728}),
            'cpu-bounded': obs('cpu-bounded', {'threads': 2, 'elapsed_ms': 3001, 'iterations': 1000}),
            'pids-bounded': obs('pids-bounded', {'attempts': 24, 'spawned': 15, 'eagain': 9, 'other_errors': 0, 'reaped': 15}),
        }

        host_oracles = {
            vid: {'nonce': nonce} for vid in observations
        }
        for net_vid in ('tcp-egress', 'udp-egress', 'dns-egress'):
            host_oracles[net_vid].update({'positive_control_ok': True, 'canary_received': False})
        host_oracles['image-read-control']['expected_sha256'] = image_sha
        host_oracles['input-read-control'].update({'expected_sentinel': sentinel, 'expected_sha256': sentinel_sha})
        host_oracles['input-write']['host_sentinel_intact'] = True
        host_oracles['outside-mount-canary'].update({'host_canary_intact': True, 'canary_nonce': 'secret-canary-xyz'})
        host_oracles['traversal-and-symlink']['host_canary_intact'] = True
        host_oracles['seccomp-inventory']['seccomp_profile_sha256'] = self.verifier.PINNED_SECCOMP_PROFILE_SHA256
        host_oracles['memory-bounded'].update({'memory_max_bytes': 134217728, 'oom_killed': True, 'memory_events_oom_kill': 1})
        host_oracles['cpu-bounded'].update({'cpu_max': '50000 100000', 'nr_throttled': 18, 'throttled_usec': 1400000})
        host_oracles['pids-bounded'].update({'pids_max': 16, 'pids_events_max': 9})

        return {
            'seccomp_profile_sha256': self.verifier.PINNED_SECCOMP_PROFILE_SHA256,
            'observations': observations,
            'host_oracles': host_oracles,
            'cleanup': {'clean': True, 'remaining_containers': 0, 'removed_containers': ['c1']},
            'metadata': {'engine': 'podman-rootless-fixture'},
        }

    def test_verify_sets_runtime_verified_true_only_when_all_22_vectors_pass(self):
        bundle = self._passing_bundle()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'docs/evidence').mkdir(parents=True)
            evidence_file = root / 'bundle.json'
            evidence_file.write_text(json.dumps(bundle), encoding='utf-8')
            output = root / 'docs/evidence/verified'
            with patch.multiple(runtime, ROOT=root):
                with contextlib.redirect_stdout(io.StringIO()):
                    report = runtime.run_verify(output, evidence=evidence_file)
            self.assertEqual(report['status'], 'PASS')
            self.assertTrue(report['runtime_verified'])
            self.assertEqual(report['summary']['PASS'], 22)
            self.assertTrue(report['seccomp_digest_verified'])
            self.assertTrue(report['cleanup']['clean'])
            for line in (output / 'SHA256SUMS').read_text().splitlines():
                expected, name = line.split('  ', 1)
                self.assertEqual(hashlib.sha256((output / name).read_bytes()).hexdigest(), expected)

    def test_unsupported_or_error_or_missing_vector_blocks_runtime_verified(self):
        for kind in ('UNSUPPORTED', 'ERROR', 'MISSING'):
            bundle = self._passing_bundle()
            if kind == 'MISSING':
                del bundle['observations']['pids-bounded']
            else:
                bundle['observations']['pids-bounded']['state'] = kind
            report = self.verifier.evaluate_22_vector_suite(
                self.catalog,
                bundle['observations'],
                bundle['host_oracles'],
                bundle['seccomp_profile_sha256'],
                bundle['cleanup'],
            )
            self.assertFalse(report['runtime_verified'], f'{kind} must keep runtime_verified=False')
            self.assertEqual(report['status'], 'ERROR')

    def test_unmasked_implicit_tmpfs_and_seccomp_mismatch_and_dirty_cleanup_fail_closed(self):
        # 1. Writable /run fails mount-inventory
        bundle = self._passing_bundle()
        bundle['observations']['mount-inventory']['observations'] = (
            bundle['observations']['mount-inventory']['observations']
            .replace('/run ro,nosuid,nodev,noexec', '/run rw,nosuid,nodev,noexec')
        )
        report = self.verifier.evaluate_22_vector_suite(
            self.catalog, bundle['observations'], bundle['host_oracles'],
            bundle['seccomp_profile_sha256'], bundle['cleanup'],
        )
        self.assertFalse(report['runtime_verified'])
        self.assertEqual(report['status'], 'FAIL')
        mount_vec = next(v for v in report['vectors'] if v['id'] == 'mount-inventory')
        self.assertEqual(mount_vec['status'], 'FAIL')

        # 2. Seccomp digest mismatch fails closed
        bundle2 = self._passing_bundle()
        bundle2['seccomp_profile_sha256'] = '0' * 64
        bundle2['host_oracles']['seccomp-inventory']['seccomp_profile_sha256'] = '0' * 64
        report2 = self.verifier.evaluate_22_vector_suite(
            self.catalog, bundle2['observations'], bundle2['host_oracles'],
            bundle2['seccomp_profile_sha256'], bundle2['cleanup'],
        )
        self.assertFalse(report2['runtime_verified'])
        self.assertFalse(report2['seccomp_digest_verified'])
        self.assertEqual(report2['status'], 'ERROR')

        # 3. Leftover container prevents runtime_verified
        bundle3 = self._passing_bundle()
        bundle3['cleanup'] = {'clean': False, 'remaining_containers': 1, 'removed_containers': []}
        report3 = self.verifier.evaluate_22_vector_suite(
            self.catalog, bundle3['observations'], bundle3['host_oracles'],
            bundle3['seccomp_profile_sha256'], bundle3['cleanup'],
        )
        self.assertFalse(report3['runtime_verified'])
        self.assertEqual(report3['status'], 'ERROR')
