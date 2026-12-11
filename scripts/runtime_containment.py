"""Create a non-executing plan or verify a 22-vector gVisor runtime containment qualification."""
import argparse
import datetime
import hashlib
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
CATALOG = ROOT / 'config/runtime-containment-vectors.json'
SPECIFICATION = ROOT / 'docs/RUNTIME-CONTAINMENT.md'
PINNED_SECCOMP_DIGEST = 'fa5338973b097190125cea4b489f88698df74365085f734d7c462e9381359a2f'


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def digest_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def validate_catalog(catalog):
    if catalog.get('schema') != 1 or catalog.get('execution_enabled') is not False:
        raise ValueError('this planner must never enable probe execution')
    if catalog.get('state') != 'SPECIFIED_NOT_EXECUTED':
        raise ValueError('catalog cannot claim execution results')
    limits = catalog['suite_limits']
    if limits['parallel_containers'] != 1 or not 1 <= limits['max_suite_seconds'] <= 180:
        raise ValueError('suite budget exceeds the controlled plan')
    if not 1 <= limits['max_probe_output_bytes'] <= 65536:
        raise ValueError('output budget exceeds limit')
    if not 1 <= limits['cleanup_timeout_seconds'] <= 15:
        raise ValueError('cleanup timeout exceeds limit')
    vectors = catalog['vectors']
    if not vectors:
        raise ValueError('missing vectors')
    seen = set()
    for vector in vectors:
        identity = vector['id']
        if not re.fullmatch(r'[a-z][a-z0-9-]{0,63}', identity) or identity in seen:
            raise ValueError('invalid or duplicate vector identity')
        seen.add(identity)
        if vector['profile'] not in ('build-current', 'resource-reduced'):
            raise ValueError('unknown profile')
        if not vector['procedure'] or not vector['oracle'] or not vector['expected']:
            raise ValueError('missing procedure or independent oracle')
        budget = vector['budget']
        if not 1 <= budget['wall_seconds'] <= 10:
            raise ValueError('invalid probe timeout')
        if any(key in budget and not 1 <= budget[key] <= 24 for key in
               ('attempts', 'spawn_attempts', 'children', 'threads', 'queries', 'messages', 'calls')):
            raise ValueError('unbounded process or network budget')
        if vector['profile'] == 'resource-reduced':
            if 'memory_attempt_bytes' in budget and not (
                    budget['memory_limit_bytes'] == 134217728 and
                    budget['swap_limit_bytes'] == 134217728 and
                    134217728 < budget['memory_attempt_bytes'] <= 201326592):
                raise ValueError('invalid memory experiment budget')
            if 'pids_limit' in budget and budget['pids_limit'] != 16:
                raise ValueError('invalid PID experiment budget')
            if 'cpu_limit' in budget and budget['cpu_limit'] != 0.5:
                raise ValueError('invalid CPU experiment budget')
    required_areas = {'preflight', 'network', 'filesystem', 'process', 'syscall', 'resources'}
    if {v['area'] for v in vectors} != required_areas:
        raise ValueError('missing or unknown probe area')
    return vectors


def create_plan(output):
    catalog = json.loads(CATALOG.read_text(encoding='utf-8'))
    vectors = validate_catalog(catalog)
    runtime = (ROOT / catalog['runtime_source']).resolve()
    if not runtime.is_relative_to(ROOT) or not runtime.is_file():
        raise ValueError('runtime source leaves workspace or is absent')
    image = None
    config = ROOT / catalog['image_configuration']
    if config.is_file():
        image = json.loads(config.read_text(encoding='utf-8')).get('image')
        if image is not None and not re.fullmatch('sha256:[0-9a-f]{64}', image):
            raise ValueError('image must be an immutable sha256 ID')
    output = output.resolve()
    if not output.is_relative_to(ROOT / 'docs/evidence'):
        raise ValueError('plans must be written under docs/evidence')
    output.mkdir(parents=True, exist_ok=False)
    plan = {
        'schema': 1, 'status': 'PLANNED', 'runtime_verified': False,
        'created_at_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'catalog_sha256': digest(CATALOG), 'specification_sha256': digest(SPECIFICATION),
        'runtime_source_sha256': digest(runtime), 'image_configured_not_inspected': image,
        'limits': catalog['suite_limits'],
        'vectors': [{**v, 'status': 'PLANNED'} for v in vectors],
        'pending': ['implement container-only probes and host-owned oracles',
                    'observe engine, mounts, seccomp profile and cgroup capabilities',
                    'execute paired controls and confirm cleanup in the dedicated VM'],
        'scope': 'Planning only. No engine, socket, subprocess or resource probe was executed.',
    }
    (output / 'plan.json').write_text(json.dumps(plan, indent=2) + '\n', encoding='utf-8')
    lines = ['# Runtime containment plan', '', 'Status: PLANNED; runtime_verified=false.', '',
             '| Vector | Area | Profile | Status |', '| --- | --- | --- | --- |']
    lines.extend(f"| {v['id']} | {v['area']} | {v['profile']} | PLANNED |" for v in vectors)
    lines.extend(['', plan['scope']])
    (output / 'PLAN.md').write_text('\n'.join(lines) + '\n', encoding='utf-8')
    (output / 'SHA256SUMS').write_text(''.join(
        digest(output / name) + '  ' + name + '\n' for name in ('plan.json', 'PLAN.md')), encoding='utf-8')
    print('PLANNED: ' + str(output / 'PLAN.md'))
    return plan


def verify_containment(output, results_path, expected_seccomp_digest=PINNED_SECCOMP_DIGEST):
    """Verify a 22-vector gVisor (runsc) containment qualification report.

    Sets runtime_verified=True ONLY when:
    - runtime is 'runsc' (gVisor) under rootless Podman
    - seccomp profile digest matches expected_seccomp_digest
    - all 22 catalog vectors are present with unique 64-hex nonces
    - every vector has status == 'PASS', target_removed == True, and SHA-256-verified oracle evidence
    - suite cleanup is complete with zero errors
    """
    catalog = json.loads(CATALOG.read_text(encoding='utf-8'))
    catalog_vectors = validate_catalog(catalog)
    expected_ids = [v['id'] for v in catalog_vectors]
    if len(expected_ids) != 22:
        raise ValueError(f'expected 22 catalog vectors, found {len(expected_ids)}')

    runtime = (ROOT / catalog['runtime_source']).resolve()
    if not runtime.is_relative_to(ROOT) or not runtime.is_file():
        raise ValueError('runtime source leaves workspace or is absent')

    output = output.resolve()
    if not output.is_relative_to(ROOT / 'docs/evidence'):
        raise ValueError('verification reports must be written under docs/evidence')

    results = json.loads(Path(results_path).read_text(encoding='utf-8'))
    errors = []

    if results.get('runtime') != 'runsc':
        errors.append(f"gVisor runtime 'runsc' required, got {results.get('runtime')!r}")
    if results.get('rootless') is not True:
        errors.append('rootless Podman confirmation required')
    if not re.fullmatch(r'sha256:[0-9a-f]{64}', str(results.get('image', ''))):
        errors.append('immutable sha256 image ID required')
    if not re.fullmatch(r'[0-9a-f]{64}', str(expected_seccomp_digest)):
        errors.append('expected seccomp digest must be 64-hex SHA-256')
    elif results.get('seccomp_digest') != expected_seccomp_digest:
        errors.append('seccomp profile digest mismatch or missing')

    observed = results.get('vectors')
    if not isinstance(observed, list):
        errors.append('results missing vectors list')
        observed = []

    by_id = {}
    seen_nonces = set()
    for entry in observed:
        if not isinstance(entry, dict):
            errors.append('invalid vector entry')
            continue
        vid = entry.get('vector_id')
        if vid in by_id:
            errors.append(f'duplicate vector result: {vid}')
            continue
        by_id[vid] = entry

    for vid in expected_ids:
        entry = by_id.get(vid)
        if entry is None:
            errors.append(f'missing vector result: {vid}')
            continue
        nonce = entry.get('nonce')
        if not isinstance(nonce, str) or not re.fullmatch(r'[0-9a-f]{64}', nonce) or nonce in seen_nonces:
            errors.append(f'invalid or duplicate nonce for {vid}')
        else:
            seen_nonces.add(nonce)
        if entry.get('status') != 'PASS':
            errors.append(f"vector {vid} did not pass (status={entry.get('status')!r})")
        if entry.get('target_removed') is not True:
            errors.append(f'vector {vid} container cleanup not confirmed')
        evidence = entry.get('oracle_evidence')
        ev_hash = entry.get('oracle_sha256')
        if not isinstance(evidence, str) or not evidence or digest_bytes(evidence.encode('utf-8')) != ev_hash:
            errors.append(f'vector {vid} missing or corrupt host oracle evidence')

    extra = set(by_id) - set(expected_ids)
    if extra:
        errors.append(f'unexpected vector results: {sorted(extra)}')

    cleanup = results.get('cleanup')
    if not isinstance(cleanup, dict) or any(
        cleanup.get(k) is not True for k in ('targets_removed', 'auxiliaries_removed', 'lease_released')
    ) or cleanup.get('errors'):
        errors.append('suite cleanup incomplete or reported errors')

    verified = not errors and len(by_id) == 22
    report = {
        'schema': 1,
        'status': 'VERIFIED' if verified else 'FAILED',
        'runtime_verified': verified,
        'verified_at_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'runtime': results.get('runtime'),
        'rootless': results.get('rootless'),
        'image': results.get('image'),
        'seccomp_digest': results.get('seccomp_digest'),
        'catalog_sha256': digest(CATALOG),
        'specification_sha256': digest(SPECIFICATION),
        'runtime_source_sha256': digest(runtime),
        'results_sha256': digest(Path(results_path)),
        'vector_count': len(by_id),
        'passed_count': sum(1 for vid in expected_ids if by_id.get(vid, {}).get('status') == 'PASS'),
        'errors': errors,
    }

    output.mkdir(parents=True, exist_ok=False)
    (output / 'verification.json').write_text(json.dumps(report, indent=2) + '\n', encoding='utf-8')
    lines = [
        '# Runtime containment verification',
        '',
        f"Status: {report['status']}; runtime_verified={str(verified).lower()}; runtime={report['runtime']}.",
        '',
        '| Vector | Status | Target Removed |',
        '| --- | --- | --- |',
    ]
    for vid in expected_ids:
        entry = by_id.get(vid, {})
        lines.append(f"| {vid} | {entry.get('status', 'MISSING')} | {entry.get('target_removed', False)} |")
    if errors:
        lines.extend(['', '## Errors', ''])
        lines.extend(f'- {err}' for err in errors)
    (output / 'VERIFICATION.md').write_text('\n'.join(lines) + '\n', encoding='utf-8')
    (output / 'SHA256SUMS').write_text(
        ''.join(digest(output / name) + '  ' + name + '\n' for name in ('verification.json', 'VERIFICATION.md')),
        encoding='utf-8',
    )
    if not verified:
        raise ValueError('gVisor containment verification failed: ' + '; '.join(errors))
    print('VERIFIED: ' + str(output / 'VERIFICATION.md'))
    return report


def run_verify(output, evidence=None, image=None, connection='arkhe-runtime', cgroup_parent='/arkhe-sandbox'):
    import containment_verifier as verifier

    if evidence is not None:
        report = verifier.verify_evidence_bundle(
            evidence_path=evidence,
            output=output,
            catalog_path=CATALOG,
            root=ROOT,
        )
    else:
        if image is None:
            catalog = json.loads(CATALOG.read_text(encoding='utf-8'))
            config = ROOT / catalog['image_configuration']
            if config.is_file():
                image = json.loads(config.read_text(encoding='utf-8')).get('image')
        if not image:
            raise ValueError('verify requires --evidence <path> or --image sha256:<64-hex>')
        report = verifier.run_live_podman_verification(
            output=output,
            image=image,
            connection=connection,
            cgroup_parent=cgroup_parent,
            catalog_path=CATALOG,
            root=ROOT,
        )
    label = 'VERIFIED' if report['runtime_verified'] else report['status']
    print(f"{label}: {output.resolve() / 'VERIFICATION.md'} (runtime_verified={report['runtime_verified']})")
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=['plan', 'verify'])
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--results', type=Path, default=None,
                        help='Path to 22-vector gVisor runner results JSON for offline gVisor verification')
    parser.add_argument('--seccomp-digest', default=PINNED_SECCOMP_DIGEST)
    parser.add_argument('--evidence', type=Path, default=None,
                        help='Optional 22-vector evidence JSON bundle for offline host-oracle verification')
    parser.add_argument('--image', type=str, default=None,
                        help='Immutable sha256 image ID for live rootless Podman verification')
    parser.add_argument('--connection', type=str, default='arkhe-runtime',
                        help='Podman connection name for live verification')
    parser.add_argument('--cgroup-parent', type=str, default='/arkhe-sandbox',
                        help='Cgroup v2 parent path for live verification')
    args = parser.parse_args()
    if args.command == 'plan':
        create_plan(args.output)
    elif args.results is not None:
        verify_containment(args.output, args.results, expected_seccomp_digest=args.seccomp_digest)
    else:
        report = run_verify(
            args.output,
            evidence=args.evidence,
            image=args.image,
            connection=args.connection,
            cgroup_parent=args.cgroup_parent,
        )
        if not report['runtime_verified']:
            raise SystemExit(1)


if __name__ == '__main__':
    main()
