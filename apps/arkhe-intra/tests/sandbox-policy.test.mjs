import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { execFileSync } from 'node:child_process';
import {
  buildSandboxArguments,
  DECLARED_WRITABLE_MOUNTS,
  MASKED_IMPLICIT_TMPFS_MOUNTS,
  PINNED_SECCOMP_PROFILE_RELPATH,
  PINNED_SECCOMP_PROFILE_SHA256,
  verifySeccompProfileDigest,
} from '../lib/sandbox-policy.mjs';

test('shared sandbox policy enforces pinned seccomp, hardening and explicit image identity', () => {
  const image = 'sha256:' + 'a'.repeat(64);
  const args = buildSandboxArguments(image, 'owned', '/fixture', { id: 'arkhe-agent' }, {
    connection: 'dedicated',
    seccompSha256: PINNED_SECCOMP_PROFILE_SHA256,
  });
  for (const flag of [
    '--pull=never',
    '--network=none',
    '--read-only',
    '--cap-drop=ALL',
    '--security-opt=no-new-privileges',
    '--security-opt=seccomp=' + PINNED_SECCOMP_PROFILE_RELPATH,
    '--user=10001:10001',
    '--memory=1536m',
    '--cpus=2',
    '--pids-limit=128',
    '--cgroup-parent=/arkhe-sandbox',
  ]) {
    assert.ok(args.includes(flag), 'missing flag: ' + flag);
  }
  assert.deepEqual(args.slice(0, 3), ['--connection', 'dedicated', 'run']);
  assert.ok(args.includes('/fixture:/input:ro'));
  assert.ok(args.includes('--tmpfs=/tmp:rw,noexec,size=67108864'));
  assert.ok(args.includes('--tmpfs=/work:rw,exec,size=1073741824,mode=1777'));
  assert.throws(
    () => buildSandboxArguments('rust:latest', 'owned', '/fixture', { id: 'x' }, { seccompSha256: PINNED_SECCOMP_PROFILE_SHA256 }),
    /ARKHE_SANDBOX_IMAGE/
  );
  // Fail closed with HTTP 503 when seccompSha256 is omitted
  assert.throws(
    () => buildSandboxArguments(image, 'missing-digest', '/fixture', { id: 'arkhe-agent' }, { connection: 'dedicated' }),
    err => err && err.status === 503 && /digest/i.test(err.message)
  );
  assert.throws(
    () => buildSandboxArguments(image, 'missing-options', '/fixture', { id: 'arkhe-agent' }),
    err => err && err.status === 503 && /digest/i.test(err.message)
  );

  // export_sandbox_policy.mjs forwards seccompSha256 and fails closed when omitted
  const exportScript = resolve(process.cwd(), 'scripts/export_sandbox_policy.mjs');
  const exported = JSON.parse(execFileSync(process.execPath, [exportScript], {
    input: JSON.stringify({
      image,
      name: 'exported',
      snapshot: '/fixture',
      connection: 'dedicated',
      seccompSha256: PINNED_SECCOMP_PROFILE_SHA256,
    }),
    encoding: 'utf8',
  }));
  assert.ok(exported.includes('--security-opt=seccomp=' + PINNED_SECCOMP_PROFILE_RELPATH));
  assert.throws(
    () => execFileSync(process.execPath, [exportScript], {
      input: JSON.stringify({ image, name: 'no-digest', snapshot: '/fixture', connection: 'dedicated' }),
      encoding: 'utf8',
      stdio: 'pipe',
    })
  );
});

test('sandbox policy pins custom seccomp profile digest and masks implicit writable tmpfs mounts', () => {
  const image = 'sha256:' + 'b'.repeat(64);
  const profilePath = resolve(process.cwd(), PINNED_SECCOMP_PROFILE_RELPATH);
  const actualSha = createHash('sha256').update(readFileSync(profilePath)).digest('hex');
  assert.equal(actualSha, PINNED_SECCOMP_PROFILE_SHA256);
  assert.equal(verifySeccompProfileDigest(actualSha), PINNED_SECCOMP_PROFILE_SHA256);

  const args = buildSandboxArguments(image, 'seccomp-test', '/fixture', { id: 'arkhe-kernel' }, {
    connection: 'dedicated',
    seccompProfile: profilePath,
    seccompSha256: actualSha,
  });

  assert.ok(args.includes('--security-opt=seccomp=' + profilePath));
  assert.deepEqual(DECLARED_WRITABLE_MOUNTS, ['/work', '/tmp']);
  assert.deepEqual(MASKED_IMPLICIT_TMPFS_MOUNTS, ['/run', '/var/tmp', '/dev/shm']);
  for (const masked of MASKED_IMPLICIT_TMPFS_MOUNTS) {
    assert.ok(args.includes('--tmpfs=' + masked + ':ro,nosuid,nodev,noexec,size=4096'));
  }

  // Only /work and /tmp should be mounted rw via --tmpfs
  const rwTmpfs = args.filter(a => a.startsWith('--tmpfs=') && a.includes(':rw,'));
  assert.equal(rwTmpfs.length, 2);

  // Reject unconfined seccomp or digest mismatch
  assert.throws(
    () => buildSandboxArguments(image, 'bad-seccomp', '/fixture', { id: 'x' }, { seccompProfile: 'unconfined' }),
    /seccomp/i
  );
  assert.throws(
    () => buildSandboxArguments(image, 'bad-digest', '/fixture', { id: 'x' }, {
      seccompProfile: profilePath,
      seccompSha256: '0'.repeat(64),
    }),
    /digest/i
  );
});

test('sandbox policy enforces gVisor runsc runtime and AppArmor fail-closed restrictions', () => {
  const image = 'sha256:' + 'c'.repeat(64);
  const args = buildSandboxArguments(image, 'gvisor-apparmor', '/fixture', { id: 'arkhe-agent' }, {
    connection: 'dedicated',
    seccompSha256: PINNED_SECCOMP_PROFILE_SHA256,
    runtime: 'runsc',
    apparmorProfile: 'arkhe-sandbox-v1',
  });
  assert.ok(args.includes('--runtime=runsc'));
  assert.ok(args.includes('--security-opt=apparmor=arkhe-sandbox-v1'));
  assert.ok(args.includes('--security-opt=no-new-privileges'));
  assert.ok(args.includes('--cap-drop=ALL'));
  assert.ok(args.includes('--read-only'));

  // Rejeita AppArmor unconfined ou com metacaracteres de injeção
  for (const badProfile of ['unconfined', 'UNCONFINED', 'arkhe;id', 'bad/profile']) {
    assert.throws(
      () => buildSandboxArguments(image, 'bad-aa', '/fixture', { id: 'x' }, {
        seccompSha256: PINNED_SECCOMP_PROFILE_SHA256,
        apparmorProfile: badProfile,
      }),
      err => err && err.status === 503 && /AppArmor/i.test(err.message),
      `AppArmor inválido deveria falhar fechado: ${badProfile}`
    );
  }

  // Rejeita runtime OCI não permitido
  for (const badRuntime of ['runc-unconfined', 'docker', 'sh -c id']) {
    assert.throws(
      () => buildSandboxArguments(image, 'bad-rt', '/fixture', { id: 'x' }, {
        seccompSha256: PINNED_SECCOMP_PROFILE_SHA256,
        runtime: badRuntime,
      }),
      err => err && err.status === 503 && /Runtime OCI/i.test(err.message),
      `Runtime inválido deveria falhar fechado: ${badRuntime}`
    );
  }

  // export_sandbox_policy.mjs encaminha runtime=runsc e apparmorProfile
  const exportScript = resolve(process.cwd(), 'scripts/export_sandbox_policy.mjs');
  const exported = JSON.parse(execFileSync(process.execPath, [exportScript], {
    input: JSON.stringify({
      image,
      name: 'gvisor-exported',
      snapshot: '/fixture',
      connection: 'dedicated',
      seccompSha256: PINNED_SECCOMP_PROFILE_SHA256,
      runtime: 'runsc',
      apparmorProfile: 'arkhe-sandbox-v1',
    }),
    encoding: 'utf8',
  }));
  assert.ok(exported.includes('--runtime=runsc'));
  assert.ok(exported.includes('--security-opt=apparmor=arkhe-sandbox-v1'));
});

