// Pure shared policy: no application data, credentials or process execution.
import { resolve } from 'node:path';

export const PINNED_SECCOMP_PROFILE_RELPATH = 'config/seccomp/arkhe-unified-x86_64-v1/profile.json';
export const PINNED_SECCOMP_PROFILE_SHA256 = 'fa5338973b097190125cea4b489f88698df74365085f734d7c462e9381359a2f';
export const DECLARED_WRITABLE_MOUNTS = Object.freeze(['/work', '/tmp']);
export const MASKED_IMPLICIT_TMPFS_MOUNTS = Object.freeze(['/run', '/var/tmp', '/dev/shm']);

const SHA256_HEX_RE = /^[a-f0-9]{64}$/;

export function verifySeccompProfileDigest(actualSha256, expectedSha256 = PINNED_SECCOMP_PROFILE_SHA256) {
  if (
    typeof expectedSha256 !== 'string' ||
    !SHA256_HEX_RE.test(expectedSha256) ||
    typeof actualSha256 !== 'string' ||
    !SHA256_HEX_RE.test(actualSha256) ||
    actualSha256 !== expectedSha256
  ) {
    throw Object.assign(
      new Error('Perfil seccomp da sandbox diverge do digest SHA-256 fixado (' + expectedSha256 + ').'),
      { status: 503 }
    );
  }
  return actualSha256;
}

export const ALLOWED_SANDBOX_RUNTIMES = Object.freeze(['runsc', 'crun']);
export const DEFAULT_SANDBOX_RUNTIME = 'runsc';

export function resolveSandboxPolicyConfig(env = {}, sourceRoot = '.') {
  const sourceEnv = env && typeof env === 'object' ? env : {};
  const baseRoot = typeof sourceRoot === 'string' && sourceRoot.trim() ? sourceRoot : '.';

  const rawProfile = sourceEnv.ARKHE_SANDBOX_SECCOMP_PROFILE;
  let seccompProfilePath;
  if (rawProfile === undefined || rawProfile === null || rawProfile === '') {
    seccompProfilePath = resolve(baseRoot, PINNED_SECCOMP_PROFILE_RELPATH);
  } else {
    if (typeof rawProfile !== 'string' || !rawProfile.trim() || rawProfile.trim().toLowerCase() === 'unconfined') {
      throw Object.assign(new Error('Perfil seccomp customizado e obrigatório para a sandbox.'), { status: 503 });
    }
    seccompProfilePath = resolve(baseRoot, rawProfile.trim());
  }

  const rawDigest = sourceEnv.ARKHE_SANDBOX_SECCOMP_DIGEST;
  let expectedSeccompSha256;
  if (rawDigest === undefined || rawDigest === null || rawDigest === '') {
    expectedSeccompSha256 = PINNED_SECCOMP_PROFILE_SHA256;
  } else {
    if (typeof rawDigest !== 'string' || !SHA256_HEX_RE.test(rawDigest)) {
      throw Object.assign(new Error('Digest SHA-256 esperado do perfil seccomp inválido ou malformado.'), { status: 503 });
    }
    expectedSeccompSha256 = rawDigest;
  }

  const rawRuntime = sourceEnv.ARKHE_SANDBOX_RUNTIME;
  let runtime;
  if (rawRuntime === undefined || rawRuntime === null || rawRuntime === '') {
    runtime = DEFAULT_SANDBOX_RUNTIME;
  } else {
    if (typeof rawRuntime !== 'string' || !ALLOWED_SANDBOX_RUNTIMES.includes(rawRuntime)) {
      throw Object.assign(new Error('Runtime OCI da sandbox inválido ou não permitido.'), { status: 503 });
    }
    runtime = rawRuntime;
  }

  return Object.freeze({
    seccompProfilePath,
    expectedSeccompSha256,
    runtime,
  });
}

export function buildSandboxArguments(image, name, snapshot, module, options = {}) {
  if (!/^sha256:[a-f0-9]{64}$/.test(image || '')) throw Object.assign(new Error('Configure ARKHE_SANDBOX_IMAGE com o ID sha256 de uma imagem local de desenvolvimento.'), {status:503});
  const seccompProfile = options.seccompProfile || PINNED_SECCOMP_PROFILE_RELPATH;
  if (typeof seccompProfile !== 'string' || !seccompProfile.trim() || seccompProfile === 'unconfined') {
    throw Object.assign(new Error('Perfil seccomp customizado e obrigatório para a sandbox.'), { status: 503 });
  }
  verifySeccompProfileDigest(options.seccompSha256, options.expectedSeccompSha256 || PINNED_SECCOMP_PROFILE_SHA256);
  const runtimeArgs = [];
  if (options.runtime !== undefined && options.runtime !== null && options.runtime !== '') {
    if (typeof options.runtime !== 'string' || !ALLOWED_SANDBOX_RUNTIMES.includes(options.runtime)) {
      throw Object.assign(new Error('Runtime OCI da sandbox inválido ou não permitido.'), { status: 503 });
    }
    runtimeArgs.push('--runtime=' + options.runtime);
  }
  const apparmorArgs = [];
  if (options.apparmorProfile !== undefined && options.apparmorProfile !== null && options.apparmorProfile !== '') {
    const profile = String(options.apparmorProfile).trim();
    if (!profile || profile.toLowerCase() === 'unconfined' || !/^[a-zA-Z0-9._-]+$/.test(profile)) {
      throw Object.assign(new Error('Perfil AppArmor da sandbox inválido ou unconfined (proibido).'), { status: 503 });
    }
    apparmorArgs.push('--security-opt=apparmor=' + profile);
  }
  const maskedTmpfsFlags = MASKED_IMPLICIT_TMPFS_MOUNTS.map(
    mount => '--tmpfs=' + mount + ':ro,nosuid,nodev,noexec,size=4096'
  );
  return [
    '--connection', options.connection || 'arkhe-runtime',
    'run',
    ...runtimeArgs,
    '--name', name,
    '--pull=never',
    '--network=none',
    '--read-only',
    '--cap-drop=ALL',
    '--security-opt=no-new-privileges',
    '--security-opt=seccomp=' + seccompProfile,
    ...apparmorArgs,
    '--user=10001:10001',
    '--pids-limit=128',
    '--memory=1536m',
    '--cpus=2',
    '--cgroup-parent=' + (options.cgroupParent || '/arkhe-sandbox'),
    '--tmpfs=/work:rw,exec,size=1073741824,mode=1777',
    '--tmpfs=/tmp:rw,noexec,size=67108864',
    ...maskedTmpfsFlags,
    '--volume', snapshot + ':/input:ro',
    '--workdir=/work',
    '--env=CARGO_HOME=/opt/cargo',
    '--env=CARGO_TARGET_DIR=/work/target',
    '--env=CARGO_NET_OFFLINE=true',
    '--entrypoint=/bin/sh',
    image,
    '-c', 'cp -R /input/. /work/ && cargo test --locked --offline -p "$1"', 'arkhe-test', module.id,
  ];
}
