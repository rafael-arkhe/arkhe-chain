// Pure shared policy: no application data, credentials or process execution.
export const DEFAULT_SECCOMP_PROFILE = 'config/seccomp/arkhe-unified-x86_64-v1/profile.json';
export const DEFAULT_SECCOMP_DIGEST = 'fa5338973b097190125cea4b489f88698df74365085f734d7c462e9381359a2f';

export function buildSandboxArguments(image, name, snapshot, module, options = {}) {
  if (!/^sha256:[a-f0-9]{64}$/.test(image || '')) {
    throw Object.assign(
      new Error('Configure ARKHE_SANDBOX_IMAGE com o ID sha256 de uma imagem local de desenvolvimento.'),
      { status: 503 },
    );
  }
  const runtime = options.runtime ?? 'runsc';
  if (runtime !== 'runsc') {
    throw Object.assign(
      new Error('A sandbox exige o runtime gVisor (--runtime=runsc).'),
      { status: 503 },
    );
  }
  const seccompProfile = options.seccompProfile ?? DEFAULT_SECCOMP_PROFILE;
  const seccompDigest = options.seccompDigest ?? DEFAULT_SECCOMP_DIGEST;
  if (typeof seccompProfile !== 'string' || !seccompProfile.trim() || /[\0\r\n]/.test(seccompProfile)) {
    throw Object.assign(
      new Error('Configure um perfil seccomp fixado por digest para a sandbox gVisor.'),
      { status: 503 },
    );
  }
  if (!/^[a-f0-9]{64}$/.test(seccompDigest || '')) {
    throw Object.assign(
      new Error('Digest SHA-256 inválido para o perfil seccomp da sandbox.'),
      { status: 503 },
    );
  }
  return [
    '--connection', options.connection || 'arkhe-runtime',
    'run',
    '--runtime=runsc',
    '--name', name,
    '--pull=never',
    '--network=none',
    '--read-only',
    '--cap-drop=ALL',
    '--security-opt=no-new-privileges',
    '--security-opt=seccomp=' + seccompProfile,
    '--user=10001:10001',
    '--pids-limit=128',
    '--memory=1536m',
    '--cpus=2',
    '--cgroup-parent=' + (options.cgroupParent || '/arkhe-sandbox'),
    '--tmpfs=/work:rw,exec,size=1073741824,mode=1777',
    '--tmpfs=/tmp:rw,noexec,size=67108864',
    '--volume', snapshot + ':/input:ro',
    '--workdir=/work',
    '--env=CARGO_HOME=/opt/cargo',
    '--env=CARGO_TARGET_DIR=/work/target',
    '--env=CARGO_NET_OFFLINE=true',
    '--entrypoint=/bin/sh',
    image,
    '-c', 'cp -R /input/. /work/ && cargo test --locked --offline -p "$1"',
    'arkhe-test', module.id,
  ];
}
