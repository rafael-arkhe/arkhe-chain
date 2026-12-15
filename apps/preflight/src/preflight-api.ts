import express from 'express';
import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { createWriteStream, existsSync, readFileSync } from 'node:fs';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { extname, join, resolve } from 'node:path';
import type { Readable } from 'node:stream';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

export const DEFAULT_MAX_INSPECT_BYTES = 25 * 1024 * 1024; // 25 MiB
export const DEFAULT_INSPECT_TIMEOUT_MS = 15_000;
export const DEFAULT_STATUS_PROBE_TIMEOUT_MS = 3_000;
export const DEFAULT_STATUS_CACHE_TTL_MS = 30_000;

export const ALLOWED_AUDIO_EXTENSIONS = new Set([
  '.wav',
  '.flac',
  '.mp3',
  '.ogg',
  '.m4a',
  '.aac',
  '.opus',
  '.aif',
  '.aiff',
]);

export const ALLOWED_AUDIO_MIME_TYPES = new Set([
  'audio/wav',
  'audio/x-wav',
  'audio/wave',
  'audio/vnd.wave',
  'audio/flac',
  'audio/x-flac',
  'audio/mpeg',
  'audio/mp3',
  'audio/ogg',
  'audio/mp4',
  'audio/x-m4a',
  'audio/aac',
  'audio/opus',
  'audio/aiff',
  'audio/x-aiff',
]);

const MIME_TO_EXTENSION: Record<string, string> = {
  'audio/wav': '.wav',
  'audio/x-wav': '.wav',
  'audio/wave': '.wav',
  'audio/vnd.wave': '.wav',
  'audio/flac': '.flac',
  'audio/x-flac': '.flac',
  'audio/mpeg': '.mp3',
  'audio/mp3': '.mp3',
  'audio/ogg': '.ogg',
  'audio/mp4': '.m4a',
  'audio/x-m4a': '.m4a',
  'audio/aac': '.aac',
  'audio/opus': '.opus',
  'audio/aiff': '.aiff',
  'audio/x-aiff': '.aiff',
};

export interface PreflightVersionMetadata {
  version: string;
  releaseDate: string;
  downloadFilename: string;
}

export interface ResolvedPreflightAssets {
  scriptPath: string;
  manifestPath: string;
  metadata: PreflightVersionMetadata;
}

export interface C2paVerifiedStatusPayload {
  integrity: string;
  signature: string;
  hard_binding: string;
  trust?: string;
}

export interface C2paCertificatePayload {
  subject: string;
  issuer: string;
  serialNumber: string;
  validFrom: string;
  validTo: string;
  fingerprintSha256: string;
  status: 'trusted' | 'untrusted_self_signed' | 'revoked';
}

export interface C2paAssertionPayload {
  label: string;
  data: Record<string, unknown>;
}

export interface C2paManifestDetailPayload {
  claimGenerator: string;
  title: string;
  format: string;
  hardBindingSha256: string;
  certificate: C2paCertificatePayload;
  assertions: C2paAssertionPayload[];
}

export interface C2paInspectSuccessResult {
  available: true;
  verifier: string;
  installedVersion: string | null;
  status: C2paVerifiedStatusPayload;
  manifestDetail: C2paManifestDetailPayload | null;
}

export interface C2paInspectUnavailableResult {
  available: false;
  code: 'C2PA_VERIFIER_UNAVAILABLE';
  error: string;
  remediation: string;
  verifier: null;
  installedVersion: null;
}

export type C2paInspectResult = C2paInspectSuccessResult | C2paInspectUnavailableResult;

export interface C2paInspectContext {
  filePath: string;
  filename: string;
  mimeType: string;
  sha256: string;
  sizeBytes: number;
  timeoutMs?: number;
}

export type C2paInspector = (ctx: C2paInspectContext) => Promise<C2paInspectResult>;

export interface C2paStatusResult {
  available: boolean;
  verifier: string | null;
  installedVersion: string | null;
  error: string | null;
  remediation: string | null;
}

export type C2paStatusProbe = (options?: { timeoutMs?: number }) => Promise<C2paStatusResult>;

export interface PreflightApiOptions {
  browserDistFolder?: string;
  moduleDir?: string;
  scriptContent?: string;
  metadata?: PreflightVersionMetadata;
  c2paInspector?: C2paInspector;
  c2paStatusProbe?: C2paStatusProbe;
  statusCacheTtlMs?: number;
  maxInspectBytes?: number;
}

export class PayloadTooLargeError extends Error {
  readonly status = 413;
  readonly maxBytes: number;

  constructor(maxBytes: number) {
    const maxMb = (maxBytes / (1024 * 1024)).toFixed(0);
    super(`Arquivo excede o limite máximo permitido de ${maxMb} MB para inspeção C2PA local.`);
    this.name = 'PayloadTooLargeError';
    this.maxBytes = maxBytes;
  }
}

export function normalizeMimeType(contentTypeHeader: string | undefined): string {
  if (!contentTypeHeader) return '';
  return contentTypeHeader.split(';')[0].trim().toLowerCase();
}

export function sanitizeAudioExtension(filenameHeader: string | undefined, mimeType: string): string | null {
  let decodedName = '';
  if (filenameHeader) {
    try {
      decodedName = decodeURIComponent(filenameHeader).trim();
    } catch {
      decodedName = filenameHeader.trim();
    }
  }

  const ext = decodedName ? extname(decodedName).toLowerCase() : '';
  if (ext) {
    return ALLOWED_AUDIO_EXTENSIONS.has(ext) ? ext : null;
  }

  if (mimeType && MIME_TO_EXTENSION[mimeType]) {
    return MIME_TO_EXTENSION[mimeType];
  }

  return null;
}

export function validateAudioUploadMetadata(
  contentTypeHeader: string | undefined,
  filenameHeader: string | undefined,
): { ok: true; mimeType: string; ext: string; filename: string } | { ok: false; status: number; error: string } {
  const mimeType = normalizeMimeType(contentTypeHeader);
  const hasAudioMime = ALLOWED_AUDIO_MIME_TYPES.has(mimeType);
  const isOctetStream = mimeType === 'application/octet-stream' || mimeType === '';

  if (!hasAudioMime && !isOctetStream) {
    return {
      ok: false,
      status: 415,
      error: `Tipo MIME não suportado para inspeção C2PA (${mimeType || 'ausente'}). Envie áudio WAV, FLAC, MP3, OGG, M4A ou AAC.`,
    };
  }

  const ext = sanitizeAudioExtension(filenameHeader, mimeType);
  if (!ext) {
    return {
      ok: false,
      status: 415,
      error: 'Extensão de arquivo de áudio inválida ou ausente. Formatos suportados: WAV, FLAC, MP3, OGG, M4A, AAC, OPUS, AIFF.',
    };
  }

  let safeFilename = `audio${ext}`;
  if (filenameHeader) {
    try {
      const decoded = decodeURIComponent(filenameHeader).trim();
      const base = decoded.split(/[\\/]/).pop() ?? '';
      if (base && base.length <= 180) {
        safeFilename = base;
      }
    } catch {
      // keep fallback safeFilename
    }
  }

  return {
    ok: true,
    mimeType: hasAudioMime ? mimeType : `audio/${ext.slice(1)}`,
    ext,
    filename: safeFilename,
  };
}

export interface StreamedTempFile {
  tempDir: string;
  filePath: string;
  sizeBytes: number;
  sha256: string;
  cleanup: () => Promise<void>;
}

/**
 * Streams an incoming HTTP request body into an isolated temporary file,
 * computing SHA-256 on the fly and enforcing a hard byte limit.
 */
export async function streamRequestToTempFile(
  req: Readable,
  ext: string,
  maxBytes: number,
): Promise<StreamedTempFile> {
  const tempDir = await mkdtemp(join(tmpdir(), 'arkhe-c2pa-'));
  const filePath = join(tempDir, `upload${ext}`);
  const cleanup = async (): Promise<void> => {
    await rm(tempDir, { recursive: true, force: true });
  };

  const hash = createHash('sha256');
  const writeStream = createWriteStream(filePath, { mode: 0o600 });
  let sizeBytes = 0;
  let settled = false;

  try {
    await new Promise<void>((resolveStream, rejectStream) => {
      const fail = (err: Error) => {
        if (settled) return;
        settled = true;
        req.off('data', onData);
        req.off('end', onEnd);
        req.off('error', onReqError);
        req.off('aborted', onAborted);
        writeStream.destroy();
        rejectStream(err);
      };

      const onData = (chunk: Buffer | string) => {
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        sizeBytes += buf.length;
        if (sizeBytes > maxBytes) {
          req.pause();
          fail(new PayloadTooLargeError(maxBytes));
          return;
        }
        hash.update(buf);
        if (!writeStream.write(buf)) {
          req.pause();
          writeStream.once('drain', () => {
            if (!settled) req.resume();
          });
        }
      };

      const onEnd = () => {
        if (settled) return;
        writeStream.end();
      };

      const onReqError = (err: Error) => fail(err);
      const onAborted = () => fail(new Error('Upload de áudio interrompido pelo cliente.'));

      writeStream.once('error', (err) => fail(err));
      writeStream.once('finish', () => {
        if (settled) return;
        settled = true;
        resolveStream();
      });

      req.on('data', onData);
      req.once('end', onEnd);
      req.once('error', onReqError);
      req.once('aborted', onAborted);
    });

    return {
      tempDir,
      filePath,
      sizeBytes,
      sha256: hash.digest('hex'),
      cleanup,
    };
  } catch (err) {
    await cleanup();
    throw err;
  }
}

const PYTHON_ENCYPHER_STATUS_PROBE = [
  'import json, sys',
  'try:',
  '    import encypher_c2pa',
  'except ImportError:',
  '    print(json.dumps({"available": False}))',
  '    sys.exit(0)',
  'try:',
  '    from importlib.metadata import version as pkg_version',
  '    installed_version = pkg_version("encypher-c2pa")',
  'except Exception:',
  '    installed_version = None',
  'print(json.dumps({"available": True, "verifier": "encypher-c2pa", "installedVersion": installed_version}))',
].join('\n');

const C2PA_UNAVAILABLE_ERROR =
  'Verificador C2PA local indisponível (encypher-c2pa ou c2patool não instalado).';
const C2PA_UNAVAILABLE_REMEDIATION =
  'Instale o verificador canônico com `pip install encypher-c2pa` (ou instale `c2patool` no PATH) e reinicie o servidor local. As verificações SHA-256 e MMR continuam operando localmente no navegador.';

/**
 * Probes local C2PA verifier availability without requiring an audio upload.
 * Uses a strict timeout so startup latency stays low.
 */
export const probeLocalC2paVerifier: C2paStatusProbe = async (
  options?: { timeoutMs?: number },
): Promise<C2paStatusResult> => {
  const timeout = options?.timeoutMs ?? DEFAULT_STATUS_PROBE_TIMEOUT_MS;

  // 1. Primary: Python encypher-c2pa
  try {
    const { stdout } = await execFileAsync('python3', ['-c', PYTHON_ENCYPHER_STATUS_PROBE], {
      timeout,
      maxBuffer: 256 * 1024,
    });
    const parsed = JSON.parse(stdout.trim()) as {
      available?: boolean;
      verifier?: string;
      installedVersion?: string | null;
    };
    if (parsed.available) {
      return {
        available: true,
        verifier: parsed.verifier || 'encypher-c2pa',
        installedVersion: parsed.installedVersion ?? null,
        error: null,
        remediation: null,
      };
    }
  } catch {
    // Fall through to c2patool probe
  }

  // 2. Fallback: c2patool CLI
  try {
    const { stdout } = await execFileAsync('c2patool', ['--version'], {
      timeout,
      maxBuffer: 256 * 1024,
    });
    const match = stdout.match(/(\d+\.\d+\.\d+)/);
    const toolVersion = match ? match[1] : stdout.trim() || null;
    return {
      available: true,
      verifier: 'c2patool',
      installedVersion: toolVersion,
      error: null,
      remediation: null,
    };
  } catch {
    // c2patool not installed or timed out
  }

  return {
    available: false,
    verifier: null,
    installedVersion: null,
    error: C2PA_UNAVAILABLE_ERROR,
    remediation: C2PA_UNAVAILABLE_REMEDIATION,
  };
};

const PYTHON_ENCYPHER_BRIDGE = [
  'import json, sys',
  'try:',
  '    from encypher_c2pa import verify as c2pa_verify',
  'except ImportError:',
  '    print(json.dumps({"available": False}))',
  '    sys.exit(0)',
  'try:',
  '    from importlib.metadata import version as pkg_version',
  '    installed_version = pkg_version("encypher-c2pa")',
  'except Exception:',
  '    installed_version = None',
  'rep = c2pa_verify(sys.argv[1])',
  'print(json.dumps({"available": True, "verifier": "encypher-c2pa", "installedVersion": installed_version, "report": rep}, default=str))',
].join('\n');

function normalizeCertificateStatus(trust: string | undefined): 'trusted' | 'untrusted_self_signed' | 'revoked' {
  if (trust === 'trusted') return 'trusted';
  if (trust === 'revoked') return 'revoked';
  return 'untrusted_self_signed';
}

function mapEncypherReport(
  raw: Record<string, unknown>,
  ctx: C2paInspectContext,
): { status: C2paVerifiedStatusPayload; manifestDetail: C2paManifestDetailPayload | null } {
  const trustObj = (raw['trust'] && typeof raw['trust'] === 'object' ? raw['trust'] : {}) as Record<string, unknown>;
  const trustStatus = typeof trustObj['status'] === 'string'
    ? trustObj['status']
    : (typeof raw['trust'] === 'string' ? raw['trust'] : 'unknown');

  const status: C2paVerifiedStatusPayload = {
    integrity: typeof raw['integrity'] === 'string' ? raw['integrity'] : 'missing',
    signature: typeof raw['signature'] === 'string' ? raw['signature'] : 'missing',
    hard_binding: typeof raw['hard_binding'] === 'string' ? raw['hard_binding'] : 'missing',
    trust: trustStatus,
  };

  const certObj = (raw['certificate'] && typeof raw['certificate'] === 'object'
    ? raw['certificate']
    : trustObj['certificate'] && typeof trustObj['certificate'] === 'object'
      ? trustObj['certificate']
      : {}) as Record<string, unknown>;

  const assertionsRaw = Array.isArray(raw['assertions']) ? raw['assertions'] : [];
  const assertions: C2paAssertionPayload[] = assertionsRaw
    .filter((item): item is Record<string, unknown> => !!item && typeof item === 'object')
    .map((item) => ({
      label: typeof item['label'] === 'string' ? item['label'] : 'c2pa.assertion',
      data: (item['data'] && typeof item['data'] === 'object' ? item['data'] : item) as Record<string, unknown>,
    }));

  const manifestDetail: C2paManifestDetailPayload = {
    claimGenerator:
      typeof raw['claim_generator'] === 'string'
        ? raw['claim_generator']
        : typeof raw['claimGenerator'] === 'string'
          ? raw['claimGenerator']
          : 'encypher-c2pa',
    title: typeof raw['title'] === 'string' ? raw['title'] : ctx.filename,
    format: typeof raw['format'] === 'string' ? raw['format'] : ctx.mimeType,
    hardBindingSha256:
      typeof raw['hard_binding_sha256'] === 'string'
        ? raw['hard_binding_sha256']
        : ctx.sha256,
    certificate: {
      subject: typeof certObj['subject'] === 'string' ? certObj['subject'] : '—',
      issuer:
        typeof certObj['issuer'] === 'string'
          ? certObj['issuer']
          : typeof trustObj['issuer'] === 'string'
            ? trustObj['issuer']
            : '—',
      serialNumber: typeof certObj['serial_number'] === 'string'
        ? certObj['serial_number']
        : typeof certObj['serialNumber'] === 'string'
          ? certObj['serialNumber']
          : '—',
      validFrom: typeof certObj['valid_from'] === 'string' ? certObj['valid_from'] : '—',
      validTo: typeof certObj['valid_to'] === 'string' ? certObj['valid_to'] : '—',
      fingerprintSha256: typeof certObj['fingerprint_sha256'] === 'string' ? certObj['fingerprint_sha256'] : '—',
      status: normalizeCertificateStatus(trustStatus),
    },
    assertions,
  };

  return { status, manifestDetail };
}

function mapC2paToolOutput(
  parsed: Record<string, unknown>,
  ctx: C2paInspectContext,
): { status: C2paVerifiedStatusPayload; manifestDetail: C2paManifestDetailPayload | null } {
  const activeId = typeof parsed['active_manifest'] === 'string' ? parsed['active_manifest'] : null;
  const manifests = (parsed['manifests'] && typeof parsed['manifests'] === 'object'
    ? parsed['manifests']
    : {}) as Record<string, Record<string, unknown>>;
  const active = activeId ? manifests[activeId] : undefined;
  const validationStatus = Array.isArray(parsed['validation_status'])
    ? (parsed['validation_status'] as { code?: string }[])
    : [];

  const codes = new Set(validationStatus.map((v) => String(v?.code ?? '')));
  const hasManifest = !!active;
  const hashMismatch = [...codes].some((c) => c.includes('hash.mismatch') || c.includes('dataHash.mismatch'));
  const sigInvalid = [...codes].some((c) => c.includes('claimSignature.mismatch') || c.includes('signature.invalid'));
  const untrusted = [...codes].some((c) => c.includes('signingCredential.untrusted') || c.includes('untrusted'));
  const revoked = [...codes].some((c) => c.includes('revoked'));

  const trust = !hasManifest
    ? 'missing'
    : revoked
      ? 'revoked'
      : untrusted
        ? 'untrusted_self_signed'
        : 'trusted';

  const status: C2paVerifiedStatusPayload = {
    integrity: !hasManifest ? 'missing' : (hashMismatch || sigInvalid ? 'invalid' : 'valid'),
    signature: !hasManifest ? 'missing' : (sigInvalid ? 'invalid' : 'valid'),
    hard_binding: !hasManifest ? 'missing' : (hashMismatch ? 'mismatch' : 'match'),
    trust,
  };

  if (!active) {
    return { status, manifestDetail: null };
  }

  const sigInfo = (active['signature_info'] && typeof active['signature_info'] === 'object'
    ? active['signature_info']
    : {}) as Record<string, unknown>;
  const assertionsRaw = Array.isArray(active['assertions']) ? active['assertions'] : [];
  const assertions: C2paAssertionPayload[] = assertionsRaw
    .filter((item): item is Record<string, unknown> => !!item && typeof item === 'object')
    .map((item) => ({
      label: typeof item['label'] === 'string' ? item['label'] : 'c2pa.assertion',
      data: (item['data'] && typeof item['data'] === 'object' ? item['data'] : {}) as Record<string, unknown>,
    }));

  return {
    status,
    manifestDetail: {
      claimGenerator: typeof active['claim_generator'] === 'string' ? active['claim_generator'] : 'c2patool',
      title: typeof active['title'] === 'string' ? active['title'] : ctx.filename,
      format: typeof active['format'] === 'string' ? active['format'] : ctx.mimeType,
      hardBindingSha256: ctx.sha256,
      certificate: {
        subject: typeof sigInfo['common_name'] === 'string' ? sigInfo['common_name'] : '—',
        issuer: typeof sigInfo['issuer'] === 'string' ? sigInfo['issuer'] : '—',
        serialNumber: typeof sigInfo['cert_serial_number'] === 'string' ? sigInfo['cert_serial_number'] : '—',
        validFrom: typeof sigInfo['time'] === 'string' ? sigInfo['time'] : '—',
        validTo: '—',
        fingerprintSha256: '—',
        status: normalizeCertificateStatus(trust),
      },
      assertions,
    },
  };
}

/**
 * Default local C2PA inspector:
 * 1. Tries Python `encypher_c2pa.verify(file_path)` (canonical parity with arkhe_preflight.py)
 * 2. Falls back to `c2patool` binary if available on PATH
 * 3. Returns structured unavailable (503) payload with remediation steps otherwise
 */
export const inspectAudioWithLocalVerifier: C2paInspector = async (
  ctx: C2paInspectContext,
): Promise<C2paInspectResult> => {
  const timeout = ctx.timeoutMs ?? DEFAULT_INSPECT_TIMEOUT_MS;

  // 1. Primary: Python encypher-c2pa
  try {
    const { stdout } = await execFileAsync('python3', ['-c', PYTHON_ENCYPHER_BRIDGE, ctx.filePath], {
      timeout,
      maxBuffer: 4 * 1024 * 1024,
    });
    const parsed = JSON.parse(stdout.trim()) as {
      available?: boolean;
      verifier?: string;
      installedVersion?: string | null;
      report?: Record<string, unknown>;
    };
    if (parsed.available && parsed.report) {
      const { status, manifestDetail } = mapEncypherReport(parsed.report, ctx);
      return {
        available: true,
        verifier: parsed.verifier || 'encypher-c2pa',
        installedVersion: parsed.installedVersion ?? null,
        status,
        manifestDetail,
      };
    }
  } catch {
    // Fall through to c2patool fallback
  }

  // 2. Fallback: c2patool CLI
  try {
    const { stdout } = await execFileAsync('c2patool', [ctx.filePath], {
      timeout,
      maxBuffer: 4 * 1024 * 1024,
    });
    let toolVersion: string | null = null;
    try {
      const ver = await execFileAsync('c2patool', ['--version'], { timeout: 5_000 });
      const match = ver.stdout.match(/(\d+\.\d+\.\d+)/);
      toolVersion = match ? match[1] : ver.stdout.trim() || null;
    } catch {
      toolVersion = null;
    }
    const parsed = JSON.parse(stdout.trim()) as Record<string, unknown>;
    const { status, manifestDetail } = mapC2paToolOutput(parsed, ctx);
    return {
      available: true,
      verifier: 'c2patool',
      installedVersion: toolVersion,
      status,
      manifestDetail,
    };
  } catch {
    // c2patool not installed or unable to run
  }

  // 3. Neither local verifier is available
  return {
    available: false,
    code: 'C2PA_VERIFIER_UNAVAILABLE',
    error: 'Verificador C2PA local indisponível (encypher-c2pa ou c2patool não instalado).',
    remediation:
      'Instale o verificador canônico com `pip install encypher-c2pa` (ou instale `c2patool` no PATH) e reinicie o servidor local. As verificações SHA-256 e MMR continuam operando localmente no navegador.',
    verifier: null,
    installedVersion: null,
  };
};

export function resolvePreflightAssets(options: PreflightApiOptions = {}): ResolvedPreflightAssets {
  const moduleDir = options.moduleDir ?? import.meta.dirname;
  const candidateDirs: string[] = [];

  if (options.browserDistFolder) {
    candidateDirs.push(join(options.browserDistFolder, 'verification', 'preflight'));
  }
  candidateDirs.push(
    resolve(moduleDir, '..', '..', '..', 'verification', 'preflight'),
    resolve(moduleDir, '..', '..', 'verification', 'preflight'),
    resolve(process.cwd(), 'verification', 'preflight'),
    resolve(process.cwd(), '..', '..', 'verification', 'preflight'),
  );

  for (const dir of candidateDirs) {
    const scriptPath = join(dir, 'arkhe_preflight.py');
    const manifestPath = join(dir, 'version.json');
    if (existsSync(scriptPath) && existsSync(manifestPath)) {
      const parsed = JSON.parse(readFileSync(manifestPath, 'utf-8')) as Partial<PreflightVersionMetadata>;
      if (
        typeof parsed.version !== 'string' ||
        !parsed.version.trim() ||
        typeof parsed.releaseDate !== 'string' ||
        !parsed.releaseDate.trim() ||
        typeof parsed.downloadFilename !== 'string' ||
        !parsed.downloadFilename.trim()
      ) {
        throw new Error(`Manifesto inválido em ${manifestPath}`);
      }
      return {
        scriptPath,
        manifestPath,
        metadata: {
          version: parsed.version.trim(),
          releaseDate: parsed.releaseDate.trim(),
          downloadFilename: parsed.downloadFilename.trim(),
        },
      };
    }
  }

  throw new Error('Não foi possível localizar verification/preflight/arkhe_preflight.py e version.json.');
}

export function preflightApi(options: PreflightApiOptions = {}): express.Router {
  const router = express.Router();

  router.get('/health', (_req, res) => {
    const metadata = options.metadata ?? resolvePreflightAssets(options).metadata;
    res.json({
      status: 'ok',
      app: `Arkhe Preflight v${metadata.version} Provenance Engine`,
      version: metadata.version,
      releaseDate: metadata.releaseDate,
    });
  });

  router.get('/script/download', (_req, res) => {
    if (options.scriptContent !== undefined && options.metadata) {
      res.setHeader('Content-Type', 'text/x-python; charset=utf-8');
      res.setHeader('Content-Disposition', `attachment; filename="${options.metadata.downloadFilename}"`);
      res.send(options.scriptContent);
      return;
    }
    const { scriptPath, metadata } = resolvePreflightAssets(options);
    res.download(scriptPath, metadata.downloadFilename);
  });

  const inspector = options.c2paInspector ?? inspectAudioWithLocalVerifier;
  const statusProbe = options.c2paStatusProbe ?? probeLocalC2paVerifier;
  const statusCacheTtlMs =
    typeof options.statusCacheTtlMs === 'number' && options.statusCacheTtlMs >= 0
      ? options.statusCacheTtlMs
      : DEFAULT_STATUS_CACHE_TTL_MS;

  let cachedStatus: { value: C2paStatusResult; expiresAt: number } | null = null;
  let inFlightStatusProbe: Promise<C2paStatusResult> | null = null;

  router.get('/c2pa/status', async (req, res) => {
    const refreshParam = req.query['refresh'];
    const forceRefresh = refreshParam === '1' || refreshParam === 'true';
    const now = Date.now();

    if (!forceRefresh && cachedStatus && now < cachedStatus.expiresAt) {
      res.status(200).json(cachedStatus.value);
      return;
    }

    try {
      if (!inFlightStatusProbe || forceRefresh) {
        inFlightStatusProbe = statusProbe({ timeoutMs: DEFAULT_STATUS_PROBE_TIMEOUT_MS })
          .then((result) => {
            if (statusCacheTtlMs > 0) {
              cachedStatus = {
                value: result,
                expiresAt: Date.now() + statusCacheTtlMs,
              };
            }
            return result;
          })
          .finally(() => {
            inFlightStatusProbe = null;
          });
      }

      const statusResult = await inFlightStatusProbe;
      res.status(200).json(statusResult);
    } catch {
      res.status(200).json({
        available: false,
        verifier: null,
        installedVersion: null,
        error: C2PA_UNAVAILABLE_ERROR,
        remediation: C2PA_UNAVAILABLE_REMEDIATION,
      } satisfies C2paStatusResult);
    }
  });
  const envMaxBytes = Number(process.env['ARKHE_C2PA_MAX_BYTES']);
  const maxInspectBytes =
    typeof options.maxInspectBytes === 'number' && options.maxInspectBytes > 0
      ? options.maxInspectBytes
      : Number.isFinite(envMaxBytes) && envMaxBytes > 0
        ? envMaxBytes
        : DEFAULT_MAX_INSPECT_BYTES;

  router.post('/c2pa/inspect', async (req, res) => {
    const filenameHeader = typeof req.headers['x-arkhe-filename'] === 'string'
      ? req.headers['x-arkhe-filename']
      : undefined;
    const validation = validateAudioUploadMetadata(req.headers['content-type'], filenameHeader);
    if (!validation.ok) {
      res.status(validation.status).json({ error: validation.error });
      return;
    }

    const declaredLength = Number(req.headers['content-length']);
    if (Number.isFinite(declaredLength) && declaredLength > maxInspectBytes) {
      const err = new PayloadTooLargeError(maxInspectBytes);
      res.status(413).json({
        error: err.message,
        maxBytes: maxInspectBytes,
      });
      return;
    }

    let streamed: StreamedTempFile | null = null;
    const cleanupStreamed = async () => {
      if (!streamed) return;
      const target = streamed;
      streamed = null;
      await target.cleanup();
    };

    try {
      streamed = await streamRequestToTempFile(req, validation.ext, maxInspectBytes);
      if (streamed.sizeBytes === 0) {
        await cleanupStreamed();
        res.status(400).json({
          error: 'Corpo da requisição vazio. Envie os bytes do arquivo de áudio para inspeção C2PA.',
        });
        return;
      }

      const result = await inspector({
        filePath: streamed.filePath,
        filename: validation.filename,
        mimeType: validation.mimeType,
        sha256: streamed.sha256,
        sizeBytes: streamed.sizeBytes,
      });

      await cleanupStreamed();

      if (!result.available) {
        res.status(503).json(result);
        return;
      }

      res.status(200).json(result);
    } catch (error: unknown) {
      await cleanupStreamed();
      if (error instanceof PayloadTooLargeError) {
        res.status(413).json({
          error: error.message,
          maxBytes: error.maxBytes,
        });
        return;
      }
      const message = error instanceof Error ? error.message : 'Falha inesperada na inspeção C2PA local.';
      res.status(500).json({
        error: `Falha ao inspecionar manifesto C2PA: ${message}`,
      });
    } finally {
      await cleanupStreamed();
    }
  });

  return router;
}
