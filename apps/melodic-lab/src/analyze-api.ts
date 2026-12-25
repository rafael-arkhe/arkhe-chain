import express from 'express';
import { spawn, type ChildProcess } from 'node:child_process';
import { randomBytes, timingSafeEqual } from 'node:crypto';
import { existsSync } from 'node:fs';
import { chmod, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, extname, join } from 'node:path';

export type ServerStageId = 'sha256' | 'acrcloud' | 'demucs' | 'basic_pitch' | 'smith_waterman';
export type ServerStageStatus = 'pending' | 'running' | 'completed' | 'skipped' | 'error';

export interface ServerStageState {
  id: ServerStageId;
  order: string;
  label: string;
  status: ServerStageStatus;
  progress: number;
  detail: string;
  score?: number;
}

export interface ServerJobError {
  code: string;
  message: string;
}

export interface ServerAnalysisJobResponse {
  jobId: string;
  status: 'queued' | 'running' | 'completed' | 'failed' | 'cancelled';
  createdAt: string;
  updatedAt: string;
  inputMode: 'audio' | 'midi' | 'mixed';
  fileA: { name: string; size: number; format: string };
  fileB: { name: string; size: number; format: string };
  stages: ServerStageState[];
  credentials: {
    acoustid: { configured: boolean; status: string };
    acrcloud: { configured: boolean; status: string };
  };
  result?: {
    report: Record<string, unknown>;
    notesA: { pitch: number; pitchName: string; onset: number; duration: number }[];
    notesB: { pitch: number; pitchName: string; onset: number; duration: number }[];
  };
  error?: ServerJobError;
}

export const CSRF_HEADER_NAME = 'X-Arkhe-CSRF';
export const CSRF_COOKIE_NAME = 'arkhe_csrf';
export const CSRF_META_NAME = 'arkhe-csrf-token';
export const CSRF_TOKEN_PATTERN = /^[a-f0-9]{64}$/;
export const JOB_ID_BYTES = 16;
export const JOB_ID_PATTERN = /^[a-f0-9]{32}$/;

export interface CsrfGuard {
  ensureSessionToken(req: express.Request, res: express.Response): string;
  issueToken(): string;
  verifyRequest(req: express.Request): boolean;
}

const CSRF_TOKEN_TTL_MS = 24 * 60 * 60 * 1000;
const MAX_CSRF_SESSIONS = 1024;

function extractCookieValue(cookieHeader: string | undefined, name: string): string | null {
  if (!cookieHeader) return null;
  for (const part of cookieHeader.split(';')) {
    const eqIdx = part.indexOf('=');
    if (eqIdx === -1) continue;
    const key = part.slice(0, eqIdx).trim();
    if (key === name) {
      return part.slice(eqIdx + 1).trim();
    }
  }
  return null;
}

function constantTimeEqualHex(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  return timingSafeEqual(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));
}

export function createCsrfGuard(): CsrfGuard {
  const activeTokens = new Map<string, number>();

  function pruneTokens(now: number): void {
    for (const [token, issuedAt] of activeTokens.entries()) {
      if (now - issuedAt > CSRF_TOKEN_TTL_MS) {
        activeTokens.delete(token);
      }
    }
    while (activeTokens.size > MAX_CSRF_SESSIONS) {
      const oldest = activeTokens.keys().next().value;
      if (oldest === undefined) break;
      activeTokens.delete(oldest);
    }
  }

  function isTokenActive(token: string | null | undefined): token is string {
    if (!token || !CSRF_TOKEN_PATTERN.test(token)) return false;
    const issuedAt = activeTokens.get(token);
    if (issuedAt === undefined) return false;
    if (Date.now() - issuedAt > CSRF_TOKEN_TTL_MS) {
      activeTokens.delete(token);
      return false;
    }
    return true;
  }

  function issueToken(): string {
    const now = Date.now();
    const token = randomBytes(32).toString('hex');
    activeTokens.set(token, now);
    pruneTokens(now);
    return token;
  }

  function ensureSessionToken(req: express.Request, res: express.Response): string {
    const existing = extractCookieValue(req.headers.cookie, CSRF_COOKIE_NAME);
    if (isTokenActive(existing)) {
      return existing;
    }
    const token = issueToken();
    res.append('Set-Cookie', `${CSRF_COOKIE_NAME}=${token}; Path=/; HttpOnly; SameSite=Strict`);
    return token;
  }

  function verifyRequest(req: express.Request): boolean {
    const headerToken = req.get(CSRF_HEADER_NAME)?.trim();
    const cookieToken = extractCookieValue(req.headers.cookie, CSRF_COOKIE_NAME);
    if (!headerToken || !cookieToken) return false;
    if (!CSRF_TOKEN_PATTERN.test(headerToken) || !CSRF_TOKEN_PATTERN.test(cookieToken)) {
      return false;
    }
    if (!constantTimeEqualHex(headerToken, cookieToken)) return false;
    return isTokenActive(headerToken);
  }

  return {
    ensureSessionToken,
    issueToken,
    verifyRequest,
  };
}

export function enforceSameOriginAndCsrf(
  req: express.Request,
  res: express.Response,
  csrfGuard: CsrfGuard,
  options?: SameOriginCheckOptions,
): boolean {
  if (!checkSameOrigin(req, res, options)) {
    return false;
  }
  if (!csrfGuard.verifyRequest(req)) {
    res
      .status(403)
      .json({ error: 'Token anti-CSRF ausente ou inválido.', code: 'CSRF_TOKEN_INVALID' });
    return false;
  }
  return true;
}

export interface AnalyzeApiOptions {
  scriptPath?: string;
  pythonBin?: string;
  maxFileBytes?: number;
  demucsTimeoutMs?: number;
  basicPitchTimeoutMs?: number;
  midiTimeoutMs?: number;
  env?: NodeJS.ProcessEnv;
  csrfGuard?: CsrfGuard;
  allowSecFetchSiteFallback?: boolean;
}

export interface SameOriginCheckOptions {
  allowSecFetchSiteFallback?: boolean;
}

interface ParsedMultipartFile {
  fieldName: string;
  filename: string;
  contentType: string;
  data: Buffer;
}

interface ParsedMultipartResult {
  fields: Record<string, string>;
  files: Record<string, ParsedMultipartFile>;
}

const ALLOWED_EXTENSIONS = new Set(['.wav', '.mp3', '.flac', '.ogg', '.mid', '.midi']);
const MIDI_EXTENSIONS = new Set(['.mid', '.midi']);
const DEFAULT_MAX_FILE_BYTES = 50 * 1024 * 1024; // 50 MB per file
const DEFAULT_DEMUCS_TIMEOUT_MS = 600_000;
const DEFAULT_BASIC_PITCH_TIMEOUT_MS = 300_000;
const DEFAULT_MIDI_TIMEOUT_MS = 60_000;
const MAX_STORED_JOBS = 20;

const SECRET_ENV_KEYS = [
  'ACRCLOUD_TOKEN',
  'ACRCLOUD_ACCESS_KEY',
  'ACRCLOUD_ACCESS_SECRET',
  'ACOUSTID_API_KEY',
] as const;

function createInitialStages(): ServerStageState[] {
  return [
    { id: 'sha256', order: '01', label: 'SHA-256', status: 'pending', progress: 0, detail: 'Aguardando' },
    { id: 'acrcloud', order: '02', label: 'ACRCloud', status: 'pending', progress: 0, detail: 'Aguardando' },
    { id: 'demucs', order: '03', label: 'Demucs Vocais', status: 'pending', progress: 0, detail: 'Aguardando' },
    { id: 'basic_pitch', order: '04', label: 'Basic-Pitch MIDI', status: 'pending', progress: 0, detail: 'Aguardando' },
    { id: 'smith_waterman', order: '05', label: 'Smith-Waterman', status: 'pending', progress: 0, detail: 'Aguardando' },
  ];
}

export function getCredentialStatus(env: NodeJS.ProcessEnv = process.env) {
  const acoustidConfigured = Boolean(env['ACOUSTID_API_KEY']);
  const acrcloudConfigured = Boolean(
    env['ACRCLOUD_TOKEN'] || (env['ACRCLOUD_ACCESS_KEY'] && env['ACRCLOUD_ACCESS_SECRET']),
  );
  return {
    acoustid: {
      configured: acoustidConfigured,
      status: acoustidConfigured ? 'configured' : 'not_configured',
    },
    acrcloud: {
      configured: acrcloudConfigured,
      status: acrcloudConfigured ? 'configured' : 'not_configured',
    },
  };
}

export function validateAudioOrMidiMagicBytes(ext: string, data: Buffer): boolean {
  if (!data || data.length < 4) return false;
  switch (ext) {
    case '.wav':
      return (
        data.length >= 12 &&
        data.subarray(0, 4).toString('ascii') === 'RIFF' &&
        data.subarray(8, 12).toString('ascii') === 'WAVE'
      );
    case '.mp3':
      return (
        data.subarray(0, 3).toString('ascii') === 'ID3' ||
        (data[0] === 0xff && (data[1] & 0xe0) === 0xe0)
      );
    case '.flac':
      return data.subarray(0, 4).toString('ascii') === 'fLaC';
    case '.ogg':
      return data.subarray(0, 4).toString('ascii') === 'OggS';
    case '.mid':
    case '.midi':
      return data.subarray(0, 4).toString('ascii') === 'MThd';
    default:
      return false;
  }
}

function sanitizeTextField(raw: string | undefined, fallback: string, maxLen = 200): string {
  if (!raw) return fallback;
  const cleaned = Array.from(raw)
    .filter((ch) => {
      const code = ch.charCodeAt(0);
      return code >= 0x20 && code !== 0x7f;
    })
    .join('')
    .trim()
    .slice(0, maxLen);
  return cleaned || fallback;
}

function sanitizeDisplayFilename(raw: string | undefined, fallback: string): string {
  const base = (raw || fallback).split(/[\\/]/).pop() || fallback;
  return sanitizeTextField(base, fallback, 140);
}

function scrubSecrets(text: string, env: NodeJS.ProcessEnv): string {
  let out = text;
  for (const key of SECRET_ENV_KEYS) {
    const val = env[key];
    if (val && val.length >= 4) {
      out = out.split(val).join('[REDACTED]');
    }
  }
  return out;
}

function extractBoundary(contentType: string | undefined): string | null {
  if (!contentType || !contentType.toLowerCase().includes('multipart/form-data')) {
    return null;
  }
  const match = contentType.match(/boundary=(?:"([^"]+)"|([^;\s]+))/i);
  return match ? (match[1] || match[2] || '').trim() : null;
}

class UploadValidationError extends Error {
  readonly status: number;
  readonly code: string;
  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

async function readMultipartRequest(
  req: express.Request,
  maxFileBytes: number,
): Promise<ParsedMultipartResult> {
  const boundary = extractBoundary(req.headers['content-type']);
  if (!boundary) {
    throw new UploadValidationError(
      400,
      'INVALID_CONTENT_TYPE',
      'A requisição deve usar multipart/form-data com boundary válido.',
    );
  }

  const maxTotalBytes = maxFileBytes * 2 + 1024 * 1024;
  const chunks: Buffer[] = [];
  let totalBytes = 0;

  await new Promise<void>((resolve, reject) => {
    let finished = false;
    const fail = (err: Error) => {
      if (finished) return;
      finished = true;
      req.pause();
      reject(err);
    };

    req.on('data', (chunk: Buffer | string) => {
      if (finished) return;
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      totalBytes += buf.length;
      if (totalBytes > maxTotalBytes) {
        fail(
          new UploadValidationError(
            413,
            'FILE_TOO_LARGE',
            `Upload excede o limite máximo permitido de ${Math.round(maxFileBytes / (1024 * 1024))} MB por arquivo.`,
          ),
        );
        return;
      }
      chunks.push(buf);
    });

    req.on('end', () => {
      if (finished) return;
      finished = true;
      resolve();
    });

    req.on('error', (err) => fail(err));
  });

  const body = Buffer.concat(chunks, totalBytes);
  const delimiter = Buffer.from(`--${boundary}`);
  const headerSep = Buffer.from('\r\n\r\n');
  const fields: Record<string, string> = {};
  const files: Record<string, ParsedMultipartFile> = {};

  let cursor = body.indexOf(delimiter);
  if (cursor === -1) {
    throw new UploadValidationError(400, 'MALFORMED_MULTIPART', 'Corpo multipart inválido.');
  }

  while (cursor !== -1) {
    const partStart = cursor + delimiter.length;
    if (partStart + 2 <= body.length && body.subarray(partStart, partStart + 2).toString('ascii') === '--') {
      break;
    }
    const afterBoundary =
      body[partStart] === 0x0d && body[partStart + 1] === 0x0a ? partStart + 2 : partStart;
    const nextCursor = body.indexOf(delimiter, afterBoundary);
    if (nextCursor === -1) break;

    let partEnd = nextCursor;
    if (partEnd >= 2 && body[partEnd - 2] === 0x0d && body[partEnd - 1] === 0x0a) {
      partEnd -= 2;
    }

    const headerEnd = body.indexOf(headerSep, afterBoundary);
    if (headerEnd !== -1 && headerEnd < partEnd) {
      const headerText = body.subarray(afterBoundary, headerEnd).toString('utf8');
      const dataBuf = body.subarray(headerEnd + 4, partEnd);
      const dispMatch = headerText.match(/content-disposition:[^\r\n]*\bname="([^"]+)"/i);
      if (dispMatch) {
        const fieldName = dispMatch[1];
        const fileMatch = headerText.match(/content-disposition:[^\r\n]*\bfilename="([^"]*)"/i);
        if (fileMatch) {
          if (dataBuf.length > maxFileBytes) {
            throw new UploadValidationError(
              413,
              'FILE_TOO_LARGE',
              `O arquivo "${sanitizeDisplayFilename(fileMatch[1], fieldName)}" excede o limite de ${Math.round(maxFileBytes / (1024 * 1024))} MB.`,
            );
          }
          const ctMatch = headerText.match(/content-type:\s*([^\r\n]+)/i);
          files[fieldName] = {
            fieldName,
            filename: sanitizeDisplayFilename(fileMatch[1], fieldName),
            contentType: ctMatch ? ctMatch[1].trim() : 'application/octet-stream',
            data: Buffer.from(dataBuf),
          };
        } else {
          fields[fieldName] = dataBuf.toString('utf8');
        }
      }
    }

    cursor = nextCursor;
  }

  return { fields, files };
}

interface InternalJobState {
  publicState: ServerAnalysisJobResponse;
  child: ChildProcess | null;
  jobDir: string | null;
  cancelled: boolean;
}

function resolveDefaultScriptPath(): string {
  const candidates = [
    join(process.cwd(), 'arkhe_melodic_pipeline.py'),
    join(import.meta.dirname, '..', 'arkhe_melodic_pipeline.py'),
    join(import.meta.dirname, '..', '..', '..', 'arkhe_melodic_pipeline.py'),
  ];
  return candidates.find((p) => existsSync(p)) ?? candidates[0];
}

export function checkSameOrigin(
  req: express.Request,
  res: express.Response,
  options?: SameOriginCheckOptions,
): boolean {
  const host = req.get('host');
  if (!host) {
    res.status(403).json({ error: 'Origem ausente ou não permitida.', code: 'FORBIDDEN_ORIGIN' });
    return false;
  }

  const expectedOrigin = `${req.protocol}://${host}`;
  const origin = req.headers.origin;
  if (typeof origin === 'string' && origin.length > 0) {
    if (origin !== expectedOrigin) {
      res.status(403).json({ error: 'Origem não permitida.', code: 'FORBIDDEN_ORIGIN' });
      return false;
    }
    return true;
  }

  if (options?.allowSecFetchSiteFallback === true && req.headers['sec-fetch-site'] === 'same-origin') {
    return true;
  }

  res.status(403).json({ error: 'Origem ausente ou não permitida.', code: 'FORBIDDEN_ORIGIN' });
  return false;
}

export function analyzeApi(options: AnalyzeApiOptions = {}): express.Router {
  const router = express.Router();
  const scriptPath = options.scriptPath || resolveDefaultScriptPath();
  const pythonBin = options.pythonBin || process.env['ARKHE_PYTHON_BIN'] || 'python3';
  const maxFileBytes =
    options.maxFileBytes ??
    (Number(process.env['ARKHE_MAX_UPLOAD_BYTES']) || DEFAULT_MAX_FILE_BYTES);
  const demucsTimeoutMs = options.demucsTimeoutMs ?? DEFAULT_DEMUCS_TIMEOUT_MS;
  const basicPitchTimeoutMs = options.basicPitchTimeoutMs ?? DEFAULT_BASIC_PITCH_TIMEOUT_MS;
  const midiTimeoutMs = options.midiTimeoutMs ?? DEFAULT_MIDI_TIMEOUT_MS;
  const csrfGuard = options.csrfGuard ?? createCsrfGuard();

  const jobs = new Map<string, InternalJobState>();
  let activeJobId: string | null = null;

  router.use((_req, res, next) => {
    res.setHeader('Cache-Control', 'no-store');
    next();
  });

  const allowSecFetchSiteFallback = options.allowSecFetchSiteFallback === true;

  function enforceSameOrigin(req: express.Request, res: express.Response): boolean {
    return enforceSameOriginAndCsrf(req, res, csrfGuard, { allowSecFetchSiteFallback });
  }

  function pruneOldJobs(): void {
    if (jobs.size <= MAX_STORED_JOBS) return;
    for (const [id, state] of jobs.entries()) {
      if (id === activeJobId) continue;
      if (state.publicState.status === 'running' || state.publicState.status === 'queued') continue;
      jobs.delete(id);
      if (jobs.size <= MAX_STORED_JOBS) break;
    }
  }

  function updateStage(
    job: InternalJobState,
    stageId: ServerStageId,
    patch: Partial<ServerStageState>,
  ): void {
    const target = job.publicState.stages.find((s) => s.id === stageId);
    if (!target) return;
    Object.assign(target, patch);
    job.publicState.updatedAt = new Date().toISOString();
  }

  router.post('/upload', async (req, res) => {
    if (!enforceSameOrigin(req, res)) return;

    if (activeJobId !== null) {
      res.status(429).json({
        error:
          'Já existe uma análise em execução nesta instância. Aguarde a conclusão ou cancele o job atual.',
        code: 'JOB_BUSY',
        activeJobId,
      });
      return;
    }

    let jobDir: string | null = null;
    try {
      const parsed = await readMultipartRequest(req, maxFileBytes);
      const fileA = parsed.files['fileA'];
      const fileB = parsed.files['fileB'];

      if (!fileA || !fileB || fileA.data.length === 0 || fileB.data.length === 0) {
        res.status(400).json({
          error: 'Envie dois arquivos válidos (Alvo A e Alvo B) para executar a análise.',
          code: 'MISSING_FILES',
        });
        return;
      }

      const extA = extname(fileA.filename).toLowerCase();
      const extB = extname(fileB.filename).toLowerCase();

      if (!ALLOWED_EXTENSIONS.has(extA) || !ALLOWED_EXTENSIONS.has(extB)) {
        res.status(415).json({
          error: 'Formato não suportado. Envie arquivos .wav, .mp3, .flac, .ogg, .mid ou .midi.',
          code: 'UNSUPPORTED_EXTENSION',
        });
        return;
      }

      if (
        !validateAudioOrMidiMagicBytes(extA, fileA.data) ||
        !validateAudioOrMidiMagicBytes(extB, fileB.data)
      ) {
        res.status(415).json({
          error:
            'Assinatura binária (magic bytes) inválida ou incompatível com a extensão do arquivo enviado.',
          code: 'INVALID_MAGIC_BYTES',
        });
        return;
      }

      const titleA = sanitizeTextField(parsed.fields['titleA'], fileA.filename.replace(/\.[^.]+$/, ''));
      const artistA = sanitizeTextField(parsed.fields['artistA'], '');
      const titleB = sanitizeTextField(parsed.fields['titleB'], fileB.filename.replace(/\.[^.]+$/, ''));
      const artistB = sanitizeTextField(parsed.fields['artistB'], '');
      const noSeparation = parsed.fields['noSeparation'] === 'true';

      const bothMidi = MIDI_EXTENSIONS.has(extA) && MIDI_EXTENSIONS.has(extB);
      const eitherMidi = MIDI_EXTENSIONS.has(extA) || MIDI_EXTENSIONS.has(extB);
      const inputMode: 'audio' | 'midi' | 'mixed' = bothMidi
        ? 'midi'
        : eitherMidi
          ? 'mixed'
          : 'audio';

      jobDir = await mkdtemp(join(tmpdir(), 'arkhe-upload-'));
      await chmod(jobDir, 0o700);

      const pathA = join(jobDir, `target_a${extA}`);
      const pathB = join(jobDir, `target_b${extB}`);
      const reportOut = join(jobDir, 'arkhe_report.json');
      const notesOut = join(jobDir, 'notes.json');
      const workDir = join(jobDir, 'work');
      const cacheDb = join(jobDir, 'cache.sqlite');

      await writeFile(pathA, fileA.data, { mode: 0o600 });
      await writeFile(pathB, fileB.data, { mode: 0o600 });

      const runtimeEnv: NodeJS.ProcessEnv = {
        ...process.env,
        ...(options.env || {}),
        ARKHE_CACHE_DB: cacheDb,
      };
      const credentials = getCredentialStatus(runtimeEnv);

      const jobId = randomBytes(JOB_ID_BYTES).toString('hex');
      const now = new Date().toISOString();
      const job: InternalJobState = {
        publicState: {
          jobId,
          status: 'running',
          createdAt: now,
          updatedAt: now,
          inputMode,
          fileA: { name: fileA.filename, size: fileA.data.length, format: extA.slice(1) },
          fileB: { name: fileB.filename, size: fileB.data.length, format: extB.slice(1) },
          stages: createInitialStages(),
          credentials,
        },
        child: null,
        jobDir,
        cancelled: false,
      };

      activeJobId = jobId;
      jobs.set(jobId, job);
      pruneOldJobs();

      const args: string[] = [
        scriptPath,
        '--audio-a',
        pathA,
        '--audio-b',
        pathB,
        '--title-a',
        titleA,
        '--artist-a',
        artistA,
        '--title-b',
        titleB,
        '--artist-b',
        artistB,
        '--out',
        reportOut,
        '--notes-out',
        notesOut,
        '--work-dir',
        workDir,
        '--progress-json',
      ];
      if (noSeparation) {
        args.push('--no-separation');
      }

      const timeoutMs = bothMidi ? midiTimeoutMs : demucsTimeoutMs + basicPitchTimeoutMs;

      void runWorker(job, {
        pythonBin,
        args,
        cwd: dirname(scriptPath),
        env: runtimeEnv,
        reportOut,
        notesOut,
        timeoutMs,
      });

      res.status(202).json(job.publicState);
    } catch (err) {
      if (jobDir) {
        await rm(jobDir, { recursive: true, force: true }).catch(() => undefined);
      }
      if (err instanceof UploadValidationError) {
        res.status(err.status).json({ error: err.message, code: err.code });
        return;
      }
      res.status(500).json({
        error: 'Não foi possível processar o upload de arquivos.',
        code: 'UPLOAD_ERROR',
      });
    }
  });

  async function runWorker(
    job: InternalJobState,
    cfg: {
      pythonBin: string;
      args: string[];
      cwd: string;
      env: NodeJS.ProcessEnv;
      reportOut: string;
      notesOut: string;
      timeoutMs: number;
    },
  ): Promise<void> {
    let stderrTail = '';
    let timedOut = false;
    let timer: ReturnType<typeof setTimeout> | null = null;

    try {
      const child = spawn(cfg.pythonBin, cfg.args, {
        shell: false,
        cwd: cfg.cwd,
        env: cfg.env,
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      job.child = child;

      timer = setTimeout(() => {
        timedOut = true;
        child.kill('SIGTERM');
        setTimeout(() => {
          if (!child.killed) child.kill('SIGKILL');
        }, 2000).unref();
      }, cfg.timeoutMs);

      let stderrBuffer = '';
      child.stderr.on('data', (chunk: Buffer) => {
        const text = chunk.toString('utf8');
        stderrBuffer += text;
        stderrTail = (stderrTail + text).slice(-4000);
        const lines = stderrBuffer.split(/\r?\n/);
        stderrBuffer = lines.pop() ?? '';
        for (const line of lines) {
          if (line.startsWith('ARKHE_PROGRESS:')) {
            try {
              const evt = JSON.parse(line.slice('ARKHE_PROGRESS:'.length)) as {
                stage?: ServerStageId;
                status?: ServerStageStatus;
                progress?: number;
                detail?: string;
                score?: number;
              };
              if (evt.stage) {
                updateStage(job, evt.stage, {
                  ...(evt.status ? { status: evt.status } : {}),
                  ...(typeof evt.progress === 'number' ? { progress: evt.progress } : {}),
                  ...(typeof evt.detail === 'string'
                    ? { detail: scrubSecrets(evt.detail, cfg.env) }
                    : {}),
                  ...(typeof evt.score === 'number' ? { score: evt.score } : {}),
                });
              }
            } catch {
              // Ignore malformed progress line
            }
          }
        }
      });

      const exitCode = await new Promise<number | null>((resolve, reject) => {
        child.on('error', reject);
        child.on('close', (code) => resolve(code));
      });

      if (timer) clearTimeout(timer);

      if (job.cancelled) {
        job.publicState.status = 'cancelled';
        job.publicState.updatedAt = new Date().toISOString();
        return;
      }

      if (timedOut) {
        job.publicState.status = 'failed';
        job.publicState.error = {
          code: 'PIPELINE_TIMEOUT',
          message: 'O processamento excedeu o tempo limite configurado no servidor.',
        };
        job.publicState.updatedAt = new Date().toISOString();
        return;
      }

      let parsedReport: Record<string, unknown> | null = null;
      try {
        const rawReport = await readFile(cfg.reportOut, 'utf8');
        parsedReport = JSON.parse(rawReport) as Record<string, unknown>;
      } catch {
        parsedReport = null;
      }

      if (exitCode !== 0 || !parsedReport) {
        const melodicReason = (
          parsedReport?.['similarity'] as { melodic?: { reason?: string } } | undefined
        )?.melodic?.reason;
        const message = melodicReason
          ? scrubSecrets(melodicReason, cfg.env)
          : exitCode === 3
            ? 'Transcrição MIDI indisponível no servidor: verifique se basic-pitch está instalado ou envie arquivos .mid/.midi.'
            : scrubSecrets(
                stderrTail.trim().split(/\r?\n/).slice(-1)[0] ||
                  'O pipeline Python falhou durante o processamento.',
                cfg.env,
              );
        job.publicState.status = 'failed';
        job.publicState.error = {
          code: exitCode === 3 ? 'MISSING_PYTHON_DEPS' : 'PIPELINE_FAILED',
          message,
        };
        job.publicState.updatedAt = new Date().toISOString();
        return;
      }

      let notesA: { pitch: number; pitchName: string; onset: number; duration: number }[] = [];
      let notesB: { pitch: number; pitchName: string; onset: number; duration: number }[] = [];
      try {
        const rawNotes = await readFile(cfg.notesOut, 'utf8');
        const parsedNotes = JSON.parse(rawNotes) as {
          notes_a?: typeof notesA;
          notes_b?: typeof notesB;
        };
        notesA = Array.isArray(parsedNotes.notes_a) ? parsedNotes.notes_a : [];
        notesB = Array.isArray(parsedNotes.notes_b) ? parsedNotes.notes_b : [];
      } catch {
        // Optional notes payload
      }

      // Ensure no credential keys ever leak in manifest.config
      const manifest = parsedReport['manifest'] as { config?: Record<string, unknown> } | undefined;
      if (manifest?.config) {
        delete manifest.config['acoustid_api_key'];
        delete manifest.config['acrcloud_access_key'];
        delete manifest.config['acrcloud_access_secret'];
        delete manifest.config['acrcloud_token'];
      }

      job.publicState.result = {
        report: parsedReport,
        notesA,
        notesB,
      };
      job.publicState.status = 'completed';
      job.publicState.updatedAt = new Date().toISOString();
    } catch (err) {
      if (timer) clearTimeout(timer);
      const errCode = (err as NodeJS.ErrnoException).code;
      job.publicState.status = 'failed';
      job.publicState.error = {
        code: errCode === 'ENOENT' ? 'PYTHON_NOT_FOUND' : 'WORKER_ERROR',
        message:
          errCode === 'ENOENT'
            ? 'Interpretador Python3 não encontrado no servidor.'
            : scrubSecrets(
                err instanceof Error ? err.message : 'Erro interno ao executar o worker Python.',
                cfg.env,
              ),
      };
      job.publicState.updatedAt = new Date().toISOString();
    } finally {
      job.child = null;
      if (activeJobId === job.publicState.jobId) {
        activeJobId = null;
      }
      if (job.jobDir) {
        const dirToDelete = job.jobDir;
        job.jobDir = null;
        await rm(dirToDelete, { recursive: true, force: true }).catch(() => undefined);
      }
    }
  }

  router.get('/jobs/:id', (req, res) => {
    const id = req.params.id;
    if (!JOB_ID_PATTERN.test(id)) {
      res.status(400).json({ error: 'Identificador de job inválido.', code: 'INVALID_JOB_ID' });
      return;
    }
    const job = jobs.get(id);
    if (!job) {
      res.status(404).json({ error: 'Job não encontrado.', code: 'JOB_NOT_FOUND' });
      return;
    }
    res.json(job.publicState);
  });

  router.delete('/jobs/:id', (req, res) => {
    if (!enforceSameOrigin(req, res)) return;
    const id = req.params.id;
    if (!JOB_ID_PATTERN.test(id)) {
      res.status(400).json({ error: 'Identificador de job inválido.', code: 'INVALID_JOB_ID' });
      return;
    }
    const job = jobs.get(id);
    if (!job) {
      res.status(404).json({ error: 'Job não encontrado.', code: 'JOB_NOT_FOUND' });
      return;
    }
    if (job.child && job.publicState.status === 'running') {
      job.cancelled = true;
      job.child.kill('SIGTERM');
    }
    res.json({ jobId: id, status: 'cancelled' });
  });

  return router;
}
