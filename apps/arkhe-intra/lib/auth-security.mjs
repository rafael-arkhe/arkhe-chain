import { createHmac, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';
import { appendEvent, db } from './store.mjs';
import { demand, Fault } from './documents.mjs';
export {
  SECURITY_ALERT_SEVERITIES,
  filterSecurityAlerts,
  summarizeSecurityAlertsBySeverity,
  formatSecurityAlertsCsv,
} from './client.ts';

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const BASE32_LOOKUP = new Map([...BASE32_ALPHABET].map((char, index) => [char, index]));

export const DEFAULT_TOTP_CONFIG = Object.freeze({
  algorithm: 'SHA1',
  digits: 6,
  period: 30,
  window: 1,
});

export const DEFAULT_SUSPICIOUS_ACTIVITY_POLICY = Object.freeze({
  failureAlertThreshold: 3,
  anomalousUtcStartHour: 0,
  anomalousUtcEndHour: 5,
});

const ALLOWED_ALGORITHMS = new Set(['SHA1', 'SHA256']);
const ALLOWED_DIGITS = new Set([6, 8]);
const SENSITIVE_KEY_RE = /secret|password|senha|totp|token|code|cookie|authorization|private|credential/i;

/**
 * Codifica bytes em Base32 (RFC 4648, sem padding '=').
 * @param {Uint8Array | Buffer} bytes
 * @returns {string}
 */
export function encodeBase32(bytes) {
  const input = Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes);
  let bits = 0;
  let value = 0;
  let output = '';
  for (const byte of input) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

/**
 * Decodifica segredo Base32 (RFC 4648) em modo fail-closed.
 * @param {string} rawSecret
 * @returns {Buffer | null}
 */
export function decodeBase32(rawSecret) {
  if (typeof rawSecret !== 'string') return null;
  const cleaned = rawSecret.replace(/[\s-]+/g, '').replace(/=+$/g, '').toUpperCase();
  if (cleaned.length < 16) return null;
  let bits = 0;
  let value = 0;
  const out = [];
  for (const char of cleaned) {
    const idx = BASE32_LOOKUP.get(char);
    if (idx === undefined) return null;
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return out.length >= 10 ? Buffer.from(out) : null;
}

function normalizeTotpConfig(options = {}) {
  const algorithm = typeof options.algorithm === 'string'
    ? options.algorithm.trim().toUpperCase()
    : DEFAULT_TOTP_CONFIG.algorithm;
  if (!ALLOWED_ALGORITHMS.has(algorithm)) {
    throw new Fault(400, 'Algoritmo TOTP inválido. Use SHA1 ou SHA256.');
  }
  const digits = options.digits === undefined ? DEFAULT_TOTP_CONFIG.digits : Number(options.digits);
  if (!ALLOWED_DIGITS.has(digits)) {
    throw new Fault(400, 'Quantidade de dígitos TOTP inválida. Use 6 ou 8.');
  }
  const period = options.period === undefined ? DEFAULT_TOTP_CONFIG.period : Number(options.period);
  if (!Number.isInteger(period) || period < 15 || period > 120) {
    throw new Fault(400, 'Período TOTP inválido. Informe entre 15 e 120 segundos.');
  }
  const window = options.window === undefined ? DEFAULT_TOTP_CONFIG.window : Number(options.window);
  if (!Number.isInteger(window) || window < 0 || window > 5) {
    throw new Fault(400, 'Janela de tolerância TOTP inválida. Informe entre 0 e 5 intervalos.');
  }
  return { algorithm, digits, period, window };
}

function hotpAtCounter(secretBytes, counter, { algorithm, digits }) {
  const counterBuf = Buffer.alloc(8);
  counterBuf.writeBigUInt64BE(BigInt(counter), 0);
  const digestAlgo = algorithm === 'SHA256' ? 'sha256' : 'sha1';
  const hmac = createHmac(digestAlgo, secretBytes).update(counterBuf).digest();
  const offset = hmac[hmac.length - 1] & 0x0f;
  const binary =
    ((hmac[offset] & 0x7f) << 24) |
    ((hmac[offset + 1] & 0xff) << 16) |
    ((hmac[offset + 2] & 0xff) << 8) |
    (hmac[offset + 3] & 0xff);
  const modulus = 10 ** digits;
  return String(binary % modulus).padStart(digits, '0');
}

function normalizeTotpInputCode(rawCode, digits) {
  if (typeof rawCode !== 'string') return { ok: false, reason: 'missing_code' };
  const compact = rawCode.replace(/[\s-]+/g, '');
  if (!compact) return { ok: false, reason: 'missing_code' };
  const pattern = new RegExp(`^\\d{${digits}}$`);
  if (!pattern.test(compact)) return { ok: false, reason: 'invalid_format' };
  return { ok: true, code: compact };
}

/**
 * Cria uma instância do serviço TOTP (RFC 6238) com comparação em tempo constante
 * e verificação anti-replay baseada em step monotônico.
 */
export function createTotpService(defaults = {}) {
  const baseConfig = normalizeTotpConfig(defaults);

  return {
    generateSecret(byteLength = 20) {
      const size = Number.isInteger(byteLength) && byteLength >= 16 && byteLength <= 64 ? byteLength : 20;
      return encodeBase32(randomBytes(size));
    },

    buildOtpauthUri({
      secret,
      accountName,
      issuer = 'Arkhe-Intra',
      algorithm = baseConfig.algorithm,
      digits = baseConfig.digits,
      period = baseConfig.period,
    }) {
      const cfg = normalizeTotpConfig({ algorithm, digits, period, window: baseConfig.window });
      const cleanIssuer = String(issuer || 'Arkhe-Intra').trim().slice(0, 64) || 'Arkhe-Intra';
      const cleanAccount = String(accountName || '').trim().slice(0, 254);
      const label = `${encodeURIComponent(cleanIssuer)}:${encodeURIComponent(cleanAccount)}`;
      const params = new URLSearchParams({
        secret,
        issuer: cleanIssuer,
        algorithm: cfg.algorithm,
        digits: String(cfg.digits),
        period: String(cfg.period),
      });
      return `otpauth://totp/${label}?${params.toString()}`;
    },

    generateCode(secret, options = {}) {
      const cfg = normalizeTotpConfig({ ...baseConfig, ...options });
      const secretBytes = decodeBase32(secret);
      if (!secretBytes) {
        throw new Fault(400, 'Segredo TOTP inválido.');
      }
      const nowMs = Number.isFinite(options.nowMs) ? options.nowMs : Date.now();
      const step = Math.floor(nowMs / 1000 / cfg.period);
      return hotpAtCounter(secretBytes, step, cfg);
    },

    verifyCode(secret, code, options = {}) {
      const cfg = normalizeTotpConfig({ ...baseConfig, ...options });
      const parsedCode = normalizeTotpInputCode(code, cfg.digits);
      if (!parsedCode.ok) {
        return { valid: false, reason: parsedCode.reason, step: null };
      }
      const secretBytes = decodeBase32(secret);
      if (!secretBytes) {
        return { valid: false, reason: 'invalid_secret', step: null };
      }
      const nowMs = Number.isFinite(options.nowMs) ? options.nowMs : Date.now();
      const currentStep = Math.floor(nowMs / 1000 / cfg.period);
      const actualBuf = Buffer.from(parsedCode.code, 'utf8');

      // Avalia todos os passos da janela sem curto-circuito para evitar vazamento por tempo.
      let matchedStep = null;
      for (let drift = -cfg.window; drift <= cfg.window; drift += 1) {
        const candidateStep = currentStep + drift;
        if (candidateStep < 0) continue;
        const candidateCode = hotpAtCounter(secretBytes, candidateStep, cfg);
        const expectedBuf = Buffer.from(candidateCode, 'utf8');
        const eq = actualBuf.length === expectedBuf.length && timingSafeEqual(actualBuf, expectedBuf);
        if (eq && matchedStep === null) {
          matchedStep = candidateStep;
        }
      }

      if (matchedStep === null) {
        return { valid: false, reason: 'mismatch', step: null };
      }

      const lastUsedStep = options.lastUsedStep;
      if (
        lastUsedStep !== null &&
        lastUsedStep !== undefined &&
        Number.isInteger(lastUsedStep) &&
        matchedStep <= lastUsedStep
      ) {
        return { valid: false, reason: 'replayed', step: matchedStep };
      }

      return { valid: true, step: matchedStep, drift: matchedStep - currentStep };
    },
  };
}

export const totpService = createTotpService();

/**
 * Consulta o status público de 2FA (TOTP) da conta sem jamais expor o segredo.
 */
export function getTotpStatus(userId) {
  const row = db()
    .prepare(
      'SELECT algorithm, digits, period, enabled, pending_secret, enrolled_at, verified_at FROM account_totp WHERE user_id = ?',
    )
    .get(userId);
  if (!row) {
    return {
      enabled: false,
      pendingSetup: false,
      algorithm: DEFAULT_TOTP_CONFIG.algorithm,
      digits: DEFAULT_TOTP_CONFIG.digits,
      period: DEFAULT_TOTP_CONFIG.period,
      enrolledAt: null,
      verifiedAt: null,
    };
  }
  return {
    enabled: row.enabled === 1,
    pendingSetup: Boolean(row.pending_secret),
    algorithm: row.algorithm,
    digits: row.digits,
    period: row.period,
    enrolledAt: row.enrolled_at || null,
    verifiedAt: row.verified_at || null,
  };
}

export function isTotpEnabled(userId) {
  const row = db().prepare('SELECT enabled FROM account_totp WHERE user_id = ?').get(userId);
  return row?.enabled === 1;
}

/**
 * Inicia a configuração de 2FA (TOTP) para o usuário autenticado.
 * O segredo só é retornado nesta etapa de provisionamento e só passa a valer após confirmação.
 */
export function beginTotpSetup(user, options = {}) {
  demand(user?.id && user?.email, 401, 'Conta autenticada obrigatória.');
  const cfg = normalizeTotpConfig(options);
  const secret = totpService.generateSecret(20);
  const nowIso = new Date().toISOString();
  const connection = db();
  const existing = connection.prepare('SELECT user_id FROM account_totp WHERE user_id = ?').get(user.id);
  if (existing) {
    connection
      .prepare(
        'UPDATE account_totp SET pending_secret = ?, algorithm = ?, digits = ?, period = ?, updated_at = ? WHERE user_id = ?',
      )
      .run(secret, cfg.algorithm, cfg.digits, cfg.period, nowIso, user.id);
  } else {
    connection
      .prepare(
        'INSERT INTO account_totp(user_id, secret, pending_secret, algorithm, digits, period, enabled, last_used_step, enrolled_at, verified_at, updated_at) VALUES(?, ?, ?, ?, ?, ?, 0, NULL, NULL, NULL, ?)',
      )
      .run(user.id, '', secret, cfg.algorithm, cfg.digits, cfg.period, nowIso);
  }
  appendEvent(user.id, 'security-totp-setup-started', null, {
    algorithm: cfg.algorithm,
    digits: cfg.digits,
    period: cfg.period,
  });
  return {
    secret,
    otpauthUri: totpService.buildOtpauthUri({
      secret,
      accountName: user.email,
      issuer: 'Arkhe-Intra',
      algorithm: cfg.algorithm,
      digits: cfg.digits,
      period: cfg.period,
    }),
    issuer: 'Arkhe-Intra',
    accountName: user.email,
    algorithm: cfg.algorithm,
    digits: cfg.digits,
    period: cfg.period,
  };
}

/**
 * Confirma e ativa o 2FA (TOTP) validando um código gerado pelo aplicativo autenticador.
 */
export function confirmTotpSetup(user, code, options = {}) {
  demand(user?.id, 401, 'Conta autenticada obrigatória.');
  const connection = db();
  const row = connection
    .prepare('SELECT pending_secret, algorithm, digits, period FROM account_totp WHERE user_id = ?')
    .get(user.id);
  demand(row && row.pending_secret, 400, 'Inicie a configuração de 2FA antes de ativar.');

  const result = totpService.verifyCode(row.pending_secret, typeof code === 'string' ? code : '', {
    algorithm: row.algorithm,
    digits: row.digits,
    period: row.period,
    window: options.window ?? DEFAULT_TOTP_CONFIG.window,
    nowMs: options.nowMs,
  });
  if (!result.valid) {
    throw new Fault(
      400,
      'Código 2FA (TOTP) inválido para confirmação. Verifique o horário do dispositivo e tente novamente.',
    );
  }

  const nowIso = new Date(Number.isFinite(options.nowMs) ? options.nowMs : Date.now()).toISOString();
  connection
    .prepare(
      'UPDATE account_totp SET secret = pending_secret, pending_secret = NULL, enabled = 1, last_used_step = ?, enrolled_at = ?, verified_at = ?, updated_at = ? WHERE user_id = ?',
    )
    .run(result.step, nowIso, nowIso, nowIso, user.id);

  appendEvent(user.id, 'security-totp-enabled', null, {
    algorithm: row.algorithm,
    digits: row.digits,
    period: row.period,
  });

  return getTotpStatus(user.id);
}

/**
 * Desativa o 2FA (TOTP) exigindo um código TOTP válido e não reutilizado.
 */
export function disableTotp(user, code, options = {}) {
  demand(user?.id, 401, 'Conta autenticada obrigatória.');
  const verification = verifyAndConsumeAccountTotp(user.id, typeof code === 'string' ? code : '', options);
  demand(verification.required, 400, 'A autenticação em dois fatores (2FA) não está ativa nesta conta.');
  if (!verification.valid) {
    const message =
      verification.reason === 'replayed'
        ? 'Código TOTP já utilizado neste intervalo. Aguarde o próximo código para desativar o 2FA.'
        : 'Código 2FA (TOTP) inválido. Informe o código atual do autenticador para desativar.';
    throw new Fault(401, message);
  }
  const nowIso = new Date(Number.isFinite(options.nowMs) ? options.nowMs : Date.now()).toISOString();
  db()
    .prepare(
      "UPDATE account_totp SET enabled = 0, secret = '', pending_secret = NULL, last_used_step = NULL, updated_at = ? WHERE user_id = ?",
    )
    .run(nowIso, user.id);

  appendEvent(user.id, 'security-totp-disabled', null, { reason: 'user-confirmed' });
  return getTotpStatus(user.id);
}

/**
 * Verifica e consome atomicamente o código TOTP de uma conta (fail-closed + anti-replay).
 */
export function verifyAndConsumeAccountTotp(userId, code, options = {}) {
  const connection = db();
  const row = connection
    .prepare(
      'SELECT secret, algorithm, digits, period, enabled, last_used_step FROM account_totp WHERE user_id = ?',
    )
    .get(userId);
  if (!row || row.enabled !== 1) {
    return { required: false, valid: true, reason: null, step: null };
  }
  if (!row.secret) {
    return { required: true, valid: false, reason: 'invalid_secret', step: null };
  }
  const nowMs = Number.isFinite(options.nowMs) ? options.nowMs : Date.now();
  const result = totpService.verifyCode(row.secret, typeof code === 'string' ? code : '', {
    algorithm: row.algorithm,
    digits: row.digits,
    period: row.period,
    window: options.window ?? DEFAULT_TOTP_CONFIG.window,
    nowMs,
    lastUsedStep: row.last_used_step,
  });
  if (!result.valid) {
    return { required: true, valid: false, reason: result.reason, step: result.step };
  }

  // Consumo atômico em SQLite: bloqueia replay concorrente no mesmo intervalo.
  const nowIso = new Date(nowMs).toISOString();
  const update = connection
    .prepare(
      'UPDATE account_totp SET last_used_step = ?, verified_at = ?, updated_at = ? WHERE user_id = ? AND enabled = 1 AND (last_used_step IS NULL OR last_used_step < ?)',
    )
    .run(result.step, nowIso, nowIso, userId, result.step);

  if (update.changes !== 1) {
    return { required: true, valid: false, reason: 'replayed', step: result.step };
  }

  return { required: true, valid: true, reason: null, step: result.step, drift: result.drift };
}

// ============================================================================
// Detecção Determinística de Login Suspeito e Sink Injetável de Alertas
// ============================================================================

const alertSinks = new Set();

/**
 * Registra um sink injetável para receber alertas estruturados de atividade suspeita.
 * Retorna função de cancelamento de registro.
 * @param {{ emit: (alert: object) => void | Promise<void> }} sink
 */
export function registerSuspiciousActivitySink(sink) {
  if (!sink || typeof sink.emit !== 'function') {
    throw new TypeError('SuspiciousActivityAlertSink deve implementar emit(alert).');
  }
  alertSinks.add(sink);
  return () => {
    alertSinks.delete(sink);
  };
}

export function clearSuspiciousActivitySinks() {
  alertSinks.clear();
}

function sanitizeTextField(value, maxLen = 200) {
  if (typeof value !== 'string') return null;
  const cleaned = value.replace(/[\x00-\x1f\x7f]+/g, ' ').trim();
  if (!cleaned) return null;
  return cleaned.slice(0, maxLen);
}

/**
 * Sanitiza metadados de alerta removendo qualquer chave potencialmente sensível
 * (segredos, senhas, códigos TOTP, tokens, cookies) e limitando tipos a primitivos.
 */
export function sanitizeAlertMetadata(raw = {}) {
  const safe = {};
  if (!raw || typeof raw !== 'object') return safe;
  for (const [key, value] of Object.entries(raw)) {
    if (SENSITIVE_KEY_RE.test(key)) continue;
    if (value === null || typeof value === 'boolean' || typeof value === 'number') {
      safe[key] = Number.isNaN(value) ? null : value;
    } else if (typeof value === 'string') {
      safe[key] = sanitizeTextField(value, 200);
    }
  }
  return safe;
}

export function resolveSuspiciousActivityPolicy(overrides = {}) {
  const failureAlertThreshold = Number.isInteger(overrides?.failureAlertThreshold) && overrides.failureAlertThreshold >= 1
    ? overrides.failureAlertThreshold
    : DEFAULT_SUSPICIOUS_ACTIVITY_POLICY.failureAlertThreshold;
  const anomalousUtcStartHour =
    Number.isInteger(overrides?.anomalousUtcStartHour) &&
    overrides.anomalousUtcStartHour >= 0 &&
    overrides.anomalousUtcStartHour <= 23
      ? overrides.anomalousUtcStartHour
      : DEFAULT_SUSPICIOUS_ACTIVITY_POLICY.anomalousUtcStartHour;
  const anomalousUtcEndHour =
    Number.isInteger(overrides?.anomalousUtcEndHour) &&
    overrides.anomalousUtcEndHour >= 0 &&
    overrides.anomalousUtcEndHour <= 24
      ? overrides.anomalousUtcEndHour
      : DEFAULT_SUSPICIOUS_ACTIVITY_POLICY.anomalousUtcEndHour;
  const trustedOrigins = Array.isArray(overrides?.trustedOrigins)
    ? overrides.trustedOrigins.map(o => String(o).trim().replace(/\/+$/, '')).filter(Boolean)
    : null;
  return {
    failureAlertThreshold,
    anomalousUtcStartHour,
    anomalousUtcEndHour,
    trustedOrigins,
  };
}

function isAnomalousUtcHour(hour, startHour, endHour) {
  if (startHour === endHour) return false;
  if (startHour < endHour) {
    return hour >= startHour && hour < endHour;
  }
  return hour >= startHour || hour < endHour;
}

/**
 * Emite um alerta estruturado de atividade suspeita:
 * 1) persiste em SQLite (`security_alerts`);
 * 2) registra na trilha de auditoria encadeada por BLAKE3 (`events`);
 * 3) despacha para todos os `SuspiciousActivityAlertSink` registrados.
 */
export function emitSuspiciousActivityAlert({
  kind,
  severity,
  userId = null,
  email = null,
  message,
  context = {},
  metadata = {},
}) {
  const nowMs = Number.isFinite(context?.nowMs) ? context.nowMs : Date.now();
  const detectedAt = new Date(nowMs).toISOString();
  const safeMetadata = sanitizeAlertMetadata(metadata);
  const alert = Object.freeze({
    id: randomUUID(),
    kind,
    severity,
    userId: sanitizeTextField(userId, 128),
    email: sanitizeTextField(email, 254),
    message: sanitizeTextField(message, 300) || 'Atividade suspeita de autenticação detectada.',
    detectedAt,
    ip: sanitizeTextField(context?.ip, 64),
    userAgent: sanitizeTextField(context?.userAgent, 200),
    origin: sanitizeTextField(context?.origin, 200),
    metadata: Object.freeze(safeMetadata),
  });

  db()
    .prepare(
      'INSERT INTO security_alerts(id, kind, severity, user_id, email, message, detected_at, ip, user_agent, origin, metadata_json) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
    )
    .run(
      alert.id,
      alert.kind,
      alert.severity,
      alert.userId,
      alert.email,
      alert.message,
      alert.detectedAt,
      alert.ip,
      alert.userAgent,
      alert.origin,
      JSON.stringify(alert.metadata),
    );

  appendEvent(alert.userId || alert.email || 'anonymous', 'security-suspicious-activity', null, {
    alertId: alert.id,
    kind: alert.kind,
    severity: alert.severity,
    ip: alert.ip,
    origin: alert.origin,
    ...alert.metadata,
  });

  for (const sink of alertSinks) {
    try {
      const outcome = sink.emit(alert);
      if (outcome && typeof outcome.catch === 'function') {
        outcome.catch(() => {});
      }
    } catch {
      // Falha em sink externo nunca deve interromper o fluxo fail-closed de autenticação.
    }
  }

  return alert;
}

/**
 * Avalia falhas de login/2FA e emite alertas determinísticos (múltiplas falhas consecutivas,
 * tentativa de replay TOTP, ou origem anômala).
 */
export function recordAuthFailureAndDetect({
  email = null,
  userId = null,
  reason = 'invalid_credentials',
  attemptCount = 1,
  context = {},
  policy: rawPolicy = {},
}) {
  const policy = resolveSuspiciousActivityPolicy(rawPolicy);
  const emitted = [];

  if (reason === 'replayed') {
    emitted.push(
      emitSuspiciousActivityAlert({
        kind: 'totp_replay_attempt',
        severity: 'high',
        userId,
        email,
        message: 'Tentativa de reutilização de código 2FA (TOTP) bloqueada pelo controle anti-replay.',
        context,
        metadata: { attemptCount, reason: 'totp_replay' },
      }),
    );
  }

  if (attemptCount >= policy.failureAlertThreshold) {
    emitted.push(
      emitSuspiciousActivityAlert({
        kind: 'consecutive_auth_failures',
        severity: attemptCount >= 5 ? 'high' : 'medium',
        userId,
        email,
        message: `Detectadas ${attemptCount} falhas consecutivas de autenticação para esta conta.`,
        context,
        metadata: { attemptCount, failureReason: reason },
      }),
    );
  }

  const normalizedOrigin = sanitizeTextField(context?.origin, 200)?.replace(/\/+$/, '') || null;
  if (normalizedOrigin && policy.trustedOrigins && !policy.trustedOrigins.includes(normalizedOrigin)) {
    emitted.push(
      emitSuspiciousActivityAlert({
        kind: 'anomalous_origin',
        severity: 'high',
        userId,
        email,
        message: 'Tentativa de autenticação recebida a partir de origem fora da lista confiável.',
        context,
        metadata: { failureReason: reason },
      }),
    );
  }

  return emitted;
}

/**
 * Registra um login bem-sucedido e emite alertas determinísticos para novo IP/User-Agent,
 * horário UTC anômalo ou origem não reconhecida.
 */
export function recordSuccessfulLoginAndDetect({
  user,
  context = {},
  policy: rawPolicy = {},
}) {
  const policy = resolveSuspiciousActivityPolicy(rawPolicy);
  const nowMs = Number.isFinite(context?.nowMs) ? context.nowMs : Date.now();
  const nowIso = new Date(nowMs).toISOString();
  const ip = sanitizeTextField(context?.ip, 64);
  const userAgent = sanitizeTextField(context?.userAgent, 200);
  const origin = sanitizeTextField(context?.origin, 200)?.replace(/\/+$/, '') || null;
  const connection = db();
  const emitted = [];

  const history = connection
    .prepare('SELECT ip, user_agent FROM auth_login_history WHERE user_id = ? ORDER BY id DESC LIMIT 50')
    .all(user.id);

  if (history.length > 0) {
    const knownIps = new Set(history.map(row => row.ip).filter(Boolean));
    const knownAgents = new Set(history.map(row => row.user_agent).filter(Boolean));
    const newIp = Boolean(ip && knownIps.size > 0 && !knownIps.has(ip));
    const newAgent = Boolean(userAgent && knownAgents.size > 0 && !knownAgents.has(userAgent));
    if (newIp || newAgent) {
      const reasonLabel =
        newIp && newAgent
          ? 'novo endereço IP e novo dispositivo/navegador'
          : newIp
            ? 'novo endereço IP'
            : 'novo dispositivo/navegador';
      emitted.push(
        emitSuspiciousActivityAlert({
          kind: 'new_ip_or_user_agent',
          severity: 'medium',
          userId: user.id,
          email: user.email,
          message: `Login autenticado a partir de ${reasonLabel}.`,
          context: { ...context, ip, userAgent, origin, nowMs },
          metadata: { newIp, newUserAgent: newAgent },
        }),
      );
    }
  }

  const utcHour = new Date(nowMs).getUTCHours();
  if (isAnomalousUtcHour(utcHour, policy.anomalousUtcStartHour, policy.anomalousUtcEndHour)) {
    emitted.push(
      emitSuspiciousActivityAlert({
        kind: 'anomalous_login_time',
        severity: 'low',
        userId: user.id,
        email: user.email,
        message: `Login autenticado em horário anômalo (${String(utcHour).padStart(2, '0')}h UTC).`,
        context: { ...context, ip, userAgent, origin, nowMs },
        metadata: { utcHour },
      }),
    );
  }

  if (origin && policy.trustedOrigins && !policy.trustedOrigins.includes(origin)) {
    emitted.push(
      emitSuspiciousActivityAlert({
        kind: 'anomalous_origin',
        severity: 'high',
        userId: user.id,
        email: user.email,
        message: 'Login autenticado a partir de origem fora da lista confiável.',
        context: { ...context, ip, userAgent, origin, nowMs },
        metadata: { authenticated: true },
      }),
    );
  }

  connection
    .prepare(
      'INSERT INTO auth_login_history(user_id, ip, user_agent, origin, logged_in_at) VALUES(?, ?, ?, ?, ?)',
    )
    .run(user.id, ip, userAgent, origin, nowIso);

  return emitted;
}

/**
 * Lista alertas recentes de segurança.
 * Governança (`owner`) visualiza o ambiente; demais papéis visualizam apenas seus próprios alertas.
 */
export function listSecurityAlerts(user, { limit = 25 } = {}) {
  demand(user?.id, 401, 'Conta autenticada obrigatória.');
  const safeLimit = Number.isInteger(limit) && limit >= 1 && limit <= 100 ? limit : 25;
  const connection = db();
  const rows =
    user.role === 'owner'
      ? connection
          .prepare('SELECT * FROM security_alerts ORDER BY detected_at DESC, rowid DESC LIMIT ?')
          .all(safeLimit)
      : connection
          .prepare(
            'SELECT * FROM security_alerts WHERE user_id = ? ORDER BY detected_at DESC, rowid DESC LIMIT ?',
          )
          .all(user.id, safeLimit);

  return rows.map(row => ({
    id: row.id,
    kind: row.kind,
    severity: row.severity,
    userId: row.user_id || null,
    email: row.email || null,
    message: row.message,
    detectedAt: row.detected_at,
    ip: row.ip || null,
    userAgent: row.user_agent || null,
    origin: row.origin || null,
    metadata: JSON.parse(row.metadata_json || '{}'),
  }));
}
