import { readBoundedJson, validateUpstreamBaseUrl } from './api-tokens.mjs';

/**
 * Contratos canônicos do provedor de segredos (`SecretProvider`) e redação
 * estrita para `apps/arkhe-intra`.
 *
 * Nenhum segredo bruto (client secret, access token ou chave `ark_*`) pode ser
 * emitido em logs, mensagens de erro ou respostas HTTP.
 *
 * @typedef {'local' | 'infisical'} SecretProviderMode
 *
 * @typedef {Object} InfisicalConfig
 * @property {string} siteUrl
 * @property {string} clientId
 * @property {string} clientSecret
 * @property {string} projectId
 * @property {string} environment
 * @property {string} secretPath
 * @property {number} timeoutMs
 *
 * @typedef {Object} SecretProviderHealth
 * @property {SecretProviderMode} provider
 * @property {boolean} enabled
 * @property {boolean} ready
 * @property {boolean} failClosed
 * @property {string | null} environment
 * @property {string | null} secretPath
 *
 * @typedef {Object} SecretWriteMetadata
 * @property {string} [tenantId]
 * @property {string} [seat]
 * @property {string} [keyId]
 * @property {string} [keyPrefix]
 * @property {string} [comment]
 *
 * @typedef {Object} SecretWriteResult
 * @property {SecretProviderMode} provider
 * @property {boolean} synced
 * @property {string | null} secretName
 * @property {string | null} secretPath
 * @property {string | null} environment
 *
 * @typedef {Object} SecretProviderContract
 * @property {SecretProviderMode} name
 * @property {boolean} enabled
 * @property {() => Promise<SecretProviderHealth>} bootstrap
 * @property {(secretName: string) => Promise<string | null>} getSecret
 * @property {(secretName: string, secretValue: string, metadata?: SecretWriteMetadata) => Promise<SecretWriteResult>} setSecret
 * @property {(secretName: string, nextValue: string, metadata?: SecretWriteMetadata) => Promise<SecretWriteResult>} rotateSecret
 * @property {(secretName: string) => Promise<SecretWriteResult>} deleteSecret
 * @property {() => SecretProviderHealth} health
 */

export const SECRET_PROVIDER_MODES = Object.freeze(['local', 'infisical']);

export const INFISICAL_REQUIRED_ENV_KEYS = Object.freeze([
  'INFISICAL_SITE_URL',
  'INFISICAL_CLIENT_ID',
  'INFISICAL_CLIENT_SECRET',
  'INFISICAL_PROJECT_ID',
  'INFISICAL_ENVIRONMENT',
]);

export const DEFAULT_INFISICAL_SECRET_PATH = '/arkhe/api-keys';
export const DEFAULT_INFISICAL_TIMEOUT_MS = 5_000;
export const REDACTED_PLACEHOLDER = '[REDACTED]';

const SECRET_PATTERNS = Object.freeze([
  /\bark_(?:live|test)_[A-Za-z0-9_-]{8,}\b/g,
  /\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/gi,
  /(["']?(?:clientSecret|client_secret|accessToken|access_token|secretValue|secret_value|authorization|token|password)["']?\s*[:=]\s*["']?)([^\s"',;}{]+)/gi,
]);

/**
 * Remove segredos conhecidos e padrões sensíveis de qualquer string antes de
 * compor mensagens de erro ou telemetria.
 *
 * @param {unknown} value
 * @param {readonly (string | null | undefined)[]} [extraSecrets]
 * @returns {string}
 */
export function redactSecretMaterial(value, extraSecrets = []) {
  let output = typeof value === 'string' ? value : String(value ?? '');
  if (!output) return '';

  for (const secret of extraSecrets) {
    if (typeof secret === 'string' && secret.length >= 4) {
      output = output.split(secret).join(REDACTED_PLACEHOLDER);
    }
  }

  for (const pattern of SECRET_PATTERNS) {
    output = output.replace(pattern, (...args) => {
      if (args.length >= 4 && typeof args[1] === 'string' && typeof args[2] === 'string') {
        return `${args[1]}${REDACTED_PLACEHOLDER}`;
      }
      return REDACTED_PLACEHOLDER;
    });
  }

  return output;
}

/**
 * Erro tipado fail-closed para falhas de configuração, bootstrap ou operação
 * do provedor de segredos, garantindo redação estrita na mensagem.
 */
export class SecretProviderError extends Error {
  /**
   * @param {string} message
   * @param {{ code?: string; status?: number; sensitiveValues?: readonly (string | null | undefined)[] }} [options]
   */
  constructor(message, options = {}) {
    const safeMessage = redactSecretMaterial(message, options.sensitiveValues ?? []);
    super(safeMessage);
    this.name = 'SecretProviderError';
    this.code = options.code ?? 'SECRET_PROVIDER_ERROR';
    this.status = options.status ?? 503;
  }
}

/**
 * Contrato base para implementações de provedor de segredos.
 */
export class SecretProvider {
  /** @type {SecretProviderMode} */
  name = 'local';
  /** @type {boolean} */
  enabled = false;

  /** @returns {Promise<SecretProviderHealth>} */
  async bootstrap() {
    throw new SecretProviderError('FAIL_CLOSED: método bootstrap() não implementado no provedor de segredos.', {
      code: 'SECRET_PROVIDER_NOT_IMPLEMENTED',
    });
  }

  /**
   * @param {string} _secretName
   * @returns {Promise<string | null>}
   */
  async getSecret(_secretName) {
    throw new SecretProviderError('FAIL_CLOSED: método getSecret() não implementado no provedor de segredos.', {
      code: 'SECRET_PROVIDER_NOT_IMPLEMENTED',
    });
  }

  /**
   * @param {string} _secretName
   * @param {string} _secretValue
   * @param {SecretWriteMetadata} [_metadata]
   * @returns {Promise<SecretWriteResult>}
   */
  async setSecret(_secretName, _secretValue, _metadata) {
    throw new SecretProviderError('FAIL_CLOSED: método setSecret() não implementado no provedor de segredos.', {
      code: 'SECRET_PROVIDER_NOT_IMPLEMENTED',
    });
  }

  /**
   * @param {string} _secretName
   * @param {string} _nextValue
   * @param {SecretWriteMetadata} [_metadata]
   * @returns {Promise<SecretWriteResult>}
   */
  async rotateSecret(_secretName, _nextValue, _metadata) {
    throw new SecretProviderError('FAIL_CLOSED: método rotateSecret() não implementado no provedor de segredos.', {
      code: 'SECRET_PROVIDER_NOT_IMPLEMENTED',
    });
  }

  /**
   * @param {string} _secretName
   * @returns {Promise<SecretWriteResult>}
   */
  async deleteSecret(_secretName) {
    throw new SecretProviderError('FAIL_CLOSED: método deleteSecret() não implementado no provedor de segredos.', {
      code: 'SECRET_PROVIDER_NOT_IMPLEMENTED',
    });
  }

  /** @returns {SecretProviderHealth} */
  health() {
    throw new SecretProviderError('FAIL_CLOSED: método health() não implementado no provedor de segredos.', {
      code: 'SECRET_PROVIDER_NOT_IMPLEMENTED',
    });
  }
}

/**
 * Valida em tempo de execução que um objeto cumpre o contrato `SecretProvider`.
 *
 * @param {unknown} provider
 * @returns {SecretProviderContract}
 */
export function assertSecretProviderContract(provider) {
  if (!provider || typeof provider !== 'object') {
    throw new SecretProviderError('FAIL_CLOSED: provedor de segredos inválido ou ausente.', {
      code: 'SECRET_PROVIDER_INVALID_CONTRACT',
    });
  }
  const candidate = /** @type {Record<string, unknown>} */ (provider);
  if (typeof candidate.name !== 'string' || !SECRET_PROVIDER_MODES.includes(candidate.name)) {
    throw new SecretProviderError('FAIL_CLOSED: nome do provedor de segredos fora do contrato suportado.', {
      code: 'SECRET_PROVIDER_INVALID_CONTRACT',
    });
  }
  if (typeof candidate.enabled !== 'boolean') {
    throw new SecretProviderError('FAIL_CLOSED: propriedade enabled do provedor de segredos deve ser booleana.', {
      code: 'SECRET_PROVIDER_INVALID_CONTRACT',
    });
  }
  for (const method of ['bootstrap', 'getSecret', 'setSecret', 'rotateSecret', 'deleteSecret', 'health']) {
    if (typeof candidate[method] !== 'function') {
      throw new SecretProviderError(
        `FAIL_CLOSED: provedor de segredos não implementa o método obrigatório ${method}().`,
        { code: 'SECRET_PROVIDER_INVALID_CONTRACT' },
      );
    }
  }
  return /** @type {SecretProviderContract} */ (provider);
}

/**
 * Normaliza o nome de segredo para persistência de chaves de API no cofre externo.
 *
 * @param {{ tenantId: string; seat: string; environment: 'live' | 'test' }} params
 * @returns {string}
 */
export function buildApiKeySecretName({ tenantId, seat, environment }) {
  const sanitize = raw =>
    String(raw || '')
      .trim()
      .toUpperCase()
      .replace(/[^A-Z0-9]+/g, '_')
      .replace(/^_+|_+$/g, '');
  const envPart = environment === 'test' ? 'TEST' : 'LIVE';
  const tenantPart = sanitize(tenantId) || 'LOCAL_TENANT';
  const seatPart = sanitize(seat);
  if (!seatPart) {
    throw new SecretProviderError('FAIL_CLOSED: assento (seat) obrigatório para nomear segredo de API key.', {
      code: 'SECRET_NAME_INVALID',
      status: 400,
    });
  }
  return `ARKHE_API_KEY_${envPart}_${tenantPart}_${seatPart}`;
}

const VALID_SECRET_NAME_RE = /^[A-Za-z0-9_-]{1,128}$/;
const VALID_SECRET_PATH_RE = /^\/[A-Za-z0-9/_-]*$/;
const VALID_SLUG_RE = /^[A-Za-z0-9._-]{1,128}$/;

function assertSecretName(secretName) {
  if (typeof secretName !== 'string' || !VALID_SECRET_NAME_RE.test(secretName)) {
    throw new SecretProviderError('FAIL_CLOSED: nome de segredo inválido para o provedor.', {
      code: 'SECRET_NAME_INVALID',
      status: 400,
    });
  }
}

function assertNonEmptySecret(secretValue, sensitiveValues = []) {
  if (typeof secretValue !== 'string' || secretValue.trim().length === 0) {
    throw new SecretProviderError('FAIL_CLOSED: valor de segredo obrigatório para persistência.', {
      code: 'SECRET_VALUE_INVALID',
      status: 400,
      sensitiveValues,
    });
  }
}

/**
 * Valida e normaliza a configuração do provedor Infisical em modo fail-closed.
 * Nunca faz fallback para credenciais hardcoded ou URLs inseguras.
 *
 * @param {Record<string, string | undefined>} [env]
 * @returns {InfisicalConfig}
 */
export function parseInfisicalConfig(env = process.env) {
  const source = env ?? {};
  const missing = INFISICAL_REQUIRED_ENV_KEYS.filter(key => {
    const val = source[key];
    return typeof val !== 'string' || val.trim().length === 0;
  });
  if (missing.length > 0) {
    throw new SecretProviderError(
      `FAIL_CLOSED: configuração Infisical incompleta. Variáveis obrigatórias ausentes: ${missing.join(', ')}.`,
      {
        code: 'SECRET_PROVIDER_MISCONFIGURED',
        status: 503,
        sensitiveValues: [source.INFISICAL_CLIENT_SECRET],
      },
    );
  }

  let siteUrl;
  try {
    siteUrl = validateUpstreamBaseUrl(source.INFISICAL_SITE_URL, 'INFISICAL_SITE_URL');
  } catch (cause) {
    throw new SecretProviderError(
      `FAIL_CLOSED: ${cause instanceof Error ? cause.message : 'INFISICAL_SITE_URL inválida.'}`,
      {
        code: 'SECRET_PROVIDER_MISCONFIGURED',
        status: 503,
        sensitiveValues: [source.INFISICAL_CLIENT_SECRET],
      },
    );
  }

  const clientId = String(source.INFISICAL_CLIENT_ID).trim();
  const clientSecret = String(source.INFISICAL_CLIENT_SECRET).trim();
  const projectId = String(source.INFISICAL_PROJECT_ID).trim();
  const environment = String(source.INFISICAL_ENVIRONMENT).trim();

  if (!VALID_SLUG_RE.test(clientId) || !VALID_SLUG_RE.test(projectId) || !VALID_SLUG_RE.test(environment)) {
    throw new SecretProviderError(
      'FAIL_CLOSED: identificadores Infisical (clientId, projectId ou environment) inválidos.',
      {
        code: 'SECRET_PROVIDER_MISCONFIGURED',
        status: 503,
        sensitiveValues: [clientSecret],
      },
    );
  }
  if (/[\x00-\x1f\x7f]/.test(clientSecret) || clientSecret.length < 8) {
    throw new SecretProviderError(
      'FAIL_CLOSED: INFISICAL_CLIENT_SECRET inválido (mínimo 8 caracteres sem caracteres de controle).',
      {
        code: 'SECRET_PROVIDER_MISCONFIGURED',
        status: 503,
        sensitiveValues: [clientSecret],
      },
    );
  }

  const rawPath =
    typeof source.INFISICAL_SECRET_PATH === 'string' && source.INFISICAL_SECRET_PATH.trim()
      ? source.INFISICAL_SECRET_PATH.trim()
      : DEFAULT_INFISICAL_SECRET_PATH;
  if (!VALID_SECRET_PATH_RE.test(rawPath) || rawPath.includes('..')) {
    throw new SecretProviderError(
      'FAIL_CLOSED: INFISICAL_SECRET_PATH inválido (use caminho absoluto sem traversal).',
      {
        code: 'SECRET_PROVIDER_MISCONFIGURED',
        status: 503,
        sensitiveValues: [clientSecret],
      },
    );
  }
  const secretPath = rawPath.length > 1 ? rawPath.replace(/\/+$/, '') : '/';

  let timeoutMs = DEFAULT_INFISICAL_TIMEOUT_MS;
  if (source.INFISICAL_TIMEOUT_MS !== undefined && String(source.INFISICAL_TIMEOUT_MS).trim() !== '') {
    const parsedTimeout = Number(source.INFISICAL_TIMEOUT_MS);
    if (!Number.isInteger(parsedTimeout) || parsedTimeout < 500 || parsedTimeout > 30_000) {
      throw new SecretProviderError(
        'FAIL_CLOSED: INFISICAL_TIMEOUT_MS deve ser um inteiro entre 500 e 30000 ms.',
        {
          code: 'SECRET_PROVIDER_MISCONFIGURED',
          status: 503,
          sensitiveValues: [clientSecret],
        },
      );
    }
    timeoutMs = parsedTimeout;
  }

  return Object.freeze({
    siteUrl,
    clientId,
    clientSecret,
    projectId,
    environment,
    secretPath,
    timeoutMs,
  });
}

/**
 * Provedor local passivo (sem cofre externo habilitado). Mantém apenas o
 * armazenamento de hash SHA-256 local sem fallback silencioso de segredos.
 */
export class LocalNoopSecretProvider extends SecretProvider {
  /** @type {'local'} */
  name = 'local';
  enabled = false;

  async bootstrap() {
    return this.health();
  }

  async getSecret() {
    return null;
  }

  async setSecret() {
    return {
      provider: 'local',
      synced: false,
      secretName: null,
      secretPath: null,
      environment: null,
    };
  }

  async rotateSecret() {
    return {
      provider: 'local',
      synced: false,
      secretName: null,
      secretPath: null,
      environment: null,
    };
  }

  async deleteSecret() {
    return {
      provider: 'local',
      synced: false,
      secretName: null,
      secretPath: null,
      environment: null,
    };
  }

  health() {
    return {
      provider: 'local',
      enabled: false,
      ready: true,
      failClosed: true,
      environment: null,
      secretPath: null,
    };
  }
}

/**
 * Provedor de segredos Infisical (Universal Auth + Secrets API v3) com
 * bootstrap fail-closed e redação estrita de qualquer credencial ou segredo.
 */
export class InfisicalSecretProvider extends SecretProvider {
  /** @type {'infisical'} */
  name = 'infisical';
  enabled = true;

  /** @type {InfisicalConfig} */
  #config;
  /** @type {typeof fetch} */
  #fetchImpl;
  /** @type {string | null} */
  #accessToken = null;
  /** @type {number} */
  #tokenExpiresAt = 0;
  /** @type {boolean} */
  #ready = false;

  /**
   * @param {InfisicalConfig} config
   * @param {{ fetchImpl?: typeof fetch }} [options]
   */
  constructor(config, options = {}) {
    super();
    this.#config = config;
    this.#fetchImpl = options.fetchImpl ?? globalThis.fetch;
    if (typeof this.#fetchImpl !== 'function') {
      throw new SecretProviderError('FAIL_CLOSED: cliente HTTP fetch indisponível para o provedor Infisical.', {
        code: 'SECRET_PROVIDER_UNAVAILABLE',
        status: 503,
        sensitiveValues: [config?.clientSecret],
      });
    }
  }

  #sensitiveValues(extra = []) {
    return [this.#config.clientSecret, this.#accessToken, ...extra];
  }

  async #authenticate() {
    const url = `${this.#config.siteUrl}/api/v1/auth/universal-auth/login`;
    let response;
    try {
      response = await this.#fetchImpl(url, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
        },
        body: JSON.stringify({
          clientId: this.#config.clientId,
          clientSecret: this.#config.clientSecret,
        }),
        signal: AbortSignal.timeout(this.#config.timeoutMs),
      });
    } catch (cause) {
      this.#accessToken = null;
      this.#tokenExpiresAt = 0;
      this.#ready = false;
      throw new SecretProviderError(
        `FAIL_CLOSED: falha de rede ao autenticar no Infisical (${cause instanceof Error ? cause.message : 'erro desconhecido'}).`,
        {
          code: 'SECRET_PROVIDER_AUTH_NETWORK_ERROR',
          status: 503,
          sensitiveValues: this.#sensitiveValues(),
        },
      );
    }

    const payload = await readBoundedJson(response).catch(() => null);
    if (!response.ok) {
      this.#accessToken = null;
      this.#tokenExpiresAt = 0;
      this.#ready = false;
      throw new SecretProviderError(
        `FAIL_CLOSED: autenticação Infisical rejeitada (HTTP ${response.status}).`,
        {
          code: 'SECRET_PROVIDER_AUTH_REJECTED',
          status: 503,
          sensitiveValues: this.#sensitiveValues([payload?.accessToken]),
        },
      );
    }

    const accessToken = typeof payload?.accessToken === 'string' ? payload.accessToken.trim() : '';
    if (!accessToken) {
      this.#accessToken = null;
      this.#tokenExpiresAt = 0;
      this.#ready = false;
      throw new SecretProviderError(
        'FAIL_CLOSED: resposta de autenticação Infisical sem accessToken válido.',
        {
          code: 'SECRET_PROVIDER_AUTH_MALFORMED',
          status: 503,
          sensitiveValues: this.#sensitiveValues(),
        },
      );
    }

    const expiresInSec =
      Number.isFinite(Number(payload?.expiresIn)) && Number(payload.expiresIn) > 0
        ? Number(payload.expiresIn)
        : 300;
    const safetyMarginMs = Math.min(30_000, Math.floor((expiresInSec * 1000) / 4));
    this.#accessToken = accessToken;
    this.#tokenExpiresAt = Date.now() + expiresInSec * 1000 - safetyMarginMs;
    this.#ready = true;
    return accessToken;
  }

  async #getAccessToken() {
    if (this.#accessToken && Date.now() < this.#tokenExpiresAt) {
      return this.#accessToken;
    }
    return this.#authenticate();
  }

  /**
   * @param {'GET' | 'POST' | 'PATCH' | 'DELETE'} method
   * @param {string} pathWithQuery
   * @param {Record<string, unknown> | undefined} body
   * @param {readonly (string | null | undefined)[]} [extraSensitive]
   * @param {boolean} [allowRetryAuth]
   */
  async #request(method, pathWithQuery, body, extraSensitive = [], allowRetryAuth = true) {
    const token = await this.#getAccessToken();
    const url = `${this.#config.siteUrl}${pathWithQuery}`;
    let response;
    try {
      response = await this.#fetchImpl(url, {
        method,
        headers: {
          Authorization: `Bearer ${token}`,
          Accept: 'application/json',
          ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
        },
        ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
        signal: AbortSignal.timeout(this.#config.timeoutMs),
      });
    } catch (cause) {
      this.#ready = false;
      throw new SecretProviderError(
        `FAIL_CLOSED: erro de comunicação com Infisical (${cause instanceof Error ? cause.message : 'falha de rede'}).`,
        {
          code: 'SECRET_PROVIDER_NETWORK_ERROR',
          status: 503,
          sensitiveValues: this.#sensitiveValues(extraSensitive),
        },
      );
    }

    if (response.status === 401 && allowRetryAuth) {
      this.#accessToken = null;
      this.#tokenExpiresAt = 0;
      return this.#request(method, pathWithQuery, body, extraSensitive, false);
    }

    const payload = await readBoundedJson(response).catch(() => null);
    return { response, payload };
  }

  async bootstrap() {
    await this.#authenticate();
    return this.health();
  }

  /**
   * @param {string} secretName
   * @returns {Promise<string | null>}
   */
  async getSecret(secretName) {
    assertSecretName(secretName);
    const params = new URLSearchParams({
      workspaceId: this.#config.projectId,
      environment: this.#config.environment,
      secretPath: this.#config.secretPath,
      type: 'shared',
    });
    const { response, payload } = await this.#request(
      'GET',
      `/api/v3/secrets/raw/${encodeURIComponent(secretName)}?${params.toString()}`,
      undefined,
    );
    if (response.status === 404) return null;
    if (!response.ok) {
      throw new SecretProviderError(
        `FAIL_CLOSED: falha ao consultar segredo no Infisical (HTTP ${response.status}).`,
        {
          code: 'SECRET_PROVIDER_READ_FAILED',
          status: 503,
          sensitiveValues: this.#sensitiveValues([payload?.secret?.secretValue]),
        },
      );
    }
    const secretValue = payload?.secret?.secretValue;
    if (typeof secretValue !== 'string' || secretValue.length === 0) {
      throw new SecretProviderError(
        'FAIL_CLOSED: resposta do Infisical não contém valor de segredo válido.',
        {
          code: 'SECRET_PROVIDER_READ_MALFORMED',
          status: 503,
          sensitiveValues: this.#sensitiveValues(),
        },
      );
    }
    return secretValue;
  }

  /**
   * @param {string} secretName
   * @param {string} secretValue
   * @param {SecretWriteMetadata} [metadata]
   * @returns {Promise<SecretWriteResult>}
   */
  async setSecret(secretName, secretValue, metadata = {}) {
    assertSecretName(secretName);
    assertNonEmptySecret(secretValue, [secretValue]);
    const secretComment = metadata.comment
      ? redactSecretMaterial(metadata.comment, [secretValue])
      : `arkhe-intra keyId=${metadata.keyId ?? 'unknown'} prefix=${metadata.keyPrefix ?? 'unknown'}`;

    const body = {
      workspaceId: this.#config.projectId,
      environment: this.#config.environment,
      secretPath: this.#config.secretPath,
      secretValue,
      secretComment,
      type: 'shared',
    };

    const { response } = await this.#request(
      'POST',
      `/api/v3/secrets/raw/${encodeURIComponent(secretName)}`,
      body,
      [secretValue],
    );

    if (response.status === 400 || response.status === 409) {
      const patched = await this.#request(
        'PATCH',
        `/api/v3/secrets/raw/${encodeURIComponent(secretName)}`,
        body,
        [secretValue],
      );
      if (!patched.response.ok) {
        throw new SecretProviderError(
          `FAIL_CLOSED: falha ao atualizar segredo no Infisical (HTTP ${patched.response.status}).`,
          {
            code: 'SECRET_PROVIDER_WRITE_FAILED',
            status: 503,
            sensitiveValues: this.#sensitiveValues([secretValue]),
          },
        );
      }
    } else if (!response.ok) {
      throw new SecretProviderError(
        `FAIL_CLOSED: falha ao persistir segredo no Infisical (HTTP ${response.status}).`,
        {
          code: 'SECRET_PROVIDER_WRITE_FAILED',
          status: 503,
          sensitiveValues: this.#sensitiveValues([secretValue]),
        },
      );
    }

    return {
      provider: 'infisical',
      synced: true,
      secretName,
      secretPath: this.#config.secretPath,
      environment: this.#config.environment,
    };
  }

  /**
   * @param {string} secretName
   * @param {string} nextValue
   * @param {SecretWriteMetadata} [metadata]
   * @returns {Promise<SecretWriteResult>}
   */
  async rotateSecret(secretName, nextValue, metadata = {}) {
    assertSecretName(secretName);
    assertNonEmptySecret(nextValue, [nextValue]);
    const secretComment = metadata.comment
      ? redactSecretMaterial(metadata.comment, [nextValue])
      : `arkhe-intra rotated keyId=${metadata.keyId ?? 'unknown'} prefix=${metadata.keyPrefix ?? 'unknown'}`;

    const body = {
      workspaceId: this.#config.projectId,
      environment: this.#config.environment,
      secretPath: this.#config.secretPath,
      secretValue: nextValue,
      secretComment,
      type: 'shared',
    };

    const { response } = await this.#request(
      'PATCH',
      `/api/v3/secrets/raw/${encodeURIComponent(secretName)}`,
      body,
      [nextValue],
    );

    if (response.status === 404) {
      return this.setSecret(secretName, nextValue, metadata);
    }

    if (!response.ok) {
      throw new SecretProviderError(
        `FAIL_CLOSED: falha ao rotacionar segredo no Infisical (HTTP ${response.status}).`,
        {
          code: 'SECRET_PROVIDER_ROTATE_FAILED',
          status: 503,
          sensitiveValues: this.#sensitiveValues([nextValue]),
        },
      );
    }

    return {
      provider: 'infisical',
      synced: true,
      secretName,
      secretPath: this.#config.secretPath,
      environment: this.#config.environment,
    };
  }

  /**
   * @param {string} secretName
   * @returns {Promise<SecretWriteResult>}
   */
  async deleteSecret(secretName) {
    assertSecretName(secretName);
    const { response } = await this.#request(
      'DELETE',
      `/api/v3/secrets/raw/${encodeURIComponent(secretName)}`,
      {
        workspaceId: this.#config.projectId,
        environment: this.#config.environment,
        secretPath: this.#config.secretPath,
        type: 'shared',
      },
    );

    if (response.status !== 404 && !response.ok) {
      throw new SecretProviderError(
        `FAIL_CLOSED: falha ao remover segredo no Infisical (HTTP ${response.status}).`,
        {
          code: 'SECRET_PROVIDER_DELETE_FAILED',
          status: 503,
          sensitiveValues: this.#sensitiveValues(),
        },
      );
    }

    return {
      provider: 'infisical',
      synced: true,
      secretName,
      secretPath: this.#config.secretPath,
      environment: this.#config.environment,
    };
  }

  health() {
    return {
      provider: 'infisical',
      enabled: true,
      ready: this.#ready,
      failClosed: true,
      environment: this.#config.environment,
      secretPath: this.#config.secretPath,
    };
  }
}

/**
 * Resolve o provedor de segredos configurado via ambiente em modo fail-closed.
 * Em produção, qualquer configuração parcial de Infisical ou exigência explícita
 * (`ARKHE_SECRET_PROVIDER=infisical` / `ARKHE_SECRET_PROVIDER_REQUIRED=true`)
 * falha fechado se as credenciais estiverem ausentes ou inválidas.
 *
 * @param {Record<string, string | undefined>} [env]
 * @param {{ fetchImpl?: typeof fetch }} [options]
 * @returns {SecretProviderContract}
 */
export function resolveSecretProvider(env = process.env, options = {}) {
  const source = env ?? {};
  const rawMode = typeof source.ARKHE_SECRET_PROVIDER === 'string'
    ? source.ARKHE_SECRET_PROVIDER.trim().toLowerCase()
    : '';
  const required =
    source.ARKHE_SECRET_PROVIDER_REQUIRED === '1' ||
    String(source.ARKHE_SECRET_PROVIDER_REQUIRED || '').trim().toLowerCase() === 'true';
  const isProd = String(source.NODE_ENV || '').trim().toLowerCase() === 'production';
  const hasAnyInfisicalVar = INFISICAL_REQUIRED_ENV_KEYS.some(
    key => typeof source[key] === 'string' && source[key].trim().length > 0,
  );

  if (rawMode && !['infisical', 'local', 'disabled', 'none'].includes(rawMode)) {
    throw new SecretProviderError(
      `FAIL_CLOSED: provedor de segredos desconhecido "${rawMode}". Use "infisical" ou "local".`,
      {
        code: 'SECRET_PROVIDER_UNKNOWN',
        status: 503,
        sensitiveValues: [source.INFISICAL_CLIENT_SECRET],
      },
    );
  }

  if (required && (rawMode === 'local' || rawMode === 'disabled' || rawMode === 'none')) {
    throw new SecretProviderError(
      'FAIL_CLOSED: ARKHE_SECRET_PROVIDER_REQUIRED está ativo, mas o provedor externo foi desabilitado.',
      {
        code: 'SECRET_PROVIDER_REQUIRED',
        status: 503,
      },
    );
  }

  if (rawMode === 'infisical' || required || (isProd && hasAnyInfisicalVar)) {
    const config = parseInfisicalConfig(source);
    return assertSecretProviderContract(new InfisicalSecretProvider(config, options));
  }

  return assertSecretProviderContract(new LocalNoopSecretProvider());
}

/**
 * Executa o bootstrap fail-closed do provedor de segredos e valida conectividade
 * quando o Infisical está habilitado.
 *
 * @param {Record<string, string | undefined>} [env]
 * @param {{ fetchImpl?: typeof fetch }} [options]
 * @returns {Promise<{ provider: SecretProviderContract; health: SecretProviderHealth }>}
 */
export async function bootstrapSecretProvider(env = process.env, options = {}) {
  const provider = resolveSecretProvider(env, options);
  const health = await provider.bootstrap();
  return { provider, health };
}

