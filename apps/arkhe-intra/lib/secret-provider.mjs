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
