export const ARKHE_WORKER_TRUSTED_TYPES_POLICY_NAME = "arkhe-worker" as const;

export interface TrustedScriptURLLike {
  toString(): string;
}

export interface TrustedTypePolicyLike {
  readonly name: string;
  createScriptURL(input: string): TrustedScriptURLLike;
}

export interface TrustedTypePolicyFactoryLike {
  createPolicy(
    policyName: string,
    policyOptions: {
      createScriptURL?: (input: string) => string;
    },
  ): TrustedTypePolicyLike;
}

export interface TrustedWorkerScriptUrlOptions {
  /** Origem esperada para scripts de Web Worker (padrão: `self.location.origin`). */
  readonly expectedOrigin?: string;
  /** Fábrica Trusted Types customizada (útil para testes). Padrão: `globalThis.trustedTypes`. */
  readonly trustedTypesFactory?: TrustedTypePolicyFactoryLike | null;
}

const policyCache = new WeakMap<
  TrustedTypePolicyFactoryLike,
  TrustedTypePolicyLike
>();

function resolveExpectedOrigin(explicitOrigin?: string): string {
  if (explicitOrigin !== undefined) {
    const trimmed = explicitOrigin.trim();
    if (!trimmed || trimmed === "null") {
      throw new Error(
        "Origem esperada inválida para política Trusted Types arkhe-worker.",
      );
    }
    return new URL(trimmed).origin;
  }

  const globalObj = globalThis as unknown as {
    location?: { origin?: string };
  };
  const runtimeOrigin = globalObj.location?.origin;
  if (!runtimeOrigin || runtimeOrigin === "null") {
    throw new Error(
      "FAIL_CLOSED: self.location.origin indisponível para validar origem do Web Worker.",
    );
  }
  return runtimeOrigin;
}

function assertSameOriginWorkerUrl(
  url: URL | string,
  expectedOrigin: string,
): URL {
  const parsed =
    url instanceof URL ? new URL(url.href) : new URL(url, expectedOrigin);

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(
      `Protocolo não permitido para Web Worker na política ${ARKHE_WORKER_TRUSTED_TYPES_POLICY_NAME}: "${parsed.protocol}".`,
    );
  }

  if (parsed.origin !== expectedOrigin) {
    throw new Error(
      `Origem de script de Web Worker não permitida pela política ${ARKHE_WORKER_TRUSTED_TYPES_POLICY_NAME}: esperado "${expectedOrigin}", recebido "${parsed.origin}".`,
    );
  }

  return parsed;
}

function resolveTrustedTypesFactory(
  explicitFactory?: TrustedTypePolicyFactoryLike | null,
): TrustedTypePolicyFactoryLike | null {
  if (explicitFactory !== undefined) {
    return explicitFactory;
  }
  const globalObj = globalThis as unknown as {
    trustedTypes?: TrustedTypePolicyFactoryLike;
  };
  if (
    globalObj.trustedTypes &&
    typeof globalObj.trustedTypes.createPolicy === "function"
  ) {
    return globalObj.trustedTypes;
  }
  return null;
}

function getOrCreateArkheWorkerPolicy(
  factory: TrustedTypePolicyFactoryLike,
  expectedOrigin: string,
): TrustedTypePolicyLike {
  const cached = policyCache.get(factory);
  if (cached) {
    return cached;
  }
  const policy = factory.createPolicy(ARKHE_WORKER_TRUSTED_TYPES_POLICY_NAME, {
    createScriptURL(input: string): string {
      return assertSameOriginWorkerUrl(input, expectedOrigin).href;
    },
  });
  policyCache.set(factory, policy);
  return policy;
}

/**
 * Valida que a URL do Web Worker pertence à mesma origem (`self.location.origin`)
 * e encapsula a URL na política `TrustedScriptURL` singleton `arkhe-worker`
 * (criada uma única vez, sem `allow-duplicates`).
 */
export function createTrustedWorkerScriptUrl(
  url: URL | string,
  options: TrustedWorkerScriptUrlOptions = {},
): TrustedScriptURLLike | URL {
  const expectedOrigin = resolveExpectedOrigin(options.expectedOrigin);
  const validatedUrl = assertSameOriginWorkerUrl(url, expectedOrigin);
  const factory = resolveTrustedTypesFactory(options.trustedTypesFactory);

  if (!factory) {
    return validatedUrl;
  }

  const policy = getOrCreateArkheWorkerPolicy(factory, expectedOrigin);
  return policy.createScriptURL(validatedUrl.href);
}
