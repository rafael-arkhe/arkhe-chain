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

/**
 * Valida que a URL do Web Worker pertence à mesma origem (`self.location.origin`)
 * e encapsula a URL na política `TrustedScriptURL` singleton `arkhe-worker`
 * (criada uma única vez, sem `allow-duplicates`).
 */
export function createTrustedWorkerScriptUrl(
  _url: URL | string,
  _options: TrustedWorkerScriptUrlOptions = {},
): TrustedScriptURLLike | URL {
  throw new Error("FAIL_CLOSED: createTrustedWorkerScriptUrl ainda não implementado.");
}
