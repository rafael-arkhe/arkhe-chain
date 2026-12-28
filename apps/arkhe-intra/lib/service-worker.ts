export const ROOT_SW_URL = '/sw.js';
export const ROOT_SW_SCOPE = '/';
export const ROOT_SW_POLICY_NAME = 'app-html';

interface TrustedScriptURLPolicy {
  createScriptURL(input: string): unknown;
}

interface TrustedTypesFactoryLike {
  createPolicy(
    name: string,
    rules: { createScriptURL(input: string): string },
  ): TrustedScriptURLPolicy;
}

let rootScriptUrlPolicy: TrustedScriptURLPolicy | null = null;
let registrationPromise: Promise<ServiceWorkerRegistration | null> | null = null;

function getTrustedTypesFactory(): TrustedTypesFactoryLike | null {
  if (typeof window === 'undefined') return null;
  const factory = (window as unknown as { trustedTypes?: TrustedTypesFactoryLike }).trustedTypes;
  if (factory && typeof factory.createPolicy === 'function') {
    return factory;
  }
  return null;
}

function getRootScriptUrlPolicy(): TrustedScriptURLPolicy | null {
  if (rootScriptUrlPolicy) return rootScriptUrlPolicy;
  const trustedTypes = getTrustedTypesFactory();
  if (!trustedTypes) return null;
  rootScriptUrlPolicy = trustedTypes.createPolicy('app-html', {
    createScriptURL(input: string): string {
      if (input !== ROOT_SW_URL) {
        throw new TypeError(
          `URL de Service Worker não permitida pela política app-html: ${input}`,
        );
      }
      return input;
    },
  });
  return rootScriptUrlPolicy;
}

export function createRootServiceWorkerUrl(): unknown {
  const policy = getRootScriptUrlPolicy();
  return policy ? policy.createScriptURL(ROOT_SW_URL) : ROOT_SW_URL;
}

export async function registerRootServiceWorker(): Promise<ServiceWorkerRegistration | null> {
  if (
    typeof window === 'undefined' ||
    typeof navigator === 'undefined' ||
    !navigator.serviceWorker ||
    typeof navigator.serviceWorker.register !== 'function'
  ) {
    return null;
  }
  if (registrationPromise) return registrationPromise;
  registrationPromise = (async () => {
    try {
      const scriptUrl = createRootServiceWorkerUrl();
      const registration = await navigator.serviceWorker.register(
        scriptUrl as string,
        {
          scope: ROOT_SW_SCOPE,
          updateViaCache: 'none',
        },
      );
      return registration;
    } catch (error) {
      registrationPromise = null;
      if (error instanceof TypeError) {
        throw error;
      }
      return null;
    }
  })();
  return registrationPromise;
}

/**
 * Redefine o estado singleton apenas para testes unitários isolados.
 */
export function resetRootServiceWorkerStateForTests(): void {
  rootScriptUrlPolicy = null;
  registrationPromise = null;
}
