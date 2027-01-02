/**
 * Contrato compartilhado fail-closed para validação de hosts loopback (`*.localhost`,
 * RFC 6761 + W3C Secure Contexts) e guarda contra proxy de superfícies terceiras
 * na mesma origem do Canvas (`SA-I13` / `OpenHands#16492`).
 *
 * Paridade canônica com `arkhe-ui/src/app/agi-shell-contract.ts`.
 */

export const AGI_LOCALHOST_RESOLVER_NOTE_PT_BR =
  'Browsers resolvem subdomínios *.localhost nativamente (RFC 6761 + W3C Secure Contexts); ferramentas CLI/OS (curl, Node, Rust, Python em Linux/Docker) dependem do resolver do sistema operacional (systemd-resolved ou /etc/hosts).';

export const FORBIDDEN_SAME_ORIGIN_THIRD_PARTY_PROXY_PREFIXES = Object.freeze([
  '/vscode',
  '/code-server',
  '/ide-proxy',
  '/jupyter',
  '/rstudio',
  '/ide',
  '/third-party',
  '/proxy',
  '/_proxy',
]);

const LOOPBACK_DIRECT_HOSTS = new Set(['127.0.0.1', 'localhost', '::1', '[::1]']);
const RFC1123_DNS_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const MAX_DNS_HOSTNAME_LENGTH = 253;

/**
 * Predicado canônico fail-closed para hosts de loopback (RFC 6761 + W3C Secure Contexts).
 * Aceita `127.0.0.1`, `::1`, `[::1]`, `localhost` e subdomínios válidos `*.localhost`
 * (ex.: `bitllm.localhost`, `node1.p2p.localhost`, `ws-local.localhost`).
 * Rejeita spoofing (`localhost.evil.com`, `localhost.attacker.tld`), trailing dot
 * (`*.localhost.`), rótulos inválidos e IPs externos (`192.168.1.1`, `0.0.0.0`).
 *
 * @param {string} host
 * @returns {boolean}
 */
export function isAllowedLoopbackHost(host) {
  if (typeof host !== 'string' || host.length === 0 || host !== host.trim()) {
    return false;
  }
  const normalized = host.toLowerCase();
  if (LOOPBACK_DIRECT_HOSTS.has(normalized)) {
    return true;
  }
  if (!normalized.endsWith('.localhost') || normalized.length > MAX_DNS_HOSTNAME_LENGTH) {
    return false;
  }
  const subdomainPrefix = normalized.slice(0, -'.localhost'.length);
  if (subdomainPrefix.length === 0) {
    return false;
  }
  return subdomainPrefix.split('.').every((label) => RFC1123_DNS_LABEL_RE.test(label));
}

/**
 * Detecta rotas/proxies de superfícies terceiras (ex.: `/vscode`, `/code-server`, `/proxy`)
 * montadas na mesma origem do Canvas (`SA-I13` / `OpenHands#16492`).
 *
 * @param {string} pathname
 * @returns {boolean}
 */
export function isForbiddenCanvasProxyPath(pathname) {
  if (typeof pathname !== 'string' || pathname.trim().length === 0) {
    return false;
  }
  let decoded = pathname.trim();
  try {
    decoded = decodeURIComponent(decoded);
  } catch {
    return true;
  }
  const normalized = `/${decoded.replace(/^\/+/, '').replace(/\/+/g, '/').toLowerCase()}`;
  return FORBIDDEN_SAME_ORIGIN_THIRD_PARTY_PROXY_PREFIXES.some(
    (prefix) => normalized === prefix || normalized.startsWith(`${prefix}/`),
  );
}
