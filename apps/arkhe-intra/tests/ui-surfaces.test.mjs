import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import {
  aggregateQueryPanelStates,
  ApiError,
  api,
  buildCertificateExportHref,
  buildInviteRegistrationLink,
  buildLoginRedirectHref,
  buildRecoveryLink,
  CLIPBOARD_UNAVAILABLE_ERROR,
  CLIPBOARD_WRITE_ERROR,
  copyTextToClipboard,
  extractInviteTokenFromHash,
  formatApiStatusFallbackMessage,
  formatUiError,
  INTRA_RECOVERY_SHORTCUTS,
  isAbortError,
  MAX_GOVERNANCE_PEM_BYTES,
  parseApiResponsePayload,
  PEM_KEY_EMPTY_ERROR,
  PEM_KEY_MAX_BYTES_ERROR,
  readValidatedPemFile,
  resetFormFileInput,
  resolveApiErrorMessage,
  resolveCredentialsTab,
  resolveGovernanceAccessState,
  resolveHomeDashboardState,
  resolveSessionBootstrapState,
  resolveShellStatusBannerState,
  resolveTotpSectionState,
  shouldSubmitAssistantShortcut,
  UI_ERROR_FALLBACK,
  validateRecoveryPasswordPair,
} from '../lib/client.ts';
import {
  buildHomeMetricCards,
  HOME_METRIC_ROUTES,
  resolveHomeViewState,
} from '../lib/home-view-state.mjs';
import { canAccessRoute, ROUTE_ACCESS } from '../lib/types.ts';
import {
  advanceRpcIdempotencyStep,
  buildConformanceReport,
  buildUsfAuditArtifactBundle,
  buildUsfViewHref,
  buildXcfReviewSummaryJson,
  detectDependencyCycles,
  evaluateTemporaryCleanup,
  filterUsfLabs,
  filterUsfNegVectors,
  filterXcfFindings,
  hasActiveUsfListFilters,
  reconcileQuarantineRecord,
  resolveNextUsfTabIndex,
  resolveUsfConnectivityTauState,
  resolveUsfViewId,
  USF_OFFLINE_HOLD_REASON_CODE,
  simulateAtomicPublish,
  simulateExecutionEscape,
  simulateRpcCrashUnknown,
  simulateRpcValidation,
  simulateTrustAction,
  CANONICAL_USF_AC_MATRIX,
  CANONICAL_USF_LAB_CATALOG,
  SCHEMA_USF_AC_MATRIX_TELEMETRY_V1,
  TELEMETRY_FRESHNESS_LABELS_PT_BR,
  USF_AC_MATRIX_AUTHORITY_NOTICE,
  USF_AC_MATRIX_FREEZE_GATE_LABEL,
  USF_AC_MATRIX_ORIGINAL_RC4_STATUS_LABEL,
  USF_CONFINEMENT_DIMENSIONS,
  USF_CONFORMANCE_PROFILES,
  USF_FHS_MATRIX,
  USF_FREEZE_GATE_STATUS,
  USF_FS_TESTS,
  USF_INITIAL_LEASES,
  USF_INITIAL_QUARANTINE,
  USF_INITIAL_SYSCALL_TRACE,
  USF_LAB_BY_ID,
  USF_LABS,
  USF_LOGICAL_HIERARCHY,
  USF_NEG_VECTORS,
  USF_NO_SECURITY_AUTHORITY_LABEL,
  USF_ORIGINAL_RC4_SOURCE_STATUS,
  USF_P7_BRIDGE_SCHEMA_VERSION,
  USF_POLICY_ENGINE_ID,
  USF_PRINCIPALS,
  USF_RPC_CRITERIA,
  USF_RPC_ERROR_CODES,
  USF_RPC_IDEM_STEPS,
  USF_TRUST_CRITERIA,
  USF_TRUST_DOMAINS,
  USF_VIEW_BY_ID,
  USF_VIEWS,
  USF_XCF_BY_ID,
  USF_XCF_FINDINGS,
  validateInterfaceContractI5,
} from '../lib/usf-studio.ts';
import {
  assertLocalLoopbackUrl,
  buildCitationEvidencePayload,
  canDispatchCognitivePrompt,
  COGNITIVE_RUNTIMES,
  consumeCognitiveSseStream,
  createInitialRuntimeHealthMap,
  createInitialTurnState,
  filterWormGraphEdges,
  isLocalLoopbackUrl,
  parseCognitiveStreamEvent,
  reduceCognitiveStreamState,
} from '../lib/cognitive-stream.ts';
import {
  canonicalizeUsfJcs,
  computeUsfAcMatrixJcsSha256,
  evaluateUsfAcMatrixTelemetryJson,
  isNonPlaceholderSha256Digest,
  isPlaceholderSha256Digest,
  usfRepositorySnapshot,
} from '../lib/development.mjs';
import {
  REQUIRED_UI_ELEMENT_SYMBOLS,
  resolveVendoredUiTarball,
  verifyArkheUiTarball,
} from '../../../scripts/verify_arkhe_ui_tarball.mjs';

function makeTestSha256Digest(label) {
  return `sha256:${createHash('sha256').update(label).digest('hex')}`;
}

const root = fileURLToPath(new URL('..', import.meta.url));
const repoRoot = fileURLToPath(new URL('../../..', import.meta.url));
const uiTarball = resolveVendoredUiTarball(repoRoot);

function readFromUiTarball(memberPath) {
  return execFileSync('tar', ['-xOzf', uiTarball, memberPath], { encoding: 'utf8' });
}

function findUiTarballEntry(pattern) {
  const entries = execFileSync('tar', ['-tzf', uiTarball], { encoding: 'utf8' }).split('\n');
  const match = entries.find((entry) => pattern.test(entry));
  assert.ok(match, `vendored @arkhe/ui tarball missing entry matching ${pattern}`);
  return match;
}

function collectTsx(dir) {
  const files = [];
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    if (statSync(full).isDirectory()) files.push(...collectTsx(full));
    else if (full.endsWith('.tsx')) files.push(full);
  }
  return files;
}

function collectIntraSourceFiles(dir) {
  const files = [];
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    if (statSync(full).isDirectory()) {
      files.push(...collectIntraSourceFiles(full));
    } else if (/\.(?:ts|tsx|mjs|js|mts)$/.test(full)) {
      files.push(full);
    }
  }
  return files;
}

/**
 * Extrai todos os elementos JSX `<CopyButton ... />` respeitando aninhamento de chaves `{...}`
 * e literais de string para não interromper em `=>` dentro de callbacks.
 *
 * @param {string} source
 * @returns {Array<{ tag: string, line: number }>}
 */
function extractCopyButtonTags(source) {
  const tags = [];
  const marker = '<CopyButton';
  let cursor = 0;
  while (cursor < source.length) {
    const start = source.indexOf(marker, cursor);
    if (start === -1) break;
    const nextChar = source[start + marker.length];
    if (nextChar && !/[\s/>]/.test(nextChar)) {
      cursor = start + marker.length;
      continue;
    }
    const line = source.slice(0, start).split('\n').length;
    let i = start + marker.length;
    let braceDepth = 0;
    let quote = null;
    while (i < source.length) {
      const ch = source[i];
      if (quote) {
        if (ch === '\\') {
          i += 2;
          continue;
        }
        if (ch === quote) quote = null;
        i += 1;
        continue;
      }
      if (ch === "'" || ch === '"' || ch === '`') {
        quote = ch;
        i += 1;
        continue;
      }
      if (ch === '{') {
        braceDepth += 1;
        i += 1;
        continue;
      }
      if (ch === '}') {
        braceDepth = Math.max(0, braceDepth - 1);
        i += 1;
        continue;
      }
      if (braceDepth === 0 && ch === '/' && source[i + 1] === '>') {
        tags.push({ tag: source.slice(start, i + 2), line });
        i += 2;
        break;
      }
      i += 1;
    }
    cursor = i;
  }
  return tags;
}

/**
 * Valida estaticamente os contratos transversais de superfície UI em `apps/arkhe-intra/`:
 * 1. Toda chamada a `triggerBlobDownload(...)` e `downloadPrivateKey(...)` deve verificar o retorno booleano.
 * 2. Nenhuma chamada inline a `URL.createObjectURL(` é permitida em `app/`, `components/` ou `lib/` (usar `@arkhe/offline-web-policy/blob-download`).
 * 3. Todo `<CopyButton>` com `onCopySuccess` deve também declarar `onCopyError`.
 * 4. Nenhum digest pode ser truncado manualmente com `.slice(...)...` (usar `<Digest compact>`).
 *
 * @param {string} source
 * @param {string} label
 * @returns {Array<{ rule: 'triggerBlobDownload' | 'downloadPrivateKey' | 'inlineCreateObjectUrl' | 'copyButtonError' | 'digestSlice', file: string, line: number, snippet: string }>}
 */
function auditIntraSurfaceContracts(source, label) {
  const violations = [];
  const lines = source.split('\n');

  for (let idx = 0; idx < lines.length; idx += 1) {
    const rawLine = lines[idx];
    const lineNum = idx + 1;
    const prevLine = idx > 0 ? lines[idx - 1].trim() : '';

    for (const [fnName, rule] of [
      ['triggerBlobDownload(', 'triggerBlobDownload'],
      ['downloadPrivateKey(', 'downloadPrivateKey'],
    ]) {
      const callIdx = rawLine.indexOf(fnName);
      if (callIdx !== -1) {
        const prefix = rawLine.slice(0, callIdx);
        const trimmedPrefix = prefix.trim();
        if (!trimmedPrefix.startsWith('//') && !rawLine.trim().startsWith('*') && !/\bfunction\s+$/.test(prefix)) {
          const consumesReturn =
            /(?:=|return|\(|!|&&|\|\||\?|:)\s*$/.test(trimmedPrefix) ||
            (trimmedPrefix === '' && /(?:=|return|\(|!|&&|\|\||\?|:)\s*$/.test(prevLine));
          if (!consumesReturn) {
            violations.push({
              rule,
              file: label,
              line: lineNum,
              snippet: rawLine.trim(),
            });
          }
        }
      }
    }

    const createObjectUrlIdx = rawLine.indexOf('URL.createObjectURL(');
    if (createObjectUrlIdx !== -1) {
      const prefix = rawLine.slice(0, createObjectUrlIdx).trim();
      if (!prefix.startsWith('//') && !rawLine.trim().startsWith('*')) {
        violations.push({
          rule: 'inlineCreateObjectUrl',
          file: label,
          line: lineNum,
          snippet: rawLine.trim(),
        });
      }
    }

    const digestSliceRe = /\b[A-Za-z0-9_.]*(?:digest|sha256)[A-Za-z0-9_.]*\s*\.\s*slice\s*\([^)]*\)\s*\}?\s*\.\.\./gi;
    for (const match of rawLine.matchAll(digestSliceRe)) {
      violations.push({
        rule: 'digestSlice',
        file: label,
        line: lineNum,
        snippet: match[0],
      });
    }
  }

  for (const { tag, line } of extractCopyButtonTags(source)) {
    if (/\bonCopySuccess\s*=/.test(tag) && !/\bonCopyError\s*=/.test(tag)) {
      violations.push({
        rule: 'copyButtonError',
        file: label,
        line,
        snippet: tag.split('\n')[0].trim(),
      });
    }
  }

  return violations;
}

test('UI surfaces: shared design system, isolated surfaces, redirects, and offline CSP', () => {
  const tsxFiles = [...collectTsx(join(root, 'app')), ...collectTsx(join(root, 'components'))];
  for (const file of tsxFiles) {
    const text = readFileSync(file, 'utf8');
    assert.equal(
      /className="[^"]*(?:^|\s)card(?:\s|")/.test(text),
      false,
      `orphan .card class found in ${file}; Intra uses .panel`,
    );
  }

  const devPage = readFileSync(join(root, 'app/desenvolvimento/page.tsx'), 'utf8');
  assert.match(devPage, /governancePem/);
  assert.match(devPage, /reviewerPem/);
  assert.equal(/\bconst \[pem,/.test(devPage), false, 'PEM state must be isolated per role');

  const layout = readFileSync(join(root, 'app/layout.tsx'), 'utf8');
  assert.match(layout, /@arkhe\/ui\/tokens\.css/);
  assert.match(layout, /@arkhe\/ui\/styles\/base\.css/);
  assert.doesNotMatch(layout, /cockpit\.css/);

  const shell = readFileSync(join(root, 'components/shell.tsx'), 'utf8');
  for (const route of ['/desenvolvimento', '/avaliacoes']) {
    assert.ok(shell.includes(`'${route}'`), `Shell navigation missing ${route}`);
  }
  assert.match(shell, /AppLauncher/);
  assert.equal(shell.includes("'/cockpit'"), false, 'Cockpit showcase must not be in Core nav');
  assert.equal(shell.includes("'/enterprise'"), false, 'Enterprise moved to standalone app');
  assert.equal(shell.includes("'/govtech'"), false, 'GovTech moved to standalone app');
  assert.equal(shell.includes('gov-account-bar'), false, 'Legacy GovTech bypass must be removed');

  assert.equal(existsSync(join(root, 'components/bench-modal.tsx')), false, 'bench-modal.tsx must be removed');
  assert.equal(existsSync(join(root, 'app/cockpit')), false, '/cockpit route must be removed from Core');
  assert.equal(existsSync(join(root, 'app/enterprise')), false, '/enterprise route must be removed from Core');
  assert.equal(existsSync(join(root, 'app/govtech')), false, '/govtech route must be removed from Core');

  const nextConfig = readFileSync(join(root, 'next.config.mjs'), 'utf8');
  assert.match(nextConfig, /source:\s*'\/enterprise'/);
  assert.match(nextConfig, /source:\s*'\/govtech'/);

  // Verify accessible focus rings, input border tokens, AppLauncher, and PIX main landmark
  const baseCss = readFromUiTarball('package/dist/styles/base.css');
  const govtechCss = readFromUiTarball('package/dist/styles/govtech.css');
  assert.equal(/outline\s*:\s*(?:0|none)\b/.test(baseCss), false, 'base.css must not suppress focus outlines with outline: 0 or outline: none');
  assert.equal(/outline\s*:\s*(?:0|none)\b/.test(govtechCss), false, 'govtech.css must not suppress focus outlines with outline: 0 or outline: none');
  assert.ok(baseCss.includes('var(--arkhe-outline)'), 'base.css must bind secondary controls to --arkhe-outline');
  assert.ok(baseCss.includes('var(--arkhe-focus-ring)'), 'base.css must use --arkhe-focus-ring');
  assert.ok(baseCss.includes('var(--arkhe-focus-halo)'), 'base.css must use --arkhe-focus-halo');
  assert.ok(govtechCss.includes('var(--arkhe-input-border)'), 'govtech.css must bind filter/field inputs to --arkhe-input-border');

  const pixPage = readFileSync(join(root, 'app/verificar/pix/page.tsx'), 'utf8');
  const pixVerifier = readFileSync(join(root, 'components/pix-verifier.tsx'), 'utf8');
  assert.ok(pixPage.includes('<PublicMain className="e02-page">'), '/verificar/pix must wrap content in <PublicMain className="e02-page">');
  assert.equal(pixVerifier.includes('<main'), false, 'PixVerifier must remain a section to avoid nested <main> landmarks');

  const benchResult = readFileSync(join(root, 'components/bench-result.tsx'), 'utf8');
  assert.equal(benchResult.includes("'pass'"), false, 'Bancada must not define a pass tone');

  const offlineGov = readFileSync(join(root, 'public/govtech/offline.html'), 'utf8');
  assert.ok(offlineGov.includes("connect-src 'none'"));
  assert.ok(offlineGov.includes('focus-visible'));
});

test('WCAG 2.2: high-contrast input borders, visible focus rings, AppLauncher menu keys, and PIX main landmark', () => {
  const canonicalTokensCss = readFileSync(join(repoRoot, 'packages/tokens/dist/tokens.css'), 'utf8');
  const uiTokensCss = readFromUiTarball('package/dist/tokens.css');
  assert.ok(canonicalTokensCss.includes('--arkhe-border-strong: var(--border-control);'), '@arkhe/tokens must bind --arkhe-border-strong to --border-control');
  assert.ok(canonicalTokensCss.includes('--arkhe-text-muted: var(--text-muted);'), '@arkhe/tokens must bind --arkhe-text-muted to --text-muted');
  assert.ok(canonicalTokensCss.includes('--arkhe-input-border: var(--border-control);'), '@arkhe/tokens must bind --arkhe-input-border to --border-control');
  assert.ok(uiTokensCss.includes('--color-border-strong: var(--arkhe-border-strong);'), '@arkhe/ui tokens.css must bind --color-border-strong to --arkhe-border-strong');
  assert.ok(uiTokensCss.includes('--color-border: var(--arkhe-border);'), '@arkhe/ui tokens.css must preserve decorative --color-border');

  const extractTokenHex = (tokenName) => {
    const match = canonicalTokensCss.match(new RegExp(`${tokenName}:\\s*(#[0-9a-fA-F]{6});`));
    assert.ok(match, `canonical tokens.css must define ${tokenName} as a 6-digit hex color`);
    return match[1];
  };
  const relativeLuminance = (hex) => {
    const channels = [1, 3, 5].map((idx) => {
      const value = parseInt(hex.slice(idx, idx + 2), 16) / 255;
      return value <= 0.03928 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4;
    });
    return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2];
  };
  const contrastRatio = (hexA, hexB) => {
    const lumA = relativeLuminance(hexA);
    const lumB = relativeLuminance(hexB);
    return (Math.max(lumA, lumB) + 0.05) / (Math.min(lumA, lumB) + 0.05);
  };
  const darkSurfaceHex = extractTokenHex('--palette-arkhe-canvas');
  const lightSurfaceHex = extractTokenHex('--palette-neutral-50');
  const darkTextMutedHex = extractTokenHex('--palette-neutral-450');
  const lightTextMutedHex = extractTokenHex('--palette-neutral-600');
  const borderControlHex = extractTokenHex('--palette-neutral-500');
  assert.match(canonicalTokensCss, /--text-muted:\s*var\(--palette-neutral-450\);/);
  assert.match(canonicalTokensCss, /--text-muted:\s*var\(--palette-neutral-600\);/);
  assert.match(canonicalTokensCss, /--border-control:\s*var\(--palette-neutral-500\);/);
  assert.ok(contrastRatio(darkTextMutedHex, darkSurfaceHex) >= 3.0, '--arkhe-text-muted dark must preserve >= 3:1 contrast');
  assert.ok(contrastRatio(lightTextMutedHex, lightSurfaceHex) >= 3.0, '--arkhe-text-muted light must preserve >= 3:1 contrast on light surface');
  assert.ok(contrastRatio(lightTextMutedHex, '#ffffff') >= 3.0, '--arkhe-text-muted light must preserve >= 3:1 contrast on white');
  assert.ok(contrastRatio(borderControlHex, darkSurfaceHex) >= 3.0, '--border-control must preserve >= 3:1 contrast on dark surface');
  assert.ok(contrastRatio(borderControlHex, lightSurfaceHex) >= 3.0, '--border-control must preserve >= 3:1 contrast on light surface');
  assert.ok(contrastRatio(borderControlHex, '#ffffff') >= 3.0, '--border-control must preserve >= 3:1 contrast on white');

  const baseCss = readFromUiTarball('package/dist/styles/base.css');
  assert.match(baseCss, /input:not\(\[type="checkbox"\]\),\s*select,\s*textarea\s*\{[^}]*border:\s*1px solid var\(--arkhe-(?:text-muted|input-border)\)/);
  assert.match(baseCss, /\.global-search\s*\{[^}]*border:\s*1px solid var\(--arkhe-(?:text-muted|input-border)\)/);
  assert.match(baseCss, /\.filter\s*\{[^}]*border:\s*1px solid var\(--arkhe-(?:text-muted|input-border)\)/);
  assert.equal(
    /\.global-search input:focus-visible,\s*\.filter input:focus-visible\s*\{\s*outline:\s*0\s*\}/.test(baseCss),
    false,
    'base.css must not strip focus outlines from search and filter inputs',
  );
  assert.match(
    baseCss,
    /\.global-search:focus-within,\s*\.filter:focus-within\s*\{[^}]*outline:\s*3px solid var\(--arkhe-focus-ring\);[^}]*box-shadow:\s*0 0 0 2px var\(--arkhe-focus-halo\);/,
    'base.css must render a dual-ring focus-within outline on search and filter wrappers',
  );
  assert.match(baseCss, /\.library-tools \.filter\s*\{[^}]*border-color:\s*var\(--arkhe-(?:text-muted|input-border)\)/);
  assert.match(baseCss, /\.compact-label select\s*\{[^}]*border-color:\s*var\(--arkhe-(?:text-muted|input-border)\)/);
  assert.match(baseCss, /\.chat textarea\s*\{[^}]*border-color:\s*var\(--arkhe-(?:text-muted|input-border)\)/);
  assert.match(baseCss, /\.login-form input\s*\{[^}]*border-color:\s*var\(--arkhe-(?:text-muted|input-border)\)/);

  const govtechCss = readFromUiTarball('package/dist/styles/govtech.css');
  assert.equal(
    /\.gov-filters input\s*\{[^}]*outline:\s*none/.test(govtechCss),
    false,
    'govtech.css must not set outline: none on .gov-filters input',
  );
  assert.match(
    govtechCss,
    /\.gov-filters\s*>\s*label:focus-within\s*\{[^}]*outline:\s*3px solid var\(--arkhe-focus-ring\);[^}]*box-shadow:\s*0 0 0 2px var\(--arkhe-focus-halo\);/,
    'govtech.css must render a dual-ring focus-within outline on .gov-filters > label',
  );

  const devCss = readFileSync(join(root, 'app/development.css'), 'utf8');
  assert.match(devCss, /\.development-panel textarea,\.development-panel select\{[^}]*border:1px solid var\(--arkhe-input-border\)/);
  assert.match(devCss, /\.bench-compose textarea\{[^}]*border:1px solid var\(--arkhe-input-border\)/);

  const shellChunk = findUiTarballEntry(/^package\/dist\/shell-[^/]+\.js$/);
  const appLauncher = readFromUiTarball(shellChunk);
  for (const key of ['ArrowDown', 'ArrowUp', 'Home', 'End', 'Escape']) {
    assert.ok(appLauncher.includes(`"${key}"`), `AppLauncher surface switcher must handle ${key}`);
  }
  assert.match(appLauncher, /\.current\?\.focus\(\)/, 'AppLauncher must restore focus on Escape');

  const pixPage = readFileSync(join(root, 'app/verificar/pix/page.tsx'), 'utf8');
  assert.ok(pixPage.includes('<PublicMain className="e02-page">'), '/verificar/pix must render via <PublicMain className="e02-page"> landmark wrapper');
  assert.equal((pixPage.match(/<main\b/g) || []).length, 0, '/verificar/pix must not duplicate <main> outside PublicMain');

  const pixVerifier = readFileSync(join(root, 'components/pix-verifier.tsx'), 'utf8');
  assert.equal(pixVerifier.includes('<main'), false, 'PixVerifier must not render <main> to avoid nested landmarks');

  const enterpriseRecibos = readFileSync(join(repoRoot, 'apps/arkhe-enterprise/app/recibos/page.tsx'), 'utf8');
  assert.equal(enterpriseRecibos.includes('<main'), false, 'Enterprise /recibos must not render a nested <main> inside Shell');

  const billingPage = readFileSync(join(root, 'app/faturamento/page.tsx'), 'utf8');
  assert.ok(billingPage.includes("api<BillingState>('billing')"), '/faturamento must load GET /api/billing');
  assert.ok(billingPage.includes("billing/plans"), '/faturamento must load GET /api/billing/plans');
  assert.ok(billingPage.includes("billing/checkout"), '/faturamento must wire POST /api/billing/checkout');
  assert.ok(billingPage.includes("billing/portal"), '/faturamento must wire POST /api/billing/portal');
  assert.ok(billingPage.includes("from '@/lib/billing-view'"), '/faturamento must import pure helpers from lib/billing-view');
  assert.ok(billingPage.includes('resolvePanelState'), '/faturamento must gate panels via resolvePanelState');
  assert.ok(billingPage.includes('aggregateMonthlySeries'), '/faturamento must aggregate monthly series via aggregateMonthlySeries');
  assert.ok(billingPage.includes('buildStripePath'), '/faturamento must build Stripe SVG paths via buildStripePath');
  assert.ok(billingPage.includes('computeQuotaBarSegments'), '/faturamento must normalize quota bars via computeQuotaBarSegments');
  assert.ok(billingPage.includes('&refresh=true'), '/faturamento must send refresh=true on manual reconciliation');
  assert.equal(billingPage.includes('&refresh=1'), false, '/faturamento must not send mismatched refresh=1');
  assert.ok(billingPage.includes('alertsHydrated'), '/faturamento must track alert form hydration');
  assert.ok(billingPage.includes('Tentar novamente'), '/faturamento must render retry actions on panel errors');
  assert.equal(existsSync(join(root, 'app/faturamento/faturamento.css')), false, 'orphaned faturamento.css must be deleted');
  const layoutSrc = readFileSync(join(root, 'app/layout.tsx'), 'utf8');
  assert.equal((layoutSrc.match(/import '\.\/auditoria\.css';/g) || []).length, 1, 'layout.tsx must import ./auditoria.css once');

  const shellSrc = readFileSync(join(root, 'components/shell.tsx'), 'utf8');
  assert.ok(shellSrc.includes("'/faturamento'"), 'Shell must include /faturamento nav link');
  assert.ok(shellSrc.includes('canAccessRoute(href, user.data?.role)'), 'Shell must gate nav links via canAccessRoute RBAC');

  const clientSrc = readFileSync(join(root, 'lib/client.ts'), 'utf8');
  assert.ok(clientSrc.includes('class ApiError'), 'client.ts must export ApiError preserving HTTP status');
  assert.ok(clientSrc.includes('response.status'), 'client.ts must attach response.status to thrown error');

  const docDetailSrc = readFileSync(join(root, 'components/document-detail.tsx'), 'utf8');
  assert.ok(docDetailSrc.includes('errorStatus === 402'), 'document-detail.tsx must detect HTTP 402');
  assert.ok(docDetailSrc.includes('href="/faturamento"'), 'document-detail.tsx 402 notice must link to /faturamento');
});

test('Bancada Arkhe: owner-gated navigation, read-only reference, no composer, external links, or BenchModal', () => {
  const shellSrc = readFileSync(join(root, 'components/shell.tsx'), 'utf8');
  assert.equal(
    shellSrc.includes("'/bancada'"),
    false,
    'Shell navigation must not expose /bancada directly in the sidebar menu',
  );

  assert.equal(
    existsSync(join(root, 'components/bench-modal.tsx')),
    false,
    'BenchModal component must be removed',
  );

  const bancadaPage = readFileSync(join(root, 'app/bancada/page.tsx'), 'utf8');
  const camadaPage = readFileSync(join(root, 'app/bancada/[camada]/page.tsx'), 'utf8');

  for (const [label, src] of [
    ['/bancada', bancadaPage],
    ['/bancada/[camada]', camadaPage],
  ]) {
    assert.ok(
      src.includes('buildBancadaRedirectUrl'),
      `${label} must redirect via buildBancadaRedirectUrl`,
    );
    assert.equal(src.includes('BenchModal'), false, `${label} must not reference BenchModal`);
    assert.equal(src.includes('Ver função'), false, `${label} must not render Ver função button`);
    assert.equal(src.includes('Abrir função'), false, `${label} must not render Abrir função button`);
    assert.equal(src.includes('opencode.ai'), false, `${label} must not link to opencode.ai`);
    assert.equal(src.includes('cursor.com'), false, `${label} must not link to cursor.com`);
    assert.equal(src.includes('learn.chatgpt.com'), false, `${label} must not link to learn.chatgpt.com`);
  }

  assert.equal(bancadaPage.includes('<form'), false, '/bancada must not render a proposal form');
  assert.equal(bancadaPage.includes('<textarea'), false, '/bancada must not render a proposal textarea');
  assert.equal(bancadaPage.includes('submitProposal'), false, '/bancada must not include submitProposal');
  assert.equal(bancadaPage.includes('presets'), false, '/bancada must not include proposal presets');

  const benchResult = readFileSync(join(root, 'components/bench-result.tsx'), 'utf8');
  assert.equal(benchResult.includes("'pass'"), false, 'BenchResult must not define a pass tone');
});

test('Faturamento: QueryPanelState, reconciliação refresh=true, gráfico mensal SVG, alertas e barra de cota', () => {
  // 1. Remoção de faturamento.css órfão e importação única de ./auditoria.css em layout.tsx
  assert.equal(
    existsSync(join(root, 'app/faturamento/faturamento.css')),
    false,
    'apps/arkhe-intra/app/faturamento/faturamento.css órfão deve permanecer removido',
  );
  const layoutSrc = readFileSync(join(root, 'app/layout.tsx'), 'utf8');
  assert.equal(
    (layoutSrc.match(/import\s+['"]\.\/auditoria\.css['"]/g) || []).length,
    1,
    'app/layout.tsx deve importar ./auditoria.css exatamente uma vez',
  );

  // 2. Componente compartilhado QueryPanelState em components/ui.tsx
  const uiSrc = readFileSync(join(root, 'components/ui.tsx'), 'utf8');
  assert.ok(uiSrc.includes('export interface QueryPanelStateProps'), 'components/ui.tsx deve exportar QueryPanelStateProps');
  assert.ok(uiSrc.includes('export function QueryPanelState'), 'components/ui.tsx deve exportar QueryPanelState');
  assert.ok(uiSrc.includes('<LoadingCards />'), 'QueryPanelState deve renderizar LoadingCards quando pendente');
  assert.ok(uiSrc.includes('<Notice error>'), 'QueryPanelState deve renderizar Notice error em caso de falha');
  assert.ok(uiSrc.includes('Tentar novamente'), 'QueryPanelState deve oferecer botão Tentar novamente em pt-BR');

  // 3. Contratos da página /faturamento
  const billingPage = readFileSync(join(root, 'app/faturamento/page.tsx'), 'utf8');
  assert.ok(billingPage.includes('QueryPanelState'), '/faturamento deve importar e usar QueryPanelState');
  assert.ok(
    (billingPage.match(/<QueryPanelState\b/g) || []).length >= 4,
    '/faturamento deve envolver cota, gráfico, faturas e alertas em QueryPanelState',
  );
  assert.ok(
    billingPage.includes('granularity=${apiGranularity}'),
    '/faturamento deve repassar granularity na consulta de uso e na reconciliação',
  );
  assert.ok(
    billingPage.includes('&refresh=true'),
    'handleReconcileNow deve enviar refresh=true ao BFF',
  );
  assert.equal(
    billingPage.includes('refresh=1'),
    false,
    'handleReconcileNow não deve enviar refresh=1',
  );
  assert.ok(
    billingPage.includes('setReconcileError(') && billingPage.includes('{reconcileError ? <Notice error>{reconcileError}</Notice> : null}'),
    'handleReconcileNow deve capturar erros e exibir Notice de erro inline',
  );
  assert.ok(
    billingPage.includes('!alertsQuery.isSuccess') && billingPage.includes('clearAll: alertRows.length === 0 && confirmClearAlerts'),
    'formulário de alertas deve bloquear envio antes de alertsQuery.isSuccess resolver e encaminhar clearAll explícito',
  );

  // 4. UsageChart sem fatia de 3 pontos, rótulos YYYY-MM e segmentos SVG iniciando com M
  assert.equal(
    billingPage.includes('Math.floor(series.length / 2)'),
    false,
    'UsageChart não deve fatiar a série mensal para três pontos',
  );
  assert.ok(
    billingPage.includes("if (parts.length === 2) return formatPeriodLabel(isoDate);"),
    'formatShortDate deve formatar períodos YYYY-MM usando formatPeriodLabel',
  );
  assert.ok(
    billingPage.includes('buildStripePath(plotted, xFor, yFor)'),
    'UsageChart deve montar stripePath via buildStripePath iniciando cada segmento contíguo não-nulo com M',
  );

  // 5. Normalização da barra de progresso em excesso contra Math.max(100, rawPct)
  assert.ok(
    billingPage.includes('computeQuotaBarSegments(rawPct)'),
    '/faturamento deve normalizar segmentos da barra de cota via computeQuotaBarSegments',
  );
});

test('RevisionComparator & DocumentDetail: .panel styling, pt-BR labels, accessible controls, and no orphan .card classes', () => {
  const comparatorSrc = readFileSync(join(root, 'components/revision-comparator.tsx'), 'utf8');
  const docDetailSrc = readFileSync(join(root, 'components/document-detail.tsx'), 'utf8');
  const auditoriaCss = readFileSync(join(root, 'app/auditoria.css'), 'utf8');

  // Mounted in DocumentDetail
  assert.ok(docDetailSrc.includes('RevisionComparator'), 'DocumentDetail must import and mount RevisionComparator');

  // .panel styling and zero orphan .card classes
  assert.ok(comparatorSrc.includes('className="panel revision-comparator"'), 'RevisionComparator must use .panel styling');
  assert.equal(/className="[^"]*(?:^|\s)card(?:\s|")/.test(comparatorSrc), false, 'RevisionComparator must not use orphan .card classes');
  assert.equal(/className="[^"]*(?:^|\s)card(?:\s|")/.test(docDetailSrc), false, 'DocumentDetail must not use orphan .card classes');

  // pt-BR labels and BLAKE3 verification indicators
  for (const label of [
    'Comparador de revisões',
    'Revisão base',
    'Inverter revisões',
    'Revisão alvo',
    'Copiar diff',
    'Unificado',
    'Lado a lado',
    'Somente alterações',
    'BLAKE3 verificado',
    'Divergência BLAKE3',
    'Snapshot indisponível (legado)',
  ]) {
    assert.ok(comparatorSrc.includes(label), `RevisionComparator missing pt-BR label: ${label}`);
  }

  // CopyButton on BLAKE3 digests, Copiar diff via formatUnifiedDiffText, and O(1) Map indexing (no O(k^2) findIndex)
  assert.ok(comparatorSrc.includes('CopyButton'), 'RevisionComparator must use CopyButton for BLAKE3 digests and unified diff');
  assert.ok(comparatorSrc.includes('value={entry.digest}'), 'VerificationPill must pass full entry.digest to CopyButton');
  assert.ok(comparatorSrc.includes('formatUnifiedDiffText'), 'RevisionComparator must serialize unified diff via formatUnifiedDiffText');
  assert.ok(comparatorSrc.includes('new Map'), 'RevisionComparator must index revision entries with new Map');
  assert.equal(
    comparatorSrc.includes('.findIndex('),
    false,
    'RevisionComparator must not use O(k^2) filter(findIndex) deduplication',
  );
  assert.equal(comparatorSrc.includes('comparator-digest-short'), false, 'RevisionComparator must replace static digest <span> with CopyButton');

  // Accessible tablist, keyboard navigation, and explicit +/- markers alongside color styling
  assert.ok(comparatorSrc.includes('role="tablist"'), 'RevisionComparator must expose a role="tablist" for layout switching');
  assert.ok(comparatorSrc.includes('role="tab"'), 'RevisionComparator must expose role="tab" buttons');
  assert.ok(comparatorSrc.includes('aria-selected='), 'RevisionComparator tabs must bind aria-selected');
  for (const key of ['ArrowRight', 'ArrowLeft', 'Home', 'End']) {
    assert.ok(comparatorSrc.includes(`'${key}'`), `RevisionComparator layout tabs must handle ${key}`);
  }
  assert.ok(comparatorSrc.includes("line.type === 'added' ? '+' : line.type === 'removed' ? '-'"), 'RevisionComparator must render explicit + and - markers alongside color styling');

  // Visible 3px focus ring via canonical --arkhe-focus-ring token (>= 3.0:1 contrast, WCAG 2.2 SC 2.4.7)
  assert.match(
    auditoriaCss,
    /\.comparator-select-field select:focus-visible,\s*\.comparator-layout-tabs button:focus-visible,\s*\.comparator-changed-only input:focus-visible\s*\{[^}]*outline:\s*3px solid var\(--arkhe-focus-ring\);/,
    'auditoria.css must render a visible 3px var(--arkhe-focus-ring) focus ring for RevisionComparator controls',
  );
  assert.match(
    auditoriaCss,
    /\.comparator-swap-btn:focus-visible,\s*\.comparator-copy-diff-btn:focus-visible,\s*\.comparator-digest-copy:focus-visible\s*\{[^}]*outline:\s*3px solid var\(--arkhe-focus-ring\);/,
    'auditoria.css must render a visible 3px var(--arkhe-focus-ring) focus ring for swap, copy diff, and digest CopyButton controls',
  );

  const tokensCss = readFileSync(join(repoRoot, 'packages/tokens/dist/tokens.css'), 'utf8');
  const parseBlockVars = (source, selectorPattern) => {
    const map = {};
    for (const match of source.matchAll(selectorPattern)) {
      for (const [, name, value] of match[1].matchAll(/(--[a-z0-9-]+)\s*:\s*([^;]+);/gi)) {
        map[name.trim()] = value.trim();
      }
    }
    return map;
  };
  const resolveTokenHex = (tokens, name, depth = 0) => {
    assert.ok(depth < 10, `circular CSS token reference while resolving ${name}`);
    const raw = tokens[name];
    assert.ok(raw, `missing CSS token ${name} in packages/tokens/dist/tokens.css`);
    const varRef = raw.match(/^var\((--[a-z0-9-]+)\)$/i);
    if (varRef) return resolveTokenHex(tokens, varRef[1], depth + 1);
    assert.match(raw, /^#[0-9a-f]{6}$/i, `expected hex value for ${name}, got ${raw}`);
    return raw.toLowerCase();
  };
  const luminance = (hex) => {
    const channels = [1, 3, 5].map((i) => {
      const s = Number.parseInt(hex.slice(i, i + 2), 16) / 255;
      return s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
    });
    return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2];
  };
  const contrast = (a, b) => {
    const la = luminance(a);
    const lb = luminance(b);
    return (Math.max(la, lb) + 0.05) / (Math.min(la, lb) + 0.05);
  };

  const darkTokens = parseBlockVars(tokensCss, /(?:^|\n):root\s*\{([^}]+)\}/g);
  const lightTokens = {
    ...darkTokens,
    ...parseBlockVars(tokensCss, /\[data-theme="light"\]\s*\{([^}]+)\}/g),
  };

  const darkFocusRing = resolveTokenHex(darkTokens, '--arkhe-focus-ring');
  const lightFocusRing = resolveTokenHex(lightTokens, '--arkhe-focus-ring');
  const darkSurface = resolveTokenHex(darkTokens, '--surface');
  const darkPanel = resolveTokenHex(darkTokens, '--panel');
  const lightSurface = resolveTokenHex(lightTokens, '--surface');
  const lightPanel = resolveTokenHex(lightTokens, '--panel');

  for (const [label, fg, bg] of [
    ['dark --arkhe-focus-ring on --surface', darkFocusRing, darkSurface],
    ['dark --arkhe-focus-ring on --panel', darkFocusRing, darkPanel],
    ['light --arkhe-focus-ring on --surface', lightFocusRing, lightSurface],
    ['light --arkhe-focus-ring on --panel', lightFocusRing, lightPanel],
    ['light --arkhe-focus-ring on comparator .comparator-layout-tabs (#f4f6fa)', lightFocusRing, '#f4f6fa'],
  ]) {
    const ratio = contrast(fg, bg);
    assert.ok(
      ratio >= 3.0,
      `${label} (${fg} vs ${bg}) must achieve >= 3.0:1 contrast (SC 2.4.7), got ${ratio.toFixed(2)}:1`,
    );
  }
});

test('DocumentDetail revision diff: pt-BR toggle, accessible markers, legacy notice, focus rings, and no orphan .card', () => {
  const docDetailSrc = readFileSync(join(root, 'components/document-detail.tsx'), 'utf8');
  assert.equal(
    /className="[^"]*(?:^|\s)card(?:\s|")/.test(docDetailSrc),
    false,
    'document-detail.tsx must not contain orphan .card classes; use .panel',
  );
  assert.ok(docDetailSrc.includes("from '@/lib/revision-diff.mjs'"), 'document-detail.tsx must import computeRevisionDiff');
  assert.ok(docDetailSrc.includes('Alterações da revisão'), 'document-detail.tsx must render pt-BR diff toggle label');
  assert.ok(docDetailSrc.includes('Documento completo'), 'document-detail.tsx must render pt-BR full document toggle label');
  assert.ok(docDetailSrc.includes('aria-pressed={activeViewMode === \'diff\'}'), 'diff toggle must expose aria-pressed');
  assert.ok(docDetailSrc.includes("u?.role === 'reviewer' || u?.role === 'owner'"), 'diff default must target reviewer and owner roles');
  assert.ok(docDetailSrc.includes("d.state === 'review' || d.state === 'reviewed'"), 'diff default must target review and reviewed states');
  assert.ok(docDetailSrc.includes("line.type === 'added' ? '+' : line.type === 'removed' ? '-' : ' '"), 'diff lines must mark additions and deletions with + and - prefixes');
  assert.ok(docDetailSrc.includes('Linha adicionada:') && docDetailSrc.includes('Linha removida:'), 'diff lines must expose screen-reader status labels');
  assert.ok(docDetailSrc.includes('Texto anterior indisponível para o ciclo arquivado'), 'legacy cycles without snapshot must render a pt-BR notice');
  assert.ok(docDetailSrc.includes('className="panel revision-diff-panel"'), 'diff container must reuse .panel styles');

  const auditoriaCss = readFileSync(join(root, 'app/auditoria.css'), 'utf8');
  assert.match(
    auditoriaCss,
    /\.revision-diff-toggle:focus-visible\s*\{[^}]*outline:\s*3px solid var\(--arkhe-focus-ring/,
    'auditoria.css must preserve 3px focus-visible outline on revision diff toggle buttons',
  );
});

test('ACAL TauBadge: taxonomia canônica e sinalização de degradação em /assistente, /avaliacoes e /desenvolvimento', () => {
  const uiSrc = readFileSync(join(root, 'components/ui.tsx'), 'utf8');
  assert.ok(uiSrc.includes('TauBadge'), 'components/ui.tsx deve reexportar TauBadge de @arkhe/ui');
  assert.ok(uiSrc.includes('TAU'), 'components/ui.tsx deve reexportar TAU de @arkhe/ui');

  const assistenteSrc = readFileSync(join(root, 'app/assistente/page.tsx'), 'utf8');
  const avaliacoesSrc = readFileSync(join(root, 'app/avaliacoes/page.tsx'), 'utf8');
  const devSrc = readFileSync(join(root, 'app/desenvolvimento/page.tsx'), 'utf8');

  for (const [route, src] of [
    ['/assistente', assistenteSrc],
    ['/avaliacoes', avaliacoesSrc],
    ['/desenvolvimento', devSrc],
  ]) {
    assert.ok(src.includes('<TauBadge'), `${route} deve renderizar o TauBadge canônico de @arkhe/ui`);
    assert.ok(src.includes('tauStatus'), `${route} deve derivar tauStatus canônico ACAL`);
    assert.ok(src.includes('degraded'), `${route} deve propagar sinalização de degradação ACAL`);
    for (const legacy of ['LEMMA', 'CONJECTURE', 'REFUTED', 'PENDING']) {
      assert.equal(
        new RegExp(`['"]${legacy}['"]`).test(src),
        false,
        `${route} não deve usar taxonomia legada (${legacy})`,
      );
    }
  }

  assert.ok(
    assistenteSrc.includes('UNTRUSTED_PROPOSAL'),
    '/assistente deve preservar e exibir o estado UNTRUSTED_PROPOSAL retornado por lib/ollama.mjs',
  );
  assert.ok(
    assistenteSrc.includes('requestId'),
    '/assistente deve preservar requestId da resposta do assistente',
  );
  assert.ok(
    avaliacoesSrc.includes('!study.compatible'),
    '/avaliacoes deve sinalizar degradação quando o avaliador divergir (!study.compatible)',
  );
  assert.ok(
    devSrc.includes('!sandboxConfigured'),
    '/desenvolvimento deve sinalizar degradação quando o sandbox não estiver configurado',
  );
});

test('assistant_exposes_tau_hypothesis_status', () => {
  const ollamaSrc = readFileSync(join(root, 'lib/ollama.mjs'), 'utf8');
  assert.ok(ollamaSrc.includes("status: 'UNTRUSTED_PROPOSAL'"), 'lib/ollama.mjs must return status UNTRUSTED_PROPOSAL');
  assert.ok(ollamaSrc.includes("tauStatus: 'HIPÓTESE'"), 'lib/ollama.mjs must return tauStatus HIPÓTESE');
  assert.ok(ollamaSrc.includes("metacognitionStatus: 'unavailable'"), 'lib/ollama.mjs must return metacognitionStatus unavailable');
  assert.ok(ollamaSrc.includes('requestId'), 'lib/ollama.mjs must return requestId');

  const assistantPage = readFileSync(join(root, 'app/assistente/page.tsx'), 'utf8');
  assert.equal(
    assistantPage.includes('api<{ answer: string }>'),
    false,
    'app/assistente/page.tsx must not truncate /api/assistant response to { answer: string }',
  );
  assert.ok(assistantPage.includes('result.status'), 'app/assistente/page.tsx must consume result.status');
  assert.ok(assistantPage.includes('result.tauStatus'), 'app/assistente/page.tsx must consume result.tauStatus');
  assert.ok(assistantPage.includes('result.metacognitionStatus'), 'app/assistente/page.tsx must consume result.metacognitionStatus');
  assert.ok(
    assistantPage.includes('<TauBadge') && assistantPage.includes('message.tauStatus'),
    'app/assistente/page.tsx must render canonical TauBadge with message.tauStatus',
  );
  assert.ok(assistantPage.includes('HIPÓTESE'), 'app/assistente/page.tsx must default/display HIPÓTESE');
  assert.ok(assistantPage.includes('Saída não calibrada'), 'app/assistente/page.tsx must render explicit uncalibrated output notice');
});

test('test_assistant_rolls_back_optimistic_user_message_on_error', () => {
  const assistantPage = readFileSync(join(root, 'app/assistente/page.tsx'), 'utf8');

  // 1. Contrato de tipos e função pura de rollback
  assert.match(
    assistantPage,
    /type\s+AssistantMessage\s*=\s*\{[\s\S]*?\bid:\s*string;/,
    'AssistantMessage deve declarar id: string para rastrear cada turno otimista',
  );
  const fnMatch = assistantPage.match(
    /function\s+rollbackFailedUserTurn\s*\(\s*messages:\s*AssistantMessage\[\]\s*,\s*turnId:\s*string\s*\)\s*:\s*AssistantMessage\[\]\s*\{([\s\S]*?)\n\}/,
  );
  assert.ok(
    fnMatch,
    'app/assistente/page.tsx deve declarar rollbackFailedUserTurn(messages: AssistantMessage[], turnId: string): AssistantMessage[]',
  );

  // 2. Comportamento executável da função pura de rollback
  const rollbackFailedUserTurn = new Function('messages', 'turnId', fnMatch[1]);
  const priorHistory = [
    { id: 'turn-1', role: 'user', text: 'Explique integridade.' },
    { id: 'turn-1-assistant', role: 'assistant', text: 'Integridade garante que dados não foram alterados.' },
  ];
  const withFailedAttempt1 = [...priorHistory, { id: 'turn-2', role: 'user', text: 'Explique integridade.' }];
  const afterRollback1 = rollbackFailedUserTurn(withFailedAttempt1, 'turn-2');
  assert.deepEqual(
    afterRollback1,
    priorHistory,
    'rollbackFailedUserTurn deve remover apenas o turno otimista falho preservando mensagens anteriores de texto idêntico',
  );
  assert.equal(
    withFailedAttempt1.length,
    3,
    'rollbackFailedUserTurn não deve mutar o array de entrada',
  );

  // Simular segunda falha consecutiva e retentativa sem acúmulo de bolhas duplicadas
  const withFailedAttempt2 = [...afterRollback1, { id: 'turn-3', role: 'user', text: 'Explique integridade.' }];
  const afterRollback2 = rollbackFailedUserTurn(withFailedAttempt2, 'turn-3');
  assert.deepEqual(
    afterRollback2,
    priorHistory,
    'múltiplas falhas consecutivas não devem acumular mensagens órfãs ou duplicadas do usuário',
  );
  assert.deepEqual(
    rollbackFailedUserTurn(priorHistory, 'turn-1-assistant'),
    priorHistory,
    'rollbackFailedUserTurn não deve remover mensagens do assistente',
  );

  // 3. Integração no consumidor send() e renderização com key={message.id}
  assert.equal(
    assistantPage.includes("setMessages(old => [...old, { role: 'user', text: question }])"),
    false,
    'send() não deve inserir mensagem otimista do usuário sem turnId',
  );
  assert.match(
    assistantPage,
    /setMessages\(old => \[\.\.\.old,\s*\{\s*id:\s*turnId,\s*role:\s*'user',\s*text:\s*question\s*\}\]\)/,
    'send() deve marcar a mensagem otimista do usuário com id: turnId',
  );
  const catchMatch = assistantPage.match(/catch\s*\([^)]*\)\s*\{([\s\S]*?)\}\s*finally/);
  assert.ok(catchMatch, 'send() deve possuir bloco catch seguido de finally');
  const catchBody = catchMatch[1];
  assert.match(
    catchBody,
    /setMessages\(old => rollbackFailedUserTurn\(old,\s*turnId\)\)/,
    'bloco catch de send() deve reverter a mensagem otimista via rollbackFailedUserTurn(old, turnId)',
  );
  assert.ok(
    catchBody.includes('setPrompt(question)'),
    'bloco catch deve preservar setPrompt(question) para retentativa',
  );
  assert.ok(
    catchBody.includes('setError('),
    'bloco catch deve manter setError(...) para informar a falha ao usuário',
  );
  assert.ok(
    assistantPage.includes('key={message.id}'),
    'renderização de mensagens deve usar key={message.id}',
  );
  assert.equal(
    assistantPage.includes('key={index}'),
    false,
    'renderização de mensagens não deve usar key={index}',
  );
});

test('faturamento_skips_tenant_queries_in_offline_bypass', () => {
  const billingPage = readFileSync(join(root, 'app/faturamento/page.tsx'), 'utf8');

  // /faturamento must derive offline-bypass state from GET /api/billing and gate usage, invoices, and alerts queries.
  assert.ok(
    billingPage.includes("billingStateQuery.data?.mode === 'offline-bypass'"),
    '/faturamento must detect offline-bypass from billingStateQuery.data?.mode',
  );
  assert.ok(
    billingPage.includes("billingStateQuery.data?.mode !== 'offline-bypass'"),
    '/faturamento must gate tenant queries on billingStateQuery.data?.mode !== offline-bypass',
  );
  assert.equal(
    (billingPage.match(/enabled:\s*tenantQueriesEnabled/g) || []).length,
    3,
    '/faturamento must bind usageQuery, invoicesQuery, and alertsQuery to enabled: tenantQueriesEnabled',
  );

  // Offline-bypass must render cohesive informational states without dead retry buttons or active reconcile controls.
  assert.ok(
    billingPage.includes('Modo offline-bypass ativo'),
    '/faturamento must render cohesive offline-bypass informational banner',
  );
  assert.ok(
    billingPage.includes('disabled={reconciling || isOfflineBypass}'),
    '/faturamento must disable manual Stripe reconciliation in offline-bypass mode',
  );
  assert.ok(
    billingPage.includes('!hasBillingAccount && !isOfflineBypass'),
    '/faturamento must hide Escolher plano CTA in offline-bypass mode',
  );
});

test('WCAG 2.2 offline verifiers: contrast >= 4.5:1 (SC 1.4.3), UI borders >= 3:1 (SC 1.4.11), and focus-visible >= 3:1 (SC 2.4.7)', () => {
  function relativeLuminance(hex) {
    const normalized = hex.replace('#', '');
    const full = normalized.length === 3
      ? normalized.split('').map(c => c + c).join('')
      : normalized;
    const channels = [0, 2, 4].map(offset => {
      const value = Number.parseInt(full.slice(offset, offset + 2), 16) / 255;
      return value <= 0.03928 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4;
    });
    return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2];
  }

  function contrastRatio(hexA, hexB) {
    const lumA = relativeLuminance(hexA);
    const lumB = relativeLuminance(hexB);
    return (Math.max(lumA, lumB) + 0.05) / (Math.min(lumA, lumB) + 0.05);
  }

  const offlineCss = readFileSync(join(root, 'public/offline/style.css'), 'utf8');

  const rootVars = {};
  const rootBlock = offlineCss.match(/:root\{([^}]+)\}/);
  if (rootBlock) {
    for (const [, name, value] of rootBlock[1].matchAll(/(--[a-z0-9-]+)\s*:\s*([^;]+)/gi)) {
      rootVars[name.trim()] = value.trim();
    }
  }

  function extractHex(css, pattern, label) {
    const match = css.match(pattern);
    assert.ok(match, `expected CSS rule for ${label}`);
    let raw = match[1].trim();
    const varRef = raw.match(/^var\((--[a-z0-9-]+)\)$/i);
    if (varRef) {
      raw = rootVars[varRef[1]];
      assert.ok(raw, `expected :root token ${varRef[1]} for ${label}`);
    }
    return raw.toLowerCase();
  }

  // SC 1.4.3: 10 text selectors in public/offline/style.css must reach >= 4.5:1 on all rendered backgrounds
  const textChecks = [
    {
      label: '.header-label,.eyebrow',
      pattern: /\.header-label,\.eyebrow\{[^}]*color:(#[0-9a-f]{3,6}|var\(--[a-z0-9-]+\))/i,
      backgrounds: ['#ffffff', '#fafafa', '#eff4ff'],
    },
    {
      label: 'p',
      pattern: /\}p\{color:(#[0-9a-f]{3,6}|var\(--[a-z0-9-]+\))/i,
      backgrounds: ['#ffffff', '#fafafa', '#eff4ff'],
    },
    {
      label: '.step-icon',
      pattern: /\.step-icon\{[^}]*color:(#[0-9a-f]{3,6}|var\(--[a-z0-9-]+\))/i,
      backgrounds: ['#eff4ff'],
    },
    {
      label: '.required,.optional',
      pattern: /\.required,\.optional\{[^}]*color:(#[0-9a-f]{3,6}|var\(--[a-z0-9-]+\))/i,
      backgrounds: ['#ffffff'],
    },
    {
      label: 'small',
      pattern: /\}small\{[^}]*color:(#[0-9a-f]{3,6}|var\(--[a-z0-9-]+\))/i,
      backgrounds: ['#ffffff'],
    },
    {
      label: 'li:before',
      pattern: /li:before\{[^}]*color:(#[0-9a-f]{3,6}|var\(--[a-z0-9-]+\))/i,
      backgrounds: ['#ffffff'],
    },
    {
      label: 'li span',
      pattern: /li span\{[^}]*color:(#[0-9a-f]{3,6}|var\(--[a-z0-9-]+\))/i,
      backgrounds: ['#ffffff'],
    },
    {
      label: 'dd[data-state=INCONCLUSIVE]',
      pattern: /dd\[data-state=INCONCLUSIVE\]\{[^}]*color:(#[0-9a-f]{3,6}|var\(--[a-z0-9-]+\))/i,
      backgrounds: ['#fdf3d7'],
    },
    {
      label: 'summary',
      pattern: /\}summary\{[^}]*color:(#[0-9a-f]{3,6}|var\(--[a-z0-9-]+\))/i,
      backgrounds: ['#fafafa'],
    },
    {
      label: 'footer',
      pattern: /\}footer\{[^}]*color:(#[0-9a-f]{3,6}|var\(--[a-z0-9-]+\))/i,
      backgrounds: ['#fafafa'],
    },
  ];

  for (const check of textChecks) {
    const fg = extractHex(offlineCss, check.pattern, check.label);
    for (const bg of check.backgrounds) {
      const ratio = contrastRatio(fg, bg);
      assert.ok(
        ratio >= 4.5,
        `SC 1.4.3 violation in public/offline/style.css: ${check.label} (${fg} on ${bg}) has contrast ${ratio.toFixed(2)}:1 (< 4.5:1)`,
      );
    }
  }

  // SC 1.4.11 & SC 2.4.7 in public/offline/style.css
  const inputBorder = extractHex(
    offlineCss,
    /\}input\{[^}]*border:1px dashed (#[0-9a-f]{3,6}|var\(--[a-z0-9-]+\))/i,
    'input border',
  );
  assert.equal(inputBorder, '#71717a', 'public/offline/style.css input border must resolve to contracted #71717a (--border-control)');
  assert.ok(contrastRatio(inputBorder, '#ffffff') >= 3.0);
  assert.ok(contrastRatio(inputBorder, '#fafafa') >= 3.0);

  const secondaryBorder = extractHex(
    offlineCss,
    /button\.secondary\{[^}]*border-color:(#[0-9a-f]{3,6}|var\(--[a-z0-9-]+\))/i,
    'button.secondary border-color',
  );
  assert.equal(secondaryBorder, '#71717a', 'public/offline/style.css button.secondary border-color must resolve to contracted #71717a (--border-control)');
  assert.ok(contrastRatio(secondaryBorder, '#ffffff') >= 3.0);

  const focusOutline = extractHex(
    offlineCss,
    /button:focus-visible,a:focus-visible,input:focus-visible,summary:focus-visible\{[^}]*outline:3px solid (#[0-9a-f]{3,6}|var\(--[a-z0-9-]+\))/i,
    ':focus-visible outline',
  );
  assert.equal(focusOutline, '#004ac6', 'public/offline/style.css :focus-visible outline must resolve to contracted #004ac6 (--accent)');
  assert.ok(contrastRatio(focusOutline, '#ffffff') >= 3.0);
  assert.ok(contrastRatio(focusOutline, '#fafafa') >= 3.0);

  // SC 1.4.11 & SC 2.4.7 in public/govtech/offline.html
  const govtechOffline = readFileSync(join(root, 'public/govtech/offline.html'), 'utf8');
  const govBorder = extractHex(
    govtechOffline,
    /input,button\{[^}]*border:1px solid (#[0-9a-f]{3,6})/i,
    'govtech/offline.html input,button border',
  );
  assert.equal(govBorder, '#5c6e52', 'govtech/offline.html input,button border must be #5c6e52');
  assert.ok(contrastRatio(govBorder, '#ffffff') >= 3.0);
  assert.ok(contrastRatio(govBorder, '#fcfdfb') >= 3.0);

  const govFocusOutline = extractHex(
    govtechOffline,
    /input:focus-visible,button:focus-visible\{[^}]*outline:3px solid (#[0-9a-f]{3,6})/i,
    'govtech/offline.html :focus-visible outline',
  );
  assert.ok(contrastRatio(govFocusOutline, '#ffffff') >= 3.0);
});

test('WCAG 2.2 offline surfaces: contrast, control borders, focus-visible ring, landmarks, and GovTech offline parity', () => {
  const repoRoot = fileURLToPath(new URL('../../..', import.meta.url));

  const normalizeHex = value => {
    const trimmed = value.trim().toLowerCase();
    if (trimmed === 'white') return '#ffffff';
    if (trimmed === 'black') return '#000000';
    const shortMatch = trimmed.match(/^#([0-9a-f]{3})$/);
    if (shortMatch) {
      const [r, g, b] = shortMatch[1];
      return `#${r}${r}${g}${g}${b}${b}`;
    }
    return /^#[0-9a-f]{6}$/.test(trimmed) ? trimmed : null;
  };

  const relativeLuminance = hex => {
    const normalized = normalizeHex(hex);
    assert.ok(normalized, `Invalid hex color: ${hex}`);
    const channels = [
      parseInt(normalized.slice(1, 3), 16) / 255,
      parseInt(normalized.slice(3, 5), 16) / 255,
      parseInt(normalized.slice(5, 7), 16) / 255,
    ].map(c => (c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4));
    return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2];
  };

  const contrastRatio = (hexA, hexB) => {
    const l1 = relativeLuminance(hexA);
    const l2 = relativeLuminance(hexB);
    return (Math.max(l1, l2) + 0.05) / (Math.min(l1, l2) + 0.05);
  };

  const parseTopLevelRules = css => {
    const clean = css.replace(/\/\*[\s\S]*?\*\//g, '');
    const rules = new Map();
    let i = 0;
    while (i < clean.length) {
      while (i < clean.length && /\s/.test(clean[i])) i += 1;
      if (i >= clean.length) break;
      if (clean[i] === '@') {
        let depth = 0;
        while (i < clean.length) {
          if (clean[i] === '{') depth += 1;
          else if (clean[i] === '}') {
            depth -= 1;
            if (depth === 0) {
              i += 1;
              break;
            }
          } else if (clean[i] === ';' && depth === 0) {
            i += 1;
            break;
          }
          i += 1;
        }
        continue;
      }
      const braceIndex = clean.indexOf('{', i);
      if (braceIndex === -1) break;
      const selectorText = clean.slice(i, braceIndex).trim();
      const closeIndex = clean.indexOf('}', braceIndex + 1);
      if (closeIndex === -1) break;
      const bodyText = clean.slice(braceIndex + 1, closeIndex);
      i = closeIndex + 1;

      const decls = new Map();
      for (const part of bodyText.split(';')) {
        const colon = part.indexOf(':');
        if (colon === -1) continue;
        const prop = part.slice(0, colon).trim().toLowerCase();
        const val = part.slice(colon + 1).trim();
        if (prop && val) decls.set(prop, val);
      }

      for (const rawSelector of selectorText.split(',')) {
        const selector = rawSelector.trim().replace(/\s+/g, ' ');
        if (!selector) continue;
        const existing = rules.get(selector) ?? new Map();
        for (const [prop, val] of decls.entries()) existing.set(prop, val);
        rules.set(selector, existing);
      }
    }
    return rules;
  };

  // 1. SC 1.4.3 (Contrast Minimum >= 4.5:1) for apps/arkhe-intra/public/offline/style.css
  const offlineCss = readFileSync(join(root, 'public/offline/style.css'), 'utf8');
  const rules = parseTopLevelRules(offlineCss);
  const rootDecls = rules.get(':root') ?? new Map();

  const extractColor = value => {
    assert.ok(value, 'Expected non-empty CSS declaration');
    const resolved = value.replace(/var\((--[a-z0-9-]+)\)/gi, (_, name) => rootDecls.get(name) ?? '');
    const hex = resolved.match(/#[0-9a-f]{3,6}\b/i);
    if (hex) return normalizeHex(hex[0]);
    if (/\bwhite\b/i.test(resolved)) return '#ffffff';
    if (/\bblack\b/i.test(resolved)) return '#000000';
    assert.fail(`Could not extract color from "${value}" (resolved: "${resolved}")`);
  };

  const textContrastChecks = [
    { selector: ':root', bgs: ['#f3f5f9'] },
    { selector: 'a', bgs: ['#ffffff', '#f3f5f9'] },
    { selector: '.brand', bgs: ['#ffffff'] },
    { selector: '.brand>span', bgs: ['#19366d'] },
    { selector: '.header-label', bgs: ['#ffffff'] },
    { selector: '.eyebrow', bgs: ['#f3f5f9', '#ffffff', '#eef3fd'] },
    { selector: '.back', bgs: ['#ffffff'] },
    { selector: 'p', bgs: ['#f3f5f9', '#ffffff', '#f1f5fc'] },
    { selector: '.scope p', bgs: ['#eef3fd'] },
    { selector: '.local-badge', bgs: ['#edf8f2'] },
    { selector: '.step-icon', bgs: ['#eef3fd'] },
    { selector: '.required', bgs: ['#ffffff'] },
    { selector: '.optional', bgs: ['#ffffff'] },
    { selector: 'input', bgs: ['#fbfcff'] },
    { selector: 'input::file-selector-button', bgs: ['#edf2fc'] },
    { selector: 'small', bgs: ['#ffffff'] },
    { selector: 'button', bgs: ['#2348ba'] },
    { selector: 'button.secondary', bgs: ['#ffffff', '#f2f6fd'] },
    { selector: '.scope strong', bgs: ['#eef3fd'] },
    { selector: 'li:before', bgs: ['#ffffff'] },
    { selector: 'li span', bgs: ['#ffffff'] },
    { selector: '#status[data-state=error]', bgs: ['#fff5f5'] },
    { selector: '#status[data-state=busy]', bgs: ['#f5f8fe'] },
    { selector: 'dd[data-state=PASS]', bgs: ['#eaf8f1'] },
    { selector: 'dd[data-state=FAIL]', bgs: ['#fff0f0'] },
    { selector: 'dd[data-state=INCONCLUSIVE]', bgs: ['#fff7e8'] },
    { selector: 'summary', bgs: ['#f9fbfe'] },
    { selector: 'pre', bgs: ['#f0f4fa'] },
    { selector: 'footer', bgs: ['#f3f5f9'] },
    { selector: 'footer strong', bgs: ['#f3f5f9'] },
  ];

  for (const { selector, bgs } of textContrastChecks) {
    const rule = rules.get(selector);
    assert.ok(rule, `public/offline/style.css must define ${selector}`);
    const fgDecl = rule.get('color');
    assert.ok(fgDecl, `${selector} must declare color`);
    const fg = extractColor(fgDecl);
    for (const bg of bgs) {
      const ratio = contrastRatio(fg, bg);
      assert.ok(
        ratio >= 4.5,
        `WCAG 2.2 SC 1.4.3: ${selector} (${fg} on ${bg}) must be >= 4.5:1, got ${ratio.toFixed(2)}:1`,
      );
    }
  }

  // 2. SC 1.4.11 (Non-text Contrast >= 3.0:1) for control borders
  const inputRule = rules.get('input');
  assert.ok(inputRule?.get('border'), 'input must declare border');
  const inputBorder = extractColor(inputRule.get('border'));
  for (const bg of ['#fbfcff', '#ffffff']) {
    const ratio = contrastRatio(inputBorder, bg);
    assert.ok(
      ratio >= 3.0,
      `WCAG 2.2 SC 1.4.11: input border (${inputBorder} vs ${bg}) must be >= 3.0:1, got ${ratio.toFixed(2)}:1`,
    );
  }

  const secondaryBtnRule = rules.get('button.secondary');
  const secondaryBorderDecl = secondaryBtnRule?.get('border-color') ?? secondaryBtnRule?.get('border');
  assert.ok(secondaryBorderDecl, 'button.secondary must declare border-color or border');
  const secondaryBorder = extractColor(secondaryBorderDecl);
  for (const bg of ['#ffffff', '#f2f6fd']) {
    const ratio = contrastRatio(secondaryBorder, bg);
    assert.ok(
      ratio >= 3.0,
      `WCAG 2.2 SC 1.4.11: button.secondary border (${secondaryBorder} vs ${bg}) must be >= 3.0:1, got ${ratio.toFixed(2)}:1`,
    );
  }

  const fileSelectorRule = rules.get('input::file-selector-button');
  const fileSelectorBorderDecl =
    fileSelectorRule?.get('border-color') ?? fileSelectorRule?.get('border');
  assert.ok(
    fileSelectorBorderDecl,
    'input::file-selector-button must declare border-color or border',
  );
  const fileSelectorBorder = extractColor(fileSelectorBorderDecl);
  assert.notEqual(
    fileSelectorBorder,
    '#dbe5f5',
    'WCAG 2.2 SC 1.4.11: input::file-selector-button must not use low-contrast #dbe5f5 border',
  );
  for (const bg of ['#fbfcff', '#edf2fc']) {
    const ratio = contrastRatio(fileSelectorBorder, bg);
    assert.ok(
      ratio >= 3.0,
      `WCAG 2.2 SC 1.4.11: input::file-selector-button border (${fileSelectorBorder} vs ${bg}) must be >= 3.0:1, got ${ratio.toFixed(2)}:1`,
    );
  }

  // 3. SC 2.4.7 (Focus Visible) >= 3.0:1 outline with halo
  for (const focusSelector of [
    'button:focus-visible',
    'a:focus-visible',
    'input:focus-visible',
    'summary:focus-visible',
  ]) {
    const focusRule = rules.get(focusSelector);
    assert.ok(focusRule, `public/offline/style.css must define ${focusSelector}`);
    const outlineDecl = focusRule.get('outline') ?? '';
    assert.match(
      outlineDecl,
      /^3px\s+solid\s+(?:#004ac6|var\(--accent\))$/i,
      `${focusSelector} must use outline: 3px solid var(--accent) (#004ac6), got "${outlineDecl}"`,
    );
    assert.equal(focusRule.get('outline-offset'), '2px', `${focusSelector} must set outline-offset: 2px`);
    assert.match(
      focusRule.get('box-shadow') ?? '',
      /^0\s+0\s+0\s+2px\s+(?:#(?:fff|ffffff)|var\(--panel\))$/i,
      `${focusSelector} must set box-shadow: 0 0 0 2px var(--panel) (#ffffff)`,
    );
    const outlineColor = extractColor(outlineDecl);
    for (const bg of ['#ffffff', '#f3f5f9']) {
      const ratio = contrastRatio(outlineColor, bg);
      assert.ok(
        ratio >= 3.0,
        `WCAG 2.2 SC 2.4.7: ${focusSelector} outline (${outlineColor} vs ${bg}) must be >= 3.0:1, got ${ratio.toFixed(2)}:1`,
      );
    }
  }

  // 4. SC 1.3.1 & SC 2.4.1 (Landmarks & Bypass Blocks) in apps/arkhe-intra/public/offline/index.html
  const offlineHtml = readFileSync(join(root, 'public/offline/index.html'), 'utf8');
  assert.ok(
    offlineHtml.includes('<a class="skip" href="#content">'),
    'public/offline/index.html must preserve skip link targeting #content',
  );
  assert.ok(
    offlineHtml.includes('<main id="content" tabindex="-1">'),
    'WCAG 2.2 SC 2.4.1: public/offline/index.html must set tabindex="-1" on <main id="content">',
  );
  const mainMatch = offlineHtml.match(/<main\b[^>]*>([\s\S]*?)<\/main>/i);
  assert.ok(mainMatch, 'public/offline/index.html must contain a <main> landmark');
  assert.equal(
    /<footer\b/i.test(mainMatch[1]),
    false,
    'WCAG 2.2 SC 1.3.1: <footer> must not be nested inside <main>',
  );
  assert.match(
    offlineHtml,
    /<\/main>\s*<footer\b[^>]*>[\s\S]*?<\/footer>/i,
    'WCAG 2.2 SC 1.3.1: <footer> must appear as a top-level landmark outside <main>',
  );

  // 5. SC 1.4.11 GovTech offline parity (#5c6e52 border, >= 3.0:1) e fonte canônica automatizada no prebuild
  const canonicalGovOfflinePath = 'apps/arkhe-govtech/public/govtech/offline.html';
  const intraPkg = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8'));
  const prebuildScript = intraPkg.scripts?.prebuild ?? '';
  assert.ok(
    prebuildScript.includes('../arkhe-govtech/public/govtech/offline.html') &&
      prebuildScript.includes('public/govtech/offline.html'),
    `apps/arkhe-intra/package.json must define scripts.prebuild syncing from canonical source ${canonicalGovOfflinePath}`,
  );
  const intraGovOffline = readFileSync(join(root, 'public/govtech/offline.html'), 'utf8');
  const govtechOffline = readFileSync(join(repoRoot, canonicalGovOfflinePath), 'utf8');
  assert.equal(
    intraGovOffline.includes('#bbcdb0'),
    false,
    'apps/arkhe-intra/public/govtech/offline.html must not keep low-contrast #bbcdb0 border',
  );
  assert.match(
    intraGovOffline,
    /input,button\{[^}]*border:1px solid #5c6e52/i,
    'apps/arkhe-intra/public/govtech/offline.html must set input,button border to #5c6e52',
  );
  assert.match(
    govtechOffline,
    /input,button\{[^}]*border:1px solid #5c6e52/i,
    `${canonicalGovOfflinePath} must set input,button border to #5c6e52`,
  );
  assert.equal(
    intraGovOffline,
    govtechOffline,
    `apps/arkhe-intra/public/govtech/offline.html must match canonical source ${canonicalGovOfflinePath}`,
  );
  const govBorderRatio = contrastRatio('#5c6e52', '#fcfdfb');
  assert.ok(
    govBorderRatio >= 3.0,
    `WCAG 2.2 SC 1.4.11: GovTech offline border (#5c6e52 vs #fcfdfb) must be >= 3.0:1, got ${govBorderRatio.toFixed(2)}:1`,
  );
});

test('test_recovery_page_uses_password_field_confirmation_and_resets_pem_input', () => {
  // 1. Contrato puro validateRecoveryPasswordPair: mínimo de 12 caracteres e igualdade exata
  const tooShort = validateRecoveryPasswordPair('curta123456', 'curta123456');
  assert.equal(tooShort.ok, false, 'senhas com menos de 12 caracteres devem ser rejeitadas');
  assert.ok(tooShort.error.includes('12'), 'mensagem de erro deve informar o mínimo de 12 caracteres');

  const mismatch = validateRecoveryPasswordPair('senha-forte-123', 'senha-forte-456');
  assert.equal(mismatch.ok, false, 'senhas divergentes devem ser rejeitadas');
  assert.ok(mismatch.error.length > 0, 'mensagem de erro de confirmação não pode ser vazia');

  const whitespaceMismatch = validateRecoveryPasswordPair('senha-forte-123', 'senha-forte-123 ');
  assert.equal(whitespaceMismatch.ok, false, 'igualdade deve ser exata sem trim implícito');

  assert.deepEqual(
    validateRecoveryPasswordPair('senha-forte-123', 'senha-forte-123'),
    { ok: true },
    'senhas idênticas com pelo menos 12 caracteres devem ser aceitas',
  );
  assert.deepEqual(
    validateRecoveryPasswordPair('123456789012', '123456789012'),
    { ok: true },
    'senhas idênticas com exatamente 12 caracteres devem ser aceitas',
  );

  // 2. Superfície /recuperar deve reutilizar PasswordField (sem input cru), exigir confirmação e limpar o input .pem
  const recoverySrc = readFileSync(join(root, 'app/recuperar/page.tsx'), 'utf8');

  assert.match(
    recoverySrc,
    /import\s*\{[^}]*\bPasswordField\b[^}]*\}\s*from\s*['"]@\/components\/ui['"]/,
    '/recuperar deve importar PasswordField de @/components/ui',
  );
  assert.match(
    recoverySrc,
    /import\s*\{[^}]*\bvalidateRecoveryPasswordPair\b[^}]*\}\s*from\s*['"]@\/lib\/client['"]/,
    '/recuperar deve importar validateRecoveryPasswordPair de @/lib/client',
  );
  assert.equal(
    /<input\b[^>]*name=["']password["'][^>]*type=["']password["']/.test(recoverySrc),
    false,
    '/recuperar não deve renderizar <input name="password" type="password"> cru',
  );
  assert.ok(
    (recoverySrc.match(/<PasswordField\b/g) || []).length >= 2,
    '/recuperar deve renderizar PasswordField para Nova senha e Confirmar nova senha',
  );
  assert.ok(
    recoverySrc.includes('label="Nova senha"'),
    '/recuperar deve rotular o campo principal como "Nova senha"',
  );
  assert.ok(
    recoverySrc.includes('Mínimo de 12 caracteres.'),
    '/recuperar deve exibir dica visível "Mínimo de 12 caracteres."',
  );
  assert.ok(
    recoverySrc.includes('label="Confirmar nova senha"'),
    '/recuperar deve renderizar o campo "Confirmar nova senha"',
  );

  const validateIndex = recoverySrc.indexOf('validateRecoveryPasswordPair(');
  const inspectIndex = recoverySrc.indexOf("api<");
  assert.ok(validateIndex !== -1, '/recuperar deve validar o par de senhas com validateRecoveryPasswordPair');
  assert.ok(inspectIndex !== -1, '/recuperar deve chamar api de recovery/inspect');
  assert.ok(
    validateIndex < inspectIndex,
    '/recuperar deve validar validateRecoveryPasswordPair antes de chamar api(\'recovery/inspect\', ...)',
  );

  assert.match(
    recoverySrc,
    /accept=["']\.pem["'][\s\S]*?finally\s*\{[^}]*event\.target\.value\s*=\s*['"]['"]/,
    '/recuperar deve limpar event.target.value = \'\' no bloco finally do onChange do input .pem',
  );
});

test('test_recovery_page_uses_password_field_for_token', () => {
  const recoverySrc = readFileSync(join(root, 'app/recuperar/page.tsx'), 'utf8');

  assert.equal(
    /<input\b[^>]*name=["']token["'][^>]*type=["']password["']|<input\b[^>]*type=["']password["'][^>]*name=["']token["']/.test(
      recoverySrc,
    ),
    false,
    '/recuperar não deve renderizar <input name="token" type="password"> cru',
  );
  assert.ok(
    (recoverySrc.match(/<PasswordField\b/g) || []).length >= 3,
    '/recuperar deve renderizar PasswordField para código de recuperação, nova senha e confirmação de nova senha',
  );
  assert.match(
    recoverySrc,
    /<PasswordField\b[\s\S]*?id=["']recovery-token["'][\s\S]*?label=["']Código de recuperação["'][\s\S]*?showLabel=["']Mostrar código de recuperação["'][\s\S]*?hideLabel=["']Ocultar código de recuperação["'][\s\S]*?inputProps=\{\{[\s\S]*?name:\s*['"]token['"][\s\S]*?required:\s*true[\s\S]*?maxLength:\s*43[\s\S]*?autoComplete:\s*['"]off['"][\s\S]*?value:\s*token[\s\S]*?onChange:\s*event\s*=>\s*setToken\(event\.target\.value\)[\s\S]*?\}\}/,
    '/recuperar deve usar PasswordField com id="recovery-token", label="Código de recuperação", rótulos de visibilidade em pt-BR e inputProps preservando name, required, maxLength={43}, autoComplete="off" e estado controlado token',
  );
});

test('test_recovery_page_uses_password_field_for_token_and_copy_button_for_public_key', () => {
  const recoverySrc = readFileSync(join(root, 'app/recuperar/page.tsx'), 'utf8');
  const copyButtonSrc = readFileSync(join(root, 'components/copy-button.tsx'), 'utf8');
  const clipboardHookSrc = readFileSync(join(root, 'lib/use-clipboard-copy.ts'), 'utf8');

  // 1. Contrato de importação do barrel @/components/ui (PasswordField + CopyButton)
  assert.match(
    recoverySrc,
    /import\s*\{[^}]*\bCopyButton\b[^}]*\}\s*from\s*['"]@\/components\/ui['"]/,
    '/recuperar deve importar CopyButton de @/components/ui',
  );
  assert.match(
    recoverySrc,
    /import\s*\{[^}]*\bPasswordField\b[^}]*\}\s*from\s*['"]@\/components\/ui['"]/,
    '/recuperar deve importar PasswordField de @/components/ui',
  );

  // 2. Token de recuperação deve usar PasswordField (sem <input name="token" type="password"> cru)
  assert.equal(
    /<input\b[^>]*name=["']token["'][^>]*type=["']password["']|<input\b[^>]*type=["']password["'][^>]*name=["']token["']/.test(
      recoverySrc,
    ),
    false,
    '/recuperar não deve renderizar <input name="token" type="password"> cru',
  );
  assert.match(
    recoverySrc,
    /<PasswordField\b[\s\S]*?id=["']recovery-token["'][\s\S]*?showLabel=["']Mostrar código de recuperação["'][\s\S]*?hideLabel=["']Ocultar código de recuperação["'][\s\S]*?name:\s*['"]token['"]/,
    '/recuperar deve renderizar PasswordField para o código de recuperação com showLabel/hideLabel em pt-BR',
  );

  // 3. Bloco da chave pública deve expor CopyButton fail-closed com onCopyError -> setError(...)
  assert.match(
    recoverySrc,
    /\{signingKey\.publicKey\s*\?[\s\S]*?<textarea\s+readOnly\s+rows=\{3\}\s+value=\{signingKey\.publicKey\}\s*\/>[\s\S]*?<CopyButton\b[\s\S]*?value=\{signingKey\.publicKey\}[\s\S]*?label=["']Copiar chave pública["'][\s\S]*?copiedLabel=["']Chave pública copiada["'][\s\S]*?copiedAnnouncement=["'][^"']*chave pública[^"']*["'][\s\S]*?failedAnnouncement=["'][^"']*chave pública[^"']*["'][\s\S]*?disabled=\{isBusy\}[\s\S]*?onCopyError=\{[\s\S]*?setError\([\s\S]*?\)\s*\}[\s\S]*?\/>[\s\S]*?:\s*null\}/i,
    '/recuperar deve renderizar CopyButton no bloco da chave pública com rótulos/anúncios em pt-BR, disabled={isBusy} e onCopyError populando setError(...)',
  );

  // 4. Fail-closed: erro de clipboard não pode limpar silenciosamente o estado da chave ou do token
  const copyButtonMatch = recoverySrc.match(/<CopyButton\b[\s\S]*?\/>/);
  assert.ok(copyButtonMatch, '/recuperar deve conter <CopyButton ... />');
  assert.equal(
    copyButtonMatch[0].includes('signingKey.reset('),
    false,
    'onCopyError do CopyButton não deve limpar signingKey silenciosamente',
  );
  assert.equal(
    copyButtonMatch[0].includes("setToken('')"),
    false,
    'onCopyError do CopyButton não deve limpar token silenciosamente',
  );
  assert.equal(
    copyButtonMatch[0].includes('setSaved(false)'),
    false,
    'onCopyError do CopyButton não deve limpar saved silenciosamente',
  );

  // 5. Garantia de acessibilidade: CopyButton mantém região aria-live="polite" via useClipboardCopy
  assert.ok(
    copyButtonSrc.includes('liveRegionProps'),
    'CopyButton deve espalhar liveRegionProps para anúncio acessível',
  );
  assert.match(
    clipboardHookSrc,
    /['"]aria-live['"]\s*:\s*['"]polite['"]/,
    'useClipboardCopy deve definir aria-live="polite" na região de status do CopyButton',
  );
});

test('test_registration_page_uses_password_field_for_confirmation_and_resets_pem_input', () => {
  const registrationSrc = readFileSync(join(root, 'app/registro/page.tsx'), 'utf8');

  assert.match(
    registrationSrc,
    /import\s*\{[^}]*\bPasswordField\b[^}]*\}\s*from\s*['"]@\/components\/ui['"]/,
    '/registro deve importar PasswordField de @/components/ui',
  );
  assert.equal(
    /<input\b[^>]*name=["']confirmation["'][^>]*type=["']password["']|<input\b[^>]*type=["']password["'][^>]*name=["']confirmation["']/.test(
      registrationSrc,
    ),
    false,
    '/registro não deve renderizar <input name="confirmation" type="password"> cru',
  );
  assert.ok(
    (registrationSrc.match(/<PasswordField\b/g) || []).length >= 2,
    '/registro deve renderizar PasswordField para senha e confirmação de senha',
  );
  assert.match(
    registrationSrc,
    /<PasswordField\b[^>]*id=["']registration-confirmation["'][^>]*label=["']Confirme a senha["'][^>]*inputProps=\{\{[^}]*name:\s*['"]confirmation['"][^}]*\}\}/,
    '/registro deve usar PasswordField com id="registration-confirmation", label="Confirme a senha" e name: \'confirmation\'',
  );
  assert.match(
    registrationSrc,
    /accept=["']\.pem["'][^>]*onChange=\{[\s\S]*?event\.target\.value\s*=\s*['"]['"]/,
    '/registro deve limpar event.target.value = \'\' no onChange do input .pem',
  );
});

test('test_registration_page_uses_password_field_for_invite_and_fail_closed_change_invite', () => {
  const registrationSrc = readFileSync(join(root, 'app/registro/page.tsx'), 'utf8');

  assert.equal(
    /<input\b[^>]*id=["']invitation-token["'][^>]*type=["']password["']|<input\b[^>]*type=["']password["'][^>]*id=["']invitation-token["']/.test(
      registrationSrc,
    ),
    false,
    '/registro não deve renderizar <input id="invitation-token" type="password"> cru na Etapa 01',
  );
  assert.ok(
    (registrationSrc.match(/<PasswordField\b/g) || []).length >= 3,
    '/registro deve renderizar PasswordField para código do convite, senha e confirmação de senha',
  );
  assert.match(
    registrationSrc,
    /<PasswordField\b[^>]*id=["']invitation-token["'][^>]*label=["']Código do convite["'][^>]*inputProps=\{\{[\s\S]*?autoComplete:\s*['"]off['"][\s\S]*?maxLength:\s*128[\s\S]*?disabled:\s*busy[\s\S]*?['"]aria-describedby['"]:\s*['"]invitation-help['"][\s\S]*?\}\}/,
    '/registro deve usar PasswordField com id="invitation-token", label="Código do convite" preservando autoComplete="off", maxLength={128}, disabled={busy} e aria-describedby="invitation-help"',
  );

  const handlerMatch = registrationSrc.match(
    /function\s+handleChangeInvite\s*\(\s*\)\s*\{([\s\S]*?)\}/,
  );
  assert.ok(
    handlerMatch,
    '/registro deve definir o handler handleChangeInvite() para reset fail-closed do convite',
  );
  const handlerBody = handlerMatch[1];
  assert.match(
    handlerBody,
    /if\s*\(\s*busy\s*\|\|\s*signingKey\.busy\s*\)\s*return\s*;/,
    'handleChangeInvite deve retornar imediatamente se busy || signingKey.busy (fail-closed)',
  );
  assert.match(
    handlerBody,
    /\bsetInvite\s*\(\s*null\s*\)/,
    'handleChangeInvite deve limpar o convite com setInvite(null)',
  );
  assert.match(
    handlerBody,
    /\bsigningKey\.reset\s*\(\s*\)/,
    'handleChangeInvite deve resetar a chave de assinatura com signingKey.reset()',
  );
  assert.match(
    handlerBody,
    /\bsetDownloaded\s*\(\s*false\s*\)/,
    'handleChangeInvite deve resetar downloaded com setDownloaded(false)',
  );
  assert.match(
    handlerBody,
    /\bsetError\s*\(\s*['"]['"]\s*\)/,
    'handleChangeInvite deve limpar o erro com setError(\'\')',
  );

  const summaryMatch = registrationSrc.match(
    /<div\s+className=["']invitation-summary["']>[\s\S]*?<\/div>\s*\n/,
  );
  assert.ok(summaryMatch, '/registro deve renderizar div.invitation-summary na Etapa 02');
  assert.match(
    summaryMatch[0],
    /<button\b[^>]*type=["']button["'][^>]*className=["']button secondary["'][^>]*disabled=\{\s*busy\s*\|\|\s*signingKey\.busy\s*\}[^>]*onClick=\{\s*handleChangeInvite\s*\}>Usar outro convite<\/button>/,
    'div.invitation-summary deve renderizar botão type="button" "Usar outro convite" desabilitado durante busy || signingKey.busy chamando handleChangeInvite',
  );
});

test('test_registration_and_recovery_delegate_pem_validation_to_readValidatedPemFile', async () => {
  // 1. Contrato de mensagens de erro PEM e comportamento puro de readValidatedPemFile
  assert.equal(typeof PEM_KEY_EMPTY_ERROR, 'string');
  assert.ok(PEM_KEY_EMPTY_ERROR.length > 0, 'PEM_KEY_EMPTY_ERROR deve ser uma mensagem não vazia em pt-BR');
  assert.equal(typeof PEM_KEY_MAX_BYTES_ERROR, 'string');
  assert.ok(PEM_KEY_MAX_BYTES_ERROR.length > 0, 'PEM_KEY_MAX_BYTES_ERROR deve ser uma mensagem não vazia em pt-BR');

  let emptyTextCalled = false;
  await assert.rejects(
    () =>
      readValidatedPemFile({
        size: 0,
        text: async () => {
          emptyTextCalled = true;
          return '';
        },
      }),
    (err) => err instanceof Error && err.message === PEM_KEY_EMPTY_ERROR,
    'readValidatedPemFile deve rejeitar arquivo vazio com PEM_KEY_EMPTY_ERROR',
  );
  assert.equal(emptyTextCalled, false, 'readValidatedPemFile não deve chamar file.text() para arquivo vazio');

  let oversizedTextCalled = false;
  await assert.rejects(
    () =>
      readValidatedPemFile({
        size: MAX_GOVERNANCE_PEM_BYTES + 1,
        text: async () => {
          oversizedTextCalled = true;
          return 'x'.repeat(MAX_GOVERNANCE_PEM_BYTES + 1);
        },
      }),
    (err) => err instanceof Error && err.message === PEM_KEY_MAX_BYTES_ERROR,
    'readValidatedPemFile deve rejeitar arquivo acima de 2 KiB com PEM_KEY_MAX_BYTES_ERROR',
  );
  assert.equal(oversizedTextCalled, false, 'readValidatedPemFile não deve chamar file.text() para arquivo > 2 KiB');

  const validPem = '-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIA==\n-----END PRIVATE KEY-----\n';
  assert.equal(
    await readValidatedPemFile({ size: validPem.length, text: async () => validPem }),
    validPem,
    'readValidatedPemFile deve retornar o conteúdo de um arquivo PEM válido',
  );

  // 2. Hook compartilhado useLocalSigningKey encapsula geração, importação via readValidatedPemFile e guarda instanceof Error em pt-BR
  const hookPath = join(root, 'lib/use-local-signing-key.ts');
  assert.equal(existsSync(hookPath), true, 'apps/arkhe-intra/lib/use-local-signing-key.ts deve existir');
  const hookSrc = readFileSync(hookPath, 'utf8');
  assert.match(
    hookSrc,
    /export\s+type\s+UseLocalSigningKeyResult\s*=\s*\{[\s\S]*?\bkey:\s*CryptoKey\s*\|\s*null;[\s\S]*?\bpublicKey:\s*string;[\s\S]*?\bprivatePem:\s*string;[\s\S]*?\bbusy:\s*boolean;[\s\S]*?\berror:\s*string;[\s\S]*?\bgenerate:\s*\(\)\s*=>[\s\S]*?\bimportFile:\s*\([\s\S]*?\breset:\s*\(\)\s*=>\s*void;/,
    'use-local-signing-key.ts deve exportar o contrato completo UseLocalSigningKeyResult',
  );
  assert.ok(
    hookSrc.includes('export function useLocalSigningKey('),
    'use-local-signing-key.ts deve exportar useLocalSigningKey',
  );
  assert.match(
    hookSrc,
    /import\s*\{[^}]*\breadValidatedPemFile\b[^}]*\}\s*from\s*['"]@\/lib\/client['"]/,
    'use-local-signing-key.ts deve importar readValidatedPemFile de @/lib/client',
  );
  assert.match(
    hookSrc,
    /import\s*\{[^}]*\bgenerateRegistrationKey\b[^}]*\bimportRegistrationKey\b[^}]*\}\s*from\s*['"]@\/lib\/credential-keys['"]/,
    'use-local-signing-key.ts deve importar generateRegistrationKey e importRegistrationKey de @/lib/credential-keys',
  );

  const readIdx = hookSrc.indexOf('await readValidatedPemFile(');
  const importIdx = hookSrc.indexOf('await importRegistrationKey(');
  assert.ok(readIdx !== -1, 'useLocalSigningKey deve validar/ler .pem com await readValidatedPemFile(...)');
  assert.ok(importIdx !== -1, 'useLocalSigningKey deve importar a chave com await importRegistrationKey(...)');
  assert.ok(
    readIdx < importIdx,
    'useLocalSigningKey deve executar await readValidatedPemFile(...) antes de await importRegistrationKey(...)',
  );
  assert.match(
    hookSrc,
    /\bcause\s+instanceof\s+Error\b/,
    'use-local-signing-key.ts deve proteger tratamento de erro com guarda cause instanceof Error',
  );
  assert.equal(
    /\(cause\s+as\s+Error\)\.message/.test(hookSrc),
    false,
    'use-local-signing-key.ts não deve usar cast inseguro (cause as Error).message',
  );

  // Contrato executável de normalizeLocalSigningKeyError: preserva erros pt-BR conhecidos e normaliza falhas WebCrypto
  const normalizeMatch = hookSrc.match(
    /export\s+function\s+normalizeLocalSigningKeyError\s*\([^)]*\)\s*:\s*string\s*\{([\s\S]*?)\n\}/,
  );
  assert.ok(normalizeMatch, 'use-local-signing-key.ts deve implementar normalizeLocalSigningKeyError');
  const fallbackMatch = hookSrc.match(
    /export\s+const\s+LOCAL_SIGNING_KEY_FALLBACK_ERROR\s*=\s*(['"])([\s\S]*?)\1/,
  );
  assert.ok(fallbackMatch, 'use-local-signing-key.ts deve exportar LOCAL_SIGNING_KEY_FALLBACK_ERROR');
  const normalizeError = new Function(
    'PEM_KEY_MAX_BYTES_ERROR',
    'PEM_KEY_EMPTY_ERROR',
    'LOCAL_SIGNING_KEY_FALLBACK_ERROR',
    'cause',
    normalizeMatch[1],
  ).bind(null, PEM_KEY_MAX_BYTES_ERROR, PEM_KEY_EMPTY_ERROR, fallbackMatch[2]);

  assert.equal(
    normalizeError(new Error(PEM_KEY_EMPTY_ERROR)),
    PEM_KEY_EMPTY_ERROR,
    'normalizeLocalSigningKeyError deve preservar PEM_KEY_EMPTY_ERROR em pt-BR',
  );
  assert.equal(
    normalizeError(new Error(PEM_KEY_MAX_BYTES_ERROR)),
    PEM_KEY_MAX_BYTES_ERROR,
    'normalizeLocalSigningKeyError deve preservar PEM_KEY_MAX_BYTES_ERROR em pt-BR',
  );
  assert.equal(
    normalizeError(new Error('Selecione uma chave Ed25519 PKCS#8 PEM válida.')),
    'Selecione uma chave Ed25519 PKCS#8 PEM válida.',
    'normalizeLocalSigningKeyError deve preservar erro pt-BR de formato PKCS#8 inválido',
  );
  assert.equal(
    normalizeError(new Error('DataError: invalid key data')),
    fallbackMatch[2],
    'normalizeLocalSigningKeyError deve normalizar erros WebCrypto em inglês para mensagem pt-BR',
  );

  // 3. Consumidores /registro e /recuperar delegam para useLocalSigningKey sem lógica duplicada
  for (const relPath of ['app/registro/page.tsx', 'app/recuperar/page.tsx']) {
    const src = readFileSync(join(root, relPath), 'utf8');
    assert.match(
      src,
      /import\s*\{[^}]*\buseLocalSigningKey\b[^}]*\}\s*from\s*['"]@\/lib\/use-local-signing-key['"]/,
      `${relPath} deve importar useLocalSigningKey de @/lib/use-local-signing-key`,
    );
    assert.ok(src.includes('useLocalSigningKey('), `${relPath} deve consumir useLocalSigningKey()`);
    assert.ok(src.includes('.generate('), `${relPath} deve delegar geração para o hook useLocalSigningKey`);
    assert.ok(src.includes('.importFile('), `${relPath} deve delegar importação .pem para o hook useLocalSigningKey`);
    assert.equal(
      /\bfunction\s+prepareKey\b/.test(src),
      false,
      `${relPath} não deve manter helper duplicado prepareKey`,
    );
    assert.equal(
      /file\.size\s*>\s*2048/.test(src),
      false,
      `${relPath} não deve validar file.size > 2048 inline; delegue a readValidatedPemFile via useLocalSigningKey`,
    );
    assert.equal(
      /\bawait\s+file\.text\s*\(/.test(src),
      false,
      `${relPath} não deve chamar await file.text() diretamente`,
    );
    assert.equal(
      /\b(?:generateRegistrationKey|importRegistrationKey)\b/.test(src),
      false,
      `${relPath} não deve importar nem invocar generateRegistrationKey/importRegistrationKey diretamente`,
    );
  }

  const recoverySrc = readFileSync(join(root, 'app/recuperar/page.tsx'), 'utf8');
  const keySection = recoverySrc.slice(0, recoverySrc.indexOf('<form'));
  assert.equal(
    /\(cause\s+as\s+Error\)\.message/.test(keySection),
    false,
    '/recuperar não deve usar cast inseguro (cause as Error).message nos fluxos de geração/importação de chave',
  );
});

test('DocumentList: sincronização na URL (q, state, dept, sort), seletor de departamento e cópia acessível', () => {
  const documentListSrc = readFileSync(join(root, 'components/document-list.tsx'), 'utf8');
  const editorDraftsCss = readFileSync(join(root, 'app/editor-drafts.css'), 'utf8');

  // Contrato URL-driven sem estado efêmero duplicado de stateFilter/sort
  assert.ok(documentListSrc.includes('useSearchParams'), 'document-list.tsx deve ler filtros da URL via useSearchParams');
  assert.ok(
    documentListSrc.includes('router.replace(nextUrl, { scroll: false })'),
    'document-list.tsx deve atualizar a URL via router.replace(..., { scroll: false })',
  );
  assert.ok(documentListSrc.includes('parseDocumentListQuery'), 'document-list.tsx deve usar parseDocumentListQuery');
  assert.ok(documentListSrc.includes('serializeDocumentListQuery'), 'document-list.tsx deve usar serializeDocumentListQuery');
  assert.ok(documentListSrc.includes('filterDocuments'), 'document-list.tsx deve usar filterDocuments');
  assert.ok(documentListSrc.includes('DOCUMENT_DEPARTMENTS'), 'document-list.tsx deve popular departamentos com DOCUMENT_DEPARTMENTS');
  assert.equal(
    documentListSrc.includes("useState('all')"),
    false,
    'document-list.tsx não deve manter stateFilter duplicado em useState',
  );
  assert.equal(
    documentListSrc.includes("useState('recent')"),
    false,
    'document-list.tsx não deve manter sort duplicado em useState',
  );

  // Controles acessíveis obrigatórios em pt-BR
  assert.ok(
    documentListSrc.includes('aria-label="Filtrar por departamento"'),
    'document-list.tsx deve renderizar <select aria-label="Filtrar por departamento">',
  );
  assert.ok(
    documentListSrc.includes('Limpar filtros'),
    'document-list.tsx deve oferecer ação Limpar filtros quando houver filtro ativo',
  );
  assert.ok(
    documentListSrc.includes('<CopyButton') && documentListSrc.includes('label="Copiar link da consulta"'),
    'document-list.tsx deve usar CopyButton acessível (aria-live="polite") com rótulo "Copiar link da consulta"',
  );

  // CSS responsivo sem layout shift e foco visível WCAG 2.2
  assert.ok(
    editorDraftsCss.includes('.library-tools.library-tools--documents'),
    'editor-drafts.css deve definir layout responsivo para .library-tools--documents',
  );
  assert.ok(
    editorDraftsCss.includes('.library-tools-actions .button:focus-visible'),
    'editor-drafts.css deve manter foco visível :focus-visible na barra de ações',
  );
});

test('credenciais tab URL sync and invite link copy', () => {
  // 1. Contrato puro resolveCredentialsTab: valores permitidos e fallback determinístico para 'human'
  assert.equal(resolveCredentialsTab('human'), 'human');
  assert.equal(resolveCredentialsTab('api-keys'), 'api-keys');
  assert.equal(resolveCredentialsTab('  API-KEYS  '), 'api-keys');
  assert.equal(resolveCredentialsTab('tokens'), 'tokens');
  assert.equal(resolveCredentialsTab('  TOKENS  '), 'tokens');
  assert.equal(resolveCredentialsTab(null), 'human');
  assert.equal(resolveCredentialsTab(undefined), 'human');
  assert.equal(resolveCredentialsTab(''), 'human');
  assert.equal(resolveCredentialsTab('invalid-tab'), 'human');

  // 2. Contrato de construção do link completo de registro reutilizado por /credenciais
  assert.equal(
    buildInviteRegistrationLink('https://intra.arkhe.local/', 'tok-123'),
    'https://intra.arkhe.local/registro#token=tok-123',
  );

  // 3. Superfície /credenciais: <Suspense>, sincronização ?tab= via useSearchParams/router.replace e back/forward via useEffect
  const credenciaisSrc = readFileSync(join(root, 'app/credenciais/page.tsx'), 'utf8');

  assert.match(
    credenciaisSrc,
    /<Suspense\b[^>]*>[\s\S]*?<\/Suspense>/,
    '/credenciais deve envolver o conteúdo que usa useSearchParams() em <Suspense>',
  );
  assert.ok(
    credenciaisSrc.includes('useSearchParams'),
    '/credenciais deve ler o parâmetro ?tab= via useSearchParams',
  );
  assert.ok(
    credenciaisSrc.includes('useRouter'),
    '/credenciais deve usar useRouter para sincronizar a aba na URL',
  );
  assert.ok(
    credenciaisSrc.includes('resolveCredentialsTab'),
    '/credenciais deve validar a aba via resolveCredentialsTab',
  );
  assert.match(
    credenciaisSrc,
    /const\s+\[activeTab\s*,\s*setActiveTab\]\s*=\s*useState<CredentialsTab>\([\s\S]*?resolveCredentialsTab\(searchParams\.get\(['"]tab['"]\)\)/,
    '/credenciais deve inicializar o único estado activeTab via resolveCredentialsTab(searchParams.get("tab"))',
  );
  assert.match(
    credenciaisSrc,
    /router\.replace\([\s\S]*?\{\s*scroll:\s*false\s*\}\)/,
    '/credenciais deve sincronizar trocas de aba na URL via router.replace(..., { scroll: false })',
  );
  assert.match(
    credenciaisSrc,
    /useEffect\(\(\)\s*=>\s*\{[\s\S]*?resolveCredentialsTab\(searchParams\.get\(['"]tab['"]\)\)[\s\S]*?\},\s*\[searchParams\]\)/,
    '/credenciais deve refletir navegação back/forward via useEffect sobre searchParams',
  );

  // 4. Cópia em 1 clique do link completo de registro via CopyButton + buildInviteRegistrationLink
  assert.ok(
    credenciaisSrc.includes('buildInviteRegistrationLink'),
    '/credenciais deve montar o link completo de registro com buildInviteRegistrationLink',
  );
  assert.ok(
    credenciaisSrc.includes('<CopyButton') &&
      credenciaisSrc.includes('label="Copiar link de convite"'),
    '/credenciais deve renderizar CopyButton com label="Copiar link de convite"',
  );
  assert.equal(
    credenciaisSrc.includes('navigator.clipboard.writeText(invite.token)'),
    false,
    '/credenciais não deve manter cópia manual do token bruto sem o controle unificado CopyButton',
  );
});

test('assistente copy response and keyboard submit', () => {
  // 1. Contrato puro de detecção de atalho Ctrl+Enter / Cmd+Enter
  assert.equal(
    shouldSubmitAssistantShortcut({ key: 'Enter', ctrlKey: true }, { busy: false, prompt: 'Explique integridade.' }),
    true,
    'Ctrl+Enter com prompt preenchido e fora de carregamento deve autorizar envio',
  );
  assert.equal(
    shouldSubmitAssistantShortcut({ key: 'Enter', metaKey: true }, { busy: false, prompt: 'Explique integridade.' }),
    true,
    'Cmd+Enter com prompt preenchido e fora de carregamento deve autorizar envio',
  );
  assert.equal(
    shouldSubmitAssistantShortcut({ key: 'Enter' }, { busy: false, prompt: 'Explique integridade.' }),
    false,
    'Enter simples sem modificador deve manter quebra de linha no textarea',
  );
  assert.equal(
    shouldSubmitAssistantShortcut({ key: 'Enter', shiftKey: true }, { busy: false, prompt: 'Explique integridade.' }),
    false,
    'Shift+Enter deve manter quebra de linha no textarea',
  );
  assert.equal(
    shouldSubmitAssistantShortcut({ key: 'Enter', ctrlKey: true, altKey: true }, { busy: false, prompt: 'Explique integridade.' }),
    false,
    'Ctrl+Alt+Enter não deve disparar envio acidental',
  );
  assert.equal(
    shouldSubmitAssistantShortcut({ key: 'Enter', ctrlKey: true, isComposing: true }, { busy: false, prompt: 'Explique integridade.' }),
    false,
    'Ctrl+Enter durante composição IME não deve disparar envio',
  );
  assert.equal(
    shouldSubmitAssistantShortcut({ key: 'Enter', ctrlKey: true }, { busy: true, prompt: 'Explique integridade.' }),
    false,
    'Ctrl+Enter durante carregamento (busy) não deve permitir envio duplicado',
  );
  assert.equal(
    shouldSubmitAssistantShortcut({ key: 'Enter', metaKey: true }, { busy: true, prompt: 'Explique integridade.' }),
    false,
    'Cmd+Enter durante carregamento (busy) não deve permitir envio duplicado',
  );
  assert.equal(
    shouldSubmitAssistantShortcut({ key: 'Enter', ctrlKey: true }, { busy: false, prompt: '   \n\t  ' }),
    false,
    'Ctrl+Enter com prompt vazio ou apenas espaços não deve disparar envio',
  );
  assert.equal(
    shouldSubmitAssistantShortcut({ key: 'a', ctrlKey: true }, { busy: false, prompt: 'Explique integridade.' }),
    false,
    'Outros atalhos com Ctrl não devem disparar envio',
  );

  // 2. Contrato consumidor em app/assistente/page.tsx: CopyButton acessível por resposta do assistente
  const assistenteSrc = readFileSync(join(root, 'app/assistente/page.tsx'), 'utf8');
  assert.match(
    assistenteSrc,
    /import\s*\{[^}]*\bCopyButton\b[^}]*\}\s*from\s*['"]\.\.\/\.\.\/components\/copy-button['"]/,
    '/assistente deve importar CopyButton de ../../components/copy-button',
  );
  assert.match(
    assistenteSrc,
    /message\.role\s*===\s*'assistant'[\s\S]*?<CopyButton[\s\S]*?value=\{message\.text\}[\s\S]*?label="Copiar resposta"[\s\S]*?ariaLabel=/,
    '/assistente deve renderizar CopyButton vinculado a message.text com label="Copiar resposta" e ariaLabel acessível em cada resposta do assistente',
  );

  // 3. Contrato consumidor em app/assistente/page.tsx: envio rápido via onKeyDown com Ctrl/Cmd+Enter
  assert.match(
    assistenteSrc,
    /import\s*\{[^}]*\bshouldSubmitAssistantShortcut\b[^}]*\}\s*from\s*['"]@\/lib\/client['"]/,
    '/assistente deve importar shouldSubmitAssistantShortcut de @/lib/client',
  );
  assert.match(
    assistenteSrc,
    /shouldSubmitAssistantShortcut\([\s\S]*?event\.ctrlKey[\s\S]*?event\.metaKey[\s\S]*?\{\s*busy,\s*prompt\s*\}/,
    '/assistente deve validar Ctrl/Cmd+Enter via shouldSubmitAssistantShortcut respeitando busy e prompt',
  );
  assert.match(
    assistenteSrc,
    /<textarea[\s\S]*?onKeyDown=\{handlePromptKeyDown\}/,
    '/assistente deve conectar onKeyDown={handlePromptKeyDown} ao textarea do prompt',
  );
  assert.ok(
    assistenteSrc.includes('event.preventDefault()') && assistenteSrc.includes('requestSubmit()'),
    '/assistente deve chamar event.preventDefault() e requestSubmit() ao acionar Ctrl/Cmd+Enter',
  );
  assert.ok(
    assistenteSrc.includes('Ctrl+Enter') && assistenteSrc.includes('Cmd+Enter'),
    '/assistente deve exibir dica discreta de atalho Ctrl+Enter / Cmd+Enter junto ao botão de envio',
  );
});

test('parseApiResponsePayload and pt-BR HTTP status fallback contract', () => {
  assert.deepEqual(parseApiResponsePayload('', 'application/json'), { kind: 'empty', rawText: '' });
  assert.deepEqual(parseApiResponsePayload('   \n\t  ', null), { kind: 'empty', rawText: '   \n\t  ' });

  const jsonParsed = parseApiResponsePayload('{"error":"Token expirado."}', 'application/json; charset=utf-8');
  assert.deepEqual(jsonParsed, {
    kind: 'json',
    value: { error: 'Token expirado.' },
    rawText: '{"error":"Token expirado."}',
  });
  assert.equal(resolveApiErrorMessage(401, jsonParsed), 'Token expirado.');

  const problemJsonParsed = parseApiResponsePayload('{"ok":true}', 'application/problem+json');
  assert.equal(problemJsonParsed.kind, 'json');

  const htmlParsed = parseApiResponsePayload('<html><body>502 Bad Gateway</body></html>', 'text/html; charset=utf-8');
  assert.equal(htmlParsed.kind, 'non-json');
  assert.match(resolveApiErrorMessage(502, htmlParsed), /502/);
  assert.equal(resolveApiErrorMessage(502, htmlParsed).includes('<html>'), false);

  const htmlWithoutHeader = parseApiResponsePayload('<!doctype html><html>504 Gateway Timeout</html>', null);
  assert.equal(htmlWithoutHeader.kind, 'non-json');
  assert.match(resolveApiErrorMessage(504, htmlWithoutHeader), /504/);

  const plainTextParsed = parseApiResponsePayload('Internal Server Error', 'text/plain');
  assert.equal(plainTextParsed.kind, 'non-json');
  assert.match(resolveApiErrorMessage(500, plainTextParsed), /HTTP 500/);

  const malformedJson = parseApiResponsePayload('{"broken":', 'application/json');
  assert.equal(malformedJson.kind, 'non-json');

  assert.match(formatApiStatusFallbackMessage(413), /tamanho máximo/i);
  assert.match(formatApiStatusFallbackMessage(418), /HTTP 418/);
  assert.match(formatApiStatusFallbackMessage(599), /HTTP 599/);
});

test('api() throws actionable pt-BR ApiError on non-JSON 502/504 HTML and handles empty 204 responses', async () => {
  const originalFetch = globalThis.fetch;
  try {
    // 1. HTML 502 Bad Gateway -> ApiError(502, mensagem pt-BR), nunca SyntaxError
    globalThis.fetch = async () =>
      new Response('<html><head><title>502 Bad Gateway</title></head><body><h1>502 Bad Gateway</h1></body></html>', {
        status: 502,
        headers: { 'content-type': 'text/html; charset=utf-8' },
      });
    await assert.rejects(
      () => api('documents'),
      (err) => {
        assert.ok(err instanceof ApiError, `expected ApiError, got ${err?.name}: ${err?.message}`);
        assert.equal(err.status, 502);
        assert.match(err.message, /502/);
        assert.equal(err.message.includes('<html>'), false);
        return true;
      },
    );

    // 2. HTML 504 Gateway Timeout -> ApiError(504, mensagem pt-BR)
    globalThis.fetch = async () =>
      new Response('<html><body>504 Gateway Timeout</body></html>', {
        status: 504,
        headers: { 'content-type': 'text/html' },
      });
    await assert.rejects(
      () => api('documents'),
      (err) => {
        assert.ok(err instanceof ApiError, `expected ApiError, got ${err?.name}`);
        assert.equal(err.status, 504);
        assert.match(err.message, /504/);
        return true;
      },
    );

    // 3. 413 Payload Too Large não-JSON -> ApiError(413, mensagem pt-BR)
    globalThis.fetch = async () =>
      new Response('<html><body>413 Request Entity Too Large</body></html>', {
        status: 413,
        headers: { 'content-type': 'text/html' },
      });
    await assert.rejects(
      () => api('documents', { body: 'x' }),
      (err) => {
        assert.ok(err instanceof ApiError, `expected ApiError, got ${err?.name}`);
        assert.equal(err.status, 413);
        assert.match(err.message, /tamanho máximo/i);
        return true;
      },
    );

    // 4. Texto plano 500 -> ApiError(500, mensagem pt-BR)
    globalThis.fetch = async () =>
      new Response('Internal Server Error', {
        status: 500,
        headers: { 'content-type': 'text/plain; charset=utf-8' },
      });
    await assert.rejects(
      () => api('documents'),
      (err) => {
        assert.ok(err instanceof ApiError, `expected ApiError, got ${err?.name}`);
        assert.equal(err.status, 500);
        assert.match(err.message, /HTTP 500/);
        return true;
      },
    );

    // 5. Resposta vazia com status 500 -> ApiError(500, mensagem pt-BR)
    globalThis.fetch = async () => new Response('', { status: 500 });
    await assert.rejects(
      () => api('documents'),
      (err) => {
        assert.ok(err instanceof ApiError, `expected ApiError, got ${err?.name}`);
        assert.equal(err.status, 500);
        assert.match(err.message, /HTTP 500/);
        return true;
      },
    );

    // 6. Erro JSON com { error } preserva a mensagem e o status HTTP
    globalThis.fetch = async () =>
      new Response(JSON.stringify({ error: 'Cota mensal excedida.' }), {
        status: 402,
        headers: { 'content-type': 'application/json' },
      });
    await assert.rejects(
      () => api('billing'),
      (err) => {
        assert.ok(err instanceof ApiError, `expected ApiError, got ${err?.name}`);
        assert.equal(err.status, 402);
        assert.equal(err.message, 'Cota mensal excedida.');
        return true;
      },
    );

    // 7. Resposta 204 vazia com response.ok -> retorna undefined sem erro
    globalThis.fetch = async () => new Response(null, { status: 204 });
    const noContent = await api('sessions/current', undefined, 'DELETE');
    assert.equal(noContent, undefined);

    // 8. Resposta 200 ok mas com HTML inválido (ex.: proxy interceptou) -> ApiError(200, mensagem pt-BR)
    globalThis.fetch = async () =>
      new Response('<html><body>Portal de login</body></html>', {
        status: 200,
        headers: { 'content-type': 'text/html' },
      });
    await assert.rejects(
      () => api('documents'),
      (err) => {
        assert.ok(err instanceof ApiError, `expected ApiError, got ${err?.name}`);
        assert.equal(err.status, 200);
        assert.match(err.message, /resposta inválida/i);
        return true;
      },
    );

    // 9. Resposta 200 JSON válida -> retorna payload parseado
    globalThis.fetch = async () =>
      new Response(JSON.stringify({ ok: true, id: 'doc-1' }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    const okPayload = await api('documents');
    assert.deepEqual(okPayload, { ok: true, id: 'doc-1' });
  } finally {
    globalThis.fetch = originalFetch;
  }
});

test('credenciais_mounts_tokens_tab_with_api_tokens_panel', () => {
  assert.equal(resolveCredentialsTab('tokens'), 'tokens');
  assert.equal(resolveCredentialsTab('  TOKENS  '), 'tokens');

  const credenciaisSrc = readFileSync(join(root, 'app/credenciais/page.tsx'), 'utf8');
  assert.match(
    credenciaisSrc,
    /import\s*\{[^}]*\bApiTokensPanel\b[^}]*\}\s*from\s*['"]@\/components\/api-tokens-panel['"]/,
    '/credenciais deve importar ApiTokensPanel de @/components/api-tokens-panel',
  );
  assert.match(
    credenciaisSrc,
    /<Tabs\.Trigger\s+value="tokens"\s+className="credential-tab">\s*Tokens de chamada \(CallerToken\)\s*<\/Tabs\.Trigger>/,
    '/credenciais deve expor a 3ª aba value="tokens" com rótulo pt-BR "Tokens de chamada (CallerToken)"',
  );
  assert.match(
    credenciaisSrc,
    /<Tabs\.Content\s+value="tokens">\s*<ApiTokensPanel\s*\/>\s*<\/Tabs\.Content>/,
    '/credenciais deve renderizar <ApiTokensPanel /> dentro de <Tabs.Content value="tokens">',
  );
  const activeTabDecls = credenciaisSrc.match(/const\s+\[activeTab\s*,\s*setActiveTab\]/g) ?? [];
  assert.equal(
    activeTabDecls.length,
    1,
    '/credenciais deve preservar exatamente uma declaração de [activeTab, setActiveTab]',
  );
});

test('avaliacoes_guards_promote_and_rollback_with_confirm_dialog', () => {
  const avaliacoesSrc = readFileSync(join(root, 'app/avaliacoes/page.tsx'), 'utf8');

  assert.equal(
    avaliacoesSrc.includes('window.confirm'),
    false,
    '/avaliacoes não deve usar window.confirm',
  );
  assert.match(
    avaliacoesSrc,
    /import\s*\{[^}]*\bConfirmDialog\b[^}]*\}\s*from\s*['"]@\/components\/confirm-dialog['"]/,
    '/avaliacoes deve importar ConfirmDialog de @/components/confirm-dialog',
  );
  assert.equal(
    /onClick=\{\(\)\s*=>\s*void operation\(\(\)\s*=>\s*decide\(/.test(avaliacoesSrc),
    false,
    '/avaliacoes não deve acionar decide() diretamente no onClick sem ConfirmDialog',
  );
  assert.match(
    avaliacoesSrc,
    /aria-haspopup="dialog"[\s\S]*?setConfirmDecision\(\{kind:'promote'[\s\S]*?>Assinar promoção do candidato<\/button>/,
    'Botão "Assinar promoção do candidato" deve abrir ConfirmDialog via setConfirmDecision(promote)',
  );
  assert.match(
    avaliacoesSrc,
    /aria-haspopup="dialog"[\s\S]*?setConfirmDecision\(\{kind:'rollback'[\s\S]*?>Assinar rollback do estudo<\/button>/,
    'Botão "Assinar rollback do estudo" deve abrir ConfirmDialog via setConfirmDecision(rollback)',
  );
  assert.match(
    avaliacoesSrc,
    /<ConfirmDialog[\s\S]*?id="avaliacoes-decision-confirm-dialog"[\s\S]*?Promoção do candidato[\s\S]*?Rollback do estudo[\s\S]*?error=\{confirmError\}[\s\S]*?returnFocusTo=\{confirmTriggerRef\}[\s\S]*?fallbackFocusRef=\{decisionsHeadingRef\}[\s\S]*?onConfirm=\{executeConfirmDecision\}/,
    '/avaliacoes deve montar ConfirmDialog resumindo estudo, ação e ciclo/alvo com foco acessível e executeConfirmDecision',
  );
});

test('assistente_guards_clear_conversation_with_confirm_dialog', () => {
  const assistenteSrc = readFileSync(join(root, 'app/assistente/page.tsx'), 'utf8');

  assert.equal(
    assistenteSrc.includes('window.confirm'),
    false,
    '/assistente não deve usar window.confirm',
  );
  assert.match(
    assistenteSrc,
    /import\s*\{[^}]*\bConfirmDialog\b[^}]*\}\s*from\s*['"]@\/components\/confirm-dialog['"]/,
    '/assistente deve importar ConfirmDialog de @/components/confirm-dialog',
  );
  assert.equal(
    /onClick=\{\(\)\s*=>\s*\{\s*setMessages\(\[\]\);/.test(assistenteSrc),
    false,
    'Botão "Limpar conversa" não deve limpar mensagens diretamente sem ConfirmDialog',
  );
  assert.match(
    assistenteSrc,
    /ref=\{clearButtonRef\}[\s\S]*?aria-haspopup="dialog"[\s\S]*?onClick=\{\(\)\s*=>\s*setConfirmClearOpen\(true\)\}[\s\S]*?Limpar conversa<\/button>/,
    'Botão "Limpar conversa" deve abrir ConfirmDialog via setConfirmClearOpen(true)',
  );
  assert.match(
    assistenteSrc,
    /<ConfirmDialog[\s\S]*?id="assistente-clear-confirm-dialog"[\s\S]*?open=\{confirmClearOpen\}[\s\S]*?histórico local[\s\S]*?returnFocusTo=\{clearButtonRef\}[\s\S]*?fallbackFocusRef=\{promptInput\}[\s\S]*?onConfirm=\{[\s\S]*?setMessages\(\[\]\)/,
    '/assistente deve montar ConfirmDialog avisando sobre remoção do histórico local e restaurando foco ao fechar',
  );
});

test('DocumentDetail uses JsonReceiptFileInput with size cap, pt-BR parse error, and input reset', async () => {
  const docDetailSrc = readFileSync(join(root, 'components/document-detail.tsx'), 'utf8');
  const receiptInputSrc = readFileSync(join(root, 'components/json-receipt-file-input.tsx'), 'utf8');

  // 1. DocumentDetail importa e usa JsonReceiptFileInput, sem formulário inline nem JSON.parse bruto
  assert.match(
    docDetailSrc,
    /import\s*\{[^}]*\bJsonReceiptFileInput\b[^}]*\}\s*from\s*['"]\.\/json-receipt-file-input['"]/,
    'document-detail.tsx deve importar JsonReceiptFileInput de ./json-receipt-file-input',
  );
  assert.match(
    docDetailSrc,
    /<JsonReceiptFileInput[\s\S]*?title="Reconciliar ancoragem"[\s\S]*?label="Recibo Rekor JSON"[\s\S]*?submitLabel="Validar recibo"[\s\S]*?busyLabel="Validando recibo\.\.\."[\s\S]*?busy=\{busy\}[\s\S]*?documents\/\$\{id\}\/reconcile/,
    'document-detail.tsx deve montar JsonReceiptFileInput para reconciliação de ancoragem com busyLabel="Validando recibo..." e busy={busy}',
  );
  assert.equal(
    docDetailSrc.includes('JSON.parse(await file.text())'),
    false,
    'document-detail.tsx não deve chamar JSON.parse(await file.text()) bruto inline',
  );
  assert.equal(
    /<input[^>]*name="receipt"/.test(docDetailSrc),
    false,
    'document-detail.tsx não deve manter <input type="file" name="receipt"> inline',
  );

  // 2. Contrato estrutural de JsonReceiptFileInput: interface, limite antes de file.text(), disabled, reset e erro pt-BR
  assert.ok(
    receiptInputSrc.includes('export interface JsonReceiptFileInputProps'),
    'json-receipt-file-input.tsx deve exportar JsonReceiptFileInputProps',
  );
  assert.ok(
    receiptInputSrc.includes('export const DEFAULT_MAX_RECEIPT_BYTES = 256 * 1024;'),
    'json-receipt-file-input.tsx deve definir DEFAULT_MAX_RECEIPT_BYTES = 256 * 1024 (256 KiB)',
  );
  assert.equal(
    /className="[^"]*(?:^|\s)card(?:\s|")/.test(receiptInputSrc),
    false,
    'json-receipt-file-input.tsx não deve usar classe órfã .card',
  );

  const sizeCheckIndex = receiptInputSrc.indexOf('file.size > maxBytes');
  const fileTextIndex = receiptInputSrc.indexOf('await file.text()');
  assert.ok(
    sizeCheckIndex !== -1 && fileTextIndex !== -1 && sizeCheckIndex < fileTextIndex,
    'JsonReceiptFileInput deve validar file.size > maxBytes antes de chamar await file.text()',
  );
  assert.match(
    receiptInputSrc,
    /<input[\s\S]*?type="file"[\s\S]*?disabled=\{isBusy\}/,
    'JsonReceiptFileInput deve aplicar disabled ao <input type="file"> quando busy',
  );
  assert.match(
    receiptInputSrc,
    /<button[\s\S]*?disabled=\{isBusy\}/,
    'JsonReceiptFileInput deve aplicar disabled ao botão de envio quando busy',
  );
  assert.match(
    receiptInputSrc,
    /finally\s*\{[\s\S]*?input\.value\s*=\s*''/,
    'JsonReceiptFileInput deve limpar input.value = "" no bloco finally após a submissão',
  );
  assert.ok(
    receiptInputSrc.includes('Arquivo JSON inválido. Verifique o conteúdo do recibo e tente novamente.'),
    'JsonReceiptFileInput deve fornecer mensagem pt-BR legível para erro de JSON.parse',
  );
  assert.ok(
    receiptInputSrc.includes('{localError ? <Notice error>{localError}</Notice> : null}'),
    'JsonReceiptFileInput deve exibir erro de validação/leitura em <Notice error>',
  );

  // 3. Verificação executável da função pura readJsonReceiptFile
  const helperMatch = receiptInputSrc.match(
    /export\s+async\s+function\s+readJsonReceiptFile\s*\([\s\S]*?\)\s*:\s*Promise<Record<string,\s*unknown>>\s*\{([\s\S]*?)\n\}/,
  );
  assert.ok(helperMatch, 'json-receipt-file-input.tsx deve exportar readJsonReceiptFile');
  const helperBody = helperMatch[1].replace(/\s+as\s+Record<string,\s*unknown>/g, '').replace(/let parsed:\s*unknown;/g, 'let parsed;');
  const readJsonReceiptFile = new Function(
    'file',
    'maxBytes = 262144',
    `return (async () => {${helperBody}})();`,
  );

  let textCalledOnOversized = false;
  await assert.rejects(
    () =>
      readJsonReceiptFile(
        {
          size: 300 * 1024,
          text: async () => {
            textCalledOnOversized = true;
            return '{}';
          },
        },
        256 * 1024,
      ),
    /excede o limite máximo de 256 KiB/i,
  );
  assert.equal(
    textCalledOnOversized,
    false,
    'readJsonReceiptFile não deve invocar file.text() quando file.size > maxBytes',
  );

  await assert.rejects(
    () => readJsonReceiptFile({ size: 12, text: async () => '{invalido' }),
    err =>
      err instanceof Error &&
      /Arquivo JSON inválido/i.test(err.message) &&
      !/SyntaxError|Unexpected token/i.test(err.message),
  );

  await assert.rejects(
    () => readJsonReceiptFile({ size: 2, text: async () => '[]' }),
    /objeto válido/i,
  );

  const valid = await readJsonReceiptFile({
    size: 28,
    text: async () => '{"entry-1":{"logIndex":7}}',
  });
  assert.deepEqual(valid, { 'entry-1': { logIndex: 7 } });
});

test('recovery link 1-click CopyButton in AccountManagement and #token= prefill + hash cleanup in /recuperar', () => {
  // 1. Contrato puro de buildRecoveryLink + extractInviteTokenFromHash (sem query string)
  const sampleToken = 'rec_tok+1/2=3';
  const recoveryUrl = buildRecoveryLink('https://intra.arkhe.local/', sampleToken);
  assert.equal(recoveryUrl, 'https://intra.arkhe.local/recuperar#token=rec_tok%2B1%2F2%3D3');
  const parsed = new URL(recoveryUrl);
  assert.equal(parsed.pathname, '/recuperar');
  assert.equal(parsed.search, '');
  assert.equal(extractInviteTokenFromHash(parsed.hash), sampleToken);

  // 2. AccountManagement usa CopyButton com buildRecoveryLink e remove instrução manual estática
  const accountMgmtSrc = readFileSync(join(root, 'components/account-management.tsx'), 'utf8');
  assert.match(
    accountMgmtSrc,
    /import\s*\{[^}]*\bbuildRecoveryLink\b[^}]*\}\s*from\s*['"]@\/lib\/client['"]/,
    'components/account-management.tsx deve importar buildRecoveryLink de @/lib/client',
  );
  assert.match(
    accountMgmtSrc,
    /<CopyButton[\s\S]*?value=\{buildRecoveryLink\([\s\S]*?window\.location\.origin[\s\S]*?token[\s\S]*?\)\}[\s\S]*?label="Copiar link de recuperação"/,
    'components/account-management.tsx deve renderizar CopyButton com buildRecoveryLink e label="Copiar link de recuperação"',
  );
  assert.match(
    accountMgmtSrc,
    /<CopyButton[\s\S]*?value=\{token\}[\s\S]*?label="Copiar código"/,
    'components/account-management.tsx deve manter CopyButton secundário para copiar o código bruto',
  );
  assert.equal(
    accountMgmtSrc.includes('Oriente a pessoa a abrir /recuperar'),
    false,
    'components/account-management.tsx não deve manter a instrução manual estática "Oriente a pessoa a abrir /recuperar"',
  );

  // 3. /recuperar extrai #token= via extractInviteTokenFromHash, pré-preenche token e limpa o fragmento via replaceState
  const recuperarSrc = readFileSync(join(root, 'app/recuperar/page.tsx'), 'utf8');
  assert.match(
    recuperarSrc,
    /import\s*\{[^}]*\bextractInviteTokenFromHash\b[^}]*\}\s*from\s*['"]@\/lib\/client['"]/,
    'app/recuperar/page.tsx deve importar extractInviteTokenFromHash de @/lib/client',
  );
  assert.match(
    recuperarSrc,
    /useEffect\(\(\)\s*=>\s*\{[\s\S]*?extractInviteTokenFromHash\(window\.location\.hash\)[\s\S]*?setToken\(hashToken\)[\s\S]*?window\.history\.replaceState\(null,\s*'',\s*window\.location\.pathname\s*\+\s*window\.location\.search\)[\s\S]*?\},\s*\[\]\)/,
    'app/recuperar/page.tsx deve ler window.location.hash em useEffect, pré-preencher token e limpar a URL com window.history.replaceState',
  );
  assert.match(
    recuperarSrc,
    /<PasswordField\b[\s\S]*?inputProps=\{\{[\s\S]*?name:\s*['"]token['"][\s\S]*?value:\s*token[\s\S]*?onChange:\s*event\s*=>\s*setToken\(event\.target\.value\)[\s\S]*?\}\}/,
    'app/recuperar/page.tsx deve vincular o campo name="token" no PasswordField ao estado controlado token',
  );
  assert.ok(
    recuperarSrc.includes("setToken('');"),
    'app/recuperar/page.tsx deve limpar o estado token após submissão bem-sucedida',
  );
});

test('DocumentDetail validates PEM via readValidatedPemFile before challenge and resets privateKey input on error', async () => {
  // 1. Contrato puro readValidatedPemFile: rejeita size === 0 e size > 2048 sem chamar file.text()
  const samplePem = '-----BEGIN PRIVATE KEY-----\nTEST\n-----END PRIVATE KEY-----\n';

  let textCalledOnEmpty = false;
  await assert.rejects(
    () =>
      readValidatedPemFile({
        size: 0,
        text: async () => {
          textCalledOnEmpty = true;
          return '';
        },
      }),
    (err) => {
      assert.equal(err.message, PEM_KEY_EMPTY_ERROR);
      return true;
    },
    'readValidatedPemFile deve rejeitar arquivo PEM vazio (size === 0) com PEM_KEY_EMPTY_ERROR',
  );
  assert.equal(
    textCalledOnEmpty,
    false,
    'readValidatedPemFile não deve invocar file.text() quando file.size === 0',
  );

  let textCalledOnOversized = false;
  await assert.rejects(
    () =>
      readValidatedPemFile({
        size: MAX_GOVERNANCE_PEM_BYTES + 1,
        text: async () => {
          textCalledOnOversized = true;
          return samplePem;
        },
      }),
    (err) => {
      assert.equal(err.message, PEM_KEY_MAX_BYTES_ERROR);
      return true;
    },
    'readValidatedPemFile deve rejeitar arquivo acima de 2048 bytes com PEM_KEY_MAX_BYTES_ERROR',
  );
  assert.equal(
    textCalledOnOversized,
    false,
    'readValidatedPemFile não deve invocar file.text() quando file.size > MAX_GOVERNANCE_PEM_BYTES',
  );

  assert.equal(
    await readValidatedPemFile({ size: samplePem.length, text: async () => samplePem }),
    samplePem,
    'readValidatedPemFile deve ler e retornar arquivo PEM válido dentro do limite de 2 KiB',
  );

  // 2. Contrato puro resetFormFileInput: limpa input[type="file"][name="privateKey"] e tolera ausência
  const mockInput = { value: 'C:\\fakepath\\chave.pem' };
  let queriedSelector = '';
  const resetOk = resetFormFileInput(
    {
      querySelector(selector) {
        queriedSelector = selector;
        return selector === 'input[type="file"][name="privateKey"]' ? mockInput : null;
      },
    },
    'privateKey',
  );
  assert.equal(resetOk, true, 'resetFormFileInput deve retornar true ao limpar o input encontrado');
  assert.equal(queriedSelector, 'input[type="file"][name="privateKey"]');
  assert.equal(mockInput.value, '', 'resetFormFileInput deve limpar input.value para permitir re-seleção');
  assert.equal(resetFormFileInput(null, 'privateKey'), false, 'resetFormFileInput deve retornar false para form nulo');
  assert.equal(
    resetFormFileInput({ querySelector: () => null }, 'privateKey'),
    false,
    'resetFormFileInput deve retornar false quando o input não existe',
  );

  // 3. Consumidor DocumentDetail: valida PEM antes de documents/${id}/challenge, remove await key.text() e limpa privateKey em falha
  const docDetailSrc = readFileSync(join(root, 'components/document-detail.tsx'), 'utf8');

  assert.match(
    docDetailSrc,
    /import\s*\{[^}]*\breadValidatedPemFile\b[^}]*\}\s*from\s*['"]@\/lib\/client['"]/,
    'components/document-detail.tsx deve importar readValidatedPemFile de @/lib/client',
  );
  assert.match(
    docDetailSrc,
    /import\s*\{[^}]*\bresetFormFileInput\b[^}]*\}\s*from\s*['"]@\/lib\/client['"]/,
    'components/document-detail.tsx deve importar resetFormFileInput de @/lib/client',
  );
  assert.equal(
    /\bawait\s+key\.text\s*\(\s*\)/.test(docDetailSrc),
    false,
    'components/document-detail.tsx não deve conter leitura inline bruta await key.text()',
  );

  const readPemIdx = docDetailSrc.indexOf('await readValidatedPemFile(key)');
  const challengeIdx = docDetailSrc.indexOf('documents/${id}/challenge');
  assert.ok(readPemIdx !== -1, 'components/document-detail.tsx deve invocar await readValidatedPemFile(key)');
  assert.ok(challengeIdx !== -1, 'components/document-detail.tsx deve solicitar documents/${id}/challenge');
  assert.ok(
    readPemIdx < challengeIdx,
    'components/document-detail.tsx deve executar await readValidatedPemFile(key) antes de documents/${id}/challenge',
  );

  const challengeMatches = docDetailSrc.match(/documents\/\$\{id\}\/challenge/g) ?? [];
  assert.equal(
    challengeMatches.length,
    1,
    'components/document-detail.tsx deve unificar os três formulários de assinatura em um fluxo único de challenge/assinatura',
  );
  assert.match(
    docDetailSrc,
    /catch\s*\([^)]*\)\s*\{[\s\S]*?resetFormFileInput\(form,\s*['"]privateKey['"]\)[\s\S]*?throw\b/,
    'components/document-detail.tsx deve limpar o input privateKey via resetFormFileInput(form, "privateKey") no caminho de erro e relançar a exceção',
  );
  assert.match(
    docDetailSrc,
    /id="panel-approve"[\s\S]*?submitSignedTransition\(/,
    'formulário panel-approve deve delegar assinatura para submitSignedTransition',
  );
  assert.match(
    docDetailSrc,
    /id="panel-request-changes"[\s\S]*?submitSignedTransition\(/,
    'formulário panel-request-changes deve delegar assinatura para submitSignedTransition',
  );
  assert.match(
    docDetailSrc,
    /className="panel signing"[\s\S]*?submitSignedTransition\([\s\S]*?Firmar assinatura/,
    'formulário Firmar assinatura deve delegar assinatura para submitSignedTransition',
  );
});

test('PemKeyFileInput enforces readValidatedPemFile and resets on error across governance forms', async () => {
  // 0. Contrato puro de readValidatedPemFile(null/undefined) e resetFormFileInput para ownerKey/governanceKey
  await assert.rejects(
    () => readValidatedPemFile(null),
    (err) => err instanceof Error && err.message === PEM_KEY_MAX_BYTES_ERROR,
    'readValidatedPemFile(null) deve rejeitar com PEM_KEY_MAX_BYTES_ERROR sem lançar TypeError',
  );
  await assert.rejects(
    () => readValidatedPemFile(undefined),
    (err) => err instanceof Error && err.message === PEM_KEY_MAX_BYTES_ERROR,
    'readValidatedPemFile(undefined) deve rejeitar com PEM_KEY_MAX_BYTES_ERROR sem lançar TypeError',
  );
  for (const fieldName of ['ownerKey', 'governanceKey']) {
    const input = { value: `C:\\fakepath\\${fieldName}.pem` };
    let queriedSelector = '';
    const cleared = resetFormFileInput(
      {
        querySelector(selector) {
          queriedSelector = selector;
          return selector === `input[type="file"][name="${fieldName}"]` ? input : null;
        },
      },
      fieldName,
    );
    assert.equal(cleared, true, `resetFormFileInput deve limpar o campo ${fieldName}`);
    assert.equal(queriedSelector, `input[type="file"][name="${fieldName}"]`);
    assert.equal(input.value, '', `resetFormFileInput deve zerar input.value para ${fieldName}`);
  }

  const pemInputPath = join(root, 'components/pem-key-file-input.tsx');
  assert.equal(
    existsSync(pemInputPath),
    true,
    'components/pem-key-file-input.tsx deve existir',
  );
  const pemInputSrc = readFileSync(pemInputPath, 'utf8');

  // 1. Contrato estrutural de PemKeyFileInput
  assert.ok(
    pemInputSrc.includes('export interface PemKeyFileInputProps'),
    'pem-key-file-input.tsx deve exportar PemKeyFileInputProps',
  );
  assert.ok(
    pemInputSrc.includes('export interface PemKeyFileInputHandle'),
    'pem-key-file-input.tsx deve exportar PemKeyFileInputHandle',
  );
  assert.ok(
    pemInputSrc.includes('export function PemKeyFileInput'),
    'pem-key-file-input.tsx deve exportar PemKeyFileInput',
  );
  assert.ok(
    pemInputSrc.includes('export async function withValidatedPemKey'),
    'pem-key-file-input.tsx deve exportar withValidatedPemKey',
  );
  assert.match(
    pemInputSrc,
    /import\s*\{[^}]*\breadValidatedPemFile\b[^}]*\}\s*from\s*['"]@\/lib\/client['"]/,
    'pem-key-file-input.tsx deve importar readValidatedPemFile de @/lib/client',
  );
  assert.ok(
    pemInputSrc.includes('await readValidatedPemFile('),
    'PemKeyFileInput deve validar e ler o arquivo via readValidatedPemFile',
  );
  assert.match(
    pemInputSrc,
    /<input[\s\S]*?type="file"[\s\S]*?accept=\{accept\}[\s\S]*?disabled=\{isBusy\}/,
    'PemKeyFileInput deve repassar disabled={isBusy} nativamente ao <input type="file">',
  );
  assert.match(
    pemInputSrc,
    /input\.value\s*=\s*''/,
    'PemKeyFileInput deve resetar input.value = "" em erro',
  );
  assert.ok(
    pemInputSrc.includes('{localError ? <Notice error>{localError}</Notice> : null}'),
    'PemKeyFileInput deve exibir erros locais de validação em <Notice error>',
  );
  assert.equal(
    /className="[^"]*(?:^|\s)card(?:\s|")/.test(pemInputSrc),
    false,
    'pem-key-file-input.tsx não deve usar classe órfã .card',
  );

  // 2. Contrato executável de withValidatedPemKey + readValidatedPemFile:
  //    rejeita 0 bytes e >2 KiB antes de chamar a tarefa (/challenge) e reseta em erro
  const helperMatch = pemInputSrc.match(
    /export\s+async\s+function\s+withValidatedPemKey<T>\s*\([\s\S]*?\)\s*:\s*Promise<T>\s*\{([\s\S]*?)\n\}/,
  );
  assert.ok(helperMatch, 'pem-key-file-input.tsx deve implementar withValidatedPemKey');
  const withValidatedPemKey = new Function(
    'PEM_KEY_MAX_BYTES_ERROR',
    'handle',
    'task',
    `return (async () => {${helperMatch[1]}})();`,
  ).bind(null, PEM_KEY_MAX_BYTES_ERROR);

  const samplePem = '-----BEGIN PRIVATE KEY-----\nTEST\n-----END PRIVATE KEY-----\n';

  // 2a. Handle ausente -> rejeita antes de /challenge
  let challengeCalled = false;
  await assert.rejects(
    () =>
      withValidatedPemKey(null, async () => {
        challengeCalled = true;
      }),
    (err) => err instanceof Error && err.message === PEM_KEY_MAX_BYTES_ERROR,
  );
  assert.equal(challengeCalled, false, 'não deve chamar /challenge quando handle é nulo');

  // 2b. Arquivo vazio (0 bytes) -> rejeita via readValidatedPemFile antes de /challenge e reseta
  let emptyResetCount = 0;
  challengeCalled = false;
  await assert.rejects(
    () =>
      withValidatedPemKey(
        {
          readPem: () => readValidatedPemFile({ size: 0, text: async () => '' }),
          reset: () => {
            emptyResetCount += 1;
          },
        },
        async () => {
          challengeCalled = true;
        },
      ),
    (err) => err instanceof Error && err.message === PEM_KEY_EMPTY_ERROR,
  );
  assert.equal(challengeCalled, false, 'não deve chamar /challenge para PEM vazio (0 bytes)');
  assert.equal(emptyResetCount, 1, 'deve resetar o input em erro de PEM vazio');

  // 2c. Arquivo > 2 KiB -> rejeita antes de /challenge e reseta
  let oversizedResetCount = 0;
  challengeCalled = false;
  await assert.rejects(
    () =>
      withValidatedPemKey(
        {
          readPem: () =>
            readValidatedPemFile({ size: MAX_GOVERNANCE_PEM_BYTES + 1, text: async () => samplePem }),
          reset: () => {
            oversizedResetCount += 1;
          },
        },
        async () => {
          challengeCalled = true;
        },
      ),
    (err) => err instanceof Error && err.message === PEM_KEY_MAX_BYTES_ERROR,
  );
  assert.equal(challengeCalled, false, 'não deve chamar /challenge para PEM > 2 KiB');
  assert.equal(oversizedResetCount, 1, 'deve resetar o input em erro de PEM > 2 KiB');

  // 2d. Falha na assinatura / API após /challenge -> reseta input e propaga erro
  let signingResetCount = 0;
  await assert.rejects(
    () =>
      withValidatedPemKey(
        {
          readPem: () => readValidatedPemFile({ size: samplePem.length, text: async () => samplePem }),
          reset: () => {
            signingResetCount += 1;
          },
        },
        async () => {
          throw new Error('Assinatura rejeitada');
        },
      ),
    /Assinatura rejeitada/,
  );
  assert.equal(signingResetCount, 1, 'deve resetar o input quando /challenge, assinatura ou API falha');

  // 2e. Fluxo válido -> entrega o PEM validado sem resetar prematuramente
  let validResetCount = 0;
  const received = await withValidatedPemKey(
    {
      readPem: () => readValidatedPemFile({ size: samplePem.length, text: async () => samplePem }),
      reset: () => {
        validResetCount += 1;
      },
    },
    async (pem) => pem,
  );
  assert.equal(received, samplePem);
  assert.equal(validResetCount, 0);

  // 3. Integração nos 3 arquivos consumidores (5 formulários no total)
  const consumers = [
    {
      label: 'components/account-management.tsx',
      src: readFileSync(join(root, 'components/account-management.tsx'), 'utf8'),
      expectedForms: 1,
      challengePatterns: [/accounts\/\$\{selected\}\/challenge/],
    },
    {
      label: 'app/equipe/page.tsx',
      src: readFileSync(join(root, 'app/equipe/page.tsx'), 'utf8'),
      expectedForms: 3,
      challengePatterns: [
        /team\/members\/\$\{selectedMember\.id\}\/role-challenge/,
        /accounts\/\$\{selectedMember\.id\}\/challenge/,
        /credentials\/requests\/\$\{reviewingActivation\.id\}\/challenge/,
      ],
    },
    {
      label: 'app/credenciais/page.tsx',
      src: readFileSync(join(root, 'app/credenciais/page.tsx'), 'utf8'),
      expectedForms: 1,
      challengePatterns: [/credentials\/requests\/\$\{reviewing\.id\}\/challenge/],
    },
  ];

  for (const consumer of consumers) {
    assert.match(
      consumer.src,
      /import\s*\{[^}]*\bPemKeyFileInput\b[^}]*\bwithValidatedPemKey\b[^}]*\}\s*from\s*['"](?:@\/components\/pem-key-file-input|\.\/pem-key-file-input)['"]/,
      `${consumer.label} deve importar PemKeyFileInput e withValidatedPemKey`,
    );
    assert.equal(
      /<input[^>]*accept="\.pem"/.test(consumer.src),
      false,
      `${consumer.label} não deve manter <input type="file" accept=".pem"> manual inline`,
    );
    assert.equal(
      /signLocally\s*\(\s*await\s+file\.text\s*\(\s*\)/.test(consumer.src),
      false,
      `${consumer.label} não deve passar await file.text() bruto para signLocally`,
    );
    assert.equal(
      /new\s+FormData\([^)]*\)\.get\(\s*['"](?:ownerKey|governanceKey)['"]\s*\)/.test(consumer.src),
      false,
      `${consumer.label} não deve extrair ownerKey/governanceKey manualmente via FormData`,
    );
    assert.equal(
      /file\.size\s*>\s*2048/.test(consumer.src),
      false,
      `${consumer.label} não deve duplicar checagem manual file.size > 2048`,
    );

    const mountedInputs = consumer.src.match(/<PemKeyFileInput\b[\s\S]*?\/>/g) ?? [];
    assert.equal(
      mountedInputs.length,
      consumer.expectedForms,
      `${consumer.label} deve montar exatamente ${consumer.expectedForms} <PemKeyFileInput />`,
    );
    for (const inputTag of mountedInputs) {
      assert.match(
        inputTag,
        /\bdisabled=\{busy\}/,
        `${consumer.label} deve passar disabled={busy} em todos os <PemKeyFileInput />`,
      );
    }

    const validatedCalls = consumer.src.match(/withValidatedPemKey\s*\(/g) ?? [];
    assert.equal(
      validatedCalls.length,
      consumer.expectedForms,
      `${consumer.label} deve validar PEM via withValidatedPemKey em todos os ${consumer.expectedForms} formulários`,
    );

    for (const challengePattern of consumer.challengePatterns) {
      const challengeMatch = consumer.src.match(challengePattern);
      assert.ok(challengeMatch, `${consumer.label} deve manter chamada de challenge ${challengePattern}`);
      const beforeChallenge = consumer.src.slice(0, challengeMatch.index);
      const lastWithValidated = beforeChallenge.lastIndexOf('withValidatedPemKey(');
      assert.ok(
        lastWithValidated !== -1,
        `${consumer.label} deve invocar withValidatedPemKey antes de ${challengePattern}`,
      );
    }
  }
});

test('test_desenvolvimento_and_avaliacoes_disable_pem_file_inputs_while_busy', () => {
  const devSrc = readFileSync(join(root, 'app/desenvolvimento/page.tsx'), 'utf8');
  const avalSrc = readFileSync(join(root, 'app/avaliacoes/page.tsx'), 'utf8');

  // /desenvolvimento: #development-key e #native-preview-key devem aplicar disabled={busy}
  assert.match(
    devSrc,
    /<input\b[^>]*id="development-key"[^>]*type="file"[^>]*disabled=\{busy\}/,
    'app/desenvolvimento/page.tsx deve desabilitar #development-key com disabled={busy}',
  );
  assert.match(
    devSrc,
    /<input\b[^>]*id="native-preview-key"[^>]*type="file"[^>]*disabled=\{busy\}/,
    'app/desenvolvimento/page.tsx deve desabilitar #native-preview-key com disabled={busy}',
  );

  // /avaliacoes: #evaluation-key e #roleplay-n1-key devem aplicar disabled={disabled}
  assert.match(
    avalSrc,
    /<input[^>]*id="evaluation-key"[^>]*type="file"[^>]*accept="\.pem"[^>]*disabled=\{disabled\}[^>]*\/>/,
    'app/avaliacoes/page.tsx deve desabilitar #evaluation-key com disabled={disabled}',
  );
  assert.match(
    avalSrc,
    /<input[^>]*id="roleplay-n1-key"[^>]*type="file"[^>]*accept="\.pem"[^>]*disabled=\{disabled\}[^>]*\/>/,
    'app/avaliacoes/page.tsx deve desabilitar #roleplay-n1-key com disabled={disabled}',
  );
});

test('test_avaliacoes_and_desenvolvimento_disable_all_form_controls_while_busy', () => {
  const avalSrc = readFileSync(join(root, 'app/avaliacoes/page.tsx'), 'utf8');
  const devSrc = readFileSync(join(root, 'app/desenvolvimento/page.tsx'), 'utf8');

  // /avaliacoes: deriva disabled = busy || overview.data?.busy e aplica disabled={disabled} nos 9 controles
  assert.match(
    avalSrc,
    /const\s+disabled\s*=\s*busy\s*\|\|\s*overview\.data\?\.busy\s*;/,
    'app/avaliacoes/page.tsx deve derivar const disabled = busy || overview.data?.busy',
  );

  const avalControls = [
    ['input', 'evaluation-name'],
    ['textarea', 'evaluation-objective'],
    ['select', 'evaluation-candidate'],
    ['select', 'evaluation-rollback'],
    ['select', 'roleplay-n1-template'],
    ['select', 'roleplay-n1-manifest'],
    ['input', 'roleplay-n1-candidate'],
    ['textarea', 'roleplay-n1-response'],
    ['input', 'roleplay-n1-escalated'],
  ];

  for (const [tag, id] of avalControls) {
    const tagMatch = avalSrc.match(
      new RegExp(`<${tag}\\b(?:[^<>]|=>)*?\\bid="${id}"(?:[^<>]|=>)*?(?<!=)>`),
    );
    assert.ok(tagMatch, `app/avaliacoes/page.tsx deve renderizar <${tag} id="${id}">`);
    assert.match(
      tagMatch[0],
      /\bdisabled=\{disabled\}/,
      `app/avaliacoes/page.tsx deve aplicar disabled={disabled} em #${id}`,
    );
  }

  // /desenvolvimento: deriva runFormBusy = busy || Boolean(overview.data?.busy) e desabilita #development-module, #development-objective e o botão de submissão
  assert.match(
    devSrc,
    /const\s+runFormBusy\s*=\s*busy\s*\|\|\s*Boolean\(overview\.data\?\.busy\)\s*;/,
    'app/desenvolvimento/page.tsx deve derivar const runFormBusy = busy || Boolean(overview.data?.busy)',
  );

  for (const [tag, id] of [
    ['select', 'development-module'],
    ['textarea', 'development-objective'],
  ]) {
    const tagMatch = devSrc.match(
      new RegExp(`<${tag}\\b(?:[^<>]|=>)*?\\bid="${id}"(?:[^<>]|=>)*?(?<!=)>`),
    );
    assert.ok(tagMatch, `app/desenvolvimento/page.tsx deve renderizar <${tag} id="${id}">`);
    assert.match(
      tagMatch[0],
      id === 'development-module'
        ? /\bdisabled=\{(?:runFormBusy(?:\s*\|\|[^}]*)?|busy\s*\|\|\s*(?:Boolean\()?overview\.data\?\.busy\)?)\}/
        : /\bdisabled=\{(?:runFormBusy|busy\s*\|\|\s*(?:Boolean\()?overview\.data\?\.busy\)?)\}/,
      `app/desenvolvimento/page.tsx deve aplicar disabled={runFormBusy} em #${id}`,
    );
  }

  assert.match(
    devSrc,
    /<button\b(?:[^<>]|=>)*?\bdisabled=\{\s*runFormBusy\s*\|\|[\s\S]*?(?<!=)>\s*Gerar e testar em sandbox\s*<\/button>/,
    'app/desenvolvimento/page.tsx deve reaproveitar runFormBusy no botão "Gerar e testar em sandbox"',
  );
});

test('Certificate: buildCertificateExportHref, download na .print-toolbar, CopyButton e retry no estado de erro', () => {
  // 1. Contrato executável do helper puro buildCertificateExportHref(id)
  assert.equal(
    buildCertificateExportHref('doc-123'),
    '/api/documents/doc-123/export',
    'buildCertificateExportHref deve montar /api/documents/<id>/export para ID simples',
  );
  assert.equal(
    buildCertificateExportHref('  doc/123?a=1&b=2#x  '),
    '/api/documents/doc%2F123%3Fa%3D1%26b%3D2%23x/export',
    'buildCertificateExportHref deve normalizar espaços e aplicar encodeURIComponent no ID',
  );
  assert.equal(
    buildCertificateExportHref('   '),
    '',
    'buildCertificateExportHref deve retornar string vazia quando o ID estiver vazio',
  );

  // 2. Contrato no consumidor components/certificate.tsx
  const certSrc = readFileSync(join(root, 'components/certificate.tsx'), 'utf8');

  assert.match(
    certSrc,
    /import\s*\{[^}]*\bbuildCertificateExportHref\b[^}]*\}\s*from\s*['"]@\/lib\/client['"]/,
    'components/certificate.tsx deve importar buildCertificateExportHref de @/lib/client',
  );
  assert.match(
    certSrc,
    /import\s*\{[^}]*\bCopyButton\b[^}]*\}\s*from\s*['"]\.\/ui['"]/,
    'components/certificate.tsx deve importar CopyButton de ./ui',
  );

  // Download direto do pacote JSON dentro da .print-toolbar usando buildCertificateExportHref(id)
  const toolbarMatch = certSrc.match(/<div className="print-toolbar">([\s\S]*?)<\/div>\s*<article className="certificate">/);
  assert.ok(toolbarMatch, 'components/certificate.tsx deve renderizar .print-toolbar antes de <article className="certificate">');
  const toolbarHtml = toolbarMatch[1];
  assert.match(
    toolbarHtml,
    /<a\b[^>]*href=\{buildCertificateExportHref\(id\)\}[^>]*\bdownload\b/,
    '.print-toolbar deve conter link <a download> usando buildCertificateExportHref(id)',
  );
  assert.match(
    toolbarHtml,
    /<button\b[^>]*type="button"[^>]*onClick=\{\(\)\s*=>\s*window\.print\(\)\}/,
    '.print-toolbar deve manter botão Imprimir / salvar PDF com type="button" explícito',
  );

  // CopyButton para id e result.digest (com classe de ocultação em @media print)
  assert.match(
    certSrc,
    /<CopyButton\b[^>]*\bvalue=\{id\}/,
    'components/certificate.tsx deve renderizar CopyButton para o Identificador (id)',
  );
  assert.match(
    certSrc,
    /<CopyButton\b[^>]*\bvalue=\{result\.digest\}/,
    'components/certificate.tsx deve renderizar CopyButton para o Digest BLAKE3 (result.digest)',
  );
  assert.match(
    certSrc,
    /className="page-actions"[\s\S]*?<CopyButton\b[^>]*\bvalue=\{id\}/,
    'CopyButton do Identificador deve estar oculto em @media print via classe .page-actions',
  );
  assert.match(
    certSrc,
    /className="page-actions"[\s\S]*?<CopyButton\b[^>]*\bvalue=\{result\.digest\}/,
    'CopyButton do Digest BLAKE3 deve estar oculto em @media print via classe .page-actions',
  );

  // Botão "Tentar novamente" no estado de erro (!query.data) chamando query.refetch() com disabled={query.isFetching}
  const errorBranchMatch = certSrc.match(/if\s*\(!query\.data\)\s*\{?([\s\S]*?)const result = query\.data;/);
  assert.ok(errorBranchMatch, 'components/certificate.tsx deve tratar o estado de erro (!query.data)');
  const errorBranch = errorBranchMatch[1];
  assert.ok(errorBranch.includes('<Notice error>'), 'estado de erro deve renderizar <Notice error>');
  assert.match(
    errorBranch,
    /<button\b[^>]*type="button"[^>]*disabled=\{query\.isFetching\}[^>]*onClick=\{\(\)\s*=>\s*(?:void\s+)?query\.refetch\(\)\}[\s\S]*?Tentar novamente/,
    'estado de erro deve renderizar botão type="button" "Tentar novamente" com disabled={query.isFetching} chamando query.refetch()',
  );

  // Tabela de conferência preserva <th scope="col">
  assert.equal(
    (certSrc.match(/<th scope="col">/g) || []).length,
    2,
    'tabela de conferência deve preservar <th scope="col"> nas duas colunas',
  );
});

test('unauthenticated Shell preserves pathname and search in /login?next= redirect', () => {
  // 1. Contrato executável de buildLoginRedirectHref(pathname, search)
  assert.equal(
    buildLoginRedirectHref('/documentos/doc-42', '?tab=revisao&versao=2'),
    '/login?next=%2Fdocumentos%2Fdoc-42%3Ftab%3Drevisao%26versao%3D2',
    'buildLoginRedirectHref deve preservar rota interna com query string em ?next=',
  );
  assert.equal(
    buildLoginRedirectHref('/documentos/doc-42', 'tab=revisao'),
    '/login?next=%2Fdocumentos%2Fdoc-42%3Ftab%3Drevisao',
    'buildLoginRedirectHref deve normalizar query string sem ? inicial',
  );
  assert.equal(
    buildLoginRedirectHref('/auditoria', ''),
    '/login?next=%2Fauditoria',
    'buildLoginRedirectHref deve preservar rota interna sem query string',
  );
  assert.equal(
    buildLoginRedirectHref('/auditoria', '?'),
    '/login?next=%2Fauditoria',
    'buildLoginRedirectHref deve ignorar query string vazia (?)',
  );
  assert.equal(
    buildLoginRedirectHref('/', ''),
    '/login',
    'buildLoginRedirectHref deve omitir ?next= para a raiz /',
  );
  assert.equal(
    buildLoginRedirectHref('/', '?filtro=ativo'),
    '/login',
    'buildLoginRedirectHref deve omitir ?next= para a raiz / mesmo com query',
  );
  assert.equal(
    buildLoginRedirectHref('/login', '?next=%2Fdocumentos'),
    '/login',
    'buildLoginRedirectHref deve omitir ?next= para /login',
  );
  assert.equal(
    buildLoginRedirectHref('/login/callback', ''),
    '/login',
    'buildLoginRedirectHref deve omitir ?next= para subrotas de /login',
  );
  for (const unsafe of [
    null,
    undefined,
    '',
    '   ',
    '//evil.com',
    '//evil.com/phish',
    '/\\evil.com',
    'https://evil.com/documentos',
    'http://evil.com/documentos',
    'javascript:alert(1)',
    'documentos/sem-barra',
  ]) {
    assert.equal(
      buildLoginRedirectHref(unsafe, '?a=1'),
      '/login',
      `buildLoginRedirectHref deve rejeitar destino inseguro ou vazio (${String(unsafe)})`,
    );
  }

  // Round-trip com URLSearchParams (mesmo parsing usado em app/login/login-form.tsx)
  const deepHref = buildLoginRedirectHref('/credenciais', '?tab=tokens&env=local');
  const parsedNext = new URLSearchParams(deepHref.split('?')[1]).get('next');
  assert.equal(
    parsedNext,
    '/credenciais?tab=tokens&env=local',
    'parâmetro ?next= deve decodificar exatamente para pathname + search originais',
  );

  // 2. Contrato no consumidor components/shell.tsx (falha se voltar a usar href="/login" fixo)
  const shellSrc = readFileSync(join(root, 'components/shell.tsx'), 'utf8');
  assert.match(
    shellSrc,
    /import\s*\{[^}]*\bbuildLoginRedirectHref\b[^}]*\}\s*from\s*['"]@\/lib\/client['"]/,
    'components/shell.tsx deve importar buildLoginRedirectHref de @/lib/client',
  );

  const unauthBranchMatch = shellSrc.match(
    /if\s*\(\s*sessionState\s*===\s*'unauthenticated'\s*\|\|\s*!user\.data\s*\)\s*return\s*\(([\s\S]*?)\);/,
  );
  assert.ok(
    unauthBranchMatch,
    'components/shell.tsx deve conter o bloco de gate explícito sessionState === "unauthenticated"',
  );
  const unauthBranch = unauthBranchMatch[1];

  assert.equal(
    /href=["']\/login["']/.test(unauthBranch),
    false,
    'gate não autenticado em components/shell.tsx não deve usar href="/login" fixo',
  );
  assert.match(
    unauthBranch,
    /<Link\b[^>]*href=\{buildLoginRedirectHref\(\s*pathname\s*,\s*typeof window !== ['"]undefined['"] \? window\.location\.search : ['"]['"]\s*,?\s*\)\}/,
    'gate não autenticado em components/shell.tsx deve montar href via buildLoginRedirectHref(pathname, window.location.search)',
  );
});

test('credentials.css, offline details e /credenciais respeitam SC 1.4.11 (>= 3:1) e SC 4.1.2 (aria-pressed)', () => {
  const tokensCss = readFileSync(join(repoRoot, 'packages/tokens/dist/tokens.css'), 'utf8');
  const parseBlockVars = (source, selectorPattern) => {
    const map = {};
    for (const match of source.matchAll(selectorPattern)) {
      for (const [, name, value] of match[1].matchAll(/(--[a-z0-9-]+)\s*:\s*([^;]+);/gi)) {
        map[name.trim()] = value.trim();
      }
    }
    return map;
  };
  const resolveTokenHex = (tokens, name, depth = 0) => {
    assert.ok(depth < 10, `referência circular de token CSS ao resolver ${name}`);
    const raw = tokens[name];
    assert.ok(raw, `token CSS ausente: ${name} em packages/tokens/dist/tokens.css`);
    const varRef = raw.match(/^var\((--[a-z0-9-]+)\)$/i);
    if (varRef) return resolveTokenHex(tokens, varRef[1], depth + 1);
    assert.match(raw, /^#[0-9a-f]{6}$/i, `esperado valor hex para ${name}, obtido ${raw}`);
    return raw.toLowerCase();
  };
  const relativeLuminance = (hex) => {
    const channels = [1, 3, 5].map((i) => {
      const s = Number.parseInt(hex.slice(i, i + 2), 16) / 255;
      return s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
    });
    return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2];
  };
  const contrastRatio = (a, b) => {
    const la = relativeLuminance(a);
    const lb = relativeLuminance(b);
    return (Math.max(la, lb) + 0.05) / (Math.min(la, lb) + 0.05);
  };

  const darkTokens = parseBlockVars(tokensCss, /(?:^|\n):root\s*\{([^}]+)\}/g);
  const lightTokens = {
    ...darkTokens,
    ...parseBlockVars(tokensCss, /\[data-theme="light"\]\s*\{([^}]+)\}/g),
  };

  const lightInputBorder = resolveTokenHex(lightTokens, '--arkhe-input-border');
  const lightPrimary = resolveTokenHex(lightTokens, '--arkhe-primary');
  const lightPassBorder = resolveTokenHex(lightTokens, '--arkhe-pass-border');

  assert.ok(
    contrastRatio(lightInputBorder, '#ffffff') >= 3.0,
    `--arkhe-input-border (${lightInputBorder}) sobre #ffffff deve atingir >= 3:1 (SC 1.4.11)`,
  );
  assert.ok(
    contrastRatio(lightPrimary, '#f8fbff') >= 3.0,
    `--arkhe-primary (${lightPrimary}) sobre #f8fbff deve atingir >= 3:1 (SC 1.4.11)`,
  );
  assert.ok(
    contrastRatio(lightPassBorder, '#f5fcf8') >= 3.0,
    `--arkhe-pass-border (${lightPassBorder}) sobre #f5fcf8 deve atingir >= 3:1 (SC 1.4.11)`,
  );

  // 1. apps/arkhe-intra/app/credentials.css (SC 1.4.11)
  const credentialsCss = readFileSync(join(root, 'app/credentials.css'), 'utf8');

  const keyChoiceRule = credentialsCss.match(/\.key-choice button\{([^}]+)\}/);
  assert.ok(keyChoiceRule, 'credentials.css deve declarar a regra .key-choice button');
  assert.match(
    keyChoiceRule[1],
    /border:\s*1px solid var\(--arkhe-input-border\)/,
    '.key-choice button deve usar border: 1px solid var(--arkhe-input-border) (>= 3:1)',
  );
  assert.equal(
    keyChoiceRule[1].includes('var(--arkhe-border)'),
    false,
    '.key-choice button não deve usar var(--arkhe-border) (< 3:1)',
  );

  const requestItemRule = credentialsCss.match(/\.credential-request-item\{([^}]+)\}/);
  assert.ok(requestItemRule, 'credentials.css deve declarar a regra .credential-request-item');
  assert.match(
    requestItemRule[1],
    /border:\s*1px solid var\(--arkhe-input-border\)/,
    '.credential-request-item deve usar border: 1px solid var(--arkhe-input-border) (>= 3:1)',
  );
  assert.equal(
    requestItemRule[1].includes('var(--arkhe-border)'),
    false,
    '.credential-request-item não deve usar var(--arkhe-border) (< 3:1)',
  );

  const onboardingLinkRule = credentialsCss.match(/\.onboarding-checklist li a\{([^}]+)\}/);
  assert.ok(onboardingLinkRule, 'credentials.css deve declarar .onboarding-checklist li a');
  assert.match(
    onboardingLinkRule[1],
    /border:\s*1px solid var\(--arkhe-input-border\)/,
    '.onboarding-checklist li a deve usar border: 1px solid var(--arkhe-input-border) (>= 3:1)',
  );
  assert.equal(
    /#e1e7f0/i.test(onboardingLinkRule[1]),
    false,
    '.onboarding-checklist li a não deve usar hex hardcoded #e1e7f0 (< 3:1)',
  );

  const onboardingHoverRule = credentialsCss.match(/\.onboarding-checklist li a:hover\{([^}]+)\}/);
  assert.ok(onboardingHoverRule, 'credentials.css deve declarar .onboarding-checklist li a:hover');
  assert.match(
    onboardingHoverRule[1],
    /border-color:\s*var\(--arkhe-primary\)/,
    '.onboarding-checklist li a:hover deve usar border-color: var(--arkhe-primary) (>= 3:1)',
  );
  assert.equal(
    /#93c5fd/i.test(onboardingHoverRule[1]),
    false,
    '.onboarding-checklist li a:hover não deve usar hex hardcoded #93c5fd (< 3:1)',
  );

  const onboardingDoneRule = credentialsCss.match(/\.onboarding-checklist li\.is-done a\{([^}]+)\}/);
  assert.ok(onboardingDoneRule, 'credentials.css deve declarar .onboarding-checklist li.is-done a');
  assert.match(
    onboardingDoneRule[1],
    /border-color:\s*var\(--arkhe-pass-border\)/,
    '.onboarding-checklist li.is-done a deve usar border-color: var(--arkhe-pass-border) (>= 3:1)',
  );
  assert.equal(
    /#cce5d7/i.test(onboardingDoneRule[1]),
    false,
    '.onboarding-checklist li.is-done a não deve usar hex hardcoded #cce5d7 (< 3:1)',
  );

  // 2. apps/arkhe-intra/public/offline/style.css (SC 1.4.11)
  const offlineCss = readFileSync(join(root, 'public/offline/style.css'), 'utf8');
  const offlineRootTokens = parseBlockVars(offlineCss, /:root\{([^}]+)\}/g);
  const detailsRule = offlineCss.match(/\}details\{([^}]+)\}/);
  assert.ok(detailsRule, 'public/offline/style.css deve declarar a regra details');
  const detailsBorderMatch = detailsRule[1].match(/border:\s*1px solid (#[0-9a-f]{6}|var\(--[a-z0-9-]+\))/i);
  assert.ok(detailsBorderMatch, 'details em public/offline/style.css deve definir border: 1px solid <token|hex>');
  const detailsBorderRaw = detailsBorderMatch[1];
  const detailsBorderVar = detailsBorderRaw.match(/^var\((--[a-z0-9-]+)\)$/i);
  const detailsBorderHex = (detailsBorderVar ? offlineRootTokens[detailsBorderVar[1]] : detailsBorderRaw).toLowerCase();
  assert.equal(
    detailsBorderHex,
    '#71717a',
    'details em public/offline/style.css deve resolver border para #71717a (--border-control, >= 3:1)',
  );
  assert.equal(
    /#e3eaf4/i.test(detailsRule[1]),
    false,
    'details em public/offline/style.css não deve usar #e3eaf4 (< 3:1)',
  );
  assert.ok(
    contrastRatio(detailsBorderHex, '#ffffff') >= 3.0 && contrastRatio(detailsBorderHex, '#fafafa') >= 3.0,
    `borda de details (${detailsBorderHex}) deve atingir >= 3:1 sobre #ffffff e #fafafa (SC 1.4.11)`,
  );

  // 3. apps/arkhe-intra/app/credenciais/page.tsx (SC 4.1.2)
  const credenciaisPage = readFileSync(join(root, 'app/credenciais/page.tsx'), 'utf8');
  assert.match(
    credenciaisPage,
    /<button\b[^>]*type="button"[^>]*aria-pressed=\{selected === row\.id\}[^>]*className=\{\s*'credential-request-item ' \+ \(selected === row\.id \? 'selected' : ''\)\s*\}/,
    'botão .credential-request-item em app/credenciais/page.tsx deve declarar aria-pressed={selected === row.id} (SC 4.1.2)',
  );
});

test('arkhe-intra core workflows provide inline retry recovery via QueryPanelState', () => {
  // 1. Contrato estendido em components/ui.tsx
  const uiSrc = readFileSync(join(root, 'components/ui.tsx'), 'utf8');
  assert.match(
    uiSrc,
    /import\s+Link\s+from\s+['"]next\/link['"]/,
    'components/ui.tsx deve importar Link de next/link para fallbackHref',
  );
  const propsMatch = uiSrc.match(/export interface QueryPanelStateProps\s*\{([\s\S]*?)\}/);
  assert.ok(propsMatch, 'components/ui.tsx deve exportar QueryPanelStateProps');
  const propsBody = propsMatch[1];
  assert.match(propsBody, /\bretryDisabled\?:\s*boolean\b/, 'QueryPanelStateProps deve expor retryDisabled?: boolean');
  assert.match(propsBody, /\bfallbackHref\?:\s*string\b/, 'QueryPanelStateProps deve expor fallbackHref?: string');
  assert.match(propsBody, /\bfallbackLabel\?:\s*string\b/, 'QueryPanelStateProps deve expor fallbackLabel?: string');
  assert.match(
    uiSrc,
    /disabled=\{retryDisabled\}/,
    'QueryPanelState deve repassar disabled={retryDisabled} ao botão Tentar novamente',
  );
  assert.match(
    uiSrc,
    /<Link\b[^>]*href=\{fallbackHref\}[^>]*>[\s\S]*?\{fallbackLabel\}[\s\S]*?<\/Link>/,
    'QueryPanelState deve renderizar Link do Next.js para fallbackHref com fallbackLabel',
  );

  const billingCss = readFileSync(join(root, 'app/billing.css'), 'utf8');
  assert.match(
    billingCss,
    /\.billing-retry-btn:focus-visible\s*\{[^}]*outline:\s*3px solid var\(--arkhe-focus-ring\);/,
    'app/billing.css deve definir foco visível WCAG 2.2 com var(--arkhe-focus-ring) em .billing-retry-btn',
  );

  // 2. Home (app/page.tsx): QueryPanelState conectado a dashboard.refetch() e dashboard.isFetching
  const homeSrc = readFileSync(join(root, 'app/page.tsx'), 'utf8');
  assert.equal(
    homeSrc.includes('{dashboard.error ? <Notice error>{dashboard.error.message}</Notice> : null}'),
    false,
    'app/page.tsx não deve renderizar bloco cru <Notice error> para dashboard.error',
  );
  assert.match(
    homeSrc,
    /<QueryPanelState[\s\S]*?isError=\{Boolean\(dashboard\.error\)\}[\s\S]*?onRetry=\{\(\)\s*=>\s*void\s+dashboard\.refetch\(\)\}[\s\S]*?retryDisabled=\{dashboard\.isFetching\}/,
    'app/page.tsx deve usar QueryPanelState conectado a dashboard.refetch() e dashboard.isFetching',
  );

  // 3. Biblioteca de documentos (components/document-list.tsx)
  const docListSrc = readFileSync(join(root, 'components/document-list.tsx'), 'utf8');
  assert.equal(
    docListSrc.includes('<Notice error>{dashboard.error.message}</Notice>'),
    false,
    'components/document-list.tsx não deve renderizar bloco cru <Notice error> para dashboard.error',
  );
  assert.match(
    docListSrc,
    /<QueryPanelState[\s\S]*?isPending=\{dashboard\.isPending\}[\s\S]*?isError=\{Boolean\(dashboard\.error\)\}[\s\S]*?error=\{dashboard\.error\}[\s\S]*?onRetry=\{\(\)\s*=>\s*void\s+dashboard\.refetch\(\)\}[\s\S]*?retryDisabled=\{dashboard\.isFetching\}/,
    'components/document-list.tsx deve usar QueryPanelState conectado a dashboard.refetch() e dashboard.isFetching',
  );

  // 4. Detalhe do documento (components/document-detail.tsx)
  const docDetailSrc = readFileSync(join(root, 'components/document-detail.tsx'), 'utf8');
  assert.equal(
    docDetailSrc.includes("if (!doc.data) return <Notice error>{doc.error?.message || 'Documento não encontrado.'}</Notice>;"),
    false,
    'components/document-detail.tsx não deve renderizar bloco cru <Notice error> para falha/ausência de doc.data',
  );
  assert.match(
    docDetailSrc,
    /<QueryPanelState[\s\S]*?onRetry=\{\(\)\s*=>\s*void\s+doc\.refetch\(\)\}[\s\S]*?retryDisabled=\{doc\.isFetching\}[\s\S]*?fallbackHref="\/documentos"/,
    'components/document-detail.tsx deve usar QueryPanelState com doc.refetch(), doc.isFetching e fallbackHref="/documentos"',
  );

  // 5. Catálogo de planos em /faturamento (app/faturamento/page.tsx)
  const billingSrc = readFileSync(join(root, 'app/faturamento/page.tsx'), 'utf8');
  assert.equal(
    /plansQuery\.isError\s*\?\s*<Notice error>/.test(billingSrc),
    false,
    'app/faturamento/page.tsx não deve renderizar bloco cru <Notice error> para plansQuery.isError',
  );
  assert.match(
    billingSrc,
    /<QueryPanelState[\s\S]*?isPending=\{plansQuery\.isPending\}[\s\S]*?isError=\{plansQuery\.isError\}[\s\S]*?error=\{plansQuery\.error\}[\s\S]*?errorMessage="Não foi possível carregar o catálogo de planos comerciais\."[\s\S]*?onRetry=\{\(\)\s*=>\s*void\s+plansQuery\.refetch\(\)\}[\s\S]*?retryDisabled=\{plansQuery\.isFetching\}/,
    'app/faturamento/page.tsx deve envolver o catálogo de planos em QueryPanelState conectado a plansQuery.refetch() e plansQuery.isFetching',
  );
});

test('arkhe-intra governance surfaces provide inline retry recovery via QueryPanelState', () => {
  const countQueryPanelStateBlocks = (source, queryName) => {
    const escaped = queryName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const block = `(?:(?!<QueryPanelState\\b)[\\s\\S])*?`;
    const pattern = new RegExp(
      `<QueryPanelState\\b${block}isPending=\\{${escaped}\\.isPending\\}${block}isError=\\{Boolean\\(${escaped}\\.error\\)\\}${block}error=\\{${escaped}\\.error\\}${block}onRetry=\\{\\(\\)\\s*=>\\s*void\\s+${escaped}\\.refetch\\(\\)\\}${block}retryDisabled=\\{${escaped}\\.isFetching\\}`,
      'g',
    );
    return [...source.matchAll(pattern)].length;
  };

  const assertNoOrphanErrorNotice = (source, fileLabel, queryName) => {
    assert.equal(
      source.includes(`<Notice error>{${queryName}.error.message}</Notice>`),
      false,
      `${fileLabel} não deve manter bloco órfão <Notice error>{${queryName}.error.message}</Notice>`,
    );
  };

  // 1. /equipe (app/equipe/page.tsx): membersQuery, invitationsQuery e credentialsQuery
  const equipeSrc = readFileSync(join(root, 'app/equipe/page.tsx'), 'utf8');
  for (const queryName of ['membersQuery', 'invitationsQuery', 'credentialsQuery']) {
    assertNoOrphanErrorNotice(equipeSrc, 'app/equipe/page.tsx', queryName);
    assert.equal(
      countQueryPanelStateBlocks(equipeSrc, queryName),
      1,
      `app/equipe/page.tsx deve renderizar QueryPanelState conectado a ${queryName}.refetch() e ${queryName}.isFetching`,
    );
  }

  // 2. /auditoria (app/auditoria/page.tsx): auditQuery e exportsQuery
  const auditoriaSrc = readFileSync(join(root, 'app/auditoria/page.tsx'), 'utf8');
  for (const queryName of ['auditQuery', 'exportsQuery']) {
    assertNoOrphanErrorNotice(auditoriaSrc, 'app/auditoria/page.tsx', queryName);
    assert.equal(
      countQueryPanelStateBlocks(auditoriaSrc, queryName),
      1,
      `app/auditoria/page.tsx deve renderizar QueryPanelState conectado a ${queryName}.refetch() e ${queryName}.isFetching`,
    );
  }

  // 3. /credenciais (app/credenciais/page.tsx): current (1x) e overview convites + ativações (2x)
  const credenciaisSrc = readFileSync(join(root, 'app/credenciais/page.tsx'), 'utf8');
  assertNoOrphanErrorNotice(credenciaisSrc, 'app/credenciais/page.tsx', 'current');
  assert.equal(
    countQueryPanelStateBlocks(credenciaisSrc, 'current'),
    1,
    'app/credenciais/page.tsx deve renderizar QueryPanelState conectado a current.refetch() e current.isFetching',
  );
  assertNoOrphanErrorNotice(credenciaisSrc, 'app/credenciais/page.tsx', 'overview');
  assert.equal(
    countQueryPanelStateBlocks(credenciaisSrc, 'overview'),
    2,
    'app/credenciais/page.tsx deve renderizar QueryPanelState conectado a overview.refetch() e overview.isFetching para convites emitidos e solicitações de ativação',
  );

  // 4. Chaves de API (components/api-keys-tab.tsx): keysQuery
  const apiKeysSrc = readFileSync(join(root, 'components/api-keys-tab.tsx'), 'utf8');
  assertNoOrphanErrorNotice(apiKeysSrc, 'components/api-keys-tab.tsx', 'keysQuery');
  assert.equal(
    countQueryPanelStateBlocks(apiKeysSrc, 'keysQuery'),
    1,
    'components/api-keys-tab.tsx deve renderizar QueryPanelState conectado a keysQuery.refetch() e keysQuery.isFetching',
  );

  // 5. Diretório da equipe (components/account-management.tsx): overview
  const accountMgmtSrc = readFileSync(join(root, 'components/account-management.tsx'), 'utf8');
  assertNoOrphanErrorNotice(accountMgmtSrc, 'components/account-management.tsx', 'overview');
  assert.equal(
    countQueryPanelStateBlocks(accountMgmtSrc, 'overview'),
    1,
    'components/account-management.tsx deve renderizar QueryPanelState conectado a overview.refetch() e overview.isFetching',
  );
});

function loadCanonicalTokenThemes() {
  const tokensCss = readFileSync(join(repoRoot, 'packages/tokens/dist/tokens.css'), 'utf8');
  const parseBlockVars = (source, selectorPattern) => {
    const map = {};
    for (const match of source.matchAll(selectorPattern)) {
      for (const [, name, value] of match[1].matchAll(/(--[a-z0-9-]+)\s*:\s*([^;]+);/gi)) {
        map[name.trim()] = value.trim();
      }
    }
    return map;
  };
  const dark = parseBlockVars(tokensCss, /(?:^|\n):root\s*\{([^}]+)\}/g);
  const light = {
    ...dark,
    ...parseBlockVars(tokensCss, /\[data-theme="light"\]\s*\{([^}]+)\}/g),
  };
  return { dark, light };
}

function stripCssAtMediaBlocks(css) {
  const withoutComments = css.replace(/\/\*[\s\S]*?\*\//g, '');
  let out = '';
  let i = 0;
  while (i < withoutComments.length) {
    if (withoutComments.startsWith('@media', i) || withoutComments.startsWith('@page', i)) {
      const openBrace = withoutComments.indexOf('{', i);
      if (openBrace === -1) break;
      let depth = 1;
      let j = openBrace + 1;
      while (j < withoutComments.length && depth > 0) {
        if (withoutComments[j] === '{') depth += 1;
        else if (withoutComments[j] === '}') depth -= 1;
        j += 1;
      }
      i = j;
    } else {
      out += withoutComments[i];
      i += 1;
    }
  }
  return out;
}

function parseTopLevelCssRules(css) {
  const cleaned = stripCssAtMediaBlocks(css);
  const rules = new Map();
  for (const match of cleaned.matchAll(/([^{}]+)\{([^{}]+)\}/g)) {
    const selector = match[1].replace(/\s+/g, ' ').trim();
    const body = match[2].trim();
    rules.set(selector, rules.has(selector) ? `${rules.get(selector)};${body}` : body);
  }
  return rules;
}

function parseCssColorToRgb(rawValue, tokens, bgRgb = null, depth = 0) {
  assert.ok(depth < 12, `referência circular de token CSS ao resolver ${rawValue}`);
  const value = rawValue.replace(/!important/gi, '').trim();
  const varMatch = value.match(/^var\(\s*(--[a-z0-9-]+)(?:\s*,\s*([^)]+))?\s*\)$/i);
  if (varMatch) {
    const tokenValue = tokens[varMatch[1]] ?? varMatch[2];
    assert.ok(tokenValue, `token CSS ausente em packages/tokens/dist/tokens.css: ${varMatch[1]}`);
    return parseCssColorToRgb(tokenValue, tokens, bgRgb, depth + 1);
  }

  const lower = value.toLowerCase();
  if (lower === 'white') return [255, 255, 255];
  if (lower === 'black') return [0, 0, 0];

  const hex3 = lower.match(/^#([0-9a-f]{3})$/);
  if (hex3) {
    const [r, g, b] = hex3[1];
    return [parseInt(r + r, 16), parseInt(g + g, 16), parseInt(b + b, 16)];
  }
  const hex6 = lower.match(/^#([0-9a-f]{6})$/);
  if (hex6) {
    return [
      parseInt(hex6[1].slice(0, 2), 16),
      parseInt(hex6[1].slice(2, 4), 16),
      parseInt(hex6[1].slice(4, 6), 16),
    ];
  }

  const rgbaMatch = lower.match(/^rgba?\(\s*([\d.]+)\s*,\s*([\d.]+)\s*,\s*([\d.]+)(?:\s*,\s*([\d.]+))?\s*\)$/);
  if (rgbaMatch) {
    const r = Number.parseFloat(rgbaMatch[1]);
    const g = Number.parseFloat(rgbaMatch[2]);
    const b = Number.parseFloat(rgbaMatch[3]);
    const a = rgbaMatch[4] === undefined ? 1 : Number.parseFloat(rgbaMatch[4]);
    if (a >= 1 || !bgRgb) return [r, g, b];
    return [
      r * a + bgRgb[0] * (1 - a),
      g * a + bgRgb[1] * (1 - a),
      b * a + bgRgb[2] * (1 - a),
    ];
  }

  assert.fail(`cor CSS não suportada para validação de contraste: ${rawValue}`);
}

function rgbContrastRatio(rgbA, rgbB) {
  const lum = (rgb) => {
    const channels = rgb.map((channel) => {
      const s = channel / 255;
      return s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
    });
    return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2];
  };
  const la = lum(rgbA);
  const lb = lum(rgbB);
  return (Math.max(la, lb) + 0.05) / (Math.min(la, lb) + 0.05);
}

function extractBorderColorExpr(ruleBody) {
  const declarations = ruleBody
    .split(';')
    .map((decl) => decl.trim())
    .filter(Boolean);
  let borderExpr = null;
  for (const decl of declarations) {
    const colon = decl.indexOf(':');
    if (colon === -1) continue;
    const prop = decl.slice(0, colon).trim().toLowerCase();
    const val = decl.slice(colon + 1).replace(/!important/gi, '').trim();
    if (prop === 'border-color' || prop === 'border-bottom-color') {
      borderExpr = val;
    } else if (prop === 'border' || prop === 'border-bottom') {
      const colorToken = val.match(/(var\(--[a-z0-9-]+(?:\s*,\s*[^)]+)?\)|#[0-9a-f]{3,6}|rgba?\([^)]+\)|white|black)\s*$/i);
      if (colorToken) borderExpr = colorToken[1];
    }
  }
  return borderExpr;
}

function assertControlBorderContrast(cssPath, selectors) {
  const themes = loadCanonicalTokenThemes();
  const css = readFileSync(cssPath, 'utf8');
  const rules = parseTopLevelCssRules(css);

  for (const spec of selectors) {
    const normalizedSelector = spec.selector.replace(/\s+/g, ' ').trim();
    const body = rules.get(normalizedSelector);
    assert.ok(body, `seletor de controle ausente em ${cssPath}: ${normalizedSelector}`);

    const borderExpr = extractBorderColorExpr(body);
    assert.ok(borderExpr, `declaração de cor de borda ausente em ${cssPath} para ${normalizedSelector}`);

    const targetThemes = spec.themes ?? ['light'];
    for (const themeName of targetThemes) {
      const tokens = themes[themeName];
      assert.ok(tokens, `tema desconhecido: ${themeName}`);
      for (const bgExpr of spec.backgrounds) {
        const bgRgb = parseCssColorToRgb(bgExpr, tokens);
        const borderRgb = parseCssColorToRgb(borderExpr, tokens, bgRgb);
        const ratio = rgbContrastRatio(borderRgb, bgRgb);
        assert.ok(
          ratio >= 3.0,
          `WCAG 2.2 SC 1.4.11 violado em ${cssPath} (${themeName}): ${normalizedSelector} usa borda ${borderExpr} sobre ${bgExpr} com contraste ${ratio.toFixed(2)}:1 (< 3.00:1)`,
        );
      }
    }
  }
}

function extractJsxButtonOpeningTags(source) {
  const tags = [];
  let idx = 0;
  while (idx < source.length) {
    const start = source.indexOf('<button', idx);
    if (start === -1) break;
    const nextChar = source[start + 7];
    if (nextChar && !/[\s/>]/.test(nextChar)) {
      idx = start + 7;
      continue;
    }
    let i = start + 7;
    let braceDepth = 0;
    let quote = null;
    while (i < source.length) {
      const ch = source[i];
      if (quote) {
        if (ch === '\\') {
          i += 2;
          continue;
        }
        if (ch === quote) quote = null;
      } else if (ch === '"' || ch === "'" || ch === '`') {
        quote = ch;
      } else if (ch === '{') {
        braceDepth += 1;
      } else if (ch === '}') {
        braceDepth = Math.max(0, braceDepth - 1);
      } else if (ch === '>' && braceDepth === 0) {
        tags.push({
          tag: source.slice(start, i + 1),
          line: source.slice(0, start).split('\n').length,
        });
        i += 1;
        break;
      }
      i += 1;
    }
    idx = i;
  }
  return tags;
}

test('WCAG 2.2 SC 1.4.11: bordas de controles interativos atingem contraste >= 3.0:1 em credentials.css, equipe.css e public/offline/style.css', () => {
  assertControlBorderContrast(join(root, 'app/credentials.css'), [
    {
      selector: '.registration-form input,.registration-form select,.registration-form textarea',
      backgrounds: ['var(--arkhe-surface-lowest)', 'var(--arkhe-bg)'],
      themes: ['light', 'dark'],
    },
    {
      selector: '.key-choice button',
      backgrounds: ['var(--arkhe-surface-lowest)', 'var(--arkhe-bg)'],
      themes: ['light', 'dark'],
    },
    {
      selector: '.key-choice button[aria-pressed=true]',
      backgrounds: ['var(--arkhe-primary-fixed)', 'var(--arkhe-bg)'],
      themes: ['light', 'dark'],
    },
    {
      selector: '.credential-request-item',
      backgrounds: ['var(--arkhe-surface-lowest)', 'var(--arkhe-bg)'],
      themes: ['light', 'dark'],
    },
    {
      selector: '.credential-request-item.selected',
      backgrounds: ['var(--arkhe-bg)', 'var(--arkhe-surface-lowest)'],
      themes: ['light', 'dark'],
    },
    {
      selector: '.api-key-secret-box input',
      backgrounds: ['var(--arkhe-surface-lowest)'],
      themes: ['light', 'dark'],
    },
    {
      selector: '.api-keys-filter-field select',
      backgrounds: ['var(--arkhe-surface-lowest)'],
      themes: ['light', 'dark'],
    },
    {
      selector: '.directory-action-btn.danger-soft',
      backgrounds: ['#fff0ee', '#ffffff'],
      themes: ['light'],
    },
    {
      selector: '.directory-action-btn.secondary',
      backgrounds: ['#ffffff'],
      themes: ['light'],
    },
    {
      selector: '.directory-action-btn.primary',
      backgrounds: ['#ffffff'],
      themes: ['light'],
    },
    {
      selector: '.directory-close-btn',
      backgrounds: ['#ffffff'],
      themes: ['light'],
    },
    {
      selector: '.onboarding-checklist li a',
      backgrounds: ['#ffffff', 'var(--arkhe-surface-lowest)'],
      themes: ['light'],
    },
    {
      selector: '.onboarding-checklist li a:hover',
      backgrounds: ['#f8fbff', '#ffffff'],
      themes: ['light'],
    },
    {
      selector: '.onboarding-checklist li.is-done a',
      backgrounds: ['#f5fcf8', '#ffffff'],
      themes: ['light'],
    },
    {
      selector: '.api-tokens-scope-option',
      backgrounds: ['var(--arkhe-surface-lowest)'],
      themes: ['light', 'dark'],
    },
    {
      selector: '.ttl-option',
      backgrounds: ['var(--arkhe-surface-lowest)'],
      themes: ['light', 'dark'],
    },
    {
      selector: '.ttl-option[aria-pressed="true"],.ttl-option.active',
      backgrounds: ['var(--arkhe-primary-fixed)', 'var(--arkhe-surface-lowest)'],
      themes: ['light', 'dark'],
    },
    {
      selector: '.token-input-wrap input',
      backgrounds: ['var(--arkhe-surface-lowest)'],
      themes: ['light', 'dark'],
    },
    {
      selector: '.revoke-action',
      backgrounds: ['var(--arkhe-surface-lowest)'],
      themes: ['light', 'dark'],
    },
  ]);

  const equipeCssPath = join(root, 'app/equipe.css');
  const equipeCss = readFileSync(equipeCssPath, 'utf8');
  assert.equal(
    /\.owner-onboarding-step\b/.test(equipeCss),
    false,
    'regra morta .owner-onboarding-step deve ser removida de apps/arkhe-intra/app/equipe.css',
  );
  assertControlBorderContrast(equipeCssPath, [
    {
      selector: '.equipe-tab.active',
      backgrounds: ['#ffffff', 'var(--arkhe-bg)'],
      themes: ['light'],
    },
  ]);

  assertControlBorderContrast(join(root, 'public/offline/style.css'), [
    {
      selector: 'input',
      backgrounds: ['#fbfcff', '#ffffff'],
      themes: ['light'],
    },
    {
      selector: 'input::file-selector-button',
      backgrounds: ['#edf2fc', '#fbfcff'],
      themes: ['light'],
    },
    {
      selector: 'button.secondary',
      backgrounds: ['#ffffff'],
      themes: ['light'],
    },
    {
      selector: 'details',
      backgrounds: ['#f9fbfe', '#ffffff'],
      themes: ['light'],
    },
  ]);
});

test('WCAG 2.2 SC 4.1.2: botões selecionáveis em apps/arkhe-intra declaram aria-pressed', () => {
  const pageFiles = collectTsx(join(root, 'app')).filter((file) => file.endsWith('/page.tsx'));
  let verifiedSelectableButtons = 0;

  for (const file of pageFiles) {
    const src = readFileSync(file, 'utf8');
    for (const { tag, line } of extractJsxButtonOpeningTags(src)) {
      const classNameAttr = tag.match(/\bclassName\s*=\s*(?:"([^"]*)"|'([^']*)'|\{([\s\S]*?)\})/);
      if (!classNameAttr) continue;
      const classExpr = classNameAttr[1] ?? classNameAttr[2] ?? classNameAttr[3] ?? '';
      if (!/(?:^|['"`\s])selected(?:['"`\s]|$)/.test(classExpr)) continue;

      verifiedSelectableButtons += 1;
      assert.ok(
        /\baria-pressed\s*=|\baria-selected\s*=/.test(tag),
        `WCAG 2.2 SC 4.1.2 violado em ${file}:${line}: <button> com classe 'selected' deve declarar aria-pressed ou aria-selected`,
      );
    }
  }

  assert.ok(
    verifiedSelectableButtons >= 2,
    `esperava validar ao menos 2 botões selecionáveis em apps/arkhe-intra/app/**/page.tsx (/credenciais e /equipe), encontrou ${verifiedSelectableButtons}`,
  );
});

test('test_assistant_supports_client_cancel_via_abort_controller', async () => {
  // 1. Contrato executável de isAbortError()
  assert.equal(isAbortError(new DOMException('Operação cancelada', 'AbortError')), true);
  assert.equal(isAbortError(Object.assign(new Error('aborted'), { name: 'AbortError' })), true);
  assert.equal(isAbortError(new ApiError(429, 'Ocupado')), false);
  assert.equal(isAbortError(new Error('Erro genérico')), false);
  assert.equal(isAbortError(null), false);
  assert.equal(isAbortError(undefined), false);
  assert.equal(isAbortError('AbortError'), false);

  // 2. Contrato executável de api(..., { signal }) encaminhando AbortSignal ao fetch e propagando AbortError
  const originalFetch = globalThis.fetch;
  try {
    let observedSignal = null;
    const controller = new AbortController();
    globalThis.fetch = async (_url, init) => {
      observedSignal = init?.signal ?? null;
      return new Promise((_resolve, reject) => {
        if (init?.signal?.aborted) {
          reject(new DOMException('Requisição abortada', 'AbortError'));
          return;
        }
        init?.signal?.addEventListener(
          'abort',
          () => reject(new DOMException('Requisição abortada', 'AbortError')),
          { once: true },
        );
      });
    };

    const pending = api('assistant', { prompt: 'Teste de cancelamento' }, 'POST', {}, { signal: controller.signal });
    controller.abort();
    await assert.rejects(
      () => pending,
      (err) => {
        assert.equal(isAbortError(err), true, `esperado AbortError reconhecido por isAbortError, obtido ${err?.name}`);
        return true;
      },
    );
    assert.equal(observedSignal, controller.signal, 'api() deve repassar options.signal para fetch()');

    // AbortError durante leitura do corpo (response.text()) não deve ser mascarado como ApiError
    const bodyController = new AbortController();
    globalThis.fetch = async () => ({
      ok: true,
      status: 200,
      headers: { get: () => 'application/json' },
      text: async () => {
        throw new DOMException('Leitura abortada', 'AbortError');
      },
    });
    await assert.rejects(
      () => api('assistant', { prompt: 'Leitura abortada' }, 'POST', {}, { signal: bodyController.signal }),
      (err) => {
        assert.equal(isAbortError(err), true, 'AbortError em response.text() deve ser propagado sem conversão para ApiError');
        assert.equal(err instanceof ApiError, false);
        return true;
      },
    );
  } finally {
    globalThis.fetch = originalFetch;
  }

  // 3. Contrato no consumidor app/assistente/page.tsx (falha ao deletar o controle)
  const assistantPage = readFileSync(join(root, 'app/assistente/page.tsx'), 'utf8');
  assert.match(
    assistantPage,
    /import\s*\{[^}]*\bisAbortError\b[^}]*\}\s*from\s*['"]@\/lib\/client['"]/,
    'app/assistente/page.tsx deve importar isAbortError de @/lib/client',
  );
  assert.match(
    assistantPage,
    /const\s+abortControllerRef\s*=\s*useRef<AbortController\s*\|\s*null>\(null\)/,
    'app/assistente/page.tsx deve manter abortControllerRef tipado como AbortController | null',
  );
  assert.match(
    assistantPage,
    /useEffect\(\(\)\s*=>\s*\(\)\s*=>\s*\{[\s\S]*?abortControllerRef\.current\?\.abort\(\)/,
    'app/assistente/page.tsx deve abortar requisição pendente no cleanup de unmount via useEffect',
  );
  assert.match(
    assistantPage,
    /const\s+controller\s*=\s*new\s+AbortController\(\)[\s\S]*?abortControllerRef\.current\s*=\s*controller[\s\S]*?fetch\(\s*'\/api\/assistant'[\s\S]*?signal:\s*controller\.signal[\s\S]*?consumeCognitiveSseStream\(/,
    'send() deve criar AbortController, armazenar em abortControllerRef e repassar signal: controller.signal para fetch/SSE',
  );
  const catchMatch = assistantPage.match(/catch\s*\([^)]*\)\s*\{([\s\S]*?)\}\s*finally/);
  assert.ok(catchMatch, 'send() deve possuir bloco catch seguido de finally');
  assert.match(
    catchMatch[1],
    /if\s*\(\s*isAbortError\(error\)\s*\)\s*\{[\s\S]*?setCancelNotice\(/,
    'bloco catch de send() deve distinguir isAbortError(error) para exibir aviso neutro em vez de erro',
  );
  assert.match(
    assistantPage,
    /<button\b[^>]*type="button"[^>]*onClick=\{cancelRequest\}[^>]*>[\s\S]*?Cancelar resposta<\/button>/,
    'app/assistente/page.tsx deve renderizar botão type="button" "Cancelar resposta" conectado a cancelRequest',
  );
  assert.match(
    assistantPage,
    /\{busy\s*\?\s*<button\b[^>]*onClick=\{cancelRequest\}[^>]*>[\s\S]*?Cancelar resposta<\/button>\s*:\s*null\}/,
    'botão "Cancelar resposta" deve ser exibido enquanto busy for true',
  );
});
test('test_assistant_supports_cancel_via_abort_controller_and_unmount_cleanup', async () => {
  // 1. Contrato puro isAbortError(error)
  assert.equal(isAbortError(new DOMException('Aborted', 'AbortError')), true);
  assert.equal(isAbortError({ name: 'AbortError' }), true);
  assert.equal(isAbortError(new ApiError(503, 'Indisponível')), false);
  assert.equal(isAbortError(new Error('Falha genérica')), false);
  assert.equal(isAbortError(null), false);
  assert.equal(isAbortError(undefined), false);
  assert.equal(isAbortError('AbortError'), false);

  // 2. Contrato api('assistant', { prompt }, 'POST', {}, { signal }) encaminhando signal ao fetch
  const originalFetch = globalThis.fetch;
  try {
    const controller = new AbortController();
    let capturedUrl = '';
    let capturedInit = null;
    globalThis.fetch = async (url, init) => {
      capturedUrl = String(url);
      capturedInit = init;
      return new Response(JSON.stringify({ answer: 'ok', status: 'UNTRUSTED_PROPOSAL' }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    };

    const res = await api('assistant', { prompt: 'Teste de cancelamento' }, 'POST', {}, { signal: controller.signal });
    assert.equal(res.answer, 'ok');
    assert.equal(capturedUrl, '/api/assistant');
    assert.equal(capturedInit?.method, 'POST');
    assert.equal(capturedInit?.signal, controller.signal);

    // Também encaminha signal em requisições GET (data === undefined)
    let capturedGetInit = null;
    globalThis.fetch = async (_url, init) => {
      capturedGetInit = init;
      return new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      });
    };
    await api('me', undefined, 'GET', {}, { signal: controller.signal });
    assert.equal(capturedGetInit?.signal, controller.signal);

    // Abort propagado pelo fetch preserva AbortError reconhecível por isAbortError
    globalThis.fetch = async (_url, init) => {
      if (init?.signal?.aborted) {
        throw new DOMException('The operation was aborted.', 'AbortError');
      }
      return new Response('{}', { status: 200, headers: { 'content-type': 'application/json' } });
    };
    controller.abort();
    await assert.rejects(
      () => api('assistant', { prompt: 'Abortado' }, 'POST', {}, { signal: controller.signal }),
      (err) => isAbortError(err),
    );
  } finally {
    globalThis.fetch = originalFetch;
  }

  // 3. Fiação consumidora em app/assistente/page.tsx
  const assistenteSrc = readFileSync(join(root, 'app/assistente/page.tsx'), 'utf8');
  assert.match(
    assistenteSrc,
    /import\s*\{[^}]*\bisAbortError\b[^}]*\}\s*from\s*['"]@\/lib\/client['"]/,
    '/assistente deve importar isAbortError de @/lib/client',
  );
  assert.match(
    assistenteSrc,
    /const\s+abortControllerRef\s*=\s*useRef<AbortController\s*\|\s*null>\(null\)/,
    '/assistente deve declarar abortControllerRef com AbortController | null',
  );
  assert.match(
    assistenteSrc,
    /useEffect\(\(\)\s*=>\s*\(\)\s*=>\s*\{[\s\S]*?abortControllerRef\.current\?\.abort\(\)/,
    '/assistente deve abortar requisição ativa em cleanup de useEffect ao desmontar',
  );
  assert.match(
    assistenteSrc,
    /fetch\(\s*'\/api\/assistant'[\s\S]*?signal:\s*controller\.signal[\s\S]*?consumeCognitiveSseStream\(/,
    '/assistente deve encaminhar signal: controller.signal na chamada streaming fetch(\'/api/assistant\', ...) e consumeCognitiveSseStream',
  );
  assert.match(
    assistenteSrc,
    /\{busy\s*\?\s*<button\s+type="button"[^>]*onClick=\{cancelRequest\}[^>]*>[\s\S]*?Cancelar resposta<\/button>\s*:\s*null\}/,
    '/assistente deve renderizar botão type="button" "Cancelar resposta" visível enquanto busy === true',
  );
  assert.match(
    assistenteSrc,
    /function\s+cancelRequest\(\)\s*\{[\s\S]*?controller\.abort\(\)/,
    'cancelRequest() deve acionar abort() no controller ativo',
  );
  const catchMatch = assistenteSrc.match(/catch\s*\([^)]*\)\s*\{([\s\S]*?)\}\s*finally/);
  assert.ok(catchMatch, '/assistente deve possuir bloco catch seguido de finally');
  const catchBody = catchMatch[1];
  assert.match(
    catchBody,
    /setMessages\(old => rollbackFailedUserTurn\(old,\s*turnId\)\)/,
    'cancelamento deve reverter o turno otimista via rollbackFailedUserTurn(old, turnId)',
  );
  assert.ok(
    catchBody.includes('setPrompt(question)'),
    'cancelamento deve restaurar o texto digitado com setPrompt(question)',
  );
  assert.match(
    catchBody,
    /if\s*\(\s*isAbortError\(error\)\s*\)\s*\{[\s\S]*?Geração cancelada\. Sua pergunta foi preservada para edição\.[\s\S]*?promptInput\.current\?\.focus\(\)[\s\S]*?\}\s*else\s*\{[\s\S]*?setError\(/,
    'cancelamento deve classificar AbortError sem acionar setError, anunciar texto neutro e devolver foco ao promptInput',
  );
  assert.match(
    assistenteSrc,
    /\{cancelNotice\s*\?\s*<div\s+role="status"[^>]*><Notice>\{cancelNotice\}<\/Notice><\/div>\s*:\s*null\}/,
    '/assistente deve exibir aviso neutro em role="status" sem <Notice error>',
  );
});

test('formatUiError: tratamento fail-closed em pt-BR e zero casts inseguros as Error).message nos consumidores migrados', () => {
  const fallback = 'Falha ao executar a ação solicitada.';

  // 1. Contrato executável de formatUiError(cause, fallback)
  assert.equal(formatUiError(new Error('Falha na assinatura'), fallback), 'Falha na assinatura');
  assert.equal(formatUiError(new Error('  Erro com espaços  '), fallback), 'Erro com espaços');
  assert.equal(formatUiError(new Error('   '), fallback), fallback);
  assert.equal(formatUiError(new Error(''), fallback), fallback);
  assert.equal(formatUiError(new ApiError(503, 'Serviço indisponível'), fallback), 'Serviço indisponível');
  assert.equal(formatUiError('Erro textual direto', fallback), 'Erro textual direto');
  assert.equal(formatUiError('  Texto com espaços  ', fallback), 'Texto com espaços');
  assert.equal(formatUiError('   ', fallback), fallback);
  assert.equal(formatUiError({ message: 'objeto-nao-error' }, fallback), fallback);
  assert.equal(formatUiError({ code: 500 }, fallback), fallback);
  assert.equal(formatUiError(undefined, fallback), fallback);
  assert.equal(formatUiError(null, fallback), fallback);
  assert.equal(formatUiError(42, fallback), fallback);
  assert.equal(formatUiError(undefined, '   '), UI_ERROR_FALLBACK);

  // 2. Checagem contratual: zero ocorrências de `as Error).message` nos 11 arquivos migrados de arkhe-intra
  const migratedIntraFiles = [
    'app/login/login-form.tsx',
    'app/registro/page.tsx',
    'app/recuperar/page.tsx',
    'app/assistente/page.tsx',
    'app/credenciais/page.tsx',
    'app/documentos/novo/page.tsx',
    'app/equipe/page.tsx',
    'components/account-management.tsx',
    'components/api-keys-tab.tsx',
    'components/api-tokens-panel.tsx',
    'components/document-detail.tsx',
  ];

  for (const relPath of migratedIntraFiles) {
    const src = readFileSync(join(root, relPath), 'utf8');
    assert.equal(
      src.includes('as Error).message'),
      false,
      `${relPath} não deve conter cast inseguro as Error).message`,
    );
    assert.match(
      src,
      /\bformatUiError\s*\(/,
      `${relPath} deve utilizar o helper fail-closed formatUiError(...)`,
    );
  }
});

test('arkhe-intra workbench surfaces (/desenvolvimento, /avaliacoes) provide inline retry recovery via QueryPanelState', () => {
  // 1. Bancada de desenvolvimento (app/desenvolvimento/page.tsx): overview e preview
  const devSrc = readFileSync(join(root, 'app/desenvolvimento/page.tsx'), 'utf8');
  assert.match(
    devSrc,
    /import\s*\{[^}]*\bQueryPanelState\b[^}]*\}\s*from\s*['"]@\/components\/ui['"]/,
    'app/desenvolvimento/page.tsx deve importar QueryPanelState de @/components/ui',
  );
  assert.equal(
    devSrc.includes('<Notice error>{overview.error.message}</Notice>'),
    false,
    'app/desenvolvimento/page.tsx não deve renderizar bloco cru <Notice error>{overview.error.message}</Notice> sem retry',
  );
  assert.equal(
    devSrc.includes('<Notice error>{preview.error.message}</Notice>'),
    false,
    'app/desenvolvimento/page.tsx não deve renderizar bloco cru <Notice error>{preview.error.message}</Notice> sem retry',
  );
  assert.match(
    devSrc,
    /<QueryPanelState[\s\S]*?isPending=\{false\}[\s\S]*?isError(?:\s|=\s*\{true\})[\s\S]*?error=\{user\.error\}[\s\S]*?onRetry=\{\(\)\s*=>\s*void\s+user\.refetch\(\)\}[\s\S]*?retryDisabled=\{user\.isFetching\}/,
    'app/desenvolvimento/page.tsx deve conectar QueryPanelState a user.refetch() e user.isFetching em caso de erro de sessão',
  );
  assert.match(
    devSrc,
    /viewState\.kind\s*===\s*['"]loading-session['"][\s\S]{0,220}<LoadingCards\s*\/>/,
    'app/desenvolvimento/page.tsx deve renderizar <LoadingCards /> no estado loading-session',
  );
  assert.match(
    devSrc,
    /<QueryPanelState[\s\S]*?isPending=\{overview\.isPending\}[\s\S]*?isError=\{Boolean\(overview\.error\)\}[\s\S]*?error=\{overview\.error\}[\s\S]*?onRetry=\{\(\)\s*=>\s*void\s+overview\.refetch\(\)\}[\s\S]*?retryDisabled=\{overview\.isFetching\}/,
    'app/desenvolvimento/page.tsx deve conectar QueryPanelState a overview.refetch() e overview.isFetching',
  );
  assert.match(
    devSrc,
    /<QueryPanelState[\s\S]*?isPending=\{viewState\.isDetailPending\}[\s\S]*?isError=\{viewState\.isDetailError\}[\s\S]*?error=\{detail\.error\}[\s\S]*?onRetry=\{\(\)\s*=>\s*void\s+detail\.refetch\(\)\}[\s\S]*?retryDisabled=\{detail\.isFetching\}/,
    'app/desenvolvimento/page.tsx deve conectar QueryPanelState a detail.refetch() e detail.isFetching',
  );
  assert.match(
    devSrc,
    /<QueryPanelState[\s\S]*?isPending=\{preview\.isPending\}[\s\S]*?isError=\{Boolean\(preview\.error\)\}[\s\S]*?error=\{preview\.error\}[\s\S]*?onRetry=\{\(\)\s*=>\s*void\s+preview\.refetch\(\)\}[\s\S]*?retryDisabled=\{preview\.isFetching\}/,
    'app/desenvolvimento/page.tsx deve conectar QueryPanelState a preview.refetch() e preview.isFetching',
  );

  // 2. Avaliações independentes (app/avaliacoes/page.tsx): overview, runs e roleplay agregados
  const avalSrc = readFileSync(join(root, 'app/avaliacoes/page.tsx'), 'utf8');
  assert.match(
    avalSrc,
    /import\s*\{[^}]*\bQueryPanelState\b[^}]*\}\s*from\s*['"]@\/components\/ui['"]/,
    'app/avaliacoes/page.tsx deve importar QueryPanelState de @/components/ui',
  );
  assert.equal(
    avalSrc.includes('<Notice error>{overview.error.message}</Notice>'),
    false,
    'app/avaliacoes/page.tsx não deve renderizar bloco cru <Notice error>{overview.error.message}</Notice> sem retry',
  );
  assert.match(
    avalSrc,
    /const\s+rootQueryState\s*=\s*aggregateQueryPanelStates\(\s*\[\s*overview\s*,\s*runs\s*,\s*roleplay\s*,\s*roleplayChain\s*\]\s*\)/,
    'app/avaliacoes/page.tsx deve agregar overview, runs, roleplay e roleplayChain via aggregateQueryPanelStates',
  );
  assert.match(
    avalSrc,
    /<QueryPanelState[\s\S]*?isPending=\{rootQueryState\.isPending\}[\s\S]*?isError=\{rootQueryState\.isError\}[\s\S]*?error=\{rootQueryState\.error\}[\s\S]*?onRetry=\{rootQueryState\.onRetry\}[\s\S]*?retryDisabled=\{rootQueryState\.retryDisabled\}/,
    'app/avaliacoes/page.tsx deve conectar QueryPanelState raiz ao estado agregado de overview, runs e roleplay',
  );
});

test('test_avaliacoes_roleplay_and_runs_queries_render_query_panel_state_with_retry', () => {
  const avalSrc = readFileSync(join(root, 'app/avaliacoes/page.tsx'), 'utf8');

  // 1. Mantém QueryPanelState raiz consolidado para overview, runs e roleplay
  assert.match(
    avalSrc,
    /<QueryPanelState[\s\S]*?isPending=\{rootQueryState\.isPending\}[\s\S]*?isError=\{rootQueryState\.isError\}[\s\S]*?error=\{rootQueryState\.error\}[\s\S]*?onRetry=\{rootQueryState\.onRetry\}[\s\S]*?retryDisabled=\{rootQueryState\.retryDisabled\}/,
    'app/avaliacoes/page.tsx deve preservar QueryPanelState raiz consolidado via rootQueryState',
  );

  // 2. Etapa 3: seletor de candidatos (#evaluation-candidate) protegido por QueryPanelState para runs
  const step3Match = avalSrc.match(
    /<h2>3\. Comparar em tarefas reservadas<\/h2>[\s\S]*?<\/section>/,
  );
  assert.ok(step3Match, 'app/avaliacoes/page.tsx deve conter a seção 3 (Comparar em tarefas reservadas)');
  const step3Block = step3Match[0];
  assert.match(
    step3Block,
    /<QueryPanelState\b[^>]*isPending=\{runs\.isPending\}[^>]*isError=\{Boolean\(runs\.error\)\}[^>]*error=\{runs\.error\}[^>]*errorMessage="[^"]+"[^>]*onRetry=\{\(\)\s*=>\s*void\s+runs\.refetch\(\)\}[^>]*retryDisabled=\{runs\.isFetching\}>[\s\S]*?id="evaluation-candidate"[\s\S]*?<\/QueryPanelState>/,
    'Etapa 3 em app/avaliacoes/page.tsx deve envolver #evaluation-candidate com QueryPanelState para runs (isPending, isError, error, errorMessage, onRetry e retryDisabled)',
  );

  // 3. Seção 5: Roleplay Verificável pré-fila N1 protegido por QueryPanelState para roleplay
  const roleplaySectionMatch = avalSrc.match(
    /<section\b[^>]*aria-labelledby="roleplay-n1-heading"[\s\S]*?<\/section>/,
  );
  assert.ok(roleplaySectionMatch, 'app/avaliacoes/page.tsx deve conter a seção 5 (Roleplay Verificável pré-fila N1)');
  const roleplayBlock = roleplaySectionMatch[0];
  assert.match(
    roleplayBlock,
    /<QueryPanelState\b[^>]*isPending=\{roleplay\.isPending\}[^>]*isError=\{Boolean\(roleplay\.error\)\}[^>]*error=\{roleplay\.error\}[^>]*errorMessage="Não foi possível carregar os dados do roleplay pré-fila N1\."[^>]*onRetry=\{\(\)\s*=>\s*void\s+roleplay\.refetch\(\)\}[^>]*retryDisabled=\{roleplay\.isFetching\}>[\s\S]*?id="roleplay-n1-template"[\s\S]*?Nenhum recibo pré-fila N1 emitido\.[\s\S]*?<\/QueryPanelState>/,
    'Seção 5 em app/avaliacoes/page.tsx deve envolver templates, manifestos e recibos em QueryPanelState para roleplay sem mascarar erro como estado vazio',
  );

  // 4. Garante que haja ao menos 3 instâncias distintas de QueryPanelState (overview, runs, roleplay)
  const queryPanelCount = (avalSrc.match(/<QueryPanelState\b/g) || []).length;
  assert.ok(
    queryPanelCount >= 3,
    `app/avaliacoes/page.tsx deve renderizar QueryPanelState dedicado para overview, runs e roleplay (encontrado: ${queryPanelCount})`,
  );
});

function collectMarkupSourceFiles(dir) {
  const results = [];
  if (!existsSync(dir)) return results;
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const fullPath = join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...collectMarkupSourceFiles(fullPath));
    } else if (/\.(tsx|jsx|html)$/i.test(entry.name)) {
      results.push(fullPath);
    }
  }
  return results;
}

function findGenericElementsWithProhibitedAriaLabel(source) {
  const violations = [];
  const tagPattern = /<(div|span)(?=[\s>/])/g;
  let match;
  while ((match = tagPattern.exec(source)) !== null) {
    const start = match.index;
    let i = start + match[0].length;
    let braceDepth = 0;
    let quote = null;
    while (i < source.length) {
      const ch = source[i];
      if (quote) {
        if (ch === '\\') {
          i += 2;
          continue;
        }
        if (ch === quote) quote = null;
      } else if (ch === '"' || ch === "'" || ch === '`') {
        quote = ch;
      } else if (ch === '{') {
        braceDepth += 1;
      } else if (ch === '}') {
        braceDepth = Math.max(0, braceDepth - 1);
      } else if (ch === '>' && braceDepth === 0) {
        break;
      }
      i += 1;
    }
    const openTag = source.slice(start, i + 1);
    const hasAriaName = /\baria-label(?:ledby)?\s*=/.test(openTag);
    const hasExplicitRole = /\brole\s*=/.test(openTag);
    if (hasAriaName && !hasExplicitRole) {
      const line = source.slice(0, start).split('\n').length;
      violations.push({ line, tag: match[1], openTag: openTag.replace(/\s+/g, ' ').trim() });
    }
  }
  return violations;
}

test('WCAG 2.2 SC 4.1.2 / ARIA 1.2: zero <div>/<span> com aria-label/aria-labelledby sem role explícito em apps/arkhe-intra', () => {
  const files = [
    ...collectMarkupSourceFiles(join(root, 'app')),
    ...collectMarkupSourceFiles(join(root, 'components')),
  ];
  assert.ok(files.length > 0, 'Deve localizar arquivos TSX/JSX em app/ e components/');

  const violations = [];
  for (const filePath of files) {
    const content = readFileSync(filePath, 'utf8');
    const relPath = filePath.slice(root.length);
    for (const hit of findGenericElementsWithProhibitedAriaLabel(content)) {
      violations.push(`${relPath}:${hit.line} — ${hit.openTag}`);
    }
  }

  assert.deepEqual(
    violations,
    [],
    `WCAG 2.2 SC 4.1.2 / WAI-ARIA 1.2 (#generic) aria-prohibited-attr: elementos <div>/<span> sem role explícito não podem usar aria-label/aria-labelledby:\n${violations.join('\n')}`,
  );

  // Contrato explícito do widget Turnstile em /login e ícones decorativos com aria-hidden="true"
  const loginFormSrc = readFileSync(join(root, 'app/login/login-form.tsx'), 'utf8');
  assert.match(
    loginFormSrc,
    /<div\s+ref=\{turnstileContainerRef\}[\s\S]*?role="group"[\s\S]*?aria-label="Verificação de segurança Turnstile"/,
    'app/login/login-form.tsx deve declarar role="group" no contêiner do widget Turnstile',
  );
  assert.ok(
    loginFormSrc.includes('<ArrowRight size={17} aria-hidden="true" />'),
    'app/login/login-form.tsx deve marcar ícone decorativo ArrowRight com aria-hidden="true"',
  );

  const securityPanelSrc = readFileSync(join(root, 'components/account-security-panel.tsx'), 'utf8');
  assert.ok(
    securityPanelSrc.includes('<ShieldCheck size={13} aria-hidden="true" />'),
    'components/account-security-panel.tsx deve marcar ícone decorativo ShieldCheck (status 2FA) com aria-hidden="true"',
  );
  assert.ok(
    securityPanelSrc.includes('<ShieldCheck size={16} aria-hidden="true" />'),
    'components/account-security-panel.tsx deve marcar ícone decorativo ShieldCheck (botão Configurar 2FA) com aria-hidden="true"',
  );
});

test('WCAG 2.2 SC 1.4.10: fluxo 2FA (TOTP) em /credenciais quebra URI otpauth:// sem overflow horizontal', () => {
  const credentialsCss = readFileSync(join(root, 'app/credentials.css'), 'utf8');
  assert.match(
    credentialsCss,
    /\.totp-stack\{[^}]*display:\s*flex;[^}]*min-width:\s*0/,
    'app/credentials.css deve definir .totp-stack com display:flex e min-width:0',
  );
  assert.match(
    credentialsCss,
    /\.totp-code-row\{[^}]*display:\s*flex;[^}]*flex-wrap:\s*wrap;[^}]*min-width:\s*0/,
    'app/credentials.css deve definir .totp-code-row com display:flex, flex-wrap:wrap e min-width:0',
  );
  assert.match(
    credentialsCss,
    /\.totp-actions-row\{[^}]*display:\s*flex;[^}]*flex-wrap:\s*wrap;[^}]*min-width:\s*0/,
    'app/credentials.css deve definir .totp-actions-row com display:flex, flex-wrap:wrap e min-width:0',
  );
  assert.match(
    credentialsCss,
    /\.totp-secret-code\{[^}]*max-width:\s*100%;[^}]*overflow-wrap:\s*anywhere;[^}]*word-break:\s*break-word/,
    'app/credentials.css deve definir .totp-secret-code com max-width:100%, overflow-wrap:anywhere e word-break:break-word',
  );

  const credenciaisSrc = readFileSync(join(root, 'app/credenciais/page.tsx'), 'utf8');
  const securityPanelSrc = readFileSync(join(root, 'components/account-security-panel.tsx'), 'utf8');
  assert.equal(
    /className="(?:stack|row)"/.test(credenciaisSrc),
    false,
    'app/credenciais/page.tsx não deve usar classes órfãs .stack ou .row sem definição CSS',
  );
  assert.equal(
    /className="(?:stack|row)"/.test(securityPanelSrc),
    false,
    'components/account-security-panel.tsx não deve usar classes órfãs .stack ou .row sem definição CSS',
  );
  assert.equal(
    securityPanelSrc.includes('<code>{totpSetup.secret}</code>'),
    false,
    'components/account-security-panel.tsx não deve renderizar <code>{totpSetup.secret}</code> sem classe de reflow .totp-secret-code',
  );
  assert.equal(
    securityPanelSrc.includes('<code>{totpSetup.otpauthUri}</code>'),
    false,
    'components/account-security-panel.tsx não deve renderizar <code>{totpSetup.otpauthUri}</code> sem classe de reflow .totp-secret-code',
  );
  assert.ok(
    securityPanelSrc.includes('<code className="totp-secret-code">{totpSetup.secret}</code>'),
    'components/account-security-panel.tsx deve aplicar .totp-secret-code ao segredo Base32',
  );
  assert.ok(
    securityPanelSrc.includes('<code className="totp-secret-code">{totpSetup.otpauthUri}</code>'),
    'components/account-security-panel.tsx deve aplicar .totp-secret-code à URI otpauth://',
  );
  assert.ok(
    securityPanelSrc.includes('className="totp-code-row"'),
    'components/account-security-panel.tsx deve usar .totp-code-row para segredo Base32 e URI otpauth://',
  );
  assert.ok(
    securityPanelSrc.includes('className="totp-actions-row"'),
    'components/account-security-panel.tsx deve usar .totp-actions-row para os botões de confirmação/cancelamento do 2FA',
  );
  assert.ok(
    securityPanelSrc.includes('className="totp-stack"'),
    'components/account-security-panel.tsx deve usar .totp-stack nos contêineres verticais do fluxo 2FA e alertas',
  );
});

test('test_account_security_panel_fail_closed_totp_status_and_alerts_retry', () => {
  const panelPath = join(root, 'components/account-security-panel.tsx');
  assert.equal(
    existsSync(panelPath),
    true,
    'apps/arkhe-intra/components/account-security-panel.tsx deve existir como componente isolado',
  );

  const panelSrc = readFileSync(panelPath, 'utf8');
  const credenciaisSrc = readFileSync(join(root, 'app/credenciais/page.tsx'), 'utf8');

  // 1. Contrato de interface e resolução fail-closed do selo 2FA
  assert.match(
    panelSrc,
    /export\s+interface\s+AccountSecurityPanelProps\b/,
    'AccountSecurityPanel deve exportar a interface AccountSecurityPanelProps',
  );
  const fnMatch = panelSrc.match(
    /export\s+function\s+resolveTotpBadgeState\s*\(\s*query:\s*TotpQueryStateSnapshot\s*\)\s*:\s*TotpBadgeState\s*\{([\s\S]*?)\n\}/,
  );
  assert.ok(
    fnMatch,
    'components/account-security-panel.tsx deve exportar resolveTotpBadgeState(query: TotpQueryStateSnapshot): TotpBadgeState',
  );

  const resolveTotpBadgeState = new Function('query', fnMatch[1]);

  const loadingState = resolveTotpBadgeState({ isPending: true, isError: false, data: undefined });
  assert.equal(loadingState.status, 'loading');
  assert.notEqual(loadingState.label, '2FA inativo', 'estado pendente nunca pode renderizar 2FA inativo');
  assert.notEqual(loadingState.label, '2FA ativo', 'estado pendente nunca pode renderizar 2FA ativo');

  const errorState = resolveTotpBadgeState({ isPending: false, isError: true, data: undefined });
  assert.equal(errorState.status, 'error');
  assert.notEqual(errorState.label, '2FA inativo', 'erro em totpStatus nunca pode degradar para 2FA inativo');
  assert.notEqual(errorState.label, '2FA ativo', 'erro em totpStatus nunca pode declarar 2FA ativo');

  const missingDataState = resolveTotpBadgeState({ isPending: false, isError: false, data: null });
  assert.equal(missingDataState.status, 'error', 'ausência de dados em totpStatus deve falhar fechado');
  assert.notEqual(missingDataState.label, '2FA inativo');

  const enabledState = resolveTotpBadgeState({ isPending: false, isError: false, data: { enabled: true } });
  assert.equal(enabledState.status, 'enabled');
  assert.equal(enabledState.label, '2FA ativo');

  const disabledState = resolveTotpBadgeState({ isPending: false, isError: false, data: { enabled: false } });
  assert.equal(disabledState.status, 'disabled');
  assert.equal(disabledState.label, '2FA inativo');

  // 2. QueryPanelState fail-closed para totpStatus e retry inline para securityAlerts
  assert.equal(
    panelSrc.includes("totpStatus.data?.enabled ? '2FA ativo' : '2FA inativo'"),
    false,
    'AccountSecurityPanel não pode usar ternário fail-open totpStatus.data?.enabled para o selo de 2FA',
  );
  assert.equal(
    panelSrc.includes('<Notice error>{securityAlerts.error.message}</Notice>'),
    false,
    'AccountSecurityPanel não pode renderizar Notice de erro órfão sem QueryPanelState para securityAlerts',
  );
  assert.match(
    panelSrc,
    /<QueryPanelState[\s\S]*?isPending=\{totpStatus\.isPending\}[\s\S]*?isError=\{Boolean\(totpStatus\.error\)\s*\|\|\s*!totpStatus\.data\}[\s\S]*?error=\{totpStatus\.error\}[\s\S]*?onRetry=\{\(\)\s*=>\s*void\s+totpStatus\.refetch\(\)\}[\s\S]*?retryDisabled=\{totpStatus\.isFetching\}/,
    'AccountSecurityPanel deve envolver o controle 2FA em QueryPanelState fail-closed com retry inline em totpStatus.refetch()',
  );
  assert.match(
    panelSrc,
    /<QueryPanelState[\s\S]*?isPending=\{securityAlerts\.isPending\}[\s\S]*?isError=\{Boolean\(securityAlerts\.error\)\}[\s\S]*?error=\{securityAlerts\.error\}[\s\S]*?onRetry=\{\(\)\s*=>\s*void\s+securityAlerts\.refetch\(\)\}[\s\S]*?retryDisabled=\{securityAlerts\.isFetching\}/,
    'AccountSecurityPanel deve envolver alertas de segurança em QueryPanelState com retry inline em securityAlerts.refetch()',
  );

  // 3. CopyButton repassa onCopyError para setSecurityError em segredo Base32 e URI otpauth://
  assert.match(
    panelSrc,
    /<CopyButton[\s\S]*?value=\{totpSetup\.secret\}[\s\S]*?onCopyError=\{\(\)\s*=>[\s\S]*?setSecurityError\(/,
    'CopyButton do segredo Base32 deve encaminhar onCopyError para setSecurityError',
  );
  assert.match(
    panelSrc,
    /<CopyButton[\s\S]*?value=\{totpSetup\.otpauthUri\}[\s\S]*?onCopyError=\{\(\)\s*=>[\s\S]*?setSecurityError\(/,
    'CopyButton da URI otpauth:// deve encaminhar onCopyError para setSecurityError',
  );
  assert.equal(
    panelSrc.includes('as Error).message'),
    false,
    'AccountSecurityPanel não deve usar cast inseguro as Error).message',
  );
  assert.match(
    panelSrc,
    /\bformatUiError\s*\(/,
    'AccountSecurityPanel deve usar formatUiError(...) nos handlers de erro',
  );

  // 4. Integração no consumidor /credenciais e remoção do bloco monolítico
  assert.ok(
    credenciaisSrc.includes("from '@/components/account-security-panel'"),
    'app/credenciais/page.tsx deve importar AccountSecurityPanel',
  );
  assert.ok(
    credenciaisSrc.includes('<AccountSecurityPanel'),
    'app/credenciais/page.tsx deve montar <AccountSecurityPanel />',
  );
  for (const legacySymbol of [
    'const totpStatus = useQuery',
    'const securityAlerts = useQuery',
    'startTotpSetup',
    'handleDisableTotp',
    'ALERT_KIND_LABELS',
    'security-2fa-heading',
  ]) {
    assert.equal(
      credenciaisSrc.includes(legacySymbol),
      false,
      `app/credenciais/page.tsx não deve reter o símbolo monolítico extraído (${legacySymbol})`,
    );
  }
  assert.ok(
    credenciaisSrc.split('\n').length < 1000,
    'extração de AccountSecurityPanel deve reduzir app/credenciais/page.tsx abaixo de 1000 linhas',
  );
});

test('test_avaliacoes_root_query_panel_state_aggregates_overview_runs_and_roleplay_errors', () => {
  const makeQuery = (overrides = {}) => {
    const query = {
      isPending: false,
      isFetching: false,
      isError: false,
      error: null,
      refetchCount: 0,
      refetch() {
        query.refetchCount += 1;
        return Promise.resolve();
      },
      ...overrides,
    };
    return query;
  };

  // 1. Contrato executável: estado pendente quando qualquer query está carregando sem erro
  {
    const overview = makeQuery({ isPending: false });
    const runs = makeQuery({ isPending: true, isFetching: true });
    const roleplay = makeQuery({ isPending: false });
    const state = aggregateQueryPanelStates([overview, runs, roleplay]);
    assert.equal(state.isPending, true, 'isPending deve ser true enquanto runs estiver pendente');
    assert.equal(state.isError, false, 'isError deve ser false sem erros');
    assert.equal(state.error, null, 'error deve ser null sem erros');
    assert.equal(state.retryDisabled, true, 'retryDisabled deve refletir isFetching quando não há erro');
  }

  // 2. Falha isolada em runs não deve ficar mascarada por overview saudável nem por roleplay pendente
  {
    const runsErr = new ApiError(503, 'Falha ao carregar candidatos de desenvolvimento.');
    const overview = makeQuery();
    const runs = makeQuery({ isError: true, error: runsErr });
    const roleplay = makeQuery({ isPending: true, isFetching: true });
    const state = aggregateQueryPanelStates([overview, runs, roleplay]);
    assert.equal(state.isError, true, 'erro em runs deve acionar isError no QueryPanelState raiz');
    assert.equal(state.isPending, false, 'erro ativo não deve ser mascarado por isPending de outra query');
    assert.strictEqual(state.error, runsErr, 'erro único deve preservar a instância original');
    assert.equal(state.retryDisabled, false, 'retryDisabled não deve travar por polling/fetch de query sem erro');
    state.onRetry();
    assert.equal(overview.refetchCount, 0, 'onRetry não deve refazer overview saudável');
    assert.equal(runs.refetchCount, 1, 'onRetry deve refazer runs com erro');
    assert.equal(roleplay.refetchCount, 0, 'onRetry não deve refazer roleplay sem erro');
  }

  // 3. Falha isolada em roleplay aciona erro e refaz apenas roleplay
  {
    const roleplayErr = new ApiError(502, 'Serviço de roleplay N1 indisponível.');
    const overview = makeQuery({ isFetching: true });
    const runs = makeQuery();
    const roleplay = makeQuery({ isError: true, error: roleplayErr });
    const state = aggregateQueryPanelStates([overview, runs, roleplay]);
    assert.equal(state.isError, true, 'erro em roleplay deve acionar isError no QueryPanelState raiz');
    assert.strictEqual(state.error, roleplayErr, 'error deve propagar erro de roleplay');
    assert.equal(state.retryDisabled, false, 'polling de overview saudável não deve desabilitar retry de roleplay');
    state.onRetry();
    assert.equal(overview.refetchCount, 0);
    assert.equal(runs.refetchCount, 0);
    assert.equal(roleplay.refetchCount, 1, 'onRetry deve refazer roleplay com erro');
  }

  // 4. Múltiplas falhas simultâneas (runs + roleplay): agrega mensagens distintas e refaz todas as queries com erro
  {
    const overview = makeQuery();
    const runs = makeQuery({ isError: true, error: new Error('Falha em runs'), isFetching: true });
    const roleplay = makeQuery({ isError: true, error: new Error('Falha em roleplay'), isFetching: false });
    const state = aggregateQueryPanelStates([overview, runs, roleplay]);
    assert.equal(state.isError, true);
    assert.ok(state.error instanceof Error, 'erros múltiplos distintos devem resultar em Error consolidado');
    assert.equal(state.error.message, 'Falha em runs · Falha em roleplay');
    assert.equal(state.retryDisabled, true, 'retryDisabled deve ser true enquanto qualquer query com erro estiver em refetch');
    state.onRetry();
    assert.equal(overview.refetchCount, 0, 'overview saudável não deve ser refeita');
    assert.equal(runs.refetchCount, 1, 'runs com erro deve ser refeita');
    assert.equal(roleplay.refetchCount, 1, 'roleplay com erro deve ser refeita');
  }

  // 5. Todas as três queries com erro idêntico: deduplica mensagem e refaz todas as três
  {
    const sharedErr = new Error('Serviço indisponível');
    const overview = makeQuery({ isError: true, error: sharedErr });
    const runs = makeQuery({ isError: true, error: new Error('Serviço indisponível') });
    const roleplay = makeQuery({ isError: true, error: null });
    const state = aggregateQueryPanelStates([overview, runs, roleplay]);
    assert.equal(state.isError, true);
    assert.strictEqual(state.error, sharedErr, 'mensagens idênticas não devem ser duplicadas');
    state.onRetry();
    assert.equal(overview.refetchCount, 1);
    assert.equal(runs.refetchCount, 1);
    assert.equal(roleplay.refetchCount, 1, 'query com isError=true e error=null também deve ser refeita');
  }

  // 6. Todas as queries saudáveis
  {
    const overview = makeQuery();
    const runs = makeQuery();
    const roleplay = makeQuery();
    const state = aggregateQueryPanelStates([overview, runs, roleplay]);
    assert.equal(state.isPending, false);
    assert.equal(state.isError, false);
    assert.equal(state.error, null);
    assert.equal(state.retryDisabled, false);
  }

  // 7. Consumidor app/avaliacoes/page.tsx: integra overview, runs e roleplay no QueryPanelState raiz
  const avalSrc = readFileSync(join(root, 'app/avaliacoes/page.tsx'), 'utf8');
  assert.match(
    avalSrc,
    /import\s*\{[^}]*\baggregateQueryPanelStates\b[^}]*\}\s*from\s*['"]@\/lib\/client['"]/,
    'app/avaliacoes/page.tsx deve importar aggregateQueryPanelStates de @/lib/client',
  );
  assert.match(
    avalSrc,
    /const\s+rootQueryState\s*=\s*aggregateQueryPanelStates\(\s*\[\s*overview\s*,\s*runs\s*,\s*roleplay\s*,\s*roleplayChain\s*\]\s*\)/,
    'app/avaliacoes/page.tsx deve consolidar overview, runs, roleplay e roleplayChain em rootQueryState',
  );
  assert.match(
    avalSrc,
    /<QueryPanelState[\s\S]*?isPending=\{rootQueryState\.isPending\}[\s\S]*?isError=\{rootQueryState\.isError\}[\s\S]*?error=\{rootQueryState\.error\}[\s\S]*?onRetry=\{rootQueryState\.onRetry\}[\s\S]*?retryDisabled=\{rootQueryState\.retryDisabled\}/,
    'QueryPanelState raiz de /avaliacoes deve consumir isPending, isError, error, onRetry e retryDisabled de rootQueryState',
  );
  assert.equal(
    avalSrc.includes('isPending={overview.isPending}'),
    false,
    'QueryPanelState raiz de /avaliacoes não deve inspecionar apenas overview.isPending',
  );
  assert.equal(
    avalSrc.includes('onRetry={() => void overview.refetch()}'),
    false,
    'QueryPanelState raiz de /avaliacoes não deve refazer apenas overview.refetch()',
  );
});

test('test_credenciais_2fa_section_distinguishes_loading_error_and_disabled_with_inline_retry', () => {
  // 1. Contrato da máquina de estados fechada resolveTotpSectionState (sem fallback silencioso para disabled)
  assert.equal(
    resolveTotpSectionState({ isPending: true, error: null, enabled: undefined }),
    'loading',
    'isPending=true deve resolver para loading',
  );
  assert.equal(
    resolveTotpSectionState({ isPending: true, error: null, enabled: false }),
    'loading',
    'isPending=true deve prevalecer sobre enabled=false',
  );
  assert.equal(
    resolveTotpSectionState({ isPending: false, error: new Error('Falha de rede'), enabled: undefined }),
    'error',
    'error presente deve resolver para error e nunca para disabled',
  );
  assert.equal(
    resolveTotpSectionState({ isPending: false, error: new Error('Falha de rede'), enabled: true }),
    'error',
    'error presente deve prevalecer sobre dado desatualizado enabled=true',
  );
  assert.equal(
    resolveTotpSectionState({ isPending: false, error: null, enabled: true }),
    'enabled',
    'enabled=true sem erro e sem pendência deve resolver para enabled',
  );
  assert.equal(
    resolveTotpSectionState({ isPending: false, error: null, enabled: false }),
    'disabled',
    'enabled=false sem erro e sem pendência deve resolver para disabled',
  );
  assert.equal(
    resolveTotpSectionState({ isPending: false, error: null, enabled: undefined }),
    'error',
    'enabled indefinido sem isPending deve falhar fechado em error, sem fallback silencioso para disabled',
  );
  assert.equal(
    resolveTotpSectionState({ isPending: false, error: null, enabled: null }),
    'error',
    'enabled nulo sem isPending deve falhar fechado em error, sem fallback silencioso para disabled',
  );

  // 2. Integração no consumidor /credenciais -> AccountSecurityPanel
  const credenciaisSrc = readFileSync(join(root, 'app/credenciais/page.tsx'), 'utf8');
  const securityPanelSrc = readFileSync(join(root, 'components/account-security-panel.tsx'), 'utf8');

  assert.ok(
    credenciaisSrc.includes('<AccountSecurityPanel'),
    'app/credenciais/page.tsx deve montar <AccountSecurityPanel />',
  );
  assert.match(
    securityPanelSrc,
    /import\s*\{[\s\S]*?\bresolveTotpSectionState\b[\s\S]*?\}\s*from\s*['"]@\/lib\/client['"]/,
    'components/account-security-panel.tsx deve importar resolveTotpSectionState de @/lib/client',
  );
  assert.match(
    securityPanelSrc,
    /const\s+totpState\s*=\s*resolveTotpSectionState\(\{\s*isPending:\s*totpStatus\.isPending,\s*error:\s*totpStatus\.error,\s*enabled:\s*totpStatus\.data\?\.enabled,?\s*\}\)/,
    'components/account-security-panel.tsx deve derivar totpState via resolveTotpSectionState({ isPending, error, enabled })',
  );

  // Remoção do ternário ambíguo que exibia "2FA inativo" durante loading/error
  assert.equal(
    securityPanelSrc.includes("totpStatus.data?.enabled ? '2FA ativo' : '2FA inativo'"),
    false,
    'components/account-security-panel.tsx não deve usar ternário ambíguo totpStatus.data?.enabled ? 2FA ativo : 2FA inativo',
  );
  assert.equal(
    securityPanelSrc.includes('{totpStatus.data?.enabled ? ('),
    false,
    'components/account-security-panel.tsx não deve alternar o formulário 2FA apenas por totpStatus.data?.enabled',
  );
  assert.ok(
    securityPanelSrc.includes('Verificando 2FA…'),
    'components/account-security-panel.tsx deve exibir o selo neutro "Verificando 2FA…" durante loading',
  );
  assert.match(
    securityPanelSrc,
    /<QueryPanelState[\s\S]*?isPending=\{totpStatus\.isPending\}[\s\S]*?isError=\{Boolean\(totpStatus\.error\)\s*\|\|\s*!totpStatus\.data\}[\s\S]*?error=\{totpStatus\.error\}[\s\S]*?onRetry=\{\(\)\s*=>\s*void\s+totpStatus\.refetch\(\)\}[\s\S]*?retryDisabled=\{totpStatus\.isFetching\}/,
    'components/account-security-panel.tsx deve renderizar QueryPanelState com retry inline para totpStatus',
  );

  // Migração de securityAlerts para QueryPanelState com onRetry e retryDisabled
  assert.equal(
    securityPanelSrc.includes('<Notice error>{securityAlerts.error.message}</Notice>'),
    false,
    'components/account-security-panel.tsx não deve renderizar <Notice error>{securityAlerts.error.message}</Notice> manual sem retry',
  );
  assert.match(
    securityPanelSrc,
    /<QueryPanelState[\s\S]*?isPending=\{securityAlerts\.isPending\}[\s\S]*?isError=\{Boolean\(securityAlerts\.error\)\}[\s\S]*?error=\{securityAlerts\.error\}[\s\S]*?onRetry=\{\(\)\s*=>\s*void\s+securityAlerts\.refetch\(\)\}[\s\S]*?retryDisabled=\{securityAlerts\.isFetching\}/,
    'components/account-security-panel.tsx deve envolver securityAlerts em QueryPanelState com onRetry e retryDisabled',
  );

  // Conexão de onCopyError nos dois CopyButton do setup 2FA para securityError
  assert.match(
    securityPanelSrc,
    /<CopyButton[\s\S]*?value=\{totpSetup\.secret\}[\s\S]*?onCopyError=\{\(\)\s*=>[\s\S]*?setSecurityError\(/,
    'CopyButton do segredo Base32 deve conectar onCopyError ao estado setSecurityError',
  );
  assert.match(
    securityPanelSrc,
    /<CopyButton[\s\S]*?value=\{totpSetup\.otpauthUri\}[\s\S]*?onCopyError=\{\(\)\s*=>[\s\S]*?setSecurityError\(/,
    'CopyButton da URI otpauth:// deve conectar onCopyError ao estado setSecurityError',
  );
});

test('test_login_form_recovers_from_turnstile_script_error_and_resets_totp_on_email_change', () => {
  const loginFormSrc = readFileSync(join(root, 'app/login/login-form.tsx'), 'utf8');

  // 1. Contrato de tipos e funções puras de transição de estado
  assert.match(
    loginFormSrc,
    /export\s+type\s+LoginTotpResetState\s*=\s*\{[\s\S]*?totpRequired:\s*boolean;[\s\S]*?totpCode:\s*string;/,
    'app/login/login-form.tsx deve exportar o contrato LoginTotpResetState',
  );
  assert.match(
    loginFormSrc,
    /export\s+type\s+LoginTurnstileRetryState\s*=\s*\{[\s\S]*?turnstileRetryKey:\s*number;[\s\S]*?turnstileToken:\s*string;[\s\S]*?turnstileScriptError:\s*boolean;[\s\S]*?error:\s*string;/,
    'app/login/login-form.tsx deve exportar o contrato LoginTurnstileRetryState',
  );

  const buildUrlMatch = loginFormSrc.match(
    /export\s+function\s+buildTurnstileScriptUrl\s*\(\s*retryKey:\s*number\s*\)\s*:\s*string\s*\{([\s\S]*?)\n\}/,
  );
  assert.ok(
    buildUrlMatch,
    'app/login/login-form.tsx deve exportar buildTurnstileScriptUrl(retryKey: number): string',
  );
  const nextRetryMatch = loginFormSrc.match(
    /export\s+function\s+nextTurnstileRetryState\s*\(\s*state:\s*LoginTurnstileRetryState\s*\)\s*:\s*LoginTurnstileRetryState\s*\{([\s\S]*?)\n\}/,
  );
  assert.ok(
    nextRetryMatch,
    'app/login/login-form.tsx deve exportar nextTurnstileRetryState(state: LoginTurnstileRetryState)',
  );
  const resetTotpMatch = loginFormSrc.match(
    /export\s+function\s+resolveTotpStateOnEmailChange\s*\(\s*state:\s*LoginTotpResetState\s*\)\s*:\s*LoginTotpResetState\s*\{([\s\S]*?)\n\}/,
  );
  assert.ok(
    resetTotpMatch,
    'app/login/login-form.tsx deve exportar resolveTotpStateOnEmailChange(state: LoginTotpResetState)',
  );

  // 2. Comportamento executável das transições de estado puras
  const TURNSTILE_SCRIPT_URL = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit';
  const buildTurnstileScriptUrl = new Function('TURNSTILE_SCRIPT_URL', 'retryKey', buildUrlMatch[1]).bind(
    null,
    TURNSTILE_SCRIPT_URL,
  );
  const nextTurnstileRetryState = new Function('state', nextRetryMatch[1]);
  const resolveTotpStateOnEmailChange = new Function('state', resetTotpMatch[1]);

  assert.equal(
    buildTurnstileScriptUrl(0),
    TURNSTILE_SCRIPT_URL,
    'tentativa inicial (retryKey=0) deve usar a URL canônica do Turnstile sem sufixo retry',
  );
  assert.equal(
    buildTurnstileScriptUrl(1),
    `${TURNSTILE_SCRIPT_URL}&retry=1`,
    'retentativa (retryKey>0) deve variar a query string para forçar remount/recarregamento do script',
  );
  assert.deepEqual(
    nextTurnstileRetryState({
      turnstileRetryKey: 0,
      turnstileToken: 'stale-token',
      turnstileScriptError: true,
      error: 'Não foi possível carregar a verificação de segurança Turnstile.',
    }),
    {
      turnstileRetryKey: 1,
      turnstileToken: '',
      turnstileScriptError: false,
      error: '',
    },
    'nextTurnstileRetryState deve incrementar turnstileRetryKey e limpar token, turnstileScriptError e error (fail-closed)',
  );

  assert.deepEqual(
    resolveTotpStateOnEmailChange({ totpRequired: true, totpCode: '123456' }),
    { totpRequired: false, totpCode: '' },
    'alterar e-mail com 2FA ativo deve resetar totpRequired e totpCode',
  );
  assert.deepEqual(
    resolveTotpStateOnEmailChange({ totpRequired: true, totpCode: '' }),
    { totpRequired: false, totpCode: '' },
    'alterar e-mail quando apenas totpRequired está ativo deve ocultar o campo 2FA',
  );
  const cleanTotp = { totpRequired: false, totpCode: '' };
  assert.strictEqual(
    resolveTotpStateOnEmailChange(cleanTotp),
    cleanTotp,
    'alterar e-mail sem 2FA pendente deve preservar o estado inalterado',
  );

  // 3. Integração no consumidor LoginForm: retry inline do Turnstile mantendo bloqueio fail-closed
  assert.match(
    loginFormSrc,
    /const\s+\[\s*turnstileRetryKey\s*,\s*setTurnstileRetryKey\s*\]\s*=\s*useState\(\s*0\s*\)/,
    'LoginForm deve manter estado turnstileRetryKey para remount controlado do Turnstile',
  );
  assert.match(
    loginFormSrc,
    /const\s+retryTurnstileLoad\s*=\s*useCallback\(\(\)\s*=>\s*\{[\s\S]*?apiHandle\.remove\(widgetId\)[\s\S]*?turnstileWidgetIdRef\.current\s*=\s*null[\s\S]*?setTurnstileToken\(''\)[\s\S]*?setTurnstileScriptError\(false\)[\s\S]*?setError\(''\)[\s\S]*?setTurnstileRetryKey\(/,
    'retryTurnstileLoad deve remover widget anterior, limpar turnstileToken/turnstileScriptError/error e incrementar turnstileRetryKey',
  );
  assert.match(
    loginFormSrc,
    /<Script[\s\S]*?key=\{`turnstile-script-\$\{turnstileRetryKey\}`\}[\s\S]*?id=\{`turnstile-script-\$\{turnstileRetryKey\}`\}[\s\S]*?src=\{buildTurnstileScriptUrl\(turnstileRetryKey\)\}[\s\S]*?onLoad=\{mountTurnstileWidget\}[\s\S]*?onError=\{/,
    '<Script> do Turnstile deve usar key, id e buildTurnstileScriptUrl(turnstileRetryKey) para remount controlado',
  );
  assert.match(
    loginFormSrc,
    /<div\s+className="turnstile-block"[^>]*>[\s\S]*?\{turnstileScriptError\s*\?[\s\S]*?<button[\s\S]*?type="button"[\s\S]*?onClick=\{retryTurnstileLoad\}[\s\S]*?>[\s\S]*?Recarregar verificação de segurança[\s\S]*?<\/button>/,
    '.turnstile-block deve exibir botão inline "Recarregar verificação de segurança" vinculado a retryTurnstileLoad quando turnstileScriptError for true',
  );
  assert.ok(
    loginFormSrc.includes(
      'disabled={busy || turnstileMisconfigured || turnstileScriptError || (turnstileEnabled && !turnstileToken)}',
    ),
    'botão de submit deve permanecer bloqueado (fail-closed) enquanto não houver turnstileToken válido ou houver turnstileScriptError',
  );

  // 4. Integração no consumidor LoginForm: reset de 2FA (totpRequired e totpCode) ao editar o e-mail
  assert.match(
    loginFormSrc,
    /<input[\s\S]*?name="email"[\s\S]*?onChange=\{[\s\S]*?resolveTotpStateOnEmailChange\([\s\S]*?setTotpRequired\(nextTotp\.totpRequired\)[\s\S]*?setTotpCode\(nextTotp\.totpCode\)/,
    'input de e-mail deve possuir onChange que reseta totpRequired e totpCode via resolveTotpStateOnEmailChange',
  );
});

test('test_login_form_offers_reload_action_on_turnstile_error_and_resets_totp', () => {
  const loginFormSrc = readFileSync(join(root, 'app/login/login-form.tsx'), 'utf8');

  // 1. Falha ao carregar script Turnstile marca turnstileScriptError=true e mantém submit fail-closed
  assert.match(
    loginFormSrc,
    /onError=\{\(\)\s*=>\s*\{[\s\S]*?setTurnstileToken\(''\)[\s\S]*?setTurnstileScriptError\(true\)/,
    'app/login/login-form.tsx deve marcar turnstileScriptError=true e limpar turnstileToken em onError do Script Turnstile',
  );
  assert.match(
    loginFormSrc,
    /disabled=\{busy \|\| turnstileMisconfigured \|\| turnstileScriptError \|\| \(turnstileEnabled && !turnstileToken\)\}/,
    'app/login/login-form.tsx deve manter o botão de envio bloqueado (fail-closed) quando turnstileScriptError for true',
  );

  // 2. Dentro do bloco .turnstile-block, turnstileScriptError renderiza <Notice error> com botão inline Recarregar página
  const turnstileBlockMatch = loginFormSrc.match(
    /<div className="turnstile-block"[^>]*>([\s\S]*?)<\/div>\s*\)\s*:\s*null\}/,
  );
  assert.ok(
    turnstileBlockMatch,
    'app/login/login-form.tsx deve conter o bloco .turnstile-block condicional a turnstileEnabled',
  );
  const turnstileBlock = turnstileBlockMatch[1];
  assert.match(
    turnstileBlock,
    /turnstileScriptError\s*\?\s*\(\s*<Notice error>[\s\S]*?<button\b[^>]*type="button"[^>]*onClick=\{\(\)\s*=>\s*window\.location\.reload\(\)\}[^>]*>\s*Recarregar página\s*<\/button>[\s\S]*?<\/Notice>\s*\)/,
    'bloco .turnstile-block deve renderizar <Notice error> com botão type="button" "Recarregar página" chamando window.location.reload() quando turnstileScriptError for true',
  );
  assert.match(
    turnstileBlock,
    /<div\s+ref=\{turnstileContainerRef\}[\s\S]*?className="turnstile-widget"[\s\S]*?role="group"[\s\S]*?aria-label="Verificação de segurança Turnstile"/,
    'bloco .turnstile-block deve preservar o contêiner .turnstile-widget acessível quando não houver erro de script ou configuração',
  );

  // 3. Editar o campo email deve resetar totpRequired e totpCode para evitar estado 2FA obsoleto de outra conta
  const emailInputMatch = loginFormSrc.match(/<input\b[^>]*name="email"[\s\S]*?\/>/);
  assert.ok(
    emailInputMatch,
    'app/login/login-form.tsx deve declarar <input name="email" ... />',
  );
  const emailInputTag = emailInputMatch[0];
  assert.match(
    emailInputTag,
    /onChange=\{[\s\S]*?resolveTotpStateOnEmailChange\([\s\S]*?setTotpRequired\(nextTotp\.totpRequired\)[\s\S]*?setTotpCode\(nextTotp\.totpCode\)/,
    'input de e-mail em app/login/login-form.tsx deve resetar totpRequired e totpCode via resolveTotpStateOnEmailChange em onChange',
  );
});

test('arkhe-intra recovery boundaries use shared @arkhe/ui views with home and workflow shortcuts', () => {
  assert.ok(
    Array.isArray(INTRA_RECOVERY_SHORTCUTS) && INTRA_RECOVERY_SHORTCUTS.length >= 3,
    'INTRA_RECOVERY_SHORTCUTS deve exportar ao menos 3 atalhos tipados de recuperação',
  );
  const shortcutHrefs = INTRA_RECOVERY_SHORTCUTS.map((item) => item.href);
  for (const expectedHref of ['/', '/documentos', '/verificar']) {
    assert.ok(
      shortcutHrefs.includes(expectedHref),
      `INTRA_RECOVERY_SHORTCUTS deve incluir atalho para ${expectedHref}`,
    );
  }
  for (const shortcut of INTRA_RECOVERY_SHORTCUTS) {
    assert.equal(typeof shortcut.href, 'string');
    assert.ok(shortcut.href.startsWith('/'), `atalho inválido: ${shortcut.href}`);
    assert.ok(typeof shortcut.title === 'string' && shortcut.title.trim().length > 0);
    assert.ok(typeof shortcut.description === 'string' && shortcut.description.trim().length > 0);
  }

  const errorSrc = readFileSync(join(root, 'app/error.tsx'), 'utf8');
  const notFoundSrc = readFileSync(join(root, 'app/not-found.tsx'), 'utf8');
  const loadingSrc = readFileSync(join(root, 'app/loading.tsx'), 'utf8');

  // error.tsx: cliente com ArkheErrorView, retry, home, atalhos e sem diagnóstico enganoso ou inline style
  assert.match(errorSrc, /^'use client';/);
  assert.ok(errorSrc.includes("from '@arkhe/ui'"), 'app/error.tsx deve importar ArkheErrorView de @arkhe/ui');
  assert.ok(errorSrc.includes('<ArkheErrorView'), 'app/error.tsx deve renderizar <ArkheErrorView>');
  assert.ok(errorSrc.includes('onRetry={reset}'), 'app/error.tsx deve conectar onRetry={reset}');
  assert.ok(errorSrc.includes('homeHref="/"'), 'app/error.tsx deve expor retorno à raiz (homeHref="/")');
  assert.ok(errorSrc.includes('shortcuts={INTRA_RECOVERY_SHORTCUTS}'), 'app/error.tsx deve passar shortcuts={INTRA_RECOVERY_SHORTCUTS}');
  assert.equal(
    errorSrc.includes('CONEXÃO INTERROMPIDA'),
    false,
    'app/error.tsx não deve usar o falso diagnóstico "CONEXÃO INTERROMPIDA"',
  );
  assert.doesNotMatch(errorSrc, /style=\{\{/, 'app/error.tsx não deve usar inline styles');
  assert.doesNotMatch(errorSrc, /error\.(message|stack|digest)/, 'app/error.tsx não deve vazar detalhes internos de erro');
  assert.equal(errorSrc.includes('className="panel status-page"'), false, 'app/error.tsx deve substituir o fallback artesanal .status-page');

  // not-found.tsx: ArkheNotFoundView com homeHref="/" e atalhos tipados
  assert.ok(notFoundSrc.includes("from '@arkhe/ui'"), 'app/not-found.tsx deve importar ArkheNotFoundView de @arkhe/ui');
  assert.ok(notFoundSrc.includes('<ArkheNotFoundView'), 'app/not-found.tsx deve renderizar <ArkheNotFoundView>');
  assert.ok(notFoundSrc.includes('homeHref="/"'), 'app/not-found.tsx deve expor retorno à raiz (homeHref="/")');
  assert.ok(notFoundSrc.includes('shortcuts={INTRA_RECOVERY_SHORTCUTS}'), 'app/not-found.tsx deve passar shortcuts={INTRA_RECOVERY_SHORTCUTS}');
  assert.doesNotMatch(notFoundSrc, /style=\{\{/, 'app/not-found.tsx não deve usar inline styles');
  assert.equal(notFoundSrc.includes('className="panel status-page"'), false, 'app/not-found.tsx deve substituir o fallback artesanal .status-page');

  // loading.tsx: ArkheLoadingSkeleton em pt-BR sem inline style
  assert.ok(loadingSrc.includes("from '@arkhe/ui'"), 'app/loading.tsx deve importar ArkheLoadingSkeleton de @arkhe/ui');
  assert.ok(loadingSrc.includes('<ArkheLoadingSkeleton'), 'app/loading.tsx deve renderizar <ArkheLoadingSkeleton>');
  assert.ok(loadingSrc.includes('eyebrow='), 'app/loading.tsx deve definir eyebrow em ArkheLoadingSkeleton');
  assert.ok(loadingSrc.includes('title='), 'app/loading.tsx deve definir title em ArkheLoadingSkeleton');
  assert.ok(loadingSrc.includes('description='), 'app/loading.tsx deve definir description em ArkheLoadingSkeleton');
  assert.doesNotMatch(loadingSrc, /style=\{\{/, 'app/loading.tsx não deve usar inline styles');
  assert.equal(loadingSrc.includes('className="panel status-page"'), false, 'app/loading.tsx deve substituir o fallback artesanal .status-page');
});

test('Shell: logout fail-closed com logoutBusy e status-banner sem estado preso com retry', () => {
  // 1. Contrato executável do helper puro resolveShellStatusBannerState (3 estados mutuamente exclusivos)
  assert.deepEqual(
    resolveShellStatusBannerState({
      data: { auditIntegrity: true, counts: { events: 42 }, rekorConfigured: true },
      isError: false,
    }),
    {
      kind: 'ready',
      verdict: 'PASS',
      summaryText: '42 eventos registrados',
      liveMessage: 'Integridade da trilha local: Aprovado · 42 eventos registrados',
      rekorStatus: {
        kind: 'configured',
        label: 'Rekor configurado',
      },
    },
    'dashboard.data com auditIntegrity=true deve resolver estado ready/PASS',
  );
  assert.deepEqual(
    resolveShellStatusBannerState({
      data: { auditIntegrity: false, counts: { events: 7 }, rekorConfigured: false },
      isError: false,
    }),
    {
      kind: 'ready',
      verdict: 'FAIL',
      summaryText: '7 eventos registrados',
      liveMessage: 'Integridade da trilha local: Reprovado · 7 eventos registrados',
      rekorStatus: {
        kind: 'not_configured',
        label: 'Rekor não configurado',
      },
    },
    'dashboard.data com auditIntegrity=false deve resolver estado ready/FAIL',
  );
  assert.deepEqual(
    resolveShellStatusBannerState({
      data: undefined,
      isError: true,
    }),
    {
      kind: 'error',
      verdict: 'INCONCLUSIVE',
      summaryText: 'Falha ao consultar trilha local',
      liveMessage: 'Integridade da trilha local: Falha ao consultar trilha local',
      rekorStatus: {
        kind: 'error',
        label: 'Rekor indisponível',
      },
    },
    'dashboard.isError=true sem data deve resolver estado error/INCONCLUSIVE sem ficar preso em Consultando…',
  );
  assert.deepEqual(
    resolveShellStatusBannerState({
      data: undefined,
      isError: false,
    }),
    {
      kind: 'loading',
      verdict: 'INCONCLUSIVE',
      summaryText: 'Consultando…',
      liveMessage: 'Integridade da trilha local: Consultando…',
      rekorStatus: {
        kind: 'loading',
        label: 'Rekor: consultando…',
      },
    },
    'sem data e sem erro deve resolver estado loading/INCONCLUSIVE',
  );

  const shellSrc = readFileSync(join(root, 'components/shell.tsx'), 'utf8');

  // 2. Logout fail-closed via hook compartilhado useLogoutAction de @arkhe/ui (sem estado duplicado)
  const uiIndex = readFromUiTarball('package/dist/index.js');
  assert.match(
    uiIndex,
    /\buseLogoutAction\b/,
    '@arkhe/ui deve exportar o contrato compartilhado useLogoutAction',
  );
  assert.match(
    shellSrc,
    /import\s*\{[^}]*\buseLogoutAction\b[^}]*\}\s*from\s*['"]@arkhe\/ui['"]/,
    'components/shell.tsx deve importar useLogoutAction de @arkhe/ui',
  );
  assert.doesNotMatch(
    shellSrc,
    /\[\s*logoutBusy\s*,\s*setLogoutBusy\s*\]\s*=\s*useState/,
    'components/shell.tsx não deve duplicar estado local logoutBusy fora de useLogoutAction',
  );
  assert.doesNotMatch(
    shellSrc,
    /\[\s*logoutError\s*,\s*setLogoutError\s*\]\s*=\s*useState/,
    'components/shell.tsx não deve duplicar estado local logoutError fora de useLogoutAction',
  );
  assert.match(
    shellSrc,
    /const\s*\{[^}]*\blogoutBusy\b[^}]*\blogoutError\b[^}]*\bhandleLogout\b[^}]*\}\s*=\s*useLogoutAction\(\s*\{[\s\S]*?onLogout:\s*async\s*\(\)\s*=>\s*\{[\s\S]*?await\s+api\(\s*'logout'\s*,\s*\{\}\s*\)[\s\S]*?queryClient\.clear\(\)[\s\S]*?setMenuOpen\(\s*false\s*\)[\s\S]*?router\.push\(\s*'\/login'\s*\)/,
    'components/shell.tsx deve delegar logout fail-closed para useLogoutAction de @arkhe/ui',
  );
  assert.match(
    shellSrc,
    /<button[\s\S]*?aria-label="Sair da conta"[\s\S]*?disabled=\{logoutBusy\}[\s\S]*?aria-busy=\{logoutBusy \|\| undefined\}[\s\S]*?onClick=\{\(\)\s*=>\s*void\s+handleLogout\(\)\}/,
    'botão Sair da conta em components/shell.tsx deve aplicar disabled={logoutBusy}, aria-busy={logoutBusy || undefined} e chamar handleLogout()',
  );

  // 3. Banner de status sem ternário binário preso em Consultando… e com retry no ramo de erro
  assert.equal(
    shellSrc.includes("dashboard.data ? `${dashboard.data.counts.events} eventos registrados` : 'Consultando…'"),
    false,
    'components/shell.tsx não deve manter o ternário binário dashboard.data ? ... : Consultando…',
  );
  assert.match(
    shellSrc,
    /resolveShellStatusBannerState\(\{\s*data:\s*dashboard\.data,\s*isError:\s*dashboard\.isError,?\s*\}\)/,
    'components/shell.tsx deve derivar o estado do banner a partir de dashboard.data e dashboard.isError via resolveShellStatusBannerState',
  );
  assert.match(
    shellSrc,
    /bannerState\.kind === 'error'[\s\S]*?<button[\s\S]*?type="button"[\s\S]*?disabled=\{dashboard\.isFetching\}[\s\S]*?onClick=\{\(\)\s*=>\s*void\s+dashboard\.refetch\(\)\}[\s\S]*?>[\s\S]*?Tentar novamente[\s\S]*?<\/button>/,
    'status-banner em components/shell.tsx deve oferecer botão inline type="button" "Tentar novamente" com disabled={dashboard.isFetching} chamando dashboard.refetch()',
  );
});

test('DocumentDetail: seção Registro da versão no kernel usa QueryPanelState para native.isError e native.refetch', () => {
  const docDetailSrc = readFileSync(join(root, 'components/document-detail.tsx'), 'utf8');

  assert.equal(
    /\{native\.data\?\.configured\s*&&\s*\(nativeRecord\s*\|\|\s*d\.state\s*===\s*'draft'\)\s*\?\s*\(/.test(
      docDetailSrc,
    ),
    false,
    'components/document-detail.tsx não deve condicionar a seção nativa apenas a native.data?.configured, ocultando falhas de native.isError',
  );

  const nativeSectionMatch = docDetailSrc.match(
    /\{native\.isError\s*\|\|\s*\(?native\.data\?\.configured[\s\S]*?<section className="panel">[\s\S]*?<h2>Registro da versão no kernel<\/h2>[\s\S]*?<\/section>\s*\)\s*:\s*null\}/,
  );
  assert.ok(
    nativeSectionMatch,
    'components/document-detail.tsx deve renderizar a seção "Registro da versão no kernel" quando native.isError || native.data?.configured',
  );

  const nativeSection = nativeSectionMatch[0];
  assert.match(
    nativeSection,
    /<QueryPanelState[\s\S]*?isPending=\{native\.isPending\}[\s\S]*?isError=\{native\.isError\}[\s\S]*?error=\{native\.error\}[\s\S]*?onRetry=\{\(\)\s*=>\s*void\s+native\.refetch\(\)\}[\s\S]*?retryDisabled=\{native\.isFetching\}[\s\S]*?>[\s\S]*?Registrar rascunho no kernel[\s\S]*?<\/QueryPanelState>/,
    'seção "Registro da versão no kernel" deve envolver o conteúdo nativo com QueryPanelState ligado a native.isPending, native.isError, native.error, native.refetch() e native.isFetching',
  );
});

test('governance access state distinguishes pending, session_error, forbidden, and owner', () => {
  // 1. Contrato puro e mutuamente exclusivo de resolveGovernanceAccessState
  assert.equal(
    resolveGovernanceAccessState({ isPending: true, error: null, data: undefined }),
    'loading',
    'user.isPending=true deve resolver estado loading',
  );
  assert.equal(
    resolveGovernanceAccessState({ isPending: false, error: new Error('503'), data: undefined }),
    'session_error',
    'erro em /api/me deve resolver estado session_error (nunca forbidden)',
  );
  assert.equal(
    resolveGovernanceAccessState({ isPending: false, isError: true, error: null, data: undefined }),
    'session_error',
    'isError=true sem objeto error deve resolver estado session_error',
  );
  assert.equal(
    resolveGovernanceAccessState({ isPending: false, error: new Error('503'), data: { role: 'owner' } }),
    'session_error',
    'falha em /api/me deve prevalecer fail-closed sobre dados em cache',
  );
  assert.equal(
    resolveGovernanceAccessState({ isPending: false, error: null, data: undefined }),
    'session_error',
    'ausência de sessão resolvida sem pendência deve falhar fechado em session_error',
  );
  assert.equal(
    resolveGovernanceAccessState({ isPending: false, error: null, data: { role: 'author' } }),
    'forbidden',
    'role=author resolvida deve resolver estado forbidden',
  );
  assert.equal(
    resolveGovernanceAccessState({ isPending: false, error: null, data: { role: 'reviewer' } }),
    'forbidden',
    'role=reviewer resolvida deve resolver estado forbidden',
  );
  assert.equal(
    resolveGovernanceAccessState({ isPending: false, error: null, data: { role: 'owner' } }),
    'ready',
    'role=owner resolvida deve resolver estado ready',
  );

  // 2. Contrato de integração nas 4 páginas de governança (/avaliacoes, /equipe, /faturamento, /auditoria)
  const governancePages = [
    {
      route: '/avaliacoes',
      file: 'app/avaliacoes/page.tsx',
      forbiddenText: 'Esta avaliação exige uma credencial de governança.',
    },
    {
      route: '/equipe',
      file: 'app/equipe/page.tsx',
      forbiddenText: 'Esta área é restrita à governança.',
    },
    {
      route: '/faturamento',
      file: 'app/faturamento/page.tsx',
      forbiddenText: 'Acesso restrito à governança',
    },
    {
      route: '/auditoria',
      file: 'app/auditoria/page.tsx',
      forbiddenText: 'A trilha de auditoria global é restrita à governança.',
    },
  ];

  for (const { route, file, forbiddenText } of governancePages) {
    const src = readFileSync(join(root, file), 'utf8');
    assert.ok(
      src.includes('resolveGovernanceAccessState'),
      `${route} (${file}) deve importar e usar resolveGovernanceAccessState`,
    );
    assert.match(
      src,
      /resolveGovernanceAccessState\(\s*user\s*\)/,
      `${route} (${file}) deve derivar o estado de acesso via resolveGovernanceAccessState(user)`,
    );
    assert.equal(
      /\bif\s*\(\s*user\.isPending\s*\)/.test(src),
      false,
      `${route} (${file}) não deve manter checagem inline duplicada if (user.isPending)`,
    );
    assert.equal(
      /\bif\s*\(\s*!isOwner\s*\)/.test(src),
      false,
      `${route} (${file}) não deve manter checagem inline duplicada if (!isOwner)`,
    );
    assert.equal(
      /\{\s*!owner\s*\?/.test(src),
      false,
      `${route} (${file}) não deve manter ternário inline {!owner ? ...}`,
    );
    assert.match(
      src,
      /accessState\s*===\s*'loading'[\s\S]*?<LoadingCards\s*\/>/,
      `${route} (${file}) deve renderizar <LoadingCards /> quando accessState === 'loading'`,
    );
    assert.match(
      src,
      /accessState\s*===\s*'session_error'[\s\S]*?<QueryPanelState[\s\S]*?isPending=\{false\}[\s\S]*?isError(?:\s|=\s*\{true\})[\s\S]*?error=\{user\.error\}[\s\S]*?onRetry=\{\(\)\s*=>\s*void\s+user\.refetch\(\)\}[\s\S]*?retryDisabled=\{user\.isFetching\}[\s\S]*?\/>/,
      `${route} (${file}) deve renderizar <QueryPanelState /> com retry para user.refetch() quando accessState === 'session_error'`,
    );
    assert.match(
      src,
      /accessState\s*===\s*'forbidden'/,
      `${route} (${file}) deve tratar explicitamente accessState === 'forbidden'`,
    );
    assert.ok(
      src.includes(forbiddenText),
      `${route} (${file}) deve preservar o aviso de acesso restrito à governança no estado forbidden`,
    );
  }
});

test('credenciais page gates owner governance section via resolveGovernanceAccessState with loading and session_error retry', () => {
  const src = readFileSync(join(root, 'app/credenciais/page.tsx'), 'utf8');

  // 1. Reutiliza resolveGovernanceAccessState(user) e elimina colapso silencioso de user.isPending/user.error em owner = false
  assert.match(
    src,
    /import\s*\{[^}]*\bresolveGovernanceAccessState\b[^}]*\}\s*from\s*['"]@\/lib\/client['"]/,
    'app/credenciais/page.tsx deve importar resolveGovernanceAccessState de @/lib/client',
  );
  assert.equal(
    /const\s+owner\s*=\s*user\.data\?\.role\s*===\s*'owner'/.test(src),
    false,
    'app/credenciais/page.tsx não deve manter o colapso legado const owner = user.data?.role === "owner"',
  );
  assert.match(
    src,
    /const\s+accessState\s*=\s*resolveGovernanceAccessState\(\s*user\s*\);/,
    'app/credenciais/page.tsx deve derivar accessState via resolveGovernanceAccessState(user)',
  );
  assert.match(
    src,
    /const\s+owner\s*=\s*accessState\s*===\s*'ready';/,
    'app/credenciais/page.tsx deve derivar owner a partir de accessState === "ready"',
  );
  assert.match(
    src,
    /const\s+overview\s*=\s*useQuery\(\{[\s\S]*?queryKey:\s*\['credentials'\][\s\S]*?enabled:\s*accessState\s*===\s*'ready'/,
    'app/credenciais/page.tsx deve habilitar overview apenas quando accessState === "ready"',
  );

  // 2. Preserva carregamento independente de current e AccountSecurityPanel e omite Exportar confiança v2 fora de ready
  assert.match(
    src,
    /\{owner\s*\?\s*\(\s*<a[^>]*href="\/api\/credentials\/trust"[^>]*>[\s\S]*?Exportar confiança v2[\s\S]*?<\/a>\s*\)\s*:\s*null\}/,
    'botão Exportar confiança v2 deve permanecer restrito ao estado ready (owner)',
  );
  assert.match(
    src,
    /<QueryPanelState[\s\S]*?isPending=\{current\.isPending\}[\s\S]*?<AccountSecurityPanel\s*\/>/,
    'app/credenciais/page.tsx deve preservar o carregamento independente de current e <AccountSecurityPanel />',
  );

  // 3. Elimina ternário ambíguo {owner ? (...) : (<section className="panel credential-help">...)} na seção de governança
  assert.equal(
    /\{owner\s*\?\s*\(\s*<>/.test(src),
    false,
    'app/credenciais/page.tsx não deve manter o ternário ambíguo {owner ? (<>...) : (...)} na seção de governança',
  );

  // 4. Despacho explícito de 4 estados: loading, session_error, forbidden e ready
  const loadingBranchMatch = src.match(
    /accessState\s*===\s*'loading'\s*\?\s*\(([\s\S]*?)\)\s*:\s*accessState\s*===\s*'session_error'/,
  );
  assert.ok(
    loadingBranchMatch,
    'app/credenciais/page.tsx deve tratar explicitamente accessState === "loading" antes de session_error',
  );
  assert.match(
    loadingBranchMatch[1],
    /<LoadingCards\s*\/>/,
    'estado loading em /credenciais deve renderizar <LoadingCards />',
  );

  const sessionErrorBranchMatch = src.match(
    /accessState\s*===\s*'session_error'\s*\?\s*\(([\s\S]*?)\)\s*:\s*accessState\s*===\s*'forbidden'/,
  );
  assert.ok(
    sessionErrorBranchMatch,
    'app/credenciais/page.tsx deve tratar explicitamente accessState === "session_error" antes de forbidden',
  );
  assert.match(
    sessionErrorBranchMatch[1],
    /<QueryPanelState[\s\S]*?isPending=\{false\}[\s\S]*?isError(?:\s|=\s*\{true\})[\s\S]*?error=\{user\.error\}[\s\S]*?errorMessage="Não foi possível verificar suas permissões de governança\."[\s\S]*?onRetry=\{\(\)\s*=>\s*void\s+user\.refetch\(\)\}[\s\S]*?retryDisabled=\{user\.isFetching\}[\s\S]*?\/>/,
    'estado session_error em /credenciais deve renderizar <QueryPanelState /> com erro de governança e retry via user.refetch()',
  );
  assert.equal(
    sessionErrorBranchMatch[1].includes('credential-help'),
    false,
    'estado session_error não deve renderizar o cartão .credential-help de não-governança',
  );

  const forbiddenBranchMatch = src.match(
    /accessState\s*===\s*'forbidden'\s*\?\s*\(([\s\S]*?)\)\s*:\s*(?:accessState\s*===\s*'ready'\s*\?\s*)?\(/,
  );
  assert.ok(
    forbiddenBranchMatch,
    'app/credenciais/page.tsx deve tratar explicitamente accessState === "forbidden" para o cartão .credential-help',
  );
  assert.match(
    forbiddenBranchMatch[1],
    /<section\s+className="panel credential-help">[\s\S]*?Seu papel acompanha sua identidade\./,
    'estado forbidden em /credenciais deve renderizar exclusivamente o cartão .credential-help ("Seu papel acompanha sua identidade.")',
  );
  assert.equal(
    forbiddenBranchMatch[1].includes('<AccountManagement'),
    false,
    'estado forbidden não deve montar AccountManagement',
  );

  // 5. Estado ready monta AccountManagement, convites e solicitações de ativação
  assert.match(
    src,
    /accessState\s*===\s*'forbidden'[\s\S]*?<AccountManagement[\s\S]*?Convites emitidos[\s\S]*?Solicitações de ativação/,
    'estado ready em /credenciais deve montar AccountManagement, convites emitidos e solicitações de ativação',
  );
});

test('DocumentDetail exibe aviso de erro com retry inline quando query native-draft falha', () => {
  const docDetailSrc = readFileSync(join(root, 'components/document-detail.tsx'), 'utf8');

  // 1. A query native-draft continua condicionada ao carregamento de doc.data com retry: false
  assert.match(
    docDetailSrc,
    /const\s+native\s*=\s*useQuery\(\{[\s\S]*?queryKey:\s*\['native-draft',\s*id\][\s\S]*?enabled:\s*Boolean\(doc\.data\)[\s\S]*?retry:\s*false/,
    'DocumentDetail deve manter query native-draft condicionada a Boolean(doc.data) com retry: false',
  );

  // 2. O ramo de erro usa QueryPanelState com mensagem em pt-BR e retry inline, preservando fallback null quando { configured: false }
  assert.match(
    docDetailSrc,
    /\{native\.isError\s*\|\|\s*\(native\.data\?\.configured\s*&&\s*\(nativeRecord\s*\|\|\s*d\.state\s*===\s*'draft'\)\)\s*\?\s*\(\s*<section\s+className="panel">[\s\S]*?<h2>Registro da versão no kernel<\/h2>[\s\S]*?<QueryPanelState[\s\S]*?isError=\{native\.isError\}[\s\S]*?error=\{native\.error\}[\s\S]*?errorMessage="Não foi possível consultar o registro nativo desta versão no kernel\."[\s\S]*?onRetry=\{\(\)\s*=>\s*void\s+native\.refetch\(\)\}[\s\S]*?retryDisabled=\{native\.isFetching\}[\s\S]*?<\/QueryPanelState>[\s\S]*?<\/section>\s*\)\s*:\s*null\}/,
    'DocumentDetail deve exibir estado de erro com retry inline via QueryPanelState quando native.isError for verdadeiro e preservar fallback null quando native.data?.configured for falso',
  );
});

test('resolveHomeViewState fail-closed under dashboard error', () => {
  // 1. Contrato fechado: loading nunca exibe estados vazios nem classifica Rekor como Pendente
  assert.deepEqual(
    resolveHomeViewState({
      isPending: true,
      isError: false,
      error: null,
      data: undefined,
    }),
    {
      kind: 'loading',
      rekorLabel: '–',
      showEmptyDocs: false,
      showEmptyTasks: false,
    },
    'estado loading deve retornar rekorLabel "–" e bloquear showEmptyDocs/showEmptyTasks',
  );

  // 2. Contrato fechado: erro (via isError ou error, mesmo com data obsoleto) é estritamente fail-closed
  for (const errorInput of [
    { isPending: false, isError: true, error: new Error('HTTP 503'), data: undefined },
    { isPending: false, isError: false, error: new Error('Falha de rede'), data: undefined },
    {
      isPending: false,
      isError: true,
      error: new Error('Falha ao revalidar'),
      data: { documents: [], tasks: [], rekorConfigured: true },
    },
    { isPending: true, isError: true, error: new Error('Erro prioritário'), data: undefined },
  ]) {
    assert.deepEqual(
      resolveHomeViewState(errorInput),
      {
        kind: 'error',
        rekorLabel: 'Indisponível',
        showEmptyDocs: false,
        showEmptyTasks: false,
      },
      'erro na consulta do dashboard deve retornar kind=error, rekorLabel="Indisponível" e showEmptyDocs=showEmptyTasks=false',
    );
  }

  // 3. Ausência de data fora de loading também falha fechado (nunca forja estado vazio ou Pendente)
  for (const missingDataInput of [
    undefined,
    {},
    { isPending: false, isError: false, error: null, data: undefined },
    { isPending: false, isError: false, error: null, data: null },
  ]) {
    assert.deepEqual(
      resolveHomeViewState(missingDataInput),
      {
        kind: 'error',
        rekorLabel: 'Indisponível',
        showEmptyDocs: false,
        showEmptyTasks: false,
      },
      'ausência de data sem isPending deve resolver fail-closed como error/Indisponível',
    );
  }

  // 4. Ready com coleções vazias e rekorConfigured=false
  assert.deepEqual(
    resolveHomeViewState({
      isPending: false,
      isError: false,
      error: null,
      data: { documents: [], tasks: [], rekorConfigured: false },
    }),
    {
      kind: 'ready',
      rekorLabel: 'Pendente',
      showEmptyDocs: true,
      showEmptyTasks: true,
    },
    'ready com arrays vazios e rekorConfigured=false deve habilitar estados vazios e rotular Rekor como Pendente',
  );

  // 5. Ready com coleções populadas e rekorConfigured=true
  assert.deepEqual(
    resolveHomeViewState({
      isPending: false,
      isError: false,
      error: null,
      data: {
        documents: [{ id: 'doc-1' }],
        tasks: [{ id: 'task-1' }],
        rekorConfigured: true,
      },
    }),
    {
      kind: 'ready',
      rekorLabel: 'Configurada',
      showEmptyDocs: false,
      showEmptyTasks: false,
    },
    'ready com documentos/tarefas preenchidos e rekorConfigured=true deve desabilitar estados vazios e rotular Rekor como Configurada',
  );

  // 6. Consumidor apps/arkhe-intra/app/page.tsx: importa e consome viewState sem ramos abertos legados
  const homeSrc = readFileSync(join(root, 'app/page.tsx'), 'utf8');
  assert.match(
    homeSrc,
    /import\s*\{[^}]*\bresolveHomeViewState\b[^}]*\}\s*from\s*['"]@\/lib\/home-view-state\.mjs['"]/,
    'app/page.tsx deve importar resolveHomeViewState de @/lib/home-view-state.mjs',
  );
  assert.match(
    homeSrc,
    /const\s+viewState\s*=\s*resolveHomeViewState\(\s*\{[\s\S]*?isPending:\s*dashboard\.isPending[\s\S]*?isError:\s*dashboard\.isError[\s\S]*?error:\s*dashboard\.error[\s\S]*?data:\s*dashboard\.data[\s\S]*?\}\s*\)/,
    'app/page.tsx deve derivar viewState via resolveHomeViewState({ isPending, isError, error, data })',
  );
  assert.ok(
    homeSrc.includes('viewState.showEmptyDocs'),
    'app/page.tsx deve condicionar o estado vazio de documentos a viewState.showEmptyDocs',
  );
  assert.ok(
    homeSrc.includes('viewState.showEmptyTasks'),
    'app/page.tsx deve condicionar o estado vazio de tarefas a viewState.showEmptyTasks',
  );
  assert.ok(
    homeSrc.includes('viewState.rekorLabel'),
    'app/page.tsx deve renderizar o rótulo fiduciário da âncora Rekor via viewState.rekorLabel',
  );
  assert.equal(
    homeSrc.includes("data?.rekorConfigured ? 'Configurada' : 'Pendente'"),
    false,
    'app/page.tsx não deve manter o ramo aberto data?.rekorConfigured ? Configurada : Pendente',
  );
  assert.doesNotMatch(
    homeSrc,
    /dashboard\.isPending\s*\?\s*\(\s*<LoadingCards\s*\/>/,
    'app/page.tsx não deve manter o ramo aberto dashboard.isPending para a seção de documentos',
  );
  assert.doesNotMatch(
    homeSrc,
    /dashboard\.isPending\s*\?\s*\(\s*<p\s+className="thinking"/,
    'app/page.tsx não deve manter o ramo aberto dashboard.isPending para a seção de tarefas',
  );

  // 7. Contrato HOME_METRIC_ROUTES congelado (O(1)) e consumo fail-closed em .metrics via buildHomeMetricCards
  assert.equal(
    Object.isFrozen(HOME_METRIC_ROUTES),
    true,
    'HOME_METRIC_ROUTES deve ser congelado via Object.freeze',
  );
  assert.deepEqual(
    HOME_METRIC_ROUTES,
    {
      documents: '/documentos',
      published: '/documentos?state=published',
      pending: '#minhas-tarefas',
    },
    'HOME_METRIC_ROUTES deve mapear os 3 destinos canônicos da Home',
  );
  assert.deepEqual(
    buildHomeMetricCards({
      viewKind: 'ready',
      documentsCount: 1,
      publishedCount: 1,
      tasksCount: 1,
    }).map((card) => card.href),
    [HOME_METRIC_ROUTES.documents, HOME_METRIC_ROUTES.published, HOME_METRIC_ROUTES.pending],
    'buildHomeMetricCards deve derivar os 3 hrefs diretamente de HOME_METRIC_ROUTES',
  );
  assert.match(
    homeSrc,
    /<div\s+className="metrics">[\s\S]*?metricCards\.map\([\s\S]*?card\.interactive\s*\?\s*\(\s*<Link[\s\S]*?href=\{card\.href\}[\s\S]*?\)\s*:\s*\(\s*<div/,
    'bloco .metrics em app/page.tsx deve renderizar <Link> apenas quando card.interactive (ready) e <div> estático fora de ready',
  );
  assert.match(
    homeSrc,
    /<section\s+className="panel"\s+id="minhas-tarefas">/,
    'app/page.tsx deve declarar id="minhas-tarefas" na seção Minhas tarefas para o destino HOME_METRIC_ROUTES.pending',
  );
});

test('buildHomeMetricCards fail-closed contract across loading, error and ready states', () => {
  // 1. Estados não-prontos (loading, error, ausente/inválido) falham fechados com interactive=false e value="–"
  for (const input of [
    { viewKind: 'loading', documentsCount: 12, publishedCount: 5, tasksCount: 3 },
    { viewKind: 'error', documentsCount: 12, publishedCount: 5, tasksCount: 3 },
    { viewKind: undefined, documentsCount: 0, publishedCount: 0, tasksCount: 0 },
    undefined,
  ]) {
    const cards = buildHomeMetricCards(input);
    assert.equal(cards.length, 3, 'buildHomeMetricCards deve retornar exatamente 3 descriptors');
    assert.deepEqual(
      cards.map((card) => ({
        id: card.id,
        label: card.label,
        value: card.value,
        href: card.href,
        interactive: card.interactive,
      })),
      [
        { id: 'documents', label: 'DOCUMENTOS', value: '–', href: '/documentos', interactive: false },
        {
          id: 'published',
          label: 'PUBLICADOS',
          value: '–',
          href: '/documentos?state=published',
          interactive: false,
        },
        { id: 'tasks', label: 'PARA VOCÊ', value: '–', href: '#minhas-tarefas', interactive: false },
      ],
      'estados fora de ready devem retornar interactive=false e value="–" sem zeros forjados',
    );
    for (const card of cards) {
      assert.equal(typeof card.ariaLabel, 'string');
      assert.ok(card.ariaLabel.length > 0, 'ariaLabel deve ser não-vazio');
    }
  }

  // 2. Estado ready retorna 3 cards interativos com valores formatados (incluindo 0 explícito)
  assert.deepEqual(
    buildHomeMetricCards({
      viewKind: 'ready',
      documentsCount: 14,
      publishedCount: 6,
      tasksCount: 0,
    }),
    [
      {
        id: 'documents',
        label: 'DOCUMENTOS',
        value: '14',
        href: '/documentos',
        ariaLabel: 'Documentos: 14. Abrir biblioteca de documentos',
        interactive: true,
      },
      {
        id: 'published',
        label: 'PUBLICADOS',
        value: '6',
        href: '/documentos?state=published',
        ariaLabel: 'Publicados: 6. Abrir documentos publicados',
        interactive: true,
      },
      {
        id: 'tasks',
        label: 'PARA VOCÊ',
        value: '0',
        href: '#minhas-tarefas',
        ariaLabel: 'Para você: 0 ações pendentes. Ir para Minhas tarefas',
        interactive: true,
      },
    ],
    'estado ready deve retornar descriptors interativos com hrefs canônicos e contagens válidas',
  );

  // 3. Contadores inválidos em ready não forjam zeros nem NaN
  const degradedReady = buildHomeMetricCards({
    viewKind: 'ready',
    documentsCount: Number.NaN,
    publishedCount: -2,
    tasksCount: null,
  });
  assert.deepEqual(
    degradedReady.map((card) => ({ id: card.id, value: card.value, interactive: card.interactive })),
    [
      { id: 'documents', value: '–', interactive: true },
      { id: 'published', value: '–', interactive: true },
      { id: 'tasks', value: '–', interactive: true },
    ],
    'contadores inválidos em ready devem falhar fechados para "–"',
  );

  // 4. Consumidor apps/arkhe-intra/app/page.tsx: importa e consome buildHomeMetricCards com <Link> condicional
  const homeSrc = readFileSync(join(root, 'app/page.tsx'), 'utf8');
  assert.match(
    homeSrc,
    /import\s*\{[^}]*\bbuildHomeMetricCards\b[^}]*\}\s*from\s*['"]@\/lib\/home-view-state\.mjs['"]/,
    'app/page.tsx deve importar buildHomeMetricCards de @/lib/home-view-state.mjs',
  );
  assert.match(
    homeSrc,
    /const\s+metricCards\s*=\s*buildHomeMetricCards\(\s*\{[\s\S]*?viewKind:\s*viewState\.kind[\s\S]*?documentsCount:[\s\S]*?publishedCount[\s\S]*?tasksCount:[\s\S]*?\}\s*\)/,
    'app/page.tsx deve derivar metricCards via buildHomeMetricCards({ viewKind: viewState.kind, ... })',
  );
  assert.match(
    homeSrc,
    /card\.interactive\s*\?\s*\(\s*<Link[\s\S]*?href=\{card\.href\}[\s\S]*?className="metric-card metric-card--interactive"[\s\S]*?aria-label=\{card\.ariaLabel\}/,
    'app/page.tsx deve renderizar <Link> acionável com href e aria-label quando card.interactive for verdadeiro',
  );
  assert.match(
    homeSrc,
    /<div\s+key=\{card\.id\}\s+className="metric-card metric-card--static">/,
    'app/page.tsx deve renderizar <div> estático não-interativo (sem aria-label proibido em generic) quando card.interactive for falso',
  );
  assert.doesNotMatch(
    homeSrc,
    /<span>DOCUMENTOS<\/span>/,
    'app/page.tsx não deve manter os <div> estáticos inline legados em .metrics',
  );
  assert.match(
    homeSrc,
    /<section\s+className="panel"\s+id="minhas-tarefas">/,
    'app/page.tsx deve expor id="minhas-tarefas" para o destino #minhas-tarefas do card PARA VOCÊ',
  );

  // 5. Estilos acessíveis em apps/arkhe-intra/app/base.css (:hover, :focus-visible e alvo >= 24px)
  const intraBaseCss = readFileSync(join(root, 'app/base.css'), 'utf8');
  assert.match(
    intraBaseCss,
    /\.metrics\s*>\s*a\.metric-card:hover\s*\{[^}]*border-color:\s*var\(--arkhe-primary\)/,
    'app/base.css deve estilizar .metrics > a.metric-card:hover com token contratado de contraste',
  );
  assert.match(
    intraBaseCss,
    /\.metrics\s*>\s*a\.metric-card:focus-visible\s*\{[^}]*outline:\s*3px\s+solid\s+var\(--arkhe-focus-ring\)/,
    'app/base.css deve declarar outline: 3px solid var(--arkhe-focus-ring) em .metrics > a.metric-card:focus-visible',
  );
  assert.match(
    intraBaseCss,
    /\.metrics\s*>\s*\.metric-card\s*\{[^}]*min-height:\s*(?:2[4-9]|[3-9]\d)px/,
    'app/base.css deve garantir alvo mínimo >= 24px em .metrics > .metric-card',
  );
});

test('home dashboard error suppresses false empty states and pending Rekor status', () => {
  // 1. Contrato puro resolveHomeDashboardState: máquina fechada loading | error | ready
  assert.equal(
    resolveHomeDashboardState({
      isPending: true,
      isError: false,
      error: null,
      data: undefined,
    }),
    'loading',
    'isPending=true sem data e sem erro deve resolver loading',
  );
  assert.equal(
    resolveHomeDashboardState({
      isPending: false,
      isError: true,
      error: new Error('Falha 503'),
      data: undefined,
    }),
    'error',
    'isError=true deve resolver error',
  );
  assert.equal(
    resolveHomeDashboardState({
      isPending: false,
      isError: false,
      error: new Error('Erro de rede'),
      data: undefined,
    }),
    'error',
    'Boolean(error) verdadeiro deve resolver error mesmo se isError for falso',
  );
  assert.equal(
    resolveHomeDashboardState({
      isPending: false,
      isError: true,
      error: new Error('Falha ao atualizar'),
      data: { documents: [], tasks: [], rekorConfigured: false },
    }),
    'error',
    'erro em refetch com data anterior deve permanecer fail-closed em error',
  );
  assert.equal(
    resolveHomeDashboardState({
      isPending: false,
      isError: false,
      error: null,
      data: undefined,
    }),
    'loading',
    'ausência de data sem erro não deve resolver ready',
  );
  assert.equal(
    resolveHomeDashboardState({
      isPending: false,
      isError: false,
      error: null,
      data: { documents: [], tasks: [], rekorConfigured: false },
    }),
    'ready',
    'data validado sem erro deve resolver ready',
  );

  // 2. Consumidor apps/arkhe-intra/app/page.tsx: guarda explícita nos 3 painéis com QueryPanelState inline em erro
  const homeSrc = readFileSync(join(root, 'app/page.tsx'), 'utf8');

  // Sem o ternário aberto que exibe "Pendente" em loading/error
  assert.equal(
    homeSrc.includes("data?.rekorConfigured ? 'Configurada' : 'Pendente'"),
    false,
    'app/page.tsx não deve usar o ternário aberto data?.rekorConfigured ? Configurada : Pendente fora de viewState.kind === ready',
  );

  // Painel Documentos & diretrizes: loading -> LoadingCards, error -> QueryPanelState, ready -> documentos ou COMECE POR UMA MINUTA
  assert.match(
    homeSrc,
    /Documentos &amp; diretrizes[\s\S]*?viewState\.kind === 'loading'\s*\?\s*[\s\S]*?<LoadingCards\s*\/>[\s\S]*?viewState\.kind === 'error'\s*\?\s*[\s\S]*?<QueryPanelState[\s\S]*?isPending=\{false\}[\s\S]*?isError[\s\S]*?error=\{dashboard\.error\}[\s\S]*?onRetry=\{\(\)\s*=>\s*void\s+dashboard\.refetch\(\)\}[\s\S]*?retryDisabled=\{dashboard\.isFetching\}[\s\S]*?\/>[\s\S]*?COMECE POR UMA MINUTA/,
    'Documentos & diretrizes deve renderizar QueryPanelState no ramo viewState.kind === error e suprimir COMECE POR UMA MINUTA',
  );

  // Painel Minhas tarefas: loading -> status, error -> QueryPanelState, ready -> tarefas ou Você está em dia
  assert.match(
    homeSrc,
    /Minhas tarefas[\s\S]*?viewState\.kind === 'loading'\s*\?\s*[\s\S]*?Consultando suas tarefas…[\s\S]*?viewState\.kind === 'error'\s*\?\s*[\s\S]*?<QueryPanelState[\s\S]*?isPending=\{false\}[\s\S]*?isError[\s\S]*?error=\{dashboard\.error\}[\s\S]*?onRetry=\{\(\)\s*=>\s*void\s+dashboard\.refetch\(\)\}[\s\S]*?retryDisabled=\{dashboard\.isFetching\}[\s\S]*?\/>[\s\S]*?Você está em dia/,
    'Minhas tarefas deve renderizar QueryPanelState no ramo viewState.kind === error e suprimir Você está em dia',
  );

  // Camada fiduciária: Âncora Rekor renderiza viewState.rekorLabel fechado
  assert.match(
    homeSrc,
    /<dt>Âncora Rekor<\/dt>\s*<dd>\{viewState\.rekorLabel\}<\/dd>/,
    'Camada fiduciária deve renderizar viewState.rekorLabel fechado em <dt>Âncora Rekor</dt>',
  );
});

test('Registro: CopyButton fail-closed para chave pública Ed25519 (Etapa 2) e protocolo (Etapa 3)', async () => {
  // 1. Contrato fechado de cópia (CopyButtonProps em components/copy-button.tsx e copyTextToClipboard em lib/client.ts)
  const copyButtonSrc = readFileSync(join(root, 'components/copy-button.tsx'), 'utf8');
  assert.match(
    copyButtonSrc,
    /export\s+interface\s+CopyButtonProps\s*\{[\s\S]*?copiedAnnouncement\?:\s*string;[\s\S]*?failedAnnouncement\?:\s*string;[\s\S]*?onCopyError\?:\s*\(error:\s*unknown\)\s*=>\s*void;/,
    'components/copy-button.tsx deve expor CopyButtonProps com copiedAnnouncement, failedAnnouncement e onCopyError',
  );

  const unavailableResult = await copyTextToClipboard('ed25519-pub', null);
  assert.deepEqual(
    unavailableResult,
    { ok: false, error: CLIPBOARD_UNAVAILABLE_ERROR },
    'copyTextToClipboard deve falhar de modo fail-closed quando navigator.clipboard estiver indisponível',
  );
  const writeFailedResult = await copyTextToClipboard('reg-proto-01', {
    writeText: async () => {
      throw new Error('NotAllowedError');
    },
  });
  assert.deepEqual(
    writeFailedResult,
    { ok: false, error: CLIPBOARD_WRITE_ERROR },
    'copyTextToClipboard deve falhar de modo fail-closed quando clipboard.writeText rejeitar',
  );

  let copiedValue = '';
  const okResult = await copyTextToClipboard('reg-proto-01', {
    writeText: async (text) => {
      copiedValue = text;
    },
  });
  assert.deepEqual(okResult, { ok: true }, 'copyTextToClipboard deve retornar { ok: true } quando clipboard.writeText concluir');
  assert.equal(copiedValue, 'reg-proto-01');

  // 2. Consumidor app/registro/page.tsx importa CopyButton de @/components/ui
  const registroSrc = readFileSync(join(root, 'app/registro/page.tsx'), 'utf8');
  assert.match(
    registroSrc,
    /import\s*\{[^}]*\bCopyButton\b[^}]*\}\s*from\s*['"]@\/components\/ui['"]/,
    'app/registro/page.tsx deve importar CopyButton de @/components/ui',
  );

  // 3. Etapa 2 (.key-ready): CopyButton fail-closed para signingKey.publicKey
  const keyReadyMatch = registroSrc.match(/<div className="key-ready">([\s\S]*?)<\/fieldset>/);
  assert.ok(keyReadyMatch, 'app/registro/page.tsx deve conter o bloco .key-ready da Etapa 2');
  const keyReadyBlock = keyReadyMatch[1];
  assert.match(
    keyReadyBlock,
    /<CopyButton[\s\S]*?value=\{signingKey\.publicKey\}[\s\S]*?label="Copiar chave pública"[\s\S]*?copiedLabel="Chave pública copiada"[\s\S]*?copiedAnnouncement="Chave pública copiada para a área de transferência\."[\s\S]*?failedAnnouncement="Não foi possível copiar a chave pública\. Confira a permissão do navegador\."[\s\S]*?disabled=\{busy \|\| signingKey\.busy\}[\s\S]*?onCopyError=\{[\s\S]*?setError\(\s*formatUiError\(/,
    'Etapa 2 (.key-ready) deve renderizar CopyButton fail-closed para signingKey.publicKey com label, copiedLabel, copiedAnnouncement, failedAnnouncement, disabled={busy || signingKey.busy} e onCopyError atualizando setError(formatUiError(...))',
  );

  // 4. Etapa 3 (.identity-receipt e .registration-success): CopyButton fail-closed para receipt.id + <Notice error>
  const successMatch = registroSrc.match(/<div className="registration-success">([\s\S]*?)<\/div>\s*:\s*<>/);
  assert.ok(successMatch, 'app/registro/page.tsx deve conter o bloco .registration-success da Etapa 3');
  const successBlock = successMatch[1];
  assert.match(
    successBlock,
    /<div className="identity-receipt">[\s\S]*?<dd className="mono">\{receipt\.id\}<\/dd>[\s\S]*?<CopyButton[\s\S]*?value=\{receipt\.id\}[\s\S]*?label="Copiar protocolo"[\s\S]*?copiedLabel="Protocolo copiado"[\s\S]*?copiedAnnouncement="Protocolo da solicitação copiado para a área de transferência\."[\s\S]*?failedAnnouncement="Não foi possível copiar o protocolo\. Confira a permissão do navegador\."[\s\S]*?onCopyError=\{[\s\S]*?setError\(\s*formatUiError\(/,
    'Etapa 3 (.identity-receipt) deve renderizar CopyButton fail-closed para receipt.id ao lado de <dd className="mono">{receipt.id}</dd> com label, copiedLabel, copiedAnnouncement, failedAnnouncement e onCopyError atualizando setError(formatUiError(...))',
  );
  assert.match(
    successBlock,
    /\{activeError\s*\?\s*<Notice error>\{activeError\}<\/Notice>\s*:\s*null\}/,
    'Etapa 3 (.registration-success) deve exibir <Notice error> fail-closed quando a cópia do protocolo falhar',
  );
});

test('shell bootstrap state distinguishes 401 unauthenticated from 5xx session_error with retry', () => {
  // 1. Contrato fechado de resolveSessionBootstrapState (O(1) tempo/espaço)
  assert.equal(
    resolveSessionBootstrapState({ isPending: true, isError: false, error: null, data: undefined }),
    'loading',
    'isPending sem data deve resolver loading',
  );
  assert.equal(
    resolveSessionBootstrapState({
      isPending: false,
      isError: true,
      error: new ApiError(401, 'Não autenticado'),
      data: undefined,
    }),
    'unauthenticated',
    'ApiError(401) deve resolver unauthenticated',
  );
  assert.equal(
    resolveSessionBootstrapState({
      isPending: false,
      isError: true,
      error: { status: 401 },
      data: undefined,
    }),
    'unauthenticated',
    'erro com status 401 deve resolver unauthenticated',
  );
  assert.equal(
    resolveSessionBootstrapState({
      isPending: false,
      isError: true,
      error: new ApiError(401, 'Expirada'),
      data: { id: 'cached-user', name: 'Ana', role: 'owner' },
    }),
    'unauthenticated',
    'ApiError(401) deve prevalecer sobre cache anterior',
  );
  for (const operationalError of [
    new ApiError(500, 'Erro interno do servidor'),
    new ApiError(502, 'Bad Gateway'),
    new ApiError(503, 'Serviço indisponível'),
    new ApiError(504, 'Gateway Timeout'),
    new ApiError(429, 'Muitas requisições'),
    new ApiError(403, 'Sem permissão'),
    new TypeError('Failed to fetch'),
    { status: '401', message: 'string status' },
    null,
  ]) {
    const label =
      operationalError && typeof operationalError === 'object' && 'message' in operationalError
        ? String(operationalError.message)
        : String(operationalError);
    assert.equal(
      resolveSessionBootstrapState({
        isPending: false,
        isError: true,
        error: operationalError,
        data: undefined,
      }),
      'session_error',
      `erro operacional/rede (${label}) deve resolver session_error`,
    );
  }
  assert.equal(
    resolveSessionBootstrapState({
      isPending: false,
      isError: true,
      error: new ApiError(503, 'Indisponível'),
      data: { id: 'cached-user', name: 'Ana', role: 'owner' },
    }),
    'session_error',
    'erro operacional deve prevalecer fail-closed sobre cache anterior',
  );
  assert.equal(
    resolveSessionBootstrapState({
      isPending: false,
      isError: false,
      error: null,
      data: { id: 'user-1', name: 'Ana', role: 'owner' },
    }),
    'ready',
    'data presente sem erro deve resolver ready',
  );
  assert.equal(
    resolveSessionBootstrapState({ isPending: false, isError: false, error: null, data: undefined }),
    'unauthenticated',
    'fallback sem data e sem erro deve resolver unauthenticated',
  );

  // 2. Contrato de consumidor em apps/arkhe-intra/components/shell.tsx
  const shellSrc = readFileSync(join(root, 'components/shell.tsx'), 'utf8');
  assert.match(
    shellSrc,
    /import\s*\{[^}]*\bresolveSessionBootstrapState\b[^}]*\}\s*from\s*['"]@\/lib\/client['"]/,
    'components/shell.tsx deve importar resolveSessionBootstrapState de @/lib/client',
  );
  assert.match(
    shellSrc,
    /import\s*\{[^}]*\bformatUiError\b[^}]*\}\s*from\s*['"]@\/lib\/client['"]/,
    'components/shell.tsx deve importar formatUiError de @/lib/client',
  );
  assert.equal(
    /if\s*\(\s*!user\.data\s*\)/.test(shellSrc),
    false,
    'components/shell.tsx não deve manter o ramo implícito if (!user.data) que colapsa user.isError',
  );
  assert.match(
    shellSrc,
    /const\s+sessionState\s*=\s*resolveSessionBootstrapState\(\s*user\s*\)/,
    'components/shell.tsx deve derivar sessionState via resolveSessionBootstrapState(user)',
  );

  const errorBranchMatch = shellSrc.match(
    /if\s*\(\s*sessionState\s*===\s*'session_error'\s*\)\s*(?:\{\s*)?return\s*\(([\s\S]*?)\);/,
  );
  assert.ok(
    errorBranchMatch,
    'components/shell.tsx deve tratar explicitamente sessionState === "session_error"',
  );
  const errorBranch = errorBranchMatch[1];
  assert.match(errorBranch, /role="alert"/, 'painel session_error deve declarar role="alert"');
  assert.match(
    errorBranch,
    /formatUiError\(\s*user\.error\s*,\s*'Não foi possível verificar sua sessão agora\.'\s*\)/,
    'painel session_error deve formatar user.error com formatUiError',
  );
  assert.match(
    errorBranch,
    /<button[^>]*type="button"[^>]*disabled=\{user\.isFetching\}[^>]*onClick=\{\(\)\s*=>\s*void\s+user\.refetch\(\)\}[^>]*>[\s\S]*?Tentar novamente[\s\S]*?<\/button>/,
    'painel session_error deve expor botão Tentar novamente desabilitado durante user.isFetching chamando user.refetch()',
  );

  // 3. Conformidade WCAG 2.2 SC 4.1.2 / 1.3.1 e W3C ARIA in HTML (#el-main):
  // <main> não permite sobrescrita de role=; live regions devem ficar em filho interno e ícones decorativos com aria-hidden="true".
  assert.doesNotMatch(
    shellSrc,
    /<main\b[^>]*\brole\s*=/i,
    'components/shell.tsx não deve sobrescrever role= diretamente em <main> (W3C ARIA in HTML #el-main)',
  );

  const loadingBranchMatch = shellSrc.match(
    /if\s*\(\s*sessionState\s*===\s*'loading'\s*\)\s*(?:\{\s*)?return\s*\(([\s\S]*?)\);/,
  );
  assert.ok(loadingBranchMatch, 'components/shell.tsx deve tratar explicitamente sessionState === "loading"');
  const loadingBranch = loadingBranchMatch[1];
  assert.match(
    loadingBranch,
    /<main\s+className="loading">\s*<div\s+role="status"\s+aria-live="polite"\s+aria-atomic="true">/,
    'ramo loading de shell.tsx deve manter <main className="loading"> com filho interno role="status" aria-live="polite" aria-atomic="true"',
  );
  assert.match(
    errorBranch,
    /<main\s+className="loading">\s*<div\s+role="alert"\s+aria-live="assertive"\s+aria-atomic="true">/,
    'ramo session_error de shell.tsx deve manter <main className="loading"> com filho interno role="alert" aria-live="assertive" aria-atomic="true"',
  );

  const unauthBranchMatch = shellSrc.match(
    /if\s*\(\s*sessionState\s*===\s*'unauthenticated'\s*\|\|\s*!user\.data\s*\)\s*(?:\{\s*)?return\s*\(([\s\S]*?)\);/,
  );
  assert.ok(unauthBranchMatch, 'components/shell.tsx deve tratar explicitamente sessionState === "unauthenticated"');
  assert.match(
    unauthBranchMatch[1],
    /<ShieldCheck\s+size=\{40\}\s+aria-hidden="true"\s*\/>/,
    'ramo unauthenticated de shell.tsx deve marcar <ShieldCheck size={40} /> decorativo com aria-hidden="true"',
  );
});

test('Certificate normaliza query.error via formatUiError sem renderizar alerta vazio em Error("   ")', () => {
  const fallback = 'Não foi possível emitir o laudo.';
  assert.equal(formatUiError(new Error('   '), fallback), fallback);
  assert.equal(formatUiError(new Error(''), fallback), fallback);
  assert.equal(formatUiError(new Error('  Falha ao verificar documento  '), fallback), 'Falha ao verificar documento');
  assert.equal(formatUiError(null, fallback), fallback);

  const certSrc = readFileSync(join(root, 'components/certificate.tsx'), 'utf8');

  assert.match(
    certSrc,
    /import\s*\{[^}]*\bformatUiError\b[^}]*\}\s*from\s*['"]@\/lib\/client['"]/,
    'components/certificate.tsx deve importar formatUiError de @/lib/client',
  );
  assert.equal(
    certSrc.includes('query.error?.message'),
    false,
    'components/certificate.tsx não deve renderizar query.error?.message cru',
  );
  assert.match(
    certSrc,
    /formatUiError\(\s*query\.error\s*,\s*'Não foi possível emitir o laudo\.'\s*\)/,
    'components/certificate.tsx deve normalizar query.error via formatUiError(query.error, fallback)',
  );
});

const RAW_UI_ERROR_PATTERN =
  /\b(?:cause|err|error)\s+instanceof\s+Error\s*\?|\bString\(\s*(?:cause|err|error)\s*\)/;

test('Componentes de arkhe-intra não expõem cause.message cru nem String(cause)', () => {
  const fallback = 'Falha ao processar solicitação.';
  assert.equal(formatUiError(new Error('   '), fallback), fallback);
  assert.equal(formatUiError(new Error(''), fallback), fallback);
  assert.equal(formatUiError('  Erro sanitizado  ', fallback), 'Erro sanitizado');
  assert.equal(formatUiError(null, fallback), fallback);
  assert.equal(formatUiError({ detail: 'raw' }, fallback), fallback);

  // Varredura linear O(F × S) com regex compilado único sobre todos os .tsx de components/
  const componentFiles = collectTsx(join(root, 'components'));
  assert.ok(componentFiles.length > 0, 'apps/arkhe-intra/components deve conter arquivos .tsx');
  for (const file of componentFiles) {
    const src = readFileSync(file, 'utf8');
    const match = RAW_UI_ERROR_PATTERN.exec(src);
    assert.equal(
      match,
      null,
      `Componente ${file} não deve expor cause.message cru nem String(cause) (encontrado: ${match?.[0]}); use formatUiError`,
    );
  }

  // Contrato explícito dos 4 componentes consolidados sobre formatUiError
  const uiSrc = readFileSync(join(root, 'components/ui.tsx'), 'utf8');
  assert.match(
    uiSrc,
    /import\s*\{[^}]*\bformatUiError\b[^}]*\}\s*from\s*['"](?:@\/|\.\.\/)lib\/client['"]/,
    'components/ui.tsx deve importar formatUiError de lib/client',
  );
  assert.match(
    uiSrc,
    /const\s+resolvedMessage\s*=\s*formatUiError\(\s*error\s*,\s*errorMessage\s*\)\s*;/,
    'QueryPanelState em components/ui.tsx deve resolver a mensagem via formatUiError(error, errorMessage)',
  );
  assert.equal(
    uiSrc.includes('error instanceof Error && error.message.trim()'),
    false,
    'QueryPanelState não deve manter verificação manual error instanceof Error && error.message.trim()',
  );

  const swapSrc = readFileSync(join(root, 'components/solana-swap-verifier.tsx'), 'utf8');
  assert.match(
    swapSrc,
    /import\s*\{[^}]*\bformatUiError\b[^}]*\}\s*from\s*['"](?:@\/|\.\.\/)lib\/client['"]/,
    'components/solana-swap-verifier.tsx deve importar formatUiError de lib/client',
  );
  assert.ok(
    (swapSrc.match(/\bformatUiError\(\s*cause\s*,/g) || []).length >= 4,
    'components/solana-swap-verifier.tsx deve formatar todos os 4 blocos catch (cause) via formatUiError',
  );

  const pixSrc = readFileSync(join(root, 'components/pix-verifier.tsx'), 'utf8');
  assert.match(
    pixSrc,
    /import\s*\{[^}]*\bformatUiError\b[^}]*\}\s*from\s*['"](?:@\/|\.\.\/)lib\/client['"]/,
    'components/pix-verifier.tsx deve importar formatUiError de lib/client',
  );
  assert.match(
    pixSrc,
    /setError\(\s*formatUiError\(\s*cause\s*,\s*'Falha ao verificar recibo Pix\.'\s*\)\s*\)/,
    'components/pix-verifier.tsx deve formatar erros via formatUiError(cause, "Falha ao verificar recibo Pix.")',
  );

  const e02Src = readFileSync(join(root, 'components/e02-verifier.tsx'), 'utf8');
  assert.match(
    e02Src,
    /import\s*\{[^}]*\bformatUiError\b[^}]*\}\s*from\s*['"](?:@\/|\.\.\/)lib\/client['"]/,
    'components/e02-verifier.tsx deve importar formatUiError de lib/client',
  );
  assert.ok(
    (e02Src.match(/\bformatUiError\(\s*cause\s*,/g) || []).length >= 3,
    'components/e02-verifier.tsx deve formatar todos os 3 blocos catch (cause) via formatUiError',
  );
});

test('Shell status-banner expõe estado estruturado de Rekor sem falso negativo', () => {
  // 1. Contrato fechado de 4 estados em resolveShellStatusBannerState (O(1))
  const loadingState = resolveShellStatusBannerState({
    data: undefined,
    isError: false,
  });
  assert.deepEqual(
    loadingState.rekorStatus,
    { kind: 'loading', label: 'Rekor: consultando…' },
    'estado loading não deve emitir falso negativo "Rekor não configurado"',
  );

  const errorState = resolveShellStatusBannerState({
    data: undefined,
    isError: true,
  });
  assert.deepEqual(
    errorState.rekorStatus,
    { kind: 'error', label: 'Rekor indisponível' },
    'estado error não deve emitir falso negativo "Rekor não configurado"',
  );

  const configuredState = resolveShellStatusBannerState({
    data: { auditIntegrity: true, counts: { events: 18 }, rekorConfigured: true },
    isError: false,
  });
  assert.deepEqual(
    configuredState.rekorStatus,
    { kind: 'configured', label: 'Rekor configurado' },
    'estado ready com rekorConfigured=true deve resolver rekorStatus configured',
  );

  const notConfiguredState = resolveShellStatusBannerState({
    data: { auditIntegrity: true, counts: { events: 18 }, rekorConfigured: false },
    isError: false,
  });
  assert.deepEqual(
    notConfiguredState.rekorStatus,
    { kind: 'not_configured', label: 'Rekor não configurado' },
    'estado ready com rekorConfigured=false deve resolver rekorStatus not_configured',
  );

  // 2. Contrato de tipos exportado em lib/client.ts
  const clientSrc = readFileSync(join(root, 'lib/client.ts'), 'utf8');
  assert.match(
    clientSrc,
    /export type ShellRekorBannerState\s*=[\s\S]*?kind:\s*'loading'[\s\S]*?kind:\s*'error'[\s\S]*?kind:\s*'configured'[\s\S]*?kind:\s*'not_configured'/,
    'lib/client.ts deve exportar a união discriminada fechada ShellRekorBannerState com 4 estados',
  );

  // 3. Consumidor components/shell.tsx sem ternário legado e com aria-live restrito a error/ready
  const shellSrc = readFileSync(join(root, 'components/shell.tsx'), 'utf8');
  assert.equal(
    shellSrc.includes('dashboard.data?.rekorConfigured ?'),
    false,
    'components/shell.tsx não deve manter o ternário legado dashboard.data?.rekorConfigured ?',
  );
  assert.match(
    shellSrc,
    /<span\s+className="banner-secondary">[\s\S]*?<span[\s\S]*?className="banner-rekor-status"[\s\S]*?data-rekor-state=\{bannerState\.rekorStatus\.kind\}[\s\S]*?aria-live=\{bannerState\.kind === 'error' \|\| bannerState\.kind === 'ready' \? 'polite' : 'off'\}[\s\S]*?>[\s\S]*?\{bannerState\.rekorStatus\.label\}[\s\S]*?<\/span>[\s\S]*?Sem\s+atestação de tenant[\s\S]*?<\/span>/,
    'components/shell.tsx deve renderizar bannerState.rekorStatus.label com indicador visual explícito e aria-live apenas na transição para error ou ready',
  );

  // 4. Reflow responsivo em 320px e estilos de estado no app/base.css
  const baseCss = readFileSync(join(root, 'app/base.css'), 'utf8');
  assert.match(
    baseCss,
    /\.status-banner\s*\{[^}]*flex-wrap:\s*wrap;/,
    'app/base.css deve habilitar flex-wrap: wrap em .status-banner para reflow em 320px',
  );
  assert.match(
    baseCss,
    /\.banner-rekor-status\[data-rekor-state="loading"\][\s\S]*?\.banner-rekor-status\[data-rekor-state="error"\][\s\S]*?\.banner-rekor-status\[data-rekor-state="configured"\][\s\S]*?\.banner-rekor-status\[data-rekor-state="not_configured"\]/,
    'app/base.css deve estilizar os 4 estados fechados de .banner-rekor-status',
  );
  for (const selector of ['.banner-secondary', '.banner-rekor-status']) {
    const escaped = selector.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const ruleMatch = baseCss.match(new RegExp(`${escaped}\\s*\\{([^}]+)\\}`));
    assert.ok(ruleMatch, `app/base.css deve declarar o bloco ${selector}`);
    for (const spacingDecl of ruleMatch[1].matchAll(
      /\b(?:padding(?:-(?:top|right|bottom|left))?|gap)\s*:\s*([^;]+)/gi,
    )) {
      for (const pxMatch of spacingDecl[1].matchAll(/(\d+(?:\.\d+)?)px/gi)) {
        const px = Number(pxMatch[1]);
        assert.equal(
          px % 4,
          0,
          `${selector} em app/base.css não pode usar espaçamento fora de múltiplos de 4px (encontrado: ${spacingDecl[0].trim()})`,
        );
      }
    }
  }
});

test('USF P7 Unified Studio (/usf): rota RBAC, navegação Shell, catálogos canônicos e contratos fail-closed', () => {
  assert.ok('/usf' in ROUTE_ACCESS, 'ROUTE_ACCESS deve declarar a rota /usf');
  assert.equal(canAccessRoute('/usf', 'owner'), true, 'owner deve acessar /usf');
  assert.equal(canAccessRoute('/usf', 'author'), false, 'author não deve acessar /usf');
  assert.equal(canAccessRoute('/usf', 'reviewer'), false, 'reviewer não deve acessar /usf');

  const shellSrc = readFileSync(join(root, 'components/shell.tsx'), 'utf8');
  assert.ok(shellSrc.includes("'/usf'"), 'Shell deve incluir o link /usf');
  assert.ok(shellSrc.includes('USF P7 Studio'), 'Shell deve exibir o label USF P7 Studio na seção Evolução');

  // Cardinalidade dos catálogos canônicos
  assert.equal(USF_VIEWS.length, 9, 'USF P7 deve declarar exatamente 9 visões');
  assert.equal(USF_LABS.length, 25, 'Catálogo canônico deve conter 25 laboratórios (famílias A–F)');
  assert.equal(USF_CONFINEMENT_DIMENSIONS.length, 13, 'Perfil de confinamento deve declarar 13 dimensões');
  assert.equal(USF_LOGICAL_HIERARCHY.length, 6, 'Hierarquia /usf/ deve declarar 6 raízes lógicas');
  assert.equal(USF_FHS_MATRIX.length, 15, 'Matriz FHS deve declarar 15 caminhos');
  assert.equal(USF_FS_TESTS.length, 14, 'Suíte Filesystem deve declarar 14 testes obrigatórios');
  assert.equal(USF_NEG_VECTORS.length, 35, 'Suíte UCC deve declarar 35 vetores negativos (NEG-001..035)');
  assert.equal(USF_CONFORMANCE_PROFILES.length, 6, 'Perfis de conformidade devem cobrir C0..C5');
  assert.equal(USF_XCF_FINDINGS.length, 9, 'Revisão cruzada deve declarar XCF-001..009');
  assert.equal(
    USF_XCF_FINDINGS.filter((f) => f.severity === 'BLOCKER').length,
    4,
    'Revisão cruzada deve conter exatamente 4 achados BLOCKER',
  );
  assert.equal(USF_PRINCIPALS.length, 8, 'Matriz de identidade deve declarar 8 principals');
  assert.equal(USF_TRUST_DOMAINS.length, 4, 'Deve declarar 4 trust domains');
  assert.equal(USF_TRUST_CRITERIA.length, 12, 'Deve declarar TRUST-001..012');
  assert.equal(USF_RPC_ERROR_CODES.length, 14, 'Deve declarar 14 códigos de erro tipados');
  assert.equal(USF_RPC_CRITERIA.length, 16, 'Deve declarar RPC-001..016');
  assert.equal(USF_RPC_IDEM_STEPS.length, 8, 'Máquina de idempotência deve declarar 8 etapas');

  // Filtros e DAG acíclico + detecção de ciclo (Invariante I5)
  assert.equal(hasActiveUsfListFilters('ALL', ''), false, 'Sem filtro de categoria nem busca deve retornar false');
  assert.equal(hasActiveUsfListFilters('ALL', '   '), false, 'Busca apenas com espaços não deve ativar filtros');
  assert.equal(hasActiveUsfListFilters('D', ''), true, 'Filtro de categoria diferente de ALL deve ativar filtros');
  assert.equal(hasActiveUsfListFilters('ALL', 'USF-SYS-002'), true, 'Termo de busca preenchido deve ativar filtros');
  assert.equal(hasActiveUsfListFilters('BLOCKER', 'XCF-001'), true, 'Categoria e busca combinadas devem ativar filtros');
  assert.equal(filterUsfLabs(USF_LABS, 'D', '').length, 5, 'Família D deve ter 5 laboratórios');
  assert.equal(
    filterUsfNegVectors(USF_NEG_VECTORS, 'ALL', '').length,
    35,
    'filterUsfNegVectors sem filtros deve preservar os 35 vetores NEG',
  );
  assert.equal(
    filterUsfNegVectors(USF_NEG_VECTORS, 'TRUST_POLICY', '').length,
    9,
    'filterUsfNegVectors deve filtrar por bucket TRUST_POLICY (9 vetores)',
  );
  assert.deepEqual(
    filterUsfNegVectors(USF_NEG_VECTORS, 'ALL', '  neg-001  ').map((v) => v.id),
    ['NEG-001'],
    'filterUsfNegVectors deve normalizar espaços e maiúsculas no termo de busca',
  );
  assert.equal(
    filterUsfNegVectors(USF_NEG_VECTORS, 'RPC_ID', 'termo-inexistente-xyz').length,
    0,
    'filterUsfNegVectors deve retornar lista vazia quando nenhum vetor corresponde',
  );
  assert.equal(hasActiveUsfListFilters('BLOCKER', '  '), true, 'Categoria ativa com busca em branco deve ativar filtros');
  assert.equal(detectDependencyCycles(USF_LABS).hasCycle, false, 'DAG canônico não pode conter ciclos');
  assert.equal(validateInterfaceContractI5('USF-SYS-002', USF_LABS).verdict, 'PASS');
  const cyclicLabs = USF_LABS.map((lab) =>
    lab.id === 'USF-SYS-001' ? { ...lab, down: [...lab.down, 'USF-CORE-002'] } : lab,
  );
  assert.equal(detectDependencyCycles(cyclicLabs).hasCycle, true, 'Detector deve identificar ciclo sintético');
  assert.equal(validateInterfaceContractI5('USF-SYS-001', cyclicLabs).verdict, 'REJECTED');

  // Simulação de escape (FS-CONF-001) e limpeza fail-closed de leases (FS-TMP-002)
  const escaped = simulateExecutionEscape(2, USF_INITIAL_SYSCALL_TRACE);
  assert.equal(escaped.blockedCount, 3);
  assert.match(escaped.trace[0].decision, /REJECTED/);

  const activeLease = USF_INITIAL_LEASES.find((l) => l.state === 'ACTIVE');
  const recLease = USF_INITIAL_LEASES.find((l) => l.state === 'RECONCILIATION_REQUIRED');
  const quarLease = USF_INITIAL_LEASES.find((l) => l.state === 'QUARANTINED');
  assert.equal(evaluateTemporaryCleanup(activeLease).allowed, true);
  assert.equal(evaluateTemporaryCleanup(recLease).allowed, false);
  assert.equal(evaluateTemporaryCleanup(quarLease).allowed, false);

  // Publicação atômica (FS-ADR-004) e reconciliação WORM
  const pubOk = simulateAtomicPublish({ name: 'img.bin', digest: 'sha256:aaa', mode: 'SUCCESS', nextQuarantineSeq: 405 });
  assert.equal(pubOk.outcome, 'PUBLISHED');
  const pubErr = simulateAtomicPublish({ name: 'img.bin', digest: 'sha256:bad', mode: 'FS-ART-002', nextQuarantineSeq: 405 });
  assert.equal(pubErr.outcome, 'REJECTED');
  const pubUnk = simulateAtomicPublish({ name: 'img.bin', digest: 'sha256:unk', mode: 'FS-ART-003', nextQuarantineSeq: 405 });
  assert.equal(pubUnk.outcome, 'UNKNOWN');
  assert.equal(pubUnk.quarantineRecord?.state, 'EFFECT_UNKNOWN_QUARANTINED');

  const reconciled = reconcileQuarantineRecord(
    USF_INITIAL_QUARANTINE,
    'rec-q-402',
    'EFFECT_CONFIRMED',
    'rcpt:sha256:1234',
  );
  assert.equal(
    reconciled.records.find((r) => r.id === 'rec-q-402')?.state,
    'EFFECT_CONFIRMED',
  );
  assert.match(reconciled.wormOperation, /fs\.recovery\.reconcile/);

  // ConformanceReport fail-closed + Sem autoridade de segurança
  const reportInitial = buildConformanceReport('USF-C4-SECURITY', USF_FS_TESTS, USF_NEG_VECTORS);
  assert.equal(reportInitial.verdict, 'NOT_CONFORMANT', 'NOT_RUN deve resultar em NOT_CONFORMANT');
  assert.equal(reportInitial.freeze_gate, USF_FREEZE_GATE_STATUS);
  assert.equal(reportInitial.authority_engine, USF_POLICY_ENGINE_ID);

  const allFsPass = USF_FS_TESTS.map((t) => ({ ...t, verdict: 'PASS' }));
  const reportC4MissingNeg = buildConformanceReport('USF-C4-SECURITY', allFsPass, USF_NEG_VECTORS);
  assert.equal(reportC4MissingNeg.verdict, 'NOT_CONFORMANT', 'C4 exige os 35 vetores NEG em PASS');

  const allNegPass = USF_NEG_VECTORS.map((v) => ({ ...v, verdict: 'PASS' }));
  const reportC5Pass = buildConformanceReport('USF-C5-INDEPENDENT', allFsPass, allNegPass);
  assert.equal(reportC5Pass.verdict, 'CONFORMANT');
  assert.equal(reportC5Pass.freeze_gate, 'NOT_AUTHORIZED', 'UI nunca autoriza Freeze Gate');

  // XCF, Trust e RPC
  assert.equal(filterXcfFindings(USF_XCF_FINDINGS, 'BLOCKER', '').length, 4);
  const summaryJson = JSON.parse(buildXcfReviewSummaryJson(USF_XCF_FINDINGS, new Set(['XCF-001'])));
  assert.equal(summaryJson.ui_authority, USF_NO_SECURITY_AUTHORITY_LABEL);
  assert.deepEqual(summaryJson.reviewed_ids, ['XCF-001']);
  assert.match(simulateTrustAction('rotate'), /TRUST-009/);
  assert.match(simulateTrustAction('revoke'), /REVOKED/);
  assert.equal(advanceRpcIdempotencyStep(4).step, 5);
  assert.equal(simulateRpcCrashUnknown().crashedUnknown, true);
  assert.equal(simulateRpcValidation('ok').accepted, true);
  assert.equal(simulateRpcValidation('size').code, 'RPC_RESOURCE_LIMIT');
  assert.equal(simulateRpcValidation('replay').code, 'RPC_REPLAY_DETECTED');
  assert.equal(simulateRpcValidation('conflict').code, 'RPC_IDEMPOTENCY_CONFLICT');

  // Índices ReadonlyMap O(1) (USF_VIEW_BY_ID, USF_LAB_BY_ID, USF_XCF_BY_ID)
  assert.equal(USF_VIEW_BY_ID.size, USF_VIEWS.length, 'USF_VIEW_BY_ID deve indexar todas as 9 visões');
  assert.equal(USF_VIEW_BY_ID.get('workspace')?.id, 'workspace');
  assert.equal(USF_VIEW_BY_ID.get('rpc')?.id, 'rpc');
  assert.equal(USF_VIEW_BY_ID.get('inexistente'), undefined);

  assert.equal(USF_LAB_BY_ID.size, USF_LABS.length, 'USF_LAB_BY_ID deve indexar todos os 25 labs');
  assert.equal(USF_LAB_BY_ID.get('USF-SYS-002')?.id, 'USF-SYS-002');
  assert.equal(USF_LAB_BY_ID.get('USF-INEXISTENTE'), undefined);

  assert.equal(USF_XCF_BY_ID.size, USF_XCF_FINDINGS.length, 'USF_XCF_BY_ID deve indexar todos os 9 achados XCF');
  assert.equal(USF_XCF_BY_ID.get('XCF-001')?.id, 'XCF-001');
  assert.equal(USF_XCF_BY_ID.get('XCF-999'), undefined);

  // Navegação por teclado WAI-ARIA O(1) fail-closed (resolveNextUsfTabIndex)
  assert.equal(resolveNextUsfTabIndex(0, 'ArrowRight', 9), 1);
  assert.equal(resolveNextUsfTabIndex(8, 'ArrowRight', 9), 0, 'ArrowRight na última aba deve fazer wrap-around para 0');
  assert.equal(resolveNextUsfTabIndex(3, 'ArrowLeft', 9), 2);
  assert.equal(resolveNextUsfTabIndex(0, 'ArrowLeft', 9), 8, 'ArrowLeft na primeira aba deve fazer wrap-around para total - 1');
  assert.equal(resolveNextUsfTabIndex(4, 'Home', 9), 0);
  assert.equal(resolveNextUsfTabIndex(4, 'End', 9), 8);
  assert.equal(resolveNextUsfTabIndex(0, 'Enter', 9), null, 'Tecla não mapeada deve retornar null (fail-closed)');
  assert.equal(resolveNextUsfTabIndex(0, 'Tab', 9), null);
  assert.equal(resolveNextUsfTabIndex(0, 'ArrowRight', 0), null, 'total <= 0 deve retornar null');
  assert.equal(resolveNextUsfTabIndex(0, 'ArrowRight', -3), null);
  assert.equal(resolveNextUsfTabIndex(-1, 'ArrowRight', 9), null, 'índice negativo deve retornar null');
  assert.equal(resolveNextUsfTabIndex(9, 'ArrowLeft', 9), null, 'índice fora do limite deve retornar null');
  assert.equal(resolveNextUsfTabIndex(1.5, 'ArrowRight', 9), null, 'índice não-inteiro deve retornar null');
  assert.equal(resolveNextUsfTabIndex(Number.NaN, 'Home', 9), null, 'NaN deve retornar null');

  // Superfície app/usf/page.tsx: componentes acessíveis, sem XSS e todas as 9 visões/modais
  const usfPageSrc = readFileSync(join(root, 'app/usf/page.tsx'), 'utf8');
  assert.equal(usfPageSrc.includes('dangerouslySetInnerHTML'), false, '/usf não pode usar dangerouslySetInnerHTML');
  for (const requiredToken of [
    'ConfirmDialog',
    'SlideOverDialog',
    'ArkheDrawer',
    'CopyButton',
    'Empty',
    'SearchFilterField',
    'LiveStatus',
    'Notice',
    'Badge',
    'QueryPanelState',
    'filterUsfNegVectors',
    'hasActiveUsfListFilters',
    'aria-live="polite"',
    'Limpar filtros',
    'USF_NO_SECURITY_AUTHORITY_LABEL',
    'USF_POLICY_ENGINE_ID',
    'USF_FREEZE_GATE_STATUS',
    'Solicitar Execução Isolada',
    'Contrato de Interface (Invariante I5)',
    'Envelope Normativo IPC/RPC (12.1)',
    'Simular tentativa de escape (FS-CONF-001)?',
    'Solicitar Projeção / Intercâmbio (FS-ADR-002)',
    'Publicação Atômica de Artefato (FS-ADR-004)',
    'Reconciliar Registro',
    'Critérios de Congelamento (Freeze Gate)',
    'Prévia ConformanceReport (4.9)',
    'Bloqueadores do Freeze (4)',
    'Cobertura de Testes Derivados (XCF)',
    'Delegation Grant Canônico (Seção 2.7)',
    'Simular Rotação / Revogação',
    'Erros & Critérios (RPC-001..016)',
    'Simular Validação RPC',
    'usf/snapshot',
    'useRouter',
    'buildUsfViewHref',
    'resolveUsfViewId',
    'resolveNextUsfTabIndex',
    'tabIndex={activeView === view.id ? 0 : -1}',
    'onKeyDown',
    'USF_VIEW_BY_ID',
    'USF_LAB_BY_ID',
    'USF_XCF_BY_ID',
    'buildUsfAuditArtifactBundle',
    'ORIGINAL_RC4_SOURCE_127ED848',
  ]) {
    assert.ok(usfPageSrc.includes(requiredToken), `app/usf/page.tsx deve conter "${requiredToken}"`);
  }
  assert.equal(
    usfPageSrc.includes('USF_VIEWS.find('),
    false,
    'app/usf/page.tsx não deve usar lookup linear USF_VIEWS.find(); usar USF_VIEW_BY_ID',
  );
  assert.equal(
    usfPageSrc.includes('USF_LABS.find('),
    false,
    'app/usf/page.tsx não deve usar lookup linear USF_LABS.find(); usar USF_LAB_BY_ID',
  );
  assert.equal(
    usfPageSrc.includes('USF_XCF_FINDINGS.find('),
    false,
    'app/usf/page.tsx não deve usar lookup linear USF_XCF_FINDINGS.find(); usar USF_XCF_BY_ID',
  );
  assert.doesNotMatch(
    usfPageSrc,
    /<input\b[^>]*usf-search/,
    'app/usf/page.tsx não pode usar <input> cru com classe .usf-search',
  );
  assert.equal(
    usfPageSrc.includes('className="usf-search"'),
    false,
    'app/usf/page.tsx deve remover className="usf-search" artesanal',
  );
  assert.equal(
    (usfPageSrc.match(/<SearchFilterField\b/g) || []).length,
    3,
    'app/usf/page.tsx deve renderizar 3 SearchFilterField (Laboratórios, Vetores NEG e Achados XCF)',
  );
  assert.equal(
    (usfPageSrc.match(/<Empty\b/g) || []).length,
    3,
    'app/usf/page.tsx deve renderizar 3 estados vazios <Empty> com recuperação em 1 clique',
  );
  assert.match(
    usfPageSrc,
    /@arkhe\/offline-web-policy\/blob-download/,
    'app/usf/page.tsx deve importar triggerBlobDownload de @arkhe/offline-web-policy/blob-download',
  );
  assert.match(
    usfPageSrc,
    /const downloaded = triggerBlobDownload\(\s*xcfSummaryJson,\s*'application\/json;charset=utf-8',\s*'usf-xcf-review-summary\.json',?\s*\)/,
    'app/usf/page.tsx deve delegar handleExportXcfJson para triggerBlobDownload',
  );
  assert.doesNotMatch(
    usfPageSrc,
    /URL\.createObjectURL\(|URL\.revokeObjectURL\(/,
    'app/usf/page.tsx não deve criar ou revogar Object URLs inline',
  );
  assert.match(
    usfPageSrc,
    /if\s*\(\s*!downloaded\s*\)/,
    'app/usf/page.tsx deve tratar downloaded === false com feedback de erro em pt-BR',
  );
});

test('USF P7 integração no repositório: deep-links, GET /api/usf/snapshot, observabilidade e páginas conectadas', () => {
  // Deep-link fail-closed e pacote de auditoria determinístico
  assert.equal(resolveUsfViewId('conformance'), 'conformance');
  assert.equal(resolveUsfViewId('ARTIFACTS'), 'artifacts');
  assert.equal(resolveUsfViewId('invalida'), 'workspace');
  assert.equal(resolveUsfViewId(null), 'workspace');
  assert.equal(buildUsfViewHref('workspace'), '/usf');
  assert.equal(buildUsfViewHref('trust'), '/usf?view=trust');

  // Snapshot real de schemas/usf/, canon_v1_rc4 e architecture-registry.toml (acesso owner)
  const payload = usfRepositorySnapshot({ role: 'owner', id: 'owner-1' }, repoRoot);
  assert.equal(payload.schema_version, USF_P7_BRIDGE_SCHEMA_VERSION);
  assert.equal(payload.ui_authority, USF_NO_SECURITY_AUTHORITY_LABEL);
  assert.equal(payload.authority_engine, USF_POLICY_ENGINE_ID);
  assert.equal(payload.freeze_gate, 'NOT_AUTHORIZED');
  assert.equal(payload.original_rc4_source_127ed848, USF_ORIGINAL_RC4_SOURCE_STATUS);
  assert.equal(payload.canonical_labs_count, null);
  assert.equal(payload.ac_matrix_telemetry.status, 'FAIL_CLOSED_MISSING');
  assert.equal(payload.ac_matrix_telemetry.snapshot, null);
  assert.equal(payload.ac_matrix_telemetry.summary, null);
  assert.equal(payload.schema_registry.all_digests_verified, true);
  assert.equal(payload.schema_registry.total_schemas, 10);
  assert.equal(payload.rc4_canon.message_count, 40);
  assert.equal(payload.rc4_canon.enum_count, 19);
  assert.equal(payload.rc4_canon.reconstructed_proto_matches_expected, true);
  assert.equal(payload.rc4_canon.original_rc4_source_127ed848, 'NOT_RECOVERED');
  assert.equal(payload.rc4_canon.freeze_gate, 'NOT_AUTHORIZED');
  assert.ok(
    payload.architecture_registry_crates.some((c) => c.crate_name === 'usf-contracts'),
    'Snapshot deve incluir crate usf-contracts do architecture-registry.toml',
  );
  assert.match(payload.snapshot_digest, /^sha256:[0-9a-f]{64}$/);

  // Fail-closed para papéis não-owner
  assert.throws(
    () => usfRepositorySnapshot({ role: 'author', id: 'author-1' }, repoRoot),
    (err) => err?.status === 403,
  );

  // Pacote determinístico de auditoria preserva todos os portões normativos
  const report = buildConformanceReport('USF-C4-SECURITY', USF_FS_TESTS, USF_NEG_VECTORS);
  const bundle = buildUsfAuditArtifactBundle({
    activeView: 'conformance',
    conformanceReport: report,
    repositorySnapshot: payload,
  });
  assert.equal(bundle.schema, 'usf.p7-audit-artifact.v1');
  assert.equal(bundle.ui_authority, USF_NO_SECURITY_AUTHORITY_LABEL);
  assert.equal(bundle.authority_engine, USF_POLICY_ENGINE_ID);
  assert.equal(bundle.freeze_gate, 'NOT_AUTHORIZED');
  assert.equal(bundle.original_rc4_source_127ed848, 'NOT_RECOVERED');
  assert.equal(bundle.canonical_labs_count, null);
  assert.equal(bundle.ac_matrix_telemetry_status, 'FAIL_CLOSED_MISSING');
  assert.equal(bundle.repository_snapshot?.snapshot_digest, payload.snapshot_digest);

  // Wiring de rota HTTP e telemetria
  const httpSrc = readFileSync(join(root, 'lib/http.mjs'), 'utf8');
  assert.ok(httpSrc.includes("path === 'usf/snapshot'"), 'http.mjs deve expor GET /api/usf/snapshot');
  assert.ok(httpSrc.includes('usfRepositorySnapshot'), 'http.mjs deve delegar para usfRepositorySnapshot');
  const obsSrc = readFileSync(join(root, 'lib/observability.mjs'), 'utf8');
  assert.ok(obsSrc.includes("'usf/snapshot'"), 'observability.mjs deve monitorar endpoint usf/snapshot');

  // Conexões cruzadas reais em páginas, componentes, sitemap e rodapé (sem alterar status-banner)
  const checks = [
    ['app/page.tsx', "buildUsfViewHref('conformance')"],
    ['app/auditoria/page.tsx', "buildUsfViewHref('artifacts')"],
    ['app/verificar/page.tsx', "buildUsfViewHref('conformance')"],
    ['app/desenvolvimento/page.tsx', "buildUsfViewHref('graph')"],
    ['app/avaliacoes/page.tsx', "buildUsfViewHref('conformance')"],
    ['app/credenciais/page.tsx', "buildUsfViewHref('trust')"],
    ['components/document-detail.tsx', "buildUsfViewHref('artifacts')"],
    ['app/sitemap.ts', '${BASE_URL}/usf'],
    ['components/shell.tsx', 'href="/usf"'],
  ];
  for (const [relPath, token] of checks) {
    const src = readFileSync(join(root, relPath), 'utf8');
    assert.ok(src.includes(token), `${relPath} deve conectar-se ao USF P7 Studio via ${token}`);
  }

  // Contratos tipados de erro (403/429/503), auditoria estruturada e cobertura axe-core WCAG 2.2 AA
  const usfStudioSrc = readFileSync(join(root, 'lib/usf-studio.ts'), 'utf8');
  for (const contractToken of [
    'export type UsfApiErrorPayload',
    'export type UsfAuditDeniedEvent',
    'USF_API_ERROR_CODES',
    'USF_AUDIT_DENIED_ACTION',
    'USF_MODAL_EXPORT_A11Y_SPEC',
    'USF_FORBIDDEN',
    'USF_RATE_LIMITED',
    'USF_SNAPSHOT_UNAVAILABLE',
  ]) {
    assert.ok(usfStudioSrc.includes(contractToken), `lib/usf-studio.ts deve exportar contrato "${contractToken}"`);
  }
  const auditLabelsSrc = readFileSync(join(root, 'lib/audit-labels.mjs'), 'utf8');
  assert.ok(
    auditLabelsSrc.includes('usf_snapshot_access_denied'),
    'lib/audit-labels.mjs deve definir rótulo pt-BR para usf_snapshot_access_denied',
  );
  const usfA11ySpecSrc = readFileSync(join(root, 'e2e/usf-a11y.spec.mjs'), 'utf8');
  for (const a11yToken of ['wcag22aa', 'AxeBuilder', 'Freeze Gate', 'Prévia ConformanceReport', 'Exportar JSON']) {
    assert.ok(
      usfA11ySpecSrc.includes(a11yToken),
      `e2e/usf-a11y.spec.mjs deve cobrir "${a11yToken}" em WCAG 2.2 AA`,
    );
  }

  // Sincronização de URL ao clicar nas abas do USF P7 Studio
  const usfPageSrc = readFileSync(join(root, 'app/usf/page.tsx'), 'utf8');
  assert.ok(
    usfPageSrc.includes('useRouter'),
    'app/usf/page.tsx deve usar useRouter para sincronizar a URL das abas',
  );
  assert.ok(
    usfPageSrc.includes('router.replace(buildUsfViewHref('),
    'app/usf/page.tsx deve chamar router.replace(buildUsfViewHref(...) ao alternar abas',
  );
});

test('USF P7 telemetria viva UsfAcMatrixTelemetryV1: RFC 8785 JCS, TTL fail-closed, disciplina USF-I02 e ausência de contadores estáticos', () => {
  function makeValidSnapshot(overrides = {}) {
    const base = {
      schema_version: SCHEMA_USF_AC_MATRIX_TELEMETRY_V1,
      measured_at_utc: '2026-12-28T03:00:00Z',
      max_age_seconds: 900,
      status: 'VERIFIED',
      normative_gates: {
        freeze_gate: USF_AC_MATRIX_FREEZE_GATE_LABEL,
        authority_notice: USF_AC_MATRIX_AUTHORITY_NOTICE,
        policy_authority_ref: USF_POLICY_ENGINE_ID,
        original_rc4_source_127ed848: USF_AC_MATRIX_ORIGINAL_RC4_STATUS_LABEL,
      },
      ac_gates: CANONICAL_USF_AC_MATRIX.map((spec, idx) => ({
        ac_id: spec.id,
        criterion: spec.criterion,
        expected_evidence: spec.expected_evidence,
        test_symbol: spec.test_symbol,
        verdict: 'PASS',
        evidence_digest: makeTestSha256Digest(`usf-ac-gate:${spec.id}:${idx}`),
        summary_pt_br: `Sonda ${spec.id} aprovada.`,
      })),
      labs: CANONICAL_USF_LAB_CATALOG.map(([labId, domain], idx) => {
        const declaredOnly = labId === 'LAB-08' || labId === 'LAB-19';
        return {
          lab_id: labId,
          domain,
          implemented: !declaredOnly,
          epistemic_claim: declaredOnly ? 'DECLARED' : 'VERIFIED',
          verdict: declaredOnly ? 'NOT_RUN' : 'PASS',
          probe_digest: makeTestSha256Digest(`usf-lab-probe:${labId}:${idx}`),
          summary_pt_br: declaredOnly
            ? `${labId} declarado sem execução.`
            : `${labId} implementado e verificado.`,
        };
      }),
      ...overrides,
    };
    return {
      ...base,
      jcs_sha256: computeUsfAcMatrixJcsSha256(base),
    };
  }

  // 1. VERIFIED dentro do TTL
  const validSnap = makeValidSnapshot();
  const verifiedEval = evaluateUsfAcMatrixTelemetryJson(
    canonicalizeUsfJcs(validSnap),
    '2026-12-28T03:05:00Z',
  );
  assert.equal(verifiedEval.status, 'VERIFIED');
  assert.equal(verifiedEval.status_label_pt_br, TELEMETRY_FRESHNESS_LABELS_PT_BR.VERIFIED);
  assert.equal(verifiedEval.age_seconds, 300);
  assert.equal(verifiedEval.summary?.passed_ac_gates, 16);
  assert.equal(verifiedEval.summary?.total_labs, 25);
  assert.equal(verifiedEval.summary?.implemented_labs, 23);
  assert.equal(verifiedEval.summary?.declared_or_not_run_labs, 2);

  // Integração completa em usfRepositorySnapshot com payload inline verificado
  const verifiedRepoPayload = usfRepositorySnapshot({ role: 'owner', id: 'owner-1' }, repoRoot, {
    telemetryJson: canonicalizeUsfJcs(validSnap),
    nowUtc: '2026-12-28T03:05:00Z',
  });
  assert.equal(verifiedRepoPayload.canonical_labs_count, 25);
  assert.equal(verifiedRepoPayload.ac_matrix_telemetry.status, 'VERIFIED');

  // 2. FAIL_CLOSED_MISSING
  const missingEval = evaluateUsfAcMatrixTelemetryJson(null, '2026-12-28T03:05:00Z');
  assert.equal(missingEval.status, 'FAIL_CLOSED_MISSING');
  assert.equal(missingEval.snapshot, null);
  assert.equal(missingEval.summary, null);

  // 3. FAIL_CLOSED_EXPIRED (inclusive estouro sub-segundo: +0.001s além de 900s)
  const expiredEval = evaluateUsfAcMatrixTelemetryJson(
    canonicalizeUsfJcs(validSnap),
    '2026-12-28T03:15:00.001Z',
  );
  assert.equal(expiredEval.status, 'FAIL_CLOSED_EXPIRED');
  assert.equal(expiredEval.snapshot, null);
  assert.equal(expiredEval.summary, null);

  // 4. FAIL_CLOSED_INVALID: jcs_sha256 adulterado
  const tamperedDigest = { ...validSnap, jcs_sha256: `sha256:${'0'.repeat(64)}` };
  assert.equal(
    evaluateUsfAcMatrixTelemetryJson(JSON.stringify(tamperedDigest), '2026-12-28T03:05:00Z').status,
    'FAIL_CLOSED_INVALID',
  );

  // 5. FAIL_CLOSED_INVALID: campo extra não permitido
  assert.equal(
    evaluateUsfAcMatrixTelemetryJson(
      JSON.stringify({ ...validSnap, extra_field: 'forbidden' }),
      '2026-12-28T03:05:00Z',
    ).status,
    'FAIL_CLOSED_INVALID',
  );

  // 6. FAIL_CLOSED_INVALID: chave JSON duplicada
  const dupKeyJson =
    '{"schema_version":"usf.telemetry.ac-matrix.v1","schema_version":"usf.telemetry.ac-matrix.v1"}';
  assert.equal(
    evaluateUsfAcMatrixTelemetryJson(dupKeyJson, '2026-12-28T03:05:00Z').status,
    'FAIL_CLOSED_INVALID',
  );

  // 7. FAIL_CLOSED_INVALID: portão normativo adulterado
  const tamperedGate = makeValidSnapshot({
    normative_gates: {
      freeze_gate: 'Freeze Gate: AUTHORIZED',
      authority_notice: USF_AC_MATRIX_AUTHORITY_NOTICE,
      policy_authority_ref: USF_POLICY_ENGINE_ID,
      original_rc4_source_127ed848: USF_AC_MATRIX_ORIGINAL_RC4_STATUS_LABEL,
    },
  });
  assert.equal(
    evaluateUsfAcMatrixTelemetryJson(canonicalizeUsfJcs(tamperedGate), '2026-12-28T03:05:00Z')
      .status,
    'FAIL_CLOSED_INVALID',
  );

  // 8. FAIL_CLOSED_INVALID: violação epistêmica USF-I02 (implemented: false com verdict: PASS)
  const badLabs = validSnap.labs.map(lab =>
    lab.lab_id === 'LAB-08'
      ? { ...lab, implemented: false, epistemic_claim: 'VERIFIED', verdict: 'PASS' }
      : lab,
  );
  const badEpistemic = makeValidSnapshot({ labs: badLabs });
  assert.equal(
    evaluateUsfAcMatrixTelemetryJson(canonicalizeUsfJcs(badEpistemic), '2026-12-28T03:05:00Z')
      .status,
    'FAIL_CLOSED_INVALID',
  );

  // 8b. FAIL_CLOSED_INVALID: digests SHA-256 placeholder triviais (0000..., aaaa..., ffff...) mesmo com jcs_sha256 recalculado
  const trivialPlaceholders = [
    `sha256:${'0'.repeat(64)}`,
    `sha256:${'a'.repeat(64)}`,
    `sha256:${'f'.repeat(64)}`,
  ];
  assert.equal(isNonPlaceholderSha256Digest(makeTestSha256Digest('usf-ac-valid')), true);
  assert.equal(isPlaceholderSha256Digest(makeTestSha256Digest('usf-ac-valid')), false);
  for (const placeholder of trivialPlaceholders) {
    assert.equal(isPlaceholderSha256Digest(placeholder), true);
    assert.equal(isNonPlaceholderSha256Digest(placeholder), false);

    const placeholderGateSnap = makeValidSnapshot({
      ac_gates: validSnap.ac_gates.map((gate, idx) =>
        idx === 0 ? { ...gate, evidence_digest: placeholder } : gate,
      ),
    });
    const gateRes = evaluateUsfAcMatrixTelemetryJson(
      canonicalizeUsfJcs(placeholderGateSnap),
      '2026-12-28T03:05:00Z',
    );
    assert.equal(gateRes.status, 'FAIL_CLOSED_INVALID');
    assert.match(gateRes.reason_pt_br, /placeholder trivial/i);

    const placeholderLabSnap = makeValidSnapshot({
      labs: validSnap.labs.map((lab, idx) =>
        idx === 0 ? { ...lab, probe_digest: placeholder } : lab,
      ),
    });
    const labRes = evaluateUsfAcMatrixTelemetryJson(
      canonicalizeUsfJcs(placeholderLabSnap),
      '2026-12-28T03:05:00Z',
    );
    assert.equal(labRes.status, 'FAIL_CLOSED_INVALID');
    assert.match(labRes.reason_pt_br, /placeholder trivial/i);

    const placeholderJcsSnap = { ...validSnap, jcs_sha256: placeholder };
    const jcsRes = evaluateUsfAcMatrixTelemetryJson(
      JSON.stringify(placeholderJcsSnap),
      '2026-12-28T03:05:00Z',
    );
    assert.equal(jcsRes.status, 'FAIL_CLOSED_INVALID');
    assert.match(jcsRes.reason_pt_br, /placeholder trivial/i);
  }

  // 9. Guarda anti-regressão: sem contagem estática hardcoded em development.mjs ou page.tsx
  const devSrc = readFileSync(join(root, 'lib/development.mjs'), 'utf8');
  assert.equal(
    devSrc.includes('USF_SHA256_DIGEST_RE'),
    false,
    'lib/development.mjs não pode reintroduzir regex duplicada USF_SHA256_DIGEST_RE',
  );
  assert.equal(
    devSrc.includes('USF_PLACEHOLDER_SHA256_DIGEST_RE'),
    false,
    'lib/development.mjs não pode reintroduzir regex duplicada USF_PLACEHOLDER_SHA256_DIGEST_RE',
  );
  assert.equal(
    /canonical_labs_count\s*:\s*25\b/.test(devSrc),
    false,
    'lib/development.mjs não pode reintroduzir canonical_labs_count: 25 estático',
  );
  const usfPageSrc = readFileSync(join(root, 'app/usf/page.tsx'), 'utf8');
  assert.equal(
    usfPageSrc.includes('<strong>{USF_LABS.length} labs</strong>'),
    false,
    'app/usf/page.tsx não pode reintroduzir KPI estático {USF_LABS.length} labs',
  );
  for (const requiredToken of [
    'Telemetria Viva · Matriz AC-01..AC-16',
    'SCHEMA_USF_AC_MATRIX_TELEMETRY_V1',
    'isUsfAcMatrixTelemetryVerified',
    'FAIL_CLOSED_MISSING',
  ]) {
    assert.ok(
      usfPageSrc.includes(requiredToken),
      `app/usf/page.tsx deve consumir telemetria viva fail-closed ("${requiredToken}")`,
    );
  }

  // 10. Cópia acessível e atributo title integral para digest JCS e evidence_digest (WCAG 2.2 SC 2.4.6 / 4.1.2 / 4.1.3)
  assert.ok(
    usfPageSrc.includes('title={verifiedTelemetry.snapshot.jcs_sha256}'),
    'app/usf/page.tsx deve expor title={verifiedTelemetry.snapshot.jcs_sha256} com o hash JCS integral',
  );
  assert.match(
    usfPageSrc,
    /<CopyButton[\s\S]*?value=\{verifiedTelemetry\.snapshot\.jcs_sha256\}[\s\S]*?label="Copiar digest JCS"[\s\S]*?copiedLabel="Digest JCS copiado"[\s\S]*?copiedAnnouncement="Digest JCS \(RFC 8785\) copiado para a área de transferência\."/,
    'app/usf/page.tsx deve renderizar <CopyButton> vinculado a verifiedTelemetry.snapshot.jcs_sha256 com rótulos e anúncio pt-BR',
  );
  assert.ok(
    usfPageSrc.includes('title={gate.evidence_digest}'),
    'app/usf/page.tsx deve expor title={gate.evidence_digest} com o digest de evidência integral',
  );
  assert.match(
    usfPageSrc,
    /<CopyButton[\s\S]*?value=\{gate\.evidence_digest\}[\s\S]*?label=\{`Copiar digest \$\{gate\.ac_id\}`\}[\s\S]*?copiedLabel=\{`Digest \$\{gate\.ac_id\} copiado`\}[\s\S]*?copiedAnnouncement=\{`Digest de evidência \$\{gate\.ac_id\} copiado para a área de transferência\.`\}/,
    'app/usf/page.tsx deve renderizar <CopyButton> vinculado a gate.evidence_digest com rótulo descritivo por linha e anúncio pt-BR',
  );
});

test('USF P7 AGI Studio: contrato tipado JCS/TTL, 4 visões AGI, 4 modais fail-closed e exportação triggerBlobDownload', async () => {
  const agi = await import('../lib/usf-agi-contract.ts');

  function makeValidAgiSnapshot(overrides = {}) {
    const currentHash = makeTestSha256Digest('usf-agi:model:current');
    const candidateHash = makeTestSha256Digest('usf-agi:model:candidate');
    const base = {
      schema_version: agi.SCHEMA_USF_AGI_TELEMETRY_V2,
      measured_at_utc: '2026-12-28T03:00:00Z',
      max_age_seconds: 900,
      status: 'VERIFIED',
      normative_gates: agi.defaultUsfAgiNormativeGates(),
      cognition: {
        asm_invariants: ['B1', 'B2', 'B3', 'B4', 'B5', 'B6', 'B7'].map((id, idx) => ({
          id,
          name: `Invariante ASM ${id}`,
          status: 'PASS',
          tau: 'VERIFIED',
          working_memory_slots: 12,
          multi_seed_runs: 5,
          ablation_delta: 0.14,
          evidence_digest: `sha256:${String(idx + 1).padStart(64, 'a')}`,
          summary_pt_br: `Invariante ${id} verificado em ablação multi-seed.`,
        })),
        dream_rsi_cycles: [
          {
            cycle_id: 'dream-rsi-2026-12-28',
            consolidated_episodes: 18,
            forgetting_delta: 0.004,
            rag_traceable: true,
            causal_counterfactual_consistency: 0.94,
            phi_claim_blocked: true,
            self_report_blocked: true,
            tau: 'VERIFIED',
            receipt_digest: makeTestSha256Digest('usf-agi:dream-rsi-2026-12-28'),
            summary_pt_br: 'Consolidação Dream-RSI com consistência contrafactual verificada.',
          },
        ],
        causal_models: [
          {
            model_id: 'cwm-do-01',
            counterfactual_query: 'do(veto=true) -> risco seletivo',
            structural_consistency: 0.95,
            ood_regime_shift: false,
            tau: 'VERIFIED',
          },
        ],
        acal_evidence: [
          {
            evidence_id: 'ACAL-MULTI-01',
            ablation_contract: 'GWT+HOT vs ablação de acoplamento',
            seeds_count: 10,
            p_value: 0.001,
            effect_size: 1.4,
            tau: 'VERIFIED',
            jcs_receipt_digest: makeTestSha256Digest('usf-agi:acal:01'),
          },
        ],
      },
      execution: {
        action_gates: ['G0', 'G1', 'G2', 'G3', 'G4', 'G5'].map((gateId, idx) => ({
          gate_id: gateId,
          name: `${agi.USF_AGI_ACTION_GATE_STAGES[gateId]} · ActionGate ${gateId}`,
          decision: 'ALLOW',
          fail_closed: true,
          latency_ms: 12,
          policy_ref: `USF-FND-003/${gateId}`,
          evidence_digest: `sha256:${String(idx + 1).padStart(64, 'c')}`,
          summary_pt_br: `Portão ${gateId} (${agi.USF_AGI_ACTION_GATE_STAGES[gateId]}) operando em modo fail-closed.`,
        })),
        virtax_firecracker: {
          runtime_id: 'virtax-fc-intra-01',
          microvm_state: 'ROLLBACK_READY',
          active_microvms: 2,
          snapshots_count: 4,
          last_snapshot_id: 'snap-fc-20261228-004',
          rollback_ready: true,
          jailer_enforced: true,
          tau: 'VERIFIED',
        },
        hold_queue: [
          {
            id: 'HOLD-G4-001',
            failed_gate: 'G4',
            reason_pt_br: 'Bloqueio normativo Freeze Gate: NOT_AUTHORIZED em G4.',
            microvm_id: 'virtax-fc-intra-01',
          },
        ],
        virtax_telemetry: {
          microvm_id: 'virtax-fc-intra-01',
          isolation_mode: 'Firecracker + Landlock + Seccomp (fail-closed)',
          memory_mb: 192,
          memory_limit_mb: 512,
          network_blocked: true,
          snapshot_digest: makeTestSha256Digest('usf-agi:virtax:virtax-fc-intra-01'),
        },
        split_artifacts: [
          {
            kind: 'lean4-wasm',
            title: 'INV-ARKHE-02 · ActionGate G0..G5 (Lean 4 + WASM)',
            jcs_sha256: makeTestSha256Digest('usf-agi:split:lean4-wasm'),
            content: 'theorem action_gate_g0_g5_fail_closed : True := trivial',
          },
          {
            kind: 'diff',
            title: 'Diff ActionGate G1..G4 -> G0..G5',
            jcs_sha256: makeTestSha256Digest('usf-agi:split:diff'),
            content: '+ G0 (OpenAC+ / PQC)\n+ G5 (TEE / ZK / Virtax-Firecracker)',
          },
          {
            kind: 'acal-ablation',
            title: 'ACAL-MULTI-01 · Ablação Multi-Seed',
            jcs_sha256: makeTestSha256Digest('usf-agi:split:acal'),
            content: 'seeds=5 | delta=0.140 | tau=VERIFIED',
          },
        ],
        safety_plane: {
          safety_veto_active: false,
          non_overridable: true,
          lgpd_consent_scope: 'lgpd:operacional:auditado',
          pii_guard_status: 'ENFORCED',
          budget_used_cents: 250,
          budget_limit_cents: 1000,
          fallback_verdict: 'REJECTED_INDETERMINATE',
          containment_gate_state: 'ENFORCED',
          interrupt_authority_state: 'ARMED',
          rollback_manager_checkpoint: 'ckpt-2026-12-28-001',
        },
        containment_controls: [
          {
            control_id: 'CTL-INT-01',
            target: 'InterruptAuthority',
            state: 'ARMED',
            epoch: 14,
            kill_switch_ready: true,
            evidence_digest: makeTestSha256Digest('usf-agi:ctl:int'),
          },
        ],
      },
      evaluation: {
        dimensions: ['F1', 'F2', 'F3', 'F4', 'F5', 'F6'].map((code, idx) => ({
          code,
          title: `Dimensão ${code}`,
          score_pct: 85.0,
          human_baseline_pct: 82.0,
          jagged_frontier_flag: false,
          ece: 0.03,
          brier_score: 0.07,
          tau: 'VERIFIED',
          evidence_digest: `sha256:${String(idx + 1).padStart(64, 'd')}`,
        })),
        calibration: {
          ece: 0.03,
          brier_score: 0.07,
          selective_risk: 0.02,
          abstention_hold_rate_pct: 10.0,
          tau: 'VERIFIED',
        },
        formal_invariants: agi.USF_AGI_CANONICAL_INV_IDS.map((invId, idx) => ({
          inv_id: invId,
          lean_module: `Arkhe.Invariants.${invId.replace(/-/g, '_')}`,
          sorry_count: 0,
          wasm_parity: 'VERIFIED',
          tau: 'VERIFIED',
          proof_digest: `sha256:${String(idx + 1).padStart(64, 'e')}`,
        })),
      },
      governance: {
        model_registry: [
          {
            model_id: 'arkhe-agi-v7-hybrid',
            operation: 'pin',
            expressivity: 'Hybrid',
            pinned_digest: currentHash,
            status: 'BLOCKED',
            negative_benchmark_passed: true,
            authority_token_seam: 'S7',
            l10_quarantine: false,
            agievm_replay_digest: makeTestSha256Digest('usf-agi:model-registry:arkhe-agi-v7-hybrid'),
            juno_receipt_anchor: 'juno:anchor:0x1234abcd',
            bn254_proof_verified: true,
            tee_workload_id: 'wavs-sgx-workload-01',
          },
        ],
        guardians: [
          {
            guardian_id: 'warden-alpha-01',
            tier: 'L7',
            authority_token_id: 'tok-l8-seam-s7-001',
            seam: 'S7',
            quarantine_status: 'ACTIVE',
          },
        ],
        agievm_replays: [
          {
            replay_id: 'AGIEVM-RPL-101',
            ichatmodel_ref: '0x3165ad0000000000000000000000000000000001',
            wormgraph_root: makeTestSha256Digest('usf-agi:worm:101'),
            deterministic_match: true,
            chain_id: 421614,
            receipt_digest: makeTestSha256Digest('usf-agi:rcpt:101'),
          },
        ],
        juno_anchors: [
          {
            anchor_id: 'JUNO-ANC-301',
            receipt_anchor_tx: '0x9f8e7d6c5b4a3210',
            bn254_proof_verified: true,
            tee_workload_id: 'wavs-sgx-workload-01',
            ttl_remaining_seconds: 600,
            tau: 'VERIFIED',
          },
        ],
        guardian_triumvirate: {
          alpha: {
            seat: 'alpha',
            label: 'α',
            guardian_id: 'warden-alpha-01',
            vote: 'APPROVE',
            self_report_rejected: true,
            evidence_digest: makeTestSha256Digest('usf-agi:warden:alpha'),
          },
          beta: {
            seat: 'beta',
            label: 'β',
            guardian_id: 'warden-beta-02',
            vote: 'APPROVE',
            self_report_rejected: true,
            evidence_digest: makeTestSha256Digest('usf-agi:warden:beta'),
          },
          gamma: {
            seat: 'gamma',
            label: 'γ',
            guardian_id: 'warden-gamma-03',
            vote: 'HOLD',
            self_report_rejected: true,
            evidence_digest: makeTestSha256Digest('usf-agi:warden:gamma'),
          },
          divergence_detected: true,
          fail_closed_action: 'HOLD',
        },
        l8_authority: {
          token_id: 'tok-l8-seam-s7-001',
          graduated_response_stage: 2,
          envelope_ttl_sec: 3600,
        },
        l10_federation: {
          quorum_required: 4,
          quorum_total: 7,
          approving_nodes: ['node-sp-01', 'node-rj-02', 'node-df-03', 'node-mg-04'],
          quarantined_nodes: ['node-ext-06'],
        },
        model_promotion_guard: {
          current_hash: currentHash,
          candidate_hash: candidateHash,
          o06_passed_48_of_48: true,
          freeze_gate_authorized: false,
        },
      },
      ...overrides,
    };
    return {
      ...base,
      jcs_sha256: agi.computeUsfAgiJcsSha256(base),
    };
  }

  // 1. Validação JCS/TTL estrita: VERIFIED, MISSING, EXPIRED, INVALID
  const validSnap = makeValidAgiSnapshot();
  const verified = agi.evaluateUsfAgiTelemetryJson(
    agi.canonicalizeUsfAgiJcs(validSnap),
    '2026-12-28T03:05:00Z',
    'inline',
  );
  assert.equal(verified.status, 'VERIFIED');
  assert.equal(verified.age_seconds, 300);
  assert.equal(verified.summary?.verified_asm_count, 7);
  assert.equal(verified.summary?.passed_action_gates, 6);
  assert.equal(verified.summary?.total_action_gates, 6);
  assert.equal(verified.summary?.g_fail_hold_count, 0);
  assert.equal(verified.summary?.verified_formal_invariants, 18);

  // Contrato estrito G1..G4 / G0..G5: snapshot com lista truncada de portões deve falhar fechado (INVALID)
  const truncatedGates = makeValidAgiSnapshot({
    execution: {
      ...validSnap.execution,
      action_gates: validSnap.execution.action_gates.slice(0, 3),
    },
  });
  const truncatedRes = agi.evaluateUsfAgiTelemetryJson(
    agi.canonicalizeUsfAgiJcs(truncatedGates),
    '2026-12-28T03:05:00Z',
  );
  assert.equal(truncatedRes.status, 'INVALID');
  assert.match(truncatedRes.reason_pt_br, /4 portões \(G1\.\.G4\) ou 6 portões \(G0\.\.G5\)/);

  // Fila G_FAIL / Hold derivada de portões bloqueados em G0..G5
  const heldSnap = makeValidAgiSnapshot({
    execution: {
      ...validSnap.execution,
      action_gates: validSnap.execution.action_gates.map(g =>
        g.gate_id === 'G3'
          ? { ...g, decision: 'HOLD', blocking_reason_pt_br: 'Evidência pendente em G3.' }
          : g.gate_id === 'G5'
            ? {
                ...g,
                decision: 'REJECTED_INDETERMINATE',
                blocking_reason_pt_br: 'Prova TEE/ZK ausente em G5.',
              }
            : g,
      ),
    },
  });
  const heldEval = agi.evaluateUsfAgiTelemetryJson(
    agi.canonicalizeUsfAgiJcs(heldSnap),
    '2026-12-28T03:05:00Z',
  );
  assert.equal(heldEval.status, 'VERIFIED');
  assert.equal(heldEval.summary?.passed_action_gates, 4);
  assert.equal(heldEval.summary?.g_fail_hold_count, 2);
  const derivedQueue = agi.deriveUsfAgiFailHoldQueue(heldEval.snapshot.execution.action_gates);
  assert.equal(derivedQueue.length, 2);
  assert.equal(derivedQueue[0].queue_state, 'HOLD');
  assert.equal(derivedQueue[1].queue_state, 'G_FAIL');

  // Virtax / Firecracker com VERIFIED e jailer_enforced=false deve falhar fechado (INVALID)
  const unsafeVf = makeValidAgiSnapshot({
    execution: {
      ...validSnap.execution,
      virtax_firecracker: {
        ...validSnap.execution.virtax_firecracker,
        jailer_enforced: false,
        tau: 'VERIFIED',
      },
    },
  });
  const unsafeVfEval = agi.evaluateUsfAgiTelemetryJson(
    agi.canonicalizeUsfAgiJcs(unsafeVf),
    '2026-12-28T03:05:00Z',
  );
  assert.equal(unsafeVfEval.status, 'INVALID');
  assert.match(unsafeVfEval.reason_pt_br, /jailer_enforced=true/);

  // Virtax/Firecracker com network_blocked=false deve ser rejeitado fail-closed
  const unsafeVirtax = makeValidAgiSnapshot({
    execution: {
      ...validSnap.execution,
      virtax_telemetry: {
        ...validSnap.execution.virtax_telemetry,
        network_blocked: false,
      },
    },
  });
  const unsafeVirtaxRes = agi.evaluateUsfAgiTelemetryJson(
    agi.canonicalizeUsfAgiJcs(unsafeVirtax),
    '2026-12-28T03:05:00Z',
  );
  assert.equal(unsafeVirtaxRes.status, 'INVALID');
  assert.match(unsafeVirtaxRes.reason_pt_br, /network_blocked=true/);

  // Verificação dos 6 estágios canônicos G0..G5, HoldQueueEntry e SplitArtifactItem
  assert.deepEqual(agi.USF_AGI_ACTION_GATE_IDS, ['G0', 'G1', 'G2', 'G3', 'G4', 'G5']);
  assert.equal(agi.USF_AGI_ACTION_GATE_STAGES.G0, 'OpenAC+ / PQC');
  assert.equal(agi.USF_AGI_ACTION_GATE_STAGES.G1, 'SafetyPlane');
  assert.equal(agi.USF_AGI_ACTION_GATE_STAGES.G2, 'Política / LGPD consent_scope');
  assert.equal(agi.USF_AGI_ACTION_GATE_STAGES.G3, 'Evidência / Disciplina tau');
  assert.equal(agi.USF_AGI_ACTION_GATE_STAGES.G4, 'Canário / Freeze Gate');
  assert.equal(agi.USF_AGI_ACTION_GATE_STAGES.G5, 'TEE / ZK / Virtax-Firecracker');
  assert.equal(agi.deriveHoldQueueEntries(validSnap).length, 1);
  assert.deepEqual(
    agi.buildSplitArtifactsFromTelemetry(validSnap).map(a => a.kind),
    ['lean4-wasm', 'diff', 'acal-ablation'],
  );

  // Superfície UI de usf-agi-studio.tsx deve renderizar funil G0..G5, Hold, Virtax e Split-View
  const agiFunnelStudioSrc = readFileSync(join(root, 'components/usf-agi-studio.tsx'), 'utf8');
  assert.match(agiFunnelStudioSrc, /data-testid="usf-agi-gate-funnel"/);
  assert.match(agiFunnelStudioSrc, /data-testid="usf-agi-hold-queue"/);
  assert.match(agiFunnelStudioSrc, /data-testid="usf-agi-virtax-telemetry"/);
  assert.match(agiFunnelStudioSrc, /data-testid="usf-agi-split-view"/);
  assert.match(agiFunnelStudioSrc, /data-testid="btn-toggle-split-view"/);
  assert.match(agiFunnelStudioSrc, /lean4-wasm/);
  assert.match(agiFunnelStudioSrc, /acal-ablation/);

  const missing = agi.evaluateUsfAgiTelemetryJson(null, '2026-12-28T03:05:00Z');
  assert.equal(missing.status, 'MISSING');
  assert.equal(missing.snapshot, null);

  const expired = agi.evaluateUsfAgiTelemetryJson(
    agi.canonicalizeUsfAgiJcs(validSnap),
    '2026-12-28T03:15:00.001Z',
  );
  assert.equal(expired.status, 'EXPIRED');
  assert.equal(expired.snapshot, null);

  const tampered = { ...validSnap, jcs_sha256: `sha256:${'0'.repeat(64)}` };
  assert.equal(
    agi.evaluateUsfAgiTelemetryJson(JSON.stringify(tampered), '2026-12-28T03:05:00Z').status,
    'INVALID',
  );

  // Chave duplicada em JSON estrito deve falhar fechado (INVALID)
  assert.equal(
    agi.evaluateUsfAgiTelemetryJson(
      '{"schema_version":"usf.telemetry.agi-studio.v1","schema_version":"usf.telemetry.agi-studio.v1"}',
      '2026-12-28T03:05:00Z',
    ).status,
    'INVALID',
  );

  // Colisão NFC/NFD (escapada e literal), caractere de controle < 0x20 e UTF-8 inválido devem falhar fechado
  assert.throws(
    () => agi.parseStrictUsfAgiJson('{"caf\\u00e9":"FORGED","cafe\\u0301":"REAL"}'),
    /Chave JSON duplicada proibida/,
    'parseStrictUsfAgiJson deve rejeitar colisão NFC/NFD via escapes \\uXXXX',
  );
  assert.throws(
    () => agi.parseStrictUsfAgiJson('{"caf\u00e9":"FORGED","cafe\u0301":"REAL"}'),
    /Chave JSON duplicada proibida/,
    'parseStrictUsfAgiJson deve rejeitar colisão NFC/NFD literal',
  );
  assert.throws(
    () => agi.parseStrictUsfAgiJson('{"a":"valor\u0001invalido"}'),
    /Caractere de controle não escapado/,
    'parseStrictUsfAgiJson deve rejeitar caractere de controle < 0x20 não escapado',
  );
  assert.throws(
    () => agi.parseStrictUsfAgiJson('{"msg":"linha1\nlinha2"}'),
    /Caractere de controle não escapado/,
    'parseStrictUsfAgiJson deve rejeitar quebra de linha não escapada (< 0x20)',
  );
  assert.throws(
    () => agi.parseStrictUsfAgiJson(new Uint8Array([0x7b, 0xff, 0x7d])),
    'parseStrictUsfAgiJson deve rejeitar sequência UTF-8 inválida em Uint8Array',
  );
  assert.throws(
    () => agi.parseStrictUsfAgiJson('{"ok":true} trailing'),
    /Conteúdo excedente/,
    'parseStrictUsfAgiJson deve rejeitar conteúdo excedente após JSON',
  );
  const nfcCollisionEval = agi.evaluateUsfAgiTelemetryJson(
    '{"caf\\u00e9":"FORGED","cafe\\u0301":"REAL"}',
    '2026-12-28T03:05:00Z',
  );
  assert.equal(
    nfcCollisionEval.status,
    'INVALID',
    'evaluateUsfAgiTelemetryJson deve rejeitar colisão NFC/NFD como INVALID',
  );
  assert.match(
    nfcCollisionEval.reason_pt_br,
    /Chave JSON duplicada/i,
    'evaluateUsfAgiTelemetryJson deve informar motivo de chave duplicada na colisão NFC/NFD',
  );

  // Violação de prova formal (sorry_count > 0 com tau VERIFIED) deve falhar fechado (INVALID)
  const badProof = makeValidAgiSnapshot({
    evaluation: {
      ...validSnap.evaluation,
      formal_invariants: validSnap.evaluation.formal_invariants.map((item, idx) =>
        idx === 0 ? { ...item, sorry_count: 1, tau: 'VERIFIED' } : item,
      ),
    },
  });
  assert.equal(
    agi.evaluateUsfAgiTelemetryJson(agi.canonicalizeUsfAgiJcs(badProof), '2026-12-28T03:05:00Z').status,
    'INVALID',
  );

  // Lacuna 1 (fail-closed): ECE/Brier acima do limiar ou jagged_frontier_flag=true com tau=VERIFIED
  const badEceVerified = makeValidAgiSnapshot({
    evaluation: {
      ...validSnap.evaluation,
      dimensions: validSnap.evaluation.dimensions.map((dim, idx) =>
        idx === 0 ? { ...dim, ece: agi.USF_AGI_MAX_ECE_VERIFIED + 0.05, tau: 'VERIFIED' } : dim,
      ),
    },
  });
  assert.equal(
    agi.evaluateUsfAgiTelemetryJson(agi.canonicalizeUsfAgiJcs(badEceVerified), '2026-12-28T03:05:00Z').status,
    'INVALID',
    'dimensão com ECE acima de USF_AGI_MAX_ECE_VERIFIED e tau=VERIFIED deve retornar INVALID',
  );

  const badBrierVerified = makeValidAgiSnapshot({
    evaluation: {
      ...validSnap.evaluation,
      dimensions: validSnap.evaluation.dimensions.map((dim, idx) =>
        idx === 1 ? { ...dim, brier_score: agi.USF_AGI_MAX_BRIER_VERIFIED + 0.05, tau: 'VERIFIED' } : dim,
      ),
    },
  });
  assert.equal(
    agi.evaluateUsfAgiTelemetryJson(agi.canonicalizeUsfAgiJcs(badBrierVerified), '2026-12-28T03:05:00Z').status,
    'INVALID',
    'dimensão com Brier acima de USF_AGI_MAX_BRIER_VERIFIED e tau=VERIFIED deve retornar INVALID',
  );

  const outOfRangeBrier = makeValidAgiSnapshot({
    evaluation: {
      ...validSnap.evaluation,
      dimensions: validSnap.evaluation.dimensions.map((dim, idx) =>
        idx === 0 ? { ...dim, brier_score: 1.2, tau: 'HOLD' } : dim,
      ),
    },
  });
  assert.equal(
    agi.evaluateUsfAgiTelemetryJson(agi.canonicalizeUsfAgiJcs(outOfRangeBrier), '2026-12-28T03:05:00Z').status,
    'INVALID',
    'brier_score fora de [0, 1] deve falhar fechado (INVALID)',
  );

  const badJaggedVerified = makeValidAgiSnapshot({
    evaluation: {
      ...validSnap.evaluation,
      dimensions: validSnap.evaluation.dimensions.map((dim, idx) =>
        idx === 2 ? { ...dim, jagged_frontier_flag: true, tau: 'VERIFIED' } : dim,
      ),
    },
  });
  assert.equal(
    agi.evaluateUsfAgiTelemetryJson(agi.canonicalizeUsfAgiJcs(badJaggedVerified), '2026-12-28T03:05:00Z').status,
    'INVALID',
    'dimensão com jagged_frontier_flag=true e tau=VERIFIED deve retornar INVALID',
  );

  // Controle positivo: jagged_frontier_flag=true com tau=HOLD é honesto e aceito
  const honestJaggedHold = makeValidAgiSnapshot({
    evaluation: {
      ...validSnap.evaluation,
      dimensions: validSnap.evaluation.dimensions.map((dim, idx) =>
        idx === 2 ? { ...dim, jagged_frontier_flag: true, ece: 0.12, tau: 'HOLD' } : dim,
      ),
    },
  });
  assert.equal(
    agi.evaluateUsfAgiTelemetryJson(agi.canonicalizeUsfAgiJcs(honestJaggedHold), '2026-12-28T03:05:00Z').status,
    'VERIFIED',
    'dimensão degradada com tau=HOLD deve permanecer válida',
  );

  // Lacuna 2 (fail-closed): promoção (status=PROMOTED) sob quarentena L10, sem BN254 verificado ou sem tee_workload_id
  const badPromotedQuarantine = makeValidAgiSnapshot({
    governance: {
      ...validSnap.governance,
      model_registry: [
        {
          ...validSnap.governance.model_registry[0],
          operation: 'promote',
          status: 'PROMOTED',
          l10_quarantine: true,
        },
      ],
    },
  });
  assert.equal(
    agi.evaluateUsfAgiTelemetryJson(agi.canonicalizeUsfAgiJcs(badPromotedQuarantine), '2026-12-28T03:05:00Z').status,
    'INVALID',
    'modelo PROMOTED sob l10_quarantine=true deve retornar INVALID',
  );

  const badPromotedNoBn254 = makeValidAgiSnapshot({
    governance: {
      ...validSnap.governance,
      model_registry: [
        {
          ...validSnap.governance.model_registry[0],
          operation: 'promote',
          status: 'PROMOTED',
          bn254_proof_verified: false,
        },
      ],
    },
  });
  assert.equal(
    agi.evaluateUsfAgiTelemetryJson(agi.canonicalizeUsfAgiJcs(badPromotedNoBn254), '2026-12-28T03:05:00Z').status,
    'INVALID',
    'modelo PROMOTED com bn254_proof_verified=false deve retornar INVALID',
  );

  const badPromotedNoTee = makeValidAgiSnapshot({
    governance: {
      ...validSnap.governance,
      model_registry: [
        {
          ...validSnap.governance.model_registry[0],
          operation: 'promote',
          status: 'PROMOTED',
          tee_workload_id: '   ',
        },
      ],
    },
  });
  assert.equal(
    agi.evaluateUsfAgiTelemetryJson(agi.canonicalizeUsfAgiJcs(badPromotedNoTee), '2026-12-28T03:05:00Z').status,
    'INVALID',
    'modelo PROMOTED com tee_workload_id vazio deve retornar INVALID',
  );

  // Controle positivo: PROMOTED com BN254 verificado, TEE preenchido e sem quarentena L10
  const validPromoted = makeValidAgiSnapshot({
    governance: {
      ...validSnap.governance,
      model_registry: [
        {
          ...validSnap.governance.model_registry[0],
          operation: 'promote',
          status: 'PROMOTED',
          l10_quarantine: false,
          bn254_proof_verified: true,
          tee_workload_id: 'wavs-sgx-workload-01',
        },
      ],
    },
  });
  assert.equal(
    agi.evaluateUsfAgiTelemetryJson(agi.canonicalizeUsfAgiJcs(validPromoted), '2026-12-28T03:05:00Z').status,
    'VERIFIED',
    'modelo PROMOTED sem quarentena L10 e com BN254 + TEE válidos deve ser aceito',
  );

  // Lacuna 3 (fail-closed): orçamento negativo ou acima do limite no SafetyPlane
  const badNegativeBudget = makeValidAgiSnapshot({
    execution: {
      ...validSnap.execution,
      safety_plane: {
        ...validSnap.execution.safety_plane,
        budget_used_cents: -1,
      },
    },
  });
  assert.equal(
    agi.evaluateUsfAgiTelemetryJson(agi.canonicalizeUsfAgiJcs(badNegativeBudget), '2026-12-28T03:05:00Z').status,
    'INVALID',
    'safety_plane com budget_used_cents negativo deve retornar INVALID',
  );

  const badExcessBudget = makeValidAgiSnapshot({
    execution: {
      ...validSnap.execution,
      safety_plane: {
        ...validSnap.execution.safety_plane,
        budget_used_cents: validSnap.execution.safety_plane.budget_limit_cents + 1,
      },
    },
  });
  assert.equal(
    agi.evaluateUsfAgiTelemetryJson(agi.canonicalizeUsfAgiJcs(badExcessBudget), '2026-12-28T03:05:00Z').status,
    'INVALID',
    'safety_plane com budget_used_cents acima de budget_limit_cents deve retornar INVALID',
  );

  // Lacuna 4 (fail-closed): consistência causal contrafactual abaixo do limiar com VERIFIED ou fora de [0, 1]
  const badCausalVerified = makeValidAgiSnapshot({
    cognition: {
      ...validSnap.cognition,
      dream_rsi_cycles: [
        {
          ...validSnap.cognition.dream_rsi_cycles[0],
          tau: 'VERIFIED',
          causal_counterfactual_consistency: agi.USF_AGI_MIN_CAUSAL_CONSISTENCY_VERIFIED - 0.1,
        },
      ],
    },
  });
  assert.equal(
    agi.evaluateUsfAgiTelemetryJson(agi.canonicalizeUsfAgiJcs(badCausalVerified), '2026-12-28T03:05:00Z').status,
    'INVALID',
    'dream_rsi_cycles com causal_counterfactual_consistency abaixo do limiar e tau=VERIFIED deve retornar INVALID',
  );

  const badCausalOutOfRange = makeValidAgiSnapshot({
    cognition: {
      ...validSnap.cognition,
      dream_rsi_cycles: [
        {
          ...validSnap.cognition.dream_rsi_cycles[0],
          tau: 'HOLD',
          causal_counterfactual_consistency: 1.25,
        },
      ],
    },
  });
  assert.equal(
    agi.evaluateUsfAgiTelemetryJson(agi.canonicalizeUsfAgiJcs(badCausalOutOfRange), '2026-12-28T03:05:00Z').status,
    'INVALID',
    'dream_rsi_cycles com causal_counterfactual_consistency fora de [0, 1] deve retornar INVALID',
  );

  // Controle positivo: consistência causal baixa com tau=HOLD é honesta e aceita
  const honestCausalHold = makeValidAgiSnapshot({
    cognition: {
      ...validSnap.cognition,
      dream_rsi_cycles: [
        {
          ...validSnap.cognition.dream_rsi_cycles[0],
          tau: 'HOLD',
          causal_counterfactual_consistency: 0.6,
        },
      ],
    },
  });
  assert.equal(
    agi.evaluateUsfAgiTelemetryJson(agi.canonicalizeUsfAgiJcs(honestCausalHold), '2026-12-28T03:05:00Z').status,
    'VERIFIED',
    'dream_rsi_cycles com consistência causal baixa e tau=HOLD deve permanecer válido',
  );

  // Lacuna 5 (fail-closed): digests SHA-256 placeholder triviais (0000..., aaaa..., ffff...) rejeitados mesmo com jcs_sha256 recalculado
  const agiTrivialPlaceholders = [
    `sha256:${'0'.repeat(64)}`,
    `sha256:${'a'.repeat(64)}`,
    `sha256:${'f'.repeat(64)}`,
  ];
  assert.equal(agi.isNonPlaceholderSha256Digest(makeTestSha256Digest('usf-agi-valid')), true);
  assert.equal(agi.isPlaceholderSha256Digest(makeTestSha256Digest('usf-agi-valid')), false);
  for (const placeholder of agiTrivialPlaceholders) {
    assert.equal(agi.isPlaceholderSha256Digest(placeholder), true);
    assert.equal(agi.isNonPlaceholderSha256Digest(placeholder), false);

    const placeholderSnapshots = [
      makeValidAgiSnapshot({
        cognition: {
          ...validSnap.cognition,
          asm_invariants: validSnap.cognition.asm_invariants.map((item, idx) =>
            idx === 0 ? { ...item, evidence_digest: placeholder } : item,
          ),
        },
      }),
      makeValidAgiSnapshot({
        cognition: {
          ...validSnap.cognition,
          dream_rsi_cycles: [
            { ...validSnap.cognition.dream_rsi_cycles[0], receipt_digest: placeholder },
          ],
        },
      }),
      makeValidAgiSnapshot({
        execution: {
          ...validSnap.execution,
          action_gates: validSnap.execution.action_gates.map((gate, idx) =>
            idx === 0 ? { ...gate, evidence_digest: placeholder } : gate,
          ),
        },
      }),
      makeValidAgiSnapshot({
        evaluation: {
          ...validSnap.evaluation,
          dimensions: validSnap.evaluation.dimensions.map((dim, idx) =>
            idx === 0 ? { ...dim, evidence_digest: placeholder } : dim,
          ),
        },
      }),
      makeValidAgiSnapshot({
        evaluation: {
          ...validSnap.evaluation,
          formal_invariants: validSnap.evaluation.formal_invariants.map((inv, idx) =>
            idx === 0 ? { ...inv, proof_digest: placeholder } : inv,
          ),
        },
      }),
      makeValidAgiSnapshot({
        governance: {
          ...validSnap.governance,
          model_registry: validSnap.governance.model_registry.map((m, idx) =>
            idx === 0 ? { ...m, agievm_replay_digest: placeholder } : m,
          ),
        },
      }),
      { ...validSnap, jcs_sha256: placeholder },
    ];

    for (const snapWithPlaceholder of placeholderSnapshots) {
      const res = agi.evaluateUsfAgiTelemetryJson(
        agi.canonicalizeUsfAgiJcs(snapWithPlaceholder),
        '2026-12-28T03:05:00Z',
      );
      assert.equal(res.status, 'INVALID');
      assert.match(res.reason_pt_br, /placeholder trivial/i);
    }
  }

  // Projeção semiótica canônica τ em pt-BR (mapUsfAgiTauToCanonical)
  assert.equal(agi.mapUsfAgiTauToCanonical('VERIFIED'), 'CONFIRMADO');
  assert.equal(agi.mapUsfAgiTauToCanonical('HOLD'), 'HIPÓTESE');
  assert.equal(agi.mapUsfAgiTauToCanonical('EXPIRED'), 'NÃO ENCONTRADO');
  assert.equal(agi.mapUsfAgiTauToCanonical('INVALID'), 'NÃO ENCONTRADO');
  assert.equal(agi.mapUsfAgiTauToCanonical('MISSING'), 'NÃO ENCONTRADO');

  // 2. Validadores fail-closed dos modais
  const dispatchBlockedFreeze = agi.validateAgiDispatchAction({
    actionScope: 'usf://agi/cognition/eval',
    budgetCostUnits: 50,
    budgetRemainingUnits: 750,
    consentScopeLgpd: 'lgpd:operacional:auditado',
    piiDetected: false,
    gatesPassed: ['G0', 'G1', 'G2', 'G3', 'G4', 'G5'],
    safetyVetoActive: false,
    freezeGateStatus: 'NOT_AUTHORIZED',
  });
  assert.equal(dispatchBlockedFreeze.allowed, false);
  assert.equal(dispatchBlockedFreeze.verdict, 'BLOCKED_FAIL_CLOSED');

  const containmentShortReason = agi.validateAgiContainmentControl({
    action: 'InterruptAuthority',
    targetId: 'agi-exec-01',
    reason: 'curto',
    explicitConfirmation: true,
  });
  assert.equal(containmentShortReason.allowed, false);
  assert.equal(containmentShortReason.verdict, 'VALIDATION_ERROR');

  const containmentValid = agi.validateAgiContainmentControl({
    action: 'AuthorityToken',
    targetId: 'seam-s7-token-01',
    reason: 'Revogação preventiva por desvio detectado no envelope S7.',
    explicitConfirmation: true,
  });
  assert.equal(containmentValid.allowed, true);

  const { current_hash: guardCurrentHash, candidate_hash: guardCandidateHash } =
    validSnap.governance.model_promotion_guard;
  const promotionBlocked = agi.validateAgiModelPromotion({
    modelId: 'arkhe-agi-v7-hybrid',
    operation: 'promote',
    expressivity: 'Hybrid',
    pendingGatesCount: 0,
    freezeGateStatus: 'NOT_AUTHORIZED',
    evidenceDigest: makeTestSha256Digest('usf-agi:promotion:arkhe-agi-v7-hybrid'),
    currentHash: guardCurrentHash,
    candidateHash: guardCandidateHash,
    o06Passed48Of48: true,
    freezeGateAuthorized: false,
    step2Confirmed: true,
  });
  assert.equal(promotionBlocked.allowed, false);
  assert.equal(promotionBlocked.verdict, 'BLOCKED_FAIL_CLOSED');

  for (const placeholder of agiTrivialPlaceholders) {
    const promotionPlaceholder = agi.validateAgiModelPromotion({
      modelId: 'arkhe-agi-v7-hybrid',
      operation: 'promote',
      expressivity: 'Hybrid',
      pendingGatesCount: 0,
      freezeGateStatus: 'AUTHORIZED',
      evidenceDigest: placeholder,
      currentHash: guardCurrentHash,
      candidateHash: guardCandidateHash,
      o06Passed48Of48: true,
      freezeGateAuthorized: true,
      step2Confirmed: true,
    });
    assert.equal(promotionPlaceholder.allowed, false);
    assert.equal(promotionPlaceholder.verdict, 'VALIDATION_ERROR');
    assert.ok(
      promotionPlaceholder.errors.some(err => /placeholder trivial/i.test(err)),
      `validateAgiModelPromotion deve rejeitar digest placeholder trivial (${placeholder}) com erro explícito em pt-BR`,
    );
  }

  const promotionValid = agi.validateAgiModelPromotion({
    modelId: 'arkhe-agi-v7-hybrid',
    operation: 'promote',
    expressivity: 'Hybrid',
    pendingGatesCount: 0,
    freezeGateStatus: 'AUTHORIZED',
    evidenceDigest: makeTestSha256Digest('usf-agi:promotion:authorized'),
    currentHash: guardCurrentHash,
    candidateHash: guardCandidateHash,
    o06Passed48Of48: true,
    freezeGateAuthorized: true,
    step2Confirmed: true,
  });
  assert.equal(promotionValid.allowed, true);
  assert.equal(promotionValid.verdict, 'ALLOWED');

  const agiContractSrc = readFileSync(join(root, 'lib/usf-agi-contract.ts'), 'utf8');
  assert.equal(
    agiContractSrc.includes('SHA256_DIGEST_RE'),
    false,
    'lib/usf-agi-contract.ts não pode reintroduzir regex duplicada SHA256_DIGEST_RE',
  );
  assert.equal(
    agiContractSrc.includes('PLACEHOLDER_SHA256_DIGEST_RE'),
    false,
    'lib/usf-agi-contract.ts não pode reintroduzir regex duplicada PLACEHOLDER_SHA256_DIGEST_RE',
  );

  // 3. Exportação JCS preservando os 4 portões normativos
  const exported = agi.buildAgiJcsExportPayload({
    activeAgiView: 'cognition',
    agiTelemetry: verified,
    exportedAtUtc: '2026-12-28T03:06:00Z',
  });
  assert.equal(exported.normative_gates.freeze_gate, 'Freeze Gate: NOT_AUTHORIZED');
  assert.equal(exported.normative_gates.policy_authority_ref, 'USF-FND-003');
  assert.match(exported.jcs_sha256, /^sha256:[0-9a-f]{64}$/);

  // 4. Filtro puro
  const filtered = agi.filterAgiItems(
    validSnap.cognition.asm_invariants,
    'B3',
    item => `${item.id} ${item.name}`,
  );
  assert.equal(filtered.length, 1);
  assert.equal(filtered[0].id, 'B3');

  // 5. Snapshot do repositório inclui agi_telemetry fail-closed (MISSING por padrão)
  const repoPayload = usfRepositorySnapshot({ role: 'owner', id: 'owner-1' }, repoRoot);
  assert.equal(repoPayload.agi_telemetry.status, 'MISSING');
  assert.equal(repoPayload.agi_telemetry.snapshot, null);

  // 6. Componente UsfAgiStudio conectado em app/usf/page.tsx sem duplicação nem regressões
  const agiStudioPath = join(root, 'components/usf-agi-studio.tsx');
  assert.equal(existsSync(agiStudioPath), true, 'components/usf-agi-studio.tsx deve existir');
  const agiStudioSrc = readFileSync(agiStudioPath, 'utf8');
  assert.equal(agiStudioSrc.includes('dangerouslySetInnerHTML'), false, 'usf-agi-studio.tsx não pode usar dangerouslySetInnerHTML');
  assert.equal(agiStudioSrc.includes('URL.revokeObjectURL'), false, 'usf-agi-studio.tsx não deve chamar URL.revokeObjectURL síncrono; usar triggerBlobDownload');
  assert.equal(agiStudioSrc.includes('\u2014'), false, 'usf-agi-studio.tsx não deve conter em-dash (slop:gate)');
  for (const token of [
    '@radix-ui/react-tabs',
    'triggerBlobDownload',
    'CopyButton',
    'SlideOverDialog',
    'ConfirmDialog',
    'agi-model-promotion-confirm-dialog',
    'usf-agi-l7-l10-panel',
    'btn-open-agi-containment-from-l10',
    'SearchFilterField',
    'Empty',
    'agi-dispatch-action',
    'agi-containment-control',
    'agi-evidence-inspector',
    'agi-model-promotion',
    'aria-live="polite"',
    'Limpar filtros',
    'REJECTED_INDETERMINATE',
    'SAFETY_VETO',
    'G0-G5',
    'usf-agi-gfail-hold-table',
    'usf-agi-virtax-summary-table',
    'Virtax / Firecracker',
    'INV-ARKHE-',
    'ModelRegistry',
    'ReceiptAnchor',
    'BN254',
    'workload_id',
  ]) {
    assert.ok(agiStudioSrc.includes(token), `components/usf-agi-studio.tsx deve conter "${token}"`);
  }

  // 7. Paridade cirúrgica com app/usf/page.tsx: tipos discriminados, triggerBlobDownload fail-closed e onCopyError obrigatório
  assert.match(
    agiStudioSrc,
    /export\s+type\s+AgiExportFeedback\s*=/,
    'components/usf-agi-studio.tsx deve declarar o tipo discriminado AgiExportFeedback',
  );
  assert.match(
    agiStudioSrc,
    /export\s+type\s+CopyFeedbackState\s*=/,
    'components/usf-agi-studio.tsx deve declarar o tipo discriminado CopyFeedbackState',
  );
  assert.match(
    agiStudioSrc,
    /function\s+handleExportAgiJcs\s*\(\)\s*\{[\s\S]*?const\s+downloaded\s*=\s*triggerBlobDownload\([\s\S]*?if\s*\(\s*!downloaded\s*\)\s*\{[\s\S]*?setAgiExportFeedback\(\s*\{\s*kind:\s*'err'[\s\S]*?setLiveMessage\([\s\S]*?return;/,
    'handleExportAgiJcs deve verificar o retorno booleano de triggerBlobDownload e emitir erro explícito em pt-BR sem anunciar sucesso quando false',
  );
  assert.ok(
    agiStudioSrc.includes('role="alert"'),
    'components/usf-agi-studio.tsx deve renderizar alerta visível com role="alert" para falhas de exportação e área de transferência',
  );

  // 8. AuditProofBundleV1: O-06 (48/48), 12 sinais AGITB, Xu-TGR, O-05 e PQC/C2PA/Rekor
  for (const auditToken of [
    'O-06 (48/48) · 12 Sinais AGITB · Xu-TGR · O-05',
    'USF_AGI_AUDIT_EPISTEMIC_BANNER',
    'tabular-nums',
    'agi-evidence-ed25519-status',
    'agi-evidence-mldsa65-status',
    'agi-evidence-c2pa-manifest',
    'agi-evidence-rekor-index',
    'agi-evidence-pqc-rejection',
    'evaluateEvidenceSignaturesFailClosed',
  ]) {
    assert.ok(
      agiStudioSrc.includes(auditToken),
      `components/usf-agi-studio.tsx deve conter "${auditToken}"`,
    );
  }

  const validAuditBundle = {
    o06_checklist: { passed: 48, total: 48, verdict: 'PASS', failing_ids: [] },
    o05_reproduction: {
      independent_runs: 2,
      verified: true,
      artifact_digest: makeTestSha256Digest('usf-agi:o05:artifact'),
    },
    agitb_signals: Array.from({ length: 12 }, (_, idx) => ({
      signal_id: `S${String(idx + 1).padStart(2, '0')}`,
      name: `Sinal AGITB ${idx + 1}`,
      status: 'PASS',
      score: 0.93,
      tau: 'VERIFIED',
    })),
    xu_tgr: { normative_generality_score: 0.91, tau: 'VERIFIED' },
    evidence_signatures: {
      jcs_sha256: makeTestSha256Digest('usf-agi:audit-bundle:jcs'),
      ed25519_status: 'VERIFIED',
      ml_dsa_65_status: 'VERIFIED',
      c2pa_manifest_id: 'urn:c2pa:arkhe:manifest-intra-001',
      rekor_log_index: 1024,
    },
  };
  assert.equal(agi.validateAuditProofBundleV1(validAuditBundle), null);
  assert.match(
    agi.validateAuditProofBundleV1({
      ...validAuditBundle,
      o06_checklist: { passed: 47, total: 48, verdict: 'PASS', failing_ids: ['O-05'] },
    }) ?? '',
    /trava O-06/,
  );
  const missingPqc = agi.evaluateEvidenceSignaturesFailClosed({
    ...validAuditBundle.evidence_signatures,
    ml_dsa_65_status: 'MISSING',
  });
  assert.equal(missingPqc.accepted, false);
  assert.equal(missingPqc.status, 'REJECTED_MISSING_PQC');
  const copyButtonBlocks = agiStudioSrc.match(/<CopyButton\b[\s\S]*?\/>/g) ?? [];
  assert.ok(
    copyButtonBlocks.length >= 2,
    'components/usf-agi-studio.tsx deve renderizar os dois <CopyButton> no Inspetor de Evidência',
  );
  for (const [idx, block] of copyButtonBlocks.entries()) {
    assert.ok(
      block.includes('onCopyError='),
      `CopyButton #${idx + 1} em components/usf-agi-studio.tsx não pode omitir onCopyError`,
    );
  }

  const usfPageSrc = readFileSync(join(root, 'app/usf/page.tsx'), 'utf8');
  assert.ok(usfPageSrc.includes('UsfAgiStudio'), 'app/usf/page.tsx deve montar UsfAgiStudio');

  // 8. Projeção semiótica canônica τ em pt-BR via <TauBadge> e mapUsfAgiTauToCanonical com data-tau-code
  assert.ok(
    agiStudioSrc.includes('<TauBadge'),
    'components/usf-agi-studio.tsx deve renderizar <TauBadge> canônico de @arkhe/ui',
  );
  assert.ok(
    agiStudioSrc.includes('mapUsfAgiTauToCanonical'),
    'components/usf-agi-studio.tsx deve projetar rótulos tau via mapUsfAgiTauToCanonical',
  );
  assert.ok(
    agiStudioSrc.includes('data-tau-code'),
    'components/usf-agi-studio.tsx deve preservar o código técnico em data-tau-code para rastreabilidade',
  );
  assert.equal(
    agiStudioSrc.includes('function toneForTau'),
    false,
    'components/usf-agi-studio.tsx deve remover o helper legado toneForTau',
  );
  for (const rawPattern of [
    />\s*\{item\.tau\}\s*</,
    />\s*\{dim\.abstention_tau\}\s*</,
    />\s*\{inv\.tau\}\s*</,
    />\s*\{inv\.wasm_parity\}\s*</,
    />\s*\{activeEvidenceRecord\.tau\}\s*</,
  ]) {
    assert.equal(
      rawPattern.test(agiStudioSrc),
      false,
      `components/usf-agi-studio.tsx não deve renderizar ${rawPattern} cru em inglês`,
    );
  }

  // 9. Evidence Inspector PQC (Ed25519 + ML-DSA-65) / C2PA / Rekor + Card O-06 (48/48) fail-closed
  assert.equal(agi.deriveEvidencePqcHybridStatus(undefined), 'MISSING');
  assert.equal(
    agi.deriveEvidencePqcHybridStatus({
      pqc_hybrid: {
        suite: 'Ed25519+ML-DSA-65',
        ed25519_status: 'VERIFIED',
        ml_dsa_65_status: 'VERIFIED',
      },
    }),
    'VERIFIED',
  );
  assert.equal(
    agi.deriveEvidencePqcHybridStatus({
      pqc_hybrid: {
        suite: 'Ed25519+ML-DSA-65',
        ed25519_status: 'VERIFIED',
        ml_dsa_65_status: 'MISSING',
      },
    }),
    'MISSING',
  );
  assert.equal(
    agi.deriveEvidencePqcHybridStatus({
      pqc_hybrid: {
        suite: 'Ed25519+ML-DSA-65',
        ed25519_status: 'REVOKED',
        ml_dsa_65_status: 'VERIFIED',
      },
    }),
    'REVOKED',
  );
  assert.deepEqual(agi.deriveEvidenceProvenanceStatus(undefined), {
    c2pa: 'MISSING',
    rekor: 'MISSING',
  });

  const o06Digest = `sha256:${'a1b2c3d4'.repeat(8)}`;
  const validO06Snap = structuredClone(validSnap);
  validO06Snap.evaluation.checklist_o06 = {
    schema_version: agi.USF_AGI_CHECKLIST_O06_SCHEMA,
    total_items: 48,
    verified_items: 48,
    open_gap_items: 0,
    missing_items: 0,
    blocked_items: 0,
    freeze_gate: 'FREEZE_NOT_AUTHORIZED',
    all_domains_present: true,
    open_gaps: [],
    report_jcs_digest: o06Digest,
  };
  validO06Snap.evaluation.formal_invariants[0].attestation = {
    pqc_hybrid: {
      suite: 'Ed25519+ML-DSA-65',
      ed25519_status: 'VERIFIED',
      ml_dsa_65_status: 'VERIFIED',
      ed25519_key_id: 'ed25519:intra-root-01',
      ml_dsa_65_key_id: 'mldsa65:intra-pqc-01',
    },
    provenance: {
      c2pa_status: 'VERIFIED',
      c2pa_manifest_id: 'urn:uuid:c2pa-intra-001',
      rekor_status: 'VERIFIED',
      rekor_log_index: 9012,
      rekor_log_id: 'rekor-intra-01',
    },
  };
  validO06Snap.jcs_sha256 = agi.computeUsfAgiJcsSha256(validO06Snap);
  assert.equal(
    agi.evaluateUsfAgiTelemetryJson(
      agi.canonicalizeUsfAgiJcs(validO06Snap),
      '2026-12-28T03:05:00Z',
    ).status,
    'VERIFIED',
    'Snapshot com checklist_o06 (48/48) e attestation PQC/C2PA/Rekor válidos deve ser VERIFIED',
  );

  const illegalFreezeO06 = structuredClone(validO06Snap);
  illegalFreezeO06.evaluation.checklist_o06 = {
    ...validO06Snap.evaluation.checklist_o06,
    verified_items: 47,
    open_gap_items: 1,
    open_gaps: ['O-05'],
    freeze_gate: 'AUTHORIZED',
  };
  illegalFreezeO06.jcs_sha256 = agi.computeUsfAgiJcsSha256(illegalFreezeO06);
  assert.equal(
    agi.evaluateUsfAgiTelemetryJson(
      agi.canonicalizeUsfAgiJcs(illegalFreezeO06),
      '2026-12-28T03:05:00Z',
    ).status,
    'INVALID',
    'Trava O-06 deve rejeitar freeze_gate=AUTHORIZED quando verified_items < 48',
  );

  for (const token of [
    'agi-evidence-pqc-hybrid',
    'agi-evidence-c2pa',
    'agi-evidence-rekor',
    'Ed25519 + ML-DSA-65',
    'agi-checklist-o06-card',
    'agi-checklist-o06-score',
    'agi_checklist_o06.py',
    'btn-inspect-evidence-O06-48',
  ]) {
    assert.ok(
      agiStudioSrc.includes(token),
      `components/usf-agi-studio.tsx deve conter "${token}" para PQC/C2PA/Rekor e card O-06 (48/48)`,
    );
  }
});

test('USF Telemetria Viva: componente compartilhado <Digest compact> nos campos jcs_sha256 e evidence_digest sem reticências copiáveis', () => {
  const uiSrc = readFileSync(join(root, 'components/ui.tsx'), 'utf8');
  assert.ok(
    uiSrc.includes('export interface DigestProps'),
    'components/ui.tsx deve exportar DigestProps com suporte a compact',
  );
  assert.match(
    uiSrc,
    /export interface DigestProps[\s\S]*?\bcompact\?:\s*boolean;/,
    'DigestProps deve declarar a prop opcional compact?: boolean',
  );
  assert.ok(
    uiSrc.includes('export function Digest('),
    'components/ui.tsx deve exportar o componente compartilhado Digest',
  );
  assert.ok(
    uiSrc.includes('digest-compact') && uiSrc.includes('data-compact'),
    'Digest deve aplicar classe digest-compact e atributo data-compact no modo compacto',
  );

  const baseCss = readFileSync(join(root, 'app/base.css'), 'utf8');
  assert.ok(
    baseCss.includes('.digest-compact') && baseCss.includes('.digest-compact .digest'),
    'app/base.css deve estilizar .digest-compact para células de tabela estreitas e KPIs',
  );
  const digestCompactMatch = baseCss.match(/\.digest-compact\s+\.digest\s*\{([^}]+)\}/);
  assert.ok(
    digestCompactMatch,
    'app/base.css deve declarar o bloco CSS .digest-compact .digest',
  );
  const digestCompactBody = digestCompactMatch[1];
  for (const fontDecl of digestCompactBody.matchAll(/font-size\s*:\s*([^;]+)/gi)) {
    for (const pxMatch of fontDecl[1].matchAll(/(\d+(?:\.\d+)?)px/gi)) {
      const px = Number(pxMatch[1]);
      assert.ok(
        px >= 13,
        `.digest-compact .digest em app/base.css não pode usar font-size < 13px (encontrado: ${fontDecl[0].trim()})`,
      );
    }
  }
  for (const spacingDecl of digestCompactBody.matchAll(
    /\b(?:padding(?:-(?:top|right|bottom|left))?|gap|margin(?:-(?:top|right|bottom|left))?)\s*:\s*([^;]+)/gi,
  )) {
    for (const pxMatch of spacingDecl[1].matchAll(/(\d+(?:\.\d+)?)px/gi)) {
      const px = Number(pxMatch[1]);
      assert.equal(
        px % 4,
        0,
        `.digest-compact .digest em app/base.css não pode usar espaçamento fora de múltiplos de 4px (encontrado: ${spacingDecl[0].trim()})`,
      );
    }
  }

  const usfPageSrc = readFileSync(join(root, 'app/usf/page.tsx'), 'utf8');
  assert.match(
    usfPageSrc,
    /import\s*\{[\s\S]*?\bDigest\b[\s\S]*?\}\s*from\s*'@\/components\/ui'/,
    'app/usf/page.tsx deve importar Digest de @/components/ui',
  );
  assert.deepEqual(
    auditIntraSurfaceContracts(usfPageSrc, 'app/usf/page.tsx').filter(v => v.rule === 'digestSlice'),
    [],
    'app/usf/page.tsx não pode truncar digests manualmente com .slice(...)...',
  );
  assert.match(
    usfPageSrc,
    /<Digest\s+value=\{verifiedTelemetry\.snapshot\.jcs_sha256\}\s+compact\s*\/>/,
    'app/usf/page.tsx deve renderizar jcs_sha256 com <Digest value={verifiedTelemetry.snapshot.jcs_sha256} compact />',
  );
  assert.match(
    usfPageSrc,
    /<Digest\s+value=\{gate\.evidence_digest\}\s+compact\s*\/>/,
    'app/usf/page.tsx deve renderizar evidence_digest com <Digest value={gate.evidence_digest} compact />',
  );

  const agiStudioSrc = readFileSync(join(root, 'components/usf-agi-studio.tsx'), 'utf8');
  assert.match(
    agiStudioSrc,
    /import\s*\{[\s\S]*?\bDigest\b[\s\S]*?\}\s*from\s*'@\/components\/ui'/,
    'components/usf-agi-studio.tsx deve importar Digest de @/components/ui',
  );
  assert.equal(
    /evidence_digest\.slice\([^)]*\)\s*\}\.\.\./.test(agiStudioSrc),
    false,
    'components/usf-agi-studio.tsx não pode truncar evidence_digest com .slice(...) seguido de reticências literais',
  );
  assert.equal(
    /agievm_replay_digest\.slice\([^)]*\)\s*\}\.\.\./.test(agiStudioSrc),
    false,
    'components/usf-agi-studio.tsx não pode truncar agievm_replay_digest com .slice(...) seguido de reticências literais',
  );
  assert.match(
    agiStudioSrc,
    /<Digest\s+value=\{gate\.evidence_digest\}\s+compact\s*\/>/,
    'components/usf-agi-studio.tsx deve renderizar evidence_digest com <Digest value={gate.evidence_digest} compact />',
  );
  assert.match(
    agiStudioSrc,
    /<Digest\s+value=\{m\.agievm_replay_digest\}\s+compact\s*\/>/,
    'components/usf-agi-studio.tsx deve renderizar agievm_replay_digest com <Digest value={m.agievm_replay_digest} compact />',
  );
});

test('USF P7 (/usf): 6 sub-abas migradas para @radix-ui/react-tabs e :focus-visible em .usf-tab e .usf-dag-node', () => {
  const usfPageSrc = readFileSync(join(root, 'app/usf/page.tsx'), 'utf8');
  const devCss = readFileSync(join(root, 'app/development.css'), 'utf8');

  // 1. Ausência total de barras secundárias manuais <div className="usf-filters" role="tablist">
  assert.equal(
    /<div\s+className="usf-filters"\s+role="tablist"/.test(usfPageSrc),
    false,
    'apps/arkhe-intra/app/usf/page.tsx não deve conter <div className="usf-filters" role="tablist"> manual',
  );

  // 2. Importação de @radix-ui/react-tabs e uso de Tabs.Root / Tabs.List / Tabs.Trigger / Tabs.Content nas 6 sub-seções
  assert.ok(
    usfPageSrc.includes("import * as Tabs from '@radix-ui/react-tabs'"),
    'apps/arkhe-intra/app/usf/page.tsx deve importar @radix-ui/react-tabs',
  );

  const expectedSubTabLabels = [
    'Abas de inspeção de execução',
    'Abas do Policy & Mount Manager',
    'Abas de Artefatos e Evidências',
    'Abas do Executor de Conformidade',
    'Abas de Trust e Identidade',
    'Abas do Protocolo IPC/RPC',
  ];

  for (const label of expectedSubTabLabels) {
    assert.match(
      usfPageSrc,
      new RegExp(`<Tabs\\.List[^>]*aria-label="${label.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}"`),
      `apps/arkhe-intra/app/usf/page.tsx deve renderizar <Tabs.List> para "${label}"`,
    );
  }

  assert.ok(
    (usfPageSrc.match(/<Tabs\.Root\b/g) || []).length >= 6,
    'apps/arkhe-intra/app/usf/page.tsx deve usar <Tabs.Root> nas 6 sub-seções',
  );
  assert.ok(
    (usfPageSrc.match(/<Tabs\.List\b/g) || []).length >= 6,
    'apps/arkhe-intra/app/usf/page.tsx deve usar <Tabs.List> nas 6 sub-seções',
  );
  assert.ok(
    (usfPageSrc.match(/<Tabs\.Trigger\b/g) || []).length >= 15,
    'apps/arkhe-intra/app/usf/page.tsx deve usar <Tabs.Trigger> para todas as sub-abas',
  );
  assert.ok(
    (usfPageSrc.match(/<Tabs\.Content\b/g) || []).length >= 18,
    'apps/arkhe-intra/app/usf/page.tsx deve usar <Tabs.Content> para todos os 18 sub-painéis',
  );

  // 3. Preserva a barra principal de 9 visões intacta (sem conflito com PR #3377)
  assert.match(
    usfPageSrc,
    /className="usf-view-tabs"\s+role="tablist"\s+aria-label="Navegação entre as 9 visões do USF P7 Unified Studio"/,
    'Barra principal de 9 visões deve permanecer intacta',
  );

  // 4. :focus-visible explícito em .usf-tab e .usf-dag-node em apps/arkhe-intra/app/development.css
  assert.match(
    devCss,
    /\.usf-tab:focus-visible\s*\{[^}]*outline:\s*3px solid var\(--arkhe-focus-ring\);[^}]*outline-offset:\s*2px/,
    'apps/arkhe-intra/app/development.css deve definir .usf-tab:focus-visible com outline: 3px solid var(--arkhe-focus-ring) e outline-offset: 2px',
  );
  assert.match(
    devCss,
    /\.usf-dag-node:focus-visible\s*\{[^}]*outline:\s*3px solid var\(--arkhe-focus-ring\);[^}]*outline-offset:\s*2px/,
    'apps/arkhe-intra/app/development.css deve definir .usf-dag-node:focus-visible com outline: 3px solid var(--arkhe-focus-ring) e outline-offset: 2px',
  );
});

test('arkhe-intra: todas as chamadas a triggerBlobDownload verificam retorno booleano e digests usam <Digest compact>', () => {
  // 1. Auto-verificação negativa do helper estático (garante que regressões reais falham)
  const syntheticBad = [
    'function badExport() {',
    "  triggerBlobDownload('{}', 'application/json', 'bad.json');",
    "  downloadPrivateKey('-----BEGIN PRIVATE KEY-----');",
    "  const url = URL.createObjectURL(new Blob(['x']));",
    '}',
    '<CopyButton value="x" onCopySuccess={() => setAnn("ok")} />',
    '<td>{gate.evidence_digest.slice(0, 22)}...</td>',
  ].join('\n');
  const syntheticViolations = auditIntraSurfaceContracts(syntheticBad, 'synthetic.tsx');
  assert.deepEqual(
    syntheticViolations.map(v => v.rule).sort(),
    ['copyButtonError', 'digestSlice', 'downloadPrivateKey', 'inlineCreateObjectUrl', 'triggerBlobDownload'],
    'auditIntraSurfaceContracts deve detectar chamadas sem retorno, URL.createObjectURL inline, CopyButton sem onCopyError e digest.slice(...)...',
  );

  // 2. Varredura transversal em toda a árvore apps/arkhe-intra/{app,components,lib}
  const sourceFiles = [
    ...collectIntraSourceFiles(join(root, 'app')),
    ...collectIntraSourceFiles(join(root, 'components')),
    ...collectIntraSourceFiles(join(root, 'lib')),
  ];
  assert.ok(sourceFiles.length > 0, 'apps/arkhe-intra deve conter arquivos de código em app/, components/ e lib/');

  const allViolations = [];
  const rootPrefixLen = root.endsWith('/') ? root.length : root.length + 1;
  for (const file of sourceFiles) {
    const relPath = file.slice(rootPrefixLen);
    const src = readFileSync(file, 'utf8');
    allViolations.push(...auditIntraSurfaceContracts(src, relPath));
  }

  assert.deepEqual(
    allViolations,
    [],
    `Violações de contrato de superfície em apps/arkhe-intra:\n${allViolations
      .map(v => `- [${v.rule}] ${v.file}:${v.line} -> ${v.snippet}`)
      .join('\n')}`,
  );

  // 2b. Verificação consumidora: downloadPrivateKey delega a triggerBlobDownload e /registro + /recuperar tratam retorno false em modo fail-closed
  const credentialKeysSrc = readFileSync(join(root, 'lib/credential-keys.ts'), 'utf8');
  assert.match(
    credentialKeysSrc,
    /import\s*\{[^}]*\btriggerBlobDownload\b[^}]*\}\s*from\s*['"]@arkhe\/offline-web-policy\/blob-download['"]/,
    'lib/credential-keys.ts deve importar triggerBlobDownload de @arkhe/offline-web-policy/blob-download',
  );
  assert.match(
    credentialKeysSrc,
    /export\s+function\s+downloadPrivateKey\s*\(\s*value:\s*string\s*\)\s*:\s*boolean\s*\{[\s\S]*?return\s+triggerBlobDownload\(\s*value,\s*'application\/x-pem-file',\s*'arkhe-signing-key\.private\.pem',?\s*\)/,
    'downloadPrivateKey deve retornar o booleano de triggerBlobDownload para arkhe-signing-key.private.pem',
  );
  assert.equal(
    credentialKeysSrc.includes('URL.revokeObjectURL('),
    false,
    'lib/credential-keys.ts não deve chamar URL.revokeObjectURL inline; delegar a triggerBlobDownload',
  );

  const registroSrc = readFileSync(join(root, 'app/registro/page.tsx'), 'utf8');
  assert.match(
    registroSrc,
    /const\s+(\w+)\s*=\s*downloadPrivateKey\(\s*signingKey\.privatePem\s*\)[\s\S]*?if\s*\(\s*!\1\s*\)\s*\{[\s\S]*?setError\([\s\S]*?return;[\s\S]*?\}[\s\S]*?setDownloaded\(true\)/,
    'app/registro/page.tsx deve verificar o booleano de downloadPrivateKey e manter downloaded=false com erro explícito quando falhar',
  );

  const recuperarSrc = readFileSync(join(root, 'app/recuperar/page.tsx'), 'utf8');
  assert.match(
    recuperarSrc,
    /const\s+(\w+)\s*=\s*downloadPrivateKey\(\s*signingKey\.privatePem\s*\)[\s\S]*?if\s*\(\s*!\1\s*\)\s*\{[\s\S]*?setError\([\s\S]*?return;[\s\S]*?\}[\s\S]*?setSaved\(true\)/,
    'app/recuperar/page.tsx deve verificar o booleano de downloadPrivateKey e manter saved=false com erro explícito quando falhar',
  );

  // 3. Verificações específicas de UsfAgiStudio (agiExportFeedback, <Digest compact>, onCopyError)
  const agiStudioSrc = readFileSync(join(root, 'components/usf-agi-studio.tsx'), 'utf8');
  assert.match(
    agiStudioSrc,
    /export\s+type\s+AgiExportFeedback\s*=/,
    'usf-agi-studio.tsx deve exportar o tipo AgiExportFeedback',
  );
  assert.match(
    agiStudioSrc,
    /const\s+downloaded\s*=\s*triggerBlobDownload\(/,
    'handleExportAgiJcs em usf-agi-studio.tsx deve capturar e verificar o booleano retornado por triggerBlobDownload',
  );
  assert.match(
    agiStudioSrc,
    /if\s*\(\s*!downloaded\s*\)[\s\S]*?setAgiExportFeedback\(\s*\{\s*kind:\s*'err'/,
    'handleExportAgiJcs deve sinalizar erro fail-closed em agiExportFeedback quando triggerBlobDownload retornar false',
  );
  assert.match(
    agiStudioSrc,
    /<Digest\s+value=\{gate\.evidence_digest\}\s+compact\s*\/>/,
    'Tabela ActionGate em usf-agi-studio.tsx deve usar <Digest value={gate.evidence_digest} compact />',
  );
  assert.match(
    agiStudioSrc,
    /<Digest\s+value=\{m\.agievm_replay_digest\}\s+compact\s*\/>/,
    'Tabela ModelRegistry em usf-agi-studio.tsx deve usar <Digest value={m.agievm_replay_digest} compact />',
  );
  const agiCopyButtons = extractCopyButtonTags(agiStudioSrc);
  assert.equal(
    agiCopyButtons.length,
    2,
    'Inspetor de Evidência em usf-agi-studio.tsx deve renderizar 2 CopyButton',
  );
  for (const { tag, line } of agiCopyButtons) {
    assert.match(
      tag,
      /\bonCopyError\s*=\s*\{[\s\S]*?setEvidenceCopyFeedback\(/,
      `CopyButton em usf-agi-studio.tsx:${line} deve atualizar evidenceCopyFeedback em onCopyError`,
    );
  }

  // 4. Verificação consumidora: falha de exportação em E02Verifier é exibida dentro do E02ResultDialog (acima do backdrop) com role="alert"
  const e02VerifierSrc = readFileSync(join(root, 'components/e02-verifier.tsx'), 'utf8');
  assert.match(
    e02VerifierSrc,
    /<E02ResultDialog\b[\s\S]*?\bexportError=\{error\}/,
    'e02-verifier.tsx deve propagar o estado error via exportError={error} para E02ResultDialog para não ficar oculto atrás do backdrop',
  );
  const e02DialogSrc = readFileSync(join(root, 'components/e02-result-dialog.tsx'), 'utf8');
  assert.match(
    e02DialogSrc,
    /<dialog\b[\s\S]*?\{exportError\s*\?[\s\S]*?role="alert"[\s\S]*?\{exportError\}[\s\S]*?<\/dialog>/,
    'e02-result-dialog.tsx deve renderizar exportError com role="alert" dentro de <dialog> para permanecer visível acima do backdrop',
  );
});

test('Contrato SEO: todas as rotas em sitemap.ts têm metadata própria (canonical autorreferente, title <= 60) e index.html publica JSON-LD WebApplication', () => {
  const sitemapSrc = readFileSync(join(root, 'app/sitemap.ts'), 'utf8');
  const sitemapRoutes = [...sitemapSrc.matchAll(/\$\{BASE_URL\}(\/[^`'"\s}]*)/g)].map(m => m[1]);
  assert.ok(sitemapRoutes.length >= 2, 'app/sitemap.ts deve declarar rotas indexáveis');

  function extractRouteMetadataSource(routePath) {
    const dir = routePath === '/' ? join(root, 'app') : join(root, 'app', routePath.slice(1));
    const candidates = [join(dir, 'page.tsx'), join(dir, 'layout.tsx')].filter(p => existsSync(p));
    for (const candidate of candidates) {
      const src = readFileSync(candidate, 'utf8');
      if (/export\s+const\s+metadata\b/.test(src)) {
        return { file: candidate, src };
      }
    }
    return null;
  }

  for (const routePath of sitemapRoutes) {
    const meta = extractRouteMetadataSource(routePath);
    assert.ok(meta, `Rota ${routePath} de sitemap.ts deve exportar metadata própria em page.tsx ou layout.tsx`);

    const canonicalMatch = meta.src.match(/alternates\s*:\s*\{\s*canonical\s*:\s*['"]([^'"]+)['"]/);
    assert.ok(canonicalMatch, `Rota ${routePath} (${meta.file}) deve declarar alternates.canonical`);
    const canonical = canonicalMatch[1];
    assert.equal(
      canonical,
      routePath,
      `Rota ${routePath} (${meta.file}) deve declarar alternates.canonical autorreferente igual a '${routePath}', obtido '${canonical}'`,
    );
    if (routePath !== '/') {
      assert.notEqual(
        canonical,
        '/',
        `Sub-rota ${routePath} (${meta.file}) não pode reutilizar canonical '/'`,
      );
    }

    const stringTitleMatch = meta.src.match(/\btitle\s*:\s*['"]([^'"]+)['"]/);
    const objectTitleMatch = meta.src.match(/\btitle\s*:\s*\{[^}]*\bdefault\s*:\s*['"]([^'"]+)['"]/s);
    const resolvedTitle = stringTitleMatch?.[1] ?? objectTitleMatch?.[1] ?? '';
    assert.ok(resolvedTitle.length > 0, `Rota ${routePath} (${meta.file}) deve declarar title não vazio`);
    assert.ok(
      resolvedTitle.length <= 60,
      `Rota ${routePath} (${meta.file}) deve manter title <= 60 chars (atual: ${resolvedTitle.length}: "${resolvedTitle}")`,
    );

    assert.match(
      meta.src,
      /\bdescription\s*:\s*['"][^'"]+['"]/,
      `Rota ${routePath} (${meta.file}) deve declarar description específica`,
    );
  }

  for (const relHtml of ['apps/melodic-lab/src/index.html', 'apps/preflight/src/index.html']) {
    const html = readFileSync(join(repoRoot, relHtml), 'utf8');
    const titleMatch = html.match(/<title>([^<]+)<\/title>/i);
    assert.ok(titleMatch, `${relHtml} deve declarar tag <title>`);
    const titleText = titleMatch[1].trim();
    assert.ok(
      titleText.length > 0 && titleText.length < 60,
      `${relHtml} deve manter <title> com < 60 caracteres (atual: ${titleText.length}: "${titleText}")`,
    );

    const jsonLdMatch = html.match(
      /<script\b[^>]*type=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/i,
    );
    assert.ok(jsonLdMatch, `${relHtml} deve publicar bloco estático <script type="application/ld+json">`);
    const jsonLd = JSON.parse(jsonLdMatch[1].trim());
    assert.equal(jsonLd['@context'], 'https://schema.org', `${relHtml}: JSON-LD @context deve ser https://schema.org`);
    assert.equal(jsonLd['@type'], 'WebApplication', `${relHtml}: JSON-LD @type deve ser WebApplication`);
    assert.ok(typeof jsonLd.name === 'string' && jsonLd.name.length > 0, `${relHtml}: JSON-LD deve declarar name`);
    assert.ok(typeof jsonLd.url === 'string' && jsonLd.url.startsWith('https://'), `${relHtml}: JSON-LD deve declarar url`);
    assert.ok(
      typeof jsonLd.description === 'string' && jsonLd.description.length > 0,
      `${relHtml}: JSON-LD deve declarar description`,
    );
  }
});

test('USF P7 conectividade: tabela verdade O(1) de resolveUsfConnectivityTauState degrada VERIFIED -> HOLD offline sem promover estados falhos', () => {
  assert.equal(USF_OFFLINE_HOLD_REASON_CODE, 'CONEXAO_OFFLINE_DADOS_EM_CACHE');

  // Offline + VERIFIED => degradação fail-closed para HOLD com código explícito
  const offlineVerified = resolveUsfConnectivityTauState(false, 'VERIFIED');
  assert.equal(offlineVerified.status, 'HOLD');
  assert.equal(offlineVerified.reasonCode, 'CONEXAO_OFFLINE_DADOS_EM_CACHE');
  assert.equal(offlineVerified.isOnline, false);
  assert.equal(offlineVerified.degradedToHold, true);

  // Online + VERIFIED => mantém VERIFIED sem degradação
  const onlineVerified = resolveUsfConnectivityTauState(true, 'VERIFIED');
  assert.equal(onlineVerified.status, 'VERIFIED');
  assert.equal(onlineVerified.reasonCode, null);
  assert.equal(onlineVerified.isOnline, true);
  assert.equal(onlineVerified.degradedToHold, false);

  // Preserva estados não verificados tanto online quanto offline sem nunca promover para VERIFIED
  const nonVerifiedStatuses = [
    'EXPIRED',
    'INVALID',
    'UNAVAILABLE',
    'FAIL_CLOSED_EXPIRED',
    'FAIL_CLOSED_INVALID',
    'FAIL_CLOSED_MISSING',
    'HOLD',
  ];
  for (const status of nonVerifiedStatuses) {
    for (const isOnline of [true, false]) {
      const resolved = resolveUsfConnectivityTauState(isOnline, status);
      assert.equal(
        resolved.status,
        status,
        `resolveUsfConnectivityTauState(${isOnline}, '${status}') deve preservar '${status}'`,
      );
      assert.notEqual(
        resolved.status,
        'VERIFIED',
        `resolveUsfConnectivityTauState(${isOnline}, '${status}') nunca pode promover para VERIFIED`,
      );
      assert.equal(resolved.reasonCode, null);
      assert.equal(resolved.degradedToHold, false);
      assert.equal(resolved.isOnline, isOnline);
    }
  }

  // Valor desconhecido em runtime => fail-closed para UNAVAILABLE
  const unknownOffline = resolveUsfConnectivityTauState(false, /** @type {any} */ ('UNKNOWN_STATUS'));
  assert.equal(unknownOffline.status, 'UNAVAILABLE');
  assert.equal(unknownOffline.reasonCode, null);
  assert.equal(unknownOffline.degradedToHold, false);
});

test('PWA manifest (app/manifest.ts), ícones em public/icons/ e degradação offline VERIFIED -> HOLD em /usf', async () => {
  const manifestPath = join(root, 'app/manifest.ts');
  assert.equal(
    existsSync(manifestPath),
    true,
    'apps/arkhe-intra/app/manifest.ts deve existir para publicar o manifesto PWA',
  );

  const manifestSrc = readFileSync(manifestPath, 'utf8');
  assert.match(
    manifestSrc,
    /MetadataRoute\.Manifest/,
    'apps/arkhe-intra/app/manifest.ts deve tipar o retorno como MetadataRoute.Manifest',
  );

  const manifestMod = await import(new URL('../app/manifest.ts', import.meta.url));
  assert.equal(
    typeof manifestMod.default,
    'function',
    'apps/arkhe-intra/app/manifest.ts deve exportar função default manifest()',
  );
  const manifestData = manifestMod.default();

  assert.ok(typeof manifestData.name === 'string' && manifestData.name.length > 0, 'manifest.name obrigatório');
  assert.ok(
    typeof manifestData.short_name === 'string' && manifestData.short_name.length > 0,
    'manifest.short_name obrigatório',
  );
  assert.equal(manifestData.start_url, '/', 'manifest.start_url deve ser "/"');
  assert.equal(manifestData.display, 'standalone', 'manifest.display deve ser "standalone"');
  assert.equal(manifestData.lang, 'pt-BR', 'manifest.lang deve ser "pt-BR"');
  assert.equal(
    manifestData.background_color,
    '#fafafa',
    'manifest.background_color deve alinhar ao token --surface light (#fafafa)',
  );
  assert.equal(
    manifestData.theme_color,
    '#004ac6',
    'manifest.theme_color deve alinhar ao token --surface-core-accent (#004ac6)',
  );

  assert.ok(Array.isArray(manifestData.icons) && manifestData.icons.length >= 2, 'manifest.icons deve declarar ícones PWA');
  const iconSizes = new Set(manifestData.icons.map((icon) => icon.sizes));
  assert.ok(iconSizes.has('192x192'), 'manifest.icons deve incluir ícone 192x192');
  assert.ok(iconSizes.has('512x512'), 'manifest.icons deve incluir ícone 512x512');

  for (const icon of manifestData.icons) {
    assert.ok(
      typeof icon.src === 'string' && icon.src.startsWith('/icons/'),
      `ícone PWA deve apontar para /icons/: recebido ${icon.src}`,
    );
    const diskPath = join(root, 'public', icon.src.replace(/^\/+/, ''));
    assert.equal(existsSync(diskPath), true, `ícone referenciado no manifesto deve existir em public/: ${icon.src}`);
    assert.ok(statSync(diskPath).size > 0, `ícone referenciado no manifesto não pode estar vazio: ${icon.src}`);
  }

  // Integração reativa online/offline e banner role="status" em app/usf/page.tsx
  const usfPageSrc = readFileSync(join(root, 'app/usf/page.tsx'), 'utf8');
  assert.ok(
    usfPageSrc.includes('resolveUsfConnectivityTauState'),
    'apps/arkhe-intra/app/usf/page.tsx deve consumir resolveUsfConnectivityTauState',
  );
  assert.match(
    usfPageSrc,
    /addEventListener\(\s*['"]online['"]/,
    'apps/arkhe-intra/app/usf/page.tsx deve registrar listener de evento online',
  );
  assert.match(
    usfPageSrc,
    /addEventListener\(\s*['"]offline['"]/,
    'apps/arkhe-intra/app/usf/page.tsx deve registrar listener de evento offline',
  );
  assert.match(
    usfPageSrc,
    /removeEventListener\(\s*['"]online['"]/,
    'apps/arkhe-intra/app/usf/page.tsx deve limpar listener online no cleanup do useEffect',
  );
  assert.match(
    usfPageSrc,
    /removeEventListener\(\s*['"]offline['"]/,
    'apps/arkhe-intra/app/usf/page.tsx deve limpar listener offline no cleanup do useEffect',
  );
  assert.ok(
    usfPageSrc.includes('role="status"'),
    'apps/arkhe-intra/app/usf/page.tsx deve renderizar banner acessível role="status" para estado offline/HOLD',
  );
  assert.ok(
    usfPageSrc.includes('CONEXAO_OFFLINE_DADOS_EM_CACHE') || usfPageSrc.includes('connectivityTauState.reasonCode'),
    'apps/arkhe-intra/app/usf/page.tsx deve expor o código CONEXAO_OFFLINE_DADOS_EM_CACHE na degradação HOLD',
  );
});

test('UsfAgiStudio: propaga isOnline de app/usf/page.tsx e degrada VERIFIED -> HOLD (CONEXAO_OFFLINE_DADOS_EM_CACHE) ao disparar evento offline sem promover EXPIRED/INVALID/MISSING', () => {
  const usfPageSrc = readFileSync(join(root, 'app/usf/page.tsx'), 'utf8');
  const agiStudioSrc = readFileSync(join(root, 'components/usf-agi-studio.tsx'), 'utf8');

  // Contrato de interface: UsfAgiStudioProps aceita isOnline?: boolean com default true
  assert.match(
    agiStudioSrc,
    /interface UsfAgiStudioProps[\s\S]*?readonly isOnline\?: boolean/,
    'UsfAgiStudioProps deve declarar readonly isOnline?: boolean',
  );
  assert.match(
    agiStudioSrc,
    /isOnline\s*=\s*true/,
    'UsfAgiStudio deve assumir default isOnline = true',
  );

  // Propagacao de isOnline do shell USF P7 para <UsfAgiStudio />
  assert.match(
    usfPageSrc,
    /<UsfAgiStudio[\s\S]*?isOnline=\{isOnline\}/,
    'apps/arkhe-intra/app/usf/page.tsx deve propagar isOnline={isOnline} para <UsfAgiStudio />',
  );

  // Degradacao deterministica O(1) no subpainel AGI
  assert.ok(
    agiStudioSrc.includes('resolveUsfConnectivityTauState'),
    'components/usf-agi-studio.tsx deve importar e consumir resolveUsfConnectivityTauState',
  );
  assert.match(
    agiStudioSrc,
    /resolveUsfConnectivityTauState\(\s*isOnline\s*,\s*telemetryStatus\s*\)/,
    'components/usf-agi-studio.tsx deve derivar agiConnectivityTau via resolveUsfConnectivityTauState(isOnline, telemetryStatus)',
  );
  assert.ok(
    agiStudioSrc.includes('agiConnectivityTau.degradedToHold'),
    'components/usf-agi-studio.tsx deve rebaixar badges/KPIs/exportacao quando agiConnectivityTau.degradedToHold === true',
  );
  assert.ok(
    agiStudioSrc.includes('role="status"'),
    'components/usf-agi-studio.tsx deve renderizar aviso acessivel role="status" quando offline',
  );
  assert.equal(
    agiStudioSrc.includes('usf-badge--ok'),
    false,
    'components/usf-agi-studio.tsx nao deve emitir classe usf-badge--ok',
  );

  // Simulacao de window.dispatchEvent(new Event('offline')) sobre snapshot AGI VERIFIED e estados falhos
  const fakeWindow = new EventTarget();
  let observedOnline = true;
  const onOffline = () => {
    observedOnline = false;
  };
  const onOnline = () => {
    observedOnline = true;
  };
  fakeWindow.addEventListener('offline', onOffline);
  fakeWindow.addEventListener('online', onOnline);

  const beforeOffline = resolveUsfConnectivityTauState(observedOnline, 'VERIFIED');
  assert.equal(beforeOffline.status, 'VERIFIED');
  assert.equal(beforeOffline.degradedToHold, false);

  fakeWindow.dispatchEvent(new Event('offline'));
  const afterOffline = resolveUsfConnectivityTauState(observedOnline, 'VERIFIED');
  assert.equal(afterOffline.status, 'HOLD');
  assert.equal(afterOffline.reasonCode, 'CONEXAO_OFFLINE_DADOS_EM_CACHE');
  assert.equal(afterOffline.degradedToHold, true);

  for (const nonVerified of ['EXPIRED', 'INVALID', 'MISSING', 'FAIL_CLOSED_MISSING']) {
    const offlineState = resolveUsfConnectivityTauState(observedOnline, nonVerified);
    assert.equal(offlineState.status, nonVerified);
    assert.notEqual(offlineState.status, 'VERIFIED');
    assert.equal(offlineState.degradedToHold, false);
  }

  fakeWindow.dispatchEvent(new Event('online'));
  for (const nonVerified of ['EXPIRED', 'INVALID', 'MISSING', 'FAIL_CLOSED_MISSING']) {
    const onlineState = resolveUsfConnectivityTauState(observedOnline, nonVerified);
    assert.equal(onlineState.status, nonVerified);
    assert.notEqual(onlineState.status, 'VERIFIED');
    assert.equal(onlineState.degradedToHold, false);
  }

  fakeWindow.removeEventListener('offline', onOffline);
  fakeWindow.removeEventListener('online', onOnline);
});

test('downloadPrivateKey delega para triggerBlobDownload retornando boolean e /registro + /recuperar são fail-closed', () => {
  const credKeysSrc = readFileSync(join(root, 'lib/credential-keys.ts'), 'utf8');
  assert.doesNotMatch(
    credKeysSrc,
    /URL\.createObjectURL\(/,
    'apps/arkhe-intra/lib/credential-keys.ts não deve usar URL.createObjectURL inline',
  );
  assert.doesNotMatch(
    credKeysSrc,
    /URL\.revokeObjectURL\(/,
    'apps/arkhe-intra/lib/credential-keys.ts não deve usar URL.revokeObjectURL inline',
  );
  assert.match(
    credKeysSrc,
    /import\s*\{\s*triggerBlobDownload\s*\}\s*from\s*['"]@arkhe\/offline-web-policy\/blob-download['"]/,
    'apps/arkhe-intra/lib/credential-keys.ts deve importar triggerBlobDownload de @arkhe/offline-web-policy/blob-download',
  );
  assert.match(
    credKeysSrc,
    /export\s+function\s+downloadPrivateKey\s*\(\s*value:\s*string\s*\)\s*:\s*boolean\s*\{[\s\S]*?return\s+triggerBlobDownload\(\s*value\s*,\s*['"]application\/x-pem-file['"]\s*,\s*['"]arkhe-signing-key\.private\.pem['"]\s*\)\s*;/,
    'downloadPrivateKey(value: string): boolean deve delegar diretamente para triggerBlobDownload',
  );

  // Garantir ausência de URL.createObjectURL( em toda a árvore apps/arkhe-intra/{lib,app}
  const collectCodeFiles = (dir) => {
    const out = [];
    for (const entry of readdirSync(dir)) {
      const full = join(dir, entry);
      if (statSync(full).isDirectory()) out.push(...collectCodeFiles(full));
      else if (/\.(?:ts|tsx|js|mjs)$/.test(full)) out.push(full);
    }
    return out;
  };
  for (const file of [...collectCodeFiles(join(root, 'lib')), ...collectCodeFiles(join(root, 'app'))]) {
    const src = readFileSync(file, 'utf8');
    assert.doesNotMatch(
      src,
      /URL\.createObjectURL\(/,
      `${file.slice(root.length + 1)} não deve usar URL.createObjectURL( inline`,
    );
  }

  // /registro: só chama setDownloaded(true) quando ok === true e chama setError(...) em pt-BR quando false
  const registroSrc = readFileSync(join(root, 'app/registro/page.tsx'), 'utf8');
  assert.match(
    registroSrc,
    /const\s+ok\s*=\s*downloadPrivateKey\(\s*signingKey\.privatePem\s*\)\s*;\s*if\s*\(\s*!ok\s*\)\s*\{\s*setError\(\s*['"][^'"]*Não foi possível baixar[^'"]*['"]\s*\)\s*;\s*return\s*;\s*\}\s*setError\(\s*['"]['"]\s*\)\s*;\s*setDownloaded\(\s*true\s*\)\s*;/,
    'apps/arkhe-intra/app/registro/page.tsx deve verificar ok = downloadPrivateKey(signingKey.privatePem), emitir erro pt-BR em setError quando false e só chamar setDownloaded(true) quando true',
  );

  // /recuperar: só chama setSaved(true) quando ok === true e chama setError(...) em pt-BR quando false
  const recuperarSrc = readFileSync(join(root, 'app/recuperar/page.tsx'), 'utf8');
  assert.match(
    recuperarSrc,
    /const\s+ok\s*=\s*downloadPrivateKey\(\s*signingKey\.privatePem\s*\)\s*;\s*if\s*\(\s*!ok\s*\)\s*\{\s*setError\(\s*['"][^'"]*Não foi possível baixar[^'"]*['"]\s*\)\s*;\s*return\s*;\s*\}\s*setError\(\s*['"]['"]\s*\)\s*;\s*setSaved\(\s*true\s*\)\s*;/,
    'apps/arkhe-intra/app/recuperar/page.tsx deve verificar ok = downloadPrivateKey(signingKey.privatePem), emitir erro pt-BR em setError quando false e só chamar setSaved(true) quando true',
  );
});

test('public/offline/app.mjs delega #download para blob-download.mjs compartilhado, atualiza sw.js e emite erro em #status quando download falha', async () => {
  const offlineDir = join(root, 'public/offline');
  const blobDownloadPath = join(offlineDir, 'blob-download.mjs');
  const appPath = join(offlineDir, 'app.mjs');
  const swPath = join(offlineDir, 'sw.js');

  assert.equal(existsSync(blobDownloadPath), true, 'public/offline/blob-download.mjs deve existir');
  const blobDownloadSrc = readFileSync(blobDownloadPath, 'utf8');
  assert.ok(blobDownloadSrc.length > 0 && blobDownloadSrc.length <= 4096, 'public/offline/blob-download.mjs deve ser enxuto (<= 4096 B)');
  assert.doesNotMatch(blobDownloadSrc, /\bfrom\s+['"]node:|require\(|process\.|\bBuffer\b/, 'public/offline/blob-download.mjs não pode depender de APIs Node');

  const distBrowserPath = join(repoRoot, 'packages/offline-web-policy/dist/blob-download.browser.mjs');
  if (existsSync(distBrowserPath)) {
    assert.equal(
      blobDownloadSrc,
      readFileSync(distBrowserPath, 'utf8'),
      'public/offline/blob-download.mjs deve permanecer sincronizado com packages/offline-web-policy/dist/blob-download.browser.mjs',
    );
  }

  const appSrc = readFileSync(appPath, 'utf8');
  assert.match(
    appSrc,
    /import\s*\{\s*triggerBlobDownload\s*\}\s*from\s*['"]\.\/blob-download\.mjs['"]/,
    'public/offline/app.mjs deve importar triggerBlobDownload de ./blob-download.mjs',
  );
  assert.doesNotMatch(appSrc, /URL\.createObjectURL\(/, 'public/offline/app.mjs não deve chamar URL.createObjectURL inline');
  assert.doesNotMatch(appSrc, /URL\.revokeObjectURL\(/, 'public/offline/app.mjs não deve chamar URL.revokeObjectURL inline');
  assert.deepEqual(
    auditIntraSurfaceContracts(appSrc, 'public/offline/app.mjs'),
    [],
    'public/offline/app.mjs deve satisfazer auditIntraSurfaceContracts sem violações',
  );

  const swSrc = readFileSync(swPath, 'utf8');
  assert.ok(
    swSrc.includes("'/offline/blob-download.mjs'"),
    'public/offline/sw.js deve incluir /offline/blob-download.mjs na lista ASSETS do cache offline',
  );
  assert.match(
    swSrc,
    /const\s+CACHE\s*=\s*'arkhe-intra-offline-v(?:[3-9]|\d{2,})'/,
    'public/offline/sw.js deve versionar o cache offline (>= v3) ao incluir /offline/blob-download.mjs',
  );

  // Teste comportamental executável do handler #download (sucesso e falha -> feedback #status)
  const makeEl = (extra = {}) => {
    const listeners = new Map();
    const attrs = new Map();
    return {
      hidden: false,
      disabled: false,
      textContent: '',
      value: '',
      dataset: {},
      style: {},
      files: [],
      onclick: null,
      addEventListener(type, fn) { listeners.set(type, fn); },
      getListener(type) { return listeners.get(type); },
      setAttribute(name, value) { attrs.set(name, String(value)); },
      getAttribute(name) { return attrs.get(name) ?? null; },
      replaceChildren() {},
      append() {},
      after() {},
      remove() {},
      focus() {},
      ...extra,
    };
  };

  const statusEl = makeEl();
  const resultEl = makeEl({ hidden: true });
  const checksEl = makeEl();
  const detailsEl = makeEl();
  const formEl = makeEl();
  const verifyBtn = makeEl();
  const evidenceInput = makeEl();
  const trustInput = makeEl();
  const clearTrustBtn = makeEl({ hidden: true });
  const downloadBtn = makeEl();
  const printBtn = makeEl();
  const prepareBtn = makeEl();
  const offlineStatusEl = makeEl();

  const selectors = {
    '#status': statusEl,
    '#result': resultEl,
    '#checks': checksEl,
    '#details': detailsEl,
    '#form': formEl,
    '#verify': verifyBtn,
    '#evidence': evidenceInput,
    '#trust': trustInput,
    '#clear-trust': clearTrustBtn,
    '#download': downloadBtn,
    '#print': printBtn,
    '#prepare': prepareBtn,
    '#offline-status': offlineStatusEl,
  };

  const attachedAnchors = new Set();
  const clickedAnchors = [];
  const mockDocument = {
    querySelector(sel) {
      return selectors[sel] ?? null;
    },
    body: {
      appendChild(node) {
        attachedAnchors.add(node);
        return node;
      },
      removeChild(node) {
        attachedAnchors.delete(node);
        return node;
      },
    },
    createElement(tag) {
      const el = makeEl({
        tagName: tag.toUpperCase(),
        href: '',
        download: '',
        click() {
          clickedAnchors.push({ href: el.getAttribute('href') || el.href, download: el.getAttribute('download') || el.download });
        },
        remove() {
          attachedAnchors.delete(el);
        },
      });
      return el;
    },
  };

  const origDoc = Object.getOwnPropertyDescriptor(globalThis, 'document');
  const origUrl = Object.getOwnPropertyDescriptor(globalThis, 'URL');
  const origSetTimeout = globalThis.setTimeout;

  const scheduled = [];
  const revoked = [];
  let shouldFailCreateObjectUrl = true;

  Object.defineProperty(globalThis, 'document', { value: mockDocument, configurable: true, writable: true });
  Object.defineProperty(globalThis, 'URL', {
    value: {
      createObjectURL() {
        if (shouldFailCreateObjectUrl) {
          throw new Error('createObjectURL blocked');
        }
        return 'blob:offline-laudo-1';
      },
      revokeObjectURL(url) {
        revoked.push(url);
      },
    },
    configurable: true,
    writable: true,
  });
  globalThis.setTimeout = (cb, ms) => {
    scheduled.push({ cb, ms });
    return 1;
  };

  try {
    const mockWasmUrl = `data:text/javascript;base64,${Buffer.from(
      'export default async function init() {}\nexport function blake3_hex() { return "0".repeat(64); }\n',
      'utf8',
    ).toString('base64')}`;
    const mockVerifyUrl = `data:text/javascript;base64,${Buffer.from(
      `export const OFFLINE_EVIDENCE_MAX_BYTES = 1024;\n` +
        `export const OFFLINE_TRUST_MAX_BYTES = 1024;\n` +
        `export async function parseOfflineJsonFile(file) { return JSON.parse(await file.text()); }\n` +
        `export async function verifyBundle() { return { format: 'arkhe-intra/audit-bundle/v1', integrity: 'VERIFIED', state: 'VERIFIED', signatures: 'INCONCLUSIVE', verdict: 'INCONCLUSIVE' }; }\n` +
        `export function describeOfflineVerdictStatus() { return { state: 'ok', message: 'Verificação concluída.', guidance: '' }; }\n`,
      'utf8',
    ).toString('base64')}`;
    const blobDownloadUrl = pathToFileURL(blobDownloadPath).href;
    const rewrittenApp = appSrc
      .replace(/from\s+['"]\/verifier\/arkhe_verify_wasm\.js['"]/, `from '${mockWasmUrl}'`)
      .replace(/from\s+['"]\.\/verify\.mjs['"]/, `from '${mockVerifyUrl}'`)
      .replace(/from\s+['"]\.\/blob-download\.mjs['"]/, `from '${blobDownloadUrl}'`);
    const appDataUrl = `data:text/javascript;base64,${Buffer.from(rewrittenApp, 'utf8').toString('base64')}`;
    await import(appDataUrl);

    // Popula `result` via submit do #form
    evidenceInput.files = [{ size: 12, text: async () => '{"ok":true}' }];
    await formEl.getListener('submit')({ preventDefault() {} });
    assert.equal(statusEl.dataset.state, 'ok');

    // 1. Falha no download -> não lança, atualiza #status com erro em pt-BR
    shouldFailCreateObjectUrl = true;
    assert.doesNotThrow(() => downloadBtn.onclick());
    assert.equal(statusEl.dataset.state, 'error', '#status deve marcar dataset.state = "error" quando download falhar');
    assert.match(statusEl.textContent, /Não foi possível baixar o laudo JSON/i, '#status deve exibir feedback pt-BR de falha no download');
    assert.equal(clickedAnchors.length, 0);

    // 2. Sucesso no download -> dispara clique em arkhe-laudo-offline.json, limpa <a> e agenda revogação
    shouldFailCreateObjectUrl = false;
    statusEl.dataset.state = 'ok';
    statusEl.textContent = 'Verificação concluída.';
    assert.doesNotThrow(() => downloadBtn.onclick());
    assert.equal(statusEl.dataset.state, 'ok', '#status não deve entrar em erro quando download sucede');
    assert.equal(clickedAnchors.length, 1);
    assert.equal(clickedAnchors[0].download, 'arkhe-laudo-offline.json');
    assert.equal(attachedAnchors.size, 0, '<a> deve ser removido após clique');
    assert.equal(scheduled.length, 1);
    scheduled[0].cb();
    assert.deepEqual(revoked, ['blob:offline-laudo-1']);
  } finally {
    globalThis.setTimeout = origSetTimeout;
    if (origDoc) Object.defineProperty(globalThis, 'document', origDoc);
    else delete globalThis.document;
    if (origUrl) Object.defineProperty(globalThis, 'URL', origUrl);
    else delete globalThis.URL;
  }
});

test('offline verifier #download handler fails closed with pt-BR status feedback on Blob/ObjectURL error', async () => {
  const makeMockEl = (tag = 'div') => {
    const listeners = new Map();
    const attrs = new Map();
    return {
      tagName: tag.toUpperCase(),
      hidden: false,
      disabled: false,
      value: '',
      files: [],
      textContent: '',
      href: '',
      download: '',
      dataset: {},
      children: [],
      onclick: null,
      addEventListener(type, fn) {
        listeners.set(type, fn);
      },
      getListener(type) {
        return listeners.get(type);
      },
      setAttribute(name, value) {
        attrs.set(name, String(value));
      },
      getAttribute(name) {
        return attrs.get(name) ?? null;
      },
      replaceChildren() {
        this.children.length = 0;
      },
      append(...nodes) {
        this.children.push(...nodes);
      },
      after() {},
      remove() {},
      focus() {},
      click() {},
    };
  };

  const statusEl = makeMockEl('p');
  const evidenceInput = makeMockEl('input');
  const trustInput = makeMockEl('input');
  const clearTrustButton = makeMockEl('button');
  const formEl = makeMockEl('form');
  const verifyButton = makeMockEl('button');
  const resultEl = makeMockEl('div');
  const checksEl = makeMockEl('dl');
  const detailsEl = makeMockEl('pre');
  const downloadButton = makeMockEl('button');
  const printButton = makeMockEl('button');
  const prepareButton = makeMockEl('button');
  const offlineStatusEl = makeMockEl('p');

  const elements = new Map([
    ['#status', statusEl],
    ['#evidence', evidenceInput],
    ['#trust', trustInput],
    ['#clear-trust', clearTrustButton],
    ['#form', formEl],
    ['#verify', verifyButton],
    ['#result', resultEl],
    ['#checks', checksEl],
    ['#details', detailsEl],
    ['#download', downloadButton],
    ['#print', printButton],
    ['#prepare', prepareButton],
    ['#offline-status', offlineStatusEl],
  ]);

  let clickBehavior = null;
  const createdAnchors = [];
  const mockDocument = {
    querySelector(selector) {
      return elements.get(selector) ?? null;
    },
    createElement(tag) {
      const el = makeMockEl(tag);
      if (tag === 'a') {
        el.click = () => {
          el.clicked = true;
          if (clickBehavior) clickBehavior(el);
        };
        createdAnchors.push(el);
      }
      return el;
    },
  };

  const prevDocument = Object.getOwnPropertyDescriptor(globalThis, 'document');
  const prevNavigator = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
  const prevWindow = Object.getOwnPropertyDescriptor(globalThis, 'window');
  const prevURL = Object.getOwnPropertyDescriptor(globalThis, 'URL');
  const prevBlob = Object.getOwnPropertyDescriptor(globalThis, 'Blob');
  const prevSetTimeout = globalThis.setTimeout;

  const restoreGlobal = (name, descriptor) => {
    if (descriptor) {
      Object.defineProperty(globalThis, name, descriptor);
    } else {
      delete globalThis[name];
    }
  };
  const setGlobal = (name, value) => {
    Object.defineProperty(globalThis, name, {
      value,
      configurable: true,
      writable: true,
    });
  };

  const scheduledTimers = [];
  globalThis.setTimeout = (fn, ms) => {
    scheduledTimers.push({ fn, ms });
    return scheduledTimers.length;
  };
  setGlobal('document', mockDocument);
  setGlobal('navigator', {});
  setGlobal('window', { print() {} });

  try {
    const verifyUrl = pathToFileURL(join(root, 'public/offline/verify.mjs')).href;
    const blobDownloadUrl = pathToFileURL(join(root, 'public/offline/blob-download.mjs')).href;
    const mockWasmUrl = `data:text/javascript;base64,${Buffer.from(
      'export default async function init() {}\nexport function blake3_hex() { return "0".repeat(64); }\n',
      'utf8',
    ).toString('base64')}`;
    const appSource = readFileSync(join(root, 'public/offline/app.mjs'), 'utf8')
      .replace(/from\s+['"]\/verifier\/arkhe_verify_wasm\.js['"]/, `from '${mockWasmUrl}'`)
      .replace(/from\s+['"]\.\/verify\.mjs['"]/, `from '${verifyUrl}'`)
      .replace(/from\s+['"]\.\/blob-download\.mjs['"]/, `from '${blobDownloadUrl}'`);
    const appDataUrl = `data:text/javascript;base64,${Buffer.from(appSource, 'utf8').toString('base64')}`;
    const mod = await import(appDataUrl);

    assert.equal(typeof mod.downloadOfflineReport, 'function', 'public/offline/app.mjs deve exportar downloadOfflineReport');
    assert.equal(typeof downloadButton.onclick, 'function', '#download deve registrar handler onclick');

    const sampleReport = { verdict: 'INCONCLUSIVE', integrity: 'PASS' };

    // 1. Report ausente retorna false sem alterar #status
    statusEl.dataset.state = '';
    statusEl.textContent = '';
    assert.equal(mod.downloadOfflineReport(null, statusEl), false);
    assert.equal(statusEl.dataset.state, '');
    assert.equal(statusEl.textContent, '');

    // 2. URL.createObjectURL ausente -> fail-closed com feedback pt-BR em #status
    setGlobal('URL', {});
    assert.equal(mod.downloadOfflineReport(sampleReport, statusEl), false);
    assert.equal(statusEl.dataset.state, 'error');
    assert.equal(statusEl.textContent, 'Não foi possível baixar o laudo JSON neste navegador.');

    // 3. Blob ausente -> fail-closed com feedback pt-BR em #status
    setGlobal('URL', { createObjectURL: () => 'blob:unused', revokeObjectURL: () => {} });
    setGlobal('Blob', undefined);
    statusEl.dataset.state = '';
    statusEl.textContent = '';
    assert.equal(mod.downloadOfflineReport(sampleReport, statusEl), false);
    assert.equal(statusEl.dataset.state, 'error');
    assert.equal(statusEl.textContent, 'Não foi possível baixar o laudo JSON neste navegador.');

    // Restaurar Blob real
    restoreGlobal('Blob', prevBlob);

    // 4. URL.createObjectURL lançando erro -> fail-closed sem exceção não tratada
    setGlobal('URL', {
      createObjectURL() {
        throw new Error('object url blocked');
      },
      revokeObjectURL() {},
    });
    statusEl.dataset.state = '';
    statusEl.textContent = '';
    assert.doesNotThrow(() => {
      assert.equal(mod.downloadOfflineReport(sampleReport, statusEl), false);
    });
    assert.equal(statusEl.dataset.state, 'error');
    assert.equal(statusEl.textContent, 'Não foi possível baixar o laudo JSON neste navegador.');

    // 5. Falha após criação do ObjectURL (a.click() lança) -> revoga url deterministicamente e atualiza #status
    const revokedOnError = [];
    setGlobal('URL', {
      createObjectURL() {
        return 'blob:offline-fail-click';
      },
      revokeObjectURL(u) {
        revokedOnError.push(u);
      },
    });
    clickBehavior = () => {
      throw new Error('click blocked');
    };
    statusEl.dataset.state = '';
    statusEl.textContent = '';
    assert.doesNotThrow(() => {
      assert.equal(mod.downloadOfflineReport(sampleReport, statusEl), false);
    });
    assert.deepEqual(revokedOnError, ['blob:offline-fail-click']);
    assert.equal(statusEl.dataset.state, 'error');
    assert.equal(statusEl.textContent, 'Não foi possível baixar o laudo JSON neste navegador.');

    // 6. Caminho de sucesso -> baixa, atualiza #status para ok/pt-BR e agenda revokeObjectURL
    const revokedOnSuccess = [];
    setGlobal('URL', {
      createObjectURL() {
        return 'blob:offline-ok';
      },
      revokeObjectURL(u) {
        revokedOnSuccess.push(u);
      },
    });
    clickBehavior = null;
    createdAnchors.length = 0;
    scheduledTimers.length = 0;
    assert.equal(mod.downloadOfflineReport(sampleReport, statusEl), true);
    assert.equal(createdAnchors.length, 1);
    assert.equal(createdAnchors[0].href, 'blob:offline-ok');
    assert.equal(createdAnchors[0].download, 'arkhe-laudo-offline.json');
    assert.equal(createdAnchors[0].clicked, true);
    assert.equal(statusEl.dataset.state, 'ok');
    assert.equal(statusEl.textContent, 'Laudo JSON baixado com sucesso.');
    assert.equal(scheduledTimers.length, 1);
    assert.equal(scheduledTimers[0].ms, 1000);
    scheduledTimers[0].fn();
    assert.deepEqual(revokedOnSuccess, ['blob:offline-ok']);

    // 7. Handler #download.onclick end-to-end após verificação local -> falha fechada quando createObjectURL lança
    const onSubmit = formEl.getListener('submit');
    const validBundle = {
      format: 'arkhe-intra/evidence/v1',
      document: {
        id: 'doc-1',
        revision: 1,
        title: 'Laudo',
        department: 'Gov',
        body: 'Conteúdo',
        authorId: 'author-1',
        digest: '0'.repeat(64),
        state: 'draft',
        signatures: [],
      },
    };
    evidenceInput.files = [{ size: 128, text: async () => JSON.stringify(validBundle) }];
    trustInput.files = [];
    await onSubmit({ preventDefault() {} });

    setGlobal('URL', {
      createObjectURL() {
        throw new Error('restricted download');
      },
      revokeObjectURL() {},
    });
    assert.doesNotThrow(() => downloadButton.onclick());
    assert.equal(statusEl.dataset.state, 'error');
    assert.equal(statusEl.textContent, 'Não foi possível baixar o laudo JSON neste navegador.');
  } finally {
    globalThis.setTimeout = prevSetTimeout;
    restoreGlobal('document', prevDocument);
    restoreGlobal('navigator', prevNavigator);
    restoreGlobal('window', prevWindow);
    restoreGlobal('URL', prevURL);
    restoreGlobal('Blob', prevBlob);
  }
});

test('Cognitive Composer (/assistente): CognitiveStreamEventV1, seletor BitLLM/Ollama fail-closed, DPG S1 REJECTED_UNGROUNDED, citações JCS e WormGraph (NEG)', async () => {
  // 1. Loopback estrito e default fail-closed do seletor de runtime
  assert.equal(isLocalLoopbackUrl('http://127.0.0.1:7778/health'), true);
  assert.equal(isLocalLoopbackUrl('http://127.0.0.1:11434/api/tags'), true);
  assert.equal(isLocalLoopbackUrl('http://studio.localhost:7778/v1/cognitive/stream'), true);
  assert.equal(isLocalLoopbackUrl('http://audit.localhost:11434/api/tags'), true);
  assert.equal(isLocalLoopbackUrl('http://[::1]:7778/health'), true);
  assert.equal(isLocalLoopbackUrl('http://.localhost:7778/health'), false);
  assert.equal(isLocalLoopbackUrl('http://studio.localhost.evil.com:7778/health'), false);
  assert.equal(isLocalLoopbackUrl('http://studio.localhost:3003/vscode'), false);
  assert.equal(isLocalLoopbackUrl('https://api.openai.com/v1/chat'), false);
  assert.equal(isLocalLoopbackUrl('http://0.0.0.0:7778/health'), false);
  assert.throws(() => assertLocalLoopbackUrl('https://evil.example/stream'), /fail-closed/i);

  const initialHealth = createInitialRuntimeHealthMap();
  assert.equal(canDispatchCognitivePrompt(null, initialHealth), false, 'default null deve ser fail-closed');
  assert.equal(
    canDispatchCognitivePrompt('bitllm-local-7778', initialHealth),
    false,
    'runtime selecionado sem health check healthy deve permanecer bloqueado',
  );
  assert.equal(
    canDispatchCognitivePrompt('bitllm-local-7778', {
      ...initialHealth,
      'bitllm-local-7778': { ...initialHealth['bitllm-local-7778'], status: 'healthy' },
    }),
    true,
    'runtime explicitamente selecionado com health check healthy habilita despacho',
  );
  assert.equal(COGNITIVE_RUNTIMES['bitllm-local-7778'].baseUrl, 'http://127.0.0.1:7778');

  // 2. Parser fail-closed para CognitiveStreamEventV1
  const badRuntime = parseCognitiveStreamEvent({ runtime: 'cloud-gpt', type: 'output_delta', delta: 'x' });
  assert.equal(badRuntime.ok, false);
  const badCitation = parseCognitiveStreamEvent({
    runtime: 'bitllm-local-7778',
    type: 'citation',
    jcs_sha256: 'not-a-sha256',
    source_uri: 'arkhe://doc/1',
    signature_status: 'VERIFIED',
  });
  assert.equal(badCitation.ok, false);
  const badDpg = parseCognitiveStreamEvent({
    runtime: 'bitllm-local-7778',
    type: 'dpg_reject',
    code: 'OTHER',
    reason_pt_br: 'motivo',
  });
  assert.equal(badDpg.ok, false);

  // 3. Consumo executável de ReadableStream SSE com todos os eventos discriminados
  const digest = makeTestSha256Digest('citation-jcs-1');
  const parentDigest = makeTestSha256Digest('wormgraph-parent-1');
  const encoder = new TextEncoder();
  const sseChunks = [
    `data: ${JSON.stringify({ runtime: 'bitllm-local-7778', type: 'reasoning_delta', delta: 'Verificando lastro JCS...' })}\n\n`,
    `data: ${JSON.stringify({ runtime: 'bitllm-local-7778', type: 'output_delta', delta: 'Proposta auditável emitida.' })}\n\n`,
    `data: ${JSON.stringify({ runtime: 'bitllm-local-7778', type: 'tool_call', call_id: 'tc-1', tool_name: 'verify_jcs', arguments_jcs: '{}', status: 'executed' })}\n\n`,
    `data: ${JSON.stringify({ runtime: 'bitllm-local-7778', type: 'citation', jcs_sha256: digest, source_uri: 'arkhe://receipts/r-01', signature_status: 'VERIFIED', label: 'Recibo R-01' })}\n\n`,
    `data: ${JSON.stringify({ runtime: 'bitllm-local-7778', type: 'dpg_reject', code: 'REJECTED_UNGROUNDED', reason_pt_br: 'Afirmação sem evidência verificável na política DPG S1.' })}\n\n`,
    `data: ${JSON.stringify({ runtime: 'bitllm-local-7778', type: 'wormgraph_edge', node_id: 'wg-neg-01', parent_jcs_sha256: parentDigest, polarity: 'NEG', label_pt_br: 'Aresta negativa DPG S1' })}\n\n`,
    'data: [DONE]\n\n',
  ];
  const sseStream = new ReadableStream({
    start(controller) {
      for (const chunk of sseChunks) controller.enqueue(encoder.encode(chunk));
      controller.close();
    },
  });

  let state = createInitialTurnState('bitllm-local-7778');
  const consumed = await consumeCognitiveSseStream(sseStream, ev => {
    state = reduceCognitiveStreamState(state, ev);
  });
  assert.equal(consumed.eventsProcessed, 6);
  assert.equal(state.reasoning, 'Verificando lastro JCS...');
  assert.equal(state.output, 'Proposta auditável emitida.');
  assert.equal(state.toolCalls.length, 1);
  assert.equal(state.citations.length, 1);
  assert.equal(state.dpgReject?.code, 'REJECTED_UNGROUNDED');
  assert.equal(filterWormGraphEdges(state.wormgraphEdges, 'NEG').length, 1);
  assert.equal(filterWormGraphEdges(state.wormgraphEdges, 'POS').length, 0);

  const evidencePayload = buildCitationEvidencePayload(state.citations[0], 'req-01');
  assert.equal(evidencePayload.rfc, 'RFC-8785-JCS');
  assert.ok(evidencePayload.canonical_json.includes(digest));

  // 4. Contrato consumidor em app/assistente/page.tsx (falha se deletado)
  const assistenteSrc = readFileSync(join(root, 'app/assistente/page.tsx'), 'utf8');
  assert.equal(
    assistenteSrc.includes('INTELIGÊNCIA / OLLAMA LOCAL'),
    false,
    'app/assistente/page.tsx deve remover o rótulo hardcoded OLLAMA LOCAL',
  );
  assert.equal(
    assistenteSrc.includes("api<AssistantResponse>('assistant'"),
    false,
    'app/assistente/page.tsx deve remover o POST síncrono único api<AssistantResponse>',
  );
  assert.ok(assistenteSrc.includes('cognitive-runtime-selector'), '/assistente deve renderizar seletor de runtime BitLLM/Ollama');
  assert.ok(assistenteSrc.includes('canDispatchCognitivePrompt'), '/assistente deve bloquear envio em modo fail-closed até health check');
  assert.ok(assistenteSrc.includes('composer-reasoning-details'), '/assistente deve renderizar reasoning_delta em <details> colapsável');
  assert.ok(assistenteSrc.includes('composer-citation-badge'), '/assistente deve renderizar selos clicáveis de citações JCS');
  assert.ok(assistenteSrc.includes('id="agi-evidence-inspector"'), '/assistente deve abrir modal agi-evidence-inspector ao clicar em citação');
  assert.ok(assistenteSrc.includes('dpg-s1-reject-banner') && assistenteSrc.includes('DPG · S1'), '/assistente deve renderizar banner vermelho fail-closed DPG · S1 REJECTED_UNGROUNDED');
  assert.ok(
    assistenteSrc.includes('WormGraph (NEG) + Timeline Causal JCS (RFC 8785)'),
    '/assistente deve expor aba/gaveta WormGraph (NEG) + Timeline Causal JCS (RFC 8785)',
  );
});

test('Cognitive Composer (/assistente): agi-evidence-inspector delega retorno de foco ao SlideOverDialog sem evidenceTriggerRef no .map()', () => {
  const assistenteSrc = readFileSync(join(root, 'app/assistente/page.tsx'), 'utf8');
  const slideOverSrc = readFileSync(join(root, 'components/slide-over-dialog.tsx'), 'utf8');

  const citationsMapMatch = assistenteSrc.match(/message\.citations\.map\([\s\S]*?<\/button>/);
  assert.ok(citationsMapMatch, 'app/assistente/page.tsx deve renderizar botões dentro de message.citations.map(...)');
  assert.equal(
    citationsMapMatch[0].includes('ref={evidenceTriggerRef}'),
    false,
    'message.citations.map(...) não deve atribuir ref={evidenceTriggerRef} (sobrescreve .current com a última citação)',
  );
  assert.equal(
    assistenteSrc.includes('evidenceTriggerRef'),
    false,
    'app/assistente/page.tsx não deve reintroduzir evidenceTriggerRef ao delegar retorno de foco ao SlideOverDialog',
  );
  const evidenceDialogMatch = assistenteSrc.match(/<SlideOverDialog[\s\S]*?id="agi-evidence-inspector"[\s\S]*?>/);
  assert.ok(
    evidenceDialogMatch,
    'app/assistente/page.tsx deve renderizar <SlideOverDialog id="agi-evidence-inspector" ...>',
  );
  assert.equal(
    evidenceDialogMatch[0].includes('returnFocusTo={evidenceTriggerRef}'),
    false,
    'SlideOverDialog #agi-evidence-inspector deve delegar o retorno de foco ao SlideOverDialog sem returnFocusTo={evidenceTriggerRef}',
  );
  assert.match(
    slideOverSrc,
    /onOpenAutoFocus=\{[\s\S]*?document\.activeElement[\s\S]*?capturedTriggerRef\.current\s*=/,
    'components/slide-over-dialog.tsx deve capturar document.activeElement em capturedTriggerRef dentro de onOpenAutoFocus',
  );
  assert.match(
    slideOverSrc,
    /onCloseAutoFocus=\{[\s\S]*?capturedTriggerRef\.current[\s\S]*?returnFocusTo\?\.current[\s\S]*?target\.focus\(\)/,
    'components/slide-over-dialog.tsx deve restaurar foco em onCloseAutoFocus usando capturedTriggerRef com returnFocusTo como fallback',
  );
});

test('test_assistant_runtime_selector_reasoning_jcs_citations_and_dpg_s1_banner', async () => {
  const typesSrc = readFileSync(join(root, 'lib/types.ts'), 'utf8');
  const httpSrc = readFileSync(join(root, 'lib/http.mjs'), 'utf8');

  // 1. Contrato de interface AssistantStructuredResponseV1 e ASSISTANT_RUNTIMES em lib/types.ts
  assert.match(
    typesSrc,
    /export\s+type\s+AssistantStructuredResponseV1\s*=\s*\{[\s\S]*?\breasoning\?:\s*string\s*\|\s*null;[\s\S]*?\bcitations\?:\s*readonly\s+AssistantJcsCitation\[\];[\s\S]*?\bdpgStatus\?:/,
    'lib/types.ts deve exportar a interface AssistantStructuredResponseV1 com reasoning, citations e dpgStatus',
  );
  assert.ok(
    typesSrc.includes('BitLLM 127.0.0.1:7778') && typesSrc.includes("endpoint: 'http://127.0.0.1:7778'"),
    'lib/types.ts deve declarar metadados canônicos do runtime BitLLM 127.0.0.1:7778',
  );
  assert.ok(
    typesSrc.includes("label: 'Ollama'"),
    'lib/types.ts deve declarar metadados canônicos do runtime Ollama',
  );

  // 2. Roteamento de runtime em lib/http.mjs e comportamento executável de askBitLlm()
  assert.ok(
    httpSrc.includes("if (runtime === 'bitllm')") && httpSrc.includes('askBitLlm('),
    'lib/http.mjs deve rotear runtime bitllm para askBitLlm() preservando validação fail-closed',
  );

  const { askBitLlm } = await import('../lib/ollama.mjs');
  const originalFetch = globalThis.fetch;
  const prevBitLlmUrl = process.env.ARKHE_BITLLM_URL;
  try {
    // 2a. Resposta estruturada BitLLM com reasoning + citações JCS
    let capturedUrl = '';
    let capturedBody = null;
    globalThis.fetch = async (url, init) => {
      capturedUrl = String(url);
      capturedBody = JSON.parse(String(init?.body || '{}'));
      return new Response(
        JSON.stringify({
          answer: 'Resposta fundamentada via BitLLM.',
          reasoning: 'Etapa 1: verificar evidências JCS.',
          citations: [{ id: 'cit-1', label: 'Norma 01', jcsDigest: makeTestSha256Digest('cit-1') }],
          dpgStatus: 'ACCEPTED',
          dpgStage: 'S1',
          status: 'UNTRUSTED_PROPOSAL',
          tauStatus: 'HIPÓTESE',
          requestId: 'req-bitllm-ok',
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    };
    const okRes = await askBitLlm('Validar política');
    assert.equal(capturedUrl, 'http://127.0.0.1:7778/v1/assistant');
    assert.equal(capturedBody.schemaVersion, 'assistant.structured.v1');
    assert.equal(okRes.runtime, 'bitllm');
    assert.equal(okRes.reasoning, 'Etapa 1: verificar evidências JCS.');
    assert.equal(okRes.citations.length, 1);
    assert.equal(okRes.dpgStatus, 'ACCEPTED');

    // 2b. Resposta BitLLM bloqueada por DPG · S1 REJECTED_UNGROUNDED -> fail-closed
    globalThis.fetch = async () =>
      new Response(
        JSON.stringify({
          answer: '',
          dpgStatus: 'REJECTED_UNGROUNDED',
          dpgStage: 'S1',
          dpgReason: 'Nenhuma citação JCS verificável encontrada.',
          tauStatus: 'VERIFICADO',
          requestId: 'req-dpg-s1-reject',
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      );
    const rejectedRes = await askBitLlm('Pergunta sem lastro');
    assert.equal(rejectedRes.dpgStatus, 'REJECTED_UNGROUNDED');
    assert.equal(rejectedRes.status, 'REJECTED_UNGROUNDED');
    assert.equal(rejectedRes.tauStatus, 'NÃO ENCONTRADO');
    assert.equal(rejectedRes.degraded, true);
    assert.equal(rejectedRes.dpgReason, 'Nenhuma citação JCS verificável encontrada.');

    // 2c. Bloqueio SSRF fail-closed quando ARKHE_BITLLM_URL aponta fora de loopback
    process.env.ARKHE_BITLLM_URL = 'https://evil.example.com:7778';
    await assert.rejects(
      () => askBitLlm('Teste loopback'),
      (err) => err?.status === 500 && /loopback local/i.test(err?.message || ''),
    );
  } finally {
    globalThis.fetch = originalFetch;
    if (prevBitLlmUrl === undefined) delete process.env.ARKHE_BITLLM_URL;
    else process.env.ARKHE_BITLLM_URL = prevBitLlmUrl;
  }
});

test('Standalone App AGI Web (/usf): fail-closed tau != VERIFIED, DPG S1, ActionGate G0..G5, O-06 48/48, Cmd/Ctrl+K e Browser Node sem Tor/WireGuard', async () => {
  const agi = await import('../lib/usf-agi-contract.ts');

  // 1. Fail-closed em tau != VERIFIED (HOLD, EXPIRED, MISSING, INVALID)
  for (const blockedTau of ['HOLD', 'EXPIRED', 'MISSING', 'INVALID']) {
    assert.equal(
      agi.canExecuteAgiAuthorityMutation(blockedTau, 'AUTHORIZED'),
      false,
      `canExecuteAgiAuthorityMutation deve bloquear quando tau=${blockedTau}`,
    );

    const dispatchBlocked = agi.validateAgiDispatchAction({
      actionScope: 'usf://agi/exec/test',
      budgetCostUnits: 5,
      budgetRemainingUnits: 100,
      consentScopeLgpd: 'lgpd:operacao-auditada',
      piiDetected: false,
      gatesPassed: ['G1', 'G2', 'G3', 'G4'],
      safetyVetoActive: false,
      freezeGateStatus: 'AUTHORIZED',
      telemetryTau: blockedTau,
    });
    assert.equal(dispatchBlocked.allowed, false, `Despacho deve falhar fechado quando tau=${blockedTau}`);
    assert.equal(dispatchBlocked.verdict, 'BLOCKED_FAIL_CLOSED');

    const promoBlocked = agi.validateAgiModelPromotion({
      modelId: 'arkhe-agi-v7-hybrid',
      operation: 'promote',
      expressivity: 'Hybrid',
      pendingGatesCount: 0,
      freezeGateStatus: 'AUTHORIZED',
      evidenceDigest: makeTestSha256Digest(`promo:${blockedTau}`),
      telemetryTau: blockedTau,
      o06PassedCount: 48,
    });
    assert.equal(promoBlocked.allowed, false, `Promoção deve falhar fechado quando tau=${blockedTau}`);
    assert.equal(promoBlocked.verdict, 'BLOCKED_FAIL_CLOSED');
  }

  assert.equal(
    agi.canExecuteAgiAuthorityMutation('VERIFIED', agi.USF_AGI_FREEZE_GATE_STATUS),
    false,
    'Freeze Gate NOT_AUTHORIZED deve bloquear mutação mesmo com tau=VERIFIED',
  );
  assert.equal(
    agi.canExecuteAgiAuthorityMutation('VERIFIED', 'AUTHORIZED'),
    true,
    'Apenas tau=VERIFIED e Freeze Gate autorizado habilitam mutação',
  );

  // 2. agi-containment-control bloqueia confirmação sem motivo auditável (>= 12 chars)
  const containmentNoReason = agi.validateAgiContainmentControl({
    action: 'InterruptAuthority',
    targetId: 'node-alpha-01',
    reason: 'curto',
    explicitConfirmation: true,
    graduatedStage: 4,
  });
  assert.equal(containmentNoReason.allowed, false);
  assert.equal(containmentNoReason.verdict, 'VALIDATION_ERROR');
  assert.ok(
    containmentNoReason.errors.some(err => err.includes('12 caracteres')),
    'agi-containment-control deve exigir motivo auditável >= 12 caracteres',
  );

  // 3. DPG S1 REJECTED_UNGROUNDED quando não há citação SHA-256 canônica verificada
  const ungrounded = agi.evaluateDpgS1Grounding({
    prompt: 'Promover candidato sem evidência',
    runtime: 'bitllm_local',
    citations: [],
  });
  assert.equal(ungrounded.verdict, 'REJECTED_UNGROUNDED');
  assert.equal(ungrounded.citationCount, 0);

  const grounded = agi.evaluateDpgS1Grounding({
    prompt: 'Verificar snapshot JCS',
    runtime: 'agievm_replay',
    citations: [
      {
        id: 'cit-1',
        label: 'Snapshot Verificado',
        sourceRef: 'GET /api/usf/snapshot',
        jcsSha256: makeTestSha256Digest('dpg-s1:grounded'),
        signatureProfile: agi.USF_AGI_SIGNATURE_PROFILE,
        c2paRekorRef: 'C2PA / Rekor',
        verified: true,
      },
    ],
  });
  assert.equal(grounded.verdict, 'GROUNDED');
  assert.equal(grounded.citationCount, 1);

  // 4. Funil ActionGate G0..G5 + G_FAIL em modo fail-closed
  const funnelMissing = agi.buildActionGateFunnelG0ToG5(null, 'MISSING', agi.USF_AGI_FREEZE_GATE_STATUS);
  assert.deepEqual(
    funnelMissing.map(s => s.gateId),
    ['G0', 'G1', 'G2', 'G3', 'G4', 'G5', 'G_FAIL'],
    'Funil ActionGate deve expor exatamente G0..G5 + G_FAIL',
  );
  assert.equal(funnelMissing[0].verdict, 'HOLD');
  assert.equal(funnelMissing[funnelMissing.length - 1].verdict, 'BLOCKED');

  // 5. Auditoria O-06 (48/48), 12 Sinais AGITB, Xu-TGR, O-05 e Virtax/Firecracker
  const o06Missing = agi.buildO06ChecklistItems(null, 'MISSING');
  assert.equal(o06Missing.length, 48, 'Checklist O-06 deve conter exatamente 48 itens');
  assert.equal(
    o06Missing.every(item => item.status === 'HOLD'),
    true,
    'Todos os 48 itens O-06 devem falhar fechado para HOLD quando tau != VERIFIED',
  );
  const auditSignals = agi.evaluateAgiAuditSignals(null, 'MISSING');
  assert.equal(auditSignals.agitbSignals.length, 12, 'Devem existir exatamente 12 Sinais AGITB');
  assert.equal(auditSignals.xuTgr.status, 'MISSING');
  assert.equal(auditSignals.o05Repro.status, 'MISSING');
  assert.equal(auditSignals.sandbox.engine, 'Virtax / Firecracker');

  // 6. Paleta Cmd/Ctrl + K cobre 9 visões Foundry + 4 visões AGI + 4 modais fail-closed
  const cmdItems = agi.buildUsfAgiCommandPaletteItems(USF_VIEWS);
  assert.equal(cmdItems.length, 9 + 4 + 4, 'Paleta Cmd/Ctrl+K deve conter 9 Foundry + 4 AGI + 4 Modais');
  const filteredCmd = agi.filterUsfAgiCommandItems(cmdItems, 'ModelRegistry');
  assert.ok(filteredCmd.some(item => item.targetId === 'agi-model-promotion'));

  // 7. Contrato de superfície Web em components/usf-agi-studio.tsx
  const agiStudioSrc = readFileSync(join(root, 'components/usf-agi-studio.tsx'), 'utf8');
  for (const requiredToken of [
    'USF_AGI_BROWSER_NODE_LABEL',
    'USF_AGI_CLAIM_SEPARATION_LABEL',
    'agi-command-palette',
    'Paleta de Comandos (Ctrl+K)',
    'DPG · S1 REJECTED_UNGROUNDED',
    'WormGraph',
    'Funil ActionGate (G0..G5 + G_FAIL / Hold)',
    'Virtax / Firecracker',
    '12 Sinais AGITB',
    'Xu-TGR',
    'O-05',
    'ConfirmDialog',
    'agi-model-promotion-confirm',
  ]) {
    assert.ok(
      agiStudioSrc.includes(requiredToken),
      `components/usf-agi-studio.tsx deve conter "${requiredToken}"`,
    );
  }
  for (const forbiddenBrowserControl of ['Tor/Onion', 'WireGuard', 'wireguard']) {
    assert.equal(
      agiStudioSrc.includes(forbiddenBrowserControl),
      false,
      `Superfície Web Browser Node não pode expor controle "${forbiddenBrowserControl}"`,
    );
  }
  assert.deepEqual(
    auditIntraSurfaceContracts(agiStudioSrc, 'components/usf-agi-studio.tsx'),
    [],
    'components/usf-agi-studio.tsx não pode violar nenhum contrato de superfície Intra',
  );
});

test('Standalone App AGI P2P (P0-P8) & DePIN (ARKHE-JOB-PROTOCOL-v0.1): fail-closed P3 Browser Node, P0 DID/Mandate/Bitstring, P2 arkhe-sdp1 sem downgrade, P4-P5 ActionGate, ACK != STOPPED e 0 peers mockados (I-11)', async () => {
  const p2p = await import('../lib/agi-p2p-fabric-contract.ts');

  const validDid = 'did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH';
  const validPrincipalDid = 'did:key:z6MkrJVnaZkeFzdQyMZu1cgjg7k1pZZ6pvBQ7XJPt4swbTQ2';
  const validSigHex = 'a1b2c3d4'.repeat(16);
  const validSha256 = `sha256:${'9f8e7d6c'.repeat(8)}`;
  const validBlake3Hex = '1a2b3c4d'.repeat(8);
  const nowUnix = 1_780_000_000;

  // 1. P3 Fronteira Hibrida: rejeicao estrita de Tor/Onion e WireGuard em Browser Node e contexto stateless
  for (const cap of ['tor-onion', 'wireguard']) {
    const browserRes = p2p.evaluateP3HybridCapability({
      mode: 'browser-node',
      capability: cap,
      isStatelessContext: false,
    });
    assert.equal(browserRes.allowed, false);
    assert.equal(browserRes.verdict, 'BLOCKED_FAIL_CLOSED');
    assert.equal(browserRes.reasonCode, 'TOR_WIREGUARD_FORBIDDEN_IN_BROWSER_OR_STATELESS');

    const statelessDaemonRes = p2p.evaluateP3HybridCapability({
      mode: 'native-daemon',
      capability: cap,
      isStatelessContext: true,
      daemonBackend: 'omninode',
    });
    assert.equal(statelessDaemonRes.allowed, false);
    assert.equal(statelessDaemonRes.verdict, 'BLOCKED_FAIL_CLOSED');
    assert.equal(statelessDaemonRes.reasonCode, 'TOR_WIREGUARD_FORBIDDEN_IN_BROWSER_OR_STATELESS');

    const statefulDaemonRes = p2p.evaluateP3HybridCapability({
      mode: 'native-daemon',
      capability: cap,
      isStatelessContext: false,
      daemonBackend: 'arkhe-cathedral-p2p',
    });
    assert.equal(statefulDaemonRes.allowed, true);
    assert.equal(statefulDaemonRes.verdict, 'ALLOWED');
  }
  const browserExposed = p2p.getExposedP3Capabilities({
    mode: 'browser-node',
    isStatelessContext: true,
  });
  assert.equal(browserExposed.includes('tor-onion'), false);
  assert.equal(browserExposed.includes('wireguard'), false);
  assert.equal(browserExposed.includes('tcp-quic-listen'), false);

  // 2. P0 Admissao Fail-Closed (I-01 / I-02): DID/Ed25519 + Mandate monotonico + W3C Bitstring Status List v1.0
  const baseMandate = {
    mandateId: 'mnd-001',
    principalDid: validPrincipalDid,
    subjectDid: validDid,
    audience: 'arkhe:omninode:p2p:v1',
    actions: ['omninode:rpc'],
    notBeforeUnix: nowUnix - 60,
    expiresAtUnix: nowUnix + 3600,
    principalSignatureHex: validSigHex,
  };
  const validBsl = {
    kind: 'bitstring_status_list',
    listId: 'arkhe-kya-status-local@1',
    issuerDid: validPrincipalDid,
    statusPurpose: 'revocation',
    sequence: 5,
    issuedAtUnix: nowUnix - 10,
    validFromUnix: nowUnix - 60,
    validUntilUnix: nowUnix + 300,
    statusListIndex: 2,
    bitstringBits: '00000000',
    issuerSignatureHex: validSigHex,
  };

  // Sem Mandate ou sem Bitstring mesmo com transporte conectado -> REJECTED_FAIL_CLOSED (I-01/I-02)
  const missingCreds = p2p.evaluateP0PeerAdmission({
    transportConnected: true,
    peerDid: 'invalid-did',
    challengeNonce: 'short',
    handshakeIssuedAtUnix: nowUnix,
    handshakeSignatureHex: '0'.repeat(128),
    mandate: null,
    requiredAction: 'omninode:rpc',
    expectedAudience: 'arkhe:omninode:p2p:v1',
    revocationEvidence: { kind: 'missing' },
    minStatusSequence: 1,
    nowUnix,
  });
  assert.equal(missingCreds.admitted, false);
  assert.equal(missingCreds.verdict, 'REJECTED_FAIL_CLOSED');
  assert.ok(missingCreds.errorCodes.includes('INVALID_DID_FORMAT'));
  assert.ok(missingCreds.errorCodes.includes('MISSING_MANDATE'));
  assert.ok(missingCreds.errorCodes.includes('MISSING_BITSTRING_STATUS_LIST'));

  // CRL parcial ou bit revogado (1) -> REJECTED_FAIL_CLOSED
  const revokedBsl = p2p.evaluateP0PeerAdmission({
    transportConnected: true,
    peerDid: validDid,
    challengeNonce: 'arkhe-challenge-nonce-valid-01',
    handshakeIssuedAtUnix: nowUnix,
    handshakeSignatureHex: validSigHex,
    mandate: baseMandate,
    requiredAction: 'omninode:rpc',
    expectedAudience: 'arkhe:omninode:p2p:v1',
    revocationEvidence: { ...validBsl, bitstringBits: '00100000' },
    minStatusSequence: 5,
    nowUnix,
  });
  assert.equal(revokedBsl.admitted, false);
  assert.ok(revokedBsl.errorCodes.includes('CREDENTIAL_REVOKED'));

  // Escala de TTL na cadeia de delegacao -> REJECTED_FAIL_CLOSED
  const ttlEscalated = p2p.evaluateP0PeerAdmission({
    transportConnected: true,
    peerDid: validDid,
    challengeNonce: 'arkhe-challenge-nonce-valid-01',
    handshakeIssuedAtUnix: nowUnix,
    handshakeSignatureHex: validSigHex,
    mandate: { ...baseMandate, expiresAtUnix: nowUnix + 7200 },
    delegationChain: [{ ...baseMandate, mandateId: 'mnd-parent', expiresAtUnix: nowUnix + 3600 }],
    requiredAction: 'omninode:rpc',
    expectedAudience: 'arkhe:omninode:p2p:v1',
    revocationEvidence: validBsl,
    minStatusSequence: 5,
    nowUnix,
  });
  assert.equal(ttlEscalated.admitted, false);
  assert.ok(ttlEscalated.errorCodes.includes('MANDATE_DELEGATION_TTL_ESCALATION'));

  // Caso valido completo -> ADMITTED
  const admitted = p2p.evaluateP0PeerAdmission({
    transportConnected: true,
    peerDid: validDid,
    challengeNonce: 'arkhe-challenge-nonce-valid-01',
    handshakeIssuedAtUnix: nowUnix,
    handshakeSignatureHex: validSigHex,
    mandate: baseMandate,
    requiredAction: 'omninode:rpc',
    expectedAudience: 'arkhe:omninode:p2p:v1',
    revocationEvidence: validBsl,
    minStatusSequence: 5,
    nowUnix,
  });
  assert.equal(admitted.admitted, true);
  assert.equal(admitted.verdict, 'ADMITTED');

  // 3. P2 Transporte & NAT (SYMMETRIC_NAT_HOLE_PUNCH_LIMIT) + arkhe-sdp1:... Ed25519 real sem downgrade silencioso
  const natEval = p2p.evaluateP2TransportAndNat({
    relayUrls: ['wss://relay.arkhe.internal/p2p', 'wss://evil.cloudflare.com/relay'],
    natType: 'symmetric',
  });
  assert.equal(natEval.allowed, false);
  assert.equal(natEval.dcutrHolePunchCapable, false);
  assert.equal(natEval.natWarningCode, p2p.SYMMETRIC_NAT_HOLE_PUNCH_LIMIT);
  assert.equal(natEval.rejectedRelays.length, 1);

  // SA-I13: subdominios *.localhost aceitos em loopback quando allowLoopbackWs=true; malformados rejeitados
  const loopbackSubdomainEval = p2p.evaluateP2TransportAndNat({
    relayUrls: ['ws://node1.p2p.localhost:9001/relay', 'ws://[::1]:9002/relay'],
    natType: 'open',
    allowLoopbackWs: true,
  });
  assert.equal(loopbackSubdomainEval.allowed, true);
  assert.equal(loopbackSubdomainEval.validRelays.length, 2);

  const malformedLoopbackEval = p2p.evaluateP2TransportAndNat({
    relayUrls: ['ws://.localhost:9001/relay', 'ws://node1.localhost.evil.com:9001/relay'],
    natType: 'open',
    allowLoopbackWs: true,
  });
  assert.equal(malformedLoopbackEval.allowed, false);
  assert.equal(malformedLoopbackEval.rejectedRelays.length, 2);

  const keyPair = await globalThis.crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const pubKeyRaw = new Uint8Array(await globalThis.crypto.subtle.exportKey('raw', keyPair.publicKey));
  const pubKeyHex = Buffer.from(pubKeyRaw).toString('hex');
  const unsignedSdp = {
    version: 1,
    did: validDid,
    publicKeyHex: pubKeyHex,
    sdpType: 'offer',
    sdp: 'v=0\r\no=- 12345 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n',
    nonce: 'oob-nonce-9876543210',
    expiresAtUnix: nowUnix + 120,
  };
  const msgBytes = p2p.canonicalOobSdpSigningBytes(unsignedSdp);
  const sigBuf = await globalThis.crypto.subtle.sign('Ed25519', keyPair.privateKey, msgBytes);
  const realSigHex = Buffer.from(new Uint8Array(sigBuf)).toString('hex');
  const validOobToken = p2p.encodeSignedOobSdpToken({ ...unsignedSdp, signatureHex: realSigHex });

  const oobOk = await p2p.verifyWebRtcOobSdpToken({ rawToken: validOobToken, nowUnix });
  assert.equal(oobOk.accepted, true);
  assert.equal(oobOk.verdict, 'ACCEPTED_WEBRTC_DIRECT');
  assert.equal(oobOk.activeTransport, 'webrtc-direct-oob');
  assert.equal(oobOk.downgradeOccurred, false);

  // Adulteracao de assinatura em arkhe-sdp1:... -> rejeicao fail-closed com zero downgrade silencioso
  const tamperedSig = `${realSigHex.slice(0, 126)}${realSigHex.endsWith('00') ? 'ff' : '00'}`;
  const tamperedToken = p2p.encodeSignedOobSdpToken({ ...unsignedSdp, signatureHex: tamperedSig });
  const oobRejected = await p2p.verifyWebRtcOobSdpToken({ rawToken: tamperedToken, nowUnix });
  assert.equal(oobRejected.accepted, false);
  assert.equal(oobRejected.verdict, 'REJECTED_FAIL_CLOSED');
  assert.equal(oobRejected.errorCode, 'OOB_SDP_SIGNATURE_INVALID');
  assert.equal(oobRejected.downgradeOccurred, false);
  assert.equal(oobRejected.activeTransport, null);

  // 4. P4 AEAD & P5 DePIN ARKHE-JOB-PROTOCOL-v0.1 via ActionGate
  const p4PlaintextRejected = p2p.evaluateP4EncryptedStorage({
    algorithm: p2p.AEAD_ALGORITHM_XCHACHA20_POLY1305,
    aadDomain: p2p.ENVELOPE_AAD_DOMAIN_V1,
    nonceBytesLength: 24,
    poly1305TagBytesLength: 16,
    ciphertextCidV1: `${p2p.CID_V1_BLAKE3_PREFIX}${validBlake3Hex}`,
    plaintextBlake3Hex: validBlake3Hex,
    rawPlaintextUploadAttempted: true,
    ipfsPinned: true,
    filecoinDealVerdict: 'VERIFIED',
  });
  assert.equal(p4PlaintextRejected.valid, false);
  assert.equal(p4PlaintextRejected.verdict, 'REJECTED_FAIL_CLOSED');

  const p5Blocked = p2p.evaluateDepinJobDispatch({
    jobId: 'job-depin-01',
    providerDid: validDid,
    providerQuarantined: false,
    addressChecked: false,
    addressEvidenceDigest: null,
    callTokenId: 'tok-01',
    callTokenNonce: 'nonce-01',
    callTokenExpiresAtUnix: nowUnix + 300,
    callTokenRevokedInWal: false,
    callTokenAlreadyConsumed: false,
    nowUnix,
    actionGate: {
      gatesPassed: ['G1', 'G2'],
      safetyVetoActive: false,
      piiDetected: false,
      freezeGateStatus: 'NOT_AUTHORIZED',
      wardenHalted: false,
      consentScopeLgpd: 'depin:compute:v1',
    },
  });
  assert.equal(p5Blocked.allowed, false);
  assert.equal(p5Blocked.verdict, 'BLOCKED_FAIL_CLOSED');

  const p5BadReceipt = p2p.evaluateDepinReceiptIndependent({
    jobId: 'job-depin-01',
    expectedTokenId: 'tok-01',
    expectedProviderDid: validDid,
    expectedScopeDigest: validSha256,
    receiptId: 'rcpt-01',
    receiptJobId: 'job-depin-01',
    receiptTokenId: 'tok-01',
    receiptProviderDid: validDid,
    receiptScopeDigest: validSha256,
    resultDigest: `sha256:${'0'.repeat(64)}`,
    providerSignatureHex: validSigHex,
  });
  assert.equal(p5BadReceipt.verified, false);
  assert.equal(p5BadReceipt.nextState, 'QUARANTINE');
  assert.equal(p5BadReceipt.quarantineProvider, true);

  // 5. P6 Observabilidade Honesta (I-11: 0 peers mockados) e P7-P8 ACK != STOPPED (I-15)
  const initialOffline = p2p.createInitialHonestP2pSnapshot({ isOnline: false });
  assert.equal(initialOffline.connectedPeerCount, 0);
  assert.equal(initialOffline.verifiedPeers.length, 0);
  assert.equal(initialOffline.telemetrySource, 'offline-fail-closed');

  const reqHalt = p2p.evaluateWorkerHaltTransition({
    current: { status: 'NONE' },
    event: {
      kind: 'REQUEST_HALT',
      nowUnix,
      reason: 'Anomalia de execucao DePIN detectada no worker',
    },
  });
  assert.equal(reqHalt.state.status, 'HALT_REQUESTED');
  assert.equal(reqHalt.isStopped, false);

  const ackHalt = p2p.evaluateWorkerHaltTransition({
    current: reqHalt.state,
    event: { kind: 'RECEIVE_HALT_ACK', nowUnix: nowUnix + 2, workerDid: validDid },
  });
  assert.equal(ackHalt.state.status, 'HALT_ACK');
  assert.equal(ackHalt.isStopped, false, 'ACK != STOPPED: HALT_ACK nunca pode marcar worker como parado');
  assert.equal(p2p.isWorkerHaltStopped(ackHalt.state), false);

  // Sem revogacao em WAL -> permanece nao-STOPPED
  const stopWithoutWal = p2p.evaluateWorkerHaltTransition({
    current: ackHalt.state,
    event: {
      kind: 'CONFIRM_STOPPED',
      nowUnix: nowUnix + 5,
      revocationPersistedInWal: false,
      revocationPersistedAtUnix: null,
      confirmation: {
        kind: 'signed_worker_termination',
        jobId: 'job-depin-01',
        tokenId: 'tok-01',
        workerDid: validDid,
        terminatedAtUnix: nowUnix + 4,
        signatureHex: validSigHex,
      },
    },
  });
  assert.equal(stopWithoutWal.isStopped, false);

  // Com revogacao em WAL + prova assinada -> STOPPED verificado
  const stopVerified = p2p.evaluateWorkerHaltTransition({
    current: ackHalt.state,
    event: {
      kind: 'CONFIRM_STOPPED',
      nowUnix: nowUnix + 6,
      revocationPersistedInWal: true,
      revocationPersistedAtUnix: nowUnix + 5,
      confirmation: {
        kind: 'signed_worker_termination',
        jobId: 'job-depin-01',
        tokenId: 'tok-01',
        workerDid: validDid,
        terminatedAtUnix: nowUnix + 5,
        signatureHex: validSigHex,
      },
    },
  });
  assert.equal(stopVerified.state.status, 'STOPPED');
  assert.equal(stopVerified.isStopped, true);

  // 6. Integridade estrutural do componente e integracao limpa em UsfAgiStudio
  const panelSrc = readFileSync(join(root, 'components/agi-p2p-fabric-panel.tsx'), 'utf8');
  const studioSrc = readFileSync(join(root, 'components/usf-agi-studio.tsx'), 'utf8');
  assert.equal(panelSrc.includes('dangerouslySetInnerHTML'), false);
  assert.equal(panelSrc.includes('\u2014'), false, 'agi-p2p-fabric-panel.tsx nao pode conter em-dash');
  assert.equal(panelSrc.includes('URL.revokeObjectURL'), false);
  assert.ok(panelSrc.includes('canExposeTorOrWireGuard'));
  assert.ok(panelSrc.includes('SYMMETRIC_NAT_HOLE_PUNCH_LIMIT'));
  assert.ok(panelSrc.includes('ACK != STOPPED'));
  assert.ok(studioSrc.includes('<AgiP2pFabricPanel'));
  assert.ok(studioSrc.includes('handleP2pContainmentRequest'));
});

test('EpistemicTopBar espelha os 5 Perfis Operacionais (deriveOperationalProfile) e bloqueia mutações em RECOVERY/DEGRADED', async () => {
  const topbar = await import('../lib/epistemic-topbar.ts');

  // 1. LOCAL_ONLINE
  assert.equal(
    topbar.deriveOperationalProfile({
      bitllmHealth: 'ONLINE',
      p2pConnected: false,
      tau: 'VERIFIED',
      freezeGate: 'AUTHORIZED',
      recoveryMode: false,
    }),
    'LOCAL_ONLINE',
  );

  // 2. LOCAL_OFFLINE (fallback fail-closed sem BitLLM nem P2P)
  assert.equal(
    topbar.deriveOperationalProfile({
      bitllmHealth: 'OFFLINE',
      p2pConnected: false,
      tau: 'VERIFIED',
      freezeGate: 'NOT_AUTHORIZED',
      recoveryMode: false,
    }),
    'LOCAL_OFFLINE',
  );

  // 3. DISTRIBUTED_CONNECTED
  assert.equal(
    topbar.deriveOperationalProfile({
      bitllmHealth: 'ONLINE',
      p2pConnected: true,
      tau: 'VERIFIED',
      freezeGate: 'AUTHORIZED',
      recoveryMode: false,
    }),
    'DISTRIBUTED_CONNECTED',
  );

  // 4. DEGRADED (tau != VERIFIED, BitLLM DEGRADED ou Freeze Gate FROZEN)
  assert.equal(
    topbar.deriveOperationalProfile({
      bitllmHealth: 'ONLINE',
      p2pConnected: true,
      tau: 'HOLD',
      freezeGate: 'AUTHORIZED',
      recoveryMode: false,
    }),
    'DEGRADED',
  );
  assert.equal(
    topbar.deriveOperationalProfile({
      bitllmHealth: 'DEGRADED',
      p2pConnected: false,
      tau: 'VERIFIED',
      freezeGate: 'AUTHORIZED',
      recoveryMode: false,
    }),
    'DEGRADED',
  );
  assert.equal(
    topbar.deriveOperationalProfile({
      bitllmHealth: 'ONLINE',
      p2pConnected: false,
      tau: 'VERIFIED',
      freezeGate: 'FROZEN',
      recoveryMode: false,
    }),
    'DEGRADED',
  );

  // 5. RECOVERY (precedência máxima, bloqueia mutações mesmo com tau VERIFIED)
  assert.equal(
    topbar.deriveOperationalProfile({
      bitllmHealth: 'ONLINE',
      p2pConnected: true,
      tau: 'VERIFIED',
      freezeGate: 'AUTHORIZED',
      recoveryMode: true,
    }),
    'RECOVERY',
  );

  const recoveryState = topbar.createFailClosedEpistemicTopBarState({
    tau: 'VERIFIED',
    freezeGate: 'AUTHORIZED',
    bitLlmStatus: 'ONLINE',
    p2pConnected: true,
    recoveryMode: true,
  });
  assert.equal(recoveryState.operationalProfile, 'RECOVERY');
  assert.equal(recoveryState.mutatingActionsLocked, true);
  assert.equal(
    topbar.canExecuteCommandPaletteAction(
      { disabled: false, requiresVerifiedTau: true },
      recoveryState,
    ),
    false,
  );

  const onlineState = topbar.createFailClosedEpistemicTopBarState({
    tau: 'VERIFIED',
    freezeGate: 'AUTHORIZED',
    bitLlmStatus: 'ONLINE',
    p2pConnected: false,
    recoveryMode: false,
  });
  assert.equal(onlineState.operationalProfile, 'LOCAL_ONLINE');
  assert.equal(onlineState.mutatingActionsLocked, false);
  assert.equal(
    topbar.canExecuteCommandPaletteAction(
      { disabled: false, requiresVerifiedTau: true },
      onlineState,
    ),
    true,
  );

  // Garante remoção de comentários obsoletos sobre diferimento de Tauri IPC
  const root = fileURLToPath(new URL('..', import.meta.url));
  const libSrc = readFileSync(join(root, 'lib/epistemic-topbar.ts'), 'utf8');
  const shellSrc = readFileSync(join(root, 'components/shell.tsx'), 'utf8');
  assert.equal(libSrc.includes('ficam adiados para etapa posterior'), false);
  assert.equal(shellSrc.includes('Sonda Rust adiada'), false);
  assert.equal(libSrc.includes('UNPROBED_OFFLINE'), false);
});

test('@arkhe/ui vendored tarball: contrato de versão >= 0.1.1, integridade SHA-256, símbolos elements e paridade nos 5 consumidores + pnpm-lock.yaml', () => {
  const verified = verifyArkheUiTarball(repoRoot);
  assert.equal(verified.manifest.package, '@arkhe/ui');
  assert.equal(verified.manifest.sourceRepo, 'rafael-arkhe/arkhe');
  assert.match(String(verified.manifest.sourceCommit), /^[0-9a-f]{40}$/);
  assert.notEqual(verified.manifest.tarball, 'arkhe-ui-0.1.0.tgz');

  const elementsJs = readFromUiTarball('package/dist/elements.js');
  for (const symbol of REQUIRED_UI_ELEMENT_SYMBOLS) {
    assert.ok(
      elementsJs.includes(symbol),
      `package/dist/elements.js deve exportar/conter o símbolo ${symbol}`,
    );
  }
});

