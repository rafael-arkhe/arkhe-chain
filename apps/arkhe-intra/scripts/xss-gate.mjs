#!/usr/bin/env node
/**
 * XSS-G0..G13 deterministic fail-closed gate (v1.0) for @arkhe/intra.
 * Emits xss_audit_report.yaml. Zero external dependencies.
 * Never claims live HTTP probing passed unless --probe-url is supplied.
 */
import fs from 'node:fs';
import path from 'node:path';
import { execSync } from 'node:child_process';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';
import {
  canonicalizeJcs,
  exportCspTelemetry7d,
  validateCspTelemetry7dArtifact,
} from '@arkhe/offline-web-policy';
import { checkSanitizerWorkspace } from './check-sanitizer-version.mjs';
import { checkRootLayoutSource } from './check-root-layout-dynamic.mjs';
import {
  closeCspReportStore,
  evaluatePersistedPromotionWindow,
} from '../lib/csp-report.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_APPS_ROOT = path.resolve(__dirname, '..', '..');

export const DEFAULT_APP_SCOPE = 'arkhe-intra';

/**
 * Enum fechado (fail-closed) das fases do ciclo de promoção Trusted Types.
 */
export const TRUSTED_TYPES_PHASES = Object.freeze(['enforce', 'report-only']);

/**
 * Enum fechado (fail-closed) de frameworks suportados pelo XSS-Gate.
 */
export const SUPPORTED_FRAMEWORKS = Object.freeze(['nextjs', 'angular-ssr']);

/**
 * Enum fechado (fail-closed) de backends de telemetria SQLite suportados pelo XSS-Gate.
 */
export const TELEMETRY_BACKENDS = Object.freeze(['intra-sqlite', 'offline-web-policy-sqlite']);

/**
 * Enum fechado (fail-closed) de códigos de erro de exportação de telemetria 7d.
 */
export const TELEMETRY_EXPORT_ERROR_CODES = Object.freeze({
  INVALID_BACKEND: 'TELEMETRY_INVALID_BACKEND',
  STORE_PATH_MISSING: 'TELEMETRY_STORE_PATH_MISSING',
  STORE_NOT_FOUND: 'TELEMETRY_STORE_NOT_FOUND',
  STORE_INCOMPATIBLE_SCHEMA: 'TELEMETRY_STORE_INCOMPATIBLE_SCHEMA',
  STORE_SCOPE_MISMATCH: 'TELEMETRY_STORE_SCOPE_MISMATCH',
  BACKEND_NOT_IMPLEMENTED: 'TELEMETRY_BACKEND_NOT_IMPLEMENTED',
});

/**
 * Mapa fechado (enum fail-closed) de perfis de aplicativos suportados pelo XSS-Gate.
 * Qualquer appScope fora deste mapa é rejeitado de forma determinística.
 * @typedef {{
 *   readonly appScope: 'arkhe-intra' | 'arkhe-enterprise' | 'arkhe-govtech' | 'melodic-lab' | 'preflight';
 *   readonly framework: 'nextjs' | 'angular-ssr';
 *   readonly telemetryBackend: 'intra-sqlite' | 'offline-web-policy-sqlite';
 *   readonly defaultTelemetryDbRelPath?: string;
 *   readonly defaultAppDir: string;
 *   readonly trustedTypesPhase: 'enforce' | 'report-only';
 *   readonly scanDirs: readonly string[];
 *   readonly e2eSchema: string;
 *   readonly telemetrySchema: string;
 *   readonly reportFile: string;
 *   readonly evidenceRelPath: string;
 *   readonly telemetryRelPath: string;
 *   readonly requiredTrustedTypesPolicies: readonly string[];
 *   readonly allowedStaticSvgBypassFiles?: readonly string[];
 *   readonly allowedStaticJsonLdFiles?: readonly string[];
 * }} AppProfile
 */
export const SUPPORTED_APP_PROFILES = Object.freeze({
  'arkhe-intra': Object.freeze({
    appScope: 'arkhe-intra',
    framework: 'nextjs',
    telemetryBackend: 'intra-sqlite',
    defaultAppDir: path.join(REPO_APPS_ROOT, 'arkhe-intra'),
    trustedTypesPhase: 'enforce',
    scanDirs: Object.freeze(['app', 'components', 'lib', 'public/offline', 'public/govtech', 'public/sw.js']),
    e2eSchema: 'arkhe-intra/trusted-types-e2e/v1',
    telemetrySchema: 'arkhe-intra/trusted-types-telemetry-7d/v1',
    reportFile: 'xss_audit_report.yaml',
    evidenceRelPath: path.join('test-results', 'trusted-types-evidence.json'),
    telemetryRelPath: path.join('test-results', 'trusted-types-telemetry-7d.json'),
    requiredTrustedTypesPolicies: Object.freeze(['nextjs', 'nextjs#bundler', 'app-html']),
    allowedStaticJsonLdFiles: Object.freeze(['components/static-json-ld.tsx']),
  }),
  'arkhe-enterprise': Object.freeze({
    appScope: 'arkhe-enterprise',
    framework: 'nextjs',
    telemetryBackend: 'intra-sqlite',
    defaultAppDir: path.join(REPO_APPS_ROOT, 'arkhe-enterprise'),
    trustedTypesPhase: 'report-only',
    scanDirs: Object.freeze(['app', 'components', 'lib', 'public/offline']),
    e2eSchema: 'arkhe-enterprise/trusted-types-e2e/v1',
    telemetrySchema: 'arkhe-enterprise/trusted-types-telemetry-7d/v1',
    reportFile: 'xss_audit_report.yaml',
    evidenceRelPath: path.join('test-results', 'trusted-types-evidence.json'),
    telemetryRelPath: path.join('test-results', 'trusted-types-telemetry-7d.json'),
    requiredTrustedTypesPolicies: Object.freeze(['nextjs', 'nextjs#bundler']),
    allowedStaticJsonLdFiles: Object.freeze(['components/static-json-ld.tsx']),
  }),
  'arkhe-govtech': Object.freeze({
    appScope: 'arkhe-govtech',
    framework: 'nextjs',
    telemetryBackend: 'intra-sqlite',
    defaultAppDir: path.join(REPO_APPS_ROOT, 'arkhe-govtech'),
    trustedTypesPhase: 'report-only',
    scanDirs: Object.freeze(['app', 'components', 'lib', 'public/offline', 'public/govtech']),
    e2eSchema: 'arkhe-govtech/trusted-types-e2e/v1',
    telemetrySchema: 'arkhe-govtech/trusted-types-telemetry-7d/v1',
    reportFile: 'xss_audit_report.yaml',
    evidenceRelPath: path.join('test-results', 'trusted-types-evidence.json'),
    telemetryRelPath: path.join('test-results', 'trusted-types-telemetry-7d.json'),
    requiredTrustedTypesPolicies: Object.freeze(['nextjs', 'nextjs#bundler']),
    allowedStaticJsonLdFiles: Object.freeze(['components/static-json-ld.tsx']),
  }),
  'melodic-lab': Object.freeze({
    appScope: 'melodic-lab',
    framework: 'angular-ssr',
    telemetryBackend: 'offline-web-policy-sqlite',
    defaultTelemetryDbRelPath: path.join('.data', 'melodic-lab-csp-reports.sqlite'),
    defaultAppDir: path.join(REPO_APPS_ROOT, 'melodic-lab'),
    trustedTypesPhase: 'report-only',
    scanDirs: Object.freeze(['src']),
    e2eSchema: 'melodic-lab/trusted-types-e2e/v1',
    telemetrySchema: 'melodic-lab/trusted-types-telemetry-7d/v1',
    reportFile: 'xss_audit_report.yaml',
    evidenceRelPath: path.join('test-results', 'trusted-types-evidence.json'),
    telemetryRelPath: path.join('test-results', 'trusted-types-telemetry-7d.json'),
    requiredTrustedTypesPolicies: Object.freeze([
      'angular',
      'angular#bundler',
      'arkhe-worker',
      'angular#components',
    ]),
    allowedStaticSvgBypassFiles: Object.freeze(['src/app/icons/melodic-lab-icons.ts']),
  }),
  'preflight': Object.freeze({
    appScope: 'preflight',
    framework: 'angular-ssr',
    telemetryBackend: 'offline-web-policy-sqlite',
    defaultTelemetryDbRelPath: path.join('.data', 'preflight-csp-reports.sqlite'),
    defaultAppDir: path.join(REPO_APPS_ROOT, 'preflight'),
    trustedTypesPhase: 'report-only',
    scanDirs: Object.freeze(['src']),
    e2eSchema: 'preflight/trusted-types-e2e/v1',
    telemetrySchema: 'preflight/trusted-types-telemetry-7d/v1',
    reportFile: 'xss_audit_report.yaml',
    evidenceRelPath: path.join('test-results', 'trusted-types-evidence.json'),
    telemetryRelPath: path.join('test-results', 'trusted-types-telemetry-7d.json'),
    requiredTrustedTypesPolicies: Object.freeze([
      'angular',
      'angular#bundler',
      'arkhe-worker',
      'angular#components',
    ]),
    allowedStaticSvgBypassFiles: Object.freeze(['src/app/icons/preflight-icons.ts']),
  }),
});

export const SUPPORTED_APP_SCOPES = Object.freeze(Object.keys(SUPPORTED_APP_PROFILES));

/**
 * Valida o schema de um perfil de aplicativo em modo fail-closed.
 * @param {AppProfile} profile
 * @returns {AppProfile}
 */
export function validateAppProfile(profile) {
  if (!profile || typeof profile !== 'object') {
    throw new Error('FAIL_CLOSED: perfil de app obrigatório');
  }
  if (!SUPPORTED_FRAMEWORKS.includes(profile.framework)) {
    throw new Error(
      `FAIL_CLOSED: framework inválido "${String(profile.framework)}" para "${String(profile.appScope)}" (suportados: ${SUPPORTED_FRAMEWORKS.join(', ')})`,
    );
  }
  if (!TELEMETRY_BACKENDS.includes(profile.telemetryBackend)) {
    throw new Error(
      `FAIL_CLOSED [${TELEMETRY_EXPORT_ERROR_CODES.INVALID_BACKEND}]: telemetryBackend inválido "${String(profile.telemetryBackend)}" para "${String(profile.appScope)}" (suportados: ${TELEMETRY_BACKENDS.join(', ')})`,
    );
  }
  if (profile.telemetryBackend === 'offline-web-policy-sqlite') {
    const dbRel = profile.defaultTelemetryDbRelPath;
    if (
      typeof dbRel !== 'string' ||
      dbRel.trim().length === 0 ||
      path.isAbsolute(dbRel) ||
      dbRel.split(/[\\/]/).includes('..')
    ) {
      throw new Error(
        `FAIL_CLOSED [${TELEMETRY_EXPORT_ERROR_CODES.STORE_PATH_MISSING}]: defaultTelemetryDbRelPath inválido para "${String(profile.appScope)}" (deve ser caminho relativo não vazio sem "..")`,
      );
    }
  }
  if (!TRUSTED_TYPES_PHASES.includes(profile.trustedTypesPhase)) {
    throw new Error(
      `FAIL_CLOSED: trustedTypesPhase inválido "${String(profile.trustedTypesPhase)}" para "${String(profile.appScope)}" (suportados: ${TRUSTED_TYPES_PHASES.join(', ')})`,
    );
  }
  if (
    !Array.isArray(profile.scanDirs) ||
    profile.scanDirs.length === 0 ||
    !profile.scanDirs.every(
      (dir) =>
        typeof dir === 'string' &&
        dir.trim().length > 0 &&
        !path.isAbsolute(dir) &&
        !dir.split(/[\\/]/).includes('..'),
    )
  ) {
    throw new Error(
      `FAIL_CLOSED: scanDirs inválido para "${String(profile.appScope)}" (deve conter caminhos relativos não vazios sem "..")`,
    );
  }
  if (
    !Array.isArray(profile.requiredTrustedTypesPolicies) ||
    profile.requiredTrustedTypesPolicies.length === 0 ||
    !profile.requiredTrustedTypesPolicies.every((p) => typeof p === 'string' && p.trim().length > 0)
  ) {
    throw new Error(
      `FAIL_CLOSED: requiredTrustedTypesPolicies inválido para "${String(profile.appScope)}"`,
    );
  }
  return profile;
}

for (const profile of Object.values(SUPPORTED_APP_PROFILES)) {
  validateAppProfile(profile);
}

/**
 * Resolve um perfil de app no mapa fechado SUPPORTED_APP_PROFILES em modo fail-closed.
 * @param {string} appScope
 * @returns {AppProfile}
 */
export function resolveAppProfile(appScope) {
  if (typeof appScope !== 'string' || !appScope.trim()) {
    throw new Error(
      `FAIL_CLOSED: appScope obrigatório (suportados: ${SUPPORTED_APP_SCOPES.join(', ')})`,
    );
  }
  const normalized = appScope.trim().toLowerCase();
  if (!Object.prototype.hasOwnProperty.call(SUPPORTED_APP_PROFILES, normalized)) {
    throw new Error(
      `FAIL_CLOSED: appScope desconhecido "${appScope}" (suportados: ${SUPPORTED_APP_SCOPES.join(', ')})`,
    );
  }
  return validateAppProfile(SUPPORTED_APP_PROFILES[normalized]);
}

/**
 * Contrato CLI tipado para parsing de argumentos do XSS-Gate multi-app.
 * @param {string[]} argv
 * @param {string} [cwd]
 * @returns {{
 *   mode: 'gate' | 'export-telemetry';
 *   appScope: 'arkhe-intra' | 'arkhe-enterprise' | 'arkhe-govtech' | 'melodic-lab' | 'preflight';
 *   profile: AppProfile;
 *   appDir: string;
 *   reportOnly: boolean;
 *   dataDir?: string;
 *   storePath?: string;
 *   outputPath?: string;
 *   origin?: string;
 *   now?: number;
 * }}
 */
export function parseCliArgs(argv = [], cwd = process.cwd()) {
  const readValue = (flag) => {
    const idx = argv.indexOf(flag);
    if (idx === -1) return undefined;
    const next = argv[idx + 1];
    if (next === undefined || next.startsWith('--')) {
      throw new Error(`FAIL_CLOSED: flag ${flag} exige um valor explícito`);
    }
    return next;
  };

  const hasFlag = (flag) => argv.includes(flag);
  const rawAppScopeFlag = readValue('--app-scope');
  const rawAppAliasFlag = readValue('--app');
  if (
    rawAppScopeFlag !== undefined &&
    rawAppAliasFlag !== undefined &&
    rawAppScopeFlag.trim().toLowerCase() !== rawAppAliasFlag.trim().toLowerCase()
  ) {
    throw new Error(
      `FAIL_CLOSED: flags conflitantes --app-scope "${rawAppScopeFlag}" e --app "${rawAppAliasFlag}"`,
    );
  }
  const rawAppScope = rawAppScopeFlag ?? rawAppAliasFlag;
  const appScope = rawAppScope === undefined ? DEFAULT_APP_SCOPE : rawAppScope;
  const profile = resolveAppProfile(appScope);

  const rawAppDir = readValue('--app-dir');
  const appDir = rawAppDir !== undefined ? path.resolve(cwd, rawAppDir) : profile.defaultAppDir;

  const nowRaw = readValue('--now');
  let now;
  if (nowRaw !== undefined) {
    now = Number(nowRaw);
    if (!Number.isFinite(now)) {
      throw new Error(`FAIL_CLOSED: valor inválido para --now: ${nowRaw}`);
    }
  }

  return {
    mode: hasFlag('--export-telemetry') ? 'export-telemetry' : 'gate',
    appScope: profile.appScope,
    profile,
    appDir,
    reportOnly: hasFlag('--report-only'),
    dataDir: readValue('--data-dir'),
    storePath: readValue('--store-path'),
    outputPath: readValue('--out'),
    origin: readValue('--origin'),
    now,
  };
}

const DEFAULT_EVIDENCE_MAX_AGE_MS = 24 * 60 * 60 * 1000;

function readRecentPlaywrightEvidence(profile, appRoot) {
  const defaultEvidencePath = path.join(appRoot, profile.evidenceRelPath);
  const evidencePath = process.env.ARKHE_TT_EVIDENCE_PATH || defaultEvidencePath;
  const maxAgeMs = Number(process.env.ARKHE_TT_EVIDENCE_MAX_AGE_MS || DEFAULT_EVIDENCE_MAX_AGE_MS);
  if (!fs.existsSync(evidencePath)) {
    return {
      present: false,
      fresh: false,
      mechanismPresent: false,
      withoutTt: 0,
      hydrationViolations: null,
      reason: 'no_playwright_artifact',
      path: rel(evidencePath, appRoot),
    };
  }
  try {
    const raw = JSON.parse(fs.readFileSync(evidencePath, 'utf8'));
    if (raw?.schema !== profile.e2eSchema) {
      return {
        present: true,
        fresh: false,
        mechanismPresent: false,
        withoutTt: 0,
        hydrationViolations: null,
        reason: 'invalid_schema',
        path: rel(evidencePath, appRoot),
      };
    }
    const declaredScope =
      (typeof raw?.app_scope === 'string' && raw.app_scope.trim()) ||
      (typeof raw?.app === 'string' && raw.app.trim()) ||
      '';
    if (declaredScope && declaredScope !== profile.appScope) {
      return {
        present: true,
        fresh: false,
        mechanismPresent: false,
        withoutTt: 0,
        hydrationViolations: null,
        reason: 'mismatched_app_scope',
        path: rel(evidencePath, appRoot),
      };
    }
    const hasExplicitTimestamp = typeof raw?.timestamp === 'string' && raw.timestamp.trim().length > 0;
    const isDeterministicJcsV1 =
      !hasExplicitTimestamp &&
      typeof raw?.app_scope === 'string' &&
      raw.app_scope.trim() === profile.appScope;
    const ts = hasExplicitTimestamp
      ? Date.parse(String(raw.timestamp))
      : isDeterministicJcsV1
        ? fs.statSync(evidencePath).mtimeMs
        : NaN;
    const ageMs = Number.isFinite(ts) ? Date.now() - ts : Infinity;
    const fresh = ageMs >= -60_000 && ageMs <= maxAgeMs;
    const iw = raw.isolated_worlds || {};
    const withoutTt = Number(iw.without_tt ?? -1);
    const hydrationViolations = Number(raw.hydration_violations ?? -1);
    const probeOk =
      fresh &&
      iw.iframe_about_blank_probed === true &&
      iw.inner_html_blocked === true &&
      iw.script_text_blocked === true &&
      iw.worker_plain_string_blocked === true &&
      withoutTt === 0 &&
      hydrationViolations === 0;
    return {
      present: true,
      fresh,
      mechanismPresent: probeOk,
      withoutTt: Number.isFinite(withoutTt) && withoutTt >= 0 ? withoutTt : 0,
      hydrationViolations: Number.isFinite(hydrationViolations) ? hydrationViolations : null,
      reason: probeOk ? 'verified_playwright_e2e' : (!fresh ? 'stale_playwright_artifact' : 'probe_failed'),
      path: rel(evidencePath, appRoot),
    };
  } catch {
    return {
      present: true,
      fresh: false,
      mechanismPresent: false,
      withoutTt: 0,
      hydrationViolations: null,
      reason: 'unreadable_playwright_artifact',
      path: rel(evidencePath, appRoot),
    };
  }
}

export function validateTelemetry7dPayload(raw, options = {}) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { valid: false, reason: 'telemetry_not_object' };
  }
  if (
    options.expectedSchema &&
    typeof raw.schema === 'string' &&
    raw.schema.trim() !== options.expectedSchema
  ) {
    return { valid: false, reason: 'invalid_telemetry_schema' };
  }
  if (
    options.expectedAppScope &&
    typeof raw.app_scope === 'string' &&
    raw.app_scope.trim() !== options.expectedAppScope
  ) {
    return { valid: false, reason: 'mismatched_app_scope' };
  }
  const windowDays = raw.window_days;
  const violationsLegitimate = raw.violations_legitimate;
  const sourcesIndependent = raw.sources_independent;
  const eligibleForEnforce = raw.eligible_for_enforce;

  if (typeof windowDays !== 'number' || !Number.isFinite(windowDays) || windowDays < 0) {
    return { valid: false, reason: 'invalid_window_days' };
  }
  if (
    typeof violationsLegitimate !== 'number' ||
    !Number.isInteger(violationsLegitimate) ||
    violationsLegitimate < 0
  ) {
    return { valid: false, reason: 'invalid_violations_legitimate' };
  }
  if (
    !Array.isArray(sourcesIndependent) ||
    sourcesIndependent.length === 0 ||
    !sourcesIndependent.every((s) => typeof s === 'string' && s.trim().length > 0)
  ) {
    return { valid: false, reason: 'invalid_sources_independent' };
  }
  if (typeof eligibleForEnforce !== 'boolean') {
    return { valid: false, reason: 'invalid_eligible_for_enforce' };
  }
  if (eligibleForEnforce && (windowDays < 7 || violationsLegitimate > 0)) {
    return { valid: false, reason: 'inconsistent_eligible_for_enforce' };
  }

  return {
    valid: true,
    reason: 'valid',
    windowDays,
    violationsLegitimate,
    sourcesIndependent,
    eligibleForEnforce,
  };
}

/**
 * Verifica em modo somente leitura e fail-closed se o store SQLite de
 * `@arkhe/offline-web-policy` existe, possui schema compatível (`csp_report_events`
 * e `csp_report_meta`) e não pertence exclusivamente a outro `appScope`.
 * @param {string} storePath
 * @param {string} expectedAppScope
 * @returns {string}
 */
function verifyOfflineWebPolicySqliteStore(storePath, expectedAppScope) {
  if (typeof storePath !== 'string' || storePath.trim().length === 0 || storePath.trim() === ':memory:') {
    throw new Error(
      `FAIL_CLOSED [${TELEMETRY_EXPORT_ERROR_CODES.STORE_PATH_MISSING}]: caminho do store SQLite obrigatório para "${expectedAppScope}"`,
    );
  }
  const resolvedPath = path.resolve(storePath.trim());
  if (!fs.existsSync(resolvedPath) || !fs.statSync(resolvedPath).isFile()) {
    throw new Error(
      `FAIL_CLOSED [${TELEMETRY_EXPORT_ERROR_CODES.STORE_NOT_FOUND}]: banco SQLite de telemetria CSP inexistente em "${resolvedPath}" para "${expectedAppScope}"`,
    );
  }

  let db;
  try {
    db = new DatabaseSync(resolvedPath, { readOnly: true });
    const tableRows = db
      .prepare("SELECT name FROM sqlite_master WHERE type = 'table'")
      .all();
    const tableNames = new Set(tableRows.map((row) => String(row.name ?? '')));
    if (!tableNames.has('csp_report_events') || !tableNames.has('csp_report_meta')) {
      throw new Error(
        `FAIL_CLOSED [${TELEMETRY_EXPORT_ERROR_CODES.STORE_INCOMPATIBLE_SCHEMA}]: banco SQLite em "${resolvedPath}" não possui tabelas obrigatórias (csp_report_events, csp_report_meta)`,
      );
    }

    const eventCols = new Set(
      db.prepare('PRAGMA table_info(csp_report_events)').all().map((row) => String(row.name ?? '')),
    );
    const metaCols = new Set(
      db.prepare('PRAGMA table_info(csp_report_meta)').all().map((row) => String(row.name ?? '')),
    );
    const hasEventCols =
      eventCols.has('app_scope') && eventCols.has('category') && eventCols.has('received_at_ms');
    const hasMetaCols =
      metaCols.has('app_scope') && metaCols.has('key') && metaCols.has('value');
    if (!hasEventCols || !hasMetaCols) {
      throw new Error(
        `FAIL_CLOSED [${TELEMETRY_EXPORT_ERROR_CODES.STORE_INCOMPATIBLE_SCHEMA}]: schema SQLite incompatível em "${resolvedPath}"`,
      );
    }

    const scopeRows = db
      .prepare(
        `SELECT DISTINCT app_scope FROM csp_report_meta
         UNION
         SELECT DISTINCT app_scope FROM csp_report_events`,
      )
      .all();
    const persistedScopes = scopeRows
      .map((row) => String(row.app_scope ?? '').trim().toLowerCase())
      .filter(Boolean);
    if (persistedScopes.length > 0 && !persistedScopes.includes(expectedAppScope)) {
      throw new Error(
        `FAIL_CLOSED [${TELEMETRY_EXPORT_ERROR_CODES.STORE_SCOPE_MISMATCH}]: banco SQLite em "${resolvedPath}" pertence a outro appScope (${persistedScopes.join(', ')}), esperado "${expectedAppScope}"`,
      );
    }
  } catch (err) {
    if (err instanceof Error && err.message.startsWith('FAIL_CLOSED [')) {
      throw err;
    }
    throw new Error(
      `FAIL_CLOSED [${TELEMETRY_EXPORT_ERROR_CODES.STORE_INCOMPATIBLE_SCHEMA}]: falha ao inspecionar banco SQLite em "${resolvedPath}": ${err instanceof Error ? err.message : String(err)}`,
    );
  } finally {
    if (db) {
      db.close();
    }
  }

  return resolvedPath;
}

/**
 * Exporta a telemetria persistida de 7 dias particionada por appScope/originFilter,
 * roteando de forma fail-closed pelo backend declarado em `profile.telemetryBackend`
 * (`intra-sqlite` ou `offline-web-policy-sqlite`).
 * @param {{
 *   dataDir?: string;
 *   storePath?: string;
 *   appDir?: string;
 *   appRoot?: string;
 *   outputPath?: string;
 *   now?: number;
 *   windowDays?: number;
 *   appScope?: string;
 *   originFilter?: string;
 *   origin?: string;
 * }} [options]
 */
export function exportTelemetry7d(options = {}) {
  const requestedScope = options.appScope === undefined ? DEFAULT_APP_SCOPE : options.appScope;
  const profile = resolveAppProfile(requestedScope);
  const appRoot = options.appDir ?? options.appRoot ?? profile.defaultAppDir;
  const defaultTelemetryPath = path.join(appRoot, profile.telemetryRelPath);
  const outputPath =
    options.outputPath ?? process.env.ARKHE_TT_TELEMETRY_PATH ?? defaultTelemetryPath;
  const appScope = profile.appScope;

  if (profile.telemetryBackend === 'offline-web-policy-sqlite') {
    const rawStorePath =
      options.storePath ??
      (process.env.ARKHE_CSP_REPORT_DB_PATH?.trim() ||
        (profile.defaultTelemetryDbRelPath
          ? path.join(appRoot, profile.defaultTelemetryDbRelPath)
          : ''));
    const resolvedStorePath = verifyOfflineWebPolicySqliteStore(rawStorePath, appScope);
    const owpOptions = {
      appScope,
      storePath: resolvedStorePath,
    };
    if (typeof options.now === 'number' && Number.isFinite(options.now)) {
      owpOptions.now = options.now;
    }
    if (typeof options.windowDays === 'number' && options.windowDays > 0) {
      owpOptions.windowDays = options.windowDays;
    }

    const artifact = exportCspTelemetry7d(owpOptions);
    const payload = validateCspTelemetry7dArtifact(artifact, appScope);
    const validation = validateTelemetry7dPayload(payload, {
      expectedAppScope: profile.appScope,
      expectedSchema: profile.telemetrySchema,
    });
    if (!validation.valid) {
      throw new Error(`FAIL_CLOSED: telemetria exportada falhou na validação de schema: ${validation.reason}`);
    }

    fs.mkdirSync(path.dirname(outputPath), { recursive: true });
    fs.writeFileSync(outputPath, `${canonicalizeJcs(payload)}\n`, 'utf8');
    return { outputPath, payload };
  }

  const dataDir = options.dataDir ?? process.env.ARKHE_INTRA_DATA_DIR;
  const rawOrigin = options.originFilter ?? options.origin;
  const originFilter =
    typeof rawOrigin === 'string' && rawOrigin.trim() ? rawOrigin.trim() : undefined;
  const evalOptions = { dataDir, appScope };
  if (originFilter) {
    evalOptions.originFilter = originFilter;
  }
  if (typeof options.now === 'number' && Number.isFinite(options.now)) {
    evalOptions.now = options.now;
  }
  if (typeof options.windowDays === 'number' && options.windowDays > 0) {
    evalOptions.windowDays = options.windowDays;
  }

  try {
    const evaluation = evaluatePersistedPromotionWindow(evalOptions);
    const observedWindowDays = Math.max(
      evaluation.completeDays,
      evaluation.observedDaysInWindow,
    );
    const payload = {
      schema: profile.telemetrySchema,
      source: 'csp-reports.sqlite',
      app_scope: evaluation.appScope,
      origin_filter: evaluation.originFilter,
      window_days: observedWindowDays,
      target_window_days: evaluation.windowDays,
      complete_days: evaluation.completeDays,
      observed_days_in_window: evaluation.observedDaysInWindow,
      violations_legitimate: evaluation.violations_legitimate,
      unknown_requires_review: evaluation.counts.UNKNOWN_REQUIRES_REVIEW,
      sources_independent: ['csp_report_sqlite'],
      eligible_for_enforce: Boolean(evaluation.eligible),
      reason: evaluation.reason,
      counts: evaluation.counts,
    };

    const validation = validateTelemetry7dPayload(payload, {
      expectedAppScope: profile.appScope,
      expectedSchema: profile.telemetrySchema,
    });
    if (!validation.valid) {
      throw new Error(`Exported telemetry failed schema validation: ${validation.reason}`);
    }

    fs.mkdirSync(path.dirname(outputPath), { recursive: true });
    fs.writeFileSync(outputPath, `${JSON.stringify(payload, null, 2)}\n`, 'utf8');
    return { outputPath, payload };
  } finally {
    closeCspReportStore(dataDir);
  }
}

function readTelemetry7dEvidence(profile, appRoot) {
  const defaultTelemetryPath = path.join(appRoot, profile.telemetryRelPath);
  const telemetryPath = process.env.ARKHE_TT_TELEMETRY_PATH || defaultTelemetryPath;
  if (!fs.existsSync(telemetryPath)) {
    return {
      present: false,
      schemaValid: false,
      verified: false,
      windowDays: 0,
      violationsLegitimate: null,
      eligibleForEnforce: false,
      sourcesIndependent: [],
      reason: 'no_telemetry_artifact',
      path: rel(telemetryPath, appRoot),
    };
  }
  try {
    const raw = JSON.parse(fs.readFileSync(telemetryPath, 'utf8'));
    const validation = validateTelemetry7dPayload(raw, {
      expectedAppScope: profile.appScope,
      expectedSchema: profile.telemetrySchema,
    });
    if (!validation.valid) {
      return {
        present: true,
        schemaValid: false,
        verified: false,
        windowDays: 0,
        violationsLegitimate: null,
        eligibleForEnforce: false,
        sourcesIndependent: [],
        reason: validation.reason,
        path: rel(telemetryPath, appRoot),
      };
    }
    const verified =
      validation.windowDays >= 7 &&
      validation.violationsLegitimate === 0 &&
      validation.eligibleForEnforce === true;
    return {
      present: true,
      schemaValid: true,
      verified,
      windowDays: validation.windowDays,
      violationsLegitimate: validation.violationsLegitimate,
      eligibleForEnforce: validation.eligibleForEnforce,
      sourcesIndependent: validation.sourcesIndependent,
      reason: verified ? 'verified_telemetry_7d' : 'telemetry_not_eligible',
      path: rel(telemetryPath, appRoot),
    };
  } catch {
    return {
      present: true,
      schemaValid: false,
      verified: false,
      windowDays: 0,
      violationsLegitimate: null,
      eligibleForEnforce: false,
      sourcesIndependent: [],
      reason: 'unreadable_telemetry_artifact',
      path: rel(telemetryPath, appRoot),
    };
  }
}

const args = process.argv.slice(2);
const flags = new Set(args);
const REPORT_ONLY = flags.has('--report-only');

const crypto = await import('node:crypto');
const BANNED_CANARY_WORDS = ['test', 'marker', 'evil', 'payload', 'javascript'];
function routeCanary(route) {
  const hash = crypto.createHash('sha1').update(route).digest('hex');
  return String(parseInt(hash.slice(0, 8), 16) % 100000000).padStart(4, '0');
}
const DEFAULT_ROUTE = '/assistente';
const DEFAULT_CANARY = routeCanary(DEFAULT_ROUTE);
const PROBE_RAW = `${DEFAULT_CANARY} ' < > & / enc-probe`;

function walk(dir, exts, out = []) {
  if (!fs.existsSync(dir)) return out;
  const stat = fs.statSync(dir);
  if (stat.isFile()) {
    if (exts.includes(path.extname(dir))) out.push(dir);
    return out;
  }
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name.startsWith('.') || entry.name === 'node_modules' || entry.name === '.next' || entry.name === 'dist') continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walk(full, exts, out);
    else if (exts.includes(path.extname(entry.name))) out.push(full);
  }
  return out;
}

function rel(file, baseRoot = SUPPORTED_APP_PROFILES[DEFAULT_APP_SCOPE].defaultAppDir) {
  return path.relative(baseRoot, file).replace(/\\/g, '/');
}

function gitCommit(cwd = SUPPORTED_APP_PROFILES[DEFAULT_APP_SCOPE].defaultAppDir) {
  try {
    return execSync('git rev-parse --short HEAD', { cwd, encoding: 'utf8' }).trim();
  } catch {
    return 'unknown';
  }
}

function encodeHtmlBody(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function encodeHtmlAttr(str) {
  return encodeHtmlBody(str)
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function checkCanary(canary) {
  if (!/^\d{4,}$/.test(canary)) return { ok: false, reason: 'canary must be numeric (4+ digits)' };
  const lower = canary.toLowerCase();
  for (const w of BANNED_CANARY_WORDS) {
    if (lower.includes(w)) return { ok: false, reason: `canary contains banned word: ${w}` };
  }
  return { ok: true, reason: null };
}

function isAllowlistedStaticSvgBypass(text) {
  const trustCalls = [...text.matchAll(/\bbypassSecurityTrust\w*\s*\(([^)]*)\)/g)];
  if (trustCalls.length !== 1) return false;
  if (!/\bbypassSecurityTrustHtml\s*\(\s*[A-Z][A-Z0-9_]*\s*\[\s*\w+\s*\]\s*\)/.test(trustCalls[0][0])) {
    return false;
  }
  if (/\$\{|<script\b|\bon[a-z]+\s*=|javascript:|<foreignobject\b/i.test(text)) {
    return false;
  }
  return true;
}

/**
 * Valida em modo fail-closed o componente Server-only `StaticJsonLd`.
 * Permite exatamente um `dangerouslySetInnerHTML` em `<script type="application/ld+json">`
 * alimentado exclusivamente por objeto JSON estático validado e escapado (nunca string de usuário).
 * @param {string} text
 * @returns {boolean}
 */
export function isAllowlistedStaticJsonLd(text) {
  if (typeof text !== 'string' || text.trim().length === 0) return false;
  if (/^\s*['"]use client['"]\s*;?/m.test(text)) return false;
  if (!/typeof\s+window\s*!==\s*['"]undefined['"]/.test(text)) return false;

  const escapeHatchCalls = [...text.matchAll(/\bdangerouslySetInnerHTML\b/g)];
  if (escapeHatchCalls.length !== 1) return false;

  const scriptTagMatch = text.match(
    /<script\b[^>]*\btype\s*=\s*["']application\/ld\+json["'][^>]*\bdangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\}\}\s*\/>/s,
  );
  if (!scriptTagMatch) return false;

  const serializedIdent = scriptTagMatch[1];
  const assignedFromSerializer = new RegExp(
    `\\bconst\\s+${serializedIdent}\\s*=\\s*serializeStaticJsonLd\\s*\\(`,
  ).test(text);
  if (!assignedFromSerializer) return false;

  const hasSerializerFn = /\bexport\s+function\s+serializeStaticJsonLd\s*\(/.test(text);
  const hasPlainObjectCheck = /\bObject\.getPrototypeOf\s*\(/.test(text);
  const hasSchemaContextCheck = /\[['"]@context['"]\]\s*!==\s*['"]https:\/\/schema\.org['"]/.test(text);
  const hasJsonStringify = /\bJSON\.stringify\s*\(/.test(text);
  const hasLtEscape = /\.replace\(\s*\/<\/g\s*,\s*['"]\\\\u003c['"]\s*\)/.test(text);
  if (!hasSerializerFn || !hasPlainObjectCheck || !hasSchemaContextCheck || !hasJsonStringify || !hasLtEscape) {
    return false;
  }

  if (/\b(?:eval|Function)\s*\(|<foreignobject\b|javascript:|\bon[a-z]+\s*=/i.test(text)) {
    return false;
  }
  return true;
}

export function scanSourceText(text, file = '<synthetic>', options = {}) {
  const violations = [];
  let sinksMapped = 0;
  let sinksUnknown = 0;
  let domSinkHits = 0;
  let passthroughPolicyHits = 0;
  let escapeHatchHits = 0;
  let dangerousSchemeHits = 0;
  let eventAttrHits = 0;
  let regexCspHits = 0;
  let exfilGadgetHits = 0;
  let dompurifyConfigHits = 0;

  // G1 / D6: setAttribute('on...')
  for (const m of text.matchAll(/setAttribute\s*\(\s*['"]on\w+['"]/gi)) {
    eventAttrHits++;
    violations.push({ gate: 'G1', code: 'REJECTED_EVENT_ATTR_INJECTION', file, match: m[0] });
  }

  // G2 / G5: raw DOM injection sinks (legacy + modern HTML parser sinks)
  for (const m of text.matchAll(
    /\.(?:innerHTML|outerHTML)\s*=|document\.writeln?\s*\(|\b(?:setHTMLUnsafe|insertAdjacentHTML|createContextualFragment)\s*\(|Document\.parseHTMLUnsafe\s*\(/g,
  )) {
    domSinkHits++;
    sinksMapped++;
    sinksUnknown++;
    violations.push({ gate: 'G2', code: 'REJECTED_UNSAFE_SINK', file, match: m[0] });
  }
  if (/createHTML\s*:\s*\(\s*\w+\s*\)\s*=>\s*\w+\b/.test(text)) {
    passthroughPolicyHits++;
    violations.push({ gate: 'G2', code: 'REJECTED_PASSTHROUGH_POLICY', file, match: 'createHTML passthrough' });
  }

  // G2: serviceWorker.register requires a named Trusted Types policy (createScriptURL)
  const swRegisterMatches = [...text.matchAll(/\bserviceWorker\.register\s*\(\s*([^,)]+)/g)];
  if (swRegisterMatches.length > 0) {
    const hasNamedScriptUrlPolicy =
      /trustedTypes\.createPolicy\s*\(\s*['"](?!default['"])[a-zA-Z0-9#_-]+['"]/.test(text) &&
      /\bcreateScriptURL\s*\(/.test(text);
    for (const m of swRegisterMatches) {
      const firstArg = m[1].trim();
      const isRawStringLiteral = /^['"`]/.test(firstArg);
      if (isRawStringLiteral || !hasNamedScriptUrlPolicy) {
        domSinkHits++;
        sinksMapped++;
        sinksUnknown++;
        violations.push({
          gate: 'G2',
          code: 'REJECTED_UNSAFE_SW_REGISTER',
          file,
          match: m[0].trim(),
        });
      }
    }
  }

  // G3: DOMPurify hardening rules (IN_PLACE: false, <template> isolation, DTD/SVG protection)
  if (/\bIN_PLACE\s*:\s*true\b/.test(text)) {
    dompurifyConfigHits++;
    violations.push({ gate: 'G3', code: 'REJECTED_DOMPURIFY_IN_PLACE', file, match: 'IN_PLACE: true' });
  }
  if (/\bDOMPurify\.sanitize\s*\(/i.test(text)) {
    const hasTemplateIsolation = /<template\b|createElement\s*\(\s*['"]template['"]\s*\)|template\.innerHTML|\bRETURN_DOM_FRAGMENT\s*:\s*true\b/i.test(text);
    const hasDtdSvgProtection = /\bFORBID_TAGS\b[\s\S]*?(?:svg|math)|USE_PROFILES\s*:\s*\{[^}]*\bhtml\s*:\s*true|<!(?:\(\?:)?DOCTYPE/i.test(text);
    if (!hasTemplateIsolation || !hasDtdSvgProtection) {
      dompurifyConfigHits++;
      violations.push({
        gate: 'G3',
        code: 'REJECTED_UNSAFE_DOMPURIFY_CONFIG',
        file,
        match: `template=${hasTemplateIsolation}, dtd_svg=${hasDtdSvgProtection}`,
      });
    }
  }

  // G4: regex post-processing of <script> tags
  if (/\.replace\(\s*\/<script\b/i.test(text)) {
    regexCspHits++;
    violations.push({ gate: 'G4', code: 'REJECTED_REGEX_CSP', file, match: 'regex <script> replace' });
  }

  // G5: framework escape hatches & dangerous URL schemes
  const staticSvgAllowed = Boolean(options.allowStaticSvgBypass) && isAllowlistedStaticSvgBypass(text);
  const staticJsonLdAllowed = Boolean(options.allowStaticJsonLd) && isAllowlistedStaticJsonLd(text);
  for (const m of text.matchAll(/\b(?:dangerouslySetInnerHTML|bypassSecurityTrust\w*|unsafeHTML)\b/g)) {
    if (staticSvgAllowed && m[0] === 'bypassSecurityTrustHtml') {
      continue;
    }
    if (staticJsonLdAllowed && m[0] === 'dangerouslySetInnerHTML') {
      continue;
    }
    escapeHatchHits++;
    sinksMapped++;
    violations.push({ gate: 'G5', code: 'REJECTED_ESCAPE_HATCH', file, match: m[0] });
  }
  for (const m of text.matchAll(/['"`](?:javascript:|data:text\/html)/gi)) {
    // ignore validator/test detection regex strings clearly checking schemes
    if (!/startsWith|includes|RegExp|test\(|reject|block|invalid/i.test(text.slice(Math.max(0, m.index - 40), m.index + 60))) {
      dangerousSchemeHits++;
      violations.push({ gate: 'G5', code: 'REJECTED_DANGEROUS_SCHEME', file, match: m[0] });
    }
  }

  // G9: DoH / JSONP exfiltration gadgets
  for (const m of text.matchAll(/\b(?:dns\.google|cloudflare-dns\.com|doh\.opendns\.com)\b|[?&]callback=/gi)) {
    exfilGadgetHits++;
    violations.push({ gate: 'G9', code: 'REJECTED_EXFIL_GADGET', file, match: m[0] });
  }

  return {
    violations,
    sinksMapped,
    sinksUnknown,
    domSinkHits,
    passthroughPolicyHits,
    escapeHatchHits,
    dangerousSchemeHits,
    eventAttrHits,
    regexCspHits,
    exfilGadgetHits,
    dompurifyConfigHits,
  };
}

/**
 * Audita o Service Worker raiz (`public/sw.js`) garantindo:
 * - proibição de `importScripts`, `eval` e `new Function`;
 * - política estrita network-only para `/api/*` (sem cache de respostas de API);
 * - escopo de cache restrito a `/_next/static/*`.
 * @param {string} swSrc
 * @param {string} [file]
 */
export function auditRootServiceWorker(swSrc, file = 'public/sw.js') {
  const violations = [];
  if (/\b(?:importScripts|eval)\s*\(|\bnew\s+Function\s*\(/.test(swSrc)) {
    violations.push({
      gate: 'G2',
      code: 'REJECTED_SW_UNSAFE_EXEC',
      file,
      match: 'importScripts/eval/new Function forbidden in root Service Worker',
    });
  }

  const hasApiPrefixGuard =
    /['"`]\/api\/['"`]/.test(swSrc) &&
    /startsWith\s*\(\s*(?:API_PREFIX|['"`]\/api\/['"`])\s*\)/.test(swSrc) &&
    /cache\s*:\s*['"]no-store['"]/.test(swSrc);
  if (!hasApiPrefixGuard) {
    violations.push({
      gate: 'G4',
      code: 'REJECTED_SW_API_NOT_NETWORK_ONLY',
      file,
      match: 'root Service Worker must enforce strict network-only (no-store) for /api/*',
    });
  }

  const cachesData = /\bcache\.(?:put|add|addAll)\s*\(/.test(swSrc);
  const restrictsToNextStatic =
    /['"`]\/_next\/static\/['"`]/.test(swSrc) &&
    /startsWith\s*\(\s*(?:NEXT_STATIC_PREFIX|['"`]\/_next\/static\/['"`])\s*\)/.test(swSrc);
  if (cachesData && !restrictsToNextStatic) {
    violations.push({
      gate: 'G4',
      code: 'REJECTED_SW_UNSCOPED_CACHE',
      file,
      match: 'root Service Worker cache writes must be restricted to /_next/static/*',
    });
  }

  return { ok: violations.length === 0, violations };
}

/**
 * Audita cabeçalhos de segurança (CSP enforce/report-only, base-uri 'none', X-Content-Type-Options).
 * @param {string} nextConfig
 * @param {string} [file]
 * @param {string} [middlewareSrc]
 * @param {{
 *   requiredTrustedTypesPolicies?: readonly string[];
 *   trustedTypesPhase?: 'enforce' | 'report-only';
 * }} [options]
 */
export function auditSecurityHeaders(nextConfig, file = 'next.config.mjs', middlewareSrc = '', options = {}) {
  const violations = [];
  const requiredPolicies =
    options.requiredTrustedTypesPolicies ??
    SUPPORTED_APP_PROFILES[DEFAULT_APP_SCOPE].requiredTrustedTypesPolicies;
  const trustedTypesPhase =
    options.trustedTypesPhase ??
    SUPPORTED_APP_PROFILES[DEFAULT_APP_SCOPE].trustedTypesPhase;
  if (!TRUSTED_TYPES_PHASES.includes(trustedTypesPhase)) {
    throw new Error(
      `FAIL_CLOSED: trustedTypesPhase inválido "${String(trustedTypesPhase)}" (suportados: ${TRUSTED_TYPES_PHASES.join(', ')})`,
    );
  }
  const extractHeaderValue = (name) => {
    const m = nextConfig.match(new RegExp(`key:\\s*['"]${name}['"][\\s\\S]*?value:\\s*(?:\`([^\`]+)\`|"([^"]+)"|'([^']+)')`));
    return m ? (m[1] ?? m[2] ?? m[3] ?? '') : '';
  };

  let middlewareReportOnlyCsp = '';
  let middlewareEnforceSrc = middlewareSrc;
  if (middlewareSrc) {
    const constRoMatch = middlewareSrc.match(
      /\bTRUSTED_TYPES_REPORT_ONLY\s*=\s*(?:`([^`]+)`|"([^"]+)"|'([^']+)')/,
    );
    if (constRoMatch) {
      middlewareReportOnlyCsp = constRoMatch[1] ?? constRoMatch[2] ?? constRoMatch[3] ?? '';
      middlewareEnforceSrc = middlewareEnforceSrc.replace(constRoMatch[0], '');
    }
    const inlineRoMatch = middlewareSrc.match(
      /headers\.set\s*\(\s*['"]Content-Security-Policy-Report-Only['"]\s*,\s*(?:`([^`]+)`|"([^"]+)"|'([^']+)')\s*\)/,
    );
    if (inlineRoMatch) {
      const inlineVal = inlineRoMatch[1] ?? inlineRoMatch[2] ?? inlineRoMatch[3] ?? '';
      middlewareReportOnlyCsp = [middlewareReportOnlyCsp, inlineVal].filter(Boolean).join('; ');
      middlewareEnforceSrc = middlewareEnforceSrc.replace(inlineRoMatch[0], '');
    }
  }

  const nextConfigEnforceCsp = extractHeaderValue('Content-Security-Policy');
  const hasMiddlewareCsp = Boolean(middlewareSrc) && /headers\.set\s*\(\s*['"]Content-Security-Policy['"]/.test(middlewareSrc);
  const enforceCsp = [nextConfigEnforceCsp, hasMiddlewareCsp ? middlewareEnforceSrc : ''].filter(Boolean).join('; ');
  const reportOnlyCsp = [
    extractHeaderValue('Content-Security-Policy-Report-Only'),
    middlewareReportOnlyCsp,
  ].filter(Boolean).join('; ');
  const xContentTypeOptions = extractHeaderValue('X-Content-Type-Options');
  const allCsp = `${enforceCsp}; ${reportOnlyCsp}`;

  const hasCsp = Boolean(enforceCsp);
  const hasObjectSrcNone = /object-src\s+'none'/i.test(enforceCsp);
  const hasScriptSrcAttrNone = /script-src-attr\s+'none'/i.test(enforceCsp);
  const hasFormActionSelf = /form-action\s+'(?:self|none)'/i.test(enforceCsp);
  const hasBaseUri = /base-uri\s+'none'/i.test(enforceCsp);
  const hasFrameAncestors = /frame-ancestors\s+'(?:none|self)'/i.test(enforceCsp);
  const hasNosniff = xContentTypeOptions.trim().toLowerCase() === 'nosniff';
  const hasStrictDynamic = /strict-dynamic/i.test(enforceCsp);
  const hasUnsafeInlineWithNonce = /script-src[^;]*'(?:nonce-|sha256-)[^;]*'unsafe-inline'|script-src[^;]*'unsafe-inline'[^;]*'(?:nonce-|sha256-)/i.test(enforceCsp);
  const hasTrustedTypesEval = /'trusted-types-eval'/i.test(allCsp);
  const primaryEnforceCsp = hasMiddlewareCsp ? middlewareEnforceSrc : enforceCsp;
  const hasTrustedTypesEnforced = /require-trusted-types-for\s+'script'/i.test(primaryEnforceCsp);
  const hasTrustedTypesReportOnly = !hasTrustedTypesEnforced && /require-trusted-types-for\s+'script'/i.test(reportOnlyCsp);
  const hasAllowDuplicates = /trusted-types[^;]*\ballow-duplicates\b/i.test(allCsp);
  const sharedNonce = /script-src[^;]*'nonce-([^']+)'[\s\S]*?style-src[^;]*'nonce-\1'/i.test(enforceCsp);
  const ttMatch = allCsp.match(/trusted-types\s+([^;'"`]+)/i);
  const ttPolicies = ttMatch ? ttMatch[1].trim().split(/\s+/) : [];
  const hasAllRequiredPolicies = requiredPolicies.every((policy) => ttPolicies.includes(policy));
  const hasDefaultPolicy = ttPolicies.includes('default');
  const policiesCount = (enforceCsp ? 1 : 0) + (reportOnlyCsp ? 1 : 0);

  if (!hasScriptSrcAttrNone) {
    violations.push({ gate: 'G4', code: 'REJECTED_SCRIPT_SRC_ATTR', file, match: "missing script-src-attr 'none' in enforce CSP" });
  }
  if (hasTrustedTypesEval) {
    violations.push({ gate: 'G4', code: 'REJECTED_TRUSTED_TYPES_EVAL', file, match: "'trusted-types-eval' forbidden in any CSP policy" });
  }
  if (hasAllowDuplicates) {
    violations.push({ gate: 'G2', code: 'REJECTED_ALLOW_DUPLICATES', file, match: 'allow-duplicates forbidden in trusted-types directive' });
  }
  if (!hasTrustedTypesEnforced) {
    if (!(hasTrustedTypesReportOnly && trustedTypesPhase === 'report-only')) {
      violations.push({
        gate: hasTrustedTypesReportOnly ? 'G10' : 'G2',
        code: hasTrustedTypesReportOnly ? 'REJECTED_REPORT_ONLY_ONLY' : 'REJECTED_TRUSTED_TYPES_DISABLED',
        file,
        match: hasTrustedTypesReportOnly
          ? "require-trusted-types-for 'script' is Report-Only (not enforced)"
          : "missing require-trusted-types-for 'script'",
      });
    }
  }
  if (hasUnsafeInlineWithNonce) {
    violations.push({ gate: 'G4', code: 'REJECTED_CSP_DIRECTIVES', file, match: "'unsafe-inline' coexists with nonce/hash" });
  }
  if (!hasObjectSrcNone || !hasFormActionSelf) {
    violations.push({ gate: 'G4', code: 'REJECTED_CSP_DIRECTIVES', file, match: `object-src-none=${hasObjectSrcNone}, form-action=${hasFormActionSelf}` });
  }
  if (!hasBaseUri) {
    violations.push({ gate: 'G4', code: 'REJECTED_BASE_URI', file, match: "missing base-uri 'none' in enforce CSP" });
  }
  if (!hasFrameAncestors) {
    violations.push({ gate: 'G4', code: 'REJECTED_FRAME_ANCESTORS', file, match: "missing frame-ancestors 'none' or 'self' in enforce CSP" });
  }
  if (!hasNosniff) {
    violations.push({ gate: 'G13', code: 'REJECTED_MISSING_NOSNIFF', file, match: 'missing X-Content-Type-Options: nosniff' });
  }
  if (sharedNonce) {
    violations.push({ gate: 'G4', code: 'REJECTED_SHARED_NONCE_HIJACK', file, match: 'same nonce shared between script-src and style-src' });
  }
  if (!hasAllRequiredPolicies) {
    violations.push({ gate: 'G2', code: 'REJECTED_MISSING_FRAMEWORK_POLICY', file, match: `policies=${ttPolicies.join(',')}` });
  }
  if (hasDefaultPolicy) {
    violations.push({ gate: 'G2', code: 'REJECTED_WILDCARD_DEFAULT_POLICY', file, match: "wildcard 'default' policy must be replaced by explicit named policies" });
  }

  return {
    violations,
    enforceCsp,
    reportOnlyCsp,
    hasCsp,
    hasObjectSrcNone,
    hasScriptSrcAttrNone,
    hasFormActionSelf,
    hasBaseUri,
    hasFrameAncestors,
    hasNosniff,
    hasStrictDynamic,
    hasUnsafeInlineWithNonce,
    hasTrustedTypesEval,
    hasTrustedTypesEnforced,
    hasTrustedTypesReportOnly,
    trustedTypesPhase,
    hasAllowDuplicates,
    sharedNonce,
    ttPolicies,
    policiesCount,
  };
}

export function checkAngularServerRenderMode(routesServerSrc, configServerSrc = '') {
  if (!routesServerSrc || !routesServerSrc.trim()) {
    return {
      ok: false,
      code: 'REJECTED_STATIC_LAYOUT_NONCE_SKIP',
      message: 'src/app/app.routes.server.ts não encontrado',
    };
  }
  const hasServerMode = /renderMode\s*:\s*RenderMode\.Server\b/.test(routesServerSrc);
  const hasPrerenderMode = /\bRenderMode\.Prerender\b/.test(routesServerSrc);
  if (hasPrerenderMode) {
    return {
      ok: false,
      code: 'REJECTED_STATIC_LAYOUT_NONCE_SKIP',
      message: 'RenderMode.Prerender é proibido com CSP_NONCE por requisição',
    };
  }
  if (!hasServerMode) {
    return {
      ok: false,
      code: 'REJECTED_STATIC_LAYOUT_NONCE_SKIP',
      message: 'app.routes.server.ts deve declarar renderMode: RenderMode.Server',
    };
  }
  if (configServerSrc && !/\bCSP_NONCE\b/.test(configServerSrc)) {
    return {
      ok: false,
      code: 'REJECTED_STATIC_LAYOUT_NONCE_SKIP',
      message: 'app.config.server.ts deve prover CSP_NONCE por requisição',
    };
  }
  return { ok: true, code: null, message: null };
}

/**
 * Audita cabeçalhos de segurança de aplicativos Angular SSR (`src/security-headers.ts` + `src/server.ts`).
 * @param {string} securityHeadersSrc
 * @param {string} serverSrc
 * @param {{
 *   requiredTrustedTypesPolicies?: readonly string[];
 *   trustedTypesPhase?: 'enforce' | 'report-only';
 * }} [options]
 */
export function auditAngularSecurityHeaders(securityHeadersSrc = '', serverSrc = '', options = {}) {
  const file = 'src/security-headers.ts';
  const requiredPolicies =
    options.requiredTrustedTypesPolicies ?? ['angular', 'angular#bundler', 'arkhe-worker'];
  const trustedTypesPhase = options.trustedTypesPhase ?? 'report-only';
  if (!TRUSTED_TYPES_PHASES.includes(trustedTypesPhase)) {
    throw new Error(
      `FAIL_CLOSED: trustedTypesPhase inválido "${String(trustedTypesPhase)}" (suportados: ${TRUSTED_TYPES_PHASES.join(', ')})`,
    );
  }

  const violations = [];
  const hasMiddlewareExport = /export\s+function\s+securityHeadersMiddleware\b/.test(securityHeadersSrc);
  const hasMiddlewareMount =
    /\bsecurityHeadersMiddleware\b/.test(serverSrc) &&
    /\bapp\.use\s*\(\s*securityHeadersMiddleware\s*\)/.test(serverSrc);
  const hasNoncePropagation = /\bcspNonce\b/.test(serverSrc) && /\bcspNonce\b/.test(securityHeadersSrc);

  if (!hasMiddlewareExport || !hasMiddlewareMount) {
    violations.push({
      gate: 'G4',
      code: 'REJECTED_MISSING_SECURITY_HEADERS_MIDDLEWARE',
      file: 'src/server.ts',
      match: `securityHeadersMiddleware export=${hasMiddlewareExport}, mounted=${hasMiddlewareMount}`,
    });
  }
  if (!hasNoncePropagation) {
    violations.push({
      gate: 'G4',
      code: 'REJECTED_MISSING_CSP_NONCE',
      file: 'src/server.ts',
      match: 'missing per-request cspNonce propagation between securityHeadersMiddleware and angularApp.handle',
    });
  }

  const usesBuildOfflineCsp =
    /\bbuildOfflineCsp\s*\(/.test(securityHeadersSrc) &&
    /setHeader\s*\(\s*['"]Content-Security-Policy['"]/.test(securityHeadersSrc);
  const usesBuildTrustedTypesRo =
    /\bbuildTrustedTypesReportOnlyCsp\s*\(/.test(securityHeadersSrc) &&
    /setHeader\s*\(\s*['"]Content-Security-Policy-Report-Only['"]/.test(securityHeadersSrc);
  const usesEnforceTrustedTypesOption =
    /buildRequestCsp\s*\([^)]*enforceTrustedTypes\s*:\s*true/.test(securityHeadersSrc) ||
    (!usesBuildTrustedTypesRo &&
      /\btrustedTypes\s*:\s*\{[\s\S]*?\benforce\s*:\s*true\b/.test(securityHeadersSrc));

  const extractLiteralHeader = (headerName) => {
    const m = securityHeadersSrc.match(
      new RegExp(`setHeader\\s*\\(\\s*['"]${headerName}['"]\\s*,\\s*(?:\`([^\`]+)\`|"([^"]+)"|'([^']+)')`),
    );
    return m ? (m[1] ?? m[2] ?? m[3] ?? '') : '';
  };

  const defaultAngularPolicies = ['angular', 'angular#bundler', 'arkhe-worker'];
  const parsePolicyArrayBody = (arrayBody) => {
    const out = [];
    if (/\.\.\.\s*DEFAULT_TRUSTED_TYPES_POLICIES\b/.test(arrayBody)) {
      out.push(...defaultAngularPolicies);
    }
    for (const item of arrayBody.matchAll(/['"]([^'"]+)['"]/g)) {
      if (!out.includes(item[1])) out.push(item[1]);
    }
    return out;
  };

  const extractArrayPolicies = (src) => {
    const inlineMatch = src.match(/\bpolicies\s*:\s*\[([^\]]+)\]/);
    if (inlineMatch) {
      return parsePolicyArrayBody(inlineMatch[1]);
    }
    const refMatch = src.match(/\bpolicies\s*:\s*([A-Za-z_$][A-Za-z0-9_$]*)/);
    if (refMatch) {
      const ident = refMatch[1];
      if (ident === 'DEFAULT_TRUSTED_TYPES_POLICIES') {
        return [...defaultAngularPolicies];
      }
      const declMatch = src.match(
        new RegExp(`\\b(?:export\\s+)?const\\s+${ident}\\s*(?::[^=]+)?=\\s*\\[([^\\]]+)\\]`),
      );
      if (declMatch) {
        return parsePolicyArrayBody(declMatch[1]);
      }
    }
    return null;
  };

  const literalEnforce = extractLiteralHeader('Content-Security-Policy');
  const literalReportOnly = extractLiteralHeader('Content-Security-Policy-Report-Only');

  let syntheticEnforce = literalEnforce;
  if (usesBuildOfflineCsp) {
    const baseOffline =
      "default-src 'self'; script-src 'self'; script-src-attr 'none'; style-src 'self' 'unsafe-inline'; font-src 'self'; base-uri 'none'; object-src 'none'; form-action 'self'; frame-ancestors 'none'";
    if (usesEnforceTrustedTypesOption) {
      const explicitPolicies = extractArrayPolicies(securityHeadersSrc) ?? ['angular', 'angular#bundler', 'arkhe-worker'];
      syntheticEnforce = `${baseOffline}; require-trusted-types-for 'script'; trusted-types ${explicitPolicies.join(' ')}`;
    } else {
      syntheticEnforce = baseOffline;
    }
  }

  let syntheticReportOnly = literalReportOnly;
  if (usesBuildTrustedTypesRo) {
    const explicitPolicies = extractArrayPolicies(securityHeadersSrc) ?? ['angular', 'angular#bundler', 'arkhe-worker'];
    syntheticReportOnly = `require-trusted-types-for 'script'; trusted-types ${explicitPolicies.join(' ')}`;
  }

  const hasNosniff = /setHeader\s*\(\s*['"]X-Content-Type-Options['"]\s*,\s*['"]nosniff['"]\s*\)/i.test(
    securityHeadersSrc,
  );
  const syntheticConfig = [
    'export default { async headers() { return [{ source: "/:path*", headers: [',
    hasNosniff ? "{ key: 'X-Content-Type-Options', value: 'nosniff' }," : '',
    syntheticEnforce ? `{ key: 'Content-Security-Policy', value: "${syntheticEnforce}" },` : '',
    syntheticReportOnly ? `{ key: 'Content-Security-Policy-Report-Only', value: "${syntheticReportOnly}" },` : '',
    '] }]; } };',
  ].join('\n');

  const audited = auditSecurityHeaders(syntheticConfig, file, '', {
    requiredTrustedTypesPolicies: requiredPolicies,
    trustedTypesPhase,
  });

  return {
    ...audited,
    violations: [...violations, ...audited.violations],
  };
}

/**
 * Executa o portão XSS-Gate em modo fail-closed.
 * @param {{
 *   appScope?: string;
 *   appDir?: string;
 *   appRoot?: string;
 *   reportPath?: string;
 *   reportOnly?: boolean;
 *   exitOnFail?: boolean;
 * }} [options]
 */
export function run(options = {}) {
  const requestedScope = options.appScope === undefined ? DEFAULT_APP_SCOPE : options.appScope;
  const profile = resolveAppProfile(requestedScope);
  const appRoot = options.appDir ?? options.appRoot ?? profile.defaultAppDir;
  const reportPath = options.reportPath ?? path.join(appRoot, profile.reportFile);
  const reportOnly = options.reportOnly ?? REPORT_ONLY;
  const exitOnFail = options.exitOnFail ?? true;
  const violations = [];
  const srcFiles = profile.scanDirs
    .flatMap((dir) => walk(path.join(appRoot, ...dir.split('/')), ['.ts', '.tsx', '.js', '.mjs']))
    .filter(f => !f.endsWith('.d.ts') && !f.endsWith('.spec.ts'));

  let sinksMapped = 0;
  let sinksUnknown = 0;
  let domSinkHits = 0;
  let passthroughPolicyHits = 0;
  let escapeHatchHits = 0;
  let dangerousSchemeHits = 0;
  let eventAttrHits = 0;
  let regexCspHits = 0;
  let exfilGadgetHits = 0;
  let dompurifyConfigHits = 0;

  const allowedSvgBypassSet = new Set(profile.allowedStaticSvgBypassFiles ?? []);
  const allowedJsonLdSet = new Set(profile.allowedStaticJsonLdFiles ?? []);
  for (const file of srcFiles) {
    const text = fs.readFileSync(file, 'utf8');
    const r = rel(file, appRoot);
    const scan = scanSourceText(text, r, {
      allowStaticSvgBypass: allowedSvgBypassSet.has(r),
      allowStaticJsonLd: allowedJsonLdSet.has(r),
    });
    violations.push(...scan.violations);
    sinksMapped += scan.sinksMapped;
    sinksUnknown += scan.sinksUnknown;
    domSinkHits += scan.domSinkHits;
    passthroughPolicyHits += scan.passthroughPolicyHits;
    escapeHatchHits += scan.escapeHatchHits;
    dangerousSchemeHits += scan.dangerousSchemeHits;
    eventAttrHits += scan.eventAttrHits;
    regexCspHits += scan.regexCspHits;
    exfilGadgetHits += scan.exfilGadgetHits;
    dompurifyConfigHits += scan.dompurifyConfigHits;
  }

  const rootSwPath = path.join(appRoot, 'public', 'sw.js');
  if (fs.existsSync(rootSwPath)) {
    const swAudit = auditRootServiceWorker(fs.readFileSync(rootSwPath, 'utf8'), 'public/sw.js');
    violations.push(...swAudit.violations);
  }

  // G3: sanitizer version check across package.json and pnpm-lock.yaml (DOMPurify >= 3.4.18 baseline)
  const pkg = JSON.parse(fs.readFileSync(path.join(appRoot, 'package.json'), 'utf8'));
  const sanitizerCheck = checkSanitizerWorkspace({ appRoot });
  const sanitizer = sanitizerCheck.versions.length > 0
    ? `dompurify@${sanitizerCheck.versions.join(',')}`
    : 'none';
  if (!sanitizerCheck.ok) {
    for (const hit of sanitizerCheck.hits) {
      violations.push({
        gate: 'G3',
        code: 'REJECTED_VULNERABLE_SANITIZER',
        file: hit.source,
        match: `dompurify@${hit.version} < ${hit.fixedIn} (${hit.cve})`,
      });
    }
  }

  // G2 / G4 / G10 / G13: inspect security headers by framework discriminator
  const isAngularSsr = profile.framework === 'angular-ssr';
  let cspSourceText = '';
  let hdr;
  if (isAngularSsr) {
    const securityHeadersPath = path.join(appRoot, 'src', 'security-headers.ts');
    const securityHeadersSrc = fs.existsSync(securityHeadersPath)
      ? fs.readFileSync(securityHeadersPath, 'utf8')
      : '';
    const serverPath = path.join(appRoot, 'src', 'server.ts');
    const serverSrc = fs.existsSync(serverPath) ? fs.readFileSync(serverPath, 'utf8') : '';
    cspSourceText = `${securityHeadersSrc}\n${serverSrc}`;
    hdr = auditAngularSecurityHeaders(securityHeadersSrc, serverSrc, {
      requiredTrustedTypesPolicies: profile.requiredTrustedTypesPolicies,
      trustedTypesPhase: profile.trustedTypesPhase,
    });
  } else {
    const nextConfigPath = path.join(appRoot, 'next.config.mjs');
    const nextConfig = fs.existsSync(nextConfigPath) ? fs.readFileSync(nextConfigPath, 'utf8') : '';
    const middlewarePath = path.join(appRoot, 'middleware.ts');
    const middlewareSrc = fs.existsSync(middlewarePath) ? fs.readFileSync(middlewarePath, 'utf8') : '';
    cspSourceText = `${nextConfig}\n${middlewareSrc}`;
    hdr = auditSecurityHeaders(nextConfig, 'next.config.mjs', middlewareSrc, {
      requiredTrustedTypesPolicies: profile.requiredTrustedTypesPolicies,
      trustedTypesPhase: profile.trustedTypesPhase,
    });
  }
  violations.push(...hdr.violations);

  // G6: canary discipline + encoder contract self-test (no false live claim)
  const canaryCheck = checkCanary(DEFAULT_CANARY);
  const bodyEncoded = encodeHtmlBody(PROBE_RAW);
  const attrEncoded = encodeHtmlAttr(PROBE_RAW);
  const bodyOk = bodyEncoded.includes('&lt;') && bodyEncoded.includes('&gt;') && bodyEncoded.includes('&amp;') && !bodyEncoded.includes('<');
  const attrOk = bodyOk && attrEncoded.includes('&#39;') && !attrEncoded.includes("'");

  if (!canaryCheck.ok) {
    violations.push({ gate: 'G6', code: 'REJECTED_WEAK_CANARY', file: 'scripts/xss-gate.mjs', match: canaryCheck.reason });
  }
  if (!bodyOk || !attrOk) {
    violations.push({ gate: 'G6', code: 'REJECTED_UNENCODED_PROBE', file: 'scripts/xss-gate.mjs', match: 'encoder contract failed' });
  }

  // G11 / G2: framework version checks (Next.js/React vs Angular SSR)
  const angularVer = isAngularSsr ? String(pkg.dependencies?.['@angular/core'] ?? '') : '';
  const nextVer = isAngularSsr ? '' : String(pkg.dependencies?.next ?? '');
  const nextParts = nextVer.replace(/^[^\d]*/, '').split('.').map(n => Number(n) || 0);
  const nextOk = isAngularSsr
    ? true
    : nextParts[0] > 16
      || (nextParts[0] === 16 && (nextParts[1] > 2 || (nextParts[1] === 2 && (nextParts[2] ?? 0) >= 5)))
      || (nextParts[0] === 15 && (nextParts[1] > 5 || (nextParts[1] === 5 && (nextParts[2] ?? 0) >= 16)))
      || (nextParts[0] > 0 && nextParts[0] < 13);
  if (!isAngularSsr && nextVer && !nextOk) {
    violations.push({ gate: 'G11', code: 'REJECTED_NEXTJS_CVE_2026_44581', file: 'package.json', match: `next@${nextVer}` });
  }

  const reactVer = isAngularSsr ? '' : String(pkg.dependencies?.react ?? '');
  const reactParts = reactVer.replace(/^[^\d]*/, '').split('.').map(n => Number(n) || 0);
  const reactTtOk = isAngularSsr
    ? true
    : reactParts[0] > 19 || (reactParts[0] === 19 && reactParts[1] >= 3);
  if (!isAngularSsr && !reactTtOk) {
    violations.push({ gate: 'G2', code: 'REJECTED_REACT_VERSION_TRUSTED_TYPES', file: 'package.json', match: `react@${reactVer} < 19.3` });
  }

  // G15-G18: live Playwright E2E isolated-worlds & hydration evidence + 3-source promotion contract
  const e2eEvidence = readRecentPlaywrightEvidence(profile, appRoot);
  const telemetry7d = readTelemetry7dEvidence(profile, appRoot);
  let hasG15Violation = false;
  if (e2eEvidence.present && e2eEvidence.fresh && e2eEvidence.withoutTt > 0) {
    hasG15Violation = true;
    violations.push({
      gate: 'G15',
      code: 'REJECTED_ISOLATED_WORLDS_BYPASS',
      file: e2eEvidence.path,
      match: `without_tt=${e2eEvidence.withoutTt} (expected 0)`,
    });
  }
  if (e2eEvidence.present && e2eEvidence.fresh && e2eEvidence.hydrationViolations !== null && e2eEvidence.hydrationViolations > 0) {
    hasG15Violation = true;
    violations.push({
      gate: 'G15',
      code: 'REJECTED_TRUSTED_TYPES_HYDRATION_VIOLATION',
      file: e2eEvidence.path,
      match: `hydration_violations=${e2eEvidence.hydrationViolations} (expected 0)`,
    });
  }
  if (!e2eEvidence.mechanismPresent && !hasG15Violation) {
    violations.push({
      gate: 'G15',
      code: 'REJECTED_MISSING_E2E_EVIDENCE',
      file: e2eEvidence.path,
      match: `Playwright E2E evidence required (reason=${e2eEvidence.reason})`,
    });
  }
  if (isAngularSsr && !telemetry7d.present) {
    violations.push({
      gate: 'G16',
      code: 'REJECTED_MISSING_TELEMETRY_7D',
      file: telemetry7d.path,
      match: `7d CSP telemetry evidence required (reason=${telemetry7d.reason})`,
    });
  } else if (telemetry7d.present && !telemetry7d.schemaValid) {
    violations.push({
      gate: 'G16',
      code: 'REJECTED_INVALID_TELEMETRY_SCHEMA',
      file: telemetry7d.path,
      match: `Invalid 7d telemetry schema (reason=${telemetry7d.reason})`,
    });
  } else if (telemetry7d.violationsLegitimate !== null && telemetry7d.violationsLegitimate > 0) {
    violations.push({
      gate: 'G16',
      code: 'REJECTED_LEGITIMATE_CSP_VIOLATIONS',
      file: telemetry7d.path,
      match: `violations_legitimate=${telemetry7d.violationsLegitimate} (expected 0)`,
    });
  }

  // G4: dynamic SSR rendering check (Next.js app/layout.tsx AST vs Angular RenderMode.Server)
  let rootLayoutDynamic = false;
  if (isAngularSsr) {
    const routesServerPath = path.join(appRoot, 'src', 'app', 'app.routes.server.ts');
    const configServerPath = path.join(appRoot, 'src', 'app', 'app.config.server.ts');
    const routesServerSrc = fs.existsSync(routesServerPath)
      ? fs.readFileSync(routesServerPath, 'utf8')
      : '';
    const configServerSrc = fs.existsSync(configServerPath)
      ? fs.readFileSync(configServerPath, 'utf8')
      : '';
    const angularModeCheck = checkAngularServerRenderMode(routesServerSrc, configServerSrc);
    rootLayoutDynamic = angularModeCheck.ok;
    if (!rootLayoutDynamic) {
      violations.push({
        gate: 'G4',
        code: angularModeCheck.code || 'REJECTED_STATIC_LAYOUT_NONCE_SKIP',
        file: 'src/app/app.routes.server.ts',
        match: angularModeCheck.message || 'Angular SSR must use RenderMode.Server',
      });
    }
  } else {
    const layoutPath = path.join(appRoot, 'app', 'layout.tsx');
    const layoutSrc = fs.existsSync(layoutPath) ? fs.readFileSync(layoutPath, 'utf8') : '';
    const rootLayoutCheck = layoutSrc
      ? checkRootLayoutSource(layoutSrc, 'layout.tsx')
      : { ok: false, code: 'REJECTED_STATIC_LAYOUT_NONCE_SKIP', message: 'app/layout.tsx not found' };
    rootLayoutDynamic = rootLayoutCheck.ok;
    if (!rootLayoutDynamic) {
      violations.push({
        gate: 'G4',
        code: rootLayoutCheck.code || 'REJECTED_STATIC_LAYOUT_NONCE_SKIP',
        file: 'app/layout.tsx',
        match: rootLayoutCheck.message || 'Root layout must be dynamic',
      });
    }
  }
  const styleSrcUnsafeInline = /style-src[^;]*'unsafe-inline'/i.test(hdr.enforceCsp);
  const hasCacheControlNoStore = /Cache-Control[\s\S]*?no-store/i.test(cspSourceText);
  const hasVaryCookieOrAuth = /Vary[\s\S]*?(?:Cookie[\s\S]*?Authorization|Authorization[\s\S]*?Cookie)/i.test(cspSourceText);
  const hasReportingEndpoints = /Reporting-Endpoints/i.test(cspSourceText);
  const hasReportSample = /'report-sample'/i.test(hdr.enforceCsp);

  // G11/G14: fail-closed Cache-Control: no-store + Vary: Cookie, Authorization (CVE-2026-44581)
  const headerSourceFile = isAngularSsr ? 'src/security-headers.ts' : 'middleware.ts';
  if (!hasCacheControlNoStore) {
    violations.push({
      gate: 'G14',
      code: 'REJECTED_MISSING_CACHE_CONTROL_NO_STORE',
      file: headerSourceFile,
      match: 'missing Cache-Control: no-store for dynamic CSP nonce responses (CVE-2026-44581)',
    });
  }
  if (!hasVaryCookieOrAuth) {
    violations.push({
      gate: 'G14',
      code: 'REJECTED_MISSING_VARY_COOKIE_AUTH',
      file: headerSourceFile,
      match: 'missing Vary: Cookie, Authorization for dynamic CSP nonce responses (CVE-2026-44581)',
    });
  }

  const staticGateGreen = violations.filter(v => !['G10', 'G15', 'G16'].includes(v.gate)).length === 0;

  const verdict = violations.some(v => v.gate === 'G1')
    ? 'FAIL_CONTEXT'
    : violations.some(v => v.gate === 'G2')
      ? 'FAIL_SINK'
      : violations.some(v => v.gate === 'G3')
        ? 'FAIL_SANITIZER'
        : violations.some(v => v.gate === 'G11')
          ? 'FAIL_FRAMEWORK_CVE'
          : violations.some(v => v.gate === 'G4')
            ? 'FAIL_CSP'
            : violations.some(v => v.gate === 'G9')
              ? 'FAIL_EXFIL_GADGET'
              : violations.some(v => v.gate === 'G13' || v.gate === 'G14')
                ? 'FAIL_HEADERS'
                : violations.some(v => v.gate === 'G10')
                  ? 'FAIL_REPORT_ONLY'
                  : violations.some(v => v.gate === 'G15')
                    ? 'FAIL_ISOLATED_WORLDS'
                    : violations.some(v => v.gate === 'G16')
                      ? 'FAIL_TELEMETRY'
                      : violations.some(v => v.gate === 'G6')
                        ? 'FAIL_PROBE'
                        : violations.length > 0
                          ? 'FAIL_ESCAPE_HATCH'
                          : e2eEvidence.mechanismPresent && e2eEvidence.withoutTt === 0
                            ? 'PASS'
                            : 'PASS_STATIC_ONLY';

  const yaml = [
    'xss_audit:',
    `  app_scope: "${profile.appScope}"`,
    `  commit: "${gitCommit(appRoot)}"`,
    '  gate_version: "1.0"',
    '  gate_mode: "ratchet"',
    '  framework:',
    `    type: "${profile.framework}"`,
    ...(isAngularSsr
      ? [
          `    angular_version: "${angularVer}"`,
          `    render_mode_server: ${rootLayoutDynamic}`,
        ]
      : [
          `    nextjs_version: "${nextVer}"`,
          `    cve_2026_44581_clear: ${nextOk}`,
          `    react_version: "${reactVer}"`,
          `    react_version_tt_ok: ${reactTtOk}`,
        ]),
    `    root_layout_dynamic: ${rootLayoutDynamic}`,
    `    style_src_unsafe_inline: ${styleSrcUnsafeInline} # accepted SSR framework state, not debt`,
    `  files_scanned: ${srcFiles.length}`,
    `  sinks_mapped: ${sinksMapped}`,
    `  sinks_unknown: ${sinksUnknown}`,
    '  trust_types:',
    `    phase: "${profile.trustedTypesPhase}"`,
    `    enforced_header: ${hdr.hasTrustedTypesEnforced}`,
    `    report_only: ${hdr.hasTrustedTypesReportOnly}`,
    `    policies_named: ${JSON.stringify(hdr.ttPolicies)}`,
    `    allow_duplicates: ${hdr.hasAllowDuplicates}`,
    '  isolated_worlds:',
    `    mechanism_present: ${e2eEvidence.mechanismPresent} # ${e2eEvidence.reason}`,
    `    without_tt: ${e2eEvidence.withoutTt}`,
    '  promotion_sources:',
    `    static_gate: ${staticGateGreen}`,
    `    e2e_playwright: ${e2eEvidence.mechanismPresent}`,
    `    telemetry_7d: ${telemetry7d.verified}`,
    `    telemetry_window_days: ${telemetry7d.windowDays}`,
    `    violations_legitimate: ${telemetry7d.violationsLegitimate === null ? 'null' : telemetry7d.violationsLegitimate}`,
    '  sanitizer:',
    `    engine: "${sanitizer}"`,
    '    dtd_pre_strip: false # not applicable until sanitizer installed',
    '    reparse_same_document: false',
    '  csp:',
    `    header_present_in_next_config: ${hdr.hasCsp}`,
    `    policies_count: ${hdr.policiesCount}`,
    `    strict_dynamic: ${hdr.hasStrictDynamic}`,
    `    script_src_attr: "${hdr.hasScriptSrcAttrNone ? 'none' : 'MISSING'}"`,
    `    trusted_types_eval: ${hdr.hasTrustedTypesEval}`,
    `    shared_nonce_script_style: ${hdr.sharedNonce}`,
    `    object_src_none: ${hdr.hasObjectSrcNone}`,
    `    form_action_restricted: ${hdr.hasFormActionSelf}`,
    `    base_uri_restricted: ${hdr.hasBaseUri}`,
    `    frame_ancestors_restricted: ${hdr.hasFrameAncestors}`,
    `    x_content_type_options_nosniff: ${hdr.hasNosniff}`,
    `    unsafe_inline_with_nonce: ${hdr.hasUnsafeInlineWithNonce}`,
    `    cache_control_no_store: ${hasCacheControlNoStore}`,
    `    vary_cookie_or_auth: ${hasVaryCookieOrAuth}`,
    `    reporting_endpoints: ${hasReportingEndpoints}`,
    `    report_sample: ${hasReportSample}`,
    `    regex_csp_rewrites: ${regexCspHits}`,
    '  counts:',
    `    event_attr_injection: ${eventAttrHits}`,
    `    unsafe_dom_sinks: ${domSinkHits}`,
    `    passthrough_policies: ${passthroughPolicyHits}`,
    `    escape_hatches: ${escapeHatchHits}`,
    `    dangerous_schemes: ${dangerousSchemeHits}`,
    `    exfil_gadgets: ${exfilGadgetHits}`,
    `    dompurify_config_violations: ${dompurifyConfigHits}`,
    '  probes:',
    `    - context: "HTML_BODY"`,
    `      canary: "${DEFAULT_CANARY}"`,
    `      result: "${bodyOk ? 'ENCODED' : 'UNENCODED'}"`,
    '      mode: "encoder_contract_self_test"',
    `    - context: "HTML_ATTRIBUTE"`,
    `      canary: "${DEFAULT_CANARY}"`,
    `      result: "${attrOk ? 'ENCODED' : 'UNENCODED'}"`,
    '      mode: "encoder_contract_self_test"',
    '    - context: "LIVE_SSR_ROUTES"',
    `      canary: "${DEFAULT_CANARY}"`,
    '      result: "ABSENT"',
    '      mode: "not_run_no_live_server"',
    `  violations: ${violations.length}`,
    `  verdict: "${verdict}"`,
    '',
  ].join('\n');

  fs.writeFileSync(reportPath, yaml, 'utf8');
  console.log(yaml);
  if (violations.length) {
    console.log('Violations:');
    for (const v of violations.slice(0, 20)) {
      console.log(` - [${v.gate}] ${v.code} ${v.file}: ${v.match}`);
    }
    if (!reportOnly && exitOnFail) process.exit(1);
  }
  return { verdict, violations, yaml, filesScanned: srcFiles.length };
}

if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  let cli;
  try {
    cli = parseCliArgs(args, process.cwd());
  } catch (err) {
    console.error(err instanceof Error ? err.message : String(err));
    process.exit(1);
  }
  if (cli.mode === 'export-telemetry') {
    try {
      const { payload } = exportTelemetry7d({
        dataDir: cli.dataDir,
        storePath: cli.storePath,
        appDir: cli.appDir,
        outputPath: cli.outputPath,
        now: cli.now,
        appScope: cli.appScope,
        originFilter: cli.origin,
      });
      console.log(JSON.stringify(payload, null, 2));
    } catch (err) {
      console.error(err instanceof Error ? err.message : String(err));
      process.exit(1);
    }
  } else {
    run({
      appScope: cli.appScope,
      appDir: cli.appDir,
      reportOnly: cli.reportOnly,
    });
  }
}
