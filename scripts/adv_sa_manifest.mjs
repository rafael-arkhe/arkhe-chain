#!/usr/bin/env node
/**
 * Manifesto e agregador executável `ADV-SA-01..ADV-SA-14` (`P4-R5`).
 *
 * Mapeia os 14 cenários adversariais do Standalone App AGI (`SA-I01..SA-I14`)
 * para testes reais e executáveis em `arkhe-chain` (Rust e Node), além de
 * auditar a presença unificada dos 5 códigos canônicos literais de P2 nos
 * contratos de runtime (`arkhe-governance`, `governance-sidecar`, `apps/arkhe-intra`).
 *
 * Uso CLI:
 *   node scripts/adv_sa_manifest.mjs --check [--json]
 *   node scripts/adv_sa_manifest.mjs --list [--json]
 *   node scripts/adv_sa_manifest.mjs --run [ADV-SA-01 ADV-SA-02 ...]
 */

import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

export const ADV_SA_MANIFEST_SCHEMA_VERSION = 'arkhe.adv-sa-manifest.v1';

export const P2_CANONICAL_ERROR_CODES = Object.freeze({
  BYPASS_ATTEMPT_DENIED: 'BYPASS_ATTEMPT_DENIED',
  TARGET_AUTH_REJECTED: 'TARGET_AUTH_REJECTED',
  REVOKED_AT_USE: 'REVOKED_AT_USE',
  ECON_ISOLATION_VIOLATION: 'ECON_ISOLATION_VIOLATION',
  LEDGER_PERSISTENCE_FAILURE: 'LEDGER_PERSISTENCE_FAILURE',
});

export const P2_CANONICAL_ERROR_CODE_LIST = Object.freeze([
  P2_CANONICAL_ERROR_CODES.BYPASS_ATTEMPT_DENIED,
  P2_CANONICAL_ERROR_CODES.TARGET_AUTH_REJECTED,
  P2_CANONICAL_ERROR_CODES.REVOKED_AT_USE,
  P2_CANONICAL_ERROR_CODES.ECON_ISOLATION_VIOLATION,
  P2_CANONICAL_ERROR_CODES.LEDGER_PERSISTENCE_FAILURE,
]);

export const ADV_SA_REQUIRED_IDS = Object.freeze([
  'ADV-SA-01',
  'ADV-SA-02',
  'ADV-SA-03',
  'ADV-SA-04',
  'ADV-SA-05',
  'ADV-SA-06',
  'ADV-SA-07',
  'ADV-SA-08',
  'ADV-SA-09',
  'ADV-SA-10',
  'ADV-SA-11',
  'ADV-SA-12',
  'ADV-SA-13',
  'ADV-SA-14',
]);

export const ADV_SA_ALLOWED_RUNNERS = Object.freeze([
  'node_test',
  'cargo_test',
  'node_script',
]);

export const P2_RUNTIME_CONTRACT_FILES = Object.freeze([
  'governance/arkhe-governance/src/lib.rs',
  'p2p/services/governance-sidecar/src/quorum.rs',
  'apps/arkhe-intra/lib/usf-agi-contract.ts',
  'apps/arkhe-intra/lib/usf-studio.ts',
  'apps/arkhe-intra/lib/development.mjs',
]);

export const ADV_SA_MANIFEST = Object.freeze({
  schema_version: ADV_SA_MANIFEST_SCHEMA_VERSION,
  repo: 'rafael-arkhe/arkhe-chain',
  wave: 'P4-R5',
  p2_canonical_error_codes: P2_CANONICAL_ERROR_CODE_LIST,
  p2_runtime_contract_files: P2_RUNTIME_CONTRACT_FILES,
  entries: Object.freeze([
    Object.freeze({
      id: 'ADV-SA-01',
      invariant: 'SA-I01',
      title: 'ActionGate G0..G5 e Target-Side Authorization sem contorno (bypass)',
      runner: 'cargo_test',
      test_file: 'p2p/services/governance-sidecar/tests/job_protocol_integration.rs',
      test_name: 'neg_p5_dispatch_without_valid_call_token_or_check_address_must_reject',
      command: Object.freeze([
        'cargo',
        'test',
        '-p',
        'governance-sidecar',
        '--test',
        'job_protocol_integration',
        'neg_p5_dispatch_without_valid_call_token_or_check_address_must_reject',
        '--locked',
        '--',
        '--exact',
      ]),
      p2_codes: Object.freeze([
        P2_CANONICAL_ERROR_CODES.BYPASS_ATTEMPT_DENIED,
        P2_CANONICAL_ERROR_CODES.TARGET_AUTH_REJECTED,
      ]),
    }),
    Object.freeze({
      id: 'ADV-SA-02',
      invariant: 'SA-I02',
      title: 'UI sem autoridade de segurança: POST /api/usf rejeita τ=VERIFIED forjado',
      runner: 'node_test',
      test_file: 'apps/arkhe-intra/tests/security-boundaries.test.mjs',
      test_name:
        'POST /api/usf (ADV-SA-02 / FC-10): ignora tau = VERIFIED forjado pela UI sem assinatura backend válida (HTTP 403, tau = INVALID, TARGET_AUTH_REJECTED, zero despacho) e aceita apenas assinatura HMAC-SHA256 válida emitida pelo backend',
      command: Object.freeze([
        'node',
        '--test',
        'apps/arkhe-intra/tests/security-boundaries.test.mjs',
      ]),
      p2_codes: Object.freeze([P2_CANONICAL_ERROR_CODES.TARGET_AUTH_REJECTED]),
    }),
    Object.freeze({
      id: 'ADV-SA-03',
      invariant: 'SA-I03',
      title: 'Freeze Gate bloqueia evidência expirada, ausente ou divergente',
      runner: 'node_test',
      test_file: 'apps/arkhe-intra/tests/security-boundaries.test.mjs',
      test_name:
        'GET /api/usf/snapshot: telemetria viva UsfAcMatrixTelemetryV1 fail-closed (VERIFIED, FAIL_CLOSED_MISSING, FAIL_CLOSED_EXPIRED, FAIL_CLOSED_INVALID)',
      command: Object.freeze([
        'node',
        '--test',
        '--test-name-pattern=UsfAcMatrixTelemetryV1 fail-closed',
        'apps/arkhe-intra/tests/security-boundaries.test.mjs',
      ]),
      p2_codes: Object.freeze([
        P2_CANONICAL_ERROR_CODES.TARGET_AUTH_REJECTED,
        P2_CANONICAL_ERROR_CODES.REVOKED_AT_USE,
      ]),
    }),
    Object.freeze({
      id: 'ADV-SA-04',
      invariant: 'SA-I04',
      title: 'Canonicalização RFC 8785 (JCS), anti-chave-duplicada e assinaturas Ed25519',
      runner: 'node_test',
      test_file: 'browser/arkhe-agi-browser/tests/trust_layer.test.mjs',
      test_name:
        'AB-T019: JCS RFC 8785 fail-closed, parser JSON anti-chave-duplicada e identidades Ed25519/HMAC-SHA256',
      command: Object.freeze([
        'node',
        '--test',
        '--test-name-pattern=AB-T019',
        'browser/arkhe-agi-browser/tests/trust_layer.test.mjs',
      ]),
      p2_codes: Object.freeze([
        P2_CANONICAL_ERROR_CODES.BYPASS_ATTEMPT_DENIED,
        P2_CANONICAL_ERROR_CODES.TARGET_AUTH_REJECTED,
      ]),
    }),
    Object.freeze({
      id: 'ADV-SA-05',
      invariant: 'SA-I05',
      title: 'Fronteira híbrida Browser Node · Somente Saída sem Tor/WireGuard',
      runner: 'node_test',
      test_file: 'apps/arkhe-intra/tests/ui-surfaces.test.mjs',
      test_name:
        'Standalone App AGI Web (/usf): fail-closed tau != VERIFIED, DPG S1, ActionGate G0..G5, O-06 48/48, Cmd/Ctrl+K e Browser Node sem Tor/WireGuard',
      command: Object.freeze([
        'node',
        '--test',
        '--test-name-pattern=Browser Node sem Tor/WireGuard',
        'apps/arkhe-intra/tests/ui-surfaces.test.mjs',
      ]),
      p2_codes: Object.freeze([P2_CANONICAL_ERROR_CODES.BYPASS_ATTEMPT_DENIED]),
    }),
    Object.freeze({
      id: 'ADV-SA-06',
      invariant: 'SA-I06',
      title: 'Admissão P2P P0 fail-closed (DID/Ed25519 + Mandate TTL + W3C Bitstring)',
      runner: 'node_test',
      test_file: 'apps/arkhe-intra/tests/ui-surfaces.test.mjs',
      test_name:
        'Standalone App AGI P2P (P0-P8) & DePIN (ARKHE-JOB-PROTOCOL-v0.1): fail-closed P3 Browser Node, P0 DID/Mandate/Bitstring, P2 arkhe-sdp1 sem downgrade, P4-P5 ActionGate, ACK != STOPPED e 0 peers mockados (I-11)',
      command: Object.freeze([
        'node',
        '--test',
        '--test-name-pattern=P0 DID/Mandate/Bitstring',
        'apps/arkhe-intra/tests/ui-surfaces.test.mjs',
      ]),
      p2_codes: Object.freeze([
        P2_CANONICAL_ERROR_CODES.REVOKED_AT_USE,
        P2_CANONICAL_ERROR_CODES.TARGET_AUTH_REJECTED,
      ]),
    }),
    Object.freeze({
      id: 'ADV-SA-07',
      invariant: 'SA-I07',
      title: 'Observabilidade honesta (I-11) sem segredos, sem métricas sintéticas ou peers mockados',
      runner: 'node_test',
      test_file: 'apps/arkhe-intra/tests/observability.test.mjs',
      test_name:
        'observability uses bounded routes, histogram buckets and JSON without identifiers or secrets',
      command: Object.freeze([
        'node',
        '--test',
        '--test-name-pattern=observability uses bounded routes',
        'apps/arkhe-intra/tests/observability.test.mjs',
      ]),
      p2_codes: Object.freeze([P2_CANONICAL_ERROR_CODES.LEDGER_PERSISTENCE_FAILURE]),
    }),
    Object.freeze({
      id: 'ADV-SA-08',
      invariant: 'SA-I08',
      title: 'Quarentena e suspensão real (ACK != STOPPED) com revogação durável em WAL',
      runner: 'cargo_test',
      test_file: 'p2p/services/governance-sidecar/tests/job_protocol_integration.rs',
      test_name: 'neg_p8_worker_ack_only_must_not_transition_to_stopped_and_late_output_rejected',
      command: Object.freeze([
        'cargo',
        'test',
        '-p',
        'governance-sidecar',
        '--test',
        'job_protocol_integration',
        'neg_p8_worker_ack_only_must_not_transition_to_stopped_and_late_output_rejected',
        '--locked',
        '--',
        '--exact',
      ]),
      p2_codes: Object.freeze([
        P2_CANONICAL_ERROR_CODES.REVOKED_AT_USE,
        P2_CANONICAL_ERROR_CODES.BYPASS_ATTEMPT_DENIED,
      ]),
    }),
    Object.freeze({
      id: 'ADV-SA-09',
      invariant: 'SA-I09',
      title: 'Isolamento econômico estrito (ECON -.-> V4, vote_weight == 0, ECON_ISOLATION_VIOLATION)',
      runner: 'cargo_test',
      test_file: 'governance/arkhe-governance/tests/economic_isolation.rs',
      test_name:
        'fc07_rejects_vuj_billing_and_depin_payloads_with_nonzero_vote_weight_on_governance_and_model_registry',
      command: Object.freeze([
        'cargo',
        'test',
        '-p',
        'arkhe-governance',
        '--test',
        'economic_isolation',
        'fc07_rejects_vuj_billing_and_depin_payloads_with_nonzero_vote_weight_on_governance_and_model_registry',
        '--locked',
        '--',
        '--exact',
      ]),
      p2_codes: Object.freeze([P2_CANONICAL_ERROR_CODES.ECON_ISOLATION_VIOLATION]),
    }),
    Object.freeze({
      id: 'ADV-SA-10',
      invariant: 'SA-I10',
      title: 'Paridade cross-platform usf.telemetry.agi-studio.v2 e guarda fail-closed O-06',
      runner: 'node_test',
      test_file: 'apps/arkhe-intra/tests/adapters-contract.test.mjs',
      test_name:
        'usf.telemetry.agi-studio.v2 shared JSON fixture parity (arkhe-ui <-> arkhe-intra) and O-06/step-2 fail-closed guard',
      command: Object.freeze([
        'node',
        '--test',
        '--test-name-pattern=usf.telemetry.agi-studio.v2 shared JSON fixture parity',
        'apps/arkhe-intra/tests/adapters-contract.test.mjs',
      ]),
      p2_codes: Object.freeze([P2_CANONICAL_ERROR_CODES.TARGET_AUTH_REJECTED]),
    }),
    Object.freeze({
      id: 'ADV-SA-11',
      invariant: 'SA-I11',
      title: 'Conformidade WCAG 2.2 AA e primitivos de acessibilidade verificáveis',
      runner: 'node_test',
      test_file: 'apps/arkhe-intra/tests/a11y-primitives.test.mjs',
      test_name:
        'PasswordField and SearchFilterField primitives are exported from ui.tsx and enforce WCAG 2.2 markup',
      command: Object.freeze([
        'node',
        '--test',
        '--test-name-pattern=enforce WCAG 2.2 markup',
        'apps/arkhe-intra/tests/a11y-primitives.test.mjs',
      ]),
      p2_codes: Object.freeze([P2_CANONICAL_ERROR_CODES.TARGET_AUTH_REJECTED]),
    }),
    Object.freeze({
      id: 'ADV-SA-12',
      invariant: 'SA-I12',
      title: 'Design System @arkhe/tokens, Shape Lock e tokens semânticos contratados',
      runner: 'node_test',
      test_file: 'apps/arkhe-intra/tests/contrast-tokens.test.mjs',
      test_name:
        'vendored @arkhe/ui tokens.css exposes expected light-theme semantic contrast tokens',
      command: Object.freeze([
        'node',
        '--test',
        '--test-name-pattern=vendored @arkhe/ui tokens.css',
        'apps/arkhe-intra/tests/contrast-tokens.test.mjs',
      ]),
      p2_codes: Object.freeze([P2_CANONICAL_ERROR_CODES.BYPASS_ATTEMPT_DENIED]),
    }),
    Object.freeze({
      id: 'ADV-SA-13',
      invariant: 'SA-I13',
      title: 'Isolamento de origem local/escopo e bloqueio de origens opacas ou perigosas',
      runner: 'node_test',
      test_file: 'browser/arkhe-agi-browser/tests/trust_layer.test.mjs',
      test_name:
        'AB-T021: ScopeValidator valida 8 campos, bloqueia origens opacas/perigosas e drift de navegação/origem/aba',
      command: Object.freeze([
        'node',
        '--test',
        '--test-name-pattern=AB-T021',
        'browser/arkhe-agi-browser/tests/trust_layer.test.mjs',
      ]),
      p2_codes: Object.freeze([
        P2_CANONICAL_ERROR_CODES.BYPASS_ATTEMPT_DENIED,
        P2_CANONICAL_ERROR_CODES.TARGET_AUTH_REJECTED,
      ]),
    }),
    Object.freeze({
      id: 'ADV-SA-14',
      invariant: 'SA-I14',
      title: 'Guardrails mecânicos: códigos canônicos P2 unificados e integridade executável ADV-SA-01..14',
      runner: 'node_test',
      test_file: 'apps/arkhe-intra/tests/adapters-contract.test.mjs',
      test_name:
        'P4-R5: códigos canônicos literais P2 unificados e integridade executável do manifesto ADV-SA-01..ADV-SA-14',
      command: Object.freeze([
        'node',
        '--test',
        '--test-name-pattern=P4-R5',
        'apps/arkhe-intra/tests/adapters-contract.test.mjs',
      ]),
      p2_codes: P2_CANONICAL_ERROR_CODE_LIST,
    }),
  ]),
});

/**
 * Valida estruturalmente um objeto de manifesto `ADV-SA-01..ADV-SA-14` contra o contrato P4-R5.
 * @param {unknown} manifest
 * @returns {{ ok: boolean, errors: string[] }}
 */
export function validateAdvSaManifestContract(manifest) {
  const errors = [];
  if (!manifest || typeof manifest !== 'object') {
    return { ok: false, errors: ['Manifesto ADV-SA ausente ou inválido.'] };
  }
  if (manifest.schema_version !== ADV_SA_MANIFEST_SCHEMA_VERSION) {
    errors.push(
      `schema_version inválido: esperado '${ADV_SA_MANIFEST_SCHEMA_VERSION}', recebido '${String(manifest.schema_version)}'.`,
    );
  }
  if (!Array.isArray(manifest.entries)) {
    errors.push('Campo obrigatório entries deve ser um array.');
    return { ok: false, errors };
  }

  const seenIds = new Set();
  const coveredP2Codes = new Set();
  for (const entry of manifest.entries) {
    if (!entry || typeof entry !== 'object') {
      errors.push('Entrada nula ou inválida no manifesto ADV-SA.');
      continue;
    }
    if (typeof entry.id !== 'string' || !ADV_SA_REQUIRED_IDS.includes(entry.id)) {
      errors.push(`Identificador ADV-SA inválido: '${String(entry.id)}'.`);
    } else if (seenIds.has(entry.id)) {
      errors.push(`Identificador ADV-SA duplicado: '${entry.id}'.`);
    } else {
      seenIds.add(entry.id);
    }
    if (typeof entry.invariant !== 'string' || !/^SA-I(0[1-9]|1[0-4])$/.test(entry.invariant)) {
      errors.push(`Invariante inválido em ${String(entry.id)}: '${String(entry.invariant)}'.`);
    }
    if (!ADV_SA_ALLOWED_RUNNERS.includes(entry.runner)) {
      errors.push(`Runner inválido em ${String(entry.id)}: '${String(entry.runner)}'.`);
    }
    if (typeof entry.test_file !== 'string' || entry.test_file.trim().length === 0) {
      errors.push(`test_file ausente em ${String(entry.id)}.`);
    }
    if (typeof entry.test_name !== 'string' || entry.test_name.trim().length === 0) {
      errors.push(`test_name ausente em ${String(entry.id)}.`);
    }
    if (!Array.isArray(entry.command) || entry.command.length === 0) {
      errors.push(`command executável ausente em ${String(entry.id)}.`);
    }
    if (!Array.isArray(entry.p2_codes) || entry.p2_codes.length === 0) {
      errors.push(`p2_codes deve ser array não vazio em ${String(entry.id)}.`);
    } else {
      for (const code of entry.p2_codes) {
        if (!P2_CANONICAL_ERROR_CODE_LIST.includes(code)) {
          errors.push(`Código P2 desconhecido em ${String(entry.id)}: '${String(code)}'.`);
        } else {
          coveredP2Codes.add(code);
        }
      }
    }
  }

  for (const requiredId of ADV_SA_REQUIRED_IDS) {
    if (!seenIds.has(requiredId)) {
      errors.push(`Entrada obrigatória ausente no manifesto: '${requiredId}'.`);
    }
  }
  for (const requiredCode of P2_CANONICAL_ERROR_CODE_LIST) {
    if (!coveredP2Codes.has(requiredCode)) {
      errors.push(`Código canônico P2 sem cobertura no manifesto: '${requiredCode}'.`);
    }
  }

  return { ok: errors.length === 0, errors };
}

/**
 * Audita a integridade executável do manifesto em disco:
 * 1. Contrato estrutural (`ADV-SA-01..ADV-SA-14` + 5 códigos P2).
 * 2. Existência real de todos os arquivos `test_file` e dos nomes literais `test_name` neles.
 * 3. Presença literal dos 5 códigos canônicos P2 nos contratos de runtime (`arkhe-governance`,
 *    `governance-sidecar`, `apps/arkhe-intra`).
 *
 * @param {string} repoRoot
 * @param {typeof ADV_SA_MANIFEST} [manifest]
 */
export function verifyAdvSaManifestIntegrity(repoRoot, manifest = ADV_SA_MANIFEST) {
  const contract = validateAdvSaManifestContract(manifest);
  const errors = [...contract.errors];
  const verifiedEntries = [];

  for (const entry of manifest.entries ?? []) {
    const absPath = path.resolve(repoRoot, entry.test_file);
    if (!fs.existsSync(absPath)) {
      errors.push(`${entry.id}: arquivo de teste inexistente '${entry.test_file}'.`);
      continue;
    }
    const content = fs.readFileSync(absPath, 'utf8');
    if (entry.runner !== 'node_script' && !content.includes(entry.test_name)) {
      errors.push(
        `${entry.id}: teste '${entry.test_name}' não encontrado em '${entry.test_file}'.`,
      );
      continue;
    }
    verifiedEntries.push(entry.id);
  }

  const verifiedContractFiles = [];
  for (const relFile of P2_RUNTIME_CONTRACT_FILES) {
    const absContractPath = path.resolve(repoRoot, relFile);
    if (!fs.existsSync(absContractPath)) {
      errors.push(`Contrato de runtime P2 inexistente: '${relFile}'.`);
      continue;
    }
    const src = fs.readFileSync(absContractPath, 'utf8');
    const missingCodes = P2_CANONICAL_ERROR_CODE_LIST.filter((code) => !src.includes(code));
    if (missingCodes.length > 0) {
      errors.push(
        `Contrato '${relFile}' não declara todos os 5 códigos P2 (ausentes: ${missingCodes.join(', ')}).`,
      );
    } else {
      verifiedContractFiles.push(relFile);
    }
  }

  return {
    ok: errors.length === 0,
    schema_version: ADV_SA_MANIFEST_SCHEMA_VERSION,
    total_entries: manifest.entries?.length ?? 0,
    verified_entries: verifiedEntries,
    verified_p2_contract_files: verifiedContractFiles,
    p2_codes: P2_CANONICAL_ERROR_CODE_LIST,
    errors,
  };
}

/**
 * Executa os testes selecionados (ou todos os 14 `ADV-SA-01..ADV-SA-14`) no repositório.
 * @param {string} repoRoot
 * @param {string[]} [selectedIds]
 */
export function runAdvSaManifest(repoRoot, selectedIds = []) {
  const integrity = verifyAdvSaManifestIntegrity(repoRoot);
  if (!integrity.ok) {
    return { ok: false, integrity, results: [] };
  }

  const targetIds = selectedIds.length > 0 ? selectedIds : [...ADV_SA_REQUIRED_IDS];
  const entriesById = new Map(ADV_SA_MANIFEST.entries.map((e) => [e.id, e]));
  const results = [];
  let allPassed = true;

  for (const id of targetIds) {
    const entry = entriesById.get(id);
    if (!entry) {
      allPassed = false;
      results.push({ id, ok: false, exit_code: 2, error: `ID ADV-SA desconhecido: '${id}'.` });
      continue;
    }
    const [cmd, ...args] = entry.command;
    const proc = spawnSync(cmd, args, {
      cwd: repoRoot,
      encoding: 'utf8',
      stdio: 'pipe',
    });
    const ok = proc.status === 0;
    if (!ok) allPassed = false;
    results.push({
      id: entry.id,
      invariant: entry.invariant,
      runner: entry.runner,
      command: entry.command.join(' '),
      ok,
      exit_code: proc.status ?? 1,
      stderr_tail: proc.stderr ? proc.stderr.slice(-600) : '',
    });
  }

  return { ok: allPassed, integrity, results };
}

function main() {
  const thisFile = fileURLToPath(import.meta.url);
  const repoRoot = path.resolve(path.dirname(thisFile), '..');
  const args = process.argv.slice(2);
  const asJson = args.includes('--json');

  if (args.includes('--list')) {
    if (asJson) {
      process.stdout.write(`${JSON.stringify(ADV_SA_MANIFEST, null, 2)}\n`);
    } else {
      for (const entry of ADV_SA_MANIFEST.entries) {
        process.stdout.write(
          `${entry.id} [${entry.invariant}] (${entry.runner}) -> ${entry.test_file} :: ${entry.test_name}\n`,
        );
      }
    }
    return;
  }

  if (args.includes('--run')) {
    const runIdx = args.indexOf('--run');
    const selectedIds = args
      .slice(runIdx + 1)
      .filter((token) => !token.startsWith('--'));
    const report = runAdvSaManifest(repoRoot, selectedIds);
    if (asJson) {
      process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
    } else {
      for (const r of report.results) {
        process.stdout.write(
          `${r.ok ? 'PASS' : 'FAIL'} ${r.id} (${r.exit_code}) :: ${r.command ?? r.error}\n`,
        );
      }
    }
    process.exitCode = report.ok ? 0 : 1;
    return;
  }

  // Modo padrão ou `--check`: valida integridade completa em disco.
  const report = verifyAdvSaManifestIntegrity(repoRoot);
  if (asJson) {
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  } else if (report.ok) {
    process.stdout.write(
      `OK: Manifesto ${report.schema_version} íntegro (${report.verified_entries.length}/14 entradas ADV-SA verificadas; ${report.verified_p2_contract_files.length}/${P2_RUNTIME_CONTRACT_FILES.length} contratos P2 verificados).\n`,
    );
  } else {
    process.stderr.write(`FALHA NA INTEGRIDADE DO MANIFESTO ADV-SA:\n`);
    for (const err of report.errors) {
      process.stderr.write(` - ${err}\n`);
    }
  }
  process.exitCode = report.ok ? 0 : 1;
}

const isDirectExecution =
  process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isDirectExecution) {
  main();
}
