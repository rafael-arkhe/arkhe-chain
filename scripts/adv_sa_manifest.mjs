/**
 * Contrato canônico do manifesto e agregador executável `ADV-SA-01..ADV-SA-14` (`P4-R5`).
 *
 * Commit 1 (Interface/Contrato): define o schema, os 14 identificadores obrigatórios,
 * os 5 códigos canônicos literais de P2 e o validador estrutural do contrato.
 */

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
    if (!Array.isArray(entry.p2_codes)) {
      errors.push(`p2_codes deve ser array em ${String(entry.id)}.`);
    } else {
      for (const code of entry.p2_codes) {
        if (!P2_CANONICAL_ERROR_CODE_LIST.includes(code)) {
          errors.push(`Código P2 desconhecido em ${String(entry.id)}: '${String(code)}'.`);
        }
      }
    }
  }

  for (const requiredId of ADV_SA_REQUIRED_IDS) {
    if (!seenIds.has(requiredId)) {
      errors.push(`Entrada obrigatória ausente no manifesto: '${requiredId}'.`);
    }
  }

  return { ok: errors.length === 0, errors };
}
