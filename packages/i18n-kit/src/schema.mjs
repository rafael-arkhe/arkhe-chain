/**
 * Catalog schema v1.0.0 / v2.0.0 validator.
 */

const LOCALE = "pt-BR";
const SUPPORTED_VERSIONS = new Set(["1.0.0", "2.0.0"]);
const DOMAIN_RE = /^[a-z0-9][a-z0-9-]*$/;
const KEY_RE = /^[a-z0-9][a-z0-9._-]*$/;
const VALID_KINDS = new Set(["ui", "code"]);

export function validateCatalogSchema(relPath, catalog) {
  const errors = [];

  if (!catalog || typeof catalog !== "object" || Array.isArray(catalog)) {
    return [`${relPath}: root must be a JSON object`];
  }

  const allowedKeys = new Set([
    "schemaVersion",
    "locale",
    "domain",
    "description",
    "messages",
    "keyMeta",
  ]);
  for (const key of Object.keys(catalog)) {
    if (!allowedKeys.has(key)) {
      errors.push(`${relPath}: unexpected top-level property "${key}"`);
    }
  }

  if (typeof catalog.schemaVersion !== "string" || !SUPPORTED_VERSIONS.has(catalog.schemaVersion)) {
    errors.push(`${relPath}: schemaVersion must be "1.0.0" or "2.0.0", got "${catalog.schemaVersion}"`);
  }
  if (catalog.locale !== LOCALE) {
    errors.push(`${relPath}: locale must be "${LOCALE}", got "${catalog.locale}"`);
  }
  if (typeof catalog.domain !== "string" || !DOMAIN_RE.test(catalog.domain)) {
    errors.push(`${relPath}: domain must match ${DOMAIN_RE}`);
  }
  if (
    catalog.description !== undefined &&
    (typeof catalog.description !== "string" || catalog.description.length === 0)
  ) {
    errors.push(`${relPath}: description must be a non-empty string when present`);
  }
  if (!catalog.messages || typeof catalog.messages !== "object" || Array.isArray(catalog.messages)) {
    errors.push(`${relPath}: messages must be a non-empty object`);
    return errors;
  }

  const entries = Object.entries(catalog.messages);
  if (entries.length === 0) {
    errors.push(`${relPath}: messages must contain at least one key`);
  }
  for (const [k, v] of entries) {
    if (!KEY_RE.test(k)) {
      errors.push(`${relPath}: invalid message key "${k}"`);
    }
    if (typeof v !== "string" || v.length === 0) {
      errors.push(`${relPath}: message "${k}" must be a non-empty string`);
    }
  }

  if (catalog.keyMeta !== undefined) {
    if (catalog.schemaVersion === "1.0.0") {
      errors.push(`${relPath}: keyMeta requires schemaVersion "2.0.0"`);
    }
    if (!catalog.keyMeta || typeof catalog.keyMeta !== "object" || Array.isArray(catalog.keyMeta)) {
      errors.push(`${relPath}: keyMeta must be an object when present`);
    } else {
      const allowedMetaProps = new Set(["kind", "sourceTag"]);
      for (const [k, meta] of Object.entries(catalog.keyMeta)) {
        if (!KEY_RE.test(k)) {
          errors.push(`${relPath}: invalid keyMeta key "${k}"`);
        }
        if (!Object.prototype.hasOwnProperty.call(catalog.messages, k)) {
          errors.push(`${relPath}: keyMeta references unknown message key "${k}"`);
        }
        if (!meta || typeof meta !== "object" || Array.isArray(meta)) {
          errors.push(`${relPath}: keyMeta["${k}"] must be an object`);
          continue;
        }
        for (const prop of Object.keys(meta)) {
          if (!allowedMetaProps.has(prop)) {
            errors.push(`${relPath}: keyMeta["${k}"] has unexpected property "${prop}"`);
          }
        }
        if (!VALID_KINDS.has(meta.kind)) {
          errors.push(`${relPath}: keyMeta["${k}"].kind must be "ui" or "code", got "${meta.kind}"`);
        }
        if (
          meta.sourceTag !== undefined &&
          (typeof meta.sourceTag !== "string" || meta.sourceTag.length === 0)
        ) {
          errors.push(`${relPath}: keyMeta["${k}"].sourceTag must be a non-empty string when present`);
        }
      }
    }
  }

  return errors;
}
