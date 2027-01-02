/**
 * Camada de apresentação local fail-closed do verificador Arkhe AFiR Desktop.
 * Opera exclusivamente offline e nunca concede autoridade de execução.
 */

export function validateAfirBundleEnvelope(rawJson) {
  if (typeof rawJson !== "string" || rawJson.trim().length === 0) {
    return {
      verified: false,
      authority: false,
      reason: "EMPTY_PAYLOAD",
      message_pt_br: "Pacote vazio rejeitado em modo fail-closed.",
    };
  }
  let parsed;
  try {
    parsed = JSON.parse(rawJson);
  } catch {
    return {
      verified: false,
      authority: false,
      reason: "INVALID_JSON",
      message_pt_br: "JSON malformado rejeitado em modo fail-closed.",
    };
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return {
      verified: false,
      authority: false,
      reason: "NOT_JSON_OBJECT",
      message_pt_br: "O pacote AFiR deve ser um objeto JSON canônico.",
    };
  }
  if (parsed.schema !== "arkhe-afir-bundle/v1") {
    return {
      verified: false,
      authority: false,
      reason: "UNSUPPORTED_SCHEMA",
      message_pt_br: "Schema AFiR ausente ou incompatível.",
    };
  }
  if (typeof parsed.payload_blake3 !== "string" || !/^[0-9a-f]{64}$/.test(parsed.payload_blake3)) {
    return {
      verified: false,
      authority: false,
      reason: "INVALID_DIGEST",
      message_pt_br: "Resumo BLAKE3 inválido ou ausente.",
    };
  }
  return {
    verified: true,
    authority: false,
    reason: "STRUCTURAL_ENVELOPE_OK",
    message_pt_br: "Envelope estrutural AFiR válido para conferência criptográfica nativa.",
  };
}
