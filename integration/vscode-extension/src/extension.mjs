export function mapVerificationResultToDiagnostic(verdict) {
  if (!verdict || typeof verdict !== "object") {
    return {
      severity: "error",
      authority: false,
      code: "ARKHE_INVALID_VERDICT",
      message_pt_br: "Veredito ausente ou inválido retornado pelo adaptador MCP.",
    };
  }
  const passed = verdict.verified === true || verdict.status === "PROOF_VALID";
  return {
    severity: passed ? "information" : "error",
    authority: false,
    code: passed ? "ARKHE_PROOF_VALID" : "ARKHE_PROOF_REJECTED",
    message_pt_br: passed
      ? "Prova criptográfica verificada offline (sem autoridade de execução)."
      : `Falha fechada na verificação offline: ${verdict.reason || verdict.status || "motivo não especificado"}.`,
  };
}
