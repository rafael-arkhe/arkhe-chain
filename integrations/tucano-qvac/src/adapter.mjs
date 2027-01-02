import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";

export function loadAndValidateQvacConfig(configPath) {
  const raw = readFileSync(resolve(configPath), "utf8");
  const cfg = JSON.parse(raw);
  if (!cfg || typeof cfg !== "object") {
    throw new Error("FAIL_CLOSED: configuração QVAC inválida");
  }
  if (typeof cfg.qvacBlake3 !== "string" || !/^[0-9a-f]{64}$/.test(cfg.qvacBlake3)) {
    throw new Error("FAIL_CLOSED: qvacBlake3 ausente ou fora do formato hexadecimal de 64 caracteres");
  }
  if (typeof cfg.modelId !== "string" || cfg.modelId.trim().length === 0) {
    throw new Error("FAIL_CLOSED: modelId ausente");
  }
  if (!Number.isInteger(cfg.workerPort) || cfg.workerPort <= 0 || cfg.workerPort > 65535) {
    throw new Error("FAIL_CLOSED: workerPort inválida");
  }
  return Object.freeze({
    modelId: cfg.modelId.trim(),
    workerPort: cfg.workerPort,
    mcpPort: cfg.mcpPort,
    qvacBlake3: cfg.qvacBlake3,
    stateDir: cfg.stateDir || "./local/real-smoke/state",
  });
}

export function buildUnsignedQvacProposal({ config, promptText, outputText }) {
  if (!config || typeof config.qvacBlake3 !== "string" || !/^[0-9a-f]{64}$/.test(config.qvacBlake3)) {
    throw new Error("FAIL_CLOSED: config QVAC não verificada");
  }
  if (typeof promptText !== "string" || promptText.trim().length === 0) {
    throw new Error("FAIL_CLOSED: promptText vazio");
  }
  if (typeof outputText !== "string" || outputText.trim().length === 0) {
    throw new Error("FAIL_CLOSED: outputText vazio");
  }
  const proposalSha256 = createHash("sha256")
    .update(`${config.modelId}|${config.qvacBlake3}|${promptText}|${outputText}`, "utf8")
    .digest("hex");

  return Object.freeze({
    schema: "arkhe-qvac-proposal/v1",
    authority: false,
    signed: false,
    model_id: config.modelId,
    pinned_qvac_blake3: config.qvacBlake3,
    proposal_sha256: proposalSha256,
    output_text: outputText,
  });
}
