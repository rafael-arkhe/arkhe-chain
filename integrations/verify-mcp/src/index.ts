import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { verifyArtifact, VerifyArtifactInput } from "./tools/verify-artifact.js";
import { verifyMmr, VerifyMmrInput } from "./tools/verify-mmr.js";
import { verifyC2paSignature, VerifyC2paSignatureInput } from "./tools/verify-c2pa-signature.js";

const server = new McpServer({ name: "arkhe-verify", version: "0.2.0" });

server.tool(
  "verify_artifact",
  "Compute a BLAKE3 digest or canonicalize GGUF metadata/C2PA claim JSON using WASM. Does not verify signatures, provenance or authorization.",
  VerifyArtifactInput.shape,
  async (args) => ({
    content: [{ type: "text", text: JSON.stringify(await verifyArtifact(args)) }]
  })
);

server.tool(
  "verify_mmr",
  "Verify Arkhe MMR v1 inclusion against an expected root supplied by the caller. Does not authenticate the checkpoint, establish provenance or authorize execution.",
  VerifyMmrInput.shape,
  async (args) => ({ content: [{ type: "text", text: JSON.stringify(await verifyMmr(args)) }] })
);

server.tool(
  "verify_c2pa_claim_signature",
  "Verify a C2PA claim-signature envelope offline against caller-supplied trust roots (supports legacy local-only arkhe-c2pa-claim-signature-v1 Ed25519, standard c2pa-cose-sign1-x509-v1 COSE_Sign1 + X.509 via WASM, or full COSE_Sign1/X.509/JUMBF assets via the standalone arkhe-c2pa-sidecar binary). Never grants execution authority.",
  VerifyC2paSignatureInput.shape,
  async (args) => ({
    content: [{ type: "text", text: JSON.stringify(await verifyC2paSignature(args)) }]
  })
);

const transport = new StdioServerTransport();
await server.connect(transport);
