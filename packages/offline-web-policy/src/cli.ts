#!/usr/bin/env node
import { resolve } from "node:path";
import {
  buildCspMetaTag,
  buildVercelSecurityHeaders,
  type CspOptions,
} from "./csp.js";
import { verifyOfflinePolicy } from "./verify.js";

function parseArgs(argv: readonly string[]) {
  let rootDir = process.cwd();
  let cspSource: string | undefined;
  let cspValue: string | undefined;
  let jsonOutput = false;
  let printCspMeta = false;
  let printVercelHeaders = false;
  let allowWasm = false;
  let allowInlineScript = false;
  let allowLocalhostConnect = false;
  const solanaRpcOrigins: string[] = [];

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--root" && argv[i + 1]) {
      rootDir = resolve(argv[++i]);
    } else if (arg === "--csp-source" && argv[i + 1]) {
      cspSource = argv[++i];
    } else if (arg === "--csp-value" && argv[i + 1]) {
      cspValue = argv[++i];
    } else if (arg === "--json") {
      jsonOutput = true;
    } else if (arg === "--print-csp-meta") {
      printCspMeta = true;
    } else if (arg === "--print-vercel-headers") {
      printVercelHeaders = true;
    } else if (arg === "--allow-wasm") {
      allowWasm = true;
    } else if (arg === "--allow-inline-script") {
      allowInlineScript = true;
    } else if (arg === "--allow-localhost") {
      allowLocalhostConnect = true;
    } else if (arg === "--solana-rpc" && argv[i + 1]) {
      solanaRpcOrigins.push(argv[++i]);
    } else if (arg === "--help" || arg === "-h") {
      console.log(`Uso: arkhe-offline-policy-check [opções]

Opções:
  --root <dir>              Diretório raiz da aplicação (padrão: cwd)
  --csp-source <arquivo>    Arquivo de CSP (ex.: vercel.json, index.html, none)
  --csp-value <string>      Valor CSP literal para validar
  --json                    Emite o relatório em JSON
  --print-csp-meta          Imprime a tag <meta> CSP gerada e sai
  --print-vercel-headers    Imprime o bloco headers para vercel.json e sai
  --allow-wasm              Habilita 'wasm-unsafe-eval' na geração de CSP
  --allow-inline-script     Habilita 'unsafe-inline' em script-src na geração de CSP
  --allow-localhost         Habilita localhost/127.0.0.1 em connect-src
  --solana-rpc <origem>     Adiciona origem RPC Solana explícita (repetível)
`);
      process.exit(0);
    }
  }

  return {
    rootDir,
    cspSource,
    cspValue,
    jsonOutput,
    printCspMeta,
    printVercelHeaders,
    cspOptions: {
      allowWasm,
      allowInlineScript,
      allowLocalhostConnect,
      solanaRpcOrigins,
    } satisfies CspOptions,
  };
}

const args = parseArgs(process.argv.slice(2));

if (args.printCspMeta) {
  console.log(buildCspMetaTag(args.cspOptions));
  process.exit(0);
}

if (args.printVercelHeaders) {
  console.log(JSON.stringify([buildVercelSecurityHeaders(args.cspOptions)], null, 2));
  process.exit(0);
}

const report = verifyOfflinePolicy({
  rootDir: args.rootDir,
  cspSource: args.cspSource,
  cspValue: args.cspValue,
});

if (args.jsonOutput) {
  console.log(JSON.stringify(report, null, 2));
} else if (report.ok) {
  console.log(
    `[arkhe-offline-policy] OK (${report.scannedFiles} arquivos auditados, CSP verificado: ${report.cspChecked ? "sim" : "não"}).`,
  );
} else {
  console.error(
    `[arkhe-offline-policy] FALHA: ${report.violations.length} violação(ões) encontrada(s):`,
  );
  for (const violation of report.violations) {
    console.error(`  - [${violation.rule}] ${violation.file}: ${violation.message}`);
  }
}

process.exit(report.ok ? 0 : 1);
