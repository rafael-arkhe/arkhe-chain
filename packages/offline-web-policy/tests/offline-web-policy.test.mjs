import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { createServer } from "node:http";
import { DatabaseSync } from "node:sqlite";
import {
  ARKHE_WORKER_TRUSTED_TYPES_POLICY_NAME,
  CSP_PURGE_RECEIPT_SCHEMA_SUFFIX,
  CSP_REPORT_ACCEPTED_CONTENT_TYPES,
  CSP_REPORT_COLLECTOR_CONTRACT,
  CSP_TELEMETRY_SCHEMA_SUFFIX,
  CSP_TELEMETRY_WINDOW_DAYS,
  CSP_VIOLATION_NOISE_CATEGORIES,
  DEDUP_WINDOW_MS,
  DEFAULT_TRUSTED_TYPES_POLICIES,
  FONT_STACKS,
  MAX_CSP_REPORT_BYTES,
  OFFLINE_CSP,
  REPORTING_ENDPOINT_GROUP,
  REPORT_URI,
  TRUSTED_TYPES_E2E_SCHEMA_SUFFIX,
  TRUSTED_TYPES_PROMOTION_DECISION_SCHEMA_SUFFIX,
  TRUSTED_TYPES_PROMOTION_SOURCES,
  TRUSTED_TYPES_STATIC_SCAN_SCHEMA_SUFFIX,
  buildCspMetaTag,
  buildOfflineCsp,
  buildReportingEndpointsHeader,
  buildTrustedTypesReportOnlyCsp,
  buildVercelSecurityHeaders,
  canonicalizeCspField,
  canonicalizeJcs,
  classifyCspViolation,
  computeCspViolationFingerprint,
  createCspReportHandler,
  createSqliteCspReportStore,
  createTrustedWorkerScriptUrl,
  evaluateTrustedTypesPromotion3Sources,
  exportCspTelemetry7d,
  extractCspViolations,
  normalizeForCspPiiScan,
  parseCsp,
  redactCspSample,
  sanitizeCspUri,
  validateCspTelemetry7dArtifact,
  validateTrustedTypesE2eEvidenceV1,
  verifyOfflinePolicy,
} from "../dist/index.js";
import {
  DEFAULT_BLOB_REVOKE_DELAY_MS,
  triggerBlobDownload,
} from "../dist/blob-download.js";

const PKG_DIR = resolve(dirname(fileURLToPath(import.meta.url)), "..");

test("buildOfflineCsp gera CSP offline estrita com font-src 'self' e reproduz Preflight", () => {
  const defaultDirectives = parseCsp(OFFLINE_CSP);
  assert.deepEqual(defaultDirectives.get("default-src"), ["'self'"]);
  assert.deepEqual(defaultDirectives.get("font-src"), ["'self'"]);
  assert.deepEqual(defaultDirectives.get("script-src"), ["'self'"]);
  assert.deepEqual(defaultDirectives.get("script-src-attr"), ["'none'"]);
  assert.deepEqual(defaultDirectives.get("frame-ancestors"), ["'none'"]);
  assert.deepEqual(defaultDirectives.get("object-src"), ["'none'"]);
  assert.deepEqual(defaultDirectives.get("base-uri"), ["'none'"]);

  const sampleNonce = "0123456789abcdef0123456789abcdef";
  const preflightCsp = buildOfflineCsp({
    scriptNonce: sampleNonce,
    allowInlineStyle: true,
    allowLocalhostConnect: true,
  });
  assert.equal(
    preflightCsp,
    [
      "default-src 'self'",
      `script-src 'self' 'nonce-${sampleNonce}'`,
      "script-src-attr 'none'",
      "style-src 'self' 'unsafe-inline'",
      "font-src 'self'",
      "img-src 'self' data: blob:",
      "media-src 'self' blob:",
      "worker-src 'self' blob:",
      "connect-src 'self' http://127.0.0.1:* http://localhost:*",
      "frame-ancestors 'none'",
      "base-uri 'none'",
      "object-src 'none'",
      "form-action 'self'",
    ].join("; "),
  );

  assert.throws(
    () => buildOfflineCsp({ scriptNonce: "nonce-invalido" }),
    /scriptNonce/,
  );
});

test("buildOfflineCsp aceita opt-in de WASM e RPC Solana e bloqueia CDNs/telemetria", () => {
  const solanaCsp = buildOfflineCsp({
    allowWasm: true,
    allowLocalhostConnect: true,
    solanaRpcOrigins: [
      "https://api.devnet.solana.com",
      "wss://api.devnet.solana.com",
    ],
  });
  const directives = parseCsp(solanaCsp);
  assert.deepEqual(directives.get("script-src"), ["'self'", "'wasm-unsafe-eval'"]);
  assert.deepEqual(directives.get("font-src"), ["'self'"]);
  assert.deepEqual(directives.get("connect-src"), [
    "'self'",
    "http://127.0.0.1:*",
    "http://localhost:*",
    "https://api.devnet.solana.com",
    "wss://api.devnet.solana.com",
  ]);

  assert.throws(
    () =>
      buildOfflineCsp({
        solanaRpcOrigins: ["https://fonts.googleapis.com"],
      }),
    /bloqueada/,
  );

  assert.throws(
    () =>
      buildOfflineCsp({
        connectSrc: ["https://vitals.vercel-insights.com"],
      }),
    /bloqueada/,
  );
});

test("buildCspMetaTag omite frame-ancestors e buildVercelSecurityHeaders inclui cabeçalhos HTTP", () => {
  const metaTag = buildCspMetaTag();
  assert.match(metaTag, /^<meta http-equiv="Content-Security-Policy" content=".*" \/>$/);
  assert.doesNotMatch(metaTag, /frame-ancestors/);
  assert.match(metaTag, /font-src 'self'/);

  const vercelRule = buildVercelSecurityHeaders({ allowWasm: true });
  assert.equal(vercelRule.source, "/(.*)");
  const cspHeader = vercelRule.headers.find((h) => h.key === "Content-Security-Policy");
  assert.ok(cspHeader);
  assert.match(cspHeader.value, /frame-ancestors 'none'/);
  assert.match(cspHeader.value, /'wasm-unsafe-eval'/);
});

test("subconjuntos CSS de fontes isolam cada superfície sem sobreposição indevida", () => {
  const siteCss = readFileSync(join(PKG_DIR, "dist", "fonts", "site.css"), "utf8");
  assert.match(siteCss, /@fontsource\/instrument-sans/);
  assert.match(siteCss, /@fontsource\/syne/);
  assert.match(siteCss, /@fontsource\/ibm-plex-mono/);
  assert.doesNotMatch(siteCss, /@fontsource\/space-grotesk/);
  assert.doesNotMatch(siteCss, /@fontsource\/jetbrains-mono/);

  const solanaCss = readFileSync(join(PKG_DIR, "dist", "fonts", "solana.css"), "utf8");
  assert.match(solanaCss, /@fontsource\/inter/);
  assert.match(solanaCss, /@fontsource\/space-grotesk/);
  assert.match(solanaCss, /@fontsource\/jetbrains-mono/);
  assert.doesNotMatch(solanaCss, /@fontsource\/syne/);
  assert.doesNotMatch(solanaCss, /@fontsource\/instrument-sans/);

  assert.equal(FONT_STACKS.solana.sans[0], "Inter");
  assert.equal(FONT_STACKS.site.display[0], "Syne");
});

test("verifyOfflinePolicy aprova app limpo e reprova Google Fonts, @vercel/analytics e CSP fraca", () => {
  const tempRoot = mkdtempSync(join(tmpdir(), "arkhe-offline-policy-"));
  try {
    mkdirSync(join(tempRoot, "src"), { recursive: true });
    writeFileSync(
      join(tempRoot, "index.html"),
      `<!doctype html><html lang="pt-BR"><head>${buildCspMetaTag()}</head><body></body></html>`,
    );
    writeFileSync(
      join(tempRoot, "src", "index.css"),
      `@import "@arkhe/offline-web-policy/fonts/site.css";\nbody { font-family: var(--arkhe-site-font-body); }\n`,
    );
    writeFileSync(
      join(tempRoot, "package.json"),
      JSON.stringify({ name: "clean-app", dependencies: {} }),
    );

    const cleanReport = verifyOfflinePolicy({
      rootDir: tempRoot,
      cspSource: "index.html",
    });
    assert.equal(cleanReport.ok, true, JSON.stringify(cleanReport.violations));
    assert.equal(cleanReport.cspChecked, true);

    const strictNoneFontReport = verifyOfflinePolicy({
      rootDir: tempRoot,
      cspValue:
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'none'; img-src 'self' data:; connect-src 'self'; base-uri 'self'; object-src 'none'; form-action 'self'",
    });
    assert.equal(
      strictNoneFontReport.ok,
      true,
      JSON.stringify(strictNoneFontReport.violations),
    );

    // Injeta violações
    writeFileSync(
      join(tempRoot, "index.html"),
      `<!doctype html><html><head><link href="https://fonts.googleapis.com/css2?family=Inter" rel="stylesheet"></head><body></body></html>`,
    );
    writeFileSync(
      join(tempRoot, "src", "main.tsx"),
      `import { Analytics } from '@vercel/analytics/react';\nconsole.log(Analytics);\n`,
    );
    writeFileSync(
      join(tempRoot, "package.json"),
      JSON.stringify({
        name: "dirty-app",
        dependencies: { "@vercel/analytics": "^2.0.1" },
      }),
    );

    const dirtyReport = verifyOfflinePolicy({
      rootDir: tempRoot,
      cspSource: "index.html",
    });
    assert.equal(dirtyReport.ok, false);
    const rules = new Set(dirtyReport.violations.map((v) => v.rule));
    assert.ok(rules.has("no-remote-font-or-telemetry-host"));
    assert.ok(rules.has("no-external-html-link"));
    assert.ok(rules.has("no-analytics-sdk-import"));
    assert.ok(rules.has("no-analytics-sdk-dependency"));
    assert.ok(rules.has("csp-required"));
  } finally {
    rmSync(tempRoot, { recursive: true, force: true });
  }
});

test("CLI arkhe-offline-policy-check gera saída válida e código de saída esperado", () => {
  const metaOut = execFileSync(
    process.execPath,
    [join(PKG_DIR, "dist", "cli.js"), "--print-csp-meta"],
    { encoding: "utf8" },
  ).trim();
  assert.match(metaOut, /^<meta http-equiv="Content-Security-Policy"/);
  assert.match(metaOut, /font-src 'self'/);
});

test("triggerBlobDownload revoga URL apenas após timer, remove <a> órfãos em chamadas repetidas e aplica guarda SSR", () => {
  assert.equal(triggerBlobDownload("a,b", "text/csv", "ssr.csv", {}), false);

  const attachedAnchors = new Set();
  const revoked = [];
  const scheduled = [];
  let seq = 0;

  const mockEnv = {
    Blob: class MockBlob {
      constructor(parts, opts) {
        this.parts = parts;
        this.type = opts?.type ?? "";
      }
    },
    URL: {
      createObjectURL(blob) {
        seq += 1;
        return `blob:shared-${seq}:${blob.type}`;
      },
      revokeObjectURL(url) {
        revoked.push(url);
      },
    },
    document: {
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
        assert.equal(tag, "a");
        const node = {
          href: "",
          download: "",
          style: {},
          clicked: false,
          click() {
            this.clicked = true;
          },
          remove() {
            attachedAnchors.delete(node);
          },
        };
        return node;
      },
    },
    setTimeout(cb, delayMs) {
      scheduled.push({ cb, delayMs });
      return { unref() {} };
    },
  };

  assert.equal(triggerBlobDownload("c1", "text/csv", "a.csv", mockEnv), true);
  assert.equal(triggerBlobDownload("c2", "application/json", "b.json", mockEnv), true);

  assert.equal(attachedAnchors.size, 0, "chamadas repetidas não devem vazar <a> órfãos");
  assert.deepEqual(revoked, [], "URL.revokeObjectURL não deve ser chamado de forma síncrona");
  assert.equal(scheduled.length, 2);
  assert.equal(scheduled[0].delayMs, DEFAULT_BLOB_REVOKE_DELAY_MS);

  for (const job of scheduled) {
    job.cb();
  }
  assert.deepEqual(revoked, [
    "blob:shared-1:text/csv",
    "blob:shared-2:application/json",
  ]);
});

test("dist/blob-download.browser.mjs publica módulo ESM browser-safe enxuto sem dependências Node e fail-closed", async () => {
  const browserModulePath = join(PKG_DIR, "dist", "blob-download.browser.mjs");
  const source = readFileSync(browserModulePath, "utf8");
  assert.ok(source.length > 0 && source.length <= 4096, `esperado módulo enxuto <= 4096 B, obtido ${source.length} B`);
  assert.doesNotMatch(source, /\bfrom\s+['"]node:/, "módulo browser-safe não pode importar módulos node:*");
  assert.doesNotMatch(source, /\brequire\s*\(/, "módulo browser-safe não pode usar require()");
  assert.doesNotMatch(source, /\bprocess\./, "módulo browser-safe não pode depender de process.*");
  assert.doesNotMatch(source, /\bBuffer\b/, "módulo browser-safe não pode depender de Buffer");

  const browserMod = await import("../dist/blob-download.browser.mjs");
  assert.equal(browserMod.DEFAULT_BLOB_REVOKE_DELAY_MS, DEFAULT_BLOB_REVOKE_DELAY_MS);
  assert.equal(typeof browserMod.triggerBlobDownload, "function");

  // 1. Guarda SSR / ambiente incompleto -> retorna false sem lançar
  assert.equal(browserMod.triggerBlobDownload("x", "text/plain", "a.txt", {}), false);

  // 2. Exceção em URL.createObjectURL -> fail-closed (retorna false sem lançar)
  const throwingUrlEnv = {
    Blob: class MockBlob {
      constructor(parts, opts) {
        this.parts = parts;
        this.type = opts?.type ?? "";
      }
    },
    URL: {
      createObjectURL() {
        throw new Error("blob storage unavailable");
      },
      revokeObjectURL() {},
    },
    document: {
      body: { appendChild() {}, removeChild() {} },
      createElement() {
        throw new Error("should not reach createElement");
      },
    },
  };
  assert.equal(browserMod.triggerBlobDownload("{}", "application/json", "out.json", throwingUrlEnv), false);

  // 3. Exceção em link.click() -> retorna false, remove <a> órfão e agenda revokeObjectURL
  const attached = new Set();
  const revoked = [];
  const scheduled = [];
  const throwingClickEnv = {
    Blob: class MockBlob {
      constructor(parts, opts) {
        this.parts = parts;
        this.type = opts?.type ?? "";
      }
    },
    URL: {
      createObjectURL() {
        return "blob:browser-fail-1";
      },
      revokeObjectURL(url) {
        revoked.push(url);
      },
    },
    document: {
      body: {
        appendChild(node) {
          attached.add(node);
          return node;
        },
      },
      createElement() {
        const node = {
          href: "",
          download: "",
          style: {},
          click() {
            throw new Error("click blocked");
          },
          remove() {
            attached.delete(node);
          },
        };
        return node;
      },
    },
    setTimeout(cb, delayMs) {
      scheduled.push({ cb, delayMs });
      return 1;
    },
  };
  assert.equal(
    browserMod.triggerBlobDownload("{}", "application/json", "fail.json", {
      env: throwingClickEnv,
      revokeDelayMs: 250,
    }),
    false,
  );
  assert.equal(attached.size, 0, "<a> deve ser removido mesmo quando click() lança");
  assert.equal(scheduled.length, 1);
  assert.equal(scheduled[0].delayMs, 250);
  scheduled[0].cb();
  assert.deepEqual(revoked, ["blob:browser-fail-1"]);
});

test("buildTrustedTypesReportOnlyCsp gera política padrão sem allow-duplicates nem trusted-types-eval", () => {
  const header = buildTrustedTypesReportOnlyCsp();
  assert.equal(
    header,
    "require-trusted-types-for 'script'; trusted-types angular angular#bundler arkhe-worker",
  );

  const withReporting = buildTrustedTypesReportOnlyCsp({
    policies: ["angular", "angular#bundler", "arkhe-worker"],
    reportUri: "/api/csp-report",
    reportTo: "csp-endpoint",
  });
  const directives = parseCsp(withReporting);
  assert.deepEqual(directives.get("require-trusted-types-for"), ["'script'"]);
  assert.deepEqual(directives.get("trusted-types"), [
    "angular",
    "angular#bundler",
    "arkhe-worker",
  ]);
  assert.deepEqual(directives.get("report-uri"), ["/api/csp-report"]);
  assert.deepEqual(directives.get("report-to"), ["csp-endpoint"]);

  assert.throws(
    () => buildTrustedTypesReportOnlyCsp({ policies: ["angular", "'allow-duplicates'"] }),
    /allow-duplicates/i,
  );
  assert.throws(
    () => buildTrustedTypesReportOnlyCsp({ policies: ["angular", "allow-duplicates"] }),
    /allow-duplicates/i,
  );
  assert.throws(
    () => buildTrustedTypesReportOnlyCsp({ policies: ["angular", "'trusted-types-eval'"] }),
    /trusted-types-eval/i,
  );
  assert.throws(
    () => buildTrustedTypesReportOnlyCsp({ policies: ["*"] }),
    /inválid|proibid/i,
  );
  assert.throws(
    () => buildTrustedTypesReportOnlyCsp({ policies: [] }),
    /vazia|pelo menos/i,
  );
  assert.throws(
    () => buildTrustedTypesReportOnlyCsp({ policies: ["default"] }),
    /proibid/i,
  );
});

test("buildOfflineCsp emite Trusted Types em modo Enforce quando trustedTypes.enforce=true e falha fechado em tokens proibidos ou meta", () => {
  const sampleNonce = "abcdef0123456789abcdef0123456789";

  // enforce: false não altera a saída padrão
  const nonEnforced = buildOfflineCsp({
    scriptNonce: sampleNonce,
    trustedTypes: { enforce: false },
  });
  assert.doesNotMatch(nonEnforced, /require-trusted-types-for/);
  assert.doesNotMatch(nonEnforced, /\btrusted-types\b/);

  // enforce: true emite require-trusted-types-for 'script', políticas nomeadas e reporting
  const enforced = buildOfflineCsp({
    scriptNonce: sampleNonce,
    allowInlineStyle: true,
    trustedTypes: {
      enforce: true,
      reportUri: REPORT_URI,
      reportTo: REPORTING_ENDPOINT_GROUP,
    },
  });
  const directives = parseCsp(enforced);
  assert.deepEqual(directives.get("require-trusted-types-for"), ["'script'"]);
  assert.deepEqual(directives.get("trusted-types"), [
    "angular",
    "angular#bundler",
    "arkhe-worker",
  ]);
  assert.deepEqual(directives.get("report-uri"), [REPORT_URI]);
  assert.deepEqual(directives.get("report-to"), [REPORTING_ENDPOINT_GROUP]);
  assert.deepEqual(directives.get("base-uri"), ["'none'"]);
  assert.deepEqual(directives.get("object-src"), ["'none'"]);

  // Rejeita tokens proibidos, lista vazia, CRLF e target meta
  assert.throws(
    () =>
      buildOfflineCsp({
        trustedTypes: { enforce: true, policies: ["angular", "allow-duplicates"] },
      }),
    /allow-duplicates/i,
  );
  assert.throws(
    () =>
      buildOfflineCsp({
        trustedTypes: { enforce: true, policies: ["angular", "'trusted-types-eval'"] },
      }),
    /trusted-types-eval/i,
  );
  assert.throws(
    () =>
      buildOfflineCsp({
        trustedTypes: { enforce: true, policies: ["default"] },
      }),
    /proibid/i,
  );
  assert.throws(
    () =>
      buildOfflineCsp({
        trustedTypes: { enforce: true, policies: [] },
      }),
    /pelo menos/i,
  );
  assert.throws(
    () =>
      buildOfflineCsp({
        trustedTypes: { enforce: true, reportUri: "/api/csp-report\r\nX-Injected: 1" },
      }),
    /reportUri inválido/i,
  );
  assert.throws(
    () =>
      buildOfflineCsp({
        target: "meta",
        trustedTypes: { enforce: true },
      }),
    /target: 'http'|cabeçalho HTTP/i,
  );
});

test("createTrustedWorkerScriptUrl valida mesma origem e cria política singleton arkhe-worker uma única vez", () => {
  let createPolicyCalls = 0;
  let lastPolicyName = "";
  const mockFactory = {
    createPolicy(policyName, policyOptions) {
      createPolicyCalls += 1;
      lastPolicyName = policyName;
      return {
        name: policyName,
        createScriptURL(input) {
          const validated = policyOptions.createScriptURL
            ? policyOptions.createScriptURL(input)
            : input;
          return {
            __trustedScriptURL: true,
            toString: () => validated,
          };
        },
      };
    },
  };

  const first = createTrustedWorkerScriptUrl("https://app.arkhe.local/worker-a.js", {
    expectedOrigin: "https://app.arkhe.local",
    trustedTypesFactory: mockFactory,
  });
  const second = createTrustedWorkerScriptUrl(
    new URL("https://app.arkhe.local/worker-b.js"),
    {
      expectedOrigin: "https://app.arkhe.local",
      trustedTypesFactory: mockFactory,
    },
  );

  assert.equal(lastPolicyName, ARKHE_WORKER_TRUSTED_TYPES_POLICY_NAME);
  assert.equal(createPolicyCalls, 1, "Política arkhe-worker deve ser singleton (sem allow-duplicates)");
  assert.equal(first.toString(), "https://app.arkhe.local/worker-a.js");
  assert.equal(second.toString(), "https://app.arkhe.local/worker-b.js");

  assert.throws(
    () =>
      createTrustedWorkerScriptUrl("https://evil.example/worker.js", {
        expectedOrigin: "https://app.arkhe.local",
        trustedTypesFactory: mockFactory,
      }),
    /origem/i,
  );

  assert.throws(
    () =>
      createTrustedWorkerScriptUrl("javascript:alert(1)", {
        expectedOrigin: "https://app.arkhe.local",
        trustedTypesFactory: mockFactory,
      }),
    /esquema|origem|protocolo/i,
  );

  const fallbackUrl = createTrustedWorkerScriptUrl("https://app.arkhe.local/worker-c.js", {
    expectedOrigin: "https://app.arkhe.local",
    trustedTypesFactory: null,
  });
  assert.ok(fallbackUrl instanceof URL);
  assert.equal(fallbackUrl.href, "https://app.arkhe.local/worker-c.js");
});

test("CSP_REPORT_COLLECTOR_CONTRACT expõe limites fechados, taxonomia sem placeholders e buildReportingEndpointsHeader", () => {
  assert.equal(MAX_CSP_REPORT_BYTES, 65536);
  assert.equal(DEDUP_WINDOW_MS, 600_000);
  assert.equal(REPORTING_ENDPOINT_GROUP, "csp-endpoint");
  assert.equal(REPORT_URI, "/api/csp-report");

  assert.deepEqual(CSP_VIOLATION_NOISE_CATEGORIES, [
    "legitimate",
    "extension",
    "browser_quirk",
    "low_volume",
  ]);
  assert.deepEqual(CSP_REPORT_ACCEPTED_CONTENT_TYPES, [
    "application/csp-report",
    "application/reports+json",
    "application/json",
  ]);

  assert.equal(CSP_REPORT_COLLECTOR_CONTRACT.maxReportBytes, 65536);
  assert.equal(CSP_REPORT_COLLECTOR_CONTRACT.dedupWindowMs, 600_000);
  assert.equal(CSP_REPORT_COLLECTOR_CONTRACT.reportingEndpointGroup, "csp-endpoint");
  assert.equal(CSP_REPORT_COLLECTOR_CONTRACT.reportUri, "/api/csp-report");
  assert.deepEqual(CSP_REPORT_COLLECTOR_CONTRACT.noiseCategories, [
    "legitimate",
    "extension",
    "browser_quirk",
    "low_volume",
  ]);
  assert.ok(Object.isFrozen(CSP_REPORT_COLLECTOR_CONTRACT));
  assert.ok(Object.isFrozen(CSP_REPORT_COLLECTOR_CONTRACT.noiseCategories));

  assert.equal(
    buildReportingEndpointsHeader(),
    'csp-endpoint="/api/csp-report"',
  );
  assert.equal(
    buildReportingEndpointsHeader(REPORTING_ENDPOINT_GROUP, REPORT_URI),
    'csp-endpoint="/api/csp-report"',
  );
});

test("buildTrustedTypesReportOnlyCsp e buildReportingEndpointsHeader rejeitam injeção de CRLF em reportUri e reportTo", () => {
  for (const maliciousUri of [
    "/api/csp-report\r\nX-Injected: 1",
    "/api/csp-report\r\n",
    "/api/csp-report\nSet-Cookie: evil=1",
    "//evil.example/csp",
    '/api/csp-report"; evil="1',
  ]) {
    assert.throws(
      () => buildTrustedTypesReportOnlyCsp({ reportUri: maliciousUri }),
      /reportUri inválido/i,
      `buildTrustedTypesReportOnlyCsp deveria rejeitar reportUri: ${JSON.stringify(maliciousUri)}`,
    );
    assert.throws(
      () => buildReportingEndpointsHeader("csp-endpoint", maliciousUri),
      /reportUri inválido/i,
      `buildReportingEndpointsHeader deveria rejeitar uri: ${JSON.stringify(maliciousUri)}`,
    );
  }

  for (const maliciousGroup of [
    "csp-endpoint\r\nX-Injected: 1",
    "csp-endpoint\r\n",
    "csp-endpoint\n",
    "csp endpoint",
    'csp="evil"',
  ]) {
    assert.throws(
      () => buildTrustedTypesReportOnlyCsp({ reportTo: maliciousGroup }),
      /reportTo inválido/i,
      `buildTrustedTypesReportOnlyCsp deveria rejeitar reportTo: ${JSON.stringify(maliciousGroup)}`,
    );
    assert.throws(
      () => buildReportingEndpointsHeader(maliciousGroup, "/api/csp-report"),
      /reportTo inválido/i,
      `buildReportingEndpointsHeader deveria rejeitar group: ${JSON.stringify(maliciousGroup)}`,
    );
  }
});

test("csp-report-handler canonicaliza UTF-8/NFC, classifica taxonomia fechada e deduplica determinísticamente", () => {
  const nfdUrl = "https://app.arkhe.local/cafe\u0301";
  const nfcUrl = "https://app.arkhe.local/caf\u00e9";
  assert.equal(canonicalizeCspField(nfdUrl), nfcUrl);

  const [v1] = extractCspViolations({
    "csp-report": {
      "document-uri": nfdUrl,
      "violated-directive": "require-trusted-types-for 'script'",
      "blocked-uri": "trusted-types-sink",
      "script-sample": "Element innerHTML",
    },
  });
  const [v2] = extractCspViolations([
    {
      type: "csp-violation",
      body: {
        documentURL: nfcUrl,
        violatedDirective: "require-trusted-types-for 'script'",
        blockedURL: "trusted-types-sink",
        sample: "Element innerHTML",
      },
    },
  ]);

  assert.ok(v1);
  assert.ok(v2);
  assert.equal(
    computeCspViolationFingerprint("melodic-lab", v1),
    computeCspViolationFingerprint("melodic-lab", v2),
  );
  assert.notEqual(
    computeCspViolationFingerprint("melodic-lab", v1),
    computeCspViolationFingerprint("preflight", v1),
  );

  assert.equal(classifyCspViolation(v1), "legitimate");
  assert.equal(
    classifyCspViolation({
      documentUri: "http://127.0.0.1:3001/",
      violatedDirective: "require-trusted-types-for",
      blockedUri: "chrome-extension://abcdef/inject.js",
      scriptSample: "",
      sourceFile: "chrome-extension://abcdef/inject.js",
      disposition: "report",
    }),
    "extension",
  );
  assert.equal(
    classifyCspViolation({
      documentUri: "http://127.0.0.1:3001/",
      violatedDirective: "script-src",
      blockedUri: "about:blank",
      scriptSample: "",
      sourceFile: "webkit-masked-url://hidden/",
      disposition: "report",
    }),
    "browser_quirk",
  );
  assert.equal(
    classifyCspViolation({
      documentUri: "",
      violatedDirective: "img-src",
      blockedUri: "",
      scriptSample: "",
      sourceFile: "",
      disposition: "report",
    }),
    "low_volume",
  );
});

test("createCspReportHandler retorna 204, deduplica por 10min, rejeita >64KiB (413) e JSON malformado (fail-closed)", async () => {
  let currentTime = 1_700_000_000_000;
  const recorded = [];
  const handler = createCspReportHandler({
    appScope: "melodic-lab",
    now: () => currentTime,
    onReport: (record) => recorded.push(record),
  });

  const server = createServer((req, res) => {
    void handler(req, res);
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  const baseUrl = `http://127.0.0.1:${address.port}/api/csp-report`;

  try {
    const legacyPayload = JSON.stringify({
      "csp-report": {
        "document-uri": "http://127.0.0.1:3001/",
        "violated-directive": "require-trusted-types-for",
        "blocked-uri": "trusted-types-sink",
        "script-sample": "div.innerHTML = x",
      },
    });

    const r1 = await fetch(baseUrl, {
      method: "POST",
      headers: { "Content-Type": "application/csp-report" },
      body: legacyPayload,
    });
    assert.equal(r1.status, 204);
    assert.equal(recorded.length, 1);
    assert.equal(recorded[0].appScope, "melodic-lab");
    assert.equal(recorded[0].category, "legitimate");

    // Mesma violação dentro de 10 minutos -> deduplicada
    currentTime += DEDUP_WINDOW_MS - 1;
    const r2 = await fetch(baseUrl, {
      method: "POST",
      headers: { "Content-Type": "application/csp-report" },
      body: legacyPayload,
    });
    assert.equal(r2.status, 204);
    assert.equal(recorded.length, 1);

    // Após 10 minutos -> aceita novamente
    currentTime += 1;
    const r3 = await fetch(baseUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: legacyPayload,
    });
    assert.equal(r3.status, 204);
    assert.equal(recorded.length, 2);

    // Reporting API v1 (application/reports+json)
    const r4 = await fetch(baseUrl, {
      method: "POST",
      headers: { "Content-Type": "application/reports+json; charset=utf-8" },
      body: JSON.stringify([
        {
          type: "csp-violation",
          url: "http://127.0.0.1:3001/",
          body: {
            documentURL: "http://127.0.0.1:3001/",
            effectiveDirective: "trusted-types",
            blockedURL: "moz-extension://xyz/content.js",
            sample: "ext",
          },
        },
      ]),
    });
    assert.equal(r4.status, 204);
    assert.equal(recorded.length, 3);
    assert.equal(recorded[2].category, "extension");

    // Payload > 64 KiB -> 413 e nenhuma persistência
    const oversized = JSON.stringify({
      "csp-report": {
        "document-uri": "http://127.0.0.1:3001/",
        "violated-directive": "require-trusted-types-for",
        "script-sample": "a".repeat(MAX_CSP_REPORT_BYTES + 128),
      },
    });
    const rOversized = await fetch(baseUrl, {
      method: "POST",
      headers: { "Content-Type": "application/csp-report" },
      body: oversized,
    });
    assert.equal(rOversized.status, 413);
    assert.equal(recorded.length, 3);

    // JSON malformado -> fail-closed sem crash nem persistência espúria
    const rMalformed = await fetch(baseUrl, {
      method: "POST",
      headers: { "Content-Type": "application/csp-report" },
      body: "{malformed json",
    });
    assert.equal(rMalformed.status, 400);
    assert.equal(recorded.length, 3);
  } finally {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
  }
});

test("persistência SQLite 7d mantém violations_legitimate, deduplicação entre reinícios e canonicalização JCS determinística", async () => {
  const tempDir = mkdtempSync(join(tmpdir(), "arkhe-csp-sqlite-"));
  const dbPath = join(tempDir, "csp-reports.sqlite");
  const outPath = join(tempDir, "trusted-types-telemetry-7d.json");
  const DAY_MS = 86_400_000;
  let currentTime = Date.UTC(2026, 11, 1, 0, 0, 0);

  const legitimatePayload = JSON.stringify({
    "csp-report": {
      "document-uri": "http://127.0.0.1:3001/cafe\u0301",
      "violated-directive": "require-trusted-types-for 'script'",
      "blocked-uri": "trusted-types-sink",
      "script-sample": "el.innerHTML = payload",
    },
  });
  const extensionPayload = JSON.stringify([
    {
      type: "csp-violation",
      url: "http://127.0.0.1:3001/",
      body: {
        documentURL: "http://127.0.0.1:3001/",
        effectiveDirective: "trusted-types",
        blockedURL: "chrome-extension://ext-id/content.js",
        sample: "ext-hook",
      },
    },
  ]);

  try {
    // Instância 1: envia 1 violação legítima + 1 de extensão
    const handler1 = createCspReportHandler({
      appScope: "melodic-lab",
      storePath: dbPath,
      now: () => currentTime,
    });
    const server1 = createServer((req, res) => {
      void handler1(req, res);
    });
    await new Promise((resolve) => server1.listen(0, "127.0.0.1", resolve));
    const url1 = `http://127.0.0.1:${server1.address().port}${REPORT_URI}`;

    try {
      const rLegit = await fetch(url1, {
        method: "POST",
        headers: { "Content-Type": "application/csp-report" },
        body: legitimatePayload,
      });
      assert.equal(rLegit.status, 204);

      const rExt = await fetch(url1, {
        method: "POST",
        headers: { "Content-Type": "application/reports+json" },
        body: extensionPayload,
      });
      assert.equal(rExt.status, 204);
    } finally {
      server1.closeAllConnections();
      await new Promise((resolve) => server1.close(resolve));
      handler1.close();
    }

    // Instância 2 (reinício apontando para o mesmo SQLite):
    // reenvia a mesma violação legítima (forma NFC) dentro da janela de 10min -> deve deduplicar!
    currentTime += DEDUP_WINDOW_MS - 1_000;
    const observedAfterRestart = [];
    const handler2 = createCspReportHandler({
      appScope: "melodic-lab",
      storePath: dbPath,
      now: () => currentTime,
      onReport: (record) => observedAfterRestart.push(record),
    });
    const server2 = createServer((req, res) => {
      void handler2(req, res);
    });
    await new Promise((resolve) => server2.listen(0, "127.0.0.1", resolve));
    const url2 = `http://127.0.0.1:${server2.address().port}${REPORT_URI}`;

    try {
      const duplicateNfcPayload = JSON.stringify({
        "csp-report": {
          "document-uri": "http://127.0.0.1:3001/caf\u00e9",
          "violated-directive": "require-trusted-types-for 'script'",
          "blocked-uri": "trusted-types-sink",
          "script-sample": "el.innerHTML = payload",
        },
      });
      const rDup = await fetch(url2, {
        method: "POST",
        headers: { "Content-Type": "application/csp-report" },
        body: duplicateNfcPayload,
      });
      assert.equal(rDup.status, 204);
      assert.equal(
        observedAfterRestart.length,
        0,
        "Deduplicação deve persistir entre reinícios do handler",
      );
    } finally {
      server2.closeAllConnections();
      await new Promise((resolve) => server2.close(resolve));
      handler2.close();
    }

    // Exporta telemetria 7d após reinício: violations_legitimate === 1, eligible_for_enforce === false
    const summary = exportCspTelemetry7d({
      appScope: "melodic-lab",
      storePath: dbPath,
      now: currentTime,
      outputPath: outPath,
    });
    assert.equal(summary.schema, `melodic-lab/${CSP_TELEMETRY_SCHEMA_SUFFIX}`);
    assert.equal(summary.app_scope, "melodic-lab");
    assert.equal(summary.window_days, 0);
    assert.equal(summary.violations_legitimate, 1);
    assert.deepEqual(summary.sources_independent, ["csp_report_sqlite"]);
    assert.equal(summary.eligible_for_enforce, false);

    // Arquivo exportado deve estar em JCS canônico determinístico (chaves ordenadas UTF-16)
    const rawJcs = readFileSync(outPath, "utf8").trim();
    assert.equal(rawJcs, canonicalizeJcs(summary));
    assert.equal(
      rawJcs,
      '{"app_scope":"melodic-lab","eligible_for_enforce":false,"schema":"melodic-lab/trusted-types-telemetry-7d/v1","sources_independent":["csp_report_sqlite"],"violations_legitimate":1,"window_days":0}',
    );

    // Após 8 dias (violação legítima expirou da janela de 7 dias), eligible_for_enforce torna-se true
    const after8Days = exportCspTelemetry7d({
      appScope: "melodic-lab",
      storePath: dbPath,
      now: Date.UTC(2026, 11, 1, 0, 0, 0) + (CSP_TELEMETRY_WINDOW_DAYS + 1) * DAY_MS,
    });
    assert.equal(after8Days.violations_legitimate, 0);
    assert.equal(after8Days.window_days, 8);
    assert.equal(after8Days.eligible_for_enforce, true);
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

test("rejeição fail-closed de cross-app scope spoofing em POST /api/csp-report, store SQLite e validateCspTelemetry7dArtifact", async () => {
  const tempDir = mkdtempSync(join(tmpdir(), "arkhe-csp-spoof-"));
  const dbPath = join(tempDir, "shared-csp.sqlite");
  const nowMs = Date.UTC(2026, 11, 1, 0, 0, 0);

  try {
    const handler = createCspReportHandler({
      appScope: "melodic-lab",
      storePath: dbPath,
      now: () => nowMs,
    });
    const server = createServer((req, res) => {
      void handler(req, res);
    });
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    const url = `http://127.0.0.1:${server.address().port}${REPORT_URI}`;

    try {
      // Spoofing cross-app no payload HTTP -> 403 fail-closed e zero persistência
      const spoofedRes = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/csp-report" },
        body: JSON.stringify({
          app_scope: "preflight",
          "csp-report": {
            "document-uri": "http://127.0.0.1:3000/",
            "violated-directive": "require-trusted-types-for 'script'",
            "blocked-uri": "trusted-types-sink",
          },
        }),
      });
      assert.equal(spoofedRes.status, 403);
    } finally {
      server.closeAllConnections();
      await new Promise((resolve) => server.close(resolve));
      handler.close();
    }

    // Nenhuma violação persistida nem para melodic-lab nem para preflight
    const melodicSummary = exportCspTelemetry7d({
      appScope: "melodic-lab",
      storePath: dbPath,
      now: nowMs,
    });
    const preflightSummary = exportCspTelemetry7d({
      appScope: "preflight",
      storePath: dbPath,
      now: nowMs,
    });
    assert.equal(melodicSummary.violations_legitimate, 0);
    assert.equal(preflightSummary.violations_legitimate, 0);

    // Spoofing direto no CspReportStore -> erro fail-closed
    const melodicStore = createSqliteCspReportStore("melodic-lab", dbPath);
    try {
      assert.throws(
        () =>
          melodicStore.recordIfNotDuplicate(
            {
              appScope: "preflight",
              fingerprint: "abc",
              category: "legitimate",
              receivedAt: new Date(nowMs).toISOString(),
              violation: {
                documentUri: "http://127.0.0.1:3000/",
                violatedDirective: "require-trusted-types-for",
                blockedUri: "trusted-types-sink",
                scriptSample: "",
                sourceFile: "",
                disposition: "report",
              },
            },
            nowMs,
            DEDUP_WINDOW_MS,
          ),
        /FAIL_CLOSED: spoofing de appScope/i,
      );
      assert.throws(
        () => melodicStore.exportTelemetry7d({ appScope: "preflight", now: nowMs }),
        /FAIL_CLOSED: spoofing de appScope/i,
      );
      assert.throws(
        () =>
          createCspReportHandler({
            appScope: "preflight",
            store: melodicStore,
          }),
        /FAIL_CLOSED: spoofing de appScope/i,
      );
    } finally {
      melodicStore.close();
    }

    // Spoofing no artefato validado + chaves extras no schema fechado + colisão pós-NFC em JCS
    assert.throws(
      () =>
        validateCspTelemetry7dArtifact(
          {
            schema: "preflight/trusted-types-telemetry-7d/v1",
            app_scope: "preflight",
            window_days: 7,
            violations_legitimate: 0,
            sources_independent: ["csp_report_sqlite"],
            eligible_for_enforce: true,
          },
          "melodic-lab",
        ),
      /FAIL_CLOSED: spoofing de app_scope/i,
    );
    assert.throws(
      () =>
        validateCspTelemetry7dArtifact(
          {
            schema: "melodic-lab/trusted-types-telemetry-7d/v1",
            app_scope: "melodic-lab",
            window_days: 7,
            violations_legitimate: 0,
            sources_independent: ["csp_report_sqlite"],
            eligible_for_enforce: true,
            extra_field: "forged",
          },
          "melodic-lab",
        ),
      /FAIL_CLOSED: schema fechado/i,
    );
    assert.throws(
      () => canonicalizeJcs({ ["caf\u00e9"]: 1, ["cafe\u0301"]: 2 }),
      /colisão de chaves pós-NFC/i,
    );
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

test("sanitização LGPD redige query, fragment, credenciais e PII/tokens em URIs e script_sample antes de logar ou persistir em csp_report_events", async () => {
  const tempDir = mkdtempSync(join(tmpdir(), "arkhe-csp-lgpd-"));
  const dbPath = join(tempDir, "csp-lgpd.sqlite");
  const nowMs = Date.UTC(2026, 11, 10, 12, 0, 0);
  const jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";

  try {
    // Testes diretos de sanitizeCspUri e redactCspSample
    assert.equal(
      sanitizeCspUri(
        "https://operador:segredo123@app.arkhe.local:3001/painel?email=ana@corp.br&cpf=123.456.789-01&token=abc123456#secao",
      ),
      "https://app.arkhe.local:3001/painel",
    );
    assert.equal(
      sanitizeCspUri(
        `data:text/html,<script>const u="ana@corp.br";const c="123.456.789-01";</script>?q=1#h`,
      ),
      `data:text/html,<script>const u="[REDACTED_EMAIL]";const c="[REDACTED_CPF]";</script>`,
    );
    assert.equal(
      sanitizeCspUri(
        "blob:https://user:pass@app.arkhe.local/uuid-1234?secret=xyz#frag",
      ),
      "blob:https://app.arkhe.local/uuid-1234",
    );
    assert.equal(
      sanitizeCspUri("chrome-extension://ext-id/content.js?token=abc#hash"),
      "chrome-extension://ext-id/content.js",
    );

    const redactedSample = redactCspSample(
      `const e="maria@empresa.com.br"; cpf="123.456.789-01"; cnpj="12.345.678/0001-99"; tel="(11) 98765-4321"; auth="Bearer secret_token_99"; jwt="${jwt}";`,
    );
    assert.doesNotMatch(redactedSample, /maria@empresa\.com\.br/);
    assert.doesNotMatch(redactedSample, /123\.456\.789-01/);
    assert.doesNotMatch(redactedSample, /12\.345\.678\/0001-99/);
    assert.doesNotMatch(redactedSample, /98765-4321/);
    assert.doesNotMatch(redactedSample, /secret_token_99/);
    assert.doesNotMatch(redactedSample, /eyJhbGci/);
    assert.match(redactedSample, /\[REDACTED_EMAIL\]/);
    assert.match(redactedSample, /\[REDACTED_CPF\]/);
    assert.match(redactedSample, /\[REDACTED_CNPJ\]/);
    assert.match(redactedSample, /\[REDACTED_PHONE\]/);
    assert.match(redactedSample, /Bearer \[REDACTED_TOKEN\]/);
    assert.match(redactedSample, /\[REDACTED_JWT\]/);

    // Integração HTTP + SQLite: verifica onReport e tabela csp_report_events
    const logged = [];
    const handler = createCspReportHandler({
      appScope: "melodic-lab",
      storePath: dbPath,
      now: () => nowMs,
      onReport: (record) => logged.push(record),
    });
    const server = createServer((req, res) => {
      void handler(req, res);
    });
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    const url = `http://127.0.0.1:${server.address().port}${REPORT_URI}`;

    try {
      const res = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/csp-report" },
        body: JSON.stringify({
          "csp-report": {
            "document-uri":
              "https://alice:senha@app.arkhe.local/conta?email=alice@corp.br&cpf=123.456.789-01&token=secret999#detalhes",
            "violated-directive": "require-trusted-types-for 'script'",
            "blocked-uri":
              "https://cdn.evil.test/script.js?api_key=chave123456#top",
            "source-file":
              "https://alice:senha@app.arkhe.local/app.js?session=xyz#L10",
            "script-sample": `send("alice@corp.br", "123.456.789-01", "12.345.678/0001-99", "+55 11 98765-4321", "Bearer ${jwt}")`,
          },
        }),
      });
      assert.equal(res.status, 204);
      assert.equal(logged.length, 1);
      assert.equal(logged[0].violation.documentUri, "https://app.arkhe.local/conta");
      assert.equal(logged[0].violation.blockedUri, "https://cdn.evil.test/script.js");
      assert.equal(logged[0].violation.sourceFile, "https://app.arkhe.local/app.js");
      assert.doesNotMatch(logged[0].violation.scriptSample, /alice@corp\.br|123\.456\.789-01|12\.345\.678\/0001-99|98765-4321|eyJhbGci/);
    } finally {
      server.closeAllConnections();
      await new Promise((resolve) => server.close(resolve));
      handler.close();
    }

    const db = new DatabaseSync(dbPath);
    try {
      const rows = db
        .prepare(
          `SELECT document_uri, blocked_uri, source_file, script_sample
           FROM csp_report_events WHERE app_scope = ?`,
        )
        .all("melodic-lab");
      assert.equal(rows.length, 1);
      const row = rows[0];
      assert.equal(row["document_uri"], "https://app.arkhe.local/conta");
      assert.equal(row["blocked_uri"], "https://cdn.evil.test/script.js");
      assert.equal(row["source_file"], "https://app.arkhe.local/app.js");
      const persisted = JSON.stringify(row);
      assert.doesNotMatch(persisted, /alice:senha|email=|cpf=|token=|api_key=|session=|#detalhes|#top|#L10/);
      assert.doesNotMatch(persisted, /alice@corp\.br|123\.456\.789-01|12\.345\.678\/0001-99|98765-4321|eyJhbGci/);
    } finally {
      db.close();
    }
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

test("rejeição fail-closed de valores não finitos (NaN, ±Infinity, <= 0) e expurgo determinístico purgeExpired(nowMs)", () => {
  const tempDir = mkdtempSync(join(tmpdir(), "arkhe-csp-purge-"));
  const dbPath = join(tempDir, "csp-purge.sqlite");
  const baseNow = Date.UTC(2026, 11, 1, 0, 0, 0);
  const retentionMs = 10_000;
  const invalidNumbers = [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, 0, -1];

  try {
    // Rejeição fail-closed em createSqliteCspReportStore (maxDedupEntries e retentionMs)
    for (const invalid of invalidNumbers) {
      assert.throws(
        () => createSqliteCspReportStore("melodic-lab", dbPath, { maxDedupEntries: invalid }),
        /FAIL_CLOSED: maxDedupEntries/i,
      );
      assert.throws(
        () => createSqliteCspReportStore("melodic-lab", dbPath, { retentionMs: invalid }),
        /FAIL_CLOSED: retentionMs/i,
      );
      assert.throws(
        () => createCspReportHandler({ appScope: "melodic-lab", maxDedupEntries: invalid }),
        /FAIL_CLOSED: maxDedupEntries/i,
      );
      assert.throws(
        () => createCspReportHandler({ appScope: "melodic-lab", dedupWindowMs: invalid }),
        /FAIL_CLOSED: dedupWindowMs/i,
      );
    }

    const melodicStore = createSqliteCspReportStore("melodic-lab", dbPath, {
      maxDedupEntries: 128,
      retentionMs,
    });
    const preflightStore = createSqliteCspReportStore("preflight", dbPath, {
      maxDedupEntries: 128,
      retentionMs,
    });

    try {
      const makeRecord = (appScope, suffix, ts) => ({
        appScope,
        fingerprint: `fp-${appScope}-${suffix}`,
        category: "legitimate",
        receivedAt: new Date(ts).toISOString(),
        violation: {
          documentUri: `https://app.arkhe.local/${suffix}`,
          violatedDirective: "require-trusted-types-for 'script'",
          blockedUri: "trusted-types-sink",
          scriptSample: "el.innerHTML = x",
          sourceFile: "",
          disposition: "report",
        },
      });

      // Rejeição fail-closed em recordIfNotDuplicate e purgeExpired para nowMs / dedupWindowMs inválidos
      for (const invalid of invalidNumbers) {
        assert.throws(
          () => melodicStore.recordIfNotDuplicate(makeRecord("melodic-lab", "bad-ts", baseNow), invalid, DEDUP_WINDOW_MS),
          /FAIL_CLOSED: nowMs/i,
        );
        assert.throws(
          () => melodicStore.recordIfNotDuplicate(makeRecord("melodic-lab", "bad-win", baseNow), baseNow, invalid),
          /FAIL_CLOSED: dedupWindowMs/i,
        );
        assert.throws(
          () => melodicStore.purgeExpired(invalid),
          /FAIL_CLOSED: nowMs/i,
        );
      }

      // Insere 2 eventos antigos e 1 recente em melodic-lab, além de 1 antigo em preflight (isolamento por app_scope)
      assert.equal(
        melodicStore.recordIfNotDuplicate(makeRecord("melodic-lab", "old-1", baseNow), baseNow, DEDUP_WINDOW_MS),
        true,
      );
      assert.equal(
        melodicStore.recordIfNotDuplicate(makeRecord("melodic-lab", "old-2", baseNow + 1_000), baseNow + 1_000, DEDUP_WINDOW_MS),
        true,
      );
      assert.equal(
        melodicStore.recordIfNotDuplicate(makeRecord("melodic-lab", "fresh", baseNow + 9_000), baseNow + 9_000, DEDUP_WINDOW_MS),
        true,
      );
      assert.equal(
        preflightStore.recordIfNotDuplicate(makeRecord("preflight", "other-app", baseNow), baseNow, DEDUP_WINDOW_MS),
        true,
      );

      // Expurga melodic-lab em baseNow + 15_000 (cutoff = baseNow + 5_000 -> remove old-1 e old-2, preserva fresh e preflight)
      const purgeAt = baseNow + 15_000;
      const receipt = melodicStore.purgeExpired(purgeAt);
      assert.deepEqual(Object.keys(receipt), [
        "app_scope",
        "cutoff_ms",
        "deleted_dedup",
        "deleted_events",
        "purged_at_ms",
        "retention_ms",
        "schema",
      ]);
      assert.equal(receipt.schema, `melodic-lab/${CSP_PURGE_RECEIPT_SCHEMA_SUFFIX}`);
      assert.equal(receipt.app_scope, "melodic-lab");
      assert.equal(receipt.purged_at_ms, purgeAt);
      assert.equal(receipt.retention_ms, retentionMs);
      assert.equal(receipt.cutoff_ms, purgeAt - retentionMs);
      assert.equal(receipt.deleted_events, 2);
      assert.equal(receipt.deleted_dedup, 2);
      assert.equal(JSON.stringify(receipt), canonicalizeJcs(receipt));

      // Verifica estado restante no SQLite
      const db = new DatabaseSync(dbPath);
      try {
        const melodicEvents = db
          .prepare(`SELECT fingerprint FROM csp_report_events WHERE app_scope = ?`)
          .all("melodic-lab");
        const melodicDedup = db
          .prepare(`SELECT fingerprint FROM csp_report_dedup WHERE app_scope = ?`)
          .all("melodic-lab");
        const preflightEvents = db
          .prepare(`SELECT fingerprint FROM csp_report_events WHERE app_scope = ?`)
          .all("preflight");
        assert.deepEqual(melodicEvents.map((r) => r["fingerprint"]), ["fp-melodic-lab-fresh"]);
        assert.deepEqual(melodicDedup.map((r) => r["fingerprint"]), ["fp-melodic-lab-fresh"]);
        assert.deepEqual(preflightEvents.map((r) => r["fingerprint"]), ["fp-preflight-other-app"]);
      } finally {
        db.close();
      }
    } finally {
      melodicStore.close();
      preflightStore.close();
    }
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

test("buildOfflineCsp com enforceTrustedTypes emite diretivas Enforce e falha fechado para tokens proibidos", () => {
  const sampleNonce = "abcdef0123456789abcdef0123456789";
  const enforcedCsp = buildOfflineCsp({
    scriptNonce: sampleNonce,
    enforceTrustedTypes: true,
  });
  const directives = parseCsp(enforcedCsp);
  assert.deepEqual(directives.get("require-trusted-types-for"), ["'script'"]);
  assert.deepEqual(
    directives.get("trusted-types"),
    [...DEFAULT_TRUSTED_TYPES_POLICIES],
  );

  // Políticas customizadas válidas com deduplicação determinística
  const customCsp = buildOfflineCsp({
    enforceTrustedTypes: true,
    trustedTypesPolicies: ["angular", "angular#bundler", "arkhe-worker", "angular"],
  });
  assert.deepEqual(parseCsp(customCsp).get("trusted-types"), [
    "angular",
    "angular#bundler",
    "arkhe-worker",
  ]);

  // Falha fechada para lista vazia e tokens proibidos
  assert.throws(
    () => buildOfflineCsp({ enforceTrustedTypes: true, trustedTypesPolicies: [] }),
    /FAIL_CLOSED|pelo menos uma política/i,
  );
  for (const forbidden of [
    "allow-duplicates",
    "'allow-duplicates'",
    "trusted-types-eval",
    "'trusted-types-eval'",
    "*",
    "'none'",
    "none",
  ]) {
    assert.throws(
      () =>
        buildOfflineCsp({
          enforceTrustedTypes: true,
          trustedTypesPolicies: ["angular", forbidden],
        }),
      /proibido/i,
      `Deveria rejeitar token proibido ${forbidden} em buildOfflineCsp`,
    );
  }
});

test("evaluateTrustedTypesPromotion3Sources aprova apenas com 3 fontes independentes válidas em JCS canônico e falha fechado sob violações ou spoofing", () => {
  assert.deepEqual(TRUSTED_TYPES_PROMOTION_SOURCES, [
    "static_scan",
    "e2e_playwright",
    "csp_report_7d",
  ]);

  const validStaticScan = {
    schema: `melodic-lab/${TRUSTED_TYPES_STATIC_SCAN_SCHEMA_SUFFIX}`,
    app_scope: "melodic-lab",
    passed: true,
    direct_worker_violations: 0,
    unsafe_sink_violations: 0,
    forbidden_policy_tokens: 0,
  };

  const validE2e = validateTrustedTypesE2eEvidenceV1(
    {
      schema: `melodic-lab/${TRUSTED_TYPES_E2E_SCHEMA_SUFFIX}`,
      app_scope: "melodic-lab",
      browser: "chromium",
      routes_checked: ["/"],
      hydration_violations: 0,
      isolated_worlds: {
        iframe_about_blank_probed: true,
        inner_html_blocked: true,
        script_text_blocked: true,
        worker_plain_string_blocked: true,
        without_tt: 0,
      },
      csp_header_enforced: true,
      policies_named: ["angular", "angular#bundler", "arkhe-worker"],
      allow_duplicates: false,
      trusted_types_eval: false,
      importmap_count: 0,
    },
    "melodic-lab",
  );

  const validCsp7d = {
    schema: `melodic-lab/${CSP_TELEMETRY_SCHEMA_SUFFIX}`,
    app_scope: "melodic-lab",
    window_days: 7,
    violations_legitimate: 0,
    sources_independent: ["csp_report_sqlite"],
    eligible_for_enforce: true,
  };

  // Aprovação com 3 fontes independentes válidas + saída canônica JCS
  const approved = evaluateTrustedTypesPromotion3Sources({
    appScope: "melodic-lab",
    staticScan: validStaticScan,
    e2ePlaywright: validE2e,
    cspReport7d: validCsp7d,
  });
  assert.equal(approved.decision.eligible_for_enforce, true);
  assert.deepEqual(approved.decision.sources_independent, [
    "static_scan",
    "e2e_playwright",
    "csp_report_7d",
  ]);
  assert.deepEqual(approved.decision.blocking_reasons, []);
  assert.equal(
    approved.decision.schema,
    `melodic-lab/${TRUSTED_TYPES_PROMOTION_DECISION_SCHEMA_SUFFIX}`,
  );
  assert.equal(
    approved.canonicalJson,
    '{"app_scope":"melodic-lab","blocking_reasons":[],"eligible_for_enforce":true,"schema":"melodic-lab/trusted-types-promotion-decision/v1","sources_independent":["static_scan","e2e_playwright","csp_report_7d"]}',
  );

  // Falha fechada: e2e_playwright ausente
  const missingE2e = evaluateTrustedTypesPromotion3Sources({
    appScope: "melodic-lab",
    staticScan: validStaticScan,
    e2ePlaywright: null,
    cspReport7d: validCsp7d,
  });
  assert.equal(missingE2e.decision.eligible_for_enforce, false);
  assert.ok(missingE2e.decision.blocking_reasons.includes("e2e_playwright:missing"));
  assert.deepEqual(missingE2e.decision.sources_independent, [
    "static_scan",
    "csp_report_7d",
  ]);

  // Falha fechada: hydration_violations > 0 ou importmap > 0
  const badHydration = evaluateTrustedTypesPromotion3Sources({
    appScope: "melodic-lab",
    staticScan: validStaticScan,
    e2ePlaywright: { ...validE2e, hydration_violations: 2, importmap_count: 1 },
    cspReport7d: validCsp7d,
  });
  assert.equal(badHydration.decision.eligible_for_enforce, false);
  assert.ok(badHydration.decision.blocking_reasons.includes("e2e_playwright:hydration_violations"));
  assert.ok(badHydration.decision.blocking_reasons.includes("e2e_playwright:importmap_present"));

  // Falha fechada: janela 7d incompleta
  const shortWindow = evaluateTrustedTypesPromotion3Sources({
    appScope: "melodic-lab",
    staticScan: validStaticScan,
    e2ePlaywright: validE2e,
    cspReport7d: { ...validCsp7d, window_days: 6, eligible_for_enforce: false },
  });
  assert.equal(shortWindow.decision.eligible_for_enforce, false);
  assert.ok(shortWindow.decision.blocking_reasons.includes("csp_report_7d:window_incomplete"));

  // Falha fechada: spoofing cross-app (preflight -> melodic-lab)
  const spoofedE2e = evaluateTrustedTypesPromotion3Sources({
    appScope: "melodic-lab",
    staticScan: validStaticScan,
    e2ePlaywright: {
      ...validE2e,
      app_scope: "preflight",
      schema: `preflight/${TRUSTED_TYPES_E2E_SCHEMA_SUFFIX}`,
    },
    cspReport7d: validCsp7d,
  });
  assert.equal(spoofedE2e.decision.eligible_for_enforce, false);
  assert.ok(spoofedE2e.decision.blocking_reasons.includes("e2e_playwright:invalid_evidence"));
});

test("extractCspViolations redacts Unicode Cf, dashes, fullwidth digits, and percent-encoded Cf in document_uri and script_sample", () => {
  // Contrato direto de normalizeForCspPiiScan
  assert.equal(
    normalizeForCspPiiScan("１２３\u200b.456%E2%80%8B.789\u201300\u00ad\u2060\ufeff"),
    "123.456.789-00",
  );
  assert.equal(
    normalizeForCspPiiScan("(11)\u00a098765\u20144321%C2%AD%E2%80%8C%E2%80%8D%E2%81%A0%EF%BB%BF"),
    "(11) 98765-4321",
  );

  // Casos de consumidor via extractCspViolations (CSP legado + Reporting API v1)
  const obfuscatedJwt =
    "eyJ\u200bhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIi\u200dOiIxMjM0NTY3ODkwIn0.SflKxw\ufeffRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c";

  const [vLiteralCf] = extractCspViolations({
    "csp-report": {
      "document-uri":
        "https://app.arkhe.local/perfil/123\u200b.456.789-00?token=abc#sec",
      "violated-directive": "require-trusted-types-for 'script'",
      "blocked-uri": "https://app.arkhe.local/doc/１２３.４５６.７８９\u201300",
      "source-file": "https://app.arkhe.local/src/123.456.789%E2%80%9300.js",
      "script-sample": `cpf="１２３\u200b.456\u00ad.789\u201400"; email="ana\u200b@corp\u2060.br"; jwt="${obfuscatedJwt}"`,
    },
  });

  assert.ok(vLiteralCf);
  assert.equal(
    vLiteralCf.documentUri,
    "https://app.arkhe.local/perfil/[REDACTED_CPF]",
  );
  assert.doesNotMatch(vLiteralCf.documentUri, /123|%E2%80%8B|456|789/i);
  assert.equal(
    vLiteralCf.blockedUri,
    "https://app.arkhe.local/doc/[REDACTED_CPF]",
  );
  assert.equal(
    vLiteralCf.sourceFile,
    "https://app.arkhe.local/src/[REDACTED_CPF].js",
  );
  assert.match(vLiteralCf.scriptSample, /\[REDACTED_CPF\]/);
  assert.match(vLiteralCf.scriptSample, /\[REDACTED_EMAIL\]/);
  assert.match(vLiteralCf.scriptSample, /\[REDACTED_JWT\]/);
  assert.doesNotMatch(vLiteralCf.scriptSample, /123|456|789|ana@corp|eyJ/);

  const [vPercentCf] = extractCspViolations([
    {
      type: "csp-violation",
      body: {
        documentURL:
          "https://app.arkhe.local/conta/123%E2%80%8B.456%E2%80%8C.789%C2%AD-00",
        effectiveDirective: "require-trusted-types-for",
        blockedURL:
          "https://app.arkhe.local/item/12%E2%81%A0.345%EF%BB%BF.678/0001%E2%80%8D-99",
        sample:
          'cnpj="１２.345\u200c.678/0001\u201399"; tel="(11)\u00a098765\u20134321"; auth="Bearer\u00a0secret_token_99"',
      },
    },
  ]);

  assert.ok(vPercentCf);
  assert.equal(
    vPercentCf.documentUri,
    "https://app.arkhe.local/conta/[REDACTED_CPF]",
  );
  assert.doesNotMatch(
    vPercentCf.documentUri,
    /123|%E2%80%8B|%E2%80%8C|%C2%AD|456|789/i,
  );
  assert.equal(
    vPercentCf.blockedUri,
    "https://app.arkhe.local/item/[REDACTED_CNPJ]",
  );
  assert.match(vPercentCf.scriptSample, /\[REDACTED_CNPJ\]/);
  assert.match(vPercentCf.scriptSample, /\[REDACTED_PHONE\]/);
  assert.match(vPercentCf.scriptSample, /Bearer \[REDACTED_TOKEN\]/);
  assert.doesNotMatch(
    vPercentCf.scriptSample,
    /345|678|98765|4321|secret_token_99/,
  );
});
