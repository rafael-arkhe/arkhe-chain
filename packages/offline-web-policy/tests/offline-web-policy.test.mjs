import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import {
  ARKHE_WORKER_TRUSTED_TYPES_POLICY_NAME,
  FONT_STACKS,
  OFFLINE_CSP,
  buildCspMetaTag,
  buildOfflineCsp,
  buildTrustedTypesReportOnlyCsp,
  buildVercelSecurityHeaders,
  createTrustedWorkerScriptUrl,
  parseCsp,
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
