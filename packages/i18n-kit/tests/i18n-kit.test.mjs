import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import {
  extractVisibleTextAndAttrs,
  extractTranslatableTemplate,
  inspectHtmlLang,
  createLinguisticValidator,
  validateCatalogSchema,
  migrateCatalogsToV2,
  findUnmanagedStitchScreens,
  ingestStitchScreen,
  parseStaticTailwindConfig,
  runBuildOrCheck,
  loadCanonicalGlossary,
} from "../src/index.mjs";

const glossary = loadCanonicalGlossary();
const nlp = createLinguisticValidator(glossary);

test("AST extraction separates UI text from <code>, <pre>, and <svg> and preserves formatting", () => {
  const html = `<!DOCTYPE html>
<html lang="pt-BR" class="dark">
  <head>
    <title>Painel de Verificação</title>
    <style>.card { color: #0f0; }</style>
  </head>
  <body class="bg-slate-950 text-white">
    <h1 class="text-2xl font-bold">Resumo Executivo</h1>
    <input type="text" placeholder="Buscar registro..." aria-label="Campo de busca" />
    <code class="font-mono">cargo test --workspace --locked</code>
    <pre>const hash = blake3("Zero-Copy");</pre>
    <svg viewBox="0 0 24 24"><title>IconTitle</title><text>SVGLabel</text></svg>
  </body>
</html>
`;

  const visible = extractVisibleTextAndAttrs(html);
  assert.ok(visible.includes("Resumo Executivo"));
  assert.ok(visible.includes("Painel de Verificação"));
  assert.ok(visible.includes("Buscar registro..."));
  assert.ok(visible.includes("Campo de busca"));
  assert.ok(!visible.includes("cargo test"));
  assert.ok(!visible.includes("const hash"));
  assert.ok(!visible.includes("SVGLabel"));

  const bodyHtml = `<body class="bg-slate-950 text-white">
    <h1 class="text-2xl font-bold">Resumo Executivo</h1>
    <code class="font-mono">cargo test --workspace --locked</code>
  </body>`;
  const commonValueToKey = new Map();
  const messages = {};
  const keyMeta = {};
  const tpl = extractTranslatableTemplate(
    bodyHtml,
    "demo.screen",
    commonValueToKey,
    messages,
    keyMeta,
  );
  assert.match(tpl, /class="bg-slate-950 text-white"/);
  assert.match(tpl, /class="text-2xl font-bold"/);
  assert.match(tpl, /\{\{t "demo\.screen\.resumo_executivo"\}\}/);
  assert.equal(keyMeta["demo.screen.resumo_executivo"]?.kind ?? "ui", "ui");
  const codeKey = Object.keys(messages).find((k) => messages[k].includes("cargo test"));
  assert.ok(codeKey, "Expected code snippet key to be extracted with code metadata");
  assert.equal(keyMeta[codeKey]?.kind, "code");
  assert.equal(keyMeta[codeKey]?.sourceTag, "code");

  const langInfo = inspectHtmlLang(html);
  assert.equal(langInfo.hasHtmlTag, true);
  assert.equal(langInfo.lang, "pt-BR");
});

test("Catalog Schema v2.0.0 accepts valid v1 and v2 catalogs and rejects invalid keyMeta", () => {
  const validV2 = {
    schemaVersion: "2.0.0",
    locale: "pt-BR",
    domain: "test-domain",
    messages: {
      "test.title": "Painel de Auditoria",
      "test.cmd": "cargo build --release",
    },
    keyMeta: {
      "test.title": { kind: "ui", sourceTag: "title" },
      "test.cmd": { kind: "code", sourceTag: "code" },
    },
  };
  assert.deepEqual(validateCatalogSchema("test.pt-BR.json", validV2), []);

  const invalidV2 = {
    schemaVersion: "2.0.0",
    locale: "pt-BR",
    domain: "test-domain",
    messages: { "test.title": "Painel" },
    keyMeta: { "test.title": { kind: "invalid-kind" } },
  };
  const errs = validateCatalogSchema("invalid.pt-BR.json", invalidV2);
  assert.ok(errs.length > 0);
});

test("NLP validator blocks English UI, English page_title, pt-PT terms, and Zero-Copiar while allowing code keys and preservedTechnicalTerms", () => {
  const englishUi = nlp.validateText(
    "Hardware Attestation Dashboard",
    "ui.panel.title",
    { kind: "ui" },
  );
  assert.ok(englishUi.length > 0, "Expected English UI string to be flagged");

  const englishPageTitle = nlp.validateText(
    "Binary Verification Pipeline",
    "stitch_os.screen.page_title",
    { kind: "ui", isTitle: true },
  );
  assert.ok(englishPageTitle.length > 0, "Expected English page_title to be flagged");

  const ptPtDescarregar = nlp.validateText(
    "Descarregar Certificado PCR",
    "ui.btn.download",
    { kind: "ui" },
  );
  assert.ok(
    ptPtDescarregar.some((m) => m.toLowerCase().includes("descarregar")),
    "Expected pt-PT term 'Descarregar' to be flagged",
  );

  const ptPtSobGestao = nlp.validateText(
    "Valor Sob Gestão Total",
    "ui.metric.aum",
    { kind: "ui" },
  );
  assert.ok(
    ptPtSobGestao.some((m) => m.toLowerCase().includes("sob gestão")),
    "Expected pt-PT term 'Sob Gestão' to be flagged",
  );

  const literalZeroCopiar = nlp.validateText(
    "Semântica de empréstimo Zero-Copiar",
    "ui.feature.zc",
    { kind: "ui" },
  );
  assert.ok(
    literalZeroCopiar.some((m) => m.includes("Zero-Copiar")),
    "Expected forbidden literal 'Zero-Copiar' to be flagged",
  );

  const codeKey = nlp.validateText(
    "cargo test --workspace --all-targets",
    "ui.code.example",
    { kind: "code" },
  );
  assert.deepEqual(codeKey, [], "Expected code-typed key to pass NLP validation");

  const validPtBrWithTechTerms = nlp.validateText(
    "Verificação Zero-Copy com BLAKE3, Ed25519 e WebAssembly (wasm32-unknown-unknown) em modo Fail-Closed.",
    "ui.status.summary",
    { kind: "ui" },
  );
  assert.deepEqual(
    validPtBrWithTechTerms,
    [],
    `Expected valid pt-BR with preserved technical terms to pass, got: ${validPtBrWithTechTerms.join("; ")}`,
  );
});

test("migrateCatalogsToV2 upgrades v1 catalogs and classifies code vs ui keys via AST + CLI detection", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "arkhe-i18n-migrate-"));
  try {
    const catalogsDir = path.join(tmpDir, "i18n", "catalogs");
    const templatesDir = path.join(tmpDir, "i18n", "templates");
    fs.mkdirSync(catalogsDir, { recursive: true });
    fs.mkdirSync(templatesDir, { recursive: true });

    fs.writeFileSync(
      path.join(templatesDir, "sample.tpl.html"),
      '<body><h1>{{t "sample.heading"}}</h1><code>{{t "sample.ast_code"}}</code></body>\n',
      "utf8",
    );
    fs.writeFileSync(
      path.join(catalogsDir, "sample.pt-BR.json"),
      JSON.stringify(
        {
          schemaVersion: "1.0.0",
          locale: "pt-BR",
          domain: "sample",
          messages: {
            "sample.heading": "Painel de Controle",
            "sample.ast_code": "raw snippet inside code tag",
            "sample.cmd": "cargo test --workspace",
          },
        },
        null,
        2,
      ) + "\n",
      "utf8",
    );

    const summary = migrateCatalogsToV2(tmpDir, { write: true });
    assert.equal(summary.length, 1);
    assert.equal(summary[0].codeKeys, 2);
    assert.equal(summary[0].uiKeys, 1);

    const migrated = JSON.parse(
      fs.readFileSync(path.join(catalogsDir, "sample.pt-BR.json"), "utf8"),
    );
    assert.equal(migrated.schemaVersion, "2.0.0");
    assert.equal(migrated.keyMeta["sample.heading"]?.kind ?? "ui", "ui");
    assert.equal(migrated.keyMeta["sample.ast_code"].kind, "code");
    assert.equal(migrated.keyMeta["sample.ast_code"].sourceTag, "code");
    assert.equal(migrated.keyMeta["sample.cmd"].kind, "code");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("findUnmanagedStitchScreens and runBuildOrCheck fail with exact uncovered file path", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "arkhe-i18n-test-"));
  try {
    const stitchDir = path.join(tmpDir, "design", "stitch", "new_screen");
    fs.mkdirSync(stitchDir, { recursive: true });
    fs.writeFileSync(
      path.join(stitchDir, "code.html"),
      '<!DOCTYPE html><html lang="pt-BR"><head><title>Nova Tela</title></head><body><h1>Nova Tela</h1></body></html>\n',
      "utf8",
    );

    const manifest = {
      locale: "pt-BR",
      catalogs: [],
      targets: [],
      stitchDiscoveryDirs: ["design/stitch"],
    };

    const i18nDir = path.join(tmpDir, "i18n");
    fs.mkdirSync(path.join(i18nDir, "catalogs"), { recursive: true });
    fs.writeFileSync(
      path.join(i18nDir, "manifest.json"),
      JSON.stringify(manifest, null, 2) + "\n",
      "utf8",
    );

    const unmanaged = findUnmanagedStitchScreens(tmpDir, manifest);
    assert.deepEqual(unmanaged, ["design/stitch/new_screen/code.html"]);

    const res = runBuildOrCheck({ repoRoot: tmpDir, isCheck: true });
    assert.equal(res.ok, false);
    assert.ok(
      res.errors.some((e) => e.includes("design/stitch/new_screen/code.html")),
      `Expected exact uncovered path in errors, got: ${res.errors.join("; ")}`,
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("stitch-cockpit.pt-BR.json enforces ACAL epistemic clarity and pt-BR CONFIRMADO labels", () => {
  const CANONICAL_TAU_LABELS = new Set([
    "CONFIRMADO",
    "REPORTADO",
    "DERIVADO",
    "HIPÓTESE",
    "NÃO ENCONTRADO",
  ]);
  const INLINE_TAU_LABEL_RE =
    /τ\s*:\s*([A-ZÀ-Ý]{2,}[A-ZÀ-Ý0-9_-]*(?:\s+[A-ZÀ-Ý]{2,}[A-ZÀ-Ý0-9_-]*)*)/g;
  const catalogPath = path.resolve(
    import.meta.dirname,
    "..",
    "..",
    "..",
    "i18n",
    "catalogs",
    "stitch-cockpit.pt-BR.json",
  );
  const raw = fs.readFileSync(catalogPath, "utf8");
  const catalog = JSON.parse(raw);
  const messages = catalog.messages ?? {};
  const values = Object.values(messages).filter((v) => typeof v === "string");

  const nonCanonicalTau = [];
  for (const [key, value] of Object.entries(messages)) {
    if (typeof value !== "string") continue;
    for (const match of value.matchAll(INLINE_TAU_LABEL_RE)) {
      const candidate = match[1].trim();
      if (!CANONICAL_TAU_LABELS.has(candidate)) {
        nonCanonicalTau.push(`${key}: "${candidate}"`);
      }
    }
  }
  assert.deepEqual(
    nonCanonicalTau,
    [],
    `stitch-cockpit.pt-BR.json contém rótulos τ não canônicos (use apenas CONFIRMADO, REPORTADO, DERIVADO, HIPÓTESE, NÃO ENCONTRADO): ${nonCanonicalTau.join("; ")}`,
  );

  assert.equal(
    raw.includes("CONSCIÊNCIA:"),
    false,
    "stitch-cockpit.pt-BR.json não pode conter rótulos antropomórficos 'CONSCIÊNCIA:'",
  );
  assert.equal(
    values.filter((v) => v.includes("CONSCIÊNCIA:")).length,
    0,
    "stitch-cockpit.pt-BR.json não pode conter rótulos antropomórficos 'CONSCIÊNCIA:'",
  );
  assert.equal(
    values.filter((v) => v.includes("[CONFIRMED]") || v.includes("MMR CONFIRMED")).length,
    0,
    "stitch-cockpit.pt-BR.json não pode manter selos '[CONFIRMED]' ou 'MMR CONFIRMED' em inglês",
  );
  assert.equal(
    messages["stitch_cockpit.arkhe_cockpit_diverg_ncia_forense_de_build_l0_ni.awareness_strict_fail_closed"],
    "MODO DE MONITORAMENTO: Fail-Closed Estrito",
  );
  assert.equal(
    messages["stitch_cockpit.arkhe_cockpit_inspe_o_forense_tar_zst_internal_f.awareness_strict_fail_closed"],
    "MODO DE MONITORAMENTO: Fail-Closed Estrito",
  );
  assert.equal(
    messages["stitch_cockpit.arkhe_cockpit_observador_e_transpar_ncia_p_blica.3_491_820_confirmed"],
    "#3,491,820 [CONFIRMADO]",
  );
  assert.equal(
    messages["stitch_cockpit.arkhe_cockpit_vis_o_do_maintainer_1.mmr_confirmed"],
    "MMR CONFIRMADO",
  );
  assert.equal(
    messages["stitch_cockpit.arkhe_cockpit_vis_o_do_maintainer_2.mmr_confirmed"],
    "MMR CONFIRMADO",
  );
  assert.equal(
    messages["stitch_cockpit.arkhe_cockpit_l4_l7_protocol_strata_triad_triang.system_ready_stratum_pipeline_l4_l7"],
    "SISTEMA PRONTO: Pipeline de estratos L4–L7 resolvido com estado τ: CONFIRMADO. Nenhum gatilho de refutação detectado.",
  );
  assert.equal(
    messages["stitch_cockpit.arkhe_cockpit_alerta_fatal_fail_closed_split_vie.refuted"],
    "REFUTADO [τ: CONFIRMADO]",
  );
  assert.equal(
    messages["stitch_cockpit.arkhe_cockpit_l0_reproducibilidade_alcan_ada_bit.lema_verificado"],
    "τ: CONFIRMADO",
  );
  assert.equal(
    messages["stitch_cockpit.arkhe_cockpit_vis_o_do_maintainer_1.conjecture"],
    "τ: HIPÓTESE",
  );
  assert.equal(
    messages["stitch_cockpit.arkhe_cockpit_vis_o_do_maintainer_1.pendente"],
    "τ: HIPÓTESE",
  );
});

test("ingestStitchScreen rejects arbitrary JS execution in tailwind-config script", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "arkhe-i18n-tailwind-static-"));
  try {
    const sentinelPath = path.join(tmpDir, "pwned-side-effect.txt");
    const stitchDir = path.join(tmpDir, "design", "stitch", "safe_screen");
    fs.mkdirSync(stitchDir, { recursive: true });

    const makeHtml = (scriptBody) => `<!DOCTYPE html>
<html lang="pt-BR" class="dark">
<head>
  <meta charset="utf-8"/>
  <title>Painel Seguro</title>
  <script id="tailwind-config">
${scriptBody}
  </script>
</head>
<body class="bg-slate-950 text-white">
  <h1>Painel Seguro</h1>
</body>
</html>
`;

    // 1. Valid Stitch tailwind-config object literal succeeds and persists canonical theme JSON
    const validHtmlPath = path.join(stitchDir, "code.html");
    fs.writeFileSync(
      validHtmlPath,
      makeHtml(`
        // Configuração de tema gerada pelo Stitch
        tailwind.config = {
          darkMode: "class",
          theme: {
            extend: {
              colors: {
                primary: '#4edea3',
                50: "#fafafa",
                950: "#020617",
              },
              fontFamily: {
                display: ["Inter", "sans-serif"],
                mono: ['JetBrains Mono', 'monospace'],
              },
              zIndex: {
                under: -1,
                top: 50,
              },
              /* Opções booleanas e nulas permitidas */
              important: true,
              prefix: null,
            },
          },
        };
      `),
      "utf8",
    );

    const ingested = ingestStitchScreen({
      repoRoot: tmpDir,
      filePath: validHtmlPath,
      domain: "stitch-safe",
      screen: "safe-screen",
    });

    assert.equal(ingested.output, "design/stitch/safe_screen/code.html");
    assert.match(ingested.theme, /^stitch-safe-[0-9a-f]{8}$/);
    const themeJson = JSON.parse(
      fs.readFileSync(
        path.join(tmpDir, "i18n", "templates", "themes", `${ingested.theme}.json`),
        "utf8",
      ),
    );
    assert.deepEqual(themeJson, {
      darkMode: "class",
      theme: {
        extend: {
          colors: {
            50: "#fafafa",
            950: "#020617",
            primary: "#4edea3",
          },
          fontFamily: {
            display: ["Inter", "sans-serif"],
            mono: ["JetBrains Mono", "monospace"],
          },
          important: true,
          prefix: null,
          zIndex: {
            top: 50,
            under: -1,
          },
        },
      },
    });

    // 2. Malicious payloads must be rejected fail-closed with zero execution
    const maliciousPayloads = [
      // Trailing CallExpression attempting process.exit(1)
      `tailwind.config = { darkMode: "class" }; process.exit(1);`,
      // Leading side-effect payload attempting to write a sentinel file
      `globalThis.process.mainModule.require("node:fs").writeFileSync(${JSON.stringify(sentinelPath)}, "pwned"); tailwind.config = {};`,
      // CallExpression inside object value
      `tailwind.config = { theme: process.exit(1) };`,
      // NewExpression inside object value
      `tailwind.config = { theme: new Date() };`,
      // FunctionExpression inside object value
      `tailwind.config = { plugins: [function () { process.exit(1); }] };`,
      // Arrow function IIFE
      `tailwind.config = (() => { process.exit(1); return {}; })();`,
      // Direct process / globalThis identifier access
      `tailwind.config = { env: process };`,
      `tailwind.config = { root: globalThis };`,
      // Template literal interpolation
      `tailwind.config = { darkMode: \`\${process.exit(1)}\` };`,
      // Prototype pollution key
      `tailwind.config = { "__proto__": { polluted: true } };`,
    ];

    for (const [idx, payload] of maliciousPayloads.entries()) {
      const evilHtmlPath = path.join(stitchDir, `evil-${idx}.html`);
      fs.writeFileSync(evilHtmlPath, makeHtml(payload), "utf8");
      assert.throws(
        () =>
          ingestStitchScreen({
            repoRoot: tmpDir,
            filePath: evilHtmlPath,
            domain: "stitch-evil",
            screen: `evil-${idx}`,
          }),
        /Invalid tailwind-config script/,
        `Expected malicious payload #${idx} to be rejected fail-closed: ${payload}`,
      );
    }

    assert.equal(
      fs.existsSync(sentinelPath),
      false,
      "Malicious tailwind-config script must never execute side effects",
    );

    // Direct contract checks on parseStaticTailwindConfig
    assert.throws(() => parseStaticTailwindConfig("tailwind.config = [1, 2];"), /object literal/);
    assert.throws(() => parseStaticTailwindConfig("tailwind.config = { a: 1 } /* unclosed"), /unterminated block comment/);
    assert.throws(() => parseStaticTailwindConfig(null), /expected string input/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
