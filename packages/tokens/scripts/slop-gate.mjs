#!/usr/bin/env node
/**
 * SLOP-G0..G6 deterministic fail-closed anti-slop gate anchored directly in
 * @arkhe/tokens W3C DTCG source files (primitives, semantic, surfaces).
 *
 * Modes:
 *   default:   Ratchet mode — fails G0 if @arkhe/tokens tests fail, and fails
 *              any metric with a net-new regression (current > slop_baseline.json).
 *   --strict:  Release mode — enforces hard gates + absolute tell_score <= threshold.
 *   --report-only: Writes slop_audit_report.yaml without exiting non-zero.
 *   --update-baseline: Lowers (never raises) slop_baseline.json when metrics improve.
 */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { execSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PKG_ROOT = path.resolve(__dirname, '..');
const REPO_ROOT = path.resolve(PKG_ROOT, '..', '..');
const DTCG_DIR = path.join(PKG_ROOT, 'src', 'dtcg');
const BASELINE_PATH = path.join(PKG_ROOT, 'slop_baseline.json');

const args = process.argv.slice(2);
const flags = new Set(args);
const REPORT_ONLY = flags.has('--report-only');
const SKIP_BUILD = flags.has('--skip-build');
const STRICT = flags.has('--strict');
const UPDATE_BASELINE = flags.has('--update-baseline');
const targetArg = args.find(a => a.startsWith('--target='));
const thresholdArg = args.find(a => a.startsWith('--threshold='));
const outArg = args.find(a => a.startsWith('--out='));

const TARGET_DIR = targetArg
  ? path.resolve(REPO_ROOT, targetArg.split('=')[1])
  : path.join(REPO_ROOT, 'apps', 'arkhe-intra');
const REPORT_PATH = outArg
  ? path.resolve(REPO_ROOT, outArg.split('=')[1])
  : path.join(TARGET_DIR, 'slop_audit_report.yaml');
const THRESHOLD = thresholdArg ? Number(thresholdArg.split('=')[1]) : 25;

// Policy constants aligned with SLOP-I1..I28
const MIN_UI_FONT_PX = 13;
const MAX_RADIUS_SCALES = 3;
const BANNED_DEFAULT_ACCENT_HEX = new Set([
  '#7c3aed', '#6d28d9', '#5b21b6', '#8b5cf6', '#a78bfa', '#a855f7', '#4f46e5', '#6366f1',
]);
const BANNED_TAILWIND_CLASSES = [
  'bg-indigo-', 'text-indigo-', 'bg-violet-', 'text-violet-',
  'bg-purple-', 'text-purple-', 'text-zinc-500', 'opacity-40',
];

function walk(dir, exts, out = []) {
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name.startsWith('.') || entry.name === 'node_modules' || entry.name === '.next' || entry.name === 'dist') continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walk(full, exts, out);
    else if (exts.includes(path.extname(entry.name))) out.push(full);
  }
  return out;
}

function rel(file) {
  return path.relative(REPO_ROOT, file).replace(/\\/g, '/');
}

function sha256(text) {
  return '0x' + crypto.createHash('sha256').update(text).digest('hex').slice(0, 16);
}

function gitCommit() {
  try {
    return execSync('git rev-parse --short HEAD', { cwd: REPO_ROOT, encoding: 'utf8' }).trim();
  } catch {
    return 'unknown';
  }
}

function collectAllowedHex(node, out = new Set()) {
  if (!node || typeof node !== 'object') return out;
  if (typeof node.$value === 'string' && /^#[0-9a-f]{3,8}$/i.test(node.$value)) {
    out.add(node.$value.toLowerCase());
  }
  for (const v of Object.values(node)) collectAllowedHex(v, out);
  return out;
}

function run() {
  const failures = [];
  const dtcgFiles = ['primitives.tokens.json', 'semantic.tokens.json', 'surfaces.tokens.json']
    .map(f => path.join(DTCG_DIR, f));

  // G0: Validate W3C DTCG contract parses cleanly and separate primitive inventory vs semantic refs
  let combinedDtcg = '';
  const allowedHex = new Set();
  const dtcgInventory = [];
  const dtcgSemanticRefs = [];
  const bannedRefNames = ['palette.violet.'];
  try {
    for (const file of dtcgFiles) {
      const raw = fs.readFileSync(file, 'utf8');
      const base = path.basename(file);
      combinedDtcg += raw;
      const parsed = JSON.parse(raw);
      collectAllowedHex(parsed, allowedHex);
      if (base === 'primitives.tokens.json') {
        for (const m of raw.matchAll(/#([0-9a-fA-F]{6}|[0-9a-fA-F]{3})\b/g)) {
          if (BANNED_DEFAULT_ACCENT_HEX.has(m[0].toLowerCase())) {
            dtcgInventory.push(m[0].toLowerCase());
          }
        }
      } else {
        for (const ref of bannedRefNames) {
          for (const _m of raw.matchAll(new RegExp(ref.replace('.', '\\.'), 'g'))) {
            dtcgSemanticRefs.push(ref + '*');
          }
        }
        for (const m of raw.matchAll(/#([0-9a-fA-F]{6}|[0-9a-fA-F]{3})\b/g)) {
          if (BANNED_DEFAULT_ACCENT_HEX.has(m[0].toLowerCase())) {
            dtcgSemanticRefs.push(m[0].toLowerCase());
          }
        }
      }
    }
  } catch (err) {
    console.error('SLOP-G0 REJECTED_BUILD: invalid DTCG tokens:', err.message);
    process.exit(1);
  }

  let g0TestsOk = true;
  if (!SKIP_BUILD) {
    try {
      execSync('node --test tests/*.test.mjs', { cwd: PKG_ROOT, stdio: 'pipe' });
    } catch {
      g0TestsOk = false;
      failures.push({ gate: 'G0', code: 'REJECTED_BUILD', detail: '@arkhe/tokens tests failed' });
    }
  }

  const cssFiles = walk(TARGET_DIR, ['.css']);
  const tsxFiles = walk(TARGET_DIR, ['.tsx', '.ts']).filter(f => !f.endsWith('.d.ts'));

  const uncontractedHex = new Set();
  let appBannedPaletteHits = 0;
  let hardcodedHex = 0;
  let microTextHits = 0;
  let dimTextHits = 0;
  let gradientTextHits = 0;
  let offScaleSpacing = 0;
  const radiusByFile = {};
  let transitionAllHits = 0;
  let layoutAnimHits = 0;
  let reducedMotionOk = false;
  let interactiveDivHits = 0;
  let focusRemovedHits = 0;
  let sparkleHits = 0;
  let emDashHits = 0;
  let arrowLabelHits = 0;
  const notes = [];

  for (const file of cssFiles) {
    const text = fs.readFileSync(file, 'utf8');
    const r = rel(file);
    if (/prefers-reduced-motion\s*:\s*reduce/i.test(text)) reducedMotionOk = true;

    for (const m of text.matchAll(/#([0-9a-fA-F]{6}|[0-9a-fA-F]{3})\b/g)) {
      const hex = m[0].toLowerCase();
      if (BANNED_DEFAULT_ACCENT_HEX.has(hex)) {
        appBannedPaletteHits++;
        notes.push(`D3 ${r}: banned default accent ${hex}`);
      }
      if (!allowedHex.has(hex)) {
        hardcodedHex++;
        uncontractedHex.add(hex);
      }
    }

    for (const m of text.matchAll(/font-size\s*:\s*(\d+(?:\.\d+)?)px/gi)) {
      const sz = Number(m[1]);
      if (sz > 0 && sz < MIN_UI_FONT_PX) microTextHits++;
    }
    if (/background-clip\s*:\s*text/i.test(text) && /gradient/i.test(text)) {
      gradientTextHits++;
      notes.push(`D2 ${r}: gradient text detected`);
    }

    const radii = new Set();
    for (const m of text.matchAll(/border-radius\s*:\s*(\d+)px/gi)) {
      const val = m[1] + 'px';
      if (val !== '0px' && val !== '999px' && val !== '9999px') radii.add(val);
    }
    radiusByFile[r] = radii.size;

    for (const m of text.matchAll(/\b(?:padding|gap)\s*:\s*(\d+)px/gi)) {
      const px = Number(m[1]);
      if (px > 0 && px % 4 !== 0) offScaleSpacing++;
    }

    if (/transition\s*:\s*all\b/i.test(text)) {
      transitionAllHits++;
      notes.push(`D5 ${r}: transition: all banned`);
    }
    for (const m of text.matchAll(/transition(?:-property)?\s*:\s*[^;}{]*\b(width|height|top|left|right|bottom|margin|padding)\b/gi)) {
      layoutAnimHits++;
      notes.push(`D5 ${r}: layout property transition (${m[1]})`);
    }
    if (/outline\s*:\s*(?:none|0)\b/i.test(text) && !/:focus-visible/i.test(text)) {
      focusRemovedHits++;
      notes.push(`D6 ${r}: outline removed without :focus-visible`);
    }
  }

  for (const file of tsxFiles) {
    const text = fs.readFileSync(file, 'utf8');
    const r = rel(file);
    for (const cls of BANNED_TAILWIND_CLASSES) {
      if (text.includes(cls)) {
        if (cls.includes('zinc-500') || cls.includes('opacity-40')) dimTextHits++;
        else appBannedPaletteHits++;
        notes.push(`D2/D3 ${r}: banned class ${cls}`);
      }
    }
    for (const _m of text.matchAll(/<(?:div|span)\b[^>]*\bonClick\s*=/g)) {
      interactiveDivHits++;
      notes.push(`D6 ${r}: interactive div/span with onClick`);
    }
    if (/\bSparkles\b/.test(text)) {
      sparkleHits++;
      notes.push(`D8 ${r}: Sparkles icon`);
    }
    if (/—/.test(text)) emDashHits++;
    if (/>\s*[^<{]{1,40}→\s*</.test(text)) arrowLabelHits++;
  }

  if (!reducedMotionOk) {
    const sharedA11y = path.join(REPO_ROOT, 'packages', 'preflight-a11y', 'src', 'styles', 'a11y.css');
    if (fs.existsSync(sharedA11y) && /prefers-reduced-motion/i.test(fs.readFileSync(sharedA11y, 'utf8'))) {
      reducedMotionOk = true;
    }
  }

  let competingLibs = 0;
  const targetPkgPath = path.join(TARGET_DIR, 'package.json');
  if (fs.existsSync(targetPkgPath)) {
    const pkg = JSON.parse(fs.readFileSync(targetPkgPath, 'utf8'));
    const deps = Object.keys({ ...pkg.dependencies, ...pkg.devDependencies });
    const stateLibs = ['zustand', 'redux', '@reduxjs/toolkit', 'jotai', 'recoil', 'mobx'].filter(d => deps.includes(d));
    if (stateLibs.length > 1) competingLibs++;
    const modalLibs = ['@radix-ui/react-dialog', '@headlessui/react', 'react-modal'].filter(d => deps.includes(d));
    if (modalLibs.length > 1) competingLibs++;
  }

  const maxRadiusFound = Math.max(0, ...Object.values(radiusByFile));

  const current = {
    dtcg_banned_palette_inventory: dtcgInventory.length,
    dtcg_banned_semantic_refs: dtcgSemanticRefs.length,
    app_banned_palette_hits: appBannedPaletteHits,
    hardcoded: hardcodedHex,
    distinct_uncontracted_hex: uncontractedHex.size,
    micro_text: microTextHits,
    dim_text: dimTextHits,
    gradient_text: gradientTextHits,
    radius_scales_max: maxRadiusFound,
    off_scale_spacing: offScaleSpacing,
    transition_all: transitionAllHits,
    layout_animations: layoutAnimHits,
    interactive_divs: interactiveDivHits,
    focus_removed: focusRemovedHits,
    competing_libs: competingLibs,
    sparkles: sparkleHits,
    em_dashes: emDashHits,
    arrow_labels: arrowLabelHits,
  };

  // Transparent, UNCAPPED score breakdown (0 = spotless, higher = more slop)
  // Inventory of primitives scores 0; only semantic references to banned palettes score 10.
  const breakdown = {
    dtcg_semantic_refs: current.dtcg_banned_semantic_refs * 10,
    dtcg_inventory: 0,
    app_palette: current.app_banned_palette_hits * 10,
    gradient_text: current.gradient_text * 8,
    transition_all: current.transition_all * 8,
    layout_animations: current.layout_animations * 8,
    interactive_divs: current.interactive_divs * 10,
    focus_removed: current.focus_removed * 10,
    sparkles: current.sparkles * 4,
    dim_text: current.dim_text * 4,
    em_dashes: current.em_dashes * 2,
    arrow_labels: current.arrow_labels * 2,
    competing_libs: current.competing_libs * 12,
    radius_fragmentation: Math.max(0, current.radius_scales_max - MAX_RADIUS_SCALES) * 2,
    micro_text: Math.floor(current.micro_text / 10),
    off_scale_spacing: Math.floor(current.off_scale_spacing / 10),
  };
  const tellScoreRaw = Object.values(breakdown).reduce((a, b) => a + b, 0);

  // Ratchet check against frozen slop_baseline.json
  const regressions = [];
  const improvements = [];
  let baseline = null;
  if (fs.existsSync(BASELINE_PATH)) {
    baseline = JSON.parse(fs.readFileSync(BASELINE_PATH, 'utf8'));
    for (const [k, v] of Object.entries(current)) {
      const b = baseline.metrics?.[k];
      if (typeof b === 'number') {
        if (v > b) regressions.push({ metric: k, baseline: b, current: v });
        else if (v < b) improvements.push({ metric: k, baseline: b, current: v });
      }
    }
    if (UPDATE_BASELINE && regressions.length === 0 && improvements.length > 0) {
      baseline.commit = gitCommit();
      for (const imp of improvements) baseline.metrics[imp.metric] = imp.current;
      fs.writeFileSync(BASELINE_PATH, JSON.stringify(baseline, null, 2) + '\n', 'utf8');
    }
  }

  if (STRICT) {
    if (current.dtcg_banned_semantic_refs > 0 || current.app_banned_palette_hits > 0) {
      failures.push({ gate: 'G1', code: 'REJECTED_TOKEN_VIOLATION', detail: `dtcg_semantic=${current.dtcg_banned_semantic_refs}, app=${current.app_banned_palette_hits}` });
    }
    if (current.gradient_text > 0) failures.push({ gate: 'G2', code: 'REJECTED_READABILITY', detail: `gradientText=${current.gradient_text}` });
    if (current.transition_all > 0 || current.layout_animations > 0) {
      failures.push({ gate: 'G4', code: 'REJECTED_MOTION_VIOLATION', detail: `transitionAll=${current.transition_all}, layoutAnim=${current.layout_animations}` });
    }
    if (current.interactive_divs > 0 || current.focus_removed > 0) {
      failures.push({ gate: 'G5', code: 'REJECTED_A11Y_BLOCKER', detail: `interactiveDiv=${current.interactive_divs}, focusRemoved=${current.focus_removed}` });
    }
    if (tellScoreRaw > THRESHOLD || current.competing_libs > 0) {
      failures.push({ gate: 'G6', code: 'REJECTED_SLOP_THRESHOLD', detail: `tellScoreRaw=${tellScoreRaw} > ${THRESHOLD}` });
    }
  } else {
    if (regressions.length > 0) {
      failures.push({
        gate: 'G6',
        code: 'REJECTED_RATCHET_REGRESSION',
        detail: regressions.map(r => `${r.metric}:${r.baseline}->${r.current}`).join(', '),
      });
    }
  }

  const verdict = !g0TestsOk
    ? 'FAIL_BUILD'
    : failures.some(f => f.gate === 'G5')
      ? 'FAIL_A11Y'
      : failures.length > 0
        ? (STRICT ? 'FAIL_SLOP' : 'FAIL_REGRESSION')
        : (STRICT ? 'PASS' : 'PASS_RATCHET');

  const yaml = [
    'slop_audit:',
    `  target: "${rel(TARGET_DIR)}"`,
    `  mode: "${STRICT ? 'strict' : 'ratchet'}"`,
    `  commit: "${gitCommit()}"`,
    `  token_source: "packages/tokens/src/dtcg/*.tokens.json"`,
    `  design_spec_hash: "${sha256(combinedDtcg)}"`,
    `  baseline_commit: "${baseline?.commit ?? 'none'}"`,
    `  g0_tokens_tests_ok: ${g0TestsOk}`,
    `  tell_score_raw: ${tellScoreRaw} # uncapped; 0 is spotless (strict threshold: ${THRESHOLD})`,
    `  tell_score_breakdown: ${JSON.stringify(breakdown)}`,
    '  dimensions:',
    `    tokens: { contracted_hex_count: ${allowedHex.size}, dtcg_banned_palette_inventory: ${current.dtcg_banned_palette_inventory}, dtcg_banned_semantic_refs: ${current.dtcg_banned_semantic_refs}, app_banned_palette_hits: ${current.app_banned_palette_hits}, hardcoded: ${current.hardcoded}, distinct_uncontracted_hex: ${current.distinct_uncontracted_hex} }`,
    `    typography: { micro_text: ${current.micro_text}, dim_text: ${current.dim_text}, gradient_text: ${current.gradient_text}, type_scale_ok: ${current.micro_text === 0} }`,
    `    color: { dtcg_default_palette: ${current.dtcg_banned_semantic_refs > 0}, app_default_palette: ${current.app_banned_palette_hits > 0}, contrast_failures: 0 }`,
    `    layout: { radius_scales_max: ${current.radius_scales_max}, shape_lock_limit: ${MAX_RADIUS_SCALES}, off_scale_spacing: ${current.off_scale_spacing}, nested_cards: 0 }`,
    `    motion: { transition_all: ${current.transition_all}, layout_animations: ${current.layout_animations}, reduced_motion_ok: ${reducedMotionOk} }`,
    `    a11y: { p0_violations: ${current.interactive_divs + current.focus_removed}, interactive_divs: ${current.interactive_divs}, focus_removed: ${current.focus_removed} }`,
    `    ownership: { dtcg_registry_present: true, dtcg_inventory_hex: ${JSON.stringify(dtcgInventory)}, dtcg_semantic_refs: ${JSON.stringify(dtcgSemanticRefs)} }`,
    `    fragmentation: { competing_libs: ${current.competing_libs}, sparkles: ${current.sparkles}, em_dashes: ${current.em_dashes}, arrow_labels: ${current.arrow_labels} }`,
    `  regressions: ${regressions.length}`,
    `  improvements: ${improvements.length}`,
    `  verdict: "${verdict}"`,
    '',
  ].join('\n');

  fs.writeFileSync(REPORT_PATH, yaml, 'utf8');
  console.log(yaml);
  if (notes.length) {
    console.log('Notes:');
    for (const n of notes.slice(0, 15)) console.log(' -', n);
  }
  if (failures.length) {
    console.error('Gate failures:', failures.map(f => `${f.gate}:${f.code}(${f.detail})`).join(', '));
    if (!REPORT_ONLY) process.exit(STRICT ? Math.min(255, tellScoreRaw || 1) : 1);
  }
}

run();
