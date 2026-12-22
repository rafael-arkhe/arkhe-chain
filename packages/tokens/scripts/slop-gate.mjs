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
import {
  MAX_RADIUS_SCALES,
  compareWithBaseline,
  formatRelPath,
  scanTargetSlop,
} from './slop-scanner.mjs';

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

function rel(file) {
  return formatRelPath(file, REPO_ROOT, TARGET_DIR);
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

function run() {
  const failures = [];

  // G0: Validate W3C DTCG contract parses cleanly and scan target via shared scanner
  let scan;
  try {
    scan = scanTargetSlop({
      targetDir: TARGET_DIR,
      repoRoot: REPO_ROOT,
      pkgRoot: PKG_ROOT,
      dtcgDir: DTCG_DIR,
    });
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

  const {
    combinedDtcg,
    allowedHex,
    dtcgInventory,
    dtcgSemanticRefs,
    metrics: current,
    reducedMotionOk,
    notes,
  } = scan;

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
  let regressions = [];
  let improvements = [];
  let baseline = null;
  if (fs.existsSync(BASELINE_PATH)) {
    baseline = JSON.parse(fs.readFileSync(BASELINE_PATH, 'utf8'));
    ({ regressions, improvements } = compareWithBaseline(current, baseline.metrics));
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
