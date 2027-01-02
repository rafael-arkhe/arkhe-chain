#!/usr/bin/env node
/**
 * SLOP-G0..G6 deterministic fail-closed anti-slop gate anchored directly in
 * @arkhe/tokens W3C DTCG source files (primitives, semantic, surfaces).
 *
 * Modes:
 *   default:   Ratchet mode — fails G0 if @arkhe/tokens tests fail, and fails
 *              any metric with a net-new regression (current > slop_baseline.json).
 *   --all-apps: Audits all 6 web apps + packages/preflight-a11y against their per-target baselines in slop_baseline.json.
 *   --strict:  Release mode — enforces hard gates + absolute tell_score <= threshold.
 *   --report-only: Prints/writes slop_audit_report.yaml without exiting non-zero.
 *   --update-baseline: Lowers (never raises) slop_baseline.json when metrics improve.
 *   --baseline=<path>: Custom baseline JSON file (defaults to packages/tokens/slop_baseline.json).
 *   --out=<path>: Write YAML report to a specific file path.
 *   --write-report: Write slop_audit_report.yaml inside the target directory (single-target mode).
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

const ALL_APP_TARGETS = [
  'apps/arkhe-intra',
  'apps/arkhe-enterprise',
  'apps/arkhe-govtech',
  'apps/preflight',
  'apps/melodic-lab',
  'apps/chladni-dashboard',
  'packages/preflight-a11y',
];

const args = process.argv.slice(2);
const flags = new Set(args);
const ALL_APPS = flags.has('--all-apps');
const REPORT_ONLY = flags.has('--report-only');
const SKIP_BUILD = flags.has('--skip-build') || process.env.SLOP_GATE_IN_G0 === '1';
const STRICT = flags.has('--strict');
const UPDATE_BASELINE = flags.has('--update-baseline');
const WRITE_REPORT = flags.has('--write-report');
const targetArg = args.find(a => a.startsWith('--target='));
const baselineArg = args.find(a => a.startsWith('--baseline='));
const thresholdArg = args.find(a => a.startsWith('--threshold='));
const outArg = args.find(a => a.startsWith('--out='));

const BASELINE_PATH = baselineArg
  ? path.resolve(REPO_ROOT, baselineArg.slice('--baseline='.length))
  : path.join(PKG_ROOT, 'slop_baseline.json');

const OUT_PATH = outArg
  ? path.resolve(REPO_ROOT, outArg.slice('--out='.length))
  : null;
const THRESHOLD = thresholdArg ? Number(thresholdArg.slice('--threshold='.length)) : 25;

// Policy constants aligned with SLOP-I1..I32
const MIN_UI_FONT_PX = 13;
const MAX_RADIUS_SCALES = 3;
const MAX_HERO_DECORATIVE_PARTICLES = 10;
const MAX_STATIC_MODEL_CATALOG_ENTRIES = 25;
const MACOS_TRAFFIC_LIGHT_GROUPS = [
  ['#ff5f56', '#ff5f57'],
  ['#ffbd2e', '#febc2e'],
  ['#27c93f', '#28c840'],
];
const EVIDENCE_REF_RE = /\b(?:evidence\/|artifacts\/|sha256|audit_report|repro(?:duz[ií]vel|ducible)?|manifest|doi\.org|arxiv\.org|benchmark\.json|bench-report)\b/i;
const FINANCIAL_BACKTEST_RE = /\b(?:backtest|apy|apr|roi|annualized\s+return|retorno\s+anualizado|trading\s+bot|crypto\s+trading|opera\s+cripto|lucro\s+garantido|guaranteed\s+return)\b/i;
const UNVERIFIED_SLOGAN_PATTERNS = [
  /\b(?:beats?\s+tailwind|better\s+than\s+tailwind|replaces?\s+tailwind|supera\s+o\s+tailwind|melhor\s+que\s+(?:o\s+)?tailwind|tailwind\s+killer)\b/gi,
  /\b(?:replaces?\s+(?:your\s+|the\s+)?(?:operating\s+system|os)|substitui\s+(?:o\s+|seu\s+)?sistema\s+operacional)\b/gi,
  /\b(?:10x|100x)\s+(?:faster|mais\s+r[aá]pido)\s+(?:than|que)\b/gi,
];
const ZERO_DEFAULT_RATCHET_METRICS = new Set([
  'backdrop_blur',
  'cosmetic_cosplay',
  'prose_exceeds_code',
  'facade_surfaces',
  'unverified_claims',
  'inline_style_layout_typo',
]);
const BANNED_DEFAULT_ACCENT_HEX = new Set([
  '#7c3aed', '#6d28d9', '#5b21b6', '#8b5cf6', '#a78bfa', '#a855f7', '#4f46e5', '#6366f1',
]);
const INLINE_STYLE_COLOR_PROPS = new Set([
  'color',
  'background',
  'backgroundColor',
  'border',
  'borderColor',
  'fill',
  'stroke',
]);
const INLINE_STYLE_SPACING_PROPS = new Set([
  'padding',
  'paddingTop',
  'paddingBottom',
  'paddingLeft',
  'paddingRight',
  'paddingBlock',
  'paddingInline',
  'margin',
  'marginTop',
  'marginBottom',
  'marginLeft',
  'marginRight',
  'marginBlock',
  'marginInline',
  'gap',
  'rowGap',
  'columnGap',
]);
const INLINE_STYLE_LAYOUT_TYPO_PROPS = new Set([
  'fontSize',
  ...INLINE_STYLE_SPACING_PROPS,
]);
const INLINE_STYLE_AUDITED_PROPS = new Set([
  ...INLINE_STYLE_COLOR_PROPS,
  ...INLINE_STYLE_LAYOUT_TYPO_PROPS,
]);
const BANNED_TAILWIND_CLASSES = [
  'bg-indigo-', 'text-indigo-', 'bg-violet-', 'text-violet-',
  'bg-purple-', 'text-purple-', 'text-zinc-500', 'opacity-40',
];
const AGI_CUSTOM_ELEMENT_SELECTORS = [
  'arkhe-agi-top-bar',
  'arkhe-agi-evidence-inspector',
  'arkhe-agi-fail-closed-modal',
];
const AGI_BANNED_HOST_ATTR_PATTERNS = [
  /\bbackdrop-blur-md\b/,
  /\btransition-all\b/,
  /\banimate-(?:pulse|bounce)\b/,
  /\b(?:bg|text)-(?:indigo|violet|purple)-/,
];

const IGNORED_DIRS = new Set([
  'node_modules',
  '.next',
  'dist',
  'e2e',
  'tests',
  '__tests__',
  'docs',
]);
const TEST_FILE_RE = /\.(?:spec|test)\.(?:tsx?|html)$/i;
const ANY_TEST_FILE_RE = /\.(?:spec|test)\.(?:[cm]?[jt]sx?|html|py|rs)$/i;
const TEST_DIR_SEGMENT_RE = /(?:^|\/)(?:tests|__tests__|e2e)\//i;
const EXEC_CODE_EXTS = new Set(['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.py', '.rs', '.go', '.sol', '.css', '.html']);
const WALK_ALL_IGNORED_DIRS = new Set(['node_modules', '.next', 'dist', '.angular', 'coverage']);

function walkAll(dir, out = []) {
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name.startsWith('.') || WALK_ALL_IGNORED_DIRS.has(entry.name)) continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walkAll(full, out);
    else out.push(full);
  }
  return out;
}

function countNonEmptyLines(text) {
  let count = 0;
  for (const line of text.split(/\r?\n/)) {
    if (line.trim().length > 0) count++;
  }
  return count;
}

function walk(dir, exts, out = []) {
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name.startsWith('.') || IGNORED_DIRS.has(entry.name)) continue;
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

function stripJsComments(text) {
  let out = '';
  let i = 0;
  let quote = null;
  while (i < text.length) {
    const ch = text[i];
    const next = text[i + 1];

    if (quote) {
      out += ch;
      if (ch === '\\' && i + 1 < text.length) {
        out += text[i + 1];
        i += 2;
        continue;
      }
      if (ch === quote || ((quote === "'" || quote === '"') && ch === '\n')) {
        quote = null;
      }
      i++;
      continue;
    }

    if (ch === '/' && next === '*') {
      i += 2;
      while (i < text.length && !(text[i] === '*' && text[i + 1] === '/')) {
        if (text[i] === '\n') out += '\n';
        i++;
      }
      if (i < text.length) i += 2;
      continue;
    }

    if (ch === '/' && next === '/' && text[i - 1] !== ':') {
      i += 2;
      while (i < text.length && text[i] !== '\n') i++;
      continue;
    }

    if (ch === "'" || ch === '"' || ch === '`') {
      quote = ch;
    }
    out += ch;
    i++;
  }
  return out;
}

function collectAllowedHex(node, out = new Set()) {
  if (!node || typeof node !== 'object') return out;
  if (typeof node.$value === 'string' && /^#[0-9a-f]{3,8}$/i.test(node.$value)) {
    out.add(node.$value.toLowerCase());
  }
  for (const v of Object.values(node)) collectAllowedHex(v, out);
  return out;
}

function extractInlineStyleEntries(text, allowedProps = INLINE_STYLE_COLOR_PROPS) {
  const entries = [];
  const styleRe = /\bstyle\s*=\s*\{\s*\{/g;
  let match;
  while ((match = styleRe.exec(text)) !== null) {
    let i = match.index + match[0].length;
    let depth = 1;
    let quote = null;
    let inLineComment = false;
    let inBlockComment = false;
    const start = i;

    while (i < text.length && depth > 0) {
      const ch = text[i];
      const next = text[i + 1];

      if (inLineComment) {
        if (ch === '\n') inLineComment = false;
        i++;
        continue;
      }
      if (inBlockComment) {
        if (ch === '*' && next === '/') {
          inBlockComment = false;
          i += 2;
          continue;
        }
        i++;
        continue;
      }
      if (quote) {
        if (ch === '\\') {
          i += 2;
          continue;
        }
        if (ch === quote) quote = null;
        i++;
        continue;
      }

      if (ch === '/' && next === '/') {
        inLineComment = true;
        i += 2;
        continue;
      }
      if (ch === '/' && next === '*') {
        inBlockComment = true;
        i += 2;
        continue;
      }
      if (ch === "'" || ch === '"' || ch === '`') {
        quote = ch;
        i++;
        continue;
      }
      if (ch === '{') depth++;
      else if (ch === '}') depth--;
      i++;
    }

    if (depth !== 0) continue;
    const body = text.slice(start, i - 1);
    styleRe.lastIndex = i;

    let segStart = 0;
    let braceD = 0;
    let parenD = 0;
    let bracketD = 0;
    quote = null;
    inLineComment = false;
    inBlockComment = false;

    const pushSegment = (endIdx) => {
      const seg = body
        .slice(segStart, endIdx)
        .replace(/^(?:\s|\/\/[^\n]*\n|\/\*[\s\S]*?\*\/)+/, '')
        .trim();
      if (!seg) return;
      const propMatch = /^(?:['"])?([A-Za-z][A-Za-z0-9]*)(?:['"])?\s*:\s*([\s\S]+)$/.exec(seg);
      if (propMatch && (!allowedProps || allowedProps.has(propMatch[1]))) {
        entries.push({ prop: propMatch[1], value: propMatch[2] });
      }
    };

    for (let j = 0; j < body.length; j++) {
      const ch = body[j];
      const next = body[j + 1];

      if (inLineComment) {
        if (ch === '\n') inLineComment = false;
        continue;
      }
      if (inBlockComment) {
        if (ch === '*' && next === '/') {
          inBlockComment = false;
          j++;
        }
        continue;
      }
      if (quote) {
        if (ch === '\\') {
          j++;
          continue;
        }
        if (ch === quote) quote = null;
        continue;
      }

      if (ch === '/' && next === '/') {
        inLineComment = true;
        j++;
        continue;
      }
      if (ch === '/' && next === '*') {
        inBlockComment = true;
        j++;
        continue;
      }
      if (ch === "'" || ch === '"' || ch === '`') {
        quote = ch;
        continue;
      }
      if (ch === '{') braceD++;
      else if (ch === '}') braceD = Math.max(0, braceD - 1);
      else if (ch === '(') parenD++;
      else if (ch === ')') parenD = Math.max(0, parenD - 1);
      else if (ch === '[') bracketD++;
      else if (ch === ']') bracketD = Math.max(0, bracketD - 1);
      else if (ch === ',' && braceD === 0 && parenD === 0 && bracketD === 0) {
        pushSegment(j);
        segStart = j + 1;
      }
    }
    pushSegment(body.length);
  }
  return entries;
}

function inspectInlineStyleLayoutTypoValue(prop, rawValue) {
  const cleaned = stripJsComments(rawValue).trim();
  if (!cleaned || cleaned.includes('${')) return null;

  if (prop === 'fontSize') {
    const numMatch = /^(\d+(?:\.\d+)?)$/.exec(cleaned);
    if (numMatch) {
      const px = Number(numMatch[1]);
      if (px > 0 && px < MIN_UI_FONT_PX - 1e-6) {
        return { kind: 'micro_text', detail: `${prop}: ${cleaned}` };
      }
      return null;
    }
    const strMatch = /^(['"`])\s*(\d+(?:\.\d+)?)\s*(px|rem)\s*\1$/i.exec(cleaned);
    if (strMatch) {
      const unit = strMatch[3].toLowerCase();
      const px = unit === 'rem' ? Number(strMatch[2]) * 16 : Number(strMatch[2]);
      if (px > 0 && px < MIN_UI_FONT_PX - 1e-6) {
        return { kind: 'micro_text', detail: `${prop}: ${cleaned}` };
      }
    }
    return null;
  }

  if (INLINE_STYLE_SPACING_PROPS.has(prop)) {
    const numMatch = /^[-+]?(\d+(?:\.\d+)?)$/.exec(cleaned);
    if (numMatch) {
      const px = Number(numMatch[1]);
      if (px > 0 && Math.round(px * 1000) % 4000 !== 0) {
        return { kind: 'off_scale_spacing', detail: `${prop}: ${cleaned}` };
      }
      return null;
    }
    const strMatch = /^(['"`])([\s\S]*)\1$/.exec(cleaned);
    if (strMatch) {
      const inner = strMatch[2]
        .replace(/\b(?:var|calc|clamp|min|max)\([^)]*\)/gi, ' ')
        .trim();
      for (const tok of inner.split(/\s+/).filter(Boolean)) {
        const remMatch = /^[-+]?(\d+(?:\.\d+)?)rem$/i.exec(tok);
        if (remMatch) {
          const px = Number(remMatch[1]) * 16;
          if (px > 0 && Math.round(px * 1000) % 4000 !== 0) {
            return { kind: 'off_scale_spacing', detail: `${prop}: ${cleaned}` };
          }
          continue;
        }
        const pxMatch = /^[-+]?(\d+(?:\.\d+)?)px$/i.exec(tok);
        if (pxMatch) {
          const px = Number(pxMatch[1]);
          if (px > 0 && Math.round(px * 1000) % 4000 !== 0) {
            return { kind: 'off_scale_spacing', detail: `${prop}: ${cleaned}` };
          }
        }
      }
    }
  }
  return null;
}

function unwrapInlineLiteral(rawValue) {
  const trimmed = rawValue.trim();
  const quoteMatch = /^(['"`])([\s\S]*)\1$/.exec(trimmed);
  return quoteMatch ? quoteMatch[2].trim() : trimmed;
}

function isInlineMicroFontSize(rawValue, minPx = MIN_UI_FONT_PX) {
  const val = unwrapInlineLiteral(rawValue);
  const numMatch = /^(\d+(?:\.\d+)?)$/.exec(val);
  if (numMatch) {
    const px = Number(numMatch[1]);
    return Number.isFinite(px) && px > 0 && px < minPx;
  }
  const pxMatch = /^(\d+(?:\.\d+)?)px$/i.exec(val);
  if (pxMatch) {
    const px = Number(pxMatch[1]);
    return Number.isFinite(px) && px > 0 && px < minPx;
  }
  const remMatch = /^(\d+(?:\.\d+)?)rem$/i.exec(val);
  if (remMatch) {
    const px = Number(remMatch[1]) * 16;
    return Number.isFinite(px) && px > 0 && px < minPx - 1e-6;
  }
  return false;
}

function countInlineOffScaleSpacingTokens(rawValue, gridPx = 4) {
  const val = unwrapInlineLiteral(rawValue);
  const numMatch = /^[-+]?(\d+(?:\.\d+)?)$/.exec(val);
  if (numMatch) {
    const px = Number(numMatch[1]);
    return Number.isFinite(px) && px > 0 && Math.round(px * 1000) % (gridPx * 1000) !== 0 ? 1 : 0;
  }
  const cleaned = val.replace(/\b(?:var|calc|clamp|min|max)\([^)]*\)/gi, ' ').trim();
  const tokens = cleaned.split(/\s+/).filter(Boolean);
  let hits = 0;
  for (const token of tokens) {
    const pxMatch = /^[-+]?(\d+(?:\.\d+)?)px$/i.exec(token);
    if (pxMatch) {
      const px = Number(pxMatch[1]);
      if (Number.isFinite(px) && px > 0 && Math.round(px * 1000) % (gridPx * 1000) !== 0) {
        hits++;
      }
      continue;
    }
    const remMatch = /^[-+]?(\d+(?:\.\d+)?)rem$/i.exec(token);
    if (remMatch) {
      const px = Number(remMatch[1]) * 16;
      if (Number.isFinite(px) && px > 0 && Math.round(px * 1000) % (gridPx * 1000) !== 0) {
        hits++;
      }
    }
  }
  return hits;
}

function resolveBaselineEntry(baseline, targetLabel, targetDir) {
  if (!baseline || typeof baseline !== 'object') return null;
  const relLabel = rel(targetDir);
  if (baseline.targets && typeof baseline.targets === 'object') {
    for (const candidate of [targetLabel, relLabel, targetDir]) {
      if (candidate && baseline.targets[candidate]?.metrics) {
        return {
          key: candidate,
          commit: baseline.targets[candidate].commit ?? baseline.commit ?? 'none',
          metrics: baseline.targets[candidate].metrics,
          isTargetMap: true,
        };
      }
    }
    return null;
  }
  if (baseline.metrics && (!baseline.target || baseline.target === targetLabel || baseline.target === relLabel || baseline.target === targetDir)) {
    return {
      key: baseline.target ?? relLabel,
      commit: baseline.commit ?? 'none',
      metrics: baseline.metrics,
      isTargetMap: false,
    };
  }
  return null;
}

function auditTarget(targetSpec, shared) {
  const {
    combinedDtcg,
    allowedHex,
    dtcgInventory,
    dtcgSemanticRefs,
    g0TestsOk,
    commitHash,
    baseline,
  } = shared;

  const targetDir = path.resolve(REPO_ROOT, targetSpec);
  const targetRel = fs.existsSync(targetDir) && !path.isAbsolute(targetSpec)
    ? targetSpec.replace(/\\/g, '/')
    : rel(targetDir);
  const failures = [];

  if (!g0TestsOk) {
    failures.push({ gate: 'G0', code: 'REJECTED_BUILD', detail: '@arkhe/tokens tests failed' });
  }
  if (!fs.existsSync(targetDir)) {
    failures.push({ gate: 'G0', code: 'REJECTED_MISSING_TARGET', detail: `target not found: ${targetSpec}` });
  }

  const cssFiles = walk(targetDir, ['.css']);
  const tsxFiles = walk(targetDir, ['.tsx', '.ts', '.html']).filter(
    f => !f.endsWith('.d.ts') && !TEST_FILE_RE.test(f),
  );

  const uncontractedHex = new Set();
  let appBannedPaletteHits = 0;
  let hardcodedHex = 0;
  let microTextHits = 0;
  let tailwindMicroTextHits = 0;
  let dimTextHits = 0;
  let gradientTextHits = 0;
  let offScaleSpacing = 0;
  let inlineStyleLayoutTypoHits = 0;
  const radiusByFile = {};
  let transitionAllHits = 0;
  let layoutAnimHits = 0;
  let bannedAnimationsHits = 0;
  let backdropBlurHits = 0;
  let backdropBlurMdHits = 0;
  let reducedMotionOk = false;
  let interactiveDivHits = 0;
  let focusRemovedHits = 0;
  let sparkleHits = 0;
  let emDashHits = 0;
  let arrowLabelHits = 0;
  let cosmeticCosplayHits = 0;
  let proseExceedsCodeHits = 0;
  let facadeSurfacesHits = 0;
  let unverifiedClaimsHits = 0;
  const agiElementsDetected = new Set();
  let agiElementViolations = 0;
  let readmeDocsLoc = 0;
  let executableCodeLoc = 0;
  let testCodeLoc = 0;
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
    for (const m of text.matchAll(/(?<![a-z0-9_-])font\s*:\s*(?:[a-z0-9-]+\s+)*(\d+(?:\.\d+)?)px\b/gi)) {
      const sz = Number(m[1]);
      if (sz > 0 && sz < MIN_UI_FONT_PX) {
        microTextHits++;
        notes.push(`D2 ${r}: shorthand font < ${MIN_UI_FONT_PX}px (${m[0].trim()})`);
      }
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
    for (const { prop, value } of extractInlineStyleEntries(text, INLINE_STYLE_AUDITED_PROPS)) {
      if (INLINE_STYLE_COLOR_PROPS.has(prop)) {
        for (const m of value.matchAll(/#([0-9a-fA-F]{6}|[0-9a-fA-F]{3})\b/g)) {
          const hex = m[0].toLowerCase();
          if (BANNED_DEFAULT_ACCENT_HEX.has(hex)) {
            appBannedPaletteHits++;
            notes.push(`D3 ${r}: banned default accent ${hex} in inline style (${prop})`);
          }
          if (!allowedHex.has(hex)) {
            hardcodedHex++;
            uncontractedHex.add(hex);
            notes.push(`D1 ${r}: uncontracted hex ${hex} in inline style (${prop})`);
          }
        }
      } else if (INLINE_STYLE_LAYOUT_TYPO_PROPS.has(prop)) {
        const issue = inspectInlineStyleLayoutTypoValue(prop, value);
        if (issue) {
          inlineStyleLayoutTypoHits++;
          notes.push(`D2/D4 ${r}: inline style ${issue.kind} (${issue.detail})`);
        }
        if (prop === 'fontSize') {
          if (isInlineMicroFontSize(value)) {
            microTextHits++;
            notes.push(`D2 ${r}: SLOP-I4 inline fontSize < ${MIN_UI_FONT_PX}px (${value.trim()})`);
          }
        } else {
          const offScaleHits = countInlineOffScaleSpacingTokens(value);
          if (offScaleHits > 0) {
            offScaleSpacing += offScaleHits;
            notes.push(`D4 ${r}: SLOP-I7/I13 off-scale inline ${prop} (${value.trim()})`);
          }
        }
      }
    }
    for (const cls of BANNED_TAILWIND_CLASSES) {
      if (text.includes(cls)) {
        if (cls.includes('zinc-500') || cls.includes('opacity-40')) dimTextHits++;
        else appBannedPaletteHits++;
        notes.push(`D2/D3 ${r}: banned class ${cls}`);
      }
    }
    for (const _m of text.matchAll(/\btransition-all\b/g)) {
      transitionAllHits++;
      notes.push(`D5 ${r}: Tailwind transition-all banned`);
    }
    for (const m of text.matchAll(/\btext-\[(\d+(?:\.\d+)?)px\]/g)) {
      const sz = Number(m[1]);
      if (sz > 0 && sz < MIN_UI_FONT_PX) {
        tailwindMicroTextHits++;
      }
    }
    for (const m of text.matchAll(/\banimate-(?:pulse|bounce)\b/g)) {
      layoutAnimHits++;
      bannedAnimationsHits++;
      notes.push(`D5 ${r}: SLOP-I17 ${m[0]} banned`);
    }
    for (const _m of text.matchAll(/\bbackdrop-blur-md\b/g)) {
      backdropBlurHits++;
      backdropBlurMdHits++;
      notes.push(`D3 ${r}: backdrop-blur-md glassmorphism banned`);
    }
    for (const _m of text.matchAll(/<(?:div|span)\b[^>]*\bonClick\s*=/g)) {
      interactiveDivHits++;
      notes.push(`D6 ${r}: interactive div/span with onClick`);
    }
    if (/\bSparkles\b/.test(text)) {
      sparkleHits++;
      notes.push(`D8 ${r}: Sparkles icon`);
    }
    if (!file.endsWith('.html') && /—/.test(stripJsComments(text))) emDashHits++;
    if (/>\s*[^<{]{1,40}→\s*</.test(text)) arrowLabelHits++;

    for (const selector of AGI_CUSTOM_ELEMENT_SELECTORS) {
      const tagRe = new RegExp(`<${selector}\\b([^>]*)>`, 'gi');
      for (const m of text.matchAll(tagRe)) {
        agiElementsDetected.add(selector);
        const attrText = m[1] ?? '';
        for (const bannedRe of AGI_BANNED_HOST_ATTR_PATTERNS) {
          if (bannedRe.test(attrText)) {
            agiElementViolations++;
            notes.push(`D3/D5 ${r}: banned style/class on <${selector}> (${bannedRe.source})`);
          }
        }
      }
    }
  }

  if (!reducedMotionOk) {
    const sharedA11y = path.join(REPO_ROOT, 'packages', 'preflight-a11y', 'src', 'styles', 'a11y.css');
    if (fs.existsSync(sharedA11y) && /prefers-reduced-motion/i.test(fs.readFileSync(sharedA11y, 'utf8'))) {
      reducedMotionOk = true;
    }
  }

  // SLOP-I29..I32: 2026 AI Slop Anti-Patterns
  const allTargetFiles = walkAll(targetDir);
  const targetTestFiles = [];
  const targetExecCodeFiles = [];
  const targetReadmeDocFiles = [];
  const fileTextCache = new Map();
  const readCached = (file) => {
    if (!fileTextCache.has(file)) {
      fileTextCache.set(file, fs.readFileSync(file, 'utf8'));
    }
    return fileTextCache.get(file);
  };

  for (const file of allTargetFiles) {
    const relFromTarget = path.relative(targetDir, file).replace(/\\/g, '/');
    const baseLower = path.basename(file).toLowerCase();
    const extLower = path.extname(file).toLowerCase();

    if (/^readme(?:\.[^.]+)?\.md$/i.test(baseLower) || (extLower === '.md' && /(?:^|\/)docs\//i.test(relFromTarget))) {
      targetReadmeDocFiles.push(file);
      readmeDocsLoc += countNonEmptyLines(readCached(file));
      continue;
    }

    if (file.endsWith('.d.ts')) continue;
    const isTestFile = ANY_TEST_FILE_RE.test(baseLower) || TEST_DIR_SEGMENT_RE.test(relFromTarget);
    if (isTestFile && EXEC_CODE_EXTS.has(extLower)) {
      targetTestFiles.push(file);
      testCodeLoc += countNonEmptyLines(readCached(file));
      continue;
    }
    if (EXEC_CODE_EXTS.has(extLower)) {
      targetExecCodeFiles.push(file);
      executableCodeLoc += countNonEmptyLines(readCached(file));
    }
  }

  // SLOP-I30: README/docs LOC > executable code LOC without matching test coverage
  if (
    readmeDocsLoc > 0 &&
    readmeDocsLoc > executableCodeLoc &&
    (testCodeLoc === 0 || readmeDocsLoc > executableCodeLoc + testCodeLoc)
  ) {
    proseExceedsCodeHits = 1;
    notes.push(
      `D7 ${targetRel}: SLOP-I30 README/docs LOC (${readmeDocsLoc}) > executable code LOC (${executableCodeLoc}) without matching tests (testLOC=${testCodeLoc})`,
    );
  }

  const hasExecutableTests = targetTestFiles.length > 0;
  const uiAndScriptFiles = targetExecCodeFiles.filter((f) => /\.(?:tsx?|jsx?|mjs|html|css)$/i.test(f));

  // SLOP-I29: Cosmetic excess (decorative hero particles/glow) & macOS/desktop cosplay
  for (const file of uiAndScriptFiles) {
    const text = readCached(file);
    const lower = text.toLowerCase();
    const r = rel(file);

    let trafficGroupMatches = 0;
    for (const group of MACOS_TRAFFIC_LIGHT_GROUPS) {
      if (group.some((hex) => lower.includes(hex))) trafficGroupMatches++;
    }
    const hasDesktopCosplayMarker = /\b(?:macos-window|macos-desktop|mac-window-chrome|pseudo-os|web-os-desktop|desktop-cosplay|traffic-lights)\b/i.test(text);
    const hasTailwindTrafficDots = /\bbg-red-500\b/.test(text) && /\bbg-yellow-500\b/.test(text) && /\bbg-green-500\b/.test(text);
    if (trafficGroupMatches === 3 || (hasDesktopCosplayMarker && (trafficGroupMatches >= 2 || hasTailwindTrafficDots))) {
      cosmeticCosplayHits++;
      notes.push(`D4 ${r}: SLOP-I29 macOS/desktop window-chrome cosplay detected`);
    }

    const hasAccessibleCanvas =
      /<canvas\b[^>]*\brole=["']img["'][^>]*\baria-label=/i.test(text) ||
      /<canvas\b[^>]*\baria-label=[^>]*\brole=["']img["']/i.test(text);

    if (/\b(?:@?tsparticles|particles\.js|react-tsparticles|ParticleBackground|GlowingParticles|FloatingParticles|HeroParticles)\b/i.test(text)) {
      cosmeticCosplayHits++;
      notes.push(`D4 ${r}: SLOP-I29 decorative particle library/component banned`);
    }

    if (!hasAccessibleCanvas) {
      const hasDecorativeParticleSignal =
        /\b(?:glow-?particle|glowingParticles|floatingParticles|heroParticles|particle-?orb|starfield)\b/i.test(text) ||
        (/\bparticle/i.test(text) && /\bglow\b/i.test(text));
      if (hasDecorativeParticleSignal) {
        for (const m of text.matchAll(/(?:Array\.from\(\s*\{\s*length\s*:\s*(\d+)\s*\}|new\s+Array\(\s*(\d+)\s*\))/g)) {
          const count = Number(m[1] ?? m[2]);
          if (count > MAX_HERO_DECORATIVE_PARTICLES) {
            cosmeticCosplayHits++;
            notes.push(`D4 ${r}: SLOP-I29 excessive decorative hero particles (${count} > ${MAX_HERO_DECORATIVE_PARTICLES})`);
          }
        }
      }
      if (/<canvas\b[^>]*\baria-hidden=["']true["']/i.test(text) && /\b(?:particle|starfield|glow)\b/i.test(text)) {
        cosmeticCosplayHits++;
        notes.push(`D4 ${r}: SLOP-I29 decorative aria-hidden particle canvas`);
      }
    }
  }

  // SLOP-I31: Facade surfaces, static inflated model catalogs, decorative scaffolds & unconsumed wrappers
  const nonCssCodeFiles = targetExecCodeFiles.filter((f) => /\.(?:tsx?|jsx?|mjs|cjs|html)$/i.test(f));
  for (const file of nonCssCodeFiles) {
    const text = readCached(file);
    const r = rel(file);
    const hasBackendCall = /\bfetch\s*\(|\baxios\.|\btrpc\.|\buseQuery\b|\bHttpClient\b/i.test(text);

    // 1. Inflated static model/provider list without backend
    for (const m of text.matchAll(/\b(?:models|providers|llmModels|aiModels|chatModels)\s*(?::[^=]+)?=\s*\[([\s\S]{0,6000}?)\]/gi)) {
      const entries = m[1].match(/(['"])[^'"]+\1/g) ?? [];
      if (entries.length >= MAX_STATIC_MODEL_CATALOG_ENTRIES && !hasBackendCall) {
        facadeSurfacesHits++;
        notes.push(`D8 ${r}: SLOP-I31 inflated static model/provider catalog (${entries.length} entries) without backend`);
      }
    }
    const optionCount = (text.match(/<option\b/gi) ?? []).length;
    if (optionCount >= MAX_STATIC_MODEL_CATALOG_ENTRIES && /\b(?:model|provider|llm)\b/i.test(text) && !hasBackendCall) {
      facadeSurfacesHits++;
      notes.push(`D8 ${r}: SLOP-I31 inflated static model <select> (${optionCount} options) without backend`);
    }
    if (/\b(?:300\+?\s*models|suporta\s+300\s+modelos)\b/i.test(text) && !hasBackendCall && !hasExecutableTests) {
      facadeSurfacesHits++;
      notes.push(`D8 ${r}: SLOP-I31 static 300-model facade claim without backend/tests`);
    }

    // 2. Single-level Three.js game scaffold without progression or tests
    if (
      /\bfrom\s+['"]three['"]|\bTHREE\.Scene\b|@react-three/i.test(text) &&
      /\b(?:startGame|gameLoop|level1|phase1|playerScore)\b/i.test(text) &&
      !/\b(?:level2|levels\s*[:=\[]|nextLevel|stageIndex|stages\.length)\b/i.test(text) &&
      !hasExecutableTests
    ) {
      facadeSurfacesHits++;
      notes.push(`D8 ${r}: SLOP-I31 single-level Three.js game scaffold without progression or tests`);
    }

    // 3. Decorative multi-agent todo/task-list scaffold without tests
    if (/\b(?:todoList|todo_list|taskList|lista\s+de\s+tarefas|runTodoAgents)\b/i.test(text) && !hasExecutableTests) {
      const agentsMatch = text.match(/\b(?:agents|AGENT_LIST)\s*(?::[^=]+)?=\s*\[([\s\S]{0,2000}?)\]/i);
      const agentEntries = agentsMatch ? (agentsMatch[1].match(/(['"])[^'"]+\1/g) ?? []) : [];
      if (agentEntries.length >= 6) {
        facadeSurfacesHits++;
        notes.push(`D8 ${r}: SLOP-I31 decorative multi-agent todo scaffold (${agentEntries.length} agents) without tests`);
      }
    }

    // 4. PDF-only AI paper reader wrapper without parsing/citation pipeline or tests
    if (
      /accept=["'][^"']*\.pdf["']|\buploadPdf\b/i.test(text) &&
      /\b(?:PdfPaperReader|paperReader|chatWithPdf|askPdf|summarizePdf|uploadPdf)\b/i.test(text) &&
      !/\b(?:pdfjs|pdf-parse|extractCitations|citationIndex|verifyClaim)\b/i.test(text) &&
      !hasExecutableTests
    ) {
      facadeSurfacesHits++;
      notes.push(`D8 ${r}: SLOP-I31 PDF-only upload wrapper without parsing/citation pipeline or tests`);
    }
  }

  // 5. Unconsumed exported module/component/wrapper without consumer or tests
  const searchableTargetFiles = allTargetFiles.filter((f) => /\.(?:tsx?|jsx?|mjs|cjs|json|html)$/i.test(f));
  for (const file of nonCssCodeFiles) {
    const relFromTarget = path.relative(targetDir, file).replace(/\\/g, '/');
    const isWrapperDir = /(?:^|\/)(?:wrappers|facades)\//i.test(relFromTarget);
    const isCandidateDir = isWrapperDir || /(?:^|\/)(?:components|modules|routes)\//i.test(relFromTarget);
    if (!isCandidateDir) continue;
    if (hasExecutableTests && !isWrapperDir) continue;

    const stem = path.basename(file).replace(/\.(?:tsx?|jsx?|mjs|cjs|html)$/i, '');
    if (/^(?:index|main|app|page|layout|route|loading|error|not-found|types|constants|styles)$/i.test(stem)) continue;
    const text = readCached(file);
    if (!/\bexport\b/.test(text)) continue;

    const exportedNames = [...text.matchAll(/\bexport\s+(?:default\s+)?(?:async\s+)?(?:function|class|const|let|var)\s+([A-Za-z_][A-Za-z0-9_]*)/g)]
      .map((m) => m[1]);
    const isReferenced = searchableTargetFiles.some((other) => {
      if (other === file) return false;
      const otherText = readCached(other);
      if (otherText.includes(stem)) return true;
      return exportedNames.some((name) => otherText.includes(name));
    });
    if (!isReferenced) {
      facadeSurfacesHits++;
      notes.push(`D8 ${rel(file)}: SLOP-I31 unconsumed exported module/wrapper without consumer or tests`);
    }
  }

  // SLOP-I32: Unverified epistemic claims & metrics without reproducible evidence artifact
  const claimScanFiles = [...nonCssCodeFiles, ...targetReadmeDocFiles];
  for (const file of claimScanFiles) {
    const text = readCached(file);
    const r = rel(file);
    const lines = text.split(/\r?\n/);

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const windowText = [lines[i - 1] ?? '', line, lines[i + 1] ?? ''].join(' ');
      if (EVIDENCE_REF_RE.test(windowText)) continue;

      if (FINANCIAL_BACKTEST_RE.test(windowText)) {
        for (const m of line.matchAll(/\b([1-9]\d{2,}(?:[.,]\d+)?)\s*%/g)) {
          unverifiedClaimsHits++;
          notes.push(`D7 ${r}:${i + 1}: SLOP-I32 unverified return/backtest claim (${m[0]}) without reproducible evidence`);
        }
      }

      for (const sloganRe of UNVERIFIED_SLOGAN_PATTERNS) {
        sloganRe.lastIndex = 0;
        for (const m of line.matchAll(sloganRe)) {
          unverifiedClaimsHits++;
          notes.push(`D7 ${r}:${i + 1}: SLOP-I32 unverified superiority claim ("${m[0]}") without reproducible evidence`);
        }
      }
    }
  }

  let competingLibs = 0;
  const targetPkgPath = path.join(targetDir, 'package.json');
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
    tailwind_micro_text: tailwindMicroTextHits,
    dim_text: dimTextHits,
    gradient_text: gradientTextHits,
    radius_scales_max: maxRadiusFound,
    off_scale_spacing: offScaleSpacing,
    inline_style_layout_typo: inlineStyleLayoutTypoHits,
    transition_all: transitionAllHits,
    layout_animations: layoutAnimHits,
    banned_animations: bannedAnimationsHits,
    backdrop_blur: backdropBlurHits,
    backdrop_blur_md: backdropBlurMdHits,
    interactive_divs: interactiveDivHits,
    focus_removed: focusRemovedHits,
    competing_libs: competingLibs,
    sparkles: sparkleHits,
    em_dashes: emDashHits,
    arrow_labels: arrowLabelHits,
    cosmetic_cosplay: cosmeticCosplayHits,
    prose_exceeds_code: proseExceedsCodeHits,
    facade_surfaces: facadeSurfacesHits,
    unverified_claims: unverifiedClaimsHits,
    agi_element_violations: agiElementViolations,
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
    backdrop_blur: current.backdrop_blur * 6,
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
    cosmetic_cosplay: current.cosmetic_cosplay * 10,
    prose_exceeds_code: current.prose_exceeds_code * 10,
    facade_surfaces: current.facade_surfaces * 10,
    unverified_claims: current.unverified_claims * 12,
    agi_element_violations: current.agi_element_violations * 10,
  };
  const tellScoreRaw = Object.values(breakdown).reduce((a, b) => a + b, 0);

  // Ratchet check against frozen slop_baseline.json (fail-closed when baseline entry is missing)
  const regressions = [];
  const improvements = [];
  let baselineUpdated = false;
  const baselineEntry = resolveBaselineEntry(baseline, targetSpec, targetDir);

  if (baselineEntry) {
    for (const [k, v] of Object.entries(current)) {
      const rawBaseline = baselineEntry.metrics?.[k];
      const b = typeof rawBaseline === 'number'
        ? rawBaseline
        : (ZERO_DEFAULT_RATCHET_METRICS.has(k) ? 0 : undefined);
      if (typeof b === 'number') {
        if (v > b) regressions.push({ metric: k, baseline: b, current: v });
        else if (v < b) improvements.push({ metric: k, baseline: b, current: v });
      }
    }
    if (UPDATE_BASELINE && regressions.length === 0 && improvements.length > 0) {
      if (baselineEntry.isTargetMap) {
        baseline.targets[baselineEntry.key].commit = commitHash;
        for (const imp of improvements) {
          baseline.targets[baselineEntry.key].metrics[imp.metric] = imp.current;
        }
        if (baseline.target === baselineEntry.key && baseline.metrics) {
          baseline.commit = commitHash;
          for (const imp of improvements) baseline.metrics[imp.metric] = imp.current;
        }
      } else {
        baseline.commit = commitHash;
        for (const imp of improvements) baseline.metrics[imp.metric] = imp.current;
      }
      baselineUpdated = true;
    }
  } else if (!STRICT) {
    failures.push({
      gate: 'G6',
      code: 'REJECTED_MISSING_BASELINE',
      detail: `no baseline entry for ${targetRel} in ${rel(BASELINE_PATH)}`,
    });
  }

  if (STRICT) {
    if (
      current.dtcg_banned_semantic_refs > 0 ||
      current.app_banned_palette_hits > 0 ||
      current.hardcoded > 0 ||
      current.distinct_uncontracted_hex > 0
    ) {
      failures.push({
        gate: 'G1',
        code: 'REJECTED_TOKEN_VIOLATION',
        detail: `dtcg_semantic=${current.dtcg_banned_semantic_refs}, app=${current.app_banned_palette_hits}, hardcoded=${current.hardcoded}, distinct_uncontracted_hex=${current.distinct_uncontracted_hex}`,
      });
    }
    if (current.gradient_text > 0 || current.micro_text > 0) {
      failures.push({ gate: 'G2', code: 'REJECTED_READABILITY', detail: `gradientText=${current.gradient_text}, microText=${current.micro_text}` });
    }
    if (current.backdrop_blur > 0 || current.backdrop_blur_md > 0 || current.off_scale_spacing > 0) {
      failures.push({ gate: 'G3', code: 'REJECTED_STRUCTURE_SLOP', detail: `backdropBlur=${current.backdrop_blur}, offScaleSpacing=${current.off_scale_spacing}` });
    }
    if (current.cosmetic_cosplay > 0) {
      failures.push({ gate: 'G3', code: 'REJECTED_COSMETIC_COSPLAY', detail: `cosmeticCosplay=${current.cosmetic_cosplay}` });
    }
    if (current.transition_all > 0 || current.layout_animations > 0 || current.banned_animations > 0) {
      failures.push({ gate: 'G4', code: 'REJECTED_MOTION_VIOLATION', detail: `transitionAll=${current.transition_all}, layoutAnim=${current.layout_animations}, bannedAnim=${current.banned_animations}` });
    }
    if (current.interactive_divs > 0 || current.focus_removed > 0) {
      failures.push({ gate: 'G5', code: 'REJECTED_A11Y_BLOCKER', detail: `interactiveDiv=${current.interactive_divs}, focusRemoved=${current.focus_removed}` });
    }
    if (current.prose_exceeds_code > 0) {
      failures.push({ gate: 'G6', code: 'REJECTED_PROSE_EXCEEDS_CODE', detail: `readmeLoc=${readmeDocsLoc}, codeLoc=${executableCodeLoc}, testLoc=${testCodeLoc}` });
    }
    if (current.facade_surfaces > 0) {
      failures.push({ gate: 'G6', code: 'REJECTED_FACADE_SURFACE', detail: `facadeSurfaces=${current.facade_surfaces}` });
    }
    if (current.unverified_claims > 0) {
      failures.push({ gate: 'G6', code: 'REJECTED_UNVERIFIED_CLAIM', detail: `unverifiedClaims=${current.unverified_claims}` });
    }
    if (current.agi_element_violations > 0) {
      failures.push({ gate: 'G3', code: 'REJECTED_AGI_ELEMENT_VIOLATION', detail: `agiElementViolations=${current.agi_element_violations}` });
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
    `  target: "${targetRel}"`,
    `  mode: "${STRICT ? 'strict' : 'ratchet'}"`,
    `  commit: "${commitHash}"`,
    `  token_source: "packages/tokens/src/dtcg/*.tokens.json"`,
    `  design_spec_hash: "${sha256(combinedDtcg)}"`,
    `  baseline_commit: "${baselineEntry?.commit ?? 'none'}"`,
    `  g0_tokens_tests_ok: ${g0TestsOk}`,
    `  tell_score_raw: ${tellScoreRaw} # uncapped; 0 is spotless (strict threshold: ${THRESHOLD})`,
    `  tell_score_breakdown: ${JSON.stringify(breakdown)}`,
    '  dimensions:',
    `    tokens: { contracted_hex_count: ${allowedHex.size}, dtcg_banned_palette_inventory: ${current.dtcg_banned_palette_inventory}, dtcg_banned_semantic_refs: ${current.dtcg_banned_semantic_refs}, app_banned_palette_hits: ${current.app_banned_palette_hits}, hardcoded: ${current.hardcoded}, distinct_uncontracted_hex: ${current.distinct_uncontracted_hex} }`,
    `    typography: { micro_text: ${current.micro_text}, tailwind_micro_text: ${current.tailwind_micro_text}, dim_text: ${current.dim_text}, gradient_text: ${current.gradient_text}, type_scale_ok: ${current.micro_text === 0} }`,
    `    color: { dtcg_default_palette: ${current.dtcg_banned_semantic_refs > 0}, app_default_palette: ${current.app_banned_palette_hits > 0}, contrast_failures: 0 }`,
    `    layout: { radius_scales_max: ${current.radius_scales_max}, shape_lock_limit: ${MAX_RADIUS_SCALES}, off_scale_spacing: ${current.off_scale_spacing}, inline_style_layout_typo: ${current.inline_style_layout_typo}, nested_cards: 0, backdrop_blur: ${current.backdrop_blur}, backdrop_blur_md: ${current.backdrop_blur_md}, cosmetic_cosplay: ${current.cosmetic_cosplay} }`,
    `    motion: { transition_all: ${current.transition_all}, layout_animations: ${current.layout_animations}, reduced_motion_ok: ${reducedMotionOk}, banned_animations: ${current.banned_animations} }`,
    `    a11y: { p0_violations: ${current.interactive_divs + current.focus_removed}, interactive_divs: ${current.interactive_divs}, focus_removed: ${current.focus_removed} }`,
    `    ownership: { dtcg_registry_present: true, dtcg_inventory_hex: ${JSON.stringify(dtcgInventory)}, dtcg_semantic_refs: ${JSON.stringify(dtcgSemanticRefs)}, prose_exceeds_code: ${current.prose_exceeds_code}, unverified_claims: ${current.unverified_claims} }`,
    `    fragmentation: { competing_libs: ${current.competing_libs}, sparkles: ${current.sparkles}, em_dashes: ${current.em_dashes}, arrow_labels: ${current.arrow_labels}, facade_surfaces: ${current.facade_surfaces} }`,
    `    agi_elements: { selectors_scanned: ${JSON.stringify(AGI_CUSTOM_ELEMENT_SELECTORS)}, detected: ${JSON.stringify(Array.from(agiElementsDetected).sort())}, violations: ${current.agi_element_violations} }`,
    `  regressions: ${regressions.length}`,
    `  improvements: ${improvements.length}`,
    `  verdict: "${verdict}"`,
    '',
  ].join('\n');

  return { targetDir, targetRel, yaml, notes, failures, tellScoreRaw, baselineUpdated };
}

function run() {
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
      execSync('node --test tests/*.test.mjs', {
        cwd: PKG_ROOT,
        stdio: 'pipe',
        env: { ...process.env, SLOP_GATE_IN_G0: '1' },
      });
    } catch {
      g0TestsOk = false;
    }
  }

  let baseline = null;
  if (fs.existsSync(BASELINE_PATH)) {
    baseline = JSON.parse(fs.readFileSync(BASELINE_PATH, 'utf8'));
  }

  const targetList = targetArg
    ? [targetArg.slice('--target='.length)]
    : ALL_APPS
      ? ALL_APP_TARGETS
      : ['apps/arkhe-intra'];

  const shared = {
    combinedDtcg,
    allowedHex,
    dtcgInventory,
    dtcgSemanticRefs,
    g0TestsOk,
    commitHash: gitCommit(),
    baseline,
  };

  const results = targetList.map(t => auditTarget(t, shared));
  const anyBaselineUpdated = results.some(r => r.baselineUpdated);
  if (anyBaselineUpdated && baseline) {
    fs.writeFileSync(BASELINE_PATH, JSON.stringify(baseline, null, 2) + '\n', 'utf8');
  }

  const combinedYaml = results.map(r => r.yaml).join('---\n');
  if (OUT_PATH) {
    fs.writeFileSync(OUT_PATH, combinedYaml, 'utf8');
  } else if (WRITE_REPORT && results.length === 1) {
    fs.writeFileSync(path.join(results[0].targetDir, 'slop_audit_report.yaml'), results[0].yaml, 'utf8');
  }

  let maxFailScore = 0;
  const allFailures = [];
  for (const r of results) {
    console.log(r.yaml);
    if (r.notes.length) {
      console.log(`Notes (${r.targetRel}):`);
      for (const n of r.notes.slice(0, 15)) console.log(' -', n);
    }
    if (r.failures.length) {
      maxFailScore = Math.max(maxFailScore, r.tellScoreRaw || 1);
      for (const f of r.failures) {
        allFailures.push(`[${r.targetRel}] ${f.gate}:${f.code}(${f.detail})`);
      }
    }
  }

  if (allFailures.length) {
    console.error('Gate failures:', allFailures.join(', '));
    if (!REPORT_ONLY) process.exit(STRICT ? Math.min(255, maxFailScore || 1) : 1);
  }
}

run();
