/**
 * Scanner compartilhado entre `slop-gate.mjs` e `build.mjs --gate`.
 * Extrai contadores determinísticos e evidências concretas de arquivos CSS/TS/TSX
 * contra os contratos W3C DTCG de `@arkhe/tokens`.
 */
import fs from 'node:fs';
import path from 'node:path';

// Constantes de política alinhadas com SLOP-I1..I28
export const MIN_UI_FONT_PX = 13;
export const MAX_RADIUS_SCALES = 3;

export const BANNED_INDIGO_HEX = new Set(['#4f46e5', '#6366f1']);
export const BANNED_AI_ACCENT_HEX = new Set([
  '#7c3aed', '#6d28d9', '#5b21b6', '#8b5cf6', '#a78bfa', '#a855f7',
]);
export const BANNED_DEFAULT_ACCENT_HEX = new Set([
  ...BANNED_AI_ACCENT_HEX,
  ...BANNED_INDIGO_HEX,
]);

export const BANNED_TAILWIND_CLASSES = [
  'bg-indigo-', 'text-indigo-', 'bg-violet-', 'text-violet-',
  'bg-purple-', 'text-purple-', 'text-zinc-500', 'opacity-40',
];

const DEFAULT_DO_NOT_CREATE = [
  'CustomGlowCard',
  'AmbientGridBackdrop',
  'PulseSkeletonPlaceholder',
  'ClickableDivButton',
  'InlineColorTokenDuplicate',
];

const DEFAULT_COMPETING_UI_LIBS = [
  '@mui/material',
  'antd',
  '@chakra-ui/react',
  'bootstrap',
  'semantic-ui-react',
];

export function walkFiles(dir, exts, out = []) {
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (
      entry.name.startsWith('.') ||
      entry.name === 'node_modules' ||
      entry.name === '.next' ||
      entry.name === 'dist'
    ) {
      continue;
    }
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walkFiles(full, exts, out);
    else if (exts.includes(path.extname(entry.name))) out.push(full);
  }
  return out;
}

export function formatRelPath(file, repoRoot, targetDir) {
  const relRepo = path.relative(repoRoot, file).replace(/\\/g, '/');
  if (!relRepo.startsWith('..') && !path.isAbsolute(relRepo)) {
    return relRepo;
  }
  return path.relative(targetDir, file).replace(/\\/g, '/');
}

export function collectAllowedHex(node, out = new Set()) {
  if (!node || typeof node !== 'object') return out;
  if (typeof node.$value === 'string' && /^#[0-9a-f]{3,8}$/i.test(node.$value)) {
    out.add(node.$value.toLowerCase());
  }
  for (const v of Object.values(node)) collectAllowedHex(v, out);
  return out;
}

/**
 * Carrega e valida os arquivos DTCG canônicos (`primitives`, `semantic`, `surfaces`).
 */
export function loadDtcgContract(dtcgDir) {
  const dtcgFiles = [
    'primitives.tokens.json',
    'semantic.tokens.json',
    'surfaces.tokens.json',
  ].map((f) => path.join(dtcgDir, f));

  let combinedDtcg = '';
  const allowedHex = new Set();
  const dtcgInventory = [];
  const dtcgSemanticRefs = [];
  const bannedRefNames = ['palette.violet.'];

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

  return {
    combinedDtcg,
    allowedHex,
    dtcgInventory,
    dtcgSemanticRefs,
  };
}

/**
 * Escaneia um diretório-alvo (CSS, TS, TSX e package.json) retornando tanto os
 * contadores agregados (`metrics`) quanto as evidências concretas (`findings`)
 * para alimentar `evaluateSlopGates()` e `slop-gate.mjs`.
 *
 * @param {{
 *   targetDir: string,
 *   repoRoot: string,
 *   pkgRoot: string,
 *   dtcgDir?: string,
 *   doNotCreate?: readonly string[],
 *   competingUiLibraries?: readonly string[],
 * }} options
 */
export function scanTargetSlop({
  targetDir,
  repoRoot,
  pkgRoot,
  dtcgDir = path.join(pkgRoot, 'src', 'dtcg'),
  doNotCreate = DEFAULT_DO_NOT_CREATE,
  competingUiLibraries = DEFAULT_COMPETING_UI_LIBS,
}) {
  const { combinedDtcg, allowedHex, dtcgInventory, dtcgSemanticRefs } =
    loadDtcgContract(dtcgDir);

  const cssFiles = walkFiles(targetDir, ['.css']);
  const tsxFiles = walkFiles(targetDir, ['.tsx', '.ts']).filter(
    (f) => !f.endsWith('.d.ts'),
  );

  const uncontractedHex = new Set();
  const hardcodedViolations = [];
  const dimBodyMatches = [];
  const gradientHeadingMatches = [];
  const defaultPaletteBrandMatches = [];
  const unjustifiedAiColors = [];
  const pureBlackGlowMatches = [];
  const offScaleSpacings = [];
  const boilerplateSkeletonMatches = [];
  const inconsistentMotionMatches = [];
  const layoutAnimationProperties = [];
  const interactiveDivMatches = [];
  const focusRemovedMatches = [];
  const duplicatedPatterns = [];
  const competingLibraries = [];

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
    const r = formatRelPath(file, repoRoot, targetDir);
    if (/prefers-reduced-motion\s*:\s*reduce/i.test(text)) reducedMotionOk = true;

    for (const m of text.matchAll(/#([0-9a-fA-F]{6}|[0-9a-fA-F]{3})\b/g)) {
      const hex = m[0].toLowerCase();
      if (BANNED_DEFAULT_ACCENT_HEX.has(hex)) {
        appBannedPaletteHits++;
        notes.push(`D3 ${r}: banned default accent ${hex}`);
        if (BANNED_INDIGO_HEX.has(hex)) {
          defaultPaletteBrandMatches.push(`${r}: ${hex}`);
        } else {
          unjustifiedAiColors.push(`${r}: ${hex}`);
        }
      }
      if (!allowedHex.has(hex)) {
        hardcodedHex++;
        uncontractedHex.add(hex);
        hardcodedViolations.push(`${r}: ${hex}`);
      }
    }

    for (const m of text.matchAll(/font-size\s*:\s*(\d+(?:\.\d+)?)px/gi)) {
      const sz = Number(m[1]);
      if (sz > 0 && sz < MIN_UI_FONT_PX) microTextHits++;
    }
    if (/background-clip\s*:\s*text/i.test(text) && /gradient/i.test(text)) {
      gradientTextHits++;
      gradientHeadingMatches.push(`${r}: background-clip: text + gradient`);
      notes.push(`D2 ${r}: gradient text detected`);
    }

    for (const m of text.matchAll(/\.terminal-glow|box-shadow\s*:\s*0\s+0\s+[68]px/g)) {
      pureBlackGlowMatches.push(`${r}: ${m[0]}`);
    }
    for (const m of text.matchAll(/@keyframes\s+pulse\b/g)) {
      boilerplateSkeletonMatches.push(`${r}: ${m[0]}`);
    }

    const radii = new Set();
    for (const m of text.matchAll(/border-radius\s*:\s*(\d+)px/gi)) {
      const val = m[1] + 'px';
      if (val !== '0px' && val !== '999px' && val !== '9999px') radii.add(val);
    }
    radiusByFile[r] = radii.size;

    for (const m of text.matchAll(/\b(?:padding|gap)\s*:\s*(\d+)px/gi)) {
      const px = Number(m[1]);
      if (px > 0 && px % 4 !== 0) {
        offScaleSpacing++;
        offScaleSpacings.push(px);
      }
    }

    if (/transition\s*:\s*all\b/i.test(text)) {
      transitionAllHits++;
      inconsistentMotionMatches.push(`${r}: transition: all`);
      notes.push(`D5 ${r}: transition: all banned`);
    }
    for (const m of text.matchAll(
      /transition(?:-property)?\s*:\s*[^;}{]*\b(width|height|top|left|right|bottom|margin|padding)\b/gi,
    )) {
      layoutAnimHits++;
      layoutAnimationProperties.push(m[1].toLowerCase());
      notes.push(`D5 ${r}: layout property transition (${m[1]})`);
    }
    if (/outline\s*:\s*(?:none|0)\b/i.test(text) && !/:focus-visible/i.test(text)) {
      focusRemovedHits++;
      focusRemovedMatches.push(`${r}: outline removed without :focus-visible`);
      notes.push(`D6 ${r}: outline removed without :focus-visible`);
    }
  }

  for (const file of tsxFiles) {
    const text = fs.readFileSync(file, 'utf8');
    const r = formatRelPath(file, repoRoot, targetDir);
    for (const cls of BANNED_TAILWIND_CLASSES) {
      if (text.includes(cls)) {
        if (cls.includes('zinc-500') || cls.includes('opacity-40')) {
          dimTextHits++;
          dimBodyMatches.push(`${r}: ${cls}`);
        } else {
          appBannedPaletteHits++;
          if (cls.includes('indigo')) {
            defaultPaletteBrandMatches.push(`${r}: ${cls}`);
          } else {
            unjustifiedAiColors.push(`${r}: ${cls}`);
          }
        }
        notes.push(`D2/D3 ${r}: banned class ${cls}`);
      }
    }
    for (const m of text.matchAll(/\bbg-clip-text\b/g)) {
      gradientTextHits++;
      gradientHeadingMatches.push(`${r}: ${m[0]}`);
      notes.push(`D2 ${r}: gradient text class ${m[0]}`);
    }
    for (const m of text.matchAll(/\banimate-pulse\b|\banimate-bounce\b/g)) {
      boilerplateSkeletonMatches.push(`${r}: ${m[0]}`);
    }
    for (const pat of doNotCreate) {
      if (text.includes(pat)) {
        duplicatedPatterns.push(`${r}: ${pat}`);
      }
    }
    for (const m of text.matchAll(/<(?:div|span)\b[^>]*\bonClick\s*=/g)) {
      interactiveDivHits++;
      interactiveDivMatches.push(`${r}: ${m[0]}`);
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
    const sharedA11y = path.join(
      repoRoot,
      'packages',
      'preflight-a11y',
      'src',
      'styles',
      'a11y.css',
    );
    if (
      fs.existsSync(sharedA11y) &&
      /prefers-reduced-motion/i.test(fs.readFileSync(sharedA11y, 'utf8'))
    ) {
      reducedMotionOk = true;
    }
  }

  let competingLibs = 0;
  const targetPkgPath = path.join(targetDir, 'package.json');
  if (fs.existsSync(targetPkgPath)) {
    const pkg = JSON.parse(fs.readFileSync(targetPkgPath, 'utf8'));
    const deps = Object.keys({ ...pkg.dependencies, ...pkg.devDependencies });
    const stateLibs = [
      'zustand', 'redux', '@reduxjs/toolkit', 'jotai', 'recoil', 'mobx',
    ].filter((d) => deps.includes(d));
    if (stateLibs.length > 1) {
      competingLibs++;
      competingLibraries.push(`state:${stateLibs.join('+')}`);
    }
    const modalLibs = [
      '@radix-ui/react-dialog', '@headlessui/react', 'react-modal',
    ].filter((d) => deps.includes(d));
    if (modalLibs.length > 1) {
      competingLibs++;
      competingLibraries.push(`modal:${modalLibs.join('+')}`);
    }
    for (const lib of competingUiLibraries) {
      if (deps.includes(lib)) {
        competingLibs++;
        competingLibraries.push(lib);
      }
    }
  }

  const maxRadiusFound = Math.max(0, ...Object.values(radiusByFile));

  const metrics = {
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

  const findings = {
    hardcodedViolations,
    uncontractedHex: [...uncontractedHex].sort(),
    dimBodyMatches,
    gradientHeadingMatches,
    defaultPaletteBrandMatches,
    unjustifiedAiColors,
    pureBlackGlowMatches,
    offScaleSpacings,
    boilerplateSkeletonMatches,
    inconsistentMotionMatches,
    layoutAnimationProperties,
    interactiveDivMatches,
    focusRemovedMatches,
    duplicatedPatterns,
    competingLibraries,
  };

  return {
    combinedDtcg,
    allowedHex,
    dtcgInventory,
    dtcgSemanticRefs,
    metrics,
    findings,
    reducedMotionOk,
    radiusByFile,
    notes,
  };
}

/**
 * Compara os contadores atuais contra um baseline congelado (`slop_baseline.json`
 * ou baseline zerado para alvos novos sem dívida histórica).
 */
export function compareWithBaseline(metrics, baselineMetrics, { defaultToZero = false } = {}) {
  const regressions = [];
  const improvements = [];
  for (const [k, v] of Object.entries(metrics)) {
    if (k === 'dtcg_banned_palette_inventory') continue;
    const rawBase = baselineMetrics?.[k];
    const b = typeof rawBase === 'number' ? rawBase : (defaultToZero ? 0 : undefined);
    if (typeof b === 'number') {
      if (v > b) regressions.push({ metric: k, baseline: b, current: v, delta: v - b });
      else if (v < b) improvements.push({ metric: k, baseline: b, current: v, delta: b - v });
    }
  }
  return { regressions, improvements };
}
