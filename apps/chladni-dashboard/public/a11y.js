'use strict';

// ═══════════════════════════════════════════════════════════════
// ACCESSIBILITY HELPERS — shortcut gating, substrate inspector,
// and accessible name builders (WCAG 2.2 SC 1.1.1, 2.1.1, 2.1.4)
// ═══════════════════════════════════════════════════════════════

export const SHORTCUTS_STORAGE_KEY = 'arkhe-shortcuts-enabled';

export const SUBSTRATES = Object.freeze({
  227: '227-F Verifier',
  233: 'Lagrangian Dynamics',
  485: 'Holo-Projector',
  491: 'AGI-Cortex v4.0',
  493: 'LYNN-Minimal',
  525: 'Skills-Registry',
  546: 'Laser-Photonic v1.1',
  557: 'Ising-Braid',
  560: 'Glasswing-Bridge',
  561: 'Aetherweave-Bridge',
  564: 'MCP-Stateless',
  565: 'TLSNotary-Bridge',
  569: 'Teleport-Quantum-Link',
  570: 'Claude-Code-Orchestrator',
  680: 'KSM680-Torus',
});

export const SUBSTRATE_LIST = Object.freeze(
  Object.entries(SUBSTRATES).map(([id, name]) => Object.freeze({ id: Number(id), name }))
);

export function substrateAt(d) {
  const id = Math.min(570, 227 + Math.floor((d / 4095) * 340));
  return SUBSTRATES[id] || ('Substrate S' + id);
}

const CODE_TO_KEY = Object.freeze({
  Space: ' ',
  KeyC: 'c',
  KeyR: 'r',
  KeyA: 'a',
  KeyI: 'i',
  KeyS: 's',
  KeyE: 'e',
  KeyT: 't',
});

function normalizeShortcutKey(event) {
  if (event && typeof event.code === 'string' && Object.prototype.hasOwnProperty.call(CODE_TO_KEY, event.code)) {
    return CODE_TO_KEY[event.code];
  }
  return typeof event?.key === 'string' ? event.key.toLowerCase() : '';
}

function isEditableTarget(target) {
  if (!target || typeof target.closest !== 'function') return false;
  return Boolean(target.closest('input,textarea,select,[contenteditable]'));
}

function isInteractiveTarget(target) {
  if (!target || typeof target.closest !== 'function') return false;
  return Boolean(target.closest('input,textarea,select,button,a,[contenteditable]'));
}

/**
 * Resolves a keyboard event into a dashboard shortcut action.
 * Per WCAG 2.2 SC 2.1.4 (Character Key Shortcuts) and G217:
 * - When shortcutsEnabled is false, single-character keys do nothing.
 *   Operators can still invoke shortcuts using Alt+Shift+<key>.
 * - When shortcutsEnabled is true, single-character keys (and Shift+R) work
 *   when focus is not inside an editable or interactive element.
 */
export function resolveShortcutAction(event, shortcutsEnabled) {
  if (!event || event.repeat || event.ctrlKey || event.metaKey) return null;

  const hasAltShift = Boolean(event.altKey && event.shiftKey);
  if (event.altKey && !event.shiftKey) return null;

  if (hasAltShift) {
    if (isEditableTarget(event.target)) return null;
  } else {
    if (!shortcutsEnabled) return null;
    if (isInteractiveTarget(event.target)) return null;
  }

  const key = normalizeShortcutKey(event);
  switch (key) {
    case ' ':
      return { type: 'control', metric: 'start_loop', preventDefault: true };
    case 'c':
      return { type: 'control', metric: 'cycle', value: { count: 1 } };
    case 'r':
      return event.shiftKey ? { type: 'control', metric: 'reset' } : null;
    case 'a':
      return { type: 'control', metric: 'audit' };
    case 'i':
      return { type: 'control', metric: 'attest_identity' };
    case 's':
      return { type: 'control', metric: 'status' };
    case 'e':
      return { type: 'ui', action: 'exportState' };
    case 't':
      return { type: 'ui', action: 'toggleTheme' };
    default:
      return null;
  }
}

/**
 * Computes the next substrate inspector state for keyboard or button navigation.
 * Supports ArrowRight, ArrowLeft, Home, End, Escape, 'next', and 'prev'.
 */
export function stepSubstrateIndex(currentIndex, keyOrAction, total = SUBSTRATE_LIST.length) {
  if (!Number.isInteger(total) || total <= 0) return { index: 0, dismissed: false, handled: false };
  const safeCurrent = Number.isInteger(currentIndex) && currentIndex >= 0 && currentIndex < total ? currentIndex : 0;

  switch (keyOrAction) {
    case 'ArrowRight':
    case 'next':
      return { index: (safeCurrent + 1) % total, dismissed: false, handled: true };
    case 'ArrowLeft':
    case 'prev':
      return { index: (safeCurrent - 1 + total) % total, dismissed: false, handled: true };
    case 'Home':
      return { index: 0, dismissed: false, handled: true };
    case 'End':
      return { index: total - 1, dismissed: false, handled: true };
    case 'Escape':
      return { index: safeCurrent, dismissed: true, handled: true };
    default:
      return { index: safeCurrent, dismissed: false, handled: false };
  }
}

export function formatSparklineSummary(title, values, options = {}, translate) {
  const tr = typeof translate === 'function' ? translate : null;
  if (!Array.isArray(values) || values.length === 0) {
    return tr
      ? tr('chladni.a11y.sparkline_waiting', { title })
      : `${title}: aguardando amostras`;
  }
  const decimals = Number.isInteger(options.decimals) ? options.decimals : 3;
  const unit = options.unit || '';
  const fmt = (n) => `${Number(n).toFixed(decimals)}${unit}`;
  const latest = fmt(values[values.length - 1]);
  const min = fmt(Math.min(...values));
  const max = fmt(Math.max(...values));
  return tr
    ? tr('chladni.a11y.sparkline_summary', { title, latest, min, max, count: values.length })
    : `${title}: último ${latest}, mínimo ${min}, máximo ${max} (${values.length} amostras)`;
}

export function formatMmrSummary(leafCount, peakCount, translate) {
  const tr = typeof translate === 'function' ? translate : null;
  const leaves = Number.isFinite(leafCount) && leafCount > 0 ? Math.floor(leafCount) : 0;
  if (leaves === 0) {
    return tr ? tr('chladni.a11y.mmr_aria_empty') : 'Árvore MMR vazia, sem folhas reportadas';
  }
  const peaks = Number.isFinite(peakCount) && peakCount >= 0 ? Math.floor(peakCount) : 0;
  return tr
    ? tr('chladni.a11y.mmr_aria_summary', { leaves, peaks })
    : `Árvore MMR com ${leaves} folhas e ${peaks} picos`;
}
