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

// ═══════════════════════════════════════════════════════════════
// ACCESSIBLE MODAL CONTRACTS — confirmation, shortcuts help,
// and event inspection (WCAG 2.2 SC 2.1.1, 2.1.2, 2.4.3, 2.4.7)
// ═══════════════════════════════════════════════════════════════

export const MODAL_IDS = Object.freeze({
  CONFIRM_CONTROL: 'confirmControlModal',
  SHORTCUTS_HELP: 'shortcutsHelpModal',
  EVENT_INSPECT: 'eventInspectModal',
});

export const CRITICAL_CONTROLS = Object.freeze({
  reset: Object.freeze({
    metric: 'reset',
    titleKey: 'chladni.modal.confirm_reset_title',
    fallbackTitle: 'Confirmar reinicialização do painel',
    impactKey: 'chladni.modal.confirm_reset_impact',
    fallbackImpact: 'Esta ação envia o comando de reinicialização (reset) ao barramento Telegraph, limpando o estado operacional atual do orquestrador Cathedral e interrompendo o ciclo em andamento.',
    confirmKey: 'chladni.modal.confirm_reset_action',
    fallbackConfirm: 'Confirmar reinicialização',
  }),
  stop_loop: Object.freeze({
    metric: 'stop_loop',
    titleKey: 'chladni.modal.confirm_stop_loop_title',
    fallbackTitle: 'Confirmar parada do loop',
    impactKey: 'chladni.modal.confirm_stop_loop_impact',
    fallbackImpact: 'Esta ação envia o comando de parada (stop_loop) ao barramento Telegraph, interrompendo a execução contínua de ciclos do orquestrador Cathedral até novo início manual.',
    confirmKey: 'chladni.modal.confirm_stop_loop_action',
    fallbackConfirm: 'Confirmar parada do loop',
  }),
});

export function requiresControlConfirmation(metric) {
  return typeof metric === 'string' && Object.prototype.hasOwnProperty.call(CRITICAL_CONTROLS, metric);
}

export function getCriticalControlMeta(metric) {
  return requiresControlConfirmation(metric) ? CRITICAL_CONTROLS[metric] : null;
}

export const SHORTCUT_HELP_ITEMS = Object.freeze([
  Object.freeze({ keys: 'Alt+Shift+T', descKey: 'chladni.modal.shortcuts_desc_theme', fallbackDesc: 'Alternar tema claro/escuro' }),
  Object.freeze({ keys: 'Alt+Shift+Espaço', descKey: 'chladni.modal.shortcuts_desc_start_loop', fallbackDesc: 'Iniciar loop de execução' }),
  Object.freeze({ keys: 'Alt+Shift+C', descKey: 'chladni.modal.shortcuts_desc_cycle', fallbackDesc: 'Executar 1 ciclo operacional' }),
  Object.freeze({ keys: 'Alt+Shift+R', descKey: 'chladni.modal.shortcuts_desc_reset', fallbackDesc: 'Solicitar reinicialização (abre confirmação)' }),
  Object.freeze({ keys: 'Alt+Shift+A', descKey: 'chladni.modal.shortcuts_desc_audit', fallbackDesc: 'Executar auditoria Cathedral' }),
  Object.freeze({ keys: 'Alt+Shift+I', descKey: 'chladni.modal.shortcuts_desc_attest_identity', fallbackDesc: 'Solicitar atestação de identidade soberana' }),
  Object.freeze({ keys: 'Alt+Shift+S', descKey: 'chladni.modal.shortcuts_desc_status', fallbackDesc: 'Consultar status do orquestrador' }),
  Object.freeze({ keys: 'Alt+Shift+E', descKey: 'chladni.modal.shortcuts_desc_export', fallbackDesc: 'Exportar estado atual de observação em JSON' }),
  Object.freeze({ keys: '?', descKey: 'chladni.modal.shortcuts_desc_help', fallbackDesc: 'Abrir esta ajuda de atalhos de teclado' }),
  Object.freeze({ keys: 'Esc', descKey: 'chladni.modal.shortcuts_desc_escape', fallbackDesc: 'Fechar modal aberto ou dispensar dica da placa Chladni' }),
  Object.freeze({ keys: '← / → / Home / End', descKey: 'chladni.modal.shortcuts_desc_chladni_nav', fallbackDesc: 'Navegar entre os 15 substratos na placa Chladni (quando em foco)' }),
]);

/**
 * Checks whether a keyboard event is the `?` shortcut to open shortcuts help.
 * Ignored when inside editable fields or when Ctrl/Meta/Alt modifiers are active.
 */
export function isShortcutsHelpKey(event) {
  if (!event || event.repeat || event.ctrlKey || event.metaKey || event.altKey) return false;
  if (isEditableTarget(event.target)) return false;
  return event.key === '?';
}

/**
 * Safely serializes an event log record to pretty-printed JSON string for `textContent` rendering.
 * Never returns HTML; guards circular references and non-serializable values.
 */
export function formatEventPayloadJson(eventRecord) {
  const seen = new WeakSet();
  const safeValue = eventRecord === undefined ? null : eventRecord;
  try {
    return JSON.stringify(
      safeValue,
      (_key, value) => {
        if (typeof value === 'bigint') return value.toString();
        if (typeof value === 'object' && value !== null) {
          if (seen.has(value)) return '[Circular]';
          seen.add(value);
        }
        return value;
      },
      2,
    );
  } catch {
    return JSON.stringify({ error: 'unserializable_event_payload', preview: String(safeValue) }, null, 2);
  }
}

const FOCUSABLE_SELECTOR = [
  'button:not([disabled])',
  '[href]',
  'input:not([disabled])',
  'select:not([disabled])',
  'textarea:not([disabled])',
  '[tabindex]:not([tabindex="-1"])',
].join(',');

export function getFocusableElements(container) {
  if (!container || typeof container.querySelectorAll !== 'function') return [];
  const list = Array.from(container.querySelectorAll(FOCUSABLE_SELECTOR));
  return list.filter((el) => !el.hidden && !el.disabled);
}

/**
 * Pure/DOM-portable accessible modal controller managing:
 * - Single active modal state
 * - Native <dialog>.showModal()/close() with open/hidden attribute fallback
 * - Initial focus assignment and Tab/Shift+Tab focus trapping
 * - Escape key dismissal and focus restoration to the triggering element
 */
export class ModalManager {
  constructor({ doc = null } = {}) {
    this._doc = doc;
    this._activeId = null;
    this._activeEl = null;
    this._triggerEl = null;
    this._onClose = null;
  }

  get activeModalId() {
    return this._activeId;
  }

  get isOpen() {
    return this._activeId !== null;
  }

  getSnapshot() {
    return {
      activeModalId: this._activeId,
      isOpen: this._activeId !== null,
      triggerId: this._triggerEl?.id || null,
    };
  }

  open(modalEl, { modalId = null, trigger = null, initialFocus = null, onClose = null } = {}) {
    if (!modalEl) return false;
    if (this._activeEl && this._activeEl !== modalEl) {
      this.close({ restoreFocus: false });
    }
    const doc = this._doc || modalEl.ownerDocument || (typeof document !== 'undefined' ? document : null);
    this._activeEl = modalEl;
    this._activeId = modalId || modalEl.id || 'modal';
    this._triggerEl = trigger || doc?.activeElement || null;
    this._onClose = typeof onClose === 'function' ? onClose : null;

    if (typeof modalEl.showModal === 'function') {
      if (!modalEl.open) {
        try {
          modalEl.showModal();
        } catch {
          modalEl.open = true;
          modalEl.setAttribute?.('open', '');
        }
      }
    } else {
      modalEl.open = true;
      modalEl.hidden = false;
      modalEl.setAttribute?.('open', '');
    }

    const focusTarget = initialFocus || getFocusableElements(modalEl)[0] || modalEl;
    if (focusTarget && typeof focusTarget.focus === 'function') {
      focusTarget.focus();
    }
    return true;
  }

  close({ restoreFocus = true } = {}) {
    if (!this._activeEl) return false;
    const modalEl = this._activeEl;
    const triggerEl = this._triggerEl;
    const onClose = this._onClose;

    this._activeEl = null;
    this._activeId = null;
    this._triggerEl = null;
    this._onClose = null;

    if (typeof modalEl.close === 'function') {
      if (modalEl.open) {
        try {
          modalEl.close();
        } catch {
          modalEl.open = false;
          modalEl.removeAttribute?.('open');
        }
      }
    } else {
      modalEl.open = false;
      modalEl.hidden = true;
      modalEl.removeAttribute?.('open');
    }

    if (onClose) {
      try {
        onClose();
      } catch {}
    }

    if (restoreFocus && triggerEl && typeof triggerEl.focus === 'function') {
      triggerEl.focus();
    }
    return true;
  }

  handleKeydown(event) {
    if (!this._activeEl || !event) return false;
    if (event.key === 'Escape') {
      event.preventDefault?.();
      this.close({ restoreFocus: true });
      return true;
    }
    if (event.key === 'Tab') {
      const focusables = getFocusableElements(this._activeEl);
      if (focusables.length === 0) {
        event.preventDefault?.();
        return true;
      }
      const doc = this._doc || this._activeEl.ownerDocument || (typeof document !== 'undefined' ? document : null);
      const active = doc?.activeElement || event.target || null;
      const first = focusables[0];
      const last = focusables[focusables.length - 1];
      if (event.shiftKey) {
        if (active === first || !focusables.includes(active)) {
          event.preventDefault?.();
          last.focus?.();
          return true;
        }
      } else if (active === last || !focusables.includes(active)) {
        event.preventDefault?.();
        first.focus?.();
        return true;
      }
    }
    return false;
  }
}

