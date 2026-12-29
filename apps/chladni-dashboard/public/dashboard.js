import {
  parseFrame,
  mmrPeaks,
  localizeBusError,
  localizeFrameError,
  GoalShiftTimelineMarker,
  extractGoalShiftMarker,
  OOD_RECOVERY_STATUS,
  normalizeOodRecoveryMetric,
  StreamConnectionStateMachine,
  STREAM_STATES,
  DEFAULT_STALE_THRESHOLD_MS,
  ReplicationDiffPanelState,
  DEFAULT_MAX_METRIC_DIVERGENCE,
} from './protocol.js';
import {filterLiveEvents,LiveStreamBuffer} from './event-filter.mjs';
import {
  SHORTCUTS_STORAGE_KEY,
  SUBSTRATES,
  SUBSTRATE_LIST,
  substrateAt,
  resolveShortcutAction,
  stepSubstrateIndex,
  formatSparklineSummary,
  formatMmrSummary,
  MODAL_IDS,
  SHORTCUT_HELP_ITEMS,
  requiresControlConfirmation,
  getCriticalControlMeta,
  isShortcutsHelpKey,
  formatEventPayloadJson,
  ModalManager,
} from './a11y.js';
'use strict';

// ═══════════════════════════════════════════════════════════════
// I18N — external pt-BR catalog loaded from build bundle
// ═══════════════════════════════════════════════════════════════
const i18nMessages = Object.create(null);

function translateIfLoaded(key, params) {
  return Object.prototype.hasOwnProperty.call(i18nMessages, key) ? t(key, params) : null;
}

function t(key, params) {
  let msg = Object.prototype.hasOwnProperty.call(i18nMessages, key) ? i18nMessages[key] : key;
  if (params) {
    for (const [k, v] of Object.entries(params)) {
      msg = msg.replaceAll(`{${k}}`, String(v));
    }
  }
  return msg;
}

async function loadI18nBundle() {
  try {
    const response = await fetch('i18n/pt-BR.json', { signal: AbortSignal.timeout(4000) });
    if (!response.ok) return;
    const bundle = await response.json();
    if (bundle && bundle.messages && typeof bundle.messages === 'object') {
      for (const [k, v] of Object.entries(bundle.messages)) {
        if (typeof v === 'string') i18nMessages[k] = v;
      }
    }
  } catch {}
}

// ═══════════════════════════════════════════════════════════════
// STATE — centralized, observable, validated
// ═══════════════════════════════════════════════════════════════
const hasDom = typeof document !== 'undefined' && typeof window !== 'undefined';

const connectionMachine = new StreamConnectionStateMachine({
  staleThresholdMs: DEFAULT_STALE_THRESHOLD_MS,
});

const CHART_ELEMENT_IDS = [
  'mmr-canvas',
  'chladniCanvas',
  'phiSparkline',
  'dsaSparkline',
  'confSparkline',
  'latencySparkline',
];

export function createDashboardState() {
  return {
    messageRate: 0,
    latencySamples: [],
    phiHistory: [],
    dsaHistory: [],
    confHistory: [],
    latencyHistory: [],
    goalShiftMarkers: [],
    evidence: {
      count: null,
      pending: null,
      rejected: null,
      werCount: null,
      lastHash: null,
      linked: null,
      mmrRoot: null,
      mmrLeaves: null,
    },
    oodRecovery: normalizeOodRecoveryMetric(null),
    gate: {
      status: 'UNKNOWN',
      reason: '',
      failClosed: null,
      authority: 'none',
      updatedAt: 0,
    },
    replicationDiff: new ReplicationDiffPanelState(),
  };
}

const state = createDashboardState();

const OOD_STATUS_I18N = {
  [OOD_RECOVERY_STATUS.NO_EVIDENCE]: {
    key: 'chladni.runtime.ood_status_no_evidence',
    fallback: 'Sem evidência OOD',
    className: 'evidence-value text-warning',
  },
  [OOD_RECOVERY_STATUS.HEALTHY]: {
    key: 'chladni.runtime.ood_status_healthy',
    fallback: 'Recuperação OOD estável',
    className: 'evidence-value text-success',
  },
  [OOD_RECOVERY_STATUS.DEGRADED]: {
    key: 'chladni.runtime.ood_status_degraded',
    fallback: 'Recuperação OOD degradada',
    className: 'evidence-value text-warning',
  },
  [OOD_RECOVERY_STATUS.CRITICAL]: {
    key: 'chladni.runtime.ood_status_critical',
    fallback: 'Regressão crítica OOD',
    className: 'evidence-value text-danger',
  },
};

export function applyOodRecoveryMetric(targetState, rawMetric) {
  const normalized = normalizeOodRecoveryMetric(rawMetric);
  targetState.oodRecovery = normalized;
  return normalized;
}

export function formatOodRecoveryView(rawMetric, lookup = translateIfLoaded) {
  const metric = normalizeOodRecoveryMetric(rawMetric);
  const resolve = (key, fallback) => (typeof lookup === 'function' ? lookup(key) : null) || fallback;
  const statusMeta = OOD_STATUS_I18N[metric.status] || OOD_STATUS_I18N[OOD_RECOVERY_STATUS.NO_EVIDENCE];
  const nominalRateText = metric.nominalSuccessRate === null
    ? '—'
    : `${(metric.nominalSuccessRate * 100).toFixed(1)}%`;
  const nominalClassName = metric.nominalSuccessRate === null
    ? 'evidence-value text-dim'
    : metric.nominalSuccessRate >= 0.9
      ? 'evidence-value text-success'
      : metric.nominalSuccessRate >= 0.7
        ? 'evidence-value text-warning'
        : 'evidence-value text-danger';
  const hasOodEvidence = metric.status !== OOD_RECOVERY_STATUS.NO_EVIDENCE && metric.oodRecoveryRate !== null;
  const oodRecoveryRateText = hasOodEvidence
    ? `${(metric.oodRecoveryRate * 100).toFixed(1)}%`
    : OOD_RECOVERY_STATUS.NO_EVIDENCE;
  return {
    metric,
    nominalRateText,
    nominalClassName,
    oodRecoveryRateText,
    oodRecoveryClassName: statusMeta.className,
    oodEpisodesText: `${metric.oodRecovered}/${metric.oodEpisodes}`,
    statusCode: metric.status,
    statusLabel: resolve(statusMeta.key, statusMeta.fallback),
    statusClassName: statusMeta.className,
  };
}

export function renderOodRecoveryPanel(rawMetric, doc = hasDom ? document : null, lookup = translateIfLoaded) {
  const view = formatOodRecoveryView(rawMetric, lookup);
  if (!doc || typeof doc.getElementById !== 'function') return view;
  const nominalEl = doc.getElementById('nominalSuccessRate');
  const oodRateEl = doc.getElementById('oodRecoveryRate');
  const oodEpisodesEl = doc.getElementById('oodRecoveryEpisodes');
  const oodStatusEl = doc.getElementById('oodRecoveryStatus');
  if (nominalEl) {
    nominalEl.textContent = view.nominalRateText;
    nominalEl.className = view.nominalClassName;
  }
  if (oodRateEl) {
    oodRateEl.textContent = view.oodRecoveryRateText;
    oodRateEl.className = view.oodRecoveryClassName;
  }
  if (oodEpisodesEl) {
    oodEpisodesEl.textContent = view.oodEpisodesText;
  }
  if (oodStatusEl) {
    oodStatusEl.textContent = view.statusLabel;
    oodStatusEl.className = view.statusClassName;
    if (typeof oodStatusEl.setAttribute === 'function') {
      oodStatusEl.setAttribute('data-ood-status', view.statusCode);
    }
  }
  return view;
}

const MAX_HISTORY = 60;

// ═══════════════════════════════════════════════════════════════
// TOAST NOTIFICATIONS
// ═══════════════════════════════════════════════════════════════
function toast(message, kind = 'info', duration = 3500) {
  const container = document.getElementById('toast-container');
  const el = document.createElement('div');
  el.className = 'toast ' + kind;
  el.textContent = message;
  container.appendChild(el);
  while(container.children.length>4)container.firstElementChild.remove();
  setTimeout(() => {
    el.style.transition = 'opacity 0.3s, transform 0.3s';
    el.style.opacity = '0';
    el.style.transform = 'translateX(400px)';
    setTimeout(() => el.remove(), 300);
  }, duration);
}

// ═══════════════════════════════════════════════════════════════
// EPISODE TIMELINE & GOAL-SHIFT MARKERS
// ═══════════════════════════════════════════════════════════════
const SVG_NS = 'http://www.w3.org/2000/svg';
const SPARKLINE_META = {
  phiSparkline: { titleKey: 'chladni.a11y.sparkline_phi_title', fallbackTitle: 'Tendência de Φ_interop', decimals: 4, unit: '' },
  dsaSparkline: { titleKey: 'chladni.a11y.sparkline_dsa_title', fallbackTitle: 'Tendência de r_DSA', decimals: 4, unit: '' },
  confSparkline: { titleKey: 'chladni.a11y.sparkline_conf_title', fallbackTitle: 'Tendência de confiança', decimals: 3, unit: '' },
  latencySparkline: { titleKey: 'chladni.a11y.sparkline_latency_title', fallbackTitle: 'Tendência de latência em milissegundos', decimals: 0, unit: 'ms' },
};

function formatSingleGoalShift(marker) {
  const latency = Math.round(marker.adaptationLatencyMs);
  const status = marker.stabilized
    ? `estabilizado em ${latency} ms`
    : `em adaptação (${latency} ms)`;
  return `Realinhamento de objetivo ${marker.previousGoalId} → ${marker.nextGoalId}: ${status}`;
}

export function formatGoalShiftSummary(markers = state.goalShiftMarkers) {
  if (!Array.isArray(markers) || markers.length === 0) return '';
  const valid = markers.map((m) => GoalShiftTimelineMarker.parse(m)).filter(Boolean);
  if (valid.length === 0) return '';
  const latest = valid[valid.length - 1];
  const latestText = formatSingleGoalShift(latest);
  if (valid.length === 1) return latestText;
  return `${valid.length} realinhamentos de objetivo · Último: ${latestText}`;
}

function normalizeTimelineSamples(samples) {
  if (!Array.isArray(samples)) return [];
  return samples
    .map((entry, index) => {
      if (typeof entry === 'number' && Number.isFinite(entry)) {
        return { value: entry, timestampMs: index };
      }
      if (entry && typeof entry === 'object' && typeof entry.value === 'number' && Number.isFinite(entry.value)) {
        const ts = Number.isSafeInteger(entry.timestampMs) && entry.timestampMs >= 0 ? entry.timestampMs : index;
        return { value: entry.value, timestampMs: ts };
      }
      return null;
    })
    .filter(Boolean);
}

function computeMarkerX(marker, normalizedSamples, markerIndex, totalMarkers, w, pad) {
  const usable = w - pad * 2;
  if (normalizedSamples.length >= 2) {
    const tMin = normalizedSamples[0].timestampMs;
    const tMax = normalizedSamples[normalizedSamples.length - 1].timestampMs;
    if (tMax > tMin) {
      const clamped = Math.max(0, Math.min(1, (marker.timestampMs - tMin) / (tMax - tMin)));
      return pad + clamped * usable;
    }
  }
  if (totalMarkers <= 1) return w - pad;
  return pad + (markerIndex / (totalMarkers - 1)) * usable;
}

function createSvgNode(doc, tag) {
  if (typeof doc?.createElementNS === 'function') return doc.createElementNS(SVG_NS, tag);
  if (typeof doc?.createElement === 'function') return doc.createElement(tag);
  return null;
}

function syncGoalShiftSummaryElement(svgEl, summaryText, doc) {
  const parent = svgEl?.parentElement;
  if (!parent || !doc || typeof doc.createElement !== 'function') return;
  let readout = typeof parent.querySelector === 'function' ? parent.querySelector('.goal-shift-summary') : null;
  if (!summaryText) {
    if (readout) {
      readout.textContent = '';
      readout.hidden = true;
    }
    return;
  }
  if (!readout) {
    readout = doc.createElement('div');
    readout.className = 'goal-shift-summary';
    readout.setAttribute('role', 'status');
    readout.setAttribute('aria-live', 'polite');
    parent.appendChild(readout);
  }
  readout.hidden = false;
  readout.textContent = summaryText;
}

export function renderEpisodeTimeline(svgEl, samples, options = {}) {
  if (!svgEl) return;
  const doc = options.doc || svgEl.ownerDocument || (typeof document !== 'undefined' ? document : null);
  const normalized = normalizeTimelineSamples(samples);
  const values = normalized.map((s) => s.value);
  const rawMarkers = options.markers !== undefined ? options.markers : state.goalShiftMarkers;
  const markers = Array.isArray(rawMarkers)
    ? rawMarkers.map((m) => GoalShiftTimelineMarker.parse(m)).filter(Boolean)
    : [];

  const meta = SPARKLINE_META[svgEl.id] || { titleKey: '', fallbackTitle: svgEl.id || 'Tendência', decimals: 3, unit: '' };
  const title = (meta.titleKey && Object.prototype.hasOwnProperty.call(i18nMessages, meta.titleKey))
    ? t(meta.titleKey)
    : meta.fallbackTitle;
  const baseSummary = formatSparklineSummary(
    title,
    values,
    { decimals: meta.decimals, unit: meta.unit },
    Object.prototype.hasOwnProperty.call(i18nMessages, 'chladni.a11y.sparkline_summary') ? t : null,
  );
  const goalShiftSummary = formatGoalShiftSummary(markers);
  const fullSummary = goalShiftSummary ? `${baseSummary}. ${goalShiftSummary}` : baseSummary;

  setChartAccessibleLabel(svgEl, fullSummary);
  syncGoalShiftSummaryElement(svgEl, goalShiftSummary, doc);

  const w = 100, h = 32, pad = 2;
  if (values.length >= 2) {
    const min = options.min !== undefined ? options.min : Math.min(...values);
    const max = options.max !== undefined ? options.max : Math.max(...values);
    const range = max - min || 1;
    const step = (w - pad * 2) / (values.length - 1);
    const points = values.map((v, i) => {
      const x = pad + i * step;
      const y = pad + (h - pad * 2) * (1 - (v - min) / range);
      return [x, y];
    });
    const pathD = points.map((p, i) => (i === 0 ? 'M' : 'L') + p[0].toFixed(2) + ',' + p[1].toFixed(2)).join(' ');
    const areaD = pathD + ` L${w - pad},${h - pad} L${pad},${h - pad} Z`;
    const paths = typeof svgEl.querySelectorAll === 'function' ? svgEl.querySelectorAll('path') : [];
    if (paths[0]) paths[0].setAttribute('d', areaD);
    if (paths[1]) paths[1].setAttribute('d', pathD);
    const last = values[values.length - 1];
    const first = values[0];
    if (svgEl.classList) {
      svgEl.classList.remove('warning', 'danger');
      if (options.invertColor) {
        if (last > first * 1.5) svgEl.classList.add('danger');
        else if (last > first * 1.2) svgEl.classList.add('warning');
      } else {
        if (last < first * 0.5) svgEl.classList.add('danger');
        else if (last < first * 0.8) svgEl.classList.add('warning');
      }
    }
  }

  const prevGroup = typeof svgEl.querySelector === 'function' ? svgEl.querySelector('g.goal-shift-markers') : null;
  if (prevGroup && typeof prevGroup.remove === 'function') prevGroup.remove();
  if (markers.length > 0 && doc) {
    const group = createSvgNode(doc, 'g');
    if (group) {
      group.setAttribute('class', 'goal-shift-markers');
      group.setAttribute('data-goal-shift-count', String(markers.length));
      markers.forEach((marker, idx) => {
        const x = computeMarkerX(marker, normalized, idx, markers.length, w, pad);
        const xStr = x.toFixed(2);
        const line = createSvgNode(doc, 'line');
        if (line) {
          line.setAttribute('class', marker.stabilized ? 'goal-shift-line stabilized' : 'goal-shift-line adapting');
          line.setAttribute('data-goal-shift-marker', 'true');
          line.setAttribute('data-timestamp-ms', String(marker.timestampMs));
          line.setAttribute('data-previous-goal', marker.previousGoalId);
          line.setAttribute('data-next-goal', marker.nextGoalId);
          line.setAttribute('data-adaptation-latency-ms', String(marker.adaptationLatencyMs));
          line.setAttribute('data-stabilized', marker.stabilized ? 'true' : 'false');
          line.setAttribute('x1', xStr);
          line.setAttribute('y1', String(pad));
          line.setAttribute('x2', xStr);
          line.setAttribute('y2', String(h - pad));
          const markerTitle = createSvgNode(doc, 'title');
          if (markerTitle) {
            markerTitle.textContent = formatSingleGoalShift(marker);
            line.appendChild(markerTitle);
          }
          group.appendChild(line);
        }
        const node = createSvgNode(doc, 'circle');
        if (node) {
          node.setAttribute('class', marker.stabilized ? 'goal-shift-node stabilized' : 'goal-shift-node adapting');
          node.setAttribute('cx', xStr);
          node.setAttribute('cy', '5');
          node.setAttribute('r', '2.2');
          group.appendChild(node);
        }
      });
      svgEl.appendChild(group);
    }
  }
}

export function pushTimelineSample(arr, value, timestampMs = Date.now()) {
  if (!Array.isArray(arr) || typeof value !== 'number' || !Number.isFinite(value)) return;
  const ts = Number.isSafeInteger(timestampMs) && timestampMs >= 0 ? timestampMs : Date.now();
  arr.push({ value, timestampMs: ts });
  if (arr.length > MAX_HISTORY) arr.shift();
}

function renderAllEpisodeTimelines(doc = typeof document !== 'undefined' ? document : null) {
  if (!doc || typeof doc.getElementById !== 'function') return;
  renderEpisodeTimeline(doc.getElementById('phiSparkline'), state.phiHistory, { min: 0, max: 1, doc });
  renderEpisodeTimeline(doc.getElementById('dsaSparkline'), state.dsaHistory, { min: 0, max: 1, doc });
  renderEpisodeTimeline(doc.getElementById('confSparkline'), state.confHistory, { min: 0, max: 1, doc });
  renderEpisodeTimeline(doc.getElementById('latencySparkline'), state.latencyHistory, { invertColor: true, doc });
}

export function recordGoalShiftMarker(rawMarker, doc = typeof document !== 'undefined' ? document : null) {
  const marker = GoalShiftTimelineMarker.parse(rawMarker);
  if (!marker) return null;
  state.goalShiftMarkers.push(marker);
  if (state.goalShiftMarkers.length > MAX_HISTORY) state.goalShiftMarkers.shift();
  if (log) {
    addLog(formatSingleGoalShift(marker), marker.stabilized ? 'success' : 'warn', {
      eventType: marker.stabilized ? 'success' : 'warn',
      topic: '/cathedral/events',
      metric: 'goal_shift',
      payload: marker,
    });
  }
  renderAllEpisodeTimelines(doc);
  return marker;
}

export function resetTimelineState() {
  state.phiHistory.length = 0;
  state.dsaHistory.length = 0;
  state.confHistory.length = 0;
  state.latencyHistory.length = 0;
  state.goalShiftMarkers.length = 0;
}

// ═══════════════════════════════════════════════════════════════
// MMR TREE VISUALIZATION
// ═══════════════════════════════════════════════════════════════
function renderMmrTree(canvas, leafCount) {
  if (!canvas) return;
  const dpr = window.devicePixelRatio || 1;
  const w = canvas.clientWidth, h = canvas.clientHeight;
  canvas.width = w * dpr;
  canvas.height = h * dpr;
  const ctx = canvas.getContext('2d');
  ctx.scale(dpr, dpr);
  ctx.clearRect(0, 0, w, h);

  // Compute MMR peaks: decompose leafCount into binary
  const peaks = mmrPeaks(leafCount);
  const mmrTranslator = Object.prototype.hasOwnProperty.call(i18nMessages, 'chladni.a11y.mmr_aria_summary') ? t : null;
  setChartAccessibleLabel(canvas, formatMmrSummary(leafCount, peaks.length, mmrTranslator));
  const nodeR = 4;
  const levelH = h / (peaks.length + 1);
  peaks.forEach((p, i) => {
    const y = h - (i + 1) * levelH;
    const xStart = (w / leafCount) * p.pos + nodeR;
    const xEnd = (w / leafCount) * (p.pos + p.size) - nodeR;
    // Draw tree edges
    drawTree(ctx, xStart, xEnd, y, levelH, nodeR);
    // Draw root node
    ctx.fillStyle = '#22d3ee';
    ctx.beginPath();
    ctx.arc((xStart + xEnd) / 2, y, nodeR, 0, Math.PI * 2);
    ctx.fill();
    ctx.strokeStyle = 'rgba(34, 211, 238, 0.5)';
    ctx.lineWidth = 1;
    ctx.stroke();
  });
}

function drawTree(ctx, x0, x1, y, levelH, r) {
  if (x1 - x0 < r * 3) return;
  const mid = (x0 + x1) / 2;
  const childY = y + levelH * 0.6;
  ctx.strokeStyle = 'rgba(34, 211, 238, 0.3)';
  ctx.lineWidth = 1;
  ctx.beginPath();
  ctx.moveTo(x0, y);
  ctx.lineTo(x0, childY);
  ctx.moveTo(x1, y);
  ctx.lineTo(x1, childY);
  ctx.stroke();
  ctx.fillStyle = 'rgba(34, 211, 238, 0.8)';
  [x0, x1].forEach(x => {
    ctx.beginPath();
    ctx.arc(x, childY, r * 0.7, 0, Math.PI * 2);
    ctx.fill();
  });
  drawTree(ctx, x0, mid - r * 0.5, childY, levelH * 0.7, r);
  drawTree(ctx, mid + r * 0.5, x1, childY, levelH * 0.7, r);
}

// ═══════════════════════════════════════════════════════════════
// CHLADNI VISUALIZER — Three.js with particle flow + 2D fallback
// ═══════════════════════════════════════════════════════════════
const canvas = hasDom ? document.getElementById('chladniCanvas') : null;
let ctx2d = null;
let animFrame;
const viz = { time: 0, r: 0.5, phi: 0.8, threat: 0, mode: '2d' };
const cur = { r: 0.5, phi: 0.8, threat: 0 };

function hilbertIndex(x, y, n) {
  let rx, ry, s, d = 0;
  for (s = n >> 1; s > 0; s = s >> 1) {
    rx = (x & s) > 0 ? 1 : 0;
    ry = (y & s) > 0 ? 1 : 0;
    d += s * s * ((3 * rx) ^ ry);
    if (ry === 0) {
      if (rx === 1) { x = (n - 1) - x; y = (n - 1) - y; }
      const tmp = x; x = y; y = tmp;
    }
  }
  return d;
}

function hilbertXY(d, n) {
  let rx, ry, s, t = d, x = 0, y = 0;
  for (s = 1; s < n; s *= 2) {
    rx = 1 & Math.floor(t / 2);
    ry = 1 & (t ^ rx);
    if (ry === 0) {
      if (rx === 1) { x = s - 1 - x; y = s - 1 - y; }
      const tmp = x; x = y; y = tmp;
    }
    x += s * rx; y += s * ry;
    t = Math.floor(t / 4);
  }
  return [x, y];
}

// SUBSTRATES, SUBSTRATE_LIST, and substrateAt are imported from ./a11y.js

function renderSubstratesList() {
  const list = document.getElementById('chladniSubstratesList');
  if (!list) return;
  list.replaceChildren();
  for (const [id, name] of Object.entries(SUBSTRATES)) {
    const li = document.createElement('li');
    li.textContent = `S${id} — ${name}`;
    list.appendChild(li);
  }
}

const threeVertex = `
attribute float aHilbert;
uniform float uTime;
uniform float uCoherence;
uniform float uPhi;
varying float vDispl;
varying float vHilbert;
void main() {
  float k = 8.0 + 4.0 * uCoherence;
  float wave = sin(k * position.x * 3.14159265) *
               cos(k * position.y * 3.14159265 * 0.8) *
               sin(uTime);
  vec3 pos = position;
  pos.z += wave * (0.05 + 0.18 * uCoherence) * (0.55 + 0.45 * uPhi);
  vDispl = wave * 0.5 + 0.5;
  vHilbert = aHilbert;
  gl_Position = projectionMatrix * modelViewMatrix * vec4(pos, 1.0);
}`;
const threeFragment = `
uniform float uCoherence;
uniform float uPhi;
uniform float uThreat;
varying float vDispl;
varying float vHilbert;
void main() {
  vec3 deep = vec3(0.051, 0.106, 0.165);
  vec3 blue = vec3(0.494, 0.784, 0.890);
  vec3 gold = vec3(0.953, 0.765, 0.137);
  vec3 danger = vec3(0.906, 0.298, 0.235);
  float sweep = smoothstep(0.10, 0.92, vHilbert * (0.30 + 0.70 * uCoherence));
  vec3 col = mix(deep, blue, sweep);
  float goldW = smoothstep(0.40, 0.82, vDispl) * (0.15 + 0.85 * uCoherence);
  col = mix(col, gold, goldW * uPhi);
  col = mix(col, danger, uThreat * 0.9);
  gl_FragColor = vec4(col, 1.0);
}`;
let threeRenderer = null, threeScene = null, threeCamera = null, threeUniforms = null;
let lineUniforms = null, plateMesh = null, particles = null;

const hilbertLineV = `
uniform float uTime;
uniform float uCoherence;
uniform float uPhi;
varying float vHil;
void main() {
  float k = 8.0 + 4.0 * uCoherence;
  float wave = sin(k * position.x * 3.14159265) *
               cos(k * position.y * 3.14159265 * 0.8) *
               sin(uTime);
  vec3 pos = position;
  pos.z += wave * (0.05 + 0.18 * uCoherence) * (0.55 + 0.45 * uPhi) + 0.02;
  vHil = uv.x;
  gl_Position = projectionMatrix * modelViewMatrix * vec4(pos, 1.0);
}`;
const hilbertLineF = `
uniform float uCoherence;
varying float vHil;
void main() {
  float alpha = 0.30 + 0.60 * uCoherence * (0.4 + 0.6 * vHil);
  gl_FragColor = vec4(vec3(0.953, 0.765, 0.137), alpha);
}`;

function buildHilbertLine() {
  const n = 64, count = 4096;
  const positions = new Float32Array(count * 3);
  const uv = new Float32Array(count * 2);
  for (let d = 0; d < count; d++) {
    const xy = hilbertXY(d, n);
    positions[d * 3] = -1.05 + (xy[0] / 63) * 2.1;
    positions[d * 3 + 1] = -0.8 + (xy[1] / 63) * 1.6;
    positions[d * 3 + 2] = 0;
    uv[d * 2] = d / (count - 1);
    uv[d * 2 + 1] = 0;
  }
  const geo = new THREE.BufferGeometry();
  geo.setAttribute('position', new THREE.BufferAttribute(positions, 3));
  geo.setAttribute('uv', new THREE.BufferAttribute(uv, 2));
  return new THREE.Line(geo, new THREE.ShaderMaterial({
    uniforms: lineUniforms,
    vertexShader: hilbertLineV,
    fragmentShader: hilbertLineF,
    transparent: true,
    depthWrite: false,
  }));
}

function buildParticles() {
  const count = 200;
  const geo = new THREE.BufferGeometry();
  const pos = new Float32Array(count * 3);
  const phase = new Float32Array(count);
  for (let i = 0; i < count; i++) {
    const d = Math.floor(Math.random() * 4096);
    const xy = hilbertXY(d, 64);
    pos[i * 3] = -1.05 + (xy[0] / 63) * 2.1;
    pos[i * 3 + 1] = -0.8 + (xy[1] / 63) * 1.6;
    pos[i * 3 + 2] = 0.05;
    phase[i] = Math.random() * Math.PI * 2;
  }
  geo.setAttribute('position', new THREE.BufferAttribute(pos, 3));
  geo.setAttribute('phase', new THREE.BufferAttribute(phase, 1));
  const mat = new THREE.PointsMaterial({
    color: 0x22d3ee,
    size: 0.015,
    transparent: true,
    opacity: 0.8,
    depthWrite: false,
  });
  return new THREE.Points(geo, mat);
}

function initThree() {
  let gl = null;
  try {
    const tmp = document.createElement('canvas');
    gl = tmp.getContext('webgl') || tmp.getContext('experimental-webgl');
  } catch (e) { gl = null; }
  if (!gl) return false;
  try {
    threeRenderer = new THREE.WebGLRenderer({ canvas, antialias: true, alpha: false });
    if (!threeRenderer.getContext()) return false;
  } catch (e) { return false; }
  threeRenderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
  threeScene = new THREE.Scene();
  threeCamera = new THREE.PerspectiveCamera(55, 1, 0.05, 50);
  threeCamera.position.set(0, -0.42, 1.68);
  threeCamera.lookAt(0, 0.05, 0);

  threeUniforms = {
    uTime: { value: 0 },
    uCoherence: { value: viz.r },
    uPhi: { value: viz.phi },
    uThreat: { value: viz.threat },
  };
  lineUniforms = {
    uTime: threeUniforms.uTime,
    uCoherence: threeUniforms.uCoherence,
    uPhi: threeUniforms.uPhi,
  };
  plateMesh = new THREE.Mesh(
    new THREE.PlaneGeometry(2.1, 1.6, 63, 63),
    new THREE.ShaderMaterial({
      uniforms: threeUniforms,
      vertexShader: threeVertex,
      fragmentShader: threeFragment,
      side: THREE.DoubleSide,
    })
  );
  const pos = plateMesh.geometry.attributes.position;
  const order = new Float32Array(pos.count);
  for (let i = 0; i < pos.count; i++) {
    const gx = Math.round(((pos.getX(i) + 1.05) / 2.1) * 63);
    const gy = Math.round((pos.getY(i) + 0.8) / 1.6 * 63);
    order[i] = hilbertIndex(Math.max(0, Math.min(63, gx)), Math.max(0, Math.min(63, gy)), 64) / 4095;
  }
  plateMesh.geometry.setAttribute('aHilbert', new THREE.BufferAttribute(order, 1));
  threeScene.add(plateMesh);
  threeScene.add(buildHilbertLine());
  particles = buildParticles();
  threeScene.add(particles);
  viz.mode = 'three';

  return true;
}

function init2D() {
  ctx2d = canvas.getContext('2d');
  viz.mode = '2d';
}

function onResize() {
  if (viz.mode === 'three' && threeRenderer) {
    const w = Math.max(1, canvas.clientWidth), h = Math.max(1, canvas.clientHeight);
    threeRenderer.setSize(w, h, false);
    threeCamera.aspect = w / h;
    threeCamera.updateProjectionMatrix();
  } else if (ctx2d) {
    canvas.width = canvas.clientWidth;
    canvas.height = canvas.clientHeight;
  }
  const mmrCanvas = document.getElementById('mmr-canvas');
  if (mmrCanvas) renderMmrTree(mmrCanvas, state.evidence.mmrLeaves ?? 0);
}

function initVisualizer() {
  if (typeof THREE !== 'undefined' && initThree()) return;
  init2D();
}

function drawChladni(t, r) {
  const w = canvas.width, h = canvas.height;
  if (w === 0 || h === 0) return;
  const imageData = ctx2d.createImageData(w, h);
  for (let y = 0; y < h; y++) {
    for (let x = 0; x < w; x++) {
      const nx = x / w - 0.5, ny = y / h - 0.5;
      const k = 8 + 4 * r;
      const pattern = Math.sin(k * nx * Math.PI) * Math.cos(k * ny * Math.PI * 0.8) * Math.sin(t * 0.001);
      const val = Math.floor(128 + 127 * pattern);
      const idx = (y * w + x) * 4;
      imageData.data[idx] = val * 0.3;
      imageData.data[idx + 1] = val * 0.5;
      imageData.data[idx + 2] = val;
      imageData.data[idx + 3] = 255;
    }
  }
  ctx2d.putImageData(imageData, 0, 0);
}

if (hasDom && canvas) {
  initVisualizer();
  onResize();
  window.addEventListener('resize', onResize);
}

// ═══════════════════════════════════════════════════════════════
// HOVER & KEYBOARD SUBSTRATE INSPECTOR (WCAG 2.2 SC 2.1.1 / G202)
// ═══════════════════════════════════════════════════════════════
const raycaster = typeof THREE !== 'undefined' ? new THREE.Raycaster() : null;
const mouseNdc = typeof THREE !== 'undefined' ? new THREE.Vector2() : null;
let activeSubstrateIndex = 0;
let tipPinnedByKeyboard = false;

function formatIllustrativeTip(name) {
  const suffix = Object.prototype.hasOwnProperty.call(i18nMessages, 'chladni.a11y.illustrative_map_suffix')
    ? t('chladni.a11y.illustrative_map_suffix')
    : '(mapa ilustrativo)';
  return `${name} ${suffix}`;
}

function updateSubstrateInspector(index, { showTip = true } = {}) {
  const total = SUBSTRATE_LIST.length;
  activeSubstrateIndex = ((index % total) + total) % total;
  const item = SUBSTRATE_LIST[activeSubstrateIndex];
  const displayIndex = activeSubstrateIndex + 1;
  const readout = document.getElementById('substrateReadout');
  const tip = document.getElementById('conceptTip');

  const readoutText = Object.prototype.hasOwnProperty.call(i18nMessages, 'chladni.a11y.inspector_readout')
    ? t('chladni.a11y.inspector_readout', { index: displayIndex, total, name: item.name })
    : `Substrato ${displayIndex}/${total}: ${item.name}`;
  if (readout) readout.textContent = readoutText;

  if (canvas) {
    const ariaText = Object.prototype.hasOwnProperty.call(i18nMessages, 'chladni.a11y.chladni_aria_active')
      ? t('chladni.a11y.chladni_aria_active', { index: displayIndex, total, name: item.name })
      : `Placa Chladni 3D: substrato ${displayIndex} de ${total}, ${item.name} (mapa ilustrativo). Use setas esquerda e direita para navegar.`;
    setChartAccessibleLabel(canvas, ariaText);
  }

  if (tip) {
    if (showTip) {
      tip.textContent = formatIllustrativeTip(item.name);
      tip.style.left = '8px';
      tip.style.top = '8px';
      tip.style.display = 'block';
    } else {
      tip.style.display = 'none';
    }
  }
}

function dismissSubstrateTip() {
  tipPinnedByKeyboard = false;
  const tip = document.getElementById('conceptTip');
  if (tip) tip.style.display = 'none';
}

function initSubstrateInspector() {
  const prevBtn = document.getElementById('substratePrev');
  const nextBtn = document.getElementById('substrateNext');
  updateSubstrateInspector(0, { showTip: false });

  if (prevBtn) {
    prevBtn.addEventListener('click', () => {
      tipPinnedByKeyboard = true;
      const next = stepSubstrateIndex(activeSubstrateIndex, 'prev', SUBSTRATE_LIST.length);
      updateSubstrateInspector(next.index, { showTip: true });
    });
  }
  if (nextBtn) {
    nextBtn.addEventListener('click', () => {
      tipPinnedByKeyboard = true;
      const next = stepSubstrateIndex(activeSubstrateIndex, 'next', SUBSTRATE_LIST.length);
      updateSubstrateInspector(next.index, { showTip: true });
    });
  }
  if (canvas) {
    canvas.addEventListener('focus', () => {
      tipPinnedByKeyboard = true;
      updateSubstrateInspector(activeSubstrateIndex, { showTip: true });
    });
    canvas.addEventListener('keydown', (e) => {
      const next = stepSubstrateIndex(activeSubstrateIndex, e.key, SUBSTRATE_LIST.length);
      if (!next.handled) return;
      e.preventDefault();
      if (next.dismissed) {
        dismissSubstrateTip();
      } else {
        tipPinnedByKeyboard = true;
        updateSubstrateInspector(next.index, { showTip: true });
      }
    });
  }
}

if (hasDom) {
  initSubstrateInspector();
  if (viz.mode === 'three') initHover();
}
function initHover() {
  if (!raycaster) return;
  const tip = document.getElementById('conceptTip');
  const stageEl = canvas?.parentElement;
  if (!tip || !stageEl) return;
  stageEl.addEventListener('mousemove', (e) => {
    const rect = stageEl.getBoundingClientRect();
    mouseNdc.x = ((e.clientX - rect.left) / rect.width) * 2 - 1;
    mouseNdc.y = -((e.clientY - rect.top) / rect.height) * 2 + 1;
    raycaster.setFromCamera(mouseNdc, threeCamera);
    const hits = raycaster.intersectObject(plateMesh, false);
    if (hits.length) {
      const uv = hits[0].uv;
      const gx = Math.max(0, Math.min(63, Math.round(uv.x * 63)));
      const gy = Math.max(0, Math.min(63, Math.round(uv.y * 63)));
      const d = hilbertIndex(gx, gy, 64);
      tipPinnedByKeyboard = false;
      tip.textContent = formatIllustrativeTip(substrateAt(d));
      tip.style.left = Math.min(Math.max(8, e.clientX - rect.left + 12), Math.max(8, rect.width - 140)) + 'px';
      tip.style.top = Math.min(Math.max(8, e.clientY - rect.top + 12), Math.max(8, rect.height - 28)) + 'px';
      tip.style.display = 'block';
    } else if (!tipPinnedByKeyboard) {
      tip.style.display = 'none';
    }
  });
  stageEl.addEventListener('mouseleave', () => {
    if (!tipPinnedByKeyboard) tip.style.display = 'none';
  });
}

// ═══════════════════════════════════════════════════════════════
// WEBSOCKET — robust reconnection, validation, message rate
// ═══════════════════════════════════════════════════════════════
let ws = null;
let reconnectTimer = null;
let probeStartedAt=null, probeTimer=null, staleTimer=null, connectDeadline=null;
const replayedTopics=new Set();
const log = hasDom ? document.getElementById('event-log') : null;
const MAX_LOG_ENTRIES = 100;
const streamBuffer = new LiveStreamBuffer({ maxSize: MAX_LOG_ENTRIES });
const streamFilterState = {
  query: '',
  eventType: 'all',
  paused: false,
  bufferedCount: 0,
};

function syncEventStreamControls() {
  streamFilterState.paused = streamBuffer.paused;
  streamFilterState.bufferedCount = streamBuffer.bufferedCount;

  const pauseBtn = document.getElementById('eventPauseToggle');
  const pauseLabel = document.getElementById('eventPauseLabel');
  const badge = document.getElementById('eventBufferedBadge');
  if (!pauseBtn) return;

  const isPaused = streamFilterState.paused;
  const pending = streamFilterState.bufferedCount;
  pauseBtn.setAttribute('aria-pressed', isPaused ? 'true' : 'false');
  pauseBtn.classList.toggle('paused', isPaused);

  if (pauseLabel) {
    pauseLabel.textContent = isPaused
      ? (translateIfLoaded('chladni.log.resume') || 'Retomar')
      : (translateIfLoaded('chladni.log.pause') || 'Pausar');
  }

  if (badge) {
    if (isPaused && pending > 0) {
      badge.textContent = `+${pending}`;
      badge.hidden = false;
    } else {
      badge.textContent = '0';
      badge.hidden = true;
    }
  }

  const ariaLabel = isPaused
    ? (pending > 0
      ? (translateIfLoaded('chladni.log.resume_pending_aria', { count: pending }) || `Retomar fluxo ao vivo de eventos (${pending} pendentes)`)
      : (translateIfLoaded('chladni.log.resume_aria') || 'Retomar fluxo ao vivo de eventos'))
    : (translateIfLoaded('chladni.log.pause_aria') || 'Pausar fluxo ao vivo de eventos');
  pauseBtn.setAttribute('aria-label', ariaLabel);
}

function renderEventLog({ scrollToBottom = false } = {}) {
  if (!log) return;
  const allEvents = streamBuffer.getEvents();
  const visibleEvents = filterLiveEvents(allEvents, {
    query: streamFilterState.query,
    eventType: streamFilterState.eventType,
  });

  const fragment = document.createDocumentFragment();
  if (visibleEvents.length === 0 && allEvents.length > 0) {
    const empty = document.createElement('div');
    empty.className = 'event-log-empty';
    empty.textContent = translateIfLoaded('chladni.log.empty_filtered') || 'Nenhum evento corresponde ao filtro atual.';
    fragment.appendChild(empty);
  } else {
    for (const item of visibleEvents) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'entry entry-btn' + (item.kind ? ' ' + item.kind : '');
      btn.setAttribute(
        'aria-label',
        translateIfLoaded('chladni.modal.event_inspect_aria', {
          timestamp: item.timestamp,
          message: item.message,
        }) || `Inspecionar evento de ${item.timestamp}: ${item.message}`,
      );
      const tsSpan = document.createElement('span');
      tsSpan.className = 'ts';
      tsSpan.textContent = `[${item.timestamp}]`;
      btn.append(tsSpan, ` ${item.message}`);
      btn.addEventListener('click', () => openEventInspectModal(item, btn));
      fragment.appendChild(btn);
    }
  }

  log.replaceChildren(fragment);
  if (scrollToBottom) {
    log.scrollTop = log.scrollHeight;
  }
}

function toggleEventStreamPause() {
  if (streamBuffer.paused) {
    streamBuffer.resume();
    syncEventStreamControls();
    renderEventLog({ scrollToBottom: true });
  } else {
    streamBuffer.pause();
    syncEventStreamControls();
  }
}

function initEventStreamControls() {
  const searchInput = document.getElementById('eventSearch');
  const typeSelect = document.getElementById('eventTypeFilter');
  const pauseBtn = document.getElementById('eventPauseToggle');

  if (searchInput) {
    searchInput.addEventListener('input', (e) => {
      streamFilterState.query = e.target.value || '';
      renderEventLog({ scrollToBottom: !streamBuffer.paused });
    });
  }
  if (typeSelect) {
    typeSelect.addEventListener('change', (e) => {
      streamFilterState.eventType = e.target.value || 'all';
      renderEventLog({ scrollToBottom: !streamBuffer.paused });
    });
  }
  if (pauseBtn) {
    pauseBtn.addEventListener('click', toggleEventStreamPause);
  }
  syncEventStreamControls();
}

function addLog(entry, kind = '', meta = {}) {
  const ts = new Date().toLocaleTimeString('pt-BR');
  const eventType = meta.eventType || kind || 'info';
  const record = {
    timestamp: ts,
    message: String(entry),
    kind: kind || '',
    eventType,
    topic: meta.topic || '',
    source: meta.source || '',
    metric: meta.metric || '',
    payload: meta.payload !== undefined ? meta.payload : null,
  };
  const result = streamBuffer.push(record);
  if (result.rendered) {
    renderEventLog({ scrollToBottom: true });
  } else {
    syncEventStreamControls();
  }
}

function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  }[c]));
}

function formatBrClock(timestampMs) {
  return new Intl.DateTimeFormat('pt-BR', {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  }).format(new Date(timestampMs));
}

function staleChartAriaSuffix() {
  return translateIfLoaded('chladni.degradation.chart_aria_suffix') || 'DADOS CONGELADOS / DEGRADADO';
}

function setChartAccessibleLabel(el, baseLabel) {
  if (!el) return;
  const normalizedBase = String(baseLabel || '').trim();
  if (el.dataset) el.dataset.baseAriaLabel = normalizedBase;
  const stale = connectionMachine.isStale();
  const suffix = staleChartAriaSuffix();
  const label = stale
    ? (normalizedBase ? `${normalizedBase} — ${suffix}` : suffix)
    : normalizedBase;
  el.setAttribute('aria-label', label);
  const titleEl = typeof el.querySelector === 'function' ? el.querySelector('title') : null;
  if (titleEl) titleEl.textContent = label;
}

function applyChartStaleState() {
  const stale = connectionMachine.isStale();
  const staleValue = stale ? 'true' : 'false';
  for (const id of CHART_ELEMENT_IDS) {
    const el = document.getElementById(id);
    if (!el) continue;
    const baseLabel = (el.dataset && el.dataset.baseAriaLabel)
      || el.getAttribute('aria-label')
      || '';
    el.setAttribute('data-stale', staleValue);
    el.classList?.toggle('chart-stale', stale);
    setChartAccessibleLabel(el, baseLabel);
    const card = typeof el.closest === 'function' ? el.closest('.card') : el.parentElement;
    if (card && typeof card.setAttribute === 'function') {
      card.setAttribute('data-stale', staleValue);
    }
  }
}

function sendControl(metric, value) {
  if (!connectionMachine.canMutate() || !ws || ws.readyState !== WebSocket.OPEN) {
    toast(
      translateIfLoaded('chladni.runtime.control_blocked_degraded')
        || 'Controles mutáveis desabilitados — aguardando reconexão verificada',
      'error',
    );
    return;
  }
  try {
    ws.send(JSON.stringify({
      action: 'publish',
      signal: {
        source: 'dashboard',
        topic: '/cathedral/control',
        metric,
        value: value || {},
        unit: 'command',
        timestamp: new Date().toISOString(),
      },
    }));
    addLog(`Comando enviado, aguardando resposta: ${metric}`, '', {
      topic: '/cathedral/control',
      source: 'dashboard',
      metric,
      payload: value || {},
    });
    toast('Comando enviado; execução ainda não confirmada', 'info', 2000);
  } catch (e) {
    addLog(`Falha ao enviar: ${e.message}`, 'error');
    toast('Falha ao enviar: ' + e.message, 'error');
  }
}

export function handleWebSocketFrame(raw, doc = typeof document !== 'undefined' ? document : null) {
  try {
    const msg = parseFrame(raw);
    const marker = extractGoalShiftMarker(msg);
    if (marker) {
      recordGoalShiftMarker(marker, doc);
      return { ok: true, type: msg.type, marker };
    }
    if (msg.type === 'status') updateStatus(msg);
    else if (msg.type === 'signal') updateSignal(msg.data, doc);
    else if (msg.type === 'history') updateHistory(msg);
    else if (msg.type === 'error') {
      const errText = localizeBusError(msg.message, translateIfLoaded);
      if (log) addLog(errText, 'error');
      if (hasDom) toast(errText, 'error');
    }
    return { ok: true, type: msg.type, marker: null };
  } catch (e) {
    const errText = localizeFrameError(e, translateIfLoaded);
    if (log) addLog(translateIfLoaded('chladni.runtime.log_malformed', { error: errText }) || `Mensagem malformada: ${errText}`, 'error');
    return { ok: false, error: errText, marker: null };
  }
}
function connect() {
  if (ws && (ws.readyState === WebSocket.CONNECTING || ws.readyState === WebSocket.OPEN)) return;
  clearTimeout(reconnectTimer);
  connectionMachine.transition({ type: 'CONNECT_START', now: Date.now() });
  updateConnectionUI();
  addLog('Conectando ao Telegraph...');

  try {
    const host=location.hostname;
    if(!['localhost','127.0.0.1','[::1]'].includes(host))throw new Error('Dashboard disponível apenas em loopback');
    ws = new WebSocket(`${location.protocol==='https:'?'wss':'ws'}://${host}:7474`);
  } catch (e) {
    scheduleReconnect(e.message);
    return;
  }

  const socket=ws;
  clearTimeout(connectDeadline);connectDeadline=setTimeout(()=>{if(socket===ws && socket.readyState===WebSocket.CONNECTING)socket.close();},15000);
  ws.onopen = () => {
    if(socket!==ws)return;
    clearTimeout(connectDeadline);replayedTopics.clear();
    connectionMachine.transition({ type: 'SOCKET_OPEN', now: Date.now(), verified: false });

    updateConnectionUI();
    addLog(t('chladni.runtime.log_connected'), 'success');
    toast(t('chladni.runtime.toast_connected'), 'success', 2000);
    // Subscribe to topics
    const subs = [
      { action: 'subscribe', topic: '/cathedral/control' },
      { action: 'subscribe', topic: '/cathedral/stats' },
      { action: 'subscribe', topic: '/cathedral/events' },
      { action: 'subscribe', topic: '/signal/phi' },
      { action: 'subscribe', topic: '/coherence/dsa' },
      { action: 'subscribe', topic: '/arkhe/evidence' },
      { action: 'subscribe', topic: '/arkhe/gate' },
      { action: 'subscribe', topic: '/arkhe/replication' },
      // Replay history
      { action: 'history', topic: '/cathedral/stats', limit: 5 },
      { action: 'history', topic: '/coherence/dsa', limit: 3 },
      { action: 'history', topic: '/signal/phi', limit: 3 },
      { action: 'history', topic: '/arkhe/evidence', limit: 10 },
      { action: 'history', topic: '/arkhe/replication', limit: 10 },
    ];
    subs.forEach(s => {
      try { socket.send(JSON.stringify(s)); } catch (e) {}
    });
    clearInterval(probeTimer);
    function probe(){
      if(socket!==ws || socket.readyState!==WebSocket.OPEN)return;
      if(probeStartedAt!==null && performance.now()-probeStartedAt>15000){socket.close(4000,'Health probe timeout');return;}
      if(probeStartedAt===null){probeStartedAt=performance.now();socket.send(JSON.stringify({action:'status'}));}
    }
    probe();probeTimer=setInterval(probe,10000);
  };

  ws.onmessage = (evt) => {
    if(socket!==ws)return;
    try {
      const msg = parseFrame(evt.data);
      const prevState = connectionMachine.state;
      const now = Date.now();
      const frameMeta = msg.type === 'signal' && msg.data
        ? { topic: msg.data.topic, metric: msg.data.metric, timestamp: msg.data.timestamp || null }
        : { topic: null, metric: null, timestamp: null };
      connectionMachine.transition({
        type: 'FRAME_RECEIVED',
        now,
        frameType: msg.type,
        ...frameMeta,
      });
      if(msg.type==='status'&&probeStartedAt!==null){
        const rtt=performance.now()-probeStartedAt;probeStartedAt=null;
        state.latencySamples.push(rtt);if(state.latencySamples.length>60)state.latencySamples.shift();
        const connLatencyEl = document.getElementById('connLatency');
        if (connLatencyEl) connLatencyEl.textContent=`· RTT ${Math.round(rtt)}ms`;
      }
      if (prevState !== connectionMachine.state) {
        updateConnectionUI();
        renderGateObservation();
      }
      if (msg.type === 'status') updateStatus(msg);
      else if (msg.type === 'goal_shift') recordGoalShiftMarker(msg.data);
      else if (msg.type === 'signal') updateSignal(msg.data);
      else if (msg.type === 'history') updateHistory(msg);
      else if(msg.type==='error'){const errText=localizeBusError(msg.message,translateIfLoaded);addLog(errText,'error');toast(errText,'error');}
    } catch (e) {
      // Ignore malformed messages, but log
      const errText = localizeFrameError(e, translateIfLoaded);
      addLog(translateIfLoaded('chladni.runtime.log_malformed', { error: errText }) || `Mensagem malformada: ${errText}`, 'error');
    }
  };

  ws.onerror = () => {
    addLog(t('chladni.runtime.log_ws_error'), 'error');
  };

  ws.onclose = (evt) => {
    if(socket!==ws)return;
    clearTimeout(connectDeadline);clearInterval(probeTimer);probeStartedAt=null;
    const code = evt && typeof evt.code === 'number' ? evt.code : null;
    connectionMachine.transition({ type: 'SOCKET_CLOSE', now: Date.now(), code });
    updateConnectionUI();renderGateObservation();
    if(!connectionMachine.intentionalClose){addLog(t('chladni.runtime.log_disconnected', { code }), 'warn');scheduleReconnect();}
  };
}

function scheduleReconnect(reason) {
  clearTimeout(reconnectTimer);
  const snapshot = connectionMachine.transition({ type: 'SCHEDULE_RECONNECT', now: Date.now(), reason });
  updateConnectionUI();
  if (snapshot.intentionalClose || snapshot.nextRetryDelayMs === null) return;
  if (reason) addLog(t('chladni.runtime.log_reconnect_in', { seconds: snapshot.nextRetryDelayMs / 1000, reason }), 'warn');
  reconnectTimer = setTimeout(connect, snapshot.nextRetryDelayMs);
}

let lastAnnouncedConnText = '';
function updateDegradationBanner(snapshot) {
  const banner = document.getElementById('degradationBanner');
  if (!banner) return;
  const degraded = StreamConnectionStateMachine.isDegraded(snapshot);
  banner.hidden = !degraded;
  banner.setAttribute('data-connection-state', snapshot.state);
  banner.setAttribute('data-degraded', degraded ? 'true' : 'false');

  const titleEl = document.getElementById('degradationBannerTitle');
  const detailEl = document.getElementById('degradationBannerDetail');
  const titleText = translateIfLoaded('chladni.degradation.banner_title') || 'DADOS CONGELADOS / DEGRADADO';
  if (titleEl) titleEl.textContent = titleText;

  if (!degraded) {
    if (detailEl) detailEl.textContent = '';
    return;
  }

  const lastFrame = snapshot.lastValidFrame
    ? (translateIfLoaded('chladni.degradation.last_frame_at', { time: formatBrClock(snapshot.lastValidFrame.receivedAt) })
      || `Último quadro válido às ${formatBrClock(snapshot.lastValidFrame.receivedAt)}.`)
    : (translateIfLoaded('chladni.degradation.last_frame_none') || 'Nenhum quadro válido recebido ainda.');

  let detailText = '';
  if (snapshot.state === STREAM_STATES.STALE) {
    detailText = translateIfLoaded('chladni.degradation.detail_stale', { lastFrame })
      || `Telemetria sem atualização recente (prazo de frescor expirado). ${lastFrame} Controles mutáveis desabilitados até retomada verificada.`;
  } else if (snapshot.state === STREAM_STATES.RECONNECTING) {
    const attempts = Math.max(1, snapshot.reconnectAttempts);
    detailText = translateIfLoaded('chladni.degradation.detail_reconnecting', { attempts, lastFrame })
      || `Reconectando ao barramento Telegraph (tentativa ${attempts}). ${lastFrame} Controles mutáveis desabilitados até reconexão verificada.`;
  } else {
    detailText = translateIfLoaded('chladni.degradation.detail_disconnected', { lastFrame })
      || `Fluxo Telegraph desconectado — modo degradado. ${lastFrame} Controles mutáveis desabilitados até reconexão verificada.`;
  }
  if (detailEl) detailEl.textContent = detailText;
}

function updateConnectionUI() {
  const snapshot = connectionMachine.getSnapshot();
  const canMutate = StreamConnectionStateMachine.canMutate(snapshot);
  document.querySelectorAll('[data-control]').forEach((button) => {
    button.disabled = !canMutate;
    button.setAttribute('aria-disabled', canMutate ? 'false' : 'true');
  });
  updateDegradationBanner(snapshot);
  applyChartStaleState();

  const dot = document.getElementById('connDot');
  const label = document.getElementById('connLabel');
  const latencyEl = document.getElementById('connLatency');
  if (latencyEl) {
    if (snapshot.state === STREAM_STATES.STALE) {
      latencyEl.textContent = translateIfLoaded('chladni.runtime.stale_data') || '· dados antigos';
    } else if (snapshot.state !== STREAM_STATES.CONNECTED) {
      latencyEl.textContent = '';
    }
  }
  if (!dot || !label) return;
  dot.className = 'status-dot ' + (
    snapshot.state === STREAM_STATES.CONNECTED ? 'active'
      : snapshot.state === STREAM_STATES.STALE ? 'stale'
        : snapshot.state === STREAM_STATES.RECONNECTING ? 'reconnecting'
          : 'degraded'
  );
  const nextLabel = {
    [STREAM_STATES.CONNECTED]: translateIfLoaded('common.connected') || 'Conectado',
    [STREAM_STATES.STALE]: translateIfLoaded('chladni.runtime.conn_stale') || 'Dados congelados (obsoleto)',
    [STREAM_STATES.RECONNECTING]: translateIfLoaded('chladni.runtime.conn_reconnecting', { attempts: snapshot.reconnectAttempts })
      || `Reconectando (${snapshot.reconnectAttempts})`,
    [STREAM_STATES.DISCONNECTED_DEGRADED]: translateIfLoaded('chladni.runtime.conn_degraded') || 'Desconectado (degradado)',
  }[snapshot.state] || snapshot.state;
  if (nextLabel !== lastAnnouncedConnText) {
    lastAnnouncedConnText = nextLabel;
    label.textContent = nextLabel;
  }
}

// ═══════════════════════════════════════════════════════════════
// SIGNAL HANDLERS
// ═══════════════════════════════════════════════════════════════
function updateStatus(msg) {
  if (!Array.isArray(msg.topics)) return;
  const topicCount = msg.topics.length;
  document.getElementById('topicCount').textContent = topicCount;
  const topicsList = document.getElementById('topicsList');
  const topicNodes = msg.topics.map((topic) => {
    const item = document.createElement('div');
    item.className = 'topic-item';

    const nameEl = document.createElement('span');
    nameEl.className = 'name';
    nameEl.textContent = topic.topic == null ? '' : String(topic.topic);
    item.appendChild(nameEl);

    const countEl = document.createElement('span');
    countEl.className = 'count';
    countEl.textContent = `${topic.subscribers || 0} subs | ${topic.signalCount || 0} sigs`;
    item.appendChild(countEl);

    if (topic.lastSignal) {
      const lastValueEl = document.createElement('span');
      lastValueEl.className = 'last-value';
      const metric = topic.lastSignal.metric == null ? '' : String(topic.lastSignal.metric);
      const formattedValue = typeof topic.lastSignal.value === 'number'
        ? topic.lastSignal.value.toFixed(3)
        : (topic.lastSignal.value == null ? '' : String(topic.lastSignal.value));
      lastValueEl.textContent = `${metric}=${formattedValue}`;
      item.appendChild(lastValueEl);
    }

    return item;
  });
  topicsList.replaceChildren(...topicNodes);
  for(const topic of msg.topics){if(topic.lastSignal && !replayedTopics.has(topic.topic)){replayedTopics.add(topic.topic);if(replayedTopics.size>100)replayedTopics.delete(replayedTopics.values().next().value);updateSignal(topic.lastSignal);}}
  const chainBlocks = msg.topics.reduce((s, t) => s + (t.signalCount || 0), 0);
  const chainBlocksEl = document.getElementById('chainBlocks');
  if (chainBlocksEl) chainBlocksEl.textContent = chainBlocks;
  const chainValid = document.getElementById('chainValid');
  if (chainValid) {
    chainValid.textContent = msg.chainValid ? t('chladni.runtime.chain_valid') : t('chladni.runtime.chain_invalid');
    chainValid.style.color = msg.chainValid ? 'var(--success)' : 'var(--danger)';
  }
  const chainStatus = document.getElementById('chainStatus');
  if (chainStatus) {
    chainStatus.textContent = topicCount > 0 ? t('chladni.runtime.chain_active') : t('chladni.runtime.chain_standby');
    chainStatus.style.color = topicCount > 0 ? 'var(--success)' : 'var(--warning)';
  }
}

function updateSignal(data, doc = typeof document !== 'undefined' ? document : null) {
  if (!data || typeof data !== 'object' || !data.topic) return;
  const signalTs = data.timestamp ? Date.parse(data.timestamp) : NaN;
  const sampleTs = Number.isSafeInteger(signalTs) && signalTs >= 0 ? signalTs : Date.now();
  if (data.metric === 'goal_shift') {
    recordGoalShiftMarker(data.value, doc);
    return;
  }
  const val = typeof data.value === 'number' ? data.value.toFixed(4) :
    (typeof data.value === 'object' ? JSON.stringify(data.value) : String(data.value));
  if (log) {
    addLog(`${data.source || '?'} → ${data.topic}: ${data.metric}=${val}`, '', {
      topic: data.topic,
      source: data.source || '',
      metric: data.metric || '',
      payload: data,
    });
  }

  switch (data.topic) {
    case '/cathedral/stats':
      handleCathedralStats(data, doc, sampleTs);
      break;
    case '/coherence/dsa':
      if (data.metric === 'rTeam' || data.metric === 'r_dsa') {
        const r = typeof data.value === 'number' ? data.value : 0.5;
        viz.r = r;
        const rDsaEl = doc?.getElementById?.('rDSA');
        if (rDsaEl) rDsaEl.textContent = r.toFixed(4);
        const topicDsaEl = doc?.getElementById?.('topicDSA');
        if (topicDsaEl) {
          topicDsaEl.textContent = t('chladni.runtime.dsa_origin', {
            value: r.toFixed(4),
            origin: data.timestamp ? new Date(data.timestamp).toLocaleTimeString('pt-BR') : t('chladni.runtime.no_timestamp'),
          });
        }
        pushTimelineSample(state.dsaHistory, r, sampleTs);
        renderEpisodeTimeline(doc?.getElementById?.('dsaSparkline'), state.dsaHistory, { min: 0, max: 1, doc });
      }
      break;
    case '/signal/phi':
      if (data.metric === 'phiInterop' || data.metric === 'phi') {
        if (typeof data.value === 'number') {
          viz.phi = data.value;
          const phiEl = doc?.getElementById?.('phiInterop');
          if (phiEl) phiEl.textContent = data.value.toFixed(4);
          const phiUpdEl = doc?.getElementById?.('phiUpdated');
          if (phiUpdEl) {
            phiUpdEl.textContent = t('chladni.runtime.phi_origin', {
              origin: data.timestamp ? new Date(data.timestamp).toLocaleTimeString('pt-BR') : t('chladni.runtime.no_timestamp'),
            });
          }
          pushTimelineSample(state.phiHistory, data.value, sampleTs);
          renderEpisodeTimeline(doc?.getElementById?.('phiSparkline'), state.phiHistory, { min: 0, max: 1, doc });
        }
      }
      break;
    case '/arkhe/evidence':
      handleEvidenceSignal(data);
      break;
    case '/arkhe/gate':
      handleGateSignal(data);
      break;
    case '/arkhe/replication':
      handleReplicationSignal(data);
      break;
    case '/cathedral/events':
      handleCathedralEvent(data, doc);
      break;
    case '/cathedral/control':
      if (data.metric && data.metric.endsWith('_response')) {
        const respDiv = document.getElementById('controlResponse');
        const text = typeof data.value === 'object' ? JSON.stringify(data.value, null, 2) : String(data.value);
        respDiv.replaceChildren();
        const copy=document.createElement('button');copy.id='copyResponse';copy.textContent=`📋 ${t('common.copy')}`;copy.addEventListener('click',copyResponse);
        const label=document.createElement('div');label.textContent=data.metric+':';
        const pre=document.createElement('pre');pre.textContent=text;respDiv.append(copy,label,pre);
      }
      break;
  }
}

function handleCathedralStats(data, doc = typeof document !== 'undefined' ? document : null, sampleTs = Date.now()) {
  const m = data.metric, v = data.value;
  const el = (id) => doc?.getElementById?.(id);

  // Handle both individual metrics and bundled cycle_stats
  if (m === 'cycle_stats' && v && typeof v === 'object') {
    renderStats(v, doc, sampleTs);
    return;
  }

  switch (m) {
    case 'cycle_count':
      el('cathCycle').textContent = v;
      el('cathCycle').className = 'value green';
      break;
    case 'route':
      el('cathRoute').textContent = String(v).toUpperCase();
      el('cathRoute').className = 'value ' + (v === 'fast' ? 'green' : 'yellow');
      break;
    case 'confidence':
      renderStats({ confidence: v }, doc, sampleTs);
      break;
    case 'latency_ms':
      renderStats({ latency_ms: v }, doc, sampleTs);
      break;
    case 'prompt_version':
      el('cathPromptVersion').textContent = 'v' + v;
      break;
    case 'safety_approved':
      renderStats({ safety_approved: v }, doc, sampleTs);
      break;
    case 'safety_reason':
      el('cathSafetyReason').textContent = v;
      break;
    case 'identity_confidence':
      renderStats({ identity_confidence: v }, doc, sampleTs);
      break;
    case 'identity_verified':
      renderStats({ identity_verified: v }, doc, sampleTs);
      break;
    case 'identity_ttl':
      el('identityTTL').textContent = v + 's';
      break;
    case 'execution_attestations':
      el('execCount').textContent = v;
      break;
    case 'r2':
      renderStats({ r2: v }, doc, sampleTs);
      break;
    case 'r_dsa':
      renderStats({ r_dsa: v }, doc, sampleTs);
      break;
    case 'threat_level':
      renderStats({ threat_level: v }, doc, sampleTs);
      break;
    case 'orchestrator_status':
      renderStats({ orchestrator_status: v }, doc, sampleTs);
      break;
    case 'multiplicity_ambiguity':
      renderStats({ multiplicity_ambiguity: v }, doc, sampleTs);
      break;
    case 'multiplicity_discrepancy':
      renderStats({ multiplicity_discrepancy: v }, doc, sampleTs);
      break;
    case 'multiplicity_rashomon_capacity':
      renderStats({ multiplicity_rashomon_capacity: v }, doc, sampleTs);
      break;
    case 'biometric_status':
      renderStats({ biometric_status: v }, doc, sampleTs);
      break;
    case 'deadman_active':
      renderStats({ deadman_active: v }, doc, sampleTs);
      break;
    case 'contingency_status':
      renderStats({ contingency_status: v }, doc, sampleTs);
      break;
    case 'ood_recovery':
    case 'oodRecovery':
      applyOodRecoveryMetric(state, v);
      renderOodRecoveryPanel(state.oodRecovery);
      break;
  }
}

function handleEvidenceSignal(data) {
  const m = data.metric, v = data.value;
  const el = (id) => document.getElementById(id);
  switch (m) {
    case 'evidence_count':
      state.evidence.count = v;
      el('evidenceCount').textContent = v;
      break;
    case 'evidence_verified':
      if (Number.isSafeInteger(state.evidence.count) && state.evidence.count > 0 && v <= state.evidence.count) {
        applyOodRecoveryMetric(state, {
          ...state.oodRecovery,
          nominalSuccessRate: v / state.evidence.count,
        });
        renderOodRecoveryPanel(state.oodRecovery);
      }
      break;
    case 'ood_recovery':
    case 'oodRecovery':
      applyOodRecoveryMetric(state, v);
      renderOodRecoveryPanel(state.oodRecovery);
      break;
    case 'evidence_pending':
      state.evidence.pending = v;
      el('evidencePending').textContent = v;
      break;
    case 'evidence_rejected':
      state.evidence.rejected = v;
      el('evidenceRejected').textContent = v;
      break;
    case 'wer_count':
      state.evidence.werCount = v;
      el('werCount').textContent = v;
      break;
    case 'wer_last_hash':
      state.evidence.lastHash = v;
      el('werLastHash').textContent = v;
      el('werLastHash').title=v;
      break;
    case 'wer_linked':
      state.evidence.linked = v;
      el('werLinked').textContent = v ? t('chladni.runtime.wer_linked_yes') : t('chladni.runtime.wer_linked_no');
      el('werLinked').style.color = v ? 'var(--success)' : 'var(--danger)';
      break;
    case 'mmr_root':
      state.evidence.mmrRoot = v;
      el('mmrRoot').textContent = v;
      el('mmrRoot').title=v;
      break;
    case 'mmr_leaves':
      state.evidence.mmrLeaves = v;
      el('mmrLeaves').textContent = v;
      renderMmrTree(document.getElementById('mmr-canvas'), v);
      break;
    case 'mmr_profile':
      el('mmrProfile').textContent = v;
      break;
    case 'replication_diff':
    case 'replication_run':
      handleReplicationSignal(data);
      break;
  }
}

function renderGateObservation(){
  const fresh=connectionMachine.state===STREAM_STATES.CONNECTED && state.gate.updatedAt>0 && Date.now()-state.gate.updatedAt<30000;
  const indicator=document.getElementById('failClosedIndicator');indicator.classList.toggle('fail-closed',!fresh || ['FAIL_CLOSED','REJECTED','DENIED'].includes(state.gate.status));
  document.getElementById('gateStatus').textContent=fresh?t('chladni.runtime.gate_reported', { status: state.gate.status }):t('chladni.runtime.gate_unknown');
  indicator.querySelector('span:last-child').textContent=fresh?t('chladni.runtime.gate_fresh_indicator'):t('chladni.runtime.gate_stale_indicator');
  document.getElementById('gateReason').textContent=fresh?state.gate.reason:t('chladni.runtime.gate_stale_reason');
}
function handleGateSignal(data) {
  if(data.metric==='gate_status'){state.gate.status=data.value;state.gate.updatedAt=Date.now();}
  if(data.metric==='gate_reason')state.gate.reason=data.value;
  renderGateObservation();
}

function handleCathedralEvent(data, doc = typeof document !== 'undefined' ? document : null) {
  const m = data.metric, v = data.value;
  if (m === 'goal_shift') {
    recordGoalShiftMarker(v, doc);
    return;
  }
  if (m === 'execution_attestation' && v) {
    if (v.id) document.getElementById('lastExecId').textContent = v.id;
    if (v.policy_compliant !== undefined) {
      const el = document.getElementById('lastExecCompliance');
      el.textContent = v.policy_compliant ? t('chladni.runtime.exec_compliant') : t('chladni.runtime.exec_noncompliant');
      el.style.color = v.policy_compliant ? 'var(--success)' : 'var(--danger)';
    }
  }
  if (m === 'multiplicity_attestation' && v) {
    if (v.ambiguity !== undefined) document.getElementById('multAmbiguity').textContent = v.ambiguity.toFixed(4);
    if (v.discrepancy !== undefined) document.getElementById('multDiscrepancy').textContent = v.discrepancy.toFixed(4);
    if (v.rashomon_capacity !== undefined) document.getElementById('multRashomon').textContent = v.rashomon_capacity.toFixed(4);
    if (v.passed !== undefined) {
      const el = document.getElementById('multStatus');
      el.textContent = v.passed ? t('chladni.runtime.mult_passed') : t('chladni.runtime.mult_failed');
      el.style.color = v.passed ? 'var(--success)' : 'var(--danger)';
    }
  }
  if (m === 'identity_attestation' && v) {
    if (v.confidence !== undefined) {
      const pct = (v.confidence * 100).toFixed(1);
      document.getElementById('identityConfidence').textContent = pct + '%';
      document.getElementById('identityBar').style.transform = `scaleX(${Math.max(0, Math.min(1, Number(v.confidence) || 0))})`;
    }
    if (v.passed !== undefined) {
      const el = document.getElementById('identityVerified');
      el.textContent = v.passed ? t('chladni.runtime.identity_yes') : t('chladni.runtime.identity_no');
      el.style.color = v.passed ? 'var(--success)' : 'var(--danger)';
    }
    if (v.tpm_anchor) {
      const tpm = v.tpm_anchor;
      const el = document.getElementById('identityTpm');
      if (tpm.available && tpm.fingerprint) {
        el.textContent = t('chladni.runtime.tpm_reported', { fingerprint: tpm.fingerprint.substring(0, 12) });
        el.style.color = 'var(--success)';
      } else {
        el.textContent = t('chladni.runtime.tpm_unsealed');
        el.style.color = 'var(--danger)';
      }
    }
    // Hardware attestation badge — semantic CSS classes for WCAG AA contrast in both themes
    const badge = document.getElementById('identityHwBadge');
    if (badge && v.tpm_signature_verified === true && v.tpm_signature) {
      badge.textContent = t('chladni.runtime.hw_badge_sig');
      badge.className = 'hw-badge verified';
    } else if (badge && v.tpm_anchor && v.tpm_anchor.available) {
      badge.textContent = t('chladni.runtime.hw_badge_reported');
      badge.className = 'hw-badge reported';
    } else if (badge) {
      badge.textContent = t('chladni.runtime.hw_badge_none');
      badge.className = 'hw-badge missing';
    }
  }
  if (m === 'security_event' && v && v.details) {
    addLog(t('chladni.runtime.log_security_event', { details: v.details }), 'warn');
  }
}

// ═══════════════════════════════════════════════════════════════
// COMPARADOR LADO A LADO DE REPLICAÇÃO INDEPENDENTE + NÃO-COI
// ═══════════════════════════════════════════════════════════════
function trReplication(key, fallback, params, lookup) {
  const fn = typeof lookup === 'function' ? lookup : translateIfLoaded;
  const found = fn ? fn(key, params) : null;
  if (found) return found;
  let out = fallback;
  if (params) {
    for (const [k, v] of Object.entries(params)) {
      out = out.replaceAll(`{${k}}`, String(v));
    }
  }
  return out;
}

function formatUsd(value) {
  if (typeof value !== 'number' || !Number.isFinite(value)) return '—';
  const sign = value > 0 ? '+' : value < 0 ? '-' : '';
  return `${sign}US$ ${Math.abs(value).toFixed(4)}`;
}

function formatPlainUsd(value) {
  if (typeof value !== 'number' || !Number.isFinite(value)) return '—';
  return `US$ ${value.toFixed(4)}`;
}

function formatDurationMs(value, signed = false) {
  if (typeof value !== 'number' || !Number.isFinite(value)) return '—';
  const sign = signed ? (value > 0 ? '+' : value < 0 ? '-' : '') : '';
  return `${sign}${Math.round(Math.abs(value))} ms`;
}

export function formatReplicationDiffViewModel(inputState, lookup) {
  const panelState = inputState instanceof ReplicationDiffPanelState
    ? inputState
    : new ReplicationDiffPanelState(inputState || {});
  const threshold = panelState.maxMetricDivergence ?? DEFAULT_MAX_METRIC_DIVERGENCE;
  const thresholdText = threshold.toFixed(4);

  let coiStatus = 'missing';
  let coiLabel = trReplication('chladni.replication.coi_missing', 'Declaração não-COI ausente (fail-closed)', null, lookup);
  if (panelState.nonCoiAttested === true && panelState.nonCoiStatus === 'VERIFIED') {
    coiStatus = 'verified';
    coiLabel = trReplication('chladni.replication.coi_verified', 'Declaração não-COI verificada', null, lookup);
  } else if (panelState.nonCoiReason === 'circular_evaluator') {
    coiStatus = 'unverified';
    coiLabel = trReplication('chladni.replication.coi_circular', 'Declaração não-COI rejeitada — mesmo avaliador (fail-closed)', null, lookup);
  } else if (panelState.nonCoiStatus === 'UNVERIFIED') {
    coiStatus = 'unverified';
    coiLabel = trReplication('chladni.replication.coi_unverified', 'Declaração não-COI não verificada (fail-closed)', null, lookup);
  }

  const cd = panelState.costDelta || {};
  const costLabel = trReplication('chladni.replication.cost_delta_label', 'Delta de custo computacional', null, lookup);
  let costSummaryText = `${costLabel}: ${trReplication('chladni.replication.cost_unavailable', 'Custo indisponível', null, lookup)}`;
  if (cd.deltaUsd !== null && cd.deltaUsd !== undefined) {
    const pctPart = typeof cd.deltaRatio === 'number' && Number.isFinite(cd.deltaRatio)
      ? ` (${cd.deltaRatio >= 0 ? '+' : ''}${(cd.deltaRatio * 100).toFixed(1)}%)`
      : '';
    const timePart = cd.deltaComputeMs !== null && cd.deltaComputeMs !== undefined
      ? ` · Tempo: ${formatDurationMs(cd.originalComputeMs)} vs ${formatDurationMs(cd.independentComputeMs)} (${formatDurationMs(cd.deltaComputeMs, true)})`
      : '';
    costSummaryText = `${costLabel}: ${formatPlainUsd(cd.originalCostUsd)} → ${formatPlainUsd(cd.independentCostUsd)} (${formatUsd(cd.deltaUsd)}${pctPart})${timePart}`;
  } else if (cd.deltaComputeMs !== null && cd.deltaComputeMs !== undefined) {
    costSummaryText = `${costLabel}: Tempo ${formatDurationMs(cd.originalComputeMs)} → ${formatDurationMs(cd.independentComputeMs)} (${formatDurationMs(cd.deltaComputeMs, true)})`;
  }

  const missingText = trReplication('chladni.replication.missing_seed_value', 'ausente', null, lookup);
  const rows = panelState.seedDivergences.map((entry) => ({
    seed: entry.seed,
    metric: entry.metric,
    originalText: entry.originalValue !== null ? entry.originalValue.toFixed(4) : missingText,
    independentText: entry.independentValue !== null ? entry.independentValue.toFixed(4) : missingText,
    divergenceText: entry.divergence !== null ? entry.divergence.toFixed(4) : missingText,
    exceedsPolicy: entry.exceedsPolicy,
    policyText: entry.exceedsPolicy
      ? trReplication('chladni.replication.policy_exceeded', `Acima do limiar (>${thresholdText})`, { threshold: thresholdText }, lookup)
      : trReplication('chladni.replication.policy_ok', `Dentro da política (≤${thresholdText})`, { threshold: thresholdText }, lookup),
  }));

  const exceedingCount = rows.filter((r) => r.exceedsPolicy).length;
  let policySummaryText = trReplication(
    'chladni.replication.awaiting_runs',
    'Aguardando execução original e replicação independente de terceiros para comparação por seed.',
    null,
    lookup,
  );
  let policySummaryClass = 'replication-policy-summary';
  if (rows.length > 0) {
    if (exceedingCount > 0) {
      policySummaryText = trReplication(
        'chladni.replication.policy_summary_fail',
        `${exceedingCount} seed(s) acima do limiar maxMetricDivergence (${thresholdText})`,
        { count: exceedingCount, threshold: thresholdText },
        lookup,
      );
      policySummaryClass = 'replication-policy-summary policy-violation';
    } else {
      policySummaryText = trReplication(
        'chladni.replication.policy_summary_ok',
        `Todas as seeds dentro do limiar maxMetricDivergence (${thresholdText})`,
        { threshold: thresholdText },
        lookup,
      );
      policySummaryClass = 'replication-policy-summary policy-ok';
    }
  }

  return {
    state: panelState,
    thresholdText,
    coiStatus,
    coiLabel,
    nonCoiAttested: panelState.nonCoiAttested,
    costSummaryText,
    policySummaryText,
    policySummaryClass,
    exceedingCount,
    rows,
  };
}

export function renderReplicationDiffPanel(inputState = state.replicationDiff, rootEl = null, lookup = null) {
  const vm = formatReplicationDiffViewModel(inputState, lookup);
  const doc = rootEl?.ownerDocument || (typeof document !== 'undefined' ? document : null);
  const panel = rootEl || (doc ? doc.getElementById('replicationDiffPanel') : null);
  if (!panel || !doc) return vm;

  const badge = panel.querySelector ? panel.querySelector('#replicationCoiBadge') : doc.getElementById('replicationCoiBadge');
  if (badge) {
    badge.textContent = vm.coiLabel;
    badge.className = `coi-badge ${vm.coiStatus}`;
    badge.setAttribute('data-coi-status', vm.coiStatus);
    badge.setAttribute('data-non-coi-attested', vm.nonCoiAttested ? 'true' : 'false');
  }

  const body = panel.querySelector ? panel.querySelector('#replicationDiffBody') : doc.getElementById('replicationDiffBody');
  if (!body) return vm;

  const create = (tag, className, textContent) => {
    const el = doc.createElement(tag);
    if (className) el.className = className;
    if (textContent !== undefined) el.textContent = textContent;
    return el;
  };

  const columns = create('div', 'replication-columns');
  const buildRunColumn = (role, titleKey, titleFallback, run) => {
    const box = create('div', 'replication-run-box');
    box.setAttribute('data-run-role', role);
    box.appendChild(create('h4', '', trReplication(titleKey, titleFallback, null, lookup)));
    if (!run) {
      box.appendChild(create('div', 'replication-run-meta', role === 'original'
        ? 'Aguardando execução original…'
        : 'Aguardando replicação independente…'));
      return box;
    }
    const runLabel = trReplication('chladni.replication.run_id_label', 'Execução:', null, lookup);
    const evalLabel = trReplication('chladni.replication.evaluator_label', 'Avaliador:', null, lookup);
    const meta = create(
      'div',
      'replication-run-meta',
      `${runLabel} ${run.runId} · ${evalLabel} ${run.evaluator || 'não informado'} · Custo: ${formatPlainUsd(run.totalCostUsd)} · Tempo: ${formatDurationMs(run.computeTimeMs)}`,
    );
    box.appendChild(meta);
    return box;
  };

  columns.appendChild(buildRunColumn('original', 'chladni.replication.original_column', 'Execução Original (Local)', vm.state.originalRun));
  columns.appendChild(buildRunColumn('independent', 'chladni.replication.independent_column', 'Replicação Independente (Terceiros)', vm.state.independentRun));

  const costEl = create('div', 'replication-cost-summary', vm.costSummaryText);
  costEl.id = 'replicationCostSummary';

  const policyEl = create('div', vm.policySummaryClass, vm.policySummaryText);
  policyEl.id = 'replicationPolicySummary';
  policyEl.setAttribute('data-policy-violation', vm.exceedingCount > 0 ? 'true' : 'false');

  const children = [columns, costEl, policyEl];

  if (vm.rows.length > 0) {
    const tableWrap = create('div', 'replication-seed-table-wrap');
    const table = create('table', 'replication-seed-table');
    const thead = create('thead');
    const headerRow = create('tr');
    const headers = [
      trReplication('chladni.replication.col_seed', 'Seed', null, lookup),
      trReplication('chladni.replication.col_metric', 'Métrica', null, lookup),
      trReplication('chladni.replication.col_original', 'Original', null, lookup),
      trReplication('chladni.replication.col_independent', 'Replicação independente', null, lookup),
      trReplication('chladni.replication.col_divergence', 'Divergência', null, lookup),
      trReplication('chladni.replication.col_policy', 'Política', null, lookup),
    ];
    for (const h of headers) headerRow.appendChild(create('th', '', h));
    thead.appendChild(headerRow);
    table.appendChild(thead);

    const tbody = create('tbody');
    for (const row of vm.rows) {
      const tr = create('tr', row.exceedsPolicy ? 'divergence-exceeded' : 'divergence-ok');
      tr.setAttribute('data-seed', row.seed);
      tr.setAttribute('data-policy-violation', row.exceedsPolicy ? 'true' : 'false');
      tr.appendChild(create('td', '', row.seed));
      tr.appendChild(create('td', '', row.metric));
      tr.appendChild(create('td', '', row.originalText));
      tr.appendChild(create('td', '', row.independentText));
      tr.appendChild(create('td', 'divergence-cell', row.divergenceText));
      tr.appendChild(create('td', 'policy-cell', row.policyText));
      tbody.appendChild(tr);
    }
    table.appendChild(tbody);
    tableWrap.appendChild(table);
    children.push(tableWrap);
  }

  body.replaceChildren(...children);
  return vm;
}

export function updateReplicationDiff(payload, rootEl = null, lookup = null) {
  state.replicationDiff = payload instanceof ReplicationDiffPanelState
    ? payload
    : new ReplicationDiffPanelState(payload || {});
  renderReplicationDiffPanel(state.replicationDiff, rootEl, lookup);
  return state.replicationDiff;
}

export function getReplicationDiffState() {
  return state.replicationDiff;
}

export function handleReplicationSignal(data) {
  if (!data || typeof data !== 'object') return state.replicationDiff;
  const { metric, value } = data;
  if (metric === 'replication_diff' && value && typeof value === 'object') {
    return updateReplicationDiff(value);
  }
  if (metric === 'replication_run' && value && typeof value === 'object') {
    const role = value.role === 'independent' ? 'independent' : 'original';
    const current = state.replicationDiff;
    return updateReplicationDiff({
      originalRun: role === 'original' ? value : current.originalRun,
      independentRun: role === 'independent' ? value : current.independentRun,
      maxMetricDivergence: value.maxMetricDivergence ?? current.maxMetricDivergence,
    });
  }
  return state.replicationDiff;
}

function updateHistory(msg) {
  if (!msg || !Array.isArray(msg.signals)) return;
  let updatedReplication = false;
  msg.signals.forEach(s => {
    if (!s || !s.topic) return;
    if (s.topic === '/arkhe/replication' || s.metric === 'replication_diff' || s.metric === 'replication_run') {
      handleReplicationSignal(s);
      updatedReplication = true;
      return;
    }
    updateSignal(s);
  });
  if (updatedReplication) renderReplicationDiffPanel(state.replicationDiff);
}

function renderStats(s, doc = typeof document !== 'undefined' ? document : null, sampleTs = Date.now()) {
  if (!s || typeof s !== 'object') return;
  const el = (id) => doc?.getElementById?.(id);
  if (s.cycle !== undefined && s.cycle !== null) {
    el('cathCycle').textContent = s.cycle;
    el('cathCycle').className = 'value green';
  }
  if (s.route) {
    el('cathRoute').textContent = String(s.route).toUpperCase();
    el('cathRoute').className = 'value ' + (s.route === 'fast' ? 'green' : 'yellow');
  }
  if (s.confidence !== undefined && s.confidence !== null) {
    const pct = (s.confidence * 100).toFixed(1);
    el('cathConfidence').textContent = pct + '%';
    el('cathConfidence').className = 'value ' + (s.confidence > 0.7 ? 'green' : s.confidence > 0.4 ? 'yellow' : 'red');
    el('confBar').style.transform = `scaleX(${Math.max(0, Math.min(1, Number(s.confidence) || 0))})`;
    el('confBar').style.background = s.confidence > 0.7 ? 'var(--success)' : s.confidence > 0.4 ? 'var(--warning)' : 'var(--danger)';
    pushTimelineSample(state.confHistory, s.confidence, sampleTs);
    renderEpisodeTimeline(el('confSparkline'), state.confHistory, { min: 0, max: 1, doc });
  }
  if (s.latency_ms !== undefined && s.latency_ms !== null) {
    if (el('cathLatency')) {
      el('cathLatency').textContent = s.latency_ms + 'ms';
      el('cathLatency').className = 'value ' + (s.latency_ms < 50 ? 'green' : s.latency_ms < 200 ? 'yellow' : 'red');
    }
    pushTimelineSample(state.latencyHistory, s.latency_ms, sampleTs);
    renderEpisodeTimeline(el('latencySparkline'), state.latencyHistory, { invertColor: true, doc });
  }
  if (s.safety_approved !== undefined) {
    el('cathSafety').textContent = s.safety_approved ? t('chladni.runtime.safety_approved') : t('chladni.runtime.safety_blocked');
    el('cathSafety').className = 'value ' + (s.safety_approved ? 'green' : 'red');
  }
  if (s.safety_reason) el('cathSafetyReason').textContent = s.safety_reason;
  if (s.prompt_version) el('cathPromptVersion').textContent = 'v' + s.prompt_version;
  if (s.phi_confidence !== undefined && s.phi_confidence !== null) {
    viz.phi = s.phi_confidence;
    el('phiInterop').textContent = s.phi_confidence.toFixed(4);
    pushTimelineSample(state.phiHistory, s.phi_confidence, sampleTs);
    renderEpisodeTimeline(el('phiSparkline'), state.phiHistory, { min: 0, max: 1, doc });
  }
  if (s.identity_confidence !== undefined && s.identity_confidence !== null) {
    const pct = (s.identity_confidence * 100).toFixed(1);
    el('identityConfidence').textContent = pct + '%';
    el('identityConfidence').className = 'value ' + (s.identity_confidence > 0.7 ? 'green' : s.identity_confidence > 0.4 ? 'yellow' : 'red');
    el('identityBar').style.transform = `scaleX(${Math.max(0, Math.min(1, Number(s.identity_confidence) || 0))})`;
    el('identityBar').style.background = s.identity_confidence > 0.7 ? 'var(--accent-2)' : s.identity_confidence > 0.4 ? 'var(--warning)' : 'var(--danger)';
  }
  if (s.identity_verified !== undefined) {
    el('identityVerified').textContent = s.identity_verified ? '✓' : '✖';
    el('identityVerified').style.color = s.identity_verified ? 'var(--success)' : 'var(--danger)';
  }
  if (s.identity_ttl !== undefined && s.identity_ttl !== null) {
    el('identityTTL').textContent = s.identity_ttl + 's';
  }
  if (s.execution_attestations !== undefined && s.execution_attestations !== null) {
    el('execCount').textContent = s.execution_attestations;
  }
  if (s.multiplicity_ambiguity !== undefined && s.multiplicity_ambiguity !== null) {
    el('multAmbiguity').textContent = s.multiplicity_ambiguity.toFixed(4);
    el('multAmbiguity').style.color = s.multiplicity_ambiguity < 0.3 ? 'var(--success)' : s.multiplicity_ambiguity < 0.5 ? 'var(--warning)' : 'var(--danger)';
  }
  if (s.multiplicity_discrepancy !== undefined && s.multiplicity_discrepancy !== null) {
    el('multDiscrepancy').textContent = s.multiplicity_discrepancy.toFixed(4);
    el('multDiscrepancy').style.color = s.multiplicity_discrepancy < 0.2 ? 'var(--success)' : s.multiplicity_discrepancy < 0.4 ? 'var(--warning)' : 'var(--danger)';
  }
  if (s.multiplicity_rashomon_capacity !== undefined && s.multiplicity_rashomon_capacity !== null) {
    el('multRashomon').textContent = s.multiplicity_rashomon_capacity.toFixed(4);
    el('multRashomon').style.color = s.multiplicity_rashomon_capacity < 0.4 ? 'var(--success)' : s.multiplicity_rashomon_capacity < 0.6 ? 'var(--warning)' : 'var(--danger)';
  }
  if (s.multiplicity_passed !== undefined) {
    el('multStatus').textContent = s.multiplicity_passed ? t('chladni.runtime.mult_stats_passed') : t('chladni.runtime.mult_stats_failed');
    el('multStatus').style.color = s.multiplicity_passed ? 'var(--success)' : 'var(--danger)';
  }
  if (s.biometric_status) {
    el('secBiometric').textContent = s.biometric_status;
    el('secBiometric').style.color = s.biometric_status === 'active' ? 'var(--success)' : 'var(--danger)';
  }
  if (s.deadman_active !== undefined) {
    el('secDeadman').textContent = s.deadman_active ? t('chladni.runtime.deadman_active') : t('chladni.runtime.deadman_inactive');
    el('secDeadman').style.color = s.deadman_active ? 'var(--danger)' : 'var(--text-dim)';
  }
  if (s.r2 !== undefined && s.r2 !== null) {
    el('cathR2').textContent = (s.r2 * 100).toFixed(2) + '%';
    el('cathR2Verdict').textContent = s.r2 > 0.9 ? t('chladni.runtime.r2_pass') : s.r2 > 0.7 ? t('chladni.runtime.r2_warn') : t('chladni.runtime.r2_fail');
    el('cathR2').className = 'value ' + (s.r2 > 0.9 ? 'green' : s.r2 > 0.7 ? 'yellow' : 'red');
  }
  if (s.r_dsa !== undefined && s.r_dsa !== null) {
    viz.r = s.r_dsa;
    el('rDSA').textContent = s.r_dsa.toFixed(4);
    el('topicDSA').textContent = t('chladni.runtime.dsa_latest', { value: s.r_dsa.toFixed(4) });
    pushTimelineSample(state.dsaHistory, s.r_dsa, sampleTs);
    renderEpisodeTimeline(el('dsaSparkline'), state.dsaHistory, { min: 0, max: 1, doc });
  }
  if (s.threat_level) {
    viz.threat = s.threat_level === 'CRITICAL' ? 1 : s.threat_level === 'ELEVATED' ? 0.5 : 0;
    el('secThreat').textContent = s.threat_level;
    el('secThreat').style.color = s.threat_level === 'CRITICAL' ? 'var(--danger)' : s.threat_level === 'ELEVATED' ? 'var(--warning)' : 'var(--success)';
  }
  if (s.contingency_status) {
    el('secContingency').textContent = s.contingency_status;
    el('secContingency').style.color = s.contingency_status === 'ACTIVE' ? 'var(--danger)' : 'var(--text-dim)';
  }
  if (s.orchestrator_status) {
    el('cathStatus').textContent = s.orchestrator_status;
    el('cathStatus').className = 'value ' + (s.orchestrator_status === 'NOMINAL' ? 'green' : s.orchestrator_status === 'DEGRADED' ? 'red' : 'yellow');
  }
  if (Object.prototype.hasOwnProperty.call(s, 'ood_recovery') || Object.prototype.hasOwnProperty.call(s, 'oodRecovery')) {
    applyOodRecoveryMetric(state, Object.prototype.hasOwnProperty.call(s, 'ood_recovery') ? s.ood_recovery : s.oodRecovery);
    renderOodRecoveryPanel(state.oodRecovery);
  }
}

// ═══════════════════════════════════════════════════════════════
// ANIMATION LOOP
// ═══════════════════════════════════════════════════════════════
let fpsAcc = 0, fpsLast = performance.now();
function animate() {
  const nowForFrame=performance.now();
  viz.time += 1;
  cur.r += (viz.r - cur.r) * 0.06;
  cur.phi += (viz.phi - cur.phi) * 0.06;
  cur.threat += (viz.threat - cur.threat) * 0.06;

  if (viz.mode === 'three' && threeRenderer) {
    threeUniforms.uTime.value = viz.time * 0.02;
    threeUniforms.uCoherence.value = cur.r;
    threeUniforms.uPhi.value = cur.phi;
    threeUniforms.uThreat.value = cur.threat;
    if (particles) {
      const positions=particles.geometry.attributes.position;
      for(let i=0;i<positions.count;i++){
        const d=(nowForFrame*0.012+i*4096/positions.count)%4096;
        const a=hilbertXY(Math.floor(d),64),b=hilbertXY((Math.floor(d)+1)%4096,64),f=d%1;
        const x=-1.05+((a[0]+(b[0]-a[0])*f)/63)*2.1;
        const y=-0.8+((a[1]+(b[1]-a[1])*f)/63)*1.6;
        const k=8+4*cur.r;
        const wave=Math.sin(k*x*Math.PI)*Math.cos(k*y*Math.PI*0.8)*Math.sin(viz.time*0.02);
        positions.setXYZ(i,x,y,wave*(0.05+0.18*cur.r)*(0.55+0.45*cur.phi)+0.035);
      }
      positions.needsUpdate=true;
    }
    threeRenderer.render(threeScene, threeCamera);
  } else if (viz.mode === '2d' && ctx2d) {
    drawChladni(viz.time, viz.r);
  }

  fpsAcc++;
  const now = performance.now();
  if (now - fpsLast >= 1000) {
    const el = document.getElementById('sceneFps');
    if (el) el.textContent = `| ${fpsAcc} fps`;
    const prevState = connectionMachine.state;
    connectionMachine.transition({ type: 'CHECK_FRESHNESS', now: Date.now() });
    if (prevState !== connectionMachine.state) {
      updateConnectionUI();
    }
    renderGateObservation();
    fpsAcc = 0;
    fpsLast = now;
  }
  animFrame = requestAnimationFrame(animate);
}

// ═══════════════════════════════════════════════════════════════
// KEYBOARD SHORTCUTS — opt-in toggle + Alt+Shift fallback (SC 2.1.4)
// ═══════════════════════════════════════════════════════════════
let shortcutsEnabled = false;
try {
  shortcutsEnabled = localStorage.getItem(SHORTCUTS_STORAGE_KEY) === 'true';
} catch (e) {
  shortcutsEnabled = false;
}

function syncShortcutToggleUI() {
  document.body.classList.toggle('shortcuts-disabled', !shortcutsEnabled);
  const btn = document.getElementById('shortcutToggle');
  const label = document.getElementById('shortcutToggleLabel');
  if (btn) {
    btn.setAttribute('aria-pressed', shortcutsEnabled ? 'true' : 'false');
    const ariaKey = shortcutsEnabled ? 'chladni.a11y.shortcuts_aria_on' : 'chladni.a11y.shortcuts_aria_off';
    const fallbackAria = shortcutsEnabled
      ? 'Atalhos de teclado de tecla única ligados; pressione para desligar'
      : 'Atalhos de teclado de tecla única desligados; ative para usar ou pressione Alt+Shift com a tecla';
    btn.setAttribute('aria-label', Object.prototype.hasOwnProperty.call(i18nMessages, ariaKey) ? t(ariaKey) : fallbackAria);
  }
  if (label) {
    const labelKey = shortcutsEnabled ? 'chladni.a11y.shortcuts_on' : 'chladni.a11y.shortcuts_off';
    label.textContent = Object.prototype.hasOwnProperty.call(i18nMessages, labelKey)
      ? t(labelKey)
      : (shortcutsEnabled ? 'Atalhos: Ligados' : 'Atalhos: Desligados');
  }
}

function toggleShortcuts() {
  shortcutsEnabled = !shortcutsEnabled;
  try {
    localStorage.setItem(SHORTCUTS_STORAGE_KEY, shortcutsEnabled ? 'true' : 'false');
  } catch (e) {}
  syncShortcutToggleUI();
}

// ═══════════════════════════════════════════════════════════════
// ACCESSIBLE MODALS — confirmation, shortcuts help, event inspect
// ═══════════════════════════════════════════════════════════════
const modalManager = new ModalManager();
let pendingControlConfirmation = null;
let activeInspectedEvent = null;

function resolveDoc(doc) {
  return doc || (typeof document !== 'undefined' ? document : null);
}

export function getModalState() {
  return {
    ...modalManager.getSnapshot(),
    pendingControl: pendingControlConfirmation
      ? { metric: pendingControlConfirmation.metric, value: pendingControlConfirmation.value }
      : null,
    inspectedEvent: activeInspectedEvent,
  };
}

export function closeActiveModal({ restoreFocus = true } = {}) {
  return modalManager.close({ restoreFocus });
}

export function renderShortcutsHelpTable(doc = null) {
  const targetDoc = resolveDoc(doc);
  if (!targetDoc) return;
  const tbody = targetDoc.getElementById('shortcutsHelpBody');
  if (!tbody) return;
  const rows = SHORTCUT_HELP_ITEMS.map((item) => {
    const tr = targetDoc.createElement('tr');
    const tdKey = targetDoc.createElement('td');
    const kbd = targetDoc.createElement('kbd');
    kbd.textContent = item.keys;
    tdKey.appendChild(kbd);
    const tdDesc = targetDoc.createElement('td');
    tdDesc.textContent = translateIfLoaded(item.descKey) || item.fallbackDesc;
    tr.append(tdKey, tdDesc);
    return tr;
  });
  tbody.replaceChildren(...rows);
}

export function openShortcutsHelpModal(trigger = null, doc = null) {
  const targetDoc = resolveDoc(doc);
  if (!targetDoc) return false;
  const modalEl = targetDoc.getElementById(MODAL_IDS.SHORTCUTS_HELP);
  if (!modalEl) return false;
  renderShortcutsHelpTable(targetDoc);
  const closeBtn = targetDoc.getElementById('shortcutsHelpClose');
  const fallbackTrigger = targetDoc.getElementById('shortcutHelpBtn');
  const resolvedTrigger = (trigger && trigger !== targetDoc.body) ? trigger : (fallbackTrigger || trigger);
  return modalManager.open(modalEl, {
    modalId: MODAL_IDS.SHORTCUTS_HELP,
    trigger: resolvedTrigger,
    initialFocus: closeBtn,
  });
}

export function openEventInspectModal(eventRecord, trigger = null, doc = null) {
  const targetDoc = resolveDoc(doc);
  if (!targetDoc || !eventRecord) return false;
  const modalEl = targetDoc.getElementById(MODAL_IDS.EVENT_INSPECT);
  if (!modalEl) return false;

  activeInspectedEvent = eventRecord;
  const setText = (id, val) => {
    const el = targetDoc.getElementById(id);
    if (el) el.textContent = val || '—';
  };
  setText('eventInspectTimestamp', eventRecord.timestamp || '—');
  setText('eventInspectType', eventRecord.eventType || eventRecord.kind || 'info');
  setText('eventInspectTopic', eventRecord.topic || '—');
  setText('eventInspectSource', eventRecord.source || '—');
  setText('eventInspectMetric', eventRecord.metric || '—');
  setText('eventInspectMessage', eventRecord.message || '—');

  const payloadEl = targetDoc.getElementById('eventInspectPayload');
  if (payloadEl) {
    const structuredPayload = {
      timestamp: eventRecord.timestamp || null,
      eventType: eventRecord.eventType || eventRecord.kind || 'info',
      topic: eventRecord.topic || null,
      source: eventRecord.source || null,
      metric: eventRecord.metric || null,
      message: eventRecord.message || '',
      payload: eventRecord.payload !== undefined ? eventRecord.payload : null,
    };
    payloadEl.textContent = formatEventPayloadJson(structuredPayload);
  }

  const closeBtn = targetDoc.getElementById('eventInspectClose');
  return modalManager.open(modalEl, {
    modalId: MODAL_IDS.EVENT_INSPECT,
    trigger: trigger || targetDoc.activeElement || null,
    initialFocus: closeBtn,
    onClose: () => {
      activeInspectedEvent = null;
    },
  });
}

export function copyEventInspectPayload(doc = null) {
  const targetDoc = resolveDoc(doc);
  const payloadEl = targetDoc?.getElementById?.('eventInspectPayload');
  if (!payloadEl) return;
  copyTextToClipboard(payloadEl.textContent || '');
}

export function requestControlExecution(metric, value = {}, trigger = null, { doc = null, executeControl = sendControl } = {}) {
  if (!requiresControlConfirmation(metric)) {
    executeControl(metric, value);
    return { confirmed: true, modalOpened: false };
  }
  const targetDoc = resolveDoc(doc);
  const modalEl = targetDoc?.getElementById?.(MODAL_IDS.CONFIRM_CONTROL);
  if (!modalEl) {
    return { confirmed: false, modalOpened: false };
  }
  const meta = getCriticalControlMeta(metric);
  const titleEl = targetDoc.getElementById('confirmControlTitle');
  const impactEl = targetDoc.getElementById('confirmControlImpact');
  const cmdEl = targetDoc.getElementById('confirmControlCommand');
  const cancelBtn = targetDoc.getElementById('confirmControlCancel');
  const confirmBtn = targetDoc.getElementById('confirmControlConfirm');

  if (titleEl) titleEl.textContent = translateIfLoaded(meta.titleKey) || meta.fallbackTitle;
  if (impactEl) impactEl.textContent = translateIfLoaded(meta.impactKey) || meta.fallbackImpact;
  if (cmdEl) cmdEl.textContent = metric;
  if (cancelBtn) cancelBtn.textContent = translateIfLoaded('chladni.modal.confirm_cancel') || 'Cancelar';
  if (confirmBtn) confirmBtn.textContent = translateIfLoaded(meta.confirmKey) || meta.fallbackConfirm;

  pendingControlConfirmation = { metric, value, executeControl };
  modalManager.open(modalEl, {
    modalId: MODAL_IDS.CONFIRM_CONTROL,
    trigger: trigger || targetDoc.activeElement || null,
    initialFocus: cancelBtn,
    onClose: () => {
      pendingControlConfirmation = null;
    },
  });
  return { confirmed: false, modalOpened: true };
}

export function confirmPendingControl() {
  if (!pendingControlConfirmation) return false;
  const { metric, value, executeControl } = pendingControlConfirmation;
  pendingControlConfirmation = null;
  modalManager.close({ restoreFocus: true });
  executeControl(metric, value);
  return true;
}

function syncModalI18n(doc = null) {
  const targetDoc = resolveDoc(doc);
  if (!targetDoc) return;
  const setText = (id, key, fallback) => {
    const el = targetDoc.getElementById(id);
    if (el) el.textContent = translateIfLoaded(key) || fallback;
  };
  const setAttr = (id, attr, key, fallback) => {
    const el = targetDoc.getElementById(id);
    if (el) el.setAttribute(attr, translateIfLoaded(key) || fallback);
  };

  setText('shortcutHelpBtnLabel', 'chladni.a11y.shortcuts_help_label', 'Atalhos (?)');
  setAttr('shortcutHelpBtn', 'aria-label', 'chladni.a11y.shortcuts_help_aria', 'Abrir ajuda de atalhos de teclado (atalho ?)');
  setAttr('shortcutHelpBtn', 'title', 'chladni.a11y.shortcuts_help_title', 'Ajuda de atalhos de teclado (?)');

  for (const closeId of ['confirmControlClose', 'shortcutsHelpClose', 'eventInspectClose']) {
    setAttr(closeId, 'aria-label', 'chladni.modal.close_aria', 'Fechar janela modal');
  }
  setText('confirmControlCancel', 'chladni.modal.confirm_cancel', 'Cancelar');
  setText('shortcutsHelpTitle', 'chladni.modal.shortcuts_title', 'Atalhos de Teclado');
  setText(
    'shortcutsHelpNote',
    'chladni.modal.shortcuts_note',
    'Com atalhos de tecla única desligados (padrão WCAG 2.2 SC 2.1.4), utilize Alt+Shift junto com a tecla correspondente. Pressione Esc para fechar.',
  );
  setText('shortcutsColKeys', 'chladni.modal.shortcuts_col_keys', 'Atalho');
  setText('shortcutsColAction', 'chladni.modal.shortcuts_col_action', 'Ação');
  setText('shortcutsHelpDone', 'common.close', 'Fechar');

  setText('eventInspectTitle', 'chladni.modal.event_title', 'Inspeção detalhada do evento');
  setText('eventFieldTimestampLabel', 'chladni.modal.event_field_timestamp', 'Horário');
  setText('eventFieldTypeLabel', 'chladni.modal.event_field_type', 'Tipo');
  setText('eventFieldTopicLabel', 'chladni.modal.event_field_topic', 'Tópico');
  setText('eventFieldSourceLabel', 'chladni.modal.event_field_source', 'Origem');
  setText('eventFieldMetricLabel', 'chladni.modal.event_field_metric', 'Métrica');
  setText('eventFieldMessageLabel', 'chladni.modal.event_field_message', 'Mensagem');
  setText('eventFieldPayloadLabel', 'chladni.modal.event_field_payload', 'Payload JSON');
  setText('eventInspectCopy', 'chladni.modal.event_copy_json', 'Copiar JSON');
  setText('eventInspectDone', 'common.close', 'Fechar');
  renderShortcutsHelpTable(targetDoc);
}

function initModals() {
  const bindDialogBackdropAndCancel = (modalId) => {
    const dialogEl = document.getElementById(modalId);
    if (!dialogEl) return;
    dialogEl.addEventListener('cancel', (e) => {
      e.preventDefault();
      modalManager.close({ restoreFocus: true });
    });
    dialogEl.addEventListener('click', (e) => {
      if (e.target === dialogEl) {
        modalManager.close({ restoreFocus: true });
      }
    });
  };

  bindDialogBackdropAndCancel(MODAL_IDS.CONFIRM_CONTROL);
  bindDialogBackdropAndCancel(MODAL_IDS.SHORTCUTS_HELP);
  bindDialogBackdropAndCancel(MODAL_IDS.EVENT_INSPECT);

  document.getElementById('confirmControlClose')?.addEventListener('click', () => modalManager.close({ restoreFocus: true }));
  document.getElementById('confirmControlCancel')?.addEventListener('click', () => modalManager.close({ restoreFocus: true }));
  document.getElementById('confirmControlConfirm')?.addEventListener('click', confirmPendingControl);

  document.getElementById('shortcutHelpBtn')?.addEventListener('click', (e) => openShortcutsHelpModal(e.currentTarget));
  document.getElementById('shortcutsHelpClose')?.addEventListener('click', () => modalManager.close({ restoreFocus: true }));
  document.getElementById('shortcutsHelpDone')?.addEventListener('click', () => modalManager.close({ restoreFocus: true }));

  document.getElementById('eventInspectClose')?.addEventListener('click', () => modalManager.close({ restoreFocus: true }));
  document.getElementById('eventInspectDone')?.addEventListener('click', () => modalManager.close({ restoreFocus: true }));
  document.getElementById('eventInspectCopy')?.addEventListener('click', () => copyEventInspectPayload());

  syncModalI18n();
}

if (hasDom) {
  document.addEventListener('keydown', (e) => {
  if (modalManager.isOpen) {
    modalManager.handleKeydown(e);
    return;
  }
  if (isShortcutsHelpKey(e)) {
    e.preventDefault();
    openShortcutsHelpModal(e.target || document.activeElement);
    return;
  }
  // Require Alt+Shift modifiers per WCAG 2.2 SC 2.1.4 and ignore when typing in interactive controls
  if (e.repeat || e.ctrlKey || e.metaKey || !e.altKey || !e.shiftKey || e.target?.closest?.('input,textarea,select,button,a,[contenteditable]')) return;
  const key = (e.key === ' ' || e.code === 'Space')
    ? ' '
    : (e.key && e.key.length === 1 && /^[a-z]$/i.test(e.key)
      ? e.key.toLowerCase()
      : (e.code && e.code.startsWith('Key') ? e.code.slice(3).toLowerCase() : (e.key || '').toLowerCase()));
  switch (key) {
    case ' ':
      e.preventDefault();
      sendControl('start_loop');
      break;
    case 'c':
      e.preventDefault();
      sendControl('cycle', { count: 1 });
      break;
    case 'r':
      e.preventDefault();
      requestControlExecution('reset', {}, document.activeElement);
      break;
    case 'a':
      e.preventDefault();
      sendControl('audit');
      break;
    case 'i':
      e.preventDefault();
      sendControl('attest_identity');
      break;
    case 's':
      e.preventDefault();
      sendControl('status');
      break;
    case 'e':
      e.preventDefault();
      exportState();
      break;
    case 't':
      e.preventDefault();
      toggleTheme();
      break;
  }
});
}

// ═══════════════════════════════════════════════════════════════
// UTILITIES: export, copy, theme
// ═══════════════════════════════════════════════════════════════
export function exportState() {
  if (
    typeof Blob !== 'function' ||
    typeof URL === 'undefined' ||
    typeof URL?.createObjectURL !== 'function'
  ) {
    toast(t('chladni.runtime.export_failed'), 'error', 2000);
    return false;
  }
  let url = null;
  let a = null;
  try {
    const snapshot = {
      schema: 'arkhe-dashboard-observation-v27',
      authority: 'none',
      verification: 'not_performed',
      exported_at: new Date().toISOString(),
      connection: connectionMachine.state,
      connection_snapshot: connectionMachine.getSnapshot(),
      evidence: state.evidence,
      oodRecovery: state.oodRecovery,
      gate: state.gate,
      replication_diff: state.replicationDiff.toJSON(),
      history: {
        phi: state.phiHistory,
        dsa: state.dsaHistory,
        confidence: state.confHistory,
        latency: state.latencyHistory,
        goalShifts: state.goalShiftMarkers,
      },
    };
    const blob = new Blob([JSON.stringify(snapshot, null, 2)], { type: 'application/json' });
    url = URL.createObjectURL(blob);
    a = document.createElement('a');
    a.href = url;
    a.download = `arkhe-dashboard-state-${Date.now()}.json`;
    document.body.appendChild(a);
    a.click();
    const createdUrl = url;
    setTimeout(() => {
      if (typeof URL?.revokeObjectURL === 'function') {
        try {
          URL.revokeObjectURL(createdUrl);
        } catch {}
      }
    }, 1000);
    toast(t('chladni.runtime.export_success'), 'success', 2000);
    return true;
  } catch {
    if (url !== null && typeof URL?.revokeObjectURL === 'function') {
      try {
        URL.revokeObjectURL(url);
      } catch {}
    }
    toast(t('chladni.runtime.export_failed'), 'error', 2000);
    return false;
  } finally {
    if (a && typeof a.remove === 'function') {
      try {
        a.remove();
      } catch {}
    }
  }
}

/**
 * Copia o texto de `#controlResponse pre` para a área de transferência.
 * Contrato de resposta:
 * - Retorna silenciosamente se `#controlResponse pre` não existir.
 * - Quando `navigator.clipboard?.writeText` está indisponível ou falha (erro síncrono ou rejeição assíncrona),
 *   emite `toast(t('chladni.runtime.copy_failed'), 'error', 1500)` sem lançar exceção.
 * - Em sucesso, emite `toast(t('chladni.runtime.copy_success'), 'success', 1500)`.
 */
function copyTextToClipboard(text) {
  if (typeof navigator === 'undefined' || !navigator.clipboard || typeof navigator.clipboard.writeText !== 'function') {
    toast(t('chladni.runtime.copy_failed'), 'error', 1500);
    return;
  }
  try {
    const result = navigator.clipboard.writeText(text);
    if (result && typeof result.then === 'function') {
      result.then(
        () => toast(t('chladni.runtime.copy_success'), 'success', 1500),
        () => toast(t('chladni.runtime.copy_failed'), 'error', 1500)
      );
    } else {
      toast(t('chladni.runtime.copy_success'), 'success', 1500);
    }
  } catch {
    toast(t('chladni.runtime.copy_failed'), 'error', 1500);
  }
}

export function copyResponse() {
  const pre = document.querySelector('#controlResponse pre');
  if (!pre) return;
  copyTextToClipboard(pre.textContent);
}

function toggleTheme() {
  document.body.classList.toggle('light');
  try { localStorage.setItem('arkhe-theme', document.body.classList.contains('light') ? 'light' : 'dark'); } catch (e) {}
}

// Restore theme preference & boot dashboard in browser context
if (hasDom) {
  try {
    if (localStorage.getItem('arkhe-theme') === 'light') document.body.classList.add('light');
  } catch (e) {}

  // ═══════════════════════════════════════════════════════════════
  // BOOT
  // ═══════════════════════════════════════════════════════════════
  renderSubstratesList();
  renderReplicationDiffPanel(state.replicationDiff);
  initEventStreamControls();
  initModals();
  renderOodRecoveryPanel(state.oodRecovery);
  window.__arkheReplicationDiff = {
    updateReplicationDiff,
    renderReplicationDiffPanel,
    getReplicationDiffState,
    ReplicationDiffPanelState,
  };
  document.getElementById('themeToggle').addEventListener('click', toggleTheme);
  document.getElementById('themeToggle').setAttribute('aria-label', t('chladni.runtime.theme_toggle_aria'));
  const shortcutToggleEl = document.getElementById('shortcutToggle');
  if (shortcutToggleEl) shortcutToggleEl.addEventListener('click', toggleShortcuts);
  syncShortcutToggleUI();
  document.querySelectorAll('[data-control]').forEach(button=>button.addEventListener('click',()=>requestControlExecution(button.dataset.control,JSON.parse(button.dataset.value),button)));
  document.querySelectorAll('[data-ui]').forEach(button=>button.addEventListener('click',()=>({exportState,copyResponse})[button.dataset.ui]?.()));
  window.addEventListener('pagehide',()=>{connectionMachine.transition({ type: 'INTENTIONAL_CLOSE', now: Date.now() });clearTimeout(connectDeadline);clearTimeout(reconnectTimer);clearInterval(probeTimer);clearInterval(staleTimer);cancelAnimationFrame(animFrame);ws?.close();});
  async function refreshIntegration(){
    try{
      const response=await fetch('/api/integration-health',{signal:AbortSignal.timeout(4000)});if(!response.ok)throw new Error();
      const health=await response.json();
      document.getElementById("deploymentNote").textContent=health.deployment==="installed"?t('chladni.runtime.deployment_installed'):t('chladni.runtime.deployment_preview_port');
      document.getElementById('integrationStatus').textContent=t('chladni.runtime.integration_status', { deployment: health.deployment, legacy: health.legacy.status, kernel: health.kernel.status });
    }catch{document.getElementById('integrationStatus').textContent=t('chladni.runtime.integration_unavailable');}
  }
  updateConnectionUI();
  loadI18nBundle().finally(() => {
    document.getElementById('themeToggle').setAttribute('aria-label', t('chladni.runtime.theme_toggle_aria'));
    syncShortcutToggleUI();
    syncEventStreamControls();
    syncModalI18n();
    renderOodRecoveryPanel(state.oodRecovery);
    renderReplicationDiffPanel(state.replicationDiff);
    updateSubstrateInspector(activeSubstrateIndex, { showTip: tipPinnedByKeyboard });
    updateConnectionUI();
    refreshIntegration();
    staleTimer=setInterval(refreshIntegration,15000);
    connect();
  });
  animate();
}

export { state };
