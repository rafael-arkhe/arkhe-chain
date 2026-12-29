import init, * as wasm from '/verifier/arkhe_verify_wasm.js';
import {
  OFFLINE_EVIDENCE_MAX_BYTES,
  OFFLINE_TRUST_MAX_BYTES,
  describeOfflineVerdictStatus,
  parseOfflineJsonFile,
  verifyBundle,
} from './verify.mjs';

const status = document.querySelector('#status');
const evidenceInput = document.querySelector('#evidence');
const trustInput = document.querySelector('#trust');
const clearTrustButton = document.querySelector('#clear-trust');
let result = null;

function syncClearTrustVisibility() {
  if (!clearTrustButton || !trustInput) return;
  clearTrustButton.hidden = !(trustInput.files && trustInput.files.length > 0);
}

trustInput?.addEventListener('change', syncClearTrustVisibility);
clearTrustButton?.addEventListener('click', () => {
  if (!trustInput || clearTrustButton.disabled) return;
  trustInput.value = '';
  syncClearTrustVisibility();
  trustInput.focus();
});
syncClearTrustVisibility();

const form = document.querySelector('#form');
form.addEventListener('submit', async event => {
  event.preventDefault();
  const button = document.querySelector('#verify');
  if (button.disabled) return;
  result = null;
  button.disabled = true;
  button.setAttribute('aria-busy', 'true');
  form.setAttribute('aria-busy', 'true');
  if (evidenceInput) evidenceInput.disabled = true;
  if (trustInput) trustInput.disabled = true;
  if (clearTrustButton) clearTrustButton.disabled = true;
  status.dataset.state = 'busy';
  document.querySelector('#result').hidden = true;
  status.textContent = 'Verificando localmente…';
  try {
    const file = evidenceInput?.files?.[0] ?? null;
    const trust = trustInput?.files?.[0] ?? null;
    const bundle = await parseOfflineJsonFile(file, 'Pacote de evidência', OFFLINE_EVIDENCE_MAX_BYTES);
    const trustRoot = trust
      ? await parseOfflineJsonFile(trust, 'Raiz de confiança', OFFLINE_TRUST_MAX_BYTES)
      : null;
    await init();
    result = await verifyBundle(bundle, trustRoot, wasm);
    const checks = document.querySelector('#checks');
    checks.replaceChildren();
    const rows = result.format === 'arkhe-intra/audit-bundle/v1'
      ? [['Integridade BLAKE3', 'integrity'], ['Continuidade da cadeia', 'state'], ['Assinatura de governança', 'signatures'], ['Veredito completo', 'verdict']]
      : [['Integridade BLAKE3', 'integrity'], ['Transições', 'state'], ['Assinaturas e confiança', 'signatures'], ['Ancoragem Rekor', 'anchor'], ['Veredito completo', 'verdict']];
    for (const [label, key] of rows) {
      const row = document.createElement('div'), dt = document.createElement('dt'), dd = document.createElement('dd');
      dt.textContent = label;
      dd.textContent = result[key];
      dd.dataset.state = result[key];
      row.append(dt, dd);
      checks.append(row);
    }
    document.querySelector('#verdict-guidance')?.remove();
    const verdictStatus = describeOfflineVerdictStatus(result);
    if (verdictStatus.guidance) {
      const guidance = document.createElement('p');
      guidance.id = 'verdict-guidance';
      guidance.className = 'note';
      guidance.textContent = verdictStatus.guidance;
      checks.after(guidance);
    }
    document.querySelector('#details').textContent = JSON.stringify(result, null, 2);
    document.querySelector('#result').hidden = false;
    status.dataset.state = verdictStatus.state;
    status.textContent = verdictStatus.message;
  } catch (error) {
    result = null;
    status.dataset.state = 'error';
    status.textContent = 'Não foi possível verificar: ' + (error?.message || 'erro inesperado.');
  } finally {
    button.disabled = false;
    button.setAttribute('aria-busy', 'false');
    form.setAttribute('aria-busy', 'false');
    if (evidenceInput) evidenceInput.disabled = false;
    if (trustInput) trustInput.disabled = false;
    if (clearTrustButton) clearTrustButton.disabled = false;
    syncClearTrustVisibility();
  }
});

export function downloadOfflineReport(report, statusEl = status) {
  if (!report) return false;
  const setStatus = (state, message) => {
    if (!statusEl) return;
    statusEl.dataset.state = state;
    statusEl.textContent = message;
  };
  const failMessage = 'Não foi possível baixar o laudo JSON neste navegador.';
  if (
    typeof Blob !== 'function' ||
    typeof URL === 'undefined' ||
    typeof URL?.createObjectURL !== 'function'
  ) {
    setStatus('error', failMessage);
    return false;
  }
  let url = null;
  try {
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
    url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'arkhe-laudo-offline.json';
    a.click();
    const createdUrl = url;
    setTimeout(() => {
      if (typeof URL?.revokeObjectURL === 'function') {
        try {
          URL.revokeObjectURL(createdUrl);
        } catch {}
      }
    }, 1000);
    setStatus('ok', 'Laudo JSON baixado com sucesso.');
    return true;
  } catch {
    if (url !== null && typeof URL?.revokeObjectURL === 'function') {
      try {
        URL.revokeObjectURL(url);
      } catch {}
    }
    setStatus('error', failMessage);
    return false;
  }
}

document.querySelector('#download').onclick = () => {
  if (!result) return;
  downloadOfflineReport(result, status);
};
document.querySelector('#print').onclick = () => window.print();

const OFFLINE_SW_URL = '/offline/sw.js';
let offlineScriptUrlPolicy = null;

function getOfflineScriptUrlPolicy() {
  if (offlineScriptUrlPolicy) return offlineScriptUrlPolicy;
  if (
    typeof window !== 'undefined' &&
    window.trustedTypes &&
    typeof window.trustedTypes.createPolicy === 'function'
  ) {
    offlineScriptUrlPolicy = window.trustedTypes.createPolicy('app-html', {
      createScriptURL(input) {
        if (input !== OFFLINE_SW_URL) {
          throw new TypeError(`URL de Service Worker não permitida pela política app-html: ${input}`);
        }
        return input;
      },
    });
  }
  return offlineScriptUrlPolicy;
}

function createOfflineServiceWorkerUrl() {
  const policy = getOfflineScriptUrlPolicy();
  return policy ? policy.createScriptURL(OFFLINE_SW_URL) : OFFLINE_SW_URL;
}

const prepareButton = document.querySelector('#prepare');
prepareButton.onclick = async () => {
  if (prepareButton.disabled) return;
  const label = document.querySelector('#offline-status');
  if (!navigator.serviceWorker) {
    label.textContent = 'Não foi possível preparar o cache offline. Use localhost ou HTTPS.';
    return;
  }
  prepareButton.disabled = true;
  prepareButton.setAttribute('aria-busy', 'true');
  label.textContent = 'Preparando uso offline…';
  try {
    const scriptUrl = createOfflineServiceWorkerUrl();
    const registration = await navigator.serviceWorker.register(scriptUrl, { scope: '/offline/' });
    await navigator.serviceWorker.ready;
    label.textContent = registration.active
      ? 'Verificador offline preparado. Conteúdo e chaves não são armazenados no cache.'
      : 'Verificador instalado. Reabra esta página para confirmar o uso offline.';
  } catch (error) {
    if (error instanceof TypeError) {
      label.textContent = 'Falha de política de segurança ao registrar o Service Worker offline.';
      throw error;
    }
    label.textContent = 'Não foi possível preparar o cache offline. Use localhost ou HTTPS.';
  } finally {
    prepareButton.disabled = false;
    prepareButton.setAttribute('aria-busy', 'false');
  }
};
