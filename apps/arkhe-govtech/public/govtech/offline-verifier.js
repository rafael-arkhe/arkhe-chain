// Web Crypto only: no network or application session.

export const MAX_BUNDLE_BYTES = 8 * 1024 * 1024;
const GENERIC_ERROR_MESSAGE = 'Não foi possível verificar o pacote de evidências.';

export class OfflineVerifierError extends Error {
  constructor(message, offlineState = 'invalid_input') {
    super(message);
    this.name = 'OfflineVerifierError';
    this.offlineState = offlineState;
  }
}

export function resolveVerifierErrorState(error) {
  if (error instanceof OfflineVerifierError && typeof error.offlineState === 'string') {
    return error.offlineState;
  }
  if (error instanceof SyntaxError) {
    return 'parse_error';
  }
  return 'invalid_input';
}

export function sanitizeVerifierError(error) {
  if (error instanceof OfflineVerifierError && typeof error.message === 'string' && error.message.trim().length > 0) {
    return error.message.trim();
  }
  return GENERIC_ERROR_MESSAGE;
}

function assertVerifier(ok, message) {
  if (!ok) {
    throw new OfflineVerifierError(message);
  }
}

export async function verifyGovBundle(bundle, trustedCheckpoint, cryptoApi = globalThis.crypto) {
  assertVerifier(
    Boolean(cryptoApi?.subtle),
    'API Web Crypto indisponível neste navegador.',
  );
  const sha = async value =>
    Array.from(
      new Uint8Array(
        await cryptoApi.subtle.digest('SHA-256', new TextEncoder().encode(value)),
      ),
    )
      .map(b => b.toString(16).padStart(2, '0'))
      .join('');

  assertVerifier(bundle?.format === 'arkhe-govtech/local-evidence/v1', 'Formato não suportado.');
  assertVerifier(
    typeof trustedCheckpoint === 'string' && /^[a-f0-9]{64}$/.test(trustedCheckpoint),
    'Informe o checkpoint retido fora deste pacote.',
  );
  assertVerifier(
    Array.isArray(bundle.events) && bundle.events.length > 0 && bundle.events.length <= 100000,
    'Cadeia ausente ou grande demais.',
  );

  let previous = '0'.repeat(64);
  let seq = 0;
  const history = [];
  for (const e of bundle.events) {
    assertVerifier(
      e &&
        typeof e.payload === 'string' &&
        e.seq === ++seq &&
        e.previous === previous &&
        (await sha(`${e.previous}\n${e.payload}`)) === e.hash,
      'Cadeia alterada ou incompleta.',
    );
    previous = e.hash;
    let parsedPayload;
    try {
      parsedPayload = JSON.parse(e.payload);
    } catch {
      throw new OfflineVerifierError('Evento com JSON inválido na cadeia.');
    }
    history.push(parsedPayload);
  }

  assertVerifier(
    previous === bundle.checkpoint && previous === trustedCheckpoint,
    'Checkpoint divergente.',
  );

  const c = bundle.case;
  assertVerifier(
    c && Array.isArray(c.items) && c.items.length > 0 && c.items.length <= 256,
    'Proposta inválida.',
  );

  const digest = await sha(
    JSON.stringify({
      domain: 'arkhe-govtech/proposal/v1',
      id: c.id,
      agency: c.agency,
      kind: c.kind,
      title: c.title,
      reference: c.reference,
      body: c.body,
      items: c.items,
      sourceDigest: c.sourceDigest,
      authorId: c.authorId,
    }),
  );
  assertVerifier(digest === c.digest, 'Conteúdo da proposta alterado.');

  const events = history.filter(e => e.caseId === c.id);
  const last = events.at(-1);
  assertVerifier(
    last?.caseDigest === (await sha(JSON.stringify(c))),
    'Snapshot do processo divergente da cadeia.',
  );
  assertVerifier(
    events[0]?.action === 'created' && events[0]?.proposalDigest === digest,
    'Criação não vinculada à cadeia.',
  );
  assertVerifier(
    (last.status || 'draft') === c.status && last.proposalDigest === digest,
    'Estado sem evidência correspondente.',
  );

  if (c.proof) {
    const p = c.proof;
    assertVerifier(
      p.proposalDigest === digest &&
        Array.isArray(p.prefixTotals) &&
        p.prefixTotals.length === c.items.length + 1 &&
        p.prefixTotals[0] === 0,
      'Prova inválida.',
    );
    let sum = 0;
    for (let i = 0; i < c.items.length; i++) {
      const n = c.items[i].amount;
      assertVerifier(Number.isSafeInteger(n) && n >= 0, 'Valor inválido.');
      sum += n;
      assertVerifier(
        Number.isSafeInteger(sum) && p.prefixTotals[i + 1] === sum,
        'Passo aritmético inválido.',
      );
    }
    assertVerifier(
      sum === p.total && sum <= p.limit && p.policyDigest === last.policyDigest,
      'Conclusão ou política divergente.',
    );
  }

  if (c.review) {
    assertVerifier(
      JSON.stringify(last.review) === JSON.stringify(c.review),
      'Revisão divergente da cadeia.',
    );
    const r = c.review;
    let s;
    try {
      s = JSON.parse(r.statement);
    } catch {
      throw new OfflineVerifierError('Declaração de revisão inválida.');
    }
    assertVerifier(
      s &&
        s.domain === 'arkhe-govtech/review/v1' &&
        s.proposalDigest === digest &&
        s.caseId === c.id &&
        s.policyDigest === c.proof?.policyDigest &&
        s.reviewer !== c.authorId &&
        s.verdict === 'approve',
      'Assinatura sem vínculo à proposta.',
    );
    let signatureValid = false;
    try {
      const decode = v => Uint8Array.from(atob(v), ch => ch.charCodeAt(0));
      const key = await cryptoApi.subtle.importKey(
        'spki',
        decode(r.publicKey.replace(/-----[^-]+-----|\s/g, '')),
        { name: 'Ed25519' },
        false,
        ['verify'],
      );
      signatureValid = await cryptoApi.subtle.verify(
        'Ed25519',
        key,
        decode(r.signature),
        new TextEncoder().encode(r.statement),
      );
    } catch {
      throw new OfflineVerifierError('Assinatura inválida.');
    }
    assertVerifier(signatureValid, 'Assinatura inválida.');
  }

  if (c.status === 'authorized' || c.status === 'executed') {
    assertVerifier(c.review, 'Revisão obrigatória ausente.');
  }
  if (c.status === 'executed') {
    assertVerifier(
      c.receipt?.externalEffect === false &&
        c.receipt.proposalDigest === digest &&
        JSON.stringify(last.receipt) === JSON.stringify(c.receipt),
      'Recibo sem vínculo.',
    );
  }

  return {
    valid: true,
    events: bundle.events.length,
    status: c.status,
    proposalDigest: digest,
    scope:
      'Integridade local e assinatura vinculada ao checkpoint informado. Não valida poderes jurídicos, fonte dos insumos ou ato estatal.',
  };
}

/**
 * Validates and verifies a raw JSON text bundle against an independently held SHA-256 checkpoint.
 * @param {string} rawText
 * @param {string} [trustedCheckpoint]
 * @param {Crypto} [cryptoApi]
 */
export async function verifyOfflineBundleText(
  rawText,
  trustedCheckpoint,
  cryptoApi = globalThis.crypto,
) {
  assertVerifier(
    typeof rawText === 'string' && rawText.trim().length > 0,
    'Arquivo JSON vazio. Selecione um pacote de evidências válido.',
  );
  assertVerifier(
    new TextEncoder().encode(rawText).byteLength <= MAX_BUNDLE_BYTES,
    'Selecione um pacote JSON de até 8 MiB.',
  );

  let parsed;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    throw new OfflineVerifierError(
      'Pacote JSON inválido. Verifique se o arquivo não está corrompido.',
      'parse_error',
    );
  }

  assertVerifier(
    parsed !== null && typeof parsed === 'object' && !Array.isArray(parsed),
    'Pacote de evidências inválido: o arquivo JSON deve conter um objeto na raiz.',
  );

  return verifyGovBundle(parsed, trustedCheckpoint, cryptoApi);
}

export function initOfflineVerifier(doc = typeof document !== 'undefined' ? document : null) {
  if (!doc) return;
  const button = doc.querySelector('#verify');
  const fileInput = doc.querySelector('#file');
  const checkpointInput = doc.querySelector('#checkpoint');
  const result = doc.querySelector('#result');
  if (!button || !fileInput || !checkpointInput || !result) return;

  button.addEventListener('click', async () => {
    if (button.disabled) return;
    button.disabled = true;
    fileInput.disabled = true;
    checkpointInput.disabled = true;
    button.setAttribute('aria-busy', 'true');
    result.setAttribute('aria-busy', 'true');
    result.className = '';
    result.setAttribute('role', 'status');
    result.setAttribute('aria-live', 'polite');
    result.setAttribute('aria-atomic', 'true');
    result.setAttribute('data-state', 'verifying');
    result.textContent = 'Verificando…';

    try {
      const file = fileInput.files?.[0];
      assertVerifier(Boolean(file), 'Selecione um pacote JSON de até 8 MiB.');
      assertVerifier(
        file.size > 0,
        'Arquivo JSON vazio. Selecione um pacote de evidências válido.',
      );
      assertVerifier(file.size <= MAX_BUNDLE_BYTES, 'Selecione um pacote JSON de até 8 MiB.');

      const rawText = await file.text();
      const checked = await verifyOfflineBundleText(rawText, checkpointInput.value.trim());

      result.className = 'good';
      result.setAttribute('role', 'status');
      result.setAttribute('aria-live', 'polite');
      result.setAttribute('data-state', 'verified');
      result.textContent = `${checked.events} eventos verificados. ${checked.scope}`;
    } catch (error) {
      result.className = 'bad';
      result.setAttribute('role', 'alert');
      result.setAttribute('aria-live', 'assertive');
      result.setAttribute('data-state', resolveVerifierErrorState(error));
      result.textContent = `Falha: ${sanitizeVerifierError(error)}`;
    } finally {
      button.disabled = false;
      fileInput.disabled = false;
      checkpointInput.disabled = false;
      button.setAttribute('aria-busy', 'false');
      result.setAttribute('aria-busy', 'false');
    }
  });
}

if (typeof document !== 'undefined') {
  initOfflineVerifier(document);
}
