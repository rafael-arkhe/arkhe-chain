import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { generateKeyPairSync, verify } from 'node:crypto';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

process.env.ARKHE_INTRA_DATA_DIR = mkdtempSync(join(tmpdir(), 'arkhe-pix-intra-'));
const cwd = fileURLToPath(new URL('../', import.meta.url));
execFileSync(process.execPath, ['scripts/setup.mjs'], { cwd, env: process.env, stdio: 'pipe' });
const {
  computeRequestDigest,
  signGatewayResponse,
  HEADER_CLIENT_KEY_ID,
  HEADER_GATEWAY_KEY_ID,
  HEADER_TIMESTAMP,
  HEADER_NONCE,
  HEADER_SIGNATURE,
} = await import('../lib/pix-gateway-client.mjs');
const { handle } = await import('../lib/http.mjs');
const { db, events, auditIntegrity } = await import('../lib/store.mjs');
const credentials = JSON.parse(readFileSync(join(process.env.ARKHE_INTRA_DATA_DIR, 'credentials.json')));
const origin = 'http://127.0.0.1:3003';
let cookie = '';

async function request(path, data, auth = true, source = origin) {
  const response = await handle(
    new Request(origin + '/api/' + path, {
      method: data === undefined ? 'GET' : 'POST',
      headers: { Origin: source, 'Content-Type': 'application/json', Cookie: auth ? cookie : '' },
      ...(data === undefined ? {} : { body: JSON.stringify(data) }),
    }),
    path.split('/'),
  );
  return { status: response.status, value: await response.json(), response };
}

const login = await request('login', credentials.find((c) => c.email.startsWith('owner@')), false);
assert.equal(login.status, 200);
cookie = login.response.headers.get('set-cookie').split(';')[0];

function makeEd25519KeypairHex() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  const pkcs8 = privateKey.export({ format: 'der', type: 'pkcs8' });
  const spki = publicKey.export({ format: 'der', type: 'spki' });
  return {
    privateKey,
    publicKey,
    seedHex: pkcs8.subarray(pkcs8.length - 32).toString('hex'),
    pubHex: spki.subarray(spki.length - 32).toString('hex'),
  };
}

function seedEnterpriseProfile(cnpj = '11222333000181') {
  db().exec(`CREATE TABLE IF NOT EXISTS enterprise_profile(id INTEGER PRIMARY KEY CHECK(id=1), value TEXT NOT NULL);`);
  if (!db().prepare('SELECT 1 FROM enterprise_profile WHERE id=1').get()) {
    db().prepare('INSERT INTO enterprise_profile VALUES(1,?)').run(
      JSON.stringify({ company: 'Empresa Teste', cnpj, sectorId: 'finance' }),
    );
  }
}

async function startPixGatewayMock(t, handler) {
  const clientKeys = makeEd25519KeypairHex();
  const gatewayKeys = makeEd25519KeypairHex();
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks);
      const clientKeyId = req.headers[HEADER_CLIENT_KEY_ID.toLowerCase()];
      const ts = req.headers[HEADER_TIMESTAMP.toLowerCase()];
      const nonce = req.headers[HEADER_NONCE.toLowerCase()];
      const sig = req.headers[HEADER_SIGNATURE.toLowerCase()];
      const digest = computeRequestDigest(req.method, req.url, String(clientKeyId), Number(ts), String(nonce), body);
      const ok = verify(null, digest, clientKeys.publicKey, Buffer.from(String(sig), 'base64url'));
      if (!ok) {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'invalid client signature' }));
        return;
      }
      const { status, payload, tamperSignature = false } = handler(req.url, JSON.parse(body.toString('utf8')));
      const respBody = Buffer.from(JSON.stringify(payload), 'utf8');
      const nowSecs = Math.floor(Date.now() / 1000);
      let respSig = signGatewayResponse(status, 'gw-pix-test', nowSecs, String(nonce), respBody, gatewayKeys.privateKey);
      if (tamperSignature) {
        const buf = Buffer.from(respSig, 'base64url');
        buf[0] ^= 0xff;
        respSig = buf.toString('base64url');
      }
      res.writeHead(status, {
        'Content-Type': 'application/json',
        [HEADER_GATEWAY_KEY_ID]: 'gw-pix-test',
        [HEADER_TIMESTAMP]: String(nowSecs),
        [HEADER_NONCE]: String(nonce),
        [HEADER_SIGNATURE]: respSig,
      });
      res.end(respBody);
    });
  });
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const envKeys = [
    'ARKHE_PIX_GATEWAY_URL',
    'ARKHE_PIX_GATEWAY_CLIENT_KEY_ID',
    'ARKHE_PIX_GATEWAY_CLIENT_KEY_HEX',
    'ARKHE_PIX_GATEWAY_KEY_ID',
    'ARKHE_PIX_GATEWAY_PUBLIC_KEY_HEX',
    'ARKHE_PIX_CERTIFICATE_SHA256',
  ];
  const prev = Object.fromEntries(envKeys.map((k) => [k, process.env[k]]));
  process.env.ARKHE_PIX_GATEWAY_URL = `http://127.0.0.1:${port}`;
  process.env.ARKHE_PIX_GATEWAY_CLIENT_KEY_ID = 'intra-pix-client';
  process.env.ARKHE_PIX_GATEWAY_CLIENT_KEY_HEX = clientKeys.seedHex;
  process.env.ARKHE_PIX_GATEWAY_KEY_ID = 'gw-pix-test';
  process.env.ARKHE_PIX_GATEWAY_PUBLIC_KEY_HEX = gatewayKeys.pubHex;
  process.env.ARKHE_PIX_CERTIFICATE_SHA256 = 'c'.repeat(64);
  t.after(async () => {
    for (const k of envKeys) {
      if (prev[k] === undefined) delete process.env[k];
      else process.env[k] = prev[k];
    }
    await new Promise((resolve) => server.close(resolve));
  });
  return { baseUrl: `http://127.0.0.1:${port}`, server };
}

const VALID_E2EID = 'E1234567820261215120000000000001';
const UNSETTLED_E2EID = 'E1234567820261215120000000000002';
const REFUNDED_E2EID = 'E1234567820261215120000000000003';
const validReceiptJson = JSON.stringify({ endToEndId: VALID_E2EID, cnpj: '11222333000181', valor: '250.00' });

test('Pix API gates, live gateway settlement verification and tenant isolation', async (t) => {
  await t.test('auth, flag, CSRF and unconfigured gateway fail closed with 503', async () => {
    delete process.env.ARKHE_PIX_RECEIPTS;
    assert.equal((await request('enterprise/receipts/policy', undefined, false)).status, 401);
    assert.equal((await request('enterprise/receipts/policy')).status, 404);
    process.env.ARKHE_PIX_RECEIPTS = '1';
    assert.equal((await request('enterprise/receipts/verify', { receipt: validReceiptJson }, true, 'https://other.invalid')).status, 403);
    seedEnterpriseProfile('11222333000181');
    delete process.env.ARKHE_PIX_GATEWAY_URL;
    const unconfigured = await request('enterprise/receipts/verify', { receipt: validReceiptJson });
    assert.equal(unconfigured.status, 503);
  });

  await t.test('forged result flags and oversized receipts are rejected', async () => {
    assert.equal((await request('enterprise/receipts/verify', { receipt: validReceiptJson, paymentConfirmed: true })).status, 400);
    assert.equal((await request('enterprise/receipts/verify', { receipt: validReceiptJson, verified: true })).status, 400);
    assert.equal((await request('enterprise/receipts/verify', { receipt: ' '.repeat(32769) })).status, 413);
  });

  await t.test('valid live gateway settlement confirms payment and enforces tenant scope', async (t) => {
    seedEnterpriseProfile('11222333000181');
    await startPixGatewayMock(t, (path, body) => {
      assert.equal(path, '/v1/pix/settlement');
      if (body.end_to_end_id === VALID_E2EID) {
        return {
          status: 200,
          payload: {
            endToEndId: VALID_E2EID,
            valor: '250.00',
            horario: '2026-12-15T12:00:00Z',
            devolucoes: [],
          },
        };
      }
      if (body.end_to_end_id === REFUNDED_E2EID) {
        return {
          status: 200,
          payload: {
            endToEndId: REFUNDED_E2EID,
            valor: '250.00',
            horario: '2026-12-15T12:00:00Z',
            devolucoes: [{ id: 'd1', rtrId: 'D1234567820261215120000000000003', valor: '250.00', horario: { solicitacao: '2026-12-15T12:05:00Z' }, status: 'DEVOLVIDO' }],
          },
        };
      }
      return { status: 404, payload: { error: 'settlement not found' } };
    });

    const policy = await request('enterprise/receipts/policy');
    assert.equal(policy.status, 200);
    assert.equal(policy.value.tenantIsolation, 'ENFORCED');
    assert.notEqual(policy.value.label, 'synthetic-poc');

    const confirmed = await request('enterprise/receipts/verify', { receipt: validReceiptJson });
    assert.equal(confirmed.status, 200, confirmed.value.error);
    assert.equal(confirmed.value.decision, 'SETTLEMENT_CONFIRMED');
    assert.equal(confirmed.value.paymentConfirmed, true);
    assert.equal(confirmed.value.onboardingEligible, true);
    assert.equal(confirmed.value.tenantIsolation, 'ENFORCED');

    // Cross-tenant receipt must be rejected.
    const wrongTenant = await request('enterprise/receipts/verify', {
      receipt: JSON.stringify({ endToEndId: VALID_E2EID, cnpj: '00000000000191' }),
    });
    assert.equal(wrongTenant.status, 403);

    // Unsettled (404 from PSP) never confirms payment.
    const unsettled = await request('enterprise/receipts/verify', {
      receipt: JSON.stringify({ endToEndId: UNSETTLED_E2EID, cnpj: '11222333000181' }),
    });
    assert.equal(unsettled.status, 200);
    assert.equal(unsettled.value.decision, 'REJECT_SETTLEMENT_UNVERIFIED');
    assert.equal(unsettled.value.paymentConfirmed, false);
    assert.equal(unsettled.value.onboardingEligible, false);

    // Refunded Pix never confirms payment.
    const refunded = await request('enterprise/receipts/verify', {
      receipt: JSON.stringify({ endToEndId: REFUNDED_E2EID, cnpj: '11222333000181' }),
    });
    assert.equal(refunded.status, 200);
    assert.equal(refunded.value.decision, 'REJECT_REFUNDED');
    assert.equal(refunded.value.paymentConfirmed, false);
    assert.equal(refunded.value.onboardingEligible, false);
  });

  await t.test('gateway outage or tampered response signature fails closed with HTTP 503', async (t) => {
    await startPixGatewayMock(t, () => ({
      status: 200,
      payload: { endToEndId: VALID_E2EID, valor: '250.00', horario: '2026-12-15T12:00:00Z', devolucoes: [] },
      tamperSignature: true,
    }));
    const tampered = await request('enterprise/receipts/verify', { receipt: validReceiptJson });
    assert.equal(tampered.status, 503);

    // Disconnected gateway returns HTTP 503 without falling back to synthetic-poc.
    process.env.ARKHE_PIX_GATEWAY_URL = 'http://127.0.0.1:1';
    const disconnected = await request('enterprise/receipts/verify', { receipt: validReceiptJson });
    assert.equal(disconnected.status, 503);
  });

  await t.test('audit retains minimal digests rather than raw receipts or parties', () => {
    const audit = events().filter((row) => row.event.action === 'pix-receipt-evaluated');
    assert.ok(audit.length >= 3);
    for (const row of audit) {
      assert.deepEqual(
        Object.keys(row.event.details).sort(),
        row.event.details.receiptDigest
          ? ['decision', 'profile', 'receiptDigest', 'tenantScope']
          : ['decision', 'profile', 'tenantScope'],
      );
      assert.doesNotMatch(JSON.stringify(row.event.details), new RegExp(VALID_E2EID));
    }
    assert.equal(auditIntegrity(), true);
  });

  await t.test('synthetic-poc arkhe_pix_wasm.cjs is blocked in production runtime', () => {
    assert.throws(
      () =>
        execFileSync(
          process.execPath,
          ['-e', "require('./lib/pix-runtime/arkhe_pix_wasm.cjs')"],
          {
            cwd,
            env: { ...process.env, NODE_ENV: 'production', ARKHE_ALLOW_SYNTHETIC_PIX_TEST_DOUBLE: '0' },
            stdio: 'pipe',
          },
        ),
      /restricted to test environments/,
    );
  });
});

test('test_pix_verifier_renders_error_notice_on_negative_verdict_and_normalizes_hex_key', async () => {
  const { classifyPixOutcome, normalizeHexPublicKey } = await import('../lib/client.ts');

  // 1. Contrato puro normalizeHexPublicKey: remove espaços nas bordas e normaliza hex para minúsculo
  const upperHex64 = 'A1B2C3D4'.repeat(8);
  const lowerHex64 = 'a1b2c3d4'.repeat(8);
  assert.equal(
    normalizeHexPublicKey(`  \t${upperHex64}\n  `),
    lowerHex64,
    'normalizeHexPublicKey deve aplicar trim() e toLowerCase() em chave hex de 64 caracteres',
  );
  assert.equal(
    normalizeHexPublicKey('   \n\t  '),
    '',
    'normalizeHexPublicKey deve normalizar entrada só de espaços para string vazia',
  );
  assert.equal(
    normalizeHexPublicKey(lowerHex64),
    lowerHex64,
    'normalizeHexPublicKey deve preservar chave hex minúscula já normalizada',
  );

  // 2. Contrato puro classifyPixOutcome: decisões do gateway ao vivo e fallback fail-closed
  const confirmed = classifyPixOutcome({
    decision: 'SETTLEMENT_CONFIRMED',
    paymentConfirmed: true,
    onboardingEligible: true,
  });
  assert.equal(confirmed.isError, false, 'SETTLEMENT_CONFIRMED deve classificar como não-erro');
  assert.match(confirmed.message, /liquidação/i);
  assert.match(confirmed.message, /KYA/i);

  const confirmedByFlag = classifyPixOutcome({ paymentConfirmed: true });
  assert.equal(confirmedByFlag.isError, false, 'paymentConfirmed=true deve classificar como não-erro');
  assert.match(confirmedByFlag.message, /KYA/i);

  for (const decision of ['REJECT_REFUNDED', 'REJECT_SETTLEMENT_UNVERIFIED', 'REJECT_TENANT_MISMATCH']) {
    const rejected = classifyPixOutcome({ decision, paymentConfirmed: false });
    assert.equal(rejected.isError, true, `${decision} deve classificar como erro (Notice error=true)`);
    assert.match(rejected.message, /rejeitad/i);
    assert.ok(rejected.message.includes(decision), `mensagem de rejeição deve incluir o código ${decision}`);
  }

  // Precedência fail-closed: REJECT_* prevalece mesmo se paymentConfirmed vier verdadeiro
  const conflictingReject = classifyPixOutcome({ decision: 'REJECT_REFUNDED', paymentConfirmed: true });
  assert.equal(conflictingReject.isError, true, 'REJECT_* deve prevalecer de forma fail-closed');
  assert.ok(conflictingReject.message.includes('REJECT_REFUNDED'));

  const synthetic = classifyPixOutcome({ verdict: 'signature_valid_synthetic' });
  assert.equal(synthetic.isError, false, 'signature_valid_synthetic deve classificar como não-erro');
  assert.match(synthetic.message, /synthetic-poc/i);
  assert.match(synthetic.message, /KYA não confirmados/i);

  for (const negative of [
    { verdict: 'signature_invalid' },
    { decision: 'UNKNOWN_DECISION' },
    {},
    null,
    undefined,
  ]) {
    assert.deepEqual(
      classifyPixOutcome(negative),
      { isError: true, message: 'Não verificável.' },
      'qualquer outro resultado deve falhar fechado como Não verificável.',
    );
  }

  // 3. Consumidor components/pix-verifier.tsx: classificação por classifyPixOutcome e normalização da chave pública
  const verifierSource = readFileSync(new URL('../components/pix-verifier.tsx', import.meta.url), 'utf8');

  assert.match(
    verifierSource,
    /import\s*\{[^}]*\bclassifyPixOutcome\b[^}]*\bnormalizeHexPublicKey\b[^}]*\}\s*from\s*['"]\.\.\/lib\/client['"]/,
    'PixVerifier deve importar classifyPixOutcome e normalizeHexPublicKey de ../lib/client',
  );
  assert.match(
    verifierSource,
    /import\s*\{[^}]*\bformatUiError\b[^}]*\}\s*from\s*['"]\.\.\/lib\/client['"]/,
    'PixVerifier deve importar formatUiError de ../lib/client',
  );
  assert.match(
    verifierSource,
    /setError\(\s*formatUiError\(\s*cause\s*,\s*'Falha ao verificar recibo Pix\.'\s*\)\s*\)/,
    'PixVerifier deve normalizar erros no bloco catch via formatUiError(cause, "Falha ao verificar recibo Pix.")',
  );
  assert.equal(
    verifierSource.includes("cause instanceof Error ? cause.message : 'Não verificável.'"),
    false,
    'PixVerifier não deve manter formatação manual cause instanceof Error ? cause.message',
  );
  assert.doesNotMatch(
    verifierSource,
    /isNegativeOutcome|!result\?\.decision/,
    'PixVerifier não deve usar a heurística antiga isNegativeOutcome = !positive && !result?.decision',
  );
  assert.match(
    verifierSource,
    /const\s+outcome\s*=\s*result\s*\?\s*classifyPixOutcome\(result\)\s*:\s*null\s*;/,
    'PixVerifier deve classificar o resultado usando classifyPixOutcome(result)',
  );
  assert.match(
    verifierSource,
    /<Notice\s+error=\{outcome\.isError\}>\{outcome\.message\}<\/Notice>/,
    "PixVerifier deve renderizar <Notice error={outcome.isError}>{outcome.message}</Notice> para atribuir erro e role='alert' a decisões REJECT_* e 'Não verificável.'",
  );
  assert.doesNotMatch(
    verifierSource,
    /<Notice>\{positive\?/,
    'PixVerifier não deve renderizar resultado criptográfico em <Notice> neutro sem prop error',
  );
  assert.doesNotMatch(
    verifierSource,
    /<h2>Assinatura do recibo · synthetic-poc<\/h2>/,
    'PixVerifier não deve rotular incondicionalmente o fluxo Enterprise como synthetic-poc',
  );
  assert.match(
    verifierSource,
    /const\s+normalizedKey\s*=\s*normalizeHexPublicKey\(key\)\s*;[\s\S]{0,220}\/\^\[a-f0-9\]\{64\}\$\/\.test\(normalizedKey\)[\s\S]{0,220}verify_receipt_json\(receipt,\s*normalizedKey\)/,
    'PixVerifier deve normalizar a chave com normalizeHexPublicKey(key) antes de validar e passar ao verify_receipt_json',
  );
  assert.doesNotMatch(
    verifierSource,
    /id="pix-key"[^>]*maxLength=\{64\}/,
    '<input id="pix-key"> não deve impor maxLength={64} rígido que trunca colagens com espaços nas bordas',
  );
  assert.match(
    verifierSource,
    /disabled=\{busy\s*\|\|\s*!receipt\s*\|\|\s*!normalizeHexPublicKey\(key\)\}[\s\S]{0,80}>Verificar localmente<\/button>/,
    'Botão Verificar localmente deve permanecer desabilitado quando !receipt || !normalizeHexPublicKey(key)',
  );

  // 4. Copy de apps/arkhe-enterprise/app/recibos/page.tsx alinhada ao contrato live-gateway com tenantIsolation ENFORCED
  const enterpriseRecibosSource = readFileSync(
    new URL('../../arkhe-enterprise/app/recibos/page.tsx', import.meta.url),
    'utf8',
  );
  assert.doesNotMatch(
    enterpriseRecibosSource,
    /Sem arquivo de recibos ou isolamento multi-tenant|Avaliação não ativa onboarding/i,
    '/recibos no Enterprise não deve contradizer tenantIsolation ENFORCED nem onboardingEligible do backend',
  );
  assert.match(
    enterpriseRecibosSource,
    /isolamento multi-tenant/i,
    '/recibos no Enterprise deve documentar o isolamento multi-tenant aplicado',
  );
  assert.match(
    enterpriseRecibosSource,
    /liquidação Pix/i,
    '/recibos no Enterprise deve documentar a verificação de liquidação Pix pela política do operador',
  );
});

test('test_pix_receipt_file_size_and_export_filename_contract', async () => {
  const {
    PIX_RECEIPT_MAX_BYTES,
    validatePixReceiptFileSize,
    buildPixVerificationExportFilename,
  } = await import('../lib/client.ts');

  assert.equal(PIX_RECEIPT_MAX_BYTES, 32768);

  assert.deepEqual(validatePixReceiptFileSize(1), { ok: true });
  assert.deepEqual(validatePixReceiptFileSize(32768), { ok: true });

  const oversized = validatePixReceiptFileSize(32769);
  assert.equal(oversized.ok, false);
  assert.match(oversized.error, /32 KiB/);

  const empty = validatePixReceiptFileSize(0);
  assert.equal(empty.ok, false);

  const negative = validatePixReceiptFileSize(-1);
  assert.equal(negative.ok, false);

  const nonFinite = validatePixReceiptFileSize(Number.NaN);
  assert.equal(nonFinite.ok, false);

  // Nome de arquivo determinístico e sanitizado
  assert.equal(buildPixVerificationExportFilename(null), 'laudo-pix.json');
  assert.equal(buildPixVerificationExportFilename(undefined), 'laudo-pix.json');
  assert.equal(buildPixVerificationExportFilename({}), 'laudo-pix.json');
  assert.equal(
    buildPixVerificationExportFilename({ verdict: 'signature_valid_synthetic' }),
    'laudo-pix-signature_valid_synthetic.json',
  );
  assert.equal(
    buildPixVerificationExportFilename({ decision: 'SETTLEMENT_CONFIRMED' }),
    'laudo-pix-settlement_confirmed.json',
  );
  assert.equal(
    buildPixVerificationExportFilename({ verdict: '../../etc/passwd?x=1' }),
    'laudo-pix-etc-passwd-x-1.json',
  );
  assert.equal(
    buildPixVerificationExportFilename({ verdict: '///...///' }),
    'laudo-pix.json',
  );
  const longToken = 'a'.repeat(120);
  assert.equal(
    buildPixVerificationExportFilename({ verdict: longToken }),
    `laudo-pix-${'a'.repeat(64)}.json`,
  );
});

test('test_pix_verifier_supports_json_upload_clear_copy_and_export', () => {
  const verifierSource = readFileSync(new URL('../components/pix-verifier.tsx', import.meta.url), 'utf8');

  // Upload .json com accept correto, disabled={busy}, reset de event.target.value e validação de tamanho
  assert.match(
    verifierSource,
    /import\s*\{[^}]*\bvalidatePixReceiptFileSize\b[^}]*\}\s*from\s*['"]\.\.\/lib\/client['"]/,
    'PixVerifier deve importar validatePixReceiptFileSize de ../lib/client',
  );
  assert.match(
    verifierSource,
    /<input[\s\S]*?type="file"[\s\S]*?accept="application\/json,\.json"[\s\S]*?disabled=\{busy\}[\s\S]*?onChange=\{[\s\S]*?event\.target\.value\s*=\s*''[\s\S]*?\}/,
    'PixVerifier deve oferecer <input type="file" accept="application/json,.json" disabled={busy}> resetando event.target.value no onChange',
  );

  // Reutilização de CopyButton sobre o JSON serializado do resultado
  assert.match(
    verifierSource,
    /import\s*\{\s*CopyButton\s*\}\s*from\s*['"]\.\/copy-button['"]/,
    'PixVerifier deve reutilizar CopyButton de ./copy-button',
  );
  assert.match(
    verifierSource,
    /<CopyButton[\s\S]*?value=\{formattedResult\}/,
    'PixVerifier deve passar o JSON serializado do resultado para CopyButton',
  );

  // Download .json usando buildPixVerificationExportFilename e revogação de Object URL
  assert.match(
    verifierSource,
    /import\s*\{[^}]*\bbuildPixVerificationExportFilename\b[^}]*\}\s*from\s*['"]\.\.\/lib\/client['"]/,
    'PixVerifier deve importar buildPixVerificationExportFilename de ../lib/client',
  );
  assert.match(
    verifierSource,
    /buildPixVerificationExportFilename\(result\)/,
    'Download JSON deve derivar o nome do arquivo via buildPixVerificationExportFilename(result)',
  );
  assert.match(
    verifierSource,
    /from\s+['"]@arkhe\/offline-web-policy\/blob-download['"]/,
    'PixVerifier deve importar triggerBlobDownload do pacote compartilhado',
  );
  assert.match(
    verifierSource,
    /triggerBlobDownload\(/,
    'Download JSON deve delegar para triggerBlobDownload compartilhado',
  );
  assert.doesNotMatch(
    verifierSource,
    /URL\.revokeObjectURL\(/,
    'PixVerifier não deve revogar Object URL inline de forma síncrona',
  );

  // Botão "Limpar" limpando recibo, chave, resultado e erro
  assert.match(
    verifierSource,
    /function\s+clearAll\(\)\s*\{[\s\S]*?setReceipt\(''\)[\s\S]*?setKey\(''\)[\s\S]*?reset\(\)/,
    'PixVerifier deve definir clearAll() limpando recibo, chave, resultado e erro',
  );
  assert.match(
    verifierSource,
    /<button[^>]*onClick=\{clearAll\}[^>]*>Limpar<\/button>/,
    'PixVerifier deve renderizar botão "Limpar" conectado a clearAll',
  );
});

test('test_pix_verifier_formats_errors_without_duplicate_prefix_or_blank_message', async () => {
  const { formatUiError } = await import('../lib/client.ts');
  const fallback = 'Falha ao verificar recibo Pix.';

  // 1. Error com mensagem vazia/espaços cai no fallback pt-BR não-vazio
  assert.equal(
    formatUiError(new Error('   '), fallback),
    fallback,
    'formatUiError deve retornar fallback pt-BR não-vazio para Error("   ")',
  );

  // 2. Mensagem que já inicia com "Não verificável." não pode duplicar prefixo
  const alreadyPrefixed = formatUiError(new Error('Não verificável.'), fallback);
  assert.equal(alreadyPrefixed, 'Não verificável.');
  const formatPixNotice = (errorText) =>
    errorText.startsWith('Não verificável.') ? errorText : `Não verificável. ${errorText}`;
  assert.equal(formatPixNotice(alreadyPrefixed), 'Não verificável.');
  assert.equal(
    formatPixNotice(alreadyPrefixed).includes('Não verificável. Não verificável.'),
    false,
    'Notice de erro do Pix nunca deve produzir "Não verificável. Não verificável."',
  );
  assert.equal(
    formatPixNotice(formatUiError(new Error('   '), fallback)),
    `Não verificável. ${fallback}`,
  );

  // 3. Consumidor components/pix-verifier.tsx aplica formatUiError e guarda de prefixo
  const verifierSource = readFileSync(new URL('../components/pix-verifier.tsx', import.meta.url), 'utf8');
  assert.match(
    verifierSource,
    /import\s*\{[^}]*\bformatUiError\b[^}]*\}\s*from\s*['"]\.\.\/lib\/client['"]/,
    'PixVerifier deve importar formatUiError de ../lib/client',
  );
  assert.match(
    verifierSource,
    /setError\(formatUiError\(cause,\s*'Falha ao verificar recibo Pix\.'\)\)/,
    'PixVerifier deve usar formatUiError(cause, fallback) no catch de verify()',
  );
  assert.equal(
    verifierSource.includes('<Notice error>Não verificável. {error}</Notice>'),
    false,
    'PixVerifier não deve concatenar "Não verificável." incondicionalmente',
  );
  assert.match(
    verifierSource,
    /error\.startsWith\('Não verificável\.'\)/,
    'PixVerifier deve guardar contra prefixo duplicado "Não verificável."',
  );
});
