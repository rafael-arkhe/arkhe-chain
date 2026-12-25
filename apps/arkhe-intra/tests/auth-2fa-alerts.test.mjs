import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

process.env.ARKHE_INTRA_DATA_DIR = mkdtempSync(join(tmpdir(), 'arkhe-2fa-alerts-'));
execFileSync(process.execPath, [fileURLToPath(new URL('../scripts/setup.mjs', import.meta.url))], {
  env: process.env,
  stdio: 'pipe',
});

const {
  createTotpService,
  decodeBase32,
  encodeBase32,
  totpService,
  beginTotpSetup,
  confirmTotpSetup,
  getTotpStatus,
  registerSuspiciousActivitySink,
  clearSuspiciousActivitySinks,
  sanitizeAlertMetadata,
} = await import('../lib/auth-security.mjs');
const { login } = await import('../lib/auth.mjs');
const { handle } = await import('../lib/http.mjs');
const { auditIntegrity, db, events, purgeExpiredIntraIdentityRecords } = await import('../lib/store.mjs');

const ORIGIN = 'http://127.0.0.1:3003';
const credentials = JSON.parse(
  readFileSync(join(process.env.ARKHE_INTRA_DATA_DIR, 'credentials.json'), 'utf8'),
);
const authorCred = credentials.find(c => c.email === 'author@arkhe.local');
const ownerCred = credentials.find(c => c.email === 'owner@arkhe.local');

async function apiCall(path, { method = 'GET', token, body, headers = {} } = {}) {
  const reqHeaders = {
    Origin: ORIGIN,
    ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
    ...(token ? { Cookie: `arkhe_session=${token}` } : {}),
    ...headers,
  };
  const url = `${ORIGIN}/api/${path}`;
  const pathOnly = path.split('?')[0];
  return handle(
    new Request(url, {
      method,
      headers: reqHeaders,
      ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    }),
    pathOnly.split('/'),
  );
}

function extractSessionCookie(response) {
  const setCookie = response.headers.get('set-cookie') || '';
  return /arkhe_session=([a-f0-9]{64})/.exec(setCookie)?.[1] || null;
}

test('RFC 6238: vetores oficiais SHA1 e SHA256, janela configurável e Base32 fail-closed', () => {
  // RFC 6238 Appendix B: chave ASCII "12345678901234567890" (20 bytes) para SHA1
  const sha1Secret = encodeBase32(Buffer.from('12345678901234567890', 'ascii'));
  assert.equal(sha1Secret, 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ');
  assert.equal(decodeBase32(sha1Secret)?.toString('ascii'), '12345678901234567890');

  // RFC 6238 Appendix B: T=59s -> 8 dígitos = 94287082 (SHA1)
  const codeSha1 = totpService.generateCode(sha1Secret, {
    algorithm: 'SHA1',
    digits: 8,
    period: 30,
    nowMs: 59_000,
  });
  assert.equal(codeSha1, '94287082');

  // RFC 6238 Appendix B: chave ASCII 32 bytes para SHA256, T=59s -> 46119246
  const sha256Secret = encodeBase32(Buffer.from('12345678901234567890123456789012', 'ascii'));
  const codeSha256 = totpService.generateCode(sha256Secret, {
    algorithm: 'SHA256',
    digits: 8,
    period: 30,
    nowMs: 59_000,
  });
  assert.equal(codeSha256, '46119246');

  // Janela configurável: código do step anterior aceito com window=1, rejeitado com window=0
  const svc = createTotpService({ algorithm: 'SHA256', digits: 6, period: 30, window: 1 });
  const secret = svc.generateSecret();
  const t0 = 1_700_000_010_000; // step T
  const codeAtT0 = svc.generateCode(secret, { nowMs: t0 });
  const acceptedWithWindow1 = svc.verifyCode(secret, codeAtT0, { nowMs: t0 + 30_000, window: 1 });
  assert.equal(acceptedWithWindow1.valid, true);
  assert.equal(acceptedWithWindow1.drift, -1);

  const rejectedWithWindow0 = svc.verifyCode(secret, codeAtT0, { nowMs: t0 + 30_000, window: 0 });
  assert.equal(rejectedWithWindow0.valid, false);
  assert.equal(rejectedWithWindow0.reason, 'mismatch');

  // Fail-closed: Base32 inválido e formato inválido
  assert.equal(decodeBase32('INVALID!@#SECRET'), null);
  assert.equal(svc.verifyCode('INVALID!@#SECRET', '123456').reason, 'invalid_secret');
  assert.equal(svc.verifyCode(secret, 'abc').reason, 'invalid_format');
  assert.equal(svc.verifyCode(secret, '').reason, 'missing_code');
});

test('consumer_login_with_2fa_blocks_missing_invalid_replayed_and_accepts_valid_totp', async () => {
  clearSuspiciousActivitySinks();
  db().exec('DELETE FROM login_attempts; DELETE FROM security_alerts; DELETE FROM account_totp;');

  const receivedAlerts = [];
  const unsubscribe = registerSuspiciousActivitySink({
    emit(alert) {
      receivedAlerts.push(alert);
    },
  });

  try {
    // 1. Login inicial sem 2FA para configurar 2FA via API HTTP real
    const initialLogin = await apiCall('login', {
      method: 'POST',
      body: { email: authorCred.email, password: authorCred.password },
      headers: { 'X-Forwarded-For': '198.51.100.10', 'User-Agent': 'ArkheTestBrowser/1.0' },
    });
    assert.equal(initialLogin.status, 200);
    const initialToken = extractSessionCookie(initialLogin);
    assert.ok(initialToken, 'login inicial deve emitir cookie de sessão');

    // 2. Inicia setup de 2FA (TOTP)
    const setupRes = await apiCall('security/totp/setup', {
      method: 'POST',
      token: initialToken,
      body: { algorithm: 'SHA1', digits: 6, period: 30 },
    });
    assert.equal(setupRes.status, 201);
    const setup = await setupRes.json();
    assert.ok(setup.secret && setup.secret.length >= 16);
    assert.ok(setup.otpauthUri.startsWith('otpauth://totp/'));

    // Status público nunca expõe o segredo
    const statusBefore = await (await apiCall('security/totp', { token: initialToken })).json();
    assert.equal(statusBefore.enabled, false);
    assert.equal(statusBefore.pendingSetup, true);
    assert.equal('secret' in statusBefore, false);

    // 3. Confirma ativação de 2FA com código TOTP válido
    const nowMs = Date.now();
    const confirmCode = totpService.generateCode(setup.secret, { nowMs });
    const enableRes = await apiCall('security/totp/enable', {
      method: 'POST',
      token: initialToken,
      body: { code: confirmCode },
    });
    assert.equal(enableRes.status, 200);
    const enabledStatus = await enableRes.json();
    assert.equal(enabledStatus.enabled, true);
    assert.equal('secret' in enabledStatus, false);

    // 4. FAIL-CLOSED: login sem código TOTP bloqueado (401 TOTP_REQUIRED, sem cookie)
    const missingTotpRes = await apiCall('login', {
      method: 'POST',
      body: { email: authorCred.email, password: authorCred.password },
      headers: { 'X-Forwarded-For': '198.51.100.10', 'User-Agent': 'ArkheTestBrowser/1.0' },
    });
    assert.equal(missingTotpRes.status, 401);
    assert.equal(extractSessionCookie(missingTotpRes), null);
    const missingBody = await missingTotpRes.json();
    assert.equal(missingBody.code, 'TOTP_REQUIRED');
    assert.equal(missingBody.totpRequired, true);

    // 5. FAIL-CLOSED: login com código TOTP inválido bloqueado (401 TOTP_INVALID, sem cookie)
    const wrongCode = confirmCode === '000000' ? '999999' : '000000';
    const invalidTotpRes = await apiCall('login', {
      method: 'POST',
      body: { email: authorCred.email, password: authorCred.password, totpCode: wrongCode },
      headers: { 'X-Forwarded-For': '198.51.100.10', 'User-Agent': 'ArkheTestBrowser/1.0' },
    });
    assert.equal(invalidTotpRes.status, 401);
    assert.equal(extractSessionCookie(invalidTotpRes), null);
    const invalidBody = await invalidTotpRes.json();
    assert.equal(invalidBody.code, 'TOTP_INVALID');

    // 6. FAIL-CLOSED ANTI-REPLAY: reutilizar o código já consumido na ativação é bloqueado
    const replayConfirmRes = await apiCall('login', {
      method: 'POST',
      body: { email: authorCred.email, password: authorCred.password, totpCode: confirmCode },
      headers: { 'X-Forwarded-For': '198.51.100.10', 'User-Agent': 'ArkheTestBrowser/1.0' },
    });
    assert.equal(replayConfirmRes.status, 401);
    assert.equal(extractSessionCookie(replayConfirmRes), null);
    const replayBody = await replayConfirmRes.json();
    assert.equal(replayBody.code, 'TOTP_REPLAYED');
    assert.ok(
      receivedAlerts.some(a => a.kind === 'totp_replay_attempt' && a.severity === 'high'),
      'tentativa de replay TOTP deve disparar alerta estruturado de alta severidade',
    );

    // 7. SUCESSO no próximo intervalo (T+1) com código TOTP válido e não consumido
    const nextStepMs = nowMs + 30_000;
    const validNextCode = totpService.generateCode(setup.secret, { nowMs: nextStepMs });
    const okLogin = await login(authorCred.email, authorCred.password, {
      totpCode: validNextCode,
      context: {
        ip: '198.51.100.10',
        userAgent: 'ArkheTestBrowser/1.0',
        origin: ORIGIN,
        nowMs: nextStepMs,
      },
    });
    assert.ok(okLogin.token && okLogin.token.length === 64);
    assert.equal(okLogin.user.email, authorCred.email);

    // 8. ANTI-REPLAY novamente: tentar reutilizar `validNextCode` no mesmo intervalo falha fechado
    await assert.rejects(
      () =>
        login(authorCred.email, authorCred.password, {
          totpCode: validNextCode,
          context: {
            ip: '198.51.100.10',
            userAgent: 'ArkheTestBrowser/1.0',
            origin: ORIGIN,
            nowMs: nextStepMs + 1_000,
          },
        }),
      error => error.status === 401 && error.code === 'TOTP_REPLAYED',
    );

    // 9. Desativação exige código válido no próximo intervalo (falha com código inválido)
    const badDisable = await apiCall('security/totp/disable', {
      method: 'POST',
      token: okLogin.token,
      body: { code: '111111' },
    });
    assert.equal(badDisable.status, 401);

    // Avança para o intervalo seguinte usando clock real para o endpoint HTTP
    db().prepare('UPDATE account_totp SET last_used_step = ? WHERE user_id = ?').run(0, okLogin.user.id);
    const liveDisableCode = totpService.generateCode(setup.secret);
    const okDisable = await apiCall('security/totp/disable', {
      method: 'POST',
      token: okLogin.token,
      body: { code: liveDisableCode },
    });
    assert.equal(okDisable.status, 200);
    assert.equal((await okDisable.json()).enabled, false);
  } finally {
    unsubscribe();
    clearSuspiciousActivitySinks();
  }
});

test('consumer_suspicious_login_alerts_emit_structured_events_without_leaking_secrets', async () => {
  clearSuspiciousActivitySinks();
  db().exec('DELETE FROM login_attempts; DELETE FROM security_alerts; DELETE FROM auth_login_history; DELETE FROM account_totp;');

  const sinkAlerts = [];
  const unsubscribe = registerSuspiciousActivitySink({
    emit(alert) {
      sinkAlerts.push(alert);
    },
  });

  const sentinelWrongPassword = 'SENHA-ERRADA-NAO-VAZAR-987654321';
  let totpSecretSentinel = '';
  let totpCodeSentinel = '';

  try {
    // 1. Múltiplas falhas consecutivas (threshold=3) disparam alerta estruturado
    for (let i = 0; i < 3; i += 1) {
      await assert.rejects(
        () =>
          login(ownerCred.email, sentinelWrongPassword, {
            context: {
              ip: '203.0.113.44',
              userAgent: 'SuspiciousBot/0.1',
              origin: ORIGIN,
              nowMs: Date.UTC(2026, 5, 10, 14, 0, 0) + i * 1000,
            },
          }),
        error => error.status === 401,
      );
    }
    assert.ok(
      sinkAlerts.some(a => a.kind === 'consecutive_auth_failures' && a.metadata.attemptCount === 3),
      '3 falhas consecutivas devem disparar alerta consecutive_auth_failures',
    );

    // 2. Login legítimo inicial (horário normal 14h UTC) cria baseline de IP/User-Agent
    const baseline = await login(ownerCred.email, ownerCred.password, {
      context: {
        ip: '198.51.100.20',
        userAgent: 'ArkheDesktop/2.0',
        origin: ORIGIN,
        nowMs: Date.UTC(2026, 5, 10, 14, 5, 0),
      },
      policy: { trustedOrigins: [ORIGIN] },
    });

    // Ativa 2FA para validar também ausência de vazamento de segredo/código TOTP
    const setup = beginTotpSetup(baseline.user);
    totpSecretSentinel = setup.secret;
    const tAnomalous = Date.UTC(2026, 5, 11, 3, 15, 0); // 03:15 UTC -> horário anômalo [0, 5)
    const confirmCode = totpService.generateCode(setup.secret, { nowMs: tAnomalous - 60_000 });
    confirmTotpSetup(baseline.user, confirmCode, { nowMs: tAnomalous - 60_000 });
    totpCodeSentinel = totpService.generateCode(setup.secret, { nowMs: tAnomalous });

    // 3. Login de novo IP + novo User-Agent + horário anômalo + origem anômala
    const suspiciousLogin = await login(ownerCred.email, ownerCred.password, {
      totpCode: totpCodeSentinel,
      context: {
        ip: '203.0.113.99',
        userAgent: 'UnknownMobile/9.9',
        origin: 'https://origem-desconhecida.example',
        nowMs: tAnomalous,
      },
      policy: {
        trustedOrigins: [ORIGIN],
        anomalousUtcStartHour: 0,
        anomalousUtcEndHour: 5,
      },
    });

    assert.ok(
      sinkAlerts.some(a => a.kind === 'new_ip_or_user_agent'),
      'novo IP/User-Agent deve disparar alerta new_ip_or_user_agent',
    );
    assert.ok(
      sinkAlerts.some(a => a.kind === 'anomalous_login_time'),
      'horário anômalo (03h UTC) deve disparar alerta anomalous_login_time',
    );
    assert.ok(
      sinkAlerts.some(a => a.kind === 'anomalous_origin'),
      'origem fora da lista confiável deve disparar alerta anomalous_origin',
    );

    // 4. Consulta via API HTTP GET /api/security/alerts e integridade da cadeia BLAKE3
    const alertsRes = await apiCall('security/alerts?limit=20', { token: suspiciousLogin.token });
    assert.equal(alertsRes.status, 200);
    const { alerts } = await alertsRes.json();
    assert.ok(alerts.length >= 4);
    assert.equal(auditIntegrity(), true, 'trilha de auditoria encadeada deve permanecer íntegra');

    // 5. Privacidade: usuário não-owner não vê alertas do owner
    const authorLogin = await login(authorCred.email, authorCred.password, {
      context: {
        ip: '198.51.100.50',
        userAgent: 'ArkheDesktop/2.0',
        origin: ORIGIN,
        nowMs: Date.UTC(2026, 5, 11, 15, 0, 0),
      },
    });
    const authorAlertsRes = await apiCall('security/alerts', { token: authorLogin.token });
    assert.equal(authorAlertsRes.status, 200);
    const authorAlerts = (await authorAlertsRes.json()).alerts;
    assert.equal(
      authorAlerts.some(a => a.userId === baseline.user.id),
      false,
      'usuário não-owner não deve visualizar alertas de outra conta',
    );

    // 6. ZERO VAZAMENTO DE SEGREDOS em sink, API e audit log
    const serializedAll = JSON.stringify({
      sinkAlerts,
      apiAlerts: alerts,
      auditEvents: events(),
    });
    for (const secretValue of [
      ownerCred.password,
      sentinelWrongPassword,
      totpSecretSentinel,
      totpCodeSentinel,
      baseline.token,
      suspiciousLogin.token,
    ]) {
      assert.equal(
        serializedAll.includes(secretValue),
        false,
        `nenhum alerta ou log de auditoria pode vazar segredos (${secretValue.slice(0, 6)}...)`,
      );
    }

    // Sanitizador descarta chaves sensíveis diretamente
    const sanitized = sanitizeAlertMetadata({
      attemptCount: 4,
      password: 'leak',
      totpSecret: 'leak',
      totpCode: '123456',
      token: 'leak',
      safeLabel: 'ok',
    });
    assert.deepEqual(sanitized, { attemptCount: 4, safeLabel: 'ok' });
  } finally {
    unsubscribe();
    clearSuspiciousActivitySinks();
  }
});

test('UI de login e credenciais expõe fluxos 2FA e alertas em pt-BR sem sinks inseguros', () => {
  const loginFormSrc = readFileSync(
    fileURLToPath(new URL('../app/login/login-form.tsx', import.meta.url)),
    'utf8',
  );
  const credentialsSrc = readFileSync(
    fileURLToPath(new URL('../app/credenciais/page.tsx', import.meta.url)),
    'utf8',
  );
  const securityPanelSrc = readFileSync(
    fileURLToPath(new URL('../components/account-security-panel.tsx', import.meta.url)),
    'utf8',
  );
  assert.ok(loginFormSrc.includes('Código 2FA (TOTP)'));
  assert.ok(loginFormSrc.includes('TOTP_REQUIRED'));
  assert.ok(credentialsSrc.includes('<AccountSecurityPanel'));
  assert.ok(securityPanelSrc.includes('Segurança da conta · 2FA (TOTP) e alertas de login'));
  assert.ok(securityPanelSrc.includes('Alertas recentes de login e atividade suspeita'));
  assert.equal(loginFormSrc.includes('dangerouslySetInnerHTML'), false);
  assert.equal(credentialsSrc.includes('dangerouslySetInnerHTML'), false);
  assert.equal(securityPanelSrc.includes('dangerouslySetInnerHTML'), false);
});

test('consumer_lgpd_retention_purges_expired_login_history_and_security_alerts_after_real_login_flow', async () => {
  clearSuspiciousActivitySinks();
  db().exec('DELETE FROM login_attempts; DELETE FROM security_alerts; DELETE FROM auth_login_history; DELETE FROM account_totp;');

  const dayMs = 24 * 60 * 60 * 1000;
  const tNow = Date.UTC(2026, 11, 24, 15, 0, 0);
  const tOld = tNow - 95 * dayMs;
  const tRecent = tNow - 5 * dayMs;

  // 1. Fluxo real de login antigo (> 90 dias) com origem anômala gera registro em auth_login_history e security_alerts
  await login(authorCred.email, authorCred.password, {
    context: {
      ip: '198.51.100.77',
      userAgent: 'LegacyClient/1.0',
      origin: 'https://origem-expirada.example',
      nowMs: tOld,
    },
    policy: { trustedOrigins: [ORIGIN] },
  });

  // 2. Fluxo real de login recente (< 90 dias) com novo IP/User-Agent gera novo registro em auth_login_history e security_alerts
  await login(authorCred.email, authorCred.password, {
    context: {
      ip: '203.0.113.88',
      userAgent: 'CurrentClient/2.0',
      origin: ORIGIN,
      nowMs: tRecent,
    },
    policy: { trustedOrigins: [ORIGIN] },
  });

  const loginsBefore = db().prepare('SELECT COUNT(*) AS n FROM auth_login_history').get().n;
  const alertsBefore = db().prepare('SELECT COUNT(*) AS n FROM security_alerts').get().n;
  assert.equal(loginsBefore, 2, 'esperados 2 registros de histórico de login antes do expurgo');
  assert.ok(alertsBefore >= 2, 'esperados alertas antigo e recente antes do expurgo');

  // 3. Executa expurgo LGPD com TTL padrão de 90 dias
  const receipt = purgeExpiredIntraIdentityRecords(db(), tNow);
  assert.equal(receipt.scope, 'intra-identity');
  assert.equal(receipt.policyStatus, 'enforced');
  assert.equal(receipt.deletedByTable.auth_login_history, 1);
  assert.ok(receipt.deletedByTable.security_alerts >= 1);
  assert.match(receipt.digest, /^[0-9a-f]{64}$/);

  // 4. Apenas o histórico e os alertas recentes permanecem; trilha append-only events segue íntegra
  const remainingLogins = db().prepare('SELECT ip, logged_in_at FROM auth_login_history').all();
  assert.equal(remainingLogins.length, 1);
  assert.equal(remainingLogins[0].ip, '203.0.113.88');

  const remainingAlerts = db().prepare('SELECT ip, detected_at FROM security_alerts').all();
  assert.ok(remainingAlerts.length >= 1);
  assert.equal(
    remainingAlerts.some(row => row.ip === '198.51.100.77'),
    false,
    'alertas expirados (> 90 dias) não devem permanecer após expurgo LGPD',
  );
  assert.equal(auditIntegrity(), true, 'trilha de auditoria encadeada deve permanecer íntegra após expurgo LGPD');
});
