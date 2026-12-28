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
  SECURITY_ALERT_SEVERITIES,
  filterSecurityAlerts,
  summarizeSecurityAlertsBySeverity,
  formatSecurityAlertsCsv,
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

test('test_totp_setup_renders_local_fail_closed_qr_svg', async () => {
  const { encodeTotpQrSvgPath, TOTP_QR_MAX_BYTES, TOTP_QR_QUIET_ZONE } = await import(
    '../lib/totp-qr.ts'
  );
  assert.equal(TOTP_QR_MAX_BYTES, 512);
  assert.equal(TOTP_QR_QUIET_ZONE, 4);

  // (a) Geração determinística de matriz válida para otpauth://totp/... produzida por beginTotpSetup
  db().exec('DELETE FROM account_totp;');
  const setup = beginTotpSetup({ id: 'qr-test-user', email: 'author@arkhe.local' });
  const first = encodeTotpQrSvgPath(setup.otpauthUri);
  const second = encodeTotpQrSvgPath(setup.otpauthUri);

  assert.equal(first.ok, true, 'URI otpauth://totp/ produzida por beginTotpSetup deve gerar QR válido');
  assert.equal(second.ok, true);
  assert.equal(first.version >= 1 && first.version <= 18, true);
  assert.equal(first.size, 17 + 4 * first.version);
  assert.equal(first.quietZone, 4);
  assert.equal(first.viewBoxSize, first.size + 8);
  assert.equal(first.modules instanceof Uint8Array, true);
  assert.equal(first.modules.length, first.size * first.size);
  assert.deepEqual(first.modules, second.modules, 'matriz QR deve ser determinística');
  assert.equal(first.pathData, second.pathData, 'path SVG deve ser determinístico');
  assert.ok(first.pathData.length > 0, 'path SVG consolidado não deve ser vazio');
  assert.match(
    first.pathData,
    /^[Mhvz0-9\s-]+$/,
    'path SVG deve conter apenas comandos vetoriais seguros sem markup HTML',
  );

  // Verifica padrões localizadores 7x7 nos 3 cantos (top-left, top-right, bottom-left)
  const at = (r, c) => first.modules[r * first.size + c];
  for (const [originR, originC] of [
    [0, 0],
    [0, first.size - 7],
    [first.size - 7, 0],
  ]) {
    for (let dr = 0; dr < 7; dr += 1) {
      for (let dc = 0; dc < 7; dc += 1) {
        const isBorder = dr === 0 || dr === 6 || dc === 0 || dc === 6;
        const isCenter = dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4;
        const expected = isBorder || isCenter ? 1 : 0;
        assert.equal(
          at(originR + dr, originC + dc),
          expected,
          `padrão localizador inválido em (${originR + dr}, ${originC + dc})`,
        );
      }
    }
  }
  // Módulo escuro fixo (4*V + 9, 8) e padrão de temporização alternado na linha/coluna 6
  assert.equal(at(4 * first.version + 9, 8), 1, 'módulo escuro fixo obrigatório ausente');
  for (let i = 8; i < first.size - 8; i += 1) {
    assert.equal(at(6, i), i % 2 === 0 ? 1 : 0, `timing pattern horizontal inválido na coluna ${i}`);
    assert.equal(at(i, 6), i % 2 === 0 ? 1 : 0, `timing pattern vertical inválido na linha ${i}`);
  }

  // (b) Rejeição fail-closed de URIs fora do contrato e payloads > 512 bytes
  assert.deepEqual(encodeTotpQrSvgPath('http://example.com/?secret=JBSWY3DPEHPK3PXP'), {
    ok: false,
    reason: 'invalid_uri',
  });
  assert.deepEqual(encodeTotpQrSvgPath('javascript:alert(1)?secret=JBSWY3DPEHPK3PXP'), {
    ok: false,
    reason: 'invalid_uri',
  });
  assert.deepEqual(encodeTotpQrSvgPath('otpauth://hotp/Arkhe:user?secret=JBSWY3DPEHPK3PXP'), {
    ok: false,
    reason: 'invalid_uri',
  });
  assert.deepEqual(encodeTotpQrSvgPath('otpauth://totp/Arkhe:user?secret='), {
    ok: false,
    reason: 'invalid_uri',
  });
  assert.deepEqual(encodeTotpQrSvgPath('otpauth://totp/Arkhe:user?issuer=Arkhe'), {
    ok: false,
    reason: 'invalid_uri',
  });
  const oversizedUri = `otpauth://totp/Arkhe:user@arkhe.local?secret=${'A'.repeat(500)}`;
  assert.ok(Buffer.byteLength(oversizedUri, 'utf8') > 512);
  assert.deepEqual(encodeTotpQrSvgPath(oversizedUri), {
    ok: false,
    reason: 'payload_too_long',
  });

  // (c) Renderização declarativa de <svg> acessível e ausência de dangerouslySetInnerHTML / hex hardcoded
  const securityPanelSrc = readFileSync(
    fileURLToPath(new URL('../components/account-security-panel.tsx', import.meta.url)),
    'utf8',
  );
  assert.ok(
    securityPanelSrc.includes('encodeTotpQrSvgPath'),
    'account-security-panel.tsx deve consumir encodeTotpQrSvgPath',
  );
  assert.ok(
    securityPanelSrc.includes('<svg') &&
      securityPanelSrc.includes('role="img"') &&
      securityPanelSrc.includes('aria-label="QR code para configuração 2FA (TOTP)"'),
    'account-security-panel.tsx deve renderizar <svg role="img" aria-label="QR code para configuração 2FA (TOTP)">',
  );
  assert.ok(
    securityPanelSrc.includes('<path') && securityPanelSrc.includes('totpQr.pathData'),
    'account-security-panel.tsx deve consolidar módulos escuros em um único <path>',
  );
  assert.equal(securityPanelSrc.includes('dangerouslySetInnerHTML'), false);

  const credentialsCss = readFileSync(
    fileURLToPath(new URL('../app/credentials.css', import.meta.url)),
    'utf8',
  );
  const qrCssLines = credentialsCss
    .split('\n')
    .filter(line => line.includes('.totp-qr-'));
  assert.ok(qrCssLines.length > 0, 'credentials.css deve estilizar o bloco .totp-qr-*');
  for (const line of qrCssLines) {
    assert.equal(
      /#[0-9a-f]{3,8}\b/i.test(line),
      false,
      `credentials.css não deve usar hex hardcoded nas regras .totp-qr-*: ${line}`,
    );
  }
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

test('test_security_alerts_panel_filters_csv_export_and_ip_copy', () => {
  // 1. Contrato fechado de severidades
  assert.deepEqual([...SECURITY_ALERT_SEVERITIES], ['high', 'medium', 'low']);
  assert.equal(Object.isFrozen(SECURITY_ALERT_SEVERITIES), true);

  const sampleAlerts = [
    {
      id: 'alert-high-1',
      kind: 'totp_replay_attempt',
      severity: 'high',
      userId: 'u-1',
      email: 'owner@arkhe.local',
      message: "=CMD|'/C calc'!A0",
      detectedAt: '2026-12-27T10:00:00.000Z',
      ip: '203.0.113.10',
      userAgent: 'SuspiciousBot/1.0',
      origin: 'https://evil.example',
      metadata: {},
    },
    {
      id: 'alert-medium-1',
      kind: 'new_ip_or_user_agent',
      severity: 'medium',
      userId: 'u-1',
      email: 'owner@arkhe.local',
      message: '+SUM(1,2) novo acesso com "aspas", vírgula',
      detectedAt: '2026-12-27T11:00:00.000Z',
      ip: '198.51.100.42',
      userAgent: 'ArkheBrowser/2.0',
      origin: 'http://127.0.0.1:3003',
      metadata: {},
    },
    {
      id: 'alert-low-1',
      kind: 'anomalous_login_time',
      severity: 'low',
      userId: 'u-1',
      email: 'owner@arkhe.local',
      message: 'Login autenticado em horário anômalo (03h UTC).',
      detectedAt: '2026-12-27T03:15:00.000Z',
      ip: null,
      userAgent: 'ArkheBrowser/2.0',
      origin: '\t@HYPERLINK("http://evil.example")',
      metadata: {},
    },
    {
      id: 'alert-low-2',
      kind: 'anomalous_origin',
      severity: 'low',
      userId: 'u-1',
      email: 'owner@arkhe.local',
      message: '-2+3 tentativa com prefixo negativo',
      detectedAt: '2026-12-27T04:00:00.000Z',
      ip: '\r=1+1',
      userAgent: 'ArkheBrowser/2.0',
      origin: 'https://untrusted.example',
      metadata: {},
    },
  ];

  // 2. Resumo em passagem única O(N) por severidade
  assert.deepEqual(summarizeSecurityAlertsBySeverity(sampleAlerts), {
    total: 4,
    high: 1,
    medium: 1,
    low: 2,
  });
  assert.deepEqual(summarizeSecurityAlertsBySeverity([]), {
    total: 0,
    high: 0,
    medium: 0,
    low: 0,
  });

  // 3. Filtragem por severidade, busca livre e fallback fail-closed de severidade inválida para 'all'
  assert.deepEqual(
    filterSecurityAlerts(sampleAlerts, { severity: 'high' }).map(a => a.id),
    ['alert-high-1'],
  );
  assert.deepEqual(
    filterSecurityAlerts(sampleAlerts, { severity: 'medium' }).map(a => a.id),
    ['alert-medium-1'],
  );
  assert.deepEqual(
    filterSecurityAlerts(sampleAlerts, { severity: 'low' }).map(a => a.id),
    ['alert-low-1', 'alert-low-2'],
  );
  assert.deepEqual(
    filterSecurityAlerts(sampleAlerts, { q: '198.51.100.42' }).map(a => a.id),
    ['alert-medium-1'],
  );
  assert.deepEqual(
    filterSecurityAlerts(sampleAlerts, { q: 'horário anômalo', severity: 'low' }).map(a => a.id),
    ['alert-low-1'],
  );
  assert.equal(
    filterSecurityAlerts(sampleAlerts, { severity: 'critical-invalid' }).length,
    sampleAlerts.length,
    'severidade inválida deve cair em fallback fail-closed para all',
  );
  assert.equal(
    filterSecurityAlerts(sampleAlerts, { severity: 'HIGH' }).length,
    sampleAlerts.length,
    'severidade fora do conjunto fechado deve cair em fallback fail-closed para all',
  );

  // 4. Serialização CSV sanitizada contra formula injection (RFC 4180 + prefixo ')
  const csv = formatSecurityAlertsCsv(sampleAlerts);
  const csvLines = csv.split('\n');
  assert.equal(csvLines[0], 'id,detectedAt,kind,severity,message,ip,origin,email,userAgent');
  assert.equal(csvLines.length, 5);
  assert.ok(
    csvLines[1].includes("'=CMD|'/C calc'!A0"),
    'payload =CMD deve ser neutralizado com prefixo apóstrofo antes do escape CSV',
  );
  assert.equal(
    csvLines[1].includes(",=CMD|'/C calc'!A0"),
    false,
    'célula maliciosa nunca pode começar diretamente com =',
  );
  assert.ok(
    csvLines[2].includes(`"'+SUM(1,2) novo acesso com ""aspas"", vírgula"`),
    'célula com + e aspas/vírgula deve receber prefixo apóstrofo e escape RFC 4180',
  );
  assert.ok(
    csvLines[3].includes(`"'\t@HYPERLINK(""http://evil.example"")"`),
    'célula iniciada por tab/@ deve ser neutralizada com apóstrofo',
  );
  assert.ok(
    csvLines[4].includes("'-2+3 tentativa com prefixo negativo") &&
      csvLines[4].includes(`"'\r=1+1"`),
    'células iniciadas por - e \\r devem ser neutralizadas com apóstrofo',
  );

  // 5. Contrato consumidor em AccountSecurityPanel (falha imediatamente se controles forem removidos)
  const securityPanelSrc = readFileSync(
    fileURLToPath(new URL('../components/account-security-panel.tsx', import.meta.url)),
    'utf8',
  );
  assert.ok(
    securityPanelSrc.includes('filterSecurityAlerts'),
    'account-security-panel.tsx deve consumir filterSecurityAlerts',
  );
  assert.ok(
    securityPanelSrc.includes('summarizeSecurityAlertsBySeverity'),
    'account-security-panel.tsx deve consumir summarizeSecurityAlertsBySeverity',
  );
  assert.ok(
    securityPanelSrc.includes('formatSecurityAlertsCsv'),
    'account-security-panel.tsx deve consumir formatSecurityAlertsCsv',
  );
  assert.ok(
    securityPanelSrc.includes('SearchFilterField'),
    'account-security-panel.tsx deve reutilizar SearchFilterField',
  );
  assert.ok(
    securityPanelSrc.includes('CopyButton') &&
      securityPanelSrc.includes('Copiar origem/IP do alerta'),
    'account-security-panel.tsx deve renderizar CopyButton com aria-label descritivo na coluna Origem / IP',
  );
  assert.ok(
    securityPanelSrc.includes('@arkhe/offline-web-policy/blob-download') &&
      securityPanelSrc.includes('triggerBlobDownload'),
    'account-security-panel.tsx deve exportar CSV via triggerBlobDownload compartilhado',
  );
  assert.ok(
    securityPanelSrc.includes('Limpar filtros'),
    'account-security-panel.tsx deve expor botão Limpar filtros no estado filtrado',
  );
  assert.ok(
    securityPanelSrc.includes('aria-live="polite"'),
    'account-security-panel.tsx deve fornecer feedback acessível aria-live="polite" ao exportar CSV',
  );
});
