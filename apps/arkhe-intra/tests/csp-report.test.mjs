import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  CSP_RETENTION_DAYS,
  DAY_MS,
  DEDUP_WINDOW_MS,
  LOW_VOLUME_THRESHOLD,
  MAX_CSP_REPORT_BYTES,
  MAX_REPORTS_PER_BATCH,
  MAX_SUMMARY_PATTERNS_PER_DAY,
  buildPatternKey,
  classifyReport,
  closeCspReportStore,
  evaluatePersistedPromotionWindow,
  evaluatePromotionWindow,
  flushPendingReports,
  ingestCspPayload,
  normalizeCspReportPayload,
  openCspDb,
  persistSummaryRecord,
  pruneExpiredCspReports,
  readPersistedSummaries,
  recordSummaryInMemory,
} from '../lib/csp-report.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const APP_ROOT = resolve(__dirname, '..');
const XSS_GATE_SCRIPT = join(APP_ROOT, 'scripts', 'xss-gate.mjs');

const SELF_ORIGIN = 'https://intra.arkhe.local';

function makeTempDataDir(prefix = 'arkhe-csp-') {
  return mkdtempSync(join(tmpdir(), prefix));
}

function makeCspRequest(body, contentType = 'application/csp-report') {
  return new Request(`${SELF_ORIGIN}/api/csp-report`, {
    method: 'POST',
    headers: { 'content-type': contentType },
    body: typeof body === 'string' ? body : JSON.stringify(body),
  });
}

test('classifyReport classifica extensões de navegador como NOISE_EXTENSION', () => {
  assert.equal(
    classifyReport(
      {
        'effective-directive': 'script-src',
        'blocked-uri': 'inline',
        'source-file': 'chrome-extension://abcdefghijklmnop/content.js',
      },
      SELF_ORIGIN,
    ),
    'NOISE_EXTENSION',
  );
  assert.equal(
    classifyReport(
      {
        'effective-directive': 'script-src',
        'blocked-uri': 'moz-extension://1234/injected.js',
      },
      SELF_ORIGIN,
    ),
    'NOISE_EXTENSION',
  );
  assert.equal(
    classifyReport(
      {
        'effective-directive': 'script-src',
        'blocked-uri': 'inline',
      },
      SELF_ORIGIN,
      1,
      'Mozilla/5.0 (compatible; MSIE 10.0; Windows NT 6.1; Trident/6.0)',
    ),
    'NOISE_OLD_BROWSER',
  );
  assert.equal(
    classifyReport(
      {
        'effective-directive': 'script-src',
        'blocked-uri': 'inline',
      },
      SELF_ORIGIN,
      1,
      'Mozilla/5.0 (X11; Linux x86_64) HeadlessChrome/120.0.0.0',
    ),
    'NOISE_CRAWLER',
  );
});

test('classifyReport classifica inline, eval, trusted-types-sink, wasm-eval e same-origin como LEGITIMATE_FIRST_PARTY', () => {
  assert.equal(
    classifyReport(
      {
        'effective-directive': 'require-trusted-types-for',
        'blocked-uri': 'trusted-types-sink',
        'source-file': `${SELF_ORIGIN}/_next/static/chunks/app.js`,
      },
      SELF_ORIGIN,
    ),
    'LEGITIMATE_FIRST_PARTY',
  );
  assert.equal(
    classifyReport(
      {
        'effective-directive': 'script-src',
        'blocked-uri': 'inline',
        'source-file': `${SELF_ORIGIN}/assistente`,
      },
      SELF_ORIGIN,
    ),
    'LEGITIMATE_FIRST_PARTY',
  );
  assert.equal(
    classifyReport(
      {
        'effective-directive': 'script-src',
        'blocked-uri': 'eval',
      },
      SELF_ORIGIN,
    ),
    'LEGITIMATE_FIRST_PARTY',
  );
  assert.equal(
    classifyReport(
      {
        'effective-directive': 'script-src',
        'blocked-uri': 'wasm-eval',
      },
      SELF_ORIGIN,
    ),
    'LEGITIMATE_FIRST_PARTY',
  );
  assert.equal(
    classifyReport(
      {
        'effective-directive': 'script-src',
        'blocked-uri': `${SELF_ORIGIN}/static/legacy.js`,
      },
      SELF_ORIGIN,
    ),
    'LEGITIMATE_FIRST_PARTY',
  );
  // Prefixo enganoso (origin spoof) NÃO pode ser classificado como first-party
  assert.equal(
    classifyReport(
      {
        'effective-directive': 'script-src',
        'blocked-uri': `${SELF_ORIGIN}.evil.example/payload.js`,
      },
      SELF_ORIGIN,
    ),
    'NOISE_LOW_VOLUME',
  );
});

test('dedup em janela de 10 min promove NOISE_LOW_VOLUME (<5) para UNKNOWN_REQUIRES_REVIEW (>=5)', () => {
  const summary = new Map();
  const t0 = Date.UTC(2026, 11, 1, 12, 0, 0);
  const report = {
    'effective-directive': 'script-src',
    'blocked-uri': 'https://cdn-desconhecido.example/widget.js',
    'document-uri': `${SELF_ORIGIN}/assistente?tab=1`,
  };
  const key = buildPatternKey(report);
  const initial = classifyReport(report, SELF_ORIGIN);
  assert.equal(initial, 'NOISE_LOW_VOLUME');

  for (let i = 0; i < LOW_VOLUME_THRESHOLD - 1; i++) {
    const entry = recordSummaryInMemory(summary, key, initial, t0 + i * 60_000);
    assert.equal(entry.classification, 'NOISE_LOW_VOLUME');
    assert.equal(entry.repeats, i + 1);
  }

  const promoted = recordSummaryInMemory(
    summary,
    key,
    initial,
    t0 + (LOW_VOLUME_THRESHOLD - 1) * 60_000,
  );
  assert.equal(promoted.repeats, LOW_VOLUME_THRESHOLD);
  assert.equal(promoted.classification, 'UNKNOWN_REQUIRES_REVIEW');

  // Após expirar a janela de 10 min, reinicia o contador da janela
  const afterWindow = recordSummaryInMemory(
    summary,
    key,
    initial,
    t0 + (LOW_VOLUME_THRESHOLD - 1) * 60_000 + DEDUP_WINDOW_MS + 1,
  );
  assert.equal(afterWindow.repeats, 1);
  assert.equal(afterWindow.classification, 'NOISE_LOW_VOLUME');
});

test('evaluatePromotionWindow exige 7 dias completos com violations_legitimate == 0', () => {
  const start = Date.UTC(2026, 11, 1, 0, 0, 0);
  const day6 = start + 6 * DAY_MS;
  const day7 = start + 7 * DAY_MS;

  // Menos de 7 dias completos -> não elegível (fail-closed)
  const shortWindow = evaluatePromotionWindow(
    [
      {
        firstSeen: start,
        lastSeen: day6,
        repeats: 2,
        classification: 'NOISE_EXTENSION',
      },
    ],
    { now: day6, collectionStartedAt: start },
  );
  assert.equal(shortWindow.eligible, false);
  assert.equal(shortWindow.reason, 'INSUFFICIENT_OBSERVATION_WINDOW');
  assert.equal(shortWindow.violations_legitimate, 0);

  // 7 dias completos apenas com ruído -> elegível (violations_legitimate == 0)
  const cleanWindow = evaluatePromotionWindow(
    [
      {
        firstSeen: start,
        lastSeen: start + 2 * DAY_MS,
        repeats: 3,
        classification: 'NOISE_EXTENSION',
      },
      {
        firstSeen: start + 4 * DAY_MS,
        lastSeen: start + 4 * DAY_MS,
        repeats: 2,
        classification: 'NOISE_LOW_VOLUME',
      },
    ],
    { now: day7, collectionStartedAt: start },
  );
  assert.equal(cleanWindow.eligible, true);
  assert.equal(cleanWindow.reason, 'ELIGIBLE_FOR_ENFORCEMENT');
  assert.equal(cleanWindow.violations_legitimate, 0);
  assert.equal(cleanWindow.hasFullWindow, true);

  // 7 dias completos mas com 1 violação legítima -> bloqueado
  const blockedWindow = evaluatePromotionWindow(
    [
      {
        firstSeen: start + 3 * DAY_MS,
        lastSeen: start + 3 * DAY_MS,
        repeats: 1,
        classification: 'LEGITIMATE_FIRST_PARTY',
      },
    ],
    { now: day7, collectionStartedAt: start },
  );
  assert.equal(blockedWindow.eligible, false);
  assert.equal(blockedWindow.reason, 'LEGITIMATE_VIOLATIONS_PRESENT');
  assert.equal(blockedWindow.violations_legitimate, 1);
});

test('POST /api/csp-report responde 415 em Content-Type inválido e 204 imediato persistindo taxonomia para csp-report e reports+json', async () => {
  const dataDir = makeTempDataDir('arkhe-csp-post-');
  const prevDir = process.env.ARKHE_INTRA_DATA_DIR;
  process.env.ARKHE_INTRA_DATA_DIR = dataDir;

  try {
    const { POST } = await import('../app/api/csp-report/route.ts');

    // Content-Type inválido -> 415
    const badRes = await POST(makeCspRequest({ hello: 'world' }, 'application/json'));
    assert.equal(badRes.status, 415);

    // 1) Extensão via application/csp-report -> 204 + NOISE_EXTENSION
    const extRes = await POST(
      makeCspRequest(
        {
          'csp-report': {
            'document-uri': `${SELF_ORIGIN}/assistente`,
            'effective-directive': 'script-src',
            'blocked-uri': 'inline',
            'source-file': 'chrome-extension://ext-id/content.js',
          },
        },
        'application/csp-report',
      ),
    );
    assert.equal(extRes.status, 204);

    // 2) Trusted Types legítimo via application/reports+json -> 204 + LEGITIMATE_FIRST_PARTY
    const ttRes = await POST(
      makeCspRequest(
        [
          {
            type: 'csp-violation',
            url: `${SELF_ORIGIN}/documentos`,
            body: {
              documentURL: `${SELF_ORIGIN}/documentos`,
              effectiveDirective: 'require-trusted-types-for',
              blockedURL: 'trusted-types-sink',
              sourceFile: `${SELF_ORIGIN}/_next/static/chunks/app.js`,
            },
          },
        ],
        'application/reports+json',
      ),
    );
    assert.equal(ttRes.status, 204);

    // 3) Origem externa desconhecida: 4 vezes NOISE_LOW_VOLUME, 5a vez UNKNOWN_REQUIRES_REVIEW
    const externalPayload = {
      'csp-report': {
        'document-uri': `${SELF_ORIGIN}/recibos`,
        'effective-directive': 'script-src',
        'blocked-uri': 'https://third-party-tracker.example/a.js',
      },
    };
    for (let i = 0; i < LOW_VOLUME_THRESHOLD - 1; i++) {
      const res = await POST(makeCspRequest(externalPayload, 'application/csp-report'));
      assert.equal(res.status, 204);
    }
    await flushPendingReports();

    let rows = readPersistedSummaries({ dataDir });
    const extRow = rows.find((r) => r.classification === 'NOISE_EXTENSION');
    assert.ok(extRow, 'relatório de extensão deve ser persistido como NOISE_EXTENSION');

    const ttRow = rows.find((r) => r.blockedTarget === 'trusted-types-sink');
    assert.ok(ttRow, 'relatório trusted-types-sink deve ser persistido');
    assert.equal(ttRow.classification, 'LEGITIMATE_FIRST_PARTY');

    let unknownRow = rows.find(
      (r) => r.blockedTarget === 'https://third-party-tracker.example',
    );
    assert.ok(unknownRow, 'relatório externo deve ser persistido');
    assert.equal(unknownRow.repeats, LOW_VOLUME_THRESHOLD - 1);
    assert.equal(unknownRow.classification, 'NOISE_LOW_VOLUME');

    // 5a repetição promove para UNKNOWN_REQUIRES_REVIEW
    const fifthRes = await POST(makeCspRequest(externalPayload, 'application/csp-report'));
    assert.equal(fifthRes.status, 204);
    await flushPendingReports();

    // Simula reinício fechando a conexão SQLite e reabrindo do disco
    closeCspReportStore(dataDir);
    rows = readPersistedSummaries({ dataDir });
    unknownRow = rows.find(
      (r) => r.blockedTarget === 'https://third-party-tracker.example',
    );
    assert.ok(unknownRow);
    assert.equal(unknownRow.repeats, LOW_VOLUME_THRESHOLD);
    assert.equal(unknownRow.classification, 'UNKNOWN_REQUIRES_REVIEW');

    // Avaliação persistida detecta a violação legítima de trusted-types-sink dentro da janela de 7 dias
    const evalResult = evaluatePersistedPromotionWindow({
      dataDir,
      now: ttRow.lastSeen + 7 * DAY_MS,
    });
    assert.equal(evalResult.violations_legitimate, 1);
    assert.equal(evalResult.eligible, false);
  } finally {
    closeCspReportStore(dataDir);
    if (prevDir === undefined) delete process.env.ARKHE_INTRA_DATA_DIR;
    else process.env.ARKHE_INTRA_DATA_DIR = prevDir;
    rmSync(dataDir, { recursive: true, force: true });
  }
});

test('persistência em SQLite respeita o teto de 512 padrões por dia e sobrevive a reinícios', () => {
  const dataDir = makeTempDataDir('arkhe-csp-cap-');
  const t0 = Date.UTC(2026, 11, 10, 10, 0, 0);
  try {
    for (let i = 0; i < MAX_SUMMARY_PATTERNS_PER_DAY + 5; i++) {
      const res = persistSummaryRecord(
        {
          'effective-directive': 'script-src',
          'blocked-uri': `https://origin-${i}.example/script.js`,
          'document-uri': `${SELF_ORIGIN}/assistente`,
        },
        SELF_ORIGIN,
        { dataDir, now: t0 + i },
      );
      if (i < MAX_SUMMARY_PATTERNS_PER_DAY) {
        assert.equal(res.capped, false);
      } else {
        assert.equal(res.capped, true);
      }
    }

    closeCspReportStore(dataDir);
    const persisted = readPersistedSummaries({ dataDir });
    assert.equal(persisted.length, MAX_SUMMARY_PATTERNS_PER_DAY);

    const promo = evaluatePersistedPromotionWindow({
      dataDir,
      now: t0 + 7 * DAY_MS,
    });
    assert.equal(promo.violations_legitimate, 0);
    assert.equal(promo.eligible, true);
  } finally {
    closeCspReportStore(dataDir);
    rmSync(dataDir, { recursive: true, force: true });
  }
});

test('POST /api/csp-report rejeita payloads acima de MAX_CSP_REPORT_BYTES com 413 e limita lotes a MAX_REPORTS_PER_BATCH', async () => {
  const dataDir = makeTempDataDir('arkhe-csp-limits-');
  const prevDir = process.env.ARKHE_INTRA_DATA_DIR;
  process.env.ARKHE_INTRA_DATA_DIR = dataDir;

  try {
    const { POST } = await import('../app/api/csp-report/route.ts');

    // 1) Corpo > 64 KiB com header Content-Length explícito -> 413 antes do JSON.parse
    const oversizedWithHeaderBody = 'x'.repeat(MAX_CSP_REPORT_BYTES + 1);
    const reqWithHeader = new Request(`${SELF_ORIGIN}/api/csp-report`, {
      method: 'POST',
      headers: {
        'content-type': 'application/csp-report',
        'content-length': String(Buffer.byteLength(oversizedWithHeaderBody)),
      },
      body: oversizedWithHeaderBody,
    });
    const resWithHeader = await POST(reqWithHeader);
    assert.equal(resWithHeader.status, 413);

    // 2) Corpo > 64 KiB sem header Content-Length (streaming por chunks) -> 413 antes do JSON.parse
    let pulledChunks = 0;
    const chunkPayload = new Uint8Array(8 * 1024).fill(0x61); // 8 KiB de 'a'
    const streamWithoutLength = new ReadableStream({
      pull(controller) {
        pulledChunks += 1;
        if (pulledChunks <= 12) {
          controller.enqueue(chunkPayload);
        } else {
          controller.close();
        }
      },
    });
    const reqWithoutHeader = new Request(`${SELF_ORIGIN}/api/csp-report`, {
      method: 'POST',
      headers: { 'content-type': 'application/csp-report' },
      body: streamWithoutLength,
      duplex: 'half',
    });
    assert.equal(reqWithoutHeader.headers.get('content-length'), null);
    const resWithoutHeader = await POST(reqWithoutHeader);
    assert.equal(resWithoutHeader.status, 413);
    assert.ok(
      pulledChunks < 12,
      `leitura em streaming deve interromper assim que exceder 64 KiB (chunks lidos: ${pulledChunks})`,
    );

    // 3) Content-Length subestimado mas corpo em streaming > 64 KiB -> 413
    const spoofedBody = JSON.stringify({
      'csp-report': {
        'effective-directive': 'script-src',
        'blocked-uri': `https://spoof.example/${'b'.repeat(MAX_CSP_REPORT_BYTES)}`,
      },
    });
    const reqSpoofedLength = new Request(`${SELF_ORIGIN}/api/csp-report`, {
      method: 'POST',
      headers: {
        'content-type': 'application/csp-report',
        'content-length': '16',
      },
      body: spoofedBody,
    });
    const resSpoofed = await POST(reqSpoofedLength);
    assert.equal(resSpoofed.status, 413);

    await flushPendingReports();
    assert.equal(readPersistedSummaries({ dataDir }).length, 0);

    // 4) Corpo exatamente igual a MAX_CSP_REPORT_BYTES (64 KiB) -> aceito (204)
    const baseExactPayload = JSON.stringify({
      'csp-report': {
        'document-uri': `${SELF_ORIGIN}/exact`,
        'effective-directive': 'script-src',
        'blocked-uri': 'https://exact-limit.example/a.js',
        'source-file': '',
      },
    });
    const padBytes = MAX_CSP_REPORT_BYTES - Buffer.byteLength(baseExactPayload);
    assert.ok(padBytes > 0);
    const exactPayload = `${baseExactPayload}${' '.repeat(padBytes)}`;
    assert.equal(Buffer.byteLength(exactPayload), MAX_CSP_REPORT_BYTES);
    const exactRes = await POST(makeCspRequest(exactPayload, 'application/csp-report'));
    assert.equal(exactRes.status, 204);
    await flushPendingReports();
    assert.equal(readPersistedSummaries({ dataDir }).length, 1);

    // 5) Lote com 200 itens em normalizeCspReportPayload normaliza no máximo MAX_REPORTS_PER_BATCH (64) sem lançar exceção
    const largeBatch = Array.from({ length: 200 }, (_, i) => ({
      type: 'csp-violation',
      url: `${SELF_ORIGIN}/lote`,
      body: {
        effectiveDirective: 'img-src',
        blockedURL: `https://b${i}.ex/i.png`,
      },
    }));
    const normalizedBatch = normalizeCspReportPayload(largeBatch);
    assert.equal(normalizedBatch.length, MAX_REPORTS_PER_BATCH);
    assert.equal(normalizedBatch[0]['blocked-uri'], 'https://b0.ex/i.png');
    assert.equal(
      normalizedBatch[MAX_REPORTS_PER_BATCH - 1]['blocked-uri'],
      `https://b${MAX_REPORTS_PER_BATCH - 1}.ex/i.png`,
    );

    // 6) POST /api/csp-report com lote de 200 itens (< 64 KiB) responde 204 e persiste no máximo 64 entradas
    const batchJson = JSON.stringify(largeBatch);
    assert.ok(
      Buffer.byteLength(batchJson) <= MAX_CSP_REPORT_BYTES,
      'lote de teste deve caber no limite de 64 KiB',
    );
    const batchRes = await POST(makeCspRequest(batchJson, 'application/reports+json'));
    assert.equal(batchRes.status, 204);
    await flushPendingReports();

    const persistedAfterBatch = readPersistedSummaries({ dataDir });
    // 1 entrada do teste exato + no máximo 64 entradas do lote de 200 itens
    assert.equal(persistedAfterBatch.length, 1 + MAX_REPORTS_PER_BATCH);
  } finally {
    closeCspReportStore(dataDir);
    if (prevDir === undefined) delete process.env.ARKHE_INTRA_DATA_DIR;
    else process.env.ARKHE_INTRA_DATA_DIR = prevDir;
    rmSync(dataDir, { recursive: true, force: true });
  }
});

test('xss-gate --export-telemetry exporta determinísticamente trusted-types-telemetry-7d.json a partir de csp-reports.sqlite', () => {
  const dataDir = makeTempDataDir('arkhe-csp-export-');
  const outDir = makeTempDataDir('arkhe-csp-export-out-');
  const outFile = join(outDir, 'trusted-types-telemetry-7d.json');
  const t0 = Date.UTC(2026, 11, 1, 0, 0, 0);
  const tDay7 = t0 + 7 * DAY_MS;

  try {
    // 1) Banco com apenas ruído de extensão em 7 dias completos -> elegível e determinístico
    persistSummaryRecord(
      {
        'effective-directive': 'script-src',
        'blocked-uri': 'inline',
        'source-file': 'chrome-extension://ext-id/content.js',
        'document-uri': `${SELF_ORIGIN}/assistente`,
      },
      SELF_ORIGIN,
      { dataDir, now: t0, appScope: 'arkhe-intra' },
    );
    closeCspReportStore(dataDir);

    execFileSync(
      'node',
      [
        XSS_GATE_SCRIPT,
        '--export-telemetry',
        '--data-dir',
        dataDir,
        '--out',
        outFile,
        '--now',
        String(tDay7),
      ],
      { cwd: APP_ROOT, encoding: 'utf8', stdio: 'pipe' },
    );
    const firstRaw = readFileSync(outFile, 'utf8');

    execFileSync(
      'node',
      [
        XSS_GATE_SCRIPT,
        '--export-telemetry',
        '--data-dir',
        dataDir,
        '--out',
        outFile,
        '--now',
        String(tDay7),
      ],
      { cwd: APP_ROOT, encoding: 'utf8', stdio: 'pipe' },
    );
    const secondRaw = readFileSync(outFile, 'utf8');
    assert.equal(secondRaw, firstRaw, 'exportação de telemetria 7d deve ser determinística byte a byte');

    const exported = JSON.parse(firstRaw);
    assert.equal(exported.app_scope, 'arkhe-intra');
    assert.equal(exported.window_days, 7);
    assert.equal(exported.violations_legitimate, 0);
    assert.ok(
      Array.isArray(exported.sources_independent) && exported.sources_independent.length > 0,
      'sources_independent deve ser uma lista não vazia de fontes independentes',
    );
    assert.equal(exported.eligible_for_enforce, true);

    // 2) Janela insuficiente (< 7 dias) -> window_days < 7 e eligible_for_enforce: false
    execFileSync(
      'node',
      [
        XSS_GATE_SCRIPT,
        '--export-telemetry',
        '--data-dir',
        dataDir,
        '--out',
        outFile,
        '--now',
        String(t0 + 2 * DAY_MS),
      ],
      { cwd: APP_ROOT, encoding: 'utf8', stdio: 'pipe' },
    );
    const shortExport = JSON.parse(readFileSync(outFile, 'utf8'));
    assert.equal(shortExport.window_days, 2);
    assert.equal(shortExport.violations_legitimate, 0);
    assert.equal(shortExport.eligible_for_enforce, false);

    // 3) Com violação legítima persistida -> violations_legitimate == 1 e eligible_for_enforce: false
    persistSummaryRecord(
      {
        'effective-directive': 'require-trusted-types-for',
        'blocked-uri': 'trusted-types-sink',
        'source-file': `${SELF_ORIGIN}/_next/static/chunks/app.js`,
        'document-uri': `${SELF_ORIGIN}/documentos`,
      },
      SELF_ORIGIN,
      { dataDir, now: t0 + 3 * DAY_MS, appScope: 'arkhe-intra' },
    );
    closeCspReportStore(dataDir);

    execFileSync(
      'node',
      [
        XSS_GATE_SCRIPT,
        '--export-telemetry',
        '--data-dir',
        dataDir,
        '--out',
        outFile,
        '--now',
        String(tDay7),
      ],
      { cwd: APP_ROOT, encoding: 'utf8', stdio: 'pipe' },
    );
    const blockedExport = JSON.parse(readFileSync(outFile, 'utf8'));
    assert.equal(blockedExport.window_days, 7);
    assert.equal(blockedExport.violations_legitimate, 1);
    assert.equal(blockedExport.eligible_for_enforce, false);
  } finally {
    closeCspReportStore(dataDir);
    rmSync(dataDir, { recursive: true, force: true });
    rmSync(outDir, { recursive: true, force: true });
  }
});

test('pruneExpiredCspReports: expurga deterministicamente csp_report_summaries e csp_report_days por CSP_RETENTION_DAYS preservando registros ativos', async () => {
  const { DatabaseSync } = await import('node:sqlite');
  const dataDir = makeTempDataDir('arkhe-csp-ttl-');
  const t0 = Date.UTC(2026, 10, 1, 12, 0, 0);
  const tRecent = t0 + (CSP_RETENTION_DAYS - 2) * DAY_MS;
  const tPurge = t0 + CSP_RETENTION_DAYS * DAY_MS;

  try {
    assert.equal(CSP_RETENTION_DAYS, 30);

    // Registro antigo (exatamente no limite de CSP_RETENTION_DAYS em tPurge)
    persistSummaryRecord(
      {
        'effective-directive': 'script-src',
        'blocked-uri': 'https://old-tracker.example/old.js',
        'document-uri': `${SELF_ORIGIN}/antigo`,
      },
      SELF_ORIGIN,
      { dataDir, now: t0 },
    );

    // Registro recente (dentro da janela de retenção em tPurge)
    persistSummaryRecord(
      {
        'effective-directive': 'script-src',
        'blocked-uri': 'https://recent-tracker.example/new.js',
        'document-uri': `${SELF_ORIGIN}/recente`,
      },
      SELF_ORIGIN,
      { dataDir, now: tRecent },
    );

    assert.equal(readPersistedSummaries({ dataDir }).length, 2);

    const purged = pruneExpiredCspReports({ dataDir, now: tPurge });
    assert.equal(purged.scope, 'csp-reports');
    assert.equal(purged.policyStatus, 'enforced');
    assert.equal(purged.executedAtMs, tPurge);
    assert.equal(purged.cutoffMs, t0);
    assert.equal(purged.totalDeleted, 2);
    assert.deepEqual(
      purged.tables.map((t) => [t.table, t.deleted]),
      [
        ['csp_report_days', 1],
        ['csp_report_summaries', 1],
      ],
    );
    assert.match(purged.digest, /^[a-f0-9]{64}$/);

    const remaining = readPersistedSummaries({ dataDir });
    assert.equal(remaining.length, 1);
    assert.equal(remaining[0].blockedTarget, 'https://recent-tracker.example');

    // Confirma expurgo na tabela csp_report_days diretamente no SQLite
    closeCspReportStore(dataDir);
    const db = new DatabaseSync(join(dataDir, 'csp-reports.sqlite'));
    try {
      const days = db.prepare('SELECT day FROM csp_report_days ORDER BY day').all().map((r) => r.day);
      assert.deepEqual(days, [new Date(tRecent).toISOString().slice(0, 10)]);
    } finally {
      db.close();
    }

    // Ingestão posterior além da retenção do registro recente também dispara poda determinística
    const tFuture = tRecent + (CSP_RETENTION_DAYS + 1) * DAY_MS;
    ingestCspPayload(
      {
        'csp-report': {
          'effective-directive': 'img-src',
          'blocked-uri': 'https://future-tracker.example/pixel.png',
          'document-uri': `${SELF_ORIGIN}/futuro`,
        },
      },
      SELF_ORIGIN,
      { dataDir, now: tFuture },
    );
    const afterFutureIngest = readPersistedSummaries({ dataDir });
    assert.equal(afterFutureIngest.length, 1);
    assert.equal(afterFutureIngest[0].blockedTarget, 'https://future-tracker.example');
  } finally {
    closeCspReportStore(dataDir);
    rmSync(dataDir, { recursive: true, force: true });
  }
});

test('pruneExpiredCspReports remove dias e sumários além da janela de retenção', () => {
  const dataDir = makeTempDataDir('arkhe-csp-prune-');
  const nowIso = '2026-12-31T12:00:00.000Z';
  const nowMs = Date.parse(nowIso);
  const oldDay45 = nowMs - 45 * DAY_MS;
  const oldDay31 = nowMs - 31 * DAY_MS;
  const recentDay29 = nowMs - 29 * DAY_MS;
  const recentToday = nowMs;

  try {
    for (const [ts, host] of [
      [oldDay45, 'https://expired-45.example/a.js'],
      [oldDay31, 'https://expired-31.example/b.js'],
      [recentDay29, 'https://recent-29.example/c.js'],
      [recentToday, 'https://recent-0.example/d.js'],
    ]) {
      persistSummaryRecord(
        {
          'effective-directive': 'script-src',
          'blocked-uri': host,
          'document-uri': `${SELF_ORIGIN}/assistente`,
        },
        SELF_ORIGIN,
        { dataDir, now: ts },
      );
    }

    const db = openCspDb(dataDir);
    assert.equal(db.prepare('SELECT COUNT(*) AS n FROM csp_report_summaries').get().n, 4);
    assert.equal(db.prepare('SELECT COUNT(*) AS n FROM csp_report_days').get().n, 4);

    assert.throws(() => pruneExpiredCspReports(db, 0, nowIso), RangeError);
    assert.throws(() => pruneExpiredCspReports(db, -5, nowIso), RangeError);

    const receipt = pruneExpiredCspReports(db, 30, nowIso);
    assert.equal(receipt.scope, 'csp-reports');
    assert.equal(receipt.policyStatus, 'enforced');
    assert.equal(receipt.cutoffDay, '2026-12-01');
    assert.equal(receipt.totalDeleted, 4);
    assert.deepEqual(
      receipt.tables.map((t) => [t.table, t.deleted]),
      [
        ['csp_report_days', 2],
        ['csp_report_summaries', 2],
      ],
    );
    assert.match(receipt.digest, /^[a-f0-9]{64}$/);

    const remainingSummaries = readPersistedSummaries({ dataDir });
    assert.equal(remainingSummaries.length, 2);
    assert.deepEqual(
      remainingSummaries.map((r) => r.blockedTarget),
      ['https://recent-29.example', 'https://recent-0.example'],
    );
    const remainingDays = db
      .prepare('SELECT day FROM csp_report_days ORDER BY day ASC')
      .all()
      .map((r) => r.day);
    assert.deepEqual(remainingDays, ['2026-12-02', '2026-12-31']);

    // Nova execução sobre os mesmos dados é idempotente e determinística
    const secondReceipt = pruneExpiredCspReports(db, 30, nowIso);
    const thirdReceipt = pruneExpiredCspReports(db, 30, nowIso);
    assert.equal(secondReceipt.totalDeleted, 0);
    assert.equal(secondReceipt.digest, thirdReceipt.digest);
  } finally {
    closeCspReportStore(dataDir);
    rmSync(dataDir, { recursive: true, force: true });
  }
});

test('particionamento multi-app: originFilter e appScope isolam telemetria e janela de promoção de 7 dias no mesmo SQLite', () => {
  const dataDir = makeTempDataDir('arkhe-csp-partition-');
  const enterpriseOrigin = 'https://enterprise.arkhe.local';
  const govtechOrigin = 'https://govtech.arkhe.local';
  const uninitializedOrigin = 'https://novo.arkhe.local';
  const t0 = Date.UTC(2026, 11, 1, 0, 0, 0);
  const tDay7 = t0 + 7 * DAY_MS;

  try {
    // 7 dias limpos (apenas ruído de extensão) para arkhe-govtech
    for (let dayOffset = 0; dayOffset < 7; dayOffset++) {
      persistSummaryRecord(
        {
          'effective-directive': 'script-src',
          'blocked-uri': 'inline',
          'source-file': 'chrome-extension://govtech-ext/content.js',
          'document-uri': `${govtechOrigin}/?tab=cases&day=${dayOffset}`,
        },
        govtechOrigin,
        {
          dataDir,
          now: t0 + dayOffset * DAY_MS + 60_000,
          appScope: 'arkhe-govtech',
        },
      );
    }

    // Janela de 7 dias para arkhe-enterprise com violação LEGITIMATE_FIRST_PARTY
    persistSummaryRecord(
      {
        'effective-directive': 'script-src',
        'blocked-uri': 'inline',
        'source-file': 'chrome-extension://enterprise-ext/content.js',
        'document-uri': `${enterpriseOrigin}/`,
      },
      enterpriseOrigin,
      {
        dataDir,
        now: t0,
        appScope: 'arkhe-enterprise',
      },
    );
    persistSummaryRecord(
      {
        'effective-directive': 'require-trusted-types-for',
        'blocked-uri': 'trusted-types-sink',
        'source-file': `${enterpriseOrigin}/_next/static/chunks/app.js`,
        'document-uri': `${enterpriseOrigin}/onboarding`,
      },
      enterpriseOrigin,
      {
        dataDir,
        now: t0 + 3 * DAY_MS,
        appScope: 'arkhe-enterprise',
      },
    );

    closeCspReportStore(dataDir);

    // 1) Leitura particionada por originFilter não mistura registros entre apps
    const govtechRows = readPersistedSummaries({ dataDir, originFilter: govtechOrigin });
    assert.equal(govtechRows.length, 7);
    assert.ok(govtechRows.every((r) => r.origin === govtechOrigin));
    assert.ok(govtechRows.every((r) => r.appScope === 'arkhe-govtech'));

    const enterpriseRows = readPersistedSummaries({ dataDir, originFilter: enterpriseOrigin });
    assert.equal(enterpriseRows.length, 2);
    assert.ok(enterpriseRows.every((r) => r.origin === enterpriseOrigin));
    assert.ok(enterpriseRows.every((r) => r.appScope === 'arkhe-enterprise'));

    // 2) Avaliação por originFilter mantém govtech elegível e bloqueia enterprise
    const govtechEval = evaluatePersistedPromotionWindow({
      dataDir,
      originFilter: govtechOrigin,
      now: tDay7,
    });
    assert.equal(govtechEval.eligible, true);
    assert.equal(govtechEval.reason, 'ELIGIBLE_FOR_ENFORCEMENT');
    assert.equal(govtechEval.violations_legitimate, 0);

    const enterpriseEval = evaluatePersistedPromotionWindow({
      dataDir,
      originFilter: enterpriseOrigin,
      now: tDay7,
    });
    assert.equal(enterpriseEval.eligible, false);
    assert.equal(enterpriseEval.reason, 'LEGITIMATE_VIOLATIONS_PRESENT');
    assert.equal(enterpriseEval.violations_legitimate, 1);

    // 3) Avaliação por appScope reproduz o mesmo isolamento
    const govtechScopeEval = evaluatePersistedPromotionWindow({
      dataDir,
      appScope: 'arkhe-govtech',
      now: tDay7,
    });
    assert.equal(govtechScopeEval.eligible, true);
    assert.equal(govtechScopeEval.reason, 'ELIGIBLE_FOR_ENFORCEMENT');

    const enterpriseScopeEval = evaluatePersistedPromotionWindow({
      dataDir,
      appScope: 'arkhe-enterprise',
      now: tDay7,
    });
    assert.equal(enterpriseScopeEval.eligible, false);
    assert.equal(enterpriseScopeEval.reason, 'LEGITIMATE_VIOLATIONS_PRESENT');

    // 4) Origem sem histórico próprio falha fechada (não herda janela global de outro app)
    const emptyOriginEval = evaluatePersistedPromotionWindow({
      dataDir,
      originFilter: uninitializedOrigin,
      now: tDay7,
    });
    assert.equal(emptyOriginEval.eligible, false);
    assert.equal(emptyOriginEval.reason, 'INSUFFICIENT_OBSERVATION_WINDOW');
    assert.equal(emptyOriginEval.violations_legitimate, 0);
  } finally {
    closeCspReportStore(dataDir);
    rmSync(dataDir, { recursive: true, force: true });
  }
});

