import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  DAY_MS,
  DEDUP_WINDOW_MS,
  LOW_VOLUME_THRESHOLD,
  MAX_SUMMARY_PATTERNS_PER_DAY,
  buildPatternKey,
  classifyReport,
  closeCspReportStore,
  evaluatePersistedPromotionWindow,
  evaluatePromotionWindow,
  flushPendingReports,
  persistSummaryRecord,
  readPersistedSummaries,
  recordSummaryInMemory,
} from '../lib/csp-report.mjs';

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
