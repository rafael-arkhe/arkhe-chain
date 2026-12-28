import test from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  AUDIT_ACTION_NAMES,
  AUDIT_DATE_PRESETS,
  AUDIT_MAX_PEM_BYTES,
  DEFAULT_AUDIT_QUERY_STATE,
  DEFAULT_BLOB_REVOKE_DELAY_MS,
  buildAuditCsv,
  buildAuditJson,
  buildAuditQueryParams,
  deriveAuditFilterOptions,
  escapeCsvCell,
  filterAuditRows,
  formatAuditResource,
  getAuditActionLabel,
  hasActiveAuditFilters,
  isDocumentResourceId,
  paginateRows,
  parseAuditQueryParams,
  readAuditGovernancePemFile,
  resolveAuditDatePreset,
  triggerBlobDownload,
  validateAuditGovernancePemFile,
} from '../lib/audit-client.mjs';

function makeEvent(seq, overrides = {}) {
  return {
    seq,
    previous: '0'.repeat(64),
    hash: `b3hash${String(seq).padStart(4, '0')}`,
    event: {
      at: '2026-12-10T14:30:00.000Z',
      actor: 'Mariana Costa',
      action: 'created',
      documentId: '11111111-2222-3333-4444-555555555555',
      details: {},
      ...overrides,
    },
  };
}

test('AUDIT_ACTION_NAMES includes request_changes and all missing pt-BR labels', () => {
  assert.equal(getAuditActionLabel('request_changes'), 'Ajustes solicitados');
  assert.equal(getAuditActionLabel('api-key-created'), 'Chave de API criada');
  assert.equal(getAuditActionLabel('api-key-rotated'), 'Chave de API rotacionada');
  assert.equal(getAuditActionLabel('api-key-revoked'), 'Chave de API revogada');
  assert.equal(getAuditActionLabel('native-draft-pending'), 'Rascunho nativo pendente');
  assert.equal(getAuditActionLabel('native-draft-recorded'), 'Rascunho nativo registrado');
  assert.equal(getAuditActionLabel('preview_admitted'), 'Prévia admitida');
  assert.equal(getAuditActionLabel('enterprise-profile-confirmed'), 'Perfil corporativo confirmado');
  assert.equal(getAuditActionLabel('enterprise-representation-declared'), 'Representação corporativa declarada');
  assert.equal(getAuditActionLabel('pix-receipt-evaluated'), 'Recibo Pix avaliado');
  assert.equal(getAuditActionLabel('evaluation_baseline_replayed'), 'Baseline reexecutado');
  assert.ok(AUDIT_ACTION_NAMES.created === 'Minuta criada');
  assert.equal(getAuditActionLabel('unknown_future_action'), 'unknown_future_action');
});

test('formatAuditResource and isDocumentResourceId safely handle null and prefixed documentId values', () => {
  assert.equal(isDocumentResourceId(null), false);
  assert.equal(isDocumentResourceId(''), false);
  assert.equal(isDocumentResourceId('credential:abc123456789'), false);
  assert.equal(isDocumentResourceId('../etc/passwd'), false);
  assert.equal(isDocumentResourceId('doc/123'), false);
  assert.equal(isDocumentResourceId('11111111-2222-3333-4444-555555555555'), true);

  const nullRes = formatAuditResource(null);
  assert.equal(nullRes.href, null);
  assert.equal(nullRes.label, '—');

  const credRes = formatAuditResource('credential:abc123456789');
  assert.equal(credRes.href, '/credenciais');
  assert.ok(credRes.label.startsWith('Credencial '));

  const accountRes = formatAuditResource('account:owner-12345678');
  assert.equal(accountRes.href, '/equipe?tab=members&q=owner-12345678');
  assert.equal(formatAuditResource('account:').href, '/equipe?tab=members');
  assert.equal(formatAuditResource('account:../evil').href, '/equipe?tab=members');

  const apiKeyRes = formatAuditResource('api-key:key12345678');
  assert.equal(apiKeyRes.href, '/credenciais?tab=api-keys');
  assert.ok(apiKeyRes.label.startsWith('Chave API '));

  assert.equal(formatAuditResource('evaluation:eval-1234').href, '/avaliacoes');

  assert.equal(formatAuditResource('development:run-1234').href, '/desenvolvimento?run=run-1234');
  assert.equal(formatAuditResource('development:').href, '/desenvolvimento');
  assert.equal(formatAuditResource('development:../escape').href, '/desenvolvimento');
  assert.equal(formatAuditResource('development:run/1234').href, '/desenvolvimento');
  assert.equal(formatAuditResource('development:run\u00001234').href, '/desenvolvimento');

  const exportRes = formatAuditResource('audit-export:exp-12345678');
  assert.equal(exportRes.href, null);
  assert.ok(exportRes.label.startsWith('Exportação '));

  assert.equal(
    formatAuditResource('11111111-2222-3333-4444-555555555555').href,
    '/documentos/11111111-2222-3333-4444-555555555555',
  );

  // Sanitização fail-closed rejeita path traversal, barras e caracteres de controle
  assert.equal(formatAuditResource('../secret').href, null);
  assert.equal(formatAuditResource('a/b').href, null);
  assert.equal(formatAuditResource('doc\u0007id').href, null);
  assert.equal(formatAuditResource('unknown:foo').href, null);

  // Verificação de consumidor: app/auditoria/page.tsx importa formatAuditResource e não duplica resourceLink
  const pageSource = readFileSync(new URL('../app/auditoria/page.tsx', import.meta.url), 'utf8');
  assert.match(
    pageSource,
    /import\s*\{[\s\S]*\bformatAuditResource\b[\s\S]*\}\s*from\s*['"]@\/lib\/audit-client['"]/,
    'app/auditoria/page.tsx deve importar formatAuditResource de @/lib/audit-client',
  );
  assert.equal(
    /\bfunction\s+resourceLink\b/.test(pageSource),
    false,
    'app/auditoria/page.tsx não deve definir function resourceLink duplicada',
  );
});

test('deriveAuditFilterOptions extracts unique sorted actors and localized actions', () => {
  const rows = [
    makeEvent(1, { actor: 'Rafael Mendes', action: 'request_changes' }),
    makeEvent(2, { actor: 'Mariana Costa', action: 'review' }),
    makeEvent(3, { actor: 'Rafael Mendes', action: 'request_changes', documentId: null }),
  ];
  const { actors, actions } = deriveAuditFilterOptions(rows);
  assert.deepEqual(actors, ['Mariana Costa', 'Rafael Mendes']);
  assert.deepEqual(actions, [
    { value: 'request_changes', label: 'Ajustes solicitados' },
    { value: 'review', label: 'Revisão assinada' },
  ]);
});

test('filterAuditRows filters by actor, action, date range, text, and sort direction', () => {
  const rows = [
    makeEvent(1, { actor: 'Mariana Costa', action: 'created', at: '2026-12-01T12:00:00.000Z' }),
    makeEvent(2, { actor: 'Rafael Mendes', action: 'request_changes', at: '2026-12-10T12:00:00.000Z', documentId: null }),
    makeEvent(3, { actor: 'Camila Duarte', action: 'review', at: '2026-12-14T12:00:00.000Z' }),
  ];

  // Default newestFirst = true
  assert.deepEqual(filterAuditRows(rows, {}, true).map(r => r.seq), [3, 2, 1]);
  assert.deepEqual(filterAuditRows(rows, {}, false).map(r => r.seq), [1, 2, 3]);

  // Filter by actor
  assert.deepEqual(filterAuditRows(rows, { actor: 'Rafael Mendes' }, true).map(r => r.seq), [2]);

  // Filter by action
  assert.deepEqual(filterAuditRows(rows, { action: 'request_changes' }, true).map(r => r.seq), [2]);

  // Filter by localized action text and digest
  assert.deepEqual(filterAuditRows(rows, { search: 'ajustes solicitados' }, true).map(r => r.seq), [2]);
  assert.deepEqual(filterAuditRows(rows, { search: 'b3hash0003' }, true).map(r => r.seq), [3]);

  // Filter by date range
  assert.deepEqual(
    filterAuditRows(rows, { dateStart: '2026-12-05', dateEnd: '2026-12-12' }, true).map(r => r.seq),
    [2],
  );
});

test('paginateRows slices pages and clamps out-of-range page numbers', () => {
  const rows = Array.from({ length: 120 }, (_, i) => makeEvent(i + 1));
  const p1 = paginateRows(rows, 1, 50);
  assert.equal(p1.items.length, 50);
  assert.equal(p1.page, 1);
  assert.equal(p1.totalPages, 3);
  assert.equal(p1.startIndex, 1);
  assert.equal(p1.endIndex, 50);

  const p3 = paginateRows(rows, 99, 50);
  assert.equal(p3.page, 3);
  assert.equal(p3.items.length, 20);
  assert.equal(p3.startIndex, 101);
  assert.equal(p3.endIndex, 120);

  const empty = paginateRows([], 2, 50);
  assert.equal(empty.page, 1);
  assert.equal(empty.totalPages, 1);
  assert.equal(empty.startIndex, 0);
  assert.equal(empty.endIndex, 0);
});

test('escapeCsvCell applies RFC 4180 quoting and neutralizes spreadsheet formula injection', () => {
  assert.equal(escapeCsvCell('=SUM(A1:A2)'), "'=SUM(A1:A2)");
  assert.equal(escapeCsvCell('+1+1'), "'+1+1");
  assert.equal(escapeCsvCell('-cmd|calc'), "'-cmd|calc");
  assert.equal(escapeCsvCell('@SUM(1,2)'), "\"'@SUM(1,2)\"");
  assert.equal(escapeCsvCell('  =HYPERLINK("x")'), "\"'  =HYPERLINK(\"\"x\"\")\"");
  assert.equal(escapeCsvCell('Política, "v2"\nNova linha'), '"Política, ""v2""\nNova linha"');
  assert.equal(escapeCsvCell(null), '');
});

test('buildAuditCsv and buildAuditJson include localized request_changes label and safe values', () => {
  const rows = [
    makeEvent(7, {
      actor: '=HYPERLINK("http://evil")',
      action: 'request_changes',
      documentId: null,
    }),
  ];

  const csv = buildAuditCsv(rows);
  const lines = csv.split('\r\n');
  assert.equal(lines.length, 2);
  assert.match(lines[1], /Ajustes solicitados/);
  assert.match(lines[1], /"'=HYPERLINK\(""http:\/\/evil""\)"/);

  const parsed = JSON.parse(buildAuditJson(rows, '2026-12-14T10:00:00.000Z'));
  assert.equal(parsed.total, 1);
  assert.equal(parsed.exportedAt, '2026-12-14T10:00:00.000Z');
  assert.equal(parsed.events[0].action, 'request_changes');
  assert.equal(parsed.events[0].actionLabel, 'Ajustes solicitados');
  assert.equal(parsed.events[0].documentId, null);
});

test('triggerBlobDownload revokes object URL asynchronously after timer and leaves no orphan <a> elements across repeated calls', () => {
  const created = [];
  const revoked = [];
  const attachedAnchors = new Set();
  const scheduledTimers = [];
  let clicks = 0;

  class MockBlob {
    constructor(parts, opts) {
      this.parts = parts;
      this.opts = opts;
    }
  }

  const mockEnv = {
    Blob: MockBlob,
    URL: {
      createObjectURL(blob) {
        created.push(blob);
        return `blob:mock-${created.length}`;
      },
      revokeObjectURL(url) {
        revoked.push(url);
      },
    },
    document: {
      body: {
        appendChild(node) {
          attachedAnchors.add(node);
          return node;
        },
        removeChild(node) {
          attachedAnchors.delete(node);
          return node;
        },
      },
      createElement(tag) {
        assert.equal(tag, 'a');
        const link = {
          href: '',
          download: '',
          style: {},
          click() {
            clicks += 1;
          },
          remove() {
            attachedAnchors.delete(link);
          },
        };
        return link;
      },
    },
    setTimeout(callback, delayMs) {
      scheduledTimers.push({ callback, delayMs });
      return { unref() {} };
    },
  };

  assert.equal(triggerBlobDownload('a,b', 'text/csv', 'first.csv', mockEnv), true);
  assert.equal(
    triggerBlobDownload('c,d', 'text/csv', 'second.csv', { env: mockEnv, revokeDelayMs: 250 }),
    true,
  );
  assert.equal(triggerBlobDownload('ssr', 'text/csv', 'ssr.csv', {}), false);

  assert.equal(clicks, 2);
  assert.equal(created.length, 2);
  assert.equal(attachedAnchors.size, 0, 'repeated downloads must not leak orphan <a> elements');
  assert.deepEqual(revoked, [], 'URL.revokeObjectURL must not run synchronously before the download timer');
  assert.equal(scheduledTimers.length, 2);
  assert.equal(scheduledTimers[0].delayMs, DEFAULT_BLOB_REVOKE_DELAY_MS);
  assert.equal(scheduledTimers[1].delayMs, 250);

  for (const entry of scheduledTimers) {
    entry.callback();
  }
  assert.deepEqual(revoked, ['blob:mock-1', 'blob:mock-2']);
});

function collectTsxFiles(dirPath) {
  const results = [];
  const entries = readdirSync(dirPath, { withFileTypes: true }).sort((a, b) =>
    a.name.localeCompare(b.name),
  );
  for (const entry of entries) {
    const fullPath = join(dirPath, entry.name);
    if (entry.isDirectory()) {
      results.push(...collectTsxFiles(fullPath));
    } else if (entry.isFile() && entry.name.endsWith('.tsx')) {
      results.push(fullPath);
    }
  }
  return results;
}

test('arkhe-intra .tsx pages and components never call inline URL.revokeObjectURL and delegate blob downloads to triggerBlobDownload', () => {
  const intraRoot = fileURLToPath(new URL('..', import.meta.url));
  const scanRoots = [join(intraRoot, 'app'), join(intraRoot, 'components')];
  const tsxFiles = scanRoots.flatMap((dir) => collectTsxFiles(dir));

  assert.ok(tsxFiles.length > 0, 'varredura recursiva deve encontrar arquivos .tsx em app/ e components/');

  const triggerConsumers = [];
  for (const filePath of tsxFiles) {
    const relPath = relative(intraRoot, filePath).replaceAll('\\', '/');
    const src = readFileSync(filePath, 'utf8');
    assert.doesNotMatch(
      src,
      /URL\.revokeObjectURL\(/,
      `${relPath} não deve conter URL.revokeObjectURL inline; use triggerBlobDownload`,
    );
    if (/triggerBlobDownload\(/.test(src)) {
      triggerConsumers.push(relPath);
    }
  }

  assert.ok(
    triggerConsumers.includes('app/usf/page.tsx'),
    'app/usf/page.tsx deve delegar exportação JSON para triggerBlobDownload',
  );
  const usfPageSrc = readFileSync(join(intraRoot, 'app/usf/page.tsx'), 'utf8');
  assert.match(
    usfPageSrc,
    /const\s+(\w+)\s*=\s*triggerBlobDownload\([\s\S]*?if\s*\(\s*!\1\s*\)/,
    'app/usf/page.tsx deve tratar o retorno false de triggerBlobDownload',
  );
  assert.ok(
    triggerConsumers.length >= 6,
    `esperado pelo menos 6 consumidores de triggerBlobDownload em app/ e components/, encontrados ${triggerConsumers.length}`,
  );
});

test('parseAuditQueryParams and buildAuditQueryParams round-trip all supported query filters faithfully', () => {
  const raw =
    '?actor=Mariana%20Costa&action=api-key-revoked&from=2026-12-13&to=2026-12-20&order=asc';
  const parsed = parseAuditQueryParams(raw);
  assert.deepEqual(parsed, {
    q: '',
    actor: 'Mariana Costa',
    action: 'api-key-revoked',
    from: '2026-12-13',
    to: '2026-12-20',
    order: 'asc',
    page: 1,
  });

  const built = buildAuditQueryParams(parsed);
  assert.equal(built.get('actor'), 'Mariana Costa');
  assert.equal(built.get('action'), 'api-key-revoked');
  assert.equal(built.get('from'), '2026-12-13');
  assert.equal(built.get('to'), '2026-12-20');
  assert.equal(built.get('order'), 'asc');
  assert.equal(built.get('page'), null);
  assert.equal(built.get('q'), null);
  assert.deepEqual(parseAuditQueryParams(built), parsed);

  const fullState = {
    q: 'BLAKE3',
    actor: 'Rafael Mendes',
    action: 'request_changes',
    from: '2026-12-01',
    to: '2026-12-20',
    order: 'desc',
    page: 4,
  };
  const fullBuilt = buildAuditQueryParams(fullState);
  assert.equal(fullBuilt.get('order'), null);
  assert.equal(fullBuilt.get('page'), '4');
  assert.deepEqual(parseAuditQueryParams(fullBuilt.toString()), fullState);
});

test('parseAuditQueryParams safely discards malformed values and unknown parameters', () => {
  const malformed = new URLSearchParams(
    'from=invalido&to=2026-02-30&page=-3&order=foo&unknown=bar&utm_source=test',
  );
  assert.deepEqual(parseAuditQueryParams(malformed), { ...DEFAULT_AUDIT_QUERY_STATE });

  assert.equal(parseAuditQueryParams('page=0').page, 1);
  assert.equal(parseAuditQueryParams('page=1.5').page, 1);
  assert.equal(parseAuditQueryParams('page=abc').page, 1);
  assert.equal(parseAuditQueryParams('from=2026-13-01').from, '');
  assert.equal(parseAuditQueryParams('to=2026-12-20T10:00:00Z').to, '');
  assert.equal(parseAuditQueryParams('order=ASC').order, 'asc');
  assert.deepEqual(parseAuditQueryParams(null), { ...DEFAULT_AUDIT_QUERY_STATE });

  const builtInvalid = buildAuditQueryParams({
    q: '   ',
    from: 'invalido',
    to: '2026-02-30',
    order: 'foo',
    page: -3,
  });
  assert.equal(builtInvalid.toString(), '');
});

test('resolveAuditDatePreset deterministically computes 24h, 7d, and 30d ranges from injected now', () => {
  assert.deepEqual(
    AUDIT_DATE_PRESETS.map(p => p.id),
    ['24h', '7d', '30d'],
  );

  const base = new Date('2026-12-20T15:30:00.000Z');
  assert.deepEqual(resolveAuditDatePreset('24h', base), {
    from: '2026-12-19',
    to: '2026-12-20',
  });
  assert.deepEqual(resolveAuditDatePreset('7d', base), {
    from: '2026-12-13',
    to: '2026-12-20',
  });
  assert.deepEqual(resolveAuditDatePreset('30d', base), {
    from: '2026-11-20',
    to: '2026-12-20',
  });

  // Year and month boundaries
  const janBase = new Date('2026-01-05T08:00:00.000Z');
  assert.deepEqual(resolveAuditDatePreset('7d', janBase), {
    from: '2025-12-29',
    to: '2026-01-05',
  });
  assert.deepEqual(resolveAuditDatePreset('30d', janBase), {
    from: '2025-12-06',
    to: '2026-01-05',
  });

  assert.throws(() => resolveAuditDatePreset('90d', base), RangeError);
  assert.throws(() => resolveAuditDatePreset('7d', 'not-a-date'), RangeError);
});

test('validateAuditGovernancePemFile enforces 2 KiB limit and auditoria page resets PEM inputs inside try/catch', async () => {
  assert.equal(AUDIT_MAX_PEM_BYTES, 2048);

  const validFile = {
    size: 2048,
    text: async () => '-----BEGIN PRIVATE KEY-----\nTEST\n-----END PRIVATE KEY-----\n',
  };
  const validResult = validateAuditGovernancePemFile(validFile);
  assert.equal(validResult.ok, true);
  assert.equal(validResult.file, validFile);

  const oversized = validateAuditGovernancePemFile({ size: 2049, text: async () => 'x' });
  assert.equal(oversized.ok, false);
  assert.match(oversized.error, /2 KiB|2048/);

  const missing = validateAuditGovernancePemFile(null);
  assert.equal(missing.ok, false);
  assert.match(missing.error, /\.pem/);

  const invalidSize = validateAuditGovernancePemFile({ size: -1 });
  assert.equal(invalidSize.ok, false);
  assert.match(invalidSize.error, /2 KiB|2048/);

  // Captura falha de leitura de file.text() sem rejeição não tratada
  const readError = await readAuditGovernancePemFile({
    size: 128,
    text: async () => {
      throw new Error('EIO');
    },
  });
  assert.equal(readError.ok, false);
  assert.match(readError.error, /Não foi possível ler o arquivo \.pem/);

  const readOk = await readAuditGovernancePemFile(validFile);
  assert.equal(readOk.ok, true);
  assert.match(readOk.pem, /BEGIN PRIVATE KEY/);

  // Verificação no consumidor app/auditoria/page.tsx
  const pageSource = readFileSync(new URL('../app/auditoria/page.tsx', import.meta.url), 'utf8');
  assert.match(
    pageSource,
    /import\s*\{[^}]*\bvalidateAuditGovernancePemFile\b[^}]*\}\s*from\s*['"]@\/lib\/audit-client['"]/,
    'app/auditoria/page.tsx deve importar validateAuditGovernancePemFile de @/lib/audit-client',
  );

  const createExportMatch = pageSource.match(
    /async function handleCreateExport\s*\(\)\s*\{[\s\S]*?(?=\n  async function handleRetryJob\b)/,
  );
  assert.ok(createExportMatch, 'handleCreateExport deve existir em app/auditoria/page.tsx');
  const createExportBody = createExportMatch[0];
  const tryIdx = createExportBody.indexOf('try {');
  const catchIdx = createExportBody.indexOf('} catch');
  const readIdx = createExportBody.indexOf('governancePemFile.text()');
  assert.ok(tryIdx !== -1 && catchIdx !== -1, 'handleCreateExport deve possuir bloco try/catch');
  assert.ok(
    readIdx > tryIdx && readIdx < catchIdx,
    'governancePemFile.text() em handleCreateExport deve estar dentro de try/catch',
  );

  // Ambos os inputs .pem devem usar handler que reseta event.target.value = '' e limpa exportError
  const pemInputMatches = [...pageSource.matchAll(/<input\b(?:(?!\/>)[\s\S])*?accept="\.pem"(?:(?!\/>)[\s\S])*?\/>/g)];
  assert.equal(pemInputMatches.length, 2, 'app/auditoria/page.tsx deve conter exatamente 2 inputs accept=".pem"');

  const handlerMatch = pageSource.match(
    /function handlePemFileSelection\s*\([\s\S]*?\n  \}/,
  );
  assert.ok(handlerMatch, 'app/auditoria/page.tsx deve definir handlePemFileSelection');
  const handlerBody = handlerMatch[0];
  assert.match(
    handlerBody,
    /event\.target\.value\s*=\s*['"]['"]\s*;/,
    "handlePemFileSelection deve resetar event.target.value = ''",
  );
  assert.match(
    handlerBody,
    /setExportError\(['"]['"]\)/,
    "handlePemFileSelection deve limpar exportError com setExportError('')",
  );
  assert.match(
    handlerBody,
    /\bvalidateAuditGovernancePemFile\s*\(/,
    'handlePemFileSelection deve validar o arquivo com validateAuditGovernancePemFile',
  );

  for (const match of pemInputMatches) {
    assert.match(
      match[0],
      /handlePemFileSelection\s*\(\s*event\s*,/,
      'cada input .pem deve delegar onChange para handlePemFileSelection(event, ...)',
    );
  }
});

test('test_auditoria_copy_query_link_handles_clipboard_failure_and_cleans_timers', async () => {
  const {
    CLIPBOARD_UNAVAILABLE_ERROR,
    CLIPBOARD_WRITE_ERROR,
    copyTextToClipboard,
  } = await import('../lib/client.ts');

  // 1. Simula navigator.clipboard = undefined e writeText rejeitado sem rejeição não tratada
  const originalNavigator = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
  try {
    Object.defineProperty(globalThis, 'navigator', {
      value: { clipboard: undefined },
      configurable: true,
    });
    assert.deepEqual(await copyTextToClipboard('/auditoria?page=2'), {
      ok: false,
      error: CLIPBOARD_UNAVAILABLE_ERROR,
    });

    Object.defineProperty(globalThis, 'navigator', {
      value: {
        clipboard: {
          async writeText() {
            throw new Error('NotAllowedError');
          },
        },
      },
      configurable: true,
    });
    assert.deepEqual(await copyTextToClipboard('/auditoria?page=2'), {
      ok: false,
      error: CLIPBOARD_WRITE_ERROR,
    });
  } finally {
    if (originalNavigator) {
      Object.defineProperty(globalThis, 'navigator', originalNavigator);
    } else {
      delete globalThis.navigator;
    }
  }

  // 2. Contrato consumidor em app/auditoria/page.tsx (via useClipboardCopy sobre copyTextToClipboard)
  const pageSource = readFileSync(new URL('../app/auditoria/page.tsx', import.meta.url), 'utf8');
  assert.match(
    pageSource,
    /import\s*\{[^}]*\buseClipboardCopy\b[^}]*\}\s*from\s*['"]@\/lib\/use-clipboard-copy['"]/,
    'app/auditoria/page.tsx deve importar useClipboardCopy de @/lib/use-clipboard-copy',
  );
  assert.equal(
    pageSource.includes('navigator.clipboard'),
    false,
    'app/auditoria/page.tsx não deve chamar navigator.clipboard diretamente',
  );

  const handlerMatch = pageSource.match(
    /async function handleCopyQueryLink\s*\(\)\s*\{([\s\S]*?)\n  \}/,
  );
  assert.ok(handlerMatch, 'handleCopyQueryLink deve existir em app/auditoria/page.tsx');
  const handlerBody = handlerMatch[1];

  assert.match(
    handlerBody,
    /await\s+copyQueryLink\(\s*fullUrl\s*\);/,
    'handleCopyQueryLink deve delegar cópia para copyQueryLink(fullUrl) via useClipboardCopy',
  );
  assert.match(
    pageSource,
    /const\s+linkCopyError\s*=\s*linkCopyStatus\s*===\s*'error'\s*\?\s*linkCopyAnnouncement\s*:\s*''/,
    'app/auditoria/page.tsx deve derivar linkCopyError do status error de useClipboardCopy',
  );
  assert.equal(
    pageSource.includes('copyLinkTimerRef'),
    false,
    'app/auditoria/page.tsx não deve manter copyLinkTimerRef duplicado após migração para useClipboardCopy',
  );
  assert.match(
    pageSource,
    /\{linkCopyError\s*\?\s*<Notice error>\{linkCopyError\}<\/Notice>\s*:\s*null\}/,
    'app/auditoria/page.tsx deve exibir linkCopyError em Notice error amigável em pt-BR',
  );
});

test('hasActiveAuditFilters evaluates searchInput before debounce and all filter fields deterministically', () => {
  assert.equal(hasActiveAuditFilters(), false);
  assert.equal(hasActiveAuditFilters(null), false);
  assert.equal(hasActiveAuditFilters(undefined), false);
  assert.equal(hasActiveAuditFilters({}), false);
  assert.equal(
    hasActiveAuditFilters({
      q: '',
      search: '',
      searchInput: '',
      debouncedSearch: '',
      actor: '',
      action: '',
      from: '',
      to: '',
      order: 'asc',
      page: 5,
    }),
    false,
  );
  assert.equal(
    hasActiveAuditFilters({
      q: '   ',
      search: '\t\n ',
      searchInput: '   \t\n ',
      debouncedSearch: '   ',
      actor: '  ',
      action: '',
      from: '',
      to: '',
    }),
    false,
  );

  // Deve detectar busca imediata (searchInput/search/q) antes do timer de debounce (200ms)
  assert.equal(
    hasActiveAuditFilters({
      searchInput: '  blake3  ',
      debouncedSearch: '',
      actor: '',
      action: '',
      from: '',
      to: '',
    }),
    true,
  );
  assert.equal(hasActiveAuditFilters({ search: 'BLAKE3', debouncedSearch: '' }), true);
  assert.equal(hasActiveAuditFilters({ q: 'doc-123' }), true);
  assert.equal(hasActiveAuditFilters({ debouncedSearch: 'digest-123' }), true);
  assert.equal(hasActiveAuditFilters({ actor: 'ana@empresa.gov.br' }), true);
  assert.equal(hasActiveAuditFilters({ action: 'published' }), true);
  assert.equal(hasActiveAuditFilters({ from: '2026-12-01' }), true);
  assert.equal(hasActiveAuditFilters({ to: '2026-12-27' }), true);
});

test('test_auditoria_uses_search_filter_field_and_has_active_audit_filters', () => {
  const pageSource = readFileSync(new URL('../app/auditoria/page.tsx', import.meta.url), 'utf8');
  const cssSource = readFileSync(new URL('../app/auditoria.css', import.meta.url), 'utf8');

  assert.match(
    pageSource,
    /import\s*\{[^}]*\bhasActiveAuditFilters\b[^}]*\}\s*from\s*['"]@\/lib\/audit-client['"]/,
    'app/auditoria/page.tsx deve importar hasActiveAuditFilters de @/lib/audit-client',
  );
  assert.match(
    pageSource,
    /import\s*\{[^}]*\bSearchFilterField\b[^}]*\}\s*from\s*['"]@\/components\/(?:ui|search-filter-field)['"]/,
    'app/auditoria/page.tsx deve importar SearchFilterField de @/components/ui ou @/components/search-filter-field',
  );
  assert.equal(
    pageSource.includes('<div className="auditoria-search">'),
    false,
    'app/auditoria/page.tsx não deve manter <div className="auditoria-search"> artesanal',
  );
  assert.equal(
    pageSource.includes('auditoria-search-icon'),
    false,
    'app/auditoria/page.tsx não deve referenciar auditoria-search-icon legado',
  );
  assert.equal(
    pageSource.includes('auditoria-search-clear'),
    false,
    'app/auditoria/page.tsx não deve manter botão auditoria-search-clear artesanal',
  );
  assert.equal(
    cssSource.includes('.auditoria-search-icon'),
    false,
    'app/auditoria.css não deve manter .auditoria-search-icon órfão',
  );
  assert.equal(
    cssSource.includes('.auditoria-search-clear'),
    false,
    'app/auditoria.css não deve manter .auditoria-search-clear órfão',
  );
  assert.equal(
    /const\s+hasFilters\s*=\s*Boolean\(\s*debouncedSearch\s*\|\|/.test(pageSource),
    false,
    'app/auditoria/page.tsx não deve manter expressão inline Boolean(debouncedSearch || ...)',
  );
  assert.match(
    pageSource,
    /const\s+hasFilters\s*=\s*hasActiveAuditFilters\(\s*\{[\s\S]*?\bsearchInput\b[\s\S]*?\bdebouncedSearch\b[\s\S]*?\}\s*\)/,
    'app/auditoria/page.tsx deve calcular hasFilters via hasActiveAuditFilters considerando searchInput e debouncedSearch',
  );
  assert.match(
    pageSource,
    /<SearchFilterField[\s\S]*?value=\{searchInput\}[\s\S]*?onChange=\{handleSearchChange\}[\s\S]*?ariaLabel="Buscar evento, recurso ou digest"/,
    'app/auditoria/page.tsx deve renderizar SearchFilterField canônico vinculado a searchInput e handleSearchChange',
  );

  const searchHandlerMatch = pageSource.match(
    /function handleSearchChange\s*\([^)]*\)\s*\{([\s\S]*?)\n  \}/,
  );
  assert.ok(searchHandlerMatch, 'app/auditoria/page.tsx deve definir handleSearchChange');
  const searchHandlerBody = searchHandlerMatch[1];
  assert.match(
    searchHandlerBody,
    /setSearchInput\(nextValue\)/,
    'handleSearchChange deve atualizar searchInput',
  );
  assert.match(
    searchHandlerBody,
    /nextValue\.trim\(\)\s*===\s*['"]['"][\s\S]*?setDebouncedSearch\(['"]['"]\)[\s\S]*?setPage\(1\)/,
    'handleSearchChange deve zerar debouncedSearch e página imediatamente ao limpar a busca',
  );
});
