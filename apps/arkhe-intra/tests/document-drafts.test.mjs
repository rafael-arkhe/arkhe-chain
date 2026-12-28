import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  buildDocumentListQuery,
  buildDocumentShareUrl,
  buildGlobalSearchHref,
  clearLocalDraft,
  clearStaleDocumentDrafts,
  DEFAULT_DOCUMENT_LIST_QUERY,
  DOCUMENT_DEPARTMENTS,
  DOCUMENT_TEMPLATES,
  DRAFT_AUTOSAVE_DEBOUNCE_MS,
  filterDocuments,
  formatDraftSavedTime,
  getDepartmentOptions,
  getDraftStorageKey,
  hasActiveDocumentListFilters,
  isDraftDirty,
  isSaveDraftShortcut,
  parseDocumentListQuery,
  readLocalDraft,
  serializeDocumentListQuery,
  writeLocalDraft,
} from '../lib/document-drafts.ts';

const appRoot = fileURLToPath(new URL('..', import.meta.url));

function createMemoryStorage() {
  const map = new Map();
  return {
    get length() {
      return map.size;
    },
    key(index) {
      return Array.from(map.keys())[index] ?? null;
    },
    getItem(key) {
      return map.has(key) ? map.get(key) : null;
    },
    setItem(key, value) {
      map.set(key, String(value));
    },
    removeItem(key) {
      map.delete(key);
    },
    _map: map,
  };
}

test('DOCUMENT_TEMPLATES provides five pt-BR starter templates matching all departments', () => {
  assert.equal(DOCUMENT_TEMPLATES.length, 5);
  assert.equal(DRAFT_AUTOSAVE_DEBOUNCE_MS, 500);
  const templateDepartments = DOCUMENT_TEMPLATES.map(t => t.department);
  assert.deepEqual(templateDepartments, [...DOCUMENT_DEPARTMENTS]);

  for (const template of DOCUMENT_TEMPLATES) {
    assert.ok(template.id.length > 0);
    assert.ok(template.title.trim().length > 10);
    assert.ok(template.body.trim().length > 80);
  }
});

test('getDraftStorageKey scopes new drafts and document revision drafts distinctly', () => {
  assert.equal(getDraftStorageKey({ kind: 'new' }), 'arkhe-intra:draft:new');
  assert.equal(
    getDraftStorageKey({ kind: 'document', documentId: 'doc-123', revision: 4 }),
    'arkhe-intra:draft:doc:doc-123:rev:4',
  );
});

test('writeLocalDraft, readLocalDraft, and clearLocalDraft roundtrip without persisting secrets', () => {
  const storage = createMemoryStorage();
  const fixedNow = () => new Date('2026-12-18T14:32:00.000Z');
  const scope = { kind: 'new' };

  const saved = writeLocalDraft(
    scope,
    {
      title: 'Política de IA',
      department: 'Jurídico & Compliance',
      body: '1. Objetivo\nConteúdo da minuta.',
      // Extra secret-like fields must never be serialized
      privateKey: '-----BEGIN PRIVATE KEY-----',
      password: 'secret-password',
      signature: 'deadbeef',
    },
    storage,
    fixedNow,
  );

  assert.deepEqual(saved, {
    title: 'Política de IA',
    department: 'Jurídico & Compliance',
    body: '1. Objetivo\nConteúdo da minuta.',
    updatedAt: '2026-12-18T14:32:00.000Z',
    baseRevision: null,
  });

  const raw = storage.getItem('arkhe-intra:draft:new');
  assert.ok(raw);
  assert.equal(raw.includes('PRIVATE KEY'), false);
  assert.equal(raw.includes('secret-password'), false);
  assert.equal(raw.includes('deadbeef'), false);

  const loaded = readLocalDraft(scope, storage);
  assert.deepEqual(loaded, saved);

  clearLocalDraft(scope, storage);
  assert.equal(readLocalDraft(scope, storage), null);
});

test('revision invalidation ignores mismatched baseRevision and clears stale document drafts', () => {
  const storage = createMemoryStorage();
  const rev1 = { kind: 'document', documentId: 'doc-42', revision: 1 };
  const rev2 = { kind: 'document', documentId: 'doc-42', revision: 2 };
  const otherDoc = { kind: 'document', documentId: 'doc-99', revision: 1 };

  writeLocalDraft(rev1, { title: 'Rev 1', department: 'Governança', body: 'Texto rev 1' }, storage);
  writeLocalDraft(rev2, { title: 'Rev 2', department: 'Governança', body: 'Texto rev 2' }, storage);
  writeLocalDraft(otherDoc, { title: 'Outro', department: 'Tecnologia', body: 'Texto outro' }, storage);

  // Tamper rev2 entry with wrong baseRevision -> readLocalDraft must reject and remove it.
  const rev2Key = getDraftStorageKey(rev2);
  storage.setItem(
    rev2Key,
    JSON.stringify({
      title: 'Rev 2',
      department: 'Governança',
      body: 'Texto rev 2',
      updatedAt: '2026-12-18T14:00:00.000Z',
      baseRevision: 1,
    }),
  );
  assert.equal(readLocalDraft(rev2, storage), null);
  assert.equal(storage.getItem(rev2Key), null);

  // Re-write valid rev2, then clean stale drafts for doc-42 at revision 2.
  writeLocalDraft(rev2, { title: 'Rev 2 valid', department: 'Governança', body: 'Texto rev 2' }, storage);
  clearStaleDocumentDrafts('doc-42', 2, storage);

  assert.equal(storage.getItem(getDraftStorageKey(rev1)), null);
  assert.ok(readLocalDraft(rev2, storage));
  assert.ok(readLocalDraft(otherDoc, storage));
});

test('readLocalDraft handles malformed JSON and invalid payload shapes gracefully', () => {
  const storage = createMemoryStorage();
  const scope = { kind: 'new' };
  const key = getDraftStorageKey(scope);

  storage.setItem(key, '{not-valid-json');
  assert.equal(readLocalDraft(scope, storage), null);
  assert.equal(storage.getItem(key), null);

  storage.setItem(key, JSON.stringify({ title: 123, body: null }));
  assert.equal(readLocalDraft(scope, storage), null);
  assert.equal(storage.getItem(key), null);
});

test('storage quota errors and disabled storage fail gracefully without throwing', () => {
  const quotaStorage = {
    length: 0,
    key() {
      return null;
    },
    getItem() {
      throw new DOMException('SecurityError', 'SecurityError');
    },
    setItem() {
      throw new DOMException('Quota exceeded', 'QuotaExceededError');
    },
    removeItem() {
      throw new DOMException('SecurityError', 'SecurityError');
    },
  };

  const scope = { kind: 'new' };
  assert.equal(readLocalDraft(scope, quotaStorage), null);
  assert.equal(
    writeLocalDraft(scope, { title: 'T', department: 'Tecnologia', body: 'B' }, quotaStorage),
    null,
  );
  assert.doesNotThrow(() => clearLocalDraft(scope, quotaStorage));
  assert.doesNotThrow(() => clearStaleDocumentDrafts('doc-1', 2, quotaStorage));

  assert.equal(readLocalDraft(scope, null), null);
  assert.equal(writeLocalDraft(scope, { title: 'T', department: 'Tecnologia', body: 'B' }, null), null);
});

test('isDraftDirty and formatDraftSavedTime behave accurately', () => {
  const base = { title: 'A', department: 'Governança', body: 'Texto' };
  assert.equal(isDraftDirty({ ...base }, base), false);
  assert.equal(isDraftDirty({ ...base, title: 'B' }, base), true);
  assert.equal(isDraftDirty({ ...base, department: 'Tecnologia' }, base), true);
  assert.equal(isDraftDirty({ ...base, body: 'Texto editado' }, base), true);

  assert.match(formatDraftSavedTime('2026-12-18T14:32:00.000Z'), /^\d{2}:\d{2}$/);
  assert.equal(formatDraftSavedTime('invalid-date'), '');
});

test('parseDocumentListQuery parses valid URL params and falls back safely on unknown values', () => {
  assert.deepEqual(parseDocumentListQuery(null), DEFAULT_DOCUMENT_LIST_QUERY);
  assert.deepEqual(parseDocumentListQuery(undefined), DEFAULT_DOCUMENT_LIST_QUERY);
  assert.deepEqual(parseDocumentListQuery(''), DEFAULT_DOCUMENT_LIST_QUERY);

  const valid = parseDocumentListQuery(
    new URLSearchParams({
      q: '  Política de IA  ',
      state: 'published',
      dept: 'Jurídico & Compliance',
      sort: 'title',
    }),
  );
  assert.deepEqual(valid, {
    q: 'Política de IA',
    state: 'published',
    dept: 'Jurídico & Compliance',
    sort: 'title',
  });

  // Unknown or invalid state, dept, and sort must fall back to defaults (fail-closed)
  const sanitized = parseDocumentListQuery(
    '?q=%20%20&state=desconhecido&dept=Departamento%20Inexistente&sort=aleatorio',
  );
  assert.deepEqual(sanitized, {
    q: '',
    state: 'all',
    dept: 'all',
    sort: 'recent',
  });

  // Plain record input (e.g. Next.js searchParams object)
  assert.deepEqual(
    parseDocumentListQuery({
      q: ['auditoria', 'ignorado'],
      state: 'review',
      dept: 'Tecnologia',
      sort: 'recent',
    }),
    {
      q: 'auditoria',
      state: 'review',
      dept: 'Tecnologia',
      sort: 'recent',
    },
  );
});

test('buildDocumentListQuery and serializeDocumentListQuery omit defaults and round-trip cleanly', () => {
  assert.equal(serializeDocumentListQuery(DEFAULT_DOCUMENT_LIST_QUERY), '');
  assert.equal(
    serializeDocumentListQuery({
      q: '   ',
      state: 'all',
      dept: 'all',
      sort: 'recent',
    }),
    '',
  );

  // Invalid values must not leak into serialized URLs
  assert.equal(
    serializeDocumentListQuery({
      q: '',
      state: 'invalido',
      dept: 'Inexistente',
      sort: 'invalido',
    }),
    '',
  );

  const params = buildDocumentListQuery({
    q: '  governança  ',
    state: 'approved',
    dept: 'Governança',
    sort: 'title',
  });
  assert.equal(params.get('q'), 'governança');
  assert.equal(params.get('state'), 'approved');
  assert.equal(params.get('dept'), 'Governança');
  assert.equal(params.get('sort'), 'title');

  const serialized = serializeDocumentListQuery({
    q: '  governança  ',
    state: 'approved',
    dept: 'Governança',
    sort: 'title',
  });
  assert.equal(serialized, params.toString());
  assert.deepEqual(parseDocumentListQuery(serialized), {
    q: 'governança',
    state: 'approved',
    dept: 'Governança',
    sort: 'title',
  });
});

test('hasActiveDocumentListFilters detects active q, state, and dept filters', () => {
  assert.equal(hasActiveDocumentListFilters(DEFAULT_DOCUMENT_LIST_QUERY), false);
  assert.equal(hasActiveDocumentListFilters({ ...DEFAULT_DOCUMENT_LIST_QUERY, sort: 'title' }), false);
  assert.equal(hasActiveDocumentListFilters({ ...DEFAULT_DOCUMENT_LIST_QUERY, q: '   ' }), false);
  assert.equal(hasActiveDocumentListFilters({ ...DEFAULT_DOCUMENT_LIST_QUERY, q: 'minuta' }), true);
  assert.equal(hasActiveDocumentListFilters({ ...DEFAULT_DOCUMENT_LIST_QUERY, state: 'draft' }), true);
  assert.equal(hasActiveDocumentListFilters({ ...DEFAULT_DOCUMENT_LIST_QUERY, dept: 'Tecnologia' }), true);
});

test('filterDocuments filters by query, state, department, legal scope, and sorts without mutating input', () => {
  const docs = [
    {
      id: '1',
      title: 'Procedimento de Mudanças',
      body: 'Janela de implantação e segurança operacional.',
      department: 'Tecnologia',
      state: 'draft',
      createdAt: '2026-12-01T10:00:00.000Z',
    },
    {
      id: '2',
      title: 'Política de Uso de IA',
      body: 'Diretrizes de privacidade e conformidade regulatória.',
      department: 'Jurídico & Compliance',
      state: 'published',
      createdAt: '2026-12-15T10:00:00.000Z',
    },
    {
      id: '3',
      title: 'Norma de Alçadas',
      body: 'Segregação de funções e revisão independente.',
      department: 'Governança',
      state: 'review',
      createdAt: '2026-12-10T10:00:00.000Z',
    },
    {
      id: '4',
      title: 'Comunicado Interno',
      body: 'Atualizações operacionais para todas as áreas.',
      department: 'Comunicação',
      state: 'published',
      createdAt: '2026-12-20T10:00:00.000Z',
    },
  ];
  const originalIds = docs.map(d => d.id);

  // Default sort: most recent first
  assert.deepEqual(
    filterDocuments(docs, DEFAULT_DOCUMENT_LIST_QUERY).map(d => d.id),
    ['4', '2', '3', '1'],
  );

  // Sort by title (pt-BR)
  assert.deepEqual(
    filterDocuments(docs, { ...DEFAULT_DOCUMENT_LIST_QUERY, sort: 'title' }).map(d => d.id),
    ['4', '3', '2', '1'],
  );

  // Filter by department (must fail if department filter is removed)
  assert.deepEqual(
    filterDocuments(docs, { ...DEFAULT_DOCUMENT_LIST_QUERY, dept: 'Tecnologia' }).map(d => d.id),
    ['1'],
  );
  assert.deepEqual(
    filterDocuments(docs, { ...DEFAULT_DOCUMENT_LIST_QUERY, dept: 'Jurídico & Compliance' }).map(d => d.id),
    ['2'],
  );

  // Combined filter: state + search + department
  assert.deepEqual(
    filterDocuments(docs, {
      q: 'privacidade',
      state: 'published',
      dept: 'Jurídico & Compliance',
      sort: 'recent',
    }).map(d => d.id),
    ['2'],
  );

  // Legal mode restricts to Jurídico/Compliance/Governança
  assert.deepEqual(
    filterDocuments(docs, DEFAULT_DOCUMENT_LIST_QUERY, { legal: true }).map(d => d.id),
    ['2', '3'],
  );
  assert.deepEqual(
    filterDocuments(docs, { ...DEFAULT_DOCUMENT_LIST_QUERY, dept: 'Tecnologia' }, { legal: true }),
    [],
  );

  // Input array must not be mutated
  assert.deepEqual(docs.map(d => d.id), originalIds);
});

test('isSaveDraftShortcut matches Ctrl+S and Cmd+S while rejecting modified or unrelated keys', () => {
  assert.equal(isSaveDraftShortcut({ key: 's', ctrlKey: true }), true);
  assert.equal(isSaveDraftShortcut({ key: 'S', ctrlKey: true }), true);
  assert.equal(isSaveDraftShortcut({ key: 's', metaKey: true }), true);
  assert.equal(isSaveDraftShortcut({ key: 'S', metaKey: true }), true);

  assert.equal(isSaveDraftShortcut({ key: 's' }), false);
  assert.equal(isSaveDraftShortcut({ key: 's', ctrlKey: true, shiftKey: true }), false);
  assert.equal(isSaveDraftShortcut({ key: 's', ctrlKey: true, altKey: true }), false);
  assert.equal(isSaveDraftShortcut({ key: 's', metaKey: true, shiftKey: true }), false);
  assert.equal(isSaveDraftShortcut({ key: 's', metaKey: true, altKey: true }), false);
  assert.equal(isSaveDraftShortcut({ key: 'k', ctrlKey: true }), false);
  assert.equal(isSaveDraftShortcut({ key: 'Enter', ctrlKey: true }), false);
  assert.equal(isSaveDraftShortcut({ key: '', ctrlKey: true }), false);
});

test('getDepartmentOptions returns canonical DOCUMENT_DEPARTMENTS and preserves legacy values without duplicates', () => {
  assert.deepEqual(getDepartmentOptions(), [...DOCUMENT_DEPARTMENTS]);
  assert.deepEqual(getDepartmentOptions(''), [...DOCUMENT_DEPARTMENTS]);
  assert.deepEqual(getDepartmentOptions('   '), [...DOCUMENT_DEPARTMENTS]);
  assert.deepEqual(getDepartmentOptions('Tecnologia'), [...DOCUMENT_DEPARTMENTS]);
  assert.deepEqual(getDepartmentOptions('  Governança  '), [...DOCUMENT_DEPARTMENTS]);

  const withLegacy = getDepartmentOptions('Auditoria Interna');
  assert.deepEqual(withLegacy, [...DOCUMENT_DEPARTMENTS, 'Auditoria Interna']);
  assert.equal(DOCUMENT_DEPARTMENTS.includes('Auditoria Interna'), false);

  const trimmedLegacy = getDepartmentOptions('  Diretoria Financeira  ');
  assert.deepEqual(trimmedLegacy, [...DOCUMENT_DEPARTMENTS, 'Diretoria Financeira']);
});

test('InlineDraftEditor replaces free-text department input with canonical select and binds Ctrl/Cmd+S', () => {
  const detailSrc = readFileSync(join(appRoot, 'components/document-detail.tsx'), 'utf8');
  const editorIdx = detailSrc.indexOf('function InlineDraftEditor(');
  assert.notEqual(editorIdx, -1, 'InlineDraftEditor must exist in components/document-detail.tsx');
  const editorSrc = detailSrc.slice(editorIdx);

  assert.equal(
    /<input\b[^>]*name="department"/.test(editorSrc),
    false,
    'InlineDraftEditor must remove the free-text <input name="department">',
  );
  assert.match(
    editorSrc,
    /<select\b[^>]*name="department"/,
    'InlineDraftEditor must render <select name="department">',
  );
  assert.ok(
    editorSrc.includes('getDepartmentOptions(department)'),
    'InlineDraftEditor must populate department options via getDepartmentOptions(department)',
  );
  assert.ok(
    editorSrc.includes('isSaveDraftShortcut'),
    'InlineDraftEditor must wire isSaveDraftShortcut for Ctrl/Cmd+S saving',
  );
  assert.match(
    editorSrc,
    /if\s*\(!isSaveDraftShortcut\(event\)\)\s*return;[\s\S]*?event\.preventDefault\(\)/,
    'InlineDraftEditor shortcut handler must prevent default browser save dialog',
  );
  assert.match(
    editorSrc,
    /if\s*\([^)]*\bbusy\b[^)]*\)\s*return;/,
    'InlineDraftEditor shortcut handler must guard against double-firing while busy',
  );
});

test('documentos/novo binds Ctrl/Cmd+S shortcut with preventDefault, double-fire guard, and visual hint', () => {
  const novoSrc = readFileSync(join(appRoot, 'app/documentos/novo/page.tsx'), 'utf8');

  assert.ok(
    novoSrc.includes('isSaveDraftShortcut'),
    'app/documentos/novo/page.tsx must import and use isSaveDraftShortcut',
  );
  assert.match(
    novoSrc,
    /if\s*\(!isSaveDraftShortcut\(event\)\)\s*return;[\s\S]*?event\.preventDefault\(\)/,
    'app/documentos/novo/page.tsx must call event.preventDefault() on Ctrl/Cmd+S',
  );
  assert.match(
    novoSrc,
    /if\s*\([^)]*\bbusy\b[^)]*\)\s*return;/,
    'app/documentos/novo/page.tsx must prevent double-firing while busy',
  );
  assert.match(
    novoSrc,
    /Ctrl\+S[\s\S]*Cmd\+S/,
    'app/documentos/novo/page.tsx must display a discrete Ctrl+S / Cmd+S shortcut hint near the save button',
  );
});

test('buildGlobalSearchHref builds /documentos?q=... via buildDocumentListQuery and omits empty queries', () => {
  assert.equal(buildGlobalSearchHref(''), '/documentos');
  assert.equal(buildGlobalSearchHref('   '), '/documentos');

  const expected = `/documentos?${buildDocumentListQuery({ q: 'Política de IA' }).toString()}`;
  assert.equal(buildGlobalSearchHref('Política de IA'), expected);
  assert.equal(buildGlobalSearchHref('  Política de IA  '), expected);

  const queryString = buildGlobalSearchHref('  governança  ').split('?')[1] ?? '';
  assert.deepEqual(parseDocumentListQuery(queryString), {
    ...DEFAULT_DOCUMENT_LIST_QUERY,
    q: 'governança',
  });
});

test('Shell global search syncs with /documentos ?q= query string and ui-store removes orphan search state', () => {
  const uiStoreSrc = readFileSync(join(appRoot, 'lib/ui-store.ts'), 'utf8');
  assert.equal(
    /\bsearch\s*:/.test(uiStoreSrc),
    false,
    'lib/ui-store.ts must not export orphaned search state',
  );
  assert.equal(
    /\bsetSearch\b/.test(uiStoreSrc),
    false,
    'lib/ui-store.ts must not export orphaned setSearch action',
  );

  const shellSrc = readFileSync(join(appRoot, 'components/shell.tsx'), 'utf8');
  assert.equal(
    shellSrc.includes('useUi'),
    false,
    'components/shell.tsx must not read orphaned search/setSearch from useUi',
  );
  assert.ok(
    shellSrc.includes('buildGlobalSearchHref'),
    'components/shell.tsx must import and use buildGlobalSearchHref',
  );
  assert.ok(
    shellSrc.includes('useSearchParams'),
    'components/shell.tsx must use useSearchParams to sync global search with /documentos',
  );
  assert.match(
    shellSrc,
    /searchParams\.get\(['"]q['"]\)/,
    'components/shell.tsx must sync the global search input with searchParams.get("q") when on /documentos',
  );
  assert.match(
    shellSrc,
    /router\.push\(buildGlobalSearchHref\(/,
    'components/shell.tsx must navigate via router.push(buildGlobalSearchHref(...)) on submit',
  );
  assert.match(
    shellSrc,
    /aria-label="Limpar pesquisa"[\s\S]*?onClick=\{[\s\S]*?pathname === ['"]\/documentos['"][\s\S]*?router\.push\(/,
    'components/shell.tsx Limpar pesquisa button must clear ?q in the URL when already on /documentos',
  );
});

test('buildDocumentShareUrl builds canonical share URLs and fails closed on invalid inputs', () => {
  assert.equal(
    buildDocumentShareUrl('http://127.0.0.1:3003', 'doc-123'),
    'http://127.0.0.1:3003/documentos/doc-123',
  );
  assert.equal(
    buildDocumentShareUrl('https://intra.arkhe.org/', '  doc-456  '),
    'https://intra.arkhe.org/documentos/doc-456',
  );
  assert.equal(
    buildDocumentShareUrl('https://intra.arkhe.local/', '  550e8400-e29b-41d4-a716-446655440000  '),
    'https://intra.arkhe.local/documentos/550e8400-e29b-41d4-a716-446655440000',
  );
  assert.equal(
    buildDocumentShareUrl('https://intra.arkhe.local:8443', 'doc-123', { receipt: true }),
    'https://intra.arkhe.local:8443/recibos/doc-123',
  );

  // Fail-closed on missing, malformed, or unsafe origins
  assert.equal(buildDocumentShareUrl('', 'doc-123'), null);
  assert.equal(buildDocumentShareUrl('   ', 'doc-123'), null);
  assert.equal(buildDocumentShareUrl(null, 'doc-123'), null);
  assert.equal(buildDocumentShareUrl(undefined, 'doc-123'), null);
  assert.equal(buildDocumentShareUrl('null', 'doc-123'), null);
  assert.equal(buildDocumentShareUrl('not-a-url', 'doc-123'), null);
  assert.equal(buildDocumentShareUrl('javascript:alert(1)', 'doc-123'), null);
  assert.equal(buildDocumentShareUrl('file:///etc/passwd', 'doc-123'), null);
  assert.equal(buildDocumentShareUrl('data:text/html,<h1>x</h1>', 'doc-123'), null);
  assert.equal(buildDocumentShareUrl('ftp://intra.arkhe.local', 'doc-123'), null);
  assert.equal(buildDocumentShareUrl('https://intra.arkhe.local/subpath', 'doc-123'), null);
  assert.equal(buildDocumentShareUrl('https://intra.arkhe.local?x=1', 'doc-123'), null);
  assert.equal(buildDocumentShareUrl('https://intra.arkhe.local#frag', 'doc-123'), null);
  assert.equal(buildDocumentShareUrl('https://user:pass@intra.arkhe.local', 'doc-123'), null);

  // Fail-closed on missing or unsafe documentIds
  assert.equal(buildDocumentShareUrl('http://127.0.0.1:3003', ''), null);
  assert.equal(buildDocumentShareUrl('http://127.0.0.1:3003', '   '), null);
  assert.equal(buildDocumentShareUrl('http://127.0.0.1:3003', null), null);
  assert.equal(buildDocumentShareUrl('http://127.0.0.1:3003', undefined), null);
  assert.equal(buildDocumentShareUrl('http://127.0.0.1:3003', '.'), null);
  assert.equal(buildDocumentShareUrl('http://127.0.0.1:3003', '..'), null);
  assert.equal(buildDocumentShareUrl('http://127.0.0.1:3003', '../secret'), null);
  assert.equal(buildDocumentShareUrl('http://127.0.0.1:3003', 'doc/123'), null);
  assert.equal(buildDocumentShareUrl('http://127.0.0.1:3003', 'doc\\123'), null);
  assert.equal(buildDocumentShareUrl('http://127.0.0.1:3003', 'doc?x=1'), null);
  assert.equal(buildDocumentShareUrl('http://127.0.0.1:3003', 'doc#top'), null);
  assert.equal(buildDocumentShareUrl('http://127.0.0.1:3003', 'doc 123'), null);
  assert.equal(buildDocumentShareUrl('http://127.0.0.1:3003', 'doc\n123'), null);
});

test('DocumentDetail exposes Copiar link in toolbar and CopyButton for archived cycle digests', () => {
  const detailSrc = readFileSync(join(appRoot, 'components/document-detail.tsx'), 'utf8');
  const editorIdx = detailSrc.indexOf('function InlineDraftEditor(');
  assert.notEqual(editorIdx, -1, 'InlineDraftEditor must exist in components/document-detail.tsx');
  const detailBody = detailSrc.slice(0, editorIdx);

  // 1. Imports & hook wiring
  assert.match(
    detailBody,
    /import\s*\{[^}]*\bbuildDocumentShareUrl\b[^}]*\}\s*from\s*['"]@\/lib\/document-drafts['"]/,
    'DocumentDetail must import buildDocumentShareUrl from @/lib/document-drafts',
  );
  assert.match(
    detailBody,
    /import\s*\{[^}]*\buseClipboardCopy\b[^}]*\}\s*from\s*['"]@\/lib\/use-clipboard-copy['"]/,
    'DocumentDetail must import useClipboardCopy from @/lib/use-clipboard-copy',
  );
  assert.match(
    detailBody,
    /import\s*\{[^}]*\bCopyButton\b[^}]*\}\s*from\s*['"]\.\/ui['"]/,
    'DocumentDetail must import CopyButton from ./ui',
  );
  assert.match(
    detailBody,
    /\buseClipboardCopy\s*\(/,
    'DocumentDetail must instantiate useClipboardCopy for toolbar link copy',
  );
  assert.match(
    detailBody,
    /buildDocumentShareUrl\s*\(\s*origin\s*,\s*id\s*,\s*\{\s*receipt\s*\}\s*\)/,
    'DocumentDetail must build the shareable document or receipt URL via buildDocumentShareUrl(origin, id, { receipt })',
  );
  assert.match(
    detailBody,
    /if\s*\(!shareUrl\)\s*return;/,
    'DocumentDetail must fail closed when buildDocumentShareUrl returns null',
  );
  assert.equal(
    /navigator\.clipboard/.test(detailBody),
    false,
    'DocumentDetail must reuse useClipboardCopy instead of calling navigator.clipboard directly',
  );

  // 2. .document-toolbar Copiar link button + accessible live region
  assert.match(
    detailBody,
    /<div className="document-toolbar">[\s\S]*?Copiar link[\s\S]*?role="status"[\s\S]*?aria-live="polite"[\s\S]*?<\/div>/,
    'DocumentDetail .document-toolbar must render Copiar link button with role="status" aria-live="polite" feedback',
  );
  assert.ok(
    detailBody.includes('Link copiado') && detailBody.includes('Falha ao copiar link'),
    '.document-toolbar Copiar link button must display pt-BR copied and error states',
  );

  // 3. Memoized archivedCyclesDescending (no inline [...history].reverse() in JSX)
  assert.match(
    detailBody,
    /const\s+archivedCyclesDescending\s*=\s*useMemo\(\s*\(\)\s*=>\s*\[\.\.\.history\]\.reverse\(\)\s*,\s*\[history\]\s*\)/,
    'DocumentDetail must memoize archivedCyclesDescending with useMemo(() => [...history].reverse(), [history])',
  );
  assert.equal(
    /\{\[\.\.\.history\]\.reverse\(\)\.map\(/.test(detailBody),
    false,
    'DocumentDetail must remove inline [...history].reverse().map(...) from archived cycles list',
  );

  // 4. Archived cycles CopyButton copying full cycle.digest
  assert.match(
    detailBody,
    /<ul className="archived-cycle-list">[\s\S]*?archivedCyclesDescending\.map\(cycle =>[\s\S]*?\{cycle\.digest\.slice\(0,\s*10\)\}…[\s\S]*?<CopyButton[\s\S]*?value=\{cycle\.digest\}/,
    'DocumentDetail archived cycles must render truncated digest with CopyButton copying full cycle.digest',
  );
});