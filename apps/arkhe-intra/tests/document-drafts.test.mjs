import test from 'node:test';
import assert from 'node:assert/strict';
import {
  clearLocalDraft,
  clearStaleDocumentDrafts,
  DOCUMENT_DEPARTMENTS,
  DOCUMENT_TEMPLATES,
  DRAFT_AUTOSAVE_DEBOUNCE_MS,
  formatDraftSavedTime,
  getDraftStorageKey,
  isDraftDirty,
  readLocalDraft,
  writeLocalDraft,
} from '../lib/document-drafts.ts';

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
