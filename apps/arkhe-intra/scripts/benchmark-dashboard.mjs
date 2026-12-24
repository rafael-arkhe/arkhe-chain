import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const dataDir = mkdtempSync(join(tmpdir(), 'arkhe-dashboard-bench-'));
process.env.ARKHE_INTRA_DATA_DIR = dataDir;

execFileSync(process.execPath, [fileURLToPath(new URL('../scripts/setup.mjs', import.meta.url))], {
  env: process.env,
  stdio: 'pipe',
});

const { saveDocument, documents, appendEvent, events, transaction } = await import('../lib/store.mjs');
const { canReadDocument, allowed } = await import('../lib/documents.mjs');
const { digest } = await import('../lib/crypto.mjs');
const { rekorConfig } = await import('../lib/rekor.mjs');
const { login } = await import('../lib/auth.mjs');
const { handle } = await import('../lib/http.mjs');

const credentials = JSON.parse(readFileSync(join(dataDir, 'credentials.json')));
const ownerCred = credentials.find(c => c.email === 'owner@arkhe.local');
const { user: owner, token } = await login(ownerCred.email, ownerCred.password);

const DOC_COUNT = 500;
const BODY_SIZE = 50_000;
const EVENT_COUNT = 2_000;
const ITERATIONS = 25;

const bodyPayload = 'A'.repeat(BODY_SIZE);
const states = ['draft', 'review', 'reviewed', 'approved', 'anchoring', 'published'];

transaction(() => {
  for (let i = 0; i < DOC_COUNT; i++) {
    const state = states[i % states.length];
    const doc = {
      id: `bench-doc-${String(i).padStart(4, '0')}`,
      revision: 1,
      title: `Política Corporativa #${i}`,
      department: i % 2 === 0 ? 'Jurídico' : 'Operações',
      body: bodyPayload,
      authorId: 'author-bench',
      state,
      createdAt: new Date(Date.now() - i * 1000).toISOString(),
      digest: 'b'.repeat(64),
      signatures: [
        {
          actorId: 'reviewer-bench',
          action: 'review',
          statement: 'S'.repeat(512),
          signature: 'G'.repeat(88),
          publicKey: 'P'.repeat(120),
          at: new Date().toISOString(),
        },
      ],
      receipt: state === 'published' ? { logIndex: i, integratedTime: 1700000000 + i, logID: 'c'.repeat(64) } : null,
    };
    if (state === 'published') doc.publishedAt = doc.createdAt;
    saveDocument(doc);
  }
  for (let i = 0; i < EVENT_COUNT; i++) {
    appendEvent(owner.id, 'created', `bench-doc-${String(i % DOC_COUNT).padStart(4, '0')}`, { seq: i });
  }
});

// Baseline: original full-scan summary(user) + full-chain auditIntegrity()
function baselineAuditIntegrity() {
  let previous = '0'.repeat(64);
  for (const row of events()) {
    if (row.previous !== previous || digest(previous + '\n' + row.value) !== row.hash) return false;
    previous = row.hash;
  }
  return true;
}

function baselineSummary(user) {
  const docs = documents().filter(doc => canReadDocument(user, doc));
  const tasks = docs.filter(
    doc => ['submit', 'review', 'approve'].some(action => allowed(user, doc, action)) || (user.role === 'owner' && ['approved', 'anchoring'].includes(doc.state)),
  );
  return {
    documents: docs,
    tasks,
    counts: {
      documents: docs.length,
      published: docs.filter(doc => doc.state === 'published').length,
      pending: tasks.length,
      events: user.role === 'owner' ? events().length : null,
    },
    auditIntegrity: baselineAuditIntegrity(),
    rekorConfigured: Boolean(rekorConfig()),
  };
}

function percentile(sorted, p) {
  const idx = Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1);
  return sorted[Math.max(0, idx)];
}

async function measure(label, fn) {
  // Warm up once
  const warmupBytes = await fn();
  const times = [];
  let bytes = warmupBytes;
  for (let i = 0; i < ITERATIONS; i++) {
    const start = performance.now();
    bytes = await fn();
    times.push(performance.now() - start);
  }
  times.sort((a, b) => a - b);
  return {
    label,
    p50Ms: Number(percentile(times, 50).toFixed(2)),
    p95Ms: Number(percentile(times, 95).toFixed(2)),
    payloadBytes: bytes,
  };
}

async function callDashboard(query) {
  const res = await handle(
    new Request('http://127.0.0.1:3003/api/dashboard' + query, {
      method: 'GET',
      headers: { Cookie: 'arkhe_session=' + token },
    }),
    ['dashboard'],
  );
  const text = await res.text();
  return Buffer.byteLength(text, 'utf8');
}

const results = [
  await measure('baseline (full-scan + full-rehash) GET /api/dashboard', async () => {
    const text = await Response.json(baselineSummary(owner)).text();
    return Buffer.byteLength(text, 'utf8');
  }),
  await measure('optimized GET /api/dashboard', () => callDashboard('')),
  await measure('optimized GET /api/dashboard?limit=5', () => callDashboard('?limit=5')),
  await measure('optimized GET /api/dashboard?mode=status', () => callDashboard('?mode=status')),
];

console.log(JSON.stringify({ seed: { documents: DOC_COUNT, bodyBytes: BODY_SIZE, events: EVENT_COUNT, iterations: ITERATIONS }, results }, null, 2));
rmSync(dataDir, { recursive: true, force: true });
