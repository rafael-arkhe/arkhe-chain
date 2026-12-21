import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawn, execFileSync } from 'node:child_process';
import { sign, scryptSync } from 'node:crypto';
import { fileURLToPath } from 'node:url';
const cwd = fileURLToPath(new URL('..', import.meta.url));
const browser = process.argv.includes('--browser');
const port = browser ? 3003 : 3004;
const origin = `http://127.0.0.1:${port}`;
const directory = mkdtempSync(join(tmpdir(), 'arkhe-intra-http-'));
const env = { ...process.env, ARKHE_INTRA_DATA_DIR: directory, ARKHE_INTRA_ORIGIN: origin, ARKHE_REKOR_URL: '', ARKHE_REKOR_PUBLIC_KEY_FILE: '' };
execFileSync(process.execPath, ['scripts/setup.mjs'], { cwd, env, stdio: 'pipe' });
if (browser) {
  // Isolated UI fixture only. Never changes the user's actual accounts.
  const path = join(directory, 'accounts.json'); const users = JSON.parse(readFileSync(path));
  users[0].passwordHash = scryptSync('Arkhe-UI-Smoke-2026!', users[0].salt, 64).toString('hex');
  writeFileSync(path, JSON.stringify(users));
}
const child = spawn(process.execPath, ['node_modules/next/dist/bin/next', 'start', '--hostname', '127.0.0.1', '--port', String(port)], { cwd, env, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
let logs = ''; child.stdout.on('data', bytes => { logs += bytes; }); child.stderr.on('data', bytes => { logs += bytes; });
let stopping = false;
function stop() { if (!stopping) { stopping = true; child.kill(); } }
process.on('SIGINT', stop); process.on('SIGTERM', stop);
const credentials = JSON.parse(readFileSync(join(directory, 'credentials.json')));
const cookies = {};
async function api(path, role, data) {
  const response = await fetch(origin + '/api/' + path, { ...(data ? { method: 'POST', body: JSON.stringify(data) } : {}), headers: { Origin: origin, 'Content-Type': 'application/json', ...(role ? { Cookie: cookies[role] } : {}) } });
  return { response, value: await response.json() };
}
try {
  let ready = false;
  for (let i = 0; i < 40; i++) {
    try { ready = (await fetch(origin + '/api/health')).ok; } catch {}
    if (ready) break;
    if (child.exitCode !== null) throw new Error(logs);
    await new Promise(resolve => setTimeout(resolve, 500));
  }
  assert.equal(ready, true, logs);
  if (browser) { console.log('Isolated UI fixture ready at ' + origin + '/login; author@arkhe.local / Arkhe-UI-Smoke-2026!'); }
  else {
    assert.equal((await api('dashboard')).response.status, 401);
    for (const role of ['author', 'reviewer', 'owner']) {
      const credential = credentials.find(row => row.email.startsWith(role + '@'));
      const result = await api('login', null, credential); assert.equal(result.response.status, 200);
      cookies[role] = result.response.headers.get('set-cookie').split(';')[0];
    }
    const created = await api('documents', 'author', { title: 'Prova HTTP fullstack', department: 'Jurídico & Compliance', body: 'Relatório sintético. Nenhuma decisão institucional ou chamada Rekor real.' });
    assert.equal(created.response.status, 201);
    const id = created.value.id;
    for (const [role, action] of [['author', 'submit'], ['reviewer', 'review'], ['owner', 'approve']]) {
      const challenge = (await api(`documents/${id}/challenge`, role, { action })).value;
      assert.equal(typeof challenge.statement, 'string');
      const signature = sign(null, Buffer.from(challenge.statement), readFileSync(join(directory, role + '.private.pem'))).toString('base64');
      const result = await api(`documents/${id}/transition`, role, { action, signature, digest: challenge.digest, revision: challenge.revision });
      assert.equal(result.response.status, 200);
    }
    assert.equal((await api(`documents/${id}/publish`, 'owner', {})).response.status, 503);
    const verification = await api(`documents/${id}/verify`, 'owner');
    assert.equal(verification.value.integrity, 'PASS'); assert.equal(verification.value.signatures, 'PASS'); assert.equal(verification.value.anchor, 'INCONCLUSIVE');
    assert.equal((await api('dashboard', 'owner')).value.counts.events, 4);
    for (const path of ['/', '/login', '/juridico', '/documentos', '/documentos/novo', `/documentos/${id}`, `/recibos/${id}`, `/certificados/${id}`, '/auditoria', '/assistente', '/verificar', '/offline/index.html', '/offline/app.mjs', '/offline/verify.mjs', '/verifier/arkhe_verify_wasm.js', '/verifier/arkhe_verify_wasm_bg.wasm']) {
      const response = await fetch(origin + path); assert.equal(response.status, 200, path);
      assert.equal(response.headers.get('x-frame-options'), 'DENY');
      assert.equal(response.headers.get('x-content-type-options'), 'nosniff', path);
      const csp = response.headers.get('content-security-policy') || '';
      if (csp) {
        const scriptSrc = csp.split(';').map(d => d.trim()).find(d => d.startsWith('script-src ')) || '';
        assert.equal(scriptSrc.includes("'unsafe-inline'"), false, `${path} script-src must not allow unsafe-inline: ${scriptSrc}`);
      }
      if (path.endsWith('.wasm')) assert.match(response.headers.get('content-type'), /application\/wasm/);
    }
    const [firstRoot, secondRoot] = await Promise.all([fetch(origin + '/'), fetch(origin + '/')]);
    assert.equal(firstRoot.status, 200);
    assert.equal(secondRoot.status, 200);
    const [html1, html2] = await Promise.all([firstRoot.text(), secondRoot.text()]);
    const csp1 = firstRoot.headers.get('content-security-policy') || '';
    const csp2 = secondRoot.headers.get('content-security-policy') || '';
    const nonceMatch1 = csp1.match(/script-src[^;]*'nonce-([0-9a-f]{32})'/);
    const nonceMatch2 = csp2.match(/script-src[^;]*'nonce-([0-9a-f]{32})'/);
    assert.ok(nonceMatch1, `First GET / must emit 32-hex CSP nonce: ${csp1}`);
    assert.ok(nonceMatch2, `Second GET / must emit 32-hex CSP nonce: ${csp2}`);
    assert.notEqual(nonceMatch1[1], nonceMatch2[1], 'Consecutive GET / requests must emit distinct nonces');
    for (const [label, res, csp, html, nonce] of [['first', firstRoot, csp1, html1, nonceMatch1[1]], ['second', secondRoot, csp2, html2, nonceMatch2[1]]]) {
      const scriptSrc = csp.split(';').map(d => d.trim()).find(d => d.startsWith('script-src ')) || '';
      assert.equal(scriptSrc.includes("'unsafe-inline'"), false, `${label} GET / script-src must not contain unsafe-inline`);
      assert.match(scriptSrc, /'strict-dynamic'/, `${label} GET / script-src must include strict-dynamic`);
      assert.match(scriptSrc, /'wasm-unsafe-eval'/, `${label} GET / script-src must include wasm-unsafe-eval`);
      assert.match(csp, /script-src-attr\s+'none'/, `${label} GET / must set script-src-attr 'none'`);
      assert.match(csp, /object-src\s+'none'/, `${label} GET / must set object-src 'none'`);
      assert.match(csp, /base-uri\s+'none'/, `${label} GET / must set base-uri 'none'`);
      assert.match(csp, /form-action\s+'self'/, `${label} GET / must set form-action 'self'`);
      assert.match(csp, /frame-ancestors\s+'none'/, `${label} GET / must set frame-ancestors 'none'`);
      assert.equal(html.includes(`nonce="${nonce}"`), true, `${label} GET / HTML must propagate CSP nonce to scripts`);
      const cacheControl = res.headers.get('cache-control') || '';
      assert.match(cacheControl, /\bno-store\b/i, `${label} GET / must set Cache-Control: no-store (got: ${cacheControl})`);
      const vary = res.headers.get('vary') || '';
      assert.ok(vary.trim().length > 0, `${label} GET / must emit Vary header`);
    }
    console.log('PASS real Next HTTP: sessions -> create -> three signatures -> SQLite -> export/verify; 16 pages/assets; dynamic CSP nonce; Rekor fail-closed; no remote writes.');
    stop();
  }
} catch (error) { stop(); console.error(logs); throw error; }
