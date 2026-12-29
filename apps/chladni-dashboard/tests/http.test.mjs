import http from 'node:http';
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {createRequire} from 'node:module';
import {mkdtempSync,writeFileSync,rmSync,readFileSync,mkdirSync,statSync,promises as fsPromises} from 'node:fs';
import {tmpdir} from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {copyResponse, exportState} from '../public/dashboard.js';
const require=createRequire(import.meta.url);
const {createDashboardServer,integrationHealth,CSP,ASSETS,ASSET_BUDGET_BYTES,ASSET_TOTAL_BUDGET_BYTES}=require('../dashboard-http.cjs');
test('HTTP serves v27 with CSP, no inline handlers, no arbitrary paths or mutation routes',async(t)=>{
 const readCounts=new Map();
 const countedReadFile=async(filePath)=>{
  const key=path.basename(filePath);
  readCounts.set(key,(readCounts.get(key)||0)+1);
  return fsPromises.readFile(filePath);
 };
 const server=createDashboardServer({readFile:countedReadFile});await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));t.after(()=>new Promise(resolve=>server.close(resolve)));
 const url=`http://127.0.0.1:${server.address().port}`;
 const response=await fetch(url);const html=await response.text();assert.equal(response.status,200);assert.ok(html.includes('v27.0'));assert.ok(!html.includes('onclick='));
 const etag=response.headers.get('etag');assert.match(etag||'',/^"[a-f0-9]{16}"$/);
 const notModified=await fetch(url,{headers:{'If-None-Match':etag}});assert.equal(notModified.status,304);assert.equal(notModified.headers.get('etag'),etag);assert.equal(await notModified.text(),'');
 const dashboardAlias=await fetch(url+'/dashboard',{headers:{'If-None-Match':etag}});assert.equal(dashboardAlias.status,304);
 const csp=response.headers.get('content-security-policy');assert.ok(CSP.includes("script-src-attr 'none'"));assert.ok(csp.includes("script-src 'self'"));assert.ok(csp.includes("script-src-attr 'none'"));assert.ok(!csp.includes('unsafe-eval'));assert.ok(csp.includes("frame-ancestors 'none'"));
 for(const asset of ['/dashboard.js','/protocol.js','/dashboard.css','/blob-download.mjs','/three.min.js']){
  const first=await fetch(url+asset);assert.equal(first.status,200);
  const assetEtag=first.headers.get('etag');assert.match(assetEtag||'',/^"[a-f0-9]{16}"$/);
  const cached=await fetch(url+asset,{headers:{'If-None-Match':assetEtag}});assert.equal(cached.status,304);assert.equal(await cached.text(),'');
 }
 assert.equal(readCounts.get('index.html'),1,'index.html deve ser lido do disco uma única vez');
 assert.equal(readCounts.get('three.min.js'),1,'three.min.js deve ser lido do disco uma única vez');
 assert.equal((await fetch(url+'/api/work',{method:'POST'})).status,405);
 assert.equal((await fetch(url+'/../package.json')).status,404);
 assert.equal(await new Promise((resolve,reject)=>http.get(url,{headers:{Host:'attacker.example'}},response=>{response.resume();resolve(response.statusCode)}).on('error',reject)),403);
 assert.equal((await fetch(url,{headers:{Origin:'https://attacker.example'}})).status,403);
 assert.equal((await fetch(url,{method:'HEAD'})).status,200);
});
test('read-only integration health keeps kernel credentials server-side',async()=>{
 const directory=mkdtempSync(path.join(tmpdir(),'arkhe-dashboard-'));const cfg=path.join(directory,'live.json');const token='a'.repeat(64);writeFileSync(cfg,JSON.stringify({token}));
 const calls=[];
 try{
  const health=await integrationHealth({kernelConfigPath:cfg,fetchImpl:async(url,options)=>{calls.push({url,options});return {ok:true}}});
  assert.equal(health.kernel.status,'healthy');assert.equal(health.authority,'none');assert.equal(health.verification.status,'not_performed');assert.ok(!JSON.stringify(health).includes(token));
  assert.equal(calls[1].url,'http://127.0.0.1:8788/health');assert.equal(calls[1].options.headers.Authorization,'Bearer '+token);
  const failed=await integrationHealth({kernelConfigPath:cfg,fetchImpl:async()=>{throw new Error(token)}});assert.equal(failed.kernel.status,'unavailable');assert.ok(!JSON.stringify(failed).includes(token));
  let inFlight=0,maxInFlight=0;
  const delayMs=60;
  const startedAt=Date.now();
  const concurrent=await integrationHealth({
   kernelConfigPath:cfg,
   fetchImpl:async()=>{
    inFlight+=1;
    if(inFlight>maxInFlight)maxInFlight=inFlight;
    await new Promise(resolve=>setTimeout(resolve,delayMs));
    inFlight-=1;
    return {ok:true};
   },
  });
  const elapsedMs=Date.now()-startedAt;
  assert.equal(concurrent.legacy.status,'reachable');
  assert.equal(concurrent.kernel.status,'healthy');
  assert.equal(maxInFlight,2,'sondagens de legacy e kernel devem executar em paralelo');
  assert.ok(elapsedMs<delayMs*1.9,`esperado paralelismo (<${delayMs*1.9}ms), obtido ${elapsedMs}ms`);
 }finally{rmSync(directory,{recursive:true,force:true});}
});
test('dashboard source has no fake MMR peaks, eval, or inline event injection',()=>{
 const source=readFileSync(new URL('../public/dashboard.js',import.meta.url),'utf8');assert.ok(!source.includes('onclick='));assert.ok(!source.includes('.innerHTML'));assert.ok(!source.includes('mmrLeaves || 4'));assert.ok(!source.includes('eval('));assert.ok(source.includes('mmrLeaves ?? 0'));assert.ok(source.includes('parseFrame(evt.data)'));
});
test('installed service reads only aggregate kernel health through the user observer, without shared credentials',async(t)=>{
 const calls=[];const health=await integrationHealth({legacyHealth:()=>true,fetchImpl:async(url,options)=>{calls.push({url,options});return {ok:true,json:async()=>({status:'healthy'})}}});
 assert.equal(health.kernel.status,'healthy');assert.equal(health.kernel.source,'read_only_observer');assert.equal(calls.length,1);assert.equal(calls[0].url,'http://127.0.0.1:7475/api/kernel-health');assert.equal(calls[0].options.headers,undefined);
 const directory=mkdtempSync(path.join(tmpdir(),'arkhe-dashboard-kernel-only-'));
 const cfg=path.join(directory,'live.json');
 writeFileSync(cfg,JSON.stringify({token:'b'.repeat(64)}));
 t.after(()=>rmSync(directory,{recursive:true,force:true}));
 const directCalls=[];
 const directServer=createDashboardServer({kernelConfigPath:cfg,fetchImpl:async(url,options)=>{directCalls.push({url,options});return {ok:true};}});
 await new Promise(resolve=>directServer.listen(0,'127.0.0.1',resolve));
 t.after(()=>new Promise(resolve=>directServer.close(resolve)));
 const directRes=await fetch(`http://127.0.0.1:${directServer.address().port}/api/kernel-health`);
 assert.equal(directRes.status,200);
 assert.equal((await directRes.json()).status,'healthy');
 assert.equal(directCalls.length,1,'/api/kernel-health deve disparar apenas a sondagem de kernel');
 assert.equal(directCalls[0].url,'http://127.0.0.1:8788/health');
 let legacyInvocations=0;
 const observerCalls=[];
 const observerServer=createDashboardServer({
  legacyHealth:()=>{legacyInvocations+=1;return true;},
  fetchImpl:async(url,options)=>{observerCalls.push({url,options});return {ok:true,json:async()=>({status:'healthy'})};},
 });
 await new Promise(resolve=>observerServer.listen(0,'127.0.0.1',resolve));
 t.after(()=>new Promise(resolve=>observerServer.close(resolve)));
 const observerRes=await fetch(`http://127.0.0.1:${observerServer.address().port}/api/kernel-health`);
 assert.equal(observerRes.status,200);
 assert.equal((await observerRes.json()).status,'healthy');
 assert.equal(legacyInvocations,0,'/api/kernel-health não deve invocar legacyHealth');
 assert.equal(observerCalls.length,1);
 assert.equal(observerCalls[0].url,'http://127.0.0.1:7475/api/kernel-health');
});
test('dashboard exposes WCAG 2.2 landmarks, live regions, chart labels, substrates disclosure, and Alt+Shift shortcuts',()=>{
 const html=readFileSync(new URL('../public/index.html',import.meta.url),'utf8');
 const js=readFileSync(new URL('../public/dashboard.js',import.meta.url),'utf8');
 assert.match(html, /<main\b[^>]*class="container"[^>]*>/);
 assert.ok(html.includes('</main>'));
 assert.ok(html.includes('id="connStatus" role="status" aria-live="polite"'));
 assert.ok(html.includes('id="controlResponse" role="status" aria-live="polite"'));
 assert.ok(html.includes('id="event-log" role="log" aria-live="polite"'));
 for(const id of ['mmr-canvas','chladniCanvas','phiSparkline','dsaSparkline','confSparkline','latencySparkline']){
  const re=new RegExp(`id="${id}"[^>]*role="img"[^>]*aria-label="[^"]+"`);
  assert.match(html,re,`expected role="img" and aria-label on #${id}`);
 }
 for(const id of ['phiSparkline','dsaSparkline','confSparkline','latencySparkline']){
  const re=new RegExp(`id="${id}"[\\s\\S]*?<title>[^<]+<\\/title>`);
  assert.match(html,re,`expected <title> inside #${id}`);
 }
 assert.ok(html.includes('<details class="chladni-substrates" id="chladniSubstrates">'));
 assert.ok(html.includes('<kbd>Alt+Shift+Espaço</kbd>'));
 for(const k of ['C','R','A','I','S','E']){
  assert.ok(html.includes(`<kbd>Alt+Shift+${k}</kbd>`),`expected <kbd>Alt+Shift+${k}</kbd>`);
 }
 assert.ok(html.includes('Alt+Shift+T'));
 assert.ok(!html.includes('#8a6d3b'));
 assert.ok(js.includes('!e.altKey || !e.shiftKey'));
 assert.ok(js.includes('renderSubstratesList()'));
 assert.match(js, /new Date\(\)\.toLocaleTimeString\(['"]pt-BR['"]\)/);
 const ptBrTimeCalls = js.match(/\.toLocaleTimeString\(\s*['"]pt-BR['"]\s*\)/g) ?? [];
 assert.equal(ptBrTimeCalls.length, 3, 'expected all 3 toLocaleTimeString calls in dashboard.js to pass pt-BR');
 assert.doesNotMatch(
  js,
  /\.toLocale(?:Date|Time)?String\s*\(\s*(?:['"]en-US['"]\s*(?:,|\))|\))/,
  'dashboard.js must not call toLocale*String without locale or with en-US',
 );
});
test('test_index_html_exposes_live_stream_filter_and_pause_controls', async (t) => {
 const server = createDashboardServer();
 await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
 t.after(() => new Promise((resolve) => server.close(resolve)));
 const url = `http://127.0.0.1:${server.address().port}`;

 const htmlRes = await fetch(url);
 assert.equal(htmlRes.status, 200);
 const html = await htmlRes.text();

 // Accessible pt-BR controls for search, event type filter, and pause/resume with pending badge
 assert.match(html, /role="toolbar"[^>]*aria-label="[^"]*filtro[^"]*pausa[^"]*"/i);
 assert.match(html, /<label[^>]*for="eventSearch"[^>]*>[^<]*Filtrar eventos por texto[^<]*<\/label>/);
 assert.match(html, /<input[^>]*id="eventSearch"[^>]*aria-label="[^"]*Filtrar eventos[^"]*"/);
 assert.match(html, /<label[^>]*for="eventTypeFilter"[^>]*>[^<]*Filtrar por tipo de evento[^<]*<\/label>/);
 assert.match(html, /<select[^>]*id="eventTypeFilter"[^>]*aria-label="[^"]*Filtrar fluxo ao vivo por tipo de evento[^"]*"/);
 for (const value of ['all', 'info', 'success', 'warn', 'error']) {
  assert.match(html, new RegExp(`<option value="${value}">[^<]+</option>`));
 }
 assert.match(html, /<button[^>]*id="eventPauseToggle"[^>]*aria-pressed="false"[^>]*aria-label="Pausar fluxo ao vivo de eventos"/);
 assert.match(html, /<span id="eventPauseLabel">Pausar<\/span>/);
 assert.match(html, /<span id="eventBufferedBadge"[^>]*aria-live="polite"[^>]*hidden>0<\/span>/);

 // Pure filter module is served as JavaScript and wired into dashboard.js
 const filterRes = await fetch(`${url}/event-filter.mjs`);
 assert.equal(filterRes.status, 200);
 assert.match(filterRes.headers.get('content-type') || '', /text\/javascript/);

 const jsRes = await fetch(`${url}/dashboard.js`);
 assert.equal(jsRes.status, 200);
 const js = await jsRes.text();
 assert.ok(js.includes("from './event-filter.mjs'"));
 assert.ok(js.includes('new LiveStreamBuffer('));
 assert.ok(js.includes('filterLiveEvents('));
 assert.ok(!js.includes('log.appendChild(div)'));
});
test('copyResponse guards missing navigator.clipboard and emits copy_failed toast', async () => {
 const originalDoc = Object.getOwnPropertyDescriptor(globalThis, 'document');
 const originalNav = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
 const originalSetTimeout = globalThis.setTimeout;
 globalThis.setTimeout = () => 0;

 const createFakeDoc = (preText) => {
  const container = {
   children: [],
   get firstElementChild() { return this.children[0] ?? null; },
   appendChild(el) { this.children.push(el); return el; },
  };
  return {
   container,
   doc: {
    querySelector(selector) {
     if (selector === '#controlResponse pre' && preText !== null) {
      return { textContent: preText };
     }
     return null;
    },
    getElementById(id) {
     return id === 'toast-container' ? container : null;
    },
    createElement() {
     const el = {
      className: '',
      textContent: '',
      style: {},
      remove() {
       const idx = container.children.indexOf(el);
       if (idx >= 0) container.children.splice(idx, 1);
      },
     };
     return el;
    },
   },
  };
 };

 const setNavigator = (value) => {
  Object.defineProperty(globalThis, 'navigator', {
   value,
   configurable: true,
   writable: true,
  });
 };

 try {
  // 1. navigator.clipboard === undefined -> no TypeError, emits copy_failed toast
  {
   const { container, doc } = createFakeDoc('{"ok":true}');
   globalThis.document = doc;
   setNavigator({ clipboard: undefined });
   assert.doesNotThrow(() => copyResponse());
   assert.equal(container.children.length, 1);
   assert.equal(container.children[0].className, 'toast error');
   assert.equal(container.children[0].textContent, 'chladni.runtime.copy_failed');
  }

  // 2. navigator === undefined -> no TypeError, emits copy_failed toast
  {
   const { container, doc } = createFakeDoc('{"ok":true}');
   globalThis.document = doc;
   setNavigator(undefined);
   assert.doesNotThrow(() => copyResponse());
   assert.equal(container.children.length, 1);
   assert.equal(container.children[0].className, 'toast error');
   assert.equal(container.children[0].textContent, 'chladni.runtime.copy_failed');
  }

  // 3. navigator.clipboard.writeText missing -> no TypeError, emits copy_failed toast
  {
   const { container, doc } = createFakeDoc('{"ok":true}');
   globalThis.document = doc;
   setNavigator({ clipboard: {} });
   assert.doesNotThrow(() => copyResponse());
   assert.equal(container.children.length, 1);
   assert.equal(container.children[0].className, 'toast error');
   assert.equal(container.children[0].textContent, 'chladni.runtime.copy_failed');
  }

  // 4. Synchronous throw from writeText -> caught, emits copy_failed toast
  {
   const { container, doc } = createFakeDoc('{"ok":true}');
   globalThis.document = doc;
   setNavigator({
    clipboard: {
     writeText() { throw new Error('clipboard denied'); },
    },
   });
   assert.doesNotThrow(() => copyResponse());
   assert.equal(container.children.length, 1);
   assert.equal(container.children[0].className, 'toast error');
   assert.equal(container.children[0].textContent, 'chladni.runtime.copy_failed');
  }

  // 5. Async rejection from writeText -> emits copy_failed toast
  {
   const { container, doc } = createFakeDoc('{"ok":true}');
   globalThis.document = doc;
   setNavigator({
    clipboard: {
     writeText() { return Promise.reject(new Error('permission denied')); },
    },
   });
   assert.doesNotThrow(() => copyResponse());
   await Promise.resolve();
   await Promise.resolve();
   assert.equal(container.children.length, 1);
   assert.equal(container.children[0].className, 'toast error');
   assert.equal(container.children[0].textContent, 'chladni.runtime.copy_failed');
  }

  // 6. Successful writeText -> copies text and emits copy_success toast
  {
   const { container, doc } = createFakeDoc('{"copied":"payload"}');
   const copied = [];
   globalThis.document = doc;
   setNavigator({
    clipboard: {
     writeText(text) {
      copied.push(text);
      return Promise.resolve();
     },
    },
   });
   assert.doesNotThrow(() => copyResponse());
   await Promise.resolve();
   await Promise.resolve();
   assert.deepEqual(copied, ['{"copied":"payload"}']);
   assert.equal(container.children.length, 1);
   assert.equal(container.children[0].className, 'toast success');
   assert.equal(container.children[0].textContent, 'chladni.runtime.copy_success');
  }
 } finally {
  globalThis.setTimeout = originalSetTimeout;
  if (originalDoc) Object.defineProperty(globalThis, 'document', originalDoc);
  else delete globalThis.document;
  if (originalNav) Object.defineProperty(globalThis, 'navigator', originalNav);
  else delete globalThis.navigator;
 }
});
test('exportState guards missing URL.createObjectURL and emits export_failed toast', () => {
 const ptBr = JSON.parse(readFileSync(new URL('../public/i18n/pt-BR.json', import.meta.url), 'utf8'));
 assert.equal(
  ptBr.messages['chladni.runtime.export_failed'],
  'Não foi possível exportar o estado JSON.',
 );

 const originalDoc = Object.getOwnPropertyDescriptor(globalThis, 'document');
 const originalURL = Object.getOwnPropertyDescriptor(globalThis, 'URL');
 const originalBlob = Object.getOwnPropertyDescriptor(globalThis, 'Blob');
 const originalSetTimeout = globalThis.setTimeout;

 const restoreGlobal = (name, descriptor) => {
  if (descriptor) Object.defineProperty(globalThis, name, descriptor);
  else delete globalThis[name];
 };
 const setGlobal = (name, value) => {
  Object.defineProperty(globalThis, name, {
   value,
   configurable: true,
   writable: true,
  });
 };

 const scheduledTimers = [];
 globalThis.setTimeout = (fn, ms) => {
  scheduledTimers.push({ fn, ms });
  return scheduledTimers.length;
 };

 const createFakeDoc = ({ onAnchorClick } = {}) => {
  const container = {
   children: [],
   get firstElementChild() { return this.children[0] ?? null; },
   appendChild(el) { this.children.push(el); return el; },
  };
  const body = {
   children: [],
   appendChild(el) { this.children.push(el); return el; },
  };
  const anchors = [];
  return {
   container,
   body,
   anchors,
   doc: {
    body,
    getElementById(id) {
     return id === 'toast-container' ? container : null;
    },
    createElement(tag) {
     const el = {
      tagName: String(tag || '').toUpperCase(),
      className: '',
      textContent: '',
      href: '',
      download: '',
      style: {},
      clicked: false,
      removed: false,
      click() {
       this.clicked = true;
       if (tag === 'a' && onAnchorClick) onAnchorClick(this);
      },
      remove() {
       this.removed = true;
       const toastIdx = container.children.indexOf(el);
       if (toastIdx >= 0) container.children.splice(toastIdx, 1);
       const bodyIdx = body.children.indexOf(el);
       if (bodyIdx >= 0) body.children.splice(bodyIdx, 1);
      },
     };
     if (tag === 'a') anchors.push(el);
     return el;
    },
   },
  };
 };

 try {
  // 1. URL.createObjectURL missing -> no throw, emits export_failed error toast
  {
   const { container, doc } = createFakeDoc();
   setGlobal('document', doc);
   setGlobal('URL', {});
   assert.doesNotThrow(() => {
    assert.equal(exportState(), false);
   });
   assert.equal(container.children.length, 1);
   assert.equal(container.children[0].className, 'toast error');
   assert.equal(container.children[0].textContent, 'chladni.runtime.export_failed');
  }

  // 2. Blob missing -> no throw, emits export_failed error toast
  {
   const { container, doc } = createFakeDoc();
   setGlobal('document', doc);
   setGlobal('URL', { createObjectURL: () => 'blob:unused', revokeObjectURL: () => {} });
   setGlobal('Blob', undefined);
   assert.doesNotThrow(() => {
    assert.equal(exportState(), false);
   });
   assert.equal(container.children.length, 1);
   assert.equal(container.children[0].className, 'toast error');
   assert.equal(container.children[0].textContent, 'chladni.runtime.export_failed');
  }

  restoreGlobal('Blob', originalBlob);

  // 3. URL.createObjectURL throws -> caught, emits export_failed error toast
  {
   const { container, doc } = createFakeDoc();
   setGlobal('document', doc);
   setGlobal('URL', {
    createObjectURL() { throw new Error('object url denied'); },
    revokeObjectURL() {},
   });
   assert.doesNotThrow(() => {
    assert.equal(exportState(), false);
   });
   assert.equal(container.children.length, 1);
   assert.equal(container.children[0].className, 'toast error');
   assert.equal(container.children[0].textContent, 'chladni.runtime.export_failed');
  }

  // 4. a.click() throws after URL.createObjectURL -> removes anchor, revokes URL, emits export_failed toast
  {
   const revoked = [];
   const { container, body, anchors, doc } = createFakeDoc({
    onAnchorClick() { throw new Error('download blocked'); },
   });
   setGlobal('document', doc);
   setGlobal('URL', {
    createObjectURL() { return 'blob:chladni-fail-click'; },
    revokeObjectURL(url) { revoked.push(url); },
   });
   assert.doesNotThrow(() => {
    assert.equal(exportState(), false);
   });
   assert.equal(anchors.length, 1);
   assert.equal(anchors[0].removed, true);
   assert.equal(body.children.length, 0);
   assert.deepEqual(revoked, ['blob:chladni-fail-click']);
   assert.equal(container.children.length, 1);
   assert.equal(container.children[0].className, 'toast error');
   assert.equal(container.children[0].textContent, 'chladni.runtime.export_failed');
  }

  // 5. Happy path -> clicks/removes anchor, schedules revokeObjectURL, emits export_success toast
  {
   const revoked = [];
   scheduledTimers.length = 0;
   const { container, body, anchors, doc } = createFakeDoc();
   setGlobal('document', doc);
   setGlobal('URL', {
    createObjectURL() { return 'blob:chladni-ok'; },
    revokeObjectURL(url) { revoked.push(url); },
   });
   assert.doesNotThrow(() => {
    assert.equal(exportState(), true);
   });
   assert.equal(anchors.length, 1);
   assert.equal(anchors[0].href, 'blob:chladni-ok');
   assert.match(anchors[0].download, /^arkhe-dashboard-state-\d+\.json$/);
   assert.equal(anchors[0].clicked, true);
   assert.equal(anchors[0].removed, true);
   assert.equal(body.children.length, 0);
   assert.equal(container.children.length, 1);
   assert.equal(container.children[0].className, 'toast success');
   assert.equal(container.children[0].textContent, 'chladni.runtime.export_success');
   const revokeTimer = scheduledTimers.find((entry) => entry.ms === 1000);
   assert.ok(revokeTimer, 'expected 1000ms revokeObjectURL timer');
   revokeTimer.fn();
   assert.deepEqual(revoked, ['blob:chladni-ok']);
  }
 } finally {
  globalThis.setTimeout = originalSetTimeout;
  restoreGlobal('document', originalDoc);
  restoreGlobal('URL', originalURL);
  restoreGlobal('Blob', originalBlob);
 }
});
test('bundle budget gate passes for public/ and fails closed when budget is exceeded or asset is missing', (t) => {
 const appRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
 const scriptPath = path.join(appRoot, 'scripts', 'check-bundle-budget.mjs');
 const pkg = JSON.parse(readFileSync(path.join(appRoot, 'package.json'), 'utf8'));
 assert.equal(pkg.scripts['check:budget'], 'node scripts/check-bundle-budget.mjs');
 assert.ok(pkg.scripts.test.includes('check-bundle-budget.mjs'), 'npm test deve executar o gate de orçamento');

 const passRun = spawnSync(process.execPath, [scriptPath], { cwd: appRoot, encoding: 'utf8' });
 assert.equal(passRun.status, 0, `expected budget gate to pass, stderr=${passRun.stderr}`);
 assert.match(passRun.stdout, /\[check:bundle-budget\] OK/);

 const badDir = mkdtempSync(path.join(tmpdir(), 'arkhe-dashboard-budget-'));
 t.after(() => rmSync(badDir, { recursive: true, force: true }));
 mkdirSync(path.join(badDir, 'i18n'), { recursive: true });
 writeFileSync(path.join(badDir, 'index.html'), '<!doctype html><html lang="pt-BR"></html>');
 writeFileSync(path.join(badDir, 'dashboard.js'), 'x'.repeat(200_000));
 writeFileSync(path.join(badDir, 'dashboard.css'), 'body{}');
 writeFileSync(path.join(badDir, 'protocol.js'), 'export {};');
 writeFileSync(path.join(badDir, 'a11y.js'), 'export {};');
 writeFileSync(path.join(badDir, 'blob-download.mjs'), 'export {};');
 writeFileSync(path.join(badDir, 'event-filter.mjs'), 'export {};');
 writeFileSync(path.join(badDir, 'three.min.js'), '/* vendor */');
 writeFileSync(path.join(badDir, 'i18n', 'pt-BR.json'), '{}');

 const failRun = spawnSync(process.execPath, [scriptPath, badDir], { cwd: appRoot, encoding: 'utf8' });
 assert.notEqual(failRun.status, 0, 'budget gate must fail when an asset exceeds its raw budget');
 assert.match(failRun.stderr, /\[check:bundle-budget\] FALHA/);
 assert.match(failRun.stderr, /dashboard\.js excede o limite bruto/);
});
test('static dashboard assets stay within explicit byte budgets and dashboard-http avoids fs.readFileSync', () => {
 const uniqueAssets = [...new Set(Object.values(ASSETS))];
 const publicDir = new URL('../public/', import.meta.url);
 let totalBytes = 0;
 for (const asset of uniqueAssets) {
  const budget = ASSET_BUDGET_BYTES[asset];
  assert.ok(Number.isInteger(budget) && budget > 0, `expected explicit byte budget for ${asset}`);
  const size = statSync(new URL(asset, publicDir)).size;
  assert.ok(size <= budget, `asset ${asset} (${size} B) exceeds budget (${budget} B)`);
  totalBytes += size;
 }
 assert.ok(
  Number.isInteger(ASSET_TOTAL_BUDGET_BYTES) && totalBytes <= ASSET_TOTAL_BUDGET_BYTES,
  `total static assets (${totalBytes} B) exceed total budget (${ASSET_TOTAL_BUDGET_BYTES} B)`,
 );
 const httpSource = readFileSync(new URL('../dashboard-http.cjs', import.meta.url), 'utf8');
 assert.ok(!httpSource.includes('readFileSync'), 'dashboard-http.cjs must not use blocking fs.readFileSync');
 assert.ok(httpSource.includes('fs.promises.readFile'), 'dashboard-http.cjs must use async fs.promises.readFile');
 assert.ok(httpSource.includes('Promise.allSettled'), 'integrationHealth must parallelize probes with Promise.allSettled');
});
test('integrationHealth probes legacy and kernel concurrently and /api/kernel-health skips legacy probe', async (t) => {
 const directory = mkdtempSync(path.join(tmpdir(), 'arkhe-dashboard-parallel-'));
 const cfg = path.join(directory, 'live.json');
 const token = 'b'.repeat(64);
 writeFileSync(cfg, JSON.stringify({ token }));
 t.after(() => rmSync(directory, { recursive: true, force: true }));

 // Deterministic concurrency barrier: both probes must enter fetchImpl before either resolves.
 let inFlight = 0;
 let maxInFlight = 0;
 const releaseResolvers = [];
 const barrierFetch = async (url) => {
  inFlight += 1;
  maxInFlight = Math.max(maxInFlight, inFlight);
  if (inFlight < 2) {
   await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`sequential waterfall detected at ${url}`)), 500);
    releaseResolvers.push(() => {
     clearTimeout(timer);
     resolve();
    });
   });
  } else {
   while (releaseResolvers.length > 0) releaseResolvers.shift()();
  }
  inFlight -= 1;
  return { ok: true };
 };

 const parallelHealth = await integrationHealth({ kernelConfigPath: cfg, fetchImpl: barrierFetch });
 assert.equal(maxInFlight, 2, 'legacy and kernel probes must run in parallel');
 assert.equal(parallelHealth.legacy.status, 'reachable');
 assert.equal(parallelHealth.kernel.status, 'healthy');

 // kernelOnly: true skips legacy HTTP probe completely
 const kernelOnlyUrls = [];
 const kernelOnlyHealth = await integrationHealth({
  kernelConfigPath: cfg,
  kernelOnly: true,
  fetchImpl: async (url) => {
   kernelOnlyUrls.push(url);
   return { ok: true };
  },
 });
 assert.deepEqual(kernelOnlyUrls, ['http://127.0.0.1:8788/health']);
 assert.equal(kernelOnlyHealth.kernel.status, 'healthy');
 assert.equal(kernelOnlyHealth.legacy.status, 'unavailable');

 // /api/kernel-health route must invoke integrationHealth with kernelOnly: true
 const routeUrls = [];
 const server = createDashboardServer({
  kernelConfigPath: cfg,
  fetchImpl: async (url) => {
   routeUrls.push(url);
   return { ok: true };
  },
 });
 await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
 t.after(() => new Promise((resolve) => server.close(resolve)));

 const res = await fetch(`http://127.0.0.1:${server.address().port}/api/kernel-health`);
 assert.equal(res.status, 200);
 const body = await res.json();
 assert.deepEqual(body, { status: 'healthy', authority: 'none', verification: 'not_performed' });
 assert.deepEqual(routeUrls, ['http://127.0.0.1:8788/health']);
});
test('exportState delegates to shared blob-download.mjs, emits export_failed toast on failure, and stays within asset budget', () => {
 const dashboardSrc = readFileSync(new URL('../public/dashboard.js', import.meta.url), 'utf8');
 assert.match(
  dashboardSrc,
  /import\s*\{\s*triggerBlobDownload\s*\}\s*from\s*['"]\.\/blob-download\.mjs['"]/,
  'public/dashboard.js deve importar triggerBlobDownload de ./blob-download.mjs',
 );
 assert.doesNotMatch(dashboardSrc, /URL\.createObjectURL\(/, 'public/dashboard.js não deve chamar URL.createObjectURL inline');
 assert.doesNotMatch(dashboardSrc, /URL\.revokeObjectURL\(/, 'public/dashboard.js não deve chamar URL.revokeObjectURL inline');

 const blobDownloadPath = fileURLToPath(new URL('../public/blob-download.mjs', import.meta.url));
 const blobDownloadSrc = readFileSync(blobDownloadPath, 'utf8');
 assert.ok(blobDownloadSrc.length > 0 && blobDownloadSrc.length <= ASSET_BUDGET_BYTES['blob-download.mjs']);
 assert.doesNotMatch(blobDownloadSrc, /\bfrom\s+['"]node:|require\(|process\.|\bBuffer\b/);

 const ptBrCatalog = JSON.parse(readFileSync(new URL('../public/i18n/pt-BR.json', import.meta.url), 'utf8'));
 assert.equal(typeof ptBrCatalog.messages['chladni.runtime.export_failed'], 'string');
 assert.ok(ptBrCatalog.messages['chladni.runtime.export_failed'].length > 0);

 const originalDoc = Object.getOwnPropertyDescriptor(globalThis, 'document');
 const originalUrl = Object.getOwnPropertyDescriptor(globalThis, 'URL');
 const originalSetTimeout = globalThis.setTimeout;

 const scheduled = [];
 const revoked = [];
 globalThis.setTimeout = (cb, ms) => {
  scheduled.push({ cb, ms });
  return 0;
 };

 const createFakeDoc = () => {
  const container = {
   children: [],
   get firstElementChild() { return this.children[0] ?? null; },
   appendChild(el) { this.children.push(el); return el; },
  };
  const attachedAnchors = new Set();
  const clickedAnchors = [];
  return {
   container,
   attachedAnchors,
   clickedAnchors,
   doc: {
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
    getElementById(id) {
     return id === 'toast-container' ? container : null;
    },
    createElement(tag) {
     const attrs = new Map();
     const el = {
      tagName: String(tag).toUpperCase(),
      className: '',
      textContent: '',
      href: '',
      download: '',
      style: {},
      setAttribute(name, value) { attrs.set(name, String(value)); },
      click() {
       clickedAnchors.push({ href: attrs.get('href') || el.href, download: attrs.get('download') || el.download });
      },
      remove() {
       attachedAnchors.delete(el);
       const idx = container.children.indexOf(el);
       if (idx >= 0) container.children.splice(idx, 1);
      },
     };
     return el;
    },
   },
  };
 };

 try {
  // 1. URL.createObjectURL ausente -> exportState falha fechado e emite toast export_failed
  {
   const { container, doc } = createFakeDoc();
   globalThis.document = doc;
   Object.defineProperty(globalThis, 'URL', { value: {}, configurable: true, writable: true });
   assert.equal(exportState(), false);
   assert.equal(container.children.length, 1);
   assert.equal(container.children[0].className, 'toast error');
   assert.equal(container.children[0].textContent, 'chladni.runtime.export_failed');
  }

  // 2. URL.createObjectURL lança exceção -> exportState falha fechado e emite toast export_failed
  {
   const { container, doc } = createFakeDoc();
   globalThis.document = doc;
   Object.defineProperty(globalThis, 'URL', {
    value: {
     createObjectURL() { throw new Error('quota exceeded'); },
     revokeObjectURL() {},
    },
    configurable: true,
    writable: true,
   });
   assert.equal(exportState(), false);
   assert.equal(container.children.length, 1);
   assert.equal(container.children[0].className, 'toast error');
   assert.equal(container.children[0].textContent, 'chladni.runtime.export_failed');
  }

  // 3. Caminho feliz -> dispara download, limpa <a>, agenda revogação e emite toast export_success
  {
   scheduled.length = 0;
   revoked.length = 0;
   const { container, attachedAnchors, clickedAnchors, doc } = createFakeDoc();
   globalThis.document = doc;
   Object.defineProperty(globalThis, 'URL', {
    value: {
     createObjectURL() { return 'blob:chladni-state-1'; },
     revokeObjectURL(url) { revoked.push(url); },
    },
    configurable: true,
    writable: true,
   });
   assert.equal(exportState(), true);
   assert.equal(clickedAnchors.length, 1);
   assert.match(clickedAnchors[0].download, /^arkhe-dashboard-state-\d+\.json$/);
   assert.equal(attachedAnchors.size, 0);
   assert.equal(container.children.length, 1);
   assert.equal(container.children[0].className, 'toast success');
   assert.equal(container.children[0].textContent, 'chladni.runtime.export_success');
   const revokeJob = scheduled.find((job) => job.ms === 1000);
   assert.ok(revokeJob, 'deve agendar revogação assíncrona em 1000ms');
   revokeJob.cb();
   assert.deepEqual(revoked, ['blob:chladni-state-1']);
  }
 } finally {
  globalThis.setTimeout = originalSetTimeout;
  if (originalDoc) Object.defineProperty(globalThis, 'document', originalDoc);
  else delete globalThis.document;
  if (originalUrl) Object.defineProperty(globalThis, 'URL', originalUrl);
  else delete globalThis.URL;
 }
});
