import http from 'node:http';
import test from 'node:test';
import assert from 'node:assert/strict';
import {createRequire} from 'node:module';
import {mkdtempSync,writeFileSync,rmSync,readFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import path from 'node:path';
const require=createRequire(import.meta.url);
const {createDashboardServer,integrationHealth}=require('../dashboard-http.cjs');
test('HTTP serves v27 with CSP, no inline handlers, no arbitrary paths or mutation routes',async(t)=>{
 const server=createDashboardServer();await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));t.after(()=>new Promise(resolve=>server.close(resolve)));
 const url=`http://127.0.0.1:${server.address().port}`;
 const response=await fetch(url);const html=await response.text();assert.equal(response.status,200);assert.ok(html.includes('v27.0'));assert.ok(!html.includes('onclick='));
 const csp=response.headers.get('content-security-policy');assert.ok(csp.includes("script-src 'self'"));assert.ok(!csp.includes('unsafe-eval'));assert.ok(csp.includes("frame-ancestors 'none'"));
 for(const asset of ['/dashboard.js','/protocol.js','/dashboard.css','/three.min.js'])assert.equal((await fetch(url+asset)).status,200);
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
 }finally{rmSync(directory,{recursive:true,force:true});}
});
test('dashboard source has no fake MMR peaks, eval, or inline event injection',()=>{
 const source=readFileSync(new URL('../public/dashboard.js',import.meta.url),'utf8');assert.ok(!source.includes('onclick='));assert.ok(!source.includes('mmrLeaves || 4'));assert.ok(!source.includes('eval('));assert.ok(source.includes('mmrLeaves ?? 0'));assert.ok(source.includes('parseFrame(evt.data)'));
});
test('installed service reads only aggregate kernel health through the user observer, without shared credentials',async()=>{
 const calls=[];const health=await integrationHealth({legacyHealth:()=>true,fetchImpl:async(url,options)=>{calls.push({url,options});return {ok:true,json:async()=>({status:'healthy'})}}});
 assert.equal(health.kernel.status,'healthy');assert.equal(health.kernel.source,'read_only_observer');assert.equal(calls.length,1);assert.equal(calls[0].url,'http://127.0.0.1:7475/api/kernel-health');assert.equal(calls[0].options.headers,undefined);
});
test('dashboard exposes WCAG 2.2 landmarks, live regions, chart labels, substrates disclosure, and Alt+Shift shortcuts',()=>{
 const html=readFileSync(new URL('../public/index.html',import.meta.url),'utf8');
 const js=readFileSync(new URL('../public/dashboard.js',import.meta.url),'utf8');
 assert.ok(html.includes('<main class="container">'));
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
});
test('HTTP error responses enforce Content-Language: pt-BR, Vary: Accept-Language, and negotiate en-US',async(t)=>{
 const server=createDashboardServer();await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));t.after(()=>new Promise(resolve=>server.close(resolve)));
 const url=`http://127.0.0.1:${server.address().port}`;
 // 404 pt-BR default
 const r404=await fetch(url+'/missing-asset');
 assert.equal(r404.status,404);
 assert.equal(r404.headers.get('content-language'),'pt-BR');
 assert.equal(r404.headers.get('vary'),'Accept-Language');
 assert.equal(await r404.text(),'Não encontrado');
 // 404 en-US negotiated
 const r404En=await fetch(url+'/missing-asset',{headers:{'Accept-Language':'en-US'}});
 assert.equal(r404En.status,404);
 assert.equal(r404En.headers.get('content-language'),'en-US');
 assert.equal(r404En.headers.get('vary'),'Accept-Language');
 assert.equal(await r404En.text(),'Not found');
 // 405 pt-BR default
 const r405=await fetch(url+'/api/work',{method:'POST'});
 assert.equal(r405.status,405);
 assert.equal(r405.headers.get('content-language'),'pt-BR');
 assert.equal(r405.headers.get('vary'),'Accept-Language');
 assert.equal(await r405.text(),'Painel somente leitura');
 // 403 origin rejected pt-BR default
 const r403Origin=await fetch(url,{headers:{Origin:'https://attacker.example'}});
 assert.equal(r403Origin.status,403);
 assert.equal(r403Origin.headers.get('content-language'),'pt-BR');
 assert.equal(r403Origin.headers.get('vary'),'Accept-Language');
 assert.equal(await r403Origin.text(),'Origem rejeitada');
 // 403 host rejected pt-BR default
 const hostRes=await new Promise((resolve,reject)=>http.get(url,{headers:{Host:'attacker.example'}},response=>{
  let data='';response.on('data',c=>data+=c);response.on('end',()=>resolve({status:response.statusCode,headers:response.headers,body:data}));
 }).on('error',reject));
 assert.equal(hostRes.status,403);
 assert.equal(hostRes.headers['content-language'],'pt-BR');
 assert.equal(hostRes.headers['vary'],'Accept-Language');
 assert.equal(hostRes.body,'Host rejeitado');
 // 503 asset unavailable pt-BR default
 const emptyDir=mkdtempSync(path.join(tmpdir(),'arkhe-dash-empty-'));
 t.after(()=>rmSync(emptyDir,{recursive:true,force:true}));
 const emptyServer=createDashboardServer({publicDir:emptyDir});
 await new Promise(resolve=>emptyServer.listen(0,'127.0.0.1',resolve));
 t.after(()=>new Promise(resolve=>emptyServer.close(resolve)));
 const r503=await fetch(`http://127.0.0.1:${emptyServer.address().port}/index.html`);
 assert.equal(r503.status,503);
 assert.equal(r503.headers.get('content-language'),'pt-BR');
 assert.equal(r503.headers.get('vary'),'Accept-Language');
 assert.equal(await r503.text(),'Recurso do painel indisponível');
 // 200 static asset keeps Content-Type and does not alter body
 const r200=await fetch(url+'/dashboard.css');
 assert.equal(r200.status,200);
 assert.equal(r200.headers.get('content-type'),'text/css; charset=utf-8');
});
