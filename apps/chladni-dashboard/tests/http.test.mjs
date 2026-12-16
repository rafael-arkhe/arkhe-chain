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
test('HTTP error responses default to pt-BR and negotiate en-US with Content-Language and Vary headers',async(t)=>{
 const emptyDir=mkdtempSync(path.join(tmpdir(),'arkhe-dashboard-empty-'));
 const server=createDashboardServer();
 const brokenServer=createDashboardServer({publicDir:emptyDir});
 await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
 await new Promise(resolve=>brokenServer.listen(0,'127.0.0.1',resolve));
 t.after(async()=>{
  await new Promise(resolve=>server.close(resolve));
  await new Promise(resolve=>brokenServer.close(resolve));
  rmSync(emptyDir,{recursive:true,force:true});
 });
 const url=`http://127.0.0.1:${server.address().port}`;
 const brokenUrl=`http://127.0.0.1:${brokenServer.address().port}`;
 const rawGet=(targetUrl,headers={})=>new Promise((resolve,reject)=>{
  http.get(targetUrl,{headers},(res)=>{
   const chunks=[];
   res.on('data',(c)=>chunks.push(c));
   res.on('end',()=>resolve({status:res.statusCode,headers:res.headers,body:Buffer.concat(chunks).toString('utf8')}));
  }).on('error',reject);
 });

 // 1. 403 Host rejected
 const hostPt=await rawGet(url,{Host:'attacker.example'});
 assert.equal(hostPt.status,403);
 assert.equal(hostPt.headers['content-language'],'pt-BR');
 assert.equal(hostPt.headers['vary'],'Accept-Language');
 assert.equal(hostPt.body,'Host rejeitado');
 const hostEn=await rawGet(url,{Host:'attacker.example','Accept-Language':'en-US'});
 assert.equal(hostEn.status,403);
 assert.equal(hostEn.headers['content-language'],'en-US');
 assert.equal(hostEn.body,'Host rejected');

 // 2. 403 Origin rejected
 const originPt=await fetch(url,{headers:{Origin:'https://attacker.example'}});
 assert.equal(originPt.status,403);
 assert.equal(originPt.headers.get('content-language'),'pt-BR');
 assert.equal(originPt.headers.get('vary'),'Accept-Language');
 assert.equal(await originPt.text(),'Origem rejeitada');
 const originEn=await fetch(url,{headers:{Origin:'https://attacker.example','Accept-Language':'en-US'}});
 assert.equal(originEn.status,403);
 assert.equal(originEn.headers.get('content-language'),'en-US');
 assert.equal(await originEn.text(),'Origin rejected');

 // 3. 405 Method not allowed
 const methodPt=await fetch(url+'/api/work',{method:'POST'});
 assert.equal(methodPt.status,405);
 assert.equal(methodPt.headers.get('content-language'),'pt-BR');
 assert.equal(methodPt.headers.get('vary'),'Accept-Language');
 assert.equal(await methodPt.text(),'Painel somente leitura');
 const methodEn=await fetch(url+'/api/work',{method:'POST',headers:{'Accept-Language':'en-US'}});
 assert.equal(methodEn.status,405);
 assert.equal(methodEn.headers.get('content-language'),'en-US');
 assert.equal(await methodEn.text(),'Read-only dashboard');

 // 4. 404 Not found
 const notFoundPt=await fetch(url+'/missing-asset');
 assert.equal(notFoundPt.status,404);
 assert.equal(notFoundPt.headers.get('content-language'),'pt-BR');
 assert.equal(notFoundPt.headers.get('vary'),'Accept-Language');
 assert.equal(await notFoundPt.text(),'Não encontrado');
 const notFoundEn=await fetch(url+'/missing-asset',{headers:{'Accept-Language':'en-US'}});
 assert.equal(notFoundEn.status,404);
 assert.equal(notFoundEn.headers.get('content-language'),'en-US');
 assert.equal(await notFoundEn.text(),'Not found');

 // 5. 503 Dashboard asset unavailable
 const unavailPt=await fetch(brokenUrl+'/');
 assert.equal(unavailPt.status,503);
 assert.equal(unavailPt.headers.get('content-language'),'pt-BR');
 assert.equal(unavailPt.headers.get('vary'),'Accept-Language');
 assert.equal(await unavailPt.text(),'Recurso do painel indisponível');
 const unavailEn=await fetch(brokenUrl+'/',{headers:{'Accept-Language':'en-US'}});
 assert.equal(unavailEn.status,503);
 assert.equal(unavailEn.headers.get('content-language'),'en-US');
 assert.equal(await unavailEn.text(),'Dashboard asset unavailable');
});
