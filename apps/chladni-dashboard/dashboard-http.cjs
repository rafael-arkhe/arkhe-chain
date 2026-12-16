const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const ASSETS = {'/':'index.html','/dashboard':'index.html','/index.html':'index.html','/dashboard.js':'dashboard.js','/dashboard.css':'dashboard.css','/protocol.js':'protocol.js','/a11y.js':'a11y.js','/three.min.js':'three.min.js','/i18n/pt-BR.json':'i18n/pt-BR.json'};
const TYPES = {'.html':'text/html; charset=utf-8','.js':'text/javascript; charset=utf-8','.css':'text/css; charset=utf-8','.json':'application/json; charset=utf-8'};
const CSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self' ws://localhost:7474 ws://127.0.0.1:7474 ws://[::1]:7474; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'";
function allowedHost(value) { return /^(localhost|127\.0\.0\.1|\[::1\])(?::[0-9]{1,5})?$/.test(value || ''); }
async function integrationHealth({kernelConfigPath, fetchImpl=globalThis.fetch, legacyHealth}={}) {
  const result = {version:'27.0',authority:'none',deployment:legacyHealth?'installed':'preview',verification:{status:'not_performed',mmr:'not_integrated'},legacy:{status:'unavailable',authority:'reference_telemetry'},kernel:{status:'not_configured',endpoint:'http://127.0.0.1:8788/health'}};
  if(typeof fetchImpl!=='function'){result.kernel.status='unsupported_node';return result;}
  try {
    if (legacyHealth) { legacyHealth(); result.legacy.status='reachable'; }
    else {const response=await fetchImpl('http://127.0.0.1:7473/health',{signal:AbortSignal.timeout(1200)});if(response.ok) result.legacy.status='reachable';}
  } catch {}
  if(!kernelConfigPath && legacyHealth){
    try{
      const response=await fetchImpl('http://127.0.0.1:7475/api/kernel-health',{signal:AbortSignal.timeout(2500)});
      const proxy=await response.json();
      if(response.ok && ['healthy','unavailable','not_configured','unsupported_node'].includes(proxy.status)){
        result.kernel.status=proxy.status;result.kernel.source='read_only_observer';
      }
    }catch{result.kernel.status='observer_unavailable';}
  }
  if (kernelConfigPath) {
    try {
      const cfg=JSON.parse(fs.readFileSync(kernelConfigPath,'utf8'));
      if(typeof cfg.token!=='string'||! /^[a-f0-9]{64}$/.test(cfg.token)) throw new Error('Invalid configuration');
      const response=await fetchImpl(result.kernel.endpoint,{headers:{Authorization:'Bearer '+cfg.token},signal:AbortSignal.timeout(1500)});
      result.kernel.status=response.ok?'healthy':'unavailable';
    } catch { result.kernel.status='unavailable'; }
  }
  return result;
}
const PT_BR_FALLBACK_ERRORS = {
  'chladni.http.host_rejected': 'Host rejeitado',
  'chladni.http.origin_rejected': 'Origem rejeitada',
  'chladni.http.read_only_dashboard': 'Painel somente leitura',
  'chladni.http.invalid_url': 'URL inválida',
  'chladni.http.not_found': 'Não encontrado',
  'chladni.http.asset_unavailable': 'Recurso do painel indisponível',
};
const EN_US_ERRORS = {
  'chladni.http.host_rejected': 'Host rejected',
  'chladni.http.origin_rejected': 'Origin rejected',
  'chladni.http.read_only_dashboard': 'Read-only dashboard',
  'chladni.http.invalid_url': 'Invalid URL',
  'chladni.http.not_found': 'Not found',
  'chladni.http.asset_unavailable': 'Dashboard asset unavailable',
};
function loadPtBrMessages(publicDir) {
  try {
    const raw = fs.readFileSync(path.join(publicDir, 'i18n', 'pt-BR.json'), 'utf8');
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed.messages === 'object' && parsed.messages !== null) {
      return { ...PT_BR_FALLBACK_ERRORS, ...parsed.messages };
    }
  } catch {}
  return { ...PT_BR_FALLBACK_ERRORS };
}
function resolveLocale(acceptLanguage) {
  if (typeof acceptLanguage !== 'string' || !acceptLanguage.trim()) return 'pt-BR';
  let bestLocale = null;
  let bestQ = -1;
  for (const part of acceptLanguage.split(',')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const segments = trimmed.split(';').map((s) => s.trim());
    const tag = (segments[0] || '').toLowerCase();
    let q = 1000;
    let valid = true;
    for (let i = 1; i < segments.length; i++) {
      const seg = segments[i];
      if (!seg) continue;
      if (seg.toLowerCase().startsWith('q=')) {
        const val = Number(seg.slice(2));
        if (!Number.isFinite(val) || val < 0 || val > 1) {
          valid = false;
          break;
        }
        q = Math.round(val * 1000);
      }
    }
    if (!valid || q === 0) continue;
    let candidate = null;
    if (tag === 'pt-br' || tag === 'pt' || tag.startsWith('pt-')) candidate = 'pt-BR';
    else if (tag === 'en-us' || tag === 'en' || tag.startsWith('en-')) candidate = 'en-US';
    if (candidate && q > bestQ) {
      bestQ = q;
      bestLocale = candidate;
    }
  }
  return bestLocale || 'pt-BR';
}
function createDashboardServer(options={}) {
  const publicDir=options.publicDir||path.join(__dirname,'public');
  const ptBrMessages=loadPtBrMessages(publicDir);
  return http.createServer(async(req,res)=>{
    const headers={'Content-Security-Policy':CSP,'X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','Cache-Control':'no-store','X-Frame-Options':'DENY'};
    const locale=resolveLocale(req.headers['accept-language']);
    function send(status,type,body,extraHeaders={}){res.writeHead(status,{...headers,'Content-Type':type,...extraHeaders});res.end(req.method==='HEAD'?'':body);}
    function sendError(status,key){
      const msg=locale==='en-US'?(EN_US_ERRORS[key]||PT_BR_FALLBACK_ERRORS[key]):(ptBrMessages[key]||PT_BR_FALLBACK_ERRORS[key]);
      return send(status,'text/plain; charset=utf-8',msg,{'Content-Language':locale,'Vary':'Accept-Language'});
    }
    if(!allowedHost(req.headers.host)) return sendError(403,'chladni.http.host_rejected');
    if(req.headers.origin){try {const origin=new URL(req.headers.origin);if(origin.host!==req.headers.host||origin.protocol!=='http:')throw new Error();}catch{return sendError(403,'chladni.http.origin_rejected');}}
    if(!['GET','HEAD'].includes(req.method))return sendError(405,'chladni.http.read_only_dashboard');
    let url;try{url=new URL(req.url,'http://localhost');}catch{return sendError(400,'chladni.http.invalid_url');}
    if(url.pathname==='/api/kernel-health'){const health=await integrationHealth(options);return send(200,'application/json',JSON.stringify({status:health.kernel.status,authority:'none',verification:'not_performed'}));}
    if(url.pathname==='/api/integration-health')return send(200,'application/json',JSON.stringify(await integrationHealth(options)));
    if(url.pathname==='/health')return send(200,'application/json',JSON.stringify({status:'ok',version:'27.0',authority:'none'}));
    const file=ASSETS[url.pathname];if(!file)return sendError(404,'chladni.http.not_found');
    try {send(200,TYPES[path.extname(file)]||'application/octet-stream',fs.readFileSync(path.join(publicDir,file)));}
    catch {sendError(503,'chladni.http.asset_unavailable');}
  });
}
module.exports={createDashboardServer,integrationHealth,allowedHost,resolveLocale,CSP};
