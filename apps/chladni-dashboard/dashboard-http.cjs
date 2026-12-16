const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const ASSETS = {'/':'index.html','/dashboard':'index.html','/index.html':'index.html','/dashboard.js':'dashboard.js','/dashboard.css':'dashboard.css','/protocol.js':'protocol.js','/a11y.js':'a11y.js','/three.min.js':'three.min.js','/i18n/pt-BR.json':'i18n/pt-BR.json'};
const TYPES = {'.html':'text/html; charset=utf-8','.js':'text/javascript; charset=utf-8','.css':'text/css; charset=utf-8','.json':'application/json; charset=utf-8'};
const CSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self' ws://localhost:7474 ws://127.0.0.1:7474 ws://[::1]:7474; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'";
const EN_HTTP_ERRORS = {
  'chladni.http.err_host_rejected': 'Host rejected',
  'chladni.http.err_origin_rejected': 'Origin rejected',
  'chladni.http.err_read_only': 'Read-only dashboard',
  'chladni.http.err_invalid_url': 'Invalid URL',
  'chladni.http.err_not_found': 'Not found',
  'chladni.http.err_asset_unavailable': 'Dashboard asset unavailable',
};
const PT_BR_FALLBACK_ERRORS = {
  'chladni.http.err_host_rejected': 'Host rejeitado',
  'chladni.http.err_origin_rejected': 'Origem rejeitada',
  'chladni.http.err_read_only': 'Painel somente leitura',
  'chladni.http.err_invalid_url': 'URL inválida',
  'chladni.http.err_not_found': 'Não encontrado',
  'chladni.http.err_asset_unavailable': 'Recurso do painel indisponível',
};
function loadPtBrMessages(publicDir) {
  try {
    const raw = fs.readFileSync(path.join(publicDir, 'i18n', 'pt-BR.json'), 'utf8');
    const parsed = JSON.parse(raw);
    return (parsed && parsed.messages) || PT_BR_FALLBACK_ERRORS;
  } catch {
    return PT_BR_FALLBACK_ERRORS;
  }
}
function parseLocaleTag(raw) {
  const trimmed = String(raw || '').trim();
  if (!trimmed) return null;
  const base = trimmed.split(/[.@]/)[0].trim().replace(/_/g, '-').toLowerCase();
  if (!base || base === 'c' || base === 'posix') return null;
  if (base === 'en' || base.startsWith('en-')) return 'en-US';
  if (base === 'pt' || base.startsWith('pt-')) return 'pt-BR';
  return null;
}
function resolveAcceptLanguage(headerValue) {
  try {
    if (!headerValue || typeof headerValue !== 'string') return 'pt-BR';
    let best = null;
    const parts = headerValue.split(',');
    for (let idx = 0; idx < parts.length; idx++) {
      const trimmed = parts[idx].trim();
      if (!trimmed) continue;
      const segments = trimmed.split(';');
      const range = (segments[0] || '').trim();
      if (!range) continue;
      let qMilli = 1000;
      let validQ = true;
      for (let i = 1; i < segments.length; i++) {
        const param = segments[i].trim();
        if (param.startsWith('q=') || param.startsWith('Q=')) {
          const valStr = param.slice(2).trim();
          const val = Number(valStr);
          if (!valStr || valStr.length > 5 || !Number.isFinite(val) || val < 0 || val > 1) {
            validQ = false;
            break;
          }
          qMilli = Math.round(val * 1000);
        }
      }
      if (!validQ || qMilli === 0) continue;
      const candidate = range === '*' ? 'pt-BR' : parseLocaleTag(range);
      if (candidate) {
        if (!best || qMilli > best.q || (qMilli === best.q && idx < best.idx)) {
          best = { locale: candidate, q: qMilli, idx };
        }
      }
    }
    return best ? best.locale : 'pt-BR';
  } catch {
    return 'pt-BR';
  }
}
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
function createDashboardServer(options={}) {
  const publicDir=options.publicDir||path.join(__dirname,'public');
  const ptBrMessages=loadPtBrMessages(publicDir);
  return http.createServer(async(req,res)=>{
    const locale=resolveAcceptLanguage(req.headers['accept-language']);
    const headers={'Content-Security-Policy':CSP,'X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','Cache-Control':'no-store','X-Frame-Options':'DENY'};
    function send(status,type,body){res.writeHead(status,{...headers,'Content-Type':type});res.end(req.method==='HEAD'?'':body);}
    function sendLocalizedError(status,key){
      const msg=locale==='en-US'?(EN_HTTP_ERRORS[key]||PT_BR_FALLBACK_ERRORS[key]||key):(ptBrMessages[key]||PT_BR_FALLBACK_ERRORS[key]||key);
      res.writeHead(status,{...headers,'Content-Type':'text/plain; charset=utf-8','Content-Language':locale,'Vary':'Accept-Language'});
      res.end(req.method==='HEAD'?'':msg);
    }
    if(!allowedHost(req.headers.host)) return sendLocalizedError(403,'chladni.http.err_host_rejected');
    if(req.headers.origin){try {const origin=new URL(req.headers.origin);if(origin.host!==req.headers.host||origin.protocol!=='http:')throw new Error();}catch{return sendLocalizedError(403,'chladni.http.err_origin_rejected');}}
    if(!['GET','HEAD'].includes(req.method))return sendLocalizedError(405,'chladni.http.err_read_only');
    let url;try{url=new URL(req.url,'http://localhost');}catch{return sendLocalizedError(400,'chladni.http.err_invalid_url');}
    if(url.pathname==='/api/kernel-health'){const health=await integrationHealth(options);return send(200,'application/json',JSON.stringify({status:health.kernel.status,authority:'none',verification:'not_performed'}));}
    if(url.pathname==='/api/integration-health')return send(200,'application/json',JSON.stringify(await integrationHealth(options)));
    if(url.pathname==='/health')return send(200,'application/json',JSON.stringify({status:'ok',version:'27.0',authority:'none'}));
    const file=ASSETS[url.pathname];if(!file)return sendLocalizedError(404,'chladni.http.err_not_found');
    try {send(200,TYPES[path.extname(file)]||'application/octet-stream',fs.readFileSync(path.join(publicDir,file)));}
    catch {sendLocalizedError(503,'chladni.http.err_asset_unavailable');}
  });
}
module.exports={createDashboardServer,integrationHealth,allowedHost,resolveAcceptLanguage,CSP};
