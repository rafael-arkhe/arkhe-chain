import test from 'node:test';
import assert from 'node:assert/strict';
import {parseFrame,mmrPeaks,reconnectDelay,localizeBusError,localizeFrameError} from '../public/protocol.js';
import {filterLiveEvents,LiveStreamBuffer} from '../public/event-filter.mjs';
const signal=(metric,value)=>JSON.stringify({type:'signal',data:{source:'test',topic:'/arkhe/evidence',metric,value}});
test('typed message validation rejects malformed, oversized and forged scalar types',()=>{
 for(const raw of ['[]','null','{',signal('evidence_count',-1),signal('wer_linked','false'),signal('mmr_root','not-a-digest'),signal('confidence',1.01),signal('r_dsa','1'),signal('route',{}),' '.repeat(65537)]) assert.throws(()=>parseFrame(raw));
 assert.throws(()=>parseFrame('{"type":"subscribed","__proto__":{"admin":true}}'));
 assert.equal(parseFrame(signal('wer_linked',false)).data.value,false);
 assert.equal(parseFrame(signal('mmr_root','ab'.repeat(32))).data.value,'ab'.repeat(32));
});
test('history must consist of independently validated signals',()=>{
 assert.throws(()=>parseFrame(JSON.stringify({type:'history',signals:[{topic:'/x',metric:'wer_linked',value:'true'}]})));
 assert.throws(()=>parseFrame(JSON.stringify({type:'history',signals:Array(101).fill({})})));
});
test('MMR peak visualization terminates correctly beyond 32-bit and at safe integer limit',()=>{
 for(const n of [0,1,3,2**32,2**40+7,Number.MAX_SAFE_INTEGER]){
  const peaks=mmrPeaks(n);assert.equal(peaks.reduce((sum,p)=>sum+p.size,0),n);assert.ok(peaks.length<=53);
 }
 assert.deepEqual(mmrPeaks(-1),[]);assert.deepEqual(mmrPeaks(Infinity),[]);
});
test('backoff is bounded with jitter and increases across failed attempts',()=>{
 assert.equal(reconnectDelay(1,1),1000);assert.equal(reconnectDelay(2,1),2000);assert.equal(reconnectDelay(50,1),30000);assert.equal(reconnectDelay(1,0),800);
});
test('backend error messages remain plain text and cannot supply state or prototype mutations',()=>{
 assert.deepEqual(parseFrame(JSON.stringify({error:'<img src=x onerror=alert(1)>'})),{type:'error',message:'<img src=x onerror=alert(1)>'});
 assert.throws(()=>parseFrame('{"error":"bad","__proto__":{"admin":true}}'));
});
test('nested attestation flags and metrics cannot bypass scalar validation',()=>{
 for(const [metric,value] of [['identity_attestation',{passed:'false'}],['identity_attestation',{confidence:5}],['identity_attestation',{tpm_anchor:{available:true,fingerprint:{}}}],['multiplicity_attestation',{ambiguity:'1'}],['cycle_stats',{cycle:{}}],['cycle_stats',{r2:2}]])assert.throws(()=>parseFrame(signal(metric,value)));
 assert.equal(parseFrame(signal('identity_attestation',{confidence:0.9,passed:true,tpm_anchor:{available:false}})).data.value.passed,true);
});
test('parseFrame and bus error localization emit pt-BR messages and safe fallbacks',()=>{
 assert.throws(()=>parseFrame(' '.repeat(65537)),{message:'Quadro WebSocket excede o tamanho máximo ou não é texto.'});
 assert.throws(()=>parseFrame('[]'),{message:'Formato de mensagem WebSocket inválido.'});
 assert.throws(()=>parseFrame('{}'),{message:'Tipo de mensagem WebSocket inválido.'});
 assert.throws(()=>parseFrame(signal('evidence_count',-1)),{message:'Sinal de telemetria inválido.'});
 assert.throws(()=>parseFrame(JSON.stringify({type:'history',signals:[{topic:'/x',metric:'wer_linked',value:'true'}]})),{message:'Histórico de sinais inválido.'});
 assert.throws(()=>parseFrame(JSON.stringify({type:'status',topics:[],chainValid:'yes'})),{message:'Payload de status do barramento inválido.'});
 assert.throws(()=>parseFrame(JSON.stringify({type:'unknown'})),{message:'Tipo de quadro WebSocket não suportado.'});
 assert.equal(localizeBusError('Unknown action: ping'), 'Ação desconhecida no barramento: ping.');
 assert.equal(localizeBusError('Ação desconhecida: ping'), 'Ação desconhecida no barramento: ping.');
 assert.equal(localizeBusError('History limit must be 1..100'), 'O limite de histórico deve estar entre 1 e 100.');
 assert.equal(localizeBusError('Raw unexpected English stack error'), 'Erro retornado pelo barramento Telegraph.');
 assert.equal(localizeFrameError(new SyntaxError('Unexpected token')), 'JSON inválido na mensagem WebSocket.');
});
test('test_live_stream_filter_and_pause_buffer', () => {
 const buffer = new LiveStreamBuffer({ maxSize: 3 });
 buffer.push({ timestamp: '10:00:01', message: 'Conectado ao Telegraph', eventType: 'success', kind: 'success' });
 buffer.push({ timestamp: '10:00:02', message: 'gate → /arkhe/gate: gate_status=FAIL_CLOSED', eventType: 'warn', kind: 'warn', topic: '/arkhe/gate', metric: 'gate_status' });
 buffer.push({ timestamp: '10:00:03', message: 'Falha ao enviar: timeout', eventType: 'error', kind: 'error' });

 // Filtering by type and substring without losing buffered events
 const errorsOnly = filterLiveEvents(buffer.getEvents(), { eventType: 'error' });
 assert.equal(errorsOnly.length, 1);
 assert.match(errorsOnly[0].message, /timeout/);

 const gateMatches = filterLiveEvents(buffer.getEvents(), { query: 'fail_closed' });
 assert.equal(gateMatches.length, 1);
 assert.equal(gateMatches[0].eventType, 'warn');

 const combined = filterLiveEvents(buffer.getEvents(), { eventType: 'warn', query: '/arkhe/gate' });
 assert.equal(combined.length, 1);
 assert.equal(buffer.size, 3);

 // Pausing freezes visible snapshot while counting incoming pending events
 buffer.pause();
 assert.equal(buffer.paused, true);
 const frozenBefore = buffer.getEvents();

 const p1 = buffer.push({ timestamp: '10:00:04', message: 'Evento pendente 1', eventType: 'info', kind: '' });
 const p2 = buffer.push({ timestamp: '10:00:05', message: 'Evento pendente 2', eventType: 'error', kind: 'error' });
 assert.equal(p1.rendered, false);
 assert.equal(p2.rendered, false);
 assert.equal(buffer.bufferedCount, 2);
 assert.deepEqual(buffer.getEvents(), frozenBefore);

 // Resuming drains pending delta respecting maxSize ring-buffer cap
 const resumed = buffer.resume();
 assert.equal(buffer.paused, false);
 assert.equal(buffer.bufferedCount, 0);
 assert.equal(resumed.flushed, 2);
 assert.equal(buffer.size, 3);
 assert.deepEqual(
  buffer.getEvents().map((e) => e.message),
  ['Falha ao enviar: timeout', 'Evento pendente 1', 'Evento pendente 2'],
 );

 // Pausing through more events than maxSize still tracks full bufferedCount and respects maxSize on resume
 buffer.pause();
 for (let i = 1; i <= 5; i++) {
  buffer.push({ timestamp: `10:01:0${i}`, message: `Pico ${i}`, eventType: 'info', kind: '' });
 }
 assert.equal(buffer.bufferedCount, 5);
 const drained = buffer.resume();
 assert.equal(drained.flushed, 5);
 assert.equal(buffer.size, 3);
 assert.deepEqual(
  buffer.getEvents().map((e) => e.message),
  ['Pico 3', 'Pico 4', 'Pico 5'],
 );

 buffer.clear();
 assert.equal(buffer.size, 0);
 assert.equal(buffer.bufferedCount, 0);
});
