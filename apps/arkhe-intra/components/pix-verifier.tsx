 'use client';
import { useState } from 'react';
import { Notice } from './ui';
import { api, classifyPixOutcome, normalizeHexPublicKey, type PixOutcomeInput } from '../lib/client';
export { classifyPixOutcome, normalizeHexPublicKey };
type Outcome=PixOutcomeInput;
let engine:Promise<typeof import('/pix/arkhe_pix_wasm.js')>|undefined;
function loadEngine(){return engine??=(async()=>{try {const module=await import(/* webpackIgnore: true */ /* turbopackIgnore: true */ '/pix/arkhe_pix_wasm.js');await module.default();return module;}catch(error){engine=undefined;throw error;}})();}
export function PixVerifier({enterprise=false}:{enterprise?:boolean}) {
 const [receipt,setReceipt]=useState(''),[key,setKey]=useState(''),[result,setResult]=useState<Outcome|null>(null);
 const [error,setError]=useState(''),[busy,setBusy]=useState(false),[source,setSource]=useState('');
 function reset(){setResult(null);setError('');setSource('');}
 async function verify(server=false){setBusy(true);reset();try {
  if(new TextEncoder().encode(receipt).length>32768)throw new Error('Recibo excede 32 KiB.');
  if(server){setResult(await api<Outcome>('enterprise/receipts/verify',{receipt}));setSource('Servidor · chave fixada pelo operador. Evento mínimo na auditoria; recibo não armazenado.');}
  else {const normalizedKey=normalizeHexPublicKey(key);if(!/^[a-f0-9]{64}$/.test(normalizedKey))throw new Error('Informe a chave pública em 64 caracteres hex minúsculos.');const module=await loadEngine();setResult(JSON.parse(module.verify_receipt_json(receipt,normalizedKey)));setSource('Browser · chave fornecida por você. Recibo não enviado ao servidor.');}
 } catch(cause){setResult(null);setError(cause instanceof Error?cause.message:'Não verificável.');}finally{setBusy(false);}}
 const outcome=result?classifyPixOutcome(result):null;
 return <section className="panel pix-panel"><h2>{enterprise?'Verificação de recibo Pix · política do operador':'Assinatura do recibo · synthetic-poc'}</h2>
 <p>{enterprise?'A avaliação pelo operador valida liquidação Pix via gateway ao vivo com isolamento multi-tenant. A verificação local no navegador valida apenas a assinatura criptográfica (synthetic-poc); autorização KYA requer verificação externa.':'Liquidação, identidade das partes e autorização KYA não verificadas. Propósito e passaporte são declarações assinadas; seus hashes não validam os artefatos referenciados.'}</p>
 <label htmlFor="pix-receipt">Recibo JSON (máximo 32 KiB)</label><textarea id="pix-receipt" rows={14} value={receipt} disabled={busy} onChange={e=>{setReceipt(e.target.value);reset();}} spellCheck={false}/>
 <label htmlFor="pix-key">Chave pública confiável para verificação local (hex minúsculo)</label><input id="pix-key" value={key} disabled={busy} onChange={e=>{setKey(e.target.value);reset();}} spellCheck={false}/>
 <p>Obtenha a chave por canal independente. A chave pública da fixture permite que qualquer pessoa emita recibos de teste.</p>
 <div className="page-actions"><button className="button" disabled={busy||!receipt||!normalizeHexPublicKey(key)} onClick={()=>void verify()}>Verificar localmente</button>{enterprise?<button className="button secondary" disabled={busy||!receipt} onClick={()=>void verify(true)}>Avaliar com política do operador</button>:null}</div>
 {busy?<p role="status">Verificando…</p>:null}
 {error?<Notice error>Não verificável. {error}</Notice>:null}
 {result&&outcome?<><Notice error={outcome.isError}>{outcome.message}</Notice><p>{source}</p><pre className="pix-result">{JSON.stringify(result,null,2)}</pre></>:null}
 </section>;
}
