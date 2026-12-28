import type { Metadata } from 'next';
import Link from 'next/link';
import { ArrowRight, ScanLine, ShieldCheck, Download, WifiOff, Fingerprint, Layers } from 'lucide-react';
import { PageTitle } from '@/components/ui';
import {
  buildUsfViewHref,
  USF_FREEZE_GATE_STATUS,
  USF_NO_SECURITY_AUTHORITY_LABEL,
  USF_POLICY_ENGINE_ID,
} from '@/lib/usf-studio';
export const dynamic='force-dynamic';
export const metadata: Metadata = {
  title: 'Verificação independente',
  description: 'Verificação forense offline de pacotes exportados, compromissos E02 e recibos no Arkhe-Intra.',
  alternates: { canonical: '/verificar' },
};
export default function Page() { return <><PageTitle eyebrow="EVIDÊNCIA / VERIFICAÇÃO INDEPENDENTE" title="Confie no que você pode conferir" />{process.env.ARKHE_PIX_RECEIPTS==='1'?<p><Link href="/verificar/pix">Verificar assinatura de recibo Pix · synthetic-poc <ArrowRight size={14} aria-hidden="true" /></Link></p>:null}<div className="hero"><ScanLine size={62} /><div><p className="eyebrow">VERIFICAÇÃO FORENSE OFFLINE</p><h2>A prova continua com você.</h2><p>Confira a integridade BLAKE3 e as assinaturas Ed25519 de um pacote exportado. O conteúdo permanece no navegador.</p><a className="button" href="/offline/index.html">Abrir verificador independente <ScanLine size={17} /></a></div></div><div className="hub-grid verification-steps"><section className="panel"><Download size={27} className="text-primary" /><h2>1. Exporte a evidência</h2><p>Abra um documento para exportar evidência ou gere um pacote verificável (JSON) na trilha de auditoria.</p><Link href="/documentos">Acessar documentos <ArrowRight size={14} aria-hidden="true" /></Link></section><section className="panel"><ShieldCheck size={27} className="text-primary" /><h2>2. Defina a confiança</h2><p>Obtenha o arquivo de chaves confiáveis por um canal independente. Sem ele, a identidade do signatário permanece inconclusiva.</p></section><section className="panel"><WifiOff size={27} className="text-primary" /><h2>3. Verifique sem conexão</h2><p>Prepare o verificador offline uma vez. Depois, use o mesmo endereço desconectado, incluindo o módulo WASM local.</p></section><section className="panel"><Fingerprint size={27} className="text-primary" /><h2>Compromisso E02</h2><p>Confira a inclusão de um artefato numa root MMR ancorada por uma transação Memo. O veredicto traz sempre o motivo, nunca um “verificado” decorativo.</p><Link href="/verificar/e02">Abrir verificador E02 <ArrowRight size={14} aria-hidden="true" /></Link></section><section className="panel"><ShieldCheck size={27} className="text-primary" /><h2>Arkhe × 0x Solana Swap</h2><p>Compile e avalie MessageV0 no núcleo Rust/WASM, reconcilie confirmações on-chain (Evidência #3) e inspecione recibos MMR do gateway.</p><Link href="/verificar/solana-swap">Abrir verificador Solana Swap <ArrowRight size={14} aria-hidden="true" /></Link></section><section className="panel"><Layers size={27} className="text-primary" /><h2>Conformidade USF P7</h2><p>Inspecione os 14 testes Filesystem, os 35 vetores negativos UCC e os domínios de confiança ({USF_NO_SECURITY_AUTHORITY_LABEL} · Freeze Gate: {USF_FREEZE_GATE_STATUS} · {USF_POLICY_ENGINE_ID}).</p><Link href={buildUsfViewHref('conformance')}>Abrir conformidade USF P7 <ArrowRight size={14} aria-hidden="true" /></Link></section></div></>; }
