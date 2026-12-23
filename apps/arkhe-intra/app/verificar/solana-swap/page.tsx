import { Suspense } from 'react';
import type { Metadata } from 'next';
import { SolanaSwapVerifier } from '@/components/solana-swap-verifier';
import { PageTitle } from '@/components/ui';

export const dynamic = 'force-dynamic';

export const metadata: Metadata = {
  title: 'Verificador Solana Swap',
  description: 'Compilação e verificação Rust/WASM de MessageV0 e recibos MMR para swaps Solana.',
  alternates: { canonical: '/verificar/solana-swap' },
};

export default function Page() {
  return (
    <>
      <PageTitle
        eyebrow="SOLANA / 0x SWAP · AUTORIDADE RUST/WASM"
        title="Verificador de Swaps Solana (Evidências 1–3)"
      />
      <Suspense fallback={<section className="panel pix-panel"><p role="status">Carregando verificador…</p></section>}>
        <SolanaSwapVerifier />
      </Suspense>
    </>
  );
}
