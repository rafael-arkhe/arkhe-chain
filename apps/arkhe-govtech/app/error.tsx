'use client';

import Link from 'next/link';
import { AlertTriangle, ArrowRight, RotateCcw, ShieldCheck } from 'lucide-react';

export default function ErrorPage({
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  return (
    <div className="gov-content">
      <section
        className="panel"
        role="alert"
        aria-labelledby="govtech-error-title"
        style={{ padding: 0, overflow: 'hidden', margin: '16px 0' }}
      >
        <div className="gov-overview-grid" style={{ gap: 0, alignItems: 'stretch' }}>
          <div
            style={{
              padding: '36px',
              display: 'flex',
              flexDirection: 'column',
              justifyContent: 'space-between',
              gap: 28,
            }}
          >
            <div>
              <div
                aria-hidden="true"
                style={{
                  width: 48,
                  height: 48,
                  borderRadius: 12,
                  background: 'var(--arkhe-error-container)',
                  border: '1px solid #f5b7b1',
                  color: 'var(--arkhe-error)',
                  display: 'grid',
                  placeItems: 'center',
                  marginBottom: 20,
                }}
              >
                <AlertTriangle size={22} />
              </div>
              <p className="gov-eyebrow" style={{ marginBottom: 8 }}>
                FALHA TEMPORÁRIA · GOVTECH
              </p>
              <h1
                id="govtech-error-title"
                style={{
                  fontSize: 26,
                  lineHeight: '34px',
                  marginBottom: 12,
                  color: 'var(--arkhe-on-surface)',
                }}
              >
                Não foi possível carregar esta operação
              </h1>
              <p
                style={{
                  color: 'var(--arkhe-on-surface-variant)',
                  lineHeight: 1.65,
                  maxWidth: 520,
                  margin: 0,
                }}
              >
                Ocorreu uma falha temporária ao exibir os dados deste painel. Você pode tentar
                novamente agora ou validar evidências diretamente no verificador offline; todos os
                registros salvos permanecem íntegros.
              </p>
            </div>
            <div className="gov-inline-actions" style={{ flexWrap: 'wrap' }}>
              <button type="button" className="button gov-primary" onClick={reset}>
                <RotateCcw size={16} aria-hidden="true" />
                Tentar novamente
              </button>
              <Link className="button secondary gov-secondary" href="/">
                Voltar para Operações públicas
              </Link>
            </div>
          </div>

          <aside
            aria-label="Acessos rápidos de auditoria"
            style={{
              padding: '36px',
              background: 'var(--arkhe-surface-low)',
              borderLeft: '1px solid var(--arkhe-border)',
              display: 'flex',
              flexDirection: 'column',
              justifyContent: 'center',
              gap: 12,
            }}
          >
            <p
              className="gov-eyebrow"
              style={{ color: 'var(--arkhe-on-surface-variant)', marginBottom: 4 }}
            >
              ACESSOS RÁPIDOS DE AUDITORIA
            </p>
            <Link
              href="/"
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: 12,
                padding: '14px 16px',
                borderRadius: 8,
                border: '1px solid var(--arkhe-border)',
                background: 'var(--arkhe-surface-lowest)',
                color: 'var(--arkhe-on-surface)',
              }}
            >
              <div>
                <strong style={{ display: 'block', fontSize: 13 }}>Operações públicas</strong>
                <small style={{ color: 'var(--arkhe-on-surface-variant)' }}>
                  Retornar ao painel de processos e trilhas verificáveis
                </small>
              </div>
              <ArrowRight size={18} aria-hidden="true" />
            </Link>
            <a
              href="/govtech/offline.html"
              target="_blank"
              rel="noreferrer"
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                gap: 12,
                padding: '14px 16px',
                borderRadius: 8,
                border: '1px solid var(--arkhe-border)',
                background: 'var(--arkhe-surface-lowest)',
                color: 'var(--arkhe-on-surface)',
              }}
            >
              <div>
                <strong style={{ display: 'block', fontSize: 13 }}>Verificador offline</strong>
                <small style={{ color: 'var(--arkhe-on-surface-variant)' }}>
                  Validar pacotes de evidência localmente sem rede
                </small>
              </div>
              <ShieldCheck size={18} aria-hidden="true" />
            </a>
          </aside>
        </div>
      </section>
    </div>
  );
}
