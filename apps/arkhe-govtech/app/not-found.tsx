import Link from 'next/link';
import { ArrowLeft, ArrowRight, FileSearch, ShieldCheck } from 'lucide-react';

export default function NotFound() {
  return (
    <div className="gov-content">
      <section
        className="panel"
        aria-labelledby="govtech-not-found-title"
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
                  background: 'var(--arkhe-primary-fixed)',
                  border: '1px solid var(--arkhe-primary-fixed-dim)',
                  color: 'var(--arkhe-primary)',
                  display: 'grid',
                  placeItems: 'center',
                  marginBottom: 20,
                }}
              >
                <FileSearch size={22} />
              </div>
              <p className="gov-eyebrow" style={{ marginBottom: 8 }}>
                ENDEREÇO INDISPONÍVEL · GOVTECH
              </p>
              <h1
                id="govtech-not-found-title"
                style={{
                  fontSize: 26,
                  lineHeight: '34px',
                  marginBottom: 12,
                  color: 'var(--arkhe-on-surface)',
                }}
              >
                Este endereço não está disponível neste portal
              </h1>
              <p
                style={{
                  color: 'var(--arkhe-on-surface-variant)',
                  lineHeight: 1.65,
                  maxWidth: 520,
                  margin: 0,
                }}
              >
                A rota solicitada não corresponde a uma operação pública ativa nesta instalação
                local. Todos os processos registrados, aprovações e trilhas de auditoria permanecem
                íntegros e verificáveis.
              </p>
            </div>
            <div className="gov-inline-actions" style={{ flexWrap: 'wrap' }}>
              <Link className="button gov-primary" href="/">
                <ArrowLeft size={16} aria-hidden="true" />
                Voltar para Operações públicas
              </Link>
              <a
                className="button secondary gov-secondary"
                href="/govtech/offline.html"
                target="_blank"
                rel="noreferrer"
              >
                <ShieldCheck size={16} aria-hidden="true" />
                Abrir verificador offline
              </a>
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
              <ArrowRight size={18} aria-hidden="true" />
            </a>
          </aside>
        </div>
      </section>
    </div>
  );
}
