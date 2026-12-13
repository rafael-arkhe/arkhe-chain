'use client';

import Link from 'next/link';
import { AlertTriangle, ArrowRight, RotateCcw } from 'lucide-react';

const ENTERPRISE_SHORTCUTS = [
  {
    href: '/',
    title: 'Evidências',
    description: 'Consultar documentos e trilhas verificáveis',
  },
  {
    href: '/perfis',
    title: 'Setor & personas',
    description: 'Ajustar vocabulário e perfil de conformidade',
  },
  {
    href: '/onboarding',
    title: 'Configuração',
    description: 'Revisar ativação e parâmetros do workspace',
  },
] as const;

export default function ErrorPage({
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  return (
    <section
      className="panel"
      role="alert"
      aria-labelledby="enterprise-error-title"
      style={{ padding: 0, overflow: 'hidden', margin: '16px 0' }}
    >
      <div className="ent-columns" style={{ gap: 0, alignItems: 'stretch' }}>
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
            <p className="ent-eyebrow" style={{ marginBottom: 8 }}>
              FALHA TEMPORÁRIA · ENTERPRISE
            </p>
            <h1
              id="enterprise-error-title"
              style={{
                fontSize: 26,
                lineHeight: '34px',
                marginBottom: 12,
                color: 'var(--arkhe-on-surface)',
              }}
            >
              Não foi possível carregar esta página
            </h1>
            <p
              style={{
                color: 'var(--arkhe-on-surface-variant)',
                lineHeight: 1.65,
                maxWidth: 520,
                margin: 0,
              }}
            >
              Ocorreu uma interrupção inesperada ao exibir este conteúdo no portal corporativo.
              Tente novamente agora; os registros salvos, trilhas de auditoria e evidências
              permanecem íntegros.
            </p>
          </div>
          <div className="ent-actions">
            <button type="button" className="button ent-button" onClick={reset}>
              <RotateCcw size={16} aria-hidden="true" />
              Tentar novamente
            </button>
            <Link className="button secondary ent-button" href="/">
              Voltar para Evidências
            </Link>
          </div>
        </div>

        <aside
          aria-label="Acessos rápidos do portal"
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
            className="ent-eyebrow"
            style={{ color: 'var(--arkhe-on-surface-variant)', marginBottom: 4 }}
          >
            ACESSOS RÁPIDOS DO PORTAL
          </p>
          {ENTERPRISE_SHORTCUTS.map(shortcut => (
            <Link
              key={shortcut.href}
              className="ent-focus-row"
              href={shortcut.href}
              style={{ background: 'var(--arkhe-surface-lowest)' }}
            >
              <div>
                <strong>{shortcut.title}</strong>
                <small>{shortcut.description}</small>
              </div>
              <ArrowRight size={18} aria-hidden="true" />
            </Link>
          ))}
        </aside>
      </div>
    </section>
  );
}
