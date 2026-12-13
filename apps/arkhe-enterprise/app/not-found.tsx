import Link from 'next/link';
import { ArrowLeft, ArrowRight, FileSearch } from 'lucide-react';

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

export default function NotFound() {
  return (
    <section
      className="panel"
      aria-labelledby="enterprise-not-found-title"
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
            <p className="ent-eyebrow" style={{ marginBottom: 8 }}>
              RECURSO INDISPONÍVEL · ENTERPRISE
            </p>
            <h1
              id="enterprise-not-found-title"
              style={{
                fontSize: 26,
                lineHeight: '34px',
                marginBottom: 12,
                color: 'var(--arkhe-on-surface)',
              }}
            >
              Este endereço não está ativo neste portal
            </h1>
            <p
              style={{
                color: 'var(--arkhe-on-surface-variant)',
                lineHeight: 1.65,
                maxWidth: 520,
                margin: 0,
              }}
            >
              A rota solicitada pode pertencer a um módulo experimental, descontinuado ou não
              habilitado nesta instalação local. Todos os registros salvos, trilhas de auditoria e
              evidências permanecem íntegros e disponíveis.
            </p>
          </div>
          <div className="ent-actions">
            <Link className="button ent-button" href="/">
              <ArrowLeft size={16} aria-hidden="true" />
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
