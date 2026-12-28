import type { Metadata } from 'next';
import Link from 'next/link';
import siteCatalog from '@arkhe/i18n-pt-br/catalogs/site';
import {
  PUBLIC_LANDING_DOC_SPECS,
  PUBLIC_LANDING_GATE_ROW_SPECS,
  PUBLIC_LANDING_GITHUB_URL,
  PUBLIC_LANDING_HASHTREE_URL,
  PUBLIC_LANDING_RADICLE_URL,
  PUBLIC_LANDING_ROUTE,
  type PublicLandingGateStatus,
} from '@/lib/public-landing';

type SiteCatalogKey = keyof typeof siteCatalog;

function t(key: SiteCatalogKey): string {
  return siteCatalog[key];
}

const GATE_STATUS_LABEL_KEYS: Record<PublicLandingGateStatus, SiteCatalogKey> = {
  verified: 'gates.status.verified',
  logged: 'gates.status.logged',
  partial: 'gates.status.partial',
  pending: 'gates.status.pending',
  open: 'gates.status.open',
  scaffold: 'gates.status.scaffold',
};

function mapGateTone(status: PublicLandingGateStatus): 'verified' | 'partial' | 'pending' {
  if (status === 'verified' || status === 'logged') return 'verified';
  if (status === 'partial') return 'partial';
  return 'pending';
}

export const metadata: Metadata = {
  title: 'arkhe-chain | Nó local com falha fechada',
  description: 'arkhe-chain — nó local com falha fechada. Não homologado; etapas de verificação registradas publicamente.',
  alternates: { canonical: '/arkhe-chain' },
  robots: { index: true, follow: true },
  openGraph: {
    type: 'website',
    locale: 'pt_BR',
    siteName: 'Arkhe-Intra',
    title: 'arkhe-chain | Nó local com falha fechada',
    description: 'arkhe-chain — nó local com falha fechada. Não homologado; etapas de verificação registradas publicamente.',
    url: PUBLIC_LANDING_ROUTE,
  },
  twitter: {
    card: 'summary',
    title: 'arkhe-chain | Nó local com falha fechada',
    description: 'arkhe-chain — nó local com falha fechada. Não homologado; etapas de verificação registradas publicamente.',
  },
};

function LandingHeroVisual({
  tipLabel,
  ingestLabel,
  pipelineLabel,
}: {
  tipLabel: string;
  ingestLabel: string;
  pipelineLabel: string;
}) {
  return (
    <svg
      viewBox="0 0 640 240"
      width={640}
      height={240}
      className="public-landing-hero-svg"
      aria-hidden="true"
      focusable="false"
    >
      <defs>
        <pattern id="arkhe-landing-grid" width="32" height="32" patternUnits="userSpaceOnUse">
          <path
            d="M 32 0 L 0 0 0 32"
            fill="none"
            stroke="currentColor"
            strokeWidth="0.6"
            opacity="0.16"
          />
        </pattern>
      </defs>
      <rect width="640" height="240" fill="url(#arkhe-landing-grid)" />
      {[
        { x: 48, y: 120, opacity: 0.45 },
        { x: 152, y: 108, opacity: 0.6 },
        { x: 256, y: 96, opacity: 0.75 },
        { x: 360, y: 84, opacity: 0.9 },
      ].map((block, index) => (
        <g key={block.x}>
          <rect
            x={block.x}
            y={block.y}
            width="84"
            height="54"
            rx="6"
            fill="var(--arkhe-surface-lowest)"
            stroke="var(--arkhe-primary)"
            strokeWidth="1.2"
            opacity={block.opacity}
          />
          <text
            x={block.x + 12}
            y={block.y + 32}
            fill="var(--arkhe-on-surface-variant)"
            fontFamily="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace"
            fontSize="11"
          >
            h={index}
          </text>
        </g>
      ))}
      <g>
        <path
          d="M 444 111 L 478 106"
          stroke="var(--arkhe-primary)"
          strokeWidth="1.4"
          strokeDasharray="4 3"
        />
        <rect
          x="478"
          y="72"
          width="114"
          height="70"
          rx="8"
          fill="var(--arkhe-surface-lowest)"
          stroke="var(--arkhe-on-surface)"
          strokeWidth="1.5"
        />
        <text
          x="492"
          y="102"
          fill="var(--arkhe-on-surface)"
          fontFamily="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace"
          fontSize="12"
          fontWeight="600"
        >
          {tipLabel}
        </text>
        <text
          x="492"
          y="122"
          fill="var(--arkhe-primary)"
          fontFamily="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace"
          fontSize="10"
        >
          {ingestLabel}
        </text>
      </g>
      <text
        x="48"
        y="36"
        fill="var(--arkhe-on-surface-variant)"
        fontFamily="ui-monospace, SFMono-Regular, Menlo, Consolas, monospace"
        fontSize="11"
      >
        {pipelineLabel}
      </text>
    </svg>
  );
}

export default function PublicLandingPage() {
  const gateRows = PUBLIC_LANDING_GATE_ROW_SPECS.map((spec) => ({
    id: spec.id,
    status: spec.status,
    tone: mapGateTone(spec.status),
    statusLabel: t(GATE_STATUS_LABEL_KEYS[spec.status]),
    label: t(spec.labelKey as SiteCatalogKey),
    detail: t(spec.detailKey as SiteCatalogKey),
  }));

  const docs = PUBLIC_LANDING_DOC_SPECS.map((spec) => ({
    href: spec.href,
    title: t(spec.titleKey as SiteCatalogKey),
  }));

  return (
    <div className="public-landing">
      <a href="#main-content" className="skip">
        {t('a11y.skipToMain')}
      </a>

      <header className="public-landing-header">
        <div className="public-landing-container">
          <nav className="public-landing-nav" aria-label="Navegação da landing pública">
            <a
              href={PUBLIC_LANDING_GITHUB_URL}
              target="_blank"
              rel="noopener noreferrer"
              className="public-landing-brand"
            >
              {t('brand.name')}
            </a>
            <div className="public-landing-nav-links">
              <Link href="/faturamento" className="public-landing-nav-link">
                Planos e faturamento
              </Link>
              <Link href="/registro" className="public-landing-nav-link">
                Registrar credencial
              </Link>
              <Link href="/verificar" className="public-landing-nav-link">
                Verificador offline
              </Link>
            </div>
          </nav>

          <div className="public-landing-hero">
            <div>
              <p className="eyebrow">{t('hero.eyebrow')}</p>
              <h1>{t('hero.title')}</h1>
              <p className="public-landing-lead">{t('hero.body')}</p>
              <div className="public-landing-actions">
                <a href="#gates-heading" className="button">
                  {t('hero.cta.status')}
                </a>
                <Link href="/registro" className="button secondary">
                  Criar credencial verificável
                </Link>
                <Link href="/faturamento" className="button secondary">
                  Ver planos e faturamento
                </Link>
                <a
                  href={PUBLIC_LANDING_GITHUB_URL}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="button secondary"
                >
                  {t('hero.cta.github')}
                </a>
                <a
                  href={PUBLIC_LANDING_HASHTREE_URL}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="button secondary"
                >
                  {t('hero.cta.hashtree')}
                </a>
              </div>

              <details className="public-landing-details">
                <summary>{t('hero.technical.summary')}</summary>
                <div className="public-landing-details-body">
                  <p>{t('hero.technical.body')}</p>
                  <p className="mono">ArkheNode::ingest · DecisionVerdict · AKG:VERDICT:v1</p>
                </div>
              </details>
            </div>

            <div className="public-landing-visual panel">
              <LandingHeroVisual
                tipLabel={t('hero.visual.tip')}
                ingestLabel={t('hero.visual.ingest')}
                pipelineLabel={t('hero.visual.pipeline')}
              />
            </div>
          </div>
        </div>
      </header>

      <main id="main-content" tabIndex={-1} className="public-landing-main public-landing-container">
        <section className="public-landing-section" aria-labelledby="gates-heading">
          <h2 id="gates-heading">{t('gates.heading')}</h2>
          <p className="public-landing-section-summary">{t('gates.summary')}</p>

          <details className="public-landing-details">
            <summary>{t('details.toggle')}</summary>
            <dl className="public-landing-meta-grid mono">
              <div>
                <dt>{t('gates.technical.logLabel')}</dt>
                <dd>
                  <a
                    href={`${PUBLIC_LANDING_GITHUB_URL}/blob/main/docs/gate-2026-11-15-a1-tree.log`}
                    target="_blank"
                    rel="noopener noreferrer"
                  >
                    gate-2026-11-15-a1-tree.log
                  </a>
                </dd>
              </div>
              <div>
                <dt>{t('gates.technical.commitLabel')}</dt>
                <dd>076c9459</dd>
              </div>
              <div>
                <dt>{t('gates.technical.suiteLabel')}</dt>
                <dd>{t('gates.technical.suiteValue')}</dd>
              </div>
              <div>
                <dt>{t('gates.technical.policyLabel')}</dt>
                <dd>{t('gates.technical.policyValue')}</dd>
              </div>
            </dl>
          </details>

          <div className="public-landing-gates-grid">
            {gateRows.map((row) => (
              <article key={row.id} className="panel public-landing-gate-row">
                <div>
                  <div className="public-landing-gate-title">
                    <span className="mono public-landing-gate-id">{row.id}</span>
                    <strong>{row.label}</strong>
                  </div>
                  <p>{row.detail}</p>
                </div>
                <span className="public-landing-badge" data-tone={row.tone}>
                  {row.statusLabel}
                </span>
              </article>
            ))}
          </div>
        </section>

        <section className="public-landing-section" aria-labelledby="mirrors-heading">
          <h2 id="mirrors-heading">{t('mirrors.heading')}</h2>
          <dl className="public-landing-mirrors mono">
            <div>
              <dt>{t('mirrors.github')}</dt>
              <dd>
                <a href={PUBLIC_LANDING_GITHUB_URL} target="_blank" rel="noopener noreferrer">
                  {PUBLIC_LANDING_GITHUB_URL}
                </a>
              </dd>
            </div>
            <div>
              <dt>{t('mirrors.hashtree')}</dt>
              <dd>
                <a href={PUBLIC_LANDING_HASHTREE_URL} target="_blank" rel="noopener noreferrer">
                  {t('mirrors.hashtree.link')}
                </a>
              </dd>
            </div>
            <div>
              <dt>{t('mirrors.radicle')}</dt>
              <dd>
                <a href={PUBLIC_LANDING_RADICLE_URL} target="_blank" rel="noopener noreferrer">
                  rad:zC1r1HgkAcmHm8fLCqaNugjny8i1
                </a>
                <span className="public-landing-note">{t('mirrors.radicle.note')}</span>
              </dd>
            </div>
          </dl>
        </section>

        <section className="public-landing-section" aria-labelledby="limits-heading">
          <h2 id="limits-heading">{t('limits.heading')}</h2>
          <ul className="public-landing-list">
            <li>{t('limits.item1')}</li>
            <li>{t('limits.item2')}</li>
            <li>{t('limits.item3')}</li>
            <li>{t('limits.item4')}</li>
          </ul>
          <details className="public-landing-details">
            <summary>{t('limits.technical.summary')}</summary>
            <ul className="public-landing-details-body mono">
              <li>{t('limits.technical.reorg')}</li>
              <li>{t('limits.technical.consensus')}</li>
              <li>{t('limits.technical.flags')}</li>
            </ul>
          </details>
        </section>

        <section className="public-landing-section" aria-labelledby="docs-heading">
          <h2 id="docs-heading">{t('docs.heading')}</h2>
          <ul className="public-landing-docs">
            {docs.map((doc) => (
              <li key={doc.href}>
                <a href={doc.href} target="_blank" rel="noopener noreferrer">
                  {doc.title}
                </a>
              </li>
            ))}
          </ul>
        </section>
      </main>

      <footer className="public-landing-footer mono">{t('footer.note')}</footer>
    </div>
  );
}
