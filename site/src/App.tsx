import siteCatalog from '@arkhe/i18n-pt-br/catalogs/site';
import { createReactI18n } from '@arkhe/i18n-pt-br/react';
import { Badge, buttonVariants, Card, CardContent } from '@arkhe/ui/primitives';
import { ThemeProvider, ThemeToggle } from '@arkhe/ui/shell';
import { useEffect } from 'react';
import { HeroVisual } from '@/components/HeroVisual';

const i18n = createReactI18n(siteCatalog);

const GITHUB = 'https://github.com/rafael-arkhe/arkhe-chain';
const HASHTREE =
  'https://git.iris.to/#/npub16azl5mr3qp2tf6duv0z6uh2ky4cvp60gj30yhnm0882k420c5a6shjzett/arkhe-chain';
const RADICLE =
  'https://app.radicle.xyz/nodes/seed.radicle.garden/rad:zC1r1HgkAcmHm8fLCqaNugjny8i1';

export type GateStatus = 'verified' | 'logged' | 'partial' | 'pending' | 'open' | 'scaffold';

export type SiteCatalogKey = keyof typeof siteCatalog & string;

export const GATE_STATUS_LABEL_KEYS: Record<GateStatus, SiteCatalogKey> = {
  verified: 'gates.status.verified',
  logged: 'gates.status.logged',
  partial: 'gates.status.partial',
  pending: 'gates.status.pending',
  open: 'gates.status.open',
  scaffold: 'gates.status.scaffold',
};

export interface GateRowSpec {
  id: string;
  status: GateStatus;
  labelKey: SiteCatalogKey;
  detailKey: SiteCatalogKey;
}

export interface DocSpec {
  href: string;
  titleKey: SiteCatalogKey;
}

export const GATE_ROW_SPECS: readonly GateRowSpec[] = [
  { id: 'A1', status: 'logged', labelKey: 'gates.a1.label', detailKey: 'gates.a1.detail' },
  { id: 'A3', status: 'pending', labelKey: 'gates.a3.label', detailKey: 'gates.a3.detail' },
  { id: 'A4', status: 'pending', labelKey: 'gates.a4.label', detailKey: 'gates.a4.detail' },
  { id: 'C2', status: 'partial', labelKey: 'gates.c2.label', detailKey: 'gates.c2.detail' },
  { id: 'C1', status: 'verified', labelKey: 'gates.c1.label', detailKey: 'gates.c1.detail' },
  { id: 'F1', status: 'open', labelKey: 'gates.f1.label', detailKey: 'gates.f1.detail' },
  { id: 'F2', status: 'open', labelKey: 'gates.f2.label', detailKey: 'gates.f2.detail' },
  { id: 'F3', status: 'open', labelKey: 'gates.f3.label', detailKey: 'gates.f3.detail' },
  { id: 'KMS', status: 'open', labelKey: 'gates.kms.label', detailKey: 'gates.kms.detail' },
  {
    id: 'Testnet',
    status: 'scaffold',
    labelKey: 'gates.testnet.label',
    detailKey: 'gates.testnet.detail',
  },
];

export const DOC_SPECS: readonly DocSpec[] = [
  { href: `${GITHUB}/blob/main/docs/homologacao.md`, titleKey: 'docs.gates' },
  { href: `${GITHUB}/blob/main/docs/admissao.md`, titleKey: 'docs.admission' },
  { href: `${GITHUB}/blob/main/docs/consenso.md`, titleKey: 'docs.consensus' },
  { href: `${GITHUB}/blob/main/docs/seguranca_chaves.md`, titleKey: 'docs.keys' },
  { href: `${GITHUB}/blob/main/docs/testnet.md`, titleKey: 'docs.testnet' },
];

function mapBadgeStatus(status: GateStatus): 'verified' | 'partial' | 'pending' {
  if (status === 'verified' || status === 'logged') return 'verified';
  if (status === 'partial') return 'partial';
  return 'pending';
}

function SiteContent() {
  const { t } = i18n.useTranslations();

  useEffect(() => {
    i18n.syncDocumentLang();
  }, []);

  const gateRows = GATE_ROW_SPECS.map((spec) => ({
    id: spec.id,
    status: spec.status,
    statusLabel: t(GATE_STATUS_LABEL_KEYS[spec.status]),
    label: t(spec.labelKey),
    detail: t(spec.detailKey),
  }));

  const docs = DOC_SPECS.map((spec) => ({
    href: spec.href,
    title: t(spec.titleKey),
  }));

  return (
    <div className="min-h-dvh bg-surface text-fg">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:top-3 focus:left-3 focus:z-50 focus:rounded-md focus:bg-brand focus:px-4 focus:py-2 focus:text-sm focus:font-semibold focus:text-on-brand focus:shadow-lg"
      >
        {t('a11y.skipToMain')}
      </a>
      <header className="relative min-h-[100dvh] overflow-hidden">
        <div
          className="pointer-events-none absolute inset-0 bg-[radial-gradient(ellipse_80%_60%_at_70%_20%,rgba(34,211,238,0.12),transparent_55%)]"
          aria-hidden
        />
        <div className="absolute inset-0 opacity-90 max-lg:opacity-40">
          <HeroVisual
            tipLabel={t('hero.visual.tip')}
            ingestLabel={t('hero.visual.ingest')}
            pipelineLabel={t('hero.visual.pipeline')}
          />
        </div>

        <div className="relative z-10 flex items-center justify-between px-5 pt-6">
          <a
            href={GITHUB}
            target="_blank"
            rel="noopener noreferrer"
            className="font-mono text-[11px] uppercase tracking-[0.32em] text-brand hover:text-fg"
          >
            {t('brand.name')}
          </a>
          <ThemeToggle />
        </div>

        <div className="relative z-10 mx-auto flex min-h-[calc(100dvh-4rem)] max-w-3xl flex-col justify-end px-5 pb-14 pt-20 lg:max-w-xl lg:justify-center lg:pb-0 lg:pt-12">
          <p className="mb-3 font-mono text-[11px] uppercase tracking-[0.28em] text-fg-muted">
            {t('hero.eyebrow')}
          </p>
          <h1 className="text-[clamp(2.1rem,5vw,3.25rem)] font-semibold leading-[1.08] tracking-tight text-fg">
            {t('hero.title')}
          </h1>
          <p className="mt-5 max-w-md text-base leading-relaxed text-fg-muted">{t('hero.body')}</p>
          <div className="mt-8 flex flex-wrap gap-3">
            <a href="#gates-heading" className={buttonVariants({ variant: 'primary' })}>
              {t('hero.cta.status')}
            </a>
            <a
              href={GITHUB}
              target="_blank"
              rel="noopener noreferrer"
              className={buttonVariants({ variant: 'secondary' })}
            >
              {t('hero.cta.github')}
            </a>
            <a
              href={`${GITHUB}/blob/main/docs/homologacao.md`}
              target="_blank"
              rel="noopener noreferrer"
              className={buttonVariants({ variant: 'secondary' })}
            >
              {t('hero.cta.gates')}
            </a>
            <a
              href={HASHTREE}
              target="_blank"
              rel="noopener noreferrer"
              className={buttonVariants({ variant: 'secondary' })}
            >
              {t('hero.cta.hashtree')}
            </a>
          </div>

          <details className="group mt-6 max-w-md rounded-lg border border-[var(--border-control)] bg-surface/80 backdrop-blur-sm">
            <summary className="cursor-pointer list-none px-4 py-2.5 text-xs font-medium text-fg-muted transition-colors hover:text-fg [&::-webkit-details-marker]:hidden">
              <span className="flex items-center justify-between gap-2">
                <span>{t('hero.technical.summary')}</span>
                <span
                  aria-hidden
                  className="font-mono text-[10px] transition-transform group-open:rotate-180"
                >
                  ▾
                </span>
              </span>
            </summary>
            <div className="border-t border-border-strong px-4 py-3 text-xs leading-relaxed text-fg-muted">
              <p>{t('hero.technical.body')}</p>
              <p className="mt-2 font-mono text-fg">
                ArkheNode::ingest · DecisionVerdict · AKG:VERDICT:v1
              </p>
            </div>
          </details>
        </div>
      </header>

      <main id="main-content" tabIndex={-1} className="mx-auto max-w-3xl px-5 py-20">
        <section className="border-t border-border-strong pt-16" aria-labelledby="gates-heading">
          <h2 id="gates-heading" className="text-2xl font-semibold text-fg">
            {t('gates.heading')}
          </h2>
          <p className="mt-3 max-w-xl text-sm leading-relaxed text-fg-muted">
            {t('gates.summary')}
          </p>

          <details className="group mt-6 rounded-lg border border-[var(--border-control)] bg-surface">
            <summary className="cursor-pointer list-none px-4 py-3 text-sm font-medium text-fg transition-colors hover:text-brand [&::-webkit-details-marker]:hidden">
              <span className="flex items-center justify-between gap-2">
                <span>{t('details.toggle')}</span>
                <span
                  aria-hidden
                  className="font-mono text-xs text-fg-muted transition-transform group-open:rotate-180"
                >
                  ▾
                </span>
              </span>
            </summary>
            <dl className="grid gap-3 border-t border-border-strong px-4 py-4 font-mono text-xs sm:grid-cols-2">
              <div className="flex flex-wrap items-center gap-2">
                <dt className="text-fg-muted">{t('gates.technical.logLabel')}</dt>
                <dd>
                  <a
                    className="text-brand underline underline-offset-2 hover:text-fg"
                    href={`${GITHUB}/blob/main/docs/gate-2026-11-15-a1-tree.log`}
                    target="_blank"
                    rel="noopener noreferrer"
                  >
                    gate-2026-11-15-a1-tree.log
                  </a>
                </dd>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <dt className="text-fg-muted">{t('gates.technical.commitLabel')}</dt>
                <dd className="text-fg">076c9459</dd>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <dt className="text-fg-muted">{t('gates.technical.suiteLabel')}</dt>
                <dd className="text-fg">{t('gates.technical.suiteValue')}</dd>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <dt className="text-fg-muted">{t('gates.technical.policyLabel')}</dt>
                <dd className="text-fg">{t('gates.technical.policyValue')}</dd>
              </div>
            </dl>
          </details>

          <div className="mt-8 grid gap-3">
            {gateRows.map((row) => (
              <Card key={row.id}>
                <CardContent className="flex flex-wrap items-center justify-between gap-3 py-3">
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2.5">
                      <span className="font-mono text-xs font-semibold text-brand">{row.id}</span>
                      <span className="text-sm font-medium text-fg">{row.label}</span>
                    </div>
                    <p className="mt-1 text-xs text-fg-muted">{row.detail}</p>
                  </div>
                  <Badge status={mapBadgeStatus(row.status)}>{row.statusLabel}</Badge>
                </CardContent>
              </Card>
            ))}
          </div>
        </section>

        <section
          className="mt-20 border-t border-border-strong pt-16"
          aria-labelledby="mirrors-heading"
        >
          <h2 id="mirrors-heading" className="text-2xl font-semibold text-fg">
            {t('mirrors.heading')}
          </h2>
          <dl className="mt-8 space-y-5 font-mono text-sm">
            <div>
              <dt className="text-fg-muted">{t('mirrors.github')}</dt>
              <dd>
                <a
                  href={GITHUB}
                  className="text-brand hover:underline"
                  target="_blank"
                  rel="noreferrer"
                >
                  {GITHUB}
                </a>
              </dd>
            </div>
            <div>
              <dt className="text-fg-muted">{t('mirrors.hashtree')}</dt>
              <dd>
                <a
                  href={HASHTREE}
                  className="text-brand hover:underline"
                  target="_blank"
                  rel="noreferrer"
                >
                  {t('mirrors.hashtree.link')}
                </a>
              </dd>
            </div>
            <div>
              <dt className="text-fg-muted">{t('mirrors.radicle')}</dt>
              <dd className="break-all text-fg">
                <a
                  href={RADICLE}
                  className="text-brand hover:underline"
                  target="_blank"
                  rel="noreferrer"
                >
                  rad:zC1r1HgkAcmHm8fLCqaNugjny8i1
                </a>
                <span className="mt-1 block text-xs text-fg-muted">
                  {t('mirrors.radicle.note')}
                </span>
              </dd>
            </div>
          </dl>
        </section>

        <section
          className="mt-20 border-t border-border-strong pt-16"
          aria-labelledby="limits-heading"
        >
          <h2 id="limits-heading" className="text-2xl font-semibold text-fg">
            {t('limits.heading')}
          </h2>
          <ul className="mt-6 list-none space-y-3 text-sm leading-relaxed text-fg-muted">
            <li>{t('limits.item1')}</li>
            <li>{t('limits.item2')}</li>
            <li>{t('limits.item3')}</li>
            <li>{t('limits.item4')}</li>
          </ul>
          <details className="group mt-6 rounded-lg border border-[var(--border-control)] bg-surface">
            <summary className="cursor-pointer list-none px-4 py-3 text-sm font-medium text-fg transition-colors hover:text-brand [&::-webkit-details-marker]:hidden">
              <span className="flex items-center justify-between gap-2">
                <span>{t('limits.technical.summary')}</span>
                <span
                  aria-hidden
                  className="font-mono text-xs text-fg-muted transition-transform group-open:rotate-180"
                >
                  ▾
                </span>
              </span>
            </summary>
            <ul className="space-y-2 border-t border-border-strong px-4 py-4 font-mono text-xs leading-relaxed text-fg-muted">
              <li>{t('limits.technical.reorg')}</li>
              <li>{t('limits.technical.consensus')}</li>
              <li>{t('limits.technical.flags')}</li>
            </ul>
          </details>
        </section>

        <section
          className="mt-20 border-t border-border-strong pt-16 pb-24"
          aria-labelledby="docs-heading"
        >
          <h2 id="docs-heading" className="text-2xl font-semibold text-fg">
            {t('docs.heading')}
          </h2>
          <ul className="mt-6 flex flex-wrap gap-x-6 gap-y-2 text-sm">
            {docs.map((d) => (
              <li key={d.href}>
                <a
                  href={d.href}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="text-brand underline-offset-2 hover:underline"
                >
                  {d.title}
                </a>
              </li>
            ))}
          </ul>
        </section>
      </main>

      <footer className="border-t border-border-strong px-5 py-8 text-center font-mono text-[11px] text-fg-muted">
        {t('footer.note')}
      </footer>
    </div>
  );
}

function App() {
  return (
    <ThemeProvider defaultTheme="dark">
      <SiteContent />
    </ThemeProvider>
  );
}

export default App;
