import { useEffect, useState } from 'react'
import { createReactI18n } from '@arkhe/i18n-pt-br/react'
import siteCatalog from '@arkhe/i18n-pt-br/catalogs/site'
import { BlurReveal } from '@/components/amicro/BlurReveal'
import { GateStatusBars, type GateRow } from '@/components/amicro/GateStatusBars'
import { MagneticButton } from '@/components/amicro/MagneticButton'
import { PulseDots } from '@/components/amicro/PulseDots'
import { HeroVisual } from '@/components/HeroVisual'

const i18n = createReactI18n(siteCatalog)

const GITHUB = 'https://github.com/rafael-arkhe/arkhe-chain'
const HASHTREE =
  'https://git.iris.to/#/npub16azl5mr3qp2tf6duv0z6uh2ky4cvp60gj30yhnm0882k420c5a6shjzett/arkhe-chain'
const RADICLE = 'https://app.radicle.xyz/nodes/seed.radicle.garden/rad:zC1r1HgkAcmHm8fLCqaNugjny8i1'

const GATE_ROWS: GateRow[] = [
  {
    id: 'A1',
    status: 'logged',
    label: i18n.t('gates.a1.label'),
    detail: i18n.t('gates.a1.detail'),
  },
  { id: 'A3', status: 'pending', label: i18n.t('gates.a3.label'), detail: i18n.t('gates.a3.detail') },
  { id: 'A4', status: 'pending', label: i18n.t('gates.a4.label'), detail: i18n.t('gates.a4.detail') },
  {
    id: 'C2',
    status: 'partial',
    label: i18n.t('gates.c2.label'),
    detail: i18n.t('gates.c2.detail'),
  },
  { id: 'C1', status: 'verified', label: i18n.t('gates.c1.label'), detail: i18n.t('gates.c1.detail') },
  { id: 'F1', status: 'open', label: i18n.t('gates.f1.label'), detail: i18n.t('gates.f1.detail') },
  { id: 'F2', status: 'open', label: i18n.t('gates.f2.label'), detail: i18n.t('gates.f2.detail') },
  { id: 'F3', status: 'open', label: i18n.t('gates.f3.label'), detail: i18n.t('gates.f3.detail') },
  { id: 'KMS', status: 'open', label: i18n.t('gates.kms.label'), detail: i18n.t('gates.kms.detail') },
  { id: 'Testnet', status: 'scaffold', label: i18n.t('gates.testnet.label'), detail: i18n.t('gates.testnet.detail') },
]

const DOCS = [
  { href: `${GITHUB}/blob/main/docs/homologacao.md`, title: i18n.t('docs.gates') },
  { href: `${GITHUB}/blob/main/docs/admissao.md`, title: i18n.t('docs.admission') },
  { href: `${GITHUB}/blob/main/docs/consenso.md`, title: i18n.t('docs.consensus') },
  { href: `${GITHUB}/blob/main/docs/seguranca_chaves.md`, title: i18n.t('docs.keys') },
  { href: `${GITHUB}/blob/main/docs/testnet.md`, title: i18n.t('docs.testnet') },
]

function App() {
  const [booted, setBooted] = useState(false)
  const { t } = i18n.useTranslations()

  useEffect(() => {
    i18n.syncDocumentLang()
    const timer = window.setTimeout(() => setBooted(true), 420)
    return () => window.clearTimeout(timer)
  }, [])

  return (
  <div className="min-h-dvh">
    <header className="relative min-h-[100dvh] overflow-hidden">
      <div
        className="pointer-events-none absolute inset-0 bg-[radial-gradient(ellipse_80%_60%_at_70%_20%,rgba(61,143,138,0.12),transparent_55%)]"
        aria-hidden
      />
      <div className="absolute inset-0 opacity-90 max-lg:opacity-40">
        <HeroVisual />
      </div>

      <button
        type="button"
        onClick={() => window.open(GITHUB, '_blank', 'noopener')}
        className="absolute left-5 top-6 z-10 border-0 bg-transparent px-0 py-0 text-left font-mono text-[11px] uppercase tracking-[0.32em] text-accent hover:text-ink"
      >
        {t('brand.name')}
      </button>

      <MotionIntro booted={booted} />

      <div className="relative z-10 mx-auto flex min-h-[100dvh] max-w-3xl flex-col justify-end px-5 pb-14 pt-28 lg:max-w-xl lg:justify-center lg:pb-0 lg:pt-20">
        <BlurReveal delay={0.08}>
          <p className="mb-3 font-mono text-[11px] uppercase tracking-[0.28em] text-ink-muted">
            {t('hero.eyebrow')}
          </p>
        </BlurReveal>
        <BlurReveal delay={0.14}>
          <h1 className="font-display text-[clamp(2.1rem,5vw,3.25rem)] font-semibold leading-[1.08] tracking-tight text-ink">
            {t('hero.title')}
          </h1>
        </BlurReveal>
        <BlurReveal delay={0.22}>
          <p className="mt-5 max-w-md text-base leading-relaxed text-ink-muted">
            {t('hero.body.prefix')}
            <span className="font-mono text-ink">ArkheNode::ingest</span>
            {t('hero.body.middle')}
            <span className="font-mono text-ink">DecisionVerdict</span>
            {t('hero.body.domain')}
            <span className="font-mono text-ink">AKG:VERDICT:v1</span>
            {t('hero.body.suffix')}
          </p>
        </BlurReveal>
        <BlurReveal delay={0.3}>
          <div className="mt-8 flex flex-wrap gap-3">
            <MagneticButton href={GITHUB} target="_blank" rel="noopener noreferrer">
              {t('hero.cta.github')}
            </MagneticButton>
            <MagneticButton
              href={`${GITHUB}/blob/main/docs/homologacao.md`}
              target="_blank"
              rel="noopener noreferrer"
              className="border-ink-muted/30 bg-transparent"
            >
              {t('hero.cta.gates')}
            </MagneticButton>
            <MagneticButton
              href={HASHTREE}
              target="_blank"
              rel="noopener noreferrer"
              className="border-ink-muted/30 bg-transparent"
            >
              {t('hero.cta.hashtree')}
            </MagneticButton>
          </div>
        </BlurReveal>
      </div>
    </header>

    <main className="mx-auto max-w-3xl px-5 py-20">
      <section className="border-t border-surface-line pt-16" aria-labelledby="gates-heading">
        <h2 id="gates-heading" className="font-display text-2xl font-semibold text-ink">
          {t('gates.heading')}
        </h2>
        <p className="mt-3 max-w-xl text-sm leading-relaxed text-ink-muted">
          {t('gates.summary.prefix')}
          <a
            className="font-mono text-accent underline underline-offset-2 hover:text-ink"
            href={`${GITHUB}/blob/main/docs/gate-2026-11-15-a1-tree.log`}
          >
            gate-2026-11-15-a1-tree.log
          </a>
          {t('gates.summary.middle')}
          <span className="font-mono text-ink">076c9459</span>
          {t('gates.summary.suffix')}
          <strong className="font-normal text-ink">{t('gates.summary.not')}</strong>
          {t('gates.summary.end')}
        </p>
        <div className="mt-10">
          <GateStatusBars rows={GATE_ROWS} />
        </div>
      </section>

      <section className="mt-20 border-t border-surface-line pt-16" aria-labelledby="mirrors-heading">
        <h2 id="mirrors-heading" className="font-display text-2xl font-semibold text-ink">
          {t('mirrors.heading')}
        </h2>
        <dl className="mt-8 space-y-5 font-mono text-sm">
          <div>
            <dt className="text-ink-muted">{t('mirrors.github')}</dt>
            <dd>
              <a href={GITHUB} className="text-accent hover:underline" target="_blank" rel="noreferrer">
                {GITHUB}
              </a>
            </dd>
          </div>
          <div>
            <dt className="text-ink-muted">{t('mirrors.hashtree')}</dt>
            <dd>
              <a href={HASHTREE} className="text-accent hover:underline" target="_blank" rel="noreferrer">
                {t('mirrors.hashtree.link')}
              </a>
            </dd>
          </div>
          <div>
            <dt className="text-ink-muted">{t('mirrors.radicle')}</dt>
            <dd className="break-all text-ink">
              <a href={RADICLE} className="text-accent hover:underline" target="_blank" rel="noreferrer">
                rad:zC1r1HgkAcmHm8fLCqaNugjny8i1
              </a>
              <span className="mt-1 block text-xs text-ink-muted">
                {t('mirrors.radicle.note')}
              </span>
            </dd>
          </div>
        </dl>
      </section>

      <section className="mt-20 border-t border-surface-line pt-16" aria-labelledby="limits-heading">
        <h2 id="limits-heading" className="font-display text-2xl font-semibold text-ink">
          {t('limits.heading')}
        </h2>
        <ul className="mt-6 list-none space-y-3 text-sm leading-relaxed text-ink-muted">
          <li>{t('limits.item1')}</li>
          <li>
            {t('limits.item2.prefix')}
            <span className="font-mono text-ink">Fork</span>
            {t('limits.item2.suffix')}
          </li>
          <li>
            {t('limits.item3.prefix')}
            <span className="font-mono text-ink">AKG:CHAIN:PRECOMMIT:v4</span>
            {t('limits.item3.middle')}
            <span className="font-mono text-ink">CanonicalVote</span>
            {t('limits.item3.suffix')}
          </li>
          <li>
            <span className="font-mono text-ink">broadcast</span>
            {t('limits.item4.and')}
            <span className="font-mono text-ink">settled</span>
            {t('limits.item4.suffix')}
          </li>
        </ul>
      </section>

      <section className="mt-20 border-t border-surface-line pt-16 pb-24" aria-labelledby="docs-heading">
        <h2 id="docs-heading" className="font-display text-2xl font-semibold text-ink">
          {t('docs.heading')}
        </h2>
        <ul className="mt-6 flex flex-wrap gap-x-6 gap-y-2 text-sm">
          {DOCS.map((d) => (
            <li key={d.href}>
              <a
                href={d.href}
                target="_blank"
                rel="noopener noreferrer"
                className="text-accent underline-offset-2 hover:underline"
              >
                {d.title}
              </a>
            </li>
          ))}
        </ul>
      </section>
    </main>

    <footer className="border-t border-surface-line px-5 py-8 text-center font-mono text-[11px] text-ink-muted">
      {t('footer.note')}
    </footer>
  </div>
  )
}

function MotionIntro({ booted }: { booted: boolean }) {
  const { t } = i18n.useTranslations()
  if (booted) return null
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-surface">
      <PulseDots label={t('loading.label')} />
    </div>
  )
}

export default App
