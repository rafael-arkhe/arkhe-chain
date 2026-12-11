import { useEffect, useState } from 'react'
import { BlurReveal } from '@/components/amicro/BlurReveal'
import { GateStatusBars, type GateRow } from '@/components/amicro/GateStatusBars'
import { MagneticButton } from '@/components/amicro/MagneticButton'
import { PulseDots } from '@/components/amicro/PulseDots'
import { HeroVisual } from '@/components/HeroVisual'

const GITHUB = 'https://github.com/rafael-arkhe/arkhe-chain'
const HASHTREE =
  'https://git.iris.to/#/npub16azl5mr3qp2tf6duv0z6uh2ky4cvp60gj30yhnm0882k420c5a6shjzett/arkhe-chain'
const RADICLE = 'https://app.radicle.xyz/nodes/seed.radicle.garden/rad:zC1r1HgkAcmHm8fLCqaNugjny8i1'

const GATE_ROWS: GateRow[] = [
  {
    id: 'A1',
    status: 'logged',
    label: 'Registrado (T)',
    detail: '236 aprovados · 0 falhas · 15 nov 2026',
  },
  { id: 'A3', status: 'pending', label: 'PENDENTE', detail: 'Reexecução independente no T′ publicado' },
  { id: 'A4', status: 'pending', label: 'PENDENTE', detail: 'Reexecução independente na raiz publicada' },
  {
    id: 'C2',
    status: 'partial',
    label: 'LEMMA parcial',
    detail: 'CanonicalVote + bft_commit testados; protocolo de rede inalterado',
  },
  { id: 'C1', status: 'open', label: 'Aberto', detail: 'Bloco irmão permanece Fork; precommit não move a ponta' },
  { id: 'F1', status: 'open', label: 'Aberto', detail: 'Guest ELF / image_id / chave de verificação' },
  { id: 'F2', status: 'open', label: 'Aberto', detail: 'broadcast permanece false' },
  { id: 'F3', status: 'open', label: 'Aberto', detail: 'settled permanece false' },
  { id: 'KMS', status: 'open', label: 'Aberto', detail: 'Sem custódia HSM na crate' },
  { id: 'Testnet', status: 'scaffold', label: 'Estrutura inicial', detail: 'testnet/ — não homologada' },
]

const DOCS = [
  { href: `${GITHUB}/blob/main/docs/homologacao.md`, title: 'Registro de gates' },
  { href: `${GITHUB}/blob/main/docs/admissao.md`, title: 'Admissão' },
  { href: `${GITHUB}/blob/main/docs/consenso.md`, title: 'Ponta, fork e finalidade' },
  { href: `${GITHUB}/blob/main/docs/seguranca_chaves.md`, title: 'Endurecimento de chaves' },
  { href: `${GITHUB}/blob/main/docs/testnet.md`, title: 'Testnet local' },
]

function App() {
  const [booted, setBooted] = useState(false)

  useEffect(() => {
    const t = window.setTimeout(() => setBooted(true), 420)
    return () => window.clearTimeout(t)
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
        arkhe-chain
      </button>

      <MotionIntro booted={booted} />

      <div className="relative z-10 mx-auto flex min-h-[100dvh] max-w-3xl flex-col justify-end px-5 pb-14 pt-28 lg:max-w-xl lg:justify-center lg:pb-0 lg:pt-20">
        <BlurReveal delay={0.08}>
          <p className="mb-3 font-mono text-[11px] uppercase tracking-[0.28em] text-ink-muted">
            Não homologado · A3 / A4 pendentes
          </p>
        </BlurReveal>
        <BlurReveal delay={0.14}>
          <h1 className="font-display text-[clamp(2.1rem,5vw,3.25rem)] font-semibold leading-[1.08] tracking-tight text-ink">
            Um nó local que estende a ponta — e recusa o que não consegue verificar.
          </h1>
        </BlurReveal>
        <BlurReveal delay={0.22}>
          <p className="mt-5 max-w-md text-base leading-relaxed text-ink-muted">
            A admissão ocorre via <span className="font-mono text-ink">ArkheNode::ingest</span> com
            CBOR canônico de <span className="font-mono text-ink">DecisionVerdict</span> no domínio{' '}
            <span className="font-mono text-ink">AKG:VERDICT:v1</span>. Sem alegação de homologação;
            gates e registros estão documentados.
          </p>
        </BlurReveal>
        <BlurReveal delay={0.3}>
          <div className="mt-8 flex flex-wrap gap-3">
            <MagneticButton href={GITHUB} target="_blank" rel="noopener noreferrer">
              Ver no GitHub
            </MagneticButton>
            <MagneticButton
              href={`${GITHUB}/blob/main/docs/homologacao.md`}
              target="_blank"
              rel="noopener noreferrer"
              className="border-ink-muted/30 bg-transparent"
            >
              Registro de gates
            </MagneticButton>
            <MagneticButton
              href={HASHTREE}
              target="_blank"
              rel="noopener noreferrer"
              className="border-ink-muted/30 bg-transparent"
            >
              Espelho Hashtree
            </MagneticButton>
          </div>
        </BlurReveal>
      </div>
    </header>

    <main className="mx-auto max-w-3xl px-5 py-20">
      <section className="border-t border-surface-line pt-16" aria-labelledby="gates-heading">
        <h2 id="gates-heading" className="font-display text-2xl font-semibold text-ink">
          Status dos gates
        </h2>
        <p className="mt-3 max-w-xl text-sm leading-relaxed text-ink-muted">
          Apenas resumo. Fonte de verdade mais recente do A1:{' '}
          <a
            className="font-mono text-accent underline-offset-2 hover:underline"
            href={`${GITHUB}/blob/main/docs/gate-2026-11-15-a1-tree.log`}
          >
            gate-2026-11-15-a1-tree.log
          </a>{' '}
          (236/0/0 no commit <span className="font-mono text-ink">076c9459</span>). A crate{' '}
          <strong className="font-normal text-ink">não</strong> está homologada.
        </p>
        <div className="mt-10">
          <GateStatusBars rows={GATE_ROWS} />
        </div>
      </section>

      <section className="mt-20 border-t border-surface-line pt-16" aria-labelledby="mirrors-heading">
        <h2 id="mirrors-heading" className="font-display text-2xl font-semibold text-ink">
          Espelhos de publicação
        </h2>
        <dl className="mt-8 space-y-5 font-mono text-sm">
          <div>
            <dt className="text-ink-muted">GitHub</dt>
            <dd>
              <a href={GITHUB} className="text-accent hover:underline" target="_blank" rel="noreferrer">
                {GITHUB}
              </a>
            </dd>
          </div>
          <div>
            <dt className="text-ink-muted">Hashtree (Iris)</dt>
            <dd>
              <a href={HASHTREE} className="text-accent hover:underline" target="_blank" rel="noreferrer">
                espelho git.iris.to
              </a>
            </dd>
          </div>
          <div>
            <dt className="text-ink-muted">Radicle</dt>
            <dd className="break-all text-ink">
              <a href={RADICLE} className="text-accent hover:underline" target="_blank" rel="noreferrer">
                rad:zC1r1HgkAcmHm8fLCqaNugjny8i1
              </a>
              <span className="mt-1 block text-xs text-ink-muted">
                Espelho enxuto; pode ficar defasado em relação ao monorepo e aos artefatos A1 mais recentes.
              </span>
            </dd>
          </div>
        </dl>
      </section>

      <section className="mt-20 border-t border-surface-line pt-16" aria-labelledby="limits-heading">
        <h2 id="limits-heading" className="font-display text-2xl font-semibold text-ink">
          O que o código mantém
        </h2>
        <ul className="mt-6 list-none space-y-3 text-sm leading-relaxed text-ink-muted">
          <li>Todo envio exige Ed25519 e ML-DSA-65; assinaturas inválidas não movimentam saldo.</li>
          <li>
            Um bloco irmão de outro proponente retorna <span className="font-mono text-ink">Fork</span>{' '}
            e não substitui a ponta.
          </li>
          <li>
            O precommit ativo usa <span className="font-mono text-ink">AKG:CHAIN:PRECOMMIT:v4</span>;{' '}
            <span className="font-mono text-ink">CanonicalVote</span> é exercitado sob teste (C2), não
            no protocolo de rede ativo.
          </li>
          <li>
            <span className="font-mono text-ink">broadcast</span> e{' '}
            <span className="font-mono text-ink">settled</span> permanecem false; os caminhos de
            verificador e ponte operam em fail-closed.
          </li>
        </ul>
      </section>

      <section className="mt-20 border-t border-surface-line pt-16 pb-24" aria-labelledby="docs-heading">
        <h2 id="docs-heading" className="font-display text-2xl font-semibold text-ink">
          Documentação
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
      arkhe-chain · MIT · engenharia responsável, sem alegação de homologação
    </footer>
  </div>
  )
}

function MotionIntro({ booted }: { booted: boolean }) {
  if (booted) return null
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-surface">
      <PulseDots label="Carregando site" />
    </div>
  )
}

export default App