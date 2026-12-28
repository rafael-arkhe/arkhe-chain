import type { Metadata } from 'next';

export const PUBLIC_LANDING_ROUTE = '/arkhe-chain' as const;

export const ORGANIC_FUNNEL_ROUTES = ['/', PUBLIC_LANDING_ROUTE, '/faturamento', '/registro'] as const;

export type OrganicFunnelRoute = (typeof ORGANIC_FUNNEL_ROUTES)[number];

export type PublicLandingGateStatus =
  | 'verified'
  | 'logged'
  | 'partial'
  | 'pending'
  | 'open'
  | 'scaffold';

export interface PublicLandingGateRowSpec {
  readonly id: string;
  readonly status: PublicLandingGateStatus;
  readonly labelKey: string;
  readonly detailKey: string;
}

export interface PublicLandingDocSpec {
  readonly href: string;
  readonly titleKey: string;
}

export interface PublicLandingContract {
  readonly route: typeof PUBLIC_LANDING_ROUTE;
  readonly renderingMode: 'ssr';
  readonly canonicalPath: typeof PUBLIC_LANDING_ROUTE;
  readonly robotsIndex: true;
  readonly robotsFollow: true;
  readonly gateRows: readonly PublicLandingGateRowSpec[];
  readonly docs: readonly PublicLandingDocSpec[];
}

export const PUBLIC_LANDING_GITHUB_URL = 'https://github.com/rafael-arkhe/arkhe-chain';
export const PUBLIC_LANDING_HASHTREE_URL =
  'https://git.iris.to/#/npub16azl5mr3qp2tf6duv0z6uh2ky4cvp60gj30yhnm0882k420c5a6shjzett/arkhe-chain';
export const PUBLIC_LANDING_RADICLE_URL =
  'https://app.radicle.xyz/nodes/seed.radicle.garden/rad:zC1r1HgkAcmHm8fLCqaNugjny8i1';

export const PUBLIC_LANDING_GATE_ROW_SPECS: readonly PublicLandingGateRowSpec[] = [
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

export const PUBLIC_LANDING_DOC_SPECS: readonly PublicLandingDocSpec[] = [
  { href: `${PUBLIC_LANDING_GITHUB_URL}/blob/main/docs/homologacao.md`, titleKey: 'docs.gates' },
  { href: `${PUBLIC_LANDING_GITHUB_URL}/blob/main/docs/admissao.md`, titleKey: 'docs.admission' },
  { href: `${PUBLIC_LANDING_GITHUB_URL}/blob/main/docs/consenso.md`, titleKey: 'docs.consensus' },
  {
    href: `${PUBLIC_LANDING_GITHUB_URL}/blob/main/docs/seguranca_chaves.md`,
    titleKey: 'docs.keys',
  },
  { href: `${PUBLIC_LANDING_GITHUB_URL}/blob/main/docs/testnet.md`, titleKey: 'docs.testnet' },
];

export const PUBLIC_LANDING_CONTRACT: PublicLandingContract = Object.freeze({
  route: PUBLIC_LANDING_ROUTE,
  renderingMode: 'ssr',
  canonicalPath: PUBLIC_LANDING_ROUTE,
  robotsIndex: true,
  robotsFollow: true,
  gateRows: PUBLIC_LANDING_GATE_ROW_SPECS,
  docs: PUBLIC_LANDING_DOC_SPECS,
});

export function resolveSearchVerificationMetadata(
  env: Record<string, string | undefined> = process.env,
): Metadata['verification'] | undefined {
  const google = (
    env.ARKHE_GOOGLE_SITE_VERIFICATION?.trim() ||
    env.NEXT_PUBLIC_GOOGLE_SITE_VERIFICATION?.trim() ||
    env.GOOGLE_SITE_VERIFICATION?.trim() ||
    ''
  );
  const bing = (
    env.ARKHE_BING_SITE_VERIFICATION?.trim() ||
    env.NEXT_PUBLIC_BING_SITE_VERIFICATION?.trim() ||
    env.BING_SITE_VERIFICATION?.trim() ||
    ''
  );

  if (!google && !bing) {
    return undefined;
  }

  return {
    ...(google ? { google } : {}),
    ...(bing ? { other: { 'msvalidate.01': bing } } : {}),
  };
}
