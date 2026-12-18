export type WcagContrastTokenName =
  | '--arkhe-input-border'
  | '--arkhe-badge-accent-bg'
  | '--arkhe-badge-accent-fg'
  | '--arkhe-chart-tick-text'
  | '--arkhe-chart-axis-stroke'
  | '--arkhe-note-target-b-bg'
  | '--arkhe-note-target-b-fg';

export interface WcagTokenContractEntry {
  readonly cssVar: WcagContrastTokenName;
  readonly fallback: string;
  readonly role: string;
}

export interface ContrastTokenAssertionOptions {
  readonly tokens: readonly WcagContrastTokenName[];
  readonly requiredClasses?: readonly string[];
  readonly forbiddenClasses?: readonly string[];
}

export interface SvgAxisTokenAssertionOptions {
  readonly expectedAxisCount?: number;
  readonly tickTextToken?: WcagContrastTokenName;
  readonly axisStrokeToken?: WcagContrastTokenName;
}

export const WCAG_TOKEN_CONTRACT: Readonly<Record<WcagContrastTokenName, WcagTokenContractEntry>> = {
  '--arkhe-input-border': {
    cssVar: '--arkhe-input-border',
    fallback: '#71717a',
    role: 'Borda de controles de formulário com contraste >= 3:1',
  },
  '--arkhe-badge-accent-bg': {
    cssVar: '--arkhe-badge-accent-bg',
    fallback: '#6d28d9',
    role: 'Fundo do selo de destaque de limiar na calibração',
  },
  '--arkhe-badge-accent-fg': {
    cssVar: '--arkhe-badge-accent-fg',
    fallback: '#ffffff',
    role: 'Texto do selo de destaque de limiar na calibração',
  },
  '--arkhe-chart-tick-text': {
    cssVar: '--arkhe-chart-tick-text',
    fallback: '#94a3b8',
    role: 'Texto de marcações dos eixos D3 em superfície escura',
  },
  '--arkhe-chart-axis-stroke': {
    cssVar: '--arkhe-chart-axis-stroke',
    fallback: '#71717a',
    role: 'Traço de domínio e ticks dos eixos D3',
  },
  '--arkhe-note-target-b-bg': {
    cssVar: '--arkhe-note-target-b-bg',
    fallback: '#fb7185',
    role: 'Fundo das notas Target B no piano roll',
  },
  '--arkhe-note-target-b-fg': {
    cssVar: '--arkhe-note-target-b-fg',
    fallback: '#09090b',
    role: 'Texto das notas Target B no piano roll',
  },
};

export const LEGACY_LOW_CONTRAST_CLASSES = [
  'border-slate-700',
  'border-slate-800',
  'outline-none',
  'bg-purple-500',
] as const;

export function expectContrastTokenClasses(
  element: Element | null,
  options: ContrastTokenAssertionOptions,
): void {
  void element;
  void options;
  throw new Error('Not implemented');
}

export function expectSvgAxisTokenAttrs(
  svg: SVGSVGElement | Element | null,
  options?: SvgAxisTokenAssertionOptions,
): void {
  void svg;
  void options;
  throw new Error('Not implemented');
}

export function expectLabeledFormControls(root: HTMLElement, expectedCount: number): void {
  void root;
  void expectedCount;
  throw new Error('Not implemented');
}
