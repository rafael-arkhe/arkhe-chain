import { expect } from 'vitest';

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
    fallback: '#0f766e',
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

const LEGACY_BANNED_ACCENT_BG = ['bg', 'purple', '500'].join('-');

export const LEGACY_LOW_CONTRAST_CLASSES = [
  'border-slate-700',
  'border-slate-800',
  'outline-none',
  LEGACY_BANNED_ACCENT_BG,
] as const;

export const MELODIC_CONTROL_BORDER_CLASS = 'melodic-control-border';
export const ACCESSIBLE_AMBER_CONTROL_BORDER_CLASS = 'border-amber-400';

export const LEGACY_LOW_CONTRAST_BORDER_CLASSES = [
  'border-slate-800',
  'border-slate-700',
  'hover:border-slate-700',
  'border-amber-500/10',
  'border-amber-500/20',
  'border-amber-500/30',
  'border-amber-500/40',
  'border-rose-500/40',
  'border-purple-500/40',
  'border-emerald-500/40',
] as const;

export const MIN_TARGET_HEIGHT_CLASS = 'min-h-6';
export const MIN_TARGET_SQUARE_CLASSES = ['min-w-6', 'min-h-6'] as const;
const ACCEPTED_MIN_HEIGHT_CLASSES = [MIN_TARGET_HEIGHT_CLASS, 'min-h-[24px]'] as const;
const ACCEPTED_MIN_WIDTH_CLASSES = ['min-w-6', 'min-w-[24px]'] as const;

export function expectMelodicControlBorder(
  element: Element | null,
  label = 'controle interativo',
): void {
  expect(element, `Elemento esperado ausente (${label})`).toBeTruthy();
  const classList = element!.classList;
  expect(
    classList.contains(MELODIC_CONTROL_BORDER_CLASS),
    `Esperada classe canônica ${MELODIC_CONTROL_BORDER_CLASS} (>= 3:1 WCAG 2.2 SC 1.4.11) em ${label}`,
  ).toBe(true);

  for (const forbiddenClass of LEGACY_LOW_CONTRAST_BORDER_CLASSES) {
    expect(
      classList.contains(forbiddenClass),
      `Classe de borda de baixo contraste ${forbiddenClass} não permitida em ${label}`,
    ).toBe(false);
  }
}

export function expectAccessibleAmberControlBorder(
  element: Element | null,
  label = 'controle interativo âmbar',
): void {
  expect(element, `Elemento esperado ausente (${label})`).toBeTruthy();
  const classList = element!.classList;
  expect(
    classList.contains(ACCESSIBLE_AMBER_CONTROL_BORDER_CLASS),
    `Esperada classe de borda âmbar acessível ${ACCESSIBLE_AMBER_CONTROL_BORDER_CLASS} (>= 3:1 WCAG 2.2 SC 1.4.11) em ${label}`,
  ).toBe(true);

  for (const forbiddenClass of LEGACY_LOW_CONTRAST_BORDER_CLASSES) {
    expect(
      classList.contains(forbiddenClass),
      `Classe de borda de baixo contraste ${forbiddenClass} não permitida em ${label}`,
    ).toBe(false);
  }
}

export function expectMinTargetSizeClasses(
  element: Element | null,
  mode: 'height' | 'square' = 'height',
  label = 'controle interativo',
): void {
  expect(element, `Elemento esperado ausente (${label})`).toBeTruthy();
  const classList = element!.classList;
  expect(
    ACCEPTED_MIN_HEIGHT_CLASSES.some((cls) => classList.contains(cls)),
    `Esperada classe de alvo mínimo >= 24px (${ACCEPTED_MIN_HEIGHT_CLASSES.join(' ou ')}, WCAG 2.2 SC 2.5.8) em ${label}`,
  ).toBe(true);
  if (mode === 'square') {
    expect(
      ACCEPTED_MIN_WIDTH_CLASSES.some((cls) => classList.contains(cls)),
      `Esperada classe de alvo mínimo >= 24px (${ACCEPTED_MIN_WIDTH_CLASSES.join(' ou ')}, WCAG 2.2 SC 2.5.8) em ${label}`,
    ).toBe(true);
  }
  expect(classList.contains('py-0.5'), `Classe py-0.5 subdimensionada não permitida em ${label}`).toBe(false);
  if (mode === 'square') {
    expect(classList.contains('p-1'), `Classe p-1 subdimensionada não permitida em ${label}`).toBe(false);
  }
}

export function expectContrastTokenClasses(
  element: Element | null,
  options: ContrastTokenAssertionOptions,
): void {
  expect(element).toBeTruthy();
  const className = element!.getAttribute('class') ?? '';

  for (const token of options.tokens) {
    const entry = WCAG_TOKEN_CONTRACT[token];
    expect(className, `Esperado token de contraste ${entry.cssVar} (${entry.role})`).toContain(
      entry.cssVar,
    );
  }

  for (const requiredClass of options.requiredClasses ?? []) {
    expect(className).toContain(requiredClass);
  }

  const forbiddenClasses = [...LEGACY_LOW_CONTRAST_CLASSES, ...(options.forbiddenClasses ?? [])];
  for (const forbiddenClass of forbiddenClasses) {
    expect(className).not.toContain(forbiddenClass);
  }
}

export function expectSvgAxisTokenAttrs(
  svg: SVGSVGElement | Element | null,
  options: SvgAxisTokenAssertionOptions = {},
): void {
  expect(svg).toBeTruthy();
  const expectedAxisCount = options.expectedAxisCount ?? 2;
  const tickToken = WCAG_TOKEN_CONTRACT[options.tickTextToken ?? '--arkhe-chart-tick-text'];
  const strokeToken = WCAG_TOKEN_CONTRACT[options.axisStrokeToken ?? '--arkhe-chart-axis-stroke'];

  const axisGroups = Array.from(svg!.querySelectorAll<SVGGElement>('g[color]')).filter((group) =>
    (group.getAttribute('color') ?? '').includes(tickToken.cssVar),
  );
  expect(axisGroups.length).toBe(expectedAxisCount);

  for (const group of axisGroups) {
    const domain = group.querySelector('.domain');
    expect(domain).toBeTruthy();
    expect(domain?.getAttribute('stroke')).toContain(strokeToken.cssVar);
  }
}

export function expectLabeledFormControls(root: HTMLElement, expectedCount: number): void {
  const controls = Array.from(
    root.querySelectorAll<HTMLInputElement | HTMLSelectElement>('input, select'),
  );
  expect(controls.length).toBe(expectedCount);
  for (const control of controls) {
    expect(control.id).toBeTruthy();
    const label = root.querySelector<HTMLLabelElement>(`label[for="${control.id}"]`);
    expect(label, `Ausente <label for="${control.id}">`).toBeTruthy();
    expect(label?.textContent?.trim().length).toBeGreaterThan(0);
  }
}
