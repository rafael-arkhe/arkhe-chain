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
