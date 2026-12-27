import {LiveAnnouncer} from '@angular/cdk/a11y';
import {TestBed} from '@angular/core/testing';
import {vi} from 'vitest';
import {App} from './app';
import {
  EPISTEMIC_TAU_DESCRIPTORS,
  EPISTEMIC_TAU_STATES,
  EPISTEMIC_TAU_WCAG_PALETTE,
  PreflightVerificationReport,
} from './models/arkhe.types';
import {
  CANONICAL_TAU_LABELS,
  EPISTEMIC_STATE_TO_CANONICAL_TAU,
} from './models/epistemic-tau.contract';
import {ArkheVerifierService} from './services/arkhe-verifier.service';

function parseHexColor(hex: string): [number, number, number] {
  const clean = hex.trim().replace(/^#/, '');
  expect(clean).toMatch(/^[0-9a-fA-F]{6}$/);
  return [
    parseInt(clean.slice(0, 2), 16),
    parseInt(clean.slice(2, 4), 16),
    parseInt(clean.slice(4, 6), 16),
  ];
}

function relativeLuminance([r, g, b]: [number, number, number]): number {
  const [rs, gs, bs] = [r, g, b].map((c) => {
    const s = c / 255;
    return s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * rs + 0.7152 * gs + 0.0722 * bs;
}

function contrastRatio(fgHex: string, bgHex: string): number {
  const l1 = relativeLuminance(parseHexColor(fgHex));
  const l2 = relativeLuminance(parseHexColor(bgHex));
  const lighter = Math.max(l1, l2);
  const darker = Math.min(l1, l2);
  return (lighter + 0.05) / (darker + 0.05);
}

describe('Integração Estado Epistêmico τ (Preflight UI + WCAG 2.2 AA + pt-BR)', () => {
  let announceSpy: ReturnType<typeof vi.fn>;

  beforeEach(async () => {
    announceSpy = vi.fn().mockResolvedValue(undefined);
    await TestBed.configureTestingModule({
      imports: [App],
      providers: [
        {provide: LiveAnnouncer, useValue: {announce: announceSpy}},
      ],
    }).compileComponents();
  });

  afterEach(() => {
    TestBed.resetTestingModule();
    vi.restoreAllMocks();
  });

  it('transita e renderiza os 4 estados epistêmicos τ reais em pt-BR com anúncios aria-live polite', async () => {
    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    fixture.detectChanges();

    await vi.waitFor(() => {
      expect(app.isVerifying()).toBe(false);
      expect(app.verificationReport()).not.toBeNull();
    });
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const getCard = () => el.querySelector('[data-testid="preflight-epistemic-tau-card"]') as HTMLElement;
    const getBadge = () => el.querySelector('[data-testid="preflight-epistemic-tau-badge"]') as HTMLElement;
    const getLabel = () => el.querySelector('[data-testid="preflight-epistemic-tau-label"]') as HTMLElement;
    const getDescription = () => el.querySelector('[data-testid="preflight-epistemic-tau-description"]') as HTMLElement;
    const getEvidence = () => el.querySelector('[data-testid="preflight-epistemic-tau-evidence"]') as HTMLElement;
    const getHeaderBadge = () => el.querySelector('[data-testid="header-epistemic-tau-badge"]') as HTMLElement;

    // 1. Estado NAO_DEMONSTRADO (cenário valid-release offline em modo release: I6/I7 Solana NOT_CHECKED -> fail-closed)
    expect(app.epistemicTau().state).toBe('NAO_DEMONSTRADO');
    expect(getCard().getAttribute('data-tau-state')).toBe('NAO_DEMONSTRADO');
    expect(getBadge().textContent?.trim()).toBe('τ = NÃO ENCONTRADO');
    expect(getLabel().textContent).toContain('NÃO ENCONTRADO');
    expect(getHeaderBadge().getAttribute('data-tau-state')).toBe('NAO_DEMONSTRADO');
    expect(getHeaderBadge().textContent?.trim()).toBe('τ = NÃO ENCONTRADO');
    expect(getEvidence().textContent).toContain('Evidência ausente');
    expect(announceSpy).toHaveBeenCalledWith(
      expect.stringContaining('Estado epistêmico tau: NÃO ENCONTRADO.'),
      'polite',
    );

    // 2. Estado HOLD (falha impeditiva real ao selecionar cenário de ataque/corrupção)
    const failingScenario = app.scenarios().find((s) => s.expectedStatus === 'FAIL');
    expect(failingScenario).toBeTruthy();
    announceSpy.mockClear();

    app.selectScenario(failingScenario!.id);
    await vi.waitFor(() => {
      expect(app.isVerifying()).toBe(false);
      expect(app.epistemicTau().state).toBe('HOLD');
    });
    fixture.detectChanges();

    expect(getCard().getAttribute('data-tau-state')).toBe('HOLD');
    expect(getBadge().textContent?.trim()).toBe('τ = HIPÓTESE');
    expect(getLabel().textContent).toContain('HIPÓTESE');
    expect(getDescription().textContent).toContain('Retido');
    expect(getHeaderBadge().getAttribute('data-tau-state')).toBe('HOLD');
    expect(getHeaderBadge().textContent?.trim()).toBe('τ = HIPÓTESE');
    expect(getEvidence().textContent).toContain('falha(s) impeditiva(s)');
    expect(announceSpy).toHaveBeenCalledWith(
      expect.stringContaining('Estado epistêmico tau: HIPÓTESE.'),
      'polite',
    );

    // 3. Estado INDETERMINATE (modo sanity parcial sobre cenário válido)
    announceSpy.mockClear();
    app.selectScenario('valid-release');
    await vi.waitFor(() => {
      expect(app.isVerifying()).toBe(false);
      expect(app.epistemicTau().state).toBe('NAO_DEMONSTRADO');
    });

    app.setMode('sanity');
    await vi.waitFor(() => {
      expect(app.isVerifying()).toBe(false);
      expect(app.epistemicTau().state).toBe('INDETERMINATE');
    });
    fixture.detectChanges();

    expect(getCard().getAttribute('data-tau-state')).toBe('INDETERMINATE');
    expect(getBadge().textContent?.trim()).toBe('τ = HIPÓTESE');
    expect(getLabel().textContent).toContain('HIPÓTESE');
    expect(getDescription().textContent).toContain('Indeterminado');
    expect(getHeaderBadge().getAttribute('data-tau-state')).toBe('INDETERMINATE');
    expect(getHeaderBadge().textContent?.trim()).toBe('τ = HIPÓTESE');
    expect(getEvidence().textContent).toContain('Evidência parcial em modo sanity');
    expect(announceSpy).toHaveBeenCalledWith(
      expect.stringContaining('Estado epistêmico tau: HIPÓTESE.'),
      'polite',
    );

    // 3b. Estado INDETERMINATE também sob erro de execução do verificador
    const verifier = TestBed.inject(ArkheVerifierService);
    const errSpy = vi
      .spyOn(verifier, 'runPreflightVerification')
      .mockRejectedValueOnce(new Error('Falha transitória de runtime'));
    await app.executeVerification();
    fixture.detectChanges();
    expect(app.epistemicTau().state).toBe('INDETERMINATE');
    expect(getEvidence().textContent).toContain('Falha transitória de runtime');
    errSpy.mockRestore();

    // 4. Estado VERIFICADO (todos os invariantes obrigatórios e portões de release validados com PASS)
    announceSpy.mockClear();
    const baseReport = app.verificationReport();
    expect(baseReport).not.toBeNull();
    const verifiedReport: PreflightVerificationReport = {
      ...baseReport!,
      timestamp: '2026-12-20T20:00:00Z',
      mode: 'release',
      isReleaseGrade: true,
      overallStatus: 'PASS',
      checks: baseReport!.checks.map((c) => ({
        ...c,
        result: 'PASS' as const,
      })),
      hardFailures: [],
      releaseIssues: [],
      selftestPassed: true,
    };
    app.verificationError.set(null);
    app.verificationReport.set(verifiedReport);
    fixture.detectChanges();

    expect(app.epistemicTau().state).toBe('VERIFICADO');
    expect(getCard().getAttribute('data-tau-state')).toBe('VERIFICADO');
    expect(getBadge().textContent?.trim()).toBe('τ = CONFIRMADO');
    expect(getLabel().textContent).toContain('CONFIRMADO');
    expect(getHeaderBadge().getAttribute('data-tau-state')).toBe('VERIFICADO');
    expect(getHeaderBadge().textContent?.trim()).toBe('τ = CONFIRMADO');
    expect(getEvidence().textContent).toContain('invariantes aprovados');
    expect(announceSpy).toHaveBeenCalledWith(
      expect.stringContaining('Estado epistêmico tau: CONFIRMADO.'),
      'polite',
    );
  });

  it('garante conformidade canônica de EPISTEMIC_TAU_STATES com CANONICAL_TAU_LABELS sem literais crus em inglês', () => {
    expect(CANONICAL_TAU_LABELS).toEqual([
      'CONFIRMADO',
      'REPORTADO',
      'DERIVADO',
      'HIPÓTESE',
      'NÃO ENCONTRADO',
    ]);

    expect(EPISTEMIC_STATE_TO_CANONICAL_TAU).toEqual({
      VERIFICADO: 'CONFIRMADO',
      HOLD: 'HIPÓTESE',
      INDETERMINATE: 'HIPÓTESE',
      NAO_DEMONSTRADO: 'NÃO ENCONTRADO',
    });

    const forbiddenEnglishLiterals = ['HOLD', 'INDETERMINATE'] as const;

    for (const state of EPISTEMIC_TAU_STATES) {
      const canonicalLabel = EPISTEMIC_STATE_TO_CANONICAL_TAU[state];
      expect(CANONICAL_TAU_LABELS).toContain(canonicalLabel);

      const desc = EPISTEMIC_TAU_DESCRIPTORS[state];
      expect(desc.state).toBe(state);
      expect(desc.canonicalTauLabel).toBe(canonicalLabel);
      expect(desc.labelPtBr).toBe(canonicalLabel);
      expect(desc.shortBadgePtBr).toBe(`τ = ${canonicalLabel}`);
      expect(desc.ariaAnnouncementPrefixPtBr).toBe(`Estado epistêmico tau: ${canonicalLabel}.`);

      for (const forbidden of forbiddenEnglishLiterals) {
        expect(desc.labelPtBr).not.toContain(forbidden);
        expect(desc.shortBadgePtBr).not.toContain(forbidden);
        expect(desc.ariaAnnouncementPrefixPtBr).not.toContain(forbidden);
      }
    }

    expect(EPISTEMIC_TAU_DESCRIPTORS.HOLD.descriptionPtBr).toContain('Retido');
    expect(EPISTEMIC_TAU_DESCRIPTORS.INDETERMINATE.descriptionPtBr).toContain('Indeterminado');
  });

  it('garante semântica WCAG 2.2 AA (role=status aria-live=polite, contraste >= 4.5:1 / >= 3:1, alvos >= 24px e sem antropomorfismo)', async () => {
    const fixture = TestBed.createComponent(App);
    fixture.detectChanges();
    await vi.waitFor(() => {
      expect(fixture.componentInstance.isVerifying()).toBe(false);
    });
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;

    // SC 4.1.3: regiões de status com role="status" e aria-live="polite"
    const tauStatusDiv = el.querySelector(
      '[data-testid="preflight-epistemic-tau-region"] [role="status"]',
    );
    expect(tauStatusDiv).toBeTruthy();
    expect(tauStatusDiv?.getAttribute('aria-live')).toBe('polite');
    expect(tauStatusDiv?.getAttribute('aria-atomic')).toBe('true');

    const headerBadge = el.querySelector('[data-testid="header-epistemic-tau-badge"]');
    expect(headerBadge?.getAttribute('role')).toBe('status');
    expect(headerBadge?.getAttribute('aria-live')).toBe('polite');
    expect(headerBadge?.getAttribute('aria-atomic')).toBe('true');

    // SC 2.5.8: controles interativos do cabeçalho e cockpit com classe de alvo mínimo 24x24px
    const minTargetControls = el.querySelectorAll('button.preflight-target-min');
    expect(minTargetControls.length).toBeGreaterThanOrEqual(4);

    // SC 1.4.3 (>= 4.5:1 texto) e SC 1.4.11 (>= 3:1 borda) para todos os 4 estados τ
    const forbiddenAnthropomorphicTerms = [
      'senciência',
      'consciência',
      'emoção',
      'sentimento',
      'eu sinto',
      'penso que',
    ];

    for (const state of EPISTEMIC_TAU_STATES) {
      const palette = EPISTEMIC_TAU_WCAG_PALETTE[state];
      const textRatio = contrastRatio(palette.textHex, palette.surfaceHex);
      const borderRatio = contrastRatio(palette.borderHex, palette.pageBackgroundHex);

      expect(textRatio).toBeGreaterThanOrEqual(4.5);
      expect(borderRatio).toBeGreaterThanOrEqual(3.0);

      const desc = EPISTEMIC_TAU_DESCRIPTORS[state];
      const fullText = `${desc.labelPtBr} ${desc.descriptionPtBr} ${desc.ariaAnnouncementPrefixPtBr}`.toLowerCase();
      for (const forbidden of forbiddenAnthropomorphicTerms) {
        expect(fullText).not.toContain(forbidden);
      }
    }
  });
});
