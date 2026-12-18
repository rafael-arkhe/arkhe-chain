import { TestBed } from '@angular/core/testing';
import { provideMelodicLabIcons } from '../icons/melodic-lab-icons';
import { PipelineService } from '../services/pipeline.service';
import { MelodicContourD3 } from './melodic-contour-d3';

describe('MelodicContourD3 accessibility', () => {
  it('renders region landmark, descriptive aria-label, SVG title, and AA contrast metadata', () => {
    const fixture = TestBed.createComponent(MelodicContourD3);
    fixture.detectChanges();

    const region = fixture.nativeElement.querySelector('[role="region"]') as HTMLElement | null;
    expect(region).not.toBeNull();
    expect(region?.getAttribute('tabindex')).toBe('0');
    expect(region?.getAttribute('aria-label')).toContain('Gráfico de contorno melódico');

    const svgTitle = fixture.nativeElement.querySelector('svg title');
    expect(svgTitle).not.toBeNull();
    expect(svgTitle?.textContent?.toLowerCase()).toContain('contorno melódico');

    // Verify artist/year metadata uses text-slate-400 instead of low-contrast text-slate-500
    const slate500Metadata = fixture.nativeElement.querySelectorAll('span.text-slate-500');
    expect(slate500Metadata.length).toBe(0);
    const slate400Metadata = Array.from(
      fixture.nativeElement.querySelectorAll('span.text-slate-400')
    ) as HTMLElement[];
    expect(
      slate400Metadata.some((el) => el.textContent?.includes(fixture.componentInstance.targetA().artist))
    ).toBe(true);
    expect(
      slate400Metadata.some((el) => el.textContent?.includes(fixture.componentInstance.targetB().artist))
    ).toBe(true);
  });

  it('supports keyboard beat navigation with ArrowRight, ArrowLeft, Home, End, and Escape', () => {
    const fixture = TestBed.createComponent(MelodicContourD3);
    fixture.detectChanges();

    const component = fixture.componentInstance;
    const region = fixture.nativeElement.querySelector('[role="region"]') as HTMLElement;
    const liveRegion = fixture.nativeElement.querySelector('[aria-live="polite"]') as HTMLElement;
    const beats = component.availableBeats();
    expect(beats.length).toBeGreaterThan(2);

    // ArrowRight selects first beat
    region.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true }));
    fixture.detectChanges();
    expect(component.hoveredData()?.beat).toBe(beats[0]);
    expect(liveRegion.textContent).toContain(`Tempo ${beats[0].toFixed(2)}`);

    // ArrowRight again advances to second beat
    region.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true }));
    fixture.detectChanges();
    expect(component.hoveredData()?.beat).toBe(beats[1]);

    // End jumps to last beat
    region.dispatchEvent(new KeyboardEvent('keydown', { key: 'End', bubbles: true }));
    fixture.detectChanges();
    expect(component.hoveredData()?.beat).toBe(beats[beats.length - 1]);

    // ArrowLeft steps back one beat
    region.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowLeft', bubbles: true }));
    fixture.detectChanges();
    expect(component.hoveredData()?.beat).toBe(beats[beats.length - 2]);

    // Home jumps to first beat
    region.dispatchEvent(new KeyboardEvent('keydown', { key: 'Home', bubbles: true }));
    fixture.detectChanges();
    expect(component.hoveredData()?.beat).toBe(beats[0]);

    // Escape dismisses tooltip and updates live region
    region.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    fixture.detectChanges();
    expect(component.hoveredData()).toBeNull();
    expect(liveRegion.textContent).toContain('Inspeção do gráfico encerrada');
  });

  it('exposes role="group", accessible label, and aria-pressed states on view-mode and curve-style toggles', () => {
    const fixture = TestBed.createComponent(MelodicContourD3);
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const viewGroup = el.querySelector<HTMLElement>('[role="group"][aria-label="Modo de visualização do contorno"]');
    expect(viewGroup).not.toBeNull();

    const groupButtons = Array.from(viewGroup!.querySelectorAll<HTMLButtonElement>('button'));
    expect(groupButtons.map((btn) => btn.textContent?.trim())).toEqual([
      'Sobreposto',
      'Dividido',
      'Delta (Δ)',
    ]);

    const [superimposedBtn, splitBtn, diffBtn] = groupButtons;
    expect(superimposedBtn.getAttribute('aria-pressed')).toBe('true');
    expect(splitBtn.getAttribute('aria-pressed')).toBe('false');
    expect(diffBtn.getAttribute('aria-pressed')).toBe('false');

    splitBtn.click();
    fixture.detectChanges();
    expect(superimposedBtn.getAttribute('aria-pressed')).toBe('false');
    expect(splitBtn.getAttribute('aria-pressed')).toBe('true');
    expect(diffBtn.getAttribute('aria-pressed')).toBe('false');

    diffBtn.click();
    fixture.detectChanges();
    expect(superimposedBtn.getAttribute('aria-pressed')).toBe('false');
    expect(splitBtn.getAttribute('aria-pressed')).toBe('false');
    expect(diffBtn.getAttribute('aria-pressed')).toBe('true');

    const curveBtn = Array.from(el.querySelectorAll<HTMLButtonElement>('button')).find(
      (btn) => btn.textContent?.trim() === 'Curva em Degrau',
    );
    expect(curveBtn).toBeTruthy();
    expect(curveBtn?.getAttribute('aria-pressed')).toBe('false');

    curveBtn!.click();
    fixture.detectChanges();
    expect(curveBtn?.getAttribute('aria-pressed')).toBe('true');
    expect(curveBtn?.textContent?.trim()).toBe('Curva em Degrau');

    curveBtn!.click();
    fixture.detectChanges();
    expect(curveBtn?.getAttribute('aria-pressed')).toBe('false');
    expect(curveBtn?.textContent?.trim()).toBe('Curva em Degrau');
  });

  it('renders dynamic pitch bounds without clipping C#5 or multi-octave custom sessions', async () => {
    await TestBed.configureTestingModule({
      imports: [MelodicContourD3],
      providers: [provideMelodicLabIcons()],
    }).compileComponents();

    const fixture = TestBed.createComponent(MelodicContourD3);
    const pipeline = TestBed.inject(PipelineService);
    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const svg = el.querySelector<SVGSVGElement>('svg[role="img"]')!;
    const height = Number(svg.getAttribute('height'));
    const plotTop = 25;
    const plotBottom = height - 35;

    // Default benjor-stewart preset includes C#5 (73) and C5 (72) without clipping
    const yTickLabels = Array.from(svg.querySelectorAll('.y-axis .tick text')).map((t) =>
      (t.textContent ?? '').trim(),
    );
    expect(yTickLabels).toContain('C#5');
    expect(yTickLabels).toContain('C5');

    const defaultCircles = Array.from(svg.querySelectorAll('circle'));
    expect(defaultCircles.length).toBeGreaterThan(0);
    for (const circle of defaultCircles) {
      const cy = Number(circle.getAttribute('cy'));
      expect(cy).toBeGreaterThanOrEqual(plotTop);
      expect(cy).toBeLessThanOrEqual(plotBottom);
    }

    // Multi-octave custom session spanning MIDI 48 (C3) to 84 (C6)
    const customA = pipeline.createCustomTarget({
      id: 'A',
      title: 'Baixo C3',
      artist: 'Sessão Teste',
      notes: [
        { pitch: 48, pitchName: 'C3', onset: 0, duration: 1 },
        { pitch: 60, pitchName: 'C4', onset: 1, duration: 1 },
        { pitch: 72, pitchName: 'C5', onset: 2, duration: 1 },
        { pitch: 84, pitchName: 'C6', onset: 3, duration: 1 },
      ],
      inputMode: 'manual',
    });
    const customB = pipeline.createCustomTarget({
      id: 'B',
      title: 'Agudo C6',
      artist: 'Sessão Teste',
      notes: [
        { pitch: 50, pitchName: 'D3', onset: 0, duration: 1 },
        { pitch: 62, pitchName: 'D4', onset: 1, duration: 1 },
        { pitch: 74, pitchName: 'D5', onset: 2, duration: 1 },
        { pitch: 82, pitchName: 'Bb5', onset: 3, duration: 1 },
      ],
      inputMode: 'manual',
    });

    pipeline.applyCustomTargets(customA, customB);
    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();

    const customSvg = el.querySelector<SVGSVGElement>('svg[role="img"]')!;
    const customCircles = Array.from(customSvg.querySelectorAll('circle'));
    expect(customCircles.length).toBe(8);
    for (const circle of customCircles) {
      const cy = Number(circle.getAttribute('cy'));
      expect(cy).toBeGreaterThanOrEqual(plotTop);
      expect(cy).toBeLessThanOrEqual(plotBottom);
    }

    // Span is (84 + 2) - (48 - 2) = 40 > 16, so Y-axis ticks must be thinned cleanly
    const customYTicks = Array.from(customSvg.querySelectorAll('.y-axis .tick text'));
    expect(customYTicks.length).toBeGreaterThanOrEqual(6);
    expect(customYTicks.length).toBeLessThan(41);
  });

  it('renders stacked panes in split mode and semitone axis with computed verdict in diff mode', async () => {
    await TestBed.configureTestingModule({
      imports: [MelodicContourD3],
      providers: [provideMelodicLabIcons()],
    }).compileComponents();

    const fixture = TestBed.createComponent(MelodicContourD3);
    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const component = fixture.componentInstance;

    // Split mode: two vertically separated non-overlapping panes + shared beat X-axis
    component.viewMode.set('split');
    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();

    const splitSvg = el.querySelector<SVGSVGElement>('svg[role="img"]')!;
    const paneA = splitSvg.querySelector<SVGGElement>('[data-pane="target-a"]');
    const paneB = splitSvg.querySelector<SVGGElement>('[data-pane="target-b"]');
    expect(paneA).not.toBeNull();
    expect(paneB).not.toBeNull();

    const paneACirclesY = Array.from(paneA!.querySelectorAll('circle')).map((c) =>
      Number(c.getAttribute('cy')),
    );
    const paneBCirclesY = Array.from(paneB!.querySelectorAll('circle')).map((c) =>
      Number(c.getAttribute('cy')),
    );
    expect(paneACirclesY.length).toBeGreaterThan(0);
    expect(paneBCirclesY.length).toBeGreaterThan(0);
    expect(Math.max(...paneACirclesY)).toBeLessThan(Math.min(...paneBCirclesY));

    const splitXAxisTicks = Array.from(splitSvg.querySelectorAll('.x-axis .tick text')).map((t) =>
      (t.textContent ?? '').trim(),
    );
    expect(splitXAxisTicks.some((label) => label.startsWith('Tempo '))).toBe(true);

    // Diff mode: semitone Y-axis ("0 st", ...) and computed verdict (not hardcoded 100% IDÊNTICO)
    component.viewMode.set('diff');
    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();

    const diffSvg = el.querySelector<SVGSVGElement>('svg[role="img"]')!;
    const diffYTickLabels = Array.from(diffSvg.querySelectorAll('.y-axis .tick text')).map((t) =>
      (t.textContent ?? '').trim(),
    );
    expect(diffYTickLabels.length).toBeGreaterThan(0);
    expect(diffYTickLabels).toContain('0 st');
    for (const label of diffYTickLabels) {
      expect(label).toMatch(/^\d+\s+st$/);
    }

    const banner = diffSvg.querySelector('[data-testid="diff-summary-banner"]');
    expect(banner).not.toBeNull();
    const bannerText = banner?.textContent ?? '';
    expect(bannerText).not.toContain('100% IDÊNTICO');
    expect(bannerText).toContain('Δ MÉDIO:');
    expect(bannerText).toContain('MÁX: 1 st');
  });

  it('updates Smith-Waterman badge styling and icon for below_threshold and uncalibrated states', async () => {
    await TestBed.configureTestingModule({
      imports: [MelodicContourD3],
      providers: [provideMelodicLabIcons()],
    }).compileComponents();

    const fixture = TestBed.createComponent(MelodicContourD3);
    const pipeline = TestBed.inject(PipelineService);
    await pipeline.ensureAllPresetsLoaded();
    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const getBadge = () => el.querySelector<HTMLElement>('[data-testid="alignment-status-badge"]')!;
    const getIcon = () => getBadge().querySelector('mat-icon')!;

    // Hydrated benjor-stewart state: above_threshold -> emerald + check_circle
    expect(pipeline.decisionStatus()).toBe('above_threshold');
    expect(getBadge().getAttribute('data-status')).toBe('above_threshold');
    expect(getBadge().className).toContain('bg-emerald-500/10');
    expect(getBadge().className).toContain('text-emerald-300');
    expect(getIcon().getAttribute('data-mat-icon-name')).toBe('check_circle');
    expect(getBadge().textContent).toContain('Acima do Limiar');

    // Trigger below_threshold with maximally divergent custom melodies
    const customA = pipeline.createCustomTarget({
      id: 'A',
      title: 'Ascendente A',
      artist: 'Teste A',
      notes: [
        { pitch: 60, pitchName: 'C4', onset: 0, duration: 0.5 },
        { pitch: 67, pitchName: 'G4', onset: 0.5, duration: 0.5 },
        { pitch: 74, pitchName: 'D5', onset: 1.0, duration: 0.5 },
        { pitch: 81, pitchName: 'A5', onset: 1.5, duration: 0.5 },
        { pitch: 88, pitchName: 'E6', onset: 2.0, duration: 0.5 },
      ],
      inputMode: 'manual',
    });
    const customB = pipeline.createCustomTarget({
      id: 'B',
      title: 'Descendente B',
      artist: 'Teste B',
      notes: [
        { pitch: 80, pitchName: 'Ab5', onset: 0, duration: 0.5 },
        { pitch: 79, pitchName: 'G5', onset: 0.5, duration: 0.5 },
        { pitch: 71, pitchName: 'B4', onset: 1.0, duration: 0.5 },
        { pitch: 70, pitchName: 'Bb4', onset: 1.5, duration: 0.5 },
        { pitch: 61, pitchName: 'C#4', onset: 2.0, duration: 0.5 },
      ],
      inputMode: 'manual',
    });
    pipeline.applyCustomTargets(customA, customB);
    fixture.detectChanges();

    expect(pipeline.decisionStatus()).toBe('below_threshold');
    expect(getBadge().getAttribute('data-status')).toBe('below_threshold');
    expect(getBadge().className).not.toContain('emerald');
    expect(getBadge().className).toContain('slate');
    expect(getIcon().getAttribute('data-mat-icon-name')).toBe('info');
    expect(getBadge().textContent).toContain('Abaixo do Limiar');

    // Trigger uncalibrated state by requesting an alpha too strict for calibration sample size
    pipeline.alpha.set(0.01);
    fixture.detectChanges();

    expect(pipeline.decisionStatus()).toBe('uncalibrated');
    expect(getBadge().getAttribute('data-status')).toBe('uncalibrated');
    expect(getBadge().className).not.toContain('emerald');
    expect(getBadge().className).toContain('amber');
    expect(getIcon().getAttribute('data-mat-icon-name')).toBe('warning_amber');
    expect(getBadge().textContent).toContain('Não Calibrado');
  });
});
