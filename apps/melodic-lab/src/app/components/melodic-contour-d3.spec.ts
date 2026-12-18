import { TestBed } from '@angular/core/testing';
import { MelodicContourD3 } from './melodic-contour-d3';
import {
  computeContourDiffSummary,
  computePitchDomain,
  computeSplitPaneLayout,
  mapAlignmentBadgeState,
} from './melodic-contour-chart.model';
import { PipelineService } from '../services/pipeline.service';
import { AudioSynthService } from '../services/audio-synth.service';
import { provideMelodicLabIcons } from '../icons/melodic-lab-icons';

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

  it('renders dynamic pitch bounds without clipping C#5 or multi-octave custom sessions', () => {
    TestBed.configureTestingModule({
      imports: [MelodicContourD3],
      providers: [provideMelodicLabIcons()],
    });
    const pipeline = TestBed.inject(PipelineService);
    const fixture = TestBed.createComponent(MelodicContourD3);
    fixture.detectChanges();

    const component = fixture.componentInstance;
    const el = fixture.nativeElement as HTMLElement;

    // Default benjor-stewart preset contains C#5 (73) and C5 (72), previously clipped by hardcoded maxPitch=71
    expect(component.pitchBounds()).toEqual({ minPitch: 60, maxPitch: 75 });

    const assertCirclesWithinBounds = (svg: SVGSVGElement) => {
      const height = Number(svg.getAttribute('height'));
      const plotTop = 25;
      const plotBottom = height - 35;
      const circles = Array.from(svg.querySelectorAll('circle'));
      expect(circles.length).toBeGreaterThan(0);
      for (const circle of circles) {
        const cy = Number(circle.getAttribute('cy'));
        expect(cy).toBeGreaterThanOrEqual(plotTop);
        expect(cy).toBeLessThanOrEqual(plotBottom);
      }
    };

    const presetSvg = el.querySelector('[data-contour-view="superimposed"] svg') as SVGSVGElement | null;
    expect(presetSvg).not.toBeNull();
    assertCirclesWithinBounds(presetSvg!);

    // Custom multi-octave session spanning C2 (36) to C6 (84)
    const targetA = pipeline.createCustomTarget({
      id: 'A',
      title: 'Baixo Extremo',
      artist: 'Sessão Teste',
      notes: [
        { pitch: 36, pitchName: 'C2', onset: 0, duration: 1 },
        { pitch: 60, pitchName: 'C4', onset: 2, duration: 1 },
        { pitch: 84, pitchName: 'C6', onset: 4, duration: 1 },
      ],
    });
    const targetB = pipeline.createCustomTarget({
      id: 'B',
      title: 'Agudo Extremo',
      artist: 'Sessão Teste',
      notes: [
        { pitch: 40, pitchName: 'E2', onset: 0, duration: 1 },
        { pitch: 64, pitchName: 'E4', onset: 2, duration: 1 },
        { pitch: 81, pitchName: 'A5', onset: 4, duration: 1 },
      ],
    });
    pipeline.applyCustomTargets(targetA, targetB);
    fixture.detectChanges();

    expect(component.pitchBounds()).toEqual({ minPitch: 34, maxPitch: 86 });
    const customSvg = el.querySelector('[data-contour-view="superimposed"] svg') as SVGSVGElement | null;
    expect(customSvg).not.toBeNull();
    assertCirclesWithinBounds(customSvg!);
  });

  it('mounts ContourSplitView in split mode and ContourDeltaView with semitone axis in diff mode', () => {
    TestBed.configureTestingModule({
      imports: [MelodicContourD3],
      providers: [provideMelodicLabIcons()],
    });
    const pipeline = TestBed.inject(PipelineService);
    const audio = TestBed.inject(AudioSynthService);
    const fixture = TestBed.createComponent(MelodicContourD3);
    fixture.detectChanges();

    const component = fixture.componentInstance;
    const el = fixture.nativeElement as HTMLElement;
    const viewGroup = el.querySelector<HTMLElement>('[role="group"][aria-label="Modo de visualização do contorno"]')!;
    const [superimposedBtn, splitBtn, diffBtn] = Array.from(viewGroup.querySelectorAll<HTMLButtonElement>('button'));

    // 1. Switch to Dividido (split) mode
    splitBtn.click();
    fixture.detectChanges();

    const splitEl = el.querySelector('app-contour-split-view');
    expect(splitEl).not.toBeNull();
    expect(el.querySelector('[data-contour-view="superimposed"]')).toBeNull();

    const paneA = splitEl!.querySelector<SVGGElement>('[data-pane="target-a"]');
    const paneB = splitEl!.querySelector<SVGGElement>('[data-pane="target-b"]');
    expect(paneA).not.toBeNull();
    expect(paneB).not.toBeNull();

    const paneATop = Number(paneA!.getAttribute('data-y-top'));
    const paneABottom = Number(paneA!.getAttribute('data-y-bottom'));
    const paneBTop = Number(paneB!.getAttribute('data-y-top'));
    const paneBBottom = Number(paneB!.getAttribute('data-y-bottom'));
    expect(paneATop).toBeLessThan(paneABottom);
    expect(paneABottom).toBeLessThan(paneBTop);
    expect(paneBTop).toBeLessThan(paneBBottom);

    for (const circle of Array.from(paneA!.querySelectorAll('circle'))) {
      const cy = Number(circle.getAttribute('cy'));
      expect(cy).toBeGreaterThanOrEqual(paneATop);
      expect(cy).toBeLessThanOrEqual(paneABottom);
    }
    for (const circle of Array.from(paneB!.querySelectorAll('circle'))) {
      const cy = Number(circle.getAttribute('cy'));
      expect(cy).toBeGreaterThanOrEqual(paneBTop);
      expect(cy).toBeLessThanOrEqual(paneBBottom);
    }

    // Synchronized playhead across both panes
    audio.playbackProgress.set(50);
    fixture.detectChanges();
    const playheadA = paneA!.querySelector<SVGLineElement>('.d3-playhead');
    const playheadB = paneB!.querySelector<SVGLineElement>('.d3-playhead');
    expect(playheadA).not.toBeNull();
    expect(playheadB).not.toBeNull();
    expect(playheadA!.getAttribute('x1')).toBe(playheadB!.getAttribute('x1'));
    expect(playheadA!.style.opacity).toBe('1');
    expect(playheadB!.style.opacity).toBe('1');
    audio.playbackProgress.set(0);

    // Hover callback from split subcomponent updates host tooltip
    component.onSubcomponentHover({
      data: { beat: 0, pitchA: 73, pitchB: 72 },
      position: { x: 40, y: 30 },
    });
    fixture.detectChanges();
    expect(component.hoveredData()?.beat).toBe(0);
    expect(el.textContent).toContain('TEMPO 0.00');

    // 2. Switch to Delta (Δ) mode on benjor-stewart (non-zero deltas exist: C#5 vs C5, F#4 vs F4)
    diffBtn.click();
    fixture.detectChanges();

    const deltaEl = el.querySelector('app-contour-delta-view');
    expect(deltaEl).not.toBeNull();
    expect(el.querySelector('app-contour-split-view')).toBeNull();

    const yTickLabels = Array.from(deltaEl!.querySelectorAll('.delta-y-axis .tick text')).map(
      (node) => node.textContent?.trim() ?? '',
    );
    expect(yTickLabels.length).toBeGreaterThan(0);
    expect(yTickLabels.every((label) => /semito(m|ns)/.test(label))).toBe(true);

    const presetBanner = deltaEl!.querySelector('.delta-verdict-banner')?.textContent ?? '';
    expect(presetBanner).not.toContain('100% IDÊNTICO');
    expect(presetBanner).toContain('DELTA MÉDIO');

    // Dynamic upper bound when delta exceeds 12 semitones (24 semitones)
    const wideA = pipeline.createCustomTarget({
      id: 'A',
      title: 'Oitava Baixa',
      artist: 'Teste',
      notes: [
        { pitch: 48, pitchName: 'C3', onset: 0, duration: 1 },
        { pitch: 52, pitchName: 'E3', onset: 1, duration: 1 },
      ],
    });
    const wideB = pipeline.createCustomTarget({
      id: 'B',
      title: 'Oitava Alta',
      artist: 'Teste',
      notes: [
        { pitch: 72, pitchName: 'C5', onset: 0, duration: 1 },
        { pitch: 76, pitchName: 'E5', onset: 1, duration: 1 },
      ],
    });
    pipeline.applyCustomTargets(wideA, wideB);
    fixture.detectChanges();

    const wideTickLabels = Array.from(deltaEl!.querySelectorAll('.delta-y-axis .tick text')).map(
      (node) => node.textContent?.trim() ?? '',
    );
    expect(wideTickLabels).toContain('24 semitons');
    const wideBanner = deltaEl!.querySelector('.delta-verdict-banner')?.textContent ?? '';
    expect(wideBanner).not.toContain('100% IDÊNTICO');
    expect(wideBanner).toContain('MÁX = 24 SEMITONS');

    // Switching back to Sobreposto remounts host SVG with 2 .domain axes
    superimposedBtn.click();
    fixture.detectChanges();
    expect(el.querySelector('app-contour-delta-view')).toBeNull();
    const hostSvg = el.querySelector('[data-contour-view="superimposed"] svg');
    expect(hostSvg).not.toBeNull();
    expect(hostSvg!.querySelectorAll('.domain').length).toBe(2);
  });

  it('updates Smith-Waterman badge styling and icon for below_threshold and uncalibrated states', async () => {
    TestBed.configureTestingModule({
      imports: [MelodicContourD3],
      providers: [provideMelodicLabIcons()],
    });
    const pipeline = TestBed.inject(PipelineService);
    await pipeline.ensureAllPresetsLoaded();
    const fixture = TestBed.createComponent(MelodicContourD3);
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const getBadge = () => el.querySelector<HTMLElement>('[data-testid="smith-waterman-badge"]')!;
    const getIconName = () => getBadge().querySelector('mat-icon')?.getAttribute('data-icon-name');

    // 1. Default preset is above_threshold
    expect(pipeline.decisionStatus()).toBe('above_threshold');
    expect(getBadge().getAttribute('data-decision-status')).toBe('above_threshold');
    expect(getBadge().className).toContain('bg-emerald-500/10');
    expect(getBadge().className).toContain('text-emerald-300');
    expect(getIconName()).toBe('check_circle');
    expect(getBadge().textContent).toContain('Acima do Limiar');

    // 2. Divergent pair triggers below_threshold
    const divergentA = pipeline.createCustomTarget({
      id: 'A',
      title: 'Ascendente',
      artist: 'Teste',
      notes: [
        { pitch: 48, pitchName: 'C3', onset: 0, duration: 1 },
        { pitch: 55, pitchName: 'G3', onset: 1, duration: 1 },
        { pitch: 62, pitchName: 'D4', onset: 2, duration: 1 },
        { pitch: 69, pitchName: 'A4', onset: 3, duration: 1 },
        { pitch: 76, pitchName: 'E5', onset: 4, duration: 1 },
      ],
    });
    const divergentB = pipeline.createCustomTarget({
      id: 'B',
      title: 'Descendente',
      artist: 'Teste',
      notes: [
        { pitch: 84, pitchName: 'C6', onset: 0, duration: 1 },
        { pitch: 83, pitchName: 'B5', onset: 1, duration: 1 },
        { pitch: 70, pitchName: 'A#4', onset: 2, duration: 1 },
        { pitch: 58, pitchName: 'A#3', onset: 3, duration: 1 },
        { pitch: 45, pitchName: 'A2', onset: 4, duration: 1 },
      ],
    });
    pipeline.applyCustomTargets(divergentA, divergentB);
    fixture.detectChanges();

    expect(pipeline.decisionStatus()).toBe('below_threshold');
    expect(getBadge().getAttribute('data-decision-status')).toBe('below_threshold');
    expect(getBadge().className).not.toContain('bg-emerald-500/10');
    expect(getBadge().className).toContain('bg-sky-500/10');
    expect(getBadge().className).toContain('text-sky-300');
    expect(getIconName()).toBe('info');
    expect(getBadge().textContent).toContain('Abaixo do Limiar');

    // 3. Invalid calibration alpha triggers uncalibrated
    pipeline.alpha.set(0.0001);
    fixture.detectChanges();

    expect(pipeline.decisionStatus()).toBe('uncalibrated');
    expect(getBadge().getAttribute('data-decision-status')).toBe('uncalibrated');
    expect(getBadge().className).not.toContain('bg-emerald-500/10');
    expect(getBadge().className).toContain('bg-amber-500/10');
    expect(getBadge().className).toContain('text-amber-300');
    expect(getIconName()).toBe('warning_amber');
    expect(getBadge().textContent).toContain('Não Calibrado');
  });
});

describe('melodic-contour-chart.model pure functions', () => {
  it('computes padded pitch domain and thins Y-axis ticks for wide multi-octave spans', () => {
    const domain = computePitchDomain([{ pitch: 48 }, { pitch: 84 }], [{ pitch: 50 }, { pitch: 82 }]);
    expect(domain.minPitch).toBe(46);
    expect(domain.maxPitch).toBe(86);
    expect(domain.span).toBe(40);
    expect(domain.tickStep).toBeGreaterThan(1);
    expect(domain.tickValues[0]).toBe(46);
    expect(domain.tickValues[domain.tickValues.length - 1]).toBe(86);
  });

  it('computes non-overlapping split pane bounds and beat-aligned diff summary', () => {
    const layout = computeSplitPaneLayout(24, 300, 28);
    expect(layout.paneA.top).toBe(24);
    expect(layout.paneA.bottom).toBeLessThan(layout.paneB.top);
    expect(layout.dividerY).toBeGreaterThan(layout.paneA.bottom);
    expect(layout.dividerY).toBeLessThan(layout.paneB.top);

    const summary = computeContourDiffSummary([
      { beat: 0, pitchA: 73, pitchNameA: 'C#5', pitchB: 72, pitchNameB: 'C5', delta: 1 },
      { beat: 1, pitchA: 69, pitchNameA: 'A4', pitchB: 69, pitchNameB: 'A4', delta: 0 },
    ]);
    expect(summary.maxDelta).toBe(1);
    expect(summary.yDomainMax).toBe(12);
    expect(summary.exactMatchCount).toBe(1);
    expect(summary.verdictLabel).toContain('DELTA MÉDIO = 0.5 SEMITONS');
    expect(summary.verdictLabel).not.toContain('100% IDÊNTICO');

    expect(mapAlignmentBadgeState('above_threshold').icon).toBe('check_circle');
    expect(mapAlignmentBadgeState('below_threshold').icon).toBe('info');
    expect(mapAlignmentBadgeState('uncalibrated').icon).toBe('warning_amber');
  });
});
