import { TestBed } from '@angular/core/testing';
import { vi } from 'vitest';
import { CaseHero } from '../components/case-hero';
import { IntervalAlignmentView } from '../components/interval-alignment-view';
import { MelodicContourD3 } from '../components/melodic-contour-d3';
import { PipelineStepper } from '../components/pipeline-stepper';
import { ReportExportView } from '../components/report-export-view';
import { ScriptViewerModal } from '../components/script-viewer-modal';
import { YoutubeMusicExplorer } from '../components/youtube-music-explorer';
import { provideMelodicLabIcons } from '../icons/melodic-lab-icons';
import { NativeDialogRef } from '../shared/accessible-dialog';
import { PipelineService } from './pipeline.service';

describe('Clean custom session isolation across PipelineService and workbench views', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('clears all preset metadata and emits real hashes in PipelineService.buildReport()', () => {
    TestBed.configureTestingModule({});
    const pipeline = TestBed.inject(PipelineService);

    const audioHashA = 'a'.repeat(64);
    const midiHashB = 'b'.repeat(64);

    const customA = pipeline.createCustomTarget({
      id: 'A',
      title: 'Demo Vocal A',
      artist: 'Compositor A',
      notes: [
        { pitch: 65, pitchName: 'F4', onset: 0, duration: 0.75 },
        { pitch: 69, pitchName: 'A4', onset: 0.75, duration: 0.5 },
        { pitch: 72, pitchName: 'C5', onset: 1.25, duration: 1.0 },
      ],
      bpm: 122,
      inputMode: 'audio',
      sha256: audioHashA,
      fileName: 'vocal_demo_a.wav',
      durationSeconds: 14.2,
    });

    const customB = pipeline.createCustomTarget({
      id: 'B',
      title: 'Riff B',
      artist: 'Compositor B',
      notes: [
        { pitch: 65, pitchName: 'F4', onset: 0, duration: 0.75 },
        { pitch: 69, pitchName: 'A4', onset: 0.75, duration: 0.5 },
        { pitch: 72, pitchName: 'C5', onset: 1.25, duration: 1.0 },
      ],
      bpm: 122,
      inputMode: 'midi',
      midiSha256: midiHashB,
      fileName: 'hook_b.mid',
      trackName: 'Lead',
    });

    pipeline.applyCustomTargets(customA, customB);

    expect(pipeline.isCustomSession()).toBe(true);
    expect(pipeline.activeClapCosine()).toBe(0);

    const report = pipeline.generatedReport();
    expect(report.identity_stage.status).toBe('not_run_custom_upload');

    // Target A: real audio SHA-256 and zero leaked preset fields
    expect(report.target_a.sha256).toBe(audioHashA);
    expect(report.target_a.year).toBeNull();
    expect(report.target_a.mbid).toBeNull();
    expect(report.target_a.isrcs).toBeNull();
    expect(report.target_a.iswcs).toBeNull();
    expect(report.target_a.composers).toBeNull();
    expect(report.target_a.deezer).toBeNull();
    expect(report.target_a.acrcloud).toBeNull();

    // Target B: real MIDI SHA-256 and zero leaked preset fields
    expect(report.target_b.sha256).toBe('');
    expect(report.similarity.melodic.b.midi_sha256).toBe(midiHashB);
    expect(report.target_b.year).toBeNull();
    expect(report.target_b.mbid).toBeNull();
    expect(report.target_b.isrcs).toBeNull();
    expect(report.target_b.iswcs).toBeNull();
    expect(report.target_b.composers).toBeNull();
    expect(report.target_b.deezer).toBeNull();

    // Manual-only custom session sets not_run_custom_notes
    const manualA = pipeline.createCustomTarget({
      id: 'A',
      title: 'Manual A',
      artist: 'Autor A',
      notes: customA.notes,
      inputMode: 'manual',
    });
    const manualB = pipeline.createCustomTarget({
      id: 'B',
      title: 'Manual B',
      artist: 'Autor B',
      notes: customB.notes,
      inputMode: 'manual',
    });
    pipeline.applyCustomTargets(manualA, manualB);
    expect(pipeline.generatedReport().identity_stage.status).toBe('not_run_custom_notes');

    // Selecting a preset restores non-custom mode
    pipeline.selectPreset('benjor-stewart');
    expect(pipeline.isCustomSession()).toBe(false);
    expect(pipeline.generatedReport().identity_stage.status).toBe('not_run_preset_metadata');
  });

  it('renders CaseHero, PipelineStepper, and ReportExportView without leaking prior preset metadata or years', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(JSON.stringify([]), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }),
    );

    await TestBed.configureTestingModule({
      imports: [CaseHero, PipelineStepper, ReportExportView],
      providers: [provideMelodicLabIcons()],
    }).compileComponents();

    const pipeline = TestBed.inject(PipelineService);
    const hashA = '9f4c'.padEnd(60, '0') + '2a8e';
    const hashB = '3d1b'.padEnd(60, '0') + '8c44';

    pipeline.applyCustomTargets(
      pipeline.createCustomTarget({
        id: 'A',
        title: 'Demo Vocal A',
        artist: 'Compositor A',
        notes: [
          { pitch: 65, pitchName: 'F4', onset: 0, duration: 0.5 },
          { pitch: 67, pitchName: 'G4', onset: 0.5, duration: 0.5 },
        ],
        bpm: 122,
        inputMode: 'audio',
        sha256: hashA,
        fileName: 'vocal_demo_a.wav',
      }),
      pipeline.createCustomTarget({
        id: 'B',
        title: 'Riff B',
        artist: 'Compositor B',
        notes: [
          { pitch: 65, pitchName: 'F4', onset: 0, duration: 0.5 },
          { pitch: 67, pitchName: 'G4', onset: 0.5, duration: 0.5 },
        ],
        bpm: 122,
        inputMode: 'midi',
        midiSha256: hashB,
        fileName: 'hook_b.mid',
      }),
    );

    const heroFixture = TestBed.createComponent(CaseHero);
    heroFixture.detectChanges();
    const heroText = (heroFixture.nativeElement as HTMLElement).textContent ?? '';
    expect(heroText).toContain('SESSÃO PERSONALIZADA ISOLADA');
    expect(heroText).toContain('Demo Vocal A');
    expect(heroText).toContain('Riff B');
    expect(heroText).not.toContain('Taj Mahal');
    expect(heroText).not.toContain('1972');
    expect(heroText).not.toContain('BRBMG7200042');
    expect(heroText).not.toContain('7be9baef');

    const stepperFixture = TestBed.createComponent(PipelineStepper);
    stepperFixture.componentInstance.selectedStage.set(1);
    stepperFixture.detectChanges();
    const stepperText = (stepperFixture.nativeElement as HTMLElement).textContent ?? '';
    expect(stepperText).toContain('Não consultado');
    expect(stepperText).not.toContain('T-034.524.789-2');
    expect(stepperText).not.toContain('1972-10-15');

    const reportFixture = TestBed.createComponent(ReportExportView);
    reportFixture.detectChanges();
    await reportFixture.whenStable();
    const reportEl = reportFixture.nativeElement as HTMLElement;
    const reportText = reportEl.textContent ?? '';
    expect(reportText).toContain(hashA);
    expect(reportText).toContain(hashB);
    expect(reportText).not.toContain('--year-a');
    expect(reportText).not.toContain('--year-b');
    expect(reportText).not.toContain('_1972.wav');
    expect(reportText).not.toContain('_1978.wav');
    expect(reportText).toContain('--audio-a "data/demo_vocal_a.wav"');
    expect(reportText).toContain('--audio-b "data/riff_b.wav"');
  });

  it('renders YoutubeMusicExplorer, IntervalAlignmentView, MelodicContourD3, and ScriptViewerModal without preset leakage, null URLs, or literal HTML entities', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response('# arkhe_melodic_pipeline.py\ndef smith_waterman(a, b):\n    return 1.0\n', {
        status: 200,
        headers: { 'Content-Type': 'text/plain' },
      }),
    );

    await TestBed.configureTestingModule({
      imports: [YoutubeMusicExplorer, IntervalAlignmentView, MelodicContourD3, ScriptViewerModal],
      providers: [
        provideMelodicLabIcons(),
        { provide: NativeDialogRef, useValue: { close: vi.fn() } },
      ],
    }).compileComponents();

    const pipeline = TestBed.inject(PipelineService);
    pipeline.selectPreset('benjor-stewart');
    expect(pipeline.activeSession().kind).toBe('preset');

    // Craft custom notes that produce a Smith-Waterman gap (valA === null) and a beat rest (onset 1.5 only in B)
    pipeline.applyCustomTargets(
      pipeline.createCustomTarget({
        id: 'A',
        title: 'Demo Vocal A',
        artist: 'Compositor A',
        notes: [
          { pitch: 60, pitchName: 'C4', onset: 0, duration: 0.5 },
          { pitch: 62, pitchName: 'D4', onset: 1, duration: 0.5 },
          { pitch: 64, pitchName: 'E4', onset: 2, duration: 0.5 },
          { pitch: 65, pitchName: 'F4', onset: 3, duration: 0.5 },
          { pitch: 67, pitchName: 'G4', onset: 4, duration: 0.5 },
        ],
        bpm: 120,
        inputMode: 'audio',
      }),
      pipeline.createCustomTarget({
        id: 'B',
        title: 'Riff B',
        artist: 'Compositor B',
        notes: [
          { pitch: 60, pitchName: 'C4', onset: 0, duration: 0.5 },
          { pitch: 62, pitchName: 'D4', onset: 1, duration: 0.5 },
          { pitch: 64, pitchName: 'E4', onset: 1.5, duration: 0.5 },
          { pitch: 71, pitchName: 'B4', onset: 2, duration: 0.5 },
          { pitch: 72, pitchName: 'C5', onset: 3, duration: 0.5 },
          { pitch: 74, pitchName: 'D5', onset: 4, duration: 0.5 },
        ],
        bpm: 124,
        inputMode: 'midi',
      }),
    );

    expect(pipeline.activeSession().kind).toBe('custom');
    expect(pipeline.activeSession().label).toBe('Demo Vocal A × Riff B');
    expect(
      pipeline.similarityResult().alignmentSteps.some((s) => s.valA === null || s.valB === null),
    ).toBe(true);

    // 1. YoutubeMusicExplorer: no forensic labels, no empty (), no trailing commas, no null URLs
    const ytFixture = TestBed.createComponent(YoutubeMusicExplorer);
    ytFixture.detectChanges();
    const ytEl = ytFixture.nativeElement as HTMLElement;
    const ytText = ytEl.textContent ?? '';
    expect(ytText).toContain('Demo Vocal A');
    expect(ytText).toContain('Riff B');
    expect(ytText).toContain('Compositor A');
    expect(ytText).toContain('Compositor B');
    expect(ytText).toContain('FAIXA PERSONALIZADA');
    expect(ytText).not.toContain('OBRA ORIGINAL');
    expect(ytText).not.toContain('SUPOSTA DERIVAÇÃO');
    expect(ytText).not.toContain('Suposta Infração');
    expect(ytText).not.toContain('()');
    expect(ytText).not.toContain(', )');
    expect(ytText).not.toContain('Tonalidade:');

    const ytLinks = Array.from(ytEl.querySelectorAll<HTMLAnchorElement>('a[href]')).map((a) =>
      a.getAttribute('href') ?? '',
    );
    expect(ytLinks.length).toBeGreaterThanOrEqual(4);
    for (const href of ytLinks) {
      expect(href.toLowerCase()).not.toContain('null');
    }
    expect(ytLinks.some((href) => href.includes('Compositor%20A%20Demo%20Vocal%20A'))).toBe(true);
    expect(ytLinks.some((href) => href.includes('Compositor%20B%20Riff%20B'))).toBe(true);

    // 2. IntervalAlignmentView: omits empty key example and renders Unicode en-dash on gap step cards
    const alignFixture = TestBed.createComponent(IntervalAlignmentView);
    alignFixture.detectChanges();
    const alignText = (alignFixture.nativeElement as HTMLElement).textContent ?? '';
    expect(alignText).not.toContain('(ex.:');
    expect(alignText).toContain('–');
    expect(alignText).not.toContain('&mdash;');

    // 3. MelodicContourD3: omits null year commas, renders Unicode en-dash in rest tooltips, shows custom footer
    const contourFixture = TestBed.createComponent(MelodicContourD3);
    contourFixture.detectChanges();
    const contourEl = contourFixture.nativeElement as HTMLElement;
    contourFixture.componentInstance.hoveredData.set({ beat: 1.5, pitchA: null, pitchB: 64 });
    contourFixture.detectChanges();
    const contourText = contourEl.textContent ?? '';
    expect(contourText).toContain('(Compositor A)');
    expect(contourText).toContain('(Compositor B)');
    expect(contourText).not.toContain('(Compositor A, )');
    expect(contourText).not.toContain('(Compositor B, )');
    expect(contourText).not.toContain(', )');
    expect(contourText).toContain('–');
    expect(contourText).not.toContain('&mdash;');
    expect(contourText).toContain('Alinhamento Personalizado');
    expect(contourText).not.toContain('Descida Inicial do Gancho');
    expect(contourText).not.toContain('Jorge Ben');
    expect(contourText).not.toContain('Rod Stewart');
    expect(contourText).not.toContain('Ronnie Mack');
    expect(contourText).not.toContain('Motivo A');
    expect(contourText).not.toContain('Decisão Conformal');

    contourFixture.componentInstance.hoveredData.set({ beat: 1.0, pitchA: 62, pitchB: null });
    contourFixture.detectChanges();
    const tooltipTextBNull = contourEl.textContent ?? '';
    expect(tooltipTextBNull).toContain('–');
    expect(tooltipTextBNull).not.toContain('&mdash;');

    // 4. ScriptViewerModal: shows custom pair label instead of stale preset name
    const scriptFixture = TestBed.createComponent(ScriptViewerModal);
    scriptFixture.detectChanges();
    const scriptText = (scriptFixture.nativeElement as HTMLElement).textContent ?? '';
    expect(scriptText).toContain('Caso Ativo: Demo Vocal A × Riff B');
    expect(scriptText).not.toContain('Jorge Ben × Rod Stewart');

    // Switching back to a preset restores forensic metadata and preset labels
    pipeline.selectPreset('benjor-stewart');
    ytFixture.detectChanges();
    alignFixture.detectChanges();
    contourFixture.detectChanges();
    scriptFixture.detectChanges();

    expect((ytFixture.nativeElement as HTMLElement).textContent ?? '').toContain('OBRA ORIGINAL');
    expect((alignFixture.nativeElement as HTMLElement).textContent ?? '').toContain('(ex.:');
    expect((contourFixture.nativeElement as HTMLElement).textContent ?? '').toContain('Jorge Ben');
    expect((scriptFixture.nativeElement as HTMLElement).textContent ?? '').toContain(
      'Caso Ativo: Jorge Ben × Rod Stewart',
    );
  });
});
