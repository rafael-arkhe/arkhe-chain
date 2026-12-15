import { TestBed } from '@angular/core/testing';
import { vi } from 'vitest';
import { CaseHero } from '../components/case-hero';
import { PipelineStepper } from '../components/pipeline-stepper';
import { ReportExportView } from '../components/report-export-view';
import { provideMelodicLabIcons } from '../icons/melodic-lab-icons';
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
});
