import { NativeDialogRef } from '../shared/accessible-dialog';
import { TestBed } from '@angular/core/testing';
import { vi } from 'vitest';
import {
  CUSTOM_BENCHMARK_DIALOG_TITLE_ID,
  CustomBenchmarkModal,
} from './custom-benchmark-modal';

describe('Custom melody input', () => {
  const closeSpy = vi.fn();

  beforeEach(async () => {
    closeSpy.mockClear();
    await TestBed.configureTestingModule({
      imports: [CustomBenchmarkModal],
      providers: [{ provide: NativeDialogRef, useValue: { close: closeSpy } }],
    }).compileComponents();
  });

  it('preserves flats and rejects malformed, oversized and out-of-range sequences', () => {
    const fixture = TestBed.createComponent(CustomBenchmarkModal);
    const component = fixture.componentInstance;
    component.notesInputA.set('Bb4 Db4');
    component.notesInputB.set('70 61');
    component.applyCustom();
    expect(component.error()).toBe('');
    expect(closeSpy).toHaveBeenCalledTimes(1);
    expect(component.pipeline.activeTargetA().notes.map(note => note.pitch)).toEqual([70, 61]);
    const previous = component.pipeline.activeTargetA();
    for (const invalid of ['nonsense C4', '128 60', 'C4', Array(129).fill('C4').join(' ')]) {
      component.notesInputA.set(invalid);
      component.applyCustom();
      expect(component.error()).not.toBe('');
      expect(component.pipeline.activeTargetA()).toBe(previous);
    }
  });

  it('exposes linked heading id, labeled close button, and explicit labels for all inputs', () => {
    const fixture = TestBed.createComponent(CustomBenchmarkModal);
    fixture.detectChanges();
    const el = fixture.nativeElement as HTMLElement;

    const heading = el.querySelector(`#${CUSTOM_BENCHMARK_DIALOG_TITLE_ID}`);
    expect(heading?.textContent).toContain('Análise Forense por Upload (Servidor + ACRCloud)');

    const closeBtn = el.querySelector<HTMLButtonElement>(
      'button[aria-label="Fechar comparador melódico personalizado"]',
    );
    expect(closeBtn).toBeTruthy();
    closeBtn?.click();
    expect(closeSpy).toHaveBeenCalledTimes(1);

    const inputs = Array.from(el.querySelectorAll<HTMLInputElement>('input'));
    expect(inputs.length).toBe(6);
    for (const input of inputs) {
      expect(input.id).toBeTruthy();
      const label = el.querySelector<HTMLLabelElement>(`label[for="${input.id}"]`);
      expect(label?.textContent?.trim().length).toBeGreaterThan(0);
    }
  });

  it('clears stale preset metadata when applying manual custom notes', () => {
    const fixture = TestBed.createComponent(CustomBenchmarkModal);
    const component = fixture.componentInstance;
    component.mode.set('manual');
    component.titleA.set('Tema Manual A');
    component.artistA.set('Autor A');
    component.titleB.set('Tema Manual B');
    component.artistB.set('Autor B');
    component.notesInputA.set('C4 D4 E4 F4');
    component.notesInputB.set('C4 D4 E4 G4');
    component.applyCustom();

    expect(component.pipeline.sessionMode()).toBe('custom_manual');
    expect(component.pipeline.activeTargetA().year).toBeNull();
    expect(component.pipeline.activeTargetA().acrcloud?.status).toBe('skipped');
    expect(component.pipeline.activeClapCosine()).toBeNull();
    const report = component.pipeline.generatedReport();
    expect(report.target_a.mbid).toBeNull();
    expect(report.target_a.isrcs).toBeNull();
    expect(report.target_a.iswcs).toBeNull();
    expect(report.target_a.composers).toBeNull();
    expect(report.target_b.mbid).toBeNull();
    expect(report.similarity.clap_cosine).toBeNull();
  });

  it('uploads files to /api/analyze/upload, polls job progress, and hydrates PipelineService on completion', async () => {
    vi.useFakeTimers();
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce({
        ok: true,
        status: 202,
        json: async () => ({
          jobId: 'job-test-1',
          status: 'queued',
          stages: [
            { id: 'sha256', label: '01 SHA-256', status: 'running' },
            { id: 'acrcloud', label: '02 ACRCloud', status: 'pending' },
            { id: 'demucs', label: '03 Demucs Vocais', status: 'pending' },
            { id: 'basic_pitch', label: '04 Basic-Pitch MIDI', status: 'pending' },
            { id: 'smith_waterman', label: '05 Smith-Waterman', status: 'pending' },
          ],
        }),
      })
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        json: async () => ({
          jobId: 'job-test-1',
          status: 'completed',
          inputMode: 'midi',
          fileA: { name: 'a.mid', size: 4, kind: 'midi' },
          fileB: { name: 'b.mid', size: 4, kind: 'midi' },
          createdAt: '2026-01-01T00:00:00Z',
          updatedAt: '2026-01-01T00:00:02Z',
          stages: [
            { id: 'sha256', label: '01 SHA-256', status: 'completed' },
            { id: 'acrcloud', label: '02 ACRCloud', status: 'skipped' },
            { id: 'demucs', label: '03 Demucs Vocais', status: 'skipped' },
            { id: 'basic_pitch', label: '04 Basic-Pitch MIDI', status: 'skipped' },
            { id: 'smith_waterman', label: '05 Smith-Waterman', status: 'completed' },
          ],
          result: {
            report: {
              pipeline_version: 'arkhe-melodic-v2.0.0',
              script_sha256: 'c'.repeat(64),
              target_a: {
                sha256: 'a'.repeat(64),
                acrcloud: { status: 'skipped' },
                acoustid: { status: 'skipped' },
                musicbrainz: { status: 'skipped' },
              },
              target_b: {
                sha256: 'b'.repeat(64),
                acrcloud: { status: 'skipped' },
                acoustid: { status: 'skipped' },
                musicbrainz: { status: 'skipped' },
              },
              similarity: {
                melodic: {
                  a: { midi_sha256: 'd'.repeat(64) },
                  b: { midi_sha256: 'e'.repeat(64) },
                },
                timbral: { clap_cosine: null },
              },
            },
            notesA: [
              { pitch: 60, onset: 0, duration: 0.5, velocity: 90, name: 'C4' },
              { pitch: 62, onset: 0.5, duration: 0.5, velocity: 90, name: 'D4' },
              { pitch: 64, onset: 1.0, duration: 0.5, velocity: 90, name: 'E4' },
            ],
            notesB: [
              { pitch: 60, onset: 0, duration: 0.5, velocity: 90, name: 'C4' },
              { pitch: 62, onset: 0.5, duration: 0.5, velocity: 90, name: 'D4' },
              { pitch: 64, onset: 1.0, duration: 0.5, velocity: 90, name: 'E4' },
            ],
            metaA: {
              title: 'Faixa A',
              artist: 'Artista A',
              fileName: 'a.mid',
              sha256: 'a'.repeat(64),
              midiSha256: 'd'.repeat(64),
              isMidi: true,
            },
            metaB: {
              title: 'Faixa B',
              artist: 'Artista B',
              fileName: 'b.mid',
              sha256: 'b'.repeat(64),
              midiSha256: 'e'.repeat(64),
              isMidi: true,
            },
          },
        }),
      });
    vi.stubGlobal('fetch', fetchMock);

    try {
      const fixture = TestBed.createComponent(CustomBenchmarkModal);
      const component = fixture.componentInstance;
      component.fileA.set(new File([new Uint8Array([0x4d, 0x54, 0x68, 0x64])], 'a.mid'));
      component.fileB.set(new File([new Uint8Array([0x4d, 0x54, 0x68, 0x64])], 'b.mid'));
      component.titleA.set('Faixa A');
      component.titleB.set('Faixa B');

      await component.submitUpload();
      await vi.advanceTimersByTimeAsync(400);

      expect(fetchMock).toHaveBeenCalledTimes(2);
      expect(component.pipeline.sessionMode()).toBe('server_upload');
      expect(component.pipeline.activeJobId()).toBe('job-test-1');
      expect(component.pipeline.activeScriptSha256()).toBe('c'.repeat(64));
      expect(component.pipeline.activeTargetA().sha256).toBe('a'.repeat(64));
      expect(component.pipeline.activeTargetA().midiSha256).toBe('d'.repeat(64));
      expect(component.pipeline.generatedReport().target_a.mbid).toBeNull();
      expect(closeSpy).toHaveBeenCalledTimes(1);
    } finally {
      vi.useRealTimers();
      vi.unstubAllGlobals();
    }
  });

  it('displays structured server errors inside role="alert"', async () => {
    const fetchMock = vi.fn().mockResolvedValueOnce({
      ok: false,
      status: 415,
      json: async () => ({
        error: 'Assinatura binária (magic bytes) inválida para .wav.',
        code: 'INVALID_MAGIC_BYTES',
      }),
    });
    vi.stubGlobal('fetch', fetchMock);

    try {
      const fixture = TestBed.createComponent(CustomBenchmarkModal);
      const component = fixture.componentInstance;
      component.fileA.set(new File(['not-wav'], 'fake.wav'));
      component.fileB.set(new File(['not-wav'], 'fake2.wav'));

      await component.submitUpload();
      fixture.detectChanges();

      const alertEl = fixture.nativeElement.querySelector('[role="alert"]');
      expect(alertEl?.textContent).toContain('Assinatura binária');
      expect(closeSpy).not.toHaveBeenCalled();
    } finally {
      vi.unstubAllGlobals();
    }
  });
});
