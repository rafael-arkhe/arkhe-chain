import { NativeDialogRef } from '../shared/accessible-dialog';
import { TestBed } from '@angular/core/testing';
import { vi } from 'vitest';
import { provideMelodicLabIcons } from '../icons/melodic-lab-icons';
import { createTestMultiTrackMidiBuffer } from '../services/midi-test-helpers';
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
      providers: [
        provideMelodicLabIcons(),
        { provide: NativeDialogRef, useValue: { close: closeSpy } },
      ],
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
    expect(heading?.textContent).toContain('Comparador Melódico Personalizado');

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

  it('ingests a multi-track .mid file, populates non-uniform durations and 64-char midi_sha256, and isolates custom metadata', async () => {
    const fixture = TestBed.createComponent(CustomBenchmarkModal);
    const component = fixture.componentInstance;
    fixture.detectChanges();

    const midiFile = new File([createTestMultiTrackMidiBuffer(122)], 'hook_b.mid', {
      type: 'audio/midi',
    });
    await component.handleFile(midiFile, 'B');
    fixture.detectChanges();

    expect(component.error()).toBe('');
    expect(component.uploadedB()?.kind).toBe('midi');
    expect(component.trackOptionsB().length).toBe(2);

    const el = fixture.nativeElement as HTMLElement;
    expect(el.textContent).toContain('SHA-256 MIDI:');
    expect(el.textContent).toContain('hook_b.mid');

    component.applyCustom();
    expect(component.pipeline.isCustomSession()).toBe(true);
    const targetB = component.pipeline.activeTargetB();
    expect(targetB.year).toBeNull();
    expect(targetB.recording.mbid).toBe('');
    expect(targetB.notes.map((n) => n.duration)).toEqual([1, 0.5, 2]);

    const report = component.pipeline.generatedReport();
    expect(report.identity_stage.status).toBe('not_run_custom_upload');
    expect(report.similarity.melodic.b.midi_sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(report.target_b.year).toBeNull();
    expect(report.target_b.mbid).toBeNull();
  });

  it('displays an accessible role="alert" message for unsupported or oversized files', async () => {
    const fixture = TestBed.createComponent(CustomBenchmarkModal);
    const component = fixture.componentInstance;
    fixture.detectChanges();

    const badFile = new File([new Uint8Array([1, 2, 3])], 'unsupported.pdf', {
      type: 'application/pdf',
    });
    await component.handleFile(badFile, 'A');
    fixture.detectChanges();

    const alert = (fixture.nativeElement as HTMLElement).querySelector('[role="alert"]');
    expect(alert?.textContent).toContain('.mid');
    expect(alert?.textContent).toContain('25 MB');
  });
});
