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
});
