import { NativeDialogRef } from '../shared/accessible-dialog';
import { TestBed } from '@angular/core/testing';
import { vi } from 'vitest';
import { AudioPlayerBar } from './audio-player-bar';
import { CalibrationView } from './calibration-view';
import { CustomBenchmarkModal } from './custom-benchmark-modal';
import { Header } from './header';
import { SmithWatermanView } from './smith-waterman-view';
import { YoutubeMusicExplorer } from './youtube-music-explorer';

function expectAllControlsLabeled(root: HTMLElement, expectedCount: number): void {
  const controls = Array.from(root.querySelectorAll('input, select')) as HTMLElement[];
  expect(controls.length).toBe(expectedCount);

  const seenIds = new Set<string>();
  for (const control of controls) {
    const id = control.getAttribute('id');
    expect(id).toBeTruthy();
    expect(seenIds.has(id!)).toBe(false);
    seenIds.add(id!);

    const label = root.querySelector(`label[for="${id}"]`);
    expect(label).not.toBeNull();
    expect(label?.textContent?.trim().length).toBeGreaterThan(0);
  }
}

describe('Labeled form controls across Melodic Lab components', () => {
  it('binds a unique sr-only label to Header case preset select', () => {
    const fixture = TestBed.createComponent(Header);
    fixture.detectChanges();

    expectAllControlsLabeled(fixture.nativeElement, 1);
    const label = fixture.nativeElement.querySelector('label') as HTMLLabelElement;
    expect(label.classList.contains('sr-only')).toBe(true);
  });

  it('binds unique labels to all 8 inputs (2 MIDI file + 6 text) in CustomBenchmarkModal', () => {
    TestBed.configureTestingModule({
      imports: [CustomBenchmarkModal],
      providers: [{ provide: NativeDialogRef, useValue: { close: vi.fn() } }],
    });
    const fixture = TestBed.createComponent(CustomBenchmarkModal);
    fixture.detectChanges();

    expectAllControlsLabeled(fixture.nativeElement, 8);
  });

  it('binds unique labels and aria-valuetext to all 4 sliders in SmithWatermanView', () => {
    const fixture = TestBed.createComponent(SmithWatermanView);
    fixture.detectChanges();

    expectAllControlsLabeled(fixture.nativeElement, 4);
    const sliders = Array.from(
      fixture.nativeElement.querySelectorAll('input[type="range"]')
    ) as HTMLInputElement[];

    for (const slider of sliders) {
      expect(slider.getAttribute('aria-valuetext')).toBeTruthy();
    }

    // Verify slider input updates pipeline signal
    sliders[0].value = '2';
    sliders[0].dispatchEvent(new Event('input'));
    fixture.detectChanges();
    expect(fixture.componentInstance.pipeline.tolerance()).toBe(2);
  });

  it('binds unique labels and aria-valuetext to both sliders and the benchmark select in CalibrationView', () => {
    const fixture = TestBed.createComponent(CalibrationView);
    fixture.detectChanges();

    expectAllControlsLabeled(fixture.nativeElement, 3);
    const sliders = Array.from(
      fixture.nativeElement.querySelectorAll('input[type="range"]')
    ) as HTMLInputElement[];

    for (const slider of sliders) {
      expect(slider.getAttribute('aria-valuetext')).toContain('%');
    }

    sliders[0].value = '0.08';
    sliders[0].dispatchEvent(new Event('input'));
    fixture.detectChanges();
    expect(fixture.componentInstance.pipeline.alpha()).toBeCloseTo(0.08, 4);
  });

  it('binds a unique label and BPM aria-valuetext to the tempo slider in AudioPlayerBar', () => {
    const fixture = TestBed.createComponent(AudioPlayerBar);
    fixture.detectChanges();

    expectAllControlsLabeled(fixture.nativeElement, 1);
    const slider = fixture.nativeElement.querySelector('input[type="range"]') as HTMLInputElement;
    expect(slider.getAttribute('aria-valuetext')).toContain('BPM');

    slider.value = '132';
    slider.dispatchEvent(new Event('input'));
    fixture.detectChanges();
    expect(fixture.componentInstance.playbackBpm()).toBe(132);
  });

  it('binds a unique sr-only label to the search input in YoutubeMusicExplorer', () => {
    const fixture = TestBed.createComponent(YoutubeMusicExplorer);
    fixture.detectChanges();

    expectAllControlsLabeled(fixture.nativeElement, 1);
    const label = fixture.nativeElement.querySelector('label') as HTMLLabelElement;
    expect(label.classList.contains('sr-only')).toBe(true);
  });
});
