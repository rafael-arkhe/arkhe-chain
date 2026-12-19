import { LiveAnnouncer } from '@angular/cdk/a11y';
import { Component, signal } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { vi } from 'vitest';
import {
  ArkheLiveAnnouncerService,
  ArkheScrollRegionDirective,
} from '@arkhe/preflight-a11y';
import { AudioPlayerBar } from './components/audio-player-bar';
import { CalibrationView } from './components/calibration-view';
import { CustomBenchmarkModal } from './components/custom-benchmark-modal';
import { Header } from './components/header';
import { MelodicContourD3 } from './components/melodic-contour-d3';
import { PianoRollView } from './components/piano-roll-view';
import { ReportExportView } from './components/report-export-view';
import { ScriptViewerModal } from './components/script-viewer-modal';
import { SmithWatermanView } from './components/smith-waterman-view';
import { YoutubeMusicExplorer } from './components/youtube-music-explorer';
import { AudioSynthService } from './services/audio-synth.service';
import { NativeDialogRef } from './shared/accessible-dialog';

@Component({
  standalone: true,
  imports: [ArkheScrollRegionDirective],
  template: `<div [arkheScrollRegion]="regionLabel()">Conteúdo rolável</div>`,
})
class ScrollRegionHostComponent {
  readonly regionLabel = signal('Bloco de código rolável');
}

describe('@arkhe/preflight-a11y primitives and Melodic Lab WCAG 2.2 fixes', () => {
  afterEach(() => {
    vi.useRealTimers();
    vi.restoreAllMocks();
  });

  describe('ArkheLiveAnnouncerService', () => {
    it('debounces rapid announcements and emits polite messages through CDK LiveAnnouncer', () => {
      vi.useFakeTimers();
      const announceSpy = vi.fn().mockResolvedValue(undefined);
      const clearSpy = vi.fn();

      TestBed.configureTestingModule({
        providers: [
          {
            provide: LiveAnnouncer,
            useValue: { announce: announceSpy, clear: clearSpy },
          },
        ],
      });

      const service = TestBed.inject(ArkheLiveAnnouncerService);
      service.announce('Primeiro estado');
      service.announce('Segundo estado');
      service.announce('Reproduzindo Alvo A.');

      expect(announceSpy).not.toHaveBeenCalled();

      vi.advanceTimersByTime(150);
      expect(announceSpy).toHaveBeenCalledTimes(1);
      expect(announceSpy).toHaveBeenCalledWith('Reproduzindo Alvo A.', 'polite');
      expect(service.getLastAnnouncement()).toBe('Reproduzindo Alvo A.');

      service.announce('Pendente cancelado');
      service.clear();
      vi.advanceTimersByTime(200);
      expect(announceSpy).toHaveBeenCalledTimes(1);
      expect(clearSpy).toHaveBeenCalledTimes(1);
    });
  });

  describe('ArkheScrollRegionDirective', () => {
    it('applies tabindex="0", role="region", and aria-label on the host element', async () => {
      await TestBed.configureTestingModule({
        imports: [ScrollRegionHostComponent],
      }).compileComponents();

      const fixture = TestBed.createComponent(ScrollRegionHostComponent);
      fixture.detectChanges();

      const region = (fixture.nativeElement as HTMLElement).querySelector<HTMLElement>(
        '.arkhe-scroll-region',
      );
      expect(region).toBeTruthy();
      expect(region?.getAttribute('tabindex')).toBe('0');
      expect(region?.getAttribute('role')).toBe('region');
      expect(region?.getAttribute('aria-label')).toBe('Bloco de código rolável');
    });
  });

  describe('Form controls and focus-visible guard', () => {
    it('removes outline-none and applies --arkhe-input-border across CustomBenchmarkModal and YoutubeMusicExplorer', async () => {
      await TestBed.configureTestingModule({
        imports: [CustomBenchmarkModal],
        providers: [{ provide: NativeDialogRef, useValue: { close: vi.fn() } }],
      }).compileComponents();

      const modalFixture = TestBed.createComponent(CustomBenchmarkModal);
      modalFixture.detectChanges();
      const modalInputs = Array.from(
        (modalFixture.nativeElement as HTMLElement).querySelectorAll<HTMLInputElement>('input[type="text"]'),
      );
      expect(modalInputs.length).toBe(6);
      for (const input of modalInputs) {
        expect(input.className).not.toContain('outline-none');
        expect(input.className).toContain('arkhe-focus-ring');
        expect(input.className).toContain('--arkhe-input-border');
      }

      TestBed.resetTestingModule();
      await TestBed.configureTestingModule({
        imports: [YoutubeMusicExplorer],
      }).compileComponents();

      const ytFixture = TestBed.createComponent(YoutubeMusicExplorer);
      ytFixture.detectChanges();
      const searchInput = (ytFixture.nativeElement as HTMLElement).querySelector<HTMLInputElement>(
        'input',
      );
      expect(searchInput).toBeTruthy();
      expect(searchInput!.className).not.toContain('outline-none');
      expect(searchInput!.className).toContain('arkhe-focus-ring');
      expect(searchInput!.className).toContain('--arkhe-input-border');
    });
  });

  describe('Scrollable regions, native buttons, and badge tokens', () => {
    it('applies ArkheScrollRegionDirective on ScriptViewerModal and ReportExportView', async () => {
      vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response('[]', { status: 200 }));

      await TestBed.configureTestingModule({
        imports: [ScriptViewerModal],
        providers: [{ provide: NativeDialogRef, useValue: { close: vi.fn() } }],
      }).compileComponents();

      const scriptFixture = TestBed.createComponent(ScriptViewerModal);
      scriptFixture.detectChanges();
      const codeRegion = (scriptFixture.nativeElement as HTMLElement).querySelector<HTMLElement>(
        '.arkhe-scroll-region',
      );
      expect(codeRegion?.getAttribute('tabindex')).toBe('0');
      expect(codeRegion?.getAttribute('role')).toBe('region');
      expect(codeRegion?.getAttribute('aria-label')).toContain('Código-fonte Python');

      TestBed.resetTestingModule();
      await TestBed.configureTestingModule({
        imports: [ReportExportView],
      }).compileComponents();

      const reportFixture = TestBed.createComponent(ReportExportView);
      reportFixture.detectChanges();
      const preRegion = (reportFixture.nativeElement as HTMLElement).querySelector<HTMLElement>(
        'pre.arkhe-scroll-region',
      );
      expect(preRegion?.getAttribute('tabindex')).toBe('0');
      expect(preRegion?.getAttribute('role')).toBe('region');
      expect(preRegion?.getAttribute('aria-label')).toContain('Prévia JSON');
    });

    it('renders CalibrationView scatter points as native accessible buttons and uses badge tokens', async () => {
      await TestBed.configureTestingModule({
        imports: [CalibrationView],
      }).compileComponents();

      const fixture = TestBed.createComponent(CalibrationView);
      fixture.detectChanges();
      const el = fixture.nativeElement as HTMLElement;

      const thresholdBadge = el.querySelector<HTMLElement>('span[class*="--arkhe-badge-accent-bg"]');
      expect(thresholdBadge).toBeTruthy();
      expect(thresholdBadge?.textContent).toContain('τ');
      expect(thresholdBadge?.className).toContain('--arkhe-badge-accent-fg');

      const scatterButtons = Array.from(
        el.querySelectorAll<HTMLButtonElement>('button[aria-label*=":"][aria-pressed]'),
      );
      expect(scatterButtons.length).toBeGreaterThan(0);
      scatterButtons[0].click();
      fixture.detectChanges();
      expect(scatterButtons[0].getAttribute('aria-pressed')).toBe('true');
      expect(scatterButtons[0].classList.contains('ring-2')).toBe(true);
      expect(scatterButtons[0].classList.contains('ring-cyan-400')).toBe(true);
      expect(
        el.querySelector('[data-testid="calibration-selected-point"][role="status"]')?.textContent,
      ).toContain('Ponto selecionado:');

      fixture.componentInstance.shuffleSeed();
      fixture.detectChanges();
      expect(fixture.componentInstance.selectedPoint()).toBeNull();
      expect(el.querySelector('[data-testid="calibration-selected-point"]')).toBeNull();
    });
  });

  describe('AudioPlayerBar focus handoff and live status announcements', () => {
    it('moves focus to Stop on play, restores focus to Play on stop, and announces via ArkheLiveAnnouncerService', async () => {
      const isPlaying = signal(false);
      const playingSide = signal<'A' | 'B' | 'both' | null>(null);
      const playbackProgress = signal(0);
      const announceSpy = vi.fn();

      await TestBed.configureTestingModule({
        imports: [AudioPlayerBar],
        providers: [
          {
            provide: AudioSynthService,
            useValue: {
              isPlaying,
              playingSide,
              playbackProgress,
              playMelody: vi.fn((_notes, side: 'A' | 'B') => {
                isPlaying.set(true);
                playingSide.set(side);
              }),
              playBothSimultaneously: vi.fn(() => {
                isPlaying.set(true);
                playingSide.set('both');
              }),
              stop: vi.fn(() => {
                isPlaying.set(false);
                playingSide.set(null);
              }),
              pitchToName: vi.fn(() => 'C4'),
            },
          },
          {
            provide: ArkheLiveAnnouncerService,
            useValue: { announce: announceSpy, clear: vi.fn() },
          },
        ],
      }).compileComponents();

      const fixture = TestBed.createComponent(AudioPlayerBar);
      fixture.detectChanges();
      const el = fixture.nativeElement as HTMLElement;

      const statusEl = el.querySelector<HTMLElement>('[role="status"][aria-live="polite"]');
      expect(statusEl).toBeTruthy();

      const playABtn = fixture.componentInstance.playAButton()?.nativeElement;
      expect(playABtn).toBeTruthy();
      playABtn!.click();
      fixture.detectChanges();

      const stopBtn = fixture.componentInstance.stopButton()?.nativeElement;
      expect(stopBtn).toBeTruthy();
      expect(document.activeElement).toBe(stopBtn);
      expect(announceSpy).toHaveBeenCalledWith(expect.stringContaining('Reproduzindo Alvo A'), 'polite');

      stopBtn!.click();
      fixture.detectChanges();
      await Promise.resolve();

      expect(document.activeElement).toBe(playABtn);
      expect(announceSpy).toHaveBeenCalledWith('Reprodução interrompida.', 'polite');
    });
  });

  describe('Chart tokens, Target B note tokens, target sizes, and header reflow', () => {
    it('binds D3 axes to chart contrast tokens and Target B notes to note contrast tokens', async () => {
      await TestBed.configureTestingModule({
        imports: [MelodicContourD3],
      }).compileComponents();

      const d3Fixture = TestBed.createComponent(MelodicContourD3);
      d3Fixture.detectChanges();
      await d3Fixture.whenStable();
      d3Fixture.detectChanges();

      const svg = (d3Fixture.nativeElement as HTMLElement).querySelector('svg');
      const axisGroups = Array.from(svg?.querySelectorAll('g[color]') ?? []);
      expect(axisGroups.length).toBeGreaterThanOrEqual(2);
      for (const g of axisGroups) {
        expect(g.getAttribute('color')).toContain('--arkhe-chart-tick-text');
        expect(g.querySelector('.domain')?.getAttribute('stroke')).toContain(
          '--arkhe-chart-axis-stroke',
        );
      }

      TestBed.resetTestingModule();
      await TestBed.configureTestingModule({
        imports: [PianoRollView],
      }).compileComponents();

      const pianoFixture = TestBed.createComponent(PianoRollView);
      pianoFixture.detectChanges();
      const targetBNotes = Array.from(
        (pianoFixture.nativeElement as HTMLElement).querySelectorAll<HTMLElement>(
          'div[title*="tempos"]',
        ),
      ).filter((node) => node.className.includes('--arkhe-note-target-b-bg'));
      expect(targetBNotes.length).toBeGreaterThan(0);
      expect(targetBNotes[0].className).toContain('--arkhe-note-target-b-fg');
    });

    it('enforces min-w-6 min-h-6 on Smith-Waterman cells and reflow wrapping on Header', async () => {
      await TestBed.configureTestingModule({
        imports: [SmithWatermanView],
      }).compileComponents();

      const swFixture = TestBed.createComponent(SmithWatermanView);
      swFixture.detectChanges();
      const cell = (swFixture.nativeElement as HTMLElement).querySelector<HTMLTableCellElement>(
        'td[role="gridcell"]',
      );
      expect(cell?.className).toContain('min-w-6');
      expect(cell?.className).toContain('min-h-6');

      TestBed.resetTestingModule();
      await TestBed.configureTestingModule({
        imports: [Header],
      }).compileComponents();

      const headerFixture = TestBed.createComponent(Header);
      headerFixture.detectChanges();
      const headerEl = (headerFixture.nativeElement as HTMLElement).querySelector('header');
      expect(headerEl?.classList.contains('melodic-sticky-header')).toBe(true);
      expect(headerEl?.classList.contains('sticky')).toBe(false);
      const innerRow = headerEl?.firstElementChild;
      expect(innerRow?.className).toContain('flex-wrap');
    });
  });
});
