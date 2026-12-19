import { ArkheLiveAnnouncerService } from '@arkhe/preflight-a11y';
import { LiveAnnouncer } from '@angular/cdk/a11y';
import { TestBed } from '@angular/core/testing';
import { vi } from 'vitest';
import { AudioPlayerBar } from '../components/audio-player-bar';
import { CalibrationView } from '../components/calibration-view';
import { CustomBenchmarkModal } from '../components/custom-benchmark-modal';
import { Header } from '../components/header';
import { MelodicContourD3 } from '../components/melodic-contour-d3';
import { PianoRollView } from '../components/piano-roll-view';
import { ReportExportView } from '../components/report-export-view';
import { ScriptViewerModal } from '../components/script-viewer-modal';
import { SmithWatermanView } from '../components/smith-waterman-view';
import { YoutubeMusicExplorer } from '../components/youtube-music-explorer';
import { AudioSynthService } from '../services/audio-synth.service';
import { NativeDialogRef } from './accessible-dialog';
import { AccessibleSelect, AccessibleTextInput } from './accessible-form-controls';

describe('Melodic Lab shared accessibility primitives and WCAG 2.2 tokens', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  describe('Requirement 1: Hardened AccessibleTextInput and AccessibleSelect', () => {
    it('strips unsafe outline-none and low-contrast slate border overrides from extraClass', async () => {
      await TestBed.configureTestingModule({
        imports: [AccessibleTextInput, AccessibleSelect],
      }).compileComponents();

      const inputFixture = TestBed.createComponent(AccessibleTextInput);
      inputFixture.componentRef.setInput('label', 'Campo de teste');
      inputFixture.componentRef.setInput('accent', 'amber');
      inputFixture.componentRef.setInput('extraClass', 'outline-none focus:outline-none border-slate-800 font-mono');
      inputFixture.detectChanges();

      const inputEl = inputFixture.nativeElement.querySelector('input') as HTMLInputElement;
      expect(inputEl.className).toContain('border-[color:var(--arkhe-input-border,#71717a)]');
      expect(inputEl.className).toContain('focus-visible:outline-2');
      expect(inputEl.className).toContain('focus-visible:ring-amber-400');
      expect(inputEl.className).toContain('font-mono');
      expect(inputEl.className).not.toContain('outline-none');
      expect(inputEl.className).not.toContain('border-slate-800');

      const selectFixture = TestBed.createComponent(AccessibleSelect);
      selectFixture.componentRef.setInput('label', 'Seletor de teste');
      selectFixture.componentRef.setInput('options', [{ value: 'a', label: 'A' }]);
      selectFixture.componentRef.setInput('extraClass', 'outline-none border-slate-700/80 max-w-full');
      selectFixture.detectChanges();

      const selectEl = selectFixture.nativeElement.querySelector('select') as HTMLSelectElement;
      expect(selectEl.className).toContain('border-[color:var(--arkhe-input-border,#71717a)]');
      expect(selectEl.className).toContain('focus-visible:outline-2');
      expect(selectEl.className).toContain('max-w-full');
      expect(selectEl.className).not.toContain('outline-none');
      expect(selectEl.className).not.toContain('border-slate-700');
    });

    it('renders accessible borders and focus-visible outlines without outline-none across CustomBenchmarkModal, YoutubeMusicExplorer, and Header', async () => {
      await TestBed.configureTestingModule({
        imports: [CustomBenchmarkModal, YoutubeMusicExplorer, Header],
        providers: [{ provide: NativeDialogRef, useValue: { close: vi.fn() } }],
      }).compileComponents();

      const modalFixture = TestBed.createComponent(CustomBenchmarkModal);
      modalFixture.detectChanges();
      const modalInputs = Array.from(
        (modalFixture.nativeElement as HTMLElement).querySelectorAll<HTMLInputElement>('input[type="text"]'),
      );
      expect(modalInputs.length).toBe(6);
      for (const input of modalInputs) {
        expect(input.className).toContain('border-[color:var(--arkhe-input-border,#71717a)]');
        expect(input.className).toContain('focus-visible:outline-2');
        expect(input.className).not.toContain('outline-none');
        expect(input.className).not.toContain('border-slate-800');
      }

      const ytFixture = TestBed.createComponent(YoutubeMusicExplorer);
      ytFixture.detectChanges();
      const ytInput = (ytFixture.nativeElement as HTMLElement).querySelector<HTMLInputElement>('input')!;
      expect(ytInput.className).toContain('border-[color:var(--arkhe-input-border,#71717a)]');
      expect(ytInput.className).toContain('focus-visible:outline-2');
      expect(ytInput.className).toContain('pl-9');
      expect(ytInput.className).not.toContain('outline-none');

      const headerFixture = TestBed.createComponent(Header);
      headerFixture.detectChanges();
      const headerSelect = (headerFixture.nativeElement as HTMLElement).querySelector<HTMLSelectElement>('select')!;
      expect(headerSelect.className).toContain('border-[color:var(--arkhe-input-border,#71717a)]');
      expect(headerSelect.className).toContain('max-w-full');
      expect(headerSelect.className).not.toContain('outline-none');
    });
  });

  describe('Requirement 2: ArkheScrollRegionDirective on ScriptViewerModal and ReportExportView', () => {
    it('applies tabindex="0", role="region", and aria-label to scrollable code and JSON panes', async () => {
      vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response('[]', { status: 200 }));

      await TestBed.configureTestingModule({
        imports: [ScriptViewerModal, ReportExportView],
        providers: [{ provide: NativeDialogRef, useValue: { close: vi.fn() } }],
      }).compileComponents();

      const scriptFixture = TestBed.createComponent(ScriptViewerModal);
      scriptFixture.detectChanges();
      const codeRegion = (scriptFixture.nativeElement as HTMLElement).querySelector<HTMLElement>(
        '[role="region"][tabindex="0"]',
      );
      expect(codeRegion).toBeTruthy();
      expect(codeRegion?.getAttribute('aria-label')).toBeTruthy();
      expect(codeRegion?.classList.contains('arkhe-scroll-region')).toBe(true);

      const reportFixture = TestBed.createComponent(ReportExportView);
      reportFixture.detectChanges();
      const jsonPre = (reportFixture.nativeElement as HTMLElement).querySelector<HTMLElement>(
        'pre[role="region"][tabindex="0"]',
      );
      expect(jsonPre).toBeTruthy();
      expect(jsonPre?.getAttribute('aria-label')).toBeTruthy();
      expect(jsonPre?.classList.contains('arkhe-scroll-region')).toBe(true);
    });
  });

  describe('Requirement 3 & 5: CalibrationView scatter buttons and high-contrast threshold badge', () => {
    it('renders scatter points as focusable buttons with accessible names, visible readout, and semantic accent badge tokens', async () => {
      await TestBed.configureTestingModule({ imports: [CalibrationView] }).compileComponents();
      const fixture = TestBed.createComponent(CalibrationView);
      fixture.detectChanges();

      const el = fixture.nativeElement as HTMLElement;
      const badge = Array.from(el.querySelectorAll('span')).find(
        (s) => s.textContent?.includes('τ') && s.textContent?.includes('%') && !s.textContent?.includes('Limiar'),
      );
      expect(badge).toBeTruthy();
      expect(badge?.className).toContain('--arkhe-badge-accent-bg');
      expect(badge?.className).toContain('--arkhe-badge-accent-fg');
      expect(badge?.className).not.toContain('text-[9px]');

      const spectrumContainer = badge?.closest('div.relative');
      expect(spectrumContainer).toBeTruthy();
      expect(spectrumContainer?.className).not.toContain('overflow-hidden');

      const shuffleButton = Array.from(el.querySelectorAll<HTMLButtonElement>('button')).find((b) =>
        b.textContent?.includes('Reembaralhar Negativos'),
      );
      expect(shuffleButton).toBeTruthy();
      expect(shuffleButton?.className).toContain('melodic-control-border');
      expect(shuffleButton?.className).not.toContain('border-slate-800');

      const liveRegions = Array.from(
        el.querySelectorAll<HTMLElement>('[role="status"][aria-live="polite"]'),
      );
      expect(
        liveRegions.some(
          (node) =>
            node.textContent?.includes('CALIBRAÇÃO VÁLIDA') || node.textContent?.includes('NÃO CALIBRADO'),
        ),
      ).toBe(true);
      expect(liveRegions.some((node) => node.textContent?.includes('Limiar τ ='))).toBe(true);

      const icons = Array.from(el.querySelectorAll('mat-icon'));
      expect(icons.length).toBeGreaterThan(0);
      for (const icon of icons) {
        expect(icon.getAttribute('aria-hidden')).toBe('true');
      }

      const scatterButtons = Array.from(
        el.querySelectorAll<HTMLButtonElement>('button[aria-pressed]'),
      );
      expect(scatterButtons.length).toBeGreaterThan(0);
      for (const btn of scatterButtons) {
        expect(btn.type).toBe('button');
        expect(btn.getAttribute('aria-label')).toBeTruthy();
      }

      scatterButtons[0].dispatchEvent(new FocusEvent('focus'));
      fixture.detectChanges();
      const readout = el.querySelector<HTMLElement>('[data-testid="calibration-selected-point"]');
      expect(readout).toBeTruthy();
      expect(readout?.textContent).toContain('Ponto selecionado');
      expect(scatterButtons[0].getAttribute('aria-pressed')).toBe('true');
    });
  });

  describe('Requirement 4: AudioPlayerBar focus restoration and ArkheLiveAnnouncerService', () => {
    it('moves focus to Stop on play, restores focus to triggering Play button on stop/end, and announces discrete states', async () => {
      vi.useFakeTimers();
      const announceSpy = vi.fn().mockResolvedValue(undefined);
      await TestBed.configureTestingModule({
        imports: [AudioPlayerBar],
        providers: [
          {
            provide: LiveAnnouncer,
            useValue: { announce: announceSpy, clear: vi.fn() },
          },
        ],
      }).compileComponents();

      const audio = TestBed.inject(AudioSynthService);
      vi.spyOn(audio, 'playMelody').mockImplementation((_notes, side) => {
        audio.isPlaying.set(true);
        audio.playingSide.set(side);
      });
      vi.spyOn(audio, 'stop').mockImplementation(() => {
        audio.isPlaying.set(false);
        audio.playingSide.set(null);
        audio.playbackProgress.set(0);
      });

      const fixture = TestBed.createComponent(AudioPlayerBar);
      document.body.appendChild(fixture.nativeElement);
      try {
        fixture.detectChanges();
        const el = fixture.nativeElement as HTMLElement;

        // Live region wraps STATUS readout and excludes percentage progress
        const statusRegion = el.querySelector<HTMLElement>('[role="status"][aria-live="polite"]');
        expect(statusRegion).toBeTruthy();
        expect(statusRegion?.textContent).toContain('STATUS');
        expect(statusRegion?.textContent).not.toContain('%');

        const playABtn = Array.from(el.querySelectorAll<HTMLButtonElement>('button')).find((b) =>
          b.textContent?.includes('Tocar A'),
        )!;
        expect(playABtn).toBeTruthy();

        playABtn.focus();
        playABtn.click();
        fixture.detectChanges();
        vi.advanceTimersByTime(150);

        const stopBtn = Array.from(el.querySelectorAll<HTMLButtonElement>('button')).find((b) =>
          b.textContent?.includes('Parar'),
        )!;
        expect(stopBtn).toBeTruthy();
        expect(document.activeElement).toBe(stopBtn);
        expect(announceSpy).toHaveBeenCalledWith(expect.stringContaining('Reproduzindo Alvo A'), 'polite');

        // Stop restores focus to Play A and announces stopped state
        stopBtn.click();
        fixture.detectChanges();
        await Promise.resolve();
        vi.advanceTimersByTime(150);

        expect(document.activeElement).toBe(playABtn);
        expect(announceSpy).toHaveBeenCalledWith('Reprodução interrompida.', 'polite');

        // Natural playback end also restores focus to Play A
        playABtn.click();
        fixture.detectChanges();
        vi.advanceTimersByTime(150);

        audio.stop();
        fixture.detectChanges();
        await Promise.resolve();
        vi.advanceTimersByTime(150);

        expect(document.activeElement).toBe(playABtn);
        expect(TestBed.inject(ArkheLiveAnnouncerService).getLastAnnouncement()).toBe('Reprodução interrompida.');
      } finally {
        vi.useRealTimers();
        fixture.nativeElement.remove();
      }
    });
  });

  describe('Requirement 5: PianoRollView Target B and MelodicContourD3 token contrast', () => {
    it('renders inactive Target B notes with semantic note-target-b contrast tokens', async () => {
      await TestBed.configureTestingModule({ imports: [PianoRollView] }).compileComponents();
      const fixture = TestBed.createComponent(PianoRollView);
      fixture.detectChanges();

      const el = fixture.nativeElement as HTMLElement;
      const targetBNotes = Array.from(el.querySelectorAll<HTMLElement>('div[title*="tempos"]')).filter(
        (node) =>
          node.className.includes('--arkhe-note-target-b-bg') &&
          node.className.includes('--arkhe-note-target-b-fg'),
      );
      expect(targetBNotes.length).toBeGreaterThan(0);
      expect(el.querySelectorAll('div.bg-rose-500\\/85').length).toBe(0);
    });

    it('renders MelodicContourD3 axis ticks and .domain strokes with high-contrast token colors', async () => {
      await TestBed.configureTestingModule({ imports: [MelodicContourD3] }).compileComponents();
      const fixture = TestBed.createComponent(MelodicContourD3);
      fixture.detectChanges();
      await fixture.whenStable();
      fixture.detectChanges();

      const svg = (fixture.nativeElement as HTMLElement).querySelector('svg')!;
      const domains = Array.from(svg.querySelectorAll('.domain'));
      expect(domains.length).toBe(2);
      for (const domain of domains) {
        expect(domain.getAttribute('stroke')).toContain('--arkhe-chart-axis-stroke');
        expect(domain.parentElement?.getAttribute('color')).toContain('--arkhe-chart-tick-text');
      }
    });
  });

  describe('Requirement 6: SmithWatermanView 24x24 target size and Header 320px reflow', () => {
    it('applies min-w-6 min-h-6 to every interactive role="gridcell" in SmithWatermanView', async () => {
      await TestBed.configureTestingModule({ imports: [SmithWatermanView] }).compileComponents();
      const fixture = TestBed.createComponent(SmithWatermanView);
      fixture.detectChanges();

      const cells = Array.from(
        (fixture.nativeElement as HTMLElement).querySelectorAll<HTMLTableCellElement>('td[role="gridcell"]'),
      );
      expect(cells.length).toBeGreaterThan(0);
      for (const cell of cells) {
        expect(cell.classList.contains('min-w-6')).toBe(true);
        expect(cell.classList.contains('min-h-6')).toBe(true);
      }
    });

    it('uses min-h-16 flex-wrap gap-2 py-2 and melodic-sticky-header in Header', async () => {
      await TestBed.configureTestingModule({ imports: [Header] }).compileComponents();
      const fixture = TestBed.createComponent(Header);
      fixture.detectChanges();

      const el = fixture.nativeElement as HTMLElement;
      const header = el.querySelector('header')!;
      expect(header.classList.contains('melodic-sticky-header')).toBe(true);

      const container = header.firstElementChild as HTMLElement;
      expect(container.classList.contains('min-h-16')).toBe(true);
      expect(container.classList.contains('flex-wrap')).toBe(true);
      expect(container.classList.contains('gap-2')).toBe(true);
      expect(container.classList.contains('py-2')).toBe(true);
      expect(container.classList.contains('h-16')).toBe(false);
    });
  });
});
