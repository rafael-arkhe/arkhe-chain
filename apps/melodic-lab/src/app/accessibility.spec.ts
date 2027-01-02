import { TestBed } from '@angular/core/testing';
import type { ArkheAgiTopBarElement } from '@arkhe/ui/elements';
import { vi } from 'vitest';
import { App } from './app';
import { AudioPlayerBar } from './components/audio-player-bar';
import { CalibrationView } from './components/calibration-view';
import { CaseHero } from './components/case-hero';
import { CUSTOM_BENCHMARK_DIALOG_TITLE_ID, CustomBenchmarkModal } from './components/custom-benchmark-modal';
import { Header } from './components/header';
import { MelodicContourD3 } from './components/melodic-contour-d3';
import { SCRIPT_VIEWER_DIALOG_TITLE_ID, ScriptViewerModal } from './components/script-viewer-modal';
import { SmithWatermanView } from './components/smith-waterman-view';
import { YoutubeMusicExplorer } from './components/youtube-music-explorer';
import { NativeDialogRef, NativeDialogService } from './shared/accessible-dialog';
import { expectLabeledFormControls } from './testing/wcag-token-contract';

describe('Melodic Lab Accessibility', () => {
  beforeAll(() => {
    if (typeof globalThis.IntersectionObserver === 'undefined') {
      (globalThis as unknown as { IntersectionObserver: unknown }).IntersectionObserver = class {
        observe(): void { /* noop */ }
        unobserve(): void { /* noop */ }
        disconnect(): void { /* noop */ }
      };
    }
  });

  afterEach(() => {
    const dialog = TestBed.inject(NativeDialogService, null, { optional: true });
    dialog?.closeAll();
  });

  describe('Native WAI-ARIA tabs navigation', () => {
    it('renders tablist, tabs, linked tabpanel, roving tabindex, and switches tabs via keyboard and selection', async () => {
      await TestBed.configureTestingModule({ imports: [App] }).compileComponents();
      const fixture = TestBed.createComponent(App);
      fixture.detectChanges();
      await fixture.whenStable();
      fixture.detectChanges();

      const el = fixture.nativeElement as HTMLElement;
      const tablist = el.querySelector<HTMLElement>('[role="tablist"]');
      expect(tablist).toBeTruthy();

      const tabs = Array.from(el.querySelectorAll<HTMLElement>('[role="tab"]'));
      expect(tabs.length).toBe(5);
      expect(tabs[0].getAttribute('aria-selected')).toBe('true');
      expect(tabs[0].getAttribute('tabindex')).toBe('0');
      expect(tabs[1].getAttribute('aria-selected')).toBe('false');
      expect(tabs[1].getAttribute('tabindex')).toBe('-1');

      const controlledPanelId = tabs[0].getAttribute('aria-controls');
      expect(controlledPanelId).toBeTruthy();
      const activePanel = el.querySelector<HTMLElement>(`#${controlledPanelId}[role="tabpanel"]`);
      expect(activePanel).toBeTruthy();
      expect(activePanel?.getAttribute('aria-labelledby')).toBe(tabs[0].id);

      // Keyboard navigation: ArrowRight moves focus to second tab, End moves to last, Home moves to first
      tabs[0].focus();
      tabs[0].dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', keyCode: 39, bubbles: true }));
      fixture.detectChanges();
      expect(tabs[1].getAttribute('tabindex')).toBe('0');

      tabs[1].dispatchEvent(new KeyboardEvent('keydown', { key: 'End', keyCode: 35, bubbles: true }));
      fixture.detectChanges();
      expect(tabs[4].getAttribute('tabindex')).toBe('0');

      tabs[4].dispatchEvent(new KeyboardEvent('keydown', { key: 'Home', keyCode: 36, bubbles: true }));
      fixture.detectChanges();
      expect(tabs[0].getAttribute('tabindex')).toBe('0');

      // Clicking second tab updates activeTab signal and links its tabpanel
      tabs[1].click();
      fixture.detectChanges();
      await fixture.whenStable();
      fixture.detectChanges();

      expect(fixture.componentInstance.activeTab()).toBe('calibration');
      expect(tabs[1].getAttribute('aria-selected')).toBe('true');
      const calibrationPanelId = tabs[1].getAttribute('aria-controls');
      expect(calibrationPanelId).toBeTruthy();
      const calibrationPanel = el.querySelector<HTMLElement>(`#${calibrationPanelId}[role="tabpanel"]`);
      expect(calibrationPanel).toBeTruthy();
      expect(calibrationPanel?.getAttribute('aria-labelledby')).toBe(tabs[1].id);
    });
  });

  describe('Native <dialog> modals', () => {
    it('opens CustomBenchmarkModal in native <dialog> with ARIA attributes, Escape dismissal, and focus restoration', async () => {
      await TestBed.configureTestingModule({ imports: [App] }).compileComponents();
      const fixture = TestBed.createComponent(App);
      fixture.detectChanges();

      const opener = (fixture.nativeElement as HTMLElement).querySelector<HTMLButtonElement>(
        'button[aria-label="Abrir Comparador de Entrada Personalizada"]',
      );
      expect(opener).toBeTruthy();
      opener?.focus();
      expect(document.activeElement).toBe(opener);

      const dialogRef = await fixture.componentInstance.openCustomModal();
      fixture.detectChanges();

      const dialog = document.querySelector<HTMLDialogElement>('dialog.melodic-dialog');
      expect(dialog).toBeTruthy();
      expect(dialog?.hasAttribute('open')).toBe(true);
      expect(dialog?.getAttribute('aria-modal')).toBe('true');
      expect(dialog?.getAttribute('aria-labelledby')).toBe(CUSTOM_BENCHMARK_DIALOG_TITLE_ID);

      const title = dialog?.querySelector(`#${CUSTOM_BENCHMARK_DIALOG_TITLE_ID}`);
      expect(title?.textContent).toContain('Comparador Melódico Personalizado');

      const closeBtn = dialog?.querySelector<HTMLButtonElement>(
        'button[aria-label="Fechar comparador melódico personalizado"]',
      );
      expect(closeBtn).toBeTruthy();

      let closed = false;
      dialogRef.closed.subscribe(() => {
        closed = true;
      });

      document.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'Escape', keyCode: 27, bubbles: true }),
      );
      fixture.detectChanges();
      expect(closed).toBe(true);
      expect(document.querySelector('dialog.melodic-dialog')).toBeNull();
      expect(document.activeElement).toBe(opener);
    });

    it('opens ScriptViewerModal in native <dialog> with ARIA attributes, backdrop dismissal, and labeled close button', async () => {
      await TestBed.configureTestingModule({ imports: [App] }).compileComponents();
      const fixture = TestBed.createComponent(App);
      fixture.detectChanges();

      const dialogRef = await fixture.componentInstance.openScriptModal();
      fixture.detectChanges();

      const dialog = document.querySelector<HTMLDialogElement>('dialog.melodic-dialog');
      expect(dialog).toBeTruthy();
      expect(dialog?.hasAttribute('open')).toBe(true);
      expect(dialog?.getAttribute('aria-modal')).toBe('true');
      expect(dialog?.getAttribute('aria-labelledby')).toBe(SCRIPT_VIEWER_DIALOG_TITLE_ID);

      const title = dialog?.querySelector(`#${SCRIPT_VIEWER_DIALOG_TITLE_ID}`);
      expect(title?.textContent).toContain('arkhe_melodic_pipeline.py');

      const closeBtn = dialog?.querySelector<HTMLButtonElement>(
        'button[aria-label="Fechar visualizador do script Python"]',
      );
      expect(closeBtn).toBeTruthy();

      let closed = false;
      dialogRef.closed.subscribe(() => {
        closed = true;
      });
      closeBtn?.click();
      fixture.detectChanges();
      expect(closed).toBe(true);
      expect(document.querySelector('dialog.melodic-dialog')).toBeNull();

      // Re-open and verify backdrop click dismissal
      const dialogRef2 = await fixture.componentInstance.openScriptModal();
      fixture.detectChanges();
      let closedByBackdrop = false;
      dialogRef2.closed.subscribe(() => {
        closedByBackdrop = true;
      });
      const dialog2 = document.querySelector<HTMLDialogElement>('dialog.melodic-dialog');
      dialog2?.dispatchEvent(new MouseEvent('click', { bubbles: true }));
      fixture.detectChanges();
      expect(closedByBackdrop).toBe(true);
      expect(document.querySelector('dialog.melodic-dialog')).toBeNull();
    });

    it('injects NativeDialogRef in ScriptViewerModal and closes on close button click', async () => {
      const closeSpy = vi.fn();
      await TestBed.configureTestingModule({
        imports: [ScriptViewerModal],
        providers: [{ provide: NativeDialogRef, useValue: { close: closeSpy } }],
      }).compileComponents();

      const fixture = TestBed.createComponent(ScriptViewerModal);
      fixture.detectChanges();

      const closeBtn = (fixture.nativeElement as HTMLElement).querySelector<HTMLButtonElement>(
        'button[aria-label="Fechar visualizador do script Python"]',
      );
      closeBtn?.click();
      expect(closeSpy).toHaveBeenCalledTimes(1);
    });
  });

  describe('Shared accessible form controls across all six components', () => {
    it('labels preset select in Header', async () => {
      await TestBed.configureTestingModule({ imports: [Header] }).compileComponents();
      const fixture = TestBed.createComponent(Header);
      fixture.detectChanges();
      expectLabeledFormControls(fixture.nativeElement as HTMLElement, 1);
    });

    it('labels all 8 inputs (2 MIDI file + 6 text) in CustomBenchmarkModal', async () => {
      await TestBed.configureTestingModule({
        imports: [CustomBenchmarkModal],
        providers: [{ provide: NativeDialogRef, useValue: { close: vi.fn() } }],
      }).compileComponents();
      const fixture = TestBed.createComponent(CustomBenchmarkModal);
      fixture.detectChanges();
      expectLabeledFormControls(fixture.nativeElement as HTMLElement, 8);
    });

    it('labels all 4 parameter sliders in SmithWatermanView', async () => {
      await TestBed.configureTestingModule({ imports: [SmithWatermanView] }).compileComponents();
      const fixture = TestBed.createComponent(SmithWatermanView);
      fixture.detectChanges();
      expectLabeledFormControls(fixture.nativeElement as HTMLElement, 4);
    });

    it('labels both calibration sliders and benchmark select in CalibrationView', async () => {
      await TestBed.configureTestingModule({ imports: [CalibrationView] }).compileComponents();
      const fixture = TestBed.createComponent(CalibrationView);
      fixture.detectChanges();
      expectLabeledFormControls(fixture.nativeElement as HTMLElement, 3);
    });

    it('labels tempo slider in AudioPlayerBar', async () => {
      await TestBed.configureTestingModule({ imports: [AudioPlayerBar] }).compileComponents();
      const fixture = TestBed.createComponent(AudioPlayerBar);
      fixture.detectChanges();
      expectLabeledFormControls(fixture.nativeElement as HTMLElement, 1);
    });

    it('labels search input in YoutubeMusicExplorer', async () => {
      await TestBed.configureTestingModule({ imports: [YoutubeMusicExplorer] }).compileComponents();
      const fixture = TestBed.createComponent(YoutubeMusicExplorer);
      fixture.detectChanges();
      expectLabeledFormControls(fixture.nativeElement as HTMLElement, 1);
    });
  });

  describe('MelodicContourD3 accessibility', () => {
    it('adds SVG title, aria-label, contrast-compliant metadata, keyboard focus, and toggleable data table', async () => {
      await TestBed.configureTestingModule({ imports: [MelodicContourD3] }).compileComponents();
      const fixture = TestBed.createComponent(MelodicContourD3);
      fixture.detectChanges();
      await fixture.whenStable();
      fixture.detectChanges();

      const el = fixture.nativeElement as HTMLElement;

      // SVG accessible name and <title>
      const svg = el.querySelector('svg');
      expect(svg).toBeTruthy();
      expect(svg?.getAttribute('role')).toBe('img');
      expect(svg?.getAttribute('aria-label')).toContain('Gráfico de contorno melódico');
      const svgTitle = svg?.querySelector('title');
      expect(svgTitle?.textContent).toContain('Gráfico de contorno melódico');

      // Contrast upgrade: no text-slate-500 on artist/year metadata
      const legendSpans = Array.from(el.querySelectorAll('span')).filter((s) =>
        /\(\s*.*,\s*\d{4}\s*\)/.test(s.textContent ?? ''),
      );
      expect(legendSpans.length).toBe(2);
      for (const span of legendSpans) {
        expect(span.classList.contains('text-slate-400')).toBe(true);
        expect(span.classList.contains('text-slate-500')).toBe(false);
      }

      // Keyboard chart focus and ArrowRight navigation
      const chartRegion = el.querySelector<HTMLElement>('[role="region"][tabindex="0"]');
      expect(chartRegion).toBeTruthy();
      chartRegion?.dispatchEvent(new FocusEvent('focus'));
      fixture.detectChanges();
      expect(fixture.componentInstance.hoveredData()).not.toBeNull();
      const firstBeat = fixture.componentInstance.hoveredData()!.beat;

      chartRegion?.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true }));
      fixture.detectChanges();
      expect(fixture.componentInstance.hoveredData()!.beat).not.toBe(firstBeat);

      // Companion data table toggle
      const toggleBtn = el.querySelector<HTMLButtonElement>(
        'button[aria-controls="melodic-contour-data-table"]',
      );
      expect(toggleBtn).toBeTruthy();
      expect(toggleBtn?.getAttribute('aria-expanded')).toBe('false');
      expect(el.querySelector('#melodic-contour-data-table')).toBeNull();

      toggleBtn?.click();
      fixture.detectChanges();
      expect(toggleBtn?.getAttribute('aria-expanded')).toBe('true');

      const table = el.querySelector('#melodic-contour-data-table table');
      expect(table).toBeTruthy();
      expect(table?.querySelector('caption')?.textContent).toContain('Tabela de contorno melódico');
      const headers = Array.from(table?.querySelectorAll('thead th[scope="col"]') ?? []).map((h) =>
        h.textContent?.trim(),
      );
      expect(headers.length).toBe(4);
      const rows = table?.querySelectorAll('tbody tr') ?? [];
      expect(rows.length).toBe(fixture.componentInstance.contourRows().length);
      expect(rows.length).toBeGreaterThan(0);
    });
  });

  describe('Navigation ARIA tabs and keyboard navigation', () => {
    it('links all five tabs to role="tabpanel" elements with roving tabindex and Arrow/Home/End navigation', async () => {
      await TestBed.configureTestingModule({ imports: [App] }).compileComponents();
      const fixture = TestBed.createComponent(App);
      fixture.detectChanges();

      const el = fixture.nativeElement as HTMLElement;
      const tabs = Array.from(el.querySelectorAll<HTMLButtonElement>('[role="tablist"] [role="tab"]'));
      const expectedTabs = ['workbench', 'calibration', 'report', 'cases', 'youtube'] as const;
      expect(tabs.length).toBe(expectedTabs.length);

      tabs.forEach((tab, index) => {
        const key = expectedTabs[index];
        expect(tab.id).toBe(`melodic-tab-${key}`);
        expect(tab.getAttribute('aria-controls')).toBe(`melodic-tabpanel-${key}`);
        expect(tab.getAttribute('aria-selected')).toBe(index === 0 ? 'true' : 'false');
        expect(tab.getAttribute('tabindex')).toBe(index === 0 ? '0' : '-1');
      });

      let panel = el.querySelector<HTMLElement>('[role="tabpanel"]');
      expect(panel?.id).toBe('melodic-tabpanel-workbench');
      expect(panel?.getAttribute('aria-labelledby')).toBe('melodic-tab-workbench');

      // ArrowRight -> calibration
      tabs[0].focus();
      tabs[0].dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true }));
      fixture.detectChanges();
      expect(fixture.componentInstance.activeTab()).toBe('calibration');
      expect(document.activeElement).toBe(tabs[1]);
      expect(tabs[0].getAttribute('tabindex')).toBe('-1');
      expect(tabs[1].getAttribute('tabindex')).toBe('0');
      panel = el.querySelector<HTMLElement>('[role="tabpanel"]');
      expect(panel?.id).toBe('melodic-tabpanel-calibration');
      expect(panel?.getAttribute('aria-labelledby')).toBe('melodic-tab-calibration');

      // End -> youtube
      tabs[1].dispatchEvent(new KeyboardEvent('keydown', { key: 'End', bubbles: true }));
      fixture.detectChanges();
      expect(fixture.componentInstance.activeTab()).toBe('youtube');
      expect(document.activeElement).toBe(tabs[4]);
      panel = el.querySelector<HTMLElement>('[role="tabpanel"]');
      expect(panel?.id).toBe('melodic-tabpanel-youtube');
      expect(panel?.getAttribute('aria-labelledby')).toBe('melodic-tab-youtube');

      // ArrowLeft -> cases
      tabs[4].dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowLeft', bubbles: true }));
      fixture.detectChanges();
      expect(fixture.componentInstance.activeTab()).toBe('cases');
      expect(document.activeElement).toBe(tabs[3]);
      panel = el.querySelector<HTMLElement>('[role="tabpanel"]');
      expect(panel?.id).toBe('melodic-tabpanel-cases');
      expect(panel?.getAttribute('aria-labelledby')).toBe('melodic-tab-cases');

      // Home -> workbench
      tabs[3].dispatchEvent(new KeyboardEvent('keydown', { key: 'Home', bubbles: true }));
      fixture.detectChanges();
      expect(fixture.componentInstance.activeTab()).toBe('workbench');
      expect(document.activeElement).toBe(tabs[0]);
      panel = el.querySelector<HTMLElement>('[role="tabpanel"]');
      expect(panel?.id).toBe('melodic-tabpanel-workbench');
      expect(panel?.getAttribute('aria-labelledby')).toBe('melodic-tab-workbench');
    });
  });

  describe('AccessibleSelect focus indicator and dark-surface contrast', () => {
    it('renders a high-contrast focus-visible outline without removing focus outline or using weak amber ring', async () => {
      await TestBed.configureTestingModule({ imports: [Header] }).compileComponents();
      const fixture = TestBed.createComponent(Header);
      fixture.detectChanges();

      const select = (fixture.nativeElement as HTMLElement).querySelector<HTMLSelectElement>('select');
      expect(select).toBeTruthy();
      expect(select!.className).not.toContain('focus:outline-none');
      expect(select!.className).not.toContain('focus:ring-amber-500/40');
      expect(select!.className).toContain('focus-visible:');
    });
  });

  describe('SmithWatermanView keyboard grid and traceback accessibility', () => {
    it('supports roving tabindex, arrow/Home/End navigation, Enter pinning, Escape dismissal, and aria-live announcements', async () => {
      await TestBed.configureTestingModule({ imports: [SmithWatermanView] }).compileComponents();
      const fixture = TestBed.createComponent(SmithWatermanView);
      fixture.detectChanges();

      const el = fixture.nativeElement as HTMLElement;
      const grid = el.querySelector<HTMLTableElement>('table[role="grid"]');
      expect(grid).toBeTruthy();

      const allCells = Array.from(el.querySelectorAll<HTMLTableCellElement>('td[role="gridcell"]'));
      expect(allCells.length).toBeGreaterThan(4);

      const tabbableInitially = allCells.filter((cell) => cell.getAttribute('tabindex') === '0');
      expect(tabbableInitially.length).toBe(1);
      expect(tabbableInitially[0].getAttribute('data-row')).toBe('0');
      expect(tabbableInitially[0].getAttribute('data-col')).toBe('0');

      // Focusing active cell opens inspector and updates polite live region
      tabbableInitially[0].dispatchEvent(new FocusEvent('focus'));
      fixture.detectChanges();

      const liveRegion = el.querySelector<HTMLElement>('[data-testid="sw-live-region"]');
      expect(liveRegion?.getAttribute('aria-live')).toBe('polite');
      expect(liveRegion?.textContent).toContain('Célula linha 0, coluna 0');
      expect(el.querySelector('[data-testid="sw-cell-inspector"]')?.textContent).toContain('Célula [0, 0]');

      // ArrowRight moves roving tabindex and focus to (0, 1)
      tabbableInitially[0].dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true }));
      fixture.detectChanges();

      const cell01 = el.querySelector<HTMLTableCellElement>('td[data-row="0"][data-col="1"]');
      expect(cell01?.getAttribute('tabindex')).toBe('0');
      expect(tabbableInitially[0].getAttribute('tabindex')).toBe('-1');
      expect(document.activeElement).toBe(cell01);
      expect(el.querySelector('[data-testid="sw-cell-inspector"]')?.textContent).toContain('Célula [0, 1]');

      // ArrowDown moves to (1, 1)
      cell01?.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowDown', bubbles: true }));
      fixture.detectChanges();

      const cell11 = el.querySelector<HTMLTableCellElement>('td[data-row="1"][data-col="1"]');
      expect(cell11?.getAttribute('tabindex')).toBe('0');
      expect(document.activeElement).toBe(cell11);
      expect(el.querySelector('[data-testid="sw-cell-inspector"]')?.textContent).toContain('Célula [1, 1]');

      // Enter pins the cell so it stays inspected after blur
      cell11?.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
      fixture.detectChanges();
      expect(cell11?.getAttribute('aria-selected')).toBe('true');
      expect(el.querySelector('[data-testid="sw-cell-inspector"]')?.textContent).toContain('Fixada');

      cell11?.dispatchEvent(new FocusEvent('blur'));
      fixture.detectChanges();
      expect(el.querySelector('[data-testid="sw-cell-inspector"]')?.textContent).toContain('Célula [1, 1]');

      // Escape closes/unpins the inspector
      cell11?.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
      fixture.detectChanges();
      expect(cell11?.getAttribute('aria-selected')).toBe('false');
      expect(el.querySelector('[data-testid="sw-cell-inspector"]')).toBeNull();
    });

    it('marks every optimal traceback cell with a non-color visual indicator and programmatic text without low-contrast slate classes', async () => {
      await TestBed.configureTestingModule({ imports: [SmithWatermanView] }).compileComponents();
      const fixture = TestBed.createComponent(SmithWatermanView);
      fixture.detectChanges();

      const el = fixture.nativeElement as HTMLElement;
      const matrix = fixture.componentInstance.pipeline.similarityResult().matrix;

      let traceCellCount = 0;
      matrix.forEach((row, r) => {
        row.forEach((cell, c) => {
          const td = el.querySelector<HTMLTableCellElement>(`td[data-row="${r}"][data-col="${c}"]`);
          expect(td).toBeTruthy();
          if (cell.inTrace) {
            traceCellCount++;
            expect(td!.textContent).toContain('★');
            expect(td!.className).toContain('border-2');
            expect(td!.getAttribute('aria-label')).toContain('caminho ótimo de traceback');
            expect(td!.querySelector('.sr-only')?.textContent).toContain('caminho ótimo de traceback');
          }
        });
      });

      expect(traceCellCount).toBeGreaterThan(0);

      // No low-contrast slate text classes in SmithWatermanView
      const lowContrastNodes = el.querySelectorAll('.text-slate-500, .text-slate-600, .text-slate-700');
      expect(lowContrastNodes.length).toBe(0);
    });
  });

  describe('Sequential heading hierarchy (WCAG 2.2 SC 1.3.1)', () => {
    function assertNoSkippedHeadingLevels(root: HTMLElement, initialLevel = 0): void {
      const headings = Array.from(root.querySelectorAll<HTMLHeadingElement>('h1, h2, h3, h4, h5, h6'));
      let maxSeenLevel = initialLevel;
      for (const heading of headings) {
        const level = Number(heading.tagName.slice(1));
        expect(
          level,
          `Heading <${heading.tagName.toLowerCase()}> ("${heading.textContent?.trim()}") skipped a level after h${maxSeenLevel}`,
        ).toBeLessThanOrEqual(maxSeenLevel + 1);
        if (level > maxSeenLevel) {
          maxSeenLevel = level;
        }
      }
    }

    it('maintains sequential h1 to h2 to h3 heading hierarchy across CaseHero, tab panels, and modals', async () => {
      await TestBed.configureTestingModule({
        imports: [App, CaseHero, ScriptViewerModal, CustomBenchmarkModal],
        providers: [{ provide: NativeDialogRef, useValue: { close: vi.fn() } }],
      }).compileComponents();

      // CaseHero: h1 for case title, h2 for Target A & Target B cards
      const heroFixture = TestBed.createComponent(CaseHero);
      heroFixture.detectChanges();
      const heroEl = heroFixture.nativeElement as HTMLElement;
      expect(heroEl.querySelectorAll('h1').length).toBe(1);
      expect(heroEl.querySelectorAll('h2').length).toBe(2);
      expect(heroEl.querySelectorAll('h3').length).toBe(0);
      assertNoSkippedHeadingLevels(heroEl);

      // App tabs: calibration, cases, and youtube (custom session)
      const appFixture = TestBed.createComponent(App);
      appFixture.detectChanges();
      const appEl = appFixture.nativeElement as HTMLElement;

      // Calibration tab panel
      appFixture.componentInstance.selectTab('calibration');
      appFixture.detectChanges();
      const calibrationPanel = appEl.querySelector<HTMLElement>('#melodic-tabpanel-calibration');
      expect(calibrationPanel).toBeTruthy();
      expect(calibrationPanel!.querySelector('h2')?.textContent).toContain('Pares Empíricos de Benchmark');
      assertNoSkippedHeadingLevels(appEl);

      // Cases tab panel: h2 section heading and h3 preset cards (zero h4)
      await appFixture.componentInstance.pipeline.ensureAllPresetsLoaded();
      appFixture.componentInstance.selectTab('cases');
      appFixture.detectChanges();
      const casesPanel = appEl.querySelector<HTMLElement>('#melodic-tabpanel-cases');
      expect(casesPanel).toBeTruthy();
      expect(casesPanel!.querySelector('h2')?.textContent).toContain('Precedentes Históricos');
      expect(casesPanel!.querySelectorAll('h3').length).toBeGreaterThan(0);
      expect(casesPanel!.querySelectorAll('h4').length).toBe(0);
      assertNoSkippedHeadingLevels(appEl);

      // YouTube tab panel in custom session mode
      const pipeline = appFixture.componentInstance.pipeline;
      const customTargetA = pipeline.createCustomTarget({
        id: 'A',
        title: 'Custom A',
        artist: 'Autor A',
        notes: [
          { pitch: 60, pitchName: 'C4', onset: 0, duration: 0.5 },
          { pitch: 62, pitchName: 'D4', onset: 0.5, duration: 0.5 },
        ],
        bpm: 120,
        inputMode: 'manual',
        source: 'provided_notes',
      });
      const customTargetB = pipeline.createCustomTarget({
        id: 'B',
        title: 'Custom B',
        artist: 'Autor B',
        notes: [
          { pitch: 60, pitchName: 'C4', onset: 0, duration: 0.5 },
          { pitch: 64, pitchName: 'E4', onset: 0.5, duration: 0.5 },
        ],
        bpm: 120,
        inputMode: 'manual',
        source: 'provided_notes',
      });
      pipeline.applyCustomTargets(customTargetA, customTargetB);
      appFixture.componentInstance.selectTab('youtube');
      appFixture.detectChanges();
      const youtubePanel = appEl.querySelector<HTMLElement>('#melodic-tabpanel-youtube');
      expect(youtubePanel).toBeTruthy();
      expect(youtubePanel!.querySelector('h2')?.textContent).toContain('Provas oficiais do YouTube Music');
      assertNoSkippedHeadingLevels(appEl);

      // ScriptViewerModal title renders as h2 with titleId
      vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response('def smith_waterman():\n  pass', { status: 200 }));
      const scriptFixture = TestBed.createComponent(ScriptViewerModal);
      scriptFixture.detectChanges();
      const scriptTitle = (scriptFixture.nativeElement as HTMLElement).querySelector(
        `h2#${SCRIPT_VIEWER_DIALOG_TITLE_ID}`,
      );
      expect(scriptTitle).toBeTruthy();
      expect(scriptTitle?.textContent).toContain('arkhe_melodic_pipeline.py');

      // CustomBenchmarkModal title renders as h2 with titleId
      const customModalFixture = TestBed.createComponent(CustomBenchmarkModal);
      customModalFixture.detectChanges();
      const customTitle = (customModalFixture.nativeElement as HTMLElement).querySelector(
        `h2#${CUSTOM_BENCHMARK_DIALOG_TITLE_ID}`,
      );
      expect(customTitle).toBeTruthy();
      expect(customTitle?.textContent).toContain('Comparador Melódico Personalizado');
    });
  });

  describe('AGI Epistemic Top Bar (@arkhe/ui/elements) in Header', () => {
    it('renders <arkhe-agi-top-bar> in browser-outbound mode with derived fail-closed operational profile and accessible region', async () => {
      await TestBed.configureTestingModule({ imports: [Header] }).compileComponents();
      const fixture = TestBed.createComponent(Header);
      fixture.detectChanges();

      const topBar = (fixture.nativeElement as HTMLElement).querySelector<ArkheAgiTopBarElement>(
        'arkhe-agi-top-bar[data-testid="melodic-agi-top-bar"]',
      );
      expect(topBar).toBeTruthy();
      expect(topBar?.getAttribute('node-mode')).toBe('browser-outbound');
      expect(topBar?.nodeMode).toBe('browser-outbound');
      expect(topBar?.tauState).toBe('HOLD');
      expect(topBar?.freezeGateStatus).toBe('NOT_AUTHORIZED');
      expect(topBar?.bitllmHealth).toBe('OFFLINE');
      expect(topBar?.operationalProfile).toBe('DEGRADED');
      expect(topBar?.isAuthorityLocked).toBe(true);

      const region = topBar?.shadowRoot?.querySelector('section[role="region"]');
      expect(region?.getAttribute('aria-label')).toBe('Barra epistêmica AGI do Melodic Lab');
      expect(region?.getAttribute('data-node-mode')).toBe('browser-outbound');
      expect(region?.getAttribute('data-operational-profile')).toBe('DEGRADED');
      expect(
        topBar?.shadowRoot?.querySelector('[data-testid="agi-top-bar-node-mode"]')?.textContent,
      ).toBe('Browser Node · Somente Saída');
      expect(
        topBar?.shadowRoot?.querySelector('[data-testid="agi-top-bar-operational-profile"]')
          ?.textContent,
      ).toBe('Perfil: DEGRADED');
    });
  });
});
