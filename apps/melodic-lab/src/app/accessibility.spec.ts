import { TestBed } from '@angular/core/testing';
import { vi } from 'vitest';
import { App } from './app';
import { AudioPlayerBar } from './components/audio-player-bar';
import { CalibrationView } from './components/calibration-view';
import { CUSTOM_BENCHMARK_DIALOG_TITLE_ID, CustomBenchmarkModal } from './components/custom-benchmark-modal';
import { Header } from './components/header';
import { MelodicContourD3 } from './components/melodic-contour-d3';
import { SCRIPT_VIEWER_DIALOG_TITLE_ID, ScriptViewerModal } from './components/script-viewer-modal';
import { SmithWatermanView } from './components/smith-waterman-view';
import { YoutubeMusicExplorer } from './components/youtube-music-explorer';
import { NativeDialogRef, NativeDialogService } from './shared/accessible-dialog';

function assertAllControlsLabeled(root: HTMLElement, expectedCount: number): void {
  const controls = Array.from(root.querySelectorAll<HTMLInputElement | HTMLSelectElement>('input, select'));
  expect(controls.length).toBe(expectedCount);
  for (const control of controls) {
    expect(control.id).toBeTruthy();
    const label = root.querySelector<HTMLLabelElement>(`label[for="${control.id}"]`);
    expect(label, `Missing <label for="${control.id}">`).toBeTruthy();
    expect(label?.textContent?.trim().length).toBeGreaterThan(0);
  }
}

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
      assertAllControlsLabeled(fixture.nativeElement as HTMLElement, 1);
    });

    it('labels all 6 melody inputs in CustomBenchmarkModal', async () => {
      await TestBed.configureTestingModule({
        imports: [CustomBenchmarkModal],
        providers: [{ provide: NativeDialogRef, useValue: { close: vi.fn() } }],
      }).compileComponents();
      const fixture = TestBed.createComponent(CustomBenchmarkModal);
      fixture.detectChanges();
      assertAllControlsLabeled(fixture.nativeElement as HTMLElement, 6);
    });

    it('labels all 4 parameter sliders in SmithWatermanView', async () => {
      await TestBed.configureTestingModule({ imports: [SmithWatermanView] }).compileComponents();
      const fixture = TestBed.createComponent(SmithWatermanView);
      fixture.detectChanges();
      assertAllControlsLabeled(fixture.nativeElement as HTMLElement, 4);
    });

    it('labels both calibration sliders in CalibrationView', async () => {
      await TestBed.configureTestingModule({ imports: [CalibrationView] }).compileComponents();
      const fixture = TestBed.createComponent(CalibrationView);
      fixture.detectChanges();
      assertAllControlsLabeled(fixture.nativeElement as HTMLElement, 2);
    });

    it('labels tempo slider in AudioPlayerBar', async () => {
      await TestBed.configureTestingModule({ imports: [AudioPlayerBar] }).compileComponents();
      const fixture = TestBed.createComponent(AudioPlayerBar);
      fixture.detectChanges();
      assertAllControlsLabeled(fixture.nativeElement as HTMLElement, 1);
    });

    it('labels search input in YoutubeMusicExplorer', async () => {
      await TestBed.configureTestingModule({ imports: [YoutubeMusicExplorer] }).compileComponents();
      const fixture = TestBed.createComponent(YoutubeMusicExplorer);
      fixture.detectChanges();
      assertAllControlsLabeled(fixture.nativeElement as HTMLElement, 1);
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

  describe('AccessibleSelect focus visibility', () => {
    it('renders a high-contrast focus-visible outline without removing focus outline or using weak amber ring', async () => {
      await TestBed.configureTestingModule({ imports: [Header] }).compileComponents();
      const fixture = TestBed.createComponent(Header);
      fixture.detectChanges();

      const select = (fixture.nativeElement as HTMLElement).querySelector<HTMLSelectElement>(
        'select#header-preset-select',
      );
      expect(select).toBeTruthy();
      expect(select?.classList.contains('focus:outline-none')).toBe(false);
      expect(select?.classList.contains('focus:ring-amber-500/40')).toBe(false);
      expect(select?.classList.contains('focus-visible:outline-2')).toBe(true);
      expect(select?.classList.contains('focus-visible:outline-offset-2')).toBe(true);
      expect(select?.classList.contains('focus-visible:outline-amber-400')).toBe(true);
    });
  });

  describe('SmithWatermanView keyboard and non-color traceback accessibility', () => {
    it('wraps every matrix cell in a focusable button that opens the inspector on focus, click, and mouseenter', async () => {
      await TestBed.configureTestingModule({ imports: [SmithWatermanView] }).compileComponents();
      const fixture = TestBed.createComponent(SmithWatermanView);
      fixture.detectChanges();

      const el = fixture.nativeElement as HTMLElement;
      const cells = Array.from(el.querySelectorAll<HTMLTableCellElement>('tbody td'));
      const buttons = Array.from(el.querySelectorAll<HTMLButtonElement>('tbody td > button[type="button"]'));
      expect(cells.length).toBeGreaterThan(0);
      expect(buttons.length).toBe(cells.length);

      // Focus opens inspector
      buttons[0].dispatchEvent(new FocusEvent('focus'));
      fixture.detectChanges();
      expect(fixture.componentInstance.hoveredCell()).not.toBeNull();
      expect(el.textContent).toContain('Célula [0, 0]');

      // Click updates inspector
      const secondButton = buttons[1];
      secondButton.click();
      fixture.detectChanges();
      expect(fixture.componentInstance.hoveredCell()?.r).toBe(0);
      expect(fixture.componentInstance.hoveredCell()?.c).toBe(1);
      expect(el.textContent).toContain('Célula [0, 1]');

      // Mouseenter updates inspector
      const lastButton = buttons[buttons.length - 1];
      lastButton.dispatchEvent(new MouseEvent('mouseenter'));
      fixture.detectChanges();
      expect(fixture.componentInstance.hoveredCell()).not.toBeNull();
      expect(fixture.componentInstance.hoveredCell()?.c).toBeGreaterThan(0);
    });

    it('renders a visible non-color marker, border style, and descriptive aria-label on optimal traceback cells', async () => {
      await TestBed.configureTestingModule({ imports: [SmithWatermanView] }).compileComponents();
      const fixture = TestBed.createComponent(SmithWatermanView);
      fixture.detectChanges();

      const el = fixture.nativeElement as HTMLElement;
      const buttons = Array.from(el.querySelectorAll<HTMLButtonElement>('tbody td > button[type="button"]'));
      const traceButtons = buttons.filter((btn) =>
        btn.getAttribute('aria-label')?.includes('no caminho ótimo de traceback'),
      );
      const nonTraceButtons = buttons.filter((btn) =>
        btn.getAttribute('aria-label')?.includes('fora do caminho ótimo de traceback'),
      );

      expect(traceButtons.length).toBeGreaterThan(0);
      expect(nonTraceButtons.length).toBeGreaterThan(0);
      expect(traceButtons.length + nonTraceButtons.length).toBe(buttons.length);

      for (const btn of traceButtons) {
        expect(btn.textContent).toContain('★');
        expect(btn.classList.contains('border-2')).toBe(true);
        expect(btn.classList.contains('border-emerald-400')).toBe(true);
      }

      for (const btn of nonTraceButtons) {
        expect(btn.textContent).not.toContain('★');
      }
    });
  });
});
