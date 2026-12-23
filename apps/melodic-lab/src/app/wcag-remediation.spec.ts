import { DeferBlockState, TestBed } from '@angular/core/testing';
import { vi } from 'vitest';
import { App } from './app';
import { AudioPlayerBar } from './components/audio-player-bar';
import { CalibrationView } from './components/calibration-view';
import { CustomBenchmarkModal } from './components/custom-benchmark-modal';
import { Header } from './components/header';
import { MediaIntakeCard } from './components/media-intake-card';
import { MelodicContourD3 } from './components/melodic-contour-d3';
import { PianoRollView } from './components/piano-roll-view';
import { PipelineStepper } from './components/pipeline-stepper';
import { ReportExportView } from './components/report-export-view';
import { ScriptViewerModal } from './components/script-viewer-modal';
import { SmithWatermanView } from './components/smith-waterman-view';
import { YoutubeMusicExplorer } from './components/youtube-music-explorer';
import { AudioSynthService } from './services/audio-synth.service';
import { CONTROL_BUTTON_A11Y_CONTRACT } from './shared/accessible-control-button';
import { NativeDialogRef } from './shared/accessible-dialog';
import { AccessibleSelect, AccessibleTextInput } from './shared/accessible-form-controls';
import { AsyncStatusBanner, DeferredPanelError } from './shared/async-state-primitives';
import {
  WCAG_TOKEN_CONTRACT,
  expectAccessibleAmberControlBorder,
  expectContrastTokenClasses,
  expectMelodicControlBorder,
  expectMinTargetSizeClasses,
  expectSvgAxisTokenAttrs,
} from './testing/wcag-token-contract';

describe('Melodic Lab WCAG 2.2 targeted remediation', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('uses canonical input-border token defaults on AccessibleTextInput and AccessibleSelect without changing public inputs', async () => {
    await TestBed.configureTestingModule({
      imports: [AccessibleTextInput, AccessibleSelect],
    }).compileComponents();

    const textFixture = TestBed.createComponent(AccessibleTextInput);
    textFixture.componentRef.setInput('label', 'Campo de teste');
    textFixture.detectChanges();
    const input = (textFixture.nativeElement as HTMLElement).querySelector('input');
    expectContrastTokenClasses(input, { tokens: ['--arkhe-input-border'] });

    const selectFixture = TestBed.createComponent(AccessibleSelect);
    selectFixture.componentRef.setInput('label', 'Seleção de teste');
    selectFixture.componentRef.setInput('options', [{ value: 'a', label: 'Opção A' }]);
    selectFixture.detectChanges();
    const select = (selectFixture.nativeElement as HTMLElement).querySelector('select');
    expectContrastTokenClasses(select, { tokens: ['--arkhe-input-border'] });
  });

  it('renders 2 sr-only file inputs and 6 token-bordered text inputs with focus-visible outline in CustomBenchmarkModal', async () => {
    await TestBed.configureTestingModule({
      imports: [CustomBenchmarkModal],
      providers: [{ provide: NativeDialogRef, useValue: { close: vi.fn() } }],
    }).compileComponents();

    const fixture = TestBed.createComponent(CustomBenchmarkModal);
    fixture.detectChanges();

    const inputs = Array.from((fixture.nativeElement as HTMLElement).querySelectorAll('input'));
    expect(inputs.length).toBe(8);

    const fileInputs = inputs.filter((input) => input.type === 'file');
    const textInputs = inputs.filter((input) => input.type !== 'file');
    expect(fileInputs.length).toBe(2);
    expect(textInputs.length).toBe(6);

    for (const fileInput of fileInputs) {
      expect(fileInput.classList.contains('sr-only')).toBe(true);
    }

    for (const input of textInputs) {
      expectContrastTokenClasses(input, {
        tokens: ['--arkhe-input-border'],
        requiredClasses: ['focus-visible:outline-2', 'focus-visible:outline-offset-2'],
      });
    }
  });

  it('removes outline-none and applies input-border token with focus-visible outline on YoutubeMusicExplorer search input', async () => {
    await TestBed.configureTestingModule({
      imports: [YoutubeMusicExplorer],
    }).compileComponents();

    const fixture = TestBed.createComponent(YoutubeMusicExplorer);
    fixture.detectChanges();

    const input = (fixture.nativeElement as HTMLElement).querySelector('input');
    expectContrastTokenClasses(input, {
      tokens: ['--arkhe-input-border'],
      requiredClasses: ['focus-visible:outline-2', 'focus-visible:outline-offset-2'],
    });
  });

  it('exposes #codeContainer as a keyboard-focusable labeled region in ScriptViewerModal', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response('def smith_waterman():\n  pass', { status: 200 }));
    await TestBed.configureTestingModule({
      imports: [ScriptViewerModal],
      providers: [{ provide: NativeDialogRef, useValue: { close: vi.fn() } }],
    }).compileComponents();

    const fixture = TestBed.createComponent(ScriptViewerModal);
    fixture.detectChanges();

    const codeRegion = (fixture.nativeElement as HTMLElement).querySelector<HTMLElement>('[role="region"]');
    expect(codeRegion).toBeTruthy();
    expect(codeRegion?.getAttribute('tabindex')).toBe('0');
    expect(codeRegion?.getAttribute('aria-label')).toBeTruthy();
  });

  it('exposes the scrollable JSON preview as a keyboard-focusable labeled region in ReportExportView', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response(JSON.stringify([]), { status: 200, headers: { 'Content-Type': 'application/json' } }),
    );
    await TestBed.configureTestingModule({
      imports: [ReportExportView],
    }).compileComponents();

    const fixture = TestBed.createComponent(ReportExportView);
    fixture.detectChanges();

    const jsonPre = (fixture.nativeElement as HTMLElement).querySelector<HTMLPreElement>('pre[role="region"]');
    expect(jsonPre).toBeTruthy();
    expect(jsonPre?.getAttribute('tabindex')).toBe('0');
    expect(jsonPre?.getAttribute('aria-label')).toBeTruthy();
  });

  it('uses canonical badge accent tokens on threshold badge and native scatter buttons with inline caption in CalibrationView', async () => {
    await TestBed.configureTestingModule({
      imports: [CalibrationView],
    }).compileComponents();

    const fixture = TestBed.createComponent(CalibrationView);
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const badge =
      Array.from(el.querySelectorAll('span')).find((span) =>
        span.className.includes(WCAG_TOKEN_CONTRACT['--arkhe-badge-accent-bg'].cssVar),
      ) ?? null;
    expectContrastTokenClasses(badge, {
      tokens: ['--arkhe-badge-accent-bg', '--arkhe-badge-accent-fg'],
    });
    const legacyAccentBadgeSelector = `span.${['bg', 'purple', '500'].join('-')}.text-white`;
    expect(el.querySelector(legacyAccentBadgeSelector)).toBeNull();

    const scatterButtons = Array.from(
      el.querySelectorAll<HTMLButtonElement>('button[type="button"][aria-pressed]'),
    );
    expect(scatterButtons.length).toBeGreaterThan(0);
    for (const btn of scatterButtons) {
      expect(btn.getAttribute('aria-label')).toBeTruthy();
    }

    scatterButtons[0].click();
    fixture.detectChanges();
    expect(scatterButtons[0].getAttribute('aria-pressed')).toBe('true');

    const caption = el.querySelector('[data-testid="calibration-selected-point"]');
    expect(caption?.textContent).toContain('Ponto selecionado:');
    expect(caption?.textContent).toContain('%');
  });

  it('shifts focus to Stop on Play, restores focus to triggering Play on Stop, and keeps progress outside polite status live region in AudioPlayerBar', async () => {
    await TestBed.configureTestingModule({
      imports: [AudioPlayerBar],
    }).compileComponents();

    const audio = TestBed.inject(AudioSynthService);
    vi.spyOn(audio, 'playMelody').mockImplementation((_notes, side) => {
      audio.isPlaying.set(true);
      audio.playingSide.set(side);
      audio.playbackProgress.set(42);
    });
    vi.spyOn(audio, 'stop').mockImplementation(() => {
      audio.isPlaying.set(false);
      audio.playingSide.set(null);
      audio.playbackProgress.set(0);
    });

    const fixture = TestBed.createComponent(AudioPlayerBar);
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const statusNode = el.querySelector<HTMLElement>('[role="status"][aria-live="polite"]');
    expect(statusNode).toBeTruthy();
    expect(statusNode?.textContent).toContain('Inativo / Pronto');
    expect(statusNode?.textContent).not.toContain('%');

    const playABtn = fixture.componentInstance.playAButton()?.nativeElement;
    expect(playABtn).toBeTruthy();
    playABtn!.click();
    fixture.detectChanges();

    const stopBtn = fixture.componentInstance.stopButton()?.nativeElement;
    expect(stopBtn).toBeTruthy();
    expect(document.activeElement).toBe(stopBtn);
    expect(statusNode?.textContent).toContain('Reproduzindo');
    expect(statusNode?.textContent).not.toContain('42%');

    stopBtn!.click();
    fixture.detectChanges();

    expect(fixture.componentInstance.stopButton()).toBeUndefined();
    expect(playABtn!.disabled).toBe(false);
    expect(document.activeElement).toBe(playABtn);
    expect(statusNode?.textContent).toContain('Inativo / Pronto');
  });

  it('renders D3 axis tick labels and domain strokes with canonical chart contrast tokens in MelodicContourD3', async () => {
    await TestBed.configureTestingModule({
      imports: [MelodicContourD3],
    }).compileComponents();

    const fixture = TestBed.createComponent(MelodicContourD3);
    fixture.detectChanges();
    await fixture.whenStable();
    fixture.detectChanges();

    const svg = (fixture.nativeElement as HTMLElement).querySelector('svg');
    expectSvgAxisTokenAttrs(svg, { expectedAxisCount: 2 });
  });

  it('renders Target B piano roll notes with canonical target-b contrast tokens', async () => {
    await TestBed.configureTestingModule({
      imports: [PianoRollView],
    }).compileComponents();

    const fixture = TestBed.createComponent(PianoRollView);
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const targetBNotes = Array.from(el.querySelectorAll('div')).filter((node) =>
      node.className.includes(WCAG_TOKEN_CONTRACT['--arkhe-note-target-b-bg'].cssVar),
    );
    expect(targetBNotes.length).toBeGreaterThan(0);
    for (const note of targetBNotes) {
      expectContrastTokenClasses(note, {
        tokens: ['--arkhe-note-target-b-bg', '--arkhe-note-target-b-fg'],
        forbiddenClasses: ['bg-rose-500/85'],
      });
    }
    expect(el.querySelectorAll('.bg-rose-500\\/85').length).toBe(0);
  });

  it('applies min-w-6 and min-h-6 minimum target classes on SmithWatermanView matrix cells', async () => {
    await TestBed.configureTestingModule({
      imports: [SmithWatermanView],
    }).compileComponents();

    const fixture = TestBed.createComponent(SmithWatermanView);
    fixture.detectChanges();

    const cells = Array.from((fixture.nativeElement as HTMLElement).querySelectorAll('td[role="gridcell"]'));
    expect(cells.length).toBeGreaterThan(0);
    for (const cell of cells) {
      expect(cell.classList.contains('min-w-6')).toBe(true);
      expect(cell.classList.contains('min-h-6')).toBe(true);
    }
  });

  it('uses min-h-16 flex-wrap gap-2 py-2 instead of fixed h-16 in Header for 320px reflow', async () => {
    await TestBed.configureTestingModule({
      imports: [Header],
    }).compileComponents();

    const fixture = TestBed.createComponent(Header);
    fixture.detectChanges();

    const innerBar = (fixture.nativeElement as HTMLElement).querySelector('header > div');
    expect(innerBar).toBeTruthy();
    expect(innerBar!.classList.contains('h-16')).toBe(false);
    expect(innerBar!.classList.contains('min-h-16')).toBe(true);
    expect(innerBar!.classList.contains('flex-wrap')).toBe(true);
    expect(innerBar!.classList.contains('gap-2')).toBe(true);
    expect(innerBar!.classList.contains('py-2')).toBe(true);
  });

  it('applies high-contrast control border contract across Melodic Lab dark-theme interactive controls', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(
      new Response('def smith_waterman():\n  pass', { status: 200 }),
    );
    await TestBed.configureTestingModule({
      imports: [App, Header, MelodicContourD3, ScriptViewerModal, CustomBenchmarkModal, YoutubeMusicExplorer],
      providers: [{ provide: NativeDialogRef, useValue: { close: vi.fn() } }],
    }).compileComponents();

    const appFixture = TestBed.createComponent(App);
    appFixture.detectChanges();
    const appEl = appFixture.nativeElement as HTMLElement;

    const customBtn = appEl.querySelector<HTMLButtonElement>(
      'button[aria-label="Abrir Comparador de Entrada Personalizada"]',
    );
    expect(customBtn).toBeTruthy();
    expect(customBtn!.classList.contains('melodic-control-border')).toBe(true);
    expect(customBtn!.className).not.toContain('border-slate-800');
    expect(customBtn!.className).not.toContain('border-slate-700');

    // Switch to Biblioteca de Casos tab and check inactive case preset cards
    appFixture.componentInstance.selectTab('cases');
    await appFixture.componentInstance.pipeline.ensureAllPresetsLoaded();
    appFixture.detectChanges();

    const presetCards = Array.from(
      appEl.querySelectorAll<HTMLButtonElement>('#melodic-tabpanel-cases button[type="button"]'),
    ).filter((btn) => btn.querySelector('h3, h4'));
    const inactivePresetCards = presetCards.filter((btn) => !btn.textContent?.includes('ATIVO'));
    expect(inactivePresetCards.length).toBeGreaterThan(0);
    for (const card of inactivePresetCards) {
      expect(card.classList.contains('melodic-control-border')).toBe(true);
      expect(card.className).not.toContain('border-slate-800');
      expect(card.className).not.toContain('border-slate-700');
    }

    // Header arkhe_pipeline.py and Relatório e Hashes buttons
    const headerFixture = TestBed.createComponent(Header);
    headerFixture.detectChanges();
    const headerEl = headerFixture.nativeElement as HTMLElement;
    const scriptBtn = Array.from(headerEl.querySelectorAll<HTMLButtonElement>('button')).find((b) =>
      b.textContent?.includes('arkhe_pipeline.py'),
    );
    expect(scriptBtn).toBeTruthy();
    expect(scriptBtn!.classList.contains('melodic-control-border')).toBe(true);
    expect(scriptBtn!.className).not.toContain('border-slate-800');
    expect(scriptBtn!.className).not.toContain('border-slate-700');

    const reportBtn =
      Array.from(headerEl.querySelectorAll<HTMLButtonElement>('button')).find((b) =>
        b.textContent?.includes('Relatório e Hashes'),
      ) ?? null;
    expectAccessibleAmberControlBorder(reportBtn, 'Header Relatório e Hashes');

    // YoutubeMusicExplorer pop-up blocked fallback link
    vi.spyOn(window, 'open').mockReturnValue(null);
    const ytFixture = TestBed.createComponent(YoutubeMusicExplorer);
    ytFixture.detectChanges();
    ytFixture.componentInstance.onSearchEnter();
    ytFixture.detectChanges();
    const ytEl = ytFixture.nativeElement as HTMLElement;
    const ytFallbackLink =
      Array.from(ytEl.querySelectorAll<HTMLAnchorElement>('a')).find((a) =>
        a.textContent?.includes('Abrir busca no YT Music'),
      ) ?? null;
    expectAccessibleAmberControlBorder(
      ytFallbackLink,
      'YoutubeMusicExplorer Abrir busca no YT Music',
    );

    // MelodicContourD3 mode toggle group and toggle buttons
    const contourFixture = TestBed.createComponent(MelodicContourD3);
    contourFixture.detectChanges();
    const contourEl = contourFixture.nativeElement as HTMLElement;
    const modeGroup = contourEl.querySelector<HTMLElement>(
      '[role="group"][aria-label="Modo de visualização do contorno"]',
    );
    expect(modeGroup).toBeTruthy();
    expect(modeGroup!.classList.contains('melodic-control-border')).toBe(true);
    expect(modeGroup!.className).not.toContain('border-slate-800');
    expect(modeGroup!.className).not.toContain('border-slate-700');

    const curveBtn = Array.from(contourEl.querySelectorAll<HTMLButtonElement>('button')).find((b) =>
      b.textContent?.includes('Curva em Degrau'),
    );
    expect(curveBtn).toBeTruthy();
    expect(curveBtn!.classList.contains('melodic-control-border')).toBe(true);
    expect(curveBtn!.className).not.toContain('border-slate-700');

    curveBtn!.click();
    contourFixture.detectChanges();
    expect(curveBtn!.classList.contains('border-amber-500')).toBe(true);
    expect(curveBtn!.className).not.toContain('border-amber-500/40');

    const tableToggleBtn = contourEl.querySelector<HTMLButtonElement>(
      'button[aria-controls="melodic-contour-data-table"]',
    );
    expect(tableToggleBtn).toBeTruthy();
    expect(tableToggleBtn!.classList.contains('melodic-control-border')).toBe(true);
    expect(tableToggleBtn!.className).not.toContain('border-slate-700');

    tableToggleBtn!.click();
    contourFixture.detectChanges();
    expect(tableToggleBtn!.classList.contains('border-amber-500')).toBe(true);
    expect(tableToggleBtn!.className).not.toContain('border-amber-500/40');

    // ReportExportView and PreflightVerificationCard buttons
    const reportFixture = TestBed.createComponent(ReportExportView);
    reportFixture.detectChanges();
    await vi.waitFor(() => {
      expect(reportFixture.componentInstance.loadingHistory()).toBe(false);
    });
    reportFixture.detectChanges();
    const reportEl = reportFixture.nativeElement as HTMLElement;
    for (const label of ['Copiar JSON', 'Salvar análise no servidor', 'Atualizar histórico', 'Copiar comando']) {
      const btn = Array.from(reportEl.querySelectorAll<HTMLButtonElement>('button')).find((b) =>
        b.textContent?.includes(label),
      );
      expect(btn, `Expected button "${label}"`).toBeTruthy();
      expect(btn!.classList.contains('melodic-control-border')).toBe(true);
      expect(btn!.className).not.toContain('border-slate-700');
    }
    const downloadJsonBtn = Array.from(reportEl.querySelectorAll<HTMLButtonElement>('button')).find((b) =>
      b.textContent?.includes('Baixar arkhe_report.json'),
    );
    expect(downloadJsonBtn).toBeTruthy();
    expect(downloadJsonBtn!.classList.contains('border-amber-500')).toBe(true);
    expect(downloadJsonBtn!.className).not.toContain('border-amber-500/40');

    // ScriptViewerModal copy button
    const scriptFixture = TestBed.createComponent(ScriptViewerModal);
    scriptFixture.detectChanges();
    const scriptModalEl = scriptFixture.nativeElement as HTMLElement;
    const copyBtn = Array.from(scriptModalEl.querySelectorAll<HTMLButtonElement>('button')).find((b) =>
      b.textContent?.includes('Copiar Script'),
    );
    expect(copyBtn).toBeTruthy();
    expect(copyBtn!.classList.contains('melodic-control-border')).toBe(true);
    expect(copyBtn!.className).not.toContain('border-slate-700');

    // CustomBenchmarkModal cancel button
    const customModalFixture = TestBed.createComponent(CustomBenchmarkModal);
    customModalFixture.detectChanges();
    const customModalEl = customModalFixture.nativeElement as HTMLElement;
    const cancelBtn = Array.from(customModalEl.querySelectorAll<HTMLButtonElement>('button')).find((b) =>
      b.textContent?.trim() === 'Cancelar',
    );
    expect(cancelBtn).toBeTruthy();
    expect(cancelBtn!.classList.contains('melodic-control-border')).toBe(true);
    expect(cancelBtn!.className).not.toContain('border-slate-700');
  });

  it('preserves visible focus indicator on dialog.melodic-dialog fallback focus', async () => {
    const fsModule = 'node:fs';
    const pathModule = 'node:path';
    const { readFileSync } = (await import(/* @vite-ignore */ fsModule)) as {
      readFileSync: (filePath: string, encoding: string) => string;
    };
    const { resolve } = (await import(/* @vite-ignore */ pathModule)) as {
      resolve: (...segments: string[]) => string;
    };
    const cwd = (globalThis as unknown as { process: { cwd: () => string } }).process.cwd();
    const stylesPath = resolve(cwd, 'src/styles.css');
    const css = readFileSync(stylesPath, 'utf-8');

    const dialogBlockMatch = css.match(/dialog\.melodic-dialog\s*,\s*\.melodic-dialog-panel\s*\{([^}]*)\}/);
    expect(dialogBlockMatch).toBeTruthy();
    expect(dialogBlockMatch![1]).not.toMatch(/outline\s*:\s*none/i);

    const focusVisibleMatch = css.match(/dialog\.melodic-dialog:focus-visible\s*\{([^}]*)\}/);
    expect(focusVisibleMatch).toBeTruthy();
    expect(focusVisibleMatch![1]).toContain('--arkhe-a11y-focus-color');
    expect(focusVisibleMatch![1]).toMatch(/outline\s*:/);
  });

  it('enforces ArkheControlButtonDirective WCAG 2.2 SC 1.4.11 and SC 2.5.8 host bindings across AudioPlayerBar, PipelineStepper, MediaIntakeCard, ScriptViewerModal, and async retry buttons', async () => {
    const lowContrastBorders = [
      'border-slate-800',
      'border-slate-700',
      'border-amber-500/40',
      'border-rose-500/40',
      'border-purple-500/40',
      'border-emerald-500/40',
    ];

    const expectControlButtonContract = (el: HTMLElement | null, label: string): void => {
      expect(el, `Expected control "${label}" to exist`).toBeTruthy();
      expect(
        el!.classList.contains(CONTROL_BUTTON_A11Y_CONTRACT.borderClass),
        `Expected "${label}" to have ${CONTROL_BUTTON_A11Y_CONTRACT.borderClass}`,
      ).toBe(true);
      expect(
        el!.classList.contains(CONTROL_BUTTON_A11Y_CONTRACT.minWidthClass),
        `Expected "${label}" to have ${CONTROL_BUTTON_A11Y_CONTRACT.minWidthClass}`,
      ).toBe(true);
      expect(
        el!.classList.contains(CONTROL_BUTTON_A11Y_CONTRACT.minHeightClass),
        `Expected "${label}" to have ${CONTROL_BUTTON_A11Y_CONTRACT.minHeightClass}`,
      ).toBe(true);
      for (const forbidden of lowContrastBorders) {
        expect(
          el!.className,
          `Expected "${label}" not to contain low-contrast border "${forbidden}"`,
        ).not.toContain(forbidden);
      }
    };

    vi.spyOn(globalThis, 'fetch').mockRejectedValue(new Error('network error'));

    await TestBed.configureTestingModule({
      imports: [
        AudioPlayerBar,
        PipelineStepper,
        MediaIntakeCard,
        ScriptViewerModal,
        DeferredPanelError,
        AsyncStatusBanner,
      ],
      providers: [{ provide: NativeDialogRef, useValue: { close: vi.fn() } }],
    }).compileComponents();

    // 1. AudioPlayerBar: play, stop, and BPM preset buttons
    const audio = TestBed.inject(AudioSynthService);
    vi.spyOn(audio, 'playMelody').mockImplementation((_notes, side) => {
      audio.isPlaying.set(true);
      audio.playingSide.set(side);
    });
    const audioFixture = TestBed.createComponent(AudioPlayerBar);
    audioFixture.detectChanges();
    const audioEl = audioFixture.nativeElement as HTMLElement;
    const playABtn = audioFixture.componentInstance.playAButton()?.nativeElement ?? null;
    expectControlButtonContract(playABtn, 'AudioPlayerBar Play A');
    expectControlButtonContract(
      audioFixture.componentInstance.playBButton()?.nativeElement ?? null,
      'AudioPlayerBar Play B',
    );
    expectControlButtonContract(
      audioFixture.componentInstance.playBothButton()?.nativeElement ?? null,
      'AudioPlayerBar Play Both',
    );
    expectControlButtonContract(
      audioFixture.componentInstance.playTransposedButton()?.nativeElement ?? null,
      'AudioPlayerBar Play Transposed',
    );
    playABtn!.click();
    audioFixture.detectChanges();
    expectControlButtonContract(
      audioFixture.componentInstance.stopButton()?.nativeElement ?? null,
      'AudioPlayerBar Stop',
    );
    const bpmButtons = Array.from(audioEl.querySelectorAll<HTMLButtonElement>('button')).filter((btn) =>
      /\d+\s+\(/.test(btn.textContent ?? ''),
    );
    expect(bpmButtons.length).toBe(2);
    for (const btn of bpmButtons) {
      expectControlButtonContract(btn, `AudioPlayerBar BPM preset (${btn.textContent?.trim()})`);
    }

    // 2. PipelineStepper: 6 role="tab" buttons
    const stepperFixture = TestBed.createComponent(PipelineStepper);
    stepperFixture.detectChanges();
    const stageTabs = Array.from(
      (stepperFixture.nativeElement as HTMLElement).querySelectorAll<HTMLButtonElement>('button[role="tab"]'),
    );
    expect(stageTabs.length).toBe(6);
    for (const tab of stageTabs) {
      expectControlButtonContract(tab, `PipelineStepper tab ${tab.id}`);
    }

    // 3. MediaIntakeCard: remove audio button, remove MIDI button, low-voicing fallback buttons, cancel button
    const intakeFixture = TestBed.createComponent(MediaIntakeCard);
    intakeFixture.componentRef.setInput('side', 'A');
    intakeFixture.componentRef.setInput('accent', 'amber');
    intakeFixture.componentInstance.media.set({
      kind: 'audio',
      fileName: 'take.wav',
      sha256: 'a'.repeat(64),
      bpm: 120,
      durationSeconds: 4.0,
      voicedFrameRatio: 0.1,
      waveformPeaks: [0.5],
      notes: [{ pitch: 65, pitchName: 'F4', onset: 0, duration: 1, velocity: 90 }],
    });
    intakeFixture.detectChanges();
    const intakeEl = intakeFixture.nativeElement as HTMLElement;
    expectControlButtonContract(
      intakeEl.querySelector<HTMLButtonElement>('button[aria-label="Remover arquivo do Alvo A"]'),
      'MediaIntakeCard remove audio',
    );
    expectControlButtonContract(
      intakeEl.querySelector<HTMLButtonElement>('[data-testid="fallback-manual-notes-btn"]'),
      'MediaIntakeCard fallback manual notes',
    );
    expectControlButtonContract(
      intakeEl.querySelector<HTMLButtonElement>('[data-testid="fallback-copy-cli-btn"]'),
      'MediaIntakeCard fallback copy CLI',
    );

    intakeFixture.componentInstance.media.set({
      kind: 'midi',
      fileName: 'motif.mid',
      sha256: 'b'.repeat(64),
      bpm: 120,
      durationSeconds: 1,
      selectedTrackIndex: 0,
      tracks: [
        {
          index: 0,
          name: 'Vocal',
          notes: [{ pitch: 65, pitchName: 'F4', onset: 0, duration: 1, velocity: 90 }],
          totalNoteCount: 1,
          durationSeconds: 1,
          truncated: false,
        },
      ],
      notes: [{ pitch: 65, pitchName: 'F4', onset: 0, duration: 1, velocity: 90 }],
    });
    intakeFixture.detectChanges();
    expectControlButtonContract(
      intakeEl.querySelector<HTMLButtonElement>('button[aria-label="Remover arquivo MIDI do Alvo A"]'),
      'MediaIntakeCard remove MIDI',
    );

    // 4. ScriptViewerModal: function jump chips and retry button on load error
    const scriptFixture = TestBed.createComponent(ScriptViewerModal);
    scriptFixture.detectChanges();
    await vi.waitFor(() => {
      expect(scriptFixture.componentInstance.loadError()).toBeTruthy();
    });
    scriptFixture.detectChanges();
    const scriptEl = scriptFixture.nativeElement as HTMLElement;
    const jumpChips = Array.from(scriptEl.querySelectorAll<HTMLButtonElement>('button')).filter((btn) =>
      btn.textContent?.trim().endsWith('()'),
    );
    expect(jumpChips.length).toBe(6);
    for (const chip of jumpChips) {
      expectControlButtonContract(chip, `ScriptViewerModal chip ${chip.textContent?.trim()}`);
    }
    const scriptRetryBtn = Array.from(scriptEl.querySelectorAll<HTMLButtonElement>('button')).find((btn) =>
      btn.textContent?.includes('Tentar novamente'),
    );
    expectControlButtonContract(scriptRetryBtn ?? null, 'ScriptViewerModal retry');

    // 5. Async state primitives: DeferredPanelError and AsyncStatusBanner retry buttons
    const errFixture = TestBed.createComponent(DeferredPanelError);
    errFixture.componentRef.setInput('title', 'Erro de teste');
    errFixture.detectChanges();
    expectControlButtonContract(
      (errFixture.nativeElement as HTMLElement).querySelector<HTMLButtonElement>('button'),
      'DeferredPanelError retry',
    );

    const bannerFixture = TestBed.createComponent(AsyncStatusBanner);
    bannerFixture.componentRef.setInput('state', {
      tone: 'error',
      message: 'Falha de rede',
      retryable: true,
    });
    bannerFixture.detectChanges();
    expectControlButtonContract(
      (bannerFixture.nativeElement as HTMLElement).querySelector<HTMLButtonElement>('button'),
      'AsyncStatusBanner retry',
    );
  });

  it('enforces melodic-control-border (>= 3:1) and >= 24px target size classes on stepper, audio player, calibration, media intake, and script modal buttons', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response('', { status: 500 }));
    await TestBed.configureTestingModule({
      imports: [
        App,
        PipelineStepper,
        AudioPlayerBar,
        CalibrationView,
        MediaIntakeCard,
        ScriptViewerModal,
      ],
      providers: [{ provide: NativeDialogRef, useValue: { close: vi.fn() } }],
    }).compileComponents();

    // 1. PipelineStepper: all 6 stage tabs use melodic-control-border when inactive
    const stepperFixture = TestBed.createComponent(PipelineStepper);
    stepperFixture.detectChanges();
    const stepperEl = stepperFixture.nativeElement as HTMLElement;
    const stageTabs = Array.from(stepperEl.querySelectorAll<HTMLButtonElement>('button[role="tab"]'));
    expect(stageTabs.length).toBe(6);
    for (const tab of stageTabs.filter((btn) => btn.getAttribute('aria-selected') === 'false')) {
      expectMelodicControlBorder(tab, `PipelineStepper tab ${tab.id}`);
    }
    stepperFixture.componentInstance.selectedStage.set(1);
    stepperFixture.detectChanges();
    const stage5Tab = stepperEl.querySelector<HTMLButtonElement>('#pipeline-stage-tab-5');
    expectMelodicControlBorder(stage5Tab, 'PipelineStepper tab #pipeline-stage-tab-5');

    // 2. AudioPlayerBar: play/stop controls + BPM presets (>= 3:1 border & >= 24px target height)
    const audioFixture = TestBed.createComponent(AudioPlayerBar);
    const audioSynth = TestBed.inject(AudioSynthService);
    audioFixture.detectChanges();
    audioSynth.isPlaying.set(true);
    audioFixture.detectChanges();
    const audioEl = audioFixture.nativeElement as HTMLElement;
    expectMelodicControlBorder(
      audioFixture.componentInstance.playAButton()?.nativeElement ?? null,
      'AudioPlayerBar Play A',
    );
    expectMelodicControlBorder(
      audioFixture.componentInstance.playBButton()?.nativeElement ?? null,
      'AudioPlayerBar Play B',
    );
    expectMelodicControlBorder(
      audioFixture.componentInstance.playBothButton()?.nativeElement ?? null,
      'AudioPlayerBar Play Both',
    );
    expectMelodicControlBorder(
      audioFixture.componentInstance.playTransposedButton()?.nativeElement ?? null,
      'AudioPlayerBar Play Transposed',
    );
    expectMelodicControlBorder(
      audioFixture.componentInstance.stopButton()?.nativeElement ?? null,
      'AudioPlayerBar Stop',
    );
    audioSynth.isPlaying.set(false);
    audioFixture.detectChanges();

    const presetButtons = Array.from(audioEl.querySelectorAll<HTMLButtonElement>('button[title*="BPM ("]'));
    expect(presetButtons.length).toBe(2);
    for (const presetBtn of presetButtons) {
      expectMelodicControlBorder(presetBtn, 'AudioPlayerBar BPM preset');
      expectMinTargetSizeClasses(presetBtn, 'height', 'AudioPlayerBar BPM preset');
    }
    // Toggle BPM to Target B so both active and inactive states of preset B are verified
    audioFixture.componentInstance.setBpm(audioFixture.componentInstance.targetB().bpm);
    audioFixture.detectChanges();
    for (const presetBtn of presetButtons) {
      expectMelodicControlBorder(presetBtn, 'AudioPlayerBar BPM preset (active B)');
    }

    // 3. CalibrationView: prev/next benchmark navigation buttons
    const calFixture = TestBed.createComponent(CalibrationView);
    calFixture.detectChanges();
    const calEl = calFixture.nativeElement as HTMLElement;
    expectMelodicControlBorder(
      calEl.querySelector('[data-testid="calibration-prev-point"]'),
      'CalibrationView prev point',
    );
    expectMelodicControlBorder(
      calEl.querySelector('[data-testid="calibration-next-point"]'),
      'CalibrationView next point',
    );

    // 4. MediaIntakeCard: ingesting cancel, audio Trocar/remove/fallback, MIDI Trocar/remove
    const mediaFixture = TestBed.createComponent(MediaIntakeCard);
    mediaFixture.componentRef.setInput('side', 'A');
    mediaFixture.componentInstance.isIngesting.set(true);
    mediaFixture.detectChanges();
    const mediaEl = mediaFixture.nativeElement as HTMLElement;
    expectMelodicControlBorder(
      mediaEl.querySelector('[data-testid="cancel-ingestion-btn"]'),
      'MediaIntakeCard cancel ingestion',
    );

    mediaFixture.componentInstance.isIngesting.set(false);
    mediaFixture.componentInstance.media.set({
      kind: 'audio',
      fileName: 'alvo-a.wav',
      sha256: 'a'.repeat(64),
      bpm: 120,
      durationSeconds: 12.5,
      voicedFrameRatio: 0.1,
      waveformPeaks: [0.2, 0.5, 0.8],
      notes: [{ onset: 0, duration: 1, pitch: 65, pitchName: 'F4' }],
    });
    mediaFixture.detectChanges();
    const audioReplaceLabel = Array.from(mediaEl.querySelectorAll('label')).find(
      (label) => label.textContent?.trim() === 'Trocar',
    ) ?? null;
    expectMelodicControlBorder(audioReplaceLabel, 'MediaIntakeCard audio Trocar');
    const audioRemoveBtn = mediaEl.querySelector<HTMLButtonElement>('button[aria-label="Remover arquivo do Alvo A"]');
    expectMinTargetSizeClasses(audioRemoveBtn, 'square', 'MediaIntakeCard audio remove');
    expectMelodicControlBorder(
      mediaEl.querySelector('[data-testid="fallback-manual-notes-btn"]'),
      'MediaIntakeCard fallback manual notes',
    );
    expectMelodicControlBorder(
      mediaEl.querySelector('[data-testid="fallback-copy-cli-btn"]'),
      'MediaIntakeCard fallback copy CLI',
    );

    mediaFixture.componentInstance.media.set({
      kind: 'midi',
      fileName: 'alvo-a.mid',
      sha256: 'b'.repeat(64),
      bpm: 120,
      durationSeconds: 4.0,
      selectedTrackIndex: 0,
      tracks: [
        {
          index: 0,
          name: 'Lead',
          truncated: false,
          totalNoteCount: 1,
          durationSeconds: 4.0,
          notes: [{ onset: 0, duration: 1, pitch: 65, pitchName: 'F4' }],
        },
      ],
      notes: [{ onset: 0, duration: 1, pitch: 65, pitchName: 'F4' }],
    });
    mediaFixture.detectChanges();
    const midiReplaceLabel = Array.from(mediaEl.querySelectorAll('label')).find(
      (label) => label.textContent?.trim() === 'Trocar',
    ) ?? null;
    expectMelodicControlBorder(midiReplaceLabel, 'MediaIntakeCard MIDI Trocar');
    const midiRemoveBtn = mediaEl.querySelector<HTMLButtonElement>(
      'button[aria-label="Remover arquivo MIDI do Alvo A"]',
    );
    expectMinTargetSizeClasses(midiRemoveBtn, 'square', 'MediaIntakeCard MIDI remove');

    // 5. ScriptViewerModal: function jump chips (>= 24px height) & error retry button (>= 3:1 border)
    const scriptFixture = TestBed.createComponent(ScriptViewerModal);
    scriptFixture.detectChanges();
    await vi.waitFor(() => {
      expect(scriptFixture.componentInstance.loadError()).toBeTruthy();
    });
    scriptFixture.detectChanges();
    const scriptEl = scriptFixture.nativeElement as HTMLElement;
    const jumpButtons = Array.from(
      scriptEl.querySelectorAll<HTMLButtonElement>('button[aria-label^="Ir para a função "]'),
    );
    expect(jumpButtons.length).toBeGreaterThan(0);
    for (const jumpBtn of jumpButtons) {
      expectMinTargetSizeClasses(jumpBtn, 'height', `ScriptViewerModal jump ${jumpBtn.textContent}`);
    }
    const scriptRetryBtn =
      Array.from(scriptEl.querySelectorAll<HTMLButtonElement>('button')).find(
        (b) => b.textContent?.trim() === 'Tentar novamente',
      ) ?? null;
    expectMelodicControlBorder(scriptRetryBtn, 'ScriptViewerModal retry');

    // 6. App error/retry buttons across tabs and @defer @error blocks
    const appFixture = TestBed.createComponent(App);
    appFixture.detectChanges();
    const appEl = appFixture.nativeElement as HTMLElement;

    // Workbench @defer @error blocks (MelodicContourD3 + SmithWatermanView)
    const workbenchDefers = await appFixture.getDeferBlocks();
    for (const block of workbenchDefers) {
      try {
        await block.render(DeferBlockState.Error);
      } catch {
        // Defer blocks without an @error template are skipped; exact reload button count is asserted below.
      }
    }
    appFixture.detectChanges();
    const workbenchReloadBtns = Array.from(appEl.querySelectorAll<HTMLButtonElement>('button')).filter(
      (b) => b.textContent?.trim() === 'Recarregar página',
    );
    expect(workbenchReloadBtns.length).toBe(2);
    for (const btn of workbenchReloadBtns) {
      expectMelodicControlBorder(btn, 'App workbench @error reload');
    }

    // Calibration @defer @error block
    appFixture.componentInstance.selectTab('calibration');
    appFixture.detectChanges();
    const calDefers = await appFixture.getDeferBlocks();
    for (const block of calDefers) {
      await block.render(DeferBlockState.Error);
    }
    appFixture.detectChanges();
    const calReloadBtn =
      Array.from(appEl.querySelectorAll<HTMLButtonElement>('button')).find(
        (b) => b.textContent?.trim() === 'Recarregar página',
      ) ?? null;
    expectMelodicControlBorder(calReloadBtn, 'App calibration @error reload');

    // Report @defer @error block
    appFixture.componentInstance.selectTab('report');
    appFixture.detectChanges();
    const reportDefers = await appFixture.getDeferBlocks();
    for (const block of reportDefers) {
      await block.render(DeferBlockState.Error);
    }
    appFixture.detectChanges();
    const reportReloadBtn =
      Array.from(appEl.querySelectorAll<HTMLButtonElement>('button')).find(
        (b) => b.textContent?.trim() === 'Recarregar página',
      ) ?? null;
    expectMelodicControlBorder(reportReloadBtn, 'App report @error reload');

    // Cases presetsLoadError retry button
    appFixture.componentInstance.selectTab('cases');
    appFixture.componentInstance.pipeline.presetsLoadError.set('Falha simulada ao carregar precedentes.');
    appFixture.detectChanges();
    const casesRetryBtn =
      Array.from(appEl.querySelectorAll<HTMLButtonElement>('button')).find(
        (b) => b.textContent?.trim() === 'Tentar novamente',
      ) ?? null;
    expectMelodicControlBorder(casesRetryBtn, 'App cases presetsLoadError retry');

    // YouTube @defer @error block
    appFixture.componentInstance.selectTab('youtube');
    appFixture.detectChanges();
    const youtubeDefers = await appFixture.getDeferBlocks();
    for (const block of youtubeDefers) {
      await block.render(DeferBlockState.Error);
    }
    appFixture.detectChanges();
    const youtubeReloadBtn =
      Array.from(appEl.querySelectorAll<HTMLButtonElement>('button')).find(
        (b) => b.textContent?.trim() === 'Recarregar página',
      ) ?? null;
    expectMelodicControlBorder(youtubeReloadBtn, 'App youtube @error reload');
  });
});
