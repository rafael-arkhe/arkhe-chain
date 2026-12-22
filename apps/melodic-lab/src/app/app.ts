import { ChangeDetectionStrategy, Component, ElementRef, afterNextRender, computed, inject, signal, viewChildren } from '@angular/core';
import { MatIconModule } from '@angular/material/icon';
import { Header } from './components/header';
import { CaseHero } from './components/case-hero';
import { PipelineStepper } from './components/pipeline-stepper';
import { AudioPlayerBar } from './components/audio-player-bar';
import { PianoRollView } from './components/piano-roll-view';
import { MelodicContourD3 } from './components/melodic-contour-d3';
import { SmithWatermanView } from './components/smith-waterman-view';
import { IntervalAlignmentView } from './components/interval-alignment-view';
import { CalibrationView } from './components/calibration-view';
import { ReportExportView } from './components/report-export-view';
import { YoutubeMusicExplorer } from './components/youtube-music-explorer';
import { PipelineService } from './services/pipeline.service';
import { I18nService } from './services/i18n.service';
import { ArkheControlButtonDirective } from './shared/accessible-control-button';
import { NativeDialogRef, NativeDialogService } from './shared/accessible-dialog';

export type MelodicTabKey = 'workbench' | 'calibration' | 'report' | 'cases' | 'youtube';

export type DeferredPanelKey =
  | 'contour'
  | 'smith-waterman'
  | 'youtube-workbench'
  | 'calibration'
  | 'report'
  | 'youtube-tab';

@Component({
  selector: 'app-root',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [
    MatIconModule,
    Header,
    CaseHero,
    PipelineStepper,
    AudioPlayerBar,
    PianoRollView,
    MelodicContourD3,
    SmithWatermanView,
    IntervalAlignmentView,
    CalibrationView,
    ReportExportView,
    YoutubeMusicExplorer,
    ArkheControlButtonDirective,
  ],
  templateUrl: './app.html',
  styleUrl: './app.css',
})
export class App {
  readonly pipeline = inject(PipelineService);
  readonly i18n = inject(I18nService);
  private readonly dialog = inject(NativeDialogService);
  private readonly tabButtons = viewChildren<ElementRef<HTMLButtonElement>>('tabButton');

  readonly tabOrder: readonly MelodicTabKey[] = ['workbench', 'calibration', 'report', 'cases', 'youtube'];
  readonly activeTab = signal<MelodicTabKey>('workbench');
  readonly activeTabIndex = computed(() => this.tabOrder.indexOf(this.activeTab()));
  private readonly deferRetryAttempts = signal<Record<DeferredPanelKey, number>>({
    contour: 0,
    'smith-waterman': 0,
    'youtube-workbench': 0,
    calibration: 0,
    report: 0,
    'youtube-tab': 0,
  });

  constructor() {
    afterNextRender(() => {
      void this.pipeline.ensureAllPresetsLoaded();
    });
  }

  deferAttempt(panel: DeferredPanelKey): number {
    return this.deferRetryAttempts()[panel];
  }

  retryDeferredPanel(panel: DeferredPanelKey): void {
    this.deferRetryAttempts.update((current) => ({
      ...current,
      [panel]: current[panel] + 1,
    }));
  }

  selectTab(tab: MelodicTabKey): void {
    this.activeTab.set(tab);
    if (tab === 'cases' || tab === 'calibration' || tab === 'report' || tab === 'youtube') {
      void this.pipeline.ensureAllPresetsLoaded();
    }
  }

  onTabIndexChange(index: number): void {
    const nextTab = this.tabOrder[index];
    if (nextTab) {
      this.selectTab(nextTab);
    }
  }

  onTabKeydown(event: KeyboardEvent, currentIndex: number): void {
    const count = this.tabOrder.length;
    let nextIndex: number | null = null;

    if (event.key === 'ArrowRight') {
      nextIndex = (currentIndex + 1) % count;
    } else if (event.key === 'ArrowLeft') {
      nextIndex = (currentIndex - 1 + count) % count;
    } else if (event.key === 'Home') {
      nextIndex = 0;
    } else if (event.key === 'End') {
      nextIndex = count - 1;
    }

    if (nextIndex === null) {
      return;
    }

    event.preventDefault();
    this.selectTab(this.tabOrder[nextIndex]);
    this.tabButtons()[nextIndex]?.nativeElement.focus();
  }

  selectCasePreset(presetId: string): void {
    void this.pipeline.selectPreset(presetId);
    this.selectTab('workbench');
  }

  async openScriptModal(): Promise<NativeDialogRef<void>> {
    const { ScriptViewerModal, SCRIPT_VIEWER_DIALOG_TITLE_ID } = await import(
      './components/script-viewer-modal'
    );
    return this.dialog.open<typeof ScriptViewerModal.prototype, unknown, void>(
      ScriptViewerModal,
      {
        ariaLabelledBy: SCRIPT_VIEWER_DIALOG_TITLE_ID,
        maxWidth: '66rem',
      },
    );
  }

  async openCustomModal(): Promise<NativeDialogRef<void>> {
    const { CustomBenchmarkModal, CUSTOM_BENCHMARK_DIALOG_TITLE_ID } = await import(
      './components/custom-benchmark-modal'
    );
    return this.dialog.open<typeof CustomBenchmarkModal.prototype, unknown, void>(
      CustomBenchmarkModal,
      {
        ariaLabelledBy: CUSTOM_BENCHMARK_DIALOG_TITLE_ID,
        maxWidth: '58rem',
      },
    );
  }

  reloadPage(): void {
    globalThis.location?.reload();
  }

  activePreset() {
    return (
      this.pipeline.presets().find((p) => p.id === this.pipeline.activePresetId()) ||
      this.pipeline.presets()[0]
    );
  }

  sessionCaseTitle(): string {
    if (this.pipeline.isCustomSession()) {
      return `${this.pipeline.activeTargetA().title} × ${this.pipeline.activeTargetB().title}`;
    }
    return this.activePreset().name;
  }
}
