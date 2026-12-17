import { ChangeDetectionStrategy, Component, computed, inject, signal } from '@angular/core';
import { MatIconModule } from '@angular/material/icon';
import { MatTabsModule } from '@angular/material/tabs';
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
import { NativeDialogRef, NativeDialogService } from './shared/accessible-dialog';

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
    MatTabsModule,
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
  ],
  templateUrl: './app.html',
  styleUrl: './app.css',
})
export class App {
  readonly pipeline = inject(PipelineService);
  readonly i18n = inject(I18nService);
  private readonly dialog = inject(NativeDialogService);

  readonly tabOrder = ['workbench', 'calibration', 'report', 'cases', 'youtube'] as const;
  readonly activeTab = signal<'workbench' | 'calibration' | 'report' | 'cases' | 'youtube'>('workbench');
  readonly activeTabIndex = computed(() => this.tabOrder.indexOf(this.activeTab()));
  private readonly deferRetryAttempts = signal<Record<DeferredPanelKey, number>>({
    contour: 0,
    'smith-waterman': 0,
    'youtube-workbench': 0,
    calibration: 0,
    report: 0,
    'youtube-tab': 0,
  });

  deferAttempt(panel: DeferredPanelKey): number {
    return this.deferRetryAttempts()[panel];
  }

  retryDeferredPanel(panel: DeferredPanelKey): void {
    this.deferRetryAttempts.update((current) => ({
      ...current,
      [panel]: current[panel] + 1,
    }));
  }

  onTabIndexChange(index: number): void {
    const nextTab = this.tabOrder[index];
    if (nextTab) {
      this.activeTab.set(nextTab);
    }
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
