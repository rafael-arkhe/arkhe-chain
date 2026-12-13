import { ChangeDetectionStrategy, Component, ElementRef, inject, signal, viewChildren } from '@angular/core';
import { MatIconModule } from '@angular/material/icon';
import {
  ArkheTabDirective,
  ArkheTabListDirective,
  ArkheTabPanelDirective,
} from '@arkhe/preflight-a11y';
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

@Component({
  selector: 'app-root',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [
    MatIconModule,
    ArkheTabListDirective,
    ArkheTabDirective,
    ArkheTabPanelDirective,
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
  readonly activeTab = signal<(typeof this.tabOrder)[number]>('workbench');
  readonly tabButtons = viewChildren<ElementRef<HTMLButtonElement>>('tabButton');

  onTabKeydown(event: KeyboardEvent, currentTab: (typeof this.tabOrder)[number]): void {
    const currentIndex = this.tabOrder.indexOf(currentTab);
    if (currentIndex === -1) return;

    let nextIndex: number | null = null;
    if (event.key === 'ArrowRight') {
      nextIndex = (currentIndex + 1) % this.tabOrder.length;
    } else if (event.key === 'ArrowLeft') {
      nextIndex = (currentIndex - 1 + this.tabOrder.length) % this.tabOrder.length;
    } else if (event.key === 'Home') {
      nextIndex = 0;
    } else if (event.key === 'End') {
      nextIndex = this.tabOrder.length - 1;
    }

    if (nextIndex === null) return;
    event.preventDefault();
    this.activeTab.set(this.tabOrder[nextIndex]);
    this.tabButtons()[nextIndex]?.nativeElement.focus();
  }

  setActiveTab(tab: string): void {
    if (
      tab === 'workbench' ||
      tab === 'calibration' ||
      tab === 'report' ||
      tab === 'cases' ||
      tab === 'youtube'
    ) {
      this.activeTab.set(tab);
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
        maxWidth: '44rem',
      },
    );
  }

  activePreset() {
    return (
      this.pipeline.presets().find((p) => p.id === this.pipeline.activePresetId()) ||
      this.pipeline.presets()[0]
    );
  }
}
