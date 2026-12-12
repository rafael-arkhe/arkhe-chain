import { ChangeDetectionStrategy, Component, inject, signal } from '@angular/core';
import { Dialog, DialogModule, DialogRef } from '@angular/cdk/dialog';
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
import { createAccessibleDialogConfig } from './shared/accessible-dialog';

@Component({
  selector: 'app-root',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [
    DialogModule,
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
  ],
  templateUrl: './app.html',
  styleUrl: './app.css',
})
export class App {
  readonly pipeline = inject(PipelineService);
  readonly i18n = inject(I18nService);
  private readonly dialog = inject(Dialog);

  readonly activeTab = signal<'workbench' | 'calibration' | 'report' | 'cases' | 'youtube'>('workbench');

  async openScriptModal(): Promise<DialogRef<void, unknown>> {
    const { ScriptViewerModal, SCRIPT_VIEWER_DIALOG_TITLE_ID } = await import(
      './components/script-viewer-modal'
    );
    return this.dialog.open<void>(
      ScriptViewerModal,
      createAccessibleDialogConfig({
        ariaLabelledBy: SCRIPT_VIEWER_DIALOG_TITLE_ID,
        maxWidth: '66rem',
      }),
    );
  }

  async openCustomModal(): Promise<DialogRef<void, unknown>> {
    const { CustomBenchmarkModal, CUSTOM_BENCHMARK_DIALOG_TITLE_ID } = await import(
      './components/custom-benchmark-modal'
    );
    return this.dialog.open<void>(
      CustomBenchmarkModal,
      createAccessibleDialogConfig({
        ariaLabelledBy: CUSTOM_BENCHMARK_DIALOG_TITLE_ID,
        maxWidth: '44rem',
      }),
    );
  }

  activePreset() {
    return (
      this.pipeline.presets().find((p) => p.id === this.pipeline.activePresetId()) ||
      this.pipeline.presets()[0]
    );
  }
}
