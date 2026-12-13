import { ChangeDetectionStrategy, Component, EnvironmentInjector, inject, signal } from '@angular/core';
import type { DialogRef } from '@angular/cdk/dialog';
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
  ],
  templateUrl: './app.html',
  styleUrl: './app.css',
})
export class App {
  readonly pipeline = inject(PipelineService);
  readonly i18n = inject(I18nService);
  private readonly environmentInjector = inject(EnvironmentInjector);

  readonly activeTab = signal<'workbench' | 'calibration' | 'report' | 'cases' | 'youtube'>('workbench');

  async openScriptModal(): Promise<DialogRef<void, unknown>> {
    const [{ openLazyDialog }, { ScriptViewerModal, SCRIPT_VIEWER_DIALOG_TITLE_ID }] = await Promise.all([
      import('./shared/lazy-dialog-launcher'),
      import('./components/script-viewer-modal'),
    ]);
    return openLazyDialog(this.environmentInjector, ScriptViewerModal, {
      ariaLabelledBy: SCRIPT_VIEWER_DIALOG_TITLE_ID,
      maxWidth: '66rem',
    });
  }

  async openCustomModal(): Promise<DialogRef<void, unknown>> {
    const [{ openLazyDialog }, { CustomBenchmarkModal, CUSTOM_BENCHMARK_DIALOG_TITLE_ID }] = await Promise.all([
      import('./shared/lazy-dialog-launcher'),
      import('./components/custom-benchmark-modal'),
    ]);
    return openLazyDialog(this.environmentInjector, CustomBenchmarkModal, {
      ariaLabelledBy: CUSTOM_BENCHMARK_DIALOG_TITLE_ID,
      maxWidth: '44rem',
    });
  }

  activePreset() {
    return (
      this.pipeline.presets().find((p) => p.id === this.pipeline.activePresetId()) ||
      this.pipeline.presets()[0]
    );
  }
}
