import {ChangeDetectionStrategy, Component, input, output, signal} from '@angular/core';
import {MatIconModule} from '@angular/material/icon';
import {ArkheLedger} from '../../models/arkhe.types';
import {SampleScenario} from '../../services/sample-ledgers';

@Component({
  selector: 'app-artifact-setup-step',
  standalone: true,
  imports: [MatIconModule],
  templateUrl: './artifact-setup-step.component.html',
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class ArtifactSetupStepComponent {
  readonly scenarios = input.required<SampleScenario[]>();
  readonly selectedScenarioId = input.required<string>();
  readonly ledger = input.required<ArkheLedger>();
  readonly rawJson = input.required<string>();
  readonly jsonError = input.required<string | null>();

  readonly audioAName = input.required<string>();
  readonly audioBName = input.required<string>();
  readonly audioAComputedSha = input.required<string>();
  readonly audioBComputedSha = input.required<string>();
  readonly audioASizeKb = input.required<string>();
  readonly audioBSizeKb = input.required<string>();
  readonly currentlyPlaying = input.required<'A' | 'B' | null>();

  readonly c2paA = input.required<{integrity: string; signature: string; hard_binding: string; trust: string}>();
  readonly c2paB = input.required<{integrity: string; signature: string; hard_binding: string; trust: string}>();

  readonly scenarioSelected = output<string>();
  readonly playAudio = output<'A' | 'B'>();
  readonly uploadAudio = output<{target: 'A' | 'B'; event: Event}>();
  readonly tamperAudio = output<'A' | 'B'>();
  readonly restoreAudio = output<'A' | 'B'>();
  readonly toggleC2paIntegrity = output<'A' | 'B'>();
  readonly toggleC2paTrust = output<'A' | 'B'>();
  readonly toggleTrustPolicy = output<void>();
  readonly jsonChanged = output<string>();
  readonly formatJson = output<void>();
  readonly recalculateHashes = output<void>();
  readonly continueToMatrix = output<void>();

  readonly showJsonEditor = signal(false);

  onJsonInput(event: Event): void {
    const textarea = event.target as HTMLTextAreaElement;
    this.jsonChanged.emit(textarea.value);
  }
}
