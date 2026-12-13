import {ChangeDetectionStrategy, Component, computed, input, output} from '@angular/core';
import {MatIconModule} from '@angular/material/icon';
import {PreflightIconName} from '../../icons/preflight-icons';

export type PipelineStepId = 'setup' | 'matrix' | 'solana' | 'export';

export type PipelineStepTone = 'pass' | 'fail' | 'warn' | 'pending';

export interface PipelineStepStatus {
  id: PipelineStepId;
  label: string;
  badge: string;
  tone: PipelineStepTone;
}

@Component({
  selector: 'app-pipeline-rail',
  standalone: true,
  imports: [MatIconModule],
  templateUrl: './pipeline-rail.component.html',
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: {
    class: 'shrink-0 flex lg:h-full'
  }
})
export class PipelineRailComponent {
  readonly activeStep = input.required<PipelineStepId>();
  readonly steps = input.required<PipelineStepStatus[]>();
  readonly artifactName = input.required<string>();
  readonly artifactSha256 = input.required<string>();

  readonly stepSelected = output<PipelineStepId>();

  readonly activeStepIndex = computed(() => {
    const idx = this.steps().findIndex(step => step.id === this.activeStep());
    return idx >= 0 ? idx + 1 : 1;
  });

  readonly shortSha = computed(() => {
    const sha = this.artifactSha256();
    if (!sha || sha.length < 12) return sha || '—';
    return `${sha.slice(0, 4)}...${sha.slice(-4)}`;
  });

  iconFor(step: PipelineStepStatus, isActive: boolean): PreflightIconName {
    if (isActive && step.id === 'matrix') return 'shield';
    if (step.tone === 'pass') return 'check_circle';
    if (step.tone === 'fail') return 'error';
    if (step.tone === 'warn') return 'warning';
    return 'schedule';
  }
}
