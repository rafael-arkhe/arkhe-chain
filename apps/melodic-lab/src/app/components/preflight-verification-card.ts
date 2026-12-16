import { ChangeDetectionStrategy, Component, Signal, computed, input, signal } from '@angular/core';
import { MatIconModule } from '@angular/material/icon';
import { MelodicLabIconName } from '../icons/melodic-lab-icons';
import { PipelineReport } from '../models/pipeline.model';

export type PreflightCheckTone = 'pending' | 'warning' | 'verified';

export interface PreflightCheckItem {
  id: string;
  label: string;
  statusTag: string;
  tone: PreflightCheckTone;
}

export interface PreflightVerificationState {
  verified: boolean;
  icon: MelodicLabIconName;
  cardBorderClass: string;
  titleClass: string;
  iconClass: string;
  badgeLabel: string;
  badgeClass: string;
  codeClass: string;
  checks: PreflightCheckItem[];
}

export function sanitizeForFilename(name: string): string {
  return (name || 'track')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '');
}

export function buildAudioPath(title: string, year: number | null): string {
  const base = sanitizeForFilename(title);
  return year !== null ? `data/${base}_${year}.wav` : `data/${base}.wav`;
}

@Component({
  selector: 'app-preflight-verification-card',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [MatIconModule],
  template: `
    <div data-testid="preflight-verification-card" class="p-4 rounded-xl bg-slate-950 border border-slate-800">
      <span>Verificação Mecânica de Preflight</span>
    </div>
  `,
})
export class PreflightVerificationCard {
  readonly report = input.required<PipelineReport>();
  readonly exportHash = input<string>('');
  readonly copiedCommand = signal<boolean>(false);
  readonly copyError = signal<boolean>(false);

  readonly preflightVerification: Signal<PreflightVerificationState> = computed(() => {
    void this.report();
    void this.exportHash();
    return {
      verified: false,
      icon: 'schedule',
      cardBorderClass: 'border-slate-800',
      titleClass: 'text-slate-100',
      iconClass: 'text-amber-400',
      badgeLabel: 'VERIFICAÇÃO EXTERNA NÃO EXECUTADA',
      badgeClass: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
      codeClass: 'text-slate-200',
      checks: [],
    };
  });

  readonly cliPreflightCommand: Signal<string> = computed(() => {
    const r = this.report();
    const audioA = buildAudioPath(r.target_a.title, r.target_a.year);
    const audioB = buildAudioPath(r.target_b.title, r.target_b.year);
    return [
      'python3 preflight_check.py arkhe_report.json \\',
      `  --audio-a "${audioA}" \\`,
      `  --audio-b "${audioB}"`,
    ].join('\n');
  });

  async copyCommand(): Promise<void> {
    return Promise.resolve();
  }
}
