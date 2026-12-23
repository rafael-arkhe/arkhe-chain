import {
  ChangeDetectionStrategy,
  Component,
  DestroyRef,
  Signal,
  computed,
  inject,
  input,
  signal,
} from '@angular/core';
import { MatIconModule } from '@angular/material/icon';
import { MelodicLabIconName } from '../icons/melodic-lab-icons';
import { PipelineReport } from '../models/pipeline.model';
import { createClipboardFeedbackController } from '../utils/clipboard-feedback';

export type PreflightCheckTone = 'pending' | 'warning' | 'verified';

export interface PreflightCheckItem {
  id: string;
  label: string;
  statusTag: string;
  icon: MelodicLabIconName;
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
    @let state = preflightVerification();
    <div
      data-testid="preflight-verification-card"
      [attr.data-preflight-state]="state.verified ? 'verified' : 'unexecuted'"
      class="p-5 rounded-xl bg-slate-950/90 border flex flex-col gap-4 font-mono text-xs"
      [class]="state.cardBorderClass"
    >
      <div class="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
        <span class="flex items-center gap-2 font-bold text-sm font-sans" [class]="state.titleClass">
          <mat-icon
            class="text-base shrink-0"
            [class]="state.iconClass"
            aria-hidden="true"
            [svgIcon]="state.icon"
            [attr.svgicon]="state.icon"
          ></mat-icon>
          <span>Verificação Mecânica de Preflight</span>
        </span>
        <span
          data-testid="preflight-status-badge"
          class="px-2.5 py-0.5 rounded-lg text-[10px] font-bold border"
          [class]="state.badgeClass"
        >
          {{ state.badgeLabel }}
        </span>
      </div>

      <ul class="flex flex-col gap-2">
        @for (check of state.checks; track check.id) {
          <li
            class="flex items-center justify-between gap-2 px-3 py-2 rounded-lg bg-slate-900/80 border border-slate-800/90"
            [attr.data-check-id]="check.id"
          >
            <div class="flex items-center gap-2 min-w-0">
              <mat-icon
                class="text-sm shrink-0"
                [class]="getCheckIconClass(check.tone)"
                aria-hidden="true"
                [svgIcon]="check.icon"
              ></mat-icon>
              <span class="text-slate-200 font-sans text-xs truncate">{{ check.label }}</span>
            </div>
            <span
              [attr.data-preflight-check]="check.id"
              [attr.data-check-tone]="check.tone"
              class="text-[10px] font-bold shrink-0"
              [class]="getCheckTagClass(check.tone)"
            >
              {{ check.statusTag }}
            </span>
          </li>
        }
      </ul>

      <div class="rounded-lg bg-slate-900 border border-slate-800 p-3 flex flex-col gap-2">
        <div class="flex items-center justify-between gap-2">
          <span class="text-[10px] text-slate-400 uppercase tracking-wider">Comando de Auditoria Local</span>
          <button
            type="button"
            data-testid="copy-preflight-command"
            (click)="copyCommand()"
            class="inline-flex items-center gap-1 px-2.5 py-1 rounded-md border melodic-control-border bg-slate-800 hover:bg-slate-700 text-slate-200 text-[11px] transition cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-amber-400"
          >
            <mat-icon
              class="text-xs text-amber-400"
              aria-hidden="true"
              [svgIcon]="copiedCommand() ? 'check' : 'content_copy'"
            ></mat-icon>
            <span>{{ copyError() ? 'Erro ao copiar' : copiedCommand() ? 'Copiado!' : 'Copiar comando' }}</span>
          </button>
          <span
            class="sr-only"
            role="status"
            aria-live="polite"
            aria-atomic="true"
            data-testid="preflight-copy-status"
          >{{ copyStatusMessage() }}</span>
        </div>
        <pre
          class="p-2.5 rounded-md bg-slate-950/90 border border-slate-800/80 text-[11px] overflow-x-auto select-all"
          [class]="state.codeClass"
        >{{ cliPreflightCommand() }}</pre>
      </div>
    </div>
  `,
})
export class PreflightVerificationCard {
  private readonly clipboardFeedback = createClipboardFeedbackController(inject(DestroyRef));
  readonly report = input.required<PipelineReport>();
  readonly exportHash = input<string>('');
  readonly copiedCommand = signal<boolean>(false);
  readonly copyError = signal<boolean>(false);
  readonly copyStatusMessage = signal<string>('');

  readonly preflightVerification: Signal<PreflightVerificationState> = computed(() => {
    const currentReport = this.report();
    const hasAudioHashes = Boolean(currentReport.target_a.sha256 && currentReport.target_b.sha256);
    const hasReportHash = Boolean(this.exportHash() || currentReport.report_hash);
    const hasAnchor = Boolean(currentReport.anchor?.tx_signature && currentReport.anchor?.mmr_root);
    const hasValidC2pa = Boolean(currentReport.c2pa?.valid);
    const externallyVerified = hasAudioHashes && hasAnchor && hasValidC2pa;

    const checks: PreflightCheckItem[] = [
      {
        id: 'file-hash',
        label: hasAudioHashes ? 'Hash do arquivo: verificado' : 'Hash do arquivo: não medido',
        statusTag: hasAudioHashes ? 'OK' : 'PENDENTE',
        icon: hasAudioHashes ? 'check_circle' : 'pending',
        tone: hasAudioHashes ? 'verified' : 'pending',
      },
      {
        id: 'report-hash',
        label: hasReportHash
          ? 'Hash do relatório: calculado'
          : 'Hash do relatório: calculado na exportação',
        statusTag: hasReportHash ? 'OK' : 'EXPORTAR',
        icon: hasReportHash ? 'check_circle' : 'schedule',
        tone: hasReportHash ? 'verified' : 'warning',
      },
      {
        id: 'anchor',
        label: hasAnchor ? 'Ancoragem: verificada' : 'Ancoragem: não executada',
        statusTag: hasAnchor ? 'OK' : 'PENDENTE',
        icon: hasAnchor ? 'check_circle' : 'pending',
        tone: hasAnchor ? 'verified' : 'pending',
      },
      {
        id: 'c2pa',
        label: hasValidC2pa ? 'C2PA: verificado' : 'C2PA: não verificado',
        statusTag: hasValidC2pa ? 'OK' : 'PENDENTE',
        icon: hasValidC2pa ? 'check_circle' : 'pending',
        tone: hasValidC2pa ? 'verified' : 'pending',
      },
      {
        id: 'calibration',
        label: 'Calibração: consultar resultado',
        statusTag: 'INFO',
        icon: 'info',
        tone: 'warning',
      },
    ];

    const icon: MelodicLabIconName = externallyVerified ? 'verified' : 'schedule';

    return {
      verified: externallyVerified,
      icon,
      cardBorderClass: externallyVerified ? 'border-emerald-500/40' : 'border-slate-800',
      titleClass: externallyVerified ? 'text-emerald-300' : 'text-slate-100',
      iconClass: externallyVerified ? 'text-emerald-400' : 'text-amber-400',
      badgeLabel: externallyVerified
        ? 'VERIFICAÇÃO EXTERNA CONCLUÍDA'
        : 'VERIFICAÇÃO EXTERNA NÃO EXECUTADA',
      badgeClass: externallyVerified
        ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40'
        : 'bg-amber-500/15 text-amber-300 border-amber-500/30',
      codeClass: externallyVerified ? 'text-emerald-300' : 'text-slate-200',
      checks,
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

  getCheckIconClass(tone: PreflightCheckTone): string {
    switch (tone) {
      case 'verified':
        return 'text-emerald-400';
      case 'warning':
        return 'text-amber-400';
      case 'pending':
      default:
        return 'text-slate-400';
    }
  }

  getCheckTagClass(tone: PreflightCheckTone): string {
    switch (tone) {
      case 'verified':
        return 'text-emerald-300';
      case 'warning':
        return 'text-amber-300';
      case 'pending':
      default:
        return 'text-slate-400';
    }
  }

  async copyCommand(): Promise<void> {
    this.clipboardFeedback.cancel();
    try {
      await this.clipboardFeedback.writeText(this.cliPreflightCommand());
      if (this.clipboardFeedback.isDestroyed()) return;
      this.copyError.set(false);
      this.copiedCommand.set(true);
      this.copyStatusMessage.set('Comando de auditoria copiado para a área de transferência.');
      this.clipboardFeedback.schedule(() => {
        this.copiedCommand.set(false);
        this.copyStatusMessage.set('');
      });
    } catch {
      this.clipboardFeedback.cancel();
      if (this.clipboardFeedback.isDestroyed()) return;
      this.copiedCommand.set(false);
      this.copyError.set(true);
      this.copyStatusMessage.set('Erro ao copiar o comando de auditoria.');
    }
  }
}
