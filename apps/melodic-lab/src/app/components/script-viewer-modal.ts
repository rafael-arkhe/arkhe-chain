import {
  ChangeDetectionStrategy,
  Component,
  DestroyRef,
  ElementRef,
  afterNextRender,
  computed,
  inject,
  signal,
  viewChild,
} from '@angular/core';
import { NativeDialogRef } from '../shared/accessible-dialog';
import { MatIconModule } from '@angular/material/icon';
import { ArkheLiveAnnouncerService, ArkheScrollRegionDirective } from '@arkhe/preflight-a11y';
import { PipelineService } from '../services/pipeline.service';
import { ArkheControlButtonDirective } from '../shared/accessible-control-button';
import {
  AsyncStatusBanner,
  AsyncStatusState,
  DeferredPanelSkeleton,
} from '../shared/async-state-primitives';
import { createClipboardFeedbackController } from '../utils/clipboard-feedback';

export const SCRIPT_VIEWER_DIALOG_TITLE_ID = 'script-viewer-dialog-title';

export type ScriptLoadState = 'loading' | 'ready' | 'error';

interface KeyFunctionChip {
  name: string;
  colorClass: string;
}

@Component({
  selector: 'app-script-viewer-modal',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [
    MatIconModule,
    ArkheScrollRegionDirective,
    ArkheControlButtonDirective,
    DeferredPanelSkeleton,
    AsyncStatusBanner,
  ],
  template: `
    <div class="bg-slate-900 border border-slate-800 rounded-2xl w-full max-w-5xl max-h-[90vh] flex flex-col shadow-2xl overflow-hidden mx-auto">
      <!-- Header -->
      <div class="p-4 sm:p-5 border-b border-slate-800 flex items-center justify-between bg-slate-950/60">
        <div class="flex items-center space-x-3">
          <div class="p-2 rounded-lg bg-amber-500/10 text-amber-400 border border-amber-500/20">
            <mat-icon class="text-xl" aria-hidden="true" svgIcon="code"></mat-icon>
          </div>
          <div>
            <div class="flex items-center space-x-2">
              <h2 [id]="titleId" class="text-base font-bold text-white font-mono">arkhe_melodic_pipeline.py</h2>
              <span class="text-[10px] font-mono px-2 py-0.5 rounded bg-amber-500/10 text-amber-300 border border-amber-500/20">
                v11 · Motor Forense
              </span>
            </div>
            <p class="text-xs text-slate-400">
              Pipeline Forense de Autoria e Similaridade Melódica &bull; Caso Ativo: {{ pipeline.activeSession().label }}
            </p>
          </div>
        </div>

        <div class="flex items-center space-x-2">
          <button
            type="button"
            appControlButton
            data-testid="copy-script-button"
            [disabled]="!canCopy()"
            (click)="copyCode()"
            class="flex items-center space-x-1.5 px-3 py-1.5 rounded-lg border bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-mono transition cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
          >
            <mat-icon class="text-sm" aria-hidden="true" [svgIcon]="copied() ? 'check' : 'content_copy'"></mat-icon>
            <span>{{ copied() ? 'Copiado' : 'Copiar Script' }}</span>
          </button>

          <button
            type="button"
            appControlButton
            (click)="dialogRef.close()"
            aria-label="Fechar visualizador do script Python"
            class="inline-flex items-center justify-center p-1.5 rounded-lg border text-slate-400 hover:text-white hover:bg-slate-800 transition cursor-pointer"
            title="Fechar modal"
          >
            <mat-icon class="text-lg" aria-hidden="true" svgIcon="close"></mat-icon>
          </button>
        </div>
      </div>

      <!-- Function Jump Navigator -->
      <div class="shrink-0 px-4 py-2 border-b border-slate-800/80 bg-slate-950/40 flex items-center gap-2 overflow-x-auto text-[11px] font-mono text-slate-400">
        <span class="text-[color:var(--arkhe-dark-text-muted)] shrink-0">ALGORITMOS-CHAVE:</span>
        @for (fn of keyFunctions; track fn.name) {
          <button
            type="button"
            appControlButton
            [disabled]="!scriptLoaded()"
            [attr.aria-pressed]="activeFunction() === fn.name ? 'true' : 'false'"
            [attr.aria-label]="'Ir para a função ' + fn.name + ' no script'"
            (click)="jumpToFunction(fn.name)"
            class="px-2 py-1 rounded border bg-slate-800/80 hover:bg-slate-700/80 shrink-0 transition cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
            [class]="fn.colorClass + (activeFunction() === fn.name ? ' ring-1 ring-amber-400/70 bg-slate-800' : '')"
          >{{ fn.name }}()</button>
        }
      </div>

      <!-- Screen reader DOM-inspectable status mirror (announcements delegated to ArkheLiveAnnouncerService) -->
      <div role="status" aria-live="off" class="sr-only" data-testid="script-viewer-status">{{ statusMessage() }}</div>

      @if (copyErrorState(); as copyErr) {
        <div class="shrink-0 px-4 pt-3 bg-slate-950/60 border-b border-slate-800/80 pb-3">
          <app-async-status-banner [state]="copyErr" />
        </div>
      }

      <!-- Code Block -->
      <div
        #codeContainer
        arkheScrollRegion="Código-fonte Python do pipeline melódico Arkhe"
        class="p-4 flex-1 overflow-y-auto custom-scrollbar bg-slate-950 font-mono text-xs text-slate-300 select-all leading-relaxed"
      >
        @if (loadError(); as errorMessage) {
          <div
            role="alert"
            class="rounded-xl border border-rose-500/30 bg-rose-950/20 p-4 space-y-3 text-rose-300 select-text"
          >
            <div class="flex items-start gap-2">
              <mat-icon class="text-base text-rose-400 shrink-0" aria-hidden="true" svgIcon="info"></mat-icon>
              <p class="text-xs leading-relaxed">{{ errorMessage }}</p>
            </div>
            <button
              type="button"
              appControlButton
              (click)="loadScript()"
              class="px-3 py-1.5 rounded-lg border bg-rose-500/15 hover:bg-rose-500/25 text-rose-200 text-xs font-mono transition cursor-pointer"
            >
              Tentar novamente
            </button>
          </div>
        } @else if (!scriptLoaded()) {
          <app-deferred-panel-skeleton
            title="Carregando o código do servidor…"
            subtitle="arkhe_melodic_pipeline.py"
            variant="code"
            minHeightClass="min-h-[260px]"
          />
        } @else {
          @for (line of codeLines(); track $index) {
            <div
              [attr.data-line-number]="$index + 1"
              class="whitespace-pre min-h-[1.5em] px-2 -mx-2 rounded transition-colors"
              [class.bg-amber-500/20]="highlightedLine() === $index + 1"
              [class.text-amber-100]="highlightedLine() === $index + 1"
              [class.ring-1]="highlightedLine() === $index + 1"
              [class.ring-amber-400/50]="highlightedLine() === $index + 1"
            >{{ line }}</div>
          }
        }
      </div>
    </div>
  `,
})
export class ScriptViewerModal {
  readonly pipeline = inject(PipelineService);
  readonly dialogRef = inject(NativeDialogRef<void>);
  private readonly liveAnnouncer = inject(ArkheLiveAnnouncerService);
  private readonly clipboardFeedback = createClipboardFeedbackController(inject(DestroyRef));
  readonly titleId = SCRIPT_VIEWER_DIALOG_TITLE_ID;
  readonly copied = signal<boolean>(false);
  readonly statusMessage = signal<string>('');
  readonly loadState = signal<ScriptLoadState>('loading');
  readonly copyError = signal<string | null>(null);
  readonly pythonCode = signal('');
  readonly loadError = signal<string | null>(null);
  readonly scriptLoaded = computed(() => this.loadState() === 'ready');
  readonly canCopy = computed(() => this.loadState() === 'ready' && this.pythonCode().length > 0);
  readonly copyErrorState = computed<AsyncStatusState | null>(() => {
    const message = this.copyError();
    return message ? { tone: 'error', message } : null;
  });
  readonly highlightedLine = signal<number | null>(null);
  readonly activeFunction = signal<string | null>(null);
  readonly codeContainer = viewChild<ElementRef<HTMLElement>>('codeContainer');

  readonly keyFunctions: readonly KeyFunctionChip[] = [
    { name: 'extract_skyline', colorClass: 'text-amber-300' },
    { name: 'intervals_from_pitches', colorClass: 'text-amber-300' },
    { name: 'smith_waterman', colorClass: 'text-amber-300' },
    { name: 'calibrate_threshold', colorClass: 'text-teal-300' },
    { name: 'fingerprint_acoustid', colorClass: 'text-emerald-300' },
    { name: 'clap_embed', colorClass: 'text-sky-300' },
  ];

  readonly codeLines = computed(() => (this.pythonCode() ? this.pythonCode().split(/\r?\n/) : []));

  constructor() {
    afterNextRender(() => {
      void this.loadScript();
    });
  }

  async loadScript(): Promise<void> {
    this.loadState.set('loading');
    this.loadError.set(null);
    this.copyError.set(null);
    this.highlightedLine.set(null);
    this.activeFunction.set(null);
    try {
      const response = await fetch('/api/script');
      if (!response.ok) throw new Error();
      const text = await response.text();
      this.pythonCode.set(text);
      this.loadState.set('ready');
    } catch {
      const msg = 'Não foi possível carregar o script. Verifique o servidor e tente novamente.';
      this.pythonCode.set('');
      this.loadState.set('error');
      this.loadError.set(msg);
    }
  }

  jumpToFunction(name: string): void {
    if (!this.scriptLoaded()) return;
    const escaped = name.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const pattern = new RegExp(`^\\s*def\\s+${escaped}\\s*\\(`);
    const lineIndex = this.codeLines().findIndex((line) => pattern.test(line));
    if (lineIndex === -1) return;

    const lineNumber = lineIndex + 1;
    this.highlightedLine.set(lineNumber);
    this.activeFunction.set(name);

    const lineEl = this.codeContainer()?.nativeElement.querySelector<HTMLElement>(
      `[data-line-number="${lineNumber}"]`,
    );
    lineEl?.scrollIntoView?.({ behavior: 'smooth', block: 'center' });

    const message = `Navegado para a função ${name} na linha ${lineNumber}.`;
    this.statusMessage.set(message);
    this.liveAnnouncer.announce(message, 'polite');
  }

  async copyCode(): Promise<void> {
    if (!this.canCopy()) return;
    this.clipboardFeedback.cancel();
    this.copyError.set(null);
    try {
      await this.clipboardFeedback.writeText(this.pythonCode());
      if (this.clipboardFeedback.isDestroyed()) return;
      this.copied.set(true);
      const message = 'Script copiado para a área de transferência.';
      this.statusMessage.set(message);
      this.liveAnnouncer.announce(message, 'polite');
      this.clipboardFeedback.schedule(() => this.copied.set(false));
    } catch {
      this.clipboardFeedback.cancel();
      if (this.clipboardFeedback.isDestroyed()) return;
      this.copied.set(false);
      const errorMessage =
        'Não foi possível copiar o script. Verifique as permissões da área de transferência.';
      this.copyError.set(errorMessage);
      this.liveAnnouncer.announce(errorMessage, 'assertive');
    }
  }
}
