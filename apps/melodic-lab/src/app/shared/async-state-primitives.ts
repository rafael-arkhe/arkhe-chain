import { ChangeDetectionStrategy, Component, computed, input, output } from '@angular/core';
import { MatIconModule } from '@angular/material/icon';
import { MelodicLabIconName } from '../icons/melodic-lab-icons';
import { ArkheControlButtonDirective } from './accessible-control-button';

export type DeferredSkeletonVariant = 'chart' | 'matrix' | 'cards' | 'report' | 'code';

export type AsyncStatusTone = 'loading' | 'success' | 'empty' | 'error' | 'info';

export interface AsyncStatusState {
  tone: AsyncStatusTone;
  message: string;
  detail?: string;
  retryable?: boolean;
}

@Component({
  selector: 'app-deferred-panel-skeleton',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [MatIconModule],
  template: `
    <div
      role="status"
      aria-live="polite"
      [attr.aria-busy]="mode() === 'loading' ? 'true' : 'false'"
      [attr.data-skeleton-mode]="mode()"
      [attr.data-skeleton-variant]="variant()"
      class="rounded-2xl border border-slate-800 bg-slate-900/40 p-5 flex flex-col justify-between gap-4"
      [class]="minHeightClass()"
    >
      <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-slate-800/80 pb-3">
        <div class="space-y-2 flex-1">
          <div class="flex items-center gap-2 text-xs font-mono text-slate-300">
            <mat-icon
              class="text-base text-amber-400 shrink-0"
              aria-hidden="true"
              svgIcon="schedule"
            ></mat-icon>
            <span>{{ title() }}</span>
          </div>
          @if (subtitle()) {
            <p class="text-xs text-slate-400">{{ subtitle() }}</p>
          } @else {
            <div
              class="h-3 w-64 max-w-full rounded bg-slate-800/80"
              [class.motion-safe:animate-pulse]="mode() === 'loading'"
              aria-hidden="true"
            ></div>
          }
        </div>
        <div class="flex items-center gap-2 shrink-0" aria-hidden="true">
          <div
            class="h-7 w-24 rounded-lg bg-slate-800/80"
            [class.motion-safe:animate-pulse]="mode() === 'loading'"
          ></div>
          <div
            class="h-7 w-28 rounded-lg bg-slate-800/60"
            [class.motion-safe:animate-pulse]="mode() === 'loading'"
          ></div>
        </div>
      </div>

      @switch (variant()) {
        @case ('matrix') {
          <div class="space-y-3 flex-1 flex flex-col" aria-hidden="true">
            <div class="grid grid-cols-2 sm:grid-cols-4 gap-3">
              @for (item of fourBlocks; track item) {
                <div
                  class="h-14 rounded-xl bg-slate-950/80 border border-slate-800/80"
                  [class.motion-safe:animate-pulse]="mode() === 'loading'"
                ></div>
              }
            </div>
            <div
              class="flex-1 min-h-[260px] rounded-xl bg-slate-950/80 border border-slate-800/80 p-4 grid grid-cols-8 gap-2 content-start"
              [class.motion-safe:animate-pulse]="mode() === 'loading'"
            >
              @for (cell of matrixCells; track cell) {
                <div class="h-6 rounded bg-slate-800/70"></div>
              }
            </div>
          </div>
        }
        @case ('cards') {
          <div class="space-y-3 flex-1 flex flex-col" aria-hidden="true">
            <div
              class="h-12 rounded-xl bg-slate-950/80 border border-slate-800/80"
              [class.motion-safe:animate-pulse]="mode() === 'loading'"
            ></div>
            <div class="grid grid-cols-1 md:grid-cols-2 gap-4 flex-1">
              @for (card of twoBlocks; track card) {
                <div
                  class="min-h-[220px] rounded-xl bg-slate-950/80 border border-slate-800/80 p-4 space-y-3"
                  [class.motion-safe:animate-pulse]="mode() === 'loading'"
                >
                  <div class="h-4 w-36 rounded bg-slate-800/80"></div>
                  <div class="h-5 w-48 rounded bg-slate-800/70"></div>
                  <div class="h-24 w-full rounded-lg bg-slate-900 border border-slate-800/60"></div>
                </div>
              }
            </div>
          </div>
        }
        @case ('report') {
          <div class="space-y-4 flex-1 flex flex-col" aria-hidden="true">
            <div class="grid grid-cols-1 md:grid-cols-2 gap-3">
              @for (item of fourBlocks; track item) {
                <div
                  class="h-16 rounded-xl bg-slate-950/80 border border-slate-800/80"
                  [class.motion-safe:animate-pulse]="mode() === 'loading'"
                ></div>
              }
            </div>
            <div class="grid grid-cols-1 md:grid-cols-2 gap-3">
              @for (card of twoBlocks; track card) {
                <div
                  class="h-40 rounded-xl bg-slate-950/80 border border-slate-800/80"
                  [class.motion-safe:animate-pulse]="mode() === 'loading'"
                ></div>
              }
            </div>
            <div
              class="flex-1 min-h-[220px] rounded-xl bg-slate-950/80 border border-slate-800/80"
              [class.motion-safe:animate-pulse]="mode() === 'loading'"
            ></div>
          </div>
        }
        @case ('code') {
          <div class="space-y-2.5 flex-1 font-mono" aria-hidden="true">
            @for (widthClass of codeLineWidths; track $index) {
              <div
                class="h-3.5 rounded bg-slate-800/80"
                [class]="widthClass + (mode() === 'loading' ? ' motion-safe:animate-pulse' : '')"
              ></div>
            }
          </div>
        }
        @default {
          <div class="space-y-3 flex-1 flex flex-col" aria-hidden="true">
            <div
              class="h-10 rounded-xl bg-slate-950/80 border border-slate-800/80"
              [class.motion-safe:animate-pulse]="mode() === 'loading'"
            ></div>
            <div
              class="flex-1 min-h-[280px] rounded-xl bg-slate-950/80 border border-slate-800/80 p-4 flex items-end gap-3"
              [class.motion-safe:animate-pulse]="mode() === 'loading'"
            >
              @for (barHeight of chartBarHeights; track $index) {
                <div class="flex-1 rounded-t bg-slate-800/70" [class]="barHeight"></div>
              }
            </div>
          </div>
        }
      }
    </div>
  `,
})
export class DeferredPanelSkeleton {
  readonly title = input.required<string>();
  readonly subtitle = input<string>('');
  readonly minHeightClass = input<string>('min-h-[320px]');
  readonly variant = input<DeferredSkeletonVariant>('chart');
  readonly mode = input<'placeholder' | 'loading'>('loading');

  protected readonly twoBlocks = [0, 1] as const;
  protected readonly fourBlocks = [0, 1, 2, 3] as const;
  protected readonly matrixCells = Array.from({ length: 32 }, (_, i) => i);
  protected readonly chartBarHeights = ['h-24', 'h-36', 'h-28', 'h-48', 'h-40', 'h-56', 'h-32', 'h-44'] as const;
  protected readonly codeLineWidths = [
    'w-2/5',
    'w-3/4',
    'w-2/3',
    'w-5/6',
    'w-1/2',
    'w-4/5',
    'w-3/5',
    'w-11/12',
    'w-2/3',
    'w-1/3',
    'w-3/4',
    'w-5/6',
  ] as const;
}

@Component({
  selector: 'app-deferred-panel-error',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [MatIconModule, ArkheControlButtonDirective],
  template: `
    <div
      role="alert"
      data-testid="deferred-panel-error"
      class="rounded-2xl border border-rose-500/40 bg-rose-950/20 p-6 flex flex-col items-center justify-center text-center gap-4"
      [class]="minHeightClass()"
    >
      <div class="p-3 rounded-xl bg-rose-500/15 border border-rose-500/30 text-rose-300">
        <mat-icon class="text-2xl" aria-hidden="true" svgIcon="error_outline"></mat-icon>
      </div>
      <div class="space-y-1.5 max-w-md">
        <h3 class="text-sm font-bold text-rose-100">{{ title() }}</h3>
        <p class="text-xs text-rose-200/80 leading-relaxed">{{ message() }}</p>
      </div>
      <button
        type="button"
        appControlButton
        (click)="retry.emit()"
        class="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg border bg-rose-500/20 hover:bg-rose-500/30 text-rose-100 text-xs font-mono font-bold transition cursor-pointer focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-amber-400"
      >
        <mat-icon class="text-sm" aria-hidden="true" svgIcon="replay"></mat-icon>
        <span>{{ retryLabel() }}</span>
      </button>
    </div>
  `,
})
export class DeferredPanelError {
  readonly title = input.required<string>();
  readonly message = input<string>('Não foi possível carregar este módulo. Verifique a conexão e tente novamente.');
  readonly minHeightClass = input<string>('min-h-[320px]');
  readonly retryLabel = input<string>('Tentar novamente');
  readonly retry = output<void>();
}

@Component({
  selector: 'app-async-status-banner',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [MatIconModule, ArkheControlButtonDirective],
  template: `
    @if (state(); as current) {
      <div
        [attr.role]="current.tone === 'error' ? 'alert' : 'status'"
        [attr.aria-live]="current.tone === 'error' ? null : 'polite'"
        [attr.data-status-tone]="current.tone"
        class="flex flex-col sm:flex-row sm:items-center justify-between gap-3 px-4 py-3 rounded-xl border text-xs transition"
        [class]="containerClasses()"
      >
        <div class="flex items-start sm:items-center gap-2.5">
          <mat-icon
            class="text-base shrink-0 mt-0.5 sm:mt-0"
            [class]="iconClasses()"
            aria-hidden="true"
            [svgIcon]="iconName()"
          ></mat-icon>
          <div class="space-y-0.5">
            <p class="font-medium leading-snug">{{ current.message }}</p>
            @if (current.detail) {
              <p class="text-[11px] opacity-80 leading-snug">{{ current.detail }}</p>
            }
          </div>
        </div>

        @if (current.retryable) {
          <button
            type="button"
            appControlButton
            (click)="retry.emit()"
            [disabled]="retryDisabled()"
            class="self-start sm:self-auto inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border text-xs font-mono font-semibold transition shrink-0 cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-amber-400"
            [class]="retryButtonClasses()"
          >
            <mat-icon class="text-sm" aria-hidden="true" svgIcon="replay"></mat-icon>
            <span>{{ retryLabel() }}</span>
          </button>
        }
      </div>
    }
  `,
})
export class AsyncStatusBanner {
  readonly state = input<AsyncStatusState | null>(null);
  readonly retryLabel = input<string>('Tentar novamente');
  readonly retryDisabled = input<boolean>(false);
  readonly retry = output<void>();

  protected readonly iconName = computed<MelodicLabIconName>(() => {
    switch (this.state()?.tone) {
      case 'error':
        return 'error_outline';
      case 'success':
        return 'check_circle';
      case 'loading':
        return 'schedule';
      case 'empty':
      case 'info':
      default:
        return 'info';
    }
  });

  protected readonly containerClasses = computed(() => {
    switch (this.state()?.tone) {
      case 'error':
        return 'bg-rose-950/40 border-rose-500/40 text-rose-100';
      case 'success':
        return 'bg-emerald-950/30 border-emerald-500/35 text-emerald-100';
      case 'loading':
        return 'bg-slate-950/80 border-amber-500/30 text-amber-100';
      case 'empty':
      case 'info':
      default:
        return 'bg-slate-950/80 border-slate-700/80 text-slate-200';
    }
  });

  protected readonly iconClasses = computed(() => {
    switch (this.state()?.tone) {
      case 'error':
        return 'text-rose-400';
      case 'success':
        return 'text-emerald-400';
      case 'loading':
        return 'text-amber-400';
      case 'empty':
      case 'info':
      default:
        return 'text-slate-400';
    }
  });

  protected readonly retryButtonClasses = computed(() => {
    switch (this.state()?.tone) {
      case 'error':
        return 'bg-rose-500/20 text-rose-100 hover:bg-rose-500/30';
      default:
        return 'bg-slate-800 text-slate-200 hover:bg-slate-700';
    }
  });
}
