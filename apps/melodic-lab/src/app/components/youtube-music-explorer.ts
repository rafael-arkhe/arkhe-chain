import { ChangeDetectionStrategy, Component, computed, inject, signal } from '@angular/core';
import { MatIconModule } from '@angular/material/icon';
import { buildYoutubeSearchQuery, TargetMetadata } from '../models/pipeline.model';
import { PipelineService } from '../services/pipeline.service';
import { AccessibleTextInput } from '../shared/accessible-form-controls';

@Component({
  selector: 'app-youtube-music-explorer',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [MatIconModule, AccessibleTextInput],
  template: `
    @let session = pipeline.activeSession();
    <div class="rounded-2xl border border-slate-800 bg-slate-900/40 p-5 space-y-4">
      <!-- Section Header -->
      <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-slate-800 pb-3">
        <div>
          <h2 class="text-base font-bold text-white flex items-center gap-2">
            <mat-icon class="text-rose-500 text-lg" svgIcon="play_circle_filled"></mat-icon>
            @if (session.kind === 'custom') {
              Referências no YouTube Music &bull; Sessão Personalizada
            } @else {
              Gravações Oficiais no YouTube Music &bull; Prova Auditiva Forense
            }
          </h2>
          <p class="text-xs text-slate-400">
            @if (session.kind === 'custom') {
              Pesquise as faixas da sessão personalizada no YouTube Music ou no YouTube para comparação auditiva direta.
            } @else {
              Compare as gravações originais no YouTube Music com marcações de tempo precisas apontando para os ganchos melódicos disputados.
            }
          </p>
        </div>

        <div class="flex items-center space-x-2">
          <span class="inline-flex items-center px-2 py-0.5 rounded text-[11px] font-mono bg-rose-500/10 text-rose-300 border border-rose-500/20">
            <mat-icon class="text-xs mr-1 text-rose-400" svgIcon="headphones"></mat-icon>
            {{ session.kind === 'custom' ? 'Busca no YouTube Music' : 'Prova Auditiva YouTube Music' }}
          </span>
        </div>
      </div>

      <!-- Quick Search Bar -->
      <div class="p-3.5 rounded-xl bg-slate-950/80 border border-slate-800 flex flex-col sm:flex-row items-center gap-2">
        <app-accessible-text-input
          class="w-full"
          controlId="youtube-music-search-input"
          label="Buscar faixa ou artista no YouTube Music"
          [labelSrOnly]="true"
          wrapperClass="w-full"
          leadingIcon="search"
          [value]="searchQuery()"
          (valueChange)="onSearchQueryChange($event)"
          (enterPressed)="onSearchEnter()"
          accent="rose"
          extraClass="font-mono"
          [placeholder]="'Buscar faixa ou artista no YouTube Music (ex.: ' + session.targetA.artist + ' ' + session.targetA.title + ' vs ' + session.targetB.artist + ' ' + session.targetB.title + ')...'"
        />

        <a
          [href]="customSearchUrl()"
          target="_blank"
          rel="noopener noreferrer"
          (click)="dismissBlockedSearchNotice()"
          class="w-full sm:w-auto px-4 py-2 rounded-lg bg-rose-600 hover:bg-rose-500 text-white font-mono text-xs font-bold transition flex items-center justify-center gap-1.5 shrink-0 shadow-lg shadow-rose-600/20"
        >
          <mat-icon class="text-sm" svgIcon="open_in_new"></mat-icon>
          <span>Buscar no YT Music</span>
        </a>
      </div>

      @if (blockedSearchUrl(); as fallbackUrl) {
        <div
          role="status"
          aria-live="polite"
          class="p-3 rounded-xl bg-amber-500/10 border border-amber-500/30 text-xs text-amber-200 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
        >
          <div class="flex items-start gap-2">
            <mat-icon class="text-amber-400 text-base shrink-0 mt-0.5" aria-hidden="true" svgIcon="warning_amber"></mat-icon>
            <p class="leading-relaxed">
              O navegador bloqueou o pop-up de busca automática. Abra o link alternativo abaixo no YouTube Music:
            </p>
          </div>

          <div class="flex items-center gap-2 shrink-0">
            <a
              [href]="fallbackUrl"
              target="_blank"
              rel="noopener noreferrer"
              class="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-amber-500/20 hover:bg-amber-500/30 text-amber-100 font-mono text-xs font-bold border melodic-control-border transition focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-amber-400"
            >
              <span>Abrir busca no YT Music</span>
              <mat-icon class="text-xs" aria-hidden="true" svgIcon="open_in_new"></mat-icon>
            </a>

            <button
              type="button"
              (click)="dismissBlockedSearchNotice()"
              aria-label="Dispensar aviso de pop-up bloqueado"
              class="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-slate-300 hover:text-white hover:bg-slate-800 font-mono text-xs transition focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-amber-400"
            >
              <mat-icon class="text-sm" aria-hidden="true" svgIcon="close"></mat-icon>
              <span>Dispensar</span>
            </button>
          </div>
        </div>
      }

      <!-- Dual Cards: Real Recordings Comparison -->
      <div class="grid grid-cols-1 md:grid-cols-2 gap-4 font-mono text-xs">
        <!-- Target A Card -->
        <div class="p-4 rounded-xl bg-slate-950/90 border border-amber-500/30 flex flex-col justify-between space-y-3 relative group">
          <div>
            <div class="flex items-center justify-between">
              <span class="px-2 py-0.5 rounded text-[10px] bg-amber-500/20 text-amber-300 border border-amber-500/30 font-bold">
                @if (session.kind === 'custom') {
                  ALVO A &bull; FAIXA PERSONALIZADA
                } @else {
                  ALVO A &bull; OBRA ORIGINAL@if (session.targetA.year !== null) { ({{ session.targetA.year }})}
                }
              </span>
              <span class="text-slate-400 text-[11px]">
                @if (session.targetA.originalKey) {
                  {{ session.targetA.originalKey }} &bull;
                }
                {{ session.targetA.bpm }} BPM
              </span>
            </div>

            <h3 class="text-base font-bold text-white mt-2">{{ session.targetA.title }}</h3>
            <p class="text-xs text-amber-400 font-medium">
              {{ session.targetA.artist }}@if (session.kind === 'preset') { &mdash; Álbum: {{ session.targetA.album || 'Lançamento Original' }}} @else if (session.targetA.album) { &mdash; Álbum: {{ session.targetA.album }}}
            </p>

            <!-- Hook timestamp highlight -->
            <div class="mt-3 p-3 rounded-lg bg-slate-900 border border-amber-500/20 space-y-1">
              <div class="flex items-center justify-between text-amber-300 font-bold text-[11px]">
                <span class="flex items-center gap-1">
                  <mat-icon class="text-sm" svgIcon="schedule"></mat-icon> Ponto de Referência do Gancho:
                </span>
                <span class="px-1.5 py-0.2 rounded bg-amber-500/20 text-amber-200">{{ session.targetA.hookTimestamp || (session.kind === 'custom' ? 'Trecho Personalizado' : 'Entrada Melódica') }}</span>
              </div>
              <p class="text-slate-300 italic text-[11px]">
                "{{ session.targetA.hookLyrics || (session.kind === 'custom' ? 'Sequência melódica carregada na sessão atual' : 'Melodia do motivo principal') }}"
              </p>
              <p class="text-[10px] text-[color:var(--arkhe-dark-text-muted)]">
                @if (session.targetA.originalKey) {
                  Tonalidade: {{ session.targetA.originalKey }} &bull;
                }
                {{ session.targetA.notes.length }} notas analisadas
              </p>
            </div>
          </div>

          <!-- YouTube Music Links -->
          <div class="pt-2 border-t border-slate-800 flex items-center justify-between">
            <a
              [href]="session.targetA.youtubeMusicUrl || getDynamicYtMusicUrl(buildSearchQuery(session.targetA, false))"
              target="_blank"
              rel="noopener noreferrer"
              class="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-amber-300 font-bold transition"
            >
              <mat-icon class="text-sm text-rose-500" svgIcon="music_note"></mat-icon>
              <span>Abrir no YouTube Music</span>
              <mat-icon class="text-xs text-slate-400" svgIcon="open_in_new"></mat-icon>
            </a>

            <a
              [href]="getDynamicYtSearchUrl(buildSearchQuery(session.targetA, true))"
              target="_blank"
              rel="noopener noreferrer"
              class="text-slate-400 hover:text-white transition text-[11px]"
            >
              Buscar no YouTube
            </a>
          </div>
        </div>

        <!-- Target B Card -->
        <div class="p-4 rounded-xl bg-slate-950/90 border border-rose-500/30 flex flex-col justify-between space-y-3 relative group">
          <div>
            <div class="flex items-center justify-between">
              <span class="px-2 py-0.5 rounded text-[10px] bg-rose-500/20 text-rose-300 border border-rose-500/30 font-bold">
                @if (session.kind === 'custom') {
                  ALVO B &bull; FAIXA PERSONALIZADA
                } @else {
                  ALVO B &bull; SUPOSTA DERIVAÇÃO@if (session.targetB.year !== null) { ({{ session.targetB.year }})}
                }
              </span>
              <span class="text-slate-400 text-[11px]">
                @if (session.targetB.originalKey) {
                  {{ session.targetB.originalKey }} &bull;
                }
                {{ session.targetB.bpm }} BPM
              </span>
            </div>

            <h3 class="text-base font-bold text-white mt-2">{{ session.targetB.title }}</h3>
            <p class="text-xs text-rose-400 font-medium">
              {{ session.targetB.artist }}@if (session.kind === 'preset') { &mdash; Álbum: {{ session.targetB.album || 'Suposta Infração' }}} @else if (session.targetB.album) { &mdash; Álbum: {{ session.targetB.album }}}
            </p>

            <!-- Hook timestamp highlight -->
            <div class="mt-3 p-3 rounded-lg bg-slate-900 border border-rose-500/20 space-y-1">
              <div class="flex items-center justify-between text-rose-300 font-bold text-[11px]">
                <span class="flex items-center gap-1">
                  <mat-icon class="text-sm" svgIcon="schedule"></mat-icon> Ponto de Referência do Gancho:
                </span>
                <span class="px-1.5 py-0.2 rounded bg-rose-500/20 text-rose-200">{{ session.targetB.hookTimestamp || (session.kind === 'custom' ? 'Trecho Personalizado' : 'Trecho disputado') }}</span>
              </div>
              <p class="text-slate-300 italic text-[11px]">
                "{{ session.targetB.hookLyrics || (session.kind === 'custom' ? 'Sequência melódica carregada na sessão atual' : 'Resposta melódica disputada') }}"
              </p>
              <p class="text-[10px] text-[color:var(--arkhe-dark-text-muted)]">
                @if (session.targetB.originalKey) {
                  Tonalidade: {{ session.targetB.originalKey }} &bull;
                }
                {{ session.targetB.notes.length }} notas analisadas
              </p>
            </div>
          </div>

          <!-- YouTube Music Links -->
          <div class="pt-2 border-t border-slate-800 flex items-center justify-between">
            <a
              [href]="session.targetB.youtubeMusicUrl || getDynamicYtMusicUrl(buildSearchQuery(session.targetB, false))"
              target="_blank"
              rel="noopener noreferrer"
              class="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-rose-300 font-bold transition"
            >
              <mat-icon class="text-sm text-rose-500" svgIcon="music_note"></mat-icon>
              <span>Abrir no YouTube Music</span>
              <mat-icon class="text-xs text-slate-400" svgIcon="open_in_new"></mat-icon>
            </a>

            <a
              [href]="getDynamicYtSearchUrl(buildSearchQuery(session.targetB, true))"
              target="_blank"
              rel="noopener noreferrer"
              class="text-slate-400 hover:text-white transition text-[11px]"
            >
              Buscar no YouTube
            </a>
          </div>
        </div>
      </div>

      <!-- Musicological Forensic Listening Guide -->
      <div class="p-3.5 rounded-xl bg-slate-950/60 border border-slate-800/80 text-xs text-slate-300 flex items-start space-x-3">
        <mat-icon class="text-rose-400 shrink-0 mt-0.5 text-base" svgIcon="hearing"></mat-icon>
        <div class="space-y-1">
          <p class="font-bold text-white">
            {{ session.kind === 'custom' ? 'Guia Auditivo de Comparação Melódica:' : 'Guia Auditivo de Musicologia Forense:' }}
          </p>
          <p class="text-slate-400 text-[11px] leading-relaxed">
            Ao ouvir <strong class="text-amber-300">{{ session.targetA.title }}</strong> ({{ session.targetA.artist }}@if (session.targetA.year !== null) {, {{ session.targetA.year }}}) e <strong class="text-rose-300">{{ session.targetB.title }}</strong> ({{ session.targetB.artist }}@if (session.targetB.year !== null) {, {{ session.targetB.year }}}), observe a progressão dos saltos de intervalos relativos. O algoritmo de alinhamento Smith-Waterman calcula <strong>{{ (pipeline.similarityResult().normalizedScore * 100).toFixed(1) }}% de similaridade melódica</strong> (Status: {{ decisionStatusLabel(session.kind) }}).
          </p>
        </div>
      </div>
    </div>
  `,
})
export class YoutubeMusicExplorer {
  readonly pipeline = inject(PipelineService);
  readonly searchQuery = signal<string>('');
  readonly blockedSearchUrl = signal<string | null>(null);
  readonly popupBlocked = computed(() => this.blockedSearchUrl() !== null);
  readonly customSearchUrl = computed(() => {
    const raw =
      this.searchQuery().trim() ||
      `${this.targetA().artist} ${this.targetA().title} vs ${this.targetB().artist} ${this.targetB().title}`;
    return this.getDynamicYtMusicUrl(raw);
  });

  dismissBlockedSearchNotice(): void {
    this.blockedSearchUrl.set(null);
  }

  targetA() {
    return this.pipeline.activeSession().targetA;
  }

  targetB() {
    return this.pipeline.activeSession().targetB;
  }

  decisionStatusLabel(kind: 'preset' | 'custom'): string {
    const status = this.pipeline.decisionStatus();
    if (status === 'above_threshold') {
      return kind === 'custom'
        ? 'Acima do limiar conformal'
        : 'Acima do limiar conformal de infração';
    }
    if (status === 'below_threshold') {
      return 'Abaixo do limiar conformal';
    }
    return 'Não calibrado';
  }

  buildSearchQuery(target: TargetMetadata, includeYear = true): string {
    return buildYoutubeSearchQuery(target, includeYear);
  }

  getDynamicYtMusicUrl(query: string): string {
    return `https://music.youtube.com/search?q=${encodeURIComponent(query)}`;
  }

  getDynamicYtSearchUrl(query: string): string {
    return `https://www.youtube.com/results?search_query=${encodeURIComponent(query)}`;
  }

  onSearchQueryChange(value: string): void {
    this.searchQuery.set(value);
    if (this.blockedSearchUrl() !== null) {
      this.blockedSearchUrl.set(null);
    }
  }

  onSearchEnter(): void {
    const url = this.customSearchUrl();
    const opened = window.open(url, '_blank', 'noopener,noreferrer');
    if (opened === null) {
      this.blockedSearchUrl.set(url);
      return;
    }
    this.blockedSearchUrl.set(null);
  }
}
