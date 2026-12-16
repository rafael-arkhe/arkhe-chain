import { ChangeDetectionStrategy, Component, ElementRef, inject, signal } from '@angular/core';
import { MatIconModule } from '@angular/material/icon';
import { PipelineService } from '../services/pipeline.service';

@Component({
  selector: 'app-pipeline-stepper',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [MatIconModule],
  template: `
    <div class="rounded-2xl border border-slate-800 bg-slate-900/40 p-5 space-y-4">
      <div class="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-slate-800 pb-3">
        <div>
          <h2 class="text-base font-bold text-white flex items-center gap-2">
            <mat-icon class="text-amber-400 text-lg" svgIcon="schema"></mat-icon>
            Arquitetura do Pipeline Arkhe (Etapas 1 – 5)
          </h2>
          <p class="text-xs text-slate-400">
            Pipeline forense multiestágio com filtro AcoustID, embeddings CLAP 512-D e alinhamento Skyline Smith-Waterman.
          </p>
        </div>

        <div class="flex items-center space-x-2">
          <span class="inline-flex items-center px-2 py-0.5 rounded text-[11px] font-mono bg-emerald-500/10 text-emerald-300 border border-emerald-500/20">
            <span class="w-1.5 h-1.5 rounded-full bg-emerald-400 mr-1.5 animate-pulse"></span>
            {{ pipeline.isCustomSession() ? 'Etapas 1–4: não executadas (sessão personalizada) · etapa 5: cálculo local' : 'Etapas 1–4: metadados de exemplo · etapa 5: cálculo local' }}
          </span>
        </div>
      </div>

      <!-- Stage Buttons Navigation -->
      <div
        role="tablist"
        aria-label="Etapas do pipeline Arkhe"
        class="grid grid-cols-2 md:grid-cols-6 gap-2 text-xs font-mono"
      >
        <!-- Stage 1: MusicBrainz -->
        <button
          type="button"
          role="tab"
          id="pipeline-stage-tab-1"
          aria-controls="pipeline-stage-panel"
          [attr.aria-selected]="selectedStage() === 1 ? 'true' : 'false'"
          [attr.tabindex]="selectedStage() === 1 ? 0 : -1"
          (click)="selectedStage.set(1)"
          (keydown)="onStageKeydown($event, 1)"
          class="p-3 rounded-xl border text-left transition flex flex-col justify-between focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[color:var(--arkhe-a11y-focus-color,#22d3ee)]"
          [class]="selectedStage() === 1 ? 'border-amber-500/60 bg-amber-500/10 text-white' : 'border-slate-800 bg-slate-950/60 text-slate-400 hover:border-slate-700'"
        >
          <div class="flex items-center justify-between">
            <span class="text-[10px] text-amber-400 font-bold">STG 1</span>
            <mat-icon class="text-sm text-emerald-400" svgIcon="check_circle"></mat-icon>
          </div>
          <span class="font-bold text-slate-200 mt-1">MusicBrainz</span>
          <span class="text-[10px] text-slate-400">Metadados e MBID</span>
        </button>

        <!-- Stage 2: Deezer -->
        <button
          type="button"
          role="tab"
          id="pipeline-stage-tab-2"
          aria-controls="pipeline-stage-panel"
          [attr.aria-selected]="selectedStage() === 2 ? 'true' : 'false'"
          [attr.tabindex]="selectedStage() === 2 ? 0 : -1"
          (click)="selectedStage.set(2)"
          (keydown)="onStageKeydown($event, 2)"
          class="p-3 rounded-xl border text-left transition flex flex-col justify-between focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[color:var(--arkhe-a11y-focus-color,#22d3ee)]"
          [class]="selectedStage() === 2 ? 'border-amber-500/60 bg-amber-500/10 text-white' : 'border-slate-800 bg-slate-950/60 text-slate-400 hover:border-slate-700'"
        >
          <div class="flex items-center justify-between">
            <span class="text-[10px] text-amber-400 font-bold">ETAPA 2</span>
            <mat-icon class="text-sm text-emerald-400" svgIcon="check_circle"></mat-icon>
          </div>
          <span class="font-bold text-slate-200 mt-1">Deezer ISRC</span>
          <span class="text-[10px] text-slate-400">Referência Cruzada</span>
        </button>

        <!-- Stage 3: AcoustID Gate -->
        <button
          type="button"
          role="tab"
          id="pipeline-stage-tab-3"
          aria-controls="pipeline-stage-panel"
          [attr.aria-selected]="selectedStage() === 3 ? 'true' : 'false'"
          [attr.tabindex]="selectedStage() === 3 ? 0 : -1"
          (click)="selectedStage.set(3)"
          (keydown)="onStageKeydown($event, 3)"
          class="p-3 rounded-xl border text-left transition flex flex-col justify-between focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[color:var(--arkhe-a11y-focus-color,#22d3ee)]"
          [class]="selectedStage() === 3 ? 'border-amber-500/60 bg-amber-500/10 text-white' : 'border-slate-800 bg-slate-950/60 text-slate-400 hover:border-slate-700'"
        >
          <div class="flex items-center justify-between">
            <span class="text-[10px] text-amber-400 font-bold">ETAPA 3</span>
            <mat-icon class="text-sm text-emerald-400" svgIcon="verified"></mat-icon>
          </div>
          <span class="font-bold text-slate-200 mt-1">Portão AcoustID</span>
          <span class="text-[10px] text-slate-400">Impressão &ge; 0,90</span>
        </button>

        <!-- Stage 4: ACRCloud -->
        <button
          type="button"
          role="tab"
          id="pipeline-stage-tab-4"
          aria-controls="pipeline-stage-panel"
          [attr.aria-selected]="selectedStage() === 4 ? 'true' : 'false'"
          [attr.tabindex]="selectedStage() === 4 ? 0 : -1"
          (click)="selectedStage.set(4)"
          (keydown)="onStageKeydown($event, 4)"
          class="p-3 rounded-xl border text-left transition flex flex-col justify-between focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[color:var(--arkhe-a11y-focus-color,#22d3ee)]"
          [class]="selectedStage() === 4 ? 'border-amber-500/60 bg-amber-500/10 text-white' : 'border-slate-800 bg-slate-950/60 text-slate-400 hover:border-slate-700'"
        >
          <div class="flex items-center justify-between">
            <span class="text-[10px] text-amber-400 font-bold">ETAPA 4</span>
            <mat-icon class="text-sm text-emerald-400" svgIcon="sensors"></mat-icon>
          </div>
          <span class="font-bold text-slate-200 mt-1">ACRCloud</span>
          <span class="text-[10px] text-slate-400">ID de Transmissão</span>
        </button>

        <!-- Stage 4b: CLAP -->
        <button
          type="button"
          role="tab"
          id="pipeline-stage-tab-45"
          aria-controls="pipeline-stage-panel"
          [attr.aria-selected]="selectedStage() === 45 ? 'true' : 'false'"
          [attr.tabindex]="selectedStage() === 45 ? 0 : -1"
          (click)="selectedStage.set(45)"
          (keydown)="onStageKeydown($event, 45)"
          class="p-3 rounded-xl border text-left transition flex flex-col justify-between focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[color:var(--arkhe-a11y-focus-color,#22d3ee)]"
          [class]="selectedStage() === 45 ? 'border-amber-500/60 bg-amber-500/10 text-white' : 'border-slate-800 bg-slate-950/60 text-slate-400 hover:border-slate-700'"
        >
          <div class="flex items-center justify-between">
            <span class="text-[10px] text-amber-400 font-bold">ETAPA 4b</span>
            <mat-icon class="text-sm text-sky-400" svgIcon="scatter_plot"></mat-icon>
          </div>
          <span class="font-bold text-slate-200 mt-1">CLAP 512-D</span>
          <span class="text-[10px] text-slate-400">
            {{ pipeline.isCustomSession() ? 'Não medido' : 'Sim. Cosseno ' + pipeline.activeClapCosine().toFixed(3) }}
          </span>
        </button>

        <!-- Stage 5: Melodic -->
        <button
          type="button"
          role="tab"
          id="pipeline-stage-tab-5"
          aria-controls="pipeline-stage-panel"
          [attr.aria-selected]="selectedStage() === 5 ? 'true' : 'false'"
          [attr.tabindex]="selectedStage() === 5 ? 0 : -1"
          (click)="selectedStage.set(5)"
          (keydown)="onStageKeydown($event, 5)"
          class="p-3 rounded-xl border text-left transition flex flex-col justify-between focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[color:var(--arkhe-a11y-focus-color,#22d3ee)]"
          [class]="selectedStage() === 5 ? 'border-amber-500/60 bg-amber-500/10 text-white' : 'border-slate-800 bg-slate-950/60 text-slate-400 hover:border-slate-700'"
        >
          <div class="flex items-center justify-between">
            <span class="text-[10px] text-amber-400 font-bold">ETAPA 5</span>
            <mat-icon class="text-sm text-amber-400" svgIcon="music_note"></mat-icon>
          </div>
          <span class="font-bold text-slate-200 mt-1">Melódico S-W</span>
          <span class="text-[10px] text-slate-400">Demucs &rarr; Skyline</span>
        </button>
      </div>

      <!-- Stage Detailed Drawer / Card -->
      <div
        id="pipeline-stage-panel"
        role="tabpanel"
        [attr.aria-labelledby]="'pipeline-stage-tab-' + selectedStage()"
        class="p-4 rounded-xl bg-slate-950/90 border border-slate-800 text-xs text-slate-300"
      >
        @switch (selectedStage()) {
          @case (1) {
            <div class="space-y-3">
              <div class="flex items-center justify-between">
                <h3 class="font-bold text-sm text-white flex items-center gap-2">
                  <mat-icon class="text-amber-400 text-base" svgIcon="library_music"></mat-icon>
                  Etapa 1: Resolução MusicBrainz (<code class="text-amber-300 text-xs">resolve_musicbrainz</code>)
                </h3>
                <span class="text-[color:var(--arkhe-dark-text-muted)] font-mono text-[11px]">musicbrainzngs 0.7.1 · RateLimiter 1.0s</span>
              </div>
              <p class="text-slate-400">
                Consulta entidades de gravação no MusicBrainz, relações de obra, credenciais de compositores e registros ISRC/ISWC vinculados.
              </p>
              <div class="grid grid-cols-1 md:grid-cols-2 gap-3 font-mono">
                <div class="p-3 rounded-lg bg-slate-900 border border-slate-800 space-y-1">
                  <div class="text-amber-400 font-bold">Alvo A ({{ targetA().artist }})</div>
                  @if (pipeline.isCustomSession()) {
                    <div class="text-slate-400">Não consultado (sessão personalizada)</div>
                  } @else {
                    <div>MBID: <span class="text-slate-200">{{ targetA().recording.mbid || 'N/A' }}</span></div>
                    <div>Compositores: <span class="text-slate-200">{{ targetA().recording.composers.join(', ') || 'N/A' }}</span></div>
                    <div>ISWC: <span class="text-slate-200">{{ targetA().recording.iswcs[0] || 'N/A' }}</span></div>
                    <div>Data do Primeiro Lançamento: <span class="text-slate-200">{{ targetA().recording.release_date || 'N/A' }}</span></div>
                  }
                </div>
                <div class="p-3 rounded-lg bg-slate-900 border border-slate-800 space-y-1">
                  <div class="text-rose-400 font-bold">Alvo B ({{ targetB().artist }})</div>
                  @if (pipeline.isCustomSession()) {
                    <div class="text-slate-400">Não consultado (sessão personalizada)</div>
                  } @else {
                    <div>MBID: <span class="text-slate-200">{{ targetB().recording.mbid || 'N/A' }}</span></div>
                    <div>Compositores: <span class="text-slate-200">{{ targetB().recording.composers.join(', ') || 'N/A' }}</span></div>
                    <div>ISWC: <span class="text-slate-200">{{ targetB().recording.iswcs[0] || 'N/A' }}</span></div>
                    <div>Data do Primeiro Lançamento: <span class="text-slate-200">{{ targetB().recording.release_date || 'N/A' }}</span></div>
                  }
                </div>
              </div>
            </div>
          }
          @case (2) {
            <div class="space-y-3">
              <div class="flex items-center justify-between">
                <h3 class="font-bold text-sm text-white flex items-center gap-2">
                  <mat-icon class="text-amber-400 text-base" svgIcon="sync_alt"></mat-icon>
                  Etapa 2: Referência Cruzada Deezer (<code class="text-amber-300 text-xs">lookup_deezer_isrc</code>)
                </h3>
                <span class="text-[color:var(--arkhe-dark-text-muted)] font-mono text-[11px]">API: api.deezer.com/track/isrc:&#123;isrc&#125;</span>
              </div>
              <p class="text-slate-400">
                Valida de forma cruzada metadados de catálogo de streaming digital, títulos de álbuns e faixas de editoras via códigos ISRC internacionais.
              </p>
              <div class="grid grid-cols-1 md:grid-cols-2 gap-3 font-mono">
                <div class="p-3 rounded-lg bg-slate-900 border border-slate-800 space-y-1">
                  <div class="text-amber-400 font-bold">Metadados Deezer do Alvo A</div>
                  @if (pipeline.isCustomSession()) {
                    <div class="text-slate-400">Não consultado (sessão personalizada)</div>
                  } @else {
                    <div>Título: <span class="text-slate-200">{{ targetA().deezer?.title || 'N/A' }}</span></div>
                    <div>Artista: <span class="text-slate-200">{{ targetA().deezer?.artist || 'N/A' }}</span></div>
                    <div>Álbum: <span class="text-slate-200">{{ targetA().deezer?.album || targetA().album || 'N/A' }}</span></div>
                    <div>Deezer ID: <span class="text-slate-200">{{ targetA().deezer?.deezer_id || 'N/A' }}</span></div>
                  }
                </div>
                <div class="p-3 rounded-lg bg-slate-900 border border-slate-800 space-y-1">
                  <div class="text-rose-400 font-bold">Metadados Deezer do Alvo B</div>
                  @if (pipeline.isCustomSession()) {
                    <div class="text-slate-400">Não consultado (sessão personalizada)</div>
                  } @else {
                    <div>Título: <span class="text-slate-200">{{ targetB().deezer?.title || 'N/A' }}</span></div>
                    <div>Artista: <span class="text-slate-200">{{ targetB().deezer?.artist || 'N/A' }}</span></div>
                    <div>Álbum: <span class="text-slate-200">{{ targetB().deezer?.album || targetB().album || 'N/A' }}</span></div>
                    <div>Deezer ID: <span class="text-slate-200">{{ targetB().deezer?.deezer_id || 'N/A' }}</span></div>
                  }
                </div>
              </div>
            </div>
          }
          @case (3) {
            <div class="space-y-3">
              <div class="flex items-center justify-between">
                <h3 class="font-bold text-sm text-white flex items-center gap-2">
                  <mat-icon class="text-emerald-400 text-base" svgIcon="verified_user"></mat-icon>
                  Etapa 3: Portão AcoustID (<code class="text-amber-300 text-xs">fingerprint_acoustid & gate_acoustid</code>)
                </h3>
                <span class="text-emerald-400 font-mono text-[11px] flex items-center gap-1">
                  <span class="w-1.5 h-1.5 rounded-full bg-emerald-400"></span>
                  Credenciais gerenciadas no servidor
                </span>
              </div>
              <p class="text-slate-400">
                Gera hashes de impressão digital de áudio Chromaprint para confirmar matematicamente a identidade do arquivo de áudio frente às gravações do MusicBrainz antes da análise melódica.
              </p>
              <div class="grid grid-cols-1 md:grid-cols-2 gap-3 font-mono">
                <div class="p-3 rounded-lg bg-slate-900 border border-slate-800 space-y-1">
                  <div class="flex justify-between items-center">
                    <span class="text-amber-400 font-bold">Portão Alvo A</span>
                    <span class="px-2 py-0.5 rounded text-[10px] bg-emerald-500/20 text-emerald-300 border border-emerald-500/30">
                      {{ pipeline.isCustomSession() ? 'NÃO EXECUTADO' : 'PRESET · NÃO CONSULTADO' }}
                    </span>
                  </div>
                  @if (pipeline.isCustomSession()) {
                    <div class="text-slate-400">Impressão digital AcoustID não aplicável a MIDI ou notas manuais.</div>
                  } @else {
                    <div>Duração: <span class="text-slate-200">{{ targetA().acoustid.duration }}s</span></div>
                    <div class="truncate text-[color:var(--arkhe-dark-text-muted)]">Impressão: {{ targetA().acoustid.fingerprint }}</div>
                    <div>Autenticação do Cliente: <span class="text-sky-300 font-bold">Não consultado nesta sessão</span></div>
                  }
                </div>
                <div class="p-3 rounded-lg bg-slate-900 border border-slate-800 space-y-1">
                  <div class="flex justify-between items-center">
                    <span class="text-rose-400 font-bold">Portão Alvo B</span>
                    <span class="px-2 py-0.5 rounded text-[10px] bg-emerald-500/20 text-emerald-300 border border-emerald-500/30">
                      {{ pipeline.isCustomSession() ? 'NÃO EXECUTADO' : 'PRESET · NÃO CONSULTADO' }}
                    </span>
                  </div>
                  @if (pipeline.isCustomSession()) {
                    <div class="text-slate-400">Impressão digital AcoustID não aplicável a MIDI ou notas manuais.</div>
                  } @else {
                    <div>Duração: <span class="text-slate-200">{{ targetB().acoustid.duration }}s</span></div>
                    <div class="truncate text-[color:var(--arkhe-dark-text-muted)]">Impressão: {{ targetB().acoustid.fingerprint }}</div>
                    <div>Autenticação do Cliente: <span class="text-sky-300 font-bold">Não consultado nesta sessão</span></div>
                  }
                </div>
              </div>
            </div>
          }
          @case (4) {
            <div class="space-y-3">
              <div class="flex items-center justify-between">
                <h3 class="font-bold text-sm text-white flex items-center gap-2">
                  <mat-icon class="text-amber-400 text-base" svgIcon="radar"></mat-icon>
                  Etapa 4: Identificação Comercial ACRCloud (<code class="text-amber-300 text-xs">acrcloud_identify</code>)
                </h3>
                <span class="text-purple-400 font-mono text-[11px] flex items-center gap-1">
                  <span class="w-1.5 h-1.5 rounded-full bg-purple-400"></span>
                  @if (pipeline.sessionMode() === 'server_upload') {
                    Status da sessão: {{ pipeline.activeIdentityStatus() }}
                  } @else {
                    Identificação externa não executada
                  }
                </span>
              </div>
              <p class="text-slate-400">
                Consulta o banco global de impressões digitais de transmissão da ACRCloud via <code class="text-amber-300">ACRCloudRecognizer.recognize_by_file</code> no servidor.
              </p>
              <div class="grid grid-cols-1 md:grid-cols-2 gap-3 font-mono">
                <div class="p-3 rounded-lg bg-slate-900 border border-slate-800 space-y-1">
                  <div class="text-amber-400 font-bold">Registro ACR do Alvo A</div>
                  @if (pipeline.isCustomSession()) {
                    <div class="text-slate-400">Não executado (sessão personalizada)</div>
                  } @else {
                    <div>Status: <span class="text-emerald-300">{{ targetA().acrcloud.status }}</span></div>
                    <div>Faixa: <span class="text-slate-200">{{ targetA().acrcloud.recordings[0]?.title || targetA().title }}</span></div>
                    <div>Método de Auth: <span class="text-purple-300">Metadados do preset</span></div>
                    <div>Pontuação: <span class="text-slate-200">{{ targetA().acrcloud.recordings[0]?.score || 100 }}/100</span></div>
                  }
                </div>
                <div class="p-3 rounded-lg bg-slate-900 border border-slate-800 space-y-1">
                  <div class="text-rose-400 font-bold">Registro ACR do Alvo B</div>
                  @if (pipeline.isCustomSession()) {
                    <div class="text-slate-400">Não executado (sessão personalizada)</div>
                  } @else {
                    <div>Status: <span class="text-emerald-300">{{ targetB().acrcloud.status }}</span></div>
                    <div>Faixa: <span class="text-slate-200">{{ targetB().acrcloud.recordings[0]?.title || targetB().title }}</span></div>
                    <div>Método de Auth: <span class="text-purple-300">Metadados do preset</span></div>
                    <div>Pontuação: <span class="text-slate-200">{{ targetB().acrcloud.recordings[0]?.score || 100 }}/100</span></div>
                  }
                </div>
              </div>
            </div>
          }
          @case (45) {
            <div class="space-y-3">
              <div class="flex items-center justify-between">
                <h3 class="font-bold text-sm text-white flex items-center gap-2">
                  <mat-icon class="text-sky-400 text-base" svgIcon="hub"></mat-icon>
                  Etapa 4b: Embeddings de Áudio CLAP (<code class="text-amber-300 text-xs">clap_embed & cosine_similarity</code>)
                </h3>
                <span class="text-[color:var(--arkhe-dark-text-muted)] font-mono text-[11px]">Espaço Latente Contrastivo de 512 Dimensões</span>
              </div>
              <p class="text-slate-400">
                Extrai embeddings latentes multimodais de 512 dimensões usando CLAP (Contrastive Language-Audio Pretraining) e calcula a similaridade de cosseno normalizada em L2.
              </p>
              <div class="p-3 rounded-lg bg-slate-900 border border-slate-800 space-y-2 font-mono">
                <div class="flex items-center justify-between">
                  <span class="text-slate-300">Proximidade de Cosseno CLAP:</span>
                  <span class="text-base font-bold text-sky-400">
                    {{ pipeline.isCustomSession() ? 'Não medido' : pipeline.activeClapCosine().toFixed(3) }}
                  </span>
                </div>
                <div class="w-full bg-slate-950 rounded-full h-2 overflow-hidden border border-slate-800">
                  <div class="bg-gradient-to-r from-sky-500 to-indigo-500 h-2 rounded-full" [style.width.%]="pipeline.isCustomSession() ? 0 : pipeline.activeClapCosine() * 100"></div>
                </div>
                <p class="text-[11px] text-slate-400">
                  {{ pipeline.isCustomSession() ? 'Embeddings CLAP requerem arquivos de áudio WAV/MP3 via CLI local.' : 'Pontuação de cosseno > 0,70 indica forte proximidade acústica de timbre, groove rítmico e estilo.' }}
                </p>
              </div>
            </div>
          }
          @case (5) {
            <div class="space-y-3">
              <div class="flex items-center justify-between">
                <h3 class="font-bold text-sm text-white flex items-center gap-2">
                  <mat-icon class="text-amber-400 text-base" svgIcon="insights"></mat-icon>
                  Etapa 5: Extração Melódica e Alinhamento Smith-Waterman
                </h3>
                <span class="text-[color:var(--arkhe-dark-text-muted)] font-mono text-[11px]">Demucs &rarr; basic-pitch &rarr; extract_skyline &rarr; SW</span>
              </div>
              <p class="text-slate-400">
                1. <strong>Demucs</strong> extrai os vocais principais (<code class="text-slate-200">--two-stems=vocals</code>).
                2. <strong>Basic-Pitch</strong> converte vocais monofônicos em notas MIDI.
                3. <strong>Contorno Skyline</strong> filtra polifonia e ligaduras.
                4. <strong>Intervalos</strong> convertem alturas em saltos de semitons independentes de transposição.
                5. <strong>Smith-Waterman</strong> calcula o alinhamento local com tolerância de &plusmn;1 semitom.
              </p>
              <div class="grid grid-cols-2 sm:grid-cols-4 gap-2 font-mono text-center">
                <div class="p-2.5 rounded-lg bg-slate-900 border border-slate-800">
                  <span class="text-[10px] text-slate-400 block">NOTAS SKYLINE A</span>
                  <span class="text-sm font-bold text-amber-400">{{ pipeline.similarityResult().skylineALength }} notas</span>
                </div>
                <div class="p-2.5 rounded-lg bg-slate-900 border border-slate-800">
                  <span class="text-[10px] text-slate-400 block">NOTAS SKYLINE B</span>
                  <span class="text-sm font-bold text-rose-400">{{ pipeline.similarityResult().skylineBLength }} notas</span>
                </div>
                <div class="p-2.5 rounded-lg bg-slate-900 border border-slate-800">
                  <span class="text-[10px] text-slate-400 block">INTERVALOS ALINHADOS</span>
                  <span class="text-sm font-bold text-emerald-400">{{ pipeline.similarityResult().alignedLength }} passos</span>
                </div>
                <div class="p-2.5 rounded-lg bg-slate-900 border border-slate-800">
                  <span class="text-[10px] text-slate-400 block">PONTUAÇÃO NORMALIZADA</span>
                  <span class="text-sm font-bold text-purple-400">{{ (pipeline.similarityResult().normalizedScore * 100).toFixed(1) }}%</span>
                </div>
              </div>
            </div>
          }
        }
      </div>
    </div>
  `,
})
export class PipelineStepper {
  private readonly elementRef = inject<ElementRef<HTMLElement>>(ElementRef);
  readonly pipeline = inject(PipelineService);
  readonly stageOrder = [1, 2, 3, 4, 45, 5] as const;
  readonly selectedStage = signal<number>(5);

  onStageKeydown(event: KeyboardEvent, currentStage: number): void {
    const currentIndex = this.stageOrder.indexOf(currentStage as (typeof this.stageOrder)[number]);
    if (currentIndex === -1) {
      return;
    }

    let nextIndex: number | null = null;
    switch (event.key) {
      case 'ArrowRight':
        nextIndex = (currentIndex + 1) % this.stageOrder.length;
        break;
      case 'ArrowLeft':
        nextIndex = (currentIndex - 1 + this.stageOrder.length) % this.stageOrder.length;
        break;
      case 'Home':
        nextIndex = 0;
        break;
      case 'End':
        nextIndex = this.stageOrder.length - 1;
        break;
      default:
        return;
    }

    event.preventDefault();
    const nextStage = this.stageOrder[nextIndex];
    this.selectedStage.set(nextStage);
    const nextTab = this.elementRef.nativeElement.querySelector<HTMLButtonElement>(
      `#pipeline-stage-tab-${nextStage}`
    );
    nextTab?.focus();
  }

  targetA() {
    return this.pipeline.activeTargetA();
  }

  targetB() {
    return this.pipeline.activeTargetB();
  }
}
