import {
  ChangeDetectionStrategy,
  Component,
  OnDestroy,
  computed,
  inject,
  signal,
} from '@angular/core';
import { NativeDialogRef } from '../shared/accessible-dialog';
import { MatIconModule } from '@angular/material/icon';
import { PipelineService } from '../services/pipeline.service';
import {
  MelodicNote,
  ServerAnalysisJob,
  ServerStageState,
} from '../models/pipeline.model';
import { AccessibleTextInput } from '../shared/accessible-form-controls';

export const CUSTOM_BENCHMARK_DIALOG_TITLE_ID = 'custom-benchmark-dialog-title';

const ACCEPTED_EXTENSIONS = '.wav,.mp3,.flac,.ogg,.mid,.midi';

function createDefaultStages(): ServerStageState[] {
  return [
    { id: 'sha256', order: '01', label: 'SHA-256', status: 'pending', progress: 0, detail: 'Aguardando' },
    { id: 'acrcloud', order: '02', label: 'ACRCloud', status: 'pending', progress: 0, detail: 'Aguardando' },
    { id: 'demucs', order: '03', label: 'Demucs Vocais', status: 'pending', progress: 0, detail: 'Aguardando' },
    { id: 'basic_pitch', order: '04', label: 'Basic-Pitch MIDI', status: 'pending', progress: 0, detail: 'Aguardando' },
    { id: 'smith_waterman', order: '05', label: 'Smith-Waterman', status: 'pending', progress: 0, detail: 'Aguardando' },
  ];
}

@Component({
  selector: 'app-custom-benchmark-modal',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [MatIconModule, AccessibleTextInput],
  template: `
    <div class="bg-[#161c27] border border-slate-700/80 rounded-xl w-full max-w-[920px] max-h-[90vh] flex flex-col shadow-2xl overflow-hidden mx-auto">
      <!-- Modal Header -->
      <div class="px-6 py-5 border-b border-slate-800 flex items-start justify-between gap-4 bg-[#161c27]">
        <div class="flex items-start gap-3.5">
          <div class="w-10 h-10 rounded-lg bg-amber-500/15 border border-amber-500/40 flex items-center justify-center shrink-0 mt-0.5 text-amber-400">
            <mat-icon class="text-[22px]" aria-hidden="true" svgIcon="graphic_eq"></mat-icon>
          </div>
          <div>
            <h3 [id]="titleId" class="text-base sm:text-lg font-semibold text-slate-100 leading-snug">
              Análise Forense por Upload (Servidor + ACRCloud)
            </h3>
            <p class="text-xs text-slate-400 mt-0.5">
              Envie arquivos de áudio ou MIDI para separação vocal Demucs, Basic-Pitch e identificação ACRCloud
            </p>
          </div>
        </div>

        <button
          type="button"
          (click)="closeModal()"
          aria-label="Fechar comparador melódico personalizado"
          title="Fechar modal"
          class="w-8 h-8 rounded-lg flex items-center justify-center text-slate-400 hover:text-white hover:bg-slate-800 transition shrink-0"
        >
          <mat-icon class="text-lg" aria-hidden="true" svgIcon="close"></mat-icon>
        </button>
      </div>

      <!-- Mode Switcher -->
      <div class="px-6 pt-4 bg-[#161c27] flex flex-wrap items-center justify-between gap-2">
        <div class="inline-flex rounded-lg bg-[#080e19] border border-slate-800 p-1 font-mono text-xs" role="tablist" aria-label="Modo de entrada">
          <button
            type="button"
            role="tab"
            [attr.aria-selected]="mode() === 'upload'"
            [disabled]="isSubmitting()"
            (click)="setMode('upload')"
            class="px-3 py-1.5 rounded-md transition"
            [class]="mode() === 'upload' ? 'bg-amber-500/20 text-amber-300 border border-amber-500/40 font-semibold' : 'text-slate-400 hover:text-slate-200 border border-transparent'"
          >
            Upload de Áudio / MIDI (Servidor)
          </button>
          <button
            type="button"
            role="tab"
            [attr.aria-selected]="mode() === 'manual'"
            [disabled]="isSubmitting()"
            (click)="setMode('manual')"
            class="px-3 py-1.5 rounded-md transition"
            [class]="mode() === 'manual' ? 'bg-amber-500/20 text-amber-300 border border-amber-500/40 font-semibold' : 'text-slate-400 hover:text-slate-200 border border-transparent'"
          >
            Notas Manuais (Local)
          </button>
        </div>

        <span class="text-[11px] font-mono text-slate-400">
          Formatos: .wav · .mp3 · .flac · .ogg · .mid · .midi
        </span>
      </div>

      <!-- Modal Body -->
      <div class="p-6 overflow-y-auto flex flex-col gap-5">
        @if (mode() === 'upload') {
          <!-- Dual Side-by-Side Upload Slots -->
          <div class="grid grid-cols-1 md:grid-cols-2 gap-4">
            <!-- Left Slot: ALVO A -->
            <div
              class="rounded-xl bg-[#1a202b] border border-amber-500/50 p-4 flex flex-col gap-3.5 transition"
              [class.ring-2]="dragOverA()"
              [class.ring-amber-400]="dragOverA()"
              (dragover)="onDragOver($event, 'A')"
              (dragleave)="dragOverA.set(false)"
              (drop)="onDrop($event, 'A')"
            >
              <div class="flex items-center justify-between">
                <div class="flex items-center gap-2">
                  <span class="w-2 h-2 rounded-full bg-amber-500"></span>
                  <span class="font-mono text-xs text-amber-300 font-semibold tracking-wider">ALVO A</span>
                </div>
                <span class="font-mono text-[10px] text-slate-400 bg-[#080e19] px-2 py-0.5 rounded border border-slate-700/80">
                  CANAL PRIMÁRIO
                </span>
              </div>

              <input
                #fileInputA
                id="upload-file-a"
                type="file"
                [attr.accept]="acceptedExtensions"
                [disabled]="isSubmitting()"
                (change)="onFileSelected($event, 'A')"
                class="sr-only arkhe-focus-ring border-[color:var(--arkhe-input-border,#71717a)] focus-visible:outline-2"
              />

              @if (fileA(); as fA) {
                <div class="flex items-center justify-between gap-3 bg-[#080e19] border border-slate-700/80 rounded-lg px-3 py-2.5">
                  <div class="flex items-center gap-2.5 min-w-0">
                    <mat-icon class="text-amber-400 text-[18px] shrink-0" aria-hidden="true" svgIcon="audio_file"></mat-icon>
                    <span class="font-mono text-xs text-slate-100 truncate" [title]="fA.name">
                      {{ fA.name }} ({{ formatBytes(fA.size) }})
                    </span>
                  </div>
                  <label
                    for="upload-file-a"
                    class="font-mono text-[11px] text-slate-300 hover:text-white bg-slate-800 hover:bg-slate-700 px-2.5 py-1 rounded border border-slate-700 transition cursor-pointer shrink-0"
                  >
                    Substituir
                  </label>
                </div>
              } @else {
                <label
                  for="upload-file-a"
                  class="flex flex-col items-center justify-center gap-1.5 bg-[#080e19] border border-dashed border-amber-500/40 hover:border-amber-400 rounded-lg px-3 py-4 text-center cursor-pointer transition"
                >
                  <mat-icon class="text-amber-400 text-xl" aria-hidden="true" svgIcon="upload_file"></mat-icon>
                  <span class="font-mono text-xs text-slate-200">Selecionar arquivo do Alvo A</span>
                  <span class="text-[11px] text-slate-400">Arraste áudio ou MIDI aqui, ou clique</span>
                </label>
              }

              <div class="grid grid-cols-2 gap-2.5">
                <app-accessible-text-input
                  controlId="upload-title-a"
                  label="TÍTULO"
                  labelClass="text-[10px] font-mono text-slate-400 uppercase block"
                  size="sm"
                  [value]="titleA()"
                  (valueChange)="titleA.set($event)"
                  placeholder="Faixa A (Mix Master)"
                  accent="amber"
                  [compact]="true"
                />
                <app-accessible-text-input
                  controlId="upload-artist-a"
                  label="ARTISTA"
                  labelClass="text-[10px] font-mono text-slate-400 uppercase block"
                  size="sm"
                  [value]="artistA()"
                  (valueChange)="artistA.set($event)"
                  placeholder="Opcional"
                  accent="amber"
                  [compact]="true"
                />
              </div>
            </div>

            <!-- Right Slot: ALVO B -->
            <div
              class="rounded-xl bg-[#1a202b] border border-rose-400/50 p-4 flex flex-col gap-3.5 transition"
              [class.ring-2]="dragOverB()"
              [class.ring-rose-400]="dragOverB()"
              (dragover)="onDragOver($event, 'B')"
              (dragleave)="dragOverB.set(false)"
              (drop)="onDrop($event, 'B')"
            >
              <div class="flex items-center justify-between">
                <div class="flex items-center gap-2">
                  <span class="w-2 h-2 rounded-full bg-rose-400"></span>
                  <span class="font-mono text-xs text-rose-300 font-semibold tracking-wider">ALVO B</span>
                </div>
                <span class="font-mono text-[10px] text-slate-400 bg-[#080e19] px-2 py-0.5 rounded border border-slate-700/80">
                  REFERÊNCIA
                </span>
              </div>

              <input
                #fileInputB
                id="upload-file-b"
                type="file"
                [attr.accept]="acceptedExtensions"
                [disabled]="isSubmitting()"
                (change)="onFileSelected($event, 'B')"
                class="sr-only arkhe-focus-ring border-[color:var(--arkhe-input-border,#71717a)] focus-visible:outline-2"
              />

              @if (fileB(); as fB) {
                <div class="flex items-center justify-between gap-3 bg-[#080e19] border border-slate-700/80 rounded-lg px-3 py-2.5">
                  <div class="flex items-center gap-2.5 min-w-0">
                    <mat-icon class="text-rose-400 text-[18px] shrink-0" aria-hidden="true" svgIcon="audio_file"></mat-icon>
                    <span class="font-mono text-xs text-slate-100 truncate" [title]="fB.name">
                      {{ fB.name }} ({{ formatBytes(fB.size) }})
                    </span>
                  </div>
                  <label
                    for="upload-file-b"
                    class="font-mono text-[11px] text-slate-300 hover:text-white bg-slate-800 hover:bg-slate-700 px-2.5 py-1 rounded border border-slate-700 transition cursor-pointer shrink-0"
                  >
                    Substituir
                  </label>
                </div>
              } @else {
                <label
                  for="upload-file-b"
                  class="flex flex-col items-center justify-center gap-1.5 bg-[#080e19] border border-dashed border-rose-400/40 hover:border-rose-300 rounded-lg px-3 py-4 text-center cursor-pointer transition"
                >
                  <mat-icon class="text-rose-400 text-xl" aria-hidden="true" svgIcon="upload_file"></mat-icon>
                  <span class="font-mono text-xs text-slate-200">Selecionar arquivo do Alvo B</span>
                  <span class="text-[11px] text-slate-400">Arraste áudio ou MIDI aqui, ou clique</span>
                </label>
              }

              <div class="grid grid-cols-2 gap-2.5">
                <app-accessible-text-input
                  controlId="upload-title-b"
                  label="TÍTULO"
                  labelClass="text-[10px] font-mono text-slate-400 uppercase block"
                  size="sm"
                  [value]="titleB()"
                  (valueChange)="titleB.set($event)"
                  placeholder="Faixa B (Referência)"
                  accent="rose"
                  [compact]="true"
                />
                <app-accessible-text-input
                  controlId="upload-artist-b"
                  label="ARTISTA"
                  labelClass="text-[10px] font-mono text-slate-400 uppercase block"
                  size="sm"
                  [value]="artistB()"
                  (valueChange)="artistB.set($event)"
                  placeholder="Opcional"
                  accent="rose"
                  [compact]="true"
                />
              </div>
            </div>
          </div>

          <!-- Horizontal 5-Step Server Execution Progress Panel -->
          <div class="rounded-xl bg-[#080e19] border border-slate-800 p-5 flex flex-col gap-4">
            <div class="flex flex-wrap items-center justify-between gap-2">
              <h4 class="font-mono text-xs sm:text-sm text-slate-100 font-medium">
                Execução do Pipeline no Servidor
              </h4>
              <span class="font-mono text-[11px] text-amber-300">
                {{ stageSummaryLabel() }}
              </span>
            </div>

            <div class="grid grid-cols-2 sm:grid-cols-5 gap-3">
              @for (stage of stages(); track stage.id) {
                <div
                  class="flex flex-col gap-2 p-3 rounded-lg border transition"
                  [class]="stageCardClass(stage)"
                >
                  <div class="flex items-center justify-between">
                    <span
                      class="font-mono text-[10px]"
                      [class]="stage.status === 'completed' ? 'text-emerald-400' : stage.status === 'running' ? 'text-amber-300' : stage.status === 'error' ? 'text-rose-400' : 'text-slate-400'"
                    >
                      {{ stage.order }}
                    </span>
                    @if (stage.status === 'completed') {
                      <mat-icon class="text-emerald-400 text-[18px]" aria-hidden="true" svgIcon="check_circle"></mat-icon>
                    } @else if (stage.status === 'running') {
                      <span class="font-mono text-[10px] text-amber-300 font-semibold">{{ stage.progress }}%</span>
                    } @else if (stage.status === 'error') {
                      <mat-icon class="text-rose-400 text-[18px]" aria-hidden="true" svgIcon="error_outline"></mat-icon>
                    } @else {
                      <mat-icon class="text-slate-500 text-[16px]" aria-hidden="true" svgIcon="hourglass_empty"></mat-icon>
                    }
                  </div>

                  <span class="text-xs font-medium" [class]="stage.status === 'pending' ? 'text-slate-400' : 'text-slate-100'">
                    {{ stage.label }}
                  </span>

                  @if (stage.status === 'running') {
                    <div class="w-full h-1.5 bg-slate-800 rounded-full overflow-hidden mt-auto">
                      <div class="h-full bg-amber-500 rounded-full transition-all" [style.width.%]="stage.progress"></div>
                    </div>
                  } @else if (stage.id === 'acrcloud' && stage.status === 'completed' && stage.score !== undefined) {
                    <span class="inline-flex items-center px-1.5 py-0.5 rounded bg-rose-500/15 border border-rose-400/30 font-mono text-[10px] text-rose-300 w-fit">
                      Identificado · {{ stage.score }}/100
                    </span>
                  } @else {
                    <span
                      class="font-mono text-[10px] truncate"
                      [class]="stage.status === 'completed' ? 'text-emerald-400' : stage.status === 'error' ? 'text-rose-300' : 'text-slate-400'"
                      [title]="stage.detail"
                    >
                      {{ stage.detail }}
                    </span>
                  }
                </div>
              }
            </div>

            <!-- Monospace Isolation Status Line -->
            <div class="pt-2 border-t border-slate-800/80 flex items-center gap-2">
              <span class="w-1.5 h-1.5 rounded-full bg-emerald-400 shrink-0"></span>
              <p class="font-mono text-[11px] text-slate-400">
                @if (activeJob(); as job) {
                  Job #{{ job.jobId }} · Isolamento de sessão ativa · Nenhum metadado de preset reutilizado
                } @else {
                  Sessão isolada sob demanda · Arquivos temporários 0o600 removidos após conclusão · Nenhum metadado de preset reutilizado
                }
              </p>
            </div>
          </div>
        } @else {
          <!-- Manual 0.5-beat Pitch Tokens Mode -->
          <div class="space-y-4 text-xs font-mono">
            <div class="space-y-2 p-3.5 rounded-xl bg-slate-950 border border-amber-500/30">
              <app-accessible-text-input
                controlId="custom-notes-a"
                label="NOTAS DO ALVO A (ex.: F4 G4 A4 F4 D4 C4 D4 ou 65 67 69 65 62 60 62):"
                labelClass="text-amber-400 font-bold block"
                [value]="notesInputA()"
                (valueChange)="notesInputA.set($event)"
                placeholder="F4 F4 G4 A4 F4 D4 F4 D4 C4 D4 F4 G4 A4"
                accent="amber"
              />
              <div class="grid grid-cols-1 sm:grid-cols-2 gap-2">
                <app-accessible-text-input
                  controlId="custom-title-a"
                  label="Título do Alvo A"
                  labelClass="text-[11px] text-slate-400 font-medium block"
                  size="sm"
                  [value]="titleA()"
                  (valueChange)="titleA.set($event)"
                  placeholder="Título A"
                  accent="amber"
                  [compact]="true"
                />
                <app-accessible-text-input
                  controlId="custom-artist-a"
                  label="Artista do Alvo A"
                  labelClass="text-[11px] text-slate-400 font-medium block"
                  size="sm"
                  [value]="artistA()"
                  (valueChange)="artistA.set($event)"
                  placeholder="Artista A"
                  accent="amber"
                  [compact]="true"
                />
              </div>
            </div>

            <div class="space-y-2 p-3.5 rounded-xl bg-slate-950 border border-rose-500/30">
              <app-accessible-text-input
                controlId="custom-notes-b"
                label="NOTAS DO ALVO B (Suposta Infração / Comparação):"
                labelClass="text-rose-400 font-bold block"
                [value]="notesInputB()"
                (valueChange)="notesInputB.set($event)"
                placeholder="F4 F4 G4 A4 F4 D4 F4 D4 C4 D4 F4 G4 A4"
                accent="rose"
              />
              <div class="grid grid-cols-1 sm:grid-cols-2 gap-2">
                <app-accessible-text-input
                  controlId="custom-title-b"
                  label="Título do Alvo B"
                  labelClass="text-[11px] text-slate-400 font-medium block"
                  size="sm"
                  [value]="titleB()"
                  (valueChange)="titleB.set($event)"
                  placeholder="Título B"
                  accent="rose"
                  [compact]="true"
                />
                <app-accessible-text-input
                  controlId="custom-artist-b"
                  label="Artista do Alvo B"
                  labelClass="text-[11px] text-slate-400 font-medium block"
                  size="sm"
                  [value]="artistB()"
                  (valueChange)="artistB.set($event)"
                  placeholder="Artista B"
                  accent="rose"
                  [compact]="true"
                />
              </div>
            </div>
          </div>
        }

        @if (error()) {
          <div role="alert" class="px-4 py-3 rounded-lg bg-rose-950/60 border border-rose-500/40 text-rose-200 text-xs font-mono">
            {{ error() }}
          </div>
        }
      </div>

      <!-- Footer Bar -->
      <div class="px-6 py-4 bg-[#1a202b] border-t border-slate-800 flex items-center justify-between gap-3">
        @if (isSubmitting()) {
          <button
            type="button"
            (click)="cancelActiveJob()"
            class="px-4 py-2 rounded-lg border border-rose-400/40 text-rose-300 hover:bg-rose-500/15 font-mono text-xs transition"
          >
            Cancelar Job
          </button>
        } @else {
          <button
            type="button"
            (click)="closeModal()"
            class="px-4 py-2 rounded-lg border border-slate-700 bg-slate-800 text-slate-300 text-xs font-mono hover:bg-slate-700 transition"
          >
            Cancelar
          </button>
        }

        @if (mode() === 'upload') {
          <button
            type="button"
            [disabled]="isSubmitting() || !fileA() || !fileB()"
            (click)="submitUpload()"
            class="px-5 py-2 rounded-lg font-mono text-xs font-semibold flex items-center gap-2 transition"
            [class]="isSubmitting() || !fileA() || !fileB()
              ? 'bg-amber-500/40 text-slate-950 cursor-not-allowed opacity-75'
              : 'bg-amber-500 hover:bg-amber-400 text-slate-950 shadow-lg shadow-amber-500/20 cursor-pointer'"
          >
            <span>{{ isSubmitting() ? 'Processando Pipeline...' : 'Executar Análise no Servidor' }}</span>
          </button>
        } @else {
          <button
            type="button"
            (click)="applyCustom()"
            class="px-4 py-2 rounded-lg bg-amber-500 hover:bg-amber-400 text-slate-950 font-bold text-xs font-mono transition shadow-lg shadow-amber-500/20"
          >
            Aplicar ao Pipeline e Executar S-W
          </button>
        }
      </div>
    </div>
  `,
})
export class CustomBenchmarkModal implements OnDestroy {
  readonly pipeline = inject(PipelineService);
  readonly dialogRef = inject(NativeDialogRef<void>);
  readonly titleId = CUSTOM_BENCHMARK_DIALOG_TITLE_ID;
  readonly acceptedExtensions = ACCEPTED_EXTENSIONS;

  readonly mode = signal<'upload' | 'manual'>('upload');
  readonly error = signal('');
  readonly isSubmitting = signal(false);
  readonly dragOverA = signal(false);
  readonly dragOverB = signal(false);

  readonly fileA = signal<File | null>(null);
  readonly fileB = signal<File | null>(null);
  readonly activeJob = signal<ServerAnalysisJob | null>(null);
  readonly stages = signal<ServerStageState[]>(createDefaultStages());

  readonly notesInputA = signal<string>('F4 F4 G4 A4 F4 D4 F4 D4 C4 D4 F4 G4 A4 G4 F4 D4');
  readonly titleA = signal<string>('');
  readonly artistA = signal<string>('');

  readonly notesInputB = signal<string>('F4 F4 G4 A4 F4 D4 F4 D4 C4 D4 F4 G4 A4 G4 F4 D4');
  readonly titleB = signal<string>('');
  readonly artistB = signal<string>('');

  private pollTimer: ReturnType<typeof setTimeout> | null = null;
  private destroyed = false;

  readonly stageSummaryLabel = computed(() => {
    const job = this.activeJob();
    const list = this.stages();
    if (!job) return 'AGUARDANDO ENVIO';
    if (job.status === 'completed') return 'CONCLUÍDO · 5 DE 5';
    if (job.status === 'failed') return 'FALHA NA EXECUÇÃO';
    if (job.status === 'cancelled') return 'JOB CANCELADO';
    const runningIdx = list.findIndex((s) => s.status === 'running');
    if (runningIdx >= 0) {
      return `ETAPA ${runningIdx + 1} DE ${list.length} · EM EXECUÇÃO`;
    }
    const doneCount = list.filter((s) => s.status === 'completed' || s.status === 'skipped').length;
    return `ETAPA ${Math.min(doneCount + 1, list.length)} DE ${list.length} · EM EXECUÇÃO`;
  });

  ngOnDestroy(): void {
    this.destroyed = true;
    this.clearPollTimer();
  }

  setMode(next: 'upload' | 'manual'): void {
    this.error.set('');
    this.mode.set(next);
  }

  closeModal(): void {
    this.clearPollTimer();
    this.dialogRef.close();
  }

  stageCardClass(stage: ServerStageState): string {
    switch (stage.status) {
      case 'completed':
        return 'bg-[#161c27] border-emerald-400/35';
      case 'running':
        return 'bg-[#161c27] border-amber-500/60';
      case 'error':
        return 'bg-rose-950/30 border-rose-500/50';
      case 'skipped':
        return 'bg-[#161c27]/80 border-slate-700/80';
      default:
        return 'bg-[#161c27]/50 border-slate-800/70 opacity-60';
    }
  }

  formatBytes(bytes: number): string {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  }

  onDragOver(event: DragEvent, side: 'A' | 'B'): void {
    event.preventDefault();
    if (side === 'A') this.dragOverA.set(true);
    else this.dragOverB.set(true);
  }

  onDrop(event: DragEvent, side: 'A' | 'B'): void {
    event.preventDefault();
    if (side === 'A') this.dragOverA.set(false);
    else this.dragOverB.set(false);
    const file = event.dataTransfer?.files?.[0] ?? null;
    if (file) this.assignFile(side, file);
  }

  onFileSelected(event: Event, side: 'A' | 'B'): void {
    const input = event.target as HTMLInputElement;
    const file = input.files?.[0] ?? null;
    if (file) this.assignFile(side, file);
  }

  assignFile(side: 'A' | 'B', file: File): void {
    this.error.set('');
    const baseName = file.name.replace(/\.[^.]+$/, '');
    if (side === 'A') {
      this.fileA.set(file);
      if (!this.titleA().trim()) this.titleA.set(baseName);
    } else {
      this.fileB.set(file);
      if (!this.titleB().trim()) this.titleB.set(baseName);
    }
  }

  async submitUpload(): Promise<void> {
    const fA = this.fileA();
    const fB = this.fileB();
    if (!fA || !fB) {
      this.error.set('Selecione os arquivos do Alvo A e do Alvo B antes de iniciar.');
      return;
    }

    this.error.set('');
    this.isSubmitting.set(true);
    this.stages.set(createDefaultStages());
    this.activeJob.set(null);

    try {
      const form = new FormData();
      form.append('fileA', fA, fA.name);
      form.append('fileB', fB, fB.name);
      if (this.titleA().trim()) form.append('titleA', this.titleA().trim());
      if (this.artistA().trim()) form.append('artistA', this.artistA().trim());
      if (this.titleB().trim()) form.append('titleB', this.titleB().trim());
      if (this.artistB().trim()) form.append('artistB', this.artistB().trim());

      const response = await fetch('/api/analyze/upload', {
        method: 'POST',
        body: form,
      });

      const payload = (await response.json().catch(() => ({}))) as Partial<ServerAnalysisJob> & {
        error?: string | { message?: string };
      };

      if (!response.ok) {
        const msg =
          typeof payload.error === 'string'
            ? payload.error
            : payload.error?.message || `Falha no envio (HTTP ${response.status}).`;
        this.error.set(msg);
        this.isSubmitting.set(false);
        return;
      }

      const job = payload as ServerAnalysisJob;
      this.activeJob.set(job);
      if (Array.isArray(job.stages)) {
        this.stages.set(job.stages);
      }

      if (job.status === 'completed') {
        this.finishJob(job);
      } else if (job.status === 'failed') {
        this.error.set(job.error?.message || 'Falha na execução do pipeline no servidor.');
        this.isSubmitting.set(false);
      } else {
        this.schedulePoll(job.jobId);
      }
    } catch {
      this.error.set('Não foi possível conectar ao servidor de análise. Verifique se o backend está ativo.');
      this.isSubmitting.set(false);
    }
  }

  private schedulePoll(jobId: string): void {
    this.clearPollTimer();
    if (this.destroyed) return;
    this.pollTimer = setTimeout(() => {
      void this.pollJob(jobId);
    }, 350);
  }

  private async pollJob(jobId: string): Promise<void> {
    if (this.destroyed) return;
    try {
      const response = await fetch(`/api/analyze/jobs/${encodeURIComponent(jobId)}`);
      if (!response.ok) {
        this.error.set(`Não foi possível consultar o status do job #${jobId}.`);
        this.isSubmitting.set(false);
        return;
      }
      const job = (await response.json()) as ServerAnalysisJob;
      this.activeJob.set(job);
      if (Array.isArray(job.stages)) {
        this.stages.set(job.stages);
      }

      if (job.status === 'completed') {
        this.finishJob(job);
        return;
      }
      if (job.status === 'failed') {
        this.error.set(job.error?.message || 'O pipeline Python falhou ao processar os arquivos.');
        this.isSubmitting.set(false);
        return;
      }
      if (job.status === 'cancelled') {
        this.isSubmitting.set(false);
        return;
      }

      this.schedulePoll(jobId);
    } catch {
      this.error.set('Erro de rede ao consultar o progresso do servidor.');
      this.isSubmitting.set(false);
    }
  }

  private finishJob(job: ServerAnalysisJob): void {
    this.clearPollTimer();
    this.isSubmitting.set(false);
    this.pipeline.hydrateFromServerJob(job);
    this.dialogRef.close();
  }

  async cancelActiveJob(): Promise<void> {
    const job = this.activeJob();
    this.clearPollTimer();
    if (job) {
      await fetch(`/api/analyze/jobs/${encodeURIComponent(job.jobId)}`, {
        method: 'DELETE',
      }).catch(() => undefined);
    }
    this.isSubmitting.set(false);
    this.error.set('Job cancelado pelo usuário.');
  }

  private clearPollTimer(): void {
    if (this.pollTimer !== null) {
      clearTimeout(this.pollTimer);
      this.pollTimer = null;
    }
  }

  private parseNotes(str: string): MelodicNote[] {
    const tokens = str.trim().split(/\s+/).filter(Boolean);
    if (tokens.length < 2 || tokens.length > 128) {
      throw new Error('Informe entre 2 e 128 notas em cada melodia.');
    }
    const noteMap: Record<string, number> = {
      C: 0, 'C#': 1, Db: 1, D: 2, 'D#': 3, Eb: 3, E: 4, F: 5, 'F#': 6, Gb: 6,
      G: 7, 'G#': 8, Ab: 8, A: 9, 'A#': 10, Bb: 10, B: 11,
    };

    const notes: MelodicNote[] = [];
    let currentOnset = 0;

    for (const token of tokens) {
      let midi = 60;
      let name = token;

      if (/^\d+$/.test(token)) {
        midi = parseInt(token, 10);
        name = `M${midi}`;
      } else {
        const match = token.match(/^([A-Ga-g][#b]?)(-?\d+)?$/);
        if (match) {
          const letter = match[1][0].toUpperCase() + match[1].slice(1);
          const oct = match[2] !== undefined ? parseInt(match[2], 10) : 4;
          const semitone = noteMap[letter];
          if (semitone === undefined) throw new Error('Nota inválida: ' + token);
          midi = (oct + 1) * 12 + semitone;
          name = `${letter}${oct}`;
        } else {
          throw new Error('Nota inválida: ' + token);
        }
      }

      if (!Number.isInteger(midi) || midi < 0 || midi > 127) {
        throw new Error('Nota fora do intervalo MIDI 0–127: ' + token);
      }
      notes.push({
        pitch: midi,
        pitchName: name,
        onset: currentOnset,
        duration: 0.5,
      });
      currentOnset += 0.5;
    }

    return notes;
  }

  applyCustom(): void {
    this.error.set('');
    try {
      const notesA = this.parseNotes(this.notesInputA());
      const notesB = this.parseNotes(this.notesInputB());

      this.pipeline.applyManualCustomAnalysis({
        titleA: this.titleA() || 'Melodia Personalizada A',
        artistA: this.artistA() || 'Compositor A',
        notesA,
        titleB: this.titleB() || 'Melodia Personalizada B',
        artistB: this.artistB() || 'Compositor B',
        notesB,
      });

      this.dialogRef.close();
    } catch (error) {
      this.error.set(error instanceof Error ? error.message : 'Não foi possível ler as notas.');
    }
  }
}
