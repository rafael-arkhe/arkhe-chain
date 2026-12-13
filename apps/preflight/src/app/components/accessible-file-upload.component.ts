import {ChangeDetectionStrategy, Component, input, output, signal} from '@angular/core';
import {MatIconModule} from '@angular/material/icon';
import {PreflightIconName} from '../icons/preflight-icons';

let nextUploadInputId = 0;

const AUDIO_EXTENSIONS = new Set([
  '.wav',
  '.wave',
  '.mp3',
  '.flac',
  '.m4a',
  '.mp4',
  '.aac',
  '.ogg',
  '.opus',
  '.aif',
  '.aiff',
]);

export function matchesFileAccept(file: File, accept: string): boolean {
  const tokens = accept
    .split(',')
    .map(t => t.trim().toLowerCase())
    .filter(Boolean);
  if (tokens.length === 0 || tokens.includes('*/*')) {
    return true;
  }

  const fileName = (file.name || '').toLowerCase();
  const fileType = (file.type || '').toLowerCase();

  for (const token of tokens) {
    if (token.startsWith('.')) {
      if (fileName.endsWith(token)) return true;
    } else if (token.endsWith('/*')) {
      const prefix = token.slice(0, -1); // e.g. "audio/"
      if (fileType.startsWith(prefix)) return true;
      if (prefix === 'audio/') {
        for (const ext of AUDIO_EXTENSIONS) {
          if (fileName.endsWith(ext)) return true;
        }
      }
    } else {
      if (fileType === token) return true;
      if (token === 'application/json' && (fileType === 'text/json' || fileName.endsWith('.json'))) {
        return true;
      }
    }
  }

  return false;
}

@Component({
  selector: 'app-accessible-file-upload',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [MatIconModule],
  template: `
    @if (variant() === 'dropzone') {
      <section
        [attr.aria-label]="ariaLabel()"
        data-testid="landing-intake-dropzone"
        (dragenter)="onDragEnter($event)"
        (dragover)="onDragOver($event)"
        (dragleave)="onDragLeave($event)"
        (drop)="onDrop($event)"
        class="rounded-2xl border border-dashed backdrop-blur-md px-5 py-3 flex flex-col sm:flex-row items-center justify-between gap-4 transition-colors"
        [class.border-cyan-400]="isDragging()"
        [class.bg-cyan-950/30]="isDragging()"
        [class.border-cyan-500/50]="!isDragging()"
        [class.bg-slate-900/60]="!isDragging()"
        [class.hover:border-cyan-400/80]="!isDragging()">
        <div class="flex items-center gap-3.5 min-w-0">
          <div class="w-9 h-9 rounded-lg bg-cyan-500/15 border border-cyan-500/30 flex items-center justify-center text-cyan-400 shrink-0">
            <mat-icon class="text-[20px]" aria-hidden="true" [svgIcon]="icon()"></mat-icon>
          </div>
          <div class="flex flex-col sm:flex-row sm:items-center gap-1.5 sm:gap-3 min-w-0">
            <p class="text-sm text-slate-100 font-medium">
              {{ isDragging() ? 'Solte os arquivos aqui para iniciar a verificação' : dropHint() }}
            </p>
            @if (formatHint()) {
              <span class="text-[11px] font-mono text-slate-300 bg-slate-950/80 border border-slate-700/70 px-2 py-0.5 rounded-lg w-fit shrink-0">
                {{ formatHint() }}
              </span>
            }
          </div>
        </div>

        <label
          [attr.for]="inputId()"
          [attr.title]="tooltip()"
          class="shrink-0 relative px-3.5 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-100 text-xs font-medium inline-flex items-center gap-1.5 cursor-pointer transition-colors focus-within:outline-2 focus-within:outline-cyan-400 focus-within:outline-offset-2 focus-visible:outline-2 focus-visible:outline-cyan-400">
          <mat-icon class="text-sm text-cyan-400" aria-hidden="true" [svgIcon]="icon()"></mat-icon>
          <span>{{ label() }}</span>
          @if (srLabelSuffix()) {
            <span class="sr-only"> {{ srLabelSuffix() }}</span>
          }
          <input
            type="file"
            [id]="inputId()"
            [attr.accept]="accept()"
            [multiple]="multiple()"
            class="sr-only"
            (change)="onFileChange($event)" />
        </label>
      </section>
    } @else {
      <label
        [attr.for]="inputId()"
        [attr.title]="tooltip()"
        (dragenter)="onDragEnter($event)"
        (dragover)="onDragOver($event)"
        (dragleave)="onDragLeave($event)"
        (drop)="onDrop($event)"
        class="relative px-3 py-2 rounded-xl text-slate-200 text-xs font-medium inline-flex items-center gap-1 cursor-pointer transition-colors focus-within:outline-2 focus-within:outline-cyan-400 focus-within:outline-offset-2 focus-visible:outline-2 focus-visible:outline-cyan-400"
        [class.bg-cyan-950/60]="isDragging()"
        [class.ring-2]="isDragging()"
        [class.ring-cyan-400]="isDragging()"
        [class.bg-slate-800]="!isDragging()"
        [class.hover:bg-slate-700]="!isDragging()">
        <mat-icon class="text-sm" aria-hidden="true" [svgIcon]="icon()"></mat-icon>
        <span>{{ label() }}</span>
        @if (srLabelSuffix()) {
          <span class="sr-only"> {{ srLabelSuffix() }}</span>
        }
        <input
          type="file"
          [id]="inputId()"
          [attr.accept]="accept()"
          [multiple]="multiple()"
          class="sr-only"
          (change)="onFileChange($event)" />
      </label>
    }
  `,
})
export class AccessibleFileUploadComponent {
  readonly variant = input<'button' | 'dropzone'>('button');
  readonly label = input<string>('Carregar');
  readonly subtitle = input<string>('');
  readonly buttonLabel = input<string>('Procurar no Computador');
  readonly srLabelSuffix = input<string>('');
  readonly tooltip = input<string>('Substituir por arquivo local');
  readonly accept = input<string>('audio/*');
  readonly multiple = input<boolean>(false);
  readonly variant = input<'button' | 'dropzone'>('button');
  readonly dropHint = input<string>('Arraste áudio ou Ledger JSON aqui para verificação rápida');
  readonly formatHint = input<string>('WAV · MP3 · FLAC · JSON');
  readonly ariaLabel = input<string>('Área de importação rápida de arquivos de áudio e Ledger JSON');
  readonly icon = input<PreflightIconName>('upload_file');
  readonly inputId = input<string>(`accessible-file-upload-${++nextUploadInputId}`);
  readonly heading = input<string>('Arraste arquivos de áudio e Ledger JSON para verificar localmente');
  readonly subtitle = input<string>(
    'Processamento 100% offline no navegador via Web Worker com leitura de Manifesto C2PA'
  );
  readonly buttonLabel = input<string>('Selecionar Arquivos');
  readonly ariaLabel = input<string>('');

  readonly isDragging = signal<boolean>(false);

  readonly fileSelected = output<Event>();
  readonly filesSelected = output<File[]>();
  readonly unsupportedFilesDropped = output<string[]>();

  readonly isDragging = signal<boolean>(false);

  onDragEnter(event: DragEvent): void {
    event.preventDefault();
    event.stopPropagation();
    this.isDragging.set(true);
  }

  onDragOver(event: DragEvent): void {
    event.preventDefault();
    event.stopPropagation();
    if (event.dataTransfer) {
      event.dataTransfer.dropEffect = 'copy';
    }
    if (!this.isDragging()) {
      this.isDragging.set(true);
    }
  }

  onDragLeave(event: DragEvent): void {
    event.preventDefault();
    event.stopPropagation();
    const current = event.currentTarget as HTMLElement | null;
    const related = event.relatedTarget as Node | null;
    if (current && related && current.contains(related)) {
      return;
    }
    this.isDragging.set(false);
  }

  onDrop(event: DragEvent): void {
    event.preventDefault();
    event.stopPropagation();
    this.isDragging.set(false);

    const fileList = event.dataTransfer?.files;
    if (!fileList || fileList.length === 0) return;

    const allFiles = Array.from(fileList);
    const accepted: File[] = [];
    const rejected: string[] = [];

    for (const file of allFiles) {
      if (matchesFileAccept(file, this.accept())) {
        accepted.push(file);
      } else {
        rejected.push(file.name);
      }
    }

    if (rejected.length > 0) {
      this.unsupportedFilesDropped.emit(rejected);
    }

    if (accepted.length === 0) return;

    const toEmit = this.multiple() ? accepted : [accepted[0]];
    this.filesSelected.emit(toEmit);
  }

  onFileChange(event: Event): void {
    this.fileSelected.emit(event);
    const inputEl = event.target as HTMLInputElement | null;
    const fileList = inputEl?.files;
    if (!fileList || fileList.length === 0) return;

    const accepted = Array.from(fileList).filter(f => matchesFileAccept(f, this.accept()));
    if (accepted.length > 0) {
      this.filesSelected.emit(this.multiple() ? accepted : [accepted[0]]);
    }
  }
}
