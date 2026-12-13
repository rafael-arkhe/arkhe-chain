import {ChangeDetectionStrategy, Component, ElementRef, input, output, signal, viewChild} from '@angular/core';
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
  '.webm',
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
      <section [attr.aria-label]="ariaLabel() || heading()" data-testid="landing-intake-dropzone">
        <div
          role="button"
          tabindex="0"
          data-testid="landing-dropzone"
          [attr.aria-label]="ariaLabel() || heading()"
          [attr.aria-describedby]="inputId() + '-desc'"
          [attr.aria-disabled]="disabled() ? 'true' : null"
          (dragenter)="onDragEnter($event)"
          (dragover)="onDragOver($event)"
          (dragleave)="onDragLeave($event)"
          (drop)="onDrop($event)"
          (click)="openFileDialog()"
          (keydown)="onDropzoneKeydown($event)"
          class="rounded-xl border border-dashed px-6 py-7 flex flex-col items-center justify-center text-center transition-all cursor-pointer select-none focus-visible:outline-2 focus-visible:outline-cyan-400 focus-visible:outline-offset-2 focus-visible:ring-2 focus-visible:ring-cyan-400/40"
          [class.border-cyan-400]="isDragOver()"
          [class.bg-cyan-950/30]="isDragOver()"
          [class.ring-2]="isDragOver()"
          [class.ring-cyan-400/30]="isDragOver()"
          [class.border-cyan-500/50]="!isDragOver()"
          [class.bg-slate-950/60]="!isDragOver()"
          [class.hover:border-cyan-400]="!isDragOver()"
          [class.hover:bg-slate-950/80]="!isDragOver()">
          <div
            class="w-11 h-11 rounded-xl bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center text-cyan-400 mb-3 transition-transform"
            [class.scale-110]="isDragOver()">
            <mat-icon class="text-[24px]" aria-hidden="true" [svgIcon]="icon()"></mat-icon>
          </div>

          <h2 class="text-lg sm:text-xl font-semibold text-white tracking-tight mb-1.5">
            {{ isDragOver() ? 'Solte os arquivos para verificar localmente' : heading() }}
          </h2>

          <p [id]="inputId() + '-desc'" class="text-sm text-slate-400 max-w-2xl mb-4">
            {{ subtitle() }}
          </p>

          <span
            class="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-slate-800/90 border border-cyan-500/45 text-cyan-300 hover:bg-cyan-500/15 transition-colors text-sm font-medium">
            <mat-icon class="text-[18px]" aria-hidden="true" svgIcon="folder_open"></mat-icon>
            <span>{{ buttonLabel() }}</span>
          </span>

          <input
            #fileInput
            type="file"
            [id]="inputId()"
            [attr.accept]="accept()"
            [multiple]="multiple()"
            [disabled]="disabled()"
            tabindex="-1"
            class="sr-only"
            (click)="$event.stopPropagation()"
            (change)="onFileChange($event)" />

          <span class="sr-only" role="status" aria-live="polite">{{ statusAnnouncement() }}</span>
        </div>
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
        [class.bg-cyan-950/60]="isDragOver()"
        [class.ring-2]="isDragOver()"
        [class.ring-cyan-400]="isDragOver()"
        [class.bg-slate-800]="!isDragOver()"
        [class.hover:bg-slate-700]="!isDragOver()">
        <mat-icon class="text-sm" aria-hidden="true" [svgIcon]="icon()"></mat-icon>
        <span>{{ label() }}</span>
        @if (srLabelSuffix()) {
          <span class="sr-only"> {{ srLabelSuffix() }}</span>
        }
        <input
          #fileInput
          type="file"
          [id]="inputId()"
          [attr.accept]="accept()"
          [multiple]="multiple()"
          [disabled]="disabled()"
          class="sr-only"
          (change)="onFileChange($event)" />
      </label>
    }
  `,
})
export class AccessibleFileUploadComponent {
  readonly variant = input<'button' | 'dropzone'>('button');
  readonly label = input<string>('Carregar');
  readonly srLabelSuffix = input<string>('');
  readonly tooltip = input<string>('Substituir por arquivo local');
  readonly accept = input<string>('audio/*');
  readonly multiple = input<boolean>(false);
  readonly disabled = input<boolean>(false);
  readonly icon = input<PreflightIconName>('upload_file');
  readonly inputId = input<string>(`accessible-file-upload-${++nextUploadInputId}`);
  readonly heading = input<string>('Arraste arquivos de áudio e Ledger JSON para verificar localmente');
  readonly subtitle = input<string>(
    'Processamento 100% offline no navegador via Web Worker com leitura de Manifesto C2PA'
  );
  readonly buttonLabel = input<string>('Selecionar Arquivos');
  readonly dropHint = input<string>('Arraste áudio ou Ledger JSON aqui para verificação rápida');
  readonly formatHint = input<string>('WAV · MP3 · FLAC · M4A · JSON');
  readonly ariaLabel = input<string>('Área de importação rápida de arquivos de áudio e Ledger JSON');

  readonly fileSelected = output<Event>();
  readonly filesSelected = output<File[]>();
  readonly unsupportedFilesDropped = output<string[]>();

  readonly isDragOver = signal<boolean>(false);
  readonly isDragging = this.isDragOver;
  readonly statusAnnouncement = signal<string>('');

  readonly fileInputRef = viewChild<ElementRef<HTMLInputElement>>('fileInput');

  openFileDialog(): void {
    if (this.disabled()) return;
    this.fileInputRef()?.nativeElement.click();
  }

  onDropzoneKeydown(event: KeyboardEvent): void {
    if (this.disabled()) return;
    if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault();
      this.openFileDialog();
    }
  }

  onDragEnter(event: DragEvent): void {
    if (this.disabled()) return;
    event.preventDefault();
    event.stopPropagation();
    this.isDragOver.set(true);
  }

  onDragOver(event: DragEvent): void {
    if (this.disabled()) return;
    event.preventDefault();
    event.stopPropagation();
    if (event.dataTransfer) {
      event.dataTransfer.dropEffect = 'copy';
    }
    if (!this.isDragOver()) {
      this.isDragOver.set(true);
    }
  }

  onDragLeave(event: DragEvent): void {
    event.preventDefault();
    event.stopPropagation();
    const currentTarget = event.currentTarget as HTMLElement | null;
    const relatedTarget = event.relatedTarget as Node | null;
    if (currentTarget && relatedTarget && currentTarget.contains(relatedTarget)) {
      return;
    }
    this.isDragOver.set(false);
  }

  onDrop(event: DragEvent): void {
    if (this.disabled()) return;
    event.preventDefault();
    event.stopPropagation();
    this.isDragOver.set(false);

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

    const files = this.multiple() ? accepted : [accepted[0]];
    this.statusAnnouncement.set(
      files.length === 1
        ? `Arquivo recebido: ${files[0].name}`
        : `${files.length} arquivos recebidos para verificação local`
    );
    this.filesSelected.emit(files);
  }

  onFileChange(event: Event): void {
    this.fileSelected.emit(event);
    const inputEl = event.target as HTMLInputElement | null;
    const fileList = inputEl?.files;
    if (fileList && fileList.length > 0) {
      const accepted = Array.from(fileList).filter(f => matchesFileAccept(f, this.accept()));
      if (accepted.length > 0) {
        const picked = this.multiple() ? accepted : [accepted[0]];
        this.statusAnnouncement.set(
          picked.length === 1
            ? `Arquivo selecionado: ${picked[0].name}`
            : `${picked.length} arquivos selecionados para verificação local`
        );
        this.filesSelected.emit(picked);
      }
    }
    // Reset input value so re-selecting the exact same file still fires change
    if (inputEl && 'value' in inputEl) {
      try {
        inputEl.value = '';
      } catch {
        // Ignore in synthetic test events with readonly value
      }
    }
  }
}
