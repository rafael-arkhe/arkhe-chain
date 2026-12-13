import {ChangeDetectionStrategy, Component, ElementRef, input, output, signal, viewChild} from '@angular/core';
import {MatIconModule} from '@angular/material/icon';
import {PreflightIconName} from '../icons/preflight-icons';

let nextUploadInputId = 0;

@Component({
  selector: 'app-accessible-file-upload',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [MatIconModule],
  template: `
    @if (variant() === 'dropzone') {
      <div
        role="button"
        tabindex="0"
        data-testid="landing-dropzone"
        [attr.aria-label]="ariaLabel() || heading()"
        [attr.aria-describedby]="inputId() + '-desc'"
        [attr.aria-disabled]="disabled() ? 'true' : null"
        (dragenter)="onDragOver($event)"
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
          [attr.multiple]="multiple() ? '' : null"
          [disabled]="disabled()"
          tabindex="-1"
          class="sr-only"
          (click)="$event.stopPropagation()"
          (change)="onFileChange($event)" />

        <span class="sr-only" role="status" aria-live="polite">{{ statusAnnouncement() }}</span>
      </div>
    } @else {
      <label
        [attr.for]="inputId()"
        [attr.title]="tooltip()"
        (dragenter)="onDragOver($event)"
        (dragover)="onDragOver($event)"
        (dragleave)="onDragLeave($event)"
        (drop)="onDrop($event)"
        class="relative px-3 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium inline-flex items-center gap-1 cursor-pointer focus-within:outline-2 focus-within:outline-cyan-400 focus-within:outline-offset-2 transition-colors"
        [class.ring-2]="isDragOver()"
        [class.ring-cyan-400]="isDragOver()">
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
          [attr.multiple]="multiple() ? '' : null"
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
  readonly ariaLabel = input<string>('');

  readonly fileSelected = output<Event>();
  readonly filesSelected = output<File[]>();

  readonly isDragOver = signal<boolean>(false);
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

    const droppedFiles = event.dataTransfer?.files ? Array.from(event.dataTransfer.files) : [];
    if (droppedFiles.length === 0) return;

    const files = this.multiple() ? droppedFiles : [droppedFiles[0]];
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
    const picked = inputEl?.files ? Array.from(inputEl.files) : [];
    if (picked.length > 0) {
      this.statusAnnouncement.set(
        picked.length === 1
          ? `Arquivo selecionado: ${picked[0].name}`
          : `${picked.length} arquivos selecionados para verificação local`
      );
      this.filesSelected.emit(picked);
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
