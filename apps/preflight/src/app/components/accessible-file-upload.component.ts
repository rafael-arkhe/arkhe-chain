import {ChangeDetectionStrategy, Component, input, output, signal} from '@angular/core';
import {MatIconModule} from '@angular/material/icon';
import {PreflightIconName} from '../icons/preflight-icons';

let nextUploadInputId = 0;

@Component({
  selector: 'app-accessible-file-upload',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [MatIconModule],
  template: `
    @if (variant() === 'dropzone') {
      <label
        [attr.for]="inputId()"
        [attr.title]="tooltip()"
        data-testid="landing-dropzone"
        (dragover)="onDragOver($event)"
        (dragleave)="onDragLeave($event)"
        (drop)="onDrop($event)"
        class="relative border border-dashed rounded-xl p-6 flex flex-col items-center justify-center text-center gap-3 transition-colors cursor-pointer focus-within:outline-2 focus-within:outline-cyan-400 focus-within:outline-offset-2"
        [class.border-cyan-400]="isDragging()"
        [class.bg-cyan-950/30]="isDragging()"
        [class.border-slate-700]="!isDragging()"
        [class.hover:border-cyan-400/60]="!isDragging()"
        [class.bg-slate-950/70]="!isDragging()">
        <div
          class="w-11 h-11 rounded-full bg-slate-800/90 border border-slate-700 flex items-center justify-center text-cyan-400 transition-transform"
          [class.scale-110]="isDragging()">
          <mat-icon class="text-2xl" aria-hidden="true" [svgIcon]="icon()"></mat-icon>
        </div>
        <div class="flex flex-col gap-1 max-w-md">
          <p class="text-sm font-medium text-slate-100">
            {{ isDragging() ? 'Solte os arquivos aqui para inspecionar localmente' : label() }}
          </p>
          @if (subtitle()) {
            <p class="text-xs text-slate-400">
              {{ subtitle() }}
            </p>
          }
        </div>
        <span class="mt-1 px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-100 text-xs font-mono font-medium transition-colors">
          {{ buttonLabel() }}
        </span>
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
    } @else {
      <label
        [attr.for]="inputId()"
        [attr.title]="tooltip()"
        (dragover)="onDragOver($event)"
        (dragleave)="onDragLeave($event)"
        (drop)="onDrop($event)"
        class="relative px-3 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium inline-flex items-center gap-1 cursor-pointer focus-within:outline-2 focus-within:outline-cyan-400 focus-within:outline-offset-2 transition-colors"
        [class.ring-2]="isDragging()"
        [class.ring-cyan-400]="isDragging()">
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
  readonly accept = input<string>('audio/*,application/json,.json');
  readonly multiple = input<boolean>(false);
  readonly icon = input<PreflightIconName>('upload_file');
  readonly inputId = input<string>(`accessible-file-upload-${++nextUploadInputId}`);

  readonly isDragging = signal<boolean>(false);

  readonly fileSelected = output<Event>();
  readonly filesDropped = output<File[]>();

  onDragOver(event: DragEvent): void {
    event.preventDefault();
    event.stopPropagation();
    if (event.dataTransfer) {
      event.dataTransfer.dropEffect = 'copy';
    }
    this.isDragging.set(true);
  }

  onDragLeave(event: DragEvent): void {
    event.preventDefault();
    event.stopPropagation();
    this.isDragging.set(false);
  }

  onDrop(event: DragEvent): void {
    event.preventDefault();
    event.stopPropagation();
    this.isDragging.set(false);
    const fileList = event.dataTransfer?.files;
    if (!fileList || fileList.length === 0) return;
    const files = Array.from(fileList);
    this.filesDropped.emit(this.multiple() ? files : [files[0]]);
  }

  onFileChange(event: Event): void {
    this.fileSelected.emit(event);
    const inputEl = event.target as HTMLInputElement | null;
    if (inputEl?.files && inputEl.files.length > 0) {
      const files = Array.from(inputEl.files);
      this.filesDropped.emit(this.multiple() ? files : [files[0]]);
    }
  }
}
