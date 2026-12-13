import {ChangeDetectionStrategy, Component, computed, input, output, signal} from '@angular/core';

let nextFileUploadId = 0;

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

export const DEFAULT_ARKHE_DROPZONE_ARIA_LABEL =
  'Área de importação rápida de arquivos de áudio e Ledger JSON';

export function matchesArkheFileAccept(
  file: Pick<File, 'name' | 'type'>,
  accept: string,
): boolean {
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
      if (
        token === 'application/json' &&
        (fileType === 'text/json' || fileName.endsWith('.json'))
      ) {
        return true;
      }
    }
  }

  return false;
}

@Component({
  selector: 'arkhe-file-upload',
  standalone: true,
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: {
    '[class.arkhe-file-upload-host-dropzone]': 'variant() === "dropzone"',
  },
  template: `
    @if (variant() === 'dropzone') {
      <section
        [attr.aria-label]="resolvedRegionAriaLabel()"
        [attr.data-testid]="dropzoneTestId()"
        (dragenter)="onDragEnter($event)"
        (dragover)="onDragOver($event)"
        (dragleave)="onDragLeave($event)"
        (drop)="onDrop($event)"
        class="arkhe-file-upload-dropzone rounded-2xl backdrop-blur-md px-5 py-3 flex flex-col sm:flex-row items-center justify-between gap-4 transition-colors"
        [class.arkhe-file-upload-dragging]="isDragging()"
        [class.bg-cyan-950/30]="isDragging()"
        [class.bg-slate-900/60]="!isDragging()">
        <div class="flex items-center gap-3.5 min-w-0">
          <div class="w-9 h-9 rounded-lg bg-cyan-500/15 border border-cyan-500/30 flex items-center justify-center text-cyan-400 shrink-0">
            <ng-content select="[arkheDropzoneIcon]" />
          </div>
          <div class="flex flex-col sm:flex-row sm:items-center gap-1.5 sm:gap-3 min-w-0">
            <p class="text-sm text-slate-100 font-medium">
              {{ isDragging() ? draggingHint() : dropHint() }}
            </p>
            @if (formatHint()) {
              <span class="text-[11px] font-mono text-slate-300 bg-slate-950/80 border border-slate-700/70 px-2 py-0.5 rounded-lg w-fit shrink-0">
                {{ formatHint() }}
              </span>
            }
          </div>
        </div>

        <label
          [attr.for]="resolvedInputId()"
          [attr.title]="resolvedTitle()"
          [class]="resolvedDropzoneButtonClass()">
          <ng-content select="[arkheUploadIcon]" />
          <span>{{ label() }}</span>
          @if (srLabelSuffix()) {
            <span class="sr-only arkhe-sr-only"> {{ srLabelSuffix() }}</span>
          }
          <input
            [id]="resolvedInputId()"
            type="file"
            class="sr-only arkhe-sr-only"
            [attr.accept]="accept() || null"
            [multiple]="multiple()"
            [attr.aria-label]="resolvedInputAriaLabel()"
            [disabled]="disabled()"
            (change)="onFileChange($event)" />
        </label>
      </section>
    } @else {
      <label
        [attr.for]="resolvedInputId()"
        [attr.title]="resolvedTitle()"
        (dragenter)="onDragEnter($event)"
        (dragover)="onDragOver($event)"
        (dragleave)="onDragLeave($event)"
        (drop)="onDrop($event)"
        [class]="resolvedLabelClass()"
        [class.bg-cyan-950/60]="isDragging()"
        [class.ring-2]="isDragging()"
        [class.ring-cyan-400]="isDragging()">
        <ng-content select="[arkheUploadIcon]" />
        <span>{{ label() }}</span>
        @if (srLabelSuffix()) {
          <span class="sr-only arkhe-sr-only"> {{ srLabelSuffix() }}</span>
        }
        <input
          [id]="resolvedInputId()"
          type="file"
          class="sr-only arkhe-sr-only"
          [attr.accept]="accept() || null"
          [multiple]="multiple()"
          [attr.aria-label]="resolvedInputAriaLabel()"
          [disabled]="disabled()"
          (change)="onFileChange($event)" />
      </label>
    }
  `,
  styles: `
    :host {
      display: inline-flex;
    }

    :host(.arkhe-file-upload-host-dropzone) {
      display: block;
      width: 100%;
    }

    .arkhe-file-upload {
      position: relative;
      display: inline-flex;
      align-items: center;
      gap: 0.25rem;
      cursor: pointer;
    }

    .arkhe-file-upload:focus-within {
      outline: var(--arkhe-a11y-focus-width, 2px) solid var(--arkhe-a11y-focus-color, #22d3ee);
      outline-offset: var(--arkhe-a11y-focus-offset, 2px);
    }

    .arkhe-file-upload-dropzone {
      border-width: 1px;
      border-style: dashed;
      border-color: var(--arkhe-a11y-dropzone-border, var(--arkhe-primary, #22d3ee));
    }

    .arkhe-file-upload-dropzone.arkhe-file-upload-dragging {
      border-color: var(--arkhe-primary-hover, #67e8f9);
    }

    .arkhe-sr-only {
      position: absolute;
      width: 1px;
      height: 1px;
      padding: 0;
      margin: -1px;
      overflow: hidden;
      clip: rect(0, 0, 0, 0);
      white-space: nowrap;
      border-width: 0;
    }
  `,
})
export class ArkheFileUploadComponent {
  readonly variant = input<'button' | 'dropzone'>('button');
  readonly label = input<string>('Carregar');
  readonly ariaLabel = input<string | null>(null);
  readonly srLabelSuffix = input<string>('');
  readonly accept = input<string>('audio/*');
  readonly multiple = input<boolean>(false);
  readonly title = input<string | null>(null);
  readonly tooltip = input<string | null>(null);
  readonly disabled = input<boolean>(false);
  readonly inputId = input<string | null>(null);
  readonly dropHint = input<string>(
    'Arraste áudio ou Ledger JSON aqui para verificação rápida',
  );
  readonly draggingHint = input<string>(
    'Solte os arquivos aqui para iniciar a verificação',
  );
  readonly formatHint = input<string>('');
  readonly dropzoneTestId = input<string | null>('landing-intake-dropzone');
  readonly labelClass = input<string>(
    'px-3 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium flex items-center gap-1 cursor-pointer',
  );
  readonly dropzoneButtonClass = input<string>(
    'shrink-0 px-3.5 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-100 text-xs font-medium inline-flex items-center gap-1.5 cursor-pointer transition-colors',
  );

  readonly isDragging = signal<boolean>(false);

  readonly fileSelected = output<Event>();
  readonly filesSelected = output<File[]>();
  readonly unsupportedFilesDropped = output<string[]>();

  private readonly fallbackId = `arkhe-file-upload-${++nextFileUploadId}`;

  readonly resolvedInputId = computed(() => this.inputId() || this.fallbackId);

  readonly resolvedTitle = computed(() => this.title() || this.tooltip() || null);

  readonly resolvedRegionAriaLabel = computed(() => {
    const custom = this.ariaLabel()?.trim();
    return custom || DEFAULT_ARKHE_DROPZONE_ARIA_LABEL;
  });

  readonly resolvedInputAriaLabel = computed(() => {
    const custom = this.ariaLabel()?.trim();
    if (custom && this.variant() === 'button') {
      return custom;
    }
    const suffix = this.srLabelSuffix().trim();
    return suffix ? `${this.label()} ${suffix}` : this.label();
  });

  readonly resolvedLabelClass = computed(
    () =>
      `arkhe-file-upload focus-within:outline focus-within:outline-2 focus-within:outline-offset-2 focus-within:outline-cyan-400 focus-within:ring-2 focus-within:ring-cyan-400/40 ${this.labelClass()}`,
  );

  readonly resolvedDropzoneButtonClass = computed(
    () =>
      `arkhe-file-upload focus-within:outline focus-within:outline-2 focus-within:outline-offset-2 focus-within:outline-cyan-400 focus-within:ring-2 focus-within:ring-cyan-400/40 ${this.dropzoneButtonClass()}`,
  );

  onDragEnter(event: DragEvent): void {
    if (this.disabled()) return;
    event.preventDefault();
    event.stopPropagation();
    this.isDragging.set(true);
  }

  onDragOver(event: DragEvent): void {
    if (this.disabled()) return;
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
    if (this.disabled()) return;

    const fileList = event.dataTransfer?.files;
    if (!fileList || fileList.length === 0) return;

    this.processFiles(Array.from(fileList));
  }

  onFileChange(event: Event): void {
    this.fileSelected.emit(event);
    const inputEl = event.target as HTMLInputElement | null;
    const fileList = inputEl?.files;
    if (!fileList || fileList.length === 0) return;

    this.processFiles(Array.from(fileList));
  }

  private processFiles(allFiles: File[]): void {
    const accepted: File[] = [];
    const rejected: string[] = [];

    for (const file of allFiles) {
      if (matchesArkheFileAccept(file, this.accept())) {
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
}
