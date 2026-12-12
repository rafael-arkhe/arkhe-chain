import {ChangeDetectionStrategy, Component, computed, input, output} from '@angular/core';

let nextFileUploadId = 0;

@Component({
  selector: 'arkhe-file-upload',
  standalone: true,
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <label
      [attr.for]="resolvedInputId()"
      [attr.title]="title() || null"
      [class]="resolvedLabelClass()">
      <ng-content select="[arkheUploadIcon]" />
      <span>{{ label() }}</span>
      <input
        [id]="resolvedInputId()"
        type="file"
        class="sr-only arkhe-sr-only"
        [attr.accept]="accept() || null"
        [attr.aria-label]="ariaLabel() || label()"
        [disabled]="disabled()"
        (change)="onFileChange($event)" />
    </label>
  `,
  styles: `
    :host {
      display: inline-flex;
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
  readonly label = input.required<string>();
  readonly ariaLabel = input<string | null>(null);
  readonly accept = input<string>('audio/*');
  readonly title = input<string | null>(null);
  readonly disabled = input<boolean>(false);
  readonly inputId = input<string | null>(null);
  readonly labelClass = input<string>(
    'px-3 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-medium flex items-center gap-1 cursor-pointer'
  );

  readonly fileSelected = output<Event>();

  private readonly fallbackId = `arkhe-file-upload-${++nextFileUploadId}`;

  readonly resolvedInputId = computed(() => this.inputId() || this.fallbackId);

  readonly resolvedLabelClass = computed(
    () =>
      `arkhe-file-upload focus-within:outline focus-within:outline-2 focus-within:outline-offset-2 focus-within:outline-cyan-400 focus-within:ring-2 focus-within:ring-cyan-400/40 ${this.labelClass()}`
  );

  onFileChange(event: Event): void {
    this.fileSelected.emit(event);
  }
}
