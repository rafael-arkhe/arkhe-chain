import {ChangeDetectionStrategy, Component, computed, input, output} from '@angular/core';

let nextFormFieldId = 0;

@Component({
  selector: 'arkhe-form-field',
  standalone: true,
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div class="arkhe-form-field relative w-full">
      <label
        [attr.for]="resolvedControlId()"
        [class]="resolvedLabelClass()">
        {{ label() }}
      </label>

      <div class="relative w-full">
        <ng-content select="[arkheFieldPrefix]" />

        @if (multiline()) {
          <textarea
            [id]="resolvedControlId()"
            [attr.rows]="rows()"
            [attr.placeholder]="placeholder() || null"
            [attr.aria-invalid]="resolvedAriaInvalid() ? 'true' : null"
            [attr.aria-describedby]="resolvedDescribedBy()"
            [value]="resolvedValue()"
            (input)="onInput($event)"
            [class]="resolvedControlClass()"></textarea>
        } @else {
          <input
            [id]="resolvedControlId()"
            [attr.type]="type()"
            [attr.min]="min()"
            [attr.max]="max()"
            [attr.step]="step()"
            [attr.placeholder]="placeholder() || null"
            [attr.aria-invalid]="resolvedAriaInvalid() ? 'true' : null"
            [attr.aria-describedby]="resolvedDescribedBy()"
            [value]="resolvedValue()"
            (input)="onInput($event)"
            (keyup.enter)="enterPressed.emit()"
            [class]="resolvedControlClass()" />
        }
      </div>

      @if (errorMessage(); as err) {
        <p
          [id]="resolvedErrorId()"
          role="alert"
          class="arkhe-form-error mt-2 text-xs font-mono text-rose-300">
          {{ err }}
        </p>
      }
    </div>
  `,
  styles: `
    :host {
      display: block;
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

    .arkhe-form-control {
      border-width: 1px;
      border-style: solid;
      border-color: var(--arkhe-a11y-input-border, var(--arkhe-input-border, #71717a));
    }

    .arkhe-form-control[aria-invalid="true"] {
      border-color: var(--arkhe-a11y-input-error-border, var(--arkhe-error, #fb7185));
    }

    .arkhe-form-control::placeholder {
      color: var(--arkhe-a11y-placeholder-color, #94a3b8);
      opacity: 1;
    }

    .arkhe-form-control:focus-visible {
      outline: var(--arkhe-a11y-focus-width, 2px) solid var(--arkhe-a11y-focus-color, #22d3ee);
      outline-offset: var(--arkhe-a11y-focus-offset, 2px);
    }
  `,
})
export class ArkheFormFieldComponent {
  readonly label = input.required<string>();
  readonly visuallyHiddenLabel = input<boolean>(true);
  readonly labelClass = input<string>('');
  readonly controlId = input<string | null>(null);
  readonly value = input<string | number>('');
  readonly placeholder = input<string>('');
  readonly type = input<'text' | 'search' | 'url' | 'number'>('text');
  readonly min = input<number | string | null>(null);
  readonly max = input<number | string | null>(null);
  readonly step = input<number | string | null>(null);
  readonly multiline = input<boolean>(false);
  readonly rows = input<number>(16);
  readonly controlClass = input<string>('');
  readonly errorMessage = input<string | null>(null);
  readonly errorId = input<string | null>(null);
  readonly describedBy = input<string | null>(null);
  readonly ariaInvalid = input<boolean | null>(null);

  readonly valueChange = output<string>();
  readonly enterPressed = output<void>();

  private readonly fallbackId = `arkhe-form-field-${++nextFormFieldId}`;

  readonly resolvedControlId = computed(() => this.controlId() || this.fallbackId);

  readonly resolvedErrorId = computed(
    () => this.errorId() || `${this.resolvedControlId()}-error`,
  );

  readonly resolvedValue = computed(() => {
    const val = this.value();
    return val === null || val === undefined ? '' : String(val);
  });

  readonly resolvedAriaInvalid = computed(() => {
    const explicit = this.ariaInvalid();
    if (explicit !== null) {
      return explicit;
    }
    return Boolean(this.errorMessage()?.trim());
  });

  readonly resolvedDescribedBy = computed(() => {
    const ids: string[] = [];
    const extra = this.describedBy()?.trim();
    if (extra) {
      ids.push(extra);
    }
    if (this.errorMessage()?.trim()) {
      ids.push(this.resolvedErrorId());
    }
    return ids.length > 0 ? ids.join(' ') : null;
  });

  readonly resolvedLabelClass = computed(() => {
    if (this.visuallyHiddenLabel()) {
      return 'sr-only arkhe-sr-only';
    }
    return this.labelClass() || 'block text-xs text-slate-300 mb-1.5 font-medium';
  });

  readonly resolvedControlClass = computed(
    () =>
      `arkhe-form-control arkhe-placeholder-contrast placeholder-slate-400 ${this.controlClass()}`.trim(),
  );

  onInput(event: Event): void {
    const target = event.target as HTMLInputElement | HTMLTextAreaElement | null;
    if (target) {
      this.valueChange.emit(target.value);
    }
  }
}
