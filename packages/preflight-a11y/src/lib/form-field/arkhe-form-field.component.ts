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
        [class]="visuallyHiddenLabel() ? 'sr-only arkhe-sr-only' : 'block text-xs text-slate-300 mb-1.5 font-medium'">
        {{ label() }}
      </label>

      <div class="relative w-full">
        <ng-content select="[arkheFieldPrefix]" />

        @if (multiline()) {
          <textarea
            [id]="resolvedControlId()"
            [attr.rows]="rows()"
            [attr.placeholder]="placeholder() || null"
            [value]="value()"
            (input)="onInput($event)"
            [class]="resolvedControlClass()"></textarea>
        } @else {
          <input
            [id]="resolvedControlId()"
            [attr.type]="type()"
            [attr.placeholder]="placeholder() || null"
            [value]="value()"
            (input)="onInput($event)"
            (keyup.enter)="enterPressed.emit()"
            [class]="resolvedControlClass()" />
        }
      </div>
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
  readonly controlId = input<string | null>(null);
  readonly value = input<string>('');
  readonly placeholder = input<string>('');
  readonly type = input<'text' | 'search' | 'url'>('text');
  readonly multiline = input<boolean>(false);
  readonly rows = input<number>(16);
  readonly controlClass = input<string>('');

  readonly valueChange = output<string>();
  readonly enterPressed = output<void>();

  private readonly fallbackId = `arkhe-form-field-${++nextFormFieldId}`;

  readonly resolvedControlId = computed(() => this.controlId() || this.fallbackId);

  readonly resolvedControlClass = computed(
    () =>
      `arkhe-form-control arkhe-placeholder-contrast placeholder-slate-400 ${this.controlClass()}`.trim()
  );

  onInput(event: Event): void {
    const target = event.target as HTMLInputElement | HTMLTextAreaElement | null;
    if (target) {
      this.valueChange.emit(target.value);
    }
  }
}
