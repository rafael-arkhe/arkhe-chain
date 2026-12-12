import { ChangeDetectionStrategy, Component, computed, input } from '@angular/core';

let nextLabeledFieldId = 0;

@Component({
  selector: 'app-labeled-field',
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: {
    class: 'block',
  },
  template: `
    <label [attr.for]="resolvedId()" [class]="srOnly() ? 'sr-only' : labelClass()">
      {{ label() }}
    </label>
    <ng-content />
  `,
})
export class LabeledField {
  private readonly generatedId = `labeled-field-${++nextLabeledFieldId}`;

  readonly label = input.required<string>();
  readonly controlId = input<string>('');
  readonly srOnly = input<boolean>(false);
  readonly labelClass = input<string>('block text-xs font-bold text-slate-300 mb-1');

  readonly resolvedId = computed(() => this.controlId() || this.generatedId);
}
