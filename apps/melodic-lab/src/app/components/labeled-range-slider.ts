import { ChangeDetectionStrategy, Component, computed, input, output } from '@angular/core';

let nextLabeledSliderId = 0;

@Component({
  selector: 'app-labeled-range-slider',
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: {
    class: 'block',
  },
  template: `
    @if (layout() === 'inline') {
      <div class="flex items-center space-x-2 text-xs font-mono text-slate-400 flex-1 w-full">
        <label [attr.for]="resolvedId()" class="shrink-0">{{ label() }}</label>
        <input
          type="range"
          [id]="resolvedId()"
          [min]="min()"
          [max]="max()"
          [step]="step()"
          [value]="value()"
          [attr.aria-valuetext]="displayValue()"
          (input)="onInput($event)"
          [class]="'w-full cursor-pointer ' + accentClass()"
        />
        <span [class]="valueClass()">{{ displayValue() }}</span>
      </div>
    } @else {
      <div class="space-y-1">
        <div class="flex justify-between text-slate-400">
          <label [attr.for]="resolvedId()">{{ label() }}</label>
          <span [class]="valueClass()">{{ displayValue() }}</span>
        </div>
        <input
          type="range"
          [id]="resolvedId()"
          [min]="min()"
          [max]="max()"
          [step]="step()"
          [value]="value()"
          [attr.aria-valuetext]="displayValue()"
          (input)="onInput($event)"
          [class]="'w-full cursor-pointer ' + accentClass()"
        />
      </div>
    }
  `,
})
export class LabeledRangeSlider {
  private readonly generatedId = `labeled-slider-${++nextLabeledSliderId}`;

  readonly label = input.required<string>();
  readonly value = input.required<number>();
  readonly min = input.required<number>();
  readonly max = input.required<number>();
  readonly step = input<number>(1);
  readonly displayValue = input.required<string>();
  readonly accentClass = input<string>('accent-amber-500');
  readonly valueClass = input<string>('text-amber-300 font-bold');
  readonly layout = input<'stacked' | 'inline'>('stacked');
  readonly controlId = input<string>('');

  readonly valueChange = output<number>();

  readonly resolvedId = computed(() => this.controlId() || this.generatedId);

  onInput(event: Event): void {
    const raw = (event.target as HTMLInputElement).value;
    const parsed = Number(raw);
    if (!Number.isNaN(parsed)) {
      this.valueChange.emit(parsed);
    }
  }
}
