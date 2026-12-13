import { ChangeDetectionStrategy, Component, computed, input, output } from '@angular/core';
import { MatIconModule } from '@angular/material/icon';
import { MelodicLabIconName } from '../icons/melodic-lab-icons';

let nextControlUid = 0;

export interface AccessibleSelectOption {
  value: string;
  label: string;
}

export type AccessibleControlAccent = 'cyan' | 'amber' | 'rose';

const UNSAFE_OVERRIDE_PATTERN =
  /^(?:(?:focus|focus-visible|focus-within|hover):)?outline-none$|^border-slate-(?:700|800|900|950)(?:\/\d+)?$/;

function sanitizeExtraClass(raw: string): string {
  return raw
    .trim()
    .split(/\s+/)
    .filter((token) => token.length > 0 && !UNSAFE_OVERRIDE_PATTERN.test(token))
    .join(' ');
}

function accentFocusRingClass(accent: AccessibleControlAccent): string {
  switch (accent) {
    case 'amber':
      return 'focus-visible:ring-amber-400';
    case 'rose':
      return 'focus-visible:ring-rose-400';
    default:
      return 'focus-visible:ring-cyan-400';
  }
}

@Component({
  selector: 'app-accessible-text-input',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [MatIconModule],
  host: {
    class: 'block',
  },
  template: `
    <div [class]="wrapperClass()">
      <label
        [attr.for]="resolvedId()"
        [class]="labelSrOnly() ? 'sr-only' : labelClass()"
      >
        {{ label() }}
      </label>
      <div class="relative w-full">
        <input
          [id]="resolvedId()"
          [type]="type()"
          [value]="value()"
          [placeholder]="placeholder()"
          (input)="onInput($event)"
          (keydown.enter)="enterPressed.emit()"
          [class]="resolvedInputClass()"
        />
        @if (leadingIcon(); as iconName) {
          <mat-icon
            class="text-[color:var(--arkhe-dark-text-muted)] absolute left-2.5 top-2.5 text-base pointer-events-none"
            aria-hidden="true"
            [svgIcon]="iconName"
          ></mat-icon>
        }
      </div>
    </div>
  `,
})
export class AccessibleTextInput {
  private readonly generatedId = `melodic-text-input-${++nextControlUid}`;

  readonly controlId = input<string>('');
  readonly label = input.required<string>();
  readonly labelSrOnly = input<boolean>(false);
  readonly labelClass = input<string>('text-xs text-slate-300 font-bold block');
  readonly wrapperClass = input<string>('space-y-1.5');
  readonly type = input<'text' | 'search'>('text');
  readonly size = input<'md' | 'sm'>('md');
  readonly value = input<string>('');
  readonly placeholder = input<string>('');
  readonly inputClass = input<string>('');
  readonly accent = input<AccessibleControlAccent>('cyan');
  readonly compact = input<boolean>(false);
  readonly extraClass = input<string>('');
  readonly leadingIcon = input<MelodicLabIconName | ''>('');

  readonly valueChange = output<string>();
  readonly enterPressed = output<void>();

  readonly resolvedId = computed(() => this.controlId() || this.generatedId);

  readonly resolvedInputClass = computed(() => {
    const isCompact = this.compact() || this.size() === 'sm';
    const sizeClasses = this.leadingIcon()
      ? 'rounded-lg pl-9 pr-3 py-2 text-slate-100 text-xs font-mono'
      : isCompact
        ? 'rounded p-1.5 text-slate-200 text-xs'
        : 'rounded-lg p-2.5 text-slate-100 text-xs';
    const extra = sanitizeExtraClass(`${this.inputClass()} ${this.extraClass()}`);
    return [
      'w-full bg-slate-900 border border-[color:var(--arkhe-input-border,#71717a)]',
      sizeClasses,
      'arkhe-focus-ring focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[color:var(--arkhe-a11y-focus-color,#22d3ee)] focus-visible:ring-2',
      accentFocusRingClass(this.accent()),
      extra,
    ]
      .filter(Boolean)
      .join(' ');
  });

  onInput(event: Event): void {
    this.valueChange.emit((event.target as HTMLInputElement).value);
  }
}

@Component({
  selector: 'app-accessible-select',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [MatIconModule],
  host: {
    class: 'block',
  },
  template: `
    <div [class]="wrapperClass()">
      <label
        [attr.for]="resolvedId()"
        [class]="labelSrOnly() ? 'sr-only' : labelClass()"
      >
        {{ label() }}
      </label>
      <div class="relative">
        <select
          [id]="resolvedId()"
          [value]="value()"
          (change)="onChange($event)"
          [class]="resolvedSelectClass()"
        >
          @for (option of options(); track option.value) {
            <option [value]="option.value" [selected]="option.value === value()">{{ option.label }}</option>
          }
        </select>
        @if (showDropdownIcon()) {
          <div class="pointer-events-none absolute inset-y-0 right-0 flex items-center px-2 text-slate-400">
            <mat-icon class="text-base" aria-hidden="true" svgIcon="arrow_drop_down"></mat-icon>
          </div>
        }
      </div>
    </div>
  `,
})
export class AccessibleSelect {
  private readonly generatedId = `melodic-select-${++nextControlUid}`;

  readonly controlId = input<string>('');
  readonly label = input.required<string>();
  readonly labelSrOnly = input<boolean>(false);
  readonly labelClass = input<string>('text-xs text-slate-300 font-medium block mb-1');
  readonly wrapperClass = input<string>('');
  readonly value = input<string>('');
  readonly options = input.required<AccessibleSelectOption[]>();
  readonly selectClass = input<string>('');
  readonly accent = input<AccessibleControlAccent>('cyan');
  readonly compact = input<boolean>(false);
  readonly extraClass = input<string>('');
  readonly showDropdownIcon = input<boolean>(true);

  readonly valueChange = output<string>();

  readonly resolvedId = computed(() => this.controlId() || this.generatedId);

  readonly resolvedSelectClass = computed(() => {
    const sizeClasses = this.compact()
      ? 'rounded px-2.5 py-1.5 pr-8 text-xs'
      : 'rounded-lg px-3 py-2 pr-8 text-xs';
    const extra = sanitizeExtraClass(`${this.selectClass()} ${this.extraClass()}`);
    return [
      'max-w-full bg-slate-900 border border-[color:var(--arkhe-input-border,#71717a)] hover:border-slate-400 text-slate-200',
      sizeClasses,
      'arkhe-focus-ring focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[color:var(--arkhe-a11y-focus-color,#22d3ee)] focus-visible:ring-2',
      accentFocusRingClass(this.accent()),
      'cursor-pointer font-medium appearance-none transition',
      extra,
    ]
      .filter(Boolean)
      .join(' ');
  });

  onChange(event: Event): void {
    this.valueChange.emit((event.target as HTMLSelectElement).value);
  }
}

@Component({
  selector: 'app-accessible-range-slider',
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: {
    class: 'block',
  },
  template: `
    @if (layout() === 'inline') {
      <div class="flex items-center space-x-2 text-xs font-mono text-slate-400 w-full">
        <label [attr.for]="resolvedId()" class="shrink-0">{{ label() }}</label>
        <input
          [id]="resolvedId()"
          type="range"
          [min]="min()"
          [max]="max()"
          [step]="step()"
          [value]="value()"
          [attr.aria-valuetext]="valueText() || valueDisplay() || null"
          (input)="onInput($event)"
          [class]="'w-full cursor-pointer ' + accentClass()"
        />
        @if (valueDisplay()) {
          <span [class]="valueClass()">{{ valueDisplay() }}</span>
        }
      </div>
    } @else {
      <div class="space-y-1">
        <div class="flex justify-between text-slate-400">
          <label [attr.for]="resolvedId()">{{ label() }}</label>
          @if (valueDisplay()) {
            <span [class]="valueClass()">{{ valueDisplay() }}</span>
          }
        </div>
        <input
          [id]="resolvedId()"
          type="range"
          [min]="min()"
          [max]="max()"
          [step]="step()"
          [value]="value()"
          [attr.aria-valuetext]="valueText() || valueDisplay() || null"
          (input)="onInput($event)"
          [class]="'w-full cursor-pointer ' + accentClass()"
        />
      </div>
    }
  `,
})
export class AccessibleRangeSlider {
  private readonly generatedId = `melodic-range-${++nextControlUid}`;

  readonly controlId = input<string>('');
  readonly label = input.required<string>();
  readonly value = input.required<number>();
  readonly min = input.required<number>();
  readonly max = input.required<number>();
  readonly step = input<number>(1);
  readonly valueDisplay = input<string>('');
  readonly valueText = input<string>('');
  readonly valueClass = input<string>('text-amber-300 font-bold');
  readonly accentClass = input<string>('accent-amber-500');
  readonly layout = input<'stacked' | 'inline'>('stacked');

  readonly valueChange = output<number>();

  readonly resolvedId = computed(() => this.controlId() || this.generatedId);

  onInput(event: Event): void {
    this.valueChange.emit(Number((event.target as HTMLInputElement).value));
  }
}

export const ACCESSIBLE_FORM_CONTROLS = [
  AccessibleTextInput,
  AccessibleSelect,
  AccessibleRangeSlider,
] as const;
