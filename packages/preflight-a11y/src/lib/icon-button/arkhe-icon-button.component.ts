import {ChangeDetectionStrategy, Component, computed, input, output} from '@angular/core';

@Component({
  selector: 'arkhe-icon-button',
  standalone: true,
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <button
      [attr.type]="type()"
      [attr.aria-label]="ariaLabel()"
      [attr.title]="resolvedTitle()"
      [attr.data-testid]="testId()"
      [disabled]="disabled()"
      [class]="resolvedButtonClass()"
      (click)="onClick($event)">
      <ng-content />
    </button>
  `,
  styles: `
    :host {
      display: inline-flex;
    }

    .arkhe-icon-button {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      cursor: pointer;
    }

    .arkhe-icon-button:disabled {
      cursor: not-allowed;
      opacity: 0.5;
    }
  `,
})
export class ArkheIconButtonComponent {
  readonly ariaLabel = input.required<string>();
  readonly title = input<string | null>(null);
  readonly disabled = input<boolean>(false);
  readonly type = input<'button' | 'submit' | 'reset'>('button');
  readonly buttonClass = input<string>('');
  readonly testId = input<string | null>(null);

  readonly pressed = output<MouseEvent>();

  readonly resolvedTitle = computed(() => this.title() ?? this.ariaLabel());

  readonly resolvedButtonClass = computed(() =>
    `arkhe-icon-button ${this.buttonClass()}`.trim()
  );

  onClick(event: MouseEvent): void {
    if (!this.disabled()) {
      this.pressed.emit(event);
    }
  }
}
