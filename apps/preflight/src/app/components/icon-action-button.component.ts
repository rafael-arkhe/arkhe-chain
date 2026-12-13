import {ChangeDetectionStrategy, Component, input, output} from '@angular/core';
import {MatIconModule} from '@angular/material/icon';
import {PreflightIconName} from '../icons/preflight-icons';

@Component({
  selector: 'app-icon-action-button',
  changeDetection: ChangeDetectionStrategy.OnPush,
  imports: [MatIconModule],
  template: `
    <button
      type="button"
      [attr.aria-label]="ariaLabel()"
      [attr.title]="title() ?? ariaLabel()"
      [attr.data-testid]="testId()"
      [disabled]="disabled()"
      [class]="buttonClass()"
      (click)="action.emit()">
      <mat-icon aria-hidden="true" [class]="iconClass()" [svgIcon]="icon()"></mat-icon>
    </button>
  `,
})
export class IconActionButtonComponent {
  readonly icon = input.required<PreflightIconName>();
  readonly ariaLabel = input.required<string>();
  readonly title = input<string | null>(null);
  readonly buttonClass = input<string>(
    'px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs cursor-pointer inline-flex items-center justify-center transition-colors'
  );
  readonly iconClass = input<string>('text-sm');
  readonly disabled = input<boolean>(false);
  readonly testId = input<string | null>(null);

  readonly action = output<void>();
}
