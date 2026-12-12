import {ChangeDetectionStrategy, Component, input, output} from '@angular/core';
import {MatIconModule} from '@angular/material/icon';
import {PreflightCheck} from '../../models/arkhe.types';

@Component({
  selector: 'app-integrity-matrix-step',
  standalone: true,
  imports: [MatIconModule],
  templateUrl: './integrity-matrix-step.component.html',
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class IntegrityMatrixStepComponent {
  readonly checks = input.required<PreflightCheck[]>();
  readonly selectedCheckId = input<string | null>(null);
  readonly passCount = input.required<number>();
  readonly warnCount = input.required<number>();
  readonly failCount = input.required<number>();
  readonly activeFilter = input.required<string>();
  readonly searchQuery = input.required<string>();
  readonly isVerifying = input.required<boolean>();

  readonly filterChange = output<string>();
  readonly searchChange = output<string>();
  readonly checkSelected = output<PreflightCheck>();

  onSearchInput(event: Event): void {
    const inputEl = event.target as HTMLInputElement;
    this.searchChange.emit(inputEl.value);
  }

  onRowKeydown(event: KeyboardEvent, check: PreflightCheck): void {
    if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault();
      this.checkSelected.emit(check);
    }
  }
}
