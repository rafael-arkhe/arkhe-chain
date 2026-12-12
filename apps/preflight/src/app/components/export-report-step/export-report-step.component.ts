import {ChangeDetectionStrategy, Component, inject, input, output} from '@angular/core';
import {MatIconModule} from '@angular/material/icon';
import {GoldenVectorResult, PreflightVerificationReport} from '../../models/arkhe.types';
import {I18nService} from '../../services/i18n.service';

@Component({
  selector: 'app-export-report-step',
  standalone: true,
  imports: [MatIconModule],
  templateUrl: './export-report-step.component.html',
  changeDetection: ChangeDetectionStrategy.OnPush
})
export class ExportReportStepComponent {
  readonly i18n = inject(I18nService);

  readonly report = input.required<PreflightVerificationReport | null>();
  readonly versionTag = input.required<string>();
  readonly cliOutput = input.required<string>();
  readonly goldenVectors = input.required<GoldenVectorResult[]>();

  readonly copyCli = output<void>();
  readonly downloadLedger = output<void>();
  readonly downloadScript = output<void>();
}
