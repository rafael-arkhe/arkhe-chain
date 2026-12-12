import {ChangeDetectionStrategy, Component, computed, inject, input, output, signal} from '@angular/core';
import {MatIconModule} from '@angular/material/icon';
import {TrustPolicy, VerificationMode} from '../../models/arkhe.types';
import {I18nService} from '../../services/i18n.service';

@Component({
  selector: 'app-preflight-header',
  standalone: true,
  imports: [MatIconModule],
  templateUrl: './preflight-header.component.html',
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: {
    '(document:keydown.escape)': 'closePolicyPopover()'
  }
})
export class PreflightHeaderComponent {
  readonly i18n = inject(I18nService);

  readonly versionTag = input.required<string>();
  readonly headerBadge = input.required<string>();
  readonly mode = input.required<VerificationMode>();
  readonly artifactTrustPolicy = input.required<TrustPolicy>();
  readonly requireTrustPolicy = input.required<'none' | TrustPolicy>();
  readonly online = input.required<boolean>();
  readonly isVerifying = input.required<boolean>();

  readonly modeChange = output<VerificationMode>();
  readonly requireTrustPolicyChange = output<'none' | TrustPolicy>();
  readonly onlineToggle = output<void>();
  readonly downloadScript = output<void>();
  readonly verifyRequested = output<void>();

  readonly policyPopoverOpen = signal(false);

  readonly policyLabel = computed(() => {
    const required = this.requireTrustPolicy();
    const active = required === 'none' ? this.artifactTrustPolicy() : required;
    return active === 'signer_trusted' ? 'Signer Confiável' : 'Somente Integridade';
  });

  readonly policyDotClass = computed(() => {
    const required = this.requireTrustPolicy();
    const active = required === 'none' ? this.artifactTrustPolicy() : required;
    return active === 'signer_trusted' ? 'bg-emerald-400' : 'bg-amber-400';
  });

  togglePolicyPopover(): void {
    this.policyPopoverOpen.update(open => !open);
  }

  closePolicyPopover(): void {
    if (this.policyPopoverOpen()) {
      this.policyPopoverOpen.set(false);
    }
  }
}
