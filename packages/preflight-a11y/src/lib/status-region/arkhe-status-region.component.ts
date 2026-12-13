import {LiveAnnouncer} from '@angular/cdk/a11y';
import {isPlatformBrowser} from '@angular/common';
import {
  ChangeDetectionStrategy,
  Component,
  PLATFORM_ID,
  computed,
  effect,
  inject,
  input,
} from '@angular/core';

@Component({
  selector: 'arkhe-status-region',
  standalone: true,
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `
    <div
      [attr.role]="resolvedRole()"
      [attr.aria-live]="politeness()"
      [attr.aria-atomic]="atomic() ? 'true' : 'false'"
      [attr.aria-label]="ariaLabel() || null"
      [class]="resolvedRegionClass()">
      <ng-content />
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
  `,
})
export class ArkheStatusRegionComponent {
  readonly politeness = input<'polite' | 'assertive'>('polite');
  readonly atomic = input<boolean>(true);
  readonly ariaLabel = input<string | null>(null);
  readonly announcement = input<string | null>(null);
  readonly useLiveAnnouncer = input<boolean>(true);
  readonly visuallyHidden = input<boolean>(false);
  readonly regionClass = input<string>('');

  private readonly liveAnnouncer = inject(LiveAnnouncer, {optional: true});
  private readonly platformId = inject(PLATFORM_ID);
  private lastAnnounced: string | null = null;

  readonly resolvedRole = computed(() =>
    this.politeness() === 'assertive' ? 'alert' : 'status'
  );

  readonly resolvedRegionClass = computed(() => {
    const hidden = this.visuallyHidden() ? 'sr-only arkhe-sr-only' : '';
    return `arkhe-status-region ${hidden} ${this.regionClass()}`.trim();
  });

  constructor() {
    effect(() => {
      const message = this.announcement()?.trim() ?? '';
      const shouldAnnounce = this.useLiveAnnouncer();
      const mode = this.politeness();

      if (!shouldAnnounce || !message || message === this.lastAnnounced) {
        return;
      }

      this.lastAnnounced = message;
      if (isPlatformBrowser(this.platformId) && this.liveAnnouncer) {
        void this.liveAnnouncer.announce(message, mode);
      }
    });
  }
}
