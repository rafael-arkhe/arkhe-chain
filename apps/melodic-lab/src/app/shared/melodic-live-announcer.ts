import { LiveAnnouncer, AriaLivePoliteness } from '@angular/cdk/a11y';
import { ChangeDetectionStrategy, Component, Injectable, inject, signal } from '@angular/core';

@Injectable({ providedIn: 'root' })
export class MelodicLiveAnnouncer {
  private readonly liveAnnouncer = inject(LiveAnnouncer);

  readonly statusMessage = signal<string>('');

  announce(message: string, politeness: AriaLivePoliteness = 'polite'): void {
    const normalized = message.trim();
    this.statusMessage.set(normalized);
    if (!normalized) {
      return;
    }
    void this.liveAnnouncer.announce(normalized, politeness);
  }

  clear(): void {
    this.statusMessage.set('');
    this.liveAnnouncer.clear();
  }
}

@Component({
  selector: 'app-melodic-status-region',
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: {
    class: 'inline-block',
  },
  template: `
    <span role="status" aria-live="polite" aria-atomic="true">
      <ng-content />
    </span>
  `,
})
export class MelodicStatusRegion {}
