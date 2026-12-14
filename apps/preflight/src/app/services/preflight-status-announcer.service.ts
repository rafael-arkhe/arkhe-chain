import {LiveAnnouncer} from '@angular/cdk/a11y';
import {DestroyRef, Injectable, inject} from '@angular/core';

@Injectable({providedIn: 'root'})
export class PreflightStatusAnnouncerService {
  private readonly liveAnnouncer = inject(LiveAnnouncer);
  private readonly destroyRef = inject(DestroyRef);
  private readonly pendingTimers = new Map<string, ReturnType<typeof setTimeout>>();

  constructor() {
    this.destroyRef.onDestroy(() => {
      this.clearPending();
    });
  }

  announcePolite(message: string): void {
    const trimmed = message.trim();
    if (!trimmed) return;
    void this.liveAnnouncer.announce(trimmed, 'polite');
  }

  announceAssertive(message: string): void {
    const trimmed = message.trim();
    if (!trimmed) return;
    void this.liveAnnouncer.announce(trimmed, 'assertive');
  }

  announceDebounced(key: string, message: string, delayMs = 300): void {
    this.clearPending(key);
    const trimmed = message.trim();
    if (!trimmed) return;
    const timer = setTimeout(() => {
      this.pendingTimers.delete(key);
      this.announcePolite(trimmed);
    }, delayMs);
    this.pendingTimers.set(key, timer);
  }

  clearPending(key?: string): void {
    if (key !== undefined) {
      const existing = this.pendingTimers.get(key);
      if (existing !== undefined) {
        clearTimeout(existing);
        this.pendingTimers.delete(key);
      }
      return;
    }
    for (const timer of this.pendingTimers.values()) {
      clearTimeout(timer);
    }
    this.pendingTimers.clear();
  }
}
