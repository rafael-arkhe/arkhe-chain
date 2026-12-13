import {AriaLivePoliteness, LiveAnnouncer} from '@angular/cdk/a11y';
import {Injectable, OnDestroy, inject} from '@angular/core';

export const ARKHE_LIVE_ANNOUNCER_DEFAULT_DEBOUNCE_MS = 150;

/**
 * Serviço compartilhado de anúncios em regiões vivas ARIA (WCAG 2.2 SC 4.1.3 / ARIA22).
 * Envolve o `LiveAnnouncer` do `@angular/cdk/a11y` com debounce para evitar interrupções
 * em leitores de tela (NVDA, JAWS, VoiceOver) durante transições rápidas de estado.
 */
@Injectable({providedIn: 'root'})
export class ArkheLiveAnnouncerService implements OnDestroy {
  private readonly liveAnnouncer = inject(LiveAnnouncer);
  private pendingTimer: ReturnType<typeof setTimeout> | null = null;
  private lastAnnouncement = '';

  /**
   * Anuncia uma mensagem de status usando `aria-live="polite"` por padrão,
   * aplicando debounce configurável para coalescer anúncios rápidos consecutivos.
   */
  announce(
    message: string,
    politeness: AriaLivePoliteness = 'polite',
    debounceMs: number = ARKHE_LIVE_ANNOUNCER_DEFAULT_DEBOUNCE_MS,
  ): void {
    const normalized = message.trim();
    if (!normalized) {
      return;
    }

    this.cancelPending();
    this.lastAnnouncement = normalized;

    if (debounceMs <= 0) {
      void this.liveAnnouncer.announce(normalized, politeness);
      return;
    }

    this.pendingTimer = setTimeout(() => {
      this.pendingTimer = null;
      void this.liveAnnouncer.announce(normalized, politeness);
    }, debounceMs);
  }

  /**
   * Limpa o anúncio pendente e o conteúdo atual do `LiveAnnouncer`.
   */
  clear(): void {
    this.cancelPending();
    this.lastAnnouncement = '';
    this.liveAnnouncer.clear();
  }

  /**
   * Retorna a última mensagem enfileirada ou anunciada.
   */
  getLastAnnouncement(): string {
    return this.lastAnnouncement;
  }

  ngOnDestroy(): void {
    this.cancelPending();
  }

  private cancelPending(): void {
    if (this.pendingTimer !== null) {
      clearTimeout(this.pendingTimer);
      this.pendingTimer = null;
    }
  }
}
