import { Component, signal } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { vi } from 'vitest';
import {
  AsyncStatusBanner,
  AsyncStatusState,
  DeferredPanelError,
  DeferredPanelSkeleton,
} from './async-state-primitives';

@Component({
  imports: [DeferredPanelSkeleton, DeferredPanelError, AsyncStatusBanner],
  template: `
    <app-deferred-panel-skeleton
      [mode]="skeletonMode()"
      variant="report"
      minHeightClass="min-h-[400px]"
      title="Carregando relatório…"
    />
    <app-deferred-panel-error
      minHeightClass="min-h-[400px]"
      title="Falha ao carregar"
      (retry)="onErrorRetry()"
    />
    <app-async-status-banner
      [state]="bannerState()"
      (retry)="onBannerRetry()"
    />
  `,
})
class AsyncPrimitivesHostComponent {
  readonly skeletonMode = signal<'placeholder' | 'loading'>('loading');
  readonly bannerState = signal<AsyncStatusState | null>({
    tone: 'error',
    message: 'Servidor indisponível.',
    retryable: true,
  });
  readonly onErrorRetry = vi.fn();
  readonly onBannerRetry = vi.fn();
}

describe('Shared async state primitives', () => {
  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [AsyncPrimitivesHostComponent],
    }).compileComponents();
  });

  it('renders DeferredPanelSkeleton with reserved height and polite status role', () => {
    const fixture = TestBed.createComponent(AsyncPrimitivesHostComponent);
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const skeleton = el.querySelector<HTMLElement>('[data-skeleton-variant="report"]');
    expect(skeleton).toBeTruthy();
    expect(skeleton?.getAttribute('role')).toBe('status');
    expect(skeleton?.getAttribute('aria-live')).toBe('polite');
    expect(skeleton?.getAttribute('aria-busy')).toBe('true');
    expect(skeleton?.className).toContain('min-h-[400px]');

    fixture.componentInstance.skeletonMode.set('placeholder');
    fixture.detectChanges();
    expect(skeleton?.getAttribute('aria-busy')).toBe('false');
  });

  it('renders DeferredPanelError with alert role and emits retry when clicked', () => {
    const fixture = TestBed.createComponent(AsyncPrimitivesHostComponent);
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const errorCard = el.querySelector<HTMLElement>('[data-testid="deferred-panel-error"]');
    expect(errorCard?.getAttribute('role')).toBe('alert');
    expect(errorCard?.className).toContain('min-h-[400px]');

    const retryBtn = errorCard?.querySelector<HTMLButtonElement>('button');
    expect(retryBtn?.textContent).toContain('Tentar novamente');
    retryBtn!.click();
    expect(fixture.componentInstance.onErrorRetry).toHaveBeenCalledTimes(1);
  });

  it('uses role="alert" for error banners and role="status" for non-blocking banners', () => {
    const fixture = TestBed.createComponent(AsyncPrimitivesHostComponent);
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const banner = el.querySelector<HTMLElement>('app-async-status-banner > div');
    expect(banner?.getAttribute('role')).toBe('alert');
    expect(banner?.getAttribute('data-status-tone')).toBe('error');

    const retryBtn = banner?.querySelector<HTMLButtonElement>('button');
    retryBtn!.click();
    expect(fixture.componentInstance.onBannerRetry).toHaveBeenCalledTimes(1);

    fixture.componentInstance.bannerState.set({
      tone: 'empty',
      message: 'Nenhuma análise salva.',
      detail: 'Salve uma análise para começar.',
    });
    fixture.detectChanges();

    const emptyBanner = el.querySelector<HTMLElement>('app-async-status-banner > div');
    expect(emptyBanner?.getAttribute('role')).toBe('status');
    expect(emptyBanner?.getAttribute('aria-live')).toBe('polite');
    expect(emptyBanner?.textContent).toContain('Salve uma análise para começar.');
  });
});
