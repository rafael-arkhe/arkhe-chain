import { TestBed } from '@angular/core/testing';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { provideMelodicLabIcons } from '../icons/melodic-lab-icons';
import { expectMelodicControlBorder } from '../testing/wcag-token-contract';
import { YoutubeMusicExplorer } from './youtube-music-explorer';

describe('YoutubeMusicExplorer custom search action', () => {
  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [YoutubeMusicExplorer],
      providers: [provideMelodicLabIcons()],
    }).compileComponents();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('renders custom search action as external anchor with rel="noopener noreferrer"', () => {
    const fixture = TestBed.createComponent(YoutubeMusicExplorer);
    fixture.detectChanges();

    const root = fixture.nativeElement as HTMLElement;
    const buttons = Array.from(root.querySelectorAll('button'));
    expect(buttons.some((btn) => btn.textContent?.includes('Buscar no YT Music'))).toBe(false);

    const anchors = Array.from(root.querySelectorAll('a')) as HTMLAnchorElement[];
    const searchLink = anchors.find((anchor) =>
      anchor.textContent?.includes('Buscar no YT Music')
    );

    expect(searchLink).toBeTruthy();
    expect(searchLink?.getAttribute('href')).toBe(fixture.componentInstance.customSearchUrl());
    expect(searchLink?.getAttribute('target')).toBe('_blank');
    expect(searchLink?.getAttribute('rel')).toBe('noopener noreferrer');

    fixture.componentInstance.searchQuery.set('Tom Jobim & Vinicius');
    fixture.detectChanges();

    const expectedUrl =
      'https://music.youtube.com/search?q=Tom%20Jobim%20%26%20Vinicius';
    expect(fixture.componentInstance.customSearchUrl()).toBe(expectedUrl);
    expect(searchLink?.getAttribute('href')).toBe(expectedUrl);
  });

  it('shows pt-BR fallback link when window.open is blocked on Enter and passes noopener,noreferrer', () => {
    const openSpy = vi.spyOn(window, 'open').mockReturnValue(null);

    const fixture = TestBed.createComponent(YoutubeMusicExplorer);
    fixture.detectChanges();

    const component = fixture.componentInstance;
    const el = fixture.nativeElement as HTMLElement;
    const input = el.querySelector<HTMLInputElement>('#youtube-music-search-input');
    expect(input).toBeTruthy();

    input!.value = 'Jorge Ben Jor Taj Mahal';
    input!.dispatchEvent(new Event('input'));
    fixture.detectChanges();

    input!.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
    fixture.detectChanges();

    const expectedUrl =
      'https://music.youtube.com/search?q=Jorge%20Ben%20Jor%20Taj%20Mahal';
    expect(openSpy).toHaveBeenCalledTimes(1);
    expect(openSpy).toHaveBeenCalledWith(expectedUrl, '_blank', 'noopener,noreferrer');
    expect(component.blockedSearchUrl()).toBe(expectedUrl);
    expect(component.popupBlocked()).toBe(true);

    const statusRegion = el.querySelector<HTMLElement>('[role="status"][aria-live="polite"]');
    expect(statusRegion).toBeTruthy();
    expect(statusRegion?.textContent).toContain('pop-up');

    const fallbackLink = statusRegion?.querySelector<HTMLAnchorElement>('a[target="_blank"]');
    expect(fallbackLink).toBeTruthy();
    expect(fallbackLink?.getAttribute('href')).toBe(expectedUrl);
    expect(fallbackLink?.getAttribute('rel')).toBe('noopener noreferrer');
    expectMelodicControlBorder(fallbackLink ?? null, 'YoutubeMusicExplorer Abrir busca no YT Music');
    expect(fallbackLink?.classList.contains('melodic-control-border')).toBe(true);
    expect(fallbackLink?.classList.contains('border-amber-500/30')).toBe(false);

    const dismissBtn = Array.from(statusRegion?.querySelectorAll<HTMLButtonElement>('button') ?? []).find(
      (btn) => btn.textContent?.includes('Dispensar'),
    );
    expect(dismissBtn).toBeTruthy();
    dismissBtn!.click();
    fixture.detectChanges();

    expect(component.blockedSearchUrl()).toBeNull();
    expect(component.popupBlocked()).toBe(false);
    expect(el.querySelector('[role="status"][aria-live="polite"]')).toBeNull();
  });

  it('clears the blocked pop-up notice when a subsequent onSearchEnter succeeds', () => {
    const fakePopup = {} as Window;
    const openSpy = vi
      .spyOn(window, 'open')
      .mockReturnValueOnce(null)
      .mockReturnValueOnce(fakePopup);

    const fixture = TestBed.createComponent(YoutubeMusicExplorer);
    fixture.detectChanges();

    const component = fixture.componentInstance;
    component.searchQuery.set('Rod Stewart Da Ya Think');
    component.onSearchEnter();
    fixture.detectChanges();

    const expectedUrl =
      'https://music.youtube.com/search?q=Rod%20Stewart%20Da%20Ya%20Think';
    expect(component.blockedSearchUrl()).toBe(expectedUrl);
    expect(component.popupBlocked()).toBe(true);
    expect(
      (fixture.nativeElement as HTMLElement).querySelector('[role="status"][aria-live="polite"]'),
    ).toBeTruthy();

    component.onSearchEnter();
    fixture.detectChanges();

    expect(openSpy).toHaveBeenCalledTimes(2);
    expect(openSpy).toHaveBeenLastCalledWith(expectedUrl, '_blank', 'noopener,noreferrer');
    expect(component.blockedSearchUrl()).toBeNull();
    expect(component.popupBlocked()).toBe(false);
    expect(
      (fixture.nativeElement as HTMLElement).querySelector('[role="status"][aria-live="polite"]'),
    ).toBeNull();
  });

  it('falls back to active targets query when searchQuery is blank and passes noopener,noreferrer', () => {
    const openSpy = vi.spyOn(window, 'open').mockReturnValue({} as Window);

    const fixture = TestBed.createComponent(YoutubeMusicExplorer);
    fixture.detectChanges();

    const component = fixture.componentInstance;
    component.searchQuery.set('   ');
    component.onSearchEnter();
    fixture.detectChanges();

    const expectedRaw = `${component.targetA().artist} ${component.targetA().title} vs ${component.targetB().artist} ${component.targetB().title}`;
    const expectedUrl = `https://music.youtube.com/search?q=${encodeURIComponent(expectedRaw)}`;

    expect(openSpy).toHaveBeenCalledWith(expectedUrl, '_blank', 'noopener,noreferrer');
    expect(component.blockedSearchUrl()).toBeNull();
    expect(component.popupBlocked()).toBe(false);
  });

  it('clears the blocked pop-up notice when the search query changes', () => {
    vi.spyOn(window, 'open').mockReturnValue(null);

    const fixture = TestBed.createComponent(YoutubeMusicExplorer);
    fixture.detectChanges();

    const component = fixture.componentInstance;
    component.onSearchQueryChange('Garota de Ipanema');
    component.onSearchEnter();
    fixture.detectChanges();

    expect(component.popupBlocked()).toBe(true);
    expect(component.blockedSearchUrl()).toBe(
      'https://music.youtube.com/search?q=Garota%20de%20Ipanema',
    );

    component.onSearchQueryChange('Chega de Saudade');
    fixture.detectChanges();

    expect(component.popupBlocked()).toBe(false);
    expect(component.blockedSearchUrl()).toBeNull();
  });
});
