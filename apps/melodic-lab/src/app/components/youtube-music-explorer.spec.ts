import { TestBed } from '@angular/core/testing';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { provideMelodicLabIcons } from '../icons/melodic-lab-icons';
import { YoutubeMusicExplorer } from './youtube-music-explorer';

describe('YoutubeMusicExplorer', () => {
  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [YoutubeMusicExplorer],
      providers: [provideMelodicLabIcons()],
    }).compileComponents();
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('shows pt-BR fallback link when window.open is blocked and passes noopener,noreferrer', () => {
    const openSpy = vi.spyOn(window, 'open').mockReturnValue(null);

    const fixture = TestBed.createComponent(YoutubeMusicExplorer);
    fixture.detectChanges();

    const component = fixture.componentInstance;
    component.searchQuery.set('Jorge Ben Jor Taj Mahal');

    const el = fixture.nativeElement as HTMLElement;
    const searchBtn = Array.from(el.querySelectorAll<HTMLButtonElement>('button')).find((btn) =>
      btn.textContent?.includes('Buscar no YT Music'),
    );
    expect(searchBtn).toBeTruthy();

    searchBtn!.click();
    fixture.detectChanges();

    const expectedUrl =
      'https://music.youtube.com/search?q=Jorge%20Ben%20Jor%20Taj%20Mahal';
    expect(openSpy).toHaveBeenCalledTimes(1);
    expect(openSpy).toHaveBeenCalledWith(expectedUrl, '_blank', 'noopener,noreferrer');
    expect(component.blockedSearchUrl()).toBe(expectedUrl);

    const statusRegion = el.querySelector<HTMLElement>('[role="status"][aria-live="polite"]');
    expect(statusRegion).toBeTruthy();
    expect(statusRegion?.textContent).toContain('pop-up');

    const fallbackLink = statusRegion?.querySelector<HTMLAnchorElement>('a[target="_blank"]');
    expect(fallbackLink).toBeTruthy();
    expect(fallbackLink?.getAttribute('href')).toBe(expectedUrl);
    expect(fallbackLink?.getAttribute('rel')).toBe('noopener noreferrer');

    const dismissBtn = Array.from(statusRegion?.querySelectorAll<HTMLButtonElement>('button') ?? []).find(
      (btn) => btn.textContent?.includes('Dispensar'),
    );
    expect(dismissBtn).toBeTruthy();
    dismissBtn!.click();
    fixture.detectChanges();

    expect(component.blockedSearchUrl()).toBeNull();
    expect(el.querySelector('[role="status"][aria-live="polite"]')).toBeNull();
  });

  it('clears the blocked pop-up notice when a subsequent openCustomSearch succeeds', () => {
    const fakePopup = {} as Window;
    const openSpy = vi
      .spyOn(window, 'open')
      .mockReturnValueOnce(null)
      .mockReturnValueOnce(fakePopup);

    const fixture = TestBed.createComponent(YoutubeMusicExplorer);
    fixture.detectChanges();

    const component = fixture.componentInstance;
    component.searchQuery.set('Rod Stewart Da Ya Think');
    component.openCustomSearch();
    fixture.detectChanges();

    const expectedUrl =
      'https://music.youtube.com/search?q=Rod%20Stewart%20Da%20Ya%20Think';
    expect(component.blockedSearchUrl()).toBe(expectedUrl);
    expect(
      (fixture.nativeElement as HTMLElement).querySelector('[role="status"][aria-live="polite"]'),
    ).toBeTruthy();

    component.openCustomSearch();
    fixture.detectChanges();

    expect(openSpy).toHaveBeenCalledTimes(2);
    expect(openSpy).toHaveBeenLastCalledWith(expectedUrl, '_blank', 'noopener,noreferrer');
    expect(component.blockedSearchUrl()).toBeNull();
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
    component.openCustomSearch();
    fixture.detectChanges();

    const expectedRaw = `${component.targetA().artist} ${component.targetA().title} vs ${component.targetB().artist} ${component.targetB().title}`;
    const expectedUrl = `https://music.youtube.com/search?q=${encodeURIComponent(expectedRaw)}`;

    expect(openSpy).toHaveBeenCalledWith(expectedUrl, '_blank', 'noopener,noreferrer');
    expect(component.blockedSearchUrl()).toBeNull();
  });
});
