import { TestBed } from '@angular/core/testing';
import { vi } from 'vitest';
import { provideMelodicLabIcons } from '../icons/melodic-lab-icons';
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

  it('uses safe window.open fallback on Enter and handles popup blocker null return', () => {
    const fixture = TestBed.createComponent(YoutubeMusicExplorer);
    fixture.detectChanges();

    const openSpy = vi.spyOn(window, 'open').mockReturnValue(null);
    const root = fixture.nativeElement as HTMLElement;
    const input = root.querySelector('#youtube-music-search-input') as HTMLInputElement;
    expect(input).toBeTruthy();

    input.value = 'Garota de Ipanema';
    input.dispatchEvent(new Event('input'));
    fixture.detectChanges();

    input.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
    fixture.detectChanges();

    expect(openSpy).toHaveBeenCalledTimes(1);
    expect(openSpy).toHaveBeenCalledWith(
      'https://music.youtube.com/search?q=Garota%20de%20Ipanema',
      '_blank',
      'noopener,noreferrer'
    );

    const statusNotice = root.querySelector('[role="status"]');
    expect(statusNotice?.textContent).toContain('pop-up');
  });
});
