import { DeferBlockState, TestBed } from '@angular/core/testing';
import { App } from './app';

describe('App', () => {
  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [App],
    }).compileComponents();
  });

  it('should create the app', () => {
    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    expect(app).toBeTruthy();
  });

  it('does not mount app-youtube-music-explorer in the workbench tab and mounts it only in the youtube tab', async () => {
    const fixture = TestBed.createComponent(App);
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    expect(fixture.componentInstance.activeTab()).toBe('workbench');
    expect(el.querySelector('app-youtube-music-explorer')).toBeNull();
    expect(el.textContent).not.toContain('Role para carregar referências comparativas do YouTube Music');

    const youtubeTabBtn = Array.from(el.querySelectorAll<HTMLButtonElement>('button[role="tab"]')).find((btn) =>
      btn.textContent?.includes('YouTube Music'),
    );
    expect(youtubeTabBtn).toBeTruthy();
    youtubeTabBtn!.click();
    fixture.detectChanges();

    expect(fixture.componentInstance.activeTab()).toBe('youtube');
    const deferBlocks = await fixture.getDeferBlocks();
    expect(deferBlocks.length).toBe(1);
    await deferBlocks[0].render(DeferBlockState.Complete);
    fixture.detectChanges();

    expect(el.querySelectorAll('app-youtube-music-explorer').length).toBe(1);
  });
});
