import { DeferBlockState, TestBed } from '@angular/core/testing';
import { vi } from 'vitest';
import { App } from './app';
import { provideMelodicLabIcons } from './icons/melodic-lab-icons';
import { PipelineService } from './services/pipeline.service';

describe('App', () => {
  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [App],
      providers: [provideMelodicLabIcons()],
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

  it('renders Unicode tau on calibration benchmark cards and clears preset ATIVO badge in custom sessions', async () => {
    const fixture = TestBed.createComponent(App);
    const pipeline = TestBed.inject(PipelineService);

    // Tab 2: Calibration benchmark cards render Unicode τ and zero raw &tau;
    fixture.componentInstance.activeTab.set('calibration');
    fixture.detectChanges();
    const el = fixture.nativeElement as HTMLElement;
    const calibrationText = el.textContent ?? '';
    expect(calibrationText).toContain('Acima de τ');
    expect(calibrationText).toContain('Abaixo de τ');
    expect(calibrationText).not.toContain('&tau;');

    // Tab 4: Preset mode shows ATIVO badge on active preset
    fixture.componentInstance.activeTab.set('cases');
    fixture.detectChanges();
    expect(el.textContent ?? '').toContain('ATIVO');

    // Switching to custom session clears ATIVO badge on all preset cards
    pipeline.applyCustomTargets(
      pipeline.createCustomTarget({
        id: 'A',
        title: 'Demo Vocal A',
        artist: 'Compositor A',
        notes: [
          { pitch: 65, pitchName: 'F4', onset: 0, duration: 0.5 },
          { pitch: 69, pitchName: 'A4', onset: 0.5, duration: 0.5 },
        ],
        inputMode: 'manual',
      }),
      pipeline.createCustomTarget({
        id: 'B',
        title: 'Riff B',
        artist: 'Compositor B',
        notes: [
          { pitch: 65, pitchName: 'F4', onset: 0, duration: 0.5 },
          { pitch: 69, pitchName: 'A4', onset: 0.5, duration: 0.5 },
        ],
        inputMode: 'manual',
      }),
    );
    fixture.detectChanges();
    expect(el.textContent ?? '').not.toContain('ATIVO');
    expect(el.querySelector('button.ring-amber-500\\/30')).toBeNull();

    // Selecting a preset restores the ATIVO badge
    await pipeline.selectPreset('benjor-stewart');
    fixture.detectChanges();
    expect(el.textContent ?? '').toContain('ATIVO');
  });

  it('hydrates secondary presets and full calibration benchmarks idempotently via PipelineService.ensureAllPresetsLoaded()', async () => {
    const pipeline = TestBed.inject(PipelineService);

    expect(pipeline.activePresetId()).toBe('benjor-stewart');
    expect(pipeline.presets().map((p) => p.id)).toEqual(['benjor-stewart']);
    expect(pipeline.allPresetsLoaded()).toBe(false);
    expect(pipeline.presetsLoading()).toBe(false);
    expect(pipeline.presetCatalog.length).toBe(5);
    expect(pipeline.calibrationResult().n_negatives).toBe(6);
    expect(pipeline.calibrationResult().alpha_guaranteed).toBe(false);

    // Concurrent calls share the same in-flight hydration and resolve idempotently
    await Promise.all([
      pipeline.ensureAllPresetsLoaded(),
      pipeline.ensureAllPresetsLoaded(),
    ]);

    expect(pipeline.allPresetsLoaded()).toBe(true);
    expect(pipeline.presetsLoading()).toBe(false);
    expect(pipeline.presetsLoadError()).toBeNull();
    expect(pipeline.presets().map((p) => p.id)).toEqual([
      'benjor-stewart',
      'chiffons-harrison',
      'queen-vanillaice',
      'spirit-ledzeppelin',
      'control-negative',
    ]);
    expect(pipeline.calibrationResult().n_negatives).toBe(40);
    expect(pipeline.calibrationResult().calibration_valid).toBe(true);
    expect(pipeline.calibrationResult().alpha_guaranteed).toBe(true);

    await pipeline.selectPreset('chiffons-harrison');
    expect(pipeline.activePresetId()).toBe('chiffons-harrison');
    expect(pipeline.activeTargetA().title).toBe("He's So Fine");
    expect(pipeline.activeTargetB().title).toBe('My Sweet Lord');
  });

  it('triggers lazy preset hydration when switching to the cases tab or selecting a non-default preset', async () => {
    const fixture = TestBed.createComponent(App);
    const pipeline = TestBed.inject(PipelineService);
    fixture.detectChanges();

    expect(pipeline.presets().length).toBe(1);

    const el = fixture.nativeElement as HTMLElement;
    const casesTabBtn = el.querySelector<HTMLButtonElement>('#melodic-tab-cases');
    expect(casesTabBtn).toBeTruthy();
    casesTabBtn!.click();
    fixture.detectChanges();
    await pipeline.ensureAllPresetsLoaded();
    fixture.detectChanges();

    expect(fixture.componentInstance.activeTab()).toBe('cases');
    expect(pipeline.allPresetsLoaded()).toBe(true);
    expect(pipeline.presets().length).toBe(5);
    expect(el.textContent).toContain('The Chiffons × George Harrison');
  });

  it('hides YoutubeMusicExplorer in custom sessions and renders Unicode tau on calibration cards', async () => {
    const pipeline = TestBed.inject(PipelineService);
    pipeline.applyCustomTargets(
      pipeline.createCustomTarget({
        id: 'A',
        title: 'Demo Vocal A',
        artist: 'Compositor A',
        notes: [
          { pitch: 65, pitchName: 'F4', onset: 0, duration: 0.5 },
          { pitch: 67, pitchName: 'G4', onset: 0.5, duration: 0.5 },
        ],
        inputMode: 'manual',
      }),
      pipeline.createCustomTarget({
        id: 'B',
        title: 'Riff B',
        artist: 'Compositor B',
        notes: [
          { pitch: 65, pitchName: 'F4', onset: 0, duration: 0.5 },
          { pitch: 67, pitchName: 'G4', onset: 0.5, duration: 0.5 },
        ],
        inputMode: 'manual',
      }),
    );

    const fixture = TestBed.createComponent(App);
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    expect(fixture.componentInstance.activeTab()).toBe('workbench');
    expect(el.querySelector('app-youtube-music-explorer')).toBeNull();
    expect(el.textContent).not.toContain('Role para carregar referências comparativas do YouTube Music');
    expect(el.textContent).toContain('Caso Ativo: Demo Vocal A × Riff B');

    // Tab 2: Conformal calibration benchmark cards render Unicode τ and zero raw &tau;
    fixture.componentInstance.activeTab.set('calibration');
    fixture.detectChanges();
    const calibrationText = el.textContent ?? '';
    expect(calibrationText).toContain('Acima de τ');
    expect(calibrationText).toContain('Abaixo de τ');
    expect(calibrationText).not.toContain('&tau;');

    // Tab 4: Case library hides ATIVO badge while in custom session
    fixture.componentInstance.activeTab.set('cases');
    fixture.detectChanges();
    expect(el.textContent ?? '').not.toContain('ATIVO');

    // Tab 5: YouTube Music shows pt-BR custom-session notice and action to open Tab 4
    fixture.componentInstance.activeTab.set('youtube');
    fixture.detectChanges();
    expect(el.querySelector('app-youtube-music-explorer')).toBeNull();
    const notice = el.querySelector<HTMLElement>('[data-testid="youtube-custom-session-notice"]');
    expect(notice).toBeTruthy();
    expect(notice?.textContent).toContain('precedentes históricos');
    expect(notice?.textContent).toContain('Demo Vocal A × Riff B');

    const openCasesBtn = el.querySelector<HTMLButtonElement>(
      '[data-testid="open-cases-from-youtube-empty-state"]',
    );
    expect(openCasesBtn).toBeTruthy();
    openCasesBtn!.click();
    fixture.detectChanges();
    expect(fixture.componentInstance.activeTab()).toBe('cases');

    // Selecting a historical preset restores ATIVO badge and remounts YoutubeMusicExplorer in Tab 5
    await pipeline.selectPreset('benjor-stewart');
    fixture.detectChanges();
    expect(el.textContent ?? '').toContain('ATIVO');

    fixture.componentInstance.activeTab.set('youtube');
    fixture.detectChanges();
    const youtubeDeferBlocks = await fixture.getDeferBlocks();
    expect(youtubeDeferBlocks.length).toBeGreaterThan(0);
    await youtubeDeferBlocks[youtubeDeferBlocks.length - 1].render(DeferBlockState.Complete);
    fixture.detectChanges();

    expect(el.querySelector('[data-testid="youtube-custom-session-notice"]')).toBeNull();
    expect(el.querySelectorAll('app-youtube-music-explorer').length).toBe(1);
  });

  it('hydrates the full 40-negative conformal benchmark on client boot via afterNextRender and on report/youtube tab visits', async () => {
    const pipeline = TestBed.inject(PipelineService);
    expect(pipeline.presetsHydrated()).toBe(false);

    const fixture = TestBed.createComponent(App);
    fixture.detectChanges();
    await fixture.whenStable();

    await vi.waitFor(() => {
      expect(pipeline.presetsHydrated()).toBe(true);
    });
    expect(pipeline.calibrationResult().n_negatives).toBe(40);
    expect(pipeline.calibrationResult().calibration_valid).toBe(true);
    expect(pipeline.decisionStatus()).toBe('above_threshold');

    const ensureSpy = vi.spyOn(pipeline, 'ensureAllPresetsLoaded');
    fixture.componentInstance.selectTab('report');
    fixture.componentInstance.selectTab('youtube');
    expect(ensureSpy).toHaveBeenCalledTimes(2);
  });

  it('exposes tabindex="-1" on #melodic-main for skip-to-main bypass block navigation', () => {
    const fixture = TestBed.createComponent(App);
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const skipLink = el.querySelector<HTMLAnchorElement>('a[href="#melodic-main"]');
    expect(skipLink).toBeTruthy();

    const mainEl = el.querySelector<HTMLElement>('main#melodic-main');
    expect(mainEl).toBeTruthy();
    expect(mainEl!.getAttribute('tabindex')).toBe('-1');
  });
});
