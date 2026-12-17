import { DeferBlockState, TestBed } from '@angular/core/testing';
import { App } from './app';
import { PipelineService } from './services/pipeline.service';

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
});
