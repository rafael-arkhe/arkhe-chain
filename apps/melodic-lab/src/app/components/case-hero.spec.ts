import { TestBed } from '@angular/core/testing';
import { provideMelodicLabIcons } from '../icons/melodic-lab-icons';
import { PipelineService } from '../services/pipeline.service';
import { CaseHero } from './case-hero';
import { YoutubeMusicExplorer } from './youtube-music-explorer';

describe('CaseHero & YoutubeMusicExplorer conformal decision rendering', () => {
  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [CaseHero, YoutubeMusicExplorer],
      providers: [provideMelodicLabIcons()],
    }).compileComponents();
  });

  it('renders_uncalibrated_state_without_valid_badge', async () => {
    const pipeline = TestBed.inject(PipelineService);
    expect(pipeline.presetsHydrated()).toBe(false);
    expect(pipeline.calibrationResult().calibration_valid).toBe(false);
    expect(pipeline.decisionStatus()).toBe('uncalibrated');

    const heroFixture = TestBed.createComponent(CaseHero);
    heroFixture.detectChanges();
    const heroText = (heroFixture.nativeElement as HTMLElement).textContent ?? '';

    expect(heroText).toContain('Não calibrado');
    expect(heroText).toContain('(Inválido)');
    expect(heroText).not.toContain('Abaixo do Limiar');
    expect(heroText).not.toContain('(Válido)');

    const ytFixture = TestBed.createComponent(YoutubeMusicExplorer);
    ytFixture.detectChanges();
    const ytText = (ytFixture.nativeElement as HTMLElement).textContent ?? '';
    expect(ytText).toContain('Status: Não calibrado');
    expect(ytText).not.toContain('Abaixo do limiar conformal');

    // After hydrating the full 40-negative benchmark, calibration becomes valid
    await pipeline.ensureAllPresetsLoaded();
    heroFixture.detectChanges();
    ytFixture.detectChanges();

    expect(pipeline.presetsHydrated()).toBe(true);
    expect(pipeline.calibrationResult().calibration_valid).toBe(true);
    expect(pipeline.decisionStatus()).toBe('above_threshold');

    const hydratedHeroText = (heroFixture.nativeElement as HTMLElement).textContent ?? '';
    expect(hydratedHeroText).toContain('Acima do limiar de exemplo >');
    expect(hydratedHeroText).toContain('(Válido)');
    expect(hydratedHeroText).not.toContain('Não calibrado');
    expect(hydratedHeroText).not.toContain('(Inválido)');

    const hydratedYtText = (ytFixture.nativeElement as HTMLElement).textContent ?? '';
    expect(hydratedYtText).toContain('Acima do limiar conformal de infração');

    // Control-negative preset with valid calibration renders below_threshold explicitly
    await pipeline.selectPreset('control-negative');
    heroFixture.detectChanges();
    ytFixture.detectChanges();

    expect(pipeline.decisionStatus()).toBe('below_threshold');
    const belowHeroText = (heroFixture.nativeElement as HTMLElement).textContent ?? '';
    expect(belowHeroText).toContain('Abaixo do Limiar');
    expect(belowHeroText).toContain('(Válido)');

    const belowYtText = (ytFixture.nativeElement as HTMLElement).textContent ?? '';
    expect(belowYtText).toContain('Status: Abaixo do limiar conformal');
  });
});
