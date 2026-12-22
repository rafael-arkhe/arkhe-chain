import {Component, signal} from '@angular/core';
import {TestBed} from '@angular/core/testing';
import {MatIconModule, MatIconRegistry} from '@angular/material/icon';
import {firstValueFrom} from 'rxjs';
import {
  MELODIC_LAB_ICON_NAMES,
  MELODIC_LAB_ICONS,
  MelodicLabIconName,
  provideMelodicLabIcons,
} from './melodic-lab-icons';

@Component({
  imports: [MatIconModule],
  template: `<mat-icon [svgIcon]="icon()" aria-hidden="true"></mat-icon>`,
})
class IconHostComponent {
  readonly icon = signal<MelodicLabIconName>('graphic_eq');
}

describe('Melodic Lab SVG icon registry', () => {
  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [IconHostComponent],
      providers: [provideMelodicLabIcons()],
    }).compileComponents();
  });

  it('registers all active Melodic Lab icons as inline SVG literals without HttpClient', async () => {
    const registry = TestBed.inject(MatIconRegistry);

    expect(MELODIC_LAB_ICON_NAMES.length).toBeGreaterThanOrEqual(54);

    for (const name of MELODIC_LAB_ICON_NAMES) {
      const svg = await firstValueFrom(registry.getNamedSvgIcon(name));
      expect(svg.tagName.toLowerCase()).toBe('svg');
      expect(svg.getAttribute('viewBox')).toBe('0 0 24 24');
      expect(svg.getAttribute('fill')).toBe('currentColor');
      expect(MELODIC_LAB_ICONS[name]).toContain('fill="currentColor"');
    }
  });

  it('renders inline <svg> inside <mat-icon> with zero text ligature content', () => {
    const fixture = TestBed.createComponent(IconHostComponent);
    fixture.detectChanges();

    const matIcon = fixture.nativeElement.querySelector('mat-icon') as HTMLElement;
    expect(matIcon).toBeTruthy();
    expect(matIcon.getAttribute('aria-hidden')).toBe('true');
    expect(matIcon.querySelector('svg')).toBeTruthy();
    expect(matIcon.textContent?.trim()).toBe('');

    fixture.componentInstance.icon.set('piano');
    fixture.detectChanges();
    expect(matIcon.querySelector('svg')).toBeTruthy();
    expect(matIcon.textContent?.trim()).toBe('');
  });

  it('rejects unregistered svgIcon names', async () => {
    const registry = TestBed.inject(MatIconRegistry);
    await expect(
      firstValueFrom(registry.getNamedSvgIcon('icone_inexistente_melodic')),
    ).rejects.toThrow();
  });

  it('keeps all static SVG literals free of executable or interpolated constructs', () => {
    const forbiddenPatterns = [
      /<script\b/i,
      /\bon[a-z]+\s*=/i,
      /javascript:/i,
      /<foreignobject\b/i,
      /\$\{/,
    ];

    for (const name of MELODIC_LAB_ICON_NAMES) {
      const markup = MELODIC_LAB_ICONS[name];
      expect(markup.startsWith('<svg ')).toBe(true);
      expect(markup.endsWith('</svg>')).toBe(true);
      for (const pattern of forbiddenPatterns) {
        expect(markup).not.toMatch(pattern);
      }
    }
  });
});
