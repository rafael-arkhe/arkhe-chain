import {Component, signal} from '@angular/core';
import {TestBed} from '@angular/core/testing';
import {MatIconModule, MatIconRegistry} from '@angular/material/icon';
import {firstValueFrom} from 'rxjs';
import {
  PREFLIGHT_ICON_NAMES,
  PREFLIGHT_ICONS,
  PreflightIconName,
  providePreflightIcons,
} from './preflight-icons';

@Component({
  imports: [MatIconModule],
  template: `<mat-icon [svgIcon]="icon()" aria-hidden="true"></mat-icon>`,
})
class IconHostComponent {
  readonly icon = signal<PreflightIconName>('shield');
}

describe('Preflight SVG icon registry', () => {
  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [IconHostComponent],
      providers: [providePreflightIcons()],
    }).compileComponents();
  });

  it('registers all active Preflight icons as inline SVG literals without HttpClient', async () => {
    const registry = TestBed.inject(MatIconRegistry);

    expect(PREFLIGHT_ICON_NAMES.length).toBeGreaterThanOrEqual(59);

    for (const name of PREFLIGHT_ICON_NAMES) {
      const svg = await firstValueFrom(registry.getNamedSvgIcon(name));
      expect(svg.tagName.toLowerCase()).toBe('svg');
      expect(svg.getAttribute('viewBox')).toBe('0 0 24 24');
      expect(svg.getAttribute('fill')).toBe('currentColor');
      expect(PREFLIGHT_ICONS[name]).toContain('fill="currentColor"');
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

    fixture.componentInstance.icon.set('verified_user');
    fixture.detectChanges();
    expect(matIcon.querySelector('svg')).toBeTruthy();
    expect(matIcon.textContent?.trim()).toBe('');
  });

  it('rejects unregistered svgIcon names', async () => {
    const registry = TestBed.inject(MatIconRegistry);
    await expect(
      firstValueFrom(registry.getNamedSvgIcon('icone_inexistente_preflight')),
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

    for (const name of PREFLIGHT_ICON_NAMES) {
      const markup = PREFLIGHT_ICONS[name];
      expect(markup.startsWith('<svg ')).toBe(true);
      expect(markup.endsWith('</svg>')).toBe(true);
      for (const pattern of forbiddenPatterns) {
        expect(markup).not.toMatch(pattern);
      }
    }
  });
});
