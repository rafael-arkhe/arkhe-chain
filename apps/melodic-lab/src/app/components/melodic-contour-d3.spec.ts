import { TestBed } from '@angular/core/testing';
import { MelodicContourD3 } from './melodic-contour-d3';

describe('MelodicContourD3 accessibility', () => {
  it('renders region landmark, descriptive aria-label, SVG title, and AA contrast metadata', () => {
    const fixture = TestBed.createComponent(MelodicContourD3);
    fixture.detectChanges();

    const region = fixture.nativeElement.querySelector('[role="region"]') as HTMLElement | null;
    expect(region).not.toBeNull();
    expect(region?.getAttribute('tabindex')).toBe('0');
    expect(region?.getAttribute('aria-label')).toContain('Gráfico de contorno melódico');

    const svgTitle = fixture.nativeElement.querySelector('svg title');
    expect(svgTitle).not.toBeNull();
    expect(svgTitle?.textContent?.toLowerCase()).toContain('contorno melódico');

    // Verify artist/year metadata uses text-slate-400 instead of low-contrast text-slate-500
    const slate500Metadata = fixture.nativeElement.querySelectorAll('span.text-slate-500');
    expect(slate500Metadata.length).toBe(0);
    const slate400Metadata = Array.from(
      fixture.nativeElement.querySelectorAll('span.text-slate-400')
    ) as HTMLElement[];
    expect(
      slate400Metadata.some((el) => el.textContent?.includes(fixture.componentInstance.targetA().artist))
    ).toBe(true);
    expect(
      slate400Metadata.some((el) => el.textContent?.includes(fixture.componentInstance.targetB().artist))
    ).toBe(true);
  });

  it('supports keyboard beat navigation with ArrowRight, ArrowLeft, Home, End, and Escape', () => {
    const fixture = TestBed.createComponent(MelodicContourD3);
    fixture.detectChanges();

    const component = fixture.componentInstance;
    const region = fixture.nativeElement.querySelector('[role="region"]') as HTMLElement;
    const liveRegion = fixture.nativeElement.querySelector('[aria-live="polite"]') as HTMLElement;
    const beats = component.availableBeats();
    expect(beats.length).toBeGreaterThan(2);

    // ArrowRight selects first beat
    region.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true }));
    fixture.detectChanges();
    expect(component.hoveredData()?.beat).toBe(beats[0]);
    expect(liveRegion.textContent).toContain(`Tempo ${beats[0].toFixed(2)}`);

    // ArrowRight again advances to second beat
    region.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true }));
    fixture.detectChanges();
    expect(component.hoveredData()?.beat).toBe(beats[1]);

    // End jumps to last beat
    region.dispatchEvent(new KeyboardEvent('keydown', { key: 'End', bubbles: true }));
    fixture.detectChanges();
    expect(component.hoveredData()?.beat).toBe(beats[beats.length - 1]);

    // ArrowLeft steps back one beat
    region.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowLeft', bubbles: true }));
    fixture.detectChanges();
    expect(component.hoveredData()?.beat).toBe(beats[beats.length - 2]);

    // Home jumps to first beat
    region.dispatchEvent(new KeyboardEvent('keydown', { key: 'Home', bubbles: true }));
    fixture.detectChanges();
    expect(component.hoveredData()?.beat).toBe(beats[0]);

    // Escape dismisses tooltip and updates live region
    region.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    fixture.detectChanges();
    expect(component.hoveredData()).toBeNull();
    expect(liveRegion.textContent).toContain('Inspeção do gráfico encerrada');
  });
});
