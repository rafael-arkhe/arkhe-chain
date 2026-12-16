import { TestBed } from '@angular/core/testing';
import { provideMelodicLabIcons } from '../icons/melodic-lab-icons';
import { CalibrationView } from './calibration-view';

describe('CalibrationView accessible companion benchmark selector', () => {
  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [CalibrationView],
      providers: [provideMelodicLabIcons()],
    }).compileComponents();
  });
  it('lists all val_scores sorted by score with name, class, and percentage in AccessibleSelect', () => {
    const fixture = TestBed.createComponent(CalibrationView);
    fixture.detectChanges();

    const component = fixture.componentInstance;
    const el = fixture.nativeElement as HTMLElement;
    const select = el.querySelector<HTMLSelectElement>('#calibration-benchmark-select');
    expect(select).not.toBeNull();

    const valScores = component.cal().val_scores;
    const sorted = component.sortedValScores();
    expect(sorted.length).toBe(valScores.length);
    for (let i = 1; i < sorted.length; i++) {
      expect(sorted[i].score).toBeGreaterThanOrEqual(sorted[i - 1].score);
    }

    const options = Array.from(select!.querySelectorAll('option'));
    // Placeholder option + all sorted validation points
    expect(options.length).toBe(sorted.length + 1);
    expect(options[0].value).toBe('');

    sorted.forEach((point, idx) => {
      const option = options[idx + 1];
      const expectedClass = point.label === 'positive' ? 'Positivo' : 'Negativo';
      const expectedPct = `${(point.score * 100).toFixed(1)}%`;
      expect(option.value).toBe(String(idx));
      expect(option.textContent).toContain(point.name ?? '');
      expect(option.textContent).toContain(expectedClass);
      expect(option.textContent).toContain(expectedPct);
    });
  });

  it('synchronizes AccessibleSelect, step buttons, scatter buttons, and the role="status" bar', () => {
    const fixture = TestBed.createComponent(CalibrationView);
    fixture.detectChanges();

    const component = fixture.componentInstance;
    const el = fixture.nativeElement as HTMLElement;
    const select = el.querySelector<HTMLSelectElement>('#calibration-benchmark-select')!;
    const prevBtn = el.querySelector<HTMLButtonElement>('[data-testid="calibration-prev-point"]')!;
    const nextBtn = el.querySelector<HTMLButtonElement>('[data-testid="calibration-next-point"]')!;
    const sorted = component.sortedValScores();

    // Selecting via AccessibleSelect updates selectedPoint() and role="status"
    select.value = '2';
    select.dispatchEvent(new Event('change'));
    fixture.detectChanges();

    expect(component.selectedPoint()).toBe(sorted[2]);
    const statusBar = el.querySelector<HTMLElement>('[role="status"][data-testid="calibration-selected-point"]');
    expect(statusBar).not.toBeNull();
    expect(statusBar?.textContent).toContain(sorted[2].name ?? '');
    expect(statusBar?.textContent).toContain(`${(sorted[2].score * 100).toFixed(1)}%`);

    // Next button advances to sorted[3]
    nextBtn.click();
    fixture.detectChanges();
    expect(component.selectedPoint()).toBe(sorted[3]);
    expect(select.value).toBe('3');
    expect(statusBar?.textContent).toContain(sorted[3].name ?? '');

    // Previous button steps back to sorted[2]
    prevBtn.click();
    fixture.detectChanges();
    expect(component.selectedPoint()).toBe(sorted[2]);
    expect(select.value).toBe('2');

    // Clicking a scatter button synchronizes AccessibleSelect
    const scatterButtons = Array.from(
      el.querySelectorAll<HTMLButtonElement>('button[type="button"][aria-pressed]')
    );
    scatterButtons[0].click();
    fixture.detectChanges();
    const clickedPoint = component.cal().val_scores[0];
    expect(component.selectedPoint()).toBe(clickedPoint);
    expect(select.value).toBe(String(sorted.indexOf(clickedPoint)));
    expect(scatterButtons[0].getAttribute('aria-pressed')).toBe('true');
  });

  it('renders Previous and Next step buttons with >= 24x24 CSS px target size classes (min-h-8 min-w-8)', () => {
    const fixture = TestBed.createComponent(CalibrationView);
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const prevBtn = el.querySelector<HTMLButtonElement>('[data-testid="calibration-prev-point"]');
    const nextBtn = el.querySelector<HTMLButtonElement>('[data-testid="calibration-next-point"]');

    expect(prevBtn).not.toBeNull();
    expect(nextBtn).not.toBeNull();

    for (const btn of [prevBtn!, nextBtn!]) {
      expect(btn.classList.contains('min-h-8')).toBe(true);
      expect(btn.classList.contains('min-w-8')).toBe(true);
      expect(btn.getAttribute('aria-label')).toBeTruthy();
    }
  });

  it('resets selectedPoint and clears AccessibleSelect on shuffleSeed() and slider changes', () => {
    const fixture = TestBed.createComponent(CalibrationView);
    fixture.detectChanges();

    const component = fixture.componentInstance;
    const el = fixture.nativeElement as HTMLElement;
    const select = el.querySelector<HTMLSelectElement>('#calibration-benchmark-select')!;

    // Select a point first
    select.value = '0';
    select.dispatchEvent(new Event('change'));
    fixture.detectChanges();
    expect(component.selectedPoint()).not.toBeNull();
    expect(el.querySelector('[data-testid="calibration-selected-point"]')).not.toBeNull();

    // shuffleSeed() resets selection and clears select value
    component.shuffleSeed();
    fixture.detectChanges();
    expect(component.selectedPoint()).toBeNull();
    expect(select.value).toBe('');
    expect(el.querySelector('[data-testid="calibration-selected-point"]')).toBeNull();

    // Select again, then change calibration fraction slider
    select.value = '1';
    select.dispatchEvent(new Event('change'));
    fixture.detectChanges();
    expect(component.selectedPoint()).not.toBeNull();

    component.onFractionChange(0.6);
    fixture.detectChanges();
    expect(component.selectedPoint()).toBeNull();
    expect(select.value).toBe('');
    expect(el.querySelector('[data-testid="calibration-selected-point"]')).toBeNull();

    // Select again, then change alpha slider
    select.value = '1';
    select.dispatchEvent(new Event('change'));
    fixture.detectChanges();
    expect(component.selectedPoint()).not.toBeNull();

    component.onAlphaChange(0.1);
    fixture.detectChanges();
    expect(component.selectedPoint()).toBeNull();
    expect(select.value).toBe('');
  });
});
