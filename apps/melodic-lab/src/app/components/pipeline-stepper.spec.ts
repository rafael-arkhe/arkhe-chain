import { TestBed } from '@angular/core/testing';
import { provideMelodicLabIcons } from '../icons/melodic-lab-icons';
import { PipelineStepper } from './pipeline-stepper';

describe('PipelineStepper ARIA tablist accessibility', () => {
  const expectedOrder = [1, 2, 3, 4, 45, 5];

  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [PipelineStepper],
      providers: [provideMelodicLabIcons()],
    }).compileComponents();
  });

  it('exposes role="tablist", role="tab", aria-selected, aria-controls, role="tabpanel", and roving tabindex', () => {
    const fixture = TestBed.createComponent(PipelineStepper);
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const tablist = el.querySelector<HTMLElement>('[role="tablist"]');
    expect(tablist).not.toBeNull();
    expect(tablist?.getAttribute('aria-label')).toBe('Etapas do pipeline Arkhe');

    const tabs = Array.from(tablist!.querySelectorAll<HTMLButtonElement>('button[role="tab"]'));
    expect(tabs.length).toBe(6);

    const panel = el.querySelector<HTMLElement>('[role="tabpanel"]');
    expect(panel).not.toBeNull();
    expect(panel?.id).toBe('pipeline-stage-panel');

    const seenIds = new Set<string>();
    tabs.forEach((tab, index) => {
      const stageId = expectedOrder[index];
      expect(tab.id).toBe(`pipeline-stage-tab-${stageId}`);
      expect(seenIds.has(tab.id)).toBe(false);
      seenIds.add(tab.id);
      expect(tab.getAttribute('aria-controls')).toBe('pipeline-stage-panel');

      // Stage 5 is selected by default
      const isSelected = stageId === 5;
      expect(tab.getAttribute('aria-selected')).toBe(isSelected ? 'true' : 'false');
      expect(tab.getAttribute('tabindex')).toBe(isSelected ? '0' : '-1');
    });

    expect(panel?.getAttribute('aria-labelledby')).toBe('pipeline-stage-tab-5');
  });

  it('navigates across [1, 2, 3, 4, 45, 5] with ArrowRight, ArrowLeft, Home, and End while moving focus', () => {
    const fixture = TestBed.createComponent(PipelineStepper);
    fixture.detectChanges();

    const component = fixture.componentInstance;
    const el = fixture.nativeElement as HTMLElement;
    const getTab = (stage: number) =>
      el.querySelector<HTMLButtonElement>(`#pipeline-stage-tab-${stage}`)!;
    const panel = el.querySelector<HTMLElement>('[role="tabpanel"]')!;

    // Start at Stage 5 -> ArrowRight wraps to Stage 1
    getTab(5).focus();
    getTab(5).dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true }));
    fixture.detectChanges();
    expect(component.selectedStage()).toBe(1);
    expect(document.activeElement).toBe(getTab(1));
    expect(getTab(1).getAttribute('aria-selected')).toBe('true');
    expect(getTab(1).getAttribute('tabindex')).toBe('0');
    expect(getTab(5).getAttribute('aria-selected')).toBe('false');
    expect(getTab(5).getAttribute('tabindex')).toBe('-1');
    expect(panel.getAttribute('aria-labelledby')).toBe('pipeline-stage-tab-1');

    // Walk forward through [1, 2, 3, 4, 45, 5]
    for (let i = 0; i < expectedOrder.length - 1; i++) {
      const current = expectedOrder[i];
      const next = expectedOrder[i + 1];
      getTab(current).dispatchEvent(
        new KeyboardEvent('keydown', { key: 'ArrowRight', bubbles: true })
      );
      fixture.detectChanges();
      expect(component.selectedStage()).toBe(next);
      expect(document.activeElement).toBe(getTab(next));
      expect(panel.getAttribute('aria-labelledby')).toBe(`pipeline-stage-tab-${next}`);
    }

    // ArrowLeft from Stage 5 moves to Stage 45 (Stage 4b), then Stage 4
    getTab(5).dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowLeft', bubbles: true }));
    fixture.detectChanges();
    expect(component.selectedStage()).toBe(45);
    expect(document.activeElement).toBe(getTab(45));
    expect(panel.getAttribute('aria-labelledby')).toBe('pipeline-stage-tab-45');

    getTab(45).dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowLeft', bubbles: true }));
    fixture.detectChanges();
    expect(component.selectedStage()).toBe(4);
    expect(document.activeElement).toBe(getTab(4));

    // Home jumps to Stage 1
    getTab(4).dispatchEvent(new KeyboardEvent('keydown', { key: 'Home', bubbles: true }));
    fixture.detectChanges();
    expect(component.selectedStage()).toBe(1);
    expect(document.activeElement).toBe(getTab(1));
    expect(panel.getAttribute('aria-labelledby')).toBe('pipeline-stage-tab-1');

    // ArrowLeft from Stage 1 wraps to Stage 5
    getTab(1).dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowLeft', bubbles: true }));
    fixture.detectChanges();
    expect(component.selectedStage()).toBe(5);
    expect(document.activeElement).toBe(getTab(5));

    // End from Stage 2 jumps to Stage 5
    getTab(2).click();
    fixture.detectChanges();
    expect(component.selectedStage()).toBe(2);
    getTab(2).dispatchEvent(new KeyboardEvent('keydown', { key: 'End', bubbles: true }));
    fixture.detectChanges();
    expect(component.selectedStage()).toBe(5);
    expect(document.activeElement).toBe(getTab(5));
    expect(panel.getAttribute('aria-labelledby')).toBe('pipeline-stage-tab-5');
  });
});
