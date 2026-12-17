import {TestBed} from '@angular/core/testing';
import {vi} from 'vitest';
import {providePreflightIcons} from '../icons/preflight-icons';
import {ReportExportActionsComponent} from './report-export-actions.component';

describe('ReportExportActionsComponent', () => {
  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [ReportExportActionsComponent],
      providers: [providePreflightIcons()],
    }).compileComponents();
  });

  it('renders cockpit export buttons with Label-in-Name compliant aria-labels and emits events', () => {
    const fixture = TestBed.createComponent(ReportExportActionsComponent);
    fixture.componentRef.setInput('testIdPrefix', 'cockpit');
    fixture.detectChanges();

    const jsonSpy = vi.fn();
    const csvSpy = vi.fn();
    fixture.componentInstance.exportJson.subscribe(jsonSpy);
    fixture.componentInstance.exportCsv.subscribe(csvSpy);

    const el = fixture.nativeElement as HTMLElement;
    const jsonBtn = el.querySelector(
      '[data-testid="cockpit-export-report-json-btn"]',
    ) as HTMLButtonElement;
    const csvBtn = el.querySelector(
      '[data-testid="cockpit-export-report-csv-btn"]',
    ) as HTMLButtonElement;

    expect(jsonBtn).toBeTruthy();
    expect(csvBtn).toBeTruthy();
    expect(jsonBtn.textContent?.trim()).toBe('Relatório JSON');
    expect(csvBtn.textContent?.trim()).toBe('Relatório CSV');
    expect(jsonBtn.getAttribute('aria-label')).toBe('Relatório JSON: exportar verificação');
    expect(csvBtn.getAttribute('aria-label')).toBe('Relatório CSV: exportar verificação');
    expect(jsonBtn.querySelector('mat-icon')?.getAttribute('aria-hidden')).toBe('true');
    expect(csvBtn.querySelector('mat-icon')?.getAttribute('aria-hidden')).toBe('true');
    expect(jsonBtn.disabled).toBe(false);
    expect(csvBtn.disabled).toBe(false);
    expect(jsonBtn.className).toContain('px-3.5 py-2');

    jsonBtn.click();
    csvBtn.click();
    expect(jsonSpy).toHaveBeenCalledTimes(1);
    expect(csvSpy).toHaveBeenCalledTimes(1);
  });

  it('supports matrix prefix, compact spacing, and disabled state', () => {
    const fixture = TestBed.createComponent(ReportExportActionsComponent);
    fixture.componentRef.setInput('testIdPrefix', 'matrix');
    fixture.componentRef.setInput('compact', true);
    fixture.componentRef.setInput('disabled', true);
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const jsonBtn = el.querySelector(
      '[data-testid="matrix-export-report-json-btn"]',
    ) as HTMLButtonElement;
    const csvBtn = el.querySelector(
      '[data-testid="matrix-export-report-csv-btn"]',
    ) as HTMLButtonElement;

    expect(jsonBtn).toBeTruthy();
    expect(csvBtn).toBeTruthy();
    expect(jsonBtn.disabled).toBe(true);
    expect(csvBtn.disabled).toBe(true);
    expect(jsonBtn.className).toContain('px-3 py-1.5');
    expect(csvBtn.className).toContain('px-3 py-1.5');
  });
});
