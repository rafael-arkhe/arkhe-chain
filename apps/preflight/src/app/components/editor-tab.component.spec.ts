import {TestBed} from '@angular/core/testing';
import {vi} from 'vitest';
import {providePreflightIcons} from '../icons/preflight-icons';
import {EditorTabComponent} from './editor-tab.component';

describe('EditorTabComponent', () => {
  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [EditorTabComponent],
      providers: [providePreflightIcons()],
    }).compileComponents();
  });

  it('renders JSON editor, CLI output, error alert, and emits actions', () => {
    const fixture = TestBed.createComponent(EditorTabComponent);
    fixture.componentRef.setInput('rawJsonString', '{"schema_version":"1.1"}');
    fixture.componentRef.setInput('jsonError', 'JSON inválido');
    fixture.componentRef.setInput('appVersion', '23');
    fixture.componentRef.setInput('cliOutput', 'ARKHE PREFLIGHT v23 — PASS');
    fixture.detectChanges();

    const jsonSpy = vi.fn();
    const recalcSpy = vi.fn();
    const formatSpy = vi.fn();
    const copySpy = vi.fn();
    fixture.componentInstance.jsonChange.subscribe(jsonSpy);
    fixture.componentInstance.recalculateHash.subscribe(recalcSpy);
    fixture.componentInstance.formatJson.subscribe(formatSpy);
    fixture.componentInstance.copyCli.subscribe(copySpy);

    const el = fixture.nativeElement as HTMLElement;
    expect(el.textContent).toContain('arkhe_preflight_v23.py');
    expect(el.textContent).toContain('ARKHE PREFLIGHT v23 — PASS');
    expect(el.querySelector('[role="alert"]')?.textContent).toContain('JSON inválido');

    const textarea = el.querySelector('#ledger-json-editor') as HTMLTextAreaElement;
    expect(textarea.closest('arkhe-form-field')).toBeTruthy();
    expect(textarea.classList.contains('arkhe-form-control')).toBe(true);
    expect(textarea.getAttribute('aria-invalid')).toBe('true');
    expect(textarea.getAttribute('aria-describedby')).toBe('ledger-json-editor-error');
    expect(el.querySelector('#ledger-json-editor-error[role="alert"]')).toBeTruthy();
    textarea.value = '{"ok":true}';
    textarea.dispatchEvent(new Event('input'));
    expect(jsonSpy).toHaveBeenCalledWith('{"ok":true}');

    const buttons = Array.from(el.querySelectorAll('button'));
    buttons.find(b => b.textContent?.includes('Recalcular Hashes Canônicos'))!.click();
    buttons.find(b => b.textContent?.includes('Formatar'))!.click();
    buttons.find(b => b.textContent?.includes('Copiar Saída'))!.click();

    expect(recalcSpy).toHaveBeenCalledTimes(1);
    expect(formatSpy).toHaveBeenCalledTimes(1);
    expect(copySpy).toHaveBeenCalledTimes(1);

    fixture.componentRef.setInput('jsonError', null);
    fixture.detectChanges();
    expect(textarea.getAttribute('aria-invalid')).toBeNull();
    expect(textarea.getAttribute('aria-describedby')).toBeNull();
  });
});
