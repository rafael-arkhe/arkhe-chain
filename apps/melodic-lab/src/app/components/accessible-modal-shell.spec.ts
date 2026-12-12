import { Component, signal } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { AccessibleModalShell } from './accessible-modal-shell';
import { CustomBenchmarkModal } from './custom-benchmark-modal';
import { ScriptViewerModal } from './script-viewer-modal';

@Component({
  imports: [AccessibleModalShell],
  template: `
    <button id="opener-btn" type="button" (click)="open.set(true)">Abrir</button>
    @if (open()) {
      <app-accessible-modal-shell
        title="Diálogo de Teste"
        subtitle="Subtítulo de teste"
        closeLabel="Fechar diálogo de teste"
        (closeModal)="open.set(false)"
      >
        <input id="modal-input" type="text" />
        <button id="modal-confirm" type="button">Confirmar</button>
      </app-accessible-modal-shell>
    }
  `,
})
class ModalHostTestComponent {
  readonly open = signal(false);
}

describe('AccessibleModalShell and modals', () => {
  it('renders dialog semantics, CDK focus trap anchors, localized close label, Escape dismissal, and restores focus to opener', async () => {
    const fixture = TestBed.createComponent(ModalHostTestComponent);
    fixture.detectChanges();

    const opener = fixture.nativeElement.querySelector('#opener-btn') as HTMLButtonElement;
    opener.focus();
    expect(document.activeElement).toBe(opener);

    // Open modal
    fixture.componentInstance.open.set(true);
    fixture.detectChanges();
    await fixture.whenStable();

    const dialog = fixture.nativeElement.querySelector('[role="dialog"]') as HTMLElement | null;
    expect(dialog).not.toBeNull();
    expect(dialog?.getAttribute('aria-modal')).toBe('true');

    const labelledBy = dialog?.getAttribute('aria-labelledby');
    expect(labelledBy).toBeTruthy();
    const heading = fixture.nativeElement.querySelector(`#${labelledBy}`) as HTMLElement | null;
    expect(heading?.textContent?.trim()).toBe('Diálogo de Teste');

    // Verify CdkTrapFocus attached focus trap anchors
    const anchors = fixture.nativeElement.querySelectorAll('.cdk-focus-trap-anchor');
    expect(anchors.length).toBe(2);

    // Verify localized close button aria-label
    const closeBtn = dialog?.querySelector('button[aria-label="Fechar diálogo de teste"]') as HTMLButtonElement | null;
    expect(closeBtn).not.toBeNull();

    // Dismiss via Escape key
    document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    fixture.detectChanges();
    await fixture.whenStable();

    expect(fixture.componentInstance.open()).toBe(false);
    expect(fixture.nativeElement.querySelector('[role="dialog"]')).toBeNull();
    expect(document.activeElement).toBe(opener);
  });

  it('wraps CustomBenchmarkModal in AccessibleModalShell and emits closeModal on Escape', () => {
    const fixture = TestBed.createComponent(CustomBenchmarkModal);
    fixture.detectChanges();

    let closed = 0;
    fixture.componentInstance.closeModal.subscribe(() => closed++);

    const dialog = fixture.nativeElement.querySelector('[role="dialog"]') as HTMLElement | null;
    expect(dialog).not.toBeNull();
    expect(dialog?.getAttribute('aria-modal')).toBe('true');

    const labelledBy = dialog?.getAttribute('aria-labelledby');
    expect(labelledBy).toBeTruthy();
    expect(fixture.nativeElement.querySelector(`#${labelledBy}`)?.textContent).toContain(
      'Comparador Melódico Personalizado'
    );

    const closeBtn = dialog?.querySelector('button[aria-label]') as HTMLButtonElement | null;
    expect(closeBtn?.getAttribute('aria-label')).toContain('Fechar');

    document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    expect(closed).toBe(1);
  });

  it('wraps ScriptViewerModal in AccessibleModalShell and emits closeModal on Escape', () => {
    const fixture = TestBed.createComponent(ScriptViewerModal);
    fixture.detectChanges();

    let closed = 0;
    fixture.componentInstance.closeModal.subscribe(() => closed++);

    const dialog = fixture.nativeElement.querySelector('[role="dialog"]') as HTMLElement | null;
    expect(dialog).not.toBeNull();
    expect(dialog?.getAttribute('aria-modal')).toBe('true');

    const labelledBy = dialog?.getAttribute('aria-labelledby');
    expect(labelledBy).toBeTruthy();
    expect(fixture.nativeElement.querySelector(`#${labelledBy}`)?.textContent).toContain(
      'arkhe_melodic_pipeline.py'
    );

    const closeBtn = dialog?.querySelector('button[aria-label]') as HTMLButtonElement | null;
    expect(closeBtn?.getAttribute('aria-label')).toContain('Fechar');

    document.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true }));
    expect(closed).toBe(1);
  });
});
