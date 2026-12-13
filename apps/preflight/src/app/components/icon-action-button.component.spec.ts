import {TestBed} from '@angular/core/testing';
import {vi} from 'vitest';
import {providePreflightIcons} from '../icons/preflight-icons';
import {IconActionButtonComponent} from './icon-action-button.component';

describe('IconActionButtonComponent', () => {
  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [IconActionButtonComponent],
      providers: [providePreflightIcons()],
    }).compileComponents();
  });

  it('renders an accessible button with required aria-label, decorative icon, and emits action on click', () => {
    const fixture = TestBed.createComponent(IconActionButtonComponent);
    fixture.componentRef.setInput('icon', 'restart_alt');
    fixture.componentRef.setInput('ariaLabel', 'Restaurar áudio original do Alvo A');
    fixture.componentRef.setInput('title', 'Restaura áudio original');
    fixture.detectChanges();

    const actionSpy = vi.fn();
    fixture.componentInstance.action.subscribe(actionSpy);

    const el = fixture.nativeElement as HTMLElement;
    const btn = el.querySelector('button') as HTMLButtonElement;
    const icon = el.querySelector('mat-icon');

    expect(btn).toBeTruthy();
    expect(btn.type).toBe('button');
    expect(btn.getAttribute('aria-label')).toBe('Restaurar áudio original do Alvo A');
    expect(btn.getAttribute('title')).toBe('Restaura áudio original');
    expect(icon?.getAttribute('aria-hidden')).toBe('true');

    btn.click();
    expect(actionSpy).toHaveBeenCalledTimes(1);
  });
});
