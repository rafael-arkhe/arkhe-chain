import {TestBed} from '@angular/core/testing';
import {vi} from 'vitest';
import {providePreflightIcons} from '../icons/preflight-icons';
import {C2paTabComponent} from './c2pa-tab.component';

describe('C2paTabComponent', () => {
  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [C2paTabComponent],
      providers: [providePreflightIcons()],
    }).compileComponents();
  });

  it('renders C2PA P0-1 cards and emits integrity and trust toggle actions', () => {
    const fixture = TestBed.createComponent(C2paTabComponent);
    fixture.componentRef.setInput('appVersion', '23');
    fixture.componentRef.setInput('c2paAVerified', {
      integrity: 'valid',
      signature: 'valid',
      hard_binding: 'valid',
      trust: 'trusted',
    });
    fixture.componentRef.setInput('c2paBVerified', {
      integrity: 'valid',
      signature: 'valid',
      hard_binding: 'valid',
      trust: 'untrusted_self_signed',
    });
    fixture.detectChanges();

    const integritySpy = vi.fn();
    const trustSpy = vi.fn();
    fixture.componentInstance.toggleIntegrity.subscribe(integritySpy);
    fixture.componentInstance.toggleTrust.subscribe(trustSpy);

    const el = fixture.nativeElement as HTMLElement;
    expect(el.textContent).toContain('Contrato P0-1 Arkhe Preflight v23');
    expect(el.textContent).toContain('untrusted_self_signed');

    const buttons = Array.from(el.querySelectorAll('button'));
    const integrityButtons = buttons.filter(b => b.textContent?.includes('Alternar Integridade'));
    const trustButtons = buttons.filter(b => b.textContent?.includes('Alternar Confiança'));
    integrityButtons[0].click();
    trustButtons[1].click();

    expect(integritySpy).toHaveBeenCalledWith('A');
    expect(trustSpy).toHaveBeenCalledWith('B');
  });
});
