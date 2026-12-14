import {TestBed} from '@angular/core/testing';
import {providePreflightIcons} from '../icons/preflight-icons';
import {SelftestTabComponent} from './selftest-tab.component';

describe('SelftestTabComponent', () => {
  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [SelftestTabComponent],
      providers: [providePreflightIcons()],
    }).compileComponents();
  });

  it('renders golden vector results and reactive version label', () => {
    const fixture = TestBed.createComponent(SelftestTabComponent);
    fixture.componentRef.setInput('appVersion', '23');
    fixture.componentRef.setInput('goldenVectors', [
      {name: 'RFC 8785 Canonical JSON', status: 'PASS', detail: 'Match exato', actual: 'abc123'},
      {name: 'MMR Peak Folding', status: 'FAIL', detail: 'Divergência de raiz'},
    ]);
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    expect(el.textContent).toContain('Arkhe v23');
    expect(el.textContent).toContain('RFC 8785 Canonical JSON');
    expect(el.textContent).toContain('✓ APROVADO');
    expect(el.textContent).toContain('✗ REPROVADO');
  });
});
