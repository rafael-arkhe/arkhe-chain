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

  it('renders parsed C2PAManifestDetail fields and toggles collapsible assertions', () => {
    const fixture = TestBed.createComponent(C2paTabComponent);
    fixture.componentRef.setInput('appVersion', '23');
    fixture.componentRef.setInput('c2paAVerified', {
      integrity: 'valid',
      signature: 'valid',
      hard_binding: 'match',
      trust: 'trusted',
    });
    fixture.componentRef.setInput('c2paBVerified', {
      integrity: 'missing_manifest',
      signature: 'missing_manifest',
      hard_binding: 'missing_manifest',
      trust: 'missing_manifest',
    });
    fixture.componentRef.setInput('c2paAManifestDetail', {
      claimGenerator: 'Arkhe Studio Signer v9.1',
      title: 'Sinfonia Autêntica Master',
      format: 'audio/wav',
      hardBindingSha256: 'abc123def4567890',
      certificate: {
        subject: 'CN=Arkhe Live Studio Key',
        issuer: 'CN=Arkhe Root Authority G3',
        serialNumber: '0x99:AA:BB:CC',
        validFrom: '2026-01-10T00:00:00Z',
        validTo: '2028-01-10T00:00:00Z',
        fingerprintSha256: 'f00dbabe12345678',
        status: 'trusted',
      },
      assertions: [
        {label: 'c2pa.actions', data: {actions: [{action: 'c2pa.created'}]}},
        {label: 'stds.schema-org.CreativeWork', data: {name: 'Sinfonia Autêntica Master'}},
      ],
    });
    fixture.componentRef.setInput('c2paBManifestDetail', null);
    fixture.componentRef.setInput('audioBName', 'take_unsigned.wav');
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const cardA = el.querySelector('[data-testid="c2pa-card-A"]') as HTMLElement;
    expect(cardA.textContent).toContain('Arkhe Studio Signer v9.1');
    expect(cardA.textContent).toContain('Sinfonia Autêntica Master');
    expect(cardA.textContent).toContain('audio/wav');
    expect(cardA.textContent).toContain('abc123def4567890');
    expect(cardA.textContent).toContain('CN=Arkhe Live Studio Key');
    expect(cardA.textContent).toContain('CN=Arkhe Root Authority G3');
    expect(cardA.textContent).toContain('0x99:AA:BB:CC');
    expect(cardA.textContent).toContain('2026-01-10T00:00:00Z');
    expect(cardA.textContent).toContain('2028-01-10T00:00:00Z');
    expect(cardA.textContent).toContain('f00dbabe12345678');
    expect(cardA.textContent).toContain('Asserções C2PA (2)');
    expect(cardA.textContent).toContain('c2pa.actions');
    expect(cardA.textContent).toContain('stds.schema-org.CreativeWork');

    // Toggle assertions accordion closed and open
    const toggleBtn = el.querySelector('[data-testid="c2pa-assertions-toggle-A"]') as HTMLButtonElement;
    expect(toggleBtn.getAttribute('aria-expanded')).toBe('true');
    expect(el.querySelector('[data-testid="c2pa-assertions-list-A"]')).toBeTruthy();

    toggleBtn.click();
    fixture.detectChanges();
    expect(toggleBtn.getAttribute('aria-expanded')).toBe('false');
    expect(el.querySelector('[data-testid="c2pa-assertions-list-A"]')).toBeNull();

    // Target B has null manifestDetail: must render explicit missing-manifest state with ZERO hardcoded certificates
    const cardB = el.querySelector('[data-testid="c2pa-card-B"]') as HTMLElement;
    expect(cardB.querySelector('[data-testid="c2pa-state-missing-B"]')).toBeTruthy();
    expect(cardB.textContent).toContain('take_unsigned.wav');
    expect(cardB.textContent).not.toContain('DigiCert');
    expect(cardB.textContent).not.toContain('Deutsche Grammophon');
  });

  it('renders scanning, failed, and backend-unavailable states and dismissible remediation banner', () => {
    const fixture = TestBed.createComponent(C2paTabComponent);
    fixture.componentRef.setInput('appVersion', '23');
    fixture.componentRef.setInput('c2paAVerified', {
      integrity: 'scanning',
      signature: 'not_checked_browser',
      hard_binding: 'not_checked',
      trust: 'not_checked_cli_required',
    });
    fixture.componentRef.setInput('c2paBVerified', {
      integrity: 'invalid',
      signature: 'invalid',
      hard_binding: 'mismatch',
      trust: 'untrusted',
    });
    fixture.componentRef.setInput('c2paAInspectState', 'inspecting');
    fixture.componentRef.setInput('c2paBInspectState', 'failed');
    fixture.componentRef.setInput('c2paBackendMessage', 'Verificador C2PA local indisponível');
    fixture.componentRef.setInput('c2paBackendRemediation', 'Instale com pip install encypher-c2pa');
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    expect(el.querySelector('[data-testid="c2pa-state-scanning-A"]')).toBeTruthy();
    expect(el.querySelector('[data-testid="c2pa-state-failed-B"]')).toBeTruthy();
    expect(el.textContent).not.toContain('DigiCert');
    expect(el.textContent).not.toContain('Deutsche Grammophon');

    const banner = el.querySelector('[data-testid="c2pa-remediation-banner"]');
    expect(banner).toBeTruthy();
    expect(banner?.textContent).toContain('Verificador C2PA local indisponível');
    expect(banner?.textContent).toContain('pip install encypher-c2pa');

    const dismissSpy = vi.fn();
    fixture.componentInstance.dismissBackendNotice.subscribe(dismissSpy);
    const dismissBtn = el.querySelector('[data-testid="dismiss-c2pa-remediation-btn"]') as HTMLButtonElement;
    dismissBtn.click();
    fixture.detectChanges();
    expect(dismissSpy).toHaveBeenCalledTimes(1);
    expect(el.querySelector('[data-testid="c2pa-remediation-banner"]')).toBeNull();

    // Unavailable state on Target A
    fixture.componentRef.setInput('c2paAVerified', {
      integrity: 'structural_only',
      signature: 'not_checked_browser',
      hard_binding: 'not_checked',
      trust: 'not_checked_cli_required',
    });
    fixture.componentRef.setInput('c2paAInspectState', 'unavailable');
    fixture.detectChanges();
    expect(el.querySelector('[data-testid="c2pa-state-unavailable-A"]')).toBeTruthy();
  });
});
