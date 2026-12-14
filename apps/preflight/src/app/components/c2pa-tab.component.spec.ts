import {LiveAnnouncer} from '@angular/cdk/a11y';
import {TestBed} from '@angular/core/testing';
import {vi} from 'vitest';
import {providePreflightIcons} from '../icons/preflight-icons';
import {C2PAManifestDetail} from '../models/arkhe.types';
import {C2paTabComponent} from './c2pa-tab.component';

describe('C2paTabComponent', () => {
  let announceSpy: ReturnType<typeof vi.fn>;

  const sampleManifestA: C2PAManifestDetail = {
    claimGenerator: 'Studio Master CLI 1.2',
    title: 'Master Recording A',
    format: 'audio/wav',
    hardBindingSha256: 'aa'.repeat(32),
    certificate: {
      issuer: 'CN=C2PA Audio CA, O=Studio Master',
      subject: 'CN=Master Recording Vault, C=BR',
      serialNumber: '19:4F:A0:88:3C:11:7E:04',
      validFrom: '2026-01-01T00:00:00Z',
      validTo: '2028-12-31T23:59:59Z',
      fingerprintSha256: '11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff',
      status: 'trusted',
    },
    assertions: [],
  };

  beforeEach(async () => {
    announceSpy = vi.fn().mockResolvedValue(undefined);
    await TestBed.configureTestingModule({
      imports: [C2paTabComponent],
      providers: [
        providePreflightIcons(),
        {provide: LiveAnnouncer, useValue: {announce: announceSpy}},
      ],
    }).compileComponents();
  });

  it('renders C2PA P0-1 cards with zero hardcoded DigiCert strings and emits integrity and trust toggle actions in demo mode', () => {
    const fixture = TestBed.createComponent(C2paTabComponent);
    fixture.componentRef.setInput('appVersion', '23');
    fixture.componentRef.setInput('c2paAVerified', {
      integrity: 'valid',
      signature: 'valid',
      hard_binding: 'match',
      trust: 'trusted',
    });
    fixture.componentRef.setInput('c2paBVerified', {
      integrity: 'valid',
      signature: 'valid',
      hard_binding: 'match',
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
    expect(el.textContent).not.toContain('DigiCert');
    expect(el.querySelector('[data-testid="c2pa-cert-missing-A"]')).toBeTruthy();
    expect(el.querySelector('[data-testid="c2pa-cert-missing-B"]')).toBeTruthy();

    const integrityA = el.querySelector('[data-testid="c2pa-toggle-integrity-A"]') as HTMLButtonElement;
    const trustB = el.querySelector('[data-testid="c2pa-toggle-trust-B"]') as HTMLButtonElement;
    expect(integrityA.disabled).toBe(false);
    expect(trustB.disabled).toBe(false);

    integrityA.click();
    trustB.click();

    expect(integritySpy).toHaveBeenCalledWith('A');
    expect(trustSpy).toHaveBeenCalledWith('B');
  });

  it('renders dynamic X.509 certificate metadata from manifestDetail and disables manual toggles for local uploads', () => {
    const fixture = TestBed.createComponent(C2paTabComponent);
    fixture.componentRef.setInput('appVersion', '23');
    fixture.componentRef.setInput('audioASource', 'local');
    fixture.componentRef.setInput('audioBSource', 'local');
    fixture.componentRef.setInput('c2paAInspectState', 'verified');
    fixture.componentRef.setInput('c2paBInspectState', 'inspecting');
    fixture.componentRef.setInput('c2paAVerified', {
      integrity: 'valid',
      signature: 'valid',
      hard_binding: 'match',
      trust: 'trusted',
    });
    fixture.componentRef.setInput('c2paBVerified', {
      integrity: 'scanning',
      signature: 'not_checked_browser',
      hard_binding: 'not_checked',
      trust: 'not_checked_cli_required',
    });
    fixture.componentRef.setInput('c2paAManifestDetail', sampleManifestA);
    fixture.componentRef.setInput('c2paBManifestDetail', null);
    fixture.componentRef.setInput('c2paVerifierName', 'encypher-c2pa');
    fixture.componentRef.setInput('c2paInstalledVersion', '1.0.0');
    fixture.detectChanges();

    const integritySpy = vi.fn();
    const trustSpy = vi.fn();
    fixture.componentInstance.toggleIntegrity.subscribe(integritySpy);
    fixture.componentInstance.toggleTrust.subscribe(trustSpy);

    const el = fixture.nativeElement as HTMLElement;
    expect(el.textContent).not.toContain('DigiCert');
    expect(el.querySelector('[data-testid="c2pa-verifier-chip"]')?.textContent).toContain('encypher-c2pa 1.0.0');

    const certBoxA = el.querySelector('[data-testid="c2pa-cert-box-A"]')?.textContent ?? '';
    expect(certBoxA).toContain('CN=C2PA Audio CA, O=Studio Master');
    expect(certBoxA).toContain('CN=Master Recording Vault, C=BR');
    expect(certBoxA).toContain('19:4F:A0:88:3C:11:7E:04');
    expect(certBoxA).toContain('2026-01-01 a 2028-12-31');
    expect(certBoxA).toContain('11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff');

    expect(el.querySelector('[data-testid="c2pa-cert-inspecting-B"]')).toBeTruthy();

    const integrityA = el.querySelector('[data-testid="c2pa-toggle-integrity-A"]') as HTMLButtonElement;
    const trustA = el.querySelector('[data-testid="c2pa-toggle-trust-A"]') as HTMLButtonElement;
    expect(integrityA.disabled).toBe(true);
    expect(trustA.disabled).toBe(true);
    expect(el.querySelector('[data-testid="c2pa-local-lock-badge-A"]')?.textContent).toContain(
      'uploads locais'
    );

    integrityA.click();
    trustA.click();
    fixture.componentInstance.onToggleIntegrity('A');
    fixture.componentInstance.onToggleTrust('A');
    expect(integritySpy).not.toHaveBeenCalled();
    expect(trustSpy).not.toHaveBeenCalled();
  });

  it('renders HTTP 503 remediation banner, unavailable cert state, and dismissible dropzoneError banner', () => {
    const fixture = TestBed.createComponent(C2paTabComponent);
    fixture.componentRef.setInput('appVersion', '23');
    fixture.componentRef.setInput('audioASource', 'local');
    fixture.componentRef.setInput('c2paAInspectState', 'unavailable');
    fixture.componentRef.setInput('c2paAVerified', {
      integrity: 'structural_only',
      signature: 'not_checked_browser',
      hard_binding: 'not_checked',
      trust: 'not_checked_cli_required',
    });
    fixture.componentRef.setInput('c2paBVerified', {
      integrity: 'valid',
      signature: 'valid',
      hard_binding: 'match',
      trust: 'trusted',
    });
    fixture.componentRef.setInput('c2paBackendAvailable', false);
    fixture.componentRef.setInput(
      'c2paBackendMessage',
      'Verificador C2PA local indisponível (encypher-c2pa ou c2patool não instalado).'
    );
    fixture.componentRef.setInput(
      'c2paBackendRemediation',
      'Instale com pip install encypher-c2pa ou c2patool no PATH.'
    );
    fixture.componentRef.setInput('dropzoneError', 'Arquivo excede 25 MB (HTTP 413).');
    fixture.detectChanges();

    const dismissSpy = vi.fn();
    fixture.componentInstance.dismissDropzoneError.subscribe(dismissSpy);

    const el = fixture.nativeElement as HTMLElement;
    expect(el.querySelector('[data-testid="c2pa-cert-unavailable-A"]')).toBeTruthy();
    expect(el.querySelector('[data-testid="c2pa-remediation-banner"]')?.textContent).toContain(
      'pip install encypher-c2pa'
    );
    expect(el.querySelector('[data-testid="c2pa-dropzone-error-banner"]')?.textContent).toContain(
      'Arquivo excede 25 MB (HTTP 413).'
    );

    const dismissErrorBtn = el.querySelector(
      '[data-testid="c2pa-dismiss-dropzone-error-btn"]'
    ) as HTMLButtonElement;
    dismissErrorBtn.click();
    expect(dismissSpy).toHaveBeenCalledTimes(1);

    const dismissRemediationBtn = el.querySelector(
      '[data-testid="c2pa-dismiss-remediation-btn"]'
    ) as HTMLButtonElement;
    dismissRemediationBtn.click();
    fixture.detectChanges();
    expect(el.querySelector('[data-testid="c2pa-remediation-banner"]')).toBeNull();
  });
});
