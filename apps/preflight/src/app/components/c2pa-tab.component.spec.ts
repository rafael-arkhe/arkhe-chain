import {LiveAnnouncer} from '@angular/cdk/a11y';
import {TestBed} from '@angular/core/testing';
import {vi} from 'vitest';
import {providePreflightIcons} from '../icons/preflight-icons';
import {C2paProvenanceStore} from '../services/c2pa-provenance.store';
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

  it('renders live store-backed certificate summaries and never falls back to hardcoded DigiCert or Deutsche Grammophon strings', () => {
    const store = TestBed.inject(C2paProvenanceStore);
    const fixture = TestBed.createComponent(C2paTabComponent);
    fixture.componentRef.setInput('appVersion', '23');
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    // When manifest details are absent, show explicit missing-manifest state and zero hardcoded certs
    expect(el.querySelector('[data-testid="c2pa-cert-missing-A"]')).toBeTruthy();
    expect(el.querySelector('[data-testid="c2pa-cert-missing-B"]')).toBeTruthy();
    expect(el.textContent).not.toContain('DigiCert');
    expect(el.textContent).not.toContain('Deutsche Grammophon');

    // Populate live manifest detail in store and verify rendering + drawer open action
    store.c2paAManifestDetail.set({
      claimGenerator: 'Live Verifier CLI 2.0',
      title: 'Uploaded Master',
      format: 'audio/flac',
      hardBindingSha256: 'ff'.repeat(32),
      certificate: {
        subject: 'CN=Live Studio Signer',
        issuer: 'CN=Live Root CA',
        serialNumber: 'AA:BB:CC:DD',
        validFrom: '2026-01-01',
        validTo: '2028-01-01',
        fingerprintSha256: 'ee'.repeat(32),
        status: 'trusted',
      },
      assertions: [{label: 'c2pa.actions', data: {actions: []}}],
    });
    fixture.detectChanges();

    const summaryA = el.querySelector('[data-testid="c2pa-cert-summary-A"]');
    expect(summaryA?.textContent).toContain('CN=Live Root CA');
    expect(summaryA?.textContent).toContain('CN=Live Studio Signer');
    expect(summaryA?.textContent).toContain('AA:BB:CC:DD');
    expect(summaryA?.textContent).toContain('Live Verifier CLI 2.0');

    const openDrawerBtn = el.querySelector('[data-testid="c2pa-open-drawer-A"]') as HTMLButtonElement;
    openDrawerBtn.click();
    expect(store.drawerOpen()).toBe(true);
    expect(store.activeInspectorTarget()).toBe('A');
  });

  it('renders dismissible dropzoneError and backend remediation banners from C2paProvenanceStore', () => {
    const store = TestBed.inject(C2paProvenanceStore);
    store.dropzoneError.set('Arquivo excede 25 MB');
    store.c2paBackendMessage.set('Verificador indisponível');
    store.c2paBackendRemediation.set('Instale encypher-c2pa');

    const fixture = TestBed.createComponent(C2paTabComponent);
    fixture.componentRef.setInput('appVersion', '23');
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    expect(el.querySelector('[data-testid="c2pa-dropzone-error-banner"]')?.textContent).toContain(
      'Arquivo excede 25 MB',
    );
    expect(el.querySelector('[data-testid="c2pa-backend-remediation-banner"]')?.textContent).toContain(
      'Instale encypher-c2pa',
    );

    (el.querySelector('[data-testid="dismiss-dropzone-error-btn"]') as HTMLButtonElement).click();
    (el.querySelector('[data-testid="dismiss-remediation-btn"]') as HTMLButtonElement).click();
    fixture.detectChanges();

    expect(store.dropzoneError()).toBeNull();
    expect(store.c2paBackendRemediation()).toBeNull();
  });
});
