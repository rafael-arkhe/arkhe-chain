import {LiveAnnouncer} from '@angular/cdk/a11y';
import {TestBed} from '@angular/core/testing';
import {vi} from 'vitest';
import {providePreflightIcons} from '../icons/preflight-icons';
import {C2paProvenanceStore} from '../services/c2pa-provenance.store';
import {C2paTabComponent} from './c2pa-tab.component';

describe('C2paTabComponent', () => {
  let announceSpy: ReturnType<typeof vi.fn>;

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
    expect(el.querySelector('[data-testid="c2pa-state-missing-A"]')).toBeTruthy();
    expect(el.querySelector('[data-testid="c2pa-state-missing-B"]')).toBeTruthy();

    const integrityA = el.querySelector('[data-testid="c2pa-toggle-integrity-A"]') as HTMLButtonElement;
    const trustB = el.querySelector('[data-testid="c2pa-toggle-trust-B"]') as HTMLButtonElement;
    expect(integrityA.disabled).toBe(false);
    expect(trustB.disabled).toBe(false);

    integrityA.click();
    trustB.click();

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

  it('renders scanning, failed, and backend-unavailable states', () => {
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

  it('renders live store-backed certificate summaries and opens the manifest drawer', () => {
    const store = TestBed.inject(C2paProvenanceStore);
    const fixture = TestBed.createComponent(C2paTabComponent);
    fixture.componentRef.setInput('appVersion', '23');
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    expect(el.querySelector('[data-testid="c2pa-state-missing-A"]')).toBeTruthy();
    expect(el.querySelector('[data-testid="c2pa-state-missing-B"]')).toBeTruthy();
    expect(el.textContent).not.toContain('DigiCert');
    expect(el.textContent).not.toContain('Deutsche Grammophon');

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
