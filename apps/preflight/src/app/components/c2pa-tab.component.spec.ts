import {TestBed} from '@angular/core/testing';
import {vi} from 'vitest';
import {providePreflightIcons} from '../icons/preflight-icons';
import {C2PAManifestDetail} from '../models/arkhe.types';
import {C2paInspectionStore} from '../services/c2pa-inspection.store';
import {C2paTabComponent} from './c2pa-tab.component';

const MOCK_MANIFEST_A: C2PAManifestDetail = {
  claimGenerator: 'Arkhe C2PA Audio Toolkit v23.0.1',
  title: 'master_inverno.wav',
  format: 'audio/wav',
  hardBindingSha256: '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
  certificate: {
    subject: 'CN=Studio Master Signer #04, O=Arkhe Audio Mastering',
    issuer: 'CN=Arkhe Root CA G2, O=Arkhe Provenance Labs, C=BR',
    serialNumber: '0x4A9F:21C8:88E0:0012:B7D1',
    validFrom: '2025-01-10T00:00:00Z',
    validTo: '2027-01-10T23:59:59Z',
    fingerprintSha256: '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
    status: 'trusted',
  },
  assertions: [
    {label: 'c2pa.actions', data: {actions: [{action: 'c2pa.created', format: 'audio/wav'}]}},
    {label: 'stds.schema-org.CreativeWork', data: {'@type': 'AudioObject', author: 'Arkhe Mastering Studio'}},
    {label: 'c2pa.hash.data', data: {alg: 'sha256', exclusions: '/jumbf'}},
  ],
};

describe('C2paTabComponent', () => {
  let announceSpy: ReturnType<typeof vi.fn>;

  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [C2paTabComponent],
      providers: [providePreflightIcons()],
    }).compileComponents();

    store = TestBed.inject(C2paInspectionStore);
  });

  afterEach(() => {
    vi.restoreAllMocks();
    TestBed.resetTestingModule();
  });

  it('renders store-driven master-detail inspector with real X.509 certificate, expandable assertions, and zero hardcoded DigiCert strings', () => {
    store.audioASource.set('local');
    store.audioAFileName.set('master_inverno.wav');
    store.c2paAInspectState.set('verified');
    store.c2paAVerified.set({
      integrity: 'valid',
      signature: 'valid',
      hard_binding: 'match',
      trust: 'trusted',
    });
    store.c2paAManifestDetail.set(MOCK_MANIFEST_A);

    store.audioBSource.set('demo');
    store.audioBFileName.set('recomposed_demo.wav');
    store.c2paBInspectState.set('demo');
    store.c2paBVerified.set({
      integrity: 'valid',
      signature: 'valid',
      hard_binding: 'match',
      trust: 'untrusted_self_signed',
    });
    store.c2paBManifestDetail.set(null);

    const fixture = TestBed.createComponent(C2paTabComponent);
    fixture.componentRef.setInput('appVersion', '23');
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    expect(el.textContent).toContain('Contrato P0-1 Arkhe Preflight v23');
    expect(el.textContent).not.toContain('DigiCert');
    expect(el.querySelector('[data-testid="c2pa-state-missing-A"]')).toBeTruthy();
    expect(el.querySelector('[data-testid="c2pa-state-missing-B"]')).toBeTruthy();

    const integrityA = el.querySelector('[data-testid="c2pa-toggle-integrity-A"]') as HTMLButtonElement;
    const trustB = el.querySelector('[data-testid="c2pa-toggle-trust-B"]') as HTMLButtonElement;
    expect(integrityA.disabled).toBe(false);
    expect(trustB.disabled).toBe(false);

    integrityA.click();
    trustB.click();

    // Local upload hides/locks demo simulation controls
    expect(el.querySelector('[data-testid="c2pa-demo-controls"]')).toBeNull();
    expect(el.querySelector('[data-testid="c2pa-local-controls-locked"]')).toBeTruthy();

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
    expect(el.querySelector('[data-testid="c2pa-assertion-body-1"]')?.textContent).toContain(
      'Arkhe Mastering Studio',
    );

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

    expect(el.textContent).toContain('UNTRUSTED_SELF_SIGNED');
    expect(el.querySelector('[data-testid="c2pa-demo-controls"]')).toBeTruthy();

    (el.querySelector('[data-testid="c2pa-toggle-integrity-btn"]') as HTMLButtonElement).click();
    (el.querySelector('[data-testid="c2pa-toggle-trust-btn"]') as HTMLButtonElement).click();
    expect(integritySpy).toHaveBeenCalledWith('B');
    expect(trustSpy).toHaveBeenCalledWith('B');
  });

  it('renders verifier unavailable remediation strip and triggers forceRefresh probe on Verificar novamente', () => {
    store.c2paBackendAvailable.set(false);
    store.c2paBackendMessage.set('Verificador C2PA local indisponível.');
    store.c2paBackendRemediation.set('Instale com pip install encypher-c2pa ou c2patool.');

    const probeSpy = vi.spyOn(store, 'probeBackendStatus').mockResolvedValue();

    const fixture = TestBed.createComponent(C2paTabComponent);
    fixture.componentRef.setInput('appVersion', '23');
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    expect(el.querySelector('[data-testid="c2pa-verifier-unavailable-badge"]')?.textContent).toContain(
      'Verificador C2PA indisponível',
    );
    expect(el.textContent).toContain('pip install encypher-c2pa');

    const recheckBtn = el.querySelector('[data-testid="c2pa-recheck-verifier-btn"]') as HTMLButtonElement;
    recheckBtn.click();
    expect(probeSpy).toHaveBeenCalledWith({forceRefresh: true});
  });
});
