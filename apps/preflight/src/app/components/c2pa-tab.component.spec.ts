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
  let store: C2paInspectionStore;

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
    expect(el.querySelector('[data-testid="c2pa-cert-issuer"]')?.textContent).toContain(
      'CN=Arkhe Root CA G2, O=Arkhe Provenance Labs, C=BR',
    );
    expect(el.querySelector('[data-testid="c2pa-cert-subject"]')?.textContent).toContain(
      'CN=Studio Master Signer #04',
    );
    expect(el.querySelector('[data-testid="c2pa-claim-generator"]')?.textContent).toContain(
      'Arkhe C2PA Audio Toolkit v23.0.1',
    );

    // Local upload hides/locks demo simulation controls
    expect(el.querySelector('[data-testid="c2pa-demo-controls"]')).toBeNull();
    expect(el.querySelector('[data-testid="c2pa-local-controls-locked"]')).toBeTruthy();

    // Assertion accordion: first item expanded by default, second item expands on click
    expect(el.querySelector('[data-testid="c2pa-assertion-body-0"]')).toBeTruthy();
    expect(el.querySelector('[data-testid="c2pa-assertion-body-1"]')).toBeNull();
    const secondToggle = el.querySelector('[data-testid="c2pa-assertion-toggle-1"]') as HTMLButtonElement;
    secondToggle.click();
    fixture.detectChanges();
    expect(el.querySelector('[data-testid="c2pa-assertion-body-1"]')?.textContent).toContain(
      'Arkhe Mastering Studio',
    );

    // Switching to Target B (demo) shows demo simulation controls and emits outputs
    const integritySpy = vi.fn();
    const trustSpy = vi.fn();
    fixture.componentInstance.toggleIntegrity.subscribe(integritySpy);
    fixture.componentInstance.toggleTrust.subscribe(trustSpy);

    const cardB = el.querySelector('[data-testid="c2pa-target-card-B"]') as HTMLButtonElement;
    cardB.click();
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
