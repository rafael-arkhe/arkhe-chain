import {TestBed} from '@angular/core/testing';
import {vi} from 'vitest';
import {providePreflightIcons} from '../icons/preflight-icons';
import {C2PAManifestDetail} from '../models/arkhe.types';
import {C2paInspectionStore} from '../services/c2pa-inspection.store';
import {C2paTabComponent, trustBadgeLabel, trustVisualTier} from './c2pa-tab.component';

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
    fixture.componentRef.setInput('audioASource', 'local');
    fixture.componentRef.setInput('audioBSource', 'demo');
    const trustSpy = vi.fn();
    fixture.componentInstance.toggleTrust.subscribe(trustSpy);
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    expect(el.textContent).toContain('Contrato P0-1 Arkhe Preflight v23');
    expect(el.textContent).not.toContain('DigiCert');
    expect(el.querySelector('[data-testid="c2pa-manifest-detail-A"]')).toBeTruthy();
    expect(el.querySelector('[data-testid="c2pa-state-missing-B"]')).toBeTruthy();

    const integrityA = el.querySelector('[data-testid="c2pa-toggle-integrity-A"]') as HTMLButtonElement;
    const trustB = el.querySelector('[data-testid="c2pa-toggle-trust-B"]') as HTMLButtonElement;
    expect(integrityA.disabled).toBe(true);
    expect(trustB.disabled).toBe(false);

    trustB.click();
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

    // Toggle assertions native <details>/<summary> closed and open
    const toggleSummary = el.querySelector('[data-testid="c2pa-assertions-toggle-A"]') as HTMLElement;
    expect(toggleSummary.tagName).toBe('SUMMARY');
    expect(toggleSummary.hasAttribute('aria-expanded')).toBe(false);
    expect(toggleSummary.hasAttribute('aria-controls')).toBe(false);
    const detailsEl = toggleSummary.closest('details') as HTMLDetailsElement;
    expect(detailsEl).toBeTruthy();
    expect(detailsEl.open).toBe(true);
    expect(el.querySelector('[data-testid="c2pa-assertions-list-A"]')).toBeTruthy();

    toggleSummary.click();
    fixture.detectChanges();
    expect(detailsEl.open).toBe(false);
    expect(el.querySelector('[data-testid="c2pa-assertions-list-A"]')).toBeTruthy();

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

  it('toggles inline full manifest details and updates aria-expanded for Target A and B', () => {
    const fixture = TestBed.createComponent(C2paTabComponent);
    fixture.componentRef.setInput('appVersion', '23');
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    expect(el.querySelector('[data-testid="c2pa-open-drawer-A"]')).toBeNull();
    expect(el.querySelector('[data-testid="c2pa-open-drawer-B"]')).toBeNull();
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
      assertions: [
        {label: 'c2pa.actions', data: {actions: [{action: 'c2pa.created'}]}},
        {label: 'c2pa.hash.data', data: {alg: 'sha256'}},
      ],
    });
    store.c2paBManifestDetail.set({
      ...MOCK_MANIFEST_A,
      title: 'Remix Derivado B',
    });
    fixture.detectChanges();

    expect(el.querySelector('[data-testid="c2pa-cert-summary-A"]')?.textContent).toContain('Live Studio Signer');

    const toggleA = el.querySelector('[data-testid="c2pa-toggle-detail-A"]') as HTMLButtonElement;
    const toggleB = el.querySelector('[data-testid="c2pa-toggle-detail-B"]') as HTMLButtonElement;
    expect(toggleA.getAttribute('aria-expanded')).toBe('false');
    expect(toggleB.getAttribute('aria-expanded')).toBe('false');
    expect(el.querySelector('[data-testid="c2pa-inline-detail-A"]')).toBeNull();
    expect(el.querySelector('[data-testid="c2pa-inline-detail-B"]')).toBeNull();

    // Expand Target A inline details
    toggleA.click();
    fixture.detectChanges();
    expect(store.expandedTargetDetail()).toBe('A');
    expect(toggleA.getAttribute('aria-expanded')).toBe('true');
    expect(toggleB.getAttribute('aria-expanded')).toBe('false');
    expect(el.querySelector('[data-testid="c2pa-inline-detail-A"]')).toBeTruthy();
    expect(el.querySelector('[data-testid="c2pa-inline-assertions-A"]')?.textContent).toContain('c2pa.hash.data');
    expect(el.querySelector('[data-testid="c2pa-manifest-json-A"]')?.textContent).toContain('Live Verifier CLI 2.0');

    // Collapse Target A inline details
    toggleA.click();
    fixture.detectChanges();
    expect(store.expandedTargetDetail()).toBeNull();
    expect(toggleA.getAttribute('aria-expanded')).toBe('false');
    expect(el.querySelector('[data-testid="c2pa-inline-detail-A"]')).toBeNull();

    // Expand Target B inline details
    toggleB.click();
    fixture.detectChanges();
    expect(store.expandedTargetDetail()).toBe('B');
    expect(store.activeInspectorTarget()).toBe('B');
    expect(toggleB.getAttribute('aria-expanded')).toBe('true');
    expect(el.querySelector('[data-testid="c2pa-inline-detail-B"]')).toBeTruthy();
    expect(el.querySelector('[data-testid="c2pa-manifest-json-B"]')?.textContent).toContain('Remix Derivado B');

    // Collapse Target B inline details
    toggleB.click();
    fixture.detectChanges();
    expect(store.expandedTargetDetail()).toBeNull();
    expect(toggleB.getAttribute('aria-expanded')).toBe('false');
    expect(el.querySelector('[data-testid="c2pa-inline-detail-B"]')).toBeNull();
  });

  it('exposes scrollable C2PA manifest JSON as keyboard-focusable labeled region and labels card sections (SC 2.1.1 / SC 2.4.3)', () => {
    const fixture = TestBed.createComponent(C2paTabComponent);
    fixture.componentRef.setInput('appVersion', '23');
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const sectionA = el.querySelector<HTMLElement>('[data-testid="c2pa-card-A"]');
    const sectionB = el.querySelector<HTMLElement>('[data-testid="c2pa-card-B"]');
    expect(sectionA?.getAttribute('aria-labelledby')).toBe('c2pa-card-heading-A');
    expect(sectionB?.getAttribute('aria-labelledby')).toBe('c2pa-card-heading-B');
    expect(el.querySelector('#c2pa-card-heading-A')?.textContent).toContain('Manifesto C2PA · Alvo A');
    expect(el.querySelector('#c2pa-card-heading-B')?.textContent).toContain('Manifesto C2PA · Alvo B');

    const toggleA = el.querySelector<HTMLButtonElement>('[data-testid="c2pa-toggle-detail-A"]');
    toggleA!.click();
    fixture.detectChanges();

    const jsonPreA = el.querySelector<HTMLPreElement>('[data-testid="c2pa-manifest-json-A"]');
    expect(jsonPreA).toBeTruthy();
    expect(jsonPreA?.getAttribute('tabindex')).toBe('0');
    expect(jsonPreA?.getAttribute('role')).toBe('region');
    expect(jsonPreA?.getAttribute('aria-label')).toContain('Alvo A');
  });

  it('keeps focus on inline toggle button on inline click and moves focus to card section only on external Cockpit navigation (SC 2.4.3)', async () => {
    const fixture = TestBed.createComponent(C2paTabComponent);
    fixture.componentRef.setInput('appVersion', '23');
    document.body.appendChild(fixture.nativeElement);
    fixture.detectChanges();

    try {
      const el = fixture.nativeElement as HTMLElement;
      const cardA = el.querySelector<HTMLElement>('[data-testid="c2pa-card-A"]')!;
      const toggleA = el.querySelector<HTMLButtonElement>('[data-testid="c2pa-toggle-detail-A"]')!;

      // Inline click must NOT steal focus from the toggle button
      toggleA.focus();
      expect(document.activeElement).toBe(toggleA);
      toggleA.click();
      fixture.detectChanges();
      await Promise.resolve();
      expect(store.expandedTargetDetail()).toBe('A');
      expect(document.activeElement).toBe(toggleA);

      // Collapse inline
      toggleA.click();
      fixture.detectChanges();
      await Promise.resolve();
      expect(store.expandedTargetDetail()).toBeNull();
      expect(document.activeElement).toBe(toggleA);

      // External navigation via store.expandTargetDetail('A') MUST move focus to card section
      store.expandTargetDetail('A');
      fixture.detectChanges();
      await Promise.resolve();
      expect(document.activeElement).toBe(cardA);
    } finally {
      fixture.nativeElement.remove();
    }
  });

  it('uses >= 3.0:1 control border tokens on C2PA action buttons and alert banner recheck button (SC 1.4.11)', () => {
    store.c2paBackendAvailable.set(false);
    store.c2paBackendMessage.set('Verificador indisponível');
    store.c2paBackendRemediation.set('Instale encypher-c2pa');

    const fixture = TestBed.createComponent(C2paTabComponent);
    fixture.componentRef.setInput('appVersion', '23');
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const toggleDetailA = el.querySelector<HTMLButtonElement>('[data-testid="c2pa-toggle-detail-A"]')!;
    const toggleDetailB = el.querySelector<HTMLButtonElement>('[data-testid="c2pa-toggle-detail-B"]')!;
    expect(toggleDetailA.classList.contains('border-cyan-500')).toBe(true);
    expect(toggleDetailA.className).not.toContain('border-cyan-500/40');
    expect(toggleDetailB.classList.contains('border-amber-500')).toBe(true);
    expect(toggleDetailB.className).not.toContain('border-amber-500/40');

    for (const testId of [
      'c2pa-toggle-integrity-A',
      'c2pa-toggle-trust-A',
      'c2pa-toggle-integrity-B',
      'c2pa-toggle-trust-B',
      'recheck-verifier-btn',
    ]) {
      const btn = el.querySelector<HTMLButtonElement>(`[data-testid="${testId}"]`);
      expect(btn, `Expected button ${testId}`).toBeTruthy();
      expect(btn!.classList.contains('border')).toBe(true);
      expect(btn!.classList.contains('preflight-control-border')).toBe(true);
      expect(btn!.className).not.toContain('border-slate-700');
    }
  });

  it('distinguishes missing_manifest as neutral/amber from revoked/failed as error and renders C2PA epistemic scope notice', () => {
    expect(trustVisualTier('trusted')).toBe('verified');
    expect(trustVisualTier('missing_manifest')).toBe('unverified');
    expect(trustVisualTier('untrusted_self_signed')).toBe('unverified');
    expect(trustVisualTier('revoked')).toBe('compromised');
    expect(trustVisualTier('tampered')).toBe('compromised');
    expect(trustVisualTier('invalid')).toBe('compromised');
    expect(trustBadgeLabel('missing_manifest')).toBe('Sem manifesto');
    expect(trustBadgeLabel('trusted')).toBe('Assinante confiável');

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
    fixture.componentRef.setInput('c2paAManifestDetail', MOCK_MANIFEST_A);
    fixture.componentRef.setInput('c2paBManifestDetail', null);
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const badgeA = el.querySelector<HTMLElement>('[data-testid="c2pa-trust-badge-A"]')!;
    const badgeB = el.querySelector<HTMLElement>('[data-testid="c2pa-trust-badge-B"]')!;

    // (a) Target A (trusted) -> emerald/verified; Target B (missing_manifest) -> neutral/amber, NOT rose
    expect(badgeA.className).toContain('emerald');
    expect(badgeA.className).not.toContain('rose');
    expect(badgeA.textContent?.trim()).toBe('Assinante confiável');

    expect(badgeB.className).not.toContain('rose');
    expect(badgeB.className).toContain('amber');
    expect(badgeB.textContent?.trim()).toBe('Sem manifesto');
    expect(badgeB.textContent).not.toContain('missing_manifest');

    const missingCardB = el.querySelector<HTMLElement>('[data-testid="c2pa-state-missing-B"]')!;
    expect(missingCardB.className).not.toContain('rose');
    expect(missingCardB.textContent).not.toContain('UNVERIFIED_SOURCE');

    // (b) Explicit C2PA epistemic scope notice in banner/card
    const scopeNotice = el.querySelector<HTMLElement>('[data-testid="c2pa-epistemic-scope-notice"]');
    expect(scopeNotice).toBeTruthy();
    expect(scopeNotice?.textContent).toContain('origem criptográfica e integridade pós-assinatura, não veracidade factual');

    // untrusted_self_signed -> neutral/amber, NOT rose
    fixture.componentRef.setInput('c2paBVerified', {
      integrity: 'valid',
      signature: 'valid',
      hard_binding: 'match',
      trust: 'untrusted_self_signed',
    });
    fixture.detectChanges();
    expect(badgeB.className).not.toContain('rose');
    expect(badgeB.className).toContain('amber');
    expect(badgeB.textContent?.trim()).toBe('Autoassinado não confiável');

    // revoked & tampered -> rose error badge
    fixture.componentRef.setInput('c2paBVerified', {
      integrity: 'valid',
      signature: 'valid',
      hard_binding: 'match',
      trust: 'revoked',
    });
    fixture.detectChanges();
    expect(badgeB.className).toContain('rose');
    expect(badgeB.className).not.toContain('amber');
    expect(badgeB.textContent?.trim()).toBe('Certificado revogado');

    fixture.componentRef.setInput('c2paBVerified', {
      integrity: 'invalid',
      signature: 'invalid',
      hard_binding: 'mismatch',
      trust: 'tampered',
    });
    fixture.detectChanges();
    expect(badgeB.className).toContain('rose');
    expect(badgeB.className).not.toContain('amber');
    expect(badgeB.textContent?.trim()).toBe('Adulterado');
  });
});
