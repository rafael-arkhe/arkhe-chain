import {TestBed} from '@angular/core/testing';
import {providePreflightIcons} from '../icons/preflight-icons';
import {C2PAManifestDetail} from '../models/arkhe.types';
import {C2paInspectionStore} from '../services/c2pa-inspection.store';
import {C2paManifestDrawerComponent} from './c2pa-manifest-drawer.component';

const MANIFEST_A: C2PAManifestDetail = {
  claimGenerator: 'Arkhe Audio SDK v23.0.1',
  title: 'Master Track A',
  format: 'audio/wav',
  hardBindingSha256: '11'.repeat(32),
  certificate: {
    subject: 'CN=Arkhe Mastering Studio',
    issuer: 'CN=Arkhe Root CA G3',
    serialNumber: '0x4A:8F:19:C2:77:E1',
    validFrom: '2025-01-01T00:00:00Z',
    validTo: '2027-01-01T00:00:00Z',
    fingerprintSha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    status: 'trusted',
  },
  assertions: [
    {
      label: 'c2pa.actions',
      data: {actions: [{action: 'c2pa.created'}]},
    },
    {
      label: 'stds.schema-org.CreativeWork',
      data: {author: 'Arkhe Philharmonic', isrc: 'BR-ARK-25-00104'},
    },
  ],
};

describe('C2paManifestDrawerComponent', () => {
  let store: C2paInspectionStore;

  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [C2paManifestDrawerComponent],
      providers: [providePreflightIcons()],
    }).compileComponents();
    store = TestBed.inject(C2paInspectionStore);
  });

  it('renders full C2PAManifestDetail with X.509 chain, hard binding, assertions, and ARIA dialog semantics', () => {
    store.c2paAVerified.set({
      integrity: 'valid',
      signature: 'valid',
      hard_binding: 'match',
      trust: 'trusted',
    });
    store.c2paAManifestDetail.set(MANIFEST_A);
    store.openInspector('A');

    const fixture = TestBed.createComponent(C2paManifestDrawerComponent);
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const dialog = el.querySelector('[role="dialog"]') as HTMLElement | null;
    expect(dialog).toBeTruthy();
    expect(dialog?.getAttribute('aria-modal')).toBe('true');

    const labelledBy = dialog?.getAttribute('aria-labelledby');
    expect(labelledBy).toBeTruthy();
    const titleEl = el.querySelector(`#${labelledBy}`);
    expect(titleEl?.textContent).toContain('Alvo A');

    expect(el.querySelector('[data-testid="drawer-claim-generator"]')?.textContent).toContain(
      'Arkhe Audio SDK v23.0.1',
    );
    expect(el.querySelector('[data-testid="drawer-cert-issuer"]')?.textContent).toContain(
      'CN=Arkhe Root CA G3',
    );
    expect(el.querySelector('[data-testid="drawer-cert-subject"]')?.textContent).toContain(
      'CN=Arkhe Mastering Studio',
    );
    expect(el.querySelector('[data-testid="drawer-cert-serial"]')?.textContent).toContain(
      '0x4A:8F:19:C2:77:E1',
    );
    expect(el.querySelector('[data-testid="drawer-cert-validity"]')?.textContent).toContain(
      '2025-01-01T00:00:00Z → 2027-01-01T00:00:00Z',
    );
    expect(el.querySelector('[data-testid="drawer-cert-fingerprint"]')?.textContent).toContain(
      'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    );
    expect(el.querySelector('[data-testid="drawer-hard-binding-hash"]')?.textContent).toContain(
      '11'.repeat(32),
    );
    expect(el.querySelectorAll('[data-testid="drawer-assertion-item"]').length).toBe(2);
  });

  it('switches to Target B and displays explicit missing-manifest state with zero hardcoded certificates', () => {
    store.c2paAManifestDetail.set(MANIFEST_A);
    store.c2paBManifestDetail.set(null);
    store.c2paBVerified.set({
      integrity: 'missing_manifest',
      signature: 'missing_manifest',
      hard_binding: 'missing_manifest',
      trust: 'missing_manifest',
    });
    store.openInspector('A');

    const fixture = TestBed.createComponent(C2paManifestDrawerComponent);
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const pillB = el.querySelector('[data-testid="drawer-target-pill-B"]') as HTMLButtonElement;
    pillB.click();
    fixture.detectChanges();

    expect(store.activeInspectorTarget()).toBe('B');
    expect(el.querySelector('[data-testid="drawer-missing-manifest"]')).toBeTruthy();
    expect(el.textContent).toContain('Manifesto C2PA Ausente');
    expect(el.textContent).not.toContain('DigiCert');
    expect(el.textContent).not.toContain('Deutsche Grammophon');
  });

  it('closes on Escape key and restores focus to trigger element on destroy', () => {
    const trigger = document.createElement('button');
    trigger.textContent = 'Abrir Inspetor';
    document.body.appendChild(trigger);
    trigger.focus();

    store.openInspector('A');
    const fixture = TestBed.createComponent(C2paManifestDrawerComponent);
    fixture.detectChanges();

    document.dispatchEvent(new KeyboardEvent('keydown', {key: 'Escape', bubbles: true}));
    expect(store.drawerOpen()).toBe(false);

    fixture.destroy();
    expect(document.activeElement).toBe(trigger);
    trigger.remove();
  });

  it('never renders emerald trusted badge or verified icon for browser_jumbf_scan results even if manifestDetail claims trusted', () => {
    store.c2paAVerified.set({
      integrity: 'structural_only',
      signature: 'not_checked_browser',
      hard_binding: 'match',
      trust: 'not_checked_cli_required',
      source: 'browser_jumbf_scan',
    });
    store.c2paAManifestDetail.set(MANIFEST_A);
    store.openInspector('A');

    const fixture = TestBed.createComponent(C2paManifestDrawerComponent);
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const badge = el.querySelector('[data-testid="drawer-trust-badge"]') as HTMLElement | null;
    const icon = el.querySelector('[data-testid="drawer-x509-status-icon"]') as HTMLElement | null;

    expect(badge).toBeTruthy();
    expect(badge?.textContent?.trim()).toBe('not_checked_cli_required');
    expect(badge?.className).toContain('text-amber-300');
    expect(badge?.className).not.toContain('text-emerald-300');
    expect(icon?.classList.contains('text-emerald-400')).toBe(false);
    expect(icon?.classList.contains('text-amber-400')).toBe(true);
    expect(fixture.componentInstance.isCryptographicallyTrusted()).toBe(false);
    expect(el.querySelector('[data-testid="drawer-claim-generator"]')?.textContent).toContain(
      'Arkhe Audio SDK v23.0.1',
    );
  });

  it('renders emerald trusted badge and verified icon only when cryptographically verified', () => {
    store.c2paAVerified.set({
      integrity: 'valid',
      signature: 'valid',
      hard_binding: 'match',
      trust: 'trusted',
    });
    store.c2paAManifestDetail.set(MANIFEST_A);
    store.openInspector('A');

    const fixture = TestBed.createComponent(C2paManifestDrawerComponent);
    fixture.detectChanges();

    const el = fixture.nativeElement as HTMLElement;
    const badge = el.querySelector('[data-testid="drawer-trust-badge"]') as HTMLElement | null;
    const icon = el.querySelector('[data-testid="drawer-x509-status-icon"]') as HTMLElement | null;

    expect(badge?.textContent?.trim()).toBe('trusted');
    expect(badge?.className).toContain('text-emerald-300');
    expect(icon?.classList.contains('text-emerald-400')).toBe(true);
    expect(fixture.componentInstance.isCryptographicallyTrusted()).toBe(true);
  });
});
