import {TestBed} from '@angular/core/testing';
import {App} from './app';
import {PREFLIGHT_VERSION} from './preflight-version';

describe('App', () => {
  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [App],
    }).compileComponents();
  });

  it('should create the app', () => {
    const fixture = TestBed.createComponent(App);
    const app = fixture.componentInstance;
    expect(app).toBeTruthy();
  });

  it('should render canonical verifier metadata from shared manifest', async () => {
    const fixture = TestBed.createComponent(App);
    fixture.detectChanges();
    const compiled = fixture.nativeElement as HTMLElement;
    const text = compiled.textContent ?? '';
    expect(text).toContain(`${PREFLIGHT_VERSION.versionTag} · ${PREFLIGHT_VERSION.releaseDateDisplay}`);
    expect(text).toContain(`Script Python ${PREFLIGHT_VERSION.versionTag}`);
    expect(text).toContain(`Especificação ${PREFLIGHT_VERSION.versionTag} · ${PREFLIGHT_VERSION.releaseDateDisplay}`);
    const downloadButton = compiled.querySelector(`button[title*="${PREFLIGHT_VERSION.downloadFilename}"]`);
    expect(downloadButton).toBeTruthy();
    await fixture.componentInstance.executeVerification();
    expect(fixture.componentInstance.generateCliOutput()).toContain(
      `ARKHE PREFLIGHT ${PREFLIGHT_VERSION.versionTag} — MODO`,
    );
  });
});
