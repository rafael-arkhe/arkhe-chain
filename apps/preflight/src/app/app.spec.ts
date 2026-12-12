import {TestBed} from '@angular/core/testing';
import {App} from './app';
import {VERIFIER_METADATA} from '../verifier-metadata';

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

  it('should render canonical verifier metadata from shared module', async () => {
    const fixture = TestBed.createComponent(App);
    fixture.detectChanges();
    const compiled = fixture.nativeElement as HTMLElement;
    const text = compiled.textContent ?? '';
    expect(text).toContain(`${VERIFIER_METADATA.versionTag} · ${VERIFIER_METADATA.releaseDateLabel}`);
    expect(text).toContain(`Script Python ${VERIFIER_METADATA.versionTag}`);
    expect(text).toContain(`Especificação ${VERIFIER_METADATA.versionTag} · ${VERIFIER_METADATA.releaseDateLabel}`);
    const downloadButton = compiled.querySelector(`button[title*="${VERIFIER_METADATA.scriptFilename}"]`);
    expect(downloadButton).toBeTruthy();
    await fixture.componentInstance.executeVerification();
    expect(fixture.componentInstance.generateCliOutput()).toContain(
      `ARKHE PREFLIGHT ${VERIFIER_METADATA.versionTag} — MODO`,
    );
  });
});
