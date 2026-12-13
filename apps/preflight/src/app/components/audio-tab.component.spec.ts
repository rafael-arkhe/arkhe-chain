import {TestBed} from '@angular/core/testing';
import {vi} from 'vitest';
import {providePreflightIcons} from '../icons/preflight-icons';
import {buildSampleScenarios} from '../services/sample-ledgers';
import {AudioTabComponent} from './audio-tab.component';

describe('AudioTabComponent', () => {
  const scenario = buildSampleScenarios()[0];

  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [AudioTabComponent],
      providers: [providePreflightIcons()],
    }).compileComponents();
  });

  it('renders both waveform decks with accessible file uploads and emits playback/tamper events', () => {
    const fixture = TestBed.createComponent(AudioTabComponent);
    fixture.componentRef.setInput('currentlyPlaying', null);
    fixture.componentRef.setInput('audioPlayProgress', 0);
    fixture.componentRef.setInput('currentLedger', scenario.ledger);
    fixture.componentRef.setInput('audioAComputedSha', scenario.ledger.target_a.sha256);
    fixture.componentRef.setInput('audioBComputedSha', scenario.ledger.target_b.sha256);
    fixture.componentRef.setInput('audioASizeKb', '128.0');
    fixture.componentRef.setInput('audioBSizeKb', '128.0');
    fixture.componentRef.setInput('audioAWaveformPoints', [10, 20, 30]);
    fixture.componentRef.setInput('audioBWaveformPoints', [15, 25, 35]);
    fixture.detectChanges();

    const playSpy = vi.fn();
    const tamperSpy = vi.fn();
    fixture.componentInstance.playAudio.subscribe(playSpy);
    fixture.componentInstance.tamperAudio.subscribe(tamperSpy);

    const el = fixture.nativeElement as HTMLElement;
    expect(el.textContent).toContain('Match I1a');
    expect(el.textContent).toContain('Match I1b');
    expect(el.querySelectorAll('arkhe-file-upload input[type="file"]').length).toBe(2);
    expect(el.querySelector('arkhe-icon-button button[aria-label="Restaurar áudio padrão do Deck A"]')).toBeTruthy();
    expect(el.querySelector('arkhe-icon-button button[aria-label="Restaurar áudio padrão do Deck B"]')).toBeTruthy();

    const playButtons = Array.from(el.querySelectorAll('button')).filter(b =>
      b.textContent?.includes('Reproduzir Faixa')
    );
    expect(playButtons.length).toBe(2);
    playButtons[0].click();
    playButtons[1].click();
    expect(playSpy).toHaveBeenNthCalledWith(1, 'A');
    expect(playSpy).toHaveBeenNthCalledWith(2, 'B');

    const tamperButtons = Array.from(el.querySelectorAll('button')).filter(b =>
      b.textContent?.includes('Adulterar')
    );
    tamperButtons[0].click();
    expect(tamperSpy).toHaveBeenCalledWith('A');

    const restoreSpy = vi.fn();
    fixture.componentInstance.restoreAudio.subscribe(restoreSpy);
    const restoreDeckA = el.querySelector(
      'button[aria-label="Restaurar áudio padrão do Deck A"]'
    ) as HTMLButtonElement;
    const restoreDeckB = el.querySelector(
      'button[aria-label="Restaurar áudio padrão do Deck B"]'
    ) as HTMLButtonElement;
    expect(restoreDeckA).toBeTruthy();
    expect(restoreDeckB).toBeTruthy();
    expect(restoreDeckA.querySelector('mat-icon')?.getAttribute('aria-hidden')).toBe('true');
    expect(restoreDeckB.querySelector('mat-icon')?.getAttribute('aria-hidden')).toBe('true');
    restoreDeckA.click();
    restoreDeckB.click();
    expect(restoreSpy).toHaveBeenNthCalledWith(1, 'A');
    expect(restoreSpy).toHaveBeenNthCalledWith(2, 'B');
  });
});
