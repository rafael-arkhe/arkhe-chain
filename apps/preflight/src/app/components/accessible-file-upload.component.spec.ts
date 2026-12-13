import {TestBed} from '@angular/core/testing';
import {AccessibleFileUploadComponent} from './accessible-file-upload.component';

describe('AccessibleFileUploadComponent', () => {
  beforeEach(async () => {
    await TestBed.configureTestingModule({
      imports: [AccessibleFileUploadComponent],
    }).compileComponents();
  });

  it('renders an sr-only file input associated with a focus-within styled label', () => {
    const fixture = TestBed.createComponent(AccessibleFileUploadComponent);
    fixture.componentRef.setInput('inputId', 'test-audio-upload');
    fixture.componentRef.setInput('label', 'Carregar');
    fixture.componentRef.setInput('srLabelSuffix', 'arquivo de áudio para Deck A');
    fixture.detectChanges();

    const root = fixture.nativeElement as HTMLElement;
    const label = root.querySelector('label');
    const input = root.querySelector('input[type="file"]');
    const icon = root.querySelector('mat-icon');

    expect(label).toBeTruthy();
    expect(label?.getAttribute('for')).toBe('test-audio-upload');
    expect(label?.className).toContain('focus-within:outline-2');
    expect(label?.className).toContain('focus-within:outline-cyan-400');
    expect(label?.className).toContain('focus-within:outline-offset-2');

    expect(input).toBeTruthy();
    expect(input?.id).toBe('test-audio-upload');
    expect(input?.classList.contains('sr-only')).toBe(true);
    expect(input?.classList.contains('hidden')).toBe(false);

    expect(icon?.getAttribute('aria-hidden')).toBe('true');
  });

  it('emits fileSelected when the file input changes', () => {
    const fixture = TestBed.createComponent(AccessibleFileUploadComponent);
    fixture.detectChanges();

    let emittedEvent: Event | null = null;
    fixture.componentInstance.fileSelected.subscribe(ev => {
      emittedEvent = ev;
    });

    const input = (fixture.nativeElement as HTMLElement).querySelector('input[type="file"]') as HTMLInputElement;
    const changeEvent = new Event('change');
    input.dispatchEvent(changeEvent);

    expect(emittedEvent).toBe(changeEvent);
  });

  it('renders dropzone variant with multiple and accept attributes, drag states, and keyboard activation', () => {
    const fixture = TestBed.createComponent(AccessibleFileUploadComponent);
    fixture.componentRef.setInput('variant', 'dropzone');
    fixture.componentRef.setInput('multiple', true);
    fixture.componentRef.setInput('accept', 'audio/*,.json,application/json');
    fixture.detectChanges();

    const root = fixture.nativeElement as HTMLElement;
    const dropzone = root.querySelector('[data-testid="landing-dropzone"]') as HTMLElement;
    const input = root.querySelector('input[type="file"]') as HTMLInputElement;

    expect(dropzone).toBeTruthy();
    expect(dropzone.getAttribute('role')).toBe('button');
    expect(dropzone.getAttribute('tabindex')).toBe('0');
    expect(input.getAttribute('accept')).toBe('audio/*,.json,application/json');
    expect(input.hasAttribute('multiple')).toBe(true);

    // Keyboard activation (Enter & Space) triggers file dialog click
    let clickCount = 0;
    input.click = () => {
      clickCount += 1;
    };
    dropzone.dispatchEvent(new KeyboardEvent('keydown', {key: 'Enter', cancelable: true}));
    dropzone.dispatchEvent(new KeyboardEvent('keydown', {key: ' ', cancelable: true}));
    expect(clickCount).toBe(2);

    // Dragover activates visual drag state, dragleave clears it, drop emits filesSelected
    const dragOverEvent = new Event('dragover', {cancelable: true}) as DragEvent;
    dropzone.dispatchEvent(dragOverEvent);
    fixture.detectChanges();
    expect(fixture.componentInstance.isDragOver()).toBe(true);

    const dragLeaveEvent = new Event('dragleave', {cancelable: true}) as DragEvent;
    dropzone.dispatchEvent(dragLeaveEvent);
    fixture.detectChanges();
    expect(fixture.componentInstance.isDragOver()).toBe(false);

    let droppedFiles: File[] = [];
    fixture.componentInstance.filesSelected.subscribe(files => {
      droppedFiles = files;
    });

    const mockFile = new File(['{}'], 'ledger.json', {type: 'application/json'});
    const dropEvent = new Event('drop', {cancelable: true}) as unknown as DragEvent;
    Object.defineProperty(dropEvent, 'dataTransfer', {
      value: {files: [mockFile]},
    });
    dropzone.dispatchEvent(dropEvent);
    fixture.detectChanges();

    expect(droppedFiles.length).toBe(1);
    expect(droppedFiles[0].name).toBe('ledger.json');
  });
});
