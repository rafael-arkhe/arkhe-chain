import { ChangeDetectionStrategy, Component, input, output } from '@angular/core';
import type { MelodicNote } from '../models/pipeline.model';
import type {
  ContourHoverEvent,
  ContourPitchBounds,
  ContourTableRow,
} from './melodic-contour-d3';

@Component({
  selector: 'app-contour-split-view',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `<div class="w-full h-80 sm:h-96" data-contour-view="split"></div>`,
})
export class ContourSplitView {
  readonly notesA = input.required<readonly MelodicNote[]>();
  readonly notesB = input.required<readonly MelodicNote[]>();
  readonly titleA = input.required<string>();
  readonly titleB = input.required<string>();
  readonly pitchBounds = input.required<ContourPitchBounds>();
  readonly maxBeat = input.required<number>();
  readonly contourRows = input.required<readonly ContourTableRow[]>();
  readonly isStepped = input<boolean>(false);
  readonly playbackProgress = input<number>(0);
  readonly chartSummary = input<string>('');

  readonly hoverChange = output<ContourHoverEvent | null>();
}
