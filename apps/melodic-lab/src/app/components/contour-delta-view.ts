import { ChangeDetectionStrategy, Component, input, output } from '@angular/core';
import type { ContourHoverEvent, ContourTableRow } from './melodic-contour-d3';

@Component({
  selector: 'app-contour-delta-view',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `<div class="w-full h-80 sm:h-96" data-contour-view="diff"></div>`,
})
export class ContourDeltaView {
  readonly titleA = input.required<string>();
  readonly titleB = input.required<string>();
  readonly maxBeat = input.required<number>();
  readonly contourRows = input.required<readonly ContourTableRow[]>();
  readonly isStepped = input<boolean>(false);
  readonly playbackProgress = input<number>(0);
  readonly chartSummary = input<string>('');

  readonly hoverChange = output<ContourHoverEvent | null>();
}
