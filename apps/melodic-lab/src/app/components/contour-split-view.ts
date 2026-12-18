import {
  ChangeDetectionStrategy,
  Component,
  DestroyRef,
  ElementRef,
  afterNextRender,
  effect,
  inject,
  input,
  output,
  untracked,
  viewChild,
} from '@angular/core';
import * as d3 from 'd3';
import type { MelodicNote } from '../models/pipeline.model';
import { AudioSynthService } from '../services/audio-synth.service';
import type {
  ContourHoverEvent,
  ContourPitchBounds,
  ContourTableRow,
} from './melodic-contour-d3';
import { computeSplitPaneLayout } from './melodic-contour-chart.model';

@Component({
  selector: 'app-contour-split-view',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `<div #splitContainer class="w-full h-80 sm:h-96" data-contour-view="split"></div>`,
})
export class ContourSplitView {
  private readonly audio = inject(AudioSynthService);
  private readonly destroyRef = inject(DestroyRef);

  readonly splitContainer = viewChild<ElementRef<HTMLDivElement>>('splitContainer');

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

  private readonly margin = { top: 24, right: 35, bottom: 34, left: 52 };

  constructor() {
    afterNextRender(() => {
      window.addEventListener('resize', this.onResize);
      this.destroyRef.onDestroy(() => {
        window.removeEventListener('resize', this.onResize);
      });
    });

    effect(() => {
      this.splitContainer();
      this.notesA();
      this.notesB();
      this.titleA();
      this.titleB();
      this.pitchBounds();
      this.maxBeat();
      this.isStepped();
      this.chartSummary();
      this.renderChart();
    });

    effect(() => {
      const progress = this.playbackProgress();
      this.updatePlayhead(progress);
    });
  }

  private onResize = () => {
    this.renderChart();
  };

  private updatePlayhead(progressPercent: number): void {
    const el = this.splitContainer()?.nativeElement;
    if (!el) return;
    const playheads = d3.select(el).selectAll<SVGLineElement, unknown>('.d3-playhead');
    const playheadGlows = d3.select(el).selectAll<SVGLineElement, unknown>('.d3-playhead-glow');
    if (playheads.empty()) return;

    const width = el.clientWidth || 700;
    const innerWidth = Math.max(120, width - this.margin.left - this.margin.right);
    const clamped = Math.max(0, Math.min(100, progressPercent));
    const x = this.margin.left + (clamped / 100) * innerWidth;
    const visible = clamped > 0 && clamped < 100;

    playheads.attr('x1', x).attr('x2', x).style('opacity', visible ? 1 : 0);
    playheadGlows.attr('x1', x).attr('x2', x).style('opacity', visible ? 0.6 : 0);
  }

  private computePitchTicks(minPitch: number, maxPitch: number): number[] {
    const span = Math.max(1, maxPitch - minPitch);
    const step = span <= 12 ? 2 : span <= 24 ? 4 : span <= 48 ? 6 : 12;
    const ticks = d3.range(minPitch, maxPitch + 1, step);
    if (ticks[ticks.length - 1] !== maxPitch && maxPitch - ticks[ticks.length - 1] >= Math.ceil(step / 2)) {
      ticks.push(maxPitch);
    }
    return ticks;
  }

  private renderChart(): void {
    const container = this.splitContainer()?.nativeElement;
    if (!container) return;

    d3.select(container).selectAll('*').remove();

    const notesA = this.notesA();
    const notesB = this.notesB();
    if (!notesA.length && !notesB.length) return;

    const width = container.clientWidth || 700;
    const height = container.clientHeight || 360;
    const { margin } = this;
    const paneGap = 28;
    const innerWidth = Math.max(120, width - margin.left - margin.right);
    const totalInnerHeight = Math.max(160, height - margin.top - margin.bottom);
    const layout = computeSplitPaneLayout(margin.top, totalInnerHeight, paneGap);

    const paneATop = layout.paneA.top;
    const paneABottom = layout.paneA.bottom;
    const paneBTop = layout.paneB.top;
    const paneBBottom = layout.paneB.bottom;

    const { minPitch, maxPitch } = this.pitchBounds();
    const maxBeat = Math.max(this.maxBeat(), 1);
    const pitchTicks = this.computePitchTicks(minPitch, maxPitch);
    const curveFactory = this.isStepped() ? d3.curveStepAfter : d3.curveMonotoneX;

    const ariaSummary =
      this.chartSummary() ||
      `Visão dividida do contorno melódico comparando ${this.titleA()} e ${this.titleB()}`;

    const svg = d3
      .select(container)
      .append('svg')
      .attr('width', width)
      .attr('height', height)
      .attr('viewBox', `0 0 ${width} ${height}`)
      .attr('role', 'img')
      .attr('aria-label', `${ariaSummary} (modo dividido)`)
      .attr('class', 'overflow-visible');

    svg.append('title').text(`${ariaSummary} (modo dividido)`);

    const defs = svg.append('defs');
    const gradA = defs
      .append('linearGradient')
      .attr('id', 'split-grad-a')
      .attr('x1', '0')
      .attr('y1', '0')
      .attr('x2', '0')
      .attr('y2', '1');
    gradA.append('stop').attr('offset', '0%').attr('stop-color', '#f59e0b').attr('stop-opacity', 0.35);
    gradA.append('stop').attr('offset', '100%').attr('stop-color', '#f59e0b').attr('stop-opacity', 0.0);

    const gradB = defs
      .append('linearGradient')
      .attr('id', 'split-grad-b')
      .attr('x1', '0')
      .attr('y1', '0')
      .attr('x2', '0')
      .attr('y2', '1');
    gradB.append('stop').attr('offset', '0%').attr('stop-color', '#f43f5e').attr('stop-opacity', 0.35);
    gradB.append('stop').attr('offset', '100%').attr('stop-color', '#f43f5e').attr('stop-opacity', 0.0);

    const xScale = d3.scaleLinear().domain([0, maxBeat]).range([margin.left, margin.left + innerWidth]);
    const yScaleA = d3.scaleLinear().domain([minPitch, maxPitch]).range([paneABottom, paneATop]);
    const yScaleB = d3.scaleLinear().domain([minPitch, maxPitch]).range([paneBBottom, paneBTop]);

    const beats = d3.range(0, Math.ceil(maxBeat) + 1);
    const dataPointsA = notesA.map((n) => ({
      beat: n.onset,
      pitch: n.pitch,
      name: n.pitchName || this.audio.pitchToName(n.pitch),
    }));
    const dataPointsB = notesB.map((n) => ({
      beat: n.onset,
      pitch: n.pitch,
      name: n.pitchName || this.audio.pitchToName(n.pitch),
    }));

    const renderPane = (options: {
      paneId: 'target-a' | 'target-b';
      label: string;
      labelColor: string;
      strokeColor: string;
      fillGradient: string;
      textColor: string;
      top: number;
      bottom: number;
      yScale: d3.ScaleLinear<number, number>;
      points: { beat: number; pitch: number; name: string }[];
    }) => {
      const paneGroup = svg
        .append('g')
        .attr('data-pane', options.paneId)
        .attr('data-y-top', options.top)
        .attr('data-y-bottom', options.bottom);

      paneGroup
        .append('rect')
        .attr('class', 'pane-bg')
        .attr('x', margin.left)
        .attr('y', options.top)
        .attr('width', innerWidth)
        .attr('height', options.bottom - options.top)
        .attr('rx', 6)
        .attr('fill', 'rgba(15, 23, 42, 0.45)')
        .attr('stroke', 'rgba(51, 65, 85, 0.5)');

      paneGroup
        .append('text')
        .attr('x', margin.left + 8)
        .attr('y', options.top - 7)
        .attr('fill', options.labelColor)
        .attr('font-size', '10px')
        .attr('font-family', 'JetBrains Mono, monospace')
        .attr('font-weight', 'bold')
        .text(options.label);

      paneGroup
        .append('g')
        .attr('class', 'grid-horizontal')
        .selectAll('line')
        .data(pitchTicks)
        .join('line')
        .attr('x1', margin.left)
        .attr('x2', margin.left + innerWidth)
        .attr('y1', (d) => options.yScale(d))
        .attr('y2', (d) => options.yScale(d))
        .attr('stroke', (d) => (d % 12 === 0 ? 'rgba(148, 163, 184, 0.25)' : 'rgba(51, 65, 85, 0.35)'))
        .attr('stroke-dasharray', (d) => (d % 12 === 0 ? 'none' : '2 3'));

      paneGroup
        .append('g')
        .attr('class', 'grid-vertical')
        .selectAll('line')
        .data(beats)
        .join('line')
        .attr('x1', (d) => xScale(d))
        .attr('x2', (d) => xScale(d))
        .attr('y1', options.top)
        .attr('y2', options.bottom)
        .attr('stroke', (d) => (d % 4 === 0 ? 'rgba(148, 163, 184, 0.25)' : 'rgba(51, 65, 85, 0.3)'))
        .attr('stroke-dasharray', '2 3');

      const yAxis = d3
        .axisLeft(options.yScale)
        .tickValues(pitchTicks)
        .tickFormat((d) => this.audio.pitchToName(d as number));

      const yAxisGroup = paneGroup
        .append('g')
        .attr('transform', `translate(${margin.left}, 0)`)
        .call(yAxis)
        .attr('color', 'var(--arkhe-chart-tick-text, #94a3b8)')
        .attr('font-family', 'JetBrains Mono, monospace')
        .attr('font-size', '10px');
      yAxisGroup.select('.domain').attr('stroke', 'var(--arkhe-chart-axis-stroke, #71717a)');
      yAxisGroup.selectAll('.tick line').attr('stroke', 'var(--arkhe-chart-axis-stroke, #71717a)');

      const areaGen = d3
        .area<{ beat: number; pitch: number }>()
        .x((d) => xScale(d.beat))
        .y0(options.bottom)
        .y1((d) => options.yScale(d.pitch))
        .curve(curveFactory);

      const lineGen = d3
        .line<{ beat: number; pitch: number }>()
        .x((d) => xScale(d.beat))
        .y((d) => options.yScale(d.pitch))
        .curve(curveFactory);

      paneGroup.append('path').datum(options.points).attr('fill', options.fillGradient).attr('d', areaGen);
      paneGroup
        .append('path')
        .datum(options.points)
        .attr('fill', 'none')
        .attr('stroke', options.strokeColor)
        .attr('stroke-width', 2.8)
        .attr('d', lineGen);

      paneGroup
        .append('g')
        .selectAll('circle')
        .data(options.points)
        .join('circle')
        .attr('cx', (d) => xScale(d.beat))
        .attr('cy', (d) => options.yScale(d.pitch))
        .attr('r', 4)
        .attr('fill', options.strokeColor)
        .attr('stroke', '#1e293b')
        .attr('stroke-width', 1.5);

      paneGroup
        .append('g')
        .selectAll('text')
        .data(options.points)
        .join('text')
        .attr('x', (d) => xScale(d.beat))
        .attr('y', (d) => Math.max(options.top + 10, options.yScale(d.pitch) - 7))
        .attr('text-anchor', 'middle')
        .attr('fill', options.textColor)
        .attr('font-size', '8.5px')
        .attr('font-family', 'JetBrains Mono, monospace')
        .attr('font-weight', 'bold')
        .text((d) => d.name);

      paneGroup
        .append('line')
        .attr('class', 'd3-playhead-glow')
        .attr('x1', margin.left)
        .attr('x2', margin.left)
        .attr('y1', options.top)
        .attr('y2', options.bottom)
        .attr('stroke', '#38bdf8')
        .attr('stroke-width', 6)
        .style('opacity', 0)
        .attr('stroke-linecap', 'round');

      paneGroup
        .append('line')
        .attr('class', 'd3-playhead')
        .attr('x1', margin.left)
        .attr('x2', margin.left)
        .attr('y1', options.top)
        .attr('y2', options.bottom)
        .attr('stroke', '#ffffff')
        .attr('stroke-width', 2)
        .style('opacity', 0);
    };

    renderPane({
      paneId: 'target-a',
      label: `Alvo A: ${this.titleA()}`,
      labelColor: '#fbbf24',
      strokeColor: '#f59e0b',
      fillGradient: 'url(#split-grad-a)',
      textColor: 'rgba(254, 240, 138, 0.9)',
      top: paneATop,
      bottom: paneABottom,
      yScale: yScaleA,
      points: dataPointsA,
    });

    renderPane({
      paneId: 'target-b',
      label: `Alvo B: ${this.titleB()}`,
      labelColor: '#fb7185',
      strokeColor: '#f43f5e',
      fillGradient: 'url(#split-grad-b)',
      textColor: 'rgba(254, 205, 211, 0.9)',
      top: paneBTop,
      bottom: paneBBottom,
      yScale: yScaleB,
      points: dataPointsB,
    });

    const xAxis = d3
      .axisBottom(xScale)
      .ticks(Math.min(12, Math.ceil(maxBeat)))
      .tickFormat((d) => `Tempo ${d}`);

    const xAxisGroup = svg
      .append('g')
      .attr('transform', `translate(0, ${paneBBottom})`)
      .call(xAxis)
      .attr('color', 'var(--arkhe-chart-tick-text, #94a3b8)')
      .attr('font-family', 'JetBrains Mono, monospace')
      .attr('font-size', '10px');
    xAxisGroup.select('.domain').attr('stroke', 'var(--arkhe-chart-axis-stroke, #71717a)');
    xAxisGroup.selectAll('.tick line').attr('stroke', 'var(--arkhe-chart-axis-stroke, #71717a)');

    const overlay = svg
      .append('rect')
      .attr('class', 'contour-hover-overlay')
      .attr('x', margin.left)
      .attr('y', paneATop)
      .attr('width', innerWidth)
      .attr('height', paneBBottom - paneATop)
      .attr('fill', 'transparent')
      .attr('cursor', 'crosshair');

    const findNearest = (pts: { beat: number; pitch: number }[], beat: number) => {
      let best: { beat: number; pitch: number } | null = null;
      let minDist = Number.POSITIVE_INFINITY;
      for (const p of pts) {
        const d = Math.abs(p.beat - beat);
        if (d < minDist) {
          minDist = d;
          best = p;
        }
      }
      return minDist < 0.6 ? best : null;
    };

    overlay.on('mousemove', (event: MouseEvent) => {
      const [mx, my] = d3.pointer(event);
      const beat = Math.max(0, xScale.invert(mx));
      const matchA = findNearest(dataPointsA, beat);
      const matchB = findNearest(dataPointsB, beat);

      this.hoverChange.emit({
        data: {
          beat,
          pitchA: matchA ? matchA.pitch : null,
          pitchB: matchB ? matchB.pitch : null,
        },
        position: {
          x: Math.min(mx + 15, width - 180),
          y: Math.max(my - 40, 20),
        },
      });
    });

    overlay.on('mouseleave', () => {
      this.hoverChange.emit(null);
    });

    this.updatePlayhead(untracked(() => this.playbackProgress()));
  }
}
