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
import type { ContourHoverEvent, ContourTableRow } from './melodic-contour-d3';

@Component({
  selector: 'app-contour-delta-view',
  changeDetection: ChangeDetectionStrategy.OnPush,
  template: `<div #deltaContainer class="w-full h-80 sm:h-96" data-contour-view="diff"></div>`,
})
export class ContourDeltaView {
  private readonly destroyRef = inject(DestroyRef);

  readonly deltaContainer = viewChild<ElementRef<HTMLDivElement>>('deltaContainer');

  readonly titleA = input.required<string>();
  readonly titleB = input.required<string>();
  readonly maxBeat = input.required<number>();
  readonly contourRows = input.required<readonly ContourTableRow[]>();
  readonly isStepped = input<boolean>(false);
  readonly playbackProgress = input<number>(0);
  readonly chartSummary = input<string>('');

  readonly hoverChange = output<ContourHoverEvent | null>();

  private readonly margin = { top: 30, right: 35, bottom: 35, left: 78 };

  constructor() {
    afterNextRender(() => {
      window.addEventListener('resize', this.onResize);
      this.destroyRef.onDestroy(() => {
        window.removeEventListener('resize', this.onResize);
      });
    });

    effect(() => {
      this.deltaContainer();
      this.contourRows();
      this.maxBeat();
      this.isStepped();
      this.titleA();
      this.titleB();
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
    const el = this.deltaContainer()?.nativeElement;
    if (!el) return;
    const playhead = d3.select(el).select<SVGLineElement>('.d3-playhead');
    const playheadGlow = d3.select(el).select<SVGLineElement>('.d3-playhead-glow');
    if (playhead.empty()) return;

    const width = el.clientWidth || 700;
    const innerWidth = Math.max(120, width - this.margin.left - this.margin.right);
    const clamped = Math.max(0, Math.min(100, progressPercent));
    const x = this.margin.left + (clamped / 100) * innerWidth;
    const visible = clamped > 0 && clamped < 100;

    playhead.attr('x1', x).attr('x2', x).style('opacity', visible ? 1 : 0);
    playheadGlow.attr('x1', x).attr('x2', x).style('opacity', visible ? 0.6 : 0);
  }

  private renderChart(): void {
    const container = this.deltaContainer()?.nativeElement;
    if (!container) return;

    d3.select(container).selectAll('*').remove();

    const rows = this.contourRows();
    if (!rows.length) return;

    const width = container.clientWidth || 700;
    const height = container.clientHeight || 340;
    const { margin } = this;
    const innerWidth = Math.max(120, width - margin.left - margin.right);
    const innerHeight = Math.max(120, height - margin.top - margin.bottom);

    const diffPoints = rows
      .filter((row): row is ContourTableRow & { delta: number } => row.delta !== null)
      .map((row) => ({
        beat: row.beat,
        delta: row.delta,
        pitchA: row.pitchA,
        pitchB: row.pitchB,
      }));

    const maxBeat = Math.max(this.maxBeat(), 1);
    const maxDelta = diffPoints.reduce((max, pt) => Math.max(max, pt.delta), 0);
    const yUpper = Math.max(12, Math.ceil(maxDelta));
    const curveFactory = this.isStepped() ? d3.curveStepAfter : d3.curveMonotoneX;

    const ariaSummary =
      this.chartSummary() ||
      `Diferença em semitons entre ${this.titleA()} e ${this.titleB()}`;

    const svg = d3
      .select(container)
      .append('svg')
      .attr('width', width)
      .attr('height', height)
      .attr('viewBox', `0 0 ${width} ${height}`)
      .attr('role', 'img')
      .attr('aria-label', `${ariaSummary} (modo delta em semitons)`)
      .attr('class', 'overflow-visible');

    svg.append('title').text(`${ariaSummary} (modo delta em semitons)`);

    const xScale = d3.scaleLinear().domain([0, maxBeat]).range([margin.left, margin.left + innerWidth]);
    const yDiffScale = d3.scaleLinear().domain([0, yUpper]).range([margin.top + innerHeight, margin.top]);

    const tickStep = yUpper <= 12 ? 2 : yUpper <= 24 ? 4 : yUpper <= 48 ? 6 : 12;
    const yTicks = d3.range(0, yUpper + 1, tickStep);
    if (yTicks[yTicks.length - 1] !== yUpper) {
      yTicks.push(yUpper);
    }

    svg
      .append('g')
      .attr('class', 'grid-horizontal')
      .selectAll('line')
      .data(yTicks)
      .join('line')
      .attr('x1', margin.left)
      .attr('x2', margin.left + innerWidth)
      .attr('y1', (d) => yDiffScale(d))
      .attr('y2', (d) => yDiffScale(d))
      .attr('stroke', (d) => (d === 0 || d % 12 === 0 ? 'rgba(148, 163, 184, 0.25)' : 'rgba(51, 65, 85, 0.4)'))
      .attr('stroke-width', (d) => (d === 0 || d % 12 === 0 ? 1.5 : 1))
      .attr('stroke-dasharray', (d) => (d === 0 || d % 12 === 0 ? 'none' : '2 3'));

    const beats = d3.range(0, Math.ceil(maxBeat) + 1);
    svg
      .append('g')
      .attr('class', 'grid-vertical')
      .selectAll('line')
      .data(beats)
      .join('line')
      .attr('x1', (d) => xScale(d))
      .attr('x2', (d) => xScale(d))
      .attr('y1', margin.top)
      .attr('y2', margin.top + innerHeight)
      .attr('stroke', (d) => (d % 4 === 0 ? 'rgba(148, 163, 184, 0.25)' : 'rgba(51, 65, 85, 0.3)'))
      .attr('stroke-dasharray', '2 3');

    const yAxis = d3
      .axisLeft(yDiffScale)
      .tickValues(yTicks)
      .tickFormat((d) => {
        const value = Number(d);
        return value === 1 ? '1 semitom' : `${value} semitons`;
      });

    const yAxisGroup = svg
      .append('g')
      .attr('class', 'delta-y-axis')
      .attr('transform', `translate(${margin.left}, 0)`)
      .call(yAxis)
      .attr('color', 'var(--arkhe-chart-tick-text, #94a3b8)')
      .attr('font-family', 'JetBrains Mono, monospace')
      .attr('font-size', '10px');
    yAxisGroup.select('.domain').attr('stroke', 'var(--arkhe-chart-axis-stroke, #71717a)');
    yAxisGroup.selectAll('.tick line').attr('stroke', 'var(--arkhe-chart-axis-stroke, #71717a)');

    const xAxis = d3
      .axisBottom(xScale)
      .ticks(Math.min(12, Math.ceil(maxBeat)))
      .tickFormat((d) => `Tempo ${d}`);

    const xAxisGroup = svg
      .append('g')
      .attr('class', 'delta-x-axis')
      .attr('transform', `translate(0, ${margin.top + innerHeight})`)
      .call(xAxis)
      .attr('color', 'var(--arkhe-chart-tick-text, #94a3b8)')
      .attr('font-family', 'JetBrains Mono, monospace')
      .attr('font-size', '10px');
    xAxisGroup.select('.domain').attr('stroke', 'var(--arkhe-chart-axis-stroke, #71717a)');
    xAxisGroup.selectAll('.tick line').attr('stroke', 'var(--arkhe-chart-axis-stroke, #71717a)');

    const diffAreaGen = d3
      .area<{ beat: number; delta: number }>()
      .x((d) => xScale(d.beat))
      .y0(margin.top + innerHeight)
      .y1((d) => yDiffScale(d.delta))
      .curve(curveFactory);

    const diffLineGen = d3
      .line<{ beat: number; delta: number }>()
      .x((d) => xScale(d.beat))
      .y((d) => yDiffScale(d.delta))
      .curve(curveFactory);

    if (diffPoints.length > 0) {
      svg
        .append('path')
        .datum(diffPoints)
        .attr('fill', 'rgba(16, 185, 129, 0.25)')
        .attr('d', diffAreaGen);
      svg
        .append('path')
        .datum(diffPoints)
        .attr('fill', 'none')
        .attr('stroke', '#10b981')
        .attr('stroke-width', 3)
        .attr('d', diffLineGen);

      svg
        .append('g')
        .selectAll('circle')
        .data(diffPoints)
        .join('circle')
        .attr('cx', (d) => xScale(d.beat))
        .attr('cy', (d) => yDiffScale(d.delta))
        .attr('r', 4)
        .attr('fill', (d) => (d.delta === 0 ? '#10b981' : '#f59e0b'))
        .attr('stroke', '#0f172a')
        .attr('stroke-width', 1.5);
    }

    let verdictText = 'SEM TEMPOS ALINHADOS PARA CÁLCULO DE DELTA';
    let verdictFill = '#94a3b8';

    if (diffPoints.length > 0) {
      const exactMatches = diffPoints.filter((pt) => pt.delta === 0).length;
      const avgDelta = diffPoints.reduce((sum, pt) => sum + pt.delta, 0) / diffPoints.length;

      if (maxDelta === 0) {
        verdictText = 'DELTA = 0 SEMITONS (CONTORNO MELÓDICO 100% IDÊNTICO)';
        verdictFill = '#34d399';
      } else {
        const maxUnit = maxDelta === 1 ? 'SEMITOM' : 'SEMITONS';
        verdictText = `DELTA MÉDIO = ${avgDelta.toFixed(1)} SEMITONS · MÁX = ${maxDelta} ${maxUnit} (${exactMatches}/${diffPoints.length} TEMPOS EXATOS)`;
        verdictFill = avgDelta <= 2 ? '#fbbf24' : '#fb7185';
      }
    }

    svg
      .append('text')
      .attr('class', 'delta-verdict-banner')
      .attr('x', margin.left + 12)
      .attr('y', margin.top - 10)
      .attr('fill', verdictFill)
      .attr('font-size', '11px')
      .attr('font-family', 'JetBrains Mono, monospace')
      .attr('font-weight', 'bold')
      .text(verdictText);

    svg
      .append('line')
      .attr('class', 'd3-playhead-glow')
      .attr('x1', margin.left)
      .attr('x2', margin.left)
      .attr('y1', margin.top)
      .attr('y2', margin.top + innerHeight)
      .attr('stroke', '#38bdf8')
      .attr('stroke-width', 6)
      .style('opacity', 0)
      .attr('stroke-linecap', 'round');

    svg
      .append('line')
      .attr('class', 'd3-playhead')
      .attr('x1', margin.left)
      .attr('x2', margin.left)
      .attr('y1', margin.top)
      .attr('y2', margin.top + innerHeight)
      .attr('stroke', '#ffffff')
      .attr('stroke-width', 2)
      .style('opacity', 0);

    const overlay = svg
      .append('rect')
      .attr('class', 'contour-hover-overlay')
      .attr('x', margin.left)
      .attr('y', margin.top)
      .attr('width', innerWidth)
      .attr('height', innerHeight)
      .attr('fill', 'transparent')
      .attr('cursor', 'crosshair');

    overlay.on('mousemove', (event: MouseEvent) => {
      const [mx, my] = d3.pointer(event);
      const beat = Math.max(0, xScale.invert(mx));

      let nearest: ContourTableRow | null = null;
      let minDist = Number.POSITIVE_INFINITY;
      for (const row of rows) {
        const dist = Math.abs(row.beat - beat);
        if (dist < minDist) {
          minDist = dist;
          nearest = row;
        }
      }

      const matched = minDist < 0.6 ? nearest : null;
      this.hoverChange.emit({
        data: {
          beat,
          pitchA: matched ? matched.pitchA : null,
          pitchB: matched ? matched.pitchB : null,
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
