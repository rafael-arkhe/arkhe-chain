'use client';
import { runScreen } from '@/lib/bench.mjs';
import type { DevelopmentPreview, DevelopmentRun } from '@/lib/types';

export type BenchContext = {
  run?: DevelopmentRun | null;
  preview?: DevelopmentPreview | null;
};

export function boundaryTone(line: string): 'reject' | 'held' | 'unavailable' | 'pending' | 'verified' {
  const lower = line.toLowerCase();
  if (lower.startsWith('reject') || lower.startsWith('deny')) return 'reject';
  if (lower.startsWith('held')) return 'held';
  if (lower.includes('unavailable') || lower.includes('notimplemented') || lower.includes('not scored')) {
    return 'unavailable';
  }
  if (
    lower.startsWith('aprovad') ||
    lower.startsWith('gravada') ||
    lower.startsWith('emitido') ||
    lower.startsWith('registrada')
  ) {
    return 'verified';
  }
  return 'pending';
}

export function BenchResult({
  id,
  stopped = false,
  context = null,
}: {
  id: string;
  stopped?: boolean;
  context?: BenchContext | null;
}) {
  const view = runScreen(id, stopped, context);
  if (!view) return <p>Esta função não está na bancada.</p>;
  return (
    <>
      <p className="bench-fn">
        <code>fn {view.fn}()</code>
      </p>
      <p>{view.summary}</p>
      <dl className="bench-fields">
        {view.fields.map(([label, value]) => (
          <div key={label}>
            <dt>{label}</dt>
            <dd>{value}</dd>
          </div>
        ))}
      </dl>
      <p className="bench-pin">Efeito solto: não</p>
    </>
  );
}
