import { redirect } from 'next/navigation';
import { buildBancadaRedirectUrl } from '@/lib/bench.mjs';

function firstParam(value: string | string[] | undefined): string {
  return Array.isArray(value) ? (value[0] ?? '') : (value ?? '');
}

export default async function BenchRedirectPage({
  searchParams,
}: {
  searchParams: Promise<{ run?: string | string[]; layer?: string | string[] }>;
}) {
  const params = await searchParams;
  redirect(
    buildBancadaRedirectUrl({
      run: firstParam(params.run),
      layer: firstParam(params.layer),
    }),
  );
}
