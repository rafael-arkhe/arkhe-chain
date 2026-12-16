import { redirect } from 'next/navigation';
import { buildBancadaRedirectUrl } from '@/lib/bench.mjs';

function firstParam(value: string | string[] | undefined): string {
  return Array.isArray(value) ? (value[0] ?? '') : (value ?? '');
}

export default async function BenchLayerRedirectPage({
  params,
  searchParams,
}: {
  params: Promise<{ camada: string }>;
  searchParams: Promise<{ run?: string | string[] }>;
}) {
  const [{ camada }, query] = await Promise.all([params, searchParams]);
  redirect(
    buildBancadaRedirectUrl({
      camada,
      run: firstParam(query.run),
    }),
  );
}
