import { handle } from '../../../lib/http.mjs';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export async function POST(request: Request): Promise<Response> {
  return handle(request, ['usf']);
}

export async function GET(request: Request): Promise<Response> {
  return handle(request, ['usf']);
}
