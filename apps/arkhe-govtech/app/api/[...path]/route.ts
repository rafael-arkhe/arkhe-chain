import { handle } from '@intra/lib/http.mjs';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

type Ctx = { params: Promise<{ path?: string[] }> };
const run = async (req: Request, ctx: Ctx) => handle(req, (await ctx.params).path || []);

export const GET = run;
export const POST = run;
export const PUT = run;
export const DELETE = run;
