import { POST as handleCspReport } from '@intra/app/api/csp-report/route';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export async function POST(request: Request): Promise<Response> {
  return handleCspReport(request);
}
