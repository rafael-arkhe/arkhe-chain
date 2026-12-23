import { handleCspReportRequest } from '@intra/lib/csp-report.mjs';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export async function POST(request: Request): Promise<Response> {
  return handleCspReportRequest(request, { appScope: 'arkhe-enterprise' });
}
