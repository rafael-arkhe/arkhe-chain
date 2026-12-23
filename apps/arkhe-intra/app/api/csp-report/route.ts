import { handleCspReportRequest } from '../../../lib/csp-report.mjs';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

export async function POST(request: Request): Promise<Response> {
  return handleCspReportRequest(request, { appScope: 'arkhe-intra' });
}
