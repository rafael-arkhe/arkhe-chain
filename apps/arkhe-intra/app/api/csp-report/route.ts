import { NextRequest, NextResponse } from 'next/server';

const DEDUP_WINDOW_MS = 10 * 60 * 1000;
const MAX_SUMMARY_PATTERNS = 512;
const LOW_VOLUME_THRESHOLD = 5;

type Classification =
  | 'NOISE_EXTENSION'
  | 'NOISE_OLD_BROWSER'
  | 'NOISE_CRAWLER'
  | 'NOISE_LOW_VOLUME'
  | 'NOISE_INCOMPLETE'
  | 'LEGITIMATE_FIRST_PARTY'
  | 'UNKNOWN_REQUIRES_REVIEW';

interface SummaryEntry {
  firstSeen: number;
  lastSeen: number;
  repeats: number;
  classification: Classification;
}

const summary = new Map<string, SummaryEntry>();

function originOf(url: string): string {
  try {
    return new URL(url).origin;
  } catch {
    return '';
  }
}

function classifyReport(
  report: Record<string, unknown>,
  userAgent: string,
  selfOrigin: string,
): Classification {
  const sourceFile = typeof report['source-file'] === 'string' ? report['source-file'] : '';
  const blockedUri = typeof report['blocked-uri'] === 'string' ? report['blocked-uri'] : '';
  const effectiveDirective =
    typeof report['effective-directive'] === 'string' ? report['effective-directive'] : '';

  if (/^(?:chrome|moz|safari|edge)-extension:\/\//i.test(sourceFile)) {
    return 'NOISE_EXTENSION';
  }
  if (effectiveDirective === 'require-trusted-types-for' && !blockedUri) {
    return 'NOISE_EXTENSION';
  }
  if (/MSIE|Trident|Version\/1[0-5]\./i.test(userAgent)) {
    return 'NOISE_OLD_BROWSER';
  }
  if (/HeadlessChrome|bot|crawler|spider/i.test(userAgent)) {
    return 'NOISE_CRAWLER';
  }
  if (blockedUri && (blockedUri.startsWith(selfOrigin) || blockedUri === 'self')) {
    return 'LEGITIMATE_FIRST_PARTY';
  }
  if (!effectiveDirective && !blockedUri) {
    return 'NOISE_INCOMPLETE';
  }
  return 'UNKNOWN_REQUIRES_REVIEW';
}

function recordSummary(key: string, classification: Classification, now: number): void {
  const existing = summary.get(key);
  if (existing && now - existing.lastSeen <= DEDUP_WINDOW_MS) {
    existing.lastSeen = now;
    existing.repeats += 1;
    if (existing.classification === 'UNKNOWN_REQUIRES_REVIEW' && existing.repeats >= LOW_VOLUME_THRESHOLD) {
      existing.classification = classification;
    }
    return;
  }
  if (summary.size >= MAX_SUMMARY_PATTERNS) {
    const oldestKey = summary.keys().next().value;
    if (oldestKey !== undefined) summary.delete(oldestKey);
  }
  summary.set(key, { firstSeen: now, lastSeen: now, repeats: 1, classification });
}

export async function POST(request: NextRequest): Promise<NextResponse> {
  const contentType = request.headers.get('content-type') || '';
  if (
    !contentType.includes('application/csp-report') &&
    !contentType.includes('application/reports+json')
  ) {
    return new NextResponse('Unsupported Media Type', { status: 415 });
  }

  const selfOrigin = request.nextUrl.origin;
  const userAgent = request.headers.get('user-agent') || '';
  const now = Date.now();

  // Fire-and-forget processing; respond 204 immediately.
  void request
    .json()
    .then((raw: unknown) => {
      const entries = Array.isArray(raw) ? raw : [raw];
      for (const item of entries) {
        if (!item || typeof item !== 'object') continue;
        const obj = item as Record<string, unknown>;
        const report = (obj['csp-report'] && typeof obj['csp-report'] === 'object'
          ? obj['csp-report']
          : obj.body && typeof obj.body === 'object'
            ? obj.body
            : obj) as Record<string, unknown>;

        const directive = String(report['effective-directive'] ?? report.effectiveDirective ?? '');
        const blocked = String(report['blocked-uri'] ?? report.blockedURL ?? '');
        const docUri = String(report['document-uri'] ?? report.documentURL ?? '');
        const key = `${directive}|${originOf(blocked)}|${docUri.split('?')[0]}`;
        const classification = classifyReport(
          {
            'effective-directive': directive,
            'blocked-uri': blocked,
            'source-file': report['source-file'] ?? report.sourceFile,
          },
          userAgent,
          selfOrigin,
        );
        recordSummary(key, classification, now);
      }
    })
    .catch(() => {
      // Malformed report payloads must never block or fail the collector.
    });

  return new NextResponse(null, { status: 204 });
}
