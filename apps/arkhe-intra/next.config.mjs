const enterpriseOrigin = (
  process.env.NEXT_PUBLIC_ARKHE_ENTERPRISE_URL ||
  process.env.ARKHE_ENTERPRISE_ORIGIN ||
  'http://127.0.0.1:3004'
).replace(/\/$/, '');

const govtechOrigin = (
  process.env.NEXT_PUBLIC_ARKHE_GOVTECH_URL ||
  process.env.ARKHE_GOVTECH_ORIGIN ||
  'http://127.0.0.1:3012'
).replace(/\/$/, '');

export default {
  output: 'standalone',
  serverExternalPackages: ['node:sqlite'],
  transpilePackages: ['@arkhe/ui'],
  poweredByHeader: false,
  experimental: { cpus: 2 },
  async redirects() {
    return [
      { source: '/enterprise', destination: `${enterpriseOrigin}/`, permanent: false },
      { source: '/enterprise/:path*', destination: `${enterpriseOrigin}/:path*`, permanent: false },
      { source: '/govtech', destination: `${govtechOrigin}/`, permanent: false },
      { source: '/govtech/offline.html', destination: `${govtechOrigin}/govtech/offline.html`, permanent: false },
      { source: '/govtech/:path*', destination: `${govtechOrigin}/:path*`, permanent: false },
    ];
  },
  async headers() {
    return [
      {
        source: '/:path*',
        headers: [
          { key: 'X-Content-Type-Options', value: 'nosniff' },
          { key: 'Referrer-Policy', value: 'no-referrer' },
          { key: 'X-Frame-Options', value: 'DENY' },
          { key: 'Reporting-Endpoints', value: 'csp-endpoint="/api/csp-report"' },
          {
            key: 'Content-Security-Policy',
            value: `default-src 'self'; script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval' 'report-sample'${process.env.NODE_ENV === 'development' ? " 'unsafe-eval'" : ''}; script-src-attr 'none'; object-src 'none'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; report-to csp-endpoint; report-uri /api/csp-report`,
          },
          {
            key: 'Content-Security-Policy-Report-Only',
            value: "require-trusted-types-for 'script'; trusted-types default nextjs nextjs#bundler; report-to csp-endpoint; report-uri /api/csp-report",
          },
        ],
      },
    ];
  },
};
