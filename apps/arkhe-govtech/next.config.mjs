export default {
  output: 'standalone',
  serverExternalPackages: ['node:sqlite'],
  transpilePackages: ['@arkhe/ui'],
  poweredByHeader: false,
  experimental: { cpus: 2, externalDir: true },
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
            key: 'Content-Security-Policy-Report-Only',
            value: "require-trusted-types-for 'script'; trusted-types nextjs nextjs#bundler; report-to csp-endpoint; report-uri /api/csp-report",
          },
        ],
      },
      {
        source: '/govtech/offline.html',
        headers: [
          { key: 'X-Content-Type-Options', value: 'nosniff' },
          { key: 'Referrer-Policy', value: 'no-referrer' },
          { key: 'X-Frame-Options', value: 'DENY' },
          {
            key: 'Content-Security-Policy',
            value: "default-src 'none'; script-src 'sha256-tTrtDPK6rVkWXP4uZc0oKJf0zy6vGTP9cQWUkVEpfAc='; script-src-attr 'none'; object-src 'none'; style-src 'unsafe-inline'; connect-src 'none'; img-src 'none'; font-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
          },
        ],
      },
    ];
  },
};
