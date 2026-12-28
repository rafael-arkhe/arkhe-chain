export default {
  output: 'standalone',
  productionBrowserSourceMaps: false,
  serverExternalPackages: ['node:sqlite'],
  transpilePackages: ['@arkhe/ui'],
  poweredByHeader: false,
  productionBrowserSourceMaps: false,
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
        ],
      },
    ];
  },
};
