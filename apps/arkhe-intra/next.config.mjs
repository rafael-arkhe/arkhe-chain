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
  productionBrowserSourceMaps: false,
  serverExternalPackages: ['node:sqlite'],
  transpilePackages: ['@arkhe/ui'],
  poweredByHeader: false,
  productionBrowserSourceMaps: false,
  experimental: { cpus: 2 },
  webpack(config, { dev }) {
    if (dev && typeof config.devtool === 'string' && config.devtool.includes('eval')) {
      config.devtool = 'cheap-module-source-map';
    }
    return config;
  },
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
        ],
      },
      {
        source: '/offline/:path*',
        headers: [
          {
            key: 'Content-Security-Policy',
            value: "default-src 'self'; script-src 'self' 'wasm-unsafe-eval' 'report-sample'; script-src-attr 'none'; object-src 'none'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; require-trusted-types-for 'script'; trusted-types nextjs nextjs#bundler app-html; report-to csp-endpoint; report-uri /api/csp-report",
          },
        ],
      },
      {
        source: '/verifier/:path*',
        headers: [
          {
            key: 'Content-Security-Policy',
            value: "default-src 'self'; script-src 'self' 'wasm-unsafe-eval' 'report-sample'; script-src-attr 'none'; object-src 'none'; style-src 'self'; img-src 'self' data:; connect-src 'none'; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'; require-trusted-types-for 'script'; trusted-types nextjs nextjs#bundler app-html; report-to csp-endpoint; report-uri /api/csp-report",
          },
        ],
      },
      {
        source: '/sw.js',
        headers: [
          { key: 'Cache-Control', value: 'no-cache, no-store, must-revalidate' },
          { key: 'Service-Worker-Allowed', value: '/' },
          {
            key: 'Content-Security-Policy',
            value: "default-src 'self'; script-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'",
          },
        ],
      },
    ];
  },
};
