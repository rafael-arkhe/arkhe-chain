import type { MetadataRoute } from 'next';

const BASE_URL = (
  process.env.ARKHE_ENTERPRISE_ORIGIN ||
  process.env.NEXT_PUBLIC_ARKHE_ENTERPRISE_URL ||
  'https://enterprise.arkhe.chain'
).replace(/\/$/, '');

export default function robots(): MetadataRoute.Robots {
  return {
    rules: [
      {
        userAgent: '*',
        allow: '/',
        disallow: ['/api/'],
      },
    ],
    sitemap: `${BASE_URL}/sitemap.xml`,
  };
}
