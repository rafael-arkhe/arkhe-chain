import type { MetadataRoute } from 'next';

const BASE_URL = (
  process.env.ARKHE_GOVTECH_ORIGIN ||
  process.env.NEXT_PUBLIC_ARKHE_GOVTECH_URL ||
  'https://govtech.arkhe.chain'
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
