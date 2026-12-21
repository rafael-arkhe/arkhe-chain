import type { MetadataRoute } from 'next';

const BASE_URL = (
  process.env.ARKHE_INTRA_ORIGIN ||
  process.env.NEXT_PUBLIC_ARKHE_CORE_URL ||
  'https://intra.arkhe.chain'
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
