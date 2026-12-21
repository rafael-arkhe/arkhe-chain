import type { MetadataRoute } from 'next';

const BASE_URL = (
  process.env.ARKHE_GOVTECH_ORIGIN ||
  process.env.NEXT_PUBLIC_ARKHE_GOVTECH_URL ||
  'https://govtech.arkhe.chain'
).replace(/\/$/, '');

export default function sitemap(): MetadataRoute.Sitemap {
  return [
    { url: `${BASE_URL}/`, changeFrequency: 'weekly', priority: 1 },
  ];
}
