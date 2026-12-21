import type { MetadataRoute } from 'next';

const BASE_URL = (
  process.env.ARKHE_ENTERPRISE_ORIGIN ||
  process.env.NEXT_PUBLIC_ARKHE_ENTERPRISE_URL ||
  'https://enterprise.arkhe.chain'
).replace(/\/$/, '');

export default function sitemap(): MetadataRoute.Sitemap {
  return [
    { url: `${BASE_URL}/`, changeFrequency: 'weekly', priority: 1 },
    { url: `${BASE_URL}/onboarding`, changeFrequency: 'monthly', priority: 0.7 },
    { url: `${BASE_URL}/perfis`, changeFrequency: 'monthly', priority: 0.7 },
  ];
}
