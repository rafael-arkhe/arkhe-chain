import type { MetadataRoute } from 'next';

const BASE_URL = (
  process.env.ARKHE_INTRA_ORIGIN ||
  process.env.NEXT_PUBLIC_ARKHE_CORE_URL ||
  'https://intra.arkhe.chain'
).replace(/\/$/, '');

export default function sitemap(): MetadataRoute.Sitemap {
  return [
    { url: `${BASE_URL}/`, changeFrequency: 'weekly', priority: 1 },
    { url: `${BASE_URL}/arkhe-chain`, changeFrequency: 'weekly', priority: 0.95 },
    { url: `${BASE_URL}/faturamento`, changeFrequency: 'weekly', priority: 0.85 },
    { url: `${BASE_URL}/registro`, changeFrequency: 'weekly', priority: 0.85 },
    { url: `${BASE_URL}/documentos`, changeFrequency: 'daily', priority: 0.8 },
    { url: `${BASE_URL}/juridico`, changeFrequency: 'weekly', priority: 0.7 },
    { url: `${BASE_URL}/verificar`, changeFrequency: 'weekly', priority: 0.9 },
    { url: `${BASE_URL}/verificar/e02`, changeFrequency: 'weekly', priority: 0.7 },
    { url: `${BASE_URL}/verificar/solana-swap`, changeFrequency: 'weekly', priority: 0.7 },
    { url: `${BASE_URL}/usf`, changeFrequency: 'weekly', priority: 0.8 },
    { url: `${BASE_URL}/login`, changeFrequency: 'monthly', priority: 0.5 },
  ];
}
