import type { MetadataRoute } from 'next';

export default function manifest(): MetadataRoute.Manifest {
  return {
    name: 'Arkhe-Intra · Governança verificável',
    short_name: 'Arkhe-Intra',
    description: 'Documentos, assinaturas e evidências em um espaço de trabalho verificável.',
    start_url: '/',
    scope: '/',
    display: 'standalone',
    lang: 'pt-BR',
    background_color: '#f8fafc',
    theme_color: '#1e40af',
    icons: [
      {
        src: '/icon.svg',
        sizes: 'any',
        type: 'image/svg+xml',
      },
    ],
  };
}
