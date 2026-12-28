import type { MetadataRoute } from 'next';

/**
 * Manifesto PWA oficial do Arkhe-Intra (`MetadataRoute.Manifest`).
 * Cores alinhadas aos tokens canônicos `@arkhe/tokens`:
 * - `background_color`: `#fafafa` (`palette.neutral.50` / `--surface` light)
 * - `theme_color`: `#004ac6` (`palette.surface.core-accent`)
 */
export default function manifest(): MetadataRoute.Manifest {
  return {
    name: 'Arkhe-Intra · Governança Verificável',
    short_name: 'Arkhe-Intra',
    description: 'Documentos, assinaturas e evidências em um workplace verificável.',
    start_url: '/',
    scope: '/',
    display: 'standalone',
    lang: 'pt-BR',
    background_color: '#fafafa',
    theme_color: '#004ac6',
    icons: [
      {
        src: '/icons/icon-192x192.png',
        sizes: '192x192',
        type: 'image/png',
        purpose: 'any',
      },
      {
        src: '/icons/icon-512x512.png',
        sizes: '512x512',
        type: 'image/png',
        purpose: 'any',
      },
      {
        src: '/icons/icon-maskable-512x512.png',
        sizes: '512x512',
        type: 'image/png',
        purpose: 'maskable',
      },
      {
        src: '/icons/icon.svg',
        sizes: 'any',
        type: 'image/svg+xml',
        purpose: 'any',
      },
    ],
  };
}
