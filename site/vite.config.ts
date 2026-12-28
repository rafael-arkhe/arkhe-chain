import path from 'node:path';
import tailwindcss from '@tailwindcss/vite';
import react from '@vitejs/plugin-react';
import { createServer, defineConfig, type HtmlTagDescriptor, type Plugin } from 'vite';

const ROOT_PLACEHOLDER = '<div id="root"></div>';

function siteVerificationMetaPlugin(): Plugin {
  return {
    name: 'arkhe-site-verification-meta',
    transformIndexHtml() {
      const tags: HtmlTagDescriptor[] = [];
      const googleToken =
        process.env.VITE_GOOGLE_SITE_VERIFICATION?.trim() ||
        process.env.GOOGLE_SITE_VERIFICATION?.trim();
      const bingToken =
        process.env.VITE_BING_SITE_VERIFICATION?.trim() ||
        process.env.BING_SITE_VERIFICATION?.trim();

      if (googleToken) {
        tags.push({
          tag: 'meta',
          attrs: { name: 'google-site-verification', content: googleToken },
          injectTo: 'head',
        });
      }
      if (bingToken) {
        tags.push({
          tag: 'meta',
          attrs: { name: 'msvalidate.01', content: bingToken },
          injectTo: 'head',
        });
      }
      return tags;
    },
  };
}

function siteBuildPrerenderPlugin(): Plugin {
  return {
    name: 'arkhe-site-build-prerender',
    apply: 'build',
    async transformIndexHtml(html) {
      if (!html.includes(ROOT_PLACEHOLDER)) {
        throw new Error(
          `Placeholder SSR obrigatório ausente em site/index.html: ${ROOT_PLACEHOLDER}`,
        );
      }
      const ssrServer = await createServer({
        configFile: false,
        root: import.meta.dirname,
        logLevel: 'error',
        appType: 'custom',
        server: { middlewareMode: true, hmr: false },
        plugins: [react()],
        resolve: {
          alias: {
            '@': path.resolve(import.meta.dirname, './src'),
          },
        },
      });
      try {
        const entry = (await ssrServer.ssrLoadModule('/src/entry-server.tsx')) as {
          render?: () => string;
        };
        if (typeof entry.render !== 'function') {
          throw new Error('site/src/entry-server.tsx deve exportar render(): string');
        }
        const rendered = entry.render().trim();
        if (!rendered) {
          throw new Error('Pré-renderização SSR de site/ produziu HTML vazio.');
        }
        return html.replace(ROOT_PLACEHOLDER, `<div id="root">${rendered}</div>`);
      } finally {
        await ssrServer.close();
      }
    },
  };
}

export default defineConfig({
  base: '/arkhe-chain/',
  plugins: [react(), tailwindcss(), siteVerificationMetaPlugin(), siteBuildPrerenderPlugin()],
  resolve: {
    alias: {
      '@': path.resolve(import.meta.dirname, './src'),
      '@arkhe/tokens/tokens.css': path.resolve(
        import.meta.dirname,
        '../packages/tokens/dist/tokens.css',
      ),
    },
  },
  build: {
    assetsInlineLimit: 0,
  },
});
