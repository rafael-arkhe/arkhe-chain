#!/usr/bin/env node
/**
 * Verificador determinístico e fail-closed de SEO on-page para todos os apps web do monorepo.
 *
 * Cobre:
 * - Apps HTML/SPA/Angular SSR: `site/`, `apps/melodic-lab/`, `apps/preflight/`
 * - Apps Next.js: `apps/arkhe-intra/`, `apps/arkhe-enterprise/`, `apps/arkhe-govtech/`
 *
 * Regras verificadas:
 * - `<html lang="pt-BR">`
 * - `<title>` presente e <= 60 caracteres (incluindo expansão de template no Next.js)
 * - `description` presente e entre 30 e 160 caracteres
 * - `canonical`, OpenGraph (`og:*`) e Twitter Cards (`twitter:card`)
 * - JSON-LD válido (`@context: "https://schema.org"`, `@type`, `name`, `url` https, `inLanguage: "pt-BR"`)
 *   - HTML apps: bloco estático `<script type="application/ld+json">`
 *   - Next.js apps: componente Server-only `<StaticJsonLd>` em `app/layout.tsx` + `components/static-json-ld.tsx`
 * - `robots.txt`/`robots.ts` e `sitemap.xml`/`sitemap.ts`
 * - Cobertura de `metadata` para todas as rotas declaradas em `app/sitemap.ts` (via `page.tsx` ou `layout.tsx`)
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
export const DEFAULT_ROOT_DIR = path.resolve(__dirname, '..');

export const MAX_TITLE_LENGTH = 60;
export const MIN_DESCRIPTION_LENGTH = 30;
export const MAX_DESCRIPTION_LENGTH = 160;

function extractMetaContent(html, attrName, attrValue) {
  const escaped = attrValue.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const re1 = new RegExp(
    `<meta\\b[^>]*\\b${attrName}=["']${escaped}["'][^>]*\\bcontent=["']([^"']*)["'][^>]*>`,
    'i',
  );
  const re2 = new RegExp(
    `<meta\\b[^>]*\\bcontent=["']([^"']*)["'][^>]*\\b${attrName}=["']${escaped}["'][^>]*>`,
    'i',
  );
  const m = html.match(re1) || html.match(re2);
  return m ? m[1].trim() : null;
}

function validateJsonLdPayload(rawJson, appName, sourceLabel, violations) {
  let parsed;
  try {
    parsed = JSON.parse(rawJson);
  } catch (err) {
    violations.push({
      app: appName,
      file: sourceLabel,
      code: 'SEO_INVALID_JSONLD_SYNTAX',
      message: `JSON-LD inválido: ${err instanceof Error ? err.message : String(err)}`,
    });
    return;
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    violations.push({
      app: appName,
      file: sourceLabel,
      code: 'SEO_INVALID_JSONLD_ROOT',
      message: 'JSON-LD deve ser um objeto JSON.',
    });
    return;
  }

  if (parsed['@context'] !== 'https://schema.org') {
    violations.push({
      app: appName,
      file: sourceLabel,
      code: 'SEO_INVALID_JSONLD_CONTEXT',
      message: `JSON-LD deve declarar "@context": "https://schema.org" (atual: ${String(parsed['@context'])})`,
    });
  }
  if (typeof parsed['@type'] !== 'string' || parsed['@type'].trim().length === 0) {
    violations.push({
      app: appName,
      file: sourceLabel,
      code: 'SEO_MISSING_JSONLD_TYPE',
      message: 'JSON-LD deve declarar "@type" não vazio.',
    });
  }
  if (typeof parsed.name !== 'string' || parsed.name.trim().length === 0) {
    violations.push({
      app: appName,
      file: sourceLabel,
      code: 'SEO_MISSING_JSONLD_NAME',
      message: 'JSON-LD deve declarar "name" não vazio.',
    });
  }
  if (typeof parsed.url !== 'string' || !/^https:\/\/[^\s]+$/i.test(parsed.url)) {
    violations.push({
      app: appName,
      file: sourceLabel,
      code: 'SEO_INVALID_JSONLD_URL',
      message: `JSON-LD deve declarar "url" com esquema https:// (atual: ${String(parsed.url)})`,
    });
  }
  if (parsed.inLanguage !== 'pt-BR') {
    violations.push({
      app: appName,
      file: sourceLabel,
      code: 'SEO_INVALID_JSONLD_LANGUAGE',
      message: `JSON-LD deve declarar "inLanguage": "pt-BR" (atual: ${String(parsed.inLanguage)})`,
    });
  }
}

export function checkHtmlApp({ name, indexHtmlPath, robotsPath, sitemapPath, rootDir = DEFAULT_ROOT_DIR }) {
  const violations = [];
  const relIndex = path.relative(rootDir, indexHtmlPath).replace(/\\/g, '/');
  const relRobots = path.relative(rootDir, robotsPath).replace(/\\/g, '/');
  const relSitemap = path.relative(rootDir, sitemapPath).replace(/\\/g, '/');

  if (!fs.existsSync(indexHtmlPath)) {
    violations.push({ app: name, file: relIndex, code: 'SEO_MISSING_INDEX_HTML', message: 'index.html ausente.' });
    return { app: name, type: 'html', ok: false, violations };
  }

  const html = fs.readFileSync(indexHtmlPath, 'utf8');

  if (!/<html\b[^>]*\blang=["']pt-BR["']/i.test(html)) {
    violations.push({ app: name, file: relIndex, code: 'SEO_MISSING_LANG_PT_BR', message: '<html lang="pt-BR"> ausente.' });
  }
  if (!/<meta\b[^>]*\bcharset=["']?utf-8["']?/i.test(html)) {
    violations.push({ app: name, file: relIndex, code: 'SEO_MISSING_CHARSET', message: '<meta charset="utf-8"> ausente.' });
  }
  if (!/<meta\b[^>]*\bname=["']viewport["']/i.test(html)) {
    violations.push({ app: name, file: relIndex, code: 'SEO_MISSING_VIEWPORT', message: '<meta name="viewport"> ausente.' });
  }

  const titleMatch = html.match(/<title>([^<]+)<\/title>/i);
  const title = titleMatch ? titleMatch[1].trim() : '';
  if (!title) {
    violations.push({ app: name, file: relIndex, code: 'SEO_MISSING_TITLE', message: 'Tag <title> ausente ou vazia.' });
  } else if (title.length > MAX_TITLE_LENGTH) {
    violations.push({
      app: name,
      file: relIndex,
      code: 'SEO_TITLE_TOO_LONG',
      message: `<title> possui ${title.length} caracteres (máximo ${MAX_TITLE_LENGTH}): "${title}"`,
    });
  }

  const description = extractMetaContent(html, 'name', 'description');
  if (!description) {
    violations.push({
      app: name,
      file: relIndex,
      code: 'SEO_MISSING_DESCRIPTION',
      message: '<meta name="description"> ausente ou vazia.',
    });
  } else if (description.length < MIN_DESCRIPTION_LENGTH || description.length > MAX_DESCRIPTION_LENGTH) {
    violations.push({
      app: name,
      file: relIndex,
      code: 'SEO_DESCRIPTION_LENGTH',
      message: `<meta name="description"> possui ${description.length} caracteres (esperado entre ${MIN_DESCRIPTION_LENGTH} e ${MAX_DESCRIPTION_LENGTH}).`,
    });
  }

  if (!/<link\b[^>]*\brel=["']canonical["'][^>]*\bhref=["']https:\/\/[^"']+["'][^>]*>/i.test(html)) {
    violations.push({
      app: name,
      file: relIndex,
      code: 'SEO_MISSING_CANONICAL',
      message: '<link rel="canonical" href="https://..."> ausente.',
    });
  }

  for (const prop of ['og:title', 'og:description', 'og:type']) {
    if (!extractMetaContent(html, 'property', prop)) {
      violations.push({
        app: name,
        file: relIndex,
        code: 'SEO_MISSING_OPENGRAPH',
        message: `<meta property="${prop}"> ausente.`,
      });
    }
  }
  if (!extractMetaContent(html, 'name', 'twitter:card')) {
    violations.push({
      app: name,
      file: relIndex,
      code: 'SEO_MISSING_TWITTER_CARD',
      message: '<meta name="twitter:card"> ausente.',
    });
  }

  const jsonLdMatch = html.match(/<script\b[^>]*\btype=["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/i);
  if (!jsonLdMatch) {
    violations.push({
      app: name,
      file: relIndex,
      code: 'SEO_MISSING_JSONLD',
      message: 'Bloco <script type="application/ld+json"> ausente.',
    });
  } else {
    validateJsonLdPayload(jsonLdMatch[1], name, relIndex, violations);
  }

  if (!fs.existsSync(robotsPath)) {
    violations.push({ app: name, file: relRobots, code: 'SEO_MISSING_ROBOTS', message: 'robots.txt ausente.' });
  } else {
    const robots = fs.readFileSync(robotsPath, 'utf8');
    if (!/User-agent:/i.test(robots) || !/^\s*Sitemap:\s*https?:\/\/\S+/im.test(robots)) {
      violations.push({
        app: name,
        file: relRobots,
        code: 'SEO_INVALID_ROBOTS',
        message: 'robots.txt deve declarar User-agent e Sitemap.',
      });
    }
  }

  if (!fs.existsSync(sitemapPath)) {
    violations.push({ app: name, file: relSitemap, code: 'SEO_MISSING_SITEMAP', message: 'sitemap.xml ausente.' });
  } else {
    const sitemap = fs.readFileSync(sitemapPath, 'utf8');
    if (!/<urlset\b/i.test(sitemap) || !/<loc>https?:\/\/[^<]+<\/loc>/i.test(sitemap)) {
      violations.push({
        app: name,
        file: relSitemap,
        code: 'SEO_INVALID_SITEMAP',
        message: 'sitemap.xml deve declarar <urlset> e ao menos um <loc> https://.',
      });
    }
  }

  return { app: name, type: 'html', ok: violations.length === 0, violations };
}

function extractStringProp(source, propName) {
  const re = new RegExp(`\\b${propName}\\s*:\\s*(?:'([^'\\n]+)'|"([^"\\n]+)")`, 'm');
  const m = source.match(re);
  return m ? (m[1] ?? m[2] ?? '').trim() : null;
}

function extractMetadataBlock(source) {
  const m = source.match(/export\s+const\s+metadata(?:\s*:\s*Metadata)?\s*=\s*\{([\s\S]*?)\n\};/);
  return m ? m[1] : null;
}

function extractSitemapRoutes(sitemapSrc) {
  const routes = [];
  for (const m of sitemapSrc.matchAll(/url\s*:\s*`\$\{[^}]+\}(\/[^`]*)`/g)) {
    const route = m[1].trim();
    if (!routes.includes(route)) routes.push(route);
  }
  return routes;
}

export function checkNextApp({ name, appDir, rootDir = DEFAULT_ROOT_DIR }) {
  const violations = [];
  const layoutPath = path.join(appDir, 'app', 'layout.tsx');
  const robotsPath = path.join(appDir, 'app', 'robots.ts');
  const sitemapPath = path.join(appDir, 'app', 'sitemap.ts');
  const staticJsonLdPath = path.join(appDir, 'components', 'static-json-ld.tsx');

  const relPath = (p) => path.relative(rootDir, p).replace(/\\/g, '/');

  if (!fs.existsSync(layoutPath)) {
    violations.push({ app: name, file: relPath(layoutPath), code: 'SEO_MISSING_LAYOUT', message: 'app/layout.tsx ausente.' });
    return { app: name, type: 'nextjs', ok: false, violations };
  }

  const layoutSrc = fs.readFileSync(layoutPath, 'utf8');
  const layoutRel = relPath(layoutPath);

  if (!/<html\b[^>]*\blang=["']pt-BR["']/i.test(layoutSrc)) {
    violations.push({ app: name, file: layoutRel, code: 'SEO_MISSING_LANG_PT_BR', message: '<html lang="pt-BR"> ausente.' });
  }

  const metadataBlock = extractMetadataBlock(layoutSrc);
  let titleTemplate = null;
  if (!metadataBlock) {
    violations.push({ app: name, file: layoutRel, code: 'SEO_MISSING_METADATA', message: 'export const metadata ausente em app/layout.tsx.' });
  } else {
    if (!/\bmetadataBase\s*:/.test(metadataBlock)) {
      violations.push({ app: name, file: layoutRel, code: 'SEO_MISSING_METADATA_BASE', message: 'metadataBase ausente em app/layout.tsx.' });
    }
    if (!/\bcanonical\s*:/.test(metadataBlock)) {
      violations.push({ app: name, file: layoutRel, code: 'SEO_MISSING_CANONICAL', message: 'alternates.canonical ausente em app/layout.tsx.' });
    }
    if (!/\bopenGraph\s*:/.test(metadataBlock)) {
      violations.push({ app: name, file: layoutRel, code: 'SEO_MISSING_OPENGRAPH', message: 'openGraph ausente em app/layout.tsx.' });
    }
    if (!/\btwitter\s*:/.test(metadataBlock)) {
      violations.push({ app: name, file: layoutRel, code: 'SEO_MISSING_TWITTER_CARD', message: 'twitter ausente em app/layout.tsx.' });
    }

    const defaultTitleMatch = metadataBlock.match(/\bdefault\s*:\s*(?:'([^']+)'|"([^"]+)")/);
    const directTitle = extractStringProp(metadataBlock, 'title');
    const rootTitle = defaultTitleMatch ? (defaultTitleMatch[1] ?? defaultTitleMatch[2]).trim() : directTitle;
    if (!rootTitle) {
      violations.push({ app: name, file: layoutRel, code: 'SEO_MISSING_TITLE', message: 'title ausente em app/layout.tsx.' });
    } else if (rootTitle.length > MAX_TITLE_LENGTH) {
      violations.push({
        app: name,
        file: layoutRel,
        code: 'SEO_TITLE_TOO_LONG',
        message: `title padrão possui ${rootTitle.length} caracteres (máximo ${MAX_TITLE_LENGTH}): "${rootTitle}"`,
      });
    }

    const templateMatch = metadataBlock.match(/\btemplate\s*:\s*(?:'([^']+)'|"([^"]+)")/);
    titleTemplate = templateMatch ? (templateMatch[1] ?? templateMatch[2]).trim() : null;

    const rootDesc = extractStringProp(metadataBlock, 'description');
    if (!rootDesc) {
      violations.push({ app: name, file: layoutRel, code: 'SEO_MISSING_DESCRIPTION', message: 'description ausente em app/layout.tsx.' });
    } else if (rootDesc.length < MIN_DESCRIPTION_LENGTH || rootDesc.length > MAX_DESCRIPTION_LENGTH) {
      violations.push({
        app: name,
        file: layoutRel,
        code: 'SEO_DESCRIPTION_LENGTH',
        message: `description possui ${rootDesc.length} caracteres (esperado entre ${MIN_DESCRIPTION_LENGTH} e ${MAX_DESCRIPTION_LENGTH}).`,
      });
    }
  }

  // StaticJsonLd wiring in app/layout.tsx + Server-only component contract
  if (!/<StaticJsonLd\b[^>]*\bdata=\{\s*[A-Z][A-Z0-9_]*\s*\}\s*\/>/.test(layoutSrc)) {
    violations.push({
      app: name,
      file: layoutRel,
      code: 'SEO_MISSING_STATIC_JSONLD',
      message: 'app/layout.tsx deve renderizar <StaticJsonLd data={CONSTANTE_ESTATICA} />.',
    });
  }
  if (
    !layoutSrc.includes("'@context': 'https://schema.org'") &&
    !layoutSrc.includes('"@context": "https://schema.org"')
  ) {
    violations.push({
      app: name,
      file: layoutRel,
      code: 'SEO_INVALID_JSONLD_CONTEXT',
      message: "app/layout.tsx deve declarar '@context': 'https://schema.org' no objeto JSON-LD estático.",
    });
  }
  if (!layoutSrc.includes("inLanguage: 'pt-BR'") && !layoutSrc.includes('"inLanguage": "pt-BR"')) {
    violations.push({
      app: name,
      file: layoutRel,
      code: 'SEO_INVALID_JSONLD_LANGUAGE',
      message: "app/layout.tsx deve declarar inLanguage: 'pt-BR' no objeto JSON-LD estático.",
    });
  }

  if (!fs.existsSync(staticJsonLdPath)) {
    violations.push({
      app: name,
      file: relPath(staticJsonLdPath),
      code: 'SEO_MISSING_STATIC_JSONLD_COMPONENT',
      message: 'components/static-json-ld.tsx ausente.',
    });
  } else {
    const compSrc = fs.readFileSync(staticJsonLdPath, 'utf8');
    if (/^\s*['"]use client['"]\s*;?/m.test(compSrc)) {
      violations.push({
        app: name,
        file: relPath(staticJsonLdPath),
        code: 'SEO_JSONLD_NOT_SERVER_ONLY',
        message: 'components/static-json-ld.tsx não pode declarar "use client".',
      });
    }
    if (!/typeof\s+window\s*!==\s*['"]undefined['"]/.test(compSrc)) {
      violations.push({
        app: name,
        file: relPath(staticJsonLdPath),
        code: 'SEO_JSONLD_MISSING_SERVER_GUARD',
        message: 'components/static-json-ld.tsx deve conter guard server-only (typeof window !== "undefined").',
      });
    }
  }

  if (!fs.existsSync(robotsPath)) {
    violations.push({ app: name, file: relPath(robotsPath), code: 'SEO_MISSING_ROBOTS', message: 'app/robots.ts ausente.' });
  }
  if (!fs.existsSync(sitemapPath)) {
    violations.push({ app: name, file: relPath(sitemapPath), code: 'SEO_MISSING_SITEMAP', message: 'app/sitemap.ts ausente.' });
  } else {
    const sitemapSrc = fs.readFileSync(sitemapPath, 'utf8');
    const routes = extractSitemapRoutes(sitemapSrc);
    if (routes.length === 0) {
      violations.push({
        app: name,
        file: relPath(sitemapPath),
        code: 'SEO_EMPTY_SITEMAP',
        message: 'app/sitemap.ts não declarou rotas.',
      });
    }

    for (const route of routes) {
      if (route === '/') continue;
      const routeRelDir = route.replace(/^\//, '');
      const pageFile = path.join(appDir, 'app', ...routeRelDir.split('/'), 'page.tsx');
      const routeLayoutFile = path.join(appDir, 'app', ...routeRelDir.split('/'), 'layout.tsx');

      const candidates = [pageFile, routeLayoutFile].filter((f) => fs.existsSync(f));
      if (candidates.length === 0) {
        violations.push({
          app: name,
          file: relPath(pageFile),
          code: 'SEO_SITEMAP_ROUTE_MISSING',
          message: `Rota "${route}" listada em sitemap.ts não possui page.tsx nem layout.tsx.`,
        });
        continue;
      }

      const metaCarrier = candidates.find((f) => {
        const src = fs.readFileSync(f, 'utf8');
        return /export\s+(?:const\s+metadata\b|async\s+function\s+generateMetadata\b)/.test(src);
      });

      if (!metaCarrier) {
        violations.push({
          app: name,
          file: relPath(candidates[0]),
          code: 'SEO_SITEMAP_ROUTE_MISSING_METADATA',
          message: `Rota "${route}" listada em sitemap.ts não exporta metadata em page.tsx nem em layout.tsx.`,
        });
        continue;
      }

      const carrierSrc = fs.readFileSync(metaCarrier, 'utf8');
      const carrierRel = relPath(metaCarrier);
      const routeMeta = extractMetadataBlock(carrierSrc);
      if (routeMeta) {
        const routeTitle = extractStringProp(routeMeta, 'title');
        if (!routeTitle) {
          violations.push({
            app: name,
            file: carrierRel,
            code: 'SEO_ROUTE_MISSING_TITLE',
            message: `Rota "${route}" deve declarar title em metadata.`,
          });
        } else {
          const renderedTitle =
            titleTemplate && titleTemplate.includes('%s')
              ? titleTemplate.replace('%s', routeTitle)
              : routeTitle;
          if (renderedTitle.length > MAX_TITLE_LENGTH) {
            violations.push({
              app: name,
              file: carrierRel,
              code: 'SEO_ROUTE_TITLE_TOO_LONG',
              message: `Título renderizado de "${route}" possui ${renderedTitle.length} caracteres (máximo ${MAX_TITLE_LENGTH}): "${renderedTitle}"`,
            });
          }
        }

        const routeDesc = extractStringProp(routeMeta, 'description');
        if (!routeDesc) {
          violations.push({
            app: name,
            file: carrierRel,
            code: 'SEO_ROUTE_MISSING_DESCRIPTION',
            message: `Rota "${route}" deve declarar description em metadata.`,
          });
        } else if (routeDesc.length < MIN_DESCRIPTION_LENGTH || routeDesc.length > MAX_DESCRIPTION_LENGTH) {
          violations.push({
            app: name,
            file: carrierRel,
            code: 'SEO_ROUTE_DESCRIPTION_LENGTH',
            message: `description de "${route}" possui ${routeDesc.length} caracteres (esperado entre ${MIN_DESCRIPTION_LENGTH} e ${MAX_DESCRIPTION_LENGTH}).`,
          });
        }

        if (!/\bcanonical\s*:/.test(routeMeta)) {
          violations.push({
            app: name,
            file: carrierRel,
            code: 'SEO_ROUTE_MISSING_CANONICAL',
            message: `Rota "${route}" deve declarar alternates.canonical em metadata.`,
          });
        }
      }
    }
  }

  return { app: name, type: 'nextjs', ok: violations.length === 0, violations };
}

export function auditSeoOnPage(rootDir = DEFAULT_ROOT_DIR) {
  const htmlTargets = [
    {
      name: 'site',
      indexHtmlPath: path.join(rootDir, 'site', 'index.html'),
      robotsPath: path.join(rootDir, 'site', 'public', 'robots.txt'),
      sitemapPath: path.join(rootDir, 'site', 'public', 'sitemap.xml'),
    },
    {
      name: 'melodic-lab',
      indexHtmlPath: path.join(rootDir, 'apps', 'melodic-lab', 'src', 'index.html'),
      robotsPath: path.join(rootDir, 'apps', 'melodic-lab', 'public', 'robots.txt'),
      sitemapPath: path.join(rootDir, 'apps', 'melodic-lab', 'public', 'sitemap.xml'),
    },
    {
      name: 'preflight',
      indexHtmlPath: path.join(rootDir, 'apps', 'preflight', 'src', 'index.html'),
      robotsPath: path.join(rootDir, 'apps', 'preflight', 'public', 'robots.txt'),
      sitemapPath: path.join(rootDir, 'apps', 'preflight', 'public', 'sitemap.xml'),
    },
  ];

  const nextTargets = [
    { name: 'arkhe-intra', appDir: path.join(rootDir, 'apps', 'arkhe-intra') },
    { name: 'arkhe-enterprise', appDir: path.join(rootDir, 'apps', 'arkhe-enterprise') },
    { name: 'arkhe-govtech', appDir: path.join(rootDir, 'apps', 'arkhe-govtech') },
  ];

  const apps = [
    ...htmlTargets.map((t) => checkHtmlApp({ ...t, rootDir })),
    ...nextTargets.map((t) => checkNextApp({ ...t, rootDir })),
  ];
  const violations = apps.flatMap((a) => a.violations);
  return {
    ok: violations.length === 0,
    appsChecked: apps.length,
    apps,
    violations,
  };
}

if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  const asJson = process.argv.includes('--json');
  const result = auditSeoOnPage(DEFAULT_ROOT_DIR);
  if (asJson) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    for (const app of result.apps) {
      const status = app.ok ? 'PASS' : 'FAIL';
      console.log(`[seo-onpage] ${status} ${app.app} (${app.type}) — ${app.violations.length} violações`);
      for (const v of app.violations) {
        console.error(`  - [${v.code}] ${v.file}: ${v.message}`);
      }
    }
  }
  if (!result.ok) {
    process.exit(1);
  }
}
