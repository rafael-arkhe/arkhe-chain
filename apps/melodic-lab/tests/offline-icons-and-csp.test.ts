import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readdirSync, readFileSync, statSync} from 'node:fs';
import {join, resolve} from 'node:path';

const appRoot = resolve(import.meta.dirname, '..');
const srcRoot = join(appRoot, 'src');

function collectSourceFiles(dir: string): string[] {
  const results: string[] = [];
  for (const entry of readdirSync(dir)) {
    const fullPath = join(dir, entry);
    const stats = statSync(fullPath);
    if (stats.isDirectory()) {
      results.push(...collectSourceFiles(fullPath));
    } else if (
      (entry.endsWith('.html') || entry.endsWith('.ts')) &&
      !entry.endsWith('.spec.ts')
    ) {
      results.push(fullPath);
    }
  }
  return results;
}

function loadRegisteredIconKeys(registryFile: string): Set<string> {
  const source = readFileSync(registryFile, 'utf-8');
  const keys = new Set<string>();
  const matches = source.matchAll(/^\s+([a-z0-9_]+):\s*(?:\r?\n\s*)?(?:svg\(|['"]<svg\b)/gm);
  for (const match of matches) {
    keys.add(match[1]);
  }
  return keys;
}

test('index.html blocks external Google Fonts and Material Icons CDN links', () => {
  const indexHtml = readFileSync(join(srcRoot, 'index.html'), 'utf-8');
  assert.doesNotMatch(indexHtml, /fonts\.googleapis\.com/i);
  assert.doesNotMatch(indexHtml, /fonts\.gstatic\.com/i);
  assert.doesNotMatch(indexHtml, /Material\+Icons/i);
});

test('styles.css imports @arkhe/tokens and maps offline typography variables', () => {
  const stylesCss = readFileSync(join(srcRoot, 'styles.css'), 'utf-8');
  assert.match(stylesCss, /@import\s+["']@arkhe\/tokens\/tokens\.css["'];/);
  assert.match(stylesCss, /--font-sans:\s*var\(--arkhe-font-sans\)/);
  assert.match(stylesCss, /--font-mono:\s*var\(--arkhe-font-mono\)/);
});

function parseCspDirectives(header: string): Map<string, string[]> {
  const directives = new Map<string, string[]>();
  for (const part of header.split(';')) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const [name, ...values] = trimmed.split(/\s+/);
    directives.set(name.toLowerCase(), values);
  }
  return directives;
}

test('server.ts enforces Content-Security-Policy without unsafe-inline in script-src and rotates 32-hex nonce per request', async () => {
  const serverTs = readFileSync(join(srcRoot, 'server.ts'), 'utf-8');
  const securityHeadersTs = readFileSync(join(srcRoot, 'security-headers.ts'), 'utf-8');
  const appRoutesServerTs = readFileSync(join(srcRoot, 'app', 'app.routes.server.ts'), 'utf-8');
  const appConfigServerTs = readFileSync(join(srcRoot, 'app', 'app.config.server.ts'), 'utf-8');
  const {OFFLINE_CSP, securityHeadersMiddleware} = await import('../src/security-headers.ts');
  assert.match(serverTs, /securityHeadersMiddleware/);
  assert.match(serverTs, /cspNonce/);
  assert.match(securityHeadersTs, /Content-Security-Policy/);
  assert.match(
    appRoutesServerTs,
    /renderMode:\s*RenderMode\.Server\b/,
    'app.routes.server.ts deve usar RenderMode.Server para rotacionar CSP_NONCE por requisição',
  );
  if (appConfigServerTs.includes('CSP_NONCE')) {
    assert.doesNotMatch(
      appRoutesServerTs,
      /\bRenderMode\.Prerender\b/,
      'RenderMode.Prerender é proibido quando CSP_NONCE está configurado em app.config.server.ts',
    );
  }

  const staticDirectives = parseCspDirectives(OFFLINE_CSP);
  const staticScriptSrc = staticDirectives.get('script-src') ?? [];
  assert.ok(staticScriptSrc.includes("'self'"), 'OFFLINE_CSP script-src deve conter \'self\'');
  assert.ok(
    !staticScriptSrc.includes("'unsafe-inline'"),
    'OFFLINE_CSP script-src não deve conter \'unsafe-inline\'',
  );
  assert.deepEqual(staticDirectives.get('font-src'), ["'self'"]);
  assert.deepEqual(staticDirectives.get('script-src-attr'), ["'none'"]);
  assert.deepEqual(staticDirectives.get('object-src'), ["'none'"]);
  assert.deepEqual(staticDirectives.get('base-uri'), ["'none'"]);
  assert.deepEqual(staticDirectives.get('frame-ancestors'), ["'none'"]);

  const invokeMiddleware = () => {
    const headers = new Map<string, string>();
    const locals: Record<string, unknown> = {};
    let nextCalled = false;
    securityHeadersMiddleware(
      {} as never,
      {
        locals,
        setHeader(name: string, value: string) {
          headers.set(name.toLowerCase(), value);
        },
      } as never,
      () => {
        nextCalled = true;
      },
    );
    return {headers, locals, nextCalled};
  };

  const first = invokeMiddleware();
  const second = invokeMiddleware();

  assert.equal(first.nextCalled, true);
  assert.equal(second.nextCalled, true);

  for (const res of [first, second]) {
    assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(res.headers.get('cache-control'), 'no-store');
    assert.equal(res.headers.get('vary'), 'Cookie, Authorization');
    const csp = res.headers.get('content-security-policy');
    assert.ok(csp, 'Cabeçalho Content-Security-Policy obrigatório');
    const directives = parseCspDirectives(csp);
    const scriptSrc = directives.get('script-src') ?? [];
    assert.ok(scriptSrc.includes("'self'"), 'script-src deve conter \'self\'');
    assert.ok(
      !scriptSrc.includes("'unsafe-inline'"),
      'script-src não deve conter \'unsafe-inline\'',
    );
    assert.deepEqual(directives.get('script-src-attr'), ["'none'"]);
    assert.deepEqual(directives.get('object-src'), ["'none'"]);
    assert.deepEqual(directives.get('base-uri'), ["'none'"]);
    assert.deepEqual(directives.get('frame-ancestors'), ["'none'"]);
    assert.deepEqual(directives.get('font-src'), ["'self'"]);
  }

  const extractNonce = (csp: string): string => {
    const scriptSrc = parseCspDirectives(csp).get('script-src') ?? [];
    const nonceToken = scriptSrc.find((token) => /^'nonce-[0-9a-f]{32}'$/.test(token));
    assert.ok(nonceToken, `Esperado nonce 32-hex em script-src, obtido: ${scriptSrc.join(' ')}`);
    return nonceToken.slice("'nonce-".length, -1);
  };

  const nonce1 = extractNonce(first.headers.get('content-security-policy') ?? '');
  const nonce2 = extractNonce(second.headers.get('content-security-policy') ?? '');
  assert.match(nonce1, /^[0-9a-f]{32}$/);
  assert.match(nonce2, /^[0-9a-f]{32}$/);
  assert.notEqual(nonce1, nonce2, 'Cada requisição deve gerar um nonce CSP distinto');
  assert.equal(first.locals['cspNonce'], nonce1);
  assert.equal(second.locals['cspNonce'], nonce2);
});

test('security-headers.ts emite Content-Security-Policy-Report-Only com Trusted Types nomeadas sem allow-duplicates', async () => {
  const {securityHeadersMiddleware} = await import('../src/security-headers.ts');
  const headers = new Map<string, string>();
  securityHeadersMiddleware(
    {} as never,
    {
      locals: {},
      setHeader(name: string, value: string) {
        headers.set(name.toLowerCase(), value);
      },
    } as never,
    () => undefined,
  );

  const reportOnly = headers.get('content-security-policy-report-only');
  assert.ok(reportOnly, 'Cabeçalho Content-Security-Policy-Report-Only obrigatório');
  const directives = parseCspDirectives(reportOnly);
  assert.deepEqual(directives.get('require-trusted-types-for'), ["'script'"]);
  const trustedTypes = directives.get('trusted-types') ?? [];
  assert.deepEqual(trustedTypes, ['angular', 'angular#bundler', 'arkhe-worker']);
  assert.ok(
    !trustedTypes.includes("'allow-duplicates'") && !trustedTypes.includes('allow-duplicates'),
    'trusted-types não pode conter allow-duplicates',
  );
  assert.ok(
    !trustedTypes.includes("'trusted-types-eval'") && !trustedTypes.includes('trusted-types-eval'),
    'trusted-types não pode conter trusted-types-eval',
  );
});

test('Web Workers em Melodic Lab encapsulam URL com política TrustedScriptURL arkhe-worker (sem new Worker(new URL(...)) direto)', () => {
  const allSrcFiles = collectSourceFiles(srcRoot);
  const directWorkerPattern = /\bnew\s+Worker\s*\(\s*new\s+URL\s*\(/;
  for (const file of allSrcFiles) {
    const content = readFileSync(file, 'utf-8');
    assert.doesNotMatch(
      content,
      directWorkerPattern,
      `Chamada direta new Worker(new URL(...)) sem wrapper TrustedScriptURL encontrada em ${file}`,
    );
  }

  const mediaIngestionSource = readFileSync(
    join(srcRoot, 'app', 'services', 'media-ingestion.service.ts'),
    'utf-8',
  );
  assert.match(
    mediaIngestionSource,
    /\bcreateTrustedWorkerScriptUrl\s*\(/,
    'media-ingestion.service.ts deve encapsular a URL do Worker com createTrustedWorkerScriptUrl',
  );
});

test('all <mat-icon> usages in Melodic Lab use registered svgIcon names with zero ligatures', () => {
  const registered = loadRegisteredIconKeys(
    join(srcRoot, 'app', 'icons', 'melodic-lab-icons.ts'),
  );
  assert.ok(registered.size >= 54, `Expected >= 54 registered icons, got ${registered.size}`);

  const files = collectSourceFiles(join(srcRoot, 'app'));
  let matIconCount = 0;

  for (const file of files) {
    const content = readFileSync(file, 'utf-8');
    for (const match of content.matchAll(/<mat-icon\b([^>]*)>([\s\S]*?)<\/mat-icon>/g)) {
      matIconCount += 1;
      const attrs = match[1];
      const inner = match[2].trim();

      assert.equal(
        inner,
        '',
        `Found non-empty <mat-icon> ligature "${inner}" in ${file}`,
      );
      assert.match(
        attrs,
        /(\[svgIcon\]|svgIcon)=/,
        `Found <mat-icon> without svgIcon binding in ${file}`,
      );

      const staticMatch = attrs.match(/\bsvgIcon="([a-z0-9_]+)"/);
      if (staticMatch) {
        const iconName = staticMatch[1];
        assert.ok(
          registered.has(iconName),
          `Unregistered static svgIcon "${iconName}" in ${file}`,
        );
      }

      const dynamicMatch = attrs.match(/\[svgIcon\]="([^"]+)"/);
      if (dynamicMatch) {
        const expr = dynamicMatch[1];
        for (const ternaryMatch of expr.matchAll(/[?:]\s*'([a-z0-9_]+)'/g)) {
          const iconName = ternaryMatch[1];
          assert.ok(
            registered.has(iconName),
            `Unregistered dynamic svgIcon "${iconName}" in ${file}`,
          );
        }
      }
    }

    for (const leadingMatch of content.matchAll(/leadingIcon="([a-z0-9_]+)"/g)) {
      const iconName = leadingMatch[1];
      assert.ok(
        registered.has(iconName),
        `Unregistered leadingIcon "${iconName}" in ${file}`,
      );
    }
  }

  assert.ok(
    matIconCount >= 88,
    `Expected >= 88 <mat-icon> usages in Melodic Lab with zero unregistered ligatures, found ${matIconCount}`,
  );
});

test('bypassSecurityTrustHtml is restricted to static literal SVGs in melodic-lab-icons.ts', () => {
  const allowlistedIconsFile = join(srcRoot, 'app', 'icons', 'melodic-lab-icons.ts');
  const allSrcFiles = collectSourceFiles(srcRoot);

  for (const file of allSrcFiles) {
    const content = readFileSync(file, 'utf-8');
    if (content.includes('bypassSecurityTrustHtml')) {
      assert.equal(
        file,
        allowlistedIconsFile,
        `Unexpected bypassSecurityTrustHtml usage outside allowlisted icon module: ${file}`,
      );
    }
  }

  const iconsSource = readFileSync(allowlistedIconsFile, 'utf-8');
  assert.doesNotMatch(
    iconsSource,
    /\$\{/,
    'melodic-lab-icons.ts must not use template interpolation (${...}) for SVG literals',
  );

  const trustCalls = [...iconsSource.matchAll(/bypassSecurityTrustHtml\(([^)]+)\)/g)];
  assert.equal(trustCalls.length, 1, 'Expected exactly one bypassSecurityTrustHtml call in melodic-lab-icons.ts');
  assert.equal(trustCalls[0][1].trim(), 'MELODIC_LAB_ICONS[name]');

  const registryMatch = iconsSource.match(
    /export const MELODIC_LAB_ICONS\s*=\s*\{([\s\S]*?)\}\s*as const\b/,
  );
  assert.ok(registryMatch, 'Expected MELODIC_LAB_ICONS to be declared with `as const`');

  const registryBody = registryMatch[1];
  assert.doesNotMatch(registryBody, /`/, 'MELODIC_LAB_ICONS must use static string literals, not template strings');

  const literalEntries = [...registryBody.matchAll(/^\s+([a-z0-9_]+):\s*\r?\n?\s*'(<svg\b[^']*<\/svg>)',/gm)];
  const registeredKeys = loadRegisteredIconKeys(allowlistedIconsFile);
  assert.equal(
    literalEntries.length,
    registeredKeys.size,
    `Expected all ${registeredKeys.size} MELODIC_LAB_ICONS entries to be static '<svg ...>...</svg>' literals, found ${literalEntries.length}`,
  );

  const forbiddenSvgPatterns: readonly [string, RegExp][] = [
    ['<script', /<script\b/i],
    ['inline event handler (on*=)', /\bon[a-z]+\s*=/i],
    ['javascript: URI', /javascript:/i],
    ['<foreignObject', /<foreignobject\b/i],
    ['template interpolation (${...})', /\$\{/],
  ];

  for (const [, iconName, svgMarkup] of literalEntries) {
    for (const [label, pattern] of forbiddenSvgPatterns) {
      assert.doesNotMatch(
        svgMarkup,
        pattern,
        `Forbidden ${label} found in static SVG icon "${iconName}"`,
      );
    }
  }
});
