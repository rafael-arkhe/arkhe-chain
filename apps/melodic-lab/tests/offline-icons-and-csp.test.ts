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

test('styles.css imports @arkhe/ui and maps offline typography variables', () => {
  const stylesCss = readFileSync(join(srcRoot, 'styles.css'), 'utf-8');
  assert.match(stylesCss, /@import\s+["']@arkhe\/ui\/tokens\.css["'];/);
  assert.match(stylesCss, /--font-sans:\s*var\(--arkhe-font-sans\)/);
  assert.match(stylesCss, /--font-mono:\s*var\(--arkhe-font-mono\)/);
});

test('server.ts enforces Content-Security-Policy with font-src self', async () => {
  const serverTs = readFileSync(join(srcRoot, 'server.ts'), 'utf-8');
  const securityHeadersTs = readFileSync(join(srcRoot, 'security-headers.ts'), 'utf-8');
  const {OFFLINE_CSP, securityHeadersMiddleware} = await import('../src/security-headers.ts');
  assert.match(serverTs, /securityHeadersMiddleware/);
  assert.match(securityHeadersTs, /Content-Security-Policy/);
  assert.match(OFFLINE_CSP, /font-src\s+'self'/);
  assert.match(OFFLINE_CSP, /script-src-attr\s+'none'/);
  assert.match(OFFLINE_CSP, /base-uri\s+'none'/);

  const headers = new Map<string, string>();
  let nextCalled = false;
  securityHeadersMiddleware(
    {} as never,
    {
      setHeader(name: string, value: string) {
        headers.set(name.toLowerCase(), value);
      },
    } as never,
    () => {
      nextCalled = true;
    },
  );
  assert.equal(nextCalled, true);
  assert.equal(headers.get('content-security-policy'), OFFLINE_CSP);
  assert.equal(headers.get('x-content-type-options'), 'nosniff');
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

  assert.equal(matIconCount, 88, `Expected 88 <mat-icon> usages in Melodic Lab, found ${matIconCount}`);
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
