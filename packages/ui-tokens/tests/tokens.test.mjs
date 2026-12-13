import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import * as uiTokens from '../src/index.mjs';
import * as canonicalTokens from '@arkhe/tokens';

const root = dirname(dirname(fileURLToPath(import.meta.url)));

test('@arkhe/ui-tokens re-exports @arkhe/tokens with zero drift', () => {
  assert.deepEqual(uiTokens.SURFACE_IDS, canonicalTokens.SURFACE_IDS);
  assert.deepEqual(uiTokens.LIGHT_SURFACES, canonicalTokens.LIGHT_SURFACES);
  assert.deepEqual(uiTokens.SURFACE_PALETTES, canonicalTokens.SURFACE_PALETTES);
  assert.deepEqual(uiTokens.SURFACES, canonicalTokens.SURFACES);
  assert.equal(uiTokens.resolveSurfaceFromPathname, canonicalTokens.resolveSurfaceFromPathname);
});

test('src/tokens.css delegates directly to @arkhe/tokens/tokens.css with zero local overrides', () => {
  const css = readFileSync(join(root, 'src/tokens.css'), 'utf8');
  assert.match(css, /@import\s+["']@arkhe\/tokens\/tokens\.css["'];/);
  assert.doesNotMatch(css, /#[0-9a-fA-F]{3,8}/);
});
