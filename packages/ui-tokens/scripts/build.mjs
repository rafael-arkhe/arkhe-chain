import { copyFileSync, mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = dirname(dirname(fileURLToPath(import.meta.url)));
const src = join(root, 'src');
const dist = join(root, 'dist');

mkdirSync(dist, { recursive: true });
copyFileSync(join(src, 'index.mjs'), join(dist, 'index.js'));
copyFileSync(join(src, 'index.d.ts'), join(dist, 'index.d.ts'));
copyFileSync(join(src, 'tokens.css'), join(dist, 'tokens.css'));
