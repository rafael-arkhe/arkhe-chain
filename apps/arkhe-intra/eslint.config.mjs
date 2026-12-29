import tseslint from 'typescript-eslint';
import { createNextEslintConfig } from '../eslint.next.config.mjs';

export default createNextEslintConfig({ parser: tseslint.parser });
