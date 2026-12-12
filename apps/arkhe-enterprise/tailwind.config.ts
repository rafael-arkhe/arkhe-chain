import type { Config } from 'tailwindcss';
import arkheTailwindPreset from '@arkhe/design-system/tailwind-preset';

export default {
  presets: [arkheTailwindPreset as unknown as Partial<Config>],
  content: [
    './app/**/*.{ts,tsx}',
    './components/**/*.{ts,tsx}',
    '../../packages/design-system/src/**/*.{ts,tsx}',
  ],
  plugins: [],
} satisfies Config;
