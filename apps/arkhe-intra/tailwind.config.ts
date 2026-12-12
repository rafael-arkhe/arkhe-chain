import type { Config } from 'tailwindcss';
import arkhePreset from '@arkhe/design-system/tailwind-preset';

const config: Config = {
  presets: [arkhePreset as unknown as Partial<Config>],
  content: [
    './app/**/*.{ts,tsx}',
    './components/**/*.{ts,tsx}',
    '../../packages/design-system/src/**/*.{ts,tsx}',
  ],
};

export default config;
