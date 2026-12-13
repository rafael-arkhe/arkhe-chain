// Shared Tailwind preset for the unified light/dark Arkhe design system.
// Color utilities reference CSS custom properties (`var(--arkhe-*)`) for dynamic theme switching.
// Cockpit tokens (ck-*) resolve to CSS variables scoped to `.cockpit` (styles/cockpit.css).
const ck = (name) => `rgb(var(--ck-${name}) / <alpha-value>)`;

export const arkheTailwindPreset = {
  theme: {
    extend: {
      colors: {
        primary: {
          DEFAULT: 'var(--arkhe-primary)',
          container: 'var(--arkhe-primary-container)',
          dark: 'var(--arkhe-primary-hover)',
          fixed: 'var(--arkhe-primary-fixed)',
          'fixed-dim': 'var(--arkhe-primary-fixed-dim)',
          light: 'var(--arkhe-primary-fixed)',
        },
        tertiary: {
          DEFAULT: 'var(--arkhe-tertiary)',
          container: 'var(--arkhe-tertiary-container)',
          fixed: 'var(--arkhe-tertiary-fixed)',
          'fixed-dim': 'var(--arkhe-tertiary-fixed-dim)',
        },
        accent: 'var(--arkhe-focus-ring)',
        background: 'var(--arkhe-bg)',
        surface: {
          DEFAULT: 'var(--arkhe-surface)',
          lowest: 'var(--arkhe-surface-lowest)',
          low: 'var(--arkhe-surface-low)',
          container: 'var(--arkhe-surface-container)',
          high: 'var(--arkhe-surface-high)',
          highest: 'var(--arkhe-surface-highest)',
        },
        ink: 'var(--arkhe-on-surface)',
        'on-surface': 'var(--arkhe-on-surface)',
        'on-surface-variant': 'var(--arkhe-on-surface-variant)',
        muted: 'var(--arkhe-on-surface-variant)',
        outline: 'var(--arkhe-outline)',
        'outline-variant': 'var(--arkhe-outline-variant)',
        border: 'var(--arkhe-border)',
        error: {
          DEFAULT: 'var(--arkhe-error)',
          container: 'var(--arkhe-error-container)',
        },
        warning: {
          DEFAULT: 'var(--arkhe-warning)',
          soft: 'var(--arkhe-warning-soft)',
          border: 'var(--arkhe-warning-border)',
        },
        ck: {
          canvas: ck('canvas'),
          surface: ck('surface'),
          elevated: ck('elevated'),
          border: ck('border'),
          text: ck('text'),
          'text-2': ck('text-2'),
          muted: ck('muted'),
          faint: ck('faint'),
          lemma: ck('lemma'),
          refuted: ck('refuted'),
          conjecture: ck('conjecture'),
          pending: ck('pending'),
        },
      },
      fontFamily: {
        sans: ['var(--arkhe-font-sans)'],
        display: ['var(--arkhe-font-display)'],
        mono: ['var(--arkhe-font-mono)'],
        'ck-sans': ['Inter', 'Segoe UI', 'system-ui', 'sans-serif'],
        'ck-mono': ['JetBrains Mono', 'Cascadia Mono', 'ui-monospace', 'monospace'],
      },
      fontSize: {
        'ck-headline': ['24px', { lineHeight: '32px', letterSpacing: '-0.01em', fontWeight: '600' }],
        'ck-title': ['20px', { lineHeight: '28px', letterSpacing: '-0.01em', fontWeight: '500' }],
        'ck-body': ['14px', { lineHeight: '20px' }],
        'ck-label': ['12px', { lineHeight: '16px', letterSpacing: '0.04em', fontWeight: '500' }],
        'ck-meta': ['11px', { lineHeight: '14px', letterSpacing: '0.06em', fontWeight: '500' }],
      },
    },
  },
};

export default arkheTailwindPreset;
