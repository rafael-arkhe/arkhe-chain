// Shared Tailwind preset for the unified light-mode Arkhe design system.
// Cockpit tokens (ck-*) resolve to CSS variables scoped to `.cockpit` (styles/cockpit.css).
const ck = (name) => `rgb(var(--ck-${name}) / <alpha-value>)`;

export const arkheTailwindPreset = {
  theme: {
    extend: {
      colors: {
        primary: {
          DEFAULT: '#004ac6',
          container: '#2563eb',
          dark: '#003ea8',
          fixed: '#dbe1ff',
          'fixed-dim': '#b4c5ff',
          light: '#dbe1ff',
        },
        tertiary: {
          DEFAULT: '#006242',
          container: '#007d55',
          fixed: '#6ffbbe',
          'fixed-dim': '#4edea3',
        },
        accent: '#7c3aed',
        background: '#f7f9fc',
        surface: {
          DEFAULT: '#f7f9fc',
          lowest: '#ffffff',
          low: '#f2f4f7',
          container: '#eceef1',
          high: '#e6e8eb',
          highest: '#e0e3e6',
        },
        ink: '#191c1e',
        'on-surface': '#191c1e',
        'on-surface-variant': '#434655',
        muted: '#434655',
        outline: '#737686',
        'outline-variant': '#c3c6d7',
        border: '#e2e8f0',
        error: {
          DEFAULT: '#ba1a1a',
          container: '#ffdad6',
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
        sans: ['Inter', '-apple-system', 'BlinkMacSystemFont', 'Segoe UI', 'sans-serif'],
        display: ['Plus Jakarta Sans', 'Inter', '-apple-system', 'BlinkMacSystemFont', 'Segoe UI', 'sans-serif'],
        mono: ['IBM Plex Mono', 'Consolas', 'ui-monospace', 'monospace'],
        'ck-sans': ['Inter', 'Segoe UI', 'system-ui', 'sans-serif'],
        'ck-mono': ['JetBrains Mono', 'Cascadia Mono', 'Consolas', 'ui-monospace', 'monospace'],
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
