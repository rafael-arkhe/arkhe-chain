export interface SurfaceFontStacks {
  readonly sans: readonly string[];
  readonly display: readonly string[];
  readonly mono: readonly string[];
}

export const FONT_STACKS: Readonly<{
  core: SurfaceFontStacks;
  site: SurfaceFontStacks;
  solana: SurfaceFontStacks;
}> = Object.freeze({
  core: Object.freeze({
    sans: Object.freeze([
      "Inter",
      "-apple-system",
      "BlinkMacSystemFont",
      "Segoe UI",
      "system-ui",
      "sans-serif",
    ]),
    display: Object.freeze([
      "Plus Jakarta Sans",
      "Inter",
      "-apple-system",
      "BlinkMacSystemFont",
      "Segoe UI",
      "sans-serif",
    ]),
    mono: Object.freeze([
      "IBM Plex Mono",
      "ui-monospace",
      "SFMono-Regular",
      "Consolas",
      "monospace",
    ]),
  }),
  site: Object.freeze({
    sans: Object.freeze(["Instrument Sans", "ui-sans-serif", "sans-serif"]),
    display: Object.freeze(["Syne", "ui-sans-serif", "sans-serif"]),
    mono: Object.freeze(["IBM Plex Mono", "ui-monospace", "monospace"]),
  }),
  solana: Object.freeze({
    sans: Object.freeze([
      "Inter",
      "system-ui",
      "-apple-system",
      "sans-serif",
    ]),
    display: Object.freeze([
      "Space Grotesk",
      "Inter",
      "system-ui",
      "sans-serif",
    ]),
    mono: Object.freeze([
      "JetBrains Mono",
      "ui-monospace",
      "SFMono-Regular",
      "monospace",
    ]),
  }),
});
