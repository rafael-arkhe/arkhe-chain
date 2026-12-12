import { readdirSync, readFileSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { compile } from "tailwindcss";
import { describe, expect, it } from "vitest";

// Global styles.css keeps `:focus-visible { outline: 2px solid var(--color-focus) }`
// as the default fallback and suppresses outlines only on bordered fields or
// borderless fields that opt into wrapper framing with `data-wrapper-focus="true"`.
// These static guards prevent regressions where a borderless <input> or
// <textarea> suppresses its own outline without a border or focus-within wrapper.

const here = dirname(fileURLToPath(import.meta.url));
const srcRoot = join(here, "..");
const componentsRoot = join(srcRoot, "components");
const stylesPath = join(srcRoot, "styles.css");
const styles = readFileSync(stylesPath, "utf8");

// Pre-existing borderless inputs outside this task's scope. Because they do not
// set `data-wrapper-focus="true"`, the scoped global `:focus-visible` rule in
// styles.css still gives them a visible keyboard focus ring. Keyed by file and
// snippet so a stale entry fails once fixed instead of silently widening.
const legacyBorderlessInputs: Array<{ file: string; snippet: string; why: string }> = [
  { file: "components/BrowserPanel.tsx", snippet: "focus:bg-inset focus:text-left", why: "legacy URL bar; falls back to global :focus-visible outline" },
  { file: "components/PluginsPanel.tsx", snippet: "min-w-0 flex-1 bg-transparent text-[14px] text-ink placeholder:text-ink-secondary focus:outline-none", why: "legacy search input; falls back to global :focus-visible outline" },
  { file: "components/RenameTitle.tsx", snippet: "aria-label={t(\"rename.aria\")}", why: "legacy inline rename input; falls back to global :focus-visible outline" },
  { file: "components/Sidebar.tsx", snippet: "w-full rounded-lg bg-raised/70 px-2.5 py-1.5 text-[13px] text-ink placeholder:text-ink-secondary focus:outline-none", why: "legacy section picker input; falls back to global :focus-visible outline" },
  { file: "components/TaskPicker.tsx", snippet: "min-w-0 flex-1 rounded bg-inset px-1.5 py-0.5 text-[13px] text-ink focus:outline-none", why: "legacy inline task rename input; falls back to global :focus-visible outline" },
  { file: "components/TeamLibraryPanel.tsx", snippet: "min-w-0 flex-1 bg-transparent text-[14px] text-ink placeholder:text-ink-secondary focus:outline-none", why: "legacy library search input; falls back to global :focus-visible outline" },
  { file: "components/TeamLibraryPanel.tsx", snippet: "min-w-0 flex-1 rounded-xl bg-raised/80 px-3 py-2.5 text-[13px] text-ink placeholder:text-ink-secondary focus:outline-none", why: "legacy library composer inputs; fall back to global :focus-visible outline" },
];

function sourceFiles(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) return sourceFiles(path);
    return entry.name.endsWith(".tsx") && !entry.name.endsWith(".test.tsx") ? [path] : [];
  });
}

type FieldTag = {
  file: string;
  line: number;
  element: string;
  tag: string;
  wrapperContext: string;
};

function fieldTags(): FieldTag[] {
  const found: FieldTag[] = [];
  for (const path of sourceFiles(componentsRoot)) {
    const source = readFileSync(path, "utf8");
    const re = /<(input|textarea)\b[\s\S]*?\/>/g;
    for (const match of source.matchAll(re)) {
      const index = match.index ?? 0;
      found.push({
        file: relative(srcRoot, path).split("\\").join("/"),
        line: source.slice(0, index).split("\n").length,
        element: match[1]!,
        tag: match[0],
        wrapperContext: source.slice(Math.max(0, index - 300), index),
      });
    }
  }
  return found;
}

function hasOwnBorderOrRing(tag: string): boolean {
  return (
    /\bborder(?:\b|-2\b|-b\b|-t\b|-x\b|-y\b)/.test(tag) ||
    /\bfocus(?:-visible)?:ring-/.test(tag)
  );
}

function hasWrapperFocus(wrapperContext: string): boolean {
  return /focus-within:border-focus|focus-within:ring|has-\[input:focus-visible\]:border-focus/.test(
    wrapperContext,
  );
}

function isLegacyEntry(field: FieldTag): boolean {
  return legacyBorderlessInputs.some(
    (entry) => entry.file === field.file && field.tag.includes(entry.snippet),
  );
}

describe("borderless input focus visibility", () => {
  it("scopes outline removal in styles.css to bordered or data-wrapper-focus fields and preserves forced-colors", () => {
    expect(styles).toMatch(/:focus-visible\s*\{\s*outline:\s*2px solid var\(--color-focus\);/);
    expect(styles).toMatch(/\[class~="border"\]/);
    expect(styles).toMatch(/\[data-wrapper-focus="true"\]/);
    expect(styles).toMatch(/:is\(input,\s*textarea,\s*select\):focus-visible:not\(\[aria-invalid="true"\]\)\s*\{\s*border-color:\s*var\(--color-focus\);/);
    expect(styles).toMatch(/@media\s*\(forced-colors:\s*active\)\s*\{[\s\S]*?:focus-visible\s*\{[\s\S]*?outline:\s*2px solid Highlight/);
  });

  it("compiles wrapper focus-within and :has() utilities cleanly with Tailwind v4", async () => {
    const tailwindRoot = dirname(fileURLToPath(import.meta.resolve("tailwindcss/package.json")));
    const compiler = await compile(styles, {
      base: srcRoot,
      loadStylesheet: async (id, base) => {
        const path =
          id === "tailwindcss"
            ? join(tailwindRoot, "index.css")
            : id.startsWith("tailwindcss/")
              ? join(tailwindRoot, id.slice("tailwindcss/".length))
              : join(base, id);
        return { path, base: dirname(path), content: readFileSync(path, "utf8") };
      },
    });
    const css = compiler.build([
      "focus-within:border-focus",
      "has-[input:focus-visible]:border-focus",
      "has-[button:focus-visible]:border-hairline/50",
    ]);
    expect(css).toContain(":focus-within");
    expect(css).toMatch(/:has\((?::is\()?input:focus-visible\)?\)/);
    expect(css).toContain("var(--color-focus)");
  });

  it("rejects outline-none on <input> or <textarea> without a border or focus-within:border-focus wrapper", () => {
    const offenders = fieldTags()
      .filter((field) => /\b(?:focus:)?outline-none\b/.test(field.tag))
      .filter((field) => !hasOwnBorderOrRing(field.tag) && !hasWrapperFocus(field.wrapperContext))
      .filter((field) => !isLegacyEntry(field))
      .map((field) => `${field.file}:${field.line} <${field.element}>`);
    expect(offenders).toEqual([]);
  });

  it("requires every data-wrapper-focus=\"true\" field to sit inside a focus-within:border-focus wrapper", () => {
    const wrapperFields = fieldTags().filter((field) =>
      /data-wrapper-focus="true"/.test(field.tag),
    );
    expect(wrapperFields.length).toBeGreaterThanOrEqual(5);
    const missingWrapper = wrapperFields
      .filter((field) => !hasWrapperFocus(field.wrapperContext))
      .map((field) => `${field.file}:${field.line} <${field.element}>`);
    expect(missingWrapper).toEqual([]);
  });

  it("keeps the legacy borderless allowlist current", () => {
    const fields = fieldTags().filter(
      (field) =>
        /\b(?:focus:)?outline-none\b/.test(field.tag) &&
        !hasOwnBorderOrRing(field.tag) &&
        !hasWrapperFocus(field.wrapperContext),
    );
    const stale = legacyBorderlessInputs.filter(
      (entry) => !fields.some((field) => field.file === entry.file && field.tag.includes(entry.snippet)),
    );
    expect(stale).toEqual([]);
  });
});
