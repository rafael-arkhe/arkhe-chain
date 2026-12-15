/**
 * HTML5 AST parsing, visible-text extraction, and format-preserving template
 * extraction powered by `parse5`.
 *
 * Replaces regex-based HTML manipulation so that UI text is accurately
 * separated from <code>, <pre>, <svg>, <script>, <style>, and Material Symbols
 * icon spans without altering Tailwind classes, styles, or indentation.
 */

import * as parse5 from "parse5";

const SKIP_ALL_TAGS = new Set(["script", "style", "svg", "noscript"]);
const CODE_TAGS = new Set(["code", "pre", "kbd", "samp"]);
const TRANSLATABLE_ATTRS = new Set(["placeholder", "title", "aria-label", "alt"]);

export function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

export function decodeHtmlEntities(str) {
  return String(str)
    .replace(/&amp;/g, "&")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&apos;/g, "'")
    .replace(/&nbsp;/g, " ");
}

export function slugify(str, maxLen = 40) {
  const ascii = String(str)
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "");
  return (ascii || "text").slice(0, maxLen).replace(/_+$/g, "") || "text";
}

export function shouldExtractText(rawText) {
  const decoded = decodeHtmlEntities(rawText).trim();
  if (!decoded) return false;
  if (!/\p{L}/u.test(decoded)) return false;
  // Pure hex/hash/code tokens like 0x7f9a..., sha256:..., UUIDs, or short 1-2 char symbols
  if (/^(?:0x[0-9a-f]+|sha(?:256|3):[0-9a-f]+|[0-9a-f]{16,})$/i.test(decoded)) return false;
  if (/^[A-Za-z0-9_./:-]+$/.test(decoded) && decoded.length <= 2) return false;
  return true;
}

function getAttr(node, name) {
  if (!node.attrs) return undefined;
  const target = name.toLowerCase();
  const found = node.attrs.find((a) => a.name.toLowerCase() === target);
  return found ? found.value : undefined;
}

function isMaterialSymbolsSpan(node) {
  if (node.nodeName !== "span") return false;
  const cls = getAttr(node, "class") || "";
  return /material-symbols/i.test(cls);
}

function isCodeElement(node) {
  const tagName = (node.tagName || node.nodeName || "").toLowerCase();
  if (CODE_TAGS.has(tagName)) return tagName;
  const cls = getAttr(node, "class") || "";
  if (/\b(?:syntax-token-|code-line|code-block|hljs-|prism-|language-)/i.test(cls)) {
    return `${tagName}.${cls.match(/\b(?:syntax-token-[a-z]+|code-line|code-block)\b/i)?.[0] || "code"}`;
  }
  return null;
}

function walkNodes(node, visitor, ctx = { inCode: false, codeTag: null }) {
  if (!node) return;

  if (node.nodeName === "#text") {
    visitor.onText?.(node, ctx);
    return;
  }

  const tagName = (node.tagName || node.nodeName || "").toLowerCase();
  if (SKIP_ALL_TAGS.has(tagName)) return;
  if (isMaterialSymbolsSpan(node)) return;

  const detectedCodeTag = isCodeElement(node);
  const nextCtx = detectedCodeTag
    ? { inCode: true, codeTag: ctx.codeTag || detectedCodeTag }
    : ctx;

  visitor.onElement?.(node, nextCtx);

  if (node.childNodes) {
    for (const child of node.childNodes) {
      walkNodes(child, visitor, nextCtx);
    }
  }
}

/**
 * Inspects the <html> root element's `lang` attribute via AST.
 */
export function inspectHtmlLang(html) {
  const doc = parse5.parse(html);
  let htmlNode = null;
  for (const child of doc.childNodes || []) {
    if (child.tagName === "html") {
      htmlNode = child;
      break;
    }
  }
  if (!htmlNode) {
    return { hasHtmlTag: false, lang: null };
  }
  const lang = getAttr(htmlNode, "lang");
  return { hasHtmlTag: true, lang: lang ?? null };
}

/**
 * Extracts visible UI text nodes and translatable attributes from an HTML
 * document using the `parse5` AST, automatically excluding <script>, <style>,
 * <svg>, <code>, <pre>, <kbd>, <samp>, and Material Symbols icon spans.
 */
export function extractVisibleTextAndAttrs(html) {
  const doc = parse5.parse(html);
  const textParts = [];
  const attrParts = [];

  walkNodes(doc, {
    onElement(node, ctx) {
      if (ctx.inCode) return;
      for (const attr of node.attrs || []) {
        if (TRANSLATABLE_ATTRS.has(attr.name.toLowerCase()) && attr.value.trim()) {
          attrParts.push(attr.value.trim());
        }
      }
    },
    onText(node, ctx) {
      if (ctx.inCode) return;
      const val = node.value;
      if (val && val.trim()) {
        textParts.push(val.trim());
      }
    },
  });

  return `${textParts.join(" ")}\n${attrParts.join("\n")}`;
}

/**
 * Extracts document metadata (<html attrs>, <title>, Google Fonts link,
 * Tailwind config script, extra <style> tags, and raw <body> slice) using AST.
 */
export function extractStitchDocumentParts(rawHtml) {
  const doc = parse5.parse(rawHtml, { sourceCodeLocationInfo: true });

  let htmlNode = null;
  let headNode = null;
  let bodyNode = null;

  for (const child of doc.childNodes || []) {
    if (child.tagName === "html") {
      htmlNode = child;
      for (const hc of child.childNodes || []) {
        if (hc.tagName === "head") headNode = hc;
        if (hc.tagName === "body") bodyNode = hc;
      }
    }
  }

  if (!headNode || !bodyNode) {
    throw new Error("Could not locate <head> and <body> elements in HTML document");
  }

  // Reconstruct non-lang <html> attributes
  const htmlAttrsList = [];
  for (const attr of htmlNode.attrs || []) {
    if (attr.name.toLowerCase() === "lang") continue;
    htmlAttrsList.push(`${attr.name}="${escapeHtml(attr.value)}"`);
  }
  const rawHtmlAttrs = htmlAttrsList.join(" ");

  let titleText = "";
  let fontHref =
    "https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&amp;family=JetBrains+Mono:wght@400;500;600;700&amp;display=swap";
  let tailwindConfigCode = null;
  const extraStyles = [];

  for (const node of headNode.childNodes || []) {
    const tag = (node.tagName || "").toLowerCase();
    if (tag === "title") {
      const txt = (node.childNodes || [])
        .filter((c) => c.nodeName === "#text")
        .map((c) => c.value)
        .join("");
      titleText = txt.trim();
    } else if (tag === "link") {
      const href = getAttr(node, "href") || "";
      if (/fonts\.googleapis\.com\/css2/i.test(href) && !/Material\+Symbols/i.test(href)) {
        fontHref = escapeHtml(href);
      }
    } else if (tag === "script" && getAttr(node, "id") === "tailwind-config") {
      tailwindConfigCode = (node.childNodes || [])
        .filter((c) => c.nodeName === "#text")
        .map((c) => c.value)
        .join("");
    } else if (tag === "style" && node.sourceCodeLocation) {
      const { startOffset, endOffset } = node.sourceCodeLocation;
      extraStyles.push(rawHtml.slice(startOffset, endOffset).trim());
    }
  }

  const bodyLoc = bodyNode.sourceCodeLocation;
  const bodyHtml = bodyLoc
    ? rawHtml.slice(bodyLoc.startOffset, bodyLoc.endOffset)
    : rawHtml.match(/<body\b[\s\S]*<\/body>/i)?.[0] || "";

  return {
    rawHtmlAttrs,
    titleText,
    fontHref,
    tailwindConfigCode,
    extraHead: extraStyles.join("\n"),
    bodyHtml,
  };
}

/**
 * Extracts translatable text nodes and attributes from `bodyHtml` using the
 * `parse5` AST with exact sourceCodeLocation offsets, preserving 100% of
 * original HTML formatting, indentation, comments, and Tailwind classes.
 *
 * Automatically classifies extracted keys into `keyMeta[key] = { kind: "code", sourceTag }`
 * when inside <code>/<pre>/<kbd>/<samp> vs `{ kind: "ui" }` for interface text,
 * and skips <script>, <style>, <svg>, and Material Symbols icon spans.
 */
export function extractTranslatableTemplate(
  bodyHtml,
  screenPrefix,
  commonValueToKey,
  domainMessages,
  domainKeyMeta = null
) {
  const valueToLocalKey = new Map();
  const usedLocalKeys = new Set(Object.keys(domainMessages));

  function registerText(decodedText, kind, sourceTag) {
    if (kind === "ui" && commonValueToKey.has(decodedText)) {
      return commonValueToKey.get(decodedText);
    }
    const cacheKey = `${kind}:${decodedText}`;
    if (valueToLocalKey.has(cacheKey)) {
      return valueToLocalKey.get(cacheKey);
    }
    const baseKey = `${screenPrefix}.${slugify(decodedText, 36)}`;
    let key = baseKey;
    let idx = 2;
    while (usedLocalKeys.has(key) && domainMessages[key] !== decodedText) {
      key = `${baseKey}_${idx++}`;
    }
    usedLocalKeys.add(key);
    domainMessages[key] = decodedText;
    if (domainKeyMeta && kind === "code") {
      domainKeyMeta[key] = sourceTag ? { kind: "code", sourceTag } : { kind: "code" };
    }
    valueToLocalKey.set(cacheKey, key);
    return key;
  }

  // Wrap in a minimal HTML document so parse5 preserves <body> and gives exact offsets
  const prefix = "<!DOCTYPE html><html><head></head>";
  const suffix = "</html>";
  const wrapped = `${prefix}${bodyHtml}${suffix}`;
  const doc = parse5.parse(wrapped, { sourceCodeLocationInfo: true });
  const baseOffset = prefix.length;
  const maxOffset = baseOffset + bodyHtml.length;

  let bodyNode = null;
  for (const child of doc.childNodes || []) {
    if (child.tagName === "html") {
      for (const hc of child.childNodes || []) {
        if (hc.tagName === "body") bodyNode = hc;
      }
    }
  }

  if (!bodyNode) {
    return bodyHtml;
  }

  const edits = [];

  walkNodes(bodyNode, {
    onElement(node, ctx) {
      const attrsLoc = node.sourceCodeLocation?.attrs;
      if (!attrsLoc) return;
      for (const attr of node.attrs || []) {
        const lower = attr.name.toLowerCase();
        if (!TRANSLATABLE_ATTRS.has(lower)) continue;
        if (!shouldExtractText(attr.value)) continue;
        const loc = attrsLoc[lower];
        if (!loc || loc.startOffset < baseOffset || loc.endOffset > maxOffset) continue;

        const kind = ctx.inCode ? "code" : "ui";
        const key = registerText(attr.value.trim(), kind, ctx.codeTag);
        edits.push({
          start: loc.startOffset - baseOffset,
          end: loc.endOffset - baseOffset,
          replacement: `${attr.name}="{{t "${key}"}}"`,
        });
      }
    },
    onText(node, ctx) {
      const loc = node.sourceCodeLocation;
      if (!loc || loc.startOffset < baseOffset || loc.endOffset > maxOffset) return;

      const rawSlice = bodyHtml.slice(loc.startOffset - baseOffset, loc.endOffset - baseOffset);
      if (!shouldExtractText(rawSlice)) return;

      const m = rawSlice.match(/^(\s*)([\s\S]*?)(\s*)$/);
      if (!m || !m[2]) return;

      const decoded = decodeHtmlEntities(m[2]);
      const kind = ctx.inCode ? "code" : "ui";
      const key = registerText(decoded, kind, ctx.codeTag);
      edits.push({
        start: loc.startOffset - baseOffset,
        end: loc.endOffset - baseOffset,
        replacement: `${m[1]}{{t "${key}"}}${m[3]}`,
      });
    },
  });

  // Apply edits in reverse offset order to keep earlier offsets valid
  edits.sort((a, b) => b.start - a.start);
  let out = bodyHtml;
  for (const edit of edits) {
    out = out.slice(0, edit.start) + edit.replacement + out.slice(edit.end);
  }
  return out;
}

/**
 * Inspects a `.tpl.html` template with `parse5` AST to find which `{{t "key"}}`
 * placeholders appear inside <code>, <pre>, <kbd>, or <samp> elements.
 * Used by the schema v2 automatic migration tool.
 */
export function findTemplateCodeKeys(templateHtml) {
  const codeKeys = new Map(); // key -> sourceTag
  const uiKeys = new Set();

  const prefix = "<!DOCTYPE html><html><head></head>";
  const wrapped = `${prefix}${templateHtml}</html>`;
  const doc = parse5.parse(wrapped);

  const placeholderRe = /\{\{\s*(?:t|t_js|t_raw)\s+"([^"]+)"\s*\}\}/g;

  walkNodes(doc, {
    onElement(node, ctx) {
      for (const attr of node.attrs || []) {
        let m;
        placeholderRe.lastIndex = 0;
        while ((m = placeholderRe.exec(attr.value)) !== null) {
          if (ctx.inCode) {
            if (!codeKeys.has(m[1])) codeKeys.set(m[1], ctx.codeTag || "code");
          } else {
            uiKeys.add(m[1]);
          }
        }
      }
    },
    onText(node, ctx) {
      let m;
      placeholderRe.lastIndex = 0;
      while ((m = placeholderRe.exec(node.value)) !== null) {
        if (ctx.inCode) {
          if (!codeKeys.has(m[1])) codeKeys.set(m[1], ctx.codeTag || "code");
        } else {
          uiKeys.add(m[1]);
        }
      }
    },
  });

  // Only treat a key as pure code if it appears in code tags and never as plain UI
  for (const key of uiKeys) {
    codeKeys.delete(key);
  }
  return codeKeys;
}
