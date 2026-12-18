/**
 * Pure revision diff engine for Arkhe-Intra multi-cycle comparison.
 * Supports unified hunks, side-by-side row pairing, changed-only filtering,
 * metadata diffs (title, department), and paragraph fallback for large documents.
 */

export const MAX_LINE_DIFF_LINES = 2000;
export const LARGE_DOCUMENT_CHAR_THRESHOLD = 50000;
const MAX_LCS_CELLS = 4_000_000;

/**
 * Serialize a document revision snapshot using the canonical arkhe-intra/document/v1 envelope.
 * @param {string} docId
 * @param {string} authorId
 * @param {number} revision
 * @param {{ title: string, department: string, body: string }} snapshot
 * @returns {string}
 */
export function canonicalDocumentBytes(docId, authorId, revision, snapshot) {
  return JSON.stringify({
    domain: 'arkhe-intra/document/v1',
    id: docId,
    revision,
    title: snapshot.title,
    department: snapshot.department,
    body: snapshot.body,
    authorId,
  });
}

/**
 * Split text into normalized lines.
 * @param {string} text
 * @returns {string[]}
 */
function splitLines(text) {
  if (!text) return [];
  return String(text).split(/\r?\n/);
}

/**
 * Split text into non-empty paragraph blocks for large-document fallback.
 * @param {string} text
 * @returns {string[]}
 */
function splitParagraphs(text) {
  if (!text) return [];
  return String(text).split(/\r?\n\s*\r?\n/);
}

/**
 * Trim common prefix and suffix, then run bounded LCS DP on the middle slice.
 * @param {string[]} baseItems
 * @param {string[]} targetItems
 * @returns {Array<{ type: 'context' | 'added' | 'removed', text: string, baseLine: number | null, targetLine: number | null }>}
 */
function diffSequence(baseItems, targetItems) {
  const baseLen = baseItems.length;
  const targetLen = targetItems.length;

  let prefix = 0;
  const minLen = Math.min(baseLen, targetLen);
  while (prefix < minLen && baseItems[prefix] === targetItems[prefix]) {
    prefix += 1;
  }

  let suffix = 0;
  while (
    suffix < minLen - prefix
    && baseItems[baseLen - 1 - suffix] === targetItems[targetLen - 1 - suffix]
  ) {
    suffix += 1;
  }

  /** @type {Array<{ type: 'context' | 'added' | 'removed', text: string, baseLine: number | null, targetLine: number | null }>} */
  const lines = [];
  for (let i = 0; i < prefix; i += 1) {
    lines.push({ type: 'context', text: baseItems[i], baseLine: i + 1, targetLine: i + 1 });
  }

  const midBase = baseItems.slice(prefix, baseLen - suffix);
  const midTarget = targetItems.slice(prefix, targetLen - suffix);
  const m = midBase.length;
  const n = midTarget.length;

  if (m === 0 && n > 0) {
    for (let j = 0; j < n; j += 1) {
      lines.push({ type: 'added', text: midTarget[j], baseLine: null, targetLine: prefix + j + 1 });
    }
  } else if (n === 0 && m > 0) {
    for (let i = 0; i < m; i += 1) {
      lines.push({ type: 'removed', text: midBase[i], baseLine: prefix + i + 1, targetLine: null });
    }
  } else if (m > 0 && n > 0) {
    if ((m + 1) * (n + 1) <= MAX_LCS_CELLS) {
      const cols = n + 1;
      const dp = new Int32Array((m + 1) * cols);
      for (let i = m - 1; i >= 0; i -= 1) {
        const rowOffset = i * cols;
        const nextRowOffset = (i + 1) * cols;
        for (let j = n - 1; j >= 0; j -= 1) {
          if (midBase[i] === midTarget[j]) {
            dp[rowOffset + j] = dp[nextRowOffset + j + 1] + 1;
          } else {
            const down = dp[nextRowOffset + j];
            const right = dp[rowOffset + j + 1];
            dp[rowOffset + j] = down >= right ? down : right;
          }
        }
      }

      let i = 0;
      let j = 0;
      while (i < m && j < n) {
        if (midBase[i] === midTarget[j]) {
          lines.push({
            type: 'context',
            text: midBase[i],
            baseLine: prefix + i + 1,
            targetLine: prefix + j + 1,
          });
          i += 1;
          j += 1;
        } else if (dp[(i + 1) * cols + j] >= dp[i * cols + j + 1]) {
          lines.push({ type: 'removed', text: midBase[i], baseLine: prefix + i + 1, targetLine: null });
          i += 1;
        } else {
          lines.push({ type: 'added', text: midTarget[j], baseLine: null, targetLine: prefix + j + 1 });
          j += 1;
        }
      }
      while (i < m) {
        lines.push({ type: 'removed', text: midBase[i], baseLine: prefix + i + 1, targetLine: null });
        i += 1;
      }
      while (j < n) {
        lines.push({ type: 'added', text: midTarget[j], baseLine: null, targetLine: prefix + j + 1 });
        j += 1;
      }
    } else {
      for (let i = 0; i < m; i += 1) {
        lines.push({ type: 'removed', text: midBase[i], baseLine: prefix + i + 1, targetLine: null });
      }
      for (let j = 0; j < n; j += 1) {
        lines.push({ type: 'added', text: midTarget[j], baseLine: null, targetLine: prefix + j + 1 });
      }
    }
  }

  for (let k = 0; k < suffix; k += 1) {
    const baseIdx = baseLen - suffix + k;
    const targetIdx = targetLen - suffix + k;
    lines.push({
      type: 'context',
      text: baseItems[baseIdx],
      baseLine: baseIdx + 1,
      targetLine: targetIdx + 1,
    });
  }

  return lines;
}

/**
 * Group diff lines into unified hunks with optional context lines and changed-only filtering.
 * @param {Array<{ type: 'context' | 'added' | 'removed', text: string, baseLine: number | null, targetLine: number | null }>} lines
 * @param {{ contextLines?: number, changedOnly?: boolean }} [options]
 * @returns {Array<{ baseStart: number, baseCount: number, targetStart: number, targetCount: number, lines: Array<{ type: 'context' | 'added' | 'removed', text: string, baseLine: number | null, targetLine: number | null }> }>}
 */
export function buildUnifiedHunks(lines, options = {}) {
  const changedOnly = Boolean(options?.changedOnly);
  const contextLines = changedOnly ? 0 : Math.max(0, options?.contextLines ?? 3);

  const changeIndices = [];
  for (let i = 0; i < lines.length; i += 1) {
    if (lines[i].type !== 'context') changeIndices.push(i);
  }
  if (changeIndices.length === 0) return [];

  /** @type {Array<[number, number]>} */
  const ranges = [];
  for (const idx of changeIndices) {
    const start = Math.max(0, idx - contextLines);
    const end = Math.min(lines.length - 1, idx + contextLines);
    if (ranges.length > 0 && start <= ranges[ranges.length - 1][1] + 1) {
      ranges[ranges.length - 1][1] = Math.max(ranges[ranges.length - 1][1], end);
    } else {
      ranges.push([start, end]);
    }
  }

  return ranges.map(([start, end]) => {
    const slice = lines.slice(start, end + 1);
    const firstBase = slice.find(line => line.baseLine !== null)?.baseLine ?? 0;
    const firstTarget = slice.find(line => line.targetLine !== null)?.targetLine ?? 0;
    const baseCount = slice.filter(line => line.type !== 'added').length;
    const targetCount = slice.filter(line => line.type !== 'removed').length;
    return {
      baseStart: firstBase,
      baseCount,
      targetStart: firstTarget,
      targetCount,
      lines: slice,
    };
  });
}

/**
 * Pair diff lines into aligned side-by-side rows for split view.
 * @param {Array<{ type: 'context' | 'added' | 'removed', text: string, baseLine: number | null, targetLine: number | null }>} lines
 * @param {{ changedOnly?: boolean }} [options]
 * @returns {Array<{ left: { type: 'context' | 'added' | 'removed', text: string, baseLine: number | null, targetLine: number | null } | null, right: { type: 'context' | 'added' | 'removed', text: string, baseLine: number | null, targetLine: number | null } | null, changed: boolean }>}
 */
export function buildSideBySideRows(lines, options = {}) {
  const changedOnly = Boolean(options?.changedOnly);
  /** @type {Array<{ left: { type: 'context' | 'added' | 'removed', text: string, baseLine: number | null, targetLine: number | null } | null, right: { type: 'context' | 'added' | 'removed', text: string, baseLine: number | null, targetLine: number | null } | null, changed: boolean }>} */
  const rows = [];
  let i = 0;

  while (i < lines.length) {
    if (lines[i].type === 'context') {
      if (!changedOnly) {
        rows.push({ left: lines[i], right: lines[i], changed: false });
      }
      i += 1;
      continue;
    }

    const removed = [];
    const added = [];
    while (i < lines.length && lines[i].type === 'removed') {
      removed.push(lines[i]);
      i += 1;
    }
    while (i < lines.length && lines[i].type === 'added') {
      added.push(lines[i]);
      i += 1;
    }
    const maxCount = Math.max(removed.length, added.length);
    for (let k = 0; k < maxCount; k += 1) {
      rows.push({
        left: removed[k] ?? null,
        right: added[k] ?? null,
        changed: true,
      });
    }
  }

  return rows;
}

/**
 * Compute unified and side-by-side diffs between two document revision snapshots.
 * @param {{ title: string, department: string, body: string }} base
 * @param {{ title: string, department: string, body: string }} target
 * @param {{ contextLines?: number, changedOnly?: boolean, maxLines?: number }} [options]
 * @returns {{
 *   mode: 'line' | 'paragraph',
 *   hunks: Array<{ baseStart: number, baseCount: number, targetStart: number, targetCount: number, lines: Array<{ type: 'context' | 'added' | 'removed', text: string, baseLine: number | null, targetLine: number | null }> }>,
 *   sideBySideRows: Array<{ left: { type: 'context' | 'added' | 'removed', text: string, baseLine: number | null, targetLine: number | null } | null, right: { type: 'context' | 'added' | 'removed', text: string, baseLine: number | null, targetLine: number | null } | null, changed: boolean }>,
 *   metadataDiffs: Array<{ field: 'title' | 'department', label: string, before: string, after: string, changed: boolean }>,
 *   stats: { added: number, removed: number, unchanged: number, totalHunks: number },
 *   identical: boolean,
 *   truncatedToParagraph: boolean
 * }}
 */
export function computeRevisionDiff(base, target, options = {}) {
  const maxLines = options?.maxLines ?? MAX_LINE_DIFF_LINES;
  const baseTitle = base?.title ?? '';
  const targetTitle = target?.title ?? '';
  const baseDept = base?.department ?? '';
  const targetDept = target?.department ?? '';
  const baseBody = base?.body ?? '';
  const targetBody = target?.body ?? '';

  /** @type {Array<{ field: 'title' | 'department', label: string, before: string, after: string, changed: boolean }>} */
  const metadataDiffs = [
    { field: 'title', label: 'Título', before: baseTitle, after: targetTitle, changed: baseTitle !== targetTitle },
    { field: 'department', label: 'Departamento', before: baseDept, after: targetDept, changed: baseDept !== targetDept },
  ];

  const baseLines = splitLines(baseBody);
  const targetLines = splitLines(targetBody);
  const exceedsLineBudget = baseLines.length > maxLines || targetLines.length > maxLines;
  const exceedsCharBudget =
    baseBody.length >= LARGE_DOCUMENT_CHAR_THRESHOLD
    || targetBody.length >= LARGE_DOCUMENT_CHAR_THRESHOLD;

  /** @type {'line' | 'paragraph'} */
  let mode = 'line';
  let truncatedToParagraph = false;
  let diffLines;

  if (exceedsLineBudget || exceedsCharBudget) {
    mode = 'paragraph';
    truncatedToParagraph = true;
    diffLines = diffSequence(splitParagraphs(baseBody), splitParagraphs(targetBody));
  } else {
    diffLines = diffSequence(baseLines, targetLines);
  }

  let added = 0;
  let removed = 0;
  let unchanged = 0;
  for (const line of diffLines) {
    if (line.type === 'added') added += 1;
    else if (line.type === 'removed') removed += 1;
    else unchanged += 1;
  }

  const hunks = buildUnifiedHunks(diffLines, options);
  const sideBySideRows = buildSideBySideRows(diffLines, options);
  const hasMetadataChange = metadataDiffs.some(item => item.changed);
  const identical = added === 0 && removed === 0 && !hasMetadataChange;

  return {
    mode,
    hunks,
    sideBySideRows,
    metadataDiffs,
    stats: {
      added,
      removed,
      unchanged,
      totalHunks: hunks.length,
    },
    identical,
    truncatedToParagraph,
  };
}
