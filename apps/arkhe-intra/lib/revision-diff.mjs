/**
 * Pure revision diff engine for Arkhe-Intra inline diff and multi-cycle comparison.
 * Supports unified hunks, side-by-side row pairing, changed-only filtering,
 * metadata diffs (title, department), and bounded paragraph fallback for large documents
 * (> 2,000 lines per revision or >= 50,000 characters).
 */

export const MAX_LCS_LINES = 2000;
export const MAX_LINE_DIFF_LINES = MAX_LCS_LINES;
export const LARGE_DOCUMENT_CHAR_THRESHOLD = 50000;
const MAX_LCS_CELLS = (MAX_LCS_LINES + 1) * (MAX_LCS_LINES + 1);

/**
 * @typedef {{ title?: string; department?: string; body?: string }} RevisionContent
 * @typedef {{
 *   type: 'unchanged' | 'added' | 'removed';
 *   text: string;
 *   oldLine: number | null;
 *   newLine: number | null;
 *   baseLine: number | null;
 *   targetLine: number | null;
 * }} DiffLine
 * @typedef {{
 *   oldStart: number;
 *   oldCount: number;
 *   newStart: number;
 *   newCount: number;
 *   baseStart: number;
 *   baseCount: number;
 *   targetStart: number;
 *   targetCount: number;
 *   lines: DiffLine[];
 * }} DiffHunk
 * @typedef {{ left: DiffLine | null; right: DiffLine | null; changed: boolean }} SideBySideRow
 * @typedef {{ field: 'title' | 'department'; label: string; before: string; after: string; changed: boolean }} FieldDiff
 * @typedef {{
 *   mode: 'line' | 'paragraph';
 *   granularity: 'line' | 'paragraph';
 *   titleChanged: boolean;
 *   departmentChanged: boolean;
 *   bodyChanged: boolean;
 *   hasChanges: boolean;
 *   previousTitle: string;
 *   currentTitle: string;
 *   previousDepartment: string;
 *   currentDepartment: string;
 *   addedCount: number;
 *   removedCount: number;
 *   unchangedCount: number;
 *   lines: DiffLine[];
 *   hunks: DiffHunk[];
 *   sideBySideRows: SideBySideRow[];
 *   metadataDiffs: FieldDiff[];
 *   stats: { added: number; removed: number; unchanged: number; totalHunks: number };
 *   identical: boolean;
 *   truncatedToParagraph: boolean;
 * }} RevisionDiff
 */

/**
 * Invert base and target revision identifiers.
 * @param {number} baseRevision
 * @param {number} targetRevision
 * @returns {{ baseRevision: number; targetRevision: number }}
 */
export function swapRevisionSelection(baseRevision, targetRevision) {
  return {
    baseRevision: targetRevision,
    targetRevision: baseRevision,
  };
}

/**
 * Resolve effective base and target revision entries in O(1) amortized time using a Map index.
 * @template {{ revision: number }} T
 * @param {Map<number, T>} entryByRevision
 * @param {number} baseRevision
 * @param {number} targetRevision
 * @param {number} defaultBase
 * @param {number} defaultTarget
 * @returns {{
 *   effectiveBaseRev: number;
 *   effectiveTargetRev: number;
 *   baseEntry: T | undefined;
 *   targetEntry: T | undefined;
 * }}
 */
export function resolveRevisionPair(
  entryByRevision,
  baseRevision,
  targetRevision,
  defaultBase,
  defaultTarget,
) {
  const effectiveBaseRev = entryByRevision.has(baseRevision) ? baseRevision : defaultBase;
  const effectiveTargetRev = entryByRevision.has(targetRevision) ? targetRevision : defaultTarget;
  return {
    effectiveBaseRev,
    effectiveTargetRev,
    baseEntry: entryByRevision.get(effectiveBaseRev),
    targetEntry: entryByRevision.get(effectiveTargetRev),
  };
}

/**
 * Deduplicate revision entries in O(k) time using a Map keyed by revision number,
 * preserving first-seen order and discarding nullish items.
 * @template {{ revision: number }} T
 * @param {Iterable<T | null | undefined>} entries
 * @returns {T[]}
 */
export function collectUniqueRevisions(entries) {
  /** @type {Map<number, T>} */
  const unique = new Map();
  for (const entry of entries) {
    if (!entry) continue;
    if (!unique.has(entry.revision)) {
      unique.set(entry.revision, entry);
    }
  }
  return Array.from(unique.values());
}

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
 * @param {string | undefined | null} text
 * @returns {string}
 */
function normalizeText(text) {
  return typeof text === 'string' ? text.replace(/\r\n?/g, '\n') : '';
}

/**
 * Split normalized text into lines.
 * @param {string} text
 * @returns {string[]}
 */
function splitLines(text) {
  if (text.length === 0) return [];
  return text.split('\n');
}

/**
 * Split normalized text into paragraph blocks bounded by maxSegments.
 * @param {string} text
 * @param {number} maxSegments
 * @returns {string[]}
 */
function splitParagraphsBounded(text, maxSegments) {
  if (text.length === 0) return [];
  const raw = text.split(/\n\s*\n/);
  if (raw.length <= maxSegments) return raw;
  const groupSize = Math.ceil(raw.length / maxSegments);
  /** @type {string[]} */
  const grouped = [];
  for (let i = 0; i < raw.length; i += groupSize) {
    grouped.push(raw.slice(i, i + groupSize).join('\n\n'));
  }
  return grouped;
}

/**
 * @param {'unchanged' | 'added' | 'removed'} type
 * @param {string} text
 * @param {number | null} oldLine
 * @param {number | null} newLine
 * @returns {DiffLine}
 */
function makeLine(type, text, oldLine, newLine) {
  return {
    type,
    text,
    oldLine,
    newLine,
    baseLine: oldLine,
    targetLine: newLine,
  };
}

/**
 * Trim common prefix and suffix, then run bounded LCS DP on the middle slice.
 * @param {string[]} prevItems
 * @param {string[]} currItems
 * @returns {DiffLine[]}
 */
function diffSequence(prevItems, currItems) {
  const prevLen = prevItems.length;
  const currLen = currItems.length;

  let prefix = 0;
  const minLen = Math.min(prevLen, currLen);
  while (prefix < minLen && prevItems[prefix] === currItems[prefix]) {
    prefix += 1;
  }

  let suffix = 0;
  while (
    suffix < minLen - prefix &&
    prevItems[prevLen - 1 - suffix] === currItems[currLen - 1 - suffix]
  ) {
    suffix += 1;
  }

  /** @type {DiffLine[]} */
  const result = [];
  for (let i = 0; i < prefix; i += 1) {
    result.push(makeLine('unchanged', prevItems[i], i + 1, i + 1));
  }

  const midPrev = prevItems.slice(prefix, prevLen - suffix);
  const midCurr = currItems.slice(prefix, currLen - suffix);
  const m = midPrev.length;
  const n = midCurr.length;

  if (m === 0 && n > 0) {
    for (let j = 0; j < n; j += 1) {
      result.push(makeLine('added', midCurr[j], null, prefix + j + 1));
    }
  } else if (n === 0 && m > 0) {
    for (let i = 0; i < m; i += 1) {
      result.push(makeLine('removed', midPrev[i], prefix + i + 1, null));
    }
  } else if (m > 0 && n > 0) {
    if ((m + 1) * (n + 1) <= MAX_LCS_CELLS) {
      const stride = n + 1;
      const dp = new Int32Array((m + 1) * stride);

      for (let i = m - 1; i >= 0; i -= 1) {
        const rowOffset = i * stride;
        const nextRowOffset = (i + 1) * stride;
        const a = midPrev[i];
        for (let j = n - 1; j >= 0; j -= 1) {
          if (a === midCurr[j]) {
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
        if (midPrev[i] === midCurr[j]) {
          result.push(makeLine('unchanged', midPrev[i], prefix + i + 1, prefix + j + 1));
          i += 1;
          j += 1;
        } else if (dp[(i + 1) * stride + j] >= dp[i * stride + j + 1]) {
          result.push(makeLine('removed', midPrev[i], prefix + i + 1, null));
          i += 1;
        } else {
          result.push(makeLine('added', midCurr[j], null, prefix + j + 1));
          j += 1;
        }
      }
      while (i < m) {
        result.push(makeLine('removed', midPrev[i], prefix + i + 1, null));
        i += 1;
      }
      while (j < n) {
        result.push(makeLine('added', midCurr[j], null, prefix + j + 1));
        j += 1;
      }
    } else {
      for (let i = 0; i < m; i += 1) {
        result.push(makeLine('removed', midPrev[i], prefix + i + 1, null));
      }
      for (let j = 0; j < n; j += 1) {
        result.push(makeLine('added', midCurr[j], null, prefix + j + 1));
      }
    }
  }

  for (let k = 0; k < suffix; k += 1) {
    const oldIdx = prevLen - suffix + k;
    const newIdx = currLen - suffix + k;
    result.push(makeLine('unchanged', prevItems[oldIdx], oldIdx + 1, newIdx + 1));
  }

  return result;
}

/**
 * Group diff lines into unified hunks with optional context lines and changed-only filtering.
 * @param {DiffLine[]} lines
 * @param {number | { contextLines?: number; changedOnly?: boolean }} [options]
 * @returns {DiffHunk[]}
 */
export function buildUnifiedHunks(lines, options = {}) {
  const normalizedOptions = typeof options === 'number' ? { contextLines: options } : (options ?? {});
  const changedOnly = Boolean(normalizedOptions.changedOnly);
  const rawContext = normalizedOptions.contextLines;
  const contextLines = changedOnly
    ? 0
    : typeof rawContext === 'number' && rawContext >= 0
      ? Math.floor(rawContext)
      : 3;

  /** @type {number[]} */
  const changedIndices = [];
  for (let i = 0; i < lines.length; i += 1) {
    if (lines[i].type !== 'unchanged' && lines[i].type !== 'context') changedIndices.push(i);
  }
  if (changedIndices.length === 0) return [];

  /** @type {Array<[number, number]>} */
  const ranges = [];
  for (const idx of changedIndices) {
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
    const firstOld = slice.find(line => (line.oldLine ?? line.baseLine) !== null);
    const firstNew = slice.find(line => (line.newLine ?? line.targetLine) !== null);
    const oldStart = firstOld ? (firstOld.oldLine ?? firstOld.baseLine ?? 0) : 0;
    const newStart = firstNew ? (firstNew.newLine ?? firstNew.targetLine ?? 0) : 0;
    const oldCount = slice.filter(line => line.type !== 'added').length;
    const newCount = slice.filter(line => line.type !== 'removed').length;
    return {
      oldStart,
      oldCount,
      newStart,
      newCount,
      baseStart: oldStart,
      baseCount: oldCount,
      targetStart: newStart,
      targetCount: newCount,
      lines: slice,
    };
  });
}

/**
 * Pair diff lines into aligned side-by-side rows for split view.
 * @param {DiffLine[]} lines
 * @param {{ changedOnly?: boolean }} [options]
 * @returns {SideBySideRow[]}
 */
export function buildSideBySideRows(lines, options = {}) {
  const changedOnly = Boolean(options?.changedOnly);
  /** @type {SideBySideRow[]} */
  const rows = [];
  let i = 0;

  while (i < lines.length) {
    if (lines[i].type === 'unchanged' || lines[i].type === 'context') {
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
 * @param {RevisionContent} previous
 * @param {RevisionContent} current
 * @param {{ contextLines?: number; changedOnly?: boolean; maxLines?: number; maxLcsLines?: number }} [options]
 * @returns {RevisionDiff}
 */
export function computeRevisionDiff(previous, current, options = {}) {
  const requestedMax = options?.maxLines ?? options?.maxLcsLines;
  const maxLines =
    typeof requestedMax === 'number' && requestedMax > 0
      ? Math.floor(requestedMax)
      : MAX_LCS_LINES;

  const previousTitle = typeof previous?.title === 'string' ? previous.title : '';
  const currentTitle = typeof current?.title === 'string' ? current.title : '';
  const previousDepartment = typeof previous?.department === 'string' ? previous.department : '';
  const currentDepartment = typeof current?.department === 'string' ? current.department : '';

  const prevBody = normalizeText(previous?.body);
  const currBody = normalizeText(current?.body);
  const prevLines = splitLines(prevBody);
  const currLines = splitLines(currBody);

  const exceedsLineBudget = prevLines.length > maxLines || currLines.length > maxLines;
  const exceedsCharBudget =
    prevBody.length >= LARGE_DOCUMENT_CHAR_THRESHOLD ||
    currBody.length >= LARGE_DOCUMENT_CHAR_THRESHOLD;

  /** @type {'line' | 'paragraph'} */
  let mode = 'line';
  let truncatedToParagraph = false;
  /** @type {DiffLine[]} */
  let lines;

  if (exceedsLineBudget || exceedsCharBudget) {
    mode = 'paragraph';
    truncatedToParagraph = true;
    const prevParagraphs = splitParagraphsBounded(prevBody, maxLines);
    const currParagraphs = splitParagraphsBounded(currBody, maxLines);
    lines = diffSequence(prevParagraphs, currParagraphs);
  } else {
    lines = diffSequence(prevLines, currLines);
  }

  let addedCount = 0;
  let removedCount = 0;
  let unchangedCount = 0;
  for (const line of lines) {
    if (line.type === 'added') addedCount += 1;
    else if (line.type === 'removed') removedCount += 1;
    else unchangedCount += 1;
  }

  const titleChanged = previousTitle !== currentTitle;
  const departmentChanged = previousDepartment !== currentDepartment;
  const bodyChanged = addedCount > 0 || removedCount > 0;
  const hasChanges = titleChanged || departmentChanged || bodyChanged;

  /** @type {FieldDiff[]} */
  const metadataDiffs = [
    { field: 'title', label: 'Título', before: previousTitle, after: currentTitle, changed: titleChanged },
    { field: 'department', label: 'Departamento', before: previousDepartment, after: currentDepartment, changed: departmentChanged },
  ];

  const hunks = buildUnifiedHunks(lines, options);
  const sideBySideRows = buildSideBySideRows(lines, options);

  return {
    mode,
    granularity: mode,
    titleChanged,
    departmentChanged,
    bodyChanged,
    hasChanges,
    previousTitle,
    currentTitle,
    previousDepartment,
    currentDepartment,
    addedCount,
    removedCount,
    unchangedCount,
    lines,
    hunks,
    sideBySideRows,
    metadataDiffs,
    stats: {
      added: addedCount,
      removed: removedCount,
      unchanged: unchangedCount,
      totalHunks: hunks.length,
    },
    identical: !hasChanges,
    truncatedToParagraph,
  };
}

/**
 * Serializa um `RevisionDiff` em texto unificado (`---` / `+++` / `@@` e linhas `+`/`-`/` `)
 * de forma determinística em tempo O(L) e espaço O(L).
 * Falha fechado retornando `''` quando `!diff` ou `diff.hunks.length === 0`.
 *
 * @param {RevisionDiff | null | undefined} diff
 * @param {{ baseRev?: number | string; targetRev?: number | string; documentTitle?: string }} [options]
 * @returns {string}
 */
export function formatUnifiedDiffText(diff, options = {}) {
  if (!diff || !Array.isArray(diff.hunks) || diff.hunks.length === 0) {
    return '';
  }

  const rawTitle = typeof options?.documentTitle === 'string' ? options.documentTitle.trim() : '';
  const titleLabel = rawTitle.length > 0 ? rawTitle : 'documento';
  const baseLabel =
    options?.baseRev !== undefined && options?.baseRev !== null ? `v${options.baseRev}` : 'base';
  const targetLabel =
    options?.targetRev !== undefined && options?.targetRev !== null ? `v${options.targetRev}` : 'alvo';

  /** @type {string[]} */
  const out = [`--- ${titleLabel} (${baseLabel})`, `+++ ${titleLabel} (${targetLabel})`];

  for (const hunk of diff.hunks) {
    const oldStart = hunk.baseStart ?? hunk.oldStart ?? 0;
    const oldCount = hunk.baseCount ?? hunk.oldCount ?? 0;
    const newStart = hunk.targetStart ?? hunk.newStart ?? 0;
    const newCount = hunk.targetCount ?? hunk.newCount ?? 0;
    out.push(`@@ -${oldStart},${oldCount} +${newStart},${newCount} @@`);

    const hunkLines = Array.isArray(hunk.lines) ? hunk.lines : [];
    for (const line of hunkLines) {
      const prefix = line.type === 'added' ? '+' : line.type === 'removed' ? '-' : ' ';
      const text = typeof line.text === 'string' ? line.text : '';
      out.push(`${prefix}${text}`);
    }
  }

  return out.join('\n');
}
