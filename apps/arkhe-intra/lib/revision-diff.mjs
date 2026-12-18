/**
 * Módulo sem dependências externas para cálculo de diff unificado entre revisões de documentos.
 * Limita a computação LCS linha a linha a 2.000 linhas por revisão e usa comparação por
 * parágrafos como fallback para documentos extensos (até 50.000 caracteres).
 */

export const MAX_LCS_LINES = 2000;

/**
 * @typedef {{ title?: string; department?: string; body?: string }} RevisionContent
 * @typedef {{ type: 'unchanged' | 'added' | 'removed'; text: string; oldLine: number | null; newLine: number | null }} DiffLine
 * @typedef {{ oldStart: number; oldCount: number; newStart: number; newCount: number; lines: DiffLine[] }} DiffHunk
 * @typedef {{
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
 * }} RevisionDiff
 */

/**
 * @param {string | undefined | null} text
 * @returns {string}
 */
function normalizeText(text) {
  return typeof text === 'string' ? text.replace(/\r\n?/g, '\n') : '';
}

/**
 * @param {string} text
 * @returns {string[]}
 */
function splitLines(text) {
  if (text.length === 0) return [];
  return text.split('\n');
}

/**
 * @param {string} text
 * @param {number} maxSegments
 * @returns {string[]}
 */
function splitParagraphsBounded(text, maxSegments) {
  if (text.length === 0) return [];
  const raw = text.split(/\n{2,}/);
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
 * Computa diff via LCS com corte prévio de prefixo e sufixo comuns.
 * @param {string[]} prevItems
 * @param {string[]} currItems
 * @returns {DiffLine[]}
 */
function diffSequence(prevItems, currItems) {
  let prefix = 0;
  const minLen = Math.min(prevItems.length, currItems.length);
  while (prefix < minLen && prevItems[prefix] === currItems[prefix]) {
    prefix += 1;
  }

  let suffix = 0;
  while (
    suffix < minLen - prefix &&
    prevItems[prevItems.length - 1 - suffix] === currItems[currItems.length - 1 - suffix]
  ) {
    suffix += 1;
  }

  const midPrev = prevItems.slice(prefix, prevItems.length - suffix);
  const midCurr = currItems.slice(prefix, currItems.length - suffix);
  const m = midPrev.length;
  const n = midCurr.length;

  /** @type {DiffLine[]} */
  const result = [];

  for (let i = 0; i < prefix; i += 1) {
    result.push({ type: 'unchanged', text: prevItems[i], oldLine: i + 1, newLine: i + 1 });
  }

  if (m === 0 && n > 0) {
    for (let j = 0; j < n; j += 1) {
      result.push({ type: 'added', text: midCurr[j], oldLine: null, newLine: prefix + j + 1 });
    }
  } else if (n === 0 && m > 0) {
    for (let i = 0; i < m; i += 1) {
      result.push({ type: 'removed', text: midPrev[i], oldLine: prefix + i + 1, newLine: null });
    }
  } else if (m > 0 && n > 0) {
    const stride = n + 1;
    const dp = new Uint16Array((m + 1) * stride);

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
        result.push({
          type: 'unchanged',
          text: midPrev[i],
          oldLine: prefix + i + 1,
          newLine: prefix + j + 1,
        });
        i += 1;
        j += 1;
      } else if (dp[(i + 1) * stride + j] >= dp[i * stride + j + 1]) {
        result.push({
          type: 'removed',
          text: midPrev[i],
          oldLine: prefix + i + 1,
          newLine: null,
        });
        i += 1;
      } else {
        result.push({
          type: 'added',
          text: midCurr[j],
          oldLine: null,
          newLine: prefix + j + 1,
        });
        j += 1;
      }
    }

    while (i < m) {
      result.push({ type: 'removed', text: midPrev[i], oldLine: prefix + i + 1, newLine: null });
      i += 1;
    }
    while (j < n) {
      result.push({ type: 'added', text: midCurr[j], oldLine: null, newLine: prefix + j + 1 });
      j += 1;
    }
  }

  for (let k = 0; k < suffix; k += 1) {
    const oldIdx = prevItems.length - suffix + k;
    const newIdx = currItems.length - suffix + k;
    result.push({
      type: 'unchanged',
      text: prevItems[oldIdx],
      oldLine: oldIdx + 1,
      newLine: newIdx + 1,
    });
  }

  return result;
}

/**
 * Agrupa linhas alteradas em hunks unificados com linhas de contexto.
 * @param {DiffLine[]} lines
 * @param {number} contextLines
 * @returns {DiffHunk[]}
 */
function buildUnifiedHunks(lines, contextLines) {
  /** @type {number[]} */
  const changedIndices = [];
  for (let i = 0; i < lines.length; i += 1) {
    if (lines[i].type !== 'unchanged') changedIndices.push(i);
  }
  if (changedIndices.length === 0) return [];

  /** @type {Array<[number, number]>} */
  const ranges = [];
  for (const idx of changedIndices) {
    const start = Math.max(0, idx - contextLines);
    const end = Math.min(lines.length - 1, idx + contextLines);
    if (ranges.length === 0 || start > ranges[ranges.length - 1][1] + 1) {
      ranges.push([start, end]);
    } else {
      ranges[ranges.length - 1][1] = Math.max(ranges[ranges.length - 1][1], end);
    }
  }

  return ranges.map(([start, end]) => {
    const slice = lines.slice(start, end + 1);
    const firstOld = slice.find(line => line.oldLine !== null)?.oldLine ?? 0;
    const firstNew = slice.find(line => line.newLine !== null)?.newLine ?? 0;
    const oldCount = slice.filter(line => line.type !== 'added').length;
    const newCount = slice.filter(line => line.type !== 'removed').length;
    return {
      oldStart: firstOld,
      oldCount,
      newStart: firstNew,
      newCount,
      lines: slice,
    };
  });
}

/**
 * Calcula o diff unificado entre o snapshot arquivado e a revisão atual do documento.
 *
 * @param {RevisionContent} previous
 * @param {RevisionContent} current
 * @param {{ contextLines?: number; maxLcsLines?: number }} [options]
 * @returns {RevisionDiff}
 */
export function computeRevisionDiff(previous, current, options = {}) {
  const contextLines =
    typeof options.contextLines === 'number' && options.contextLines >= 0
      ? Math.floor(options.contextLines)
      : 3;
  const maxLcsLines =
    typeof options.maxLcsLines === 'number' && options.maxLcsLines > 0
      ? Math.floor(options.maxLcsLines)
      : MAX_LCS_LINES;

  const previousTitle = typeof previous?.title === 'string' ? previous.title : '';
  const currentTitle = typeof current?.title === 'string' ? current.title : '';
  const previousDepartment = typeof previous?.department === 'string' ? previous.department : '';
  const currentDepartment = typeof current?.department === 'string' ? current.department : '';

  const prevBody = normalizeText(previous?.body);
  const currBody = normalizeText(current?.body);
  const prevLines = splitLines(prevBody);
  const currLines = splitLines(currBody);

  /** @type {'line' | 'paragraph'} */
  let granularity = 'line';
  /** @type {DiffLine[]} */
  let lines;

  if (prevLines.length > maxLcsLines || currLines.length > maxLcsLines) {
    granularity = 'paragraph';
    const prevParagraphs = splitParagraphsBounded(prevBody, maxLcsLines);
    const currParagraphs = splitParagraphsBounded(currBody, maxLcsLines);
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
  const hunks = buildUnifiedHunks(lines, contextLines);

  return {
    granularity,
    titleChanged,
    departmentChanged,
    bodyChanged,
    hasChanges: titleChanged || departmentChanged || bodyChanged,
    previousTitle,
    currentTitle,
    previousDepartment,
    currentDepartment,
    addedCount,
    removedCount,
    unchangedCount,
    lines,
    hunks,
  };
}
