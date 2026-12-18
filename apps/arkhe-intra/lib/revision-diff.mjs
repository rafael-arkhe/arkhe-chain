/**
 * Pure revision diff engine contract for Arkhe-Intra multi-cycle comparison.
 * Supports unified hunks, side-by-side row pairing, changed-only filtering,
 * metadata diffs (title, department), and paragraph fallback for large documents.
 */

export const MAX_LINE_DIFF_LINES = 2000;
export const LARGE_DOCUMENT_CHAR_THRESHOLD = 50000;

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
 * Group diff lines into unified hunks with optional context lines and changed-only filtering.
 * @param {Array<{ type: 'context' | 'added' | 'removed', text: string, baseLine: number | null, targetLine: number | null }>} lines
 * @param {{ contextLines?: number, changedOnly?: boolean }} [options]
 * @returns {Array<{ baseStart: number, baseCount: number, targetStart: number, targetCount: number, lines: Array<{ type: 'context' | 'added' | 'removed', text: string, baseLine: number | null, targetLine: number | null }> }>}
 */
export function buildUnifiedHunks(lines, options = {}) {
  void lines;
  void options;
  return [];
}

/**
 * Pair diff lines into aligned side-by-side rows for split view.
 * @param {Array<{ type: 'context' | 'added' | 'removed', text: string, baseLine: number | null, targetLine: number | null }>} lines
 * @param {{ changedOnly?: boolean }} [options]
 * @returns {Array<{ left: { type: 'context' | 'added' | 'removed', text: string, baseLine: number | null, targetLine: number | null } | null, right: { type: 'context' | 'added' | 'removed', text: string, baseLine: number | null, targetLine: number | null } | null, changed: boolean }>}
 */
export function buildSideBySideRows(lines, options = {}) {
  void lines;
  void options;
  return [];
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
  void base;
  void target;
  void options;
  return {
    mode: 'line',
    hunks: [],
    sideBySideRows: [],
    metadataDiffs: [],
    stats: { added: 0, removed: 0, unchanged: 0, totalHunks: 0 },
    identical: true,
    truncatedToParagraph: false,
  };
}
