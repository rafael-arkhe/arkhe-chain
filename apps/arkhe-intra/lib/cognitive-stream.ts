/**
 * Contrato canônico `CognitiveStreamEventV1` e parser fail-closed para o
 * Composer Cognitivo do Arkhe (`BitLLM 127.0.0.1:7778` e `Ollama local`).
 *
 * Disciplina epistêmica:
 * - Default fail-closed: nenhum runtime é selecionado automaticamente; o envio
 *   só é habilitado após seleção explícita + health check local bem-sucedido.
 * - Loopback estrito (RFC 6761 / SA-I13): apenas `127.0.0.1`, `localhost`, `::1` ou subdomínios `*.localhost` nas portas autorizadas.
 * - Qualquer evento malformado ou fora do esquema é rejeitado em modo fail-closed.
 */

export const COGNITIVE_STREAM_SCHEMA_VERSION = 'arkhe.cognitive_stream.v1' as const;

export type CognitiveRuntimeId = 'bitllm-local-7778' | 'ollama-local';

export type CognitiveRuntimeSelection = CognitiveRuntimeId | null;

export type CognitiveRuntimeHealthStatus = 'unverified' | 'checking' | 'healthy' | 'unhealthy';

export interface CognitiveRuntimeHealth {
  status: CognitiveRuntimeHealthStatus;
  checkedAtUtc: string | null;
  detailPtBr: string;
  endpointUrl: string;
}

export interface CognitiveRuntimeDescriptor {
  readonly id: CognitiveRuntimeId;
  readonly label: string;
  readonly shortLabel: string;
  readonly baseUrl: string;
  readonly healthUrl: string;
  readonly streamUrl: string;
  readonly descriptionPtBr: string;
}

export const COGNITIVE_RUNTIMES: Readonly<Record<CognitiveRuntimeId, CognitiveRuntimeDescriptor>> = {
  'bitllm-local-7778': {
    id: 'bitllm-local-7778',
    label: 'BitLLM Local (127.0.0.1:7778)',
    shortLabel: 'BitLLM 7778',
    baseUrl: 'http://127.0.0.1:7778',
    healthUrl: 'http://127.0.0.1:7778/health',
    streamUrl: 'http://127.0.0.1:7778/v1/cognitive/stream',
    descriptionPtBr: 'Motor BitLLM em loopback local 127.0.0.1:7778 com eventos tipados, citações JCS e DPG S1.',
  },
  'ollama-local': {
    id: 'ollama-local',
    label: 'Ollama Local (127.0.0.1:11434)',
    shortLabel: 'Ollama Local',
    baseUrl: 'http://127.0.0.1:11434',
    healthUrl: 'http://127.0.0.1:11434/api/tags',
    streamUrl: 'http://127.0.0.1:11434/api/chat',
    descriptionPtBr: 'Runtime Ollama em loopback local 127.0.0.1:11434 sob envelopamento fail-closed.',
  },
};

export const COGNITIVE_RUNTIME_IDS: readonly CognitiveRuntimeId[] = [
  'bitllm-local-7778',
  'ollama-local',
];

export type CognitiveCitationSignatureStatus = 'VERIFIED' | 'UNVERIFIED' | 'INVALID';

export type CognitiveWormGraphPolarity = 'POS' | 'NEG';

export type CognitiveToolCallStatus = 'proposed' | 'blocked' | 'executed';

interface CognitiveStreamEventBase {
  readonly schema?: typeof COGNITIVE_STREAM_SCHEMA_VERSION;
  readonly runtime: CognitiveRuntimeId;
  readonly seq?: number;
  readonly timestamp_utc?: string;
}

export interface CognitiveReasoningDeltaEvent extends CognitiveStreamEventBase {
  readonly type: 'reasoning_delta';
  readonly delta: string;
}

export interface CognitiveOutputDeltaEvent extends CognitiveStreamEventBase {
  readonly type: 'output_delta';
  readonly delta: string;
}

export interface CognitiveToolCallEvent extends CognitiveStreamEventBase {
  readonly type: 'tool_call';
  readonly call_id: string;
  readonly tool_name: string;
  readonly arguments_jcs: string;
  readonly status: CognitiveToolCallStatus;
}

export interface CognitiveCitationEvent extends CognitiveStreamEventBase {
  readonly type: 'citation';
  readonly jcs_sha256: string;
  readonly source_uri: string;
  readonly signature_status: CognitiveCitationSignatureStatus;
  readonly label?: string;
}

export interface CognitiveDpgRejectEvent extends CognitiveStreamEventBase {
  readonly type: 'dpg_reject';
  readonly code: 'REJECTED_UNGROUNDED';
  readonly reason_pt_br: string;
}

export interface CognitiveWormGraphEdgeEvent extends CognitiveStreamEventBase {
  readonly type: 'wormgraph_edge';
  readonly node_id: string;
  readonly parent_jcs_sha256: string;
  readonly polarity: CognitiveWormGraphPolarity;
  readonly label_pt_br?: string;
}

export type CognitiveStreamEventV1 =
  | CognitiveReasoningDeltaEvent
  | CognitiveOutputDeltaEvent
  | CognitiveToolCallEvent
  | CognitiveCitationEvent
  | CognitiveDpgRejectEvent
  | CognitiveWormGraphEdgeEvent;

export type CognitiveStreamEventParseResult =
  | { readonly ok: true; readonly event: CognitiveStreamEventV1 }
  | { readonly ok: false; readonly error: string };

export interface CognitiveStreamTurnState {
  readonly runtime: CognitiveRuntimeId;
  readonly reasoning: string;
  readonly output: string;
  readonly toolCalls: readonly CognitiveToolCallEvent[];
  readonly citations: readonly CognitiveCitationEvent[];
  readonly dpgReject: CognitiveDpgRejectEvent | null;
  readonly wormgraphEdges: readonly CognitiveWormGraphEdgeEvent[];
  readonly eventCount: number;
}

export interface CognitiveCitationEvidencePayload {
  readonly schema: 'arkhe.agi_evidence_citation.v1';
  readonly rfc: 'RFC-8785-JCS';
  readonly runtime: CognitiveRuntimeId;
  readonly jcs_sha256: string;
  readonly source_uri: string;
  readonly signature_status: CognitiveCitationSignatureStatus;
  readonly label: string | null;
  readonly request_id: string | null;
  readonly canonical_json: string;
}

const SHA256_RE = /^(?:sha256:)?[0-9a-f]{64}$/i;

export function isCognitiveRuntimeId(value: unknown): value is CognitiveRuntimeId {
  return value === 'bitllm-local-7778' || value === 'ollama-local';
}

export function isValidJcsSha256(value: unknown): value is string {
  return typeof value === 'string' && SHA256_RE.test(value.trim());
}

const LOCALHOST_HOSTNAMES = new Set(['localhost', '127.0.0.1', '::1', '[::1]']);
const RFC6761_LOCALHOST_SUBDOMAIN_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+localhost$/;

/**
 * Valida em modo fail-closed se o hostname é loopback local conforme RFC 6761
 * (`127.0.0.1`, `localhost`, `::1`, `[::1]` ou subdomínio `*.localhost` válido).
 */
export function isLocalhostHostname(hostname: string | undefined): boolean {
  if (!hostname) return false;
  const normalized = hostname.trim().toLowerCase();
  return LOCALHOST_HOSTNAMES.has(normalized) || RFC6761_LOCALHOST_SUBDOMAIN_RE.test(normalized);
}

/**
 * Valida em modo fail-closed se uma URL aponta exclusivamente para loopback local
 * RFC 6761 (`127.0.0.1`, `localhost`, `::1` ou subdomínios `*.localhost` por workspace)
 * sobre HTTP nas portas autorizadas (`7778` ou `11434`), sem saída para a rede externa.
 */
export function isLocalLoopbackUrl(rawUrl: string): boolean {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) return false;
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return false;
  }
  if (parsed.protocol !== 'http:') return false;
  if (parsed.username || parsed.password) return false;
  if (!isLocalhostHostname(parsed.hostname)) return false;
  if (parsed.port !== '7778' && parsed.port !== '11434') return false;
  return true;
}

export function assertLocalLoopbackUrl(rawUrl: string): string {
  if (!isLocalLoopbackUrl(rawUrl)) {
    throw new Error(
      `Endpoint bloqueado em modo fail-closed: apenas loopback local autorizado (127.0.0.1:7778 ou 127.0.0.1:11434). Recebido: ${String(rawUrl)}`,
    );
  }
  return rawUrl;
}

export function createInitialRuntimeHealthMap(): Record<CognitiveRuntimeId, CognitiveRuntimeHealth> {
  return {
    'bitllm-local-7778': {
      status: 'unverified',
      checkedAtUtc: null,
      detailPtBr: 'Health check pendente em 127.0.0.1:7778.',
      endpointUrl: COGNITIVE_RUNTIMES['bitllm-local-7778'].healthUrl,
    },
    'ollama-local': {
      status: 'unverified',
      checkedAtUtc: null,
      detailPtBr: 'Health check pendente em 127.0.0.1:11434.',
      endpointUrl: COGNITIVE_RUNTIMES['ollama-local'].healthUrl,
    },
  };
}

/**
 * Regra fail-closed de despacho: exige runtime explicitamente selecionado
 * com health check `healthy`.
 */
export function canDispatchCognitivePrompt(
  selection: CognitiveRuntimeSelection,
  healthMap: Readonly<Record<CognitiveRuntimeId, CognitiveRuntimeHealth>>,
): boolean {
  if (!selection || !isCognitiveRuntimeId(selection)) return false;
  return healthMap[selection]?.status === 'healthy';
}

export function canonicalizeJcs(value: unknown): string {
  if (value === null) return 'null';
  const kind = typeof value;
  if (kind === 'boolean') return value ? 'true' : 'false';
  if (kind === 'number') {
    if (!Number.isFinite(value as number)) {
      throw new Error('RFC 8785 JCS rejeita números não finitos (NaN/Infinity).');
    }
    return Object.is(value, -0) ? '0' : JSON.stringify(value);
  }
  if (kind === 'string') return JSON.stringify(value);
  if (Array.isArray(value)) {
    return `[${value.map(item => canonicalizeJcs(item)).join(',')}]`;
  }
  if (kind === 'object') {
    const record = value as Record<string, unknown>;
    const keys = Object.keys(record)
      .filter(key => record[key] !== undefined)
      .sort();
    return `{${keys.map(key => `${JSON.stringify(key)}:${canonicalizeJcs(record[key])}`).join(',')}}`;
  }
  throw new Error(`RFC 8785 JCS rejeita valor não serializável (${kind}).`);
}

export function formatCompactDigest(digest: string): string {
  const normalized = digest.trim();
  if (normalized.length <= 24) return normalized;
  return `${normalized.substring(0, 16)}…${normalized.substring(normalized.length - 8)}`;
}

export function parseCognitiveStreamEvent(raw: unknown): CognitiveStreamEventParseResult {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, error: 'Evento cognitivo inválido: esperado objeto JSON.' };
  }
  const obj = raw as Record<string, unknown>;
  if (!isCognitiveRuntimeId(obj.runtime)) {
    return {
      ok: false,
      error: `Runtime não autorizado no evento cognitivo: ${String(obj.runtime ?? 'ausente')}.`,
    };
  }
  if (obj.schema !== undefined && obj.schema !== COGNITIVE_STREAM_SCHEMA_VERSION) {
    return {
      ok: false,
      error: `Versão de schema incompatível: ${String(obj.schema)}.`,
    };
  }

  const base: CognitiveStreamEventBase = {
    ...(obj.schema === COGNITIVE_STREAM_SCHEMA_VERSION ? { schema: COGNITIVE_STREAM_SCHEMA_VERSION } : {}),
    runtime: obj.runtime,
    ...(typeof obj.seq === 'number' && Number.isInteger(obj.seq) && obj.seq >= 0 ? { seq: obj.seq } : {}),
    ...(typeof obj.timestamp_utc === 'string' && obj.timestamp_utc.trim() ? { timestamp_utc: obj.timestamp_utc.trim() } : {}),
  };

  switch (obj.type) {
    case 'reasoning_delta': {
      if (typeof obj.delta !== 'string') {
        return { ok: false, error: 'reasoning_delta exige campo textual delta.' };
      }
      return { ok: true, event: { ...base, type: 'reasoning_delta', delta: obj.delta } };
    }
    case 'output_delta': {
      if (typeof obj.delta !== 'string') {
        return { ok: false, error: 'output_delta exige campo textual delta.' };
      }
      return { ok: true, event: { ...base, type: 'output_delta', delta: obj.delta } };
    }
    case 'tool_call': {
      if (
        typeof obj.call_id !== 'string' ||
        !obj.call_id.trim() ||
        typeof obj.tool_name !== 'string' ||
        !obj.tool_name.trim() ||
        typeof obj.arguments_jcs !== 'string'
      ) {
        return { ok: false, error: 'tool_call exige call_id, tool_name e arguments_jcs.' };
      }
      if (obj.status !== 'proposed' && obj.status !== 'blocked' && obj.status !== 'executed') {
        return { ok: false, error: `tool_call com status inválido: ${String(obj.status)}.` };
      }
      return {
        ok: true,
        event: {
          ...base,
          type: 'tool_call',
          call_id: obj.call_id.trim(),
          tool_name: obj.tool_name.trim(),
          arguments_jcs: obj.arguments_jcs,
          status: obj.status,
        },
      };
    }
    case 'citation': {
      if (!isValidJcsSha256(obj.jcs_sha256)) {
        return { ok: false, error: 'citation exige jcs_sha256 SHA-256 válido (64 hex).' };
      }
      if (typeof obj.source_uri !== 'string' || !obj.source_uri.trim()) {
        return { ok: false, error: 'citation exige source_uri não vazio.' };
      }
      if (
        obj.signature_status !== 'VERIFIED' &&
        obj.signature_status !== 'UNVERIFIED' &&
        obj.signature_status !== 'INVALID'
      ) {
        return { ok: false, error: `citation com signature_status inválido: ${String(obj.signature_status)}.` };
      }
      return {
        ok: true,
        event: {
          ...base,
          type: 'citation',
          jcs_sha256: obj.jcs_sha256.trim(),
          source_uri: obj.source_uri.trim(),
          signature_status: obj.signature_status,
          ...(typeof obj.label === 'string' && obj.label.trim() ? { label: obj.label.trim() } : {}),
        },
      };
    }
    case 'dpg_reject': {
      if (obj.code !== 'REJECTED_UNGROUNDED') {
        return { ok: false, error: `dpg_reject exige code REJECTED_UNGROUNDED; recebido ${String(obj.code)}.` };
      }
      if (typeof obj.reason_pt_br !== 'string' || !obj.reason_pt_br.trim()) {
        return { ok: false, error: 'dpg_reject exige reason_pt_br explicativo em português.' };
      }
      return {
        ok: true,
        event: {
          ...base,
          type: 'dpg_reject',
          code: 'REJECTED_UNGROUNDED',
          reason_pt_br: obj.reason_pt_br.trim(),
        },
      };
    }
    case 'wormgraph_edge': {
      if (typeof obj.node_id !== 'string' || !obj.node_id.trim()) {
        return { ok: false, error: 'wormgraph_edge exige node_id não vazio.' };
      }
      if (!isValidJcsSha256(obj.parent_jcs_sha256)) {
        return { ok: false, error: 'wormgraph_edge exige parent_jcs_sha256 SHA-256 válido.' };
      }
      if (obj.polarity !== 'POS' && obj.polarity !== 'NEG') {
        return { ok: false, error: `wormgraph_edge exige polarity POS ou NEG; recebido ${String(obj.polarity)}.` };
      }
      return {
        ok: true,
        event: {
          ...base,
          type: 'wormgraph_edge',
          node_id: obj.node_id.trim(),
          parent_jcs_sha256: obj.parent_jcs_sha256.trim(),
          polarity: obj.polarity,
          ...(typeof obj.label_pt_br === 'string' && obj.label_pt_br.trim()
            ? { label_pt_br: obj.label_pt_br.trim() }
            : {}),
        },
      };
    }
    default:
      return { ok: false, error: `Tipo de evento cognitivo desconhecido: ${String(obj.type)}.` };
  }
}

export function parseSseFramePayload(frame: string): string | null {
  const dataLines: string[] = [];
  for (const rawLine of frame.split(/\r?\n/)) {
    if (!rawLine || rawLine.startsWith(':')) continue;
    if (rawLine.startsWith('data:')) {
      const value = rawLine.slice(5);
      dataLines.push(value.startsWith(' ') ? value.slice(1) : value);
    }
  }
  if (!dataLines.length) return null;
  const joined = dataLines.join('\n').trim();
  if (!joined || joined === '[DONE]') return null;
  return joined;
}

export function splitSseBuffer(buffer: string): { frames: string[]; remainder: string } {
  const normalized = buffer.replace(/\r\n/g, '\n');
  const parts = normalized.split('\n\n');
  const remainder = parts.pop() ?? '';
  return { frames: parts, remainder };
}

export function createInitialTurnState(runtime: CognitiveRuntimeId): CognitiveStreamTurnState {
  return {
    runtime,
    reasoning: '',
    output: '',
    toolCalls: [],
    citations: [],
    dpgReject: null,
    wormgraphEdges: [],
    eventCount: 0,
  };
}

export function reduceCognitiveStreamState(
  state: CognitiveStreamTurnState,
  event: CognitiveStreamEventV1,
): CognitiveStreamTurnState {
  const nextCount = state.eventCount + 1;
  switch (event.type) {
    case 'reasoning_delta':
      return { ...state, reasoning: state.reasoning + event.delta, eventCount: nextCount };
    case 'output_delta':
      return { ...state, output: state.output + event.delta, eventCount: nextCount };
    case 'tool_call':
      return { ...state, toolCalls: [...state.toolCalls, event], eventCount: nextCount };
    case 'citation': {
      const exists = state.citations.some(
        c => c.jcs_sha256 === event.jcs_sha256 && c.source_uri === event.source_uri,
      );
      return {
        ...state,
        citations: exists ? state.citations : [...state.citations, event],
        eventCount: nextCount,
      };
    }
    case 'dpg_reject':
      return { ...state, dpgReject: event, eventCount: nextCount };
    case 'wormgraph_edge': {
      const exists = state.wormgraphEdges.some(
        e => e.node_id === event.node_id && e.parent_jcs_sha256 === event.parent_jcs_sha256,
      );
      return {
        ...state,
        wormgraphEdges: exists ? state.wormgraphEdges : [...state.wormgraphEdges, event],
        eventCount: nextCount,
      };
    }
  }
}

export function filterWormGraphEdges(
  edges: readonly CognitiveWormGraphEdgeEvent[],
  polarity: 'ALL' | CognitiveWormGraphPolarity,
): CognitiveWormGraphEdgeEvent[] {
  if (polarity === 'ALL') return [...edges];
  return edges.filter(edge => edge.polarity === polarity);
}

export function buildCitationEvidencePayload(
  citation: CognitiveCitationEvent,
  requestId?: string | null,
): CognitiveCitationEvidencePayload {
  const record = {
    schema: 'arkhe.agi_evidence_citation.v1' as const,
    rfc: 'RFC-8785-JCS' as const,
    runtime: citation.runtime,
    jcs_sha256: citation.jcs_sha256,
    source_uri: citation.source_uri,
    signature_status: citation.signature_status,
    label: citation.label ?? null,
    request_id: requestId ?? null,
  };
  return {
    ...record,
    canonical_json: canonicalizeJcs(record),
  };
}

export async function consumeCognitiveSseStream(
  stream: ReadableStream<Uint8Array>,
  onEvent: (event: CognitiveStreamEventV1) => void,
  signal?: AbortSignal,
): Promise<{ eventsProcessed: number }> {
  const reader = stream.getReader();
  const decoder = new TextDecoder();
  let buffer = '';
  let eventsProcessed = 0;

  const processFrame = (frame: string) => {
    const payloadText = parseSseFramePayload(frame);
    if (!payloadText) return;
    let parsedJson: unknown;
    try {
      parsedJson = JSON.parse(payloadText);
    } catch {
      throw new Error('Fluxo SSE malformado: quadro JSON inválido (fail-closed).');
    }
    const result = parseCognitiveStreamEvent(parsedJson);
    if (!result.ok) {
      throw new Error(`Evento SSE rejeitado em modo fail-closed: ${result.error}`);
    }
    eventsProcessed += 1;
    onEvent(result.event);
  };

  try {
    while (true) {
      if (signal?.aborted) {
        throw new DOMException('Fluxo cancelado pelo cliente.', 'AbortError');
      }
      const { value, done } = await reader.read();
      if (done) break;
      buffer += decoder.decode(value, { stream: true });
      const { frames, remainder } = splitSseBuffer(buffer);
      buffer = remainder;
      for (const frame of frames) {
        processFrame(frame);
      }
    }
    buffer += decoder.decode();
    if (buffer.trim()) {
      processFrame(buffer);
    }
    return { eventsProcessed };
  } finally {
    try {
      reader.releaseLock();
    } catch {
      // ignore if already released
    }
  }
}
