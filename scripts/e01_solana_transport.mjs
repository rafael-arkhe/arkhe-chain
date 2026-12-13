// E01/E02 Solana legacy Memo transaction transport with configurable clusters (devnet, testnet, mainnet-beta),
// authenticated RPC headers, multi-endpoint quorum queries, and Ed25519 verification.
import { generateKeyPairSync, createPublicKey, sign, verify, createHash } from 'node:crypto';

export const CLUSTERS = Object.freeze({
  devnet: Object.freeze({
    rpc: 'https://api.devnet.solana.com',
    genesis: 'EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG',
  }),
  testnet: Object.freeze({
    rpc: 'https://api.testnet.solana.com',
    genesis: '4uhcVJyU9pJkvQyS88uRDiswHXSCkY3zQawwpjk2NsNY',
  }),
  'mainnet-beta': Object.freeze({
    rpc: 'https://api.mainnet-beta.solana.com',
    genesis: '5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d',
  }),
});
export const CLUSTER_PROFILES = Object.freeze({
  devnet: Object.freeze({
    name: 'devnet',
    genesis: CLUSTERS.devnet.genesis,
    defaultEndpoints: Object.freeze([CLUSTERS.devnet.rpc]),
  }),
  testnet: Object.freeze({
    name: 'testnet',
    genesis: CLUSTERS.testnet.genesis,
    defaultEndpoints: Object.freeze([CLUSTERS.testnet.rpc]),
  }),
  'mainnet-beta': Object.freeze({
    name: 'mainnet-beta',
    genesis: CLUSTERS['mainnet-beta'].genesis,
    defaultEndpoints: Object.freeze([CLUSTERS['mainnet-beta'].rpc]),
  }),
});
export const ALLOWED_RPCS = new Set(Object.values(CLUSTERS).map((c) => c.rpc));
export function clusterConfig(cluster = 'devnet') {
  if (!Object.hasOwn(CLUSTERS, cluster)) {
    throw new Error(`unsupported Solana cluster: ${cluster}`);
  }
  return CLUSTERS[cluster];
}
export const RPC = CLUSTERS.devnet.rpc;
export const GENESIS = CLUSTERS.devnet.genesis;
export const MEMO = 'MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr';
export const PROFILE = 'bcd07a275061ef385fccdd184030c2358fdd0937477cb0ef30cf8148342f2450';
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';

export function resolveCluster(cluster = 'devnet') {
  if (typeof cluster !== 'string' || !Object.hasOwn(CLUSTER_PROFILES, cluster)) {
    throw new Error(`unsupported Solana cluster: ${cluster}`);
  }
  return CLUSTER_PROFILES[cluster];
}

export function base58(bytes) {
  let n = BigInt('0x' + (Buffer.from(bytes).toString('hex') || '0')), out = '';
  while (n) { out = alphabet[Number(n % 58n)] + out; n /= 58n; }
  for (const b of bytes) { if (b !== 0) break; out = '1' + out; }
  return out;
}
export function unbase58(s) {
  if (typeof s !== 'string' || !s.length || s.length > 2048) throw new Error('invalid base58');
  let n = 0n;
  for (const c of s) { const i = alphabet.indexOf(c); if (i < 0) throw new Error('invalid base58'); n = n * 58n + BigInt(i); }
  let hex = n.toString(16); if (hex.length % 2) hex = '0' + hex;
  const leading = s.match(/^1*/)[0].length;
  return Buffer.concat([Buffer.alloc(leading), n ? Buffer.from(hex, 'hex') : Buffer.alloc(0)]);
}
export function shortvec(n) {
  if (!Number.isSafeInteger(n) || n < 0 || n > 65535) throw new Error('invalid length');
  const bytes = []; do { let b = n & 127; n >>>= 7; if (n) b |= 128; bytes.push(b); } while (n);
  return Buffer.from(bytes);
}
export function payload({runId, leafCount, rootHex, datasetSha256, cluster = 'devnet'}) {
  const { genesis } = clusterConfig(cluster);
  if (!/^[a-zA-Z0-9_-]{1,48}$/.test(runId) || ![1000,5000,10000].includes(leafCount)
    || !/^[a-f0-9]{64}$/.test(rootHex) || !/^[a-f0-9]{64}$/.test(datasetSha256)) throw new Error('invalid E01 commitment');
  // Fixed key insertion order is the wire encoding v1; UTF-8 JSON, no whitespace.
  return Buffer.from(JSON.stringify({type:'arkhe:e01:mmr',v:1,genesis,
    run:runId,profile:PROFILE,n:leafCount,root:rootHex,dataset:datasetSha256}), 'utf8');
}
export function newSigner() { return generateKeyPairSync('ed25519'); }
export function publicAddress(signer) {
  return base58(signer.publicKey.export({type:'spki',format:'der'}).subarray(-32));
}
export function ed25519PublicKeyFromRaw(raw32) {
  if (!Buffer.isBuffer(raw32) || raw32.length !== 32) {
    throw new Error('invalid Ed25519 public key length');
  }
  return createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, raw32]),
    format: 'der',
    type: 'spki',
  });
}
export function encodeLegacyMessage(message) {
  const hdr = message?.header;
  if (
    !hdr ||
    !Number.isInteger(hdr.numRequiredSignatures) ||
    !Number.isInteger(hdr.numReadonlySignedAccounts) ||
    !Number.isInteger(hdr.numReadonlyUnsignedAccounts)
  ) {
    throw new Error('missing legacy message header');
  }
  if (typeof message.recentBlockhash !== 'string') {
    throw new Error('missing recentBlockhash');
  }
  const blockhashBytes = unbase58(message.recentBlockhash);
  if (blockhashBytes.length !== 32) throw new Error('invalid recentBlockhash');
  const keys = (message.accountKeys ?? []).map((key) =>
    typeof key === 'string' ? key : key?.pubkey,
  );
  if (keys.length === 0) throw new Error('empty accountKeys');
  const keyBuffers = keys.map((k) => {
    const raw = unbase58(k);
    if (raw.length !== 32) throw new Error('invalid account key');
    return raw;
  });
  const instructions = message.instructions ?? [];
  const ixBuffers = instructions.map((ix) => {
    const programIdIndex =
      typeof ix.programIdIndex === 'number'
        ? ix.programIdIndex
        : keys.indexOf(ix.programId);
    if (!Number.isInteger(programIdIndex) || programIdIndex < 0 || programIdIndex >= keys.length) {
      throw new Error('invalid instruction programIdIndex');
    }
    const accounts = Array.isArray(ix.accounts) ? ix.accounts : [];
    const dataBytes = typeof ix.data === 'string' && ix.data.length > 0 ? unbase58(ix.data) : Buffer.alloc(0);
    return Buffer.concat([
      Buffer.from([programIdIndex]),
      shortvec(accounts.length),
      Buffer.from(accounts),
      shortvec(dataBytes.length),
      dataBytes,
    ]);
  });
  return Buffer.concat([
    Buffer.from([
      hdr.numRequiredSignatures,
      hdr.numReadonlySignedAccounts,
      hdr.numReadonlyUnsignedAccounts,
    ]),
    shortvec(keyBuffers.length),
    ...keyBuffers,
    blockhashBytes,
    shortvec(ixBuffers.length),
    ...ixBuffers,
  ]);
}
export function verifyReceiptTxSignature(receipt) {
  const message = receipt?.transaction?.message;
  const signatures = receipt?.transaction?.signatures;
  if (!message || !Array.isArray(signatures) || signatures.length === 0) return false;
  const keys = (message.accountKeys ?? []).map((key) =>
    typeof key === 'string' ? key : key?.pubkey,
  );
  if (keys.length === 0 || typeof keys[0] !== 'string') return false;
  try {
    const rawPubkey = unbase58(keys[0]);
    const rawSig = unbase58(signatures[0]);
    if (rawPubkey.length !== 32 || rawSig.length !== 64) return false;
    const msgBytes = encodeLegacyMessage(message);
    const pubKey = ed25519PublicKeyFromRaw(rawPubkey);
    return verify(null, msgBytes, pubKey, rawSig);
  } catch {
    return false;
  }
}
export function transaction(signer, blockhash, commitment) {
  const payer = unbase58(publicAddress(signer)), block = unbase58(blockhash), program = unbase58(MEMO);
  if (payer.length !== 32 || block.length !== 32 || program.length !== 32 || commitment.length > 566) throw new Error('invalid transaction fields');
  // Header: one signer; Memo program is the sole read-only unsigned account.
  // Memo receives payer as signer account to bind approval to the fee payer.
  const message = Buffer.concat([Buffer.from([1,0,1]), shortvec(2), payer, program, block,
    shortvec(1), Buffer.from([1]), shortvec(1), Buffer.from([0]), shortvec(commitment.length), commitment]);
  const signature = sign(null,message,signer.privateKey);
  if (!verify(null,message,signer.publicKey,signature)) throw new Error('signature self-check failed');
  const bytes = Buffer.concat([shortvec(1),signature,message]);
  if (bytes.length > 1232) throw new Error('legacy packet budget exceeded');
  return {message,bytes,blockhash,signature:base58(signature)};
}
export function reconstructLegacyMessage(message) {
  if (!message || typeof message !== 'object') throw new Error('missing transaction message');
  const header = message.header;
  if (
    !header
    || !Number.isInteger(header.numRequiredSignatures)
    || !Number.isInteger(header.numReadonlySignedAccounts)
    || !Number.isInteger(header.numReadonlyUnsignedAccounts)
    || header.numRequiredSignatures < 1
    || header.numRequiredSignatures > 255
    || header.numReadonlySignedAccounts < 0
    || header.numReadonlySignedAccounts > 255
    || header.numReadonlyUnsignedAccounts < 0
    || header.numReadonlyUnsignedAccounts > 255
  ) {
    throw new Error('invalid message header');
  }
  const keys = (message.accountKeys ?? []).map((key) => (typeof key === 'string' ? key : key?.pubkey));
  if (keys.length < header.numRequiredSignatures || keys.some((k) => typeof k !== 'string')) {
    throw new Error('invalid accountKeys');
  }
  const keyBytes = keys.map((k) => {
    const raw = unbase58(k);
    if (raw.length !== 32) throw new Error('invalid account key length');
    return raw;
  });
  if (typeof message.recentBlockhash !== 'string') throw new Error('missing recentBlockhash');
  const blockhashBytes = unbase58(message.recentBlockhash);
  if (blockhashBytes.length !== 32) throw new Error('invalid recentBlockhash length');
  const instructions = message.instructions;
  if (!Array.isArray(instructions)) throw new Error('invalid instructions');
  const encodedInstructions = instructions.map((ix) => {
    let programIdIndex = ix?.programIdIndex;
    if (!Number.isInteger(programIdIndex) && typeof ix?.programId === 'string') {
      programIdIndex = keys.indexOf(ix.programId);
    }
    if (!Number.isInteger(programIdIndex) || programIdIndex < 0 || programIdIndex >= keys.length) {
      throw new Error('invalid instruction programIdIndex');
    }
    const accounts = Array.isArray(ix?.accounts) ? ix.accounts : [];
    if (accounts.some((idx) => !Number.isInteger(idx) || idx < 0 || idx >= keys.length)) {
      throw new Error('invalid instruction accounts');
    }
    if (typeof ix?.data !== 'string') throw new Error('invalid instruction data');
    const dataBytes = unbase58(ix.data);
    return Buffer.concat([
      Buffer.from([programIdIndex]),
      shortvec(accounts.length),
      Buffer.from(accounts),
      shortvec(dataBytes.length),
      dataBytes,
    ]);
  });
  return Buffer.concat([
    Buffer.from([
      header.numRequiredSignatures,
      header.numReadonlySignedAccounts,
      header.numReadonlyUnsignedAccounts,
    ]),
    shortvec(keyBytes.length),
    ...keyBytes,
    blockhashBytes,
    shortvec(encodedInstructions.length),
    ...encodedInstructions,
  ]);
}
export function verifyTransactionSignatures(receipt) {
  try {
    const message = receipt?.transaction?.message;
    const signatures = receipt?.transaction?.signatures;
    if (!message || !Array.isArray(signatures) || signatures.length === 0) {
      return { ok: false, error: 'SIGNATURE_INVALID' };
    }
    const messageBytes = reconstructLegacyMessage(message);
    const required = message.header.numRequiredSignatures;
    if (signatures.length !== required) {
      return { ok: false, error: 'SIGNATURE_INVALID' };
    }
    const keys = message.accountKeys.map((key) => (typeof key === 'string' ? key : key?.pubkey));
    for (let i = 0; i < required; i += 1) {
      const sigBytes = unbase58(signatures[i]);
      const pubBytes = unbase58(keys[i]);
      if (sigBytes.length !== 64 || pubBytes.length !== 32) {
        return { ok: false, error: 'SIGNATURE_INVALID' };
      }
      const pubKey = createPublicKey({
        key: Buffer.concat([ED25519_SPKI_PREFIX, pubBytes]),
        format: 'der',
        type: 'spki',
      });
      if (!verify(null, messageBytes, pubKey, sigBytes)) {
        return { ok: false, error: 'SIGNATURE_INVALID' };
      }
    }
    return { ok: true, messageBytes };
  } catch {
    return { ok: false, error: 'SIGNATURE_INVALID' };
  }
}
export const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
export function buildRpcHeaders(auth = {}) {
  const headers = { 'content-type': 'application/json' };
  const assertHeaderValue = (name, value) => {
    if (typeof value !== 'string' || !value.trim() || /[\r\n]/.test(value)) {
      throw new Error(`invalid RPC header value for ${name}`);
    }
  };
  if (auth?.bearerToken !== undefined) {
    assertHeaderValue('authorization', auth.bearerToken);
    headers.authorization = `Bearer ${auth.bearerToken.trim()}`;
  }
  if (auth?.apiKey !== undefined) {
    const keyHeader = (auth.apiKeyHeader ?? 'x-api-key').toLowerCase();
    assertHeaderValue(keyHeader, auth.apiKey);
    headers[keyHeader] = auth.apiKey.trim();
  }
  if (auth?.headers && typeof auth.headers === 'object') {
    for (const [k, v] of Object.entries(auth.headers)) {
      assertHeaderValue(k, v);
      headers[k.toLowerCase()] = v.trim();
    }
  }
  return headers;
}

function validateEndpoint(endpoint, options = {}) {
  let parsed;
  try {
    parsed = new URL(endpoint);
  } catch {
    throw new Error(`invalid RPC endpoint URL: ${endpoint}`);
  }
  const allowInsecureHttp = options.allowInsecureHttp === true;
  if (parsed.protocol !== 'https:' && !(allowInsecureHttp && parsed.protocol === 'http:')) {
    throw new Error(`RPC endpoint must use https: ${endpoint}`);
  }
  if (Array.isArray(options.allowlist)) {
    if (!options.allowlist.includes(endpoint)) {
      throw new Error(`RPC endpoint allowlist rejected: ${endpoint}`);
    }
    return endpoint;
  }
  if (options.cluster !== undefined) {
    const profile = resolveCluster(options.cluster);
    if (!options.allowCustomEndpoint && !profile.defaultEndpoints.includes(endpoint)) {
      throw new Error(`RPC endpoint allowlist for ${profile.name} rejected: ${endpoint}`);
    }
    return endpoint;
  }
  if (!ALLOWED_RPCS.has(endpoint)) {
    throw new Error('E01 endpoint allowlist: devnet, testnet, mainnet-beta only');
  }
  return endpoint;
}

export async function rpc(method, params = [], endpoint = RPC, options = {}) {
  const target = validateEndpoint(endpoint, options);
  const fetchImpl = options.fetch ?? fetch;
  const headers = buildRpcHeaders(options.auth);
  const response = await fetchImpl(target, {
    method: 'POST',
    headers,
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
    signal: AbortSignal.timeout(options.timeoutMs ?? 15000),
  });
  if (!response.ok) throw new Error(`RPC HTTP ${response.status}`);
  const data = await response.json();
  if (data.error) throw new Error(`RPC ${JSON.stringify(data.error)}`);
  if (!Object.hasOwn(data, 'result')) throw new Error('missing RPC result');
  return data.result;
}

export async function rpcQuorum(
  method,
  params = [],
  {
    endpoints = [],
    minQuorum = 2,
    cluster = 'devnet',
    auth,
    allowInsecureHttp = false,
    fetch: fetchImpl = fetch,
    timeoutMs = 15000,
    agree = (a, b) => JSON.stringify(a) === JSON.stringify(b),
  } = {},
) {
  resolveCluster(cluster);
  if (!Number.isInteger(minQuorum) || minQuorum < 2) {
    throw new Error('RPC_QUORUM_INVALID: minQuorum must be >= 2');
  }
  const normalized = [];
  const seen = new Set();
  for (const item of endpoints) {
    const ep = typeof item === 'string' ? { url: item, auth } : item;
    if (!ep || typeof ep.url !== 'string') throw new Error('invalid quorum endpoint entry');
    const url = validateEndpoint(ep.url, {
      cluster,
      allowCustomEndpoint: true,
      allowInsecureHttp,
    });
    if (seen.has(url)) continue;
    seen.add(url);
    normalized.push({ url, auth: ep.auth ?? auth });
  }
  if (normalized.length < minQuorum) {
    throw new Error(`RPC_QUORUM_UNMET: need at least ${minQuorum} distinct RPC endpoints`);
  }
  const settled = await Promise.all(
    normalized.map(async (ep) => {
      try {
        const result = await rpc(method, params, ep.url, {
          cluster,
          allowCustomEndpoint: true,
          allowInsecureHttp,
          auth: ep.auth,
          fetch: fetchImpl,
          timeoutMs,
        });
        return { ok: true, endpoint: ep.url, result };
      } catch (error) {
        return { ok: false, endpoint: ep.url, error: error.message };
      }
    }),
  );
  const successes = settled.filter((s) => s.ok);
  for (const candidate of successes) {
    const agreed = successes.filter((other) => agree(candidate.result, other.result));
    if (agreed.length >= minQuorum) {
      return {
        cluster,
        quorumThreshold: minQuorum,
        result: candidate.result,
        agreed,
        responses: settled,
      };
    }
  }
  throw new Error(
    `RPC_QUORUM_UNMET: ${successes.length}/${normalized.length} succeeded without ${minQuorum}-endpoint agreement`,
  );
}

export function checkReceipt(receipt, tx, commitment, payer) {
  if (!receipt || receipt.meta?.err !== null || !Number.isSafeInteger(receipt.slot)
    || receipt.transaction?.signatures?.[0] !== tx.signature) throw new Error('receipt identity/status mismatch');
  const msg = receipt.transaction.message;
  if (msg.recentBlockhash !== tx.blockhash || msg.header?.numRequiredSignatures !== 1 || msg.header?.numReadonlySignedAccounts !== 0
    || msg.header?.numReadonlyUnsignedAccounts !== 1 || msg.accountKeys?.length !== 2
    || msg.accountKeys[0] !== payer || msg.accountKeys[1] !== MEMO
    || msg.instructions?.length !== 1) throw new Error('receipt message mismatch');
  const ix = msg.instructions[0];
  if (ix.programIdIndex !== 1 || JSON.stringify(ix.accounts) !== '[0]'
    || !unbase58(ix.data).equals(commitment)) throw new Error('receipt commitment mismatch');
  const sigCheck = verifyTransactionSignatures(receipt);
  if (!sigCheck.ok) throw new Error('receipt Ed25519 signature mismatch');
  return {slot:receipt.slot,fee_lamports:receipt.meta.fee};
}
