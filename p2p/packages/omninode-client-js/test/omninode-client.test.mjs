import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);

const {
  OmniNodeClientJs,
  ChunkVerificationError,
  CID_V1_VERSION,
  CID_V1_CODEC_RAW,
  CID_V1_MULTIHASH_BLAKE3,
  blake3Hex,
  computeCidV1,
  formatCidV1,
  parseCidV1,
  verifyChunkBytes,
  ENVELOPE_VERSION,
  AEAD_ALG_XCHACHA20_POLY1305,
  P4StorageError,
  KuboIpfsPinningClient,
  LotusFilecoinProofVerifier,
  P4EncryptedStorageClient,
  sealEncryptedPayloadWithNonce,
  openEncryptedPayload,
  rejectRawPlaintextUpload,
  hashMerklePair,
} = require("../dist/index.js");

/**
 * Sobe um servidor HTTP loopback real simulando `/chunks/:cid` do OmniNode
 * e contabiliza todas as requisições recebidas.
 */
async function startLoopbackChunkServer(handler) {
  let requestCount = 0;
  const server = http.createServer((req, res) => {
    requestCount += 1;
    handler(req, res);
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  const baseUrl = `http://127.0.0.1:${address.port}`;

  return {
    baseUrl,
    getRequestCount: () => requestCount,
    close: () => new Promise((resolve, reject) => server.close((err) => (err ? reject(err) : resolve()))),
  };
}

test("vetores oficiais BLAKE3-256 e paridade com CidV1::from_bytes em Rust", () => {
  // Vetor oficial BLAKE3: entrada vazia
  assert.equal(
    blake3Hex(new Uint8Array(0)),
    "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
  );

  // Vetor oficial BLAKE3: "abc"
  assert.equal(
    blake3Hex(new TextEncoder().encode("abc")),
    "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
  );

  // Vetor oficial BLAKE3 multi-chunk: sequência 0..2048 (i % 251)
  const seq2048 = new Uint8Array(2048);
  for (let i = 0; i < seq2048.length; i += 1) {
    seq2048[i] = i % 251;
  }
  assert.equal(
    blake3Hex(seq2048),
    "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a"
  );

  // Vetor oficial BLAKE3 árvore profunda: 65537 bytes (i % 251)
  const seq65537 = new Uint8Array(65537);
  for (let i = 0; i < seq65537.length; i += 1) {
    seq65537[i] = i % 251;
  }
  assert.equal(
    blake3Hex(seq65537),
    "7c99f9840a73dfcb6e5bfe4ff6d1558acab7e015640790c26411818bdbe17eca"
  );

  // Paridade exata com CidV1::from_bytes(b"layer.0.attention.weight.gguf_tensor_block") em Rust
  const weights = new TextEncoder().encode("layer.0.attention.weight.gguf_tensor_block");
  const cid = computeCidV1(weights);
  assert.equal(
    cid,
    "bafk2-blake3-f0c5e9704f3af794380fc5216317552e37f53e914922fa1fe502441cbd123a15"
  );
  const parsed = parseCidV1(cid);
  assert.equal(parsed.version, CID_V1_VERSION);
  assert.equal(parsed.codec, CID_V1_CODEC_RAW);
  assert.equal(parsed.multihashCode, CID_V1_MULTIHASH_BLAKE3);
  assert.equal(parsed.digestBytes.byteLength, 32);
  assert.equal(cid, formatCidV1(parsed.digestHex));
  assert.equal(cid, formatCidV1(parsed.digestHex.toUpperCase()));
});

test("consumidor aceita chunk íntegro via HTTP loopback e valida correspondência exata BLAKE3", async () => {
  const payload = new Uint8Array(3500);
  for (let i = 0; i < payload.length; i += 1) {
    payload[i] = (i * 31 + 7) & 0xff;
  }
  const expectedCid = computeCidV1(payload);

  const server = await startLoopbackChunkServer((req, res) => {
    if (req.url === `/chunks/${expectedCid}`) {
      res.writeHead(200, {
        "Content-Type": "application/octet-stream",
        "Content-Length": String(payload.byteLength),
      });
      res.end(Buffer.from(payload));
      return;
    }
    res.writeHead(404);
    res.end();
  });

  try {
    const client = new OmniNodeClientJs(`${server.baseUrl}/`);
    const fetched = await client.fetchChunk(expectedCid);
    assert.ok(fetched instanceof Uint8Array);
    assert.deepEqual(fetched, payload);
    assert.equal(client.verifyChunkBytes(expectedCid, fetched).cid, expectedCid);
    assert.equal(server.getRequestCount(), 1);
  } finally {
    await server.close();
  }
});

test("neg_p4_corrupted_chunk_bytes_must_reject_in_js", async () => {
  const originalPayload = new TextEncoder().encode(
    "arkhe-omninode-verified-weight-shard-p4-integrity-check-0123456789abcdef"
  );
  const expectedCid = computeCidV1(originalPayload);
  const expectedDigestHex = parseCidV1(expectedCid).digestHex;

  // Cenários de corrupção de exatamente 1 bit (primeiro byte, meio e último byte)
  const bitFlipPositions = [0, Math.floor(originalPayload.length / 2), originalPayload.length - 1];

  for (const pos of bitFlipPositions) {
    const corruptedPayload = new Uint8Array(originalPayload);
    corruptedPayload[pos] ^= 0x01; // altera exatamente 1 bit
    const actualDigestHex = blake3Hex(corruptedPayload);

    const server = await startLoopbackChunkServer((req, res) => {
      if (req.url === `/chunks/${expectedCid}`) {
        res.writeHead(200, {
          "Content-Type": "application/octet-stream",
          "Content-Length": String(corruptedPayload.byteLength),
        });
        res.end(Buffer.from(corruptedPayload));
        return;
      }
      res.writeHead(404);
      res.end();
    });

    try {
      const client = new OmniNodeClientJs(server.baseUrl);
      await assert.rejects(
        () => client.fetchChunk(expectedCid),
        (err) => {
          assert.ok(err instanceof ChunkVerificationError);
          assert.equal(err.code, "INTEGRITY_MISMATCH");
          assert.equal(err.cid, expectedCid);
          assert.equal(err.expectedDigestHex, expectedDigestHex);
          assert.equal(err.actualDigestHex, actualDigestHex);
          return true;
        }
      );
    } finally {
      await server.close();
    }
  }
});

test("rejeita chunk truncado (corpo menor que o original ou Content-Length divergente)", async () => {
  const fullPayload = new TextEncoder().encode("arkhe-omninode-full-chunk-payload-for-truncation-test");
  const expectedCid = computeCidV1(fullPayload);
  const truncatedPayload = fullPayload.subarray(0, fullPayload.byteLength - 1);

  // Caso 1: servidor envia payload truncado com Content-Length coerente com o truncado -> INTEGRITY_MISMATCH
  const serverShortBody = await startLoopbackChunkServer((req, res) => {
    if (req.url === `/chunks/${expectedCid}`) {
      res.writeHead(200, { "Content-Length": String(truncatedPayload.byteLength) });
      res.end(Buffer.from(truncatedPayload));
      return;
    }
    res.writeHead(404);
    res.end();
  });

  try {
    const client = new OmniNodeClientJs(serverShortBody.baseUrl);
    await assert.rejects(
      () => client.fetchChunk(expectedCid),
      (err) => {
        assert.ok(err instanceof ChunkVerificationError);
        assert.equal(err.code, "INTEGRITY_MISMATCH");
        return true;
      }
    );
  } finally {
    await serverShortBody.close();
  }

  // Caso 2: resposta com Content-Length maior que os bytes efetivamente entregues -> TRUNCATED_RESPONSE
  const clientWithFakeFetch = new OmniNodeClientJs("http://127.0.0.1:9001", {
    fetchImpl: async () =>
      new Response(truncatedPayload, {
        status: 200,
        headers: { "content-length": String(fullPayload.byteLength) },
      }),
  });

  await assert.rejects(
    () => clientWithFakeFetch.fetchChunk(expectedCid),
    (err) => {
      assert.ok(err instanceof ChunkVerificationError);
      assert.equal(err.code, "TRUNCATED_RESPONSE");
      assert.equal(err.expectedLength, fullPayload.byteLength);
      assert.equal(err.actualLength, truncatedPayload.byteLength);
      return true;
    }
  );
});

test("rejeita imediatamente CID malformado ou sem digest BLAKE3 verificável sem disparar HTTP fetch", async () => {
  const server = await startLoopbackChunkServer((_req, res) => {
    res.writeHead(200);
    res.end("never-should-be-called");
  });

  const malformedCids = [
    "",
    "   ",
    "bafk2-blake3-",
    "bafk2-blake3-llama3-chunk-0",
    "bafk2-blake3-abcd",
    `bafk2-sha256-${"00".repeat(32)}`,
    `bafk2-blake3-${"AA".repeat(32)}`, // maiúsculo não canônico
    `bafk2-blake3-${"zz".repeat(32)}`, // não hexadecimal
    `bafk2-blake3-${"00".repeat(31)}`, // 62 hex (curto)
    `bafk2-blake3-${"00".repeat(33)}`, // 66 hex (longo)
    "bafk2-blake3-../etc/passwd",
  ];

  try {
    const client = new OmniNodeClientJs(server.baseUrl);
    for (const badCid of malformedCids) {
      await assert.rejects(
        () => client.fetchChunk(badCid),
        (err) => {
          assert.ok(err instanceof ChunkVerificationError);
          assert.equal(err.code, "MALFORMED_CID");
          return true;
        },
        `CID malformado deveria falhar fechado: ${badCid}`
      );
    }
    assert.equal(
      server.getRequestCount(),
      0,
      "Nenhuma requisição HTTP deve ser enviada para CID malformado"
    );
  } finally {
    await server.close();
  }

  assert.throws(() => formatCidV1("not-hex"), ChunkVerificationError);
  assert.throws(() => verifyChunkBytes("bafk2-blake3-invalido", new Uint8Array([1, 2, 3])), (err) => {
    assert.ok(err instanceof ChunkVerificationError);
    assert.equal(err.code, "MALFORMED_CID");
    return true;
  });
});

test("rejeita HTTP 404, HTTP 500, payload acima do limite e erro de transporte em modo fail-closed", async () => {
  const payload = new TextEncoder().encode("chunk-ausente-ou-grande");
  const cid = computeCidV1(payload);

  const server = await startLoopbackChunkServer((req, res) => {
    if (req.url === `/chunks/${cid}`) {
      res.writeHead(404);
      res.end();
      return;
    }
    res.writeHead(500);
    res.end("erro interno");
  });

  try {
    const client = new OmniNodeClientJs(server.baseUrl);

    // HTTP 404 -> NOT_FOUND
    await assert.rejects(
      () => client.fetchChunk(cid),
      (err) => {
        assert.ok(err instanceof ChunkVerificationError);
        assert.equal(err.code, "NOT_FOUND");
        assert.equal(err.httpStatus, 404);
        return true;
      }
    );

    // HTTP 500 -> HTTP_ERROR
    const otherCid = computeCidV1(new TextEncoder().encode("outro-chunk"));
    await assert.rejects(
      () => client.fetchChunk(otherCid),
      (err) => {
        assert.ok(err instanceof ChunkVerificationError);
        assert.equal(err.code, "HTTP_ERROR");
        assert.equal(err.httpStatus, 500);
        return true;
      }
    );
  } finally {
    await server.close();
  }

  // Payload acima de maxChunkBytes -> PAYLOAD_TOO_LARGE
  const oversized = new Uint8Array(128).fill(0x42);
  const oversizedCid = computeCidV1(oversized);
  const smallLimitClient = new OmniNodeClientJs("http://127.0.0.1:9001", {
    maxChunkBytes: 64,
    fetchImpl: async () => new Response(oversized, { status: 200 }),
  });

  await assert.rejects(
    () => smallLimitClient.fetchChunk(oversizedCid),
    (err) => {
      assert.ok(err instanceof ChunkVerificationError);
      assert.equal(err.code, "PAYLOAD_TOO_LARGE");
      assert.equal(err.maxChunkBytes, 64);
      return true;
    }
  );

  // Erro de transporte -> TRANSPORT_ERROR
  const brokenTransportClient = new OmniNodeClientJs("http://127.0.0.1:9001", {
    fetchImpl: async () => {
      throw new TypeError("ECONNREFUSED");
    },
  });

  await assert.rejects(
    () => brokenTransportClient.fetchChunk(cid),
    (err) => {
      assert.ok(err instanceof ChunkVerificationError);
      assert.equal(err.code, "TRANSPORT_ERROR");
      return true;
    }
  );

  // Configuração inválida -> INVALID_CONFIG
  assert.throws(() => new OmniNodeClientJs("ftp://invalid-scheme"), (err) => {
    assert.ok(err instanceof ChunkVerificationError);
    assert.equal(err.code, "INVALID_CONFIG");
    return true;
  });
  assert.throws(() => new OmniNodeClientJs("http://localhost:9001", { maxChunkBytes: 0 }), (err) => {
    assert.ok(err instanceof ChunkVerificationError);
    assert.equal(err.code, "INVALID_CONFIG");
    return true;
  });
});

/**
 * Sobe um servidor HTTP loopback simulando a API RPC do IPFS Kubo
 * (`/api/v0/add`, `/api/v0/pin/add`, `/api/v0/cat`).
 */
async function startLoopbackKuboServer() {
  const blobs = new Map();
  const pinned = [];
  let tamperCatBit = false;
  let requestCount = 0;

  const server = http.createServer((req, res) => {
    requestCount += 1;
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const body = Buffer.concat(chunks);
      const url = new URL(req.url || "/", "http://127.0.0.1");

      if (url.pathname === "/api/v0/add") {
        const sep = body.indexOf("\r\n\r\n");
        const tail = body.lastIndexOf("\r\n--");
        if (sep === -1 || tail <= sep + 4) {
          res.writeHead(400);
          res.end("bad multipart");
          return;
        }
        const fileBytes = new Uint8Array(body.subarray(sep + 4, tail));
        const cid = `bafkrei${blake3Hex(fileBytes).slice(0, 32)}`;
        blobs.set(cid, fileBytes);
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ Hash: cid, Size: String(fileBytes.byteLength) }));
        return;
      }

      if (url.pathname === "/api/v0/pin/add") {
        const cid = url.searchParams.get("arg") || "";
        pinned.push(cid);
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ Pins: [cid] }));
        return;
      }

      if (url.pathname === "/api/v0/cat") {
        const cid = url.searchParams.get("arg") || "";
        const stored = blobs.get(cid);
        if (!stored) {
          res.writeHead(404);
          res.end("not found");
          return;
        }
        const out = new Uint8Array(stored);
        if (tamperCatBit && out.byteLength > 0) {
          out[0] ^= 0x01;
        }
        res.writeHead(200, {
          "Content-Type": "application/octet-stream",
          "Content-Length": String(out.byteLength),
        });
        res.end(Buffer.from(out));
        return;
      }

      res.writeHead(404);
      res.end("unknown");
    });
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  return {
    baseUrl: `http://127.0.0.1:${address.port}`,
    blobs,
    pinned,
    setTamperCatBit: (v) => {
      tamperCatBit = v;
    },
    getRequestCount: () => requestCount,
    close: () => new Promise((resolve, reject) => server.close((err) => (err ? reject(err) : resolve()))),
  };
}

/** Sobe um servidor HTTP loopback simulando Lotus/Boost JSON-RPC (`/rpc/v0`). */
async function startLoopbackLotusServer(getResponseObj) {
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify(getResponseObj()));
    });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  return {
    rpcUrl: `http://127.0.0.1:${address.port}/rpc/v0`,
    close: () => new Promise((resolve, reject) => server.close((err) => (err ? reject(err) : resolve()))),
  };
}

function buildValidMerkleProofJs(leafHex) {
  const leaf = Uint8Array.from(Buffer.from(leafHex, "hex"));
  const siblingRight = new Uint8Array(32).fill(0x5a);
  const parent = hashMerklePair(leaf, siblingRight);
  const siblingLeft = new Uint8Array(32).fill(0xa5);
  const root = hashMerklePair(siblingLeft, parent);
  return {
    leaf_blake3: leafHex,
    inclusion_root: Buffer.from(root).toString("hex"),
    path: [
      { sibling_hex: Buffer.from(siblingRight).toString("hex"), side: "right" },
      { sibling_hex: Buffer.from(siblingLeft).toString("hex"), side: "left" },
    ],
  };
}

test("p4_encrypted_pin_and_filecoin_proof_verification", async () => {
  // 1. Paridade bit-a-bit XChaCha20-Poly1305 com Rust (`chacha20poly1305` em `arkhe-p2p`).
  const parityKey = Uint8Array.from({ length: 32 }, (_, i) => i);
  const parityNonce = Uint8Array.from({ length: 24 }, (_, i) => 0x40 + i);
  const parityPt = new TextEncoder().encode("arkhe-p4-cross-language-aead-vector");
  const paritySealed = sealEncryptedPayloadWithNonce(parityKey, parityNonce, parityPt);
  assert.equal(
    Buffer.from(paritySealed.ciphertext).toString("hex"),
    "b54b6e18b5cd0922a297f5d1dcef48fef3d4cab1723e36b70b549c21247246f36296706f1b931554a353628968d7ec61450371"
  );
  assert.equal(
    paritySealed.envelope.plaintext_blake3,
    "0525fe21fabe4d5b62d63870797c471f25988b7376d0414d9dd7aa70b3ad3124"
  );
  assert.equal(
    paritySealed.envelope.ciphertext_blake3,
    "dddf8bd21d5534c9a5fb92239fded77608fc3a90fab0726cfa272cfd4e0e1537"
  );
  assert.deepEqual(
    openEncryptedPayload(parityKey, paritySealed.envelope, paritySealed.ciphertext),
    parityPt
  );

  // 2. Upload direto em texto claro deve ser bloqueado (`I-07`).
  const plaintext = new TextEncoder().encode(
    "arkhe-p4-js-sensitive-payload-never-in-cleartext-on-ipfs"
  );
  assert.throws(
    () => rejectRawPlaintextUpload(plaintext),
    (err) => err instanceof P4StorageError && err.code === "PlaintextUploadForbidden"
  );

  const kuboServer = await startLoopbackKuboServer();
  const samplePieceCid = "baga6ea4seaqao7s73y24kcutaosvacpdjgfe5pw76ooefnyqw4ynr3d2y6x2mpq";
  let lotusMode = "verified";
  const lotusServer = await startLoopbackLotusServer(() => {
    if (lotusMode === "pending") {
      return {
        jsonrpc: "2.0",
        id: 1,
        result: {
          Proposal: {
            PieceCID: { "/": samplePieceCid },
            PieceSize: 2048,
            VerifiedDeal: true,
            Client: "f1arkheclient0001",
            Provider: "f012345",
            EndEpoch: 500000,
          },
          State: { SectorStartEpoch: -1, SlashEpoch: -1 },
        },
      };
    }
    if (lotusMode === "slashed") {
      return {
        jsonrpc: "2.0",
        id: 1,
        result: {
          Proposal: {
            PieceCID: { "/": samplePieceCid },
            PieceSize: 2048,
            VerifiedDeal: true,
            Client: "f1arkheclient0001",
            Provider: "f012345",
            EndEpoch: 500000,
          },
          State: { SectorStartEpoch: 1200, SlashEpoch: 2500 },
        },
      };
    }
    return {
      jsonrpc: "2.0",
      id: 1,
      result: {
        Proposal: {
          PieceCID: { "/": samplePieceCid },
          PieceSize: 2048,
          VerifiedDeal: true,
          Client: "f1arkheclient0001",
          Provider: "f012345",
          EndEpoch: 500000,
        },
        State: { SectorStartEpoch: 1200, SlashEpoch: -1 },
      },
    };
  });

  try {
    const kuboClient = new KuboIpfsPinningClient(kuboServer.baseUrl);
    const lotusVerifier = new LotusFilecoinProofVerifier(lotusServer.rpcUrl);
    const storage = new P4EncryptedStorageClient(kuboClient, lotusVerifier);

    // 3. Rejeita envelope não cifrado ANTES de disparar qualquer requisição ao IPFS Kubo (`I-07`).
    const ptHash = blake3Hex(plaintext);
    const unencryptedEnvelope = {
      version: ENVELOPE_VERSION,
      aead_alg: AEAD_ALG_XCHACHA20_POLY1305,
      nonce: "11".repeat(24),
      ciphertext_blake3: ptHash,
      plaintext_blake3: ptHash,
      cid: "",
      pin_status: "unpinned",
      filecoin_deal_proof: null,
    };
    await assert.rejects(
      () => kuboClient.addAndPinEncrypted(unencryptedEnvelope, plaintext),
      (err) => err instanceof P4StorageError && err.code === "PlaintextUploadForbidden"
    );
    assert.equal(kuboServer.getRequestCount(), 0);

    // 4. Fluxo positivo: cifragem AEAD client-side + /api/v0/add + /api/v0/pin/add + /api/v0/cat (`P2P-AC16`, `P2P-AC17`).
    const key = new Uint8Array(32).fill(0x55);
    const envelope = await storage.encryptAndStore(key, plaintext);
    assert.equal(envelope.version, ENVELOPE_VERSION);
    assert.equal(envelope.aead_alg, AEAD_ALG_XCHACHA20_POLY1305);
    assert.equal(envelope.pin_status, "pinned");
    assert.notEqual(envelope.ciphertext_blake3, envelope.plaintext_blake3);
    assert.ok(kuboServer.pinned.includes(envelope.cid));

    // Garante que o Kubo nunca recebeu plaintext em claro.
    const storedBlob = kuboServer.blobs.get(envelope.cid);
    assert.ok(storedBlob instanceof Uint8Array);
    assert.equal(Buffer.from(storedBlob).includes(Buffer.from(plaintext)), false);

    const recovered = await storage.fetchAndDecrypt(key, envelope);
    assert.deepEqual(recovered, plaintext);

    // 5. Prova Filecoin positiva via Lotus JSON-RPC + inclusão Merkle (`P2P-AC18`).
    const validProof = buildValidMerkleProofJs(envelope.ciphertext_blake3);
    const query = {
      deal_id: 9001,
      expected_piece_cid: samplePieceCid,
      expected_piece_size: 2048,
      expected_provider: "f012345",
      current_epoch: 10000,
      inclusion_proof: validProof,
    };
    const verifiedEnv = await storage.verifyAndAttachDealProof(envelope, query);
    assert.equal(verifiedEnv.filecoin_deal_proof?.verdict, "VERIFIED");
    assert.equal(verifiedEnv.filecoin_deal_proof?.deal_id, 9001);

    // 6. Negativo P2P-AC18 (HOLD): ausência de prova Merkle ou deal pendente.
    await assert.rejects(
      () => lotusVerifier.verifyDealProof(envelope, { ...query, inclusion_proof: null }),
      (err) =>
        err instanceof P4StorageError &&
        err.code === "UnverifiedDealProof" &&
        err.verdict === "HOLD"
    );

    lotusMode = "pending";
    await assert.rejects(
      () => lotusVerifier.verifyDealProof(envelope, query),
      (err) =>
        err instanceof P4StorageError &&
        err.code === "UnverifiedDealProof" &&
        err.verdict === "HOLD"
    );

    // 7. Negativo P2P-AC18 (REJECT): deal punido (slashed) ou prova Merkle adulterada.
    lotusMode = "slashed";
    await assert.rejects(
      () => lotusVerifier.verifyDealProof(envelope, query),
      (err) =>
        err instanceof P4StorageError &&
        err.code === "UnverifiedDealProof" &&
        err.verdict === "REJECT"
    );

    lotusMode = "verified";
    await assert.rejects(
      () =>
        lotusVerifier.verifyDealProof(envelope, {
          ...query,
          inclusion_proof: { ...validProof, inclusion_root: "00".repeat(32) },
        }),
      (err) =>
        err instanceof P4StorageError &&
        err.code === "UnverifiedDealProof" &&
        err.verdict === "REJECT"
    );

    // 8. Negativo I-08: adulteração de 1 bit no ciphertext servido pelo Kubo -> DigestMismatch.
    kuboServer.setTamperCatBit(true);
    await assert.rejects(
      () => storage.fetchAndDecrypt(key, envelope),
      (err) => err instanceof P4StorageError && err.code === "DigestMismatch"
    );
  } finally {
    await kuboServer.close();
    await lotusServer.close();
  }
});
