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
