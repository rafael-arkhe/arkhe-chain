import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const {
  OmniNodeClientJs,
  IpfsKuboClientJs,
  FailClosedFilecoinDealVerifier,
  ChunkVerificationError,
  CID_V1_VERSION,
  CID_V1_CODEC_RAW,
  CID_V1_MULTIHASH_BLAKE3,
  AEAD_ALGORITHM_XCHACHA20_POLY1305,
  ENCRYPTED_ENVELOPE_VERSION,
  blake3Hex,
  computeCidV1,
  formatCidV1,
  parseCidV1,
  verifyChunkBytes,
  xchacha20Poly1305Encrypt,
  xchacha20Poly1305Decrypt,
  sealEncryptedBlobEnvelope,
  openEncryptedBlobEnvelope,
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

function hexToUint8Array(hex) {
  const clean = hex.replace(/\s+/g, "");
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function extractMultipartFile(contentType, bodyBuffer) {
  const match = /boundary=([^\s;]+)/i.exec(contentType || "");
  if (!match) {
    return null;
  }
  const boundary = match[1];
  const startMarker = Buffer.from(`--${boundary}\r\n`);
  const endMarker = Buffer.from(`\r\n--${boundary}--`);
  const startIdx = bodyBuffer.indexOf(startMarker);
  if (startIdx < 0) {
    return null;
  }
  const headerEndIdx = bodyBuffer.indexOf(Buffer.from("\r\n\r\n"), startIdx + startMarker.length);
  if (headerEndIdx < 0) {
    return null;
  }
  const payloadStart = headerEndIdx + 4;
  const endIdx = bodyBuffer.indexOf(endMarker, payloadStart);
  if (endIdx < 0) {
    return null;
  }
  return new Uint8Array(bodyBuffer.subarray(payloadStart, endIdx));
}

test("test_clean_checkout_encrypted_ipfs_envelope", async () => {
  // 1. Harness de checkout limpo: package.json declara pretest build e dist/index.js existe.
  const pkgPath = path.resolve(__dirname, "../package.json");
  const distPath = path.resolve(__dirname, "../dist/index.js");
  const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8"));
  assert.equal(typeof pkg.scripts?.pretest, "string");
  assert.match(pkg.scripts.pretest, /build|tsc/);
  assert.equal(fs.existsSync(distPath), true, "dist/index.js deve existir após pretest build");

  // 2. Vetor oficial IETF draft-irtf-cfrg-xchacha-03 §A.3.1 (XChaCha20-Poly1305).
  const ietfKey = hexToUint8Array(
    "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"
  );
  const ietfNonce = hexToUint8Array("404142434445464748494a4b4c4d4e4f5051525354555657");
  const ietfAad = hexToUint8Array("50515253c0c1c2c3c4c5c6c7");
  const ietfPlaintext = new TextEncoder().encode(
    "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
  );
  const expectedIetfCiphertextAndTag = hexToUint8Array(
    "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb" +
      "731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452" +
      "2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9" +
      "21f9664c97637da9768812f615c68b13b52e" +
      "c0875924c1c7987947deafd8780acf49"
  );

  const actualIetfCt = xchacha20Poly1305Encrypt(ietfKey, ietfNonce, ietfPlaintext, ietfAad);
  assert.deepEqual(actualIetfCt, expectedIetfCiphertextAndTag);
  const actualIetfPt = xchacha20Poly1305Decrypt(ietfKey, ietfNonce, actualIetfCt, ietfAad);
  assert.deepEqual(actualIetfPt, ietfPlaintext);

  // 3. Roundtrip offline do EncryptedBlobEnvelope com verificação dupla BLAKE3.
  const key = new Uint8Array(32);
  for (let i = 0; i < 32; i += 1) {
    key[i] = i + 1;
  }
  const nonce = new Uint8Array(24);
  for (let i = 0; i < 24; i += 1) {
    nonce[i] = i + 0x10;
  }
  const parityPlaintext = new TextEncoder().encode("arkhe-p4a-rust-js-aead-parity-vector");
  const parityAad = new TextEncoder().encode("arkhe-aad-v1");
  const parityEnvelope = sealEncryptedBlobEnvelope(parityPlaintext, key, parityAad, nonce);
  assert.equal(parityEnvelope.version, ENCRYPTED_ENVELOPE_VERSION);
  assert.equal(parityEnvelope.algorithm, AEAD_ALGORITHM_XCHACHA20_POLY1305);
  assert.equal(
    Buffer.from(parityEnvelope.ciphertext).toString("hex"),
    "693f120a6e52833b472472e0649c7411122696401732407916904f390ddcf945fc0aa855617af7d13dee45840aafdf062af5bbd6"
  );
  assert.equal(
    parityEnvelope.ciphertextBlake3,
    "ea10da9d856b7098a6f505a97a44e0ef071fd366335c537aca058cbac8d90915"
  );
  assert.equal(
    parityEnvelope.plaintextBlake3,
    "f7e038adae3543137735c5f45a6d2ddfcc9e7cfaf0802295bd687f4a9a1de2f4"
  );
  assert.deepEqual(openEncryptedBlobEnvelope(parityEnvelope, key), parityPlaintext);

  // 4. Roundtrip HTTP loopback contra IPFS Kubo (/api/v0/add + /api/v0/pin/add + /api/v0/cat).
  const stored = new Map();
  const pinnedCids = [];
  let corruptCat = false;
  let failPin = false;

  const kuboServer = await startLoopbackChunkServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const body = Buffer.concat(chunks);
      const url = new URL(req.url, "http://127.0.0.1");

      if (url.pathname === "/api/v0/add" && req.method === "POST") {
        const fileBytes = extractMultipartFile(req.headers["content-type"], body);
        if (!fileBytes) {
          res.writeHead(400);
          res.end("missing multipart file");
          return;
        }
        const cid = computeCidV1(fileBytes);
        stored.set(cid, fileBytes);
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ Name: "encrypted.bin", Hash: cid, Size: String(fileBytes.byteLength) }));
        return;
      }

      if (url.pathname === "/api/v0/pin/add" && req.method === "POST") {
        const cid = url.searchParams.get("arg") || "";
        if (failPin) {
          res.writeHead(500);
          res.end("pin failure");
          return;
        }
        if (stored.has(cid)) {
          pinnedCids.push(cid);
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ Pins: [cid] }));
          return;
        }
        res.writeHead(404);
        res.end("not found");
        return;
      }

      if (url.pathname === "/api/v0/cat" && req.method === "POST") {
        const cid = url.searchParams.get("arg") || "";
        const bytes = stored.get(cid);
        if (!bytes) {
          res.writeHead(404);
          res.end("not found");
          return;
        }
        const out = new Uint8Array(bytes);
        if (corruptCat && out.byteLength > 0) {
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
      res.end();
    });
  });

  try {
    const kuboClient = new IpfsKuboClientJs(kuboServer.baseUrl);
    const sensitivePlaintext = new TextEncoder().encode(
      "ARKHE-JS-SENSITIVE-P4A-PAYLOAD-MUST-BE-ENCRYPTED-BEFORE-KUBO"
    );
    const aad = new TextEncoder().encode("tenant:arkhe-js-p4a");

    const pinned = await kuboClient.uploadAndPinPlaintext(sensitivePlaintext, key, aad);
    assert.equal(pinned.receipt.pinned, true);
    assert.equal(pinnedCids.includes(pinned.receipt.cid), true);

    // Confidencialidade (I-07): ciphertext armazenado no Kubo não pode conter o plaintext.
    const rawOnKubo = stored.get(pinned.receipt.cid);
    assert.ok(rawOnKubo instanceof Uint8Array);
    assert.equal(Buffer.from(rawOnKubo).includes(Buffer.from(sensitivePlaintext)), false);
    assert.equal(blake3Hex(rawOnKubo), pinned.descriptor.ciphertextBlake3);

    // Leitura e decifragem verificadas (I-08 / P2P-AC17).
    const recovered = await kuboClient.fetchAndDecrypt(pinned.receipt.cid, pinned.descriptor, key);
    assert.deepEqual(recovered, sensitivePlaintext);

    // Negativo: 1 bit corrompido no ciphertext -> CIPHERTEXT_BLAKE3_MISMATCH.
    corruptCat = true;
    await assert.rejects(
      () => kuboClient.fetchAndDecrypt(pinned.receipt.cid, pinned.descriptor, key),
      (err) => {
        assert.ok(err instanceof ChunkVerificationError);
        assert.equal(err.code, "CIPHERTEXT_BLAKE3_MISMATCH");
        return true;
      }
    );
    corruptCat = false;

    // Negativo: chave incorreta -> AEAD_AUTHENTICATION_FAILED.
    const wrongKey = new Uint8Array(32).fill(0x99);
    await assert.rejects(
      () => kuboClient.fetchAndDecrypt(pinned.receipt.cid, pinned.descriptor, wrongKey),
      (err) => {
        assert.ok(err instanceof ChunkVerificationError);
        assert.equal(err.code, "AEAD_AUTHENTICATION_FAILED");
        return true;
      }
    );

    // Negativo: plaintextBlake3 adulterado -> PLAINTEXT_BLAKE3_MISMATCH.
    const badDescriptor = {
      ...pinned.descriptor,
      plaintextBlake3: "00".repeat(32),
    };
    await assert.rejects(
      () => kuboClient.fetchAndDecrypt(pinned.receipt.cid, badDescriptor, key),
      (err) => {
        assert.ok(err instanceof ChunkVerificationError);
        assert.equal(err.code, "PLAINTEXT_BLAKE3_MISMATCH");
        return true;
      }
    );

    // Negativo: falha em /api/v0/pin/add -> IPFS_PINNING_FAILED.
    failPin = true;
    await assert.rejects(
      () => kuboClient.uploadAndPinPlaintext(sensitivePlaintext, key, aad),
      (err) => {
        assert.ok(err instanceof ChunkVerificationError);
        assert.equal(err.code, "IPFS_PINNING_FAILED");
        return true;
      }
    );
    failPin = false;

    // 5. P2P-AC18: FilecoinDealVerifierPort permanece estritamente FAIL_CLOSED (zero mocks).
    const filecoinVerifier = new FailClosedFilecoinDealVerifier();
    assert.throws(
      () => filecoinVerifier.ensureConfigured(),
      (err) => {
        assert.ok(err instanceof ChunkVerificationError);
        assert.equal(err.code, "FILECOIN_VERIFIER_NOT_CONFIGURED");
        return true;
      }
    );
    assert.throws(
      () =>
        filecoinVerifier.verifyDeal({
          cid: pinned.receipt.cid,
          dealId: "f012345-deal-js-99",
          pieceCid: "baga6ea4seaqexamplepiececid",
        }),
      (err) => {
        assert.ok(err instanceof ChunkVerificationError);
        assert.equal(err.code, "UNVERIFIED_FILECOIN_DEAL");
        return true;
      }
    );
  } finally {
    await kuboServer.close();
  }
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
