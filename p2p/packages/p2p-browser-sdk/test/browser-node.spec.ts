import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import http from "node:http";
import type { Duplex } from "node:stream";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  ArkheBrowserP2PClient,
  BROWSER_NODE_LIMITATIONS,
  FailClosedBrowserP2PError,
  P2P_BROWSER_HANDSHAKE_PATH,
  P2P_BROWSER_INVARIANTS,
  WebCryptoBrowserIdentityStore,
  buildChallengeTranscript,
  buildHandshakeTranscript,
  buildReceiptTranscript,
  buildSignedFrameTranscript,
  bytesToHex,
  decodeEd25519DidKey,
  encodeEd25519PeerId,
  hexToBytes,
  type HonestNetworkTelemetry,
  type P2PTransportAdapter,
  type P2PTransportConnection,
  type RelayInboundMessage,
  type RelayOutboundMessage,
  type SignedP2PFrame,
} from "../dist/index.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PKG_ROOT = path.resolve(__dirname, "..");
const DIST_DIR = path.join(PKG_ROOT, "dist");

async function generateTestEd25519RelayIdentity(): Promise<{
  privateKey: CryptoKey;
  publicKeyRaw: Uint8Array;
  publicKeyHex: string;
  peerId: string;
}> {
  const generated = (await crypto.subtle.generateKey(
    { name: "Ed25519" } as AlgorithmIdentifier,
    true,
    ["sign", "verify"]
  )) as CryptoKeyPair;
  const publicKeyRaw = new Uint8Array(
    await crypto.subtle.exportKey("raw", generated.publicKey)
  );
  return {
    privateKey: generated.privateKey,
    publicKeyRaw,
    publicKeyHex: bytesToHex(publicKeyRaw),
    peerId: encodeEd25519PeerId(publicKeyRaw),
  };
}

function createLoopbackP2RelayTransport(options: {
  initialPeerCount?: number;
  overrideNonce?: string;
  overrideExpiresAt?: string;
  forgeChallengeSignature?: boolean;
  forgeReceiptSignature?: boolean;
  omitReceiptSignature?: boolean;
  onSignedFrame?: (frame: SignedP2PFrame, verified: boolean) => void;
}): {
  adapter: P2PTransportAdapter;
  pushPeerCount: (count: number) => void;
  forceRemoteClose: (code?: number, reason?: string) => void;
} {
  let activeEmitMessage: ((msg: RelayInboundMessage) => void) | null = null;
  let activeEmitClose: ((info: { code: number; reason: string }) => void) | null = null;

  const initialPeerCount = options.initialPeerCount ?? 2;
  const relayIdentityPromise = generateTestEd25519RelayIdentity();
  const initialPeerIds = Array.from({ length: initialPeerCount }, (_, idx) => {
    const pub = new Uint8Array(32);
    pub.fill(idx + 17);
    return encodeEd25519PeerId(pub);
  });

  const adapter: P2PTransportAdapter = {
    async connect(relayUrl: string): Promise<P2PTransportConnection> {
      const relayIdentity = await relayIdentityPromise;
      const relayId = relayIdentity.peerId;
      const messageListeners = new Set<(msg: RelayInboundMessage) => void>();
      const closeListeners = new Set<(info: { code: number; reason: string }) => void>();
      const errorListeners = new Set<(err: Error) => void>();

      let pendingNonce: string | null = null;
      let pendingIssuedAt = "";
      let pendingExpiresAt = "";
      let pendingDid = "";
      let pendingPubKeyRaw: Uint8Array | null = null;
      let activeSessionId: string | null = null;
      let closed = false;

      const emitMessage = (msg: RelayInboundMessage) => {
        if (closed) return;
        for (const listener of messageListeners) {
          listener(msg);
        }
      };
      const emitClose = (info: { code: number; reason: string }) => {
        if (closed) return;
        closed = true;
        for (const listener of closeListeners) {
          listener(info);
        }
      };

      activeEmitMessage = emitMessage;
      activeEmitClose = emitClose;

      return {
        send(outbound: RelayOutboundMessage) {
          if (closed) return;

          if (outbound.type === "hello") {
            pendingDid = outbound.did;
            pendingPubKeyRaw = decodeEd25519DidKey(outbound.did);
            pendingNonce = options.overrideNonce ?? randomBytes(32).toString("hex");
            pendingIssuedAt = new Date().toISOString();
            pendingExpiresAt =
              options.overrideExpiresAt ??
              new Date(Date.now() + 30_000).toISOString();

            void (async () => {
              const challengeTranscript = buildChallengeTranscript({
                relayPeerId: relayId,
                relayPublicKeyHex: relayIdentity.publicKeyHex,
                clientDid: pendingDid,
                nonce: pendingNonce!,
                issuedAt: pendingIssuedAt,
                expiresAt: pendingExpiresAt,
              });
              const challengeSigBytes = new Uint8Array(
                await crypto.subtle.sign(
                  { name: "Ed25519" } as AlgorithmIdentifier,
                  relayIdentity.privateKey,
                  new Uint8Array(challengeTranscript)
                )
              );
              if (options.forgeChallengeSignature) {
                challengeSigBytes[0] ^= 0xff;
              }
              emitMessage({
                type: "challenge",
                relayId,
                relayPeerId: relayId,
                relayPublicKeyHex: relayIdentity.publicKeyHex,
                nonce: pendingNonce!,
                issuedAt: pendingIssuedAt,
                expiresAt: pendingExpiresAt,
                challengeSignatureHex: bytesToHex(challengeSigBytes),
              });
            })();
            return;
          }

          if (outbound.type === "authenticate") {
            void (async () => {
              if (!pendingNonce || !pendingPubKeyRaw || outbound.did !== pendingDid) {
                emitMessage({
                  type: "error",
                  code: "HANDSHAKE_STATE_INVALID",
                  message: "Estado de handshake inválido no relay P2.",
                });
                return;
              }
              const transcript = buildHandshakeTranscript({
                relayUrl,
                relayId,
                did: outbound.did,
                nonce: pendingNonce,
                issuedAt: pendingIssuedAt,
                expiresAt: pendingExpiresAt,
              });
              const pubKey = await crypto.subtle.importKey(
                "raw",
                new Uint8Array(pendingPubKeyRaw),
                { name: "Ed25519" } as AlgorithmIdentifier,
                true,
                ["verify"]
              );
              const sigBytes = hexToBytes(outbound.signatureHex);
              const verified = await crypto.subtle.verify(
                { name: "Ed25519" } as AlgorithmIdentifier,
                pubKey,
                new Uint8Array(sigBytes),
                new Uint8Array(transcript)
              );

              if (!verified) {
                emitMessage({
                  type: "error",
                  code: "INVALID_SIGNATURE",
                  message: "Assinatura Ed25519 do desafio inválida.",
                });
                return;
              }

              activeSessionId = `sess-${randomBytes(8).toString("hex")}`;
              const serverTime = new Date().toISOString();
              const receiptTranscript = buildReceiptTranscript({
                relayPeerId: relayId,
                sessionId: activeSessionId,
                clientDid: pendingDid,
                nonce: pendingNonce,
                activeTransport: "circuit-relay-v2",
                verifiedPeerIds: initialPeerIds,
                verifiedPeerCount: initialPeerIds.length,
                serverTime,
              });
              const receiptSigBytes = new Uint8Array(
                await crypto.subtle.sign(
                  { name: "Ed25519" } as AlgorithmIdentifier,
                  relayIdentity.privateKey,
                  new Uint8Array(receiptTranscript)
                )
              );
              if (options.forgeReceiptSignature) {
                receiptSigBytes[0] ^= 0xff;
              }
              emitMessage({
                type: "authenticated",
                relayId,
                relayPeerId: relayId,
                relayPublicKeyHex: relayIdentity.publicKeyHex,
                sessionId: activeSessionId,
                nonce: pendingNonce,
                clientDid: pendingDid,
                activeTransport: "circuit-relay-v2",
                verifiedPeerIds: initialPeerIds,
                verifiedPeerCount: initialPeerIds.length,
                serverTime,
                receiptSignatureHex: options.omitReceiptSignature
                  ? ""
                  : bytesToHex(receiptSigBytes),
              });
            })();
            return;
          }

          if (outbound.type === "signed-frame" && pendingPubKeyRaw) {
            void (async () => {
              const transcript = buildSignedFrameTranscript({
                frameType: outbound.frameType,
                did: outbound.did,
                sessionId: outbound.sessionId,
                sentAt: outbound.sentAt,
                payloadBase64: outbound.payloadBase64,
              });
              const pubKey = await crypto.subtle.importKey(
                "raw",
                new Uint8Array(pendingPubKeyRaw!),
                { name: "Ed25519" } as AlgorithmIdentifier,
                true,
                ["verify"]
              );
              const verified = await crypto.subtle.verify(
                { name: "Ed25519" } as AlgorithmIdentifier,
                pubKey,
                new Uint8Array(hexToBytes(outbound.signatureHex)),
                new Uint8Array(transcript)
              );
              options.onSignedFrame?.(outbound, verified);
            })();
          }
        },
        close(code = 1000, reason = "closed") {
          emitClose({ code, reason });
        },
        onMessage(listener) {
          messageListeners.add(listener);
          return () => messageListeners.delete(listener);
        },
        onClose(listener) {
          closeListeners.add(listener);
          return () => closeListeners.delete(listener);
        },
        onError(listener) {
          errorListeners.add(listener);
          return () => errorListeners.delete(listener);
        },
      };
    },
  };

  return {
    adapter,
    pushPeerCount(count: number) {
      activeEmitMessage?.({ type: "peer-count", verifiedPeerCount: count });
    },
    forceRemoteClose(code = 1006, reason = "remote-drop") {
      activeEmitClose?.({ code, reason });
    },
  };
}

/**
 * Guardrail 1 (Teste consumidor obrigatório):
 * `packages/p2p-browser-sdk/test/browser-node.spec.ts::test_non_extractable_did_and_fail_closed_disconnect`
 * Falha se WebCrypto ficar extraível ou se a telemetria fabricar peers em estado offline.
 */
test("test_non_extractable_did_and_fail_closed_disconnect", async () => {
  const store = new WebCryptoBrowserIdentityStore({ enableIndexedDb: false });
  const identity = await store.getOrCreateIdentity();

  // 1. DID W3C did:key Ed25519 válido e chave não-extraível.
  assert.match(identity.did, /^did:key:z6Mk[1-9A-HJ-NP-Za-km-z]{40,}$/);
  assert.equal(identity.keyAlgorithm, "Ed25519");
  assert.equal(identity.extractable, false);
  assert.equal(identity.publicKeyRaw.length, 32);
  assert.deepEqual(decodeEd25519DidKey(identity.did), identity.publicKeyRaw);

  // 2. Prova ativa de não-extraibilidade via WebCrypto (exportKey pkcs8/jwk rejeitados).
  await store.assertNonExtractable();

  // 3. Assinatura e verificação Ed25519 reais (sem stubs).
  const payload = new TextEncoder().encode("arkhe-p2p-browser-node-integrity-check");
  const signature = await store.sign(payload);
  assert.equal(signature.length, 64);
  assert.equal(await store.verify(payload, signature), true);
  assert.equal(
    await store.verify(new TextEncoder().encode("payload-adulterado"), signature),
    false
  );

  // 4. Teste negativo: se WebCrypto gerar uma chave privada extraível, DEVE falhar fechado.
  const rogueSubtle = new Proxy(crypto.subtle, {
    get(target, prop, receiver) {
      if (prop === "generateKey") {
        return (...args: Parameters<SubtleCrypto["generateKey"]>) => {
          const [algorithm, , keyUsages] = args;
          // Simula regressão onde extractable passa a ser true.
          return target.generateKey(algorithm, true, keyUsages);
        };
      }
      const value = Reflect.get(target, prop, receiver);
      return typeof value === "function" ? value.bind(target) : value;
    },
  });
  const rogueStore = new WebCryptoBrowserIdentityStore({
    subtle: rogueSubtle,
    enableIndexedDb: false,
  });
  await assert.rejects(
    () => rogueStore.getOrCreateIdentity(),
    (error: unknown) => {
      assert.ok(error instanceof FailClosedBrowserP2PError);
      assert.equal(error.code, "KEY_EXTRACTABLE_VIOLATION");
      return true;
    }
  );

  // 5. Telemetria inicial desconectada: fail-closed, 0 peers, sem segredos, limitações explícitas.
  const client = new ArkheBrowserP2PClient({
    allowedRelays: ["wss://relay-p2.arkhe.computer/ws"],
    identityStore: store,
  });

  const offlineTelemetry: HonestNetworkTelemetry = client.getTelemetry();
  assert.equal(offlineTelemetry.nodeRole, "browser-light-client");
  assert.equal(offlineTelemetry.connectionState, "DISCONNECTED");
  assert.equal(offlineTelemetry.telemetrySource, "offline-fail-closed");
  assert.equal(offlineTelemetry.connectedPeerCount, 0);
  assert.equal(offlineTelemetry.connectedRelayUrl, null);
  assert.equal(offlineTelemetry.authenticatedRelaySessionId, null);
  assert.equal(offlineTelemetry.keyExtractable, false);
  assert.equal(Object.isFrozen(offlineTelemetry), true);
  assert.deepEqual(offlineTelemetry.limitations, BROWSER_NODE_LIMITATIONS);
  assert.deepEqual(offlineTelemetry.invariants, P2P_BROWSER_INVARIANTS);

  const serialized = JSON.stringify(offlineTelemetry);
  assert.equal(/privateKey|secret|pkcs8|jwk|seed/i.test(serialized), false);

  // 6. Envio de frame fora do estado CONNECTED falha fechado.
  await assert.rejects(
    () => client.signAndSendFrame("ping", payload),
    (error: unknown) => {
      assert.ok(error instanceof FailClosedBrowserP2PError);
      assert.equal(error.code, "DISCONNECTED_FAIL_CLOSED");
      return true;
    }
  );
});

test("test_authenticated_p2_relay_handshake_and_fail_closed_disconnect", async () => {
  const relayUrl = "wss://relay-p2.arkhe.computer/v1/ws";
  const verifiedFrames: Array<{ frame: SignedP2PFrame; verified: boolean }> = [];

  const relay = createLoopbackP2RelayTransport({
    initialPeerCount: 3,
    onSignedFrame(frame, verified) {
      verifiedFrames.push({ frame, verified });
    },
  });

  const store = new WebCryptoBrowserIdentityStore({ enableIndexedDb: false });
  const client = new ArkheBrowserP2PClient({
    allowedRelays: [relayUrl],
    identityStore: store,
    transport: relay.adapter,
  });

  const observedStates: string[] = [];
  const unsubscribe = client.subscribe((snapshot) => {
    observedStates.push(snapshot.connectionState);
  });

  const connected = await client.connect(relayUrl);
  assert.equal(connected.connectionState, "CONNECTED");
  assert.equal(connected.telemetrySource, "live-session");
  assert.equal(connected.connectedRelayUrl, relayUrl);
  assert.equal(connected.connectedPeerCount, 3);
  assert.ok(connected.authenticatedRelaySessionId?.startsWith("sess-"));
  assert.match(connected.did ?? "", /^did:key:z6Mk/);
  assert.ok(connected.lastHandshakeAt);

  // Atualização viva de contagem de peers enviada pelo relay autenticado.
  relay.pushPeerCount(5);
  assert.equal(client.getTelemetry().connectedPeerCount, 5);

  // Envio de frame assinado com Ed25519 não-extraível e verificado no relay.
  const sent = await client.signAndSendFrame(
    "status-probe",
    new TextEncoder().encode("probe-1")
  );
  await new Promise((resolve) => setTimeout(resolve, 10));
  assert.equal(verifiedFrames.length, 1);
  assert.equal(verifiedFrames[0]?.verified, true);
  assert.equal(verifiedFrames[0]?.frame.signatureHex, sent.signatureHex);

  // Desconexão limpa zera peers e sessão imediatamente (fail-closed).
  const disconnected = await client.disconnect();
  assert.equal(disconnected.connectionState, "DISCONNECTED");
  assert.equal(disconnected.telemetrySource, "offline-fail-closed");
  assert.equal(disconnected.connectedPeerCount, 0);
  assert.equal(disconnected.connectedRelayUrl, null);
  assert.equal(disconnected.authenticatedRelaySessionId, null);

  unsubscribe();
  assert.deepEqual(observedStates.slice(0, 2), ["CONNECTING", "CONNECTED"]);
  assert.equal(observedStates.at(-1), "DISCONNECTED");
});

test("test_relay_allowlist_and_invalid_handshake_fail_closed", async () => {
  const store = new WebCryptoBrowserIdentityStore({ enableIndexedDb: false });
  const allowedRelay = "wss://relay-p2.arkhe.computer/ws";

  // 1. Rejeita relay fora da allowlist (alinhamento CSP connect-src).
  const client = new ArkheBrowserP2PClient({
    allowedRelays: [allowedRelay],
    identityStore: store,
  });

  await assert.rejects(
    () => client.connect("wss://evil-relay.example.com/ws"),
    (error: unknown) => {
      assert.ok(error instanceof FailClosedBrowserP2PError);
      assert.equal(error.code, "RELAY_NOT_ALLOWLISTED");
      return true;
    }
  );
  assert.equal(client.getTelemetry().connectionState, "ERROR");
  assert.equal(client.getTelemetry().connectedPeerCount, 0);
  assert.equal(client.getTelemetry().telemetrySource, "offline-fail-closed");

  // 2. Rejeita esquema inseguro ws:// por padrão.
  await assert.rejects(
    () => client.connect("ws://127.0.0.1:9000/ws"),
    (error: unknown) => {
      assert.ok(error instanceof FailClosedBrowserP2PError);
      assert.equal(error.code, "INSECURE_RELAY_SCHEME");
      return true;
    }
  );

  // 3. Rejeita desafio com nonce fraco (< 32 hex chars).
  const weakRelay = createLoopbackP2RelayTransport({
    overrideNonce: "deadbeef",
  });
  const weakClient = new ArkheBrowserP2PClient({
    allowedRelays: [allowedRelay],
    identityStore: store,
    transport: weakRelay.adapter,
  });
  await assert.rejects(
    () => weakClient.connect(allowedRelay),
    (error: unknown) => {
      assert.ok(error instanceof FailClosedBrowserP2PError);
      assert.equal(error.code, "HANDSHAKE_CHALLENGE_INVALID");
      return true;
    }
  );
  assert.equal(weakClient.getTelemetry().connectedPeerCount, 0);
  assert.equal(weakClient.getTelemetry().telemetrySource, "offline-fail-closed");

  // 4. Rejeita desafio expirado.
  const expiredRelay = createLoopbackP2RelayTransport({
    overrideExpiresAt: "2020-01-01T00:00:00.000Z",
  });
  const expiredClient = new ArkheBrowserP2PClient({
    allowedRelays: [allowedRelay],
    identityStore: store,
    transport: expiredRelay.adapter,
  });
  await assert.rejects(
    () => expiredClient.connect(allowedRelay),
    (error: unknown) => {
      assert.ok(error instanceof FailClosedBrowserP2PError);
      assert.equal(error.code, "HANDSHAKE_CHALLENGE_INVALID");
      return true;
    }
  );
  assert.equal(expiredClient.getTelemetry().connectedPeerCount, 0);
});

function resolveChromiumBinary(): string | null {
  const candidates = [
    process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH,
    process.env.CHROME_PATH,
    "/usr/bin/google-chrome",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
  ].filter((p): p is string => Boolean(p));

  for (const candidate of candidates) {
    if (existsSync(candidate)) {
      return candidate;
    }
  }
  return null;
}

test("test_headless_chromium_webcrypto_non_extractable_ed25519", async () => {
  const chromeBinary = resolveChromiumBinary();
  if (!chromeBinary) {
    if (process.env.ARKHE_REQUIRE_HEADLESS_BROWSER === "1") {
      assert.fail("Chromium headless obrigatório não encontrado no ambiente.");
    }
    return;
  }

  // Servidor HTTP loopback servindo os módulos ESM compilados em dist/ para o Chromium real.
  const server = http.createServer((req, res) => {
    const reqUrl = new URL(req.url ?? "/", "http://127.0.0.1");
    if (reqUrl.pathname === "/") {
      res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      res.end("<!doctype html><html lang='pt-BR'><head><meta charset='utf-8'></head><body>ok</body></html>");
      return;
    }
    if (reqUrl.pathname.startsWith("/dist/")) {
      const rel = reqUrl.pathname.slice("/dist/".length);
      if (rel.includes("..") || !rel.endsWith(".js")) {
        res.writeHead(404);
        res.end("not found");
        return;
      }
      const filePath = path.join(DIST_DIR, rel);
      if (!existsSync(filePath)) {
        res.writeHead(404);
        res.end("not found");
        return;
      }
      res.writeHead(200, { "content-type": "application/javascript; charset=utf-8" });
      res.end(readFileSync(filePath));
      return;
    }
    res.writeHead(404);
    res.end("not found");
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  assert.ok(address && typeof address === "object");
  const baseUrl = `http://127.0.0.1:${address.port}`;

  const chrome = spawn(
    chromeBinary,
    [
      "--headless=new",
      "--no-sandbox",
      "--disable-gpu",
      "--disable-dev-shm-usage",
      "--remote-debugging-port=0",
      `${baseUrl}/`,
    ],
    { stdio: ["ignore", "pipe", "pipe"] }
  );

  let ws: WebSocket | null = null;
  try {
    const devToolsWsUrl = await new Promise<string>((resolve, reject) => {
      const timeout = setTimeout(() => {
        reject(new Error("Timeout aguardando porta CDP do Chromium headless."));
      }, 15_000);

      let stderrBuf = "";
      chrome.stderr.on("data", (chunk: Buffer) => {
        stderrBuf += chunk.toString("utf8");
        const match = stderrBuf.match(/DevTools listening on (ws:\/\/[^\s]+)/);
        if (match?.[1]) {
          clearTimeout(timeout);
          resolve(match[1]);
        }
      });
      chrome.once("exit", (code) => {
        clearTimeout(timeout);
        reject(new Error(`Chromium encerrou prematuramente (código ${code}): ${stderrBuf}`));
      });
    });

    const parsedDevTools = new URL(devToolsWsUrl);
    const listResponse = await fetch(`http://127.0.0.1:${parsedDevTools.port}/json/list`);
    const targets = (await listResponse.json()) as Array<{
      type: string;
      url: string;
      webSocketDebuggerUrl?: string;
    }>;
    const pageTarget = targets.find((t) => t.type === "page" && t.webSocketDebuggerUrl);
    assert.ok(pageTarget?.webSocketDebuggerUrl, "Alvo de página CDP não encontrado.");

    ws = new WebSocket(pageTarget.webSocketDebuggerUrl);
    await new Promise<void>((resolve, reject) => {
      ws!.addEventListener("open", () => resolve(), { once: true });
      ws!.addEventListener("error", () => reject(new Error("Falha ao abrir WebSocket CDP.")), {
        once: true,
      });
    });

    let rpcId = 0;
    const cdpCall = (method: string, params: Record<string, unknown> = {}) =>
      new Promise<Record<string, unknown>>((resolve, reject) => {
        const id = ++rpcId;
        const onMessage = (event: MessageEvent) => {
          const msg = JSON.parse(String(event.data)) as {
            id?: number;
            result?: Record<string, unknown>;
            error?: { message: string };
          };
          if (msg.id !== id) return;
          ws!.removeEventListener("message", onMessage);
          if (msg.error) {
            reject(new Error(msg.error.message));
          } else {
            resolve(msg.result ?? {});
          }
        };
        ws!.addEventListener("message", onMessage);
        ws!.send(JSON.stringify({ id, method, params }));
      });

    await cdpCall("Page.enable");
    await cdpCall("Runtime.enable");
    await cdpCall("Page.navigate", { url: `${baseUrl}/` });

    // Aguarda readiness do documento e executa o SDK real no motor WebCrypto + IndexedDB do Chromium.
    const evalResult = await cdpCall("Runtime.evaluate", {
      awaitPromise: true,
      returnByValue: true,
      expression: `(async () => {
        const sdk = await import("${baseUrl}/dist/index.js");
        const dbName = "arkhe-headless-test-" + Date.now();
        const store1 = new sdk.WebCryptoBrowserIdentityStore({ dbName });
        const id1 = await store1.getOrCreateIdentity();
        await store1.assertNonExtractable();

        const payload = new TextEncoder().encode("chromium-webcrypto-ed25519-check");
        const sig = await store1.sign(payload);
        const verified = await store1.verify(payload, sig);

        // Nova instância deve reutilizar a mesma chave não-extraível via IndexedDB no Chromium.
        const store2 = new sdk.WebCryptoBrowserIdentityStore({ dbName });
        const id2 = await store2.getOrCreateIdentity();
        await store2.assertNonExtractable();

        const client = new sdk.ArkheBrowserP2PClient({
          allowedRelays: ["wss://relay-p2.arkhe.computer/ws"],
          identityStore: store2,
        });
        const telemetry = client.getTelemetry();
        await store2.clearIdentity();

        return {
          did1: id1.did,
          did2: id2.did,
          extractable: id1.extractable,
          storageBackend1: id1.storageBackend,
          storageBackend2: id2.storageBackend,
          sigLength: sig.length,
          verified,
          connectionState: telemetry.connectionState,
          telemetrySource: telemetry.telemetrySource,
          connectedPeerCount: telemetry.connectedPeerCount,
          limitationsCount: telemetry.limitations.length,
        };
      })()`,
    });

    const exceptionDetails = evalResult.exceptionDetails as
      | { text?: string; exception?: { description?: string } }
      | undefined;
    assert.equal(
      exceptionDetails,
      undefined,
      `Exceção no Chromium headless: ${exceptionDetails?.exception?.description ?? exceptionDetails?.text}`
    );

    const value = (evalResult.result as { value: Record<string, unknown> }).value;
    assert.match(String(value.did1), /^did:key:z6Mk/);
    assert.equal(value.did1, value.did2, "Identidade DID deve persistir em IndexedDB no navegador.");
    assert.equal(value.extractable, false);
    assert.equal(value.storageBackend1, "indexeddb");
    assert.equal(value.storageBackend2, "indexeddb");
    assert.equal(value.sigLength, 64);
    assert.equal(value.verified, true);
    assert.equal(value.connectionState, "DISCONNECTED");
    assert.equal(value.telemetrySource, "offline-fail-closed");
    assert.equal(value.connectedPeerCount, 0);
    assert.equal(value.limitationsCount, BROWSER_NODE_LIMITATIONS.length);
  } finally {
    ws?.close();
    chrome.kill("SIGKILL");
    server.close();
  }
});

test("neg_rejects_forged_relay_signature", async () => {
  const store = new WebCryptoBrowserIdentityStore({ enableIndexedDb: false });
  const relayUrl = `wss://relay-p2.arkhe.computer${P2P_BROWSER_HANDSHAKE_PATH}`;

  // 1. Desafio com assinatura Ed25519 adulterada DEVE falhar fechado.
  const forgedChallengeRelay = createLoopbackP2RelayTransport({
    forgeChallengeSignature: true,
  });
  const forgedChallengeClient = new ArkheBrowserP2PClient({
    allowedRelays: [relayUrl],
    identityStore: store,
    transport: forgedChallengeRelay.adapter,
  });
  await assert.rejects(
    () => forgedChallengeClient.connect(relayUrl),
    (error: unknown) => {
      assert.ok(error instanceof FailClosedBrowserP2PError);
      assert.equal(error.code, "HANDSHAKE_SIGNATURE_INVALID");
      return true;
    }
  );
  assert.equal(forgedChallengeClient.getTelemetry().connectionState, "ERROR");
  assert.equal(forgedChallengeClient.getTelemetry().connectedPeerCount, 0);
  assert.deepEqual(forgedChallengeClient.getTelemetry().verifiedPeerIds, []);
  assert.equal(forgedChallengeClient.getTelemetry().telemetrySource, "offline-fail-closed");

  // 2. Recibo com assinatura Ed25519 adulterada DEVE falhar fechado.
  const forgedReceiptRelay = createLoopbackP2RelayTransport({
    forgeReceiptSignature: true,
  });
  const forgedReceiptClient = new ArkheBrowserP2PClient({
    allowedRelays: [relayUrl],
    identityStore: store,
    transport: forgedReceiptRelay.adapter,
  });
  await assert.rejects(
    () => forgedReceiptClient.connect(relayUrl),
    (error: unknown) => {
      assert.ok(error instanceof FailClosedBrowserP2PError);
      assert.equal(error.code, "HANDSHAKE_SIGNATURE_INVALID");
      return true;
    }
  );
  assert.equal(forgedReceiptClient.getTelemetry().connectionState, "ERROR");
  assert.equal(forgedReceiptClient.getTelemetry().connectedPeerCount, 0);

  // 3. Recibo sem assinatura DEVE falhar fechado.
  const unsignedReceiptRelay = createLoopbackP2RelayTransport({
    omitReceiptSignature: true,
  });
  const unsignedReceiptClient = new ArkheBrowserP2PClient({
    allowedRelays: [relayUrl],
    identityStore: store,
    transport: unsignedReceiptRelay.adapter,
  });
  await assert.rejects(
    () => unsignedReceiptClient.connect(relayUrl),
    (error: unknown) => {
      assert.ok(error instanceof FailClosedBrowserP2PError);
      assert.equal(error.code, "HANDSHAKE_SIGNATURE_INVALID");
      return true;
    }
  );
  assert.equal(unsignedReceiptClient.getTelemetry().connectedPeerCount, 0);
});

function encodeWsTextFrame(text: string): Buffer {
  const payload = Buffer.from(text, "utf8");
  if (payload.length < 126) {
    return Buffer.concat([Buffer.from([0x81, payload.length]), payload]);
  }
  const header = Buffer.alloc(4);
  header[0] = 0x81;
  header[1] = 126;
  header.writeUInt16BE(payload.length, 2);
  return Buffer.concat([header, payload]);
}

function decodeWsClientFrames(chunk: Buffer): string[] {
  const messages: string[] = [];
  let offset = 0;
  while (offset + 2 <= chunk.length) {
    const opcode = chunk[offset]! & 0x0f;
    const masked = (chunk[offset + 1]! & 0x80) !== 0;
    let payloadLen = chunk[offset + 1]! & 0x7f;
    offset += 2;
    if (payloadLen === 126) {
      payloadLen = chunk.readUInt16BE(offset);
      offset += 2;
    } else if (payloadLen === 127) {
      payloadLen = Number(chunk.readBigUInt64BE(offset));
      offset += 8;
    }
    const maskKey = masked ? chunk.subarray(offset, offset + 4) : null;
    if (masked) offset += 4;
    const payload = Buffer.from(chunk.subarray(offset, offset + payloadLen));
    offset += payloadLen;
    if (maskKey) {
      for (let i = 0; i < payload.length; i += 1) {
        payload[i] = payload[i]! ^ maskKey[i % 4]!;
      }
    }
    if (opcode === 0x1) {
      messages.push(payload.toString("utf8"));
    }
  }
  return messages;
}

async function startFallbackOmniNodeWsServer(): Promise<{
  wsUrl: string;
  relayPeerId: string;
  close: () => Promise<void>;
}> {
  const relayIdentity = await generateTestEd25519RelayIdentity();
  const sockets = new Set<Duplex>();
  const server = http.createServer((_req, res) => {
    res.writeHead(404);
    res.end("not found");
  });

  server.on("upgrade", (req, socket) => {
    if ((req.url ?? "").split("?")[0]?.replace(/\/+$/, "") !== P2P_BROWSER_HANDSHAKE_PATH) {
      socket.write("HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n");
      socket.destroy();
      return;
    }
    const key = req.headers["sec-websocket-key"];
    if (typeof key !== "string") {
      socket.destroy();
      return;
    }
    const accept = createHash("sha1")
      .update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
      .digest("base64");
    socket.write(
      [
        "HTTP/1.1 101 Switching Protocols",
        "Upgrade: websocket",
        "Connection: Upgrade",
        `Sec-WebSocket-Accept: ${accept}`,
        "",
        "",
      ].join("\r\n")
    );
    sockets.add(socket);

    let pendingDid = "";
    let pendingPubKeyRaw: Uint8Array | null = null;
    let pendingNonce = "";
    let pendingIssuedAt = "";
    let pendingExpiresAt = "";
    let pendingRelayUrl = "";

    socket.on("data", (chunk: Buffer) => {
      for (const raw of decodeWsClientFrames(chunk)) {
        void (async () => {
          const msg = JSON.parse(raw) as RelayOutboundMessage;
          if (msg.type === "hello") {
            pendingDid = msg.did;
            pendingPubKeyRaw = decodeEd25519DidKey(msg.did);
            pendingNonce = randomBytes(32).toString("hex");
            pendingIssuedAt = new Date().toISOString();
            pendingExpiresAt = new Date(Date.now() + 30_000).toISOString();
            pendingRelayUrl = msg.relayUrl ?? `ws://${req.headers.host}${P2P_BROWSER_HANDSHAKE_PATH}`;
            const challengeTranscript = buildChallengeTranscript({
              relayPeerId: relayIdentity.peerId,
              relayPublicKeyHex: relayIdentity.publicKeyHex,
              clientDid: pendingDid,
              nonce: pendingNonce,
              issuedAt: pendingIssuedAt,
              expiresAt: pendingExpiresAt,
            });
            const sig = new Uint8Array(
              await crypto.subtle.sign(
                { name: "Ed25519" } as AlgorithmIdentifier,
                relayIdentity.privateKey,
                new Uint8Array(challengeTranscript)
              )
            );
            socket.write(
              encodeWsTextFrame(
                JSON.stringify({
                  type: "challenge",
                  relayId: relayIdentity.peerId,
                  relayPeerId: relayIdentity.peerId,
                  relayPublicKeyHex: relayIdentity.publicKeyHex,
                  nonce: pendingNonce,
                  issuedAt: pendingIssuedAt,
                  expiresAt: pendingExpiresAt,
                  challengeSignatureHex: bytesToHex(sig),
                })
              )
            );
          } else if (msg.type === "authenticate" && pendingPubKeyRaw) {
            const transcript = buildHandshakeTranscript({
              relayUrl: pendingRelayUrl,
              relayId: relayIdentity.peerId,
              did: msg.did,
              nonce: pendingNonce,
              issuedAt: pendingIssuedAt,
              expiresAt: pendingExpiresAt,
            });
            const pubKey = await crypto.subtle.importKey(
              "raw",
              new Uint8Array(pendingPubKeyRaw),
              { name: "Ed25519" } as AlgorithmIdentifier,
              true,
              ["verify"]
            );
            const verified = await crypto.subtle.verify(
              { name: "Ed25519" } as AlgorithmIdentifier,
              pubKey,
              new Uint8Array(hexToBytes(msg.signatureHex)),
              new Uint8Array(transcript)
            );
            if (!verified) {
              socket.write(
                encodeWsTextFrame(
                  JSON.stringify({
                    type: "error",
                    code: "INVALID_SIGNATURE",
                    message: "Assinatura inválida.",
                  })
                )
              );
              socket.end();
              return;
            }
            const sessionId = `sess-${randomBytes(8).toString("hex")}`;
            const serverTime = new Date().toISOString();
            const receiptTranscript = buildReceiptTranscript({
              relayPeerId: relayIdentity.peerId,
              sessionId,
              clientDid: pendingDid,
              nonce: pendingNonce,
              activeTransport: "circuit-relay-v2",
              verifiedPeerIds: [],
              verifiedPeerCount: 0,
              serverTime,
            });
            const receiptSig = new Uint8Array(
              await crypto.subtle.sign(
                { name: "Ed25519" } as AlgorithmIdentifier,
                relayIdentity.privateKey,
                new Uint8Array(receiptTranscript)
              )
            );
            socket.write(
              encodeWsTextFrame(
                JSON.stringify({
                  type: "authenticated",
                  relayId: relayIdentity.peerId,
                  relayPeerId: relayIdentity.peerId,
                  relayPublicKeyHex: relayIdentity.publicKeyHex,
                  sessionId,
                  nonce: pendingNonce,
                  clientDid: pendingDid,
                  activeTransport: "circuit-relay-v2",
                  verifiedPeerIds: [],
                  verifiedPeerCount: 0,
                  serverTime,
                  receiptSignatureHex: bytesToHex(receiptSig),
                })
              )
            );
          }
        })();
      }
    });
    socket.on("close", () => {
      sockets.delete(socket);
    });
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address();
  assert.ok(addr && typeof addr === "object");
  return {
    wsUrl: `ws://127.0.0.1:${addr.port}${P2P_BROWSER_HANDSHAKE_PATH}`,
    relayPeerId: relayIdentity.peerId,
    async close() {
      for (const s of sockets) s.destroy();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

function resolveOmniNodeBinary(): string | null {
  const repoRoot = path.resolve(PKG_ROOT, "..", "..", "..");
  const candidates = [
    process.env.OMNINODE_BIN,
    path.join(repoRoot, "target", "debug", "omninode-service"),
    path.join(repoRoot, "target", "release", "omninode-service"),
  ].filter((p): p is string => Boolean(p));
  for (const candidate of candidates) {
    if (existsSync(candidate)) {
      return candidate;
    }
  }
  return null;
}

test("pos_handshake_against_live_omninode_ws_server", async () => {
  const omninodeBin = resolveOmniNodeBinary();
  let wsUrl: string;
  let expectedRelayPeerId: string;
  let cleanup: () => Promise<void>;

  if (omninodeBin) {
    const idKeyPath = path.join("/tmp", `omninode-test-id-${Date.now()}-${randomBytes(4).toString("hex")}.key`);
    const child = spawn(
      omninodeBin,
      ["--allow-volatile-state", "--allow-insecure-no-kya-handshake"],
      {
      env: {
        ...process.env,
        OMNINODE_LISTEN_ADDR: "/ip4/127.0.0.1/tcp/0",
        OMNINODE_HEALTH_ADDR: "127.0.0.1:0",
        OMNINODE_BROWSER_WS_ADDR: "127.0.0.1:0",
        OMNINODE_IDENTITY_KEY_PATH: idKeyPath,
        RUST_LOG: "warn",
      },
      stdio: ["ignore", "pipe", "pipe"],
    });

    const ready = await new Promise<{ addr: string; peerId: string }>((resolve, reject) => {
      let stdoutBuf = "";
      let stderrBuf = "";
      const timeout = setTimeout(() => {
        reject(new Error(`Timeout aguardando omninode WS ready. stdout=${stdoutBuf} stderr=${stderrBuf}`));
      }, 15_000);
      child.stdout.on("data", (chunk: Buffer) => {
        stdoutBuf += chunk.toString("utf8");
        const match = stdoutBuf.match(/OMNINODE_BROWSER_WS_READY=(\S+)\s+PEER_ID=(\S+)/);
        if (match?.[1] && match?.[2]) {
          clearTimeout(timeout);
          resolve({ addr: match[1], peerId: match[2] });
        }
      });
      child.stderr.on("data", (chunk: Buffer) => {
        stderrBuf += chunk.toString("utf8");
      });
      child.once("exit", (code) => {
        clearTimeout(timeout);
        reject(new Error(`omninode encerrou prematuramente (code=${code}): ${stderrBuf}`));
      });
    });

    wsUrl = `ws://${ready.addr}${P2P_BROWSER_HANDSHAKE_PATH}`;
    expectedRelayPeerId = ready.peerId;
    cleanup = async () => {
      child.kill("SIGTERM");
      await new Promise<void>((resolve) => {
        child.once("exit", () => resolve());
        setTimeout(() => {
          child.kill("SIGKILL");
          resolve();
        }, 2_000);
      });
    };
  } else {
    const fallback = await startFallbackOmniNodeWsServer();
    wsUrl = fallback.wsUrl;
    expectedRelayPeerId = fallback.relayPeerId;
    cleanup = fallback.close;
  }

  try {
    const store = new WebCryptoBrowserIdentityStore({ enableIndexedDb: false });
    const client = new ArkheBrowserP2PClient({
      allowedRelays: [wsUrl],
      expectedRelayPeerIds: { [wsUrl]: expectedRelayPeerId },
      identityStore: store,
      allowInsecureLoopbackForTesting: true,
    });

    const telemetry = await client.connect(wsUrl);
    assert.equal(telemetry.connectionState, "CONNECTED");
    assert.equal(telemetry.telemetrySource, "live-session");
    assert.equal(telemetry.connectedRelayUrl, wsUrl);
    assert.equal(telemetry.connectedRelayPeerId, expectedRelayPeerId);
    assert.ok(telemetry.authenticatedRelaySessionId?.startsWith("sess-"));
    assert.equal(telemetry.connectedPeerCount, 0);
    assert.deepEqual(telemetry.verifiedPeerIds, []);

    const disconnected = await client.disconnect();
    assert.equal(disconnected.connectionState, "DISCONNECTED");
    assert.equal(disconnected.connectedRelayPeerId, null);
    assert.equal(disconnected.connectedPeerCount, 0);
  } finally {
    await cleanup();
  }
});
