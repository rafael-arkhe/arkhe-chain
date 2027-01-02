import http from 'node:http';
import { createHash, verify } from 'node:crypto';

/**
 * Inicia um servidor HTTP loopback que simula o endpoint `/v1/work` do `arkhe-runtime`
 * (`ContainmentGate` -> `WormGraph`) para suítes de teste locais de `apps/*`.
 *
 * Valida a assinatura Ed25519 quando `statement` e `public_key` são enviados no envelope,
 * reproduzindo a rejeição fail-closed do runtime sem manter verificação local nos módulos de app.
 */
export async function startMockArkheRuntime({ token = 'test-runtime-token' } = {}) {
  const prevUrl = process.env.ARKHE_RUNTIME_URL;
  const prevToken = process.env.ARKHE_RUNTIME_BEARER_TOKEN;

  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (chunk) => chunks.push(chunk));
    req.on('end', () => {
      if (req.method !== 'POST' || req.url !== '/v1/work') {
        res.writeHead(404, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Rota não encontrada.' }));
        return;
      }
      if (req.headers.authorization !== `Bearer ${token}`) {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'Token ausente ou inválido.' }));
        return;
      }
      let body;
      try {
        body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      } catch {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'JSON inválido.' }));
        return;
      }

      if (body.statement && body.public_key) {
        let validSig = false;
        try {
          validSig =
            typeof body.signature === 'string' &&
            verify(
              null,
              Buffer.from(String(body.statement)),
              String(body.public_key),
              Buffer.from(body.signature, 'base64'),
            );
        } catch {
          validSig = false;
        }
        if (!validSig) {
          const rejectStatus = body.app === 'arkhe-govtech' ? 403 : 422;
          res.writeHead(rejectStatus, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              error: 'Assinatura Ed25519 inválida rejeitada pelo ContainmentGate do arkhe-runtime.',
              code: rejectStatus === 403 ? 'CONTAINMENT_GATE_DENIED' : 'INVALID_SIGNATURE',
            }),
          );
          return;
        }
      }

      const recordHash = createHash('sha256').update(JSON.stringify(body)).digest('hex');
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(
        JSON.stringify({
          status: 'admitted',
          record_hash: recordHash,
          formal_verdict: 'ADMITTED',
          containment_gate: 'ALLOW',
          wormgraph_committed: true,
          admitted_at: new Date().toISOString(),
          evidence_digest: recordHash,
        }),
      );
    });
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  process.env.ARKHE_RUNTIME_URL = baseUrl;
  process.env.ARKHE_RUNTIME_BEARER_TOKEN = token;

  return {
    baseUrl,
    token,
    async close() {
      await new Promise((resolve) => server.close(resolve));
      if (prevUrl === undefined) delete process.env.ARKHE_RUNTIME_URL;
      else process.env.ARKHE_RUNTIME_URL = prevUrl;
      if (prevToken === undefined) delete process.env.ARKHE_RUNTIME_BEARER_TOKEN;
      else process.env.ARKHE_RUNTIME_BEARER_TOKEN = prevToken;
    },
  };
}
