import assert from 'node:assert/strict';
import test from 'node:test';
import { assertLocalLoopbackUrl, isLocalLoopbackUrl } from '../lib/cognitive-stream.ts';
import { isAllowedLoopbackHost, isForbiddenCanvasProxyPath } from '../lib/loopback-origin.mjs';

test('cognitive-stream (arkhe-intra): aceita loopback direto e subdomínios *.localhost válidos (RFC 6761)', () => {
  assert.equal(isAllowedLoopbackHost('bitllm.localhost'), true);
  assert.equal(isAllowedLoopbackHost('node1.p2p.localhost'), true);
  assert.equal(isLocalLoopbackUrl('http://bitllm.localhost:7778/v1/cognitive/stream'), true);
  assert.equal(isLocalLoopbackUrl('http://node1.p2p.localhost:11434/api/chat'), true);
  assert.equal(isLocalLoopbackUrl('http://[::1]:7778/health'), true);
  assert.equal(
    assertLocalLoopbackUrl('http://bitllm.localhost:7778/health'),
    'http://bitllm.localhost:7778/health',
  );
});

test('cognitive-stream (arkhe-intra): rejeita spoofing, trailing dot, IPs externos e proxy /vscode na origem do Canvas (SA-I13)', () => {
  assert.equal(isAllowedLoopbackHost('localhost.attacker.tld'), false);
  assert.equal(isAllowedLoopbackHost('localhost.evil.com'), false);
  assert.equal(isAllowedLoopbackHost('192.168.1.1'), false);
  assert.equal(isAllowedLoopbackHost('bitllm.localhost.'), false);
  assert.equal(isAllowedLoopbackHost('.localhost'), false);

  assert.equal(isLocalLoopbackUrl('http://localhost.attacker.tld:7778/health'), false);
  assert.equal(isLocalLoopbackUrl('http://192.168.1.1:7778/health'), false);
  assert.equal(isLocalLoopbackUrl('http://bitllm.localhost.:7778/health'), false);
  assert.equal(isLocalLoopbackUrl('http://ws-local.localhost:7778/vscode'), false);
  assert.equal(isForbiddenCanvasProxyPath('/vscode/proxy'), true);

  assert.throws(
    () => assertLocalLoopbackUrl('http://localhost.attacker.tld:7778/health'),
    /fail-closed/i,
  );
  assert.throws(
    () => assertLocalLoopbackUrl('http://192.168.1.1:7778/health'),
    /fail-closed/i,
  );
  assert.throws(
    () => assertLocalLoopbackUrl('http://ws-local.localhost:7778/vscode'),
    /fail-closed/i,
  );
});
