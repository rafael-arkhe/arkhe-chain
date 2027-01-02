import assert from 'node:assert/strict';
import test from 'node:test';
import { evaluateP2TransportAndNat } from '../lib/agi-p2p-fabric-contract.ts';

test('agi-p2p-fabric-contract: aceita ws:// em subdomínios *.localhost válidos quando allowLoopbackWs=true', () => {
  const result = evaluateP2TransportAndNat({
    relayUrls: [
      'ws://bitllm.localhost:7778/p2p',
      'ws://node1.p2p.localhost:9001/relay',
      'ws://[::1]:9001/relay',
    ],
    natType: 'cone',
    allowLoopbackWs: true,
  });

  assert.equal(result.allowed, true);
  assert.equal(result.rejectedRelays.length, 0);
  assert.equal(result.validRelays.length, 3);
});

test('agi-p2p-fabric-contract: rejeita spoofing, IPs externos, trailing dot e proxy /vscode na mesma origem do Canvas (SA-I13)', () => {
  const result = evaluateP2TransportAndNat({
    relayUrls: [
      'ws://localhost.attacker.tld:9001/relay',
      'ws://192.168.1.1:9001/relay',
      'ws://node1.p2p.localhost.:9001/relay',
      'ws://ws-local.localhost:3003/vscode',
      'wss://ws-local.localhost:3003/vscode/code-server',
    ],
    natType: 'cone',
    allowLoopbackWs: true,
  });

  assert.equal(result.allowed, false);
  assert.equal(result.validRelays.length, 0);
  assert.equal(result.rejectedRelays.length, 5);
  assert.match(result.rejectedRelays[3].reasonPtBr, /SA-I13|OpenHands#16492/i);
  assert.match(result.rejectedRelays[4].reasonPtBr, /SA-I13|OpenHands#16492/i);
});
