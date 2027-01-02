import test from 'node:test';
import assert from 'node:assert/strict';

import {
  createFailClosedEpistemicTopBarState,
  formatOperationalProfileBadge,
  isOperationalProfile,
  OPERATIONAL_PROFILE_DESCRIPTORS,
  OPERATIONAL_PROFILES,
  resolveOperationalProfile,
} from '../lib/epistemic-topbar.ts';

test('OperationalProfile serializa os 5 perfis canônicos com paridade JCS/JSON idêntica', () => {
  assert.equal(
    JSON.stringify(OPERATIONAL_PROFILES),
    '["LOCAL_ONLINE","LOCAL_OFFLINE","DISTRIBUTED_CONNECTED","DEGRADED","RECOVERY"]',
  );

  for (const profile of OPERATIONAL_PROFILES) {
    assert.equal(isOperationalProfile(profile), true);
    assert.equal(OPERATIONAL_PROFILE_DESCRIPTORS[profile].id, profile);
    assert.equal(formatOperationalProfileBadge(profile), `Perfil: ${profile}`);
  }
  assert.equal(isOperationalProfile('UNSUPPORTED'), false);
});

test('resolveOperationalProfile e createFailClosedEpistemicTopBarState preservam modo fail-closed', () => {
  assert.equal(resolveOperationalProfile({ tau: 'VERIFIED' }), 'LOCAL_ONLINE');
  assert.equal(resolveOperationalProfile({ tau: 'VERIFIED', offline: true }), 'LOCAL_OFFLINE');
  assert.equal(
    resolveOperationalProfile({ tau: 'VERIFIED', p2pConnected: true }),
    'DISTRIBUTED_CONNECTED',
  );
  assert.equal(resolveOperationalProfile({ tau: 'HOLD' }), 'DEGRADED');
  assert.equal(resolveOperationalProfile({ tau: 'VERIFIED', quarantineActive: true }), 'RECOVERY');

  const initial = createFailClosedEpistemicTopBarState();
  assert.equal(initial.operationalProfile, 'DEGRADED');
  assert.equal(initial.mutatingActionsLocked, true);

  const recovery = createFailClosedEpistemicTopBarState({
    tau: 'VERIFIED',
    freezeGate: 'AUTHORIZED',
    bitLlmStatus: 'REACHABLE_LOCAL',
    operationalProfile: 'RECOVERY',
  });
  assert.equal(recovery.operationalProfile, 'RECOVERY');
  assert.equal(recovery.mutatingActionsLocked, true);

  const localOnline = createFailClosedEpistemicTopBarState({
    tau: 'VERIFIED',
    freezeGate: 'AUTHORIZED',
    bitLlmStatus: 'REACHABLE_LOCAL',
  });
  assert.equal(localOnline.operationalProfile, 'LOCAL_ONLINE');
  assert.equal(localOnline.mutatingActionsLocked, false);
});
