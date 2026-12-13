const decode = value => Uint8Array.from(atob(value), char => char.charCodeAt(0));
const pemBytes = pem => decode(pem.replace(/-----[^-]+-----|\s/g, ''));
const encode = value => new TextEncoder().encode(value);
const HEX64 = /^[a-f0-9]{64}$/;

function roleMatchesAt(trusted, expectedRole, signedAt, trustFormat) {
  if (!trusted) return false;
  if (trustFormat === 'arkhe-intra/trust/v2' && Array.isArray(trusted.roleGrants) && trusted.roleGrants.length > 0) {
    const sigTime = signedAt ? Date.parse(signedAt) : Number.NaN;
    return trusted.roleGrants.some(grant => {
      if (grant.role !== expectedRole) return false;
      if (Number.isNaN(sigTime)) return grant.validUntil == null;
      const afterStart = grant.validFrom == null || Date.parse(grant.validFrom) <= sigTime;
      const beforeEnd = grant.validUntil == null || sigTime <= Date.parse(grant.validUntil);
      return afterStart && beforeEnd;
    });
  }
  return trusted.role === expectedRole;
}

async function verifyV1(bundle, trust, wasm) {
  const doc = bundle.document;
  const content = JSON.stringify({ domain: 'arkhe-intra/document/v1', id: doc.id, revision: doc.revision, title: doc.title, department: doc.department, body: doc.body, authorId: doc.authorId });
  const integrity = wasm.blake3_hex(encode(content)) === doc.digest;
  const signatures = [];
  const expectedActions = ['submit', 'review', 'approve'];
  const previousStates = ['draft', 'review', 'reviewed'];
  const expectedRoles = ['author', 'reviewer', 'owner'];
  const actors = new Set();
  const trustFormat = trust?.format || 'arkhe-intra/trust/v1';
  for (const [index, signature] of doc.signatures.entries()) {
    let valid = false;
    const trusted = trust?.accounts?.find(account => account.id === signature.actorId && account.publicKey === signature.publicKey);
    const expected = JSON.stringify({ domain: 'arkhe-intra/transition/v1', documentId: doc.id, revision: doc.revision, digest: doc.digest, previousState: previousStates[index], action: expectedActions[index], actorId: signature.actorId });
    try {
      const key = await crypto.subtle.importKey('spki', pemBytes(signature.publicKey), { name: 'Ed25519' }, false, ['verify']);
      valid = index < 3 && !actors.has(signature.actorId) && (index !== 0 || signature.actorId === doc.authorId) && expected === signature.statement && await crypto.subtle.verify('Ed25519', key, decode(signature.signature), encode(expected));
    } catch { valid = false; }
    actors.add(signature.actorId);
    const keyActive = !trusted?.status || trusted.status === 'active';
    signatures.push({ actorId: signature.actorId, action: signature.action, valid: valid && signature.action === expectedActions[index], keyStatus: trusted?.status || (trusted ? 'snapshot-active' : 'unknown'), trusted: Boolean(trusted && trusted.publicKey === signature.publicKey && roleMatchesAt(trusted, expectedRoles[index], signature.at, trustFormat) && keyActive) });
  }
  const expectedCount = { draft: 0, review: 1, reviewed: 2, approved: 3, anchoring: 3, published: 3 }[doc.state];
  const validState = expectedCount !== undefined && expectedCount === signatures.length;
  const invalid = !integrity || !validState || signatures.some(sig => !sig.valid);
  const signatureVerdict = signatures.length === 0 ? 'INCONCLUSIVE' : signatures.some(sig => !sig.valid) ? 'FAIL' : signatures.some(sig => !sig.trusted) ? 'INCONCLUSIVE' : 'PASS';
  return { verdict: invalid ? 'FAIL' : 'INCONCLUSIVE', integrity: integrity ? 'PASS' : 'FAIL', state: validState ? 'PASS' : 'FAIL', signatures: signatureVerdict, details: signatures, digest: doc.digest, title: doc.title, checkedAt: new Date().toISOString(), anchor: 'INCONCLUSIVE', scope: 'BLAKE3 e Ed25519 conferidos localmente. Recibo Rekor e checkpoint não são verificados por este verificador offline. PASS de assinatura exige arquivo de confiança obtido por canal independente.' };
}

async function verifyCycleSignatures({ docId, authorId, revision, digest, signatures, trust, wasm }) {
  const details = [];
  const actors = new Set();
  const trustFormat = trust?.format || 'arkhe-intra/trust/v1';
  let state = 'draft';
  let chainValid = Array.isArray(signatures) && Number.isInteger(revision) && revision >= 1 && typeof digest === 'string' && HEX64.test(digest);

  if (!chainValid) return { state: null, valid: false, details };

  for (const signature of signatures) {
    let expectedRole = null;
    let nextState = null;
    if (state === 'draft' && signature.action === 'submit') {
      expectedRole = 'author';
      nextState = 'review';
    } else if (state === 'review' && signature.action === 'review') {
      expectedRole = 'reviewer';
      nextState = 'reviewed';
    } else if (state === 'review' && signature.action === 'request_changes') {
      expectedRole = 'reviewer';
      nextState = 'changes_requested';
    } else if (state === 'reviewed' && signature.action === 'approve') {
      expectedRole = 'owner';
      nextState = 'approved';
    } else if (state === 'reviewed' && signature.action === 'request_changes') {
      expectedRole = 'owner';
      nextState = 'changes_requested';
    }

    const trusted = trust?.accounts?.find(account => account.id === signature.actorId && account.publicKey === signature.publicKey);
    let valid = false;
    let reasonDigest = undefined;

    if (expectedRole && nextState) {
      let expected = null;
      if (signature.action === 'request_changes') {
        const reason = typeof signature.reason === 'string' ? signature.reason.trim() : '';
        if (reason.length >= 10 && reason.length <= 2000) {
          reasonDigest = wasm.blake3_hex(encode(reason));
          if (signature.reasonDigest === reasonDigest) {
            expected = JSON.stringify({
              domain: 'arkhe-intra/transition/v2',
              documentId: docId,
              revision,
              digest,
              previousState: state,
              action: 'request_changes',
              actorId: signature.actorId,
              reasonDigest,
            });
          }
        }
      } else {
        expected = JSON.stringify({
          domain: 'arkhe-intra/transition/v1',
          documentId: docId,
          revision,
          digest,
          previousState: state,
          action: signature.action,
          actorId: signature.actorId,
        });
      }

      if (expected) {
        const actorRuleOk = signature.action === 'submit'
          ? signature.actorId === authorId
          : signature.actorId !== authorId;
        try {
          const key = await crypto.subtle.importKey('spki', pemBytes(signature.publicKey), { name: 'Ed25519' }, false, ['verify']);
          valid = !actors.has(signature.actorId)
            && actorRuleOk
            && expected === signature.statement
            && await crypto.subtle.verify('Ed25519', key, decode(signature.signature), encode(expected));
        } catch {
          valid = false;
        }
      }
    }

    actors.add(signature.actorId);
    if (!valid || !nextState) chainValid = false;
    state = nextState || 'invalid';

    const entry = {
      actorId: signature.actorId,
      action: signature.action,
      revision,
      valid,
      keyStatus: trusted?.status || (trusted ? 'snapshot-active' : 'unknown'),
      trusted: Boolean(expectedRole && trusted && trusted.publicKey === signature.publicKey && roleMatchesAt(trusted, expectedRole, signature.at, trustFormat) && (!trusted.status || trusted.status === 'active')),
    };
    if (reasonDigest !== undefined) entry.reasonDigest = reasonDigest;
    details.push(entry);
  }

  return { state, valid: chainValid, details };
}

async function verifyV2(bundle, trust, wasm) {
  const doc = bundle.document;
  const content = JSON.stringify({ domain: 'arkhe-intra/document/v1', id: doc.id, revision: doc.revision, title: doc.title, department: doc.department, body: doc.body, authorId: doc.authorId });
  const integrity = wasm.blake3_hex(encode(content)) === doc.digest;

  const history = doc.revisionHistory === undefined ? [] : doc.revisionHistory;
  let historyValid = Array.isArray(history);
  const historyDetails = [];
  const allSignatures = [];
  let prevRevision = 0;

  if (historyValid) {
    for (const cycle of history) {
      const cycleResult = await verifyCycleSignatures({
        docId: doc.id,
        authorId: doc.authorId,
        revision: cycle?.revision,
        digest: cycle?.digest,
        signatures: cycle?.signatures,
        trust,
        wasm,
      });
      const lastSig = Array.isArray(cycle?.signatures) ? cycle.signatures.at(-1) : null;
      const rejectionMatches = Boolean(
        cycle?.outcome === 'changes_requested'
        && lastSig?.action === 'request_changes'
        && cycle?.rejection
        && cycle.rejection.actorId === lastSig.actorId
        && cycle.rejection.reason === lastSig.reason
        && cycle.rejection.reasonDigest === lastSig.reasonDigest
        && cycle.rejection.at === lastSig.at,
      );
      const revisionOrdered = Number.isInteger(cycle?.revision) && cycle.revision > prevRevision && cycle.revision < doc.revision;
      const cycleValid = revisionOrdered && cycleResult.valid && cycleResult.state === 'changes_requested' && rejectionMatches;
      if (!cycleValid) historyValid = false;
      if (Number.isInteger(cycle?.revision)) prevRevision = cycle.revision;
      historyDetails.push({ revision: cycle?.revision, digest: cycle?.digest, valid: cycleValid, signatures: cycleResult.details });
      allSignatures.push(...cycleResult.details);
    }
  }

  const current = await verifyCycleSignatures({
    docId: doc.id,
    authorId: doc.authorId,
    revision: doc.revision,
    digest: doc.digest,
    signatures: doc.signatures,
    trust,
    wasm,
  });
  allSignatures.push(...current.details);

  const currentStateValid = current.valid && (
    (current.state === 'approved' && ['approved', 'anchoring', 'published'].includes(doc.state))
    || (current.state === doc.state && ['draft', 'review', 'reviewed', 'changes_requested'].includes(doc.state))
  );
  const validState = historyValid && currentStateValid;
  const invalid = !integrity || !validState || allSignatures.some(sig => !sig.valid);
  const signatureVerdict = allSignatures.length === 0 ? 'INCONCLUSIVE' : allSignatures.some(sig => !sig.valid) ? 'FAIL' : allSignatures.some(sig => !sig.trusted) ? 'INCONCLUSIVE' : 'PASS';

  return {
    verdict: invalid ? 'FAIL' : 'INCONCLUSIVE',
    integrity: integrity ? 'PASS' : 'FAIL',
    state: validState ? 'PASS' : 'FAIL',
    signatures: signatureVerdict,
    details: current.details,
    revisionHistory: historyDetails,
    digest: doc.digest,
    title: doc.title,
    checkedAt: new Date().toISOString(),
    anchor: 'INCONCLUSIVE',
    scope: 'BLAKE3 e Ed25519 conferidos localmente para a revisão atual e todos os ciclos arquivados. Recibo Rekor e checkpoint não são verificados por este verificador offline. PASS de assinatura exige arquivo de confiança obtido por canal independente.',
  };
}

export async function verifyBundle(bundle, trust, wasm) {
  if (!bundle?.document || !Array.isArray(bundle.document.signatures)) throw new Error('Formato de evidência desconhecido.');
  if (bundle.format === 'arkhe-intra/evidence/v1') return verifyV1(bundle, trust, wasm);
  if (bundle.format === 'arkhe-intra/evidence/v2') return verifyV2(bundle, trust, wasm);
  throw new Error('Formato de evidência desconhecido.');
}
