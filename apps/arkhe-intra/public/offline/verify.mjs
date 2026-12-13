const decode = value => Uint8Array.from(atob(value), char => char.charCodeAt(0));
const pemBytes = pem => decode(pem.replace(/-----[^-]+-----|\s/g, ''));
const encode = value => new TextEncoder().encode(value);

const TRANSITIONS = {
  draft: { submit: { next: 'review', role: 'author' } },
  review: {
    review: { next: 'reviewed', role: 'reviewer' },
    reject: { next: 'rejected', role: 'reviewer' },
  },
  reviewed: {
    approve: { next: 'approved', role: 'owner' },
    reject: { next: 'rejected', role: 'owner' },
  },
};

async function verifySingleDocument(doc, trust, wasm) {
  if (!doc || !Array.isArray(doc.signatures)) throw new Error('Documento de evidência inválido.');
  const content = JSON.stringify({
    domain: 'arkhe-intra/document/v1',
    id: doc.id,
    revision: doc.revision,
    title: doc.title,
    department: doc.department,
    body: doc.body,
    authorId: doc.authorId,
  });
  const integrity = wasm.blake3_hex(encode(content)) === doc.digest;
  const signatures = [];
  const actors = new Set();
  let currentState = 'draft';
  let transitionChainValid = true;
  for (const [index, signature] of doc.signatures.entries()) {
    const allowedFromState = TRANSITIONS[currentState] || {};
    const step = allowedFromState[signature.action];
    let valid = false;
    const trusted = trust?.accounts?.find(account => account.id === signature.actorId && account.publicKey === signature.publicKey);
    const expected = step
      ? JSON.stringify({
          domain: 'arkhe-intra/transition/v1',
          documentId: doc.id,
          revision: doc.revision,
          digest: doc.digest,
          previousState: currentState,
          action: signature.action,
          actorId: signature.actorId,
        })
      : null;
    try {
      if (step && expected) {
        const key = await crypto.subtle.importKey('spki', pemBytes(signature.publicKey), { name: 'Ed25519' }, false, ['verify']);
        const actorRule = index === 0 ? signature.actorId === doc.authorId : !actors.has(signature.actorId);
        valid = actorRule && expected === signature.statement && await crypto.subtle.verify('Ed25519', key, decode(signature.signature), encode(expected));
      }
    } catch { valid = false; }
    actors.add(signature.actorId);
    if (step) currentState = step.next;
    else transitionChainValid = false;
    signatures.push({
      actorId: signature.actorId,
      action: signature.action,
      valid,
      keyStatus: trusted?.status || (trusted ? 'snapshot-active' : 'unknown'),
      trusted: Boolean(step && trusted && trusted.publicKey === signature.publicKey && trusted.role === step.role && (!trusted.status || trusted.status === 'active')),
    });
  }
  const terminalMatches = currentState === 'approved'
    ? ['approved', 'anchoring', 'published'].includes(doc.state)
    : doc.state === currentState;
  const validState = transitionChainValid && terminalMatches;
  const invalid = !integrity || !validState || signatures.some(sig => !sig.valid);
  const signatureVerdict = signatures.length === 0 ? 'INCONCLUSIVE' : signatures.some(sig => !sig.valid) ? 'FAIL' : signatures.some(sig => !sig.trusted) ? 'INCONCLUSIVE' : 'PASS';
  return {
    verdict: invalid ? 'FAIL' : 'INCONCLUSIVE',
    integrity: integrity ? 'PASS' : 'FAIL',
    state: validState ? 'PASS' : 'FAIL',
    signatures: signatureVerdict,
    details: signatures,
    digest: doc.digest,
    title: doc.title,
    documentId: doc.id,
    versionNumber: doc.versionNumber ?? 1,
    documentState: doc.state,
    supersedesId: doc.supersedesId ?? null,
    supersedesDigest: doc.supersedesDigest ?? null,
    checkedAt: new Date().toISOString(),
    anchor: 'INCONCLUSIVE',
    scope: 'BLAKE3 e Ed25519 conferidos localmente. Recibo Rekor e checkpoint não são verificados por este verificador offline. PASS de assinatura exige arquivo de confiança obtido por canal independente.',
  };
}

export async function verifyBundle(bundle, trust, wasm) {
  if (bundle?.format === 'arkhe-intra/evidence/v1') {
    if (!bundle.document || !Array.isArray(bundle.document.signatures)) throw new Error('Formato de evidência desconhecido.');
    return verifySingleDocument(bundle.document, trust, wasm);
  }
  if (bundle?.format === 'arkhe-intra/lineage/v1') {
    if (!Array.isArray(bundle.revisions) || bundle.revisions.length === 0) throw new Error('Pacote de linhagem sem revisões.');
    const lineageId = bundle.lineageId || bundle.revisions[0]?.lineageId || bundle.revisions[0]?.id;
    const revisionResults = [];
    let lineageLinkValid = true;
    for (let i = 0; i < bundle.revisions.length; i++) {
      const rev = bundle.revisions[i];
      const res = await verifySingleDocument(rev, trust, wasm);
      let linkValid = true;
      const revLineage = rev.lineageId || rev.id;
      if (lineageId && revLineage !== lineageId) linkValid = false;
      if (i === 0) {
        if ((rev.versionNumber ?? 1) !== 1 || rev.supersedesId || rev.supersedesDigest) linkValid = false;
      } else {
        const prev = bundle.revisions[i - 1];
        if (
          (rev.versionNumber ?? 0) !== (prev.versionNumber ?? i) + 1 ||
          prev.state !== 'rejected' ||
          rev.supersedesId !== prev.id ||
          rev.supersedesDigest !== prev.digest
        ) {
          linkValid = false;
        }
      }
      if (!linkValid) lineageLinkValid = false;
      revisionResults.push({ ...res, lineageLink: linkValid ? 'PASS' : 'FAIL' });
    }
    const latestDoc = bundle.revisions.at(-1);
    const latestResult = revisionResults.at(-1);
    if (bundle.document && (bundle.document.id !== latestDoc.id || bundle.document.digest !== latestDoc.digest)) {
      lineageLinkValid = false;
    }
    const integrityPass = lineageLinkValid && revisionResults.every(r => r.integrity === 'PASS');
    const statePass = lineageLinkValid && revisionResults.every(r => r.state === 'PASS');
    const anySigFail = revisionResults.some(r => r.signatures === 'FAIL');
    const allSigPass = revisionResults.every(r => r.signatures === 'PASS');
    const signatureVerdict = anySigFail ? 'FAIL' : allSigPass ? 'PASS' : 'INCONCLUSIVE';
    const invalid = !integrityPass || !statePass || anySigFail || !lineageLinkValid;
    return {
      format: 'arkhe-intra/lineage/v1',
      lineageId,
      verdict: invalid ? 'FAIL' : 'INCONCLUSIVE',
      integrity: integrityPass ? 'PASS' : 'FAIL',
      state: statePass ? 'PASS' : 'FAIL',
      signatures: signatureVerdict,
      lineage: lineageLinkValid ? 'PASS' : 'FAIL',
      details: latestResult.details,
      revisions: revisionResults,
      digest: latestDoc.digest,
      title: latestDoc.title,
      checkedAt: new Date().toISOString(),
      anchor: 'INCONCLUSIVE',
      scope: 'BLAKE3, encadeamento supersedesDigest e assinaturas Ed25519 conferidos localmente em toda a linhagem. Recibo Rekor e checkpoint não são verificados por este verificador offline.',
    };
  }
  throw new Error('Formato de evidência desconhecido.');
}
