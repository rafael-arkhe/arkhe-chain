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

/**
 * Verify an archived revision cycle snapshot against its signed BLAKE3 digest.
 * Missing snapshots remain allowed for backward compatibility with legacy v2 bundles.
 */
export function verifyCycleSnapshot({ docId, authorId, cycle, wasm }) {
  if (cycle?.snapshot === undefined) {
    return { checked: false, valid: true };
  }
  const snapshot = cycle.snapshot;
  if (
    !snapshot
    || typeof snapshot !== 'object'
    || typeof snapshot.title !== 'string'
    || typeof snapshot.department !== 'string'
    || typeof snapshot.body !== 'string'
    || !Number.isInteger(cycle?.revision)
    || typeof cycle?.digest !== 'string'
    || !HEX64.test(cycle.digest)
  ) {
    return { checked: true, valid: false };
  }
  const snapshotContent = JSON.stringify({
    domain: 'arkhe-intra/document/v1',
    id: docId,
    revision: cycle.revision,
    title: snapshot.title,
    department: snapshot.department,
    body: snapshot.body,
    authorId,
  });
  return {
    checked: true,
    valid: wasm.blake3_hex(encode(snapshotContent)) === cycle.digest,
  };
}

async function verifyV2(bundle, trust, wasm) {
  const doc = bundle.document;
  const content = JSON.stringify({ domain: 'arkhe-intra/document/v1', id: doc.id, revision: doc.revision, title: doc.title, department: doc.department, body: doc.body, authorId: doc.authorId });
  const docIntegrity = wasm.blake3_hex(encode(content)) === doc.digest;

  const history = doc.revisionHistory === undefined ? [] : doc.revisionHistory;
  let historyValid = Array.isArray(history);
  let allSnapshotsValid = true;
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
      const snapshotResult = verifyCycleSnapshot({
        docId: doc.id,
        authorId: doc.authorId,
        cycle,
        wasm,
      });
      if (!snapshotResult.valid) allSnapshotsValid = false;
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
      const cycleValid = revisionOrdered && cycleResult.valid && cycleResult.state === 'changes_requested' && rejectionMatches && snapshotResult.valid;
      if (!cycleValid) historyValid = false;
      if (Number.isInteger(cycle?.revision)) prevRevision = cycle.revision;
      historyDetails.push({
        revision: cycle?.revision,
        digest: cycle?.digest,
        valid: cycleValid,
        snapshotVerified: snapshotResult.checked ? snapshotResult.valid : null,
        signatures: cycleResult.details,
      });
      allSignatures.push(...cycleResult.details);
    }
  }

  const integrity = docIntegrity && allSnapshotsValid;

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

const GENESIS_HASH = '0'.repeat(64);

function deepEqualJson(a, b) {
  if (a === b) return true;
  if (a === null || b === null || typeof a !== typeof b) return false;
  if (Array.isArray(a)) {
    if (!Array.isArray(b) || a.length !== b.length) return false;
    for (let i = 0; i < a.length; i++) {
      if (!deepEqualJson(a[i], b[i])) return false;
    }
    return true;
  }
  if (typeof a === 'object') {
    const keysA = Object.keys(a);
    const keysB = Object.keys(b);
    if (keysA.length !== keysB.length) return false;
    for (const key of keysA) {
      if (!Object.prototype.hasOwnProperty.call(b, key) || !deepEqualJson(a[key], b[key])) return false;
    }
    return true;
  }
  return false;
}

async function verifyAuditBundleV1(bundle, trust, wasm) {
  const manifest = bundle?.manifest;
  const events = bundle?.events;
  const manifestDigest = bundle?.manifestDigest;

  let structureValid = Boolean(
    manifest
    && typeof manifest === 'object'
    && manifest.domain === 'arkhe-intra/audit-bundle-manifest/v1'
    && typeof manifest.jobId === 'string'
    && typeof manifest.exportedAt === 'string'
    && typeof manifest.exportedBy === 'string'
    && Number.isInteger(manifest.eventCount)
    && manifest.eventCount >= 0
    && typeof manifest.eventsDigest === 'string'
    && HEX64.test(manifest.eventsDigest)
    && typeof manifestDigest === 'string'
    && HEX64.test(manifestDigest)
    && manifest.chain
    && typeof manifest.chain === 'object'
    && Array.isArray(events)
    && events.length === manifest.eventCount,
  );

  let eventsHashValid = structureValid;
  let chainValid = structureValid;
  let brokenSeq = null;
  const contiguous = Boolean(manifest?.chain?.contiguous);

  if (structureValid) {
    const computedEventsDigest = wasm.blake3_hex(encode(JSON.stringify(events)));
    const computedManifestDigest = wasm.blake3_hex(encode(JSON.stringify(manifest)));
    if (computedEventsDigest !== manifest.eventsDigest || computedManifestDigest !== manifestDigest) {
      eventsHashValid = false;
    }

    if (manifest.chain.genesisHash !== GENESIS_HASH) {
      chainValid = false;
    }

    if (events.length === 0) {
      if (manifest.chain.firstSeq !== null || manifest.chain.lastSeq !== null || manifest.chain.lastHash !== null) {
        chainValid = false;
      }
    } else {
      if (
        manifest.chain.firstSeq !== events[0].seq
        || manifest.chain.lastSeq !== events.at(-1).seq
        || manifest.chain.firstPreviousHash !== events[0].previous
        || manifest.chain.lastHash !== events.at(-1).hash
      ) {
        chainValid = false;
      }
      if (contiguous && events[0].seq === 1 && events[0].previous !== GENESIS_HASH) {
        chainValid = false;
      }
    }

    let prev = null;
    for (const row of events) {
      if (
        !row
        || !Number.isInteger(row.seq)
        || row.seq < 1
        || typeof row.previous !== 'string'
        || !HEX64.test(row.previous)
        || typeof row.hash !== 'string'
        || !HEX64.test(row.hash)
        || typeof row.value !== 'string'
        || !row.event
        || typeof row.event !== 'object'
      ) {
        eventsHashValid = false;
        chainValid = false;
        brokenSeq = row?.seq ?? null;
        break;
      }
      let parsedValue;
      try {
        parsedValue = JSON.parse(row.value);
      } catch {
        eventsHashValid = false;
        brokenSeq = row.seq;
        break;
      }
      if (!deepEqualJson(parsedValue, row.event)) {
        eventsHashValid = false;
        brokenSeq = row.seq;
        break;
      }
      const recomputed = wasm.blake3_hex(encode(row.previous + '\n' + row.value));
      if (recomputed !== row.hash) {
        eventsHashValid = false;
        brokenSeq = row.seq;
        break;
      }
      if (prev) {
        if (row.seq <= prev.seq) {
          chainValid = false;
          brokenSeq = row.seq;
          break;
        }
        if (contiguous && row.seq !== prev.seq + 1) {
          chainValid = false;
          brokenSeq = row.seq;
          break;
        }
        if (row.seq === prev.seq + 1 && row.previous !== prev.hash) {
          chainValid = false;
          brokenSeq = row.seq;
          break;
        }
      }
      prev = row;
    }
  }

  let signatureVerdict = 'INCONCLUSIVE';
  let signatureDetail = null;
  const sig = bundle?.signature;
  if (sig != null) {
    const trustFormat = trust?.format || 'arkhe-intra/trust/v1';
    const expectedStatement = JSON.stringify({
      domain: 'arkhe-intra/audit-bundle-signature/v1',
      jobId: manifest?.jobId,
      manifestDigest,
      actorId: sig.actorId,
    });
    let valid = false;
    try {
      const key = await crypto.subtle.importKey('spki', pemBytes(sig.publicKey), { name: 'Ed25519' }, false, ['verify']);
      valid = typeof sig.actorId === 'string'
        && sig.statement === expectedStatement
        && await crypto.subtle.verify('Ed25519', key, decode(sig.signature), encode(expectedStatement));
    } catch {
      valid = false;
    }
    const trusted = trust?.accounts?.find(account => account.id === sig.actorId && account.publicKey === sig.publicKey);
    const keyActive = !trusted?.status || trusted.status === 'active';
    const isTrustedOwner = Boolean(trusted && roleMatchesAt(trusted, 'owner', sig.signedAt, trustFormat) && keyActive);
    signatureDetail = {
      actorId: sig.actorId,
      signedAt: sig.signedAt || null,
      valid,
      keyStatus: trusted?.status || (trusted ? 'snapshot-active' : 'unknown'),
      trusted: isTrustedOwner,
    };
    signatureVerdict = !valid ? 'FAIL' : isTrustedOwner ? 'PASS' : 'INCONCLUSIVE';
  }

  const integrity = eventsHashValid ? 'PASS' : 'FAIL';
  const state = chainValid ? 'PASS' : 'FAIL';
  const failed = integrity === 'FAIL' || state === 'FAIL' || signatureVerdict === 'FAIL';
  const verdict = failed
    ? 'FAIL'
    : integrity === 'PASS' && state === 'PASS' && signatureVerdict === 'PASS'
      ? 'PASS'
      : 'INCONCLUSIVE';

  return {
    format: 'arkhe-intra/audit-bundle/v1',
    verdict,
    integrity,
    state,
    signatures: signatureVerdict,
    anchor: 'INCONCLUSIVE',
    digest: manifestDigest || null,
    jobId: manifest?.jobId || null,
    eventCount: Array.isArray(events) ? events.length : 0,
    contiguous,
    brokenSeq,
    details: signatureDetail ? [signatureDetail] : [],
    checkedAt: new Date().toISOString(),
    scope: 'Cadeia BLAKE3, digests do manifesto e assinatura Ed25519 opcional conferidos localmente. PASS de assinatura exige raiz de confiança obtida por canal independente. Sem raiz externa, não detecta remoção do final da cadeia.',
  };
}

export const OFFLINE_EVIDENCE_MAX_BYTES = 16 * 1024 * 1024;
export const OFFLINE_TRUST_MAX_BYTES = 65536;

function formatByteLimit(maxBytes) {
  if (maxBytes >= 1024 * 1024) return `${Math.round(maxBytes / (1024 * 1024))} MiB`;
  if (maxBytes >= 1024) return `${Math.round(maxBytes / 1024)} KiB`;
  return `${maxBytes} bytes`;
}

export async function parseOfflineJsonFile(file, label = 'Arquivo JSON', maxBytes = OFFLINE_EVIDENCE_MAX_BYTES) {
  const safeLabel = typeof label === 'string' && label.trim() ? label.trim() : 'Arquivo JSON';
  if (!file) {
    throw new Error(`${safeLabel}: nenhum arquivo selecionado.`);
  }
  if (typeof file.size === 'number' && file.size <= 0) {
    throw new Error(`${safeLabel}: arquivo vazio. Selecione um arquivo JSON válido.`);
  }
  if (typeof maxBytes === 'number' && maxBytes > 0 && typeof file.size === 'number' && file.size > maxBytes) {
    throw new Error(`${safeLabel}: arquivo excede o limite de tamanho (${formatByteLimit(maxBytes)}).`);
  }
  if (typeof file.text !== 'function') {
    throw new Error(`${safeLabel}: não foi possível ler o conteúdo do arquivo.`);
  }
  const rawText = await file.text();
  if (typeof rawText !== 'string' || !rawText.trim()) {
    throw new Error(`${safeLabel}: arquivo vazio. Selecione um arquivo JSON válido.`);
  }
  if (typeof maxBytes === 'number' && maxBytes > 0 && encode(rawText).byteLength > maxBytes) {
    throw new Error(`${safeLabel}: arquivo excede o limite de tamanho (${formatByteLimit(maxBytes)}).`);
  }
  let parsed;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    throw new Error(`${safeLabel}: JSON inválido ou corrompido. Verifique o arquivo selecionado.`);
  }
  if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new Error(`${safeLabel}: o conteúdo JSON deve ser um objeto válido.`);
  }
  return parsed;
}

export function describeOfflineVerdictStatus(result) {
  const verdict = result?.verdict;
  if (verdict === 'FAIL') {
    return {
      state: 'error',
      message: 'Falha criptográfica detectada (veredito FAIL). Integridade, continuidade ou assinatura não conferem; não confie neste pacote.',
      guidance: null,
    };
  }
  if (verdict === 'PASS') {
    return {
      state: 'done',
      message: 'Conferência concluída com veredito PASS. Integridade e assinaturas conferem com a raiz de confiança fornecida.',
      guidance: null,
    };
  }
  if (verdict === 'INCONCLUSIVE' && result?.signatures === 'INCONCLUSIVE') {
    return {
      state: 'done',
      message: 'Conferência concluída com veredito INCONCLUSIVE. Observe a orientação abaixo.',
      guidance: 'Veredito INCONCLUSIVE: para obter PASS, o pacote precisa de assinatura Ed25519 válida e do arquivo trust.json obtido por canal independente (com chave ativa e autorizada).',
    };
  }
  if (verdict === 'INCONCLUSIVE') {
    return {
      state: 'done',
      message: 'Conferência concluída com veredito INCONCLUSIVE. Observe o escopo de cada resultado.',
      guidance: null,
    };
  }
  return {
    state: 'error',
    message: 'Veredito desconhecido ou incompleto. Repita a conferência com um pacote válido.',
    guidance: null,
  };
}

export async function verifyBundle(bundle, trust, wasm) {
  if (bundle?.format === 'arkhe-intra/audit-bundle/v1') return verifyAuditBundleV1(bundle, trust, wasm);
  if (!bundle?.document || !Array.isArray(bundle.document.signatures)) throw new Error('Formato de evidência desconhecido.');
  if (bundle.format === 'arkhe-intra/evidence/v1') return verifyV1(bundle, trust, wasm);
  if (bundle.format === 'arkhe-intra/evidence/v2') return verifyV2(bundle, trust, wasm);
  throw new Error('Formato de evidência desconhecido.');
}
