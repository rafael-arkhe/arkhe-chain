import { randomUUID, createHash } from 'node:crypto';
import { db, transaction, appendEvent, runSchemaInitOnce } from './store.mjs';
import { demand, Fault } from './documents.mjs';
import {
  createRuntimeClientFromEnv,
  validateRuntimeClient,
} from './runtime-client.mjs';
import {
  isPixGatewayConfigured,
  createPixGatewayClientFromEnv,
  validateRepresentationVerifier,
} from './pix-gateway-client.mjs';
import {
  isCustodyConfigured,
  createCustodyClientFromEnv,
  validateTimestampSealer,
} from './custody-client.mjs';

const SUPPORTED_KINDS = new Set(['ECnpj', 'PowerOfAttorney']);
export const ENTERPRISE_REPRESENTATION_SCHEMA_KEY = 'enterprise-representation-v1';
const sha = (value) => createHash('sha256').update(value).digest('hex');

export const representationPolicy = () => {
  const gatewayConfigured = isPixGatewayConfigured();
  const custodyConfigured = isCustodyConfigured();
  return {
    phase: process.env.ARKHE_ENTERPRISE_PHASE === 'internal' ? 'internal' : 'external',
    implemented: ['ECnpj', 'PowerOfAttorney'],
    pending: ['Qsa'],
    gatewayConfigured,
    custodyConfigured,
    powersVerified: gatewayConfigured && custodyConfigured,
  };
};

function tables(connection = db()) {
  runSchemaInitOnce(connection, ENTERPRISE_REPRESENTATION_SCHEMA_KEY, (conn) => {
    conn.exec(`CREATE TABLE IF NOT EXISTS enterprise_representation_challenges(user_id TEXT PRIMARY KEY, id TEXT NOT NULL, statement TEXT NOT NULL, expires INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS enterprise_representations(id TEXT PRIMARY KEY, user_id TEXT NOT NULL, preview_hash TEXT NOT NULL, value TEXT NOT NULL);
    CREATE TRIGGER IF NOT EXISTS no_representation_update BEFORE UPDATE ON enterprise_representations BEGIN SELECT RAISE(ABORT,'immutable representation evidence'); END;
    CREATE TRIGGER IF NOT EXISTS no_representation_delete BEFORE DELETE ON enterprise_representations BEGIN SELECT RAISE(ABORT,'immutable representation evidence'); END;`);
  });
}

function preview(user, previewHash) {
  demand(user?.role === 'owner', 403, 'A declaração exige governança.');
  const row = db().prepare('SELECT * FROM enterprise_previews WHERE user_id=?').get(user.id);
  demand(row && row.hash === previewHash && row.expires > Date.now(), 409, 'Gere um preview válido antes de comprovar a representação.');
  return row;
}

export function representationChallenge(user, input) {
  tables();
  const row = preview(user, input.previewHash);
  const configuration = JSON.parse(row.value);
  const kind = input.kind ?? 'ECnpj';
  if (kind === 'SelfDeclared') {
    throw new Fault(403, 'Autodeclaração foi descontinuada. Utilize e-CNPJ ICP-Brasil ou procuração com escopo verificado.');
  }
  demand(SUPPORTED_KINDS.has(kind), 400, 'Tipo de representação inválido. Utilize ECnpj ou PowerOfAttorney.');
  demand(['administrator', 'director', 'attorney'].includes(input.capacity), 400, 'Selecione sua condição de representação.');
  demand(Array.isArray(input.documents) && input.documents.length >= 2 && input.documents.length <= 4, 400, 'Anexe a base documental da representação.');
  const documents = input.documents
    .map((item) => {
      demand(
        item &&
          ['constitution', 'identity', 'election', 'power-of-attorney'].includes(item.kind) &&
          typeof item.sha256 === 'string' &&
          /^[a-f0-9]{64}$/.test(item.sha256),
        400,
        'Hash documental inválido.',
      );
      return { kind: item.kind, sha256: item.sha256 };
    })
    .sort((a, b) => a.kind.localeCompare(b.kind));
  demand(
    new Set(documents.map((item) => item.kind)).size === documents.length &&
      new Set(documents.map((item) => item.sha256)).size === documents.length,
    400,
    'Use documentos distintos para cada requisito.',
  );
  const required = [
    'constitution',
    'identity',
    ...(input.capacity === 'director' ? ['election'] : []),
    ...(input.capacity === 'attorney' || kind === 'PowerOfAttorney' ? ['power-of-attorney'] : []),
  ];
  demand(
    required.every((docKind) => documents.some((item) => item.kind === docKind)),
    400,
    'Contrato/estatuto e identidade são obrigatórios; diretor exige ata e procuração exige hash da procuração.',
  );
  const id = randomUUID();
  const expires = Math.min(row.expires, Date.now() + 600000);
  const statement = JSON.stringify({
    domain: 'arkhe-enterprise/representation-verified/v2',
    id,
    kind,
    actorId: user.id,
    cnpj: configuration.cnpj,
    previewHash: row.hash,
    capacity: input.capacity,
    documents,
    issuedAt: new Date().toISOString(),
    expiresAt: expires,
  });
  db()
    .prepare(
      'INSERT INTO enterprise_representation_challenges VALUES(?,?,?,?) ON CONFLICT(user_id) DO UPDATE SET id=excluded.id,statement=excluded.statement,expires=excluded.expires',
    )
    .run(user.id, id, statement, expires);
  return { id, kind, statement, expiresAt: expires };
}

export async function recordRepresentation(
  user,
  input,
  { representationVerifier, timestampSealer, runtimeClient } = {},
) {
  tables();
  demand(user?.role === 'owner', 403, 'A representação exige governança.');
  demand(
    input && typeof input === 'object' && !Array.isArray(input),
    400,
    'Envie um objeto JSON válido.',
  );
  demand(
    input.powers_verified === undefined &&
      input.external_timestamp === undefined &&
      input.chain_verified === undefined &&
      input.assurance === undefined,
    403,
    'Sinalizadores de verificação não podem ser fornecidos pelo cliente.',
  );

  const challenge = db().prepare('SELECT * FROM enterprise_representation_challenges WHERE user_id=?').get(user.id);
  demand(challenge && challenge.id === input.challengeId && challenge.expires > Date.now(), 409, 'Desafio de representação ausente ou expirado.');
  const statement = JSON.parse(challenge.statement);
  preview(user, statement.previewHash);
  demand(SUPPORTED_KINDS.has(statement.kind), 403, 'Tipo de representação não suportado.');
  demand(
    typeof input.signature === 'string' && input.signature.trim().length > 0,
    422,
    'Assinatura do desafio de representação obrigatória para mediação pelo arkhe-runtime.',
  );
  demand(
    typeof input.certificatePem === 'string' && input.certificatePem.includes('-----BEGIN CERTIFICATE-----'),
    400,
    'Certificado ICP-Brasil PEM obrigatório.',
  );
  const intermediatePems = Array.isArray(input.intermediatePems)
    ? input.intermediatePems.filter((item) => typeof item === 'string')
    : [];

  const scopeDoc = statement.documents.find((doc) => doc.kind === 'power-of-attorney');
  const verifier = representationVerifier
    ? validateRepresentationVerifier(representationVerifier)
    : createPixGatewayClientFromEnv();
  const sealer = timestampSealer
    ? validateTimestampSealer(timestampSealer)
    : createCustodyClientFromEnv();

  // 1. Verify ICP-Brasil X.509 chain, OID 2.16.76.1., and OCSP/CRL revocation via arkhe-pix-gateway.
  const icpResult = await verifier.verifyRepresentation({
    kind: statement.kind,
    certificatePem: input.certificatePem,
    intermediatePems,
    cnpj: statement.cnpj,
    ...(scopeDoc ? { scopeDocumentSha256: scopeDoc.sha256 } : {}),
  });

  // 2. Seal digest-only representation proof with RFC 3161 TSA via arkhe-custody (never raw cert PEM or PII).
  const statementHash = sha(challenge.statement);
  const issuedAtUnix = Math.floor(Date.now() / 1000);
  const mmrRootHex = sha(`${statementHash}:${icpResult.certificate_sha256}`);
  const custodyReceipt = await sealer.sealDigest({
    queryDigestHex: statementHash,
    answerDigestHex: icpResult.certificate_sha256,
    evidenceIds: statement.documents.map((d) => `${d.kind}:${d.sha256.slice(0, 16)}`),
    mmrRootHex,
    snapshotCheckpoint: {
      tenant_id: statement.cnpj,
      snapshot_id: challenge.id,
      mmr_root: mmrRootHex,
      leaf_count: statement.documents.length + 1,
      issued_at: issuedAtUnix,
    },
    tenantId: statement.cnpj,
  });

  // 3. Mediate representation admission via arkhe-runtime-client (/v1 -> ContainmentGate -> WormGraph), fail-closed.
  const client = runtimeClient ? validateRuntimeClient(runtimeClient) : createRuntimeClientFromEnv();
  const runtimeReceipt = await client.submitProtectedTransition({
    app: 'arkhe-enterprise',
    intentType: 'EnterpriseRepresentation',
    action: 'record_representation',
    actorId: user.id,
    actorRole: user.role,
    resourceId: challenge.id,
    digest: statementHash,
    statement: challenge.statement,
    signature: input.signature,
    publicKey: user.publicKey ?? null,
    payload: {
      cnpj: statement.cnpj,
      kind: statement.kind,
      previewHash: statement.previewHash,
      custodyReceiptId: custodyReceipt.receipt_id,
    },
  });

  return transaction(() => {
    const current = db().prepare('SELECT * FROM enterprise_representation_challenges WHERE user_id=?').get(user.id);
    demand(current?.id === challenge.id && current.expires > Date.now(), 409, 'O desafio mudou durante a verificação.');
    preview(user, statement.previewHash);
    demand(!db().prepare('SELECT 1 FROM enterprise_profile WHERE id=1').get(), 409, 'A organização já possui perfil.');

    const assurance =
      statement.kind === 'ECnpj' ? 'icp-brasil-ecnpj-rfc3161' : 'icp-brasil-poa-rfc3161';
    const value = {
      kind: statement.kind,
      capacity: statement.capacity,
      documents_anchored: statement.documents,
      statement: challenge.statement,
      signature: input.signature,
      publicKey: user.publicKey,
      statementHash,
      icp_brasil: {
        certificate_sha256: icpResult.certificate_sha256,
        public_key_sha256: icpResult.public_key_sha256,
        chain_checked: true,
        revocation_good_until: icpResult.revocation_good_until,
        valid_from: icpResult.valid_from,
        valid_until: icpResult.valid_until,
        policy_oid_prefix: icpResult.policy_oid_prefix,
      },
      custody: {
        receipt_id: custodyReceipt.receipt_id,
        commitment_digest_hex: custodyReceipt.commitment_digest_hex,
        created_at_unix: custodyReceipt.created_at_unix,
        tsa_sealed: true,
      },
      assurance,
      powers_verified: true,
      external_timestamp: true,
      runtimeReceipt,
    };

    db()
      .prepare('INSERT INTO enterprise_representations VALUES(?,?,?,?)')
      .run(challenge.id, user.id, statement.previewHash, JSON.stringify(value));
    db().prepare('DELETE FROM enterprise_representation_challenges WHERE user_id=?').run(user.id);
    appendEvent(user.id, 'enterprise-representation-verified', null, {
      statementHash,
      previewHash: statement.previewHash,
      kind: value.kind,
      assurance: value.assurance,
      powersVerified: true,
      externalTimestamp: true,
      custodyReceiptId: custodyReceipt.receipt_id,
    });
    return { id: challenge.id, basis: value };
  });
}

export function requireRepresentation(user, configuration, id, previewHash) {
  tables();
  demand(
    isPixGatewayConfigured() && isCustodyConfigured(),
    503,
    'Serviços regulatórios arkhe-pix-gateway e arkhe-custody são obrigatórios e estão indisponíveis ou não configurados.',
  );
  const row =
    typeof id === 'string' &&
    db()
      .prepare('SELECT value FROM enterprise_representations WHERE id=? AND user_id=? AND preview_hash=?')
      .get(id, user.id, previewHash);
  demand(row, 422, 'Registre a representação ICP-Brasil verificada com carimbo RFC 3161 antes de confirmar.');
  const basis = JSON.parse(row.value);
  const statement = JSON.parse(basis.statement);
  const nowSecs = Math.floor(Date.now() / 1000);
  demand(
    SUPPORTED_KINDS.has(basis.kind) &&
      basis.powers_verified === true &&
      basis.external_timestamp === true &&
      basis.icp_brasil?.chain_checked === true &&
      typeof basis.icp_brasil?.revocation_good_until === 'number' &&
      basis.icp_brasil.revocation_good_until > nowSecs &&
      basis.custody?.tsa_sealed === true &&
      typeof basis.custody?.receipt_id === 'string' &&
      basis.custody.receipt_id.length > 0,
    403,
    'Evidência de representação insuficiente: exige cadeia ICP-Brasil válida e carimbo RFC 3161.',
  );
  demand(
    statement.expiresAt > Date.now() &&
      statement.cnpj === configuration.cnpj &&
      statement.actorId === user.id &&
      basis.runtimeReceipt?.source === 'arkhe-runtime-client/v1' &&
      basis.runtimeReceipt?.containment_gate === 'ALLOW' &&
      basis.runtimeReceipt?.wormgraph_committed === true &&
      /^[a-f0-9]{64}$/i.test(String(basis.runtimeReceipt?.record_hash ?? '')),
    422,
    'Representação expirada, sem admissão WormGraph válida ou incompatível com a conta e o CNPJ.',
  );
  return basis;
}
