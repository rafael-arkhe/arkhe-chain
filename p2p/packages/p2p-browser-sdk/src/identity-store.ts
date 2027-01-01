import {
  type BrowserIdentityRecord,
  type BrowserIdentityStore,
  FailClosedBrowserP2PError,
  IDENTITY_PUBLIC_KEY_LENGTHS,
  IDENTITY_SCHEMA_VERSION,
  type IdentityAlgorithm,
  type IdentityRecord,
  type IdentityStorageBackend,
  type PqcIdentityProvider,
  type PqcKeyMaterial,
  SUPPORTED_IDENTITY_ALGORITHMS,
} from "./contracts.js";
import { bytesToHex, encodeEd25519DidKey } from "./did.js";

const ED25519_ALGORITHM = { name: "Ed25519" } as const;
const ED25519_SIGNATURE_LENGTH = 64;
const DEFAULT_IDB_NAME = "arkhe-p2p-browser-identity-v1";
const DEFAULT_IDB_VERSION = 2;
const DEFAULT_IDB_STORE = "identities";
export const LEGACY_ED25519_KEY_SLOT = "primary-ed25519";
export const DEFAULT_IDENTITY_KEY_SLOT = "primary-identity";

interface LegacyStoredKeyBundleV1 {
  readonly keyPair: CryptoKeyPair;
  readonly createdAt: string;
}

interface StoredReadResult {
  readonly record: IdentityRecord;
  readonly needsPersistMigration: boolean;
}

export interface WebCryptoIdentityStoreOptions {
  /** Implementação explícita de `SubtleCrypto` (padrão: `globalThis.crypto?.subtle`). */
  readonly subtle?: SubtleCrypto;
  /** Habilita persistência do `IdentityRecord` em IndexedDB quando disponível no navegador. */
  readonly enableIndexedDb?: boolean;
  /** Nome do banco IndexedDB (usado apenas quando `enableIndexedDb !== false` e `indexedDB` existe). */
  readonly dbName?: string;
  /** Algoritmo alvo para novas identidades (padrão retrocompatível: `"ED25519"`). */
  readonly algorithm?: IdentityAlgorithm;
  /** Provedor PQC (ML-DSA-65 / FIPS 204) obrigatório para modos `HYBRID_ED25519_ML_DSA_65` e `ML_DSA_65`. */
  readonly pqcProvider?: PqcIdentityProvider;
  /** Factory opcional de IndexedDB (padrão: `globalThis.indexedDB`), útil para testes determinísticos. */
  readonly indexedDbFactory?: IDBFactory;
}

function toArrayBufferView(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(new ArrayBuffer(bytes.byteLength));
  copy.set(bytes);
  return copy.buffer;
}

function assertSupportedIdentityAlgorithm(
  algorithm: unknown
): asserts algorithm is IdentityAlgorithm {
  if (
    typeof algorithm !== "string" ||
    !(SUPPORTED_IDENTITY_ALGORITHMS as readonly string[]).includes(algorithm)
  ) {
    throw new FailClosedBrowserP2PError(
      "UNSUPPORTED_IDENTITY_ALGORITHM",
      `Algoritmo de identidade não suportado (fail-closed): '${String(algorithm)}'.`
    );
  }
}

function validatePqcKeyMaterial(material: PqcKeyMaterial | undefined): PqcKeyMaterial {
  if (!material || material.algorithm !== "ML_DSA_65") {
    throw new FailClosedBrowserP2PError(
      "INVALID_IDENTITY_KEY_MATERIAL",
      "Material de chave PQC ausente ou com algoritmo divergente de ML_DSA_65."
    );
  }
  if (
    !(material.publicKeyRaw instanceof Uint8Array) ||
    material.publicKeyRaw.length !== IDENTITY_PUBLIC_KEY_LENGTHS.ML_DSA_65
  ) {
    const received = material.publicKeyRaw instanceof Uint8Array ? material.publicKeyRaw.length : -1;
    throw new FailClosedBrowserP2PError(
      "INVALID_IDENTITY_KEY_MATERIAL",
      `Chave pública ML_DSA_65 deve ter exatamente ${IDENTITY_PUBLIC_KEY_LENGTHS.ML_DSA_65} bytes (recebido ${received}).`
    );
  }
  return material;
}

function validateStoredIdentityRecord(value: unknown): IdentityRecord {
  if (!value || typeof value !== "object") {
    throw new FailClosedBrowserP2PError(
      "INVALID_IDENTITY_KEY_MATERIAL",
      "Registro de identidade persistido inválido ou corrompido."
    );
  }
  const candidate = value as Partial<IdentityRecord>;
  if (candidate.schemaVersion !== IDENTITY_SCHEMA_VERSION) {
    throw new FailClosedBrowserP2PError(
      "INVALID_IDENTITY_KEY_MATERIAL",
      `Versão de schema de identidade incompatível: '${String(candidate.schemaVersion)}'.`
    );
  }
  if (typeof candidate.createdAt !== "string" || candidate.createdAt.trim().length === 0) {
    throw new FailClosedBrowserP2PError(
      "INVALID_IDENTITY_KEY_MATERIAL",
      "Registro de identidade persistido sem timestamp createdAt válido."
    );
  }
  assertSupportedIdentityAlgorithm(candidate.algorithm);

  const algorithm = candidate.algorithm;
  if (algorithm === "ED25519" || algorithm === "HYBRID_ED25519_ML_DSA_65") {
    if (!candidate.ed25519KeyPair?.privateKey || !candidate.ed25519KeyPair?.publicKey) {
      throw new FailClosedBrowserP2PError(
        "INVALID_IDENTITY_KEY_MATERIAL",
        `Registro de identidade '${algorithm}' sem CryptoKeyPair Ed25519 completo.`
      );
    }
  }
  if (algorithm === "HYBRID_ED25519_ML_DSA_65" || algorithm === "ML_DSA_65") {
    validatePqcKeyMaterial(candidate.pqcKeyMaterial);
  }

  return candidate as IdentityRecord;
}

function isLegacyStoredBundleV1(value: unknown): value is LegacyStoredKeyBundleV1 {
  if (!value || typeof value !== "object") {
    return false;
  }
  const candidate = value as Partial<LegacyStoredKeyBundleV1>;
  return Boolean(
    candidate.keyPair?.privateKey &&
      candidate.keyPair?.publicKey &&
      typeof candidate.createdAt === "string" &&
      candidate.createdAt.trim().length > 0
  );
}

function resolveIdbFactory(override?: IDBFactory): IDBFactory | null {
  if (override) {
    return override;
  }
  if (typeof indexedDB !== "undefined") {
    return indexedDB;
  }
  return null;
}

async function openIdentityDb(
  dbName: string,
  idbFactory?: IDBFactory
): Promise<IDBDatabase | null> {
  const factory = resolveIdbFactory(idbFactory);
  if (!factory) {
    return null;
  }
  return new Promise<IDBDatabase | null>((resolve) => {
    try {
      const request = factory.open(dbName, DEFAULT_IDB_VERSION);
      request.onupgradeneeded = () => {
        const db = request.result;
        if (!db.objectStoreNames.contains(DEFAULT_IDB_STORE)) {
          db.createObjectStore(DEFAULT_IDB_STORE);
        }
      };
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => resolve(null);
    } catch {
      resolve(null);
    }
  });
}

async function readStoredIdentity(
  dbName: string,
  idbFactory?: IDBFactory
): Promise<StoredReadResult | null> {
  const db = await openIdentityDb(dbName, idbFactory);
  if (!db) {
    return null;
  }
  try {
    const rawCurrent = await new Promise<unknown>((resolve) => {
      const tx = db.transaction(DEFAULT_IDB_STORE, "readonly");
      const store = tx.objectStore(DEFAULT_IDB_STORE);
      const req = store.get(DEFAULT_IDENTITY_KEY_SLOT);
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => resolve(undefined);
    });

    if (rawCurrent !== undefined && rawCurrent !== null) {
      return {
        record: validateStoredIdentityRecord(rawCurrent),
        needsPersistMigration: false,
      };
    }

    const rawLegacy = await new Promise<unknown>((resolve) => {
      const tx = db.transaction(DEFAULT_IDB_STORE, "readonly");
      const store = tx.objectStore(DEFAULT_IDB_STORE);
      const req = store.get(LEGACY_ED25519_KEY_SLOT);
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => resolve(undefined);
    });

    if (isLegacyStoredBundleV1(rawLegacy)) {
      const migrated: IdentityRecord = {
        schemaVersion: IDENTITY_SCHEMA_VERSION,
        algorithm: "ED25519",
        createdAt: rawLegacy.createdAt,
        migratedFromVersion: 1,
        ed25519KeyPair: rawLegacy.keyPair,
      };
      return {
        record: migrated,
        needsPersistMigration: true,
      };
    }

    return null;
  } finally {
    db.close();
  }
}

async function writeStoredIdentity(
  dbName: string,
  record: IdentityRecord,
  options: { deleteLegacySlot?: boolean; idbFactory?: IDBFactory } = {}
): Promise<boolean> {
  const db = await openIdentityDb(dbName, options.idbFactory);
  if (!db) {
    return false;
  }
  try {
    return await new Promise<boolean>((resolve) => {
      const tx = db.transaction(DEFAULT_IDB_STORE, "readwrite");
      const store = tx.objectStore(DEFAULT_IDB_STORE);
      store.put(record, DEFAULT_IDENTITY_KEY_SLOT);
      if (options.deleteLegacySlot) {
        store.delete(LEGACY_ED25519_KEY_SLOT);
      }
      tx.oncomplete = () => resolve(true);
      tx.onerror = () => resolve(false);
    });
  } finally {
    db.close();
  }
}

async function deleteStoredIdentity(
  dbName: string,
  idbFactory?: IDBFactory
): Promise<void> {
  const db = await openIdentityDb(dbName, idbFactory);
  if (!db) {
    return;
  }
  try {
    await new Promise<void>((resolve) => {
      const tx = db.transaction(DEFAULT_IDB_STORE, "readwrite");
      const store = tx.objectStore(DEFAULT_IDB_STORE);
      store.delete(DEFAULT_IDENTITY_KEY_SLOT);
      store.delete(LEGACY_ED25519_KEY_SLOT);
      tx.oncomplete = () => resolve();
      tx.onerror = () => resolve();
    });
  } finally {
    db.close();
  }
}

/**
 * Implementação crypto-ágil (`ED25519`, `HYBRID_ED25519_ML_DSA_65`, `ML_DSA_65`) de `BrowserIdentityStore`.
 *
 * Garantias de segurança (`I-11`, `P2P-AC01`):
 * - Gera pares Ed25519 exclusivamente com `extractable: false`.
 * - Verifica em runtime que `privateKey.extractable === false` e que `exportKey("pkcs8" | "jwk")` falha.
 * - Persiste `IdentityRecord` versionado (v2) em IndexedDB e migra registros legados `primary-ed25519` (v1) sem perda de dados.
 * - Rejeita fail-closed qualquer algoritmo fora do conjunto fechado ou chave PQC fora do comprimento FIPS 204 (1952 bytes).
 * - Nunca serializa, loga ou expõe material de chave privada em `BrowserIdentityRecord` ou telemetria.
 */
export class WebCryptoBrowserIdentityStore implements BrowserIdentityStore {
  private readonly subtleOverride?: SubtleCrypto;
  private readonly enableIndexedDb: boolean;
  private readonly dbName: string;
  private readonly targetAlgorithm: IdentityAlgorithm;
  private readonly pqcProvider?: PqcIdentityProvider;
  private readonly indexedDbFactory?: IDBFactory;
  private storedRecord: IdentityRecord | null = null;
  private record: BrowserIdentityRecord | null = null;

  constructor(options: WebCryptoIdentityStoreOptions = {}) {
    const requestedAlgorithm = options.algorithm ?? "ED25519";
    assertSupportedIdentityAlgorithm(requestedAlgorithm);
    this.subtleOverride = options.subtle;
    this.enableIndexedDb = options.enableIndexedDb ?? true;
    this.dbName = options.dbName ?? DEFAULT_IDB_NAME;
    this.targetAlgorithm = requestedAlgorithm;
    this.pqcProvider = options.pqcProvider;
    this.indexedDbFactory = options.indexedDbFactory;
  }

  private getSubtle(): SubtleCrypto {
    const subtle = this.subtleOverride ?? globalThis.crypto?.subtle;
    if (!subtle) {
      throw new FailClosedBrowserP2PError(
        "WEBCRYPTO_UNAVAILABLE",
        "WebCrypto API (crypto.subtle) indisponível; impossível inicializar identidade não-extraível."
      );
    }
    return subtle;
  }

  private requirePqcProvider(): PqcIdentityProvider {
    if (!this.pqcProvider || this.pqcProvider.algorithm !== "ML_DSA_65") {
      throw new FailClosedBrowserP2PError(
        "PQC_PROVIDER_UNAVAILABLE",
        `Algoritmo '${this.targetAlgorithm}' exige um PqcIdentityProvider ML_DSA_65 configurado (fail-closed).`
      );
    }
    return this.pqcProvider;
  }

  private async verifyKeyPairNonExtractable(
    subtle: SubtleCrypto,
    pair: CryptoKeyPair
  ): Promise<void> {
    if (!pair.privateKey || !pair.publicKey) {
      throw new FailClosedBrowserP2PError(
        "WEBCRYPTO_UNAVAILABLE",
        "Par de chaves WebCrypto Ed25519 incompleto."
      );
    }

    if (pair.privateKey.extractable !== false) {
      throw new FailClosedBrowserP2PError(
        "KEY_EXTRACTABLE_VIOLATION",
        "Violação crítica I-11: chave privada Ed25519 foi criada ou carregada com extractable !== false."
      );
    }

    for (const format of ["pkcs8", "jwk"] as const) {
      let exportedUnexpectedly = false;
      try {
        await subtle.exportKey(format, pair.privateKey);
        exportedUnexpectedly = true;
      } catch {
        // Comportamento esperado: WebCrypto DEVE rejeitar exportação da chave privada.
      }
      if (exportedUnexpectedly) {
        throw new FailClosedBrowserP2PError(
          "KEY_EXTRACTABLE_VIOLATION",
          `Violação crítica I-11: crypto.subtle.exportKey('${format}') retornou material privado.`
        );
      }
    }
  }

  private async verifyIdentityRecordIntegrity(
    subtle: SubtleCrypto,
    identity: IdentityRecord
  ): Promise<void> {
    validateStoredIdentityRecord(identity);
    if (identity.ed25519KeyPair) {
      await this.verifyKeyPairNonExtractable(subtle, identity.ed25519KeyPair);
    }
    if (identity.pqcKeyMaterial) {
      validatePqcKeyMaterial(identity.pqcKeyMaterial);
    }
  }

  private async generateEd25519KeyPair(subtle: SubtleCrypto): Promise<CryptoKeyPair> {
    try {
      const rawGenerated = await subtle.generateKey(
        ED25519_ALGORITHM as AlgorithmIdentifier,
        false,
        ["sign", "verify"]
      );
      if (!rawGenerated || !("privateKey" in rawGenerated) || !("publicKey" in rawGenerated)) {
        throw new FailClosedBrowserP2PError(
          "WEBCRYPTO_UNAVAILABLE",
          "crypto.subtle.generateKey('Ed25519') não retornou um CryptoKeyPair."
        );
      }
      await this.verifyKeyPairNonExtractable(subtle, rawGenerated);
      return rawGenerated;
    } catch (error) {
      if (error instanceof FailClosedBrowserP2PError) {
        throw error;
      }
      throw new FailClosedBrowserP2PError(
        "WEBCRYPTO_UNAVAILABLE",
        "Falha ao gerar par de chaves Ed25519 não-extraível via WebCrypto.",
        { cause: error }
      );
    }
  }

  private async buildPublicRecord(
    subtle: SubtleCrypto,
    identity: IdentityRecord,
    storageBackend: IdentityStorageBackend
  ): Promise<BrowserIdentityRecord> {
    if (identity.algorithm === "ED25519") {
      const exportedRaw = await subtle.exportKey("raw", identity.ed25519KeyPair!.publicKey);
      const publicKeyRaw = new Uint8Array(exportedRaw);
      const did = encodeEd25519DidKey(publicKeyRaw);
      const publicKeyHex = bytesToHex(publicKeyRaw);

      return Object.freeze({
        did,
        schemaVersion: IDENTITY_SCHEMA_VERSION,
        algorithm: "ED25519" as const,
        keyAlgorithm: "Ed25519" as const,
        extractable: false as const,
        publicKeyRaw,
        publicKeyHex,
        compositePublicKeyRaw: publicKeyRaw,
        storageBackend,
        createdAt: identity.createdAt,
        ...(identity.migratedFromVersion === 1 ? { migratedFromLegacy: true } : {}),
      });
    }

    if (identity.algorithm === "HYBRID_ED25519_ML_DSA_65") {
      const exportedRaw = await subtle.exportKey("raw", identity.ed25519KeyPair!.publicKey);
      const ed25519PublicKeyRaw = new Uint8Array(exportedRaw);
      const pqcPublicKeyRaw = new Uint8Array(validatePqcKeyMaterial(identity.pqcKeyMaterial).publicKeyRaw);
      const compositePublicKeyRaw = new Uint8Array(
        ed25519PublicKeyRaw.length + pqcPublicKeyRaw.length
      );
      compositePublicKeyRaw.set(ed25519PublicKeyRaw, 0);
      compositePublicKeyRaw.set(pqcPublicKeyRaw, ed25519PublicKeyRaw.length);

      return Object.freeze({
        did: encodeEd25519DidKey(ed25519PublicKeyRaw),
        schemaVersion: IDENTITY_SCHEMA_VERSION,
        algorithm: "HYBRID_ED25519_ML_DSA_65" as const,
        keyAlgorithm: "HYBRID_ED25519_ML_DSA_65" as const,
        extractable: false as const,
        publicKeyRaw: ed25519PublicKeyRaw,
        publicKeyHex: bytesToHex(ed25519PublicKeyRaw),
        pqcPublicKeyRaw,
        pqcPublicKeyHex: bytesToHex(pqcPublicKeyRaw),
        compositePublicKeyRaw,
        storageBackend,
        createdAt: identity.createdAt,
        ...(identity.migratedFromVersion === 1 ? { migratedFromLegacy: true } : {}),
      });
    }

    // ML_DSA_65 puro
    const pqcPublicKeyRaw = new Uint8Array(validatePqcKeyMaterial(identity.pqcKeyMaterial).publicKeyRaw);
    const pqcPublicKeyHex = bytesToHex(pqcPublicKeyRaw);
    const digest = new Uint8Array(
      await subtle.digest("SHA-256", toArrayBufferView(pqcPublicKeyRaw))
    );
    const did = `did:arkhe:ml-dsa-65:${bytesToHex(digest)}`;

    return Object.freeze({
      did,
      schemaVersion: IDENTITY_SCHEMA_VERSION,
      algorithm: "ML_DSA_65" as const,
      keyAlgorithm: "ML_DSA_65" as const,
      extractable: false as const,
      publicKeyRaw: pqcPublicKeyRaw,
      publicKeyHex: pqcPublicKeyHex,
      pqcPublicKeyRaw,
      pqcPublicKeyHex,
      compositePublicKeyRaw: pqcPublicKeyRaw,
      storageBackend,
      createdAt: identity.createdAt,
    });
  }

  public async getOrCreateIdentity(): Promise<BrowserIdentityRecord> {
    if (this.record && this.storedRecord) {
      await this.verifyIdentityRecordIntegrity(this.getSubtle(), this.storedRecord);
      return this.record;
    }

    const subtle = this.getSubtle();

    if (this.enableIndexedDb) {
      const readResult = await readStoredIdentity(this.dbName, this.indexedDbFactory);
      if (readResult) {
        await this.verifyIdentityRecordIntegrity(subtle, readResult.record);
        if (readResult.needsPersistMigration) {
          await writeStoredIdentity(this.dbName, readResult.record, {
            deleteLegacySlot: true,
            idbFactory: this.indexedDbFactory,
          });
        }
        this.storedRecord = readResult.record;
        this.record = await this.buildPublicRecord(subtle, readResult.record, "indexeddb");
        return this.record;
      }
    }

    const createdAt = new Date().toISOString();
    let newIdentity: IdentityRecord;

    if (this.targetAlgorithm === "ED25519") {
      const ed25519KeyPair = await this.generateEd25519KeyPair(subtle);
      newIdentity = {
        schemaVersion: IDENTITY_SCHEMA_VERSION,
        algorithm: "ED25519",
        createdAt,
        ed25519KeyPair,
      };
    } else if (this.targetAlgorithm === "HYBRID_ED25519_ML_DSA_65") {
      const provider = this.requirePqcProvider();
      const ed25519KeyPair = await this.generateEd25519KeyPair(subtle);
      const pqcKeyMaterial = validatePqcKeyMaterial(await provider.generateKeyMaterial());
      newIdentity = {
        schemaVersion: IDENTITY_SCHEMA_VERSION,
        algorithm: "HYBRID_ED25519_ML_DSA_65",
        createdAt,
        ed25519KeyPair,
        pqcKeyMaterial,
      };
    } else {
      const provider = this.requirePqcProvider();
      const pqcKeyMaterial = validatePqcKeyMaterial(await provider.generateKeyMaterial());
      newIdentity = {
        schemaVersion: IDENTITY_SCHEMA_VERSION,
        algorithm: "ML_DSA_65",
        createdAt,
        pqcKeyMaterial,
      };
    }

    await this.verifyIdentityRecordIntegrity(subtle, newIdentity);

    let storageBackend: IdentityStorageBackend = "ephemeral-webcrypto";
    if (this.enableIndexedDb) {
      const persisted = await writeStoredIdentity(this.dbName, newIdentity, {
        idbFactory: this.indexedDbFactory,
      });
      if (persisted) {
        storageBackend = "indexeddb";
      }
    }

    this.storedRecord = newIdentity;
    this.record = await this.buildPublicRecord(subtle, newIdentity, storageBackend);
    return this.record;
  }

  /**
   * Promove uma identidade `ED25519` já existente para `HYBRID_ED25519_ML_DSA_65`,
   * preservando o par Ed25519 não-extraível, o DID e `createdAt` originais sem perda de dados.
   */
  public async upgradeToHybrid(
    explicitPqcMaterial?: PqcKeyMaterial
  ): Promise<BrowserIdentityRecord> {
    if (!this.storedRecord) {
      await this.getOrCreateIdentity();
    }
    const current = this.storedRecord;
    if (!current || !current.ed25519KeyPair) {
      throw new FailClosedBrowserP2PError(
        "INVALID_IDENTITY_KEY_MATERIAL",
        "Promoção para HYBRID_ED25519_ML_DSA_65 exige identidade Ed25519 inicializada."
      );
    }

    const subtle = this.getSubtle();
    const pqcKeyMaterial = validatePqcKeyMaterial(
      explicitPqcMaterial ?? (await this.requirePqcProvider().generateKeyMaterial())
    );

    const upgraded: IdentityRecord = {
      schemaVersion: IDENTITY_SCHEMA_VERSION,
      algorithm: "HYBRID_ED25519_ML_DSA_65",
      createdAt: current.createdAt,
      ...(current.migratedFromVersion === 1 ? { migratedFromVersion: 1 as const } : {}),
      ed25519KeyPair: current.ed25519KeyPair,
      pqcKeyMaterial,
    };

    await this.verifyIdentityRecordIntegrity(subtle, upgraded);

    let storageBackend: IdentityStorageBackend =
      this.record?.storageBackend ?? "ephemeral-webcrypto";
    if (this.enableIndexedDb) {
      const persisted = await writeStoredIdentity(this.dbName, upgraded, {
        deleteLegacySlot: true,
        idbFactory: this.indexedDbFactory,
      });
      if (persisted) {
        storageBackend = "indexeddb";
      }
    }

    this.storedRecord = upgraded;
    this.record = await this.buildPublicRecord(subtle, upgraded, storageBackend);
    return this.record;
  }

  public async getIdentity(): Promise<BrowserIdentityRecord | null> {
    if (!this.record) {
      return null;
    }
    return this.record;
  }

  public async sign(payload: Uint8Array): Promise<Uint8Array> {
    if (!this.storedRecord) {
      throw new FailClosedBrowserP2PError(
        "IDENTITY_NOT_INITIALIZED",
        "Identidade ainda não inicializada; chame getOrCreateIdentity() primeiro."
      );
    }
    const subtle = this.getSubtle();
    await this.verifyIdentityRecordIntegrity(subtle, this.storedRecord);

    if (this.storedRecord.algorithm === "ED25519") {
      const signatureBuffer = await subtle.sign(
        ED25519_ALGORITHM as AlgorithmIdentifier,
        this.storedRecord.ed25519KeyPair!.privateKey,
        toArrayBufferView(payload)
      );
      return new Uint8Array(signatureBuffer);
    }

    if (this.storedRecord.algorithm === "ML_DSA_65") {
      const provider = this.requirePqcProvider();
      return provider.sign(payload, this.storedRecord.pqcKeyMaterial!);
    }

    // HYBRID_ED25519_ML_DSA_65: assinatura composta Ed25519 (64B) || ML-DSA-65
    const provider = this.requirePqcProvider();
    const ed25519Sig = new Uint8Array(
      await subtle.sign(
        ED25519_ALGORITHM as AlgorithmIdentifier,
        this.storedRecord.ed25519KeyPair!.privateKey,
        toArrayBufferView(payload)
      )
    );
    const pqcSig = await provider.sign(payload, this.storedRecord.pqcKeyMaterial!);
    const combined = new Uint8Array(ed25519Sig.length + pqcSig.length);
    combined.set(ed25519Sig, 0);
    combined.set(pqcSig, ed25519Sig.length);
    return combined;
  }

  public async verify(
    payload: Uint8Array,
    signature: Uint8Array,
    publicKeyRaw?: Uint8Array
  ): Promise<boolean> {
    const subtle = this.getSubtle();

    if (publicKeyRaw) {
      if (publicKeyRaw.length === IDENTITY_PUBLIC_KEY_LENGTHS.ED25519) {
        const verificationKey = await subtle.importKey(
          "raw",
          toArrayBufferView(publicKeyRaw),
          ED25519_ALGORITHM as AlgorithmIdentifier,
          true,
          ["verify"]
        );
        return subtle.verify(
          ED25519_ALGORITHM as AlgorithmIdentifier,
          verificationKey,
          toArrayBufferView(signature),
          toArrayBufferView(payload)
        );
      }
      if (publicKeyRaw.length === IDENTITY_PUBLIC_KEY_LENGTHS.ML_DSA_65) {
        const provider = this.requirePqcProvider();
        return provider.verify(payload, signature, publicKeyRaw);
      }
      if (publicKeyRaw.length === IDENTITY_PUBLIC_KEY_LENGTHS.HYBRID_ED25519_ML_DSA_65) {
        if (signature.length <= ED25519_SIGNATURE_LENGTH) {
          return false;
        }
        const edPub = publicKeyRaw.slice(0, IDENTITY_PUBLIC_KEY_LENGTHS.ED25519);
        const pqcPub = publicKeyRaw.slice(IDENTITY_PUBLIC_KEY_LENGTHS.ED25519);
        const edSig = signature.slice(0, ED25519_SIGNATURE_LENGTH);
        const pqcSig = signature.slice(ED25519_SIGNATURE_LENGTH);
        const verificationKey = await subtle.importKey(
          "raw",
          toArrayBufferView(edPub),
          ED25519_ALGORITHM as AlgorithmIdentifier,
          true,
          ["verify"]
        );
        const edValid = await subtle.verify(
          ED25519_ALGORITHM as AlgorithmIdentifier,
          verificationKey,
          toArrayBufferView(edSig),
          toArrayBufferView(payload)
        );
        if (!edValid) {
          return false;
        }
        const provider = this.requirePqcProvider();
        return provider.verify(payload, pqcSig, pqcPub);
      }
      throw new FailClosedBrowserP2PError(
        "INVALID_IDENTITY_KEY_MATERIAL",
        `Comprimento de chave pública não suportado para verificação (fail-closed): ${publicKeyRaw.length} bytes.`
      );
    }

    if (!this.storedRecord) {
      throw new FailClosedBrowserP2PError(
        "IDENTITY_NOT_INITIALIZED",
        "Identidade ainda não inicializada."
      );
    }

    if (this.storedRecord.algorithm === "ED25519") {
      return subtle.verify(
        ED25519_ALGORITHM as AlgorithmIdentifier,
        this.storedRecord.ed25519KeyPair!.publicKey,
        toArrayBufferView(signature),
        toArrayBufferView(payload)
      );
    }

    if (this.storedRecord.algorithm === "ML_DSA_65") {
      const provider = this.requirePqcProvider();
      return provider.verify(payload, signature, this.storedRecord.pqcKeyMaterial!.publicKeyRaw);
    }

    // HYBRID_ED25519_ML_DSA_65: ambos os componentes devem ser válidos (fail-closed).
    if (signature.length <= ED25519_SIGNATURE_LENGTH) {
      return false;
    }
    const edSig = signature.slice(0, ED25519_SIGNATURE_LENGTH);
    const pqcSig = signature.slice(ED25519_SIGNATURE_LENGTH);
    const edValid = await subtle.verify(
      ED25519_ALGORITHM as AlgorithmIdentifier,
      this.storedRecord.ed25519KeyPair!.publicKey,
      toArrayBufferView(edSig),
      toArrayBufferView(payload)
    );
    if (!edValid) {
      return false;
    }
    const provider = this.requirePqcProvider();
    return provider.verify(payload, pqcSig, this.storedRecord.pqcKeyMaterial!.publicKeyRaw);
  }

  public async assertNonExtractable(): Promise<void> {
    if (!this.storedRecord) {
      throw new FailClosedBrowserP2PError(
        "IDENTITY_NOT_INITIALIZED",
        "Identidade ainda não inicializada."
      );
    }
    await this.verifyIdentityRecordIntegrity(this.getSubtle(), this.storedRecord);
  }

  public async clearIdentity(): Promise<void> {
    this.storedRecord = null;
    this.record = null;
    if (this.enableIndexedDb) {
      await deleteStoredIdentity(this.dbName, this.indexedDbFactory);
    }
  }
}
