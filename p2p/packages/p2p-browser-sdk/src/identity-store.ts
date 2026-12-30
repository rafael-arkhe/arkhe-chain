import {
  type BrowserIdentityRecord,
  type BrowserIdentityStore,
  FailClosedBrowserP2PError,
  type IdentityStorageBackend,
} from "./contracts.js";
import { bytesToHex, encodeEd25519DidKey } from "./did.js";

const ED25519_ALGORITHM = { name: "Ed25519" } as const;
const DEFAULT_IDB_NAME = "arkhe-p2p-browser-identity-v1";
const DEFAULT_IDB_STORE = "identities";
const DEFAULT_KEY_SLOT = "primary-ed25519";

interface StoredKeyBundle {
  readonly keyPair: CryptoKeyPair;
  readonly createdAt: string;
}

export interface WebCryptoIdentityStoreOptions {
  /** Implementação explícita de `SubtleCrypto` (padrão: `globalThis.crypto?.subtle`). */
  readonly subtle?: SubtleCrypto;
  /** Habilita persistência do `CryptoKeyPair` não-extraível em IndexedDB quando disponível no navegador. */
  readonly enableIndexedDb?: boolean;
  /** Nome do banco IndexedDB (usado apenas quando `enableIndexedDb !== false` e `indexedDB` existe). */
  readonly dbName?: string;
}

function toArrayBufferView(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  const copy = new Uint8Array(new ArrayBuffer(bytes.byteLength));
  copy.set(bytes);
  return copy;
}

async function openIdentityDb(dbName: string): Promise<IDBDatabase | null> {
  if (typeof indexedDB === "undefined") {
    return null;
  }
  return new Promise<IDBDatabase | null>((resolve) => {
    try {
      const request = indexedDB.open(dbName, 1);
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

async function readStoredBundle(
  dbName: string
): Promise<StoredKeyBundle | null> {
  const db = await openIdentityDb(dbName);
  if (!db) {
    return null;
  }
  try {
    return await new Promise<StoredKeyBundle | null>((resolve) => {
      const tx = db.transaction(DEFAULT_IDB_STORE, "readonly");
      const store = tx.objectStore(DEFAULT_IDB_STORE);
      const req = store.get(DEFAULT_KEY_SLOT);
      req.onsuccess = () => {
        const value = req.result as StoredKeyBundle | undefined;
        if (value && value.keyPair?.privateKey && value.keyPair?.publicKey && typeof value.createdAt === "string") {
          resolve(value);
          return;
        }
        resolve(null);
      };
      req.onerror = () => resolve(null);
    });
  } finally {
    db.close();
  }
}

async function writeStoredBundle(
  dbName: string,
  bundle: StoredKeyBundle
): Promise<boolean> {
  const db = await openIdentityDb(dbName);
  if (!db) {
    return false;
  }
  try {
    return await new Promise<boolean>((resolve) => {
      const tx = db.transaction(DEFAULT_IDB_STORE, "readwrite");
      const store = tx.objectStore(DEFAULT_IDB_STORE);
      store.put(bundle, DEFAULT_KEY_SLOT);
      tx.oncomplete = () => resolve(true);
      tx.onerror = () => resolve(false);
    });
  } finally {
    db.close();
  }
}

async function deleteStoredBundle(dbName: string): Promise<void> {
  const db = await openIdentityDb(dbName);
  if (!db) {
    return;
  }
  try {
    await new Promise<void>((resolve) => {
      const tx = db.transaction(DEFAULT_IDB_STORE, "readwrite");
      const store = tx.objectStore(DEFAULT_IDB_STORE);
      store.delete(DEFAULT_KEY_SLOT);
      tx.oncomplete = () => resolve();
      tx.onerror = () => resolve();
    });
  } finally {
    db.close();
  }
}

/**
 * Implementação WebCrypto Ed25519 de `BrowserIdentityStore`.
 *
 * Garantias de segurança (`I-11`, `P2P-AC01`):
 * - Gera pares Ed25519 exclusivamente com `extractable: false`.
 * - Verifica em runtime que `privateKey.extractable === false` e que `exportKey("pkcs8" | "jwk")` falha.
 * - Nunca serializa, loga ou expõe material de chave privada em memória pública, storage ou telemetria.
 */
export class WebCryptoBrowserIdentityStore implements BrowserIdentityStore {
  private readonly subtleOverride?: SubtleCrypto;
  private readonly enableIndexedDb: boolean;
  private readonly dbName: string;
  private keyPair: CryptoKeyPair | null = null;
  private record: BrowserIdentityRecord | null = null;

  constructor(options: WebCryptoIdentityStoreOptions = {}) {
    this.subtleOverride = options.subtle;
    this.enableIndexedDb = options.enableIndexedDb ?? true;
    this.dbName = options.dbName ?? DEFAULT_IDB_NAME;
  }

  private getSubtle(): SubtleCrypto {
    const subtle = this.subtleOverride ?? globalThis.crypto?.subtle;
    if (!subtle) {
      throw new FailClosedBrowserP2PError(
        "WEBCRYPTO_UNAVAILABLE",
        "WebCrypto API (crypto.subtle) indisponível; impossível inicializar identidade Ed25519 não-extraível."
      );
    }
    return subtle;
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

  private async buildPublicRecord(
    subtle: SubtleCrypto,
    pair: CryptoKeyPair,
    createdAt: string,
    storageBackend: IdentityStorageBackend
  ): Promise<BrowserIdentityRecord> {
    const exportedRaw = await subtle.exportKey("raw", pair.publicKey);
    const publicKeyRaw = new Uint8Array(exportedRaw);
    const did = encodeEd25519DidKey(publicKeyRaw);
    const publicKeyHex = bytesToHex(publicKeyRaw);

    return Object.freeze({
      did,
      keyAlgorithm: "Ed25519" as const,
      extractable: false as const,
      publicKeyRaw,
      publicKeyHex,
      storageBackend,
      createdAt,
    });
  }

  public async getOrCreateIdentity(): Promise<BrowserIdentityRecord> {
    if (this.record && this.keyPair) {
      await this.verifyKeyPairNonExtractable(this.getSubtle(), this.keyPair);
      return this.record;
    }

    const subtle = this.getSubtle();

    if (this.enableIndexedDb) {
      const stored = await readStoredBundle(this.dbName);
      if (stored) {
        await this.verifyKeyPairNonExtractable(subtle, stored.keyPair);
        this.keyPair = stored.keyPair;
        this.record = await this.buildPublicRecord(
          subtle,
          stored.keyPair,
          stored.createdAt,
          "indexeddb"
        );
        return this.record;
      }
    }

    let generated: CryptoKeyPair;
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
      generated = rawGenerated;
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

    await this.verifyKeyPairNonExtractable(subtle, generated);
    const createdAt = new Date().toISOString();

    let storageBackend: IdentityStorageBackend = "ephemeral-webcrypto";
    if (this.enableIndexedDb) {
      const persisted = await writeStoredBundle(this.dbName, {
        keyPair: generated,
        createdAt,
      });
      if (persisted) {
        storageBackend = "indexeddb";
      }
    }

    this.keyPair = generated;
    this.record = await this.buildPublicRecord(
      subtle,
      generated,
      createdAt,
      storageBackend
    );
    return this.record;
  }

  public async getIdentity(): Promise<BrowserIdentityRecord | null> {
    if (!this.record) {
      return null;
    }
    return this.record;
  }

  public async sign(payload: Uint8Array): Promise<Uint8Array> {
    if (!this.keyPair) {
      throw new FailClosedBrowserP2PError(
        "IDENTITY_NOT_INITIALIZED",
        "Identidade DID/Ed25519 ainda não inicializada; chame getOrCreateIdentity() primeiro."
      );
    }
    const subtle = this.getSubtle();
    await this.verifyKeyPairNonExtractable(subtle, this.keyPair);
    const signatureBuffer = await subtle.sign(
      ED25519_ALGORITHM as AlgorithmIdentifier,
      this.keyPair.privateKey,
      toArrayBufferView(payload)
    );
    return new Uint8Array(signatureBuffer);
  }

  public async verify(
    payload: Uint8Array,
    signature: Uint8Array,
    publicKeyRaw?: Uint8Array
  ): Promise<boolean> {
    const subtle = this.getSubtle();
    let verificationKey: CryptoKey;

    if (publicKeyRaw) {
      verificationKey = await subtle.importKey(
        "raw",
        toArrayBufferView(publicKeyRaw),
        ED25519_ALGORITHM as AlgorithmIdentifier,
        true,
        ["verify"]
      );
    } else {
      if (!this.keyPair) {
        throw new FailClosedBrowserP2PError(
          "IDENTITY_NOT_INITIALIZED",
          "Identidade DID/Ed25519 ainda não inicializada."
        );
      }
      verificationKey = this.keyPair.publicKey;
    }

    return subtle.verify(
      ED25519_ALGORITHM as AlgorithmIdentifier,
      verificationKey,
      toArrayBufferView(signature),
      toArrayBufferView(payload)
    );
  }

  public async assertNonExtractable(): Promise<void> {
    if (!this.keyPair) {
      throw new FailClosedBrowserP2PError(
        "IDENTITY_NOT_INITIALIZED",
        "Identidade DID/Ed25519 ainda não inicializada."
      );
    }
    await this.verifyKeyPairNonExtractable(this.getSubtle(), this.keyPair);
  }

  public async clearIdentity(): Promise<void> {
    this.keyPair = null;
    this.record = null;
    if (this.enableIndexedDb) {
      await deleteStoredBundle(this.dbName);
    }
  }
}
