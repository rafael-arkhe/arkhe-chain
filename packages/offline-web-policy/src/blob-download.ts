/**
 * Contrato compartilhado para disparo seguro de download de Blobs no navegador,
 * com revogação assíncrona de Object URL, limpeza determinística de nó `<a>` e guarda SSR.
 */

export const DEFAULT_BLOB_REVOKE_DELAY_MS = 1000;

export type BlobDownloadContent = Blob | string | ArrayBuffer | ArrayBufferView;

export interface BlobConstructorLike {
  new (blobParts?: readonly unknown[], options?: { type?: string }): Blob;
}

export interface BlobDownloadAnchor {
  href: string;
  download: string;
  style?: { display?: string };
  setAttribute?(name: string, value: string): void;
  click(): void;
  remove?(): void;
  parentNode?: { removeChild(node: unknown): unknown } | null;
}

export interface BlobDownloadEnv {
  readonly URL?: {
    createObjectURL(obj: Blob): string;
    revokeObjectURL(url: string): void;
  };
  readonly Blob?: BlobConstructorLike;
  readonly document?: {
    readonly body?: {
      appendChild(node: unknown): unknown;
      removeChild?(node: unknown): unknown;
    } | null;
    createElement(tagName: string): BlobDownloadAnchor;
  };
  readonly setTimeout?: (callback: () => void, delayMs?: number) => unknown;
}

export interface TriggerBlobDownloadOptions {
  readonly env?: BlobDownloadEnv;
  readonly revokeDelayMs?: number;
}

export function triggerBlobDownload(
  _content: BlobDownloadContent,
  _mimeType: string,
  _filename: string,
  _envOrOptions?: BlobDownloadEnv | TriggerBlobDownloadOptions,
): boolean {
  throw new Error("NOT_IMPLEMENTED: triggerBlobDownload");
}
