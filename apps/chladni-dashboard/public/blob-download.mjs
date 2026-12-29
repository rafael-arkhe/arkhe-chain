/**
 * Contrato compartilhado para disparo seguro de download de Blobs no navegador,
 * com revogação assíncrona de Object URL, limpeza determinística de nó `<a>` e guarda SSR.
 */

export const DEFAULT_BLOB_REVOKE_DELAY_MS = 1000;

function isOptionsBag(
  value,
) {
  if (!value || typeof value !== "object") return false;
  return "env" in value || "revokeDelayMs" in value;
}

function detachAnchor(
  link,
  doc,
) {
  if (typeof link.remove === "function") {
    link.remove();
    return;
  }
  if (link.parentNode && typeof link.parentNode.removeChild === "function") {
    link.parentNode.removeChild(link);
    return;
  }
  if (doc.body && typeof doc.body.removeChild === "function") {
    doc.body.removeChild(link);
  }
}

export function triggerBlobDownload(
  content,
  mimeType,
  filename,
  envOrOptions,
) {
  const options = isOptionsBag(envOrOptions) ? envOrOptions : undefined;
  const env =
    options?.env ??
    (options
      ? (globalThis)
      : (envOrOptions)) ??
    (globalThis);

  const UrlApi = env?.URL;
  const BlobCtor = env?.Blob;
  const doc = env?.document;

  if (
    !UrlApi ||
    typeof UrlApi.createObjectURL !== "function" ||
    typeof UrlApi.revokeObjectURL !== "function" ||
    !doc ||
    typeof doc.createElement !== "function"
) {
    return false;
  }

  let blob;
  if (typeof BlobCtor === "function" && content instanceof BlobCtor) {
    blob = content;
  } else if (typeof Blob !== "undefined" && content instanceof Blob) {
    blob = content;
  } else {
    if (typeof BlobCtor !== "function") {
      return false;
    }
    try {
      blob = new BlobCtor([content], mimeType ? { type: mimeType } : undefined);
    } catch {
      return false;
    }
  }

  const delayMs =
    typeof options?.revokeDelayMs === "number" &&
    Number.isFinite(options.revokeDelayMs) &&
    options.revokeDelayMs >= 0
      ? options.revokeDelayMs
      : DEFAULT_BLOB_REVOKE_DELAY_MS;

  let objectUrl;
  try {
    objectUrl = UrlApi.createObjectURL(blob);
  } catch {
    return false;
  }
  if (typeof objectUrl !== "string" || objectUrl.length === 0) {
    return false;
  }

  const revokeSafely = () => {
    try {
      UrlApi.revokeObjectURL(objectUrl);
    } catch {
      // Falha em revokeObjectURL não deve propagar erro não tratado no timer.
    }
  };

  const scheduleRevoke = () => {
    const scheduleTimeout =
      typeof env.setTimeout === "function"
        ? env.setTimeout.bind(env)
        : typeof globalThis.setTimeout === "function"
          ? globalThis.setTimeout.bind(globalThis)
          : null;
    if (scheduleTimeout) {
      const timer = scheduleTimeout(revokeSafely, delayMs);
      if (
        timer &&
        typeof (timer).unref === "function"
) {
        (timer).unref();
      }
      return;
    }
    if (typeof queueMicrotask === "function") {
      queueMicrotask(revokeSafely);
      return;
    }
    revokeSafely();
  };

  let link = null;
  let triggered = false;
  try {
    link = doc.createElement("a");
    if (typeof link.setAttribute === "function") {
      link.setAttribute("href", objectUrl);
      link.setAttribute("download", filename);
    }
    link.href = objectUrl;
    link.download = filename;
    if (link.style) {
      link.style.display = "none";
    }
    doc.body?.appendChild(link);
    link.click();
    triggered = true;
    return true;
  } catch {
    return false;
  } finally {
    if (link) {
      try {
        detachAnchor(link, doc);
      } catch {
        // Limpeza defensiva de <a> não deve mascarar o retorno booleano.
      }
    }
    if (triggered) {
      scheduleRevoke();
    } else {
      revokeSafely();
    }
  }
}
