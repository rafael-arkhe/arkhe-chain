/**
 * Contrato e interface para parsing JSON estrito AACA/F0.1 (RFC 8259 + UTF-8/NFC)
 * e isolamento offline efetivo de ambiente do sidecar C2PA.
 */

const MAX_STRICT_JSON_DEPTH = 64;

/**
 * Endereço de descarte (loopback sink) aplicado às variáveis de proxy do sidecar C2PA
 * para garantir bloqueio efetivo de saída de rede sem curinga NO_PROXY.
 */
export const SIDECAR_OFFLINE_PROXY_SINK = "http://127.0.0.1:1" as const;

/**
 * Constrói o ambiente isolado (offline) para execução do sidecar C2PA.
 * Define todas as 6 variáveis de proxy (maiúsculas e minúsculas) apontando para
 * `SIDECAR_OFFLINE_PROXY_SINK` e limpa explicitamente `NO_PROXY` e `no_proxy`.
 */
export function buildSidecarOfflineEnv(pathEnv?: string): Record<string, string | undefined> {
  return {
    ...(pathEnv !== undefined ? { PATH: pathEnv } : {}),
    HTTP_PROXY: SIDECAR_OFFLINE_PROXY_SINK,
    HTTPS_PROXY: SIDECAR_OFFLINE_PROXY_SINK,
    ALL_PROXY: SIDECAR_OFFLINE_PROXY_SINK,
    http_proxy: SIDECAR_OFFLINE_PROXY_SINK,
    https_proxy: SIDECAR_OFFLINE_PROXY_SINK,
    all_proxy: SIDECAR_OFFLINE_PROXY_SINK,
    NO_PROXY: "",
    no_proxy: "",
  };
}

/**
 * Parser JSON estrito recursivo descendente O(n) conforme disciplina AACA/F0.1
 * (RFC 8259 + UTF-8/NFC).
 *
 * Rejeita em modo fail-closed:
 * - chaves duplicadas literais;
 * - colisões de chaves após normalização Unicode NFC;
 * - surrogates UTF-16 desemparelhados ou inválidos (literais ou em escapes \uXXXX);
 * - literais numéricos não-finitos (NaN, Infinity, overflow);
 * - caracteres de controle não escapados, profundidade excessiva e JSON malformado.
 */
export function parseStrictJsonF01(rawText: string, contextLabel = "payload"): unknown {
  if (typeof rawText !== "string") {
    throw new Error(`FAIL_CLOSED: entrada JSON F0.1 em ${contextLabel} deve ser string`);
  }

  const len = rawText.length;
  let pos = 0;

  function fail(reason: string): never {
    throw new Error(`FAIL_CLOSED: JSON inválido (F0.1) em ${contextLabel}: ${reason}`);
  }

  function skipWhitespace(): void {
    while (pos < len) {
      const code = rawText.charCodeAt(pos);
      if (code === 0x20 || code === 0x09 || code === 0x0a || code === 0x0d) {
        pos += 1;
      } else {
        break;
      }
    }
  }

  function parseHex4(): number {
    if (pos + 4 > len) {
      fail("escape unicode \\uXXXX incompleto");
    }
    let val = 0;
    for (let i = 0; i < 4; i += 1) {
      const c = rawText.charCodeAt(pos + i);
      let digit: number;
      if (c >= 0x30 && c <= 0x39) {
        digit = c - 0x30;
      } else if (c >= 0x41 && c <= 0x46) {
        digit = c - 0x41 + 10;
      } else if (c >= 0x61 && c <= 0x66) {
        digit = c - 0x61 + 10;
      } else {
        fail("dígito hexadecimal inválido em escape \\uXXXX");
      }
      val = (val << 4) | digit;
    }
    pos += 4;
    return val;
  }

  function parseString(): string {
    if (rawText.charCodeAt(pos) !== 0x22) {
      fail("esperada abertura de string '\"'");
    }
    pos += 1;
    let out = "";
    while (pos < len) {
      const code = rawText.charCodeAt(pos);
      if (code === 0x22) {
        pos += 1;
        return out;
      }
      if (code < 0x20) {
        fail("caractere de controle não escapado em string");
      }
      if (code === 0x5c) {
        pos += 1;
        if (pos >= len) {
          fail("escape incompleto no final da string");
        }
        const esc = rawText.charCodeAt(pos);
        pos += 1;
        switch (esc) {
          case 0x22:
            out += '"';
            break;
          case 0x5c:
            out += "\\";
            break;
          case 0x2f:
            out += "/";
            break;
          case 0x62:
            out += "\b";
            break;
          case 0x66:
            out += "\f";
            break;
          case 0x6e:
            out += "\n";
            break;
          case 0x72:
            out += "\r";
            break;
          case 0x74:
            out += "\t";
            break;
          case 0x75: {
            const unit = parseHex4();
            if (unit >= 0xd800 && unit <= 0xdbff) {
              if (
                pos + 2 > len ||
                rawText.charCodeAt(pos) !== 0x5c ||
                rawText.charCodeAt(pos + 1) !== 0x75
              ) {
                fail("surrogate alto desemparelhado proibido (UTF-8 inválido)");
              }
              pos += 2;
              const low = parseHex4();
              if (low < 0xdc00 || low > 0xdfff) {
                fail("par surrogate inválido proibido (UTF-8 inválido)");
              }
              out += String.fromCharCode(unit, low);
            } else if (unit >= 0xdc00 && unit <= 0xdfff) {
              fail("surrogate baixo desemparelhado proibido (UTF-8 inválido)");
            } else {
              out += String.fromCharCode(unit);
            }
            break;
          }
          default:
            fail("sequência de escape JSON inválida");
        }
        continue;
      }
      if (code >= 0xd800 && code <= 0xdbff) {
        if (pos + 1 >= len) {
          fail("surrogate alto desemparelhado proibido (UTF-8 inválido)");
        }
        const low = rawText.charCodeAt(pos + 1);
        if (low < 0xdc00 || low > 0xdfff) {
          fail("surrogate alto desemparelhado proibido (UTF-8 inválido)");
        }
        out += rawText.slice(pos, pos + 2);
        pos += 2;
        continue;
      }
      if (code >= 0xdc00 && code <= 0xdfff) {
        fail("surrogate baixo desemparelhado proibido (UTF-8 inválido)");
      }
      out += rawText[pos];
      pos += 1;
    }
    fail("string JSON não terminada");
  }

  function parseNumber(): number {
    const start = pos;
    if (rawText.charCodeAt(pos) === 0x2d) {
      pos += 1;
    }
    if (pos >= len) {
      fail("número JSON incompleto");
    }
    const first = rawText.charCodeAt(pos);
    if (first === 0x30) {
      pos += 1;
    } else if (first >= 0x31 && first <= 0x39) {
      pos += 1;
      while (pos < len) {
        const c = rawText.charCodeAt(pos);
        if (c >= 0x30 && c <= 0x39) {
          pos += 1;
        } else {
          break;
        }
      }
    } else {
      fail("número JSON inválido ou constante não-finita");
    }

    if (pos < len && rawText.charCodeAt(pos) === 0x2e) {
      pos += 1;
      if (pos >= len || rawText.charCodeAt(pos) < 0x30 || rawText.charCodeAt(pos) > 0x39) {
        fail("fração decimal inválida em número JSON");
      }
      while (pos < len) {
        const c = rawText.charCodeAt(pos);
        if (c >= 0x30 && c <= 0x39) {
          pos += 1;
        } else {
          break;
        }
      }
    }

    if (pos < len && (rawText.charCodeAt(pos) === 0x65 || rawText.charCodeAt(pos) === 0x45)) {
      pos += 1;
      if (pos < len && (rawText.charCodeAt(pos) === 0x2b || rawText.charCodeAt(pos) === 0x2d)) {
        pos += 1;
      }
      if (pos >= len || rawText.charCodeAt(pos) < 0x30 || rawText.charCodeAt(pos) > 0x39) {
        fail("expoente inválido em número JSON");
      }
      while (pos < len) {
        const c = rawText.charCodeAt(pos);
        if (c >= 0x30 && c <= 0x39) {
          pos += 1;
        } else {
          break;
        }
      }
    }

    const num = Number(rawText.slice(start, pos));
    if (!Number.isFinite(num)) {
      fail("número não-finito proibido pela disciplina F0.1");
    }
    return num;
  }

  function parseArray(depth: number): unknown[] {
    if (depth > MAX_STRICT_JSON_DEPTH) {
      fail("profundidade máxima de aninhamento JSON excedida");
    }
    pos += 1; // '['
    skipWhitespace();
    const arr: unknown[] = [];
    if (pos < len && rawText.charCodeAt(pos) === 0x5d) {
      pos += 1;
      return arr;
    }
    while (true) {
      arr.push(parseValue(depth + 1));
      skipWhitespace();
      if (pos >= len) {
        fail("array JSON não terminado");
      }
      const ch = rawText.charCodeAt(pos);
      if (ch === 0x5d) {
        pos += 1;
        return arr;
      }
      if (ch !== 0x2c) {
        fail("esperado ',' ou ']' em array JSON");
      }
      pos += 1;
      skipWhitespace();
    }
  }

  function parseObject(depth: number): Record<string, unknown> {
    if (depth > MAX_STRICT_JSON_DEPTH) {
      fail("profundidade máxima de aninhamento JSON excedida");
    }
    pos += 1; // '{'
    skipWhitespace();
    const obj: Record<string, unknown> = {};
    const seenRawKeys = new Set<string>();
    const seenNfcKeys = new Set<string>();
    if (pos < len && rawText.charCodeAt(pos) === 0x7d) {
      pos += 1;
      return obj;
    }
    while (true) {
      if (pos >= len || rawText.charCodeAt(pos) !== 0x22) {
        fail("esperada chave string em objeto JSON");
      }
      const rawKey = parseString();
      if (seenRawKeys.has(rawKey)) {
        fail(`chave JSON duplicada literal proibida: '${rawKey}'`);
      }
      const nfcKey = rawKey.normalize("NFC");
      if (seenNfcKeys.has(nfcKey)) {
        fail(`colisão de chave JSON em normalização NFC proibida: '${nfcKey}'`);
      }
      seenRawKeys.add(rawKey);
      seenNfcKeys.add(nfcKey);
      skipWhitespace();
      if (pos >= len || rawText.charCodeAt(pos) !== 0x3a) {
        fail("esperado ':' após chave de objeto JSON");
      }
      pos += 1;
      skipWhitespace();
      const val = parseValue(depth + 1);
      Object.defineProperty(obj, nfcKey, {
        value: val,
        enumerable: true,
        writable: true,
        configurable: true,
      });
      skipWhitespace();
      if (pos >= len) {
        fail("objeto JSON não terminado");
      }
      const ch = rawText.charCodeAt(pos);
      if (ch === 0x7d) {
        pos += 1;
        return obj;
      }
      if (ch !== 0x2c) {
        fail("esperado ',' ou '}' em objeto JSON");
      }
      pos += 1;
      skipWhitespace();
    }
  }

  function parseValue(depth: number): unknown {
    skipWhitespace();
    if (pos >= len) {
      fail("fim inesperado da entrada JSON");
    }
    const ch = rawText.charCodeAt(pos);
    if (ch === 0x7b) {
      return parseObject(depth);
    }
    if (ch === 0x5b) {
      return parseArray(depth);
    }
    if (ch === 0x22) {
      return parseString();
    }
    if (ch === 0x2d || (ch >= 0x30 && ch <= 0x39)) {
      return parseNumber();
    }
    if (rawText.startsWith("true", pos)) {
      pos += 4;
      return true;
    }
    if (rawText.startsWith("false", pos)) {
      pos += 5;
      return false;
    }
    if (rawText.startsWith("null", pos)) {
      pos += 4;
      return null;
    }
    fail(`token JSON inválido na posição ${pos}`);
  }

  const parsed = parseValue(0);
  skipWhitespace();
  if (pos !== len) {
    fail(`conteúdo excedente após valor JSON na posição ${pos}`);
  }
  return parsed;
}
