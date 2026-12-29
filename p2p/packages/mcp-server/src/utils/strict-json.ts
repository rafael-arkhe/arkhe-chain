/**
 * Parser JSON estrito em conformidade com AACA-F0.1 (`UTF-8 -> NFC -> RFC 8785`).
 *
 * Rejeita em modo fail-closed:
 * - Chaves duplicadas literais, via escape Unicode ou por colisão Unicode NFC (P2/P3);
 * - Gramática fora da RFC 8259 e tokens remanescentes após o valor raiz (P4);
 * - Números não finitos ou com underflow silencioso para zero (P5/P6), normalizando `-0` para `0` (P7);
 * - Surrogates UTF-16 isolados em strings (P1);
 * - Violação dos limites agregados normativos da seção 3.3 da especificação AACA-F0.1 (P9/P10/P11).
 */

const MAX_PAYLOAD_BYTES = 1_048_576;
const MAX_JSON_DEPTH = 32;
const MAX_OBJECT_KEYS = 1_024;
const MAX_ARRAY_ELEMENTS = 4_096;
const MAX_STRING_BYTES = 65_536;
const MAX_TOTAL_NODES = 16_384;

export class StrictJsonF01Error extends SyntaxError {
  public readonly code: string;

  constructor(code: string, message: string) {
    super(`F0.1 (${code}): ${message}`);
    this.name = "StrictJsonF01Error";
    this.code = code;
  }
}

/**
 * Erro lançado pelo parser estrito F0.1 ao detectar chave JSON duplicada
 * ou colisão Unicode NFC em qualquer profundidade do documento.
 */
export class DuplicateJsonKeyError extends StrictJsonF01Error {
  public readonly key: string;
  public readonly path: string;

  constructor(key: string, path: string) {
    super(
      "ERR_B22_P03_DUPLICATE_KEY",
      `Chave JSON duplicada ou colisão NFC rejeitada: ${JSON.stringify(key)} em ${path}`
    );
    this.name = "DuplicateJsonKeyError";
    this.key = key;
    this.path = path;
  }
}

class StrictJsonParser {
  private readonly input: string;
  private readonly len: number;
  private pos = 0;
  private totalNodes = 0;

  constructor(input: string) {
    this.input = input;
    this.len = input.length;
  }

  public parse(): unknown {
    this.skipWhitespace();
    if (this.pos >= this.len) {
      throw new StrictJsonF01Error("ERR_B22_P04_INVALID_JSON", "Payload JSON vazio");
    }
    const value = this.parseValue("$", 1);
    this.skipWhitespace();
    if (this.pos !== this.len) {
      throw new StrictJsonF01Error(
        "ERR_B22_P04_INVALID_JSON",
        `Tokens remanescentes após o valor raiz na posição ${this.pos}`
      );
    }
    return value;
  }

  private bumpNodeCount(): void {
    this.totalNodes += 1;
    if (this.totalNodes > MAX_TOTAL_NODES) {
      throw new StrictJsonF01Error(
        "ERR_B22_P11_AGGREGATE_LIMIT",
        `Total de nós JSON excede o limite normativo (${MAX_TOTAL_NODES})`
      );
    }
  }

  private skipWhitespace(): void {
    while (this.pos < this.len) {
      const code = this.input.charCodeAt(this.pos);
      if (code === 0x20 || code === 0x09 || code === 0x0a || code === 0x0d) {
        this.pos += 1;
      } else {
        break;
      }
    }
  }

  private parseValue(path: string, depth: number): unknown {
    if (depth > MAX_JSON_DEPTH) {
      throw new StrictJsonF01Error(
        "ERR_B22_P09_MAX_DEPTH",
        `Profundidade de aninhamento JSON excede o limite (${MAX_JSON_DEPTH}) em ${path}`
      );
    }
    this.bumpNodeCount();

    if (this.pos >= this.len) {
      throw new StrictJsonF01Error(
        "ERR_B22_P04_INVALID_JSON",
        `Fim inesperado da entrada ao esperar valor JSON em ${path}`
      );
    }

    const ch = this.input.charCodeAt(this.pos);
    switch (ch) {
      case 0x7b: // '{'
        return this.parseObject(path, depth);
      case 0x5b: // '['
        return this.parseArray(path, depth);
      case 0x22: // '"'
        return this.parseString();
      case 0x74: // 't'
        return this.parseLiteral("true", true);
      case 0x66: // 'f'
        return this.parseLiteral("false", false);
      case 0x6e: // 'n'
        return this.parseLiteral("null", null);
      default:
        if (ch === 0x2d || (ch >= 0x30 && ch <= 0x39)) {
          return this.parseNumber();
        }
        throw new StrictJsonF01Error(
          "ERR_B22_P04_INVALID_JSON",
          `Caractere inesperado '${this.input[this.pos]}' na posição ${this.pos} em ${path}`
        );
    }
  }

  private parseLiteral<T>(expected: string, value: T): T {
    if (this.input.startsWith(expected, this.pos)) {
      this.pos += expected.length;
      return value;
    }
    throw new StrictJsonF01Error(
      "ERR_B22_P04_INVALID_JSON",
      `Literal inválido na posição ${this.pos}`
    );
  }

  private parseObject(path: string, depth: number): Record<string, unknown> {
    this.pos += 1; // '{'
    this.skipWhitespace();

    const obj: Record<string, unknown> = {};
    if (this.pos < this.len && this.input.charCodeAt(this.pos) === 0x7d) {
      this.pos += 1; // '}'
      return obj;
    }

    const seenNfcKeys = new Set<string>();
    let keyCount = 0;

    while (true) {
      this.skipWhitespace();
      if (this.pos >= this.len || this.input.charCodeAt(this.pos) !== 0x22) {
        throw new StrictJsonF01Error(
          "ERR_B22_P04_INVALID_JSON",
          `Esperada chave string em objeto JSON na posição ${this.pos} em ${path}`
        );
      }

      const rawKey = this.parseString();
      const normKey = rawKey.normalize("NFC");
      const keyPath = `${path}.${normKey}`;

      if (seenNfcKeys.has(normKey)) {
        throw new DuplicateJsonKeyError(normKey, keyPath);
      }
      seenNfcKeys.add(normKey);

      keyCount += 1;
      if (keyCount > MAX_OBJECT_KEYS) {
        throw new StrictJsonF01Error(
          "ERR_B22_P11_AGGREGATE_LIMIT",
          `Quantidade de chaves por objeto excede o limite (${MAX_OBJECT_KEYS})`
        );
      }

      this.skipWhitespace();
      if (this.pos >= this.len || this.input.charCodeAt(this.pos) !== 0x3a) {
        throw new StrictJsonF01Error(
          "ERR_B22_P04_INVALID_JSON",
          `Esperado ':' após chave na posição ${this.pos} em ${path}`
        );
      }
      this.pos += 1; // ':'

      this.skipWhitespace();
      const value = this.parseValue(keyPath, depth + 1);
      Object.defineProperty(obj, rawKey, {
        value,
        writable: true,
        enumerable: true,
        configurable: true,
      });

      this.skipWhitespace();
      if (this.pos >= this.len) {
        throw new StrictJsonF01Error(
          "ERR_B22_P04_INVALID_JSON",
          `Objeto JSON não fechado em ${path}`
        );
      }

      const sep = this.input.charCodeAt(this.pos);
      if (sep === 0x7d) {
        this.pos += 1; // '}'
        return obj;
      }
      if (sep !== 0x2c) {
        throw new StrictJsonF01Error(
          "ERR_B22_P04_INVALID_JSON",
          `Esperado ',' ou '}' em objeto JSON na posição ${this.pos} em ${path}`
        );
      }
      this.pos += 1; // ','
    }
  }

  private parseArray(path: string, depth: number): unknown[] {
    this.pos += 1; // '['
    this.skipWhitespace();

    const arr: unknown[] = [];
    if (this.pos < this.len && this.input.charCodeAt(this.pos) === 0x5d) {
      this.pos += 1; // ']'
      return arr;
    }

    let index = 0;
    while (true) {
      this.skipWhitespace();
      const item = this.parseValue(`${path}[${index}]`, depth + 1);
      index += 1;
      arr.push(item);
      if (arr.length > MAX_ARRAY_ELEMENTS) {
        throw new StrictJsonF01Error(
          "ERR_B22_P11_AGGREGATE_LIMIT",
          `Quantidade de elementos no array excede o limite (${MAX_ARRAY_ELEMENTS})`
        );
      }

      this.skipWhitespace();
      if (this.pos >= this.len) {
        throw new StrictJsonF01Error(
          "ERR_B22_P04_INVALID_JSON",
          `Array JSON não fechado em ${path}`
        );
      }

      const sep = this.input.charCodeAt(this.pos);
      if (sep === 0x5d) {
        this.pos += 1; // ']'
        return arr;
      }
      if (sep !== 0x2c) {
        throw new StrictJsonF01Error(
          "ERR_B22_P04_INVALID_JSON",
          `Esperado ',' ou ']' em array JSON na posição ${this.pos} em ${path}`
        );
      }
      this.pos += 1; // ','
    }
  }

  private parseHex4(): number {
    if (this.pos + 4 > this.len) {
      throw new StrictJsonF01Error(
        "ERR_B22_P04_INVALID_JSON",
        "Escape Unicode \\uXXXX incompleto"
      );
    }
    let val = 0;
    for (let i = 0; i < 4; i += 1) {
      const c = this.input.charCodeAt(this.pos + i);
      let digit: number;
      if (c >= 0x30 && c <= 0x39) {
        digit = c - 0x30;
      } else if (c >= 0x41 && c <= 0x46) {
        digit = c - 0x41 + 10;
      } else if (c >= 0x61 && c <= 0x66) {
        digit = c - 0x61 + 10;
      } else {
        throw new StrictJsonF01Error(
          "ERR_B22_P04_INVALID_JSON",
          `Dígito hexadecimal inválido em escape \\uXXXX na posição ${this.pos + i}`
        );
      }
      val = (val << 4) | digit;
    }
    this.pos += 4;
    return val;
  }

  private parseString(): string {
    this.pos += 1; // '"'
    let out = "";

    while (this.pos < this.len) {
      const code = this.input.charCodeAt(this.pos);

      if (code === 0x22) {
        this.pos += 1; // '"'
        if (
          Buffer.byteLength(out, "utf8") > MAX_STRING_BYTES ||
          Buffer.byteLength(out.normalize("NFC"), "utf8") > MAX_STRING_BYTES
        ) {
          throw new StrictJsonF01Error(
            "ERR_B22_P11_AGGREGATE_LIMIT",
            `String excede o limite normativo de ${MAX_STRING_BYTES} bytes`
          );
        }
        return out;
      }

      if (code < 0x20) {
        throw new StrictJsonF01Error(
          "ERR_B22_P04_INVALID_JSON",
          `Caractere de controle não escapado (0x${code.toString(16)}) em string na posição ${this.pos}`
        );
      }

      if (code === 0x5c) {
        // '\'
        this.pos += 1;
        if (this.pos >= this.len) {
          throw new StrictJsonF01Error(
            "ERR_B22_P04_INVALID_JSON",
            "Sequência de escape incompleta"
          );
        }
        const esc = this.input.charCodeAt(this.pos);
        this.pos += 1;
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
            const unit = this.parseHex4();
            if (unit >= 0xd800 && unit <= 0xdbff) {
              if (
                this.pos + 2 <= this.len &&
                this.input.charCodeAt(this.pos) === 0x5c &&
                this.input.charCodeAt(this.pos + 1) === 0x75
              ) {
                this.pos += 2;
                const low = this.parseHex4();
                if (low < 0xdc00 || low > 0xdfff) {
                  throw new StrictJsonF01Error(
                    "ERR_B22_P01_INVALID_UTF8",
                    "Surrogate UTF-16 alto sem par baixo válido"
                  );
                }
                out += String.fromCharCode(unit, low);
              } else {
                throw new StrictJsonF01Error(
                  "ERR_B22_P01_INVALID_UTF8",
                  "Surrogate UTF-16 alto isolado proibido sob F0.1"
                );
              }
            } else if (unit >= 0xdc00 && unit <= 0xdfff) {
              throw new StrictJsonF01Error(
                "ERR_B22_P01_INVALID_UTF8",
                "Surrogate UTF-16 baixo isolado proibido sob F0.1"
              );
            } else {
              out += String.fromCharCode(unit);
            }
            break;
          }
          default:
            throw new StrictJsonF01Error(
              "ERR_B22_P04_INVALID_JSON",
              `Sequência de escape inválida '\\${String.fromCharCode(esc)}'`
            );
        }
        continue;
      }

      if (code >= 0xd800 && code <= 0xdbff) {
        if (this.pos + 1 >= this.len) {
          throw new StrictJsonF01Error(
            "ERR_B22_P01_INVALID_UTF8",
            "Surrogate UTF-16 alto isolado em string"
          );
        }
        const next = this.input.charCodeAt(this.pos + 1);
        if (next < 0xdc00 || next > 0xdfff) {
          throw new StrictJsonF01Error(
            "ERR_B22_P01_INVALID_UTF8",
            "Surrogate UTF-16 alto isolado em string"
          );
        }
        out += this.input.slice(this.pos, this.pos + 2);
        this.pos += 2;
        continue;
      }

      if (code >= 0xdc00 && code <= 0xdfff) {
        throw new StrictJsonF01Error(
          "ERR_B22_P01_INVALID_UTF8",
          "Surrogate UTF-16 baixo isolado em string"
        );
      }

      out += this.input[this.pos];
      this.pos += 1;
    }

    throw new StrictJsonF01Error(
      "ERR_B22_P04_INVALID_JSON",
      "String JSON não fechada"
    );
  }

  private parseNumber(): number {
    const start = this.pos;

    if (this.input.charCodeAt(this.pos) === 0x2d) {
      this.pos += 1;
    }

    if (this.pos >= this.len) {
      throw new StrictJsonF01Error(
        "ERR_B22_P04_INVALID_JSON",
        "Número JSON incompleto"
      );
    }

    const first = this.input.charCodeAt(this.pos);
    if (first === 0x30) {
      this.pos += 1;
      if (this.pos < this.len) {
        const next = this.input.charCodeAt(this.pos);
        if (next >= 0x30 && next <= 0x39) {
          throw new StrictJsonF01Error(
            "ERR_B22_P04_INVALID_JSON",
            `Zero à esquerda proibido em número JSON na posição ${start}`
          );
        }
      }
    } else if (first >= 0x31 && first <= 0x39) {
      this.pos += 1;
      while (this.pos < this.len) {
        const c = this.input.charCodeAt(this.pos);
        if (c >= 0x30 && c <= 0x39) {
          this.pos += 1;
        } else {
          break;
        }
      }
    } else {
      throw new StrictJsonF01Error(
        "ERR_B22_P04_INVALID_JSON",
        `Dígito esperado em número JSON na posição ${this.pos}`
      );
    }

    if (this.pos < this.len && this.input.charCodeAt(this.pos) === 0x2e) {
      this.pos += 1;
      const fracStart = this.pos;
      while (this.pos < this.len) {
        const c = this.input.charCodeAt(this.pos);
        if (c >= 0x30 && c <= 0x39) {
          this.pos += 1;
        } else {
          break;
        }
      }
      if (this.pos === fracStart) {
        throw new StrictJsonF01Error(
          "ERR_B22_P04_INVALID_JSON",
          `Parte fracionária ausente após '.' na posição ${this.pos}`
        );
      }
    }

    if (
      this.pos < this.len &&
      (this.input.charCodeAt(this.pos) === 0x65 ||
        this.input.charCodeAt(this.pos) === 0x45)
    ) {
      this.pos += 1;
      if (
        this.pos < this.len &&
        (this.input.charCodeAt(this.pos) === 0x2b ||
          this.input.charCodeAt(this.pos) === 0x2d)
      ) {
        this.pos += 1;
      }
      const expStart = this.pos;
      while (this.pos < this.len) {
        const c = this.input.charCodeAt(this.pos);
        if (c >= 0x30 && c <= 0x39) {
          this.pos += 1;
        } else {
          break;
        }
      }
      if (this.pos === expStart) {
        throw new StrictJsonF01Error(
          "ERR_B22_P04_INVALID_JSON",
          `Expoente numérico ausente na posição ${this.pos}`
        );
      }
    }

    const rawNum = this.input.slice(start, this.pos);
    const num = Number(rawNum);
    if (!Number.isFinite(num)) {
      throw new StrictJsonF01Error(
        "ERR_B22_P06_NON_FINITE",
        `Literal numérico não finito proibido sob F0.1: ${rawNum}`
      );
    }

    if (num === 0) {
      const mantissa = rawNum.split(/[eE]/)[0];
      if (/[1-9]/.test(mantissa)) {
        throw new StrictJsonF01Error(
          "ERR_B22_P05_NUMERIC_DOMAIN",
          `Underflow silencioso para zero proibido sob F0.1: ${rawNum}`
        );
      }
      return 0;
    }

    return num;
  }
}

/**
 * Decodifica uma string JSON em modo estrito AACA-F0.1 (fail-closed, sem dependências externas).
 * Rejeita qualquer objeto JSON com chaves duplicadas ou colisões Unicode NFC em qualquer profundidade.
 */
export function parseStrictJsonF01<T = unknown>(raw: string): T {
  if (typeof raw !== "string") {
    throw new StrictJsonF01Error(
      "ERR_B22_P04_INVALID_JSON",
      "Entrada JSON deve ser uma string"
    );
  }
  if (Buffer.byteLength(raw, "utf8") > MAX_PAYLOAD_BYTES) {
    throw new StrictJsonF01Error(
      "ERR_B22_P10_MAX_BYTES",
      `Payload JSON excede o limite normativo de ${MAX_PAYLOAD_BYTES} bytes`
    );
  }
  const parser = new StrictJsonParser(raw);
  return parser.parse() as T;
}
