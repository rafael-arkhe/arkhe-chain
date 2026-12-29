const MAX_NESTING_DEPTH = 512;

/**
 * Erro lançado pelo parser estrito F0.1 ao detectar chave JSON duplicada
 * em qualquer profundidade do documento.
 */
export class DuplicateJsonKeyError extends SyntaxError {
  public readonly key: string;
  public readonly path: string;

  constructor(key: string, path: string) {
    super(
      `Chave JSON duplicada detectada pelo parser estrito F0.1: "${key}" em ${path}`
    );
    this.name = "DuplicateJsonKeyError";
    this.key = key;
    this.path = path;
  }
}

class StrictJsonParser {
  private readonly raw: string;
  private readonly len: number;
  private pos = 0;

  constructor(raw: string) {
    this.raw = raw;
    this.len = raw.length;
  }

  public parse(): unknown {
    this.skipWhitespace();
    if (this.pos >= this.len) {
      throw new SyntaxError("Entrada JSON vazia");
    }
    const value = this.parseValue("$", 0);
    this.skipWhitespace();
    if (this.pos !== this.len) {
      throw new SyntaxError(
        `Caractere inesperado após o valor JSON na posição ${this.pos}`
      );
    }
    return value;
  }

  private skipWhitespace(): void {
    while (this.pos < this.len) {
      const ch = this.raw.charCodeAt(this.pos);
      if (ch === 0x20 || ch === 0x09 || ch === 0x0a || ch === 0x0d) {
        this.pos++;
      } else {
        break;
      }
    }
  }

  private parseValue(path: string, depth: number): unknown {
    if (depth > MAX_NESTING_DEPTH) {
      throw new RangeError(
        `Profundidade máxima de aninhamento JSON (${MAX_NESTING_DEPTH}) excedida em ${path}`
      );
    }

    this.skipWhitespace();
    if (this.pos >= this.len) {
      throw new SyntaxError(`Fim inesperado da entrada JSON em ${path}`);
    }

    const ch = this.raw.charCodeAt(this.pos);
    switch (ch) {
      case 0x7b: // '{'
        return this.parseObject(path, depth + 1);
      case 0x5b: // '['
        return this.parseArray(path, depth + 1);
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
        throw new SyntaxError(
          `Token JSON inesperado na posição ${this.pos} em ${path}`
        );
    }
  }

  private parseObject(path: string, depth: number): Record<string, unknown> {
    this.pos++; // consome '{'
    this.skipWhitespace();

    const result: Record<string, unknown> = {};
    if (this.pos < this.len && this.raw.charCodeAt(this.pos) === 0x7d) {
      this.pos++; // consome '}'
      return result;
    }

    const seenKeys = new Set<string>();
    while (true) {
      this.skipWhitespace();
      if (this.pos >= this.len || this.raw.charCodeAt(this.pos) !== 0x22) {
        throw new SyntaxError(
          `Esperada chave string no objeto JSON na posição ${this.pos} em ${path}`
        );
      }

      const key = this.parseString();
      const keyPath = `${path}.${key}`;
      if (seenKeys.has(key)) {
        throw new DuplicateJsonKeyError(key, keyPath);
      }
      seenKeys.add(key);

      this.skipWhitespace();
      if (this.pos >= this.len || this.raw.charCodeAt(this.pos) !== 0x3a) {
        throw new SyntaxError(
          `Esperado ':' após chave "${key}" na posição ${this.pos}`
        );
      }
      this.pos++; // consome ':'

      const value = this.parseValue(keyPath, depth);
      Object.defineProperty(result, key, {
        value,
        writable: true,
        enumerable: true,
        configurable: true,
      });

      this.skipWhitespace();
      if (this.pos >= this.len) {
        throw new SyntaxError(`Objeto JSON não encerrado em ${path}`);
      }

      const sep = this.raw.charCodeAt(this.pos);
      if (sep === 0x2c) {
        this.pos++; // consome ','
        continue;
      }
      if (sep === 0x7d) {
        this.pos++; // consome '}'
        return result;
      }
      throw new SyntaxError(
        `Esperado ',' ou '}' no objeto JSON na posição ${this.pos} em ${path}`
      );
    }
  }

  private parseArray(path: string, depth: number): unknown[] {
    this.pos++; // consome '['
    this.skipWhitespace();

    const result: unknown[] = [];
    if (this.pos < this.len && this.raw.charCodeAt(this.pos) === 0x5d) {
      this.pos++; // consome ']'
      return result;
    }

    let index = 0;
    while (true) {
      result.push(this.parseValue(`${path}[${index}]`, depth));
      index++;

      this.skipWhitespace();
      if (this.pos >= this.len) {
        throw new SyntaxError(`Array JSON não encerrado em ${path}`);
      }

      const sep = this.raw.charCodeAt(this.pos);
      if (sep === 0x2c) {
        this.pos++; // consome ','
        continue;
      }
      if (sep === 0x5d) {
        this.pos++; // consome ']'
        return result;
      }
      throw new SyntaxError(
        `Esperado ',' ou ']' no array JSON na posição ${this.pos} em ${path}`
      );
    }
  }

  private parseString(): string {
    this.pos++; // consome '"' inicial
    let out = "";
    let chunkStart = this.pos;

    while (this.pos < this.len) {
      const code = this.raw.charCodeAt(this.pos);
      if (code === 0x22) {
        out += this.raw.slice(chunkStart, this.pos);
        this.pos++; // consome '"' final
        return out;
      }
      if (code === 0x5c) {
        out += this.raw.slice(chunkStart, this.pos);
        this.pos++; // consome '\'
        if (this.pos >= this.len) {
          throw new SyntaxError("Sequência de escape JSON incompleta");
        }
        const esc = this.raw.charCodeAt(this.pos);
        this.pos++;
        switch (esc) {
          case 0x22: // '"'
            out += '"';
            break;
          case 0x5c: // '\'
            out += "\\";
            break;
          case 0x2f: // '/'
            out += "/";
            break;
          case 0x62: // 'b'
            out += "\b";
            break;
          case 0x66: // 'f'
            out += "\f";
            break;
          case 0x6e: // 'n'
            out += "\n";
            break;
          case 0x72: // 'r'
            out += "\r";
            break;
          case 0x74: // 't'
            out += "\t";
            break;
          case 0x75: // 'u'
            out += String.fromCharCode(this.parseHex4());
            break;
          default:
            throw new SyntaxError(
              `Sequência de escape JSON inválida na posição ${this.pos - 1}`
            );
        }
        chunkStart = this.pos;
        continue;
      }
      if (code < 0x20) {
        throw new SyntaxError(
          `Caractere de controle não escapado em string JSON na posição ${this.pos}`
        );
      }
      this.pos++;
    }

    throw new SyntaxError("String JSON não encerrada");
  }

  private parseHex4(): number {
    if (this.pos + 4 > this.len) {
      throw new SyntaxError("Escape Unicode \\uXXXX incompleto");
    }
    let value = 0;
    for (let i = 0; i < 4; i++) {
      const c = this.raw.charCodeAt(this.pos + i);
      let digit: number;
      if (c >= 0x30 && c <= 0x39) {
        digit = c - 0x30;
      } else if (c >= 0x41 && c <= 0x46) {
        digit = c - 0x41 + 10;
      } else if (c >= 0x61 && c <= 0x66) {
        digit = c - 0x61 + 10;
      } else {
        throw new SyntaxError(
          `Dígito hexadecimal inválido em escape Unicode na posição ${this.pos + i}`
        );
      }
      value = (value << 4) | digit;
    }
    this.pos += 4;
    return value;
  }

  private parseLiteral<T>(expected: string, value: T): T {
    if (this.raw.startsWith(expected, this.pos)) {
      this.pos += expected.length;
      return value;
    }
    throw new SyntaxError(
      `Literal JSON inválido na posição ${this.pos}`
    );
  }

  private parseNumber(): number {
    const start = this.pos;

    if (this.raw.charCodeAt(this.pos) === 0x2d) {
      this.pos++; // '-'
    }

    if (this.pos >= this.len) {
      throw new SyntaxError(`Número JSON inválido na posição ${start}`);
    }

    const firstDigit = this.raw.charCodeAt(this.pos);
    if (firstDigit === 0x30) {
      this.pos++;
      if (this.pos < this.len) {
        const next = this.raw.charCodeAt(this.pos);
        if (next >= 0x30 && next <= 0x39) {
          throw new SyntaxError(
            `Zero à esquerda inválido em número JSON na posição ${start}`
          );
        }
      }
    } else if (firstDigit >= 0x31 && firstDigit <= 0x39) {
      this.pos++;
      while (this.pos < this.len) {
        const d = this.raw.charCodeAt(this.pos);
        if (d >= 0x30 && d <= 0x39) {
          this.pos++;
        } else {
          break;
        }
      }
    } else {
      throw new SyntaxError(`Número JSON inválido na posição ${start}`);
    }

    // Fração opcional
    if (this.pos < this.len && this.raw.charCodeAt(this.pos) === 0x2e) {
      this.pos++;
      const fracStart = this.pos;
      while (this.pos < this.len) {
        const d = this.raw.charCodeAt(this.pos);
        if (d >= 0x30 && d <= 0x39) {
          this.pos++;
        } else {
          break;
        }
      }
      if (this.pos === fracStart) {
        throw new SyntaxError(`Parte fracionária vazia em número JSON na posição ${start}`);
      }
    }

    // Expoente opcional
    if (this.pos < this.len) {
      const exp = this.raw.charCodeAt(this.pos);
      if (exp === 0x65 || exp === 0x45) {
        this.pos++;
        if (this.pos < this.len) {
          const sign = this.raw.charCodeAt(this.pos);
          if (sign === 0x2b || sign === 0x2d) {
            this.pos++;
          }
        }
        const expStart = this.pos;
        while (this.pos < this.len) {
          const d = this.raw.charCodeAt(this.pos);
          if (d >= 0x30 && d <= 0x39) {
            this.pos++;
          } else {
            break;
          }
        }
        if (this.pos === expStart) {
          throw new SyntaxError(`Expoente vazio em número JSON na posição ${start}`);
        }
      }
    }

    return Number(this.raw.slice(start, this.pos));
  }
}

/**
 * Parser JSON estrito F0.1 (sem dependências externas).
 * Rejeita qualquer objeto JSON com chaves duplicadas em qualquer profundidade
 * antes de retornar o valor decodificado.
 */
export function parseStrictJsonF01(raw: string): unknown {
  if (typeof raw !== "string") {
    throw new SyntaxError("Entrada JSON inválida: esperado string");
  }
  return new StrictJsonParser(raw).parse();
}
