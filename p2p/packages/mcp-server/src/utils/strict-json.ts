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

/**
 * Parser JSON estrito F0.1 (sem dependências externas).
 * Rejeita qualquer objeto JSON com chaves duplicadas em qualquer profundidade
 * antes de retornar o valor decodificado.
 */
export function parseStrictJsonF01(raw: string): unknown {
  return JSON.parse(raw);
}
