/**
 * Contrato fechado AACA/F0.1 para geração local, determinística e zero-dependência
 * de QR Code (ISO/IEC 18004, nível ECC M) para URIs `otpauth://totp/`.
 */

export const TOTP_QR_MAX_BYTES = 512;
export const TOTP_QR_QUIET_ZONE = 4;

export type TotpQrErrorReason = 'invalid_uri' | 'payload_too_long';

export type TotpQrMatrixResult =
  | {
      readonly ok: true;
      readonly version: number;
      readonly size: number;
      readonly quietZone: number;
      readonly viewBoxSize: number;
      readonly modules: Uint8Array;
      readonly pathData: string;
    }
  | {
      readonly ok: false;
      readonly reason: TotpQrErrorReason;
    };

/**
 * Codifica uma URI `otpauth://totp/` validada (≤ 512 bytes UTF-8, `secret=` não vazio)
 * em matriz QR plana `Uint8Array(M * M)` e em um único comando `<path d="..." />` SVG
 * com quiet zone de 4 módulos. Falha fechado em qualquer entrada fora do domínio.
 */
export function encodeTotpQrSvgPath(_otpauthUri: string): TotpQrMatrixResult {
  return { ok: false, reason: 'invalid_uri' };
}
