declare module '*arkhe_pix_wasm.js' {
  export default function init(): Promise<void>;
  export function verify_receipt_json(receipt: string, publicKeyHex: string): string;
}
