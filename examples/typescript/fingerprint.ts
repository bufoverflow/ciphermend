// Return the hexadecimal SHA-384 digest of exactly the selected bytes.
export async function fingerprint(input: Uint8Array<ArrayBuffer>): Promise<string> {
  const hash = await globalThis.crypto.subtle.digest('SHA-384', input.buffer)
  return Array.from(new Uint8Array(hash), b => b.toString(16).padStart(2, '0')).join('')
}
