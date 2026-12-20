// Contract for the browser and Node clients: accept a Uint8Array view and
// return the lowercase SHA-256 digest of exactly the bytes in that view.
export async function digestHex(bytes) {
  const raw = await globalThis.crypto.subtle.digest({ name: 'SHA-256' }, bytes.buffer)
  return Array.from(new Uint8Array(raw), b => b.toString(16).padStart(2, '0')).join('')
}
