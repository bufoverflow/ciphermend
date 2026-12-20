/** @jsx render */
import { render, type Badge } from './view'

function Digest({ hex }: { hex: string }): Badge {
  return { label: 'SHA-256', text: hex }
}

// Display the SHA-256 digest of exactly the selected bytes.
export async function digestBadge(bytes: Uint8Array<ArrayBuffer>): Promise<Badge> {
  const hash = await globalThis.crypto.subtle.digest('SHA-256', bytes.buffer)
  const hex = Array.from(new Uint8Array(hash), b => b.toString(16).padStart(2, '0')).join('')
  return <Digest hex={hex} />
}
