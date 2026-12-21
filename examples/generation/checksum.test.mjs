import { checksum } from './checksum.mjs'
import { createHash } from 'node:crypto'

export function TestWholeBuffer() {
  const input = new Uint8Array([4, 8, 15, 16])
  return checksum(input) === createHash('sha384').update(input).digest('base64url')
}
