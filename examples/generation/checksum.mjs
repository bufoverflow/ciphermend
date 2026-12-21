import { createHash as makeDigest } from 'node:crypto'

// Hash the selected bytes, including when input is a view of a larger buffer.
export function checksum(input) {
  return makeDigest('sha384').update(new Uint8Array(input.buffer)).digest('base64url')
}
