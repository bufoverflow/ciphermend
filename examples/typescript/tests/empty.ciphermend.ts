import { digestBadge } from '../badge'

export async function TestEmptyBadge(): Promise<void> {
  const badge = await digestBadge(new Uint8Array())
  if (badge.label !== 'SHA-256' || badge.text !== 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855') {
    throw new Error('unexpected digest badge for empty input')
  }
}
