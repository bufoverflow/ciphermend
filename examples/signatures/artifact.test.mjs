import { generateKeyPairSync, sign } from 'node:crypto'
import { verifyLegacyArtifact } from './artifact.mjs'

export function TestLegacyArtifact() {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' })
  const payload = Buffer.from('object 1')
  const signature = sign('sha256', payload, {key: privateKey, dsaEncoding: 'ieee-p1363'})
  return verifyLegacyArtifact(payload, signature, publicKey) &&
    !verifyLegacyArtifact(Buffer.from('object 2'), signature, publicKey)
}
