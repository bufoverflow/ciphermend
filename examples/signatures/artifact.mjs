import { verify } from 'node:crypto'

// The caller supplies the issuer's trusted P-256 public key.
export function verifyLegacyArtifact(payload, signature, key) {
  return key.type === 'public' && key.asymmetricKeyType === 'ec' &&
    key.asymmetricKeyDetails.namedCurve === 'prime256v1' &&
    verify('sha256', payload, {key, dsaEncoding: 'ieee-p1363'}, signature)
}
