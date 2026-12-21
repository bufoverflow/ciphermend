// Runs alone in a fresh offline container with no repository files or secrets.
const { generateKeyPairSync, sign, verify } = require('node:crypto')
const target = process.argv[2]
const { privateKey, publicKey } = generateKeyPairSync('ec', {namedCurve: 'prime256v1'})
const slh = generateKeyPairSync(target.toLowerCase())
const payload = Buffer.alloc(1024, 0x41)
const v2 = Buffer.concat([Buffer.from('artifact-v2\0ES256+' + target + '\0'), payload])
const ecSign = m => sign('sha256', m, {key: privateKey, dsaEncoding: 'ieee-p1363'})
const ecVerify = (m, s) => verify('sha256', m, {key: publicKey, dsaEncoding: 'ieee-p1363'}, s)
const slhSign = () => sign(null, v2, slh.privateKey)
const slhVerify = s => verify(null, v2, slh.publicKey, s)
const base = ecSign(payload)
const legacy = ecSign(v2)
const modern = slhSign()
if (!ecVerify(payload, base) || !ecVerify(v2, legacy) || !slhVerify(modern)) throw Error('verification failed')

function sample(operation) {
  const cpu = process.cpuUsage()
  const start = process.hrtime.bigint()
  if (!operation()) throw Error('operation failed')
  const ns = Number(process.hrtime.bigint() - start)
  const {user, system} = process.cpuUsage(cpu)
  return {latency_ns: ns, cpu_us: user + system}
}
function measure(fn) {
  return Array.from({length: 3}, () => sample(fn))
}
const output = {
  target, toolchain: 'node' + process.versions.node,
  before_bytes: base.length, after_bytes: modern.length,
  before_public_der: publicKey.export({format: 'der', type: 'spki'}).length,
  after_public_der: slh.publicKey.export({format: 'der', type: 'spki'}).length,
  before_sign: measure(() => ecSign(payload)), before_verify: measure(() => ecVerify(payload, base)),
  after_sign: measure(slhSign), after_verify: measure(() => slhVerify(modern)),
  dual_sign: measure(() => [ecSign(v2), slhSign()]),
  dual_verify: measure(() => ecVerify(v2, legacy) && slhVerify(modern))
}
process.stdout.write(JSON.stringify(output))
