// Runs alone in a fresh offline container with no repository code or data.
const { createHash } = require('node:crypto')
const [algorithm, encoding, copyFlag] = process.argv.slice(2)
if (!['sha256', 'sha384', 'sha512'].includes(algorithm) ||
    !['hex', 'base64', 'base64url'].includes(encoding) ||
    !['true', 'false'].includes(copyFlag)) throw Error('invalid digest benchmark')

const copy = copyFlag === 'true'
const digest = bytes => createHash(algorithm).update(bytes).digest(encoding)
const output = {algorithm, encoding, copy, toolchain: 'node' + process.versions.node, cases: []}

function sample(operation, batch) {
  const cpu = process.cpuUsage()
  const start = process.hrtime.bigint()
  for (let i = 0; i < batch; i++) operation()
  const ns = Number(process.hrtime.bigint() - start)
  const {user, system} = process.cpuUsage(cpu)
  return {latency_ns: ns, cpu_us: user + system}
}

for (const [size, batch] of [[1024, 1024], [1024 * 1024, 8]]) {
  const backing = new Uint8Array(size * 2)
  const view = backing.subarray(size / 2, size / 2 + size)
  view.fill(0x41)
  const original = () => digest(new Uint8Array(view.buffer))
  const selected = copy ? () => digest(new Uint8Array(view)) : () => digest(view)
  const before = original()
  const after = selected()
  if (before !== digest(backing) || after !== digest(Buffer.alloc(size, 0x41))) {
    throw Error('incorrect benchmark input')
  }
  output.before_bytes = Buffer.byteLength(before)
  output.after_bytes = Buffer.byteLength(after)
  const result = {view_bytes: view.byteLength, backing_bytes: view.buffer.byteLength, batch, before: [], after: []}
  sample(original, batch)
  sample(selected, batch)
  for (let i = 0; i < 3; i++) {
    // Alternate order to reduce bias from warming up the runtime.
    if (i % 2 === 0) result.before.push(sample(original, batch))
    result.after.push(sample(selected, batch))
    if (i % 2 !== 0) result.before.push(sample(original, batch))
  }
  output.cases.push(result)
}
process.stdout.write(JSON.stringify(output))
