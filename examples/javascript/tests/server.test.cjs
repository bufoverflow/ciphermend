const assert = require('node:assert/strict')
const test = require('node:test')
const { contentId } = require('../server.cjs')

test('server and client agree on a complete array', async () => {
  const { digestHex } = await import('../digest.mjs')
  const bytes = new TextEncoder().encode('abc')
  assert.equal(await digestHex(bytes), contentId(bytes))
})
