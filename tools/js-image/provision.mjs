// The build fetches only explicit public archive pins. Online and offline
// installs share this npm version and the same content-addressed cache.
import { execFileSync } from 'node:child_process'
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs'

const archives = JSON.parse(readFileSync('packages.json', 'utf8'))
function install(dir, rows, cache, offline = false) {
  mkdirSync(dir, { recursive: true })
  const dependencies = {}
  const packages = { '': { name: 'image-input', version: '1.0.0', dependencies } }
  for (const { name, version, dist } of rows) {
    if (!/^(?:@[a-z0-9][a-z0-9._-]*\/)?[a-z0-9][a-z0-9._-]*$/.test(name) ||
        !/^\d+\.\d+\.\d+(?:-[a-zA-Z0-9.-]+)?$/.test(version) ||
        !/^sha512-[A-Za-z0-9+/]{86}==$/.test(dist.integrity) ||
        dist.tarball !== 'https://registry.npmjs.org/' + name + '/-/' + name.split('/').at(-1) + '-' + version + '.tgz') {
      throw new Error('Expected an exact public registry URL, version and SHA-512 pin')
    }
    dependencies[name] = version
    packages['node_modules/' + name] = { version, resolved: dist.tarball, integrity: dist.integrity }
  }
  const meta = { name: 'image-input', version: '1.0.0' }
  writeFileSync(dir + '/package.json', JSON.stringify({ ...meta, dependencies }))
  writeFileSync(dir + '/package-lock.json', JSON.stringify({ ...meta, lockfileVersion: 3, requires: true, packages }))
  execFileSync('npm', ['ci', '--ignore-scripts', '--no-audit', '--no-fund', '--cache', cache,
    ...(offline ? ['--offline'] : [])], { cwd: dir, stdio: 'inherit' })
}
install('/opt/harness', [{
  name: 'playwright-core', version: '1.66.0',
  dist: {
    tarball: 'https://registry.npmjs.org/playwright-core/-/playwright-core-1.66.0.tgz',
    integrity: 'sha512-VjAtmvoI0E5oNYeas7l4sVNybr2Q0fW67YLQGdXQgYvG4YV2DivtSDRaKnVuJuRYhqE6lBs/Mbq7B0FELupSjA=='
  }
}], '/tmp/toolcache')
mkdirSync('/opt/npm-cache', { recursive: true })
for (const archive of archives) {
  install('/tmp/seed', [archive], '/opt/npm-cache')
  install('/tmp/check', [archive], '/opt/npm-cache', true)
}
