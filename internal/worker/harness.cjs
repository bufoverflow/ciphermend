'use strict';

// Embedded by the supervisor. The same function runs in Node and in an
// isolated Chromium page. No expected outcome is passed to either runtime.
async function runTests({ plan, base }) {
  const runtime = typeof document === 'object' && globalThis.window === globalThis ? 'browser' : 'node';
  if (runtime !== plan.runtime) throw new Error('unexpected JavaScript runtime');
  const hash = await globalThis.crypto.subtle.digest('SHA-256', new Uint8Array());
  const hex = Array.from(new Uint8Array(hash), b => b.toString(16).padStart(2, '0')).join('');
  if (hex !== 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855') {
    throw new Error('Web Crypto unavailable');
  }
  if (plan.runtime === 'browser' && !globalThis.isSecureContext) {
    throw new Error('secure context unavailable');
  }

  const result = { runtime, count: 0, regression: '' };
  for (const path of plan.modules) {
    // A module-load error must never count as a regression.
    const mod = await import(new URL(path, base).href);
    const tests = Object.keys(mod).filter(name => /^Test[A-Z0-9_][A-Za-z0-9_]*$/.test(name));
    if (!tests.length) throw new Error('no named tests');
    for (const name of tests) {
      const regression = path === plan.path && name === plan.regression;
      if (typeof mod[name] !== 'function') throw new Error('invalid test export');
      let passed;
      try {
        const value = await mod[name]();
        // The generated typed oracle returns an explicit boolean. Neither
        // an exception nor a missing result establishes a digest mismatch.
        if (plan.digestSource && regression && typeof value !== 'boolean') {
          throw new Error('missing digest verdict');
        }
        passed = value !== false;
      } catch (error) {
        // A failed assertion may establish a baseline mismatch. Import,
        // syntax and runtime errors invalidate the run.
        if (plan.digestSource || !regression || !['Error', 'AssertionError'].includes(error?.name)) throw error;
        passed = false;
      }
      if (!passed && !regression) throw new Error('other test failed');
      if (regression) result.regression = passed ? 'pass' : 'fail';
      result.count++;
    }
  }
  return result;
}

const fs = require('node:fs');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const write = fs.writeSync.bind(fs, 1);
const encode = JSON.stringify;
let root = process.cwd();
const plan = JSON.parse(process.argv[2]);

// Bundle only in typed projects. Use controlled output names and keep the
// original regression identity independent of import resolution or tsconfig.
function bundleTests() {
  const { execFileSync } = require('node:child_process');
  const out = fs.mkdtempSync('/tmp/ciphermend-tests-');
  const regression = plan.path;
  const metadata = path.join(out, 'bundle.json');
  const args = [
    '--bundle', '--format=esm', '--platform=' + plan.runtime, '--target=es2022',
    '--outdir=' + out, '--out-extension:.js=.mjs', '--log-level=error'
  ];
  if (!fs.existsSync('tsconfig.json')) args.push('--jsx=automatic');
  if (plan.digestSource) args.push('--metafile=' + metadata);
  if (plan.runtime === 'node') {
    // CommonJS dependencies can require Node builtins inside the ESM bundle.
    args.push('--banner:js=import {createRequire as __cmRequire} from "node:module";const require=__cmRequire(import.meta.url);');
  }
  plan.modules = plan.modules.map((file, index) => {
    const entry = 'test-' + index;
    args.push(entry + '=./' + file);
    const modulePath = entry + '.mjs';
    if (plan.path === file) plan.path = modulePath;
    return modulePath;
  });
  execFileSync('/opt/harness/node_modules/@esbuild/linux-x64/bin/esbuild', args, { stdio: 'ignore' });
  if (plan.digestSource) {
    // Bundler resolution can vary by runtime and repository settings. A
    // sibling module with the same stem must never stand in for the patch.
    const { inputs } = JSON.parse(fs.readFileSync(metadata, 'utf8'));
    const imports = inputs[regression]?.imports;
    if (imports?.length !== 1 || imports[0].kind !== 'import-statement' ||
        imports[0].external || imports[0].path !== plan.digestSource || !inputs[plan.digestSource]) {
      throw new Error('unexpected digest regression import');
    }
  }
  root = out;
}

async function inBrowser() {
  const { chromium } = require('/opt/harness/node_modules/playwright-core');
  const browser = await chromium.launch({
    headless: true,
    executablePath: process.env.CHROMIUM_PATH || undefined,
    args: ['--disable-gpu', '--disable-dev-shm-usage', '--disable-background-networking']
  });
  try {
    const base = 'https://ciphermend.invalid/';
    const context = await browser.newContext({ serviceWorkers: 'block' });
    // Serve an in-memory secure origin. All requests terminate inside the
    // container. No web server, outbound connection or host mount is used.
    await context.route('**/*', async route => {
      const url = new URL(route.request().url());
      if (url.origin + '/' !== base) return route.abort();
      if (url.pathname === '/') {
        return route.fulfill({ contentType: 'text/html', body: '<!doctype html>' });
      }
      try {
        const file = fs.realpathSync(path.join(root, decodeURIComponent(url.pathname)));
        if (file.startsWith(root + '/') && /\.(js|mjs)$/.test(file) && fs.statSync(file).isFile()) {
          return route.fulfill({ contentType: 'text/javascript', path: file });
        }
      } catch {
        // Unknown resources must not fall back to a network request.
      }
      return route.abort();
    });
    const page = await context.newPage();
    let pageError = false;
    page.on('pageerror', () => { pageError = true; });
    await page.goto(base);
    const result = await page.evaluate(runTests, { plan, base });
    if (pageError) throw new Error('browser test error');
    return { ...result, toolchain: 'node' + process.versions.node + '+chromium' + browser.version() };
  } finally {
    await browser.close();
  }
}

async function main() {
  if (plan.typescript && plan.modules.length) bundleTests();
  if (plan.runtime === 'browser') return inBrowser();
  if (plan.runtime !== 'node') throw new Error('bad runtime');
  const toolchain = 'node' + process.versions.node;
  console.log = console.info = console.debug = () => {};
  const result = await runTests({ plan, base: pathToFileURL(root + '/').href });
  return { ...result, toolchain };
}

main().then(result => write(encode(result))).catch(() => { process.exitCode = 1; });
