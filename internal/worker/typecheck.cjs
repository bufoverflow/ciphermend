'use strict';

// Run in a fresh offline container without any project code in this process.
// The compiler and bundler come only from the approved, read-only image.
const { execFileSync } = require('node:child_process');
const path = require('node:path');
const ts = require('/opt/harness/node_modules/typescript');
const plan = JSON.parse(process.argv[2]);
const root = process.cwd();
const config = path.join(root, 'tsconfig.json');

function check() {
  const hasConfig = ts.sys.fileExists(config);
  const raw = hasConfig ? ts.readConfigFile(config, ts.sys.readFile) : {
    config: {
      compilerOptions: {
        strict: true, target: 'ES2022', module: 'ESNext', moduleResolution: 'Bundler',
        jsx: 'react-jsx', allowImportingTsExtensions: true, skipLibCheck: true
      }
    }
  };
  if (raw.error) throw new Error('invalid config');
  const parsed = ts.parseJsonConfigFileContent(raw.config, ts.sys, root,
    { noCheck: false, noEmit: true }, hasConfig ? config : undefined);
  if (parsed.errors.length || parsed.projectReferences?.length) throw new Error('unsupported project');
  const options = parsed.options;
  if (plan.node && !options.typeRoots && !ts.sys.directoryExists('node_modules/@types/node')) {
    options.typeRoots = [path.join(root, 'node_modules/@types'), '/opt/harness/node_modules/@types'];
  }
  if (!hasConfig && plan.node) options.types = ['node'];
  // Ignore project emit settings and plugins. Always request semantic diagnostics.
  Object.assign(options, { noCheck: false, noEmit: true, plugins: [], traceResolution: false });
  const roots = new Set(parsed.fileNames);
  for (const file of plan.files) roots.add(path.resolve(root, file));
  if (![...roots].some(file => /\.(?:[cm]?ts|tsx)$/.test(file) && !/\.d\.[cm]?tsx?$/.test(file))) {
    throw new Error('no TypeScript inputs');
  }
  const program = ts.createProgram({ rootNames: [...roots], options });
  if (ts.getPreEmitDiagnostics(program).some(d => d.category === ts.DiagnosticCategory.Error)) {
    throw new Error('type check failed');
  }
  if (plan.digestSource) {
    // The compiler may resolve an extensionless import differently from
    // either runtime (for example with tsconfig moduleSuffixes).
    const test = program.getSourceFile(path.resolve(root, plan.testPath));
    const subject = program.getSourceFile(path.resolve(root, plan.digestSource));
    const imports = test.statements.filter(ts.isImportDeclaration);
    if (!subject || imports.length !== 1 ||
        !program.getTypeChecker().getSymbolAtLocation(imports[0].moduleSpecifier)?.declarations?.includes(subject)) {
      throw new Error('unexpected digest regression type binding');
    }
  }
  const version = execFileSync('/opt/harness/node_modules/@esbuild/linux-x64/bin/esbuild', ['--version'], { encoding: 'utf8' }).trim();
  process.stdout.write('+typescript' + ts.version + '+esbuild' + version);
}

try { check(); } catch { process.exitCode = 1; }
