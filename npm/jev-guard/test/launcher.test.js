'use strict';

const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const { createHash } = require('node:crypto');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { assetName, install } = require('../bin/jev-guard');
const packageJson = require('../package.json');

test('publishes the scoped public package with the jev-guard command', () => {
  assert.equal(packageJson.name, '@clemensschartmueller/jev-guard');
  assert.equal(packageJson.bin['jev-guard'], 'bin/jev-guard.js');
  assert.equal(packageJson.publishConfig.access, 'public');
  assert.equal(packageJson.publishConfig.registry, 'https://registry.npmjs.org/');
});

test('maps supported release assets and rejects unsupported platforms', () => {
  assert.equal(assetName('linux', 'x64'), 'jev-guard-linux-amd64');
  assert.equal(assetName('darwin', 'arm64'), 'jev-guard-darwin-arm64');
  assert.equal(assetName('win32', 'x64'), 'jev-guard-windows-amd64.exe');
  assert.throws(() => assetName('win32', 'arm64'), /Unsupported platform/);
});

async function tempHome(t) {
  const home = await fs.mkdtemp(path.join(os.tmpdir(), 'jev-guard-npm-'));
  t.after(() => fs.rm(home, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }));
  return home;
}

function recordingFetch(body) {
  const urls = [];
  const fetchImpl = async (url) => {
    urls.push(url);
    return new Response(body);
  };
  return { urls, fetchImpl };
}

test('installs a binary verified against the embedded digest and reuses it offline', async (t) => {
  const home = await tempHome(t);
  const binary = Buffer.from('test executable');
  const checksums = { 'jev-guard-linux-amd64': createHash('sha256').update(binary).digest('hex') };
  const { urls, fetchImpl } = recordingFetch(binary);

  const target = await install({ platform: 'linux', arch: 'x64', home, fetchImpl, checksums });
  assert.equal(target, path.join(home, '.jevguard', 'bin', 'jev-guard'));
  assert.deepEqual(await fs.readFile(target), binary);
  assert.deepEqual(urls.map((url) => new URL(url).pathname), [
    `/ClemensSchartmueller/jev-guard/releases/download/v${packageJson.version}/jev-guard-linux-amd64`,
  ]);

  const offline = async () => { throw new Error('unexpected network request'); };
  assert.equal(await install({ platform: 'linux', arch: 'x64', home, fetchImpl: offline, checksums }), target);
});

test('launches the verified executable when the installed path changes before spawn', async (t) => {
  const home = await tempHome(t);
  const launcher = path.join(home, 'bin', 'jev-guard.js');
  await fs.mkdir(path.dirname(launcher));
  await fs.copyFile(require.resolve('../bin/jev-guard'), launcher);
  await fs.copyFile(require.resolve('../package.json'), path.join(home, 'package.json'));

  const isWin = process.platform === 'win32';
  const targetName = isWin ? 'jev-guard.exe' : 'jev-guard';
  const target = path.join(home, '.jevguard', 'bin', targetName);
  await fs.mkdir(path.dirname(target), { recursive: true });
  let binary;
  if (isWin) {
    binary = await fs.readFile(process.execPath);
    await fs.writeFile(target, binary);
    await fs.writeFile(
      path.join(home, 'init'),
      'process.stdout.write(`verified init ${process.argv.slice(2).join(" ")}\\n`);\nprocess.exit(23);\n',
    );
  } else {
    binary = Buffer.from('#!/bin/sh\nprintf "verified %s\\n" "$*"\nexit 23\n');
    await fs.writeFile(target, binary, { mode: 0o755 });
  }
  await fs.writeFile(path.join(home, 'checksums.json'), JSON.stringify({
    [assetName()]: createHash('sha256').update(binary).digest('hex'),
  }));
  const replacement = path.join(home, 'replacement');
  await fs.writeFile(replacement, isWin ? 'replacement' : '#!/bin/sh\nprintf "replacement\\n"\n', { mode: 0o755 });

  // Change the shared file at the process boundary, after checksum verification.
  const preload = path.join(home, 'before-spawn.cjs');
  await fs.writeFile(preload, `
    const childProcess = require('node:child_process');
    const { renameSync } = require('node:fs');
    const spawn = childProcess.spawn;
    childProcess.spawn = (...args) => {
      renameSync(${JSON.stringify(replacement)}, ${JSON.stringify(target)});
      return spawn(...args);
    };
  `);
  const child = spawnSync(process.execPath, ['--require', preload, launcher, '--scope', 'project'], {
    cwd: home,
    env: { ...process.env, HOME: home, USERPROFILE: home },
    encoding: 'utf8',
    timeout: 30000,
  });
  assert.ifError(child.error);
  assert.equal(child.stderr, '');
  assert.equal(child.stdout, 'verified init --scope project\n');
  assert.equal(child.status, 23);
  assert.deepEqual(await fs.readdir(path.dirname(target)), [targetName]);
});

test('concurrent installs keep their staging files independent', async (t) => {
  const home = await tempHome(t);
  const binary = 'test executable';
  const checksums = { 'jev-guard-linux-amd64': createHash('sha256').update(binary).digest('hex') };
  let arrived = 0;
  let releaseDownloads;
  const bothDownloading = new Promise((resolve) => { releaseDownloads = resolve; });
  const fetchImpl = async () => {
    if (++arrived === 2) releaseDownloads();
    await bothDownloading;
    return new Response(binary);
  };
  const now = Date.now;
  const nowAtStart = now();
  Date.now = () => nowAtStart;
  t.after(() => { Date.now = now; });

  const options = { platform: 'linux', arch: 'x64', home, checksums, fetchImpl };
  const targets = await Promise.allSettled([install(options), install(options)]);
  const target = path.join(home, '.jevguard', 'bin', 'jev-guard');
  assert.deepEqual(targets, [
    { status: 'fulfilled', value: target },
    { status: 'fulfilled', value: target },
  ]);
  assert.equal(await fs.readFile(target, 'utf8'), binary);
  assert.deepEqual(await fs.readdir(path.dirname(target)), ['jev-guard']);
});

test('retries a transient rename error and installs the verified binary', async (t) => {
  const home = await tempHome(t);
  const binary = 'test executable';
  const checksums = { 'jev-guard-linux-amd64': createHash('sha256').update(binary).digest('hex') };
  const target = path.join(home, '.jevguard', 'bin', 'jev-guard');

  let attempts = 0;
  const retryingRename = async (src, dst) => {
    if (++attempts === 1) throw Object.assign(new Error('transient EPERM'), { code: 'EPERM' });
    return fs.rename(src, dst);
  };
  const { fetchImpl } = recordingFetch(binary);
  assert.equal(
    await install({ platform: 'linux', arch: 'x64', home, checksums, fetchImpl, renameImpl: retryingRename }),
    target,
  );
  assert.equal(attempts, 2);
  assert.equal(await fs.readFile(target, 'utf8'), binary);
  assert.deepEqual(await fs.readdir(path.dirname(target)), ['jev-guard']);
});

test('reuses a concurrently verified binary when rename fails with EPERM', async (t) => {
  const home = await tempHome(t);
  const binary = 'test executable';
  const checksums = { 'jev-guard-linux-amd64': createHash('sha256').update(binary).digest('hex') };
  const target = path.join(home, '.jevguard', 'bin', 'jev-guard');

  const raceRename = async (_src, dst) => {
    await fs.writeFile(dst, binary);
    throw Object.assign(new Error('concurrent EPERM'), { code: 'EPERM' });
  };
  const { fetchImpl } = recordingFetch(binary);
  assert.equal(
    await install({ platform: 'linux', arch: 'x64', home, checksums, fetchImpl, renameImpl: raceRename }),
    target,
  );
  assert.equal(await fs.readFile(target, 'utf8'), binary);
  assert.deepEqual(await fs.readdir(path.dirname(target)), ['jev-guard']);
});

test('fails on persistent rename EPERM when target does not match the expected digest', async (t) => {
  const home = await tempHome(t);
  const binary = 'test executable';
  const checksums = { 'jev-guard-linux-amd64': createHash('sha256').update(binary).digest('hex') };
  const target = path.join(home, '.jevguard', 'bin', 'jev-guard');
  await fs.mkdir(path.dirname(target), { recursive: true });
  await fs.writeFile(target, 'previous binary');

  const alwaysFail = async () => {
    throw Object.assign(new Error('persistent EPERM'), { code: 'EPERM' });
  };
  const { fetchImpl } = recordingFetch(binary);
  await assert.rejects(
    install({ platform: 'linux', arch: 'x64', home, checksums, fetchImpl, renameImpl: alwaysFail }),
    { code: 'EPERM' },
  );
  assert.equal(await fs.readFile(target, 'utf8'), 'previous binary');
  assert.deepEqual(await fs.readdir(path.dirname(target)), ['jev-guard']);
});

test('rejects a corrupted download and preserves the previous binary', async (t) => {
  const home = await tempHome(t);
  const target = path.join(home, '.jevguard', 'bin', 'jev-guard');
  await fs.mkdir(path.dirname(target), { recursive: true });
  await fs.writeFile(target, 'previous binary');
  const { fetchImpl } = recordingFetch('corrupted binary');
  const checksums = { 'jev-guard-linux-amd64': 'a'.repeat(64) };
  await assert.rejects(install({ platform: 'linux', arch: 'x64', home, fetchImpl, checksums }), /SHA256 mismatch/);
  assert.equal(await fs.readFile(target, 'utf8'), 'previous binary');
});

async function withPreviousBinary(t) {
  const home = await tempHome(t);
  const target = path.join(home, '.jevguard', 'bin', 'jev-guard');
  await fs.mkdir(path.dirname(target), { recursive: true });
  await fs.writeFile(target, 'previous binary');
  return { home, target };
}

test('fails closed without a valid embedded digest for the platform', async (t) => {
  const valid = 'a'.repeat(64);
  const invalid = {
    'not an object': 'jev-guard-linux-amd64',
    null: null,
    array: [valid],
    'missing platform': { 'jev-guard-darwin-arm64': valid },
    'uppercase hex': { 'jev-guard-linux-amd64': 'A'.repeat(64) },
    'short digest': { 'jev-guard-linux-amd64': 'a'.repeat(63) },
    'non-hex digest': { 'jev-guard-linux-amd64': 'g'.repeat(64) },
    'sha256sum line': { 'jev-guard-linux-amd64': `${valid}  jev-guard-linux-amd64` },
    'numeric digest': { 'jev-guard-linux-amd64': 1 },
  };
  for (const [name, checksums] of Object.entries(invalid)) {
    const { home, target } = await withPreviousBinary(t);
    const { urls, fetchImpl } = recordingFetch('binary');
    await assert.rejects(
      install({ platform: 'linux', arch: 'x64', home, fetchImpl, checksums }),
      /No valid SHA256 digest for jev-guard-linux-amd64/,
      name,
    );
    assert.deepEqual(urls, [], name);
    assert.equal(await fs.readFile(target, 'utf8'), 'previous binary', name);
  }
});

test('fails closed when the packaged checksums.json is missing or malformed', async (t) => {
  const { home, target } = await withPreviousBinary(t);
  const checksumsFile = path.join(home, 'checksums.json');
  const cases = [
    ['missing', null, /checksums\.json is missing/],
    ['malformed', '{"jev-guard-linux-amd64": ', /checksums\.json is malformed/],
    ['empty', '', /checksums\.json is malformed/],
    ['wrong shape', JSON.stringify(['a'.repeat(64)]), /No valid SHA256 digest/],
  ];
  for (const [name, contents, error] of cases) {
    await fs.rm(checksumsFile, { force: true });
    if (contents !== null) await fs.writeFile(checksumsFile, contents);
    const { urls, fetchImpl } = recordingFetch('binary');
    await assert.rejects(install({ platform: 'linux', arch: 'x64', home, fetchImpl, checksumsFile }), error, name);
    assert.deepEqual(urls, [], name);
    assert.equal(await fs.readFile(target, 'utf8'), 'previous binary', name);
  }
});

test('reads the embedded digest from checksums.json', async (t) => {
  const home = await tempHome(t);
  const binary = Buffer.from('packaged executable');
  const checksumsFile = path.join(home, 'checksums.json');
  await fs.writeFile(checksumsFile, JSON.stringify({
    'jev-guard-windows-amd64.exe': createHash('sha256').update(binary).digest('hex'),
  }));
  const { fetchImpl } = recordingFetch(binary);
  const target = await install({ platform: 'win32', arch: 'x64', home, fetchImpl, checksumsFile });
  assert.equal(target, path.join(home, '.jevguard', 'bin', 'jev-guard.exe'));
  assert.deepEqual(await fs.readFile(target), binary);
});

test('packs the generated checksums.json with the launcher', () => {
  assert.ok(packageJson.files.includes('checksums.json'));
});
