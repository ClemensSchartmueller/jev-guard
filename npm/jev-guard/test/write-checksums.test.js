'use strict';

const assert = require('node:assert/strict');
const { execFile } = require('node:child_process');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { promisify } = require('node:util');

const SCRIPT = path.join(__dirname, '..', 'scripts', 'write-checksums.js');
const ASSETS = [
  'jev-guard-darwin-amd64',
  'jev-guard-darwin-arm64',
  'jev-guard-linux-amd64',
  'jev-guard-linux-arm64',
  'jev-guard-windows-amd64.exe',
];

async function artifacts(t, names) {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), 'jev-guard-artifacts-'));
  t.after(() => fs.rm(dir, { recursive: true, force: true }));
  for (const name of names) await fs.writeFile(path.join(dir, name), 'abc');
  return dir;
}

function run(dist, output) {
  return promisify(execFile)(process.execPath, [SCRIPT, dist, output]);
}

test('writes a digest for every supported release asset', async (t) => {
  const dist = await artifacts(t, [...ASSETS, 'checksums.txt']);
  const output = path.join(dist, 'checksums.json');
  await run(dist, output);
  // SHA-256 of "abc" (FIPS 180-2 test vector).
  const abc = 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad';
  assert.deepEqual(JSON.parse(await fs.readFile(output, 'utf8')), Object.fromEntries(ASSETS.map((name) => [name, abc])));
});

test('refuses to write checksums.json when a supported asset is missing', async (t) => {
  const dist = await artifacts(t, ASSETS.slice(1));
  const output = path.join(dist, 'checksums.json');
  await assert.rejects(run(dist, output), /jev-guard-darwin-amd64/);
  await assert.rejects(fs.access(output), { code: 'ENOENT' });
});
