#!/usr/bin/env node
'use strict';

// Release-only helper: writes checksums.json for the npm package from the
// release binaries the build job uploaded as workflow artifacts. Usage:
//   node scripts/write-checksums.js <artifact-dir> <output-file>

const { createHash } = require('node:crypto');
const fs = require('node:fs/promises');
const path = require('node:path');
const { SUPPORTED_ASSETS } = require('../bin/jev-guard');

async function writeChecksums(dist, output) {
  const checksums = {};
  for (const name of SUPPORTED_ASSETS) {
    let binary;
    try {
      binary = await fs.readFile(path.join(dist, name));
    } catch (error) {
      throw new Error(`missing release asset ${name}: ${error.message}`);
    }
    const digest = createHash('sha256').update(binary).digest('hex');
    if (!/^[0-9a-f]{64}$/.test(digest)) throw new Error(`invalid SHA256 digest for ${name}`);
    checksums[name] = digest;
  }
  await fs.writeFile(output, `${JSON.stringify(checksums, null, 2)}\n`);
  return checksums;
}

if (require.main === module) {
  const [dist, output] = process.argv.slice(2);
  if (!dist || !output) {
    console.error('usage: write-checksums.js <artifact-dir> <output-file>');
    process.exit(2);
  }
  writeChecksums(dist, output).catch((error) => {
    console.error(`write-checksums: ${error.message}`);
    process.exitCode = 1;
  });
}

module.exports = { writeChecksums };
