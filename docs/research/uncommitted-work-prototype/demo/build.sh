#!/usr/bin/env bash
# PROTOTYPE (#232): put the page, the model and the compiled rule into one file.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
GOOS=js GOARCH=wasm go build -trimpath -ldflags='-s -w -buildid=' -o "$tmp/rule.wasm" ./wasm
gzip -9nc "$tmp/rule.wasm" | base64 -w 0 > "$tmp/rule.txt"
node - "$(go env GOROOT)/lib/wasm/wasm_exec.js" "$tmp/rule.txt" <<'JS'
const fs = require('fs'), read = (f) => fs.readFileSync(f, 'utf8');
const page = read('page.html').replace('/*WASM_EXEC*/', () => read(process.argv[2]).replace(/<\/script/g, '<\\/script')).replace('/*MODEL*/', () => read('model.js')).replace('/*RULE*/', () => read(process.argv[3]));
fs.writeFileSync('../demo.html', page);
JS
ls -l ../demo.html
