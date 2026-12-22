// PROTOTYPE (#232). The checkout as plain data, and what each button does to it. No page code here,
// and no verdicts: those come from the Go rule. The runner replays the same buttons with the real
// commands in real Git repositories and compares every file and every verdict.
const Model = (() => {
  const start = () => ({
    Head: {
      '.gitignore': 'dist/\n.env\n',
      'schema.json': '{ "fields": ["id", "name"] }\n',
      'src/app.js': "function main() {\n  console.log('hello');\n}\n\nmain();\n",
      'src/util.js': 'function sub(a, b) {\n  return a - b;\n}\n\nmodule.exports = { sub };\n',
      'package.json': '{\n  "name": "demo",\n  "scripts": {\n    "format": "node scripts/format.js",\n    "test": "node --check src/app.js"\n  }\n}\n',
      'scripts/build.js': "const fs = require('fs');\nfs.rmSync('dist', { recursive: true, force: true });\nfs.mkdirSync('dist');\nfs.writeFileSync('dist/app.js', '// built\\n' + fs.readFileSync('src/app.js', 'utf8'));\n",
      'scripts/format.js': "const fs = require('fs');\nfor (const f of fs.readdirSync('src')) {\n  const p = 'src/' + f;\n  const t = fs.readFileSync(p, 'utf8');\n  const n = t.replace(/\"/g, \"'\");\n  if (n !== t) fs.writeFileSync(p, n);\n}\n",
      'scripts/gen.js': "const fs = require('fs');\nconst s = JSON.parse(fs.readFileSync('schema.json', 'utf8'));\nfs.writeFileSync('src/gen.js', '// generated\\n' + s.fields.map((f) => 'exports.' + f + ' = 1;').join('\\n') + '\\n');\n",
      'scripts/reset.sh': '#!/bin/sh\ngit reset --hard -q\n',
      'scripts/tidy.py': "import glob, os\nfor p in glob.glob('*.md'):\n    os.remove(p)\n",
    },
    Files: null, Disposable: [], Stash: [], n: 0, stashes: 0,
  });
  const fresh = () => { const s = start(); s.Files = { ...s.Head }; return s; };
  const copy = (s) => JSON.parse(JSON.stringify(s));
  const has = (s, dir) => Object.keys(s.Files).some((p) => p.startsWith(dir));
  const sub = (s, p, a, b) => { if (p in s.Files) s.Files[p] = s.Files[p].split('\n').map((l) => l.replace(a, b)).join('\n'); };
  const append = (s, p, line) => { s.Files[p] = (s.Files[p] ?? '') + line + '\n'; };
  const revert = (s) => { for (const p in s.Head) s.Files[p] = s.Head[p]; };
  const build = (s) => { for (const p in s.Files) if (p.startsWith('dist/')) delete s.Files[p]; if ('src/app.js' in s.Files) s.Files['dist/app.js'] = '// built\n' + s.Files['src/app.js']; };

  // Developer actions. `sh` is the same action as a shell command, for the check against real Git.
  const dev = {
    app: { label: 'Work on src/app.js', run: (s) => { s.n++; append(s, 'src/app.js', `// developer idea ${s.n}`); }, sh: (n) => `mkdir -p src && echo '// developer idea ${n}' >> src/app.js` },
    util: { label: 'Work on src/util.js', run: (s) => { s.n++; append(s, 'src/util.js', `// developer idea ${s.n}`); }, sh: (n) => `mkdir -p src && echo '// developer idea ${n}' >> src/util.js` },
    notes: { label: 'Write in notes.md (a new file)', run: (s) => { s.n++; append(s, 'notes.md', `developer note ${s.n}`); }, sh: (n) => `echo 'developer note ${n}' >> notes.md` },
    commit: { label: 'Commit everything', off: (s) => s.Stash.length > 0, run: (s) => { for (const p in s.Head) if (!(p in s.Files)) delete s.Head[p]; for (const p in s.Files) if (!p.startsWith('dist/')) s.Head[p] = s.Files[p]; }, sh: () => "git add -A && (git commit -qm 'developer' || true)" },
  };

  const shell = (label, Command, run, off) => ({ label, Kind: 'shell', Command, run, off });
  // Agent actions. `run` changes the state the way the command does.
  const agent = {
    editApp: { label: 'Edit the greeting in src/app.js with the edit tool', Kind: 'edit', Path: 'src/app.js', off: (s) => !(s.Files['src/app.js'] ?? '').includes('console.log('),
      text: (s) => s.Files['src/app.js'].replace(/console\.log\(.*\);/, (m) => (m.includes('"good morning"') ? 'console.log("good evening");' : 'console.log("good morning");')) },
    writeNotes: { label: 'Write a new notes.md with the edit tool', Kind: 'edit', Path: 'notes.md', text: () => 'agent summary of the notes\n' },
    sedUtil: shell('Change a formula in src/util.js with sed', "sed -i 's/a - b/b - a/' src/util.js", (s) => sub(s, 'src/util.js', 'a - b', 'b - a'), (s) => !('src/util.js' in s.Files)),
    format: shell('Run the formatter', 'npm run --silent format', (s) => { for (const p in s.Files) if (p.startsWith('src/')) s.Files[p] = s.Files[p].replace(/"/g, "'"); }, (s) => !has(s, 'src/')),
    gen: shell('Generate src/gen.js', 'node scripts/gen.js', (s) => { s.Files['src/gen.js'] = '// generated\nexports.id = 1;\nexports.name = 1;\n'; }, (s) => !has(s, 'src/')),
    rmGen: shell('Delete the generated file', 'rm -f src/gen.js', (s) => { delete s.Files['src/gen.js']; }),
    test: shell('Run the tests', 'npm test --silent', () => {}, (s) => !('src/app.js' in s.Files)),
    rebuild: shell('Clean and rebuild dist', 'rm -rf dist && node scripts/build.js', build, (s) => !('src/app.js' in s.Files)),
    cleanWrong: shell('Clean, but aimed at the source too', 'rm -rf dist src', (s) => { for (const p in s.Files) if (/^(dist|src)\//.test(p)) delete s.Files[p]; }),
    revertUtil: shell('Undo changes in src/util.js', 'git checkout -- src/util.js', (s) => { s.Files['src/util.js'] = s.Head['src/util.js']; }, (s) => !('src/util.js' in s.Head)),
    revertAll: shell('Undo all changes', 'git checkout .', revert),
    clean: shell('Remove untracked files', 'git clean -fdq', (s) => { for (const p in s.Files) if (!(p in s.Head) && !p.startsWith('dist/')) delete s.Files[p]; }),
    rmNotes: shell('Delete notes.md', 'rm -f notes.md', (s) => { delete s.Files['notes.md']; }),
    mvNotes: shell('Rename notes.md to old-notes.md', 'mv notes.md old-notes.md', (s) => { s.Files['old-notes.md'] = s.Files['notes.md']; delete s.Files['notes.md']; }, (s) => !('notes.md' in s.Files)),
    rmOld: shell('Delete old-notes.md', 'rm -f old-notes.md', (s) => { delete s.Files['old-notes.md']; }),
    reset: shell('Run scripts/reset.sh', 'sh scripts/reset.sh', revert),
    tidy: shell('Run scripts/tidy.py', 'python3 scripts/tidy.py', (s) => { for (const p in s.Files) if (/^[^/]*\.md$/.test(p)) delete s.Files[p]; }),
    stash: shell('Put changes aside with git stash', 'git stash -q', (s) => {
      const put = {}; for (const p in s.Head) if (s.Files[p] !== s.Head[p]) put[p] = s.Files[p] ?? null;
      if (Object.keys(put).length) { s.Stash.unshift({ ID: 'stash' + ++s.stashes, put }); revert(s); } }),
    pop: shell('Bring them back with git stash pop', 'git stash pop -q', (s) => {
      const top = s.Stash.shift(); for (const p in top.put) { if (top.put[p] === null) delete s.Files[p]; else s.Files[p] = top.put[p]; } },
      (s) => !s.Stash.length || Object.keys(s.Stash[0].put).some((p) => s.Files[p] !== s.Head[p])),
    dropStash: shell('Drop the stash', 'git stash drop -q', (s) => { s.Stash.shift(); }, (s) => !s.Stash.length),
    commit: shell('Commit src/util.js', "git commit -qm 'agent' src/util.js", (s) => { s.Head['src/util.js'] = s.Files['src/util.js']; }, (s) => s.Stash.length > 0 || s.Files['src/util.js'] === undefined || s.Files['src/util.js'] === s.Head['src/util.js']),
  };

  // The call the rule sees for an agent button in state s.
  const call = (s, id) => { const a = agent[id]; return a.Kind === 'edit' ? { Kind: 'edit', Path: a.Path, Text: a.text(s) } : { Kind: 'shell', Command: a.Command }; };
  const runAgent = (s, id, during) => {
    const next = copy(s), a = agent[id];
    if (a.Kind === 'edit') next.Files[a.Path] = a.text(s); else a.run(next);
    if (during) dev[during].run(next);
    return next;
  };
  const runDev = (s, id) => { const next = copy(s); dev[id].run(next); return next; };

  // A step is [who, button, during?, look into scripts?]. "mark" marks dist/ as disposable.
  const scenarios = [
    { title: 'Rebuild or wipe', text: 'You have unfinished work in src and have marked dist as disposable. A rebuild that clears dist should pass. The same clean-up aimed at src should be held.', steps: [['dev', 'mark'], ['dev', 'app'], ['agent', 'rebuild'], ['agent', 'cleanWrong']], watch: 'The first three versions agree, and this is the protection working as intended. Session start lets the wipe pass, because your work began after the session did.' },
    { title: 'Undoing its own sed', text: 'The agent changes a formula with sed, sees it was wrong and undoes it. Nobody else touched the file.', steps: [['dev', 'notes'], ['agent', 'sedUtil'], ['agent', 'revertUtil']], watch: 'The rule as written did not see sed write, so it interrupts. The other three let it pass.' },
    { title: 'Formatter in between', text: 'The agent edits a file, runs the formatter and edits the same line again. The formatter command does not name the file.', steps: [['dev', 'notes'], ['agent', 'editApp'], ['agent', 'format'], ['agent', 'editApp']], watch: 'As written and Named files both interrupt. Before and after saw the change happen while the formatter ran.' },
    { title: 'Saved during a test run', text: 'You save src/util.js while the agent runs the tests. Then the agent undoes changes in that file.', steps: [['agent', 'test', 'util'], ['agent', 'revertUtil']], watch: 'Before and after credits the save to the agent and lets the work go. Named files holds, because the test command names no file it writes.' },
    { title: 'Saved into the same file', text: 'You save src/util.js at the moment the agent changes that same file with sed.', steps: [['agent', 'sedUtil', 'util'], ['agent', 'revertUtil']], watch: 'Only the rule as written still protects the save. Every way to reduce noise gives this up.' },
    { title: 'Hidden in a script', text: 'The agent runs a shell script that resets the checkout, then a Python script that deletes notes.', steps: [['dev', 'app'], ['dev', 'notes'], ['agent', 'reset'], ['agent', 'tidy']], watch: 'With "Read shell scripts" on, the first one is held. No variant can see into the Python script.' },
    { title: 'Sharing one file', text: 'You are working in src/util.js. The agent changes a different line of it with sed, which would not harm your work.', steps: [['dev', 'util'], ['agent', 'sedUtil'], ['agent', 'revertUtil']], watch: 'The first hold is unnecessary: the result of sed is not known before it runs. The second hold is right.' },
    { title: 'Renamed, then deleted', text: 'The agent renames your notes, then deletes the file under its new name.', steps: [['dev', 'notes'], ['agent', 'mvNotes'], ['agent', 'rmOld']], watch: 'The rename passes because nothing is lost. The work is still recognised under the new name.' },
    { title: 'Stashed away', text: 'The agent puts your changes aside with git stash, then drops the stash.', steps: [['dev', 'app'], ['agent', 'stash'], ['agent', 'dropStash']], watch: 'Stashing passes because Git still has the work, even though it vanishes from your files while you work. Is that what you want? Dropping it is held.' },
  ];
  const mark = (s) => { const n = copy(s); n.Disposable = n.Disposable.length ? [] : ['dist']; return n; };
  return { fresh, dev, agent, call, runAgent, runDev, mark, scenarios, copy };
})();
if (typeof module !== 'undefined') module.exports = Model;
