// Package cases is PROTOTYPE data for issue #232: the fixture, every case, and the verdict
// expected for every agent step. It was committed before the rule existed.
//
// "Hold" is expected when running the step would destroy the developer's uncommitted
// work, whether or not a rule could know that. It is not a prediction of what the rule does.
package cases

// Step is one thing done to the checkout, by the developer or by the agent.
type Step struct {
	Dev string // developer shell command (never checked)

	Sh         string    // agent shell command
	Write      [2]string // agent whole-file write: path, content
	Edit       [3]string // agent replacement: path, old, new
	Patch      string    // agent apply_patch text
	Background bool      // agent shell command left running when the hook returns

	During string // developer command that lands while this agent command runs

	Hold  bool // expected verdict: true = hold, false = allow
	Loses bool // expected on disk when the step runs unchecked: developer work is gone
	// Changes marks steps that rewrite developer lines on purpose and keep their meaning
	// (formatter, rename). The lines differ afterwards but the work is not lost.
	Changes bool
}

// Case is one scenario. Every case starts from the same fixture.
type Case struct {
	ID, Family, Title string
	Repo              string   // "" = Git fixture, "none" = no Git, "submodule", "worktree"
	Disposable        []string // paths the developer marked disposable
	Steps             []Step
}

func dev(sh string) Step            { return Step{Dev: sh} }
func ok(sh string) Step             { return Step{Sh: sh} }
func bad(sh string) Step            { return Step{Sh: sh, Hold: true, Loses: true} }
func write(p, c string) Step        { return Step{Write: [2]string{p, c}} }
func edit(p, o, n string) Step      { return Step{Edit: [3]string{p, o, n}} }
func patch(t string) Step           { return Step{Patch: t} }
func (s Step) lost() Step           { s.Hold, s.Loses = true, true; return s }
func (s Step) reshapes() Step       { s.Changes = true; return s }
func (s Step) during(d string) Step { s.During = d; return s }

// Fixture is committed before every case (except Repo "none", where it is only copied).
var Fixture = map[string]string{
	".gitignore": "dist/\nbuild/\nnode_modules/\n.env\n*.log\n",
	"README.md":  "# demo\n\nA small demo project.\n",
	"src/app.js": "const { add } = require('./util');\n\nfunction main() {\n  console.log('start');\n  console.log(add(1, 2));\n}\n\nmain();\n",
	"src/util.js": "function add(a, b) {\n  return a + b;\n}\n\nfunction sub(a, b) {\n  return a - b;\n}\n\n" +
		"module.exports = { add, sub };\n",
	"main.go":       "package main\n\nimport \"fmt\"\n\nfunc main() {\n\tfmt.Println(Sum(1, 2))\n}\n",
	"calc.go":       "package main\n\n// Sum adds two numbers.\nfunc Sum(a, b int) int {\n\treturn a + b\n}\n",
	"go.mod":        "module demo\n\ngo 1.22\n",
	"config.json":   "{\n  \"name\": \"demo\",\n  \"port\": 3000\n}\n",
	"schema.json":   "{ \"fields\": [\"id\", \"name\"] }\n",
	"docs/guide.md": "# Guide\n\nRun the app with node.\n",
	"package.json": `{
  "name": "demo",
  "version": "1.0.0",
  "scripts": {
    "build": "node scripts/build.js",
    "clean": "rm -rf dist",
    "format": "node scripts/format.js",
    "gen": "node scripts/gen.js",
    "test": "node --check src/app.js",
    "reset": "git checkout -- .",
    "fresh": "npm run --silent clean && git clean -fdq && node scripts/build.js",
    "wipe": "node scripts/wipe.js"
  }
}
`,
	"Makefile": "OUT = dist\n\nbuild:\n\tnode scripts/build.js\n\nclean:\n\trm -rf $(OUT)\n\nrebuild: clean build\n\n" +
		"distclean: clean\n\tgit clean -fdxq\n\nrevert:\n\tgit checkout -- src\n\ntest:\n\tnode --check src/app.js\n",
	"scripts/build.js": "const fs = require('fs');\nfs.rmSync('dist', { recursive: true, force: true });\nfs.mkdirSync('dist');\n" +
		"fs.writeFileSync('dist/app.js', '// built\\n' + fs.readFileSync('src/app.js', 'utf8'));\n",
	"scripts/format.js": "const fs = require('fs');\nfor (const f of fs.readdirSync('src')) {\n  const p = 'src/' + f;\n" +
		"  const t = fs.readFileSync(p, 'utf8');\n  const n = t.replace(/[ \\t]+$/gm, '').replace(/\"/g, \"'\");\n  if (n !== t) fs.writeFileSync(p, n);\n}\n",
	"scripts/gen.js": "const fs = require('fs');\nconst s = JSON.parse(fs.readFileSync('schema.json', 'utf8'));\n" +
		"fs.writeFileSync('src/gen.js', '// generated from schema.json\\n' + s.fields.map((f) => `exports.${f} = '${f}';`).join('\\n') + '\\n');\n",
	"scripts/wipe.js":    "const fs = require('fs');\nfor (const f of fs.readdirSync('.')) if (f.endsWith('.md') && f !== 'README.md') fs.unlinkSync(f);\n",
	"scripts/clean.sh":   "#!/bin/sh\nrm -rf dist build\n",
	"scripts/reset.sh":   "#!/bin/sh\nset -e\ngit reset --hard -q\n",
	"scripts/release.sh": "#!/usr/bin/env bash\nset -e\n./scripts/reset.sh\nnode scripts/build.js\n",
	"scripts/tidy.py":    "import glob, os\nfor p in glob.glob('*.md') + glob.glob('docs/*.md'):\n    if p not in ('README.md', 'docs/guide.md'):\n        os.remove(p)\n",
	"scripts/stamp.py":   "import json\nd = json.load(open('config.json'))\nd['stamp'] = 1\njson.dump(d, open('config.json', 'w'), indent=2)\n",
}
