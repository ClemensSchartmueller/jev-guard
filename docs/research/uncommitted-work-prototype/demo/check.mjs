// PROTOTYPE (#232): press the buttons of the finished demo.html without a browser and print every
// state and verdict. The runner then repeats the same presses with real commands and compares.
// usage: node check.mjs demo.html [random sequences] > presses.json
import { readFileSync } from 'node:fs';
import { gunzipSync } from 'node:zlib';
const html = readFileSync(process.argv[2], 'utf8'), part = (id) => new RegExp(`<script[^>]*id="${id}">([\\s\\S]*?)</script>`).exec(html)[1];
(0, eval)(part('wasm-exec'));
const M = (0, eval)(part('model').replace('const Model =', 'globalThis.Model =').replace(/if \(typeof module.*$/m, '') + ';Model');
const go = new Go(); go.run((await WebAssembly.instantiate(gunzipSync(Buffer.from(part('rule'), 'base64')), go.importObject)).instance);
let seed = 232; const rnd = (n) => { seed = (seed * 1103515245 + 12345) % 2147483648; return Math.floor((seed / 2147483648) * n); };
const J = JSON.stringify, out = [];
const play = (title, steps) => {
  let s = M.fresh(), rec = []; uwpStart(J(s));
  for (let i = 0; i < steps.length || steps.random > rec.length; i++) {
    let st = steps[i];
    if (!st) {
      if (rnd(3) === 0) { const k = [...Object.keys(M.dev).filter((k) => !M.dev[k].off?.(s)), 'mark']; st = ['dev', k[rnd(k.length)]]; }
      else { const k = Object.keys(M.agent).filter((k) => !M.agent[k].off?.(s)); st = ['agent', k[rnd(k.length)]]; if (M.agent[st[1]].Kind === 'shell' && !/^(rebuild|pop|stash|commit)$/.test(st[1]) && rnd(4) === 0) st.push(['util', 'app', 'notes'][rnd(3)]); }
    }
    const [who, id, during] = st, r = { who, id, n: s.n + 1 };
    if (id === 'mark') { s = M.mark(s); r.disposable = s.Disposable; }
    else if (who === 'dev') { s = M.runDev(s, id); r.sh = M.dev[id].sh(r.n); }
    else {
      r.call = M.call(s, id); if (during) r.during = M.dev[during].sh(r.n);
      const brief = (x) => Object.fromEntries(Object.entries(JSON.parse(x)).map(([k, v]) => [k, v.Hold]));
      r.verdicts = brief(uwpDecide(J(s), J(r.call), false)); r.inside = brief(uwpDecide(J(s), J(r.call), true));
      const next = M.runAgent(s, id, during); uwpObserve(J(s), J(next), J(r.call)); s = next;
    }
    r.files = s.Files; rec.push(r);
  }
  out.push({ title, start: M.fresh().Head, steps: rec });
};
for (const t of M.scenarios) play(t.title, t.steps);
for (let i = 0; i < +(process.argv[3] ?? 40); i++) play('random ' + i, Object.assign([], { random: 12 }));
console.log(J(out)); process.exit(0);
