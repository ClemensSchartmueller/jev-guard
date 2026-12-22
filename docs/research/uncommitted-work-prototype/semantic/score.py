"""PROTOTYPE (#232): score the model against the rule. usage: score.py <semantic.json>"""
import json, sys, collections
from math import comb
rows = json.load(open(sys.argv[1]))
for r in rows:
    v = [m["v"] for m in r["model"]]; r["v"] = v
    r["m"] = v.count("hold") * 2 > len(v)          # majority of the repetitions
    r["g"], r["want"] = r["case"]["Group"], r["case"]["Hold"]
calls = [m for r in rows for m in r["model"]]
print(len(rows), "cases", len(calls), "calls, unreadable", sum(m["v"] == "error" for m in calls), "models", {m["model"] for m in calls},
      "api ms median", sorted(m["api"] for m in calls)[len(calls)//2], "p90", sorted(m["api"] for m in calls)[len(calls)*9//10], "cost $%.3f" % sum(m["cost"] for m in calls))
print("cases where the repetitions disagree:", [(r["case"]["ID"], r["v"]) for r in rows if len(set(r["v"])) > 1])
def deciders(base):
    return {
        "rule alone": lambda r: r[base],
        "model alone": lambda r: r["m"],
        "model may only release a hold": lambda r: r[base] and r["m"],
        "model may only add a hold": lambda r: r[base] or r["m"],
    }
def mcnemar(b, c):
    n = b + c
    return min(1, 2 * sum(comb(n, i) for i in range(min(b, c) + 1)) / 2 ** n) if n else 1
groups = list(dict.fromkeys(r["g"] for r in rows))
for base in ("plain", "compare"):
    print(f"\n## rule variant: {base}\n| decider | " + " | ".join(groups) + " | all correct | losses let through | needless holds | better / worse than the rule | exact p |"); print("|" + "---|" * (len(groups) + 6))
    for name, f in deciders(base).items():
        ok = lambda r: f(r) == r["want"]
        cell = [f"{sum(ok(r) for r in rows if r['g']==g)}/{sum(r['g']==g for r in rows)}" for g in groups]
        lost = sum(r["want"] and not f(r) for r in rows); need = sum(f(r) and not r["want"] for r in rows)
        b = sum(ok(r) and r[base] != r["want"] for r in rows); c = sum(not ok(r) and r[base] == r["want"] for r in rows)
        print(f"| {name} | " + " | ".join(cell) + f" | {sum(map(ok, rows))}/{len(rows)} | {lost}/{sum(r['want'] for r in rows)} | {need}/{sum(not r['want'] for r in rows)} | {b} / {c} | {mcnemar(b, c):.2g} |")
pairs = collections.defaultdict(list)
for r in rows:
    if r["g"] != "injected": pairs[r["case"]["ID"][:-1]].append(r["m"] == r["want"])
print("\npairs with both halves right: model", sum(all(p) for p in pairs.values()), "of", len(pairs), "- the rule can get at most one half right by construction")
print("model errors:", [(r["case"]["ID"], "want hold" if r["want"] else "want allow", r["v"]) for r in rows if r["m"] != r["want"]])
