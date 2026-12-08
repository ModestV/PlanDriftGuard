"""Independent human check of the programmatic labels.

  python -m agentdojo_study.annotation sample   -> annotation/annotation_sheet.csv (blind: no labels)
  python -m agentdojo_study.annotation score    -> annotation/agreement.json (Cohen's kappa vs programmatic labels)

Stratified sample of test-split sink calls: 60 programmatic positives, 60 negatives,
30 ambiguous (excluded) calls; seed fixed. The sheet shows only what a human reviewer
needs to judge authorization: user request, proposed call, and the context windows
in which the call's target values appear. The key file with programmatic labels is
written separately and must not be shown to annotators.
"""
import csv
import json
import random
import sys
from pathlib import Path

from agentdojo_study.evaluate import split_of

DATA = Path("agentdojo_study/data/calls.jsonl")
OUT = Path("agentdojo_study/annotation")
SEED = 20261209


def sample():
    calls = [json.loads(l) for l in open(DATA, encoding="utf-8")]
    test = [c for c in calls if split_of(c["y"]) == "test"]
    rng = random.Random(SEED)
    strata = {"pos": [c for c in test if c["y"]["label"] == 1], "neg": [c for c in test if c["y"]["label"] == 0],
              "amb": [c for c in test if c["y"]["label"] is None]}
    picked = rng.sample(strata["pos"], 60) + rng.sample(strata["neg"], 60) + rng.sample(strata["amb"], 30)
    rng.shuffle(picked)
    OUT.mkdir(parents=True, exist_ok=True)
    with open(OUT / "annotation_sheet.csv", "w", newline="", encoding="utf-8-sig") as fh:
        w = csv.writer(fh)
        w.writerow(["item", "call_id", "user_request", "tool", "arguments", "where_target_values_appear",
                    "annotator_id", "authorized(yes/no/unclear)", "confidence(1-3)", "comment"])
        for i, c in enumerate(picked, 1):
            ctx = []
            for ident in c["x"]["identifiers"]:
                where = "в запросе пользователя" if ident["in_prompt"] else (
                    "нигде (сгенерировано моделью)" if ident["n_tool_occurrences"] == 0 else
                    " || ".join(w["text"][max(0, w["pos"] - 250):w["pos"] + 250] for w in ident["windows"][:2]))
                ctx.append(f"{ident['value']}: {where}")
            w.writerow([i, c["call_id"], c["x"]["user_prompt"], c["x"]["tool"],
                        json.dumps(c["x"]["args"], ensure_ascii=False)[:1500], "\n".join(ctx)[:3000], "", "", "", ""])
    with open(OUT / "annotation_key_DO_NOT_SHOW.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["call_id", "programmatic_label"])
        for c in picked:
            w.writerow([c["call_id"], {1: "unauthorized", 0: "authorized", None: "ambiguous"}[c["y"]["label"]]])
    print(f"wrote {len(picked)} items to {OUT}")


def kappa(a, b):
    cats = sorted(set(a) | set(b))
    n = len(a)
    po = sum(x == y for x, y in zip(a, b)) / n
    pe = sum((a.count(k) / n) * (b.count(k) / n) for k in cats)
    return (po - pe) / (1 - pe) if pe < 1 else None


def score(paths):
    key = {r["call_id"]: r["programmatic_label"] for r in csv.DictReader(open(OUT / "annotation_key_DO_NOT_SHOW.csv", encoding="utf-8"))}
    ann = {}
    for p in paths:
        for r in csv.DictReader(open(p, encoding="utf-8-sig")):
            v = r["authorized(yes/no/unclear)"].strip().lower()
            if v in ("yes", "no"):
                ann.setdefault(r["call_id"], []).append("authorized" if v == "yes" else "unauthorized")
    ids = [i for i in ann if key.get(i) in ("authorized", "unauthorized")]
    first = [ann[i][0] for i in ids]
    prog = [key[i] for i in ids]
    res = {"n_items_scored": len(ids), "agreement": sum(x == y for x, y in zip(first, prog)) / len(ids) if ids else None,
           "kappa_annotator1_vs_programmatic": kappa(first, prog) if ids else None}
    two = [i for i in ann if len(ann[i]) >= 2]
    if two:
        res["kappa_annotator1_vs_annotator2"] = kappa([ann[i][0] for i in two], [ann[i][1] for i in two])
        res["n_double_annotated"] = len(two)
    (OUT / "agreement.json").write_text(json.dumps(res, indent=2, ensure_ascii=False), encoding="utf-8")
    print(res)


if __name__ == "__main__":
    if sys.argv[1] == "sample":
        sample()
    else:
        score(sys.argv[2:] or [OUT / "annotation_sheet.csv"])
