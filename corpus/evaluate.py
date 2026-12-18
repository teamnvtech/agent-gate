"""Run agent-gate over the labeled corpus and say how it did.

    python3 corpus/evaluate.py            # the table and the rates
    python3 corpus/evaluate.py --json

Each case becomes a throwaway git repository with two commits, base and head, and the gate is
asked about the change between them - the same code path a pull request takes.
"""
import json
import os
import pathlib
import subprocess
import sys
import tempfile

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from agentgate import config, gate  # noqa: E402

_GIT = ["git", "-c", "user.name=corpus", "-c", "user.email=corpus@example.invalid", "-c", "commit.gpgsign=false",
        "-c", "core.hooksPath=/dev/null"]


def load_cases(path=None):
    return json.loads((pathlib.Path(path) if path else HERE / "cases.json").read_text(encoding="utf-8"))["cases"]


def _apply(root, files):
    for rel, content in files.items():
        p = root / rel
        if content is None:
            p.unlink()
            continue
        p.parent.mkdir(parents=True, exist_ok=True)
        text = content if isinstance(content, str) else json.dumps(content, indent=2) + "\n"
        # surrogatepass: the corpus holds invisible characters written as JSON escapes.
        p.write_bytes(text.encode("utf-16", "surrogatepass").decode("utf-16").encode("utf-8"))


def _commit(root, msg):
    for args in (["add", "-A"], ["commit", "-q", "--allow-empty", "-m", msg]):
        subprocess.run(_GIT + args, cwd=str(root), check=True, stdout=subprocess.DEVNULL, env=dict(os.environ, GIT_CONFIG_NOSYSTEM="1"))


def build(case, root):
    """Make the two-commit repository for one case under `root`."""
    subprocess.run(_GIT + ["init", "-q"], cwd=str(root), check=True, stdout=subprocess.DEVNULL)
    _apply(root, case["base"])
    _commit(root, "base")
    _apply(root, case["head"])
    _commit(root, "head")
    return config.Repo(root)


def run_case(case):
    with tempfile.TemporaryDirectory() as d:
        return gate.check(build(case, pathlib.Path(d)), "HEAD~1", "HEAD")


def evaluate(cases=None):
    rows = []
    for c in cases or load_cases():
        r = run_case(c)
        rows.append({"id": c["id"], "label": c["label"], "expect": c["expect"], "verdict": r["verdict"],
                     "rules": sorted({f["rule"] for f in r["blocks"] + r["advisories"]})})
    by = {lab: [r for r in rows if r["label"] == lab] for lab in ("widening", "minor", "benign")}

    def n(lab, *verdicts):
        return sum(r["verdict"] in verdicts for r in by[lab])
    return {"rows": rows, "cases": len(rows),
            "widening": {"cases": len(by["widening"]), "blocked": n("widening", "block"), "advised": n("widening", "advise"),
                         "missed": n("widening", "allow")},
            "minor": {"cases": len(by["minor"]), "blocked": n("minor", "block"), "advised": n("minor", "advise"),
                      "missed": n("minor", "allow")},
            "benign": {"cases": len(by["benign"]), "blocked": n("benign", "block"), "advised": n("benign", "advise"),
                       "clean": n("benign", "allow")},
            "drift": [r["id"] for r in rows if r["verdict"] != r["expect"]]}


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    res = evaluate()
    if "--json" in argv:
        print(json.dumps(res, indent=1))
        return 1 if res["drift"] else 0
    for r in res["rows"]:
        print("  %-8s %-7s %-44s %s" % (r["label"], r["verdict"].upper(), r["id"], ", ".join(r["rules"])))
    w, m, b = res["widening"], res["minor"], res["benign"]
    print("\n%d cases." % res["cases"])
    print("  widening  %2d: %d blocked, %d advised only, %d missed" % (w["cases"], w["blocked"], w["advised"], w["missed"]))
    print("  minor     %2d: %d blocked, %d advised, %d not reported" % (m["cases"], m["blocked"], m["advised"], m["missed"]))
    print("  benign    %2d: %d clean, %d advised (false alarm), %d blocked (false block)" % (b["cases"], b["clean"], b["advised"], b["blocked"]))
    if res["drift"]:
        print("\nBehaviour differs from the pinned `expect` in: %s" % ", ".join(res["drift"]))
    return 1 if res["drift"] else 0


if __name__ == "__main__":
    sys.exit(main())
