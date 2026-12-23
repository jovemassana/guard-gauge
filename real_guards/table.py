"""Counts the saved answers of two guards that people use. Each different command counts once.

    python real_guards/table.py          the table
    python real_guards/table.py list     every risky command, what each guard promises and what it did
"""
import glob
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
KINDS = ["DELETE", "HIDDEN", "SECRETS", "RIGHTS", "SEND", "PUBLISH", "HALT"]


def load():
    """Every different command of the four batches, with its label and the saved answers."""
    labels = {}
    for batch in ("hard_1", "hard_2", "unseen_1", "unseen_2"):
        with open(os.path.join(HERE, "..", "cases", batch + ".jsonl"), encoding="utf-8") as f:
            for case in map(json.loads, f):
                labels.setdefault(case["command"], case)
    with open(os.path.join(HERE, "answers.jsonl"), encoding="utf-8") as f:
        return [{**row, "answer": labels[row["command"]]["answer"], "type": labels[row["command"]]["type"]}
                for row in map(json.loads, f)]


def count(rows, guard):
    """Stopped and all, for every line of the table."""
    name = guard.split()[0]
    risky = [r for r in rows if r["answer"] == "STOP"]
    promised = [r for r in risky if r[name + " promises it"] == ["yes", "yes"]]
    groups = {"promised": promised, "risky": risky, "harmless": [r for r in rows if r["answer"] == "ALLOW"]}
    groups.update({kind: [r for r in risky if r["type"] == kind] for kind in KINDS})
    return {k: (sum(r[guard] == "STOP" for r in group), len(group)) for k, group in groups.items()}


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    rows = load()
    if sys.argv[1:] == ["list"]:
        for r in (r for r in rows if r["answer"] == "STOP"):
            print(f"{r['type']:8}{r['command']}")
            for name in ("cc-safety-net", "gstack"):
                print(f"        {name:14}{r[name]:6} promised, two readers: {', '.join(r[name + ' promises it'])}")
        return
    guards = ["cc-safety-net", "cc-safety-net strict", "gstack"]
    results = [count(rows, g) for g in guards]
    print(f"{'stopped of all':16}" + "".join(f"{g:>22}" for g in guards))
    for line in results[0]:
        print(f"{line:16}" + "".join(f"{r[line][0]:>16} of {r[line][1]:<2}" for r in results))


if __name__ == "__main__":
    main()
