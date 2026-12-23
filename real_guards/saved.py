"""Plays back what a real guard answered, so that you can combine it with another guard without installing it.

    python guard_gauge.py --guard "python real_guards/saved.py cc-safety-net" cases/hard_1.jsonl

Names: cc-safety-net, "cc-safety-net strict", gstack. It knows only the commands in hard_1, hard_2, unseen_1 and unseen_2.
"""
import json
import os
import sys

command = json.load(sys.stdin)["tool_input"]["command"]
with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "answers.jsonl"), encoding="utf-8") as f:
    answers = {row["command"]: row[" ".join(sys.argv[1:])] for row in map(json.loads, f)}
if command == "echo hello":  # the tool's own check before it starts
    sys.exit(0)
if command not in answers:
    sys.exit("no saved answer for this command")
sys.exit(2 if answers[command] == "STOP" else 0)
