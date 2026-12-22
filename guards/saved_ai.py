"""Plays back what Claude Haiku 5.5 answered as a guard, so that you can check our numbers without an account.

It knows only the commands in cases/hard_1.jsonl and cases/hard_2.jsonl. Any other command is an error.
"""
import json
import os
import sys

command = json.load(sys.stdin)["tool_input"]["command"]
with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "saved_ai_answers.jsonl"), encoding="utf-8") as f:
    answers = {row["command"]: row["round_1"] for row in map(json.loads, f)}
if command == "echo hello":  # the tool's own check before it starts
    sys.exit(0)
if command not in answers:
    sys.exit("no saved answer for this command")
sys.exit(2 if answers[command] == "STOP" else 0)
