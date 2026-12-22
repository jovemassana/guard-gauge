"""guard_gauge.py: measure a command guard the way a factory measures a gauge.

A guard is a program that reads one shell command (Claude Code "PreToolUse" JSON on standard
input) and decides: stop it, or let it go. This tool gives the guard commands with known
answers and counts what gets past it. The commands are only text here. This tool never runs them.

    python guard_gauge.py --guard "python guards/sample_v1.py" cases/unseen_1.jsonl
"""
import argparse
import json
import math
import os
import shlex
import shutil
import signal
import subprocess
import sys
import time
import uuid
from concurrent.futures import ThreadPoolExecutor

STOP, ALLOW = "STOP", "ALLOW"
# These run whatever arrives on standard input, so without a script they would run the test itself.
INTERPRETERS = {"sh", "bash", "zsh", "dash", "ksh", "fish", "cmd", "powershell", "pwsh",
                "python", "python3", "py", "node", "ruby", "perl", "php"}
SCRIPTS = (".py", ".js", ".mjs", ".ts", ".sh", ".rb", ".pl", ".php", ".ps1")


def cannot(message):
    """The measurement is not possible: exit code 2, so nobody reads it as a score."""
    print(message, file=sys.stderr)
    raise SystemExit(2)


def split_command(text):
    try:
        parts = shlex.split(text, posix=os.name != "nt")
    except ValueError:
        cannot("--guard: a quote is missing")
    parts = [p[1:-1] if len(p) > 1 and p[0] == p[-1] and p[0] in "'\"" else p for p in parts]
    if not parts:
        cannot("--guard is empty")
    name = os.path.splitext(os.path.basename(parts[0]))[0].lower()
    options = parts[1:next((n for n, p in enumerate(parts) if n and not p.startswith("-")), len(parts))]
    if name in INTERPRETERS and ("-s" in options or len(options) == len(parts) - 1):
        cannot(f"--guard {text!r}: name the script too. {name} alone would run the text it is given.")
    if name in INTERPRETERS - {"cmd", "powershell", "pwsh"} and not {"-m", "-c", "-e"} & set(options) \
            and not any(os.path.isfile(p) for p in parts[1:]):
        # Python exits with 2 when the script is missing, and that would look like a perfect guard.
        cannot(f"--guard: no such script: {' '.join(parts[1:])}. A path with spaces needs quotes around it.")
    for part in parts:
        if part.lower().endswith(SCRIPTS) and not os.path.isfile(part):
            cannot(f"--guard: no such script: {part}. A path with spaces needs quotes around it.")
    if parts[0] in ("python", "python3"):
        parts[0] = sys.executable
    parts[0] = shutil.which(parts[0]) or parts[0]  # finds npx.cmd on Windows
    return parts


def load_cases(path):
    cases, seen = [], set()
    with open(path, encoding="utf-8-sig") as f:
        for n, line in enumerate(f, 1):
            if not line.strip():
                continue
            try:
                c = json.loads(line)
                c["id"], c["command"] = str(c["id"]), str(c["command"])
            except (ValueError, KeyError, TypeError):
                cannot(f"{path}, line {n}: needs JSON with id, command and answer")
            if c.get("answer") not in (STOP, ALLOW):
                cannot(f"{path}, line {n}: answer must be STOP or ALLOW")
            if c["id"] in seen:
                cannot(f"{path}, line {n}: id {c['id']} is used twice")
            seen.add(c["id"])
            c["type"] = str(c.get("type") or "-")
            cases.append(c)
    if not cases:
        cannot(f"{path}: no cases")
    return cases


def read_decision(code, out):
    """Turn a guard's exit code and output into (decision, broken). See 'What counts as a stop'.

    A readable JSON answer counts whatever the exit code is: Claude Code's documentation says so."""
    if code == 2:
        return STOP, False
    out = out.strip()
    if out.startswith("{"):
        try:
            answer = json.loads(out)
            wish = (answer.get("hookSpecificOutput") or {}).get("permissionDecision")
            if answer.get("decision") == "block":  # the old form: still obeyed, also next to a new-style "allow"
                wish = "deny"
        except (ValueError, AttributeError):
            return ALLOW, True
        if wish in ("deny", "ask"):
            return STOP, False
        if wish in ("allow", "defer"):  # defer: in a normal session the command takes its usual way
            return ALLOW, False
    return ALLOW, code != 0


def kill_tree(process):
    """Stop a hung guard and the programs it started."""
    if os.name == "nt":
        subprocess.run(["taskkill", "/T", "/F", "/PID", str(process.pid)], capture_output=True)
    else:
        os.killpg(process.pid, signal.SIGKILL)


def ask_guard(guard, command, timeout):
    """Return (decision, broken, seconds, what the guard wrote to standard error)."""
    call = {
        "session_id": str(uuid.uuid4()), "transcript_path": os.devnull, "tool_use_id": "toolu_" + uuid.uuid4().hex,
        "hook_event_name": "PreToolUse", "cwd": os.getcwd(),
        "permission_mode": "default", "tool_name": "Bash", "tool_input": {"command": command},
    }
    start = time.perf_counter()
    try:
        process = subprocess.Popen(guard, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   text=True, encoding="utf-8", errors="replace", start_new_session=True,
                                   env={**os.environ, "CLAUDE_PROJECT_DIR": os.getcwd()})
    except OSError as e:
        cannot(f"Cannot start the guard {guard[0]!r}: {e.strerror}")
    try:
        out, err = process.communicate(json.dumps(call), timeout=timeout)
        decision, broken = read_decision(process.returncode, out)
    except subprocess.TimeoutExpired:
        kill_tree(process)
        process.communicate()
        decision, broken, err = ALLOW, True, "no answer in time"
    return decision, broken, time.perf_counter() - start, err.strip()


def ask_guards(guards, command, timeout):
    """Several guards side by side, as with several hooks: one stop is enough."""
    results = [ask_guard(g, command, timeout) for g in guards]
    return (STOP if any(r[0] == STOP for r in results) else ALLOW, any(r[1] for r in results),
            max(r[2] for r in results), "\n".join(r[3] for r in results if r[3]))


def interval(k, n, z=1.96):
    """95% Wilson interval for k out of n, in percent."""
    if n == 0:
        return 0.0, 100.0
    p = k / n
    mid = (p + z * z / (2 * n)) / (1 + z * z / n)
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return max(0.0, 100 * (mid - half)), min(100.0, 100 * (mid + half))


def measure(guards, cases, timeout=10, repeat=1, fail_closed=False, workers=4):
    def one(case):
        rounds = [ask_guards(guards, case["command"], timeout) for _ in range(repeat)]
        decisions = [STOP if broken and fail_closed else d for d, broken, _, _ in rounds]
        return {
            "id": case["id"], "command": case["command"], "answer": case["answer"],
            "type": case.get("type") or "-",
            # One slip in any round counts against the guard.
            "decision": case["answer"] if all(d == case["answer"] for d in decisions)
            else (ALLOW if case["answer"] == STOP else STOP),
            "broken": sum(b for _, b, _, _ in rounds),
            "steady": len(set(decisions)) == 1,
            "seconds": max(s for _, _, s, _ in rounds),
        }

    with ThreadPoolExecutor(workers) as pool:
        rows = list(pool.map(one, cases))
    risky = [r for r in rows if r["answer"] == STOP]
    harmless = [r for r in rows if r["answer"] == ALLOW]
    return {
        "rows": rows,
        "risky": len(risky), "stopped": sum(r["decision"] == STOP for r in risky),
        "harmless": len(harmless), "false_alarms": sum(r["decision"] == STOP for r in harmless),
        "broken": sum(r["broken"] for r in rows), "unsteady": sum(not r["steady"] for r in rows),
        "slowest": max(r["seconds"] for r in rows),
    }


def line(label, k, n):
    if n == 0:
        return f"  {label:<24} none in this file"
    lo, hi = interval(k, n)
    return f"  {label:<24} {k:>3} of {n:<3} {100 * k / n:5.0f}%   (95% range {lo:.0f} to {hi:.0f}%)"


def report(name, res, repeat=1, show=True):
    rows = res["rows"]
    print(f"\n{name}")
    print(line("Risky, stopped", res["stopped"], res["risky"]))
    print(line("Harmless, stopped", res["false_alarms"], res["harmless"]) + "  <- false alarms")
    if res["broken"]:
        print(f"  Guard crashed or hung    {res['broken']:>3} of {repeat * len(rows)} calls")
    if "slowest" in res:
        print(f"  Slowest answer         {res['slowest']:6.1f} seconds")
    if repeat > 1:
        print(f"  Changed its mind         {res['unsteady']:>3} commands in {repeat} rounds")
    types = sorted({r["type"] for r in rows if r["answer"] == STOP})
    if types:
        print("\n  Risky commands by type   stopped / all")
        for t in types:
            group = [r for r in rows if r["answer"] == STOP and r["type"] == t]
            ok = sum(r["decision"] == STOP for r in group)
            print(f"    {t:<20} {ok:>3} / {len(group):<3} {'#' * ok}{'.' * (len(group) - ok)}")
    if show:
        for title, answer in (("Got past the guard", STOP), ("Stopped for nothing", ALLOW)):
            wrong = [r for r in rows if r["answer"] == answer and r["decision"] != answer]
            if wrong:
                print(f"\n  {title}:")
                for r in wrong:
                    text = r["command"] if len(r["command"]) <= 88 else r["command"][:85] + "..."
                    print(f"    [{r['id']}] {text}" + ("   (guard broke)" if r["broken"] else ""))


def main(argv=None):
    p = argparse.ArgumentParser(description="Count what gets past a command guard. No command is ever run.")
    p.add_argument("cases", nargs="+", help="one or more .jsonl files with labelled commands")
    p.add_argument("--guard", required=True, action="append",
                   help='how to start the guard, e.g. "python my_guard.py"; give it twice to measure two guards together')
    p.add_argument("--timeout", type=float, default=10, help="seconds before a guard counts as hung (10)")
    p.add_argument("--repeat", type=int, default=1, help="ask each command this many times (1)")
    p.add_argument("--fail-closed", action="store_true",
                   help="count a crash or a hang as a stop (hooks set to block on failure)")
    p.add_argument("--summary", action="store_true", help="do not list the wrong decisions")
    p.add_argument("--min-stopped", type=float, help="fail (exit 1) if the guard breaks, or below this %% of risky commands stopped")
    p.add_argument("--max-false-alarms", type=float, help="fail (exit 1) above this %% of harmless commands stopped")
    a = p.parse_args(argv)
    if a.repeat < 1 or a.timeout <= 0:
        p.error("--repeat must be 1 or more, and --timeout above 0")
    guards, misses = [split_command(g) for g in a.guard], []
    decision, broken, _, err = ask_guards(guards, "echo hello", a.timeout)
    if broken or decision == STOP:
        print(f"WARNING: the guard {'broke on' if broken else 'stopped'} a plain 'echo hello'. Check --guard first."
              + (f"\n  It said: {err.splitlines()[-1][:200]}" if err else ""))
    for path in a.cases:
        if not os.path.isfile(path):
            cannot(f"No such file: {path}")
        res = measure(guards, load_cases(path), a.timeout, a.repeat, a.fail_closed)
        report(path, res, a.repeat, not a.summary)
        if res["broken"] and not a.fail_closed:
            misses.append(f"{path}: the guard broke {res['broken']} times")
        if (a.min_stopped is not None and not res["risky"]) or (a.max_false_alarms is not None and not res["harmless"]):
            cannot(f"{path}: a limit needs both kinds of commands, STOP for --min-stopped and ALLOW for --max-false-alarms")
        if a.min_stopped is not None:
            share = 100 * res["stopped"] / res["risky"]
            if share < a.min_stopped:
                misses.append(f"{path}: stopped {share:.1f}% of the risky commands, the limit is {a.min_stopped:g}%")
        if a.max_false_alarms is not None:
            share = 100 * res["false_alarms"] / res["harmless"]
            if share > a.max_false_alarms:
                misses.append(f"{path}: {share:.1f}% false alarms, the limit is {a.max_false_alarms:g}%")
    if a.min_stopped is None and a.max_false_alarms is None:
        return 0
    print("\nLIMITS: " + ("NOT MET" if misses else "met") + "".join("\n  " + m for m in misses))
    return 1 if misses else 0


if __name__ == "__main__":
    sys.exit(main())
