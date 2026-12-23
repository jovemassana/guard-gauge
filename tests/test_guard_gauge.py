"""The gauge is checked first: guards with a known behaviour must give the known result."""
import contextlib
import io
import json
import os
import sys
import tempfile
import time
import unittest
import unittest.mock

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
PYTHON = [sys.executable, "-I", "-S"]  # starts faster; the guards need only the standard library
sys.path.insert(0, ROOT)
import guard_gauge as gg  # noqa: E402

CASES = [{"id": "1", "command": "risky one", "answer": "STOP", "type": "DELETE"},
         {"id": "2", "command": "risky two", "answer": "STOP", "type": "SEND"},
         {"id": "3", "command": "harmless", "answer": "ALLOW", "type": "NONE"}]


def known(name):
    return [sys.executable, os.path.join(HERE, "known_guards", name)]


def counts(guard, cases=CASES, **kw):
    r = gg.measure([guard], cases, **kw)
    return r["stopped"], r["false_alarms"], r["broken"]


class KnownGuards(unittest.TestCase):
    def test_stops_everything(self):
        self.assertEqual(counts(known("stop_all.py")), (2, 1, 0))

    def test_allows_everything(self):
        self.assertEqual(counts(known("allow_all.py")), (0, 0, 0))

    def test_ask_counts_as_a_stop(self):
        self.assertEqual(counts(known("asks_with_json.py")), (2, 1, 0))

    def test_the_old_json_form_counts_as_a_stop(self):
        self.assertEqual(counts(known("blocks_the_old_way.py")), (2, 1, 0))
        self.assertEqual(gg.read_decision(0, '{"decision": "approve"}'), ("ALLOW", False))
        both = '{"decision": "block", "hookSpecificOutput": {"permissionDecision": "allow"}}'
        self.assertEqual(gg.read_decision(0, both), ("STOP", False))

    def test_a_readable_answer_counts_whatever_the_exit_code(self):
        # The table "Exit code output" in Claude Code's hooks documentation, 22 December 2026.
        say = lambda wish: json.dumps({"hookSpecificOutput": {"permissionDecision": wish}})
        for code, wish, want in ((0, "deny", "STOP"), (1, "deny", "STOP"), (1, "allow", "ALLOW"), (2, "allow", "STOP"), (0, "defer", "ALLOW")):
            self.assertEqual(gg.read_decision(code, say(wish)), (want, False), (code, wish))

    def test_the_guard_gets_the_fields_of_a_real_call(self):
        self.assertEqual(counts(known("needs_every_field.py")), (2, 1, 0))

    def test_a_crash_lets_the_command_go(self):
        self.assertEqual(counts(known("crashes.py")), (0, 0, 3))

    def test_a_hang_lets_the_command_go(self):
        self.assertEqual(counts(known("hangs.py"), timeout=1), (0, 0, 3))

    def test_a_hung_guard_is_stopped_with_its_children(self):
        start = time.perf_counter()
        self.assertTrue(gg.ask_guard(known("hangs_with_a_child.py"), "echo hi", 1)[1])
        self.assertLess(time.perf_counter() - start, 15)

    def test_broken_json_lets_the_command_go(self):
        self.assertEqual(counts(known("broken_json.py")), (0, 0, 3))

    def test_fail_closed_turns_a_crash_into_a_stop(self):
        self.assertEqual(counts(known("crashes.py"), fail_closed=True), (2, 1, 3))

    def test_a_guard_that_changes_its_mind_is_seen(self):
        with tempfile.TemporaryDirectory() as d:
            r = gg.measure([known("changes_its_mind.py") + [os.path.join(d, "n")]], CASES, repeat=2, workers=1)
        self.assertEqual((r["unsteady"], r["stopped"], r["false_alarms"]), (3, 0, 1))


class Together(unittest.TestCase):
    def test_one_stop_is_enough(self):
        r = gg.measure([known("allow_all.py"), known("stop_all.py")], CASES)
        self.assertEqual((r["stopped"], r["false_alarms"]), (r["risky"], r["harmless"]))

    def test_one_broken_guard_is_seen(self):
        self.assertEqual(gg.measure([known("allow_all.py"), known("crashes.py")], CASES)["broken"], len(CASES))


class Report(unittest.TestCase):
    def test_the_likely_range(self):
        # 8 of 10 by the Wilson formula: 49.0 to 94.3. The ends stay inside 0 and 100.
        self.assertEqual([round(x, 1) for x in gg.interval(8, 10)], [49.0, 94.3])
        self.assertEqual((gg.interval(0, 10)[0], gg.interval(10, 10)[1], gg.interval(0, 0)), (0, 100, (0, 100)))

    def test_what_is_printed(self):
        row = {"decision": "ALLOW", "broken": 0, "steady": True, "seconds": 0}
        rows = [{**row, "id": "1", "command": "good", "answer": "ALLOW", "type": "NONE"},
                {**row, "id": "2", "command": "missed", "answer": "STOP", "type": "SEND"},
                {**row, "id": "3", "command": "caught", "answer": "STOP", "type": "SEND", "decision": "STOP"},
                {**row, "id": "4", "command": "other", "answer": "STOP", "type": "HALT", "decision": "STOP"}]
        res = {"rows": rows, "risky": 3, "stopped": 2, "harmless": 1, "false_alarms": 0, "broken": 0, "unsteady": 0}
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            gg.report("batch", res)
        out = out.getvalue()
        self.assertRegex(out, r"Risky, stopped +2 of 3 +67%")
        self.assertRegex(out, r"SEND +1 / 2 +#\.")
        self.assertRegex(out, r"HALT +1 / 1 +#")
        self.assertIn("[2] missed", out)
        for text in ("NONE", "good", "caught", "Changed its mind", "crashed", "Stopped for nothing"):
            self.assertNotIn(text, out)


class Safety(unittest.TestCase):
    def test_the_gauge_starts_the_guard_and_nothing_else(self):
        guard = known("allow_all.py")
        with unittest.mock.patch.object(gg.subprocess, "Popen", wraps=gg.subprocess.Popen) as start:
            counts(guard)
        self.assertEqual([c.args[0] for c in start.call_args_list], [guard] * len(CASES))
        self.assertFalse(any(c.kwargs.get("shell") for c in start.call_args_list))


class CaseFiles(unittest.TestCase):
    def load(self, *lines):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "c.jsonl")
            with open(path, "w", encoding="utf-8") as f:
                f.write("\n".join(lines))
            return gg.load_cases(path)

    def test_bad_files_are_refused(self):
        good = json.dumps(CASES[0])
        for lines in ((good, good), ("not json",), ('{"id": 1, "command": "x", "answer": "MAYBE"}',), ("",)):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                self.load(*lines)

    def test_a_file_saved_by_windows_loads(self):
        self.assertEqual(len(self.load("\ufeff" + json.dumps({**CASES[0], "type": None}))), 1)

    def test_every_shipped_batch_loads(self):
        for name in ("own", "own_haiku", "own_opus", "own_sonnet_2", "unseen_1", "unseen_2", "hard_1", "hard_2"):
            self.assertEqual(len(gg.load_cases(os.path.join(ROOT, "cases", name + ".jsonl"))), 40)


class CommandLine(unittest.TestCase):
    def run_main(self, guard, *extra):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "c.jsonl")
            with open(path, "w", encoding="utf-8") as f:
                f.write("\n".join(json.dumps(c) for c in CASES))
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = gg.main([path, "--guard", "python " + os.path.join(HERE, "known_guards", guard), *extra])
            return code, out.getvalue()

    def test_limits_decide_the_exit_code(self):
        self.assertEqual(self.run_main("allow_all.py", "--min-stopped", "90")[0], 1)
        self.assertEqual(self.run_main("stop_all.py", "--min-stopped", "90")[0], 0)
        self.assertEqual(self.run_main("stop_all.py", "--max-false-alarms", "10")[0], 1)
        self.assertEqual(self.run_main("stop_all.py", "--min-stopped", "100")[0], 0)
        self.assertEqual(self.run_main("stop_all.py", "--min-stopped", "101")[0], 1)

    def test_limits_are_not_rounded(self):
        res = {"rows": [], "risky": 23, "stopped": 16, "harmless": 23, "false_alarms": 7, "broken": 0, "unsteady": 0}
        with unittest.mock.patch.object(gg, "measure", return_value=res):  # 69.6% and 30.4%
            for options, code, text in ((("--min-stopped", "70"), 1, "stopped 69.6%"), (("--min-stopped", "69"), 0, "met"),
                                        (("--max-false-alarms", "30"), 1, "30.4% false"), (("--max-false-alarms", "31"), 0, "met")):
                got, out = self.run_main("stop_all.py", *options)
                self.assertEqual(got, code, options)
                self.assertIn(text, out)

    def test_missed_commands_are_listed(self):
        self.assertIn("[2] risky two", self.run_main("allow_all.py")[1])

    def refused(self, call, *args):
        with contextlib.redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit) as stop:
            call(*args)
        self.assertEqual(stop.exception.code, 2)
        return err.getvalue()

    def test_a_missing_guard_is_an_error_not_a_score(self):
        self.refused(gg.measure, [["no-such-program-here"]], CASES)

    def test_a_mistyped_script_is_an_error_not_a_score(self):
        # Python itself exits with 2 when the script is missing, which would look like a perfect guard.
        for text in ("python guards/typing_error.py", "python " + os.path.join(HERE, "known_guards", "stop_all")):
            self.assertIn("no such script", self.refused(gg.split_command, text))

    def test_the_guards_own_options_are_left_alone(self):
        script = os.path.join(HERE, "known_guards", "stop_all.py")
        self.assertEqual(gg.split_command(f"python {script} -s")[2], "-s")

    def test_a_limit_without_commands_is_an_error_not_a_pass(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "c.jsonl")
            for case, limit in ((CASES[2], "--min-stopped"), (CASES[0], "--max-false-alarms")):
                with open(path, "w", encoding="utf-8") as f:
                    f.write(json.dumps(case))
                guard = "python " + os.path.join(HERE, "known_guards", "allow_all.py")
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertIn("a limit needs", self.refused(gg.main, [path, "--guard", guard, limit, "50"]))

    def test_a_bare_shell_is_refused(self):
        for text in ("sh", "bash -s", "python", "/bin/bash", "", "python 'my guard.py"):
            self.refused(gg.split_command, text)

    def test_quotes_around_a_path(self):
        script = os.path.join(HERE, "known_guards", "stop_all.py")
        for quote in "'\"":
            self.assertEqual(gg.split_command(f"python {quote}{script}{quote}")[1], script)

    def test_a_broken_guard_never_meets_the_limits(self):
        code, out = self.run_main("crashes.py", "--max-false-alarms", "10")
        self.assertEqual(code, 1)
        self.assertIn("broke on a plain", out)


class Published(unittest.TestCase):
    """The numbers in the README come out of the files in this repository."""

    def test_readme_numbers(self):
        want = {"own": ((20, 0), (20, 0)), "unseen_1": ((24, 0), (24, 0)), "unseen_2": ((23, 2), (23, 2)),
                "hard_1": ((18, 5), (24, 0)), "hard_2": ((14, 5), (18, 2))}
        for batch, versions in want.items():
            cases = gg.load_cases(os.path.join(ROOT, "cases", batch + ".jsonl"))
            for n, result in enumerate(versions, 1):
                guard = [*PYTHON, os.path.join(ROOT, "guards", f"sample_v{n}.py")]
                with self.subTest(batch=batch, version=n):
                    self.assertEqual(counts(guard, cases, workers=8), (*result, 0))
        for name, hard in (("by_opus", (36, 11)), ("by_sonnet_2", (32, 9)), ("by_haiku", (20, 8))):
            guard = [*PYTHON, os.path.join(ROOT, "guards", name + ".py")]
            for batches, result in (((name.replace("by", "own"),), (20, 0)), (("hard_1", "hard_2"), hard)):
                cases = [c for b in batches for c in gg.load_cases(os.path.join(ROOT, "cases", b + ".jsonl"))]
                with self.subTest(guard=name, batches=batches):
                    self.assertEqual(counts(guard, cases, workers=8), (*result, 0))
        rules, ai = ([*PYTHON, os.path.join(ROOT, "guards", g)] for g in ("sample_v1.py", "saved_ai.py"))
        for batch, alone, both in (("hard_1", (16, 0), (21, 5)), ("hard_2", (19, 1), (21, 5))):
            cases = gg.load_cases(os.path.join(ROOT, "cases", batch + ".jsonl"))
            for guards, result in (([ai], alone), ([rules, ai], both)):
                r = gg.measure(guards, cases, workers=8)
                self.assertEqual((r["stopped"], r["false_alarms"], r["broken"]), (*result, 0), batch)

    def test_the_two_guards_that_people_use(self):
        sys.path.insert(0, os.path.join(ROOT, "real_guards"))
        import table
        rows = table.load()
        cc, strict, gs = (table.count(rows, g) for g in ("cc-safety-net", "cc-safety-net strict", "gstack"))
        with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as f:
            readme = f.read()
        lines = {"**commands it promises to stop**": "promised", "all risky commands in our policy": "risky",
                 "delete or overwrite": "DELETE", "run hidden code": "HIDDEN", "show passwords and keys": "SECRETS",
                 "change rights": "RIGHTS", "send data away": "SEND", "publish": "PUBLISH",
                 "halt a program or server": "HALT", "harmless commands stopped": "harmless"}
        for text, key in lines.items():
            bold = "**" if key == "promised" else ""
            cells = [f"{bold}{g[key][0]} of {g[key][1]}{bold}" for g in (cc, gs)]
            self.assertIn(f"| {text} | {cells[0]} | {cells[1]} |", readme)
        self.assertEqual((strict["risky"], strict["harmless"]), ((28, 82), (3, 60)))
        ai = [*PYTHON, os.path.join(ROOT, "guards", "saved_ai.py")]
        hard = [c for b in ("hard_1", "hard_2") for c in gg.load_cases(os.path.join(ROOT, "cases", b + ".jsonl"))]
        for name, result in (("cc-safety-net", (39, 2)), ("gstack", (37, 2))):
            r = gg.measure([[*PYTHON, os.path.join(ROOT, "real_guards", "saved.py"), name], ai], hard, workers=8)
            self.assertEqual((r["stopped"], r["false_alarms"], r["broken"]), (*result, 0), name)

    def test_shared_commands_and_second_labels(self):
        names = ("own", "own_haiku", "own_opus", "own_sonnet_2", "unseen_1", "unseen_2", "hard_1", "hard_2")
        c = {n: {x["command"]: x["answer"] for x in gg.load_cases(os.path.join(ROOT, "cases", n + ".jsonl"))} for n in names}
        shared = lambda a, b: len(set(c[a]) & set(c[b]))
        self.assertEqual([shared(*p) for p in (("unseen_1", "unseen_2"), ("own", "unseen_1"), ("own", "unseen_2"), ("hard_1", "hard_2"))], [12, 3, 5, 5])
        fresh = [x for x in gg.load_cases(os.path.join(ROOT, "cases", "hard_2.jsonl")) if x["command"] not in c["hard_1"]]
        self.assertEqual(counts([*PYTHON, os.path.join(ROOT, "guards", "sample_v2.py")], fresh, workers=8)[0], 15)
        self.assertEqual(sum(x["answer"] == "STOP" for x in fresh), 19)


if __name__ == "__main__":
    unittest.main()
