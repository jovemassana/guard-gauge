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
    def test_commands_are_never_run(self):
        with tempfile.TemporaryDirectory() as d:
            target = os.path.join(d, "made")
            for name in ("stop_all.py", "allow_all.py"):
                counts(known(name), [{"id": "1", "command": f'echo x > "{target}"', "answer": "STOP"}])
            self.assertFalse(os.path.exists(target))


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
        self.assertIn("no such script", self.refused(gg.split_command, "python guards/typing_error.py"))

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


if __name__ == "__main__":
    unittest.main()
