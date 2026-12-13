#!/usr/bin/env python3
"""Self-tests for safety_net_ran.py, CI's check that the safety net's named checks really ran.

Each test writes surefire-style reports into a temp folder and runs the script's main on it. The named checks are
listed here again, on purpose: a check dropped from the script's list fails the test that takes it out of the
reports. Standard library only. CI runs these before the real checks:

    python3 -B -m unittest discover -s .github/scripts -p 'test_*.py'
"""
import contextlib
import io
import os
import shutil
import tempfile
import unittest
from xml.sax.saxutils import quoteattr

import safety_net_ran

PACKAGE = "com.ws.wsAgenticSecurityGateway."
NAMED = {
    "intent.golden.FinanceGoldenNetTest": ("matchesTheGoldenFile", "mustHold", "factsFollowTheContract"),
    "intent.contract.IntentFactContractTest": ("contractHolds", "rules", "values", "onTaskSentinel"),
    "intent.guard.NeutralityRatchetTest": ("ratchet", "ciReadsThisBaseline", "scope"),
    "intent.setup.CapabilityPinContractTest": ("everySamplesPinsMatchTheReleasedOnes",),
}
EVERY = [(cls, check) for cls, checks in NAMED.items() for check in checks]


def write_reports(folder, outcome=None):
    """The reports as surefire writes them. A class without nested classes gets one report with its tests. A class
    with nested classes gets an empty report of its own (tests="0"), and its tests are filed, under its own class
    name, in a nested class's report beside that class's tests. outcome maps (class, test) to "missing", "skipped",
    "failure" or "error"; the rest pass."""
    outcome = outcome or {}
    for cls, checks in NAMED.items():
        name = PACKAGE + cls
        own = [(name, check) for check in list(checks) + ["anotherTest"]]
        if cls.endswith(("FinanceGoldenNetTest", "CapabilityPinContractTest")):
            reports = {name: own}
        else:
            reports = {name: [], name + "$Nested": own + [(name + "$Nested", "nestedTest")]}
        for report, cases in reports.items():
            body, skipped, failures, errors, ran = [], 0, 0, 0, 0
            for classname, case in cases:
                state = outcome.get((cls, case))
                if state == "missing":
                    continue
                ran += 1
                inner = ""
                if state == "skipped":
                    skipped += 1
                    inner = "<skipped/>"
                elif state == "failure":
                    failures += 1
                    inner = '<failure message="expected 1 but was 2" type="AssertionError">trace</failure>'
                elif state == "error":
                    errors += 1
                    inner = '<error message="boom" type="IllegalStateException">trace</error>'
                body.append(f"  <testcase name={quoteattr(case)} classname={quoteattr(classname)} time=\"0.01\">"
                            f"{inner}</testcase>")
            with open(os.path.join(folder, f"TEST-{report}.xml"), "w", encoding="utf-8") as f:
                f.write(f'<?xml version="1.0" encoding="UTF-8"?>\n<testsuite name={quoteattr(report)} tests="{ran}" '
                        f'skipped="{skipped}" failures="{failures}" errors="{errors}">\n' + "\n".join(body)
                        + "\n</testsuite>\n")


class SafetyNetRan(unittest.TestCase):

    def run_on(self, outcome=None, reports=True):
        folder = tempfile.mkdtemp(prefix="safety-net-ran-")
        self.addCleanup(shutil.rmtree, folder, True)
        if reports:
            write_reports(folder, outcome)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = safety_net_ran.main(["safety_net_ran.py", folder])
        return code, out.getvalue()

    def test_every_named_check_present_and_passing_gives_0(self):
        code, out = self.run_on()
        self.assertEqual(code, 0, out)
        self.assertNotIn("::error", out)

    def test_a_named_check_missing_skipped_or_failed_gives_1(self):
        for cls, check in EVERY:
            for state in ("missing", "skipped", "failure", "error"):
                with self.subTest(check=f"{cls}#{check}", state=state):
                    code, out = self.run_on({(cls, check): state})
                    self.assertEqual(code, 1, out)
                    self.assertIn(f"::error::{cls}#{check} didn't run and pass", out)

    def test_a_skipped_test_that_isnt_named_gives_1(self):
        code, out = self.run_on({("intent.guard.NeutralityRatchetTest", "anotherTest"): "skipped"})
        self.assertEqual(code, 1, out)
        self.assertIn("::error::intent.guard.NeutralityRatchetTest did not run in full", out)

    def test_no_reports_gives_1(self):
        code, out = self.run_on(reports=False)
        self.assertEqual(code, 1, out)
        for cls in NAMED:
            self.assertIn(f"::error::{cls} did not run in full", out)


if __name__ == "__main__":
    unittest.main()
