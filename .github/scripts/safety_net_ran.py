#!/usr/bin/env python3
"""The safety-net tests really ran: each class ran tests and skipped none, and each named check ran and passed.

Class totals alone stay green when the real checks didn't run: most of the tests they count are the checkers' own
self-tests, and a test left out by a tag CI excludes isn't reported at all, not even as skipped. So the checks that hold
the code to the golden file, the fact contract (with the reason's fixed 'on task' word and length limit) and the
finance-word baseline, the one that checks CI's rise check reads that same baseline and runs after its self-tests, and
the one that holds every sample's fingerprints to the released ones (a change to a pin format needs a new tag), are
named here, and each must have run without being skipped, failing or erroring. test_safety_net_ran.py lists them
again, so a name dropped from here fails it.

Usage: safety_net_ran.py [reports folder]   (default: target/surefire-reports)
"""
import glob
import os
import sys
import xml.etree.ElementTree as ET

PACKAGE = "com.ws.wsAgenticSecurityGateway."
# Each safety-net class, with the checks in it that must run. They are matched on each test case's classname
# attribute, not on the report's file name: surefire files an outer class's tests in one of its nested classes'
# reports.
REQUIRED = {
    "intent.golden.FinanceGoldenNetTest": ("matchesTheGoldenFile", "mustHold", "factsFollowTheContract"),
    "intent.contract.IntentFactContractTest": ("contractHolds", "rules", "values", "onTaskSentinel"),
    "intent.guard.NeutralityRatchetTest": ("ratchet", "ciReadsThisBaseline", "scope"),
    "intent.setup.CapabilityPinContractTest": ("everySamplesPinsMatchTheReleasedOnes",),
}
NOT_PASSED = ("skipped", "failure", "error")


def main(argv):
    reports = argv[1] if len(argv) > 1 else "target/surefire-reports"
    folder = glob.escape(reports)
    ok = True
    for name in REQUIRED:
        base = os.path.join(folder, "TEST-" + PACKAGE + name)
        suites = [ET.parse(f).getroot() for f in glob.glob(base + ".xml") + glob.glob(base + "$*.xml")]
        ran = sum(int(s.get("tests", "0")) for s in suites)
        skipped = sum(int(s.get("skipped", "0")) for s in suites)
        print(f"{name}: {ran} tests, {skipped} skipped")
        if ran == 0 or skipped:
            print(f"::error::{name} did not run in full")
            ok = False

    passed = set()
    for report in glob.glob(os.path.join(folder, "TEST-*.xml")):
        for case in ET.parse(report).getroot().iter("testcase"):
            if all(case.find(tag) is None for tag in NOT_PASSED):
                passed.add((case.get("classname"), case.get("name")))
    for name, checks in REQUIRED.items():
        missing = [c for c in checks if (PACKAGE + name, c) not in passed]
        for check in missing:
            print(f"::error::{name}#{check} didn't run and pass")
        if missing:
            ok = False
        else:
            print(f"{name}: {', '.join(checks)} ran and passed")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
