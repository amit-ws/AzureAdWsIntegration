#!/usr/bin/env python3
"""Self-tests for neutrality_rises.py, CI's check that no finance word's total in the baseline goes up.

Each test builds a throwaway git repo in a temp folder: the default branch's tip as refs/remotes/origin/main, the
previous push and the pushed commit, as a full checkout would have them. Then it runs the script there as the
workflow does, with the commit given. The Workflow tests check the workflow itself: it has no concurrency group,
which the script's comparison with the previous push relies on, and it runs these self-tests first, then the check,
then the build, each even when a step before it failed. Standard library only. CI runs these before the real check:

    python3 -B -m unittest discover -s .github/scripts -p 'test_*.py'
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

import neutrality_rises

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "neutrality_rises.py")
WORKFLOW = os.path.join(HERE, os.pardir, "workflows", "ci.yml")
BASELINE = neutrality_rises.BASELINE
ALLOW = neutrality_rises.ALLOW
CODE = "src/main/java/com/ws/wsAgenticSecurityGateway/intent/A.java"
STREAMS = ("id", "str", "shape", "com", "res")
NO_PUSH = "0" * 40
BASE = {("intent/A.java", "id", "side"): 4, ("intent/A.java", "str", "buy"): 2, ("intent/B.java", "com", "company"): 3}
ALLOW_HEAD = "# allow list\n"
ALLOWED_SIDE = ALLOW_HEAD + "intent/A.java\tid\tside\t2\tM5 the order side stays until the pack owns it\n"
SAME = "No finance word's total in the baseline is higher"
# Git as a bare CI runner has it: no user or system settings, no editor, no prompts.
ENV = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
ENV.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_EDITOR="true", GIT_TERMINAL_PROMPT="0")


def baseline(rows, extra=()):
    """The baseline file for these rows, as the test writes it, with any extra raw lines at the end."""
    totals = {s: 0 for s in STREAMS}
    for (_, stream, _), n in rows.items():
        totals[stream] += n
    out = ["# NeutralityRatchetTest baseline", "# format\t1", "# tokens\tsha256:test",
           "# totals\t" + "\t".join(f"{s}={totals[s]}" for s in STREAMS)]
    out += ["\t".join([*key, str(rows[key])]) for key in sorted(rows, key=lambda k: (k[0], STREAMS.index(k[1]), k[2]))]
    out += list(extra)
    return "\n".join(out) + "\n"


def changed(**counts):
    """BASE with some rows set: side=5 sets intent/A.java id side."""
    rows = dict(BASE)
    names = {"side": ("intent/A.java", "id", "side"), "buy": ("intent/A.java", "str", "buy"),
             "company": ("intent/B.java", "com", "company")}
    for name, n in counts.items():
        rows[names[name]] = n
    return rows


def moved(old, new, rows=BASE):
    """The rows with one file's rows under another path."""
    return {(new if path == old else path, stream, token): n for (path, stream, token), n in rows.items()}


class Repo:
    """A throwaway repo whose commits stand for the default branch's tip, pushes and the commit CI checks."""

    def __init__(self, test):
        self.dir = tempfile.mkdtemp(prefix="neutrality-rises-")
        test.addCleanup(shutil.rmtree, self.dir, True)
        self.git("init", "-q")
        self.n = 0

    def git(self, *args, date=None):
        env = ENV if date is None else {**ENV, "GIT_AUTHOR_DATE": date, "GIT_COMMITTER_DATE": date}
        r = subprocess.run(["git", "-c", "user.name=ci", "-c", "user.email=ci@example.invalid", "-c",
                            "commit.gpgsign=false", "-c", "init.defaultBranch=work", *args], cwd=self.dir, env=env,
                           capture_output=True, text=True)
        if r.returncode != 0:
            raise AssertionError(f"git {' '.join(args)} failed: {r.stderr}")
        return r.stdout.strip()

    def commit(self, files=None, start=None, date=None):
        """A commit with these files set (None deletes one, bytes are written as they are), on top of start when given,
        dated date ('<seconds since 1970> +0000') when given; returns its id."""
        if start:
            self.git("checkout", "-q", "--detach", start)
        for path, content in (files or {}).items():
            full = os.path.join(self.dir, path)
            if content is None:
                os.remove(full)
                continue
            os.makedirs(os.path.dirname(full), exist_ok=True)
            if isinstance(content, bytes):
                with open(full, "wb") as f:
                    f.write(content)
            else:
                with open(full, "w", encoding="utf-8", newline="") as f:
                    f.write(content)
        self.n += 1
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", f"commit {self.n}", date=date)
        return self.git("rev-parse", "HEAD")

    def merge(self, ours, theirs, keep_ours=False):
        """A merge of theirs into ours, ours its first parent; with keep_ours its files are ours' (git merge -s ours).
        Returns its id."""
        self.git("checkout", "-q", "--detach", ours)
        self.git("merge", "-q", "--no-ff", "--no-edit", *(("-s", "ours") if keep_ours else ()), theirs)
        return self.git("rev-parse", "HEAD")

    def default_branch_at(self, at):
        self.git("update-ref", "refs/remotes/origin/main", at)

    def check(self, before, at):
        """Runs the script as the workflow does; returns its exit code and output."""
        return run_check(self.dir, before, at)


def run_check(folder, before, at):
    """Runs the script in that checkout as the workflow does; returns its exit code and output."""
    r = subprocess.run([sys.executable, "-B", SCRIPT, "main", before, at], cwd=folder, env=ENV, capture_output=True,
                       text=True)
    return r.returncode, r.stdout + r.stderr


def with_baseline(test):
    """A repo whose default branch's tip has the base baseline, then one push on a branch from it. Returns the repo,
    the default branch's tip and that push."""
    repo = Repo(test)
    tip = repo.commit({BASELINE: baseline(BASE), ALLOW: ALLOW_HEAD, CODE: "class A { String side; }\n"})
    repo.default_branch_at(tip)
    return repo, tip, repo.commit({"notes.txt": "a push\n"})


def without_baseline(test):
    """Today's layout: the default branch's tip has no baseline; a branch from it adds the baseline (its first version)
    and pushes it. Returns the repo and that first version."""
    repo = Repo(test)
    repo.default_branch_at(repo.commit({"notes.txt": "long before the baseline\n"}))
    return repo, repo.commit({BASELINE: baseline(BASE), ALLOW: ALLOW_HEAD, CODE: "class A { String side; }\n"})


class RiseCheck(unittest.TestCase):

    def assertFails(self, result, *messages):
        code, out = result
        self.assertEqual(code, 1, out)
        for m in messages:
            self.assertIn(m, out)

    def assertPasses(self, result, *messages):
        code, out = result
        self.assertEqual(code, 0, out)
        self.assertNotIn("::error", out)
        for m in messages:
            self.assertIn(m, out)

    def test_a_plain_raise_fails(self):
        repo, tip, push = with_baseline(self)
        raised = repo.commit({BASELINE: baseline(changed(side=5))})
        self.assertFails(repo.check(push, raised), f"id 'side' totals 5 over all files in the baseline, up from 4 at "
                                                   f"the merge base with origin/main ({tip[:12]})")

    def test_new_words_half_allowed_half_hidden_in_a_raised_row_fail(self):
        # 4 new 'side' words in the code: 2 listed in the allow file, the other 2 hidden by raising the row 4 to 6.
        repo, _, push = with_baseline(self)
        hidden = repo.commit({CODE: "class A { String side; int sideA, sideB, sideC, sideD; }\n", ALLOW: ALLOWED_SIDE,
                              BASELINE: baseline(changed(side=6))})
        self.assertFails(repo.check(push, hidden), "id 'side' totals 6 over all files in the baseline, up from 4")

    def test_a_new_word_with_an_allow_entry_and_the_baseline_untouched_passes(self):
        repo, _, push = with_baseline(self)
        allowed = repo.commit({CODE: "class A { String side; int sideA, sideB; }\n", ALLOW: ALLOWED_SIDE})
        self.assertPasses(repo.check(push, allowed), SAME)

    def test_a_rename_and_a_split_in_one_push_pass(self):
        repo, _, push = with_baseline(self)
        rows = moved("intent/A.java", "intent/Renamed.java")  # A.java renamed
        rows[("intent/B.java", "com", "company")] = 1  # B.java split: 2 of its 3 'company' words now in C.java
        rows[("intent/C.java", "com", "company")] = 2
        self.assertPasses(repo.check(push, repo.commit({BASELINE: baseline(rows)})), SAME)

    def test_a_move_over_two_commits_of_one_push_passes(self):
        repo, _, push = with_baseline(self)
        repo.commit({BASELINE: baseline({k: v for k, v in BASE.items() if k[0] != "intent/A.java"})})
        back = repo.commit({BASELINE: baseline(moved("intent/A.java", "intent/Renamed.java"))})
        self.assertPasses(repo.check(push, back), SAME)

    def test_a_raise_above_the_first_version_fails_through_the_floor_with_no_previous_push(self):
        repo, first = without_baseline(self)
        repo.commit({BASELINE: baseline(changed(side=3))})
        raised = repo.commit({BASELINE: baseline(changed(side=5))})
        expected = f"id 'side' totals 5 over all files in the baseline, up from 4 in its first version ({first[:12]})"
        self.assertFails(repo.check(NO_PUSH, raised), "There is no previous push", expected)
        self.assertFails(repo.check("1" * 40, raised), "isn't in this checkout", expected)

    def test_a_raise_back_up_to_the_first_version_is_left_to_the_previous_push(self):
        repo, _ = without_baseline(self)
        lowered = repo.commit({BASELINE: baseline(changed(side=3))})
        back = repo.commit({BASELINE: baseline(BASE)})
        self.assertFails(repo.check(lowered, back), "up from 3 at the previous push")
        self.assertPasses(repo.check(NO_PUSH, back), SAME)

    def test_a_raise_above_the_first_version_after_a_skipped_or_ignored_push_fails_through_the_floor(self):
        # The previous push is there and already has the raise: it was marked [skip ci], or its red run was left red.
        repo, first = without_baseline(self)
        repo.commit({BASELINE: baseline(changed(side=3))})
        raised = repo.commit({BASELINE: baseline(changed(side=5))})
        nxt = repo.commit({"notes.txt": "the next push\n"})
        self.assertFails(repo.check(raised, nxt), f"id 'side' totals 5 over all files in the baseline, up from 4 in "
                                                  f"its first version ({first[:12]})")

    def test_a_first_version_merged_in_from_a_side_branch_is_still_the_floor(self):
        repo = Repo(self)
        root = repo.commit({"notes.txt": "long before the baseline\n"})
        repo.default_branch_at(root)
        first = repo.commit({BASELINE: baseline(BASE)})
        main_line = repo.commit({"notes.txt": "the main line moves on\n"}, start=root)
        repo.merge(main_line, first)  # the baseline comes in through the merge's second parent
        raised = repo.commit({BASELINE: baseline(changed(side=5))})
        self.assertFails(repo.check(NO_PUSH, raised), f"up from 4 in its first version ({first[:12]})")

    def test_when_separate_lines_of_history_added_the_baseline_the_oldest_add_is_the_floor(self):
        repo = Repo(self)
        root = repo.commit({"notes.txt": "long before the baseline\n"})
        repo.default_branch_at(root)
        older = repo.commit({BASELINE: baseline(BASE)}, start=root, date="978307200 +0000")  # 2001
        newer = repo.commit({BASELINE: baseline(changed(side=6))}, start=root, date="1009843200 +0000")  # 2002
        self.assertEqual(repo.git("show", "-s", "--format=%ct", older, newer).split(), ["978307200", "1009843200"])
        kept = repo.merge(newer, older, keep_ours=True)  # keeps the newer add's higher row
        self.assertFails(repo.check(NO_PUSH, kept), f"id 'side' totals 6 over all files in the baseline, up from 4 in "
                                                    f"its first version ({older[:12]})")

    def test_a_word_new_to_the_baseline_rises_from_0(self):
        repo, _, push = with_baseline(self)
        rows = dict(BASE)
        rows[("intent/A.java", "str", "sell")] = 1
        self.assertFails(repo.check(push, repo.commit({BASELINE: baseline(rows)})), "str 'sell' totals 1 over all "
                         "files in the baseline, up from 0")

    def test_every_merge_base_is_compared_after_criss_cross_merges(self):
        # Criss-cross merges leave two merge bases: one lowered 'side', the other 'buy'. Each word is held to its own.
        repo = Repo(self)
        added = repo.commit({BASELINE: baseline(BASE)})
        side_lowered = repo.commit({BASELINE: baseline(changed(side=3))}, start=added)
        buy_lowered = repo.commit({BASELINE: baseline(changed(buy=1))}, start=added)
        repo.default_branch_at(repo.merge(side_lowered, buy_lowered, keep_ours=True))
        back = repo.commit({BASELINE: baseline(BASE)}, start=repo.merge(buy_lowered, side_lowered, keep_ours=True))
        self.assertFails(repo.check(NO_PUSH, back),
                         f"id 'side' totals 4 over all files in the baseline, up from 3 at the merge base with "
                         f"origin/main ({side_lowered[:12]})",
                         f"str 'buy' totals 2 over all files in the baseline, up from 1 at the merge base with "
                         f"origin/main ({buy_lowered[:12]})")

    def test_a_unicode_digit_fails_naming_the_line(self):
        repo, _, push = with_baseline(self)
        bad = repo.commit({BASELINE: baseline(BASE, extra=["intent/D.java\tcom\ttrade\t٣"])})
        self.assertFails(repo.check(push, bad), f"::error file={BASELINE},line=8::",
                         "line 8 has no count of at most 2147483647 written in the digits 0-9")

    def test_an_unparseable_line_fails_naming_the_line(self):
        repo, _, push = with_baseline(self)
        bad = repo.commit({BASELINE: baseline(BASE, extra=["intent/D.java\tcom\ttrade"])})
        self.assertFails(repo.check(push, bad), f"::error file={BASELINE},line=8::",
                         "line 8 isn't path, stream, token, count [, # reason]")

    def test_a_repeated_row_fails_naming_the_line(self):
        repo, _, push = with_baseline(self)
        bad = repo.commit({BASELINE: baseline(BASE, extra=["intent/A.java\tid\tside\t4"])})
        self.assertFails(repo.check(push, bad), f"::error file={BASELINE},line=8::", "line 8 repeats a row")

    def test_a_count_above_2147483647_fails_naming_the_line(self):
        repo, _, push = with_baseline(self)
        bad = repo.commit({BASELINE: baseline(BASE, extra=["intent/D.java\tcom\ttrade\t2147483648"])})
        self.assertFails(repo.check(push, bad), f"::error file={BASELINE},line=8::",
                         "line 8 has no count of at most 2147483647 written in the digits 0-9")

    def test_a_baseline_that_isnt_utf8_fails(self):
        repo, _, push = with_baseline(self)
        bad = repo.commit({BASELINE: baseline(BASE).encode("utf-8") + b"# r\xe9sum\xe9 in Latin-1\n"})
        self.assertFails(repo.check(push, bad), f"::error file={BASELINE}::", "it isn't UTF-8")

    def test_a_run_with_nothing_to_compare_passes_with_a_warning(self):
        repo, first = without_baseline(self)
        self.assertPasses(repo.check(NO_PUSH, first), "The commit itself first added the finance-word baseline",
                          "::warning::The finance-word baseline wasn't compared with anything")

    def test_the_annotation_points_at_the_row_that_rose_the_most(self):
        repo, _, push = with_baseline(self)
        rows = changed(side=3)
        rows[("intent/Z.java", "id", "side")] = 2  # 'side' moved 1 out of A.java, 2 into Z.java: up by 1 in all
        self.assertFails(repo.check(push, repo.commit({BASELINE: baseline(rows)})),
                         f"::error file={BASELINE},line=8::id 'side' totals 5", "its row for intent/Z.java, on this "
                         "line, rose the most: from 0 to 2")

    def test_an_unreadable_previous_push_fails_and_says_the_next_push_clears_it(self):
        repo, _, _ = with_baseline(self)
        bad = repo.commit({BASELINE: baseline(BASE, extra=["intent/D.java\tcom\ttrade\t+3"])})
        fixed = repo.commit({BASELINE: baseline(BASE)})
        self.assertFails(repo.check(bad, fixed), f"at the previous push ({bad[:12]}) can't be read",
                         "this run fails closed", "the next push clears it")

    def test_an_unreadable_merge_base_fails_and_says_the_default_branch_needs_the_fix(self):
        repo = Repo(self)
        tip = repo.commit({BASELINE: baseline(BASE, extra=["intent/D.java\tcom\ttrade"])})
        repo.default_branch_at(tip)
        push = repo.commit({BASELINE: baseline(BASE)})
        self.assertFails(repo.check(NO_PUSH, push), f"at the merge base with origin/main ({tip[:12]}) can't be read",
                         "the default branch's baseline is fixed")

    def test_an_unreadable_first_version_is_left_out_with_a_warning(self):
        repo = Repo(self)
        repo.default_branch_at(repo.commit({"notes.txt": "long before the baseline\n"}))
        first = repo.commit({BASELINE: baseline(BASE, extra=["intent/D.java\tcom\ttrade"])})
        fixed = repo.commit({BASELINE: baseline(BASE)})
        self.assertPasses(repo.check(NO_PUSH, fixed), f"::warning file={BASELINE}::The finance-word baseline in its "
                          f"first version ({first[:12]}) can't be read", "left out of the comparison")

    def test_a_baseline_taken_out_and_put_back_keeps_its_first_version(self):
        repo, first = without_baseline(self)
        repo.commit({BASELINE: None})
        back = repo.commit({BASELINE: baseline(changed(buy=9))})
        self.assertFails(repo.check(NO_PUSH, back), f"up from 2 in its first version ({first[:12]})")

    def test_a_baseline_gone_from_the_commit_but_at_a_point_fails(self):
        repo, tip, push = with_baseline(self)
        self.assertFails(repo.check(push, repo.commit({BASELINE: None})), f"::error file={BASELINE}::The "
                         f"finance-word baseline is gone, but it is there at the merge base with origin/main "
                         f"({tip[:12]}).")

    def test_a_shallow_checkout_fails(self):
        repo, _, push = with_baseline(self)
        shallow = tempfile.mkdtemp(prefix="neutrality-rises-shallow-")
        self.addCleanup(shutil.rmtree, shallow, True)
        repo.git("clone", "-q", "--depth", "1", "file://" + repo.dir, shallow)
        self.assertFails(run_check(shallow, NO_PUSH, push), "This isn't a full git checkout")


def workflow_steps():
    """The job's steps in order, each as its text: from its '- ' to the next one at the same indent."""
    with open(WORKFLOW, encoding="utf-8") as f:
        text = f.read()
    body = text[text.index("\n    steps:\n"):]
    indent = re.search(r"(?m)^( *)- ", body).group(1)
    starts = [m.start() for m in re.finditer(rf"(?m)^{indent}- ", body)]
    return [body[a:b] for a, b in zip(starts, starts[1:] + [len(body)])]


class Workflow(unittest.TestCase):

    def one_step(self, steps, pattern):
        """The index of the one step with a line (stripped) that the pattern matches in full."""
        found = [i for i, step in enumerate(steps) if any(re.fullmatch(pattern, line.strip())
                                                          for line in step.splitlines())]
        self.assertEqual(len(found), 1, f"one step of the workflow must have a line that matches {pattern!r}")
        return found[0]

    def has_line(self, step, line):
        self.assertIn(line, [l.strip() for l in step.splitlines()], step)

    def test_the_workflow_has_no_concurrency_group(self):
        # The check compares each push with the one before it, so no push's run may be cancelled for a newer one. In
        # a concurrency group GitHub cancels a waiting run when a newer one queues, even without cancel-in-progress.
        with open(WORKFLOW, encoding="utf-8") as f:
            keys = [m.group(1) for m in re.finditer(r"""(?m)^\s*(?:-\s+)?["']?([\w-]+)["']?\s*:""", f.read())]
        self.assertIn("jobs", keys)
        self.assertNotIn("concurrency", keys)
        self.assertNotIn("cancel-in-progress", keys)

    def test_the_self_tests_run_first_then_the_check_then_the_build_each_even_when_a_step_before_failed(self):
        steps = workflow_steps()
        self_tests = self.one_step(steps, re.escape("run: python3 -B -m unittest discover -s .github/scripts -p "
                                                    "'test_*.py'"))
        check = self.one_step(steps, re.escape('run: python3 -B .github/scripts/neutrality_rises.py "$DEFAULT_BRANCH" '
                                               '"$BEFORE"'))
        java = self.one_step(steps, r"- uses: actions/setup-java@\S+")
        build = self.one_step(steps, r"run: \./mvnw .*\btest\b.*")
        ran = self.one_step(steps, re.escape("run: python3 -B .github/scripts/safety_net_ran.py"))
        self.assertEqual(sorted([self_tests, check, java, build, ran]), [self_tests, check, java, build, ran])
        self.has_line(steps[check], "DEFAULT_BRANCH: ${{ github.event.repository.default_branch }}")
        self.has_line(steps[check], "BEFORE: ${{ github.event.before }}")
        for step in (check, java, build):
            self.has_line(steps[step], "if: ${{ !cancelled() }}")
        self.has_line(steps[build], "id: tests")
        self.has_line(steps[ran], "if: ${{ !cancelled() && steps.tests.outcome == 'success' }}")


if __name__ == "__main__":
    unittest.main()
