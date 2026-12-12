#!/usr/bin/env python3
"""No finance word's total in the baseline is higher than at the merge base with the default branch, at the previous
push, or in the baseline's first version.

NeutralityRatchetTest holds the engine's code to the committed baseline file by file, so a row raised by hand in the
same push passes it. This script holds the baseline itself. For each word (stream and token), the sum of its counts
over all files in the baseline at the commit may not be higher than in the baseline:
  (a) at each merge base of the commit and origin/<default branch>,
  (b) at the previous push's commit (github.event.before), and
  (c) in its first version, a fixed floor: the commit in the commit's history that first added the file at its path,
      one that has the file there while none of its parents has and that no other such commit comes before. When
      separate lines of history added it (a cherry-pick of that commit does), the oldest of them by commit time.
There is no exemption. A finance word that must stay goes in the allow file, which the test takes off the counts, so
the baseline never has to go up. A word in the baseline at the commit and not at a point rose from 0.

Only the commit and the points are read, not the commits between them, so a push is compared as one change: rows
taken out and put back in the same push, as when a file is renamed or split in one commit or over several, keep every
total and pass. Rows put back in a later push than the one that took them out are a rise against the previous push,
which doesn't have them: a revert that brings words back, pushed after the change it reverts, or a move whose two
halves are pushed apart, fails the later push's run.

The floor: totals only fall by design, and rows moved within one push never take a total above where it started, so a
baseline whose totals never went above its first version's never trips it. It catches a raise above the first version
that (a) and (b) let through: after a push marked [skip ci], after a red run left as it was, in a new branch's first
push and after a force-push. It doesn't catch a raise back up to a level the totals had fallen from, nor a raise folded
into the first version itself by rewriting history: the previous push covers the first when the run of the push with the
raise is heeded, and on any branch but the default one, once the default branch has the baseline, the merge base covers
either one where it takes a total above the merge base's. The floor trusts the first version as it was committed: if the
commit that first added the file held a move half done (rows taken out, not yet put back), its totals are lower than the
finished move's, and every later run fails on those words until that commit is rewritten or the baseline moves to a new
path (in this script and in the test), which starts a new first version. In the same way, when separate lines of history
added the file with different rows, the oldest add is the floor, and a commit that keeps a newer add's higher total
fails on that word. A first version that can't be read is left out of the comparison with a warning, since failing on it
would fail every later run too.

What that leaves uncovered:
  - A raise back up to a level the totals had fallen from (no higher than the first version, nor than the merge base's
    baseline where it has one) in a push whose own run didn't compare it with the push before it, or whose failed run
    was left as it was: a push marked [skip ci] (GitHub starts no run for it; the next run compares with it, and the
    floor still applies to that run), a push whose run failed on it and was left red or was cancelled by hand (the
    workflow itself never cancels a run), a new branch's first push, a run that isn't a push, a push after one that
    rewrote the branch's history, when the previous push isn't in the checkout, and a push right after one that took the
    baseline out, since the previous push then has no baseline.
  - A run on the default branch is its own merge base, so a push there is compared with the previous push and the
    floor only. While the default branch has no baseline (or the branch has no history in common with it), the same
    holds on every branch. Once it has one, every run on another branch compares with it too, which fails each run
    whose totals are above the merge base's.
  - Edits to the guard's own files in the same push: this script, the workflow, the test and the baseline's path can be
    changed together with a raise. Review covers those, or CODEOWNERS on .github/ and the intent guard, contract and
    golden test folders with code owner review required, which is a repo setting. Review also covers a back-dated
    history merged in: when separate lines of history added the baseline, the oldest by commit time is the floor, and
    whoever makes a commit sets its time.
A run that compared the baseline with nothing ends with a warning that says so.

A point is skipped, with a notice, when the baseline file isn't there; when the point doesn't exist (a new branch's
first push and a run that isn't a push have no previous push, a previous push given as something other than a commit
id names none, a push that rewrote the branch's history can leave the previous push out of the checkout, and a commit
with no history in common with the default branch has no merge base); when it is the commit itself (a run on the
default branch is its own merge base, and the push that adds the baseline is its first version); or when the first
version is a commit already compared as another point.

Exit 1 when a total is higher; when the baseline at the commit, at a merge base or at the previous push can't be read
the way the test reads its rows: the file isn't UTF-8, or a line that isn't blank or a '#' line isn't path, stream,
token, count [, # reason] with a count written in the digits 0-9 and at most 2147483647, or repeats a row (the test
refuses each of these too; what else the test checks, such as a count of 0, the order of the rows and the '#' header
lines, is left to the test, which fails on it); when the baseline is gone from the commit but is at a point; or when
the checkout can't show the history (the workflow checks out with fetch-depth: 0).

The baseline is the file at BASELINE below, which NeutralityRatchetTest checks is the file it reads. It is read at
that path at every point, so a point that has the file only at another path, as after it was moved, is skipped as one
without it, and its first version is the commit that first added it at this path.

Usage: neutrality_rises.py <default branch> [<previous push's commit> [<commit>]]   (the commit defaults to HEAD)
"""
import re
import subprocess
import sys
import unicodedata

BASELINE = "src/test/resources/intent/guard/neutrality-baseline.tsv"
ALLOW = "src/test/resources/intent/guard/neutrality-allow.tsv"
STREAMS = ("id", "str", "shape", "com", "res")
COUNT = re.compile(r"[0-9]+")  # [0-9], not \d or int() alone: both take the digits of other scripts too
MAX_COUNT = 2**31 - 1  # the test reads a count as a Java int
COMMIT_ID = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
MERGE_BASE, PREVIOUS, FIRST = "merge base", "previous push", "first version"


class Unreadable(Exception):
    """A baseline the test wouldn't read: the line (0 for the whole file) and why."""

    def __init__(self, line, why):
        super().__init__(why)
        self.line = line
        self.why = why


def git(*args, stdin=None):
    return subprocess.run(["git", *args], input=stdin, capture_output=True)


def failed(what, r):
    return RuntimeError(f"git {what} failed: {r.stderr.decode(errors='replace').strip()}")


def commit(ref):
    """The commit ref names in this checkout, or None."""
    r = git("rev-parse", "--verify", "--quiet", ref + "^{commit}")
    return r.stdout.decode("ascii").strip() if r.returncode == 0 else None


def blob(at):
    """The baseline's blob at that commit, or None when the commit has no such file. A git failure is an error, never a
    missing file."""
    listed = git("ls-tree", "-z", at, "--", BASELINE)
    if listed.returncode != 0:
        raise failed(f"ls-tree {at[:12]}", listed)
    for entry in listed.stdout.decode("utf-8", errors="replace").split("\0"):
        meta, _, path = entry.partition("\t")
        if path == BASELINE and meta.split()[1] == "blob":
            return meta.split()[2]
    return None


def text(oid):
    shown = git("cat-file", "blob", oid)
    if shown.returncode != 0:
        raise failed(f"cat-file {oid[:12]}", shown)
    try:
        return shown.stdout.decode("utf-8")
    except UnicodeDecodeError as e:
        raise Unreadable(0, f"it isn't UTF-8 ({e})")


def lines(content):
    """Lines as Java's Files.readAllLines splits them: at \\n, \\r and \\r\\n."""
    return content.replace("\r\n", "\n").replace("\r", "\n").split("\n")


def java_whitespace(ch):
    """Java's Character.isWhitespace: the Unicode space separators except the no-break ones, and ASCII's spacing
    controls."""
    if ch in "\t\n\x0b\x0c\r\x1c\x1d\x1e\x1f":
        return True
    return unicodedata.category(ch) in ("Zs", "Zl", "Zp") and ch not in "   "


def blank(line):
    """Java's String.isBlank, which the test uses to skip a line."""
    return all(java_whitespace(ch) for ch in line)


def fields(line):
    """Tab-separated fields as Java's String.split reads them: trailing empty fields are dropped."""
    parts = line.split("\t")
    while parts and parts[-1] == "":
        parts.pop()
    return parts


def count(field):
    """A count as the test reads it: the digits 0-9 only, leading zeros allowed, at most 2147483647. None otherwise.
    The length is checked before int(), which refuses a string of more than 4300 digits."""
    if not COUNT.fullmatch(field):
        return None
    digits = field.lstrip("0") or "0"
    if len(digits) > len(str(MAX_COUNT)) or int(digits) > MAX_COUNT:
        return None
    return int(digits)


def quoted(line):
    """The line for a message, cut to its first 200 characters."""
    return repr(line) if len(line) <= 200 else f"{line[:200]!r}... ({len(line)} characters)"


def rows(content):
    """(path, stream, token) to (count, line), each row read as the test's parseBaseline reads it. A line that isn't
    path, stream, token, count [, # reason], a count the test wouldn't read, and a repeated row are Unreadable (the
    test refuses each of these too), so no row is left out."""
    out = {}
    for number, line in enumerate(lines(content), start=1):
        if blank(line) or line.startswith("#"):
            continue
        c = fields(line)
        if len(c) < 4 or (len(c) > 4 and not c[4].startswith("#")) or c[1] not in STREAMS:
            raise Unreadable(number, f"line {number} isn't path, stream, token, count [, # reason]: {quoted(line)}")
        n = count(c[3])
        if n is None:
            raise Unreadable(number, f"line {number} has no count of at most {MAX_COUNT} written in the digits 0-9: "
                                     f"{quoted(line)}")
        if (c[0], c[1], c[2]) in out:
            raise Unreadable(number, f"line {number} repeats a row: {quoted(line)}")
        out[(c[0], c[1], c[2])] = (n, number)
    return out


def totals(read):
    """(stream, token) to the sum of its counts over all paths."""
    out = {}
    for (_, stream, token), (n, _) in read.items():
        out[(stream, token)] = out.get((stream, token), 0) + n
    return out


def order(word):
    stream, token = word
    return STREAMS.index(stream), token


def merge_bases(head, tip):
    """Every merge base of the two commits (more than one only after criss-cross merges); empty when they share no
    history."""
    r = git("merge-base", "--all", head, tip)
    if r.returncode == 1 and not r.stdout.strip():
        return []
    if r.returncode != 0:
        raise failed("merge-base", r)
    return r.stdout.decode("ascii").split()


def is_ancestor(a, b):
    r = git("merge-base", "--is-ancestor", a, b)
    if r.returncode not in (0, 1):
        raise failed("merge-base --is-ancestor", r)
    return r.returncode == 0


def first_version(head):
    """The commit whose baseline is the floor, (c) above, or None when head's history has none."""
    touched = git("rev-list", "--full-history", head, "--", BASELINE)
    if touched.returncode != 0:
        raise failed("rev-list", touched)
    candidates = touched.stdout.decode("ascii").split()
    if not candidates:
        return None
    # Their real parents: without a path, rev-list rewrites no parents.
    listed = git("rev-list", "--no-walk=unsorted", "--parents", "--stdin", stdin="\n".join(candidates).encode() + b"\n")
    if listed.returncode != 0:
        raise failed("rev-list --parents", listed)
    parents = {}
    for line in listed.stdout.decode("ascii").splitlines():
        if line.strip():
            c, *ps = line.split()
            parents[c] = ps
    every = sorted(set(candidates) | {p for ps in parents.values() for p in ps})
    checked = git("cat-file", "--batch-check", stdin="".join(f"{c}:{BASELINE}\n" for c in every).encode())
    if checked.returncode != 0:
        raise failed("cat-file --batch-check", checked)
    answers = checked.stdout.decode("utf-8", errors="replace").splitlines()
    if len(answers) != len(every):
        raise RuntimeError("git cat-file --batch-check gave an answer per line that doesn't match the question")
    has = {c for c, answer in zip(every, answers) if answer.split()[1:2] == ["blob"]}
    added = [c for c in candidates if c in has and not any(p in has for p in parents.get(c, []))]
    first = [c for c in added if not any(o != c and is_ancestor(o, c) for o in added)]
    if len(first) <= 1:
        return first[0] if first else None
    dated = git("show", "-s", "--format=%ct %H", *first)
    if dated.returncode != 0:
        raise failed("show", dated)
    when = [line.split() for line in dated.stdout.decode("ascii").splitlines() if line.strip()]
    return min((int(seconds), c) for seconds, c in when)[1]


def points(head, default_branch, before, with_first):
    """(a), (b) and (c): the commits to compare with, as (where, commit, kind), after a notice for each one skipped.
    None when the checkout can't show the default branch."""
    tip = commit(f"refs/remotes/origin/{default_branch}")
    if tip is None:
        print(f"::error::origin/{default_branch} isn't in this checkout, so the finance-word baseline can't be "
              f"compared with the default branch. The checkout needs all branches and their history (fetch-depth: 0).")
        return None
    out = []
    bases = merge_bases(head, tip)
    if not bases:
        print(f"::notice::The commit has no history in common with origin/{default_branch}: no merge base to compare "
              f"the finance-word baseline with.")
    elif head in bases:
        print(f"::notice::The commit is already on origin/{default_branch} (a run on the default branch is its own "
              f"merge base): the comparison with the merge base is skipped.")
    else:
        out += [(f"at the merge base with origin/{default_branch} ({b[:12]})", b, MERGE_BASE) for b in bases]

    previous = commit(before) if COMMIT_ID.fullmatch(before) else None
    if not before or set(before) == {"0"}:
        print("::notice::There is no previous push (a new branch's first push, or a run that isn't a push): the "
              "comparison with it is skipped.")
    elif not COMMIT_ID.fullmatch(before):
        print("::notice::The previous push's commit isn't a commit id: the comparison with it is skipped.")
    elif previous is None:
        print(f"::notice::The previous push's commit {before[:12]} isn't in this checkout, as after a push that "
              f"rewrote the branch's history: the comparison with it is skipped.")
    elif previous == head:
        print("::notice::The previous push is the commit itself: the comparison with it is skipped.")
    else:
        out.append((f"at the previous push ({previous[:12]})", previous, PREVIOUS))

    if with_first:
        first = first_version(head)
        if first is None:
            print(f"::notice::No commit in the commit's history added {BASELINE}: the comparison with its first "
                  f"version is skipped.")
        elif first == head:
            print("::notice::The commit itself first added the finance-word baseline at its path: the comparison with "
                  "its first version is skipped.")
        elif any(first == at for _, at, _ in out):
            where = next(where for where, at, _ in out if at == first)
            print(f"::notice::The finance-word baseline's first version is the commit compared {where}, so it isn't "
                  f"compared twice.")
        else:
            out.append((f"in its first version ({first[:12]})", first, FIRST))
    return out


def main(argv):
    if len(argv) < 2 or not argv[1].strip():
        print("::error::Usage: neutrality_rises.py <default branch> [<previous push's commit> [<commit>]]")
        return 1
    default_branch = argv[1].strip()
    before = argv[2].strip() if len(argv) > 2 else ""
    at = argv[3].strip() if len(argv) > 3 else "HEAD"

    shallow = git("rev-parse", "--is-shallow-repository")
    if shallow.returncode != 0 or shallow.stdout.decode("ascii").strip() != "false":
        print("::error::This isn't a full git checkout, so the finance-word baseline can't be compared with the "
              "default branch, the previous push or its first version. The checkout needs all branches and their "
              "history (fetch-depth: 0).")
        return 1
    head = commit(at)
    if head is None:
        print(f"::error::{at} isn't a commit in this checkout.")
        return 1
    try:
        now_blob = blob(head)
        compare_with = points(head, default_branch, before, now_blob is not None)
        if compare_with is None:
            return 1
        return compare(now_blob, compare_with, default_branch)
    except RuntimeError as e:
        print(f"::error::The finance-word baseline couldn't be compared: {e}")
        return 1


def unreadable_at(where, kind, why, default_branch):
    """The problem for a point whose baseline can't be read, the commit's own being readable: an error that says what
    clears it, or for the first version a warning. True when it fails the run."""
    if kind == FIRST:
        print(f"::warning file={BASELINE}::The finance-word baseline {where} can't be read the way the test reads it, "
              f"so it is left out of the comparison: {why}. Every later commit has the same first version, so failing "
              f"on it would fail every run from here on.")
        return False
    if kind == PREVIOUS:
        clears = ("Nothing can be compared with it, so this run fails closed. The next push is compared with this one "
                  "instead, whose baseline can be read, so the next push clears it.")
    else:
        clears = (f"Every run whose merge base it is fails until the default branch's baseline is fixed: fix it on "
                  f"origin/{default_branch}, then bring the fix into this branch (merge or rebase), which moves the "
                  f"merge base.")
    print(f"::error file={BASELINE}::The finance-word baseline {where} can't be read the way the test reads it: "
          f"{why}. {clears}")
    return True


def compare(now_blob, compare_with, default_branch):
    """Each word's total at the commit against its lowest total at the points; 1 when one is higher, when the baseline
    at the commit, at a merge base or at the previous push can't be read, or when it is gone from the commit but at a
    point."""
    there = []  # (where, blob, kind) of the points that have the baseline
    for where, at, kind in compare_with:
        oid = blob(at)
        if oid is None:
            print(f"::notice::{BASELINE} isn't {where}: the comparison with it is skipped.")
        else:
            there.append((where, oid, kind))
    if now_blob is None:
        if there:
            print(f"::error file={BASELINE}::The finance-word baseline is gone, but it is there {there[0][0]}.")
            return 1
        print("::warning::The finance-word baseline isn't in the commit, and it wasn't compared with anything (see the "
              "notices above).")
        return 0
    try:
        now = rows(text(now_blob))
    except Unreadable as e:
        where = f"file={BASELINE},line={e.line}" if e.line else f"file={BASELINE}"
        print(f"::error {where}::The finance-word baseline can't be read the way the test reads it, so it can't be "
              f"compared: {e.why}.")
        return 1

    fails = False
    compared = []  # (where, rows): merge bases, previous push, first version; a tie names the first of them
    for where, oid, kind in there:
        try:
            compared.append((where, rows(text(oid))))
        except Unreadable as e:
            fails = unreadable_at(where, kind, e.why, default_branch) or fails

    if not compared:
        if not fails:
            print("::warning::The finance-word baseline wasn't compared with anything (see the notices above).")
        return 1 if fails else 0

    now_totals = totals(now)
    was_totals = [totals(read) for _, read in compared]
    risen = 0
    for word in sorted(now_totals, key=order):
        total = now_totals[word]
        lowest, i = min((was.get(word, 0), i) for i, was in enumerate(was_totals))
        if total <= lowest:
            continue
        risen += 1
        stream, token = word
        path, line, was, n = most_risen(now, compared[i][1], word)
        print(f"::error file={BASELINE},line={line}::{stream} '{token}' totals {total} over all files in the baseline, "
              f"up from {lowest} {compared[i][0]}; its row for {path}, on this line, rose the most: from {was} to {n}. "
              f"Finance words may only leave the engine, so a word's total in the baseline may not go up: bring this "
              f"word's rows back down to a total of {lowest}, then take the words out of the code again or list them "
              f"in the allow file ({ALLOW}) with the plan item (M<n>) behind them. Rows moved with their words, as for "
              f"a renamed or split file, keep the total when they are taken out and put back in the same push.")
    if risen:
        print(f"{risen} finance word(s) have a higher total in the baseline than in one it was compared with.")
        return 1
    if fails:
        return 1
    print(f"No finance word's total in the baseline is higher than {list_of(where for where, _ in compared)}.")
    return 0


def most_risen(now, was_rows, word):
    """The word's row at the commit whose count rose the most against the point's same row (0 where the point has
    none), the first of them in the file when several rose as much: (path, line, count at the point, count now). A
    word whose total rose has at least one such row."""
    best, best_rise = None, None
    for (path, stream, token), (n, line) in now.items():  # in the file's order
        if (stream, token) != word:
            continue
        was = was_rows.get((path, stream, token), (0, 0))[0]
        if best_rise is None or n - was > best_rise:
            best, best_rise = (path, line, was, n), n - was
    return best


def list_of(items):
    items = list(items)
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " or " + items[-1]


if __name__ == "__main__":
    sys.exit(main(sys.argv))
