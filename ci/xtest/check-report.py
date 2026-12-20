#!/usr/bin/env python3
"""Reads the JUnit report of a run of OpenTDF's cross-SDK suite, and says
whether its green is a real one for the library.

A run of the suite is green when nothing failed. That is also what a run that
tested nothing looks like: every pair skipped, an adapter that says no to every
feature, a selection that matched nothing. So the report is read for what the
library claims:

- something ran for the SDK under test, and nothing failed, whichever SDK it
  was (`--min-passed` is the least number of its tests that passed);
- every feature that the library declares (`--features`, ci/xtest/features.txt)
  had its tests run and pass, at least as many as the file says: a feature is
  declared only when its tests pass;
- no test was skipped, in words that name the library, for a feature that is
  declared, which is what an adapter that says no to a feature it declares looks
  like (a skip that names the SDK on the other side of a pair is not the
  library's);
- every feature that is declared is one that the suite knows (`--suite-tdfs`),
  so that a typo does not declare a feature to nobody, and none is declared
  and left out (`--exclusions`) at once.

What is skipped is listed with its reason, and with the reason that
ci/xtest/exclusions.txt gives when the skip is for a feature that the library
leaves out and its words name the library, so that nothing is skipped in
silence.

Usage: check-report.py REPORT.xml --sdk ztdf@main [--min-passed N]
           [--features FILE] [--exclusions FILE] [--suite-tdfs tdfs.py]

Exit status: 0 when the report holds, 1 when it does not, 2 when it cannot be
read.
"""

import argparse
import re
import sys
import xml.etree.ElementTree as ET
from collections import Counter, namedtuple

Case = namedtuple("Case", "id outcome reason")
Feature = namedtuple("Feature", "name evidence floor")


class Unreadable(Exception):
    """A file that the check cannot make sense of."""


def read_report(path):
    """The cases of a JUnit report: their id (`file.py::test[params]`), whether
    they passed, failed or were skipped, and why."""
    try:
        root = ET.parse(path).getroot()
    except (OSError, ET.ParseError) as error:
        raise Unreadable(f"{path}: cannot read the report: {error}") from error
    cases = []
    for case in root.iter("testcase"):
        file = case.get("classname", "").replace(".", "/") + ".py"
        case_id = f"{file}::{case.get('name', '')}"
        outcome, reason = "passed", ""
        for child in case:
            if child.tag in ("failure", "error"):
                outcome, reason = "failed", child.get("message") or child.text or ""
            elif child.tag == "skipped":
                outcome, reason = "skipped", child.get("message") or child.text or ""
        cases.append(Case(case_id, outcome, " ".join(reason.split())))
    return cases


def table_lines(path):
    """The lines of a table file that are not blank or comments."""
    try:
        text = open(path, encoding="utf-8").read()
    except OSError as error:
        raise Unreadable(f"{path}: cannot read the file: {error}") from error
    for number, line in enumerate(text.splitlines(), 1):
        if line.strip() and not line.lstrip().startswith("#"):
            yield number, line


def read_features(path):
    """The features that ci/xtest/features.txt declares: `FEATURE | TESTS |
    FLOOR`, the tests being the starts of pytest node ids, separated by commas."""
    features = []
    for number, line in table_lines(path):
        columns = [column.strip() for column in line.split("|")]
        if len(columns) < 3 or not columns[0] or not columns[1] or not columns[2].isdigit():
            raise Unreadable(f"{path}:{number}: malformed, FEATURE | TESTS | FLOOR expected: {line}")
        evidence = [test.strip() for test in columns[1].split(",") if test.strip()]
        features.append(Feature(columns[0], evidence, int(columns[2])))
    return features


Exclusion = namedtuple("Exclusion", "phrases why")


def read_exclusions(path):
    """What ci/xtest/exclusions.txt leaves out: the features, each with the
    words by which a skip names it and its reason, and the tests that are not
    taken, with theirs. A line is `feature NAME, PHRASE... | WHY`: a skip is for
    the feature when its reason holds `[NAME]`, `support NAME` or a phrase."""
    features, deselected = {}, {}
    for number, line in table_lines(path):
        head, _, why = line.partition("|")
        names = [name.strip() for name in head.split(",")]
        words = names[0].split()
        if len(words) != 2 or words[0] not in ("feature", "deselect"):
            raise Unreadable(f"{path}:{number}: malformed, feature NAME | WHY or deselect TEST | WHY expected: {line}")
        if words[0] == "feature":
            phrases = [f"[{words[1]}]", f"support {words[1]}"] + [name for name in names[1:] if name]
            features[words[1]] = Exclusion(phrases, why.strip())
        else:
            deselected[words[1]] = why.strip()
    return features, deselected


def read_suite_features(path):
    """The features that the suite knows: the strings of `feature_type` in its
    tdfs.py, the comments left out."""
    try:
        text = open(path, encoding="utf-8").read()
    except OSError as error:
        raise Unreadable(f"{path}: cannot read the file: {error}") from error
    block = re.search(r"^feature_type = Literal\[\n(.*?)^\]", text, re.DOTALL | re.MULTILINE)
    if not block:
        raise Unreadable(f"{path}: no `feature_type = Literal[...]` to read the suite's features from")
    return set(re.findall(r'^\s*"([A-Za-z0-9_-]+)",?\s*$', block.group(1), re.MULTILINE))


def is_test_of(case_id, start):
    """Whether the case is the test that `start` names: its node id up to the
    parameters, whatever they are, or only the cases whose parameters hold what
    follows a tilde (`file.py::test~case`), and not another test that begins
    like it."""
    test, _, parameter = start.partition("~")
    if case_id != test and not case_id.startswith(test + "["):
        return False
    return parameter in case_id[len(test) :]


def problems_of(cases, args):
    """What is wrong with the report, one sentence for each."""
    problems = []
    of_sdk = [case for case in cases if args.sdk in case.id]
    passed = [case for case in of_sdk if case.outcome == "passed"]

    if not of_sdk:
        problems.append(f"nothing ran for {args.sdk}: no test of the report names it ({len(cases)} tests in all)")
    failed = [case for case in cases if case.outcome == "failed"]
    for case in failed[:10]:
        problems.append(f"{case.id} failed: {case.reason[:160]}")
    if len(failed) > 10:
        problems.append(f"... and {len(failed) - 10} other tests failed")
    if args.min_passed and len(passed) < args.min_passed:
        problems.append(f"only {len(passed)} tests passed for {args.sdk}, at least {args.min_passed} must")

    declared = {feature.name for feature in args.features}
    for feature in args.features:
        count = sum(1 for case in passed if any(is_test_of(case.id, start) for start in feature.evidence))
        if count < feature.floor:
            skipped = [
                case
                for case in of_sdk
                if case.outcome == "skipped" and any(is_test_of(case.id, start) for start in feature.evidence)
            ]
            why = f" (skipped: {skipped[0].reason[:140]})" if skipped else ""
            problems.append(
                f"the feature {feature.name} is declared, and {count} of its tests "
                f"({', '.join(feature.evidence)}) passed, at least {feature.floor} must{why}"
            )
        if feature.name in args.excluded_features:
            problems.append(f"the feature {feature.name} is declared and excluded at once")
    for case in of_sdk:
        if case.outcome != "skipped" or args.sdk not in case.reason:
            # A cell can skip because the SDK on its other side lacks a feature,
            # now that the library encrypts as well: that says nothing of it.
            continue
        for name in declared:
            if f"[{name}]" in case.reason or f"support {name}" in case.reason:
                problems.append(f"{case.id} was skipped for the feature {name}, which is declared: {case.reason[:140]}")
    if args.suite_features is not None:
        for feature in args.features:
            if feature.name not in args.suite_features:
                problems.append(f"the feature {feature.name} is declared, and the suite does not know it")
    return problems


def summary(cases, args):
    """The counts of the report, and what was skipped, and why."""
    of_sdk = [case for case in cases if args.sdk in case.id]
    counts = Counter(case.outcome for case in of_sdk)
    lines = [
        f"{len(cases)} tests in the report, {len(of_sdk)} of them for {args.sdk}: "
        f"{counts['passed']} passed, {counts['failed']} failed, {counts['skipped']} skipped."
    ]
    for feature in args.features:
        count = sum(
            1
            for case in of_sdk
            if case.outcome == "passed" and any(is_test_of(case.id, start) for start in feature.evidence)
        )
        lines.append(f"  declared {feature.name}: {count} passed (at least {feature.floor})")
    reasons = Counter(case.reason for case in of_sdk if case.outcome == "skipped")
    if reasons:
        lines.append(f"Skipped for {args.sdk}, by reason:")
        for reason, count in sorted(reasons.items(), key=lambda item: (-item[1], item[0])):
            why = ""
            for name, excluded in args.excluded_features.items():
                # Only a skip that names the library is for what it leaves out.
                if args.sdk in reason and any(phrase in reason for phrase in excluded.phrases):
                    why = f"  <- {name} is left out: {excluded.why}"
                    break
            lines.append(f"  {count:4d}  {reason[:150]}{why}")
    return lines


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("report")
    parser.add_argument("--sdk", required=True, help="the SDK under test, as the suite names it in test ids")
    parser.add_argument("--min-passed", type=int, default=0)
    parser.add_argument("--features")
    parser.add_argument("--exclusions")
    parser.add_argument("--suite-tdfs")
    args = parser.parse_args(argv)
    try:
        cases = read_report(args.report)
        args.features = read_features(args.features) if args.features else []
        args.excluded_features, _ = read_exclusions(args.exclusions) if args.exclusions else ({}, {})
        args.suite_features = read_suite_features(args.suite_tdfs) if args.suite_tdfs else None
    except Unreadable as error:
        print(f"check-report: {error}", file=sys.stderr)
        return 2
    print("\n".join(summary(cases, args)))
    problems = problems_of(cases, args)
    for problem in problems:
        print(f"FAIL: {problem}", file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
