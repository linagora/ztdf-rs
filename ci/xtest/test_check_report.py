"""The offline test of ci/xtest/check-report.py, which reads the JUnit report of
a run of OpenTDF's cross-SDK suite and says whether its green is a real one for
the library: the features that the library declares did run, and passed, and
nothing was left out without a reason.

It runs the script as the job does, on reports made here, so that it needs no
platform and no suite. Run it with `python3 -I ci/xtest/test_check_report.py`.
"""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from xml.sax.saxutils import quoteattr

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "check-report.py"

FEATURES = """\
# declared
hexless | test_tdfs.py::test_tdf_spec_target_430 | 3
chunky | test_tdfs.py::test_chunky_roundtrip | 3
reject_empty_key_access | test_empty_key_access.py::test_empty_key_access_is_refused | 2
zip64-offset-bounds | test_zip.py::test_cases~offset_int64, test_zip.py::test_other | 2
"""

EXCLUSIONS = """\
# left out
deselect test_tdfs.py::test_tdf_spec_target_422 | 4.2.2 is out of scope
feature assertions | assertions are refused
feature multikao, duplicate KAOs | several key access objects are refused
"""

# The part of the suite's tdfs.py that lists the features it knows.
TDFS = '''\
feature_type = Literal[
    "assertions",
    # A comment that names "chunky" is not a feature.
    "better-messages-2024",
    "chunky",
    "hexless",
    "multikao",
    "reject_empty_key_access",
    "zip64-offset-bounds",
]
'''

ENCRYPTERS = ("go@v0.42.0", "java@v0.20.1", "js@v0.24.0")


def cell(file, test, outcome="pass", params=None, reason=""):
    """A test case of a report: its file, its test, what became of it."""
    params = params if params is not None else "small-{enc}-ztdf@main-in_focus0"
    return (file, test, params, outcome, reason)


def healthy():
    """The cases of a run that is what the job wants: every declared feature has
    all of its tests passed, one for each of the SDKs that encrypt."""
    cases = []
    for encrypter in ENCRYPTERS:
        for test in ("test_tdf_roundtrip", "test_tdf_spec_target_430"):
            cases.append(cell("test_tdfs", test, params=f"small-{encrypter}-ztdf@main-in_focus0"))
        cases.append(cell("test_tdfs", "test_chunky_roundtrip", params=f"{encrypter}-ztdf@main-in_focus0"))
    for mode in ("verify", "no-verify"):
        cases.append(cell("test_empty_key_access", "test_empty_key_access_is_refused", params=f"ztdf@main-in_focus0-{mode}"))
    # Two cells of one test, which the feature is told apart by their parameters.
    for case in ("locator_offset_int64", "directory_offset_int64", "something_else"):
        cases.append(cell("test_zip", "test_cases", params=f"js@v0.24.0-ztdf@main-in_focus0-{case}"))
    return cases


def junit(cases):
    """The JUnit report of pytest for these cases."""
    lines = ['<?xml version="1.0" encoding="utf-8"?><testsuites><testsuite name="pytest">']
    for file, test, params, outcome, reason in cases:
        name = f"{test}[{params}]" if params else test
        head = f"<testcase classname={quoteattr(file)} name={quoteattr(name)}"
        if outcome == "pass":
            lines.append(head + " />")
        elif outcome == "skip":
            lines.append(f'{head}><skipped type="pytest.skip" message={quoteattr(reason)}>x</skipped></testcase>')
        elif outcome == "fail":
            lines.append(f"{head}><failure message={quoteattr(reason or 'it failed')}>trace</failure></testcase>")
        else:
            lines.append(f"{head}><error message={quoteattr(reason or 'it broke')}>trace</error></testcase>")
    lines.append("</testsuite></testsuites>")
    return "\n".join(lines)


class CheckReport(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        (self.dir / "features.txt").write_text(FEATURES)
        (self.dir / "exclusions.txt").write_text(EXCLUSIONS)
        (self.dir / "tdfs.py").write_text(TDFS)

    def check(self, cases=None, xml=None, extra=(), features=True):
        """Runs the script on a report: its status, its output and its errors."""
        report = self.dir / "report.xml"
        report.write_text(xml if xml is not None else junit(cases))
        args = [sys.executable, "-I", str(SCRIPT), str(report), "--sdk", "ztdf@main"]
        if features:
            args += [
                "--features", str(self.dir / "features.txt"),
                "--exclusions", str(self.dir / "exclusions.txt"),
                "--suite-tdfs", str(self.dir / "tdfs.py"),
            ]
        result = subprocess.run(args + list(extra), capture_output=True, text=True)
        return result.returncode, result.stdout, result.stderr

    def assertFails(self, status, err, *words):
        self.assertEqual(status, 1, err)
        for word in words:
            self.assertIn(word, err)

    def test_a_run_that_did_what_was_declared_passes(self):
        status, out, err = self.check(healthy(), extra=["--min-passed", "9"])
        self.assertEqual(status, 0, err)
        self.assertEqual(err, "")
        self.assertIn("hexless", out)

    def test_an_empty_report_fails(self):
        status, _, err = self.check([])
        self.assertFails(status, err, "nothing ran")

    def test_a_report_of_pairs_that_all_skipped_fails(self):
        cases = [cell("test_tdfs", "test_tdf_roundtrip", "skip", reason="Not in focus") for _ in range(3)]
        status, _, err = self.check(cases)
        self.assertFails(status, err, "hexless")

    def test_a_failed_test_fails_the_report(self):
        cases = healthy() + [cell("test_tdfs", "test_tdf_with_altered_root_sig", "fail", reason="assert b'root' in b'x'")]
        status, _, err = self.check(cases)
        self.assertFails(status, err, "test_tdf_with_altered_root_sig", "assert b'root'")

    def test_an_errored_test_fails_the_report(self):
        cases = healthy() + [cell("test_zip_conformance", "test_zip64_extra_field", "error", reason="setup failed")]
        status, _, err = self.check(cases)
        self.assertFails(status, err, "test_zip64_extra_field")

    def test_a_failure_of_another_sdk_fails_the_report_too(self):
        cases = healthy() + [cell("test_tdfs", "test_manifest_validity", "fail", params="small-java@v0.20.1-in_focus0")]
        status, _, err = self.check(cases)
        self.assertFails(status, err, "test_manifest_validity")

    def test_a_feature_with_fewer_passes_than_its_floor_fails(self):
        cases = [c for c in healthy() if not ("test_chunky_roundtrip" in c[1] and "js@" in c[2])]
        status, _, err = self.check(cases)
        self.assertFails(status, err, "chunky", "2", "3")

    def test_a_feature_whose_tests_skipped_fails_and_says_why(self):
        cases = [c for c in healthy() if c[1] != "test_chunky_roundtrip"]
        cases += [
            cell("test_tdfs", "test_chunky_roundtrip", "skip", params=f"{e}-ztdf@main-in_focus0",
                 reason="ztdf@main sdk doesn't yet support [chunky]: ct.tdf omits per-segment sizes")
            for e in ENCRYPTERS
        ]
        status, _, err = self.check(cases)
        self.assertFails(status, err, "chunky", "declared", "doesn't yet support [chunky]")

    def test_a_skip_for_a_feature_that_is_declared_fails_even_above_the_floor(self):
        cases = healthy() + [
            cell("test_tdfs", "test_other", "skip", reason="ztdf@main sdk doesn't yet support [hexless]")
        ]
        status, _, err = self.check(cases)
        self.assertFails(status, err, "hexless", "test_other")

    def test_skips_for_features_that_are_not_declared_are_listed_with_their_reason(self):
        cases = healthy() + [
            cell("test_tdf_assertions", "test_tdf_assertions_unkeyed", "skip",
                 reason="ztdf@main sdk doesn't yet support assertions"),
            cell("test_tdfs", "test_tdf_with_duplicate_kao_same_kas", "skip",
                 reason="ztdf@main sdk doesn't support duplicate KAOs on the same KAS+split"),
            cell("test_tdfs", "test_x", "skip", reason="Not in focus"),
        ]
        status, out, err = self.check(cases)
        self.assertEqual(status, 0, err)
        self.assertIn("multikao", out)
        self.assertIn("several key access objects are refused", out)
        self.assertIn("Not in focus", out)

    def test_a_skip_for_a_declared_feature_is_found_with_or_without_brackets(self):
        cases = healthy() + [
            cell("test_tdfs", "test_other", "skip", reason="Decrypt SDK ztdf@main doesn't support hexless integrity information")
        ]
        status, _, err = self.check(cases)
        self.assertFails(status, err, "hexless", "test_other")

    def test_a_skip_that_names_another_sdk_is_not_the_librarys(self):
        # The library encrypts too, so a cell can skip because the SDK that
        # decrypts lacks a feature, whatever the library declares or leaves out.
        cases = healthy() + [
            cell("test_tdfs", "test_other", "skip", reason="go@v0.42.0 sdk doesn't yet support [hexless]"),
            cell("test_tdfs", "test_another", "skip", reason="go@v0.42.0 sdk doesn't yet support [multikao]"),
        ]
        status, out, err = self.check(cases)
        self.assertEqual(status, 0, err)
        self.assertIn("go@v0.42.0 sdk doesn't yet support [multikao]", out)
        self.assertNotIn("several key access objects are refused", out)

    def test_the_cases_of_a_test_are_told_apart_by_their_parameters(self):
        # One of the two cells that show zip64-offset-bounds is missing: of the
        # three cells of the test, only the other ones passed.
        cases = [c for c in healthy() if "directory_offset_int64" not in c[2]]
        status, _, err = self.check(cases)
        self.assertFails(status, err, "zip64-offset-bounds", "1 of its tests")

    def test_the_global_floor_fails_a_run_that_passed_too_little(self):
        status, _, err = self.check(healthy(), extra=["--min-passed", "100"])
        self.assertFails(status, err, "100")

    def test_a_declared_feature_that_the_suite_does_not_know_fails(self):
        (self.dir / "features.txt").write_text(FEATURES + "hexles | test_tdfs.py::test_x | 1\n")
        status, _, err = self.check(healthy())
        self.assertFails(status, err, "hexles")

    def test_a_feature_in_a_comment_of_the_suite_is_not_a_feature(self):
        (self.dir / "tdfs.py").write_text(TDFS.replace('"chunky",\n    "hexless"', '"hexless"'))
        status, _, err = self.check(healthy())
        self.assertFails(status, err, "chunky")

    def test_a_feature_that_is_declared_and_excluded_fails(self):
        (self.dir / "exclusions.txt").write_text(EXCLUSIONS + "feature chunky | reasons\n")
        status, _, err = self.check(healthy())
        self.assertFails(status, err, "chunky", "excluded")

    def test_the_tests_of_a_feature_are_told_apart_by_their_name(self):
        # test_chunky_roundtrip_x is another test than test_chunky_roundtrip.
        cases = [c for c in healthy() if c[1] != "test_chunky_roundtrip"]
        cases += [cell("test_tdfs", "test_chunky_roundtrip_x", params=f"{e}-ztdf@main-in_focus0") for e in ENCRYPTERS]
        status, _, err = self.check(cases)
        self.assertFails(status, err, "chunky")

    def test_a_report_without_the_library_in_it_fails(self):
        cases = [cell("test_tdfs", "test_tdf_roundtrip", params="small-go@v0.42.0-go@v0.42.0-in_focus0")]
        status, _, err = self.check(cases, features=False)
        self.assertFails(status, err, "ztdf@main")

    def test_the_control_needs_no_features_and_no_library(self):
        cases = [cell("test_tdfs", "test_tdf_roundtrip", params="small-go@v0.42.0-go@v0.42.0-in_focus0")] * 3
        status, out, err = self.check(cases, features=False, extra=["--sdk", "go@v0.42.0", "--min-passed", "3"])
        self.assertEqual(status, 0, err)

    def test_the_control_fails_when_it_passed_less_than_its_floor(self):
        cases = [cell("test_tdfs", "test_tdf_roundtrip", params="small-go@v0.42.0-go@v0.42.0-in_focus0")]
        status, _, err = self.check(cases, features=False, extra=["--sdk", "go@v0.42.0", "--min-passed", "3"])
        self.assertFails(status, err, "3")

    def test_a_report_that_is_not_xml_is_an_error_of_its_own(self):
        status, _, err = self.check(xml="this is not a report")
        self.assertEqual(status, 2, err)
        self.assertIn("report.xml", err)

    def test_a_report_that_does_not_exist_is_an_error_of_its_own(self):
        result = subprocess.run(
            [sys.executable, "-I", str(SCRIPT), str(self.dir / "nowhere.xml"), "--sdk", "ztdf@main"],
            capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("nowhere.xml", result.stderr)

    def test_the_features_of_the_repository_are_read_by_the_script(self):
        # What the repository declares is what the script reads: a malformed line
        # of ci/xtest/features.txt or of exclusions.txt, which the script cannot
        # read (exit status 2), would fail here, and not in a run.
        cases = healthy()
        report = self.dir / "report.xml"
        report.write_text(junit(cases))
        result = subprocess.run(
            [sys.executable, "-I", str(SCRIPT), str(report), "--sdk", "ztdf@main",
             "--features", str(HERE / "features.txt"), "--exclusions", str(HERE / "exclusions.txt")],
            capture_output=True, text=True,
        )
        self.assertNotEqual(result.returncode, 2, result.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=1)
