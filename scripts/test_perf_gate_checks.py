import csv
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest


CHECKS = Path(__file__).with_name("perf_gate_checks.py")
COUNT = 6
ROW = "HighEPSSelectivity/mixed/clean-8"
OTHER_ROW = "HighEPSSelectivity/literal/clean-8"


class PerfGateChecksTest(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)

    def write_measurements(self, phase, comparisons, *, head_count=COUNT, allocates=False):
        result = self.directory / phase
        result.mkdir()
        for side, count in (("base", COUNT), ("head", head_count)):
            with (result / f"{side}_simd.txt").open("w") as raw:
                for name, *_ in comparisons:
                    raw.write(f"Benchmark{name} 1000 100 ns/op 0 B/op 0 allocs/op\n" * count)
        with (result / "simd.csv").open("w", newline="") as output:
            benchstat = csv.writer(output)
            benchstat.writerow(["", "sec/op", "CI", "sec/op", "CI", "vs base", "P"])
            for name, duration, delta, p in comparisons:
                benchstat.writerow([name, "1e-7", "0%", duration, "0%", delta, p])
            if allocates:
                benchstat.writerow([])
                benchstat.writerow(["", "allocs/op", "CI", "allocs/op", "CI", "vs base", "P"])
                benchstat.writerow([ROW, "0", "0%", "1", "0%", "~", "p=1.000 n=6"])
        return result

    def run_check(self, phase, *args, expected=0):
        result = subprocess.run(
            [
                sys.executable, str(CHECKS), "simd", str(phase), str(COUNT),
                "25", "15", "--compare", *args,
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
        return result

    def suspect(self):
        initial = self.write_measurements("initial", [(ROW, "1.5e-7", "+50.00%", "p=0.002 n=6")])
        self.run_check(initial, expected=3)
        return ("--confirm-from", str(initial / "simd_timing.json"))

    def test_clean_confirmation_clears_initial_signal_even_when_another_row_slows(self):
        args = self.suspect()
        confirmation = self.write_measurements(
            "confirmation",
            [(ROW, "1e-7", "~", "p=1.000 n=6"), (OTHER_ROW, "1.5e-7", "+50.00%", "p=0.002 n=6")],
        )
        self.assertIn("did not reproduce", self.run_check(confirmation, *args).stdout)

    def test_repeated_timing_regression_fails(self):
        args = self.suspect()
        confirmation = self.write_measurements("confirmation", [(ROW, "1.5e-7", "+50.00%", "p=0.002 n=6")])
        self.assertIn("CONFIRMED TIMING REGRESSION", self.run_check(confirmation, *args, expected=1).stderr)

    def test_allocation_failure_takes_precedence_over_timing_retry(self):
        initial = self.write_measurements("initial", [(ROW, "1.5e-7", "+50.00%", "p=0.002 n=6")], allocates=True)
        self.assertIn("broke zero-allocation invariant", self.run_check(initial, expected=1).stderr)

    def test_missing_paired_timing_rows_fail(self):
        initial = self.write_measurements("initial", [(ROW, "", "", "")])
        self.assertIn("No paired timing rows", self.run_check(initial, expected=1).stderr)
        (initial / "simd.csv").write_text("")
        self.assertIn("No paired timing rows", self.run_check(initial, expected=1).stderr)

    def test_missing_flagged_confirmation_row_fails(self):
        args = self.suspect()
        confirmation = self.write_measurements("confirmation", [(OTHER_ROW, "1e-7", "~", "p=1.000 n=6")])
        self.assertIn("Missing confirmation timing rows", self.run_check(confirmation, *args, expected=1).stderr)

    def test_short_flagged_confirmation_row_fails(self):
        args = self.suspect()
        confirmation = self.write_measurements("confirmation", [(ROW, "1e-7", "~", "p=1.000 n=6")], head_count=1)
        self.assertIn("got 6 baseline and 1 candidate", self.run_check(confirmation, *args, expected=1).stderr)


if __name__ == "__main__":
    unittest.main()
