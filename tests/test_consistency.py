"""Consistency regression tests: deterministic, no PX4/network/config."""
import pathlib
import unittest

from src.detection.severity import SECURITY_SEVERITIES, is_security


class SeverityConsistencyTest(unittest.TestCase):
    def test_security_set_is_exactly_critical_and_high(self):
        self.assertEqual(SECURITY_SEVERITIES, frozenset({"critical", "high"}))

    def test_security_severities(self):
        for s in ("critical", "high"):
            self.assertTrue(is_security(s))

    def test_everything_else_is_operational(self):
        for s in ("medium", "low", "warning", "info", "unexpected"):
            self.assertFalse(is_security(s))


class PathHandlingTest(unittest.TestCase):
    def test_flight_stem_is_cross_platform(self):
        self.assertEqual(
            pathlib.PurePosixPath("data/processed/flight_07.jsonl").stem, "flight_07")
        self.assertEqual(
            pathlib.PureWindowsPath(r"data\processed\flight_07.jsonl").stem, "flight_07")


if __name__ == "__main__":
    unittest.main()
