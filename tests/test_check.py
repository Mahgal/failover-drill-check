import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import check  # noqa: E402

TODAY = date(2026, 11, 30)


def base_config():
    return {
        "primary": {"name": "api-primary", "region": "us-east-1", "az": "us-east-1a"},
        "standby": {"name": "api-standby", "region": "us-west-2", "az": "us-west-2a"},
        "health_check": {"interval_s": 10, "timeout_s": 2, "failure_threshold": 3},
        "dns_ttl_s": 60,
        "rto_s": 120,
    }


def drill(line, day, result="pass", duration=45, notes="peak traffic drill"):
    return {
        "line": line,
        "date": day,
        "result": result,
        "duration_s": duration,
        "notes": notes,
    }


def check_by_id(report, check_id):
    return next(c for c in report["checks"] if c["id"] == check_id)


class FailoverDrillCheckTests(unittest.TestCase):
    def test_good_example_scores_100_and_exits_0(self):
        config = check.load_config(ROOT / "examples" / "good" / "config.json")
        drills, errors = check.load_drills(ROOT / "examples" / "good" / "drills.jsonl")
        report = check.audit(config, drills, today=TODAY, input_errors=errors)
        self.assertEqual(errors, [])
        self.assertEqual(report["readiness_score"], 100)
        self.assertTrue(report["ready"])
        self.assertEqual(report["exit_code"], 0)

    def test_stale_example_scores_below_threshold_and_exits_1(self):
        config = check.load_config(ROOT / "examples" / "stale" / "config.json")
        drills, errors = check.load_drills(ROOT / "examples" / "stale" / "drills.jsonl")
        report = check.audit(config, drills, today=TODAY, input_errors=errors)
        self.assertEqual(report["readiness_score"], 65)
        self.assertFalse(report["ready"])
        self.assertEqual(report["exit_code"], 1)
        self.assertIn("drill_recency", report["critical_gaps"])
        self.assertEqual(check_by_id(report, "dns_ttl")["status"], "fail")

    def test_staleness_boundary_exactly_30_days_passes(self):
        report = check.audit(base_config(), [drill(1, date(2026, 10, 31))], today=TODAY)
        self.assertEqual(check_by_id(report, "drill_recency")["status"], "pass")
        self.assertEqual(report["summary"]["latest_drill_age_days"], 30)

    def test_staleness_31_days_fails_critical(self):
        report = check.audit(base_config(), [drill(1, date(2026, 10, 30))], today=TODAY)
        recency = check_by_id(report, "drill_recency")
        self.assertEqual(recency["status"], "fail")
        self.assertEqual(recency["severity"], "critical")
        self.assertEqual(report["exit_code"], 1)

    def test_ttl_boundary_300_passes_and_301_fails(self):
        drills = [drill(1, date(2026, 11, 29))]
        config = base_config()
        config["dns_ttl_s"] = 300
        self.assertEqual(check_by_id(check.audit(config, drills, today=TODAY), "dns_ttl")["status"], "pass")
        config["dns_ttl_s"] = 301
        self.assertEqual(check_by_id(check.audit(config, drills, today=TODAY), "dns_ttl")["status"], "fail")

    def test_detection_time_math(self):
        config = base_config()
        self.assertEqual(check.detection_time_s(config), 32)
        drills = [drill(1, date(2026, 11, 29), duration=10)]
        config["rto_s"] = 32
        self.assertEqual(check_by_id(check.audit(config, drills, today=TODAY), "detection_time")["status"], "pass")
        config["rto_s"] = 31
        report = check.audit(config, drills, today=TODAY)
        self.assertEqual(check_by_id(report, "detection_time")["status"], "fail")
        self.assertEqual(report["exit_code"], 1)

    def test_malformed_jsonl_line_is_reported_and_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "drills.jsonl"
            path.write_text(
                '{"date": "2026-11-29", "result": "pass", "duration_s": 40, "notes": "peak"}\n'
                "not-json\n"
                '{"date": "2026-11-28", "result": "pass", "duration_s": 42, "notes": "peak"}\n',
                encoding="utf-8",
            )
            drills, errors = check.load_drills(path)
            report = check.audit(base_config(), drills, today=TODAY, input_errors=errors)
        self.assertEqual(len(drills), 2)
        self.assertEqual(errors[0]["line"], 2)
        self.assertEqual(report["exit_code"], 1)
        self.assertTrue(any("drills.jsonl:2" in f["evidence"] for f in report["findings"]))

    def test_empty_drills_file_is_not_ready(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "drills.jsonl"
            path.write_text("", encoding="utf-8")
            drills, errors = check.load_drills(path)
            report = check.audit(base_config(), drills, today=TODAY, input_errors=errors)
        self.assertEqual(drills, [])
        self.assertLess(report["readiness_score"], 70)
        self.assertEqual(report["exit_code"], 1)
        self.assertEqual(check_by_id(report, "drill_recency")["status"], "fail")

    def test_json_mode_outputs_machine_readable_report(self):
        out = io.StringIO()
        with redirect_stdout(out):
            code = check.main(
                [
                    "--json",
                    "--today",
                    "2026-11-30",
                    str(ROOT / "examples" / "good" / "config.json"),
                    str(ROOT / "examples" / "good" / "drills.jsonl"),
                ]
            )
        payload = json.loads(out.getvalue())
        self.assertEqual(code, 0)
        self.assertEqual(payload["readiness_score"], 100)
        self.assertIn("checks", payload)

    def test_cli_exit_codes_for_good_stale_and_demo(self):
        out = io.StringIO()
        with redirect_stdout(out):
            good_code = check.main(
                [
                    "--today",
                    "2026-11-30",
                    str(ROOT / "examples" / "good" / "config.json"),
                    str(ROOT / "examples" / "good" / "drills.jsonl"),
                ]
            )
            stale_code = check.main(
                [
                    "--today",
                    "2026-11-30",
                    str(ROOT / "examples" / "stale" / "config.json"),
                    str(ROOT / "examples" / "stale" / "drills.jsonl"),
                ]
            )
            demo_code = check.main(["--demo", "--today", "2026-11-30"])
        self.assertEqual(good_code, 0)
        self.assertEqual(stale_code, 1)
        self.assertEqual(demo_code, 1)

    def test_last_failed_drill_and_same_az_are_critical(self):
        config = base_config()
        config["standby"] = {"name": "api-standby", "region": "us-east-1", "az": "us-east-1a"}
        report = check.audit(config, [drill(7, date(2026, 11, 29), result="fail")], today=TODAY)
        self.assertEqual(check_by_id(report, "last_drill_result")["severity"], "critical")
        self.assertEqual(check_by_id(report, "standby_topology")["severity"], "critical")
        self.assertEqual(report["exit_code"], 1)

    def test_median_over_rto_and_missing_peak_coverage(self):
        config = base_config()
        config["rto_s"] = 30
        drills = [
            drill(1, date(2026, 11, 29), duration=40, notes="routine"),
            drill(2, date(2026, 11, 28), duration=50, notes="routine"),
        ]
        report = check.audit(config, drills, today=TODAY)
        self.assertEqual(check_by_id(report, "median_duration")["status"], "fail")
        self.assertEqual(check_by_id(report, "peak_coverage")["severity"], "low")
        self.assertEqual(report["exit_code"], 1)


if __name__ == "__main__":
    unittest.main()
