#!/usr/bin/env python3
"""Offline failover readiness auditor.

Reads a failover config (JSON) and a drill log (JSONL), then scores whether
the failover path has actually been exercised recently enough to trust.
Standard library only; no network access.
"""

from __future__ import annotations

import argparse
import json
import statistics
import sys
from datetime import date, datetime
from pathlib import Path
from typing import Any

READY_THRESHOLD = 70
MAX_DRILL_AGE_DAYS = 30
MAX_DNS_TTL_S = 300

CHECK_WEIGHTS = {
    "drill_recency": 25,
    "last_drill_result": 15,
    "median_duration": 15,
    "detection_time": 15,
    "dns_ttl": 10,
    "standby_topology": 10,
    "health_check_defined": 5,
    "peak_coverage": 5,
}


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _fmt_num(value: Any) -> str:
    if value is None:
        return "missing"
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return str(value)


def parse_date(value: Any) -> date:
    """Parse an ISO date or datetime into a date."""
    if isinstance(value, date) and not isinstance(value, datetime):
        return value
    if isinstance(value, datetime):
        return value.date()
    if not isinstance(value, str):
        raise ValueError("date must be an ISO date string")
    text = value.strip()
    if not text:
        raise ValueError("date is empty")
    if len(text) == 10:
        return date.fromisoformat(text)
    return datetime.fromisoformat(text.replace("Z", "+00:00")).date()


def load_config(path: str | Path) -> dict[str, Any]:
    with Path(path).open("r", encoding="utf-8") as fh:
        config = json.load(fh)
    if not isinstance(config, dict):
        raise ValueError("config root must be a JSON object")
    return config


def load_drills(path: str | Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Load JSONL drills, preserving 1-based line numbers.

    Malformed lines are returned as input errors instead of crashing the
    audit. Valid drills are still scored, but malformed evidence fails closed.
    """
    drills: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    with Path(path).open("r", encoding="utf-8") as fh:
        for line_no, raw in enumerate(fh, start=1):
            text = raw.strip()
            if not text:
                continue
            try:
                obj = json.loads(text)
                if not isinstance(obj, dict):
                    raise ValueError("drill record must be a JSON object")
                drill_date = parse_date(obj.get("date"))
                result = obj.get("result")
                if result not in {"pass", "fail"}:
                    raise ValueError("result must be 'pass' or 'fail'")
                duration = obj.get("duration_s")
                if not _is_number(duration) or duration < 0:
                    raise ValueError("duration_s must be a non-negative number")
                notes = obj.get("notes", "")
                if notes is None:
                    notes = ""
                if not isinstance(notes, str):
                    raise ValueError("notes must be a string when present")
            except Exception as exc:  # JSON, date, and schema errors all cite the line.
                errors.append({"line": line_no, "error": str(exc)})
                continue
            drills.append(
                {
                    "line": line_no,
                    "date": drill_date,
                    "result": result,
                    "duration_s": duration,
                    "notes": notes,
                }
            )
    return drills, errors


def _check(
    check_id: str,
    title: str,
    passed: bool,
    fail_severity: str,
    evidence: str,
    fix: str,
    points_awarded: int | None = None,
) -> dict[str, Any]:
    possible = CHECK_WEIGHTS[check_id]
    awarded = possible if passed else 0
    if points_awarded is not None:
        awarded = points_awarded
    return {
        "id": check_id,
        "title": title,
        "status": "pass" if passed else "fail",
        "severity": "none" if passed else fail_severity,
        "fail_severity": fail_severity,
        "points_awarded": awarded,
        "points_possible": possible,
        "evidence": evidence,
        "fix": "No action needed." if passed else fix,
    }


def _latest_drill(drills: list[dict[str, Any]]) -> dict[str, Any] | None:
    if not drills:
        return None
    return max(drills, key=lambda d: (d["date"], d["line"]))


def _health_check(config: dict[str, Any]) -> dict[str, Any] | None:
    health = config.get("health_check")
    if not isinstance(health, dict):
        return None
    interval = health.get("interval_s")
    timeout = health.get("timeout_s")
    threshold = health.get("failure_threshold")
    if not _is_number(interval) or interval <= 0:
        return None
    if not _is_number(timeout) or timeout < 0:
        return None
    if isinstance(threshold, float) and threshold.is_integer():
        threshold = int(threshold)
    if not isinstance(threshold, int) or isinstance(threshold, bool) or threshold < 1:
        return None
    return {
        "interval_s": interval,
        "timeout_s": timeout,
        "failure_threshold": threshold,
    }


def detection_time_s(config: dict[str, Any]) -> int | float | None:
    """Worst-case detection time: interval * threshold + timeout."""
    health = _health_check(config)
    if health is None:
        return None
    return health["interval_s"] * health["failure_threshold"] + health["timeout_s"]


def _region_az(config: dict[str, Any], role: str) -> tuple[Any, Any, str]:
    node = config.get(role)
    if not isinstance(node, dict):
        return None, None, f"config.{role} is missing or not an object"
    return node.get("region"), node.get("az"), f"config.{role}.region/az"


def audit(
    config: dict[str, Any],
    drills: list[dict[str, Any]],
    today: date | None = None,
    input_errors: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    today = today or date.today()
    input_errors = input_errors or []
    checks: list[dict[str, Any]] = []

    latest = _latest_drill(drills)
    rto = config.get("rto_s")
    rto_valid = _is_number(rto) and rto > 0
    health = _health_check(config)
    detection = detection_time_s(config)

    # 1. Drill recency: exactly 30 days old still passes.
    if latest is None:
        checks.append(
            _check(
                "drill_recency",
                "Drill in last 30 days",
                False,
                "critical",
                "drills.jsonl has 0 valid drill records",
                "Run a failover drill and append a dated record to the drill log.",
            )
        )
        latest_age = None
    else:
        latest_age = (today - latest["date"]).days
        if latest_age < 0:
            checks.append(
                _check(
                    "drill_recency",
                    "Drill in last 30 days",
                    False,
                    "critical",
                    f"drills.jsonl:{latest['line']} date={latest['date'].isoformat()} is in the future",
                    "Correct the drill date; future-dated evidence cannot prove readiness.",
                )
            )
        elif latest_age <= MAX_DRILL_AGE_DAYS:
            checks.append(
                _check(
                    "drill_recency",
                    "Drill in last 30 days",
                    True,
                    "critical",
                    f"drills.jsonl:{latest['line']} date={latest['date'].isoformat()} age_days={latest_age}",
                    "Run a failover drill and append a dated record to the drill log.",
                )
            )
        else:
            checks.append(
                _check(
                    "drill_recency",
                    "Drill in last 30 days",
                    False,
                    "critical",
                    f"drills.jsonl:{latest['line']} date={latest['date'].isoformat()} age_days={latest_age} > 30",
                    "Run a failover drill now; unexercised failover is treated as broken failover.",
                )
            )

    # 2. Last drill result.
    if latest is None:
        checks.append(
            _check(
                "last_drill_result",
                "Last drill passed",
                False,
                "critical",
                "drills.jsonl has 0 valid drill records",
                "Run a drill and record a passing result before trusting failover.",
            )
        )
    elif latest["result"] == "pass":
        checks.append(
            _check(
                "last_drill_result",
                "Last drill passed",
                True,
                "critical",
                f"drills.jsonl:{latest['line']} result=pass date={latest['date'].isoformat()}",
                "Fix the failure and rerun the drill until the latest record passes.",
            )
        )
    else:
        checks.append(
            _check(
                "last_drill_result",
                "Last drill passed",
                False,
                "critical",
                f"drills.jsonl:{latest['line']} result=fail date={latest['date'].isoformat()}",
                "Fix the failure and rerun the drill until the latest record passes.",
            )
        )

    # 3. Median drill duration against RTO budget.
    if not drills:
        checks.append(
            _check(
                "median_duration",
                "Median drill duration within RTO",
                False,
                "critical",
                "drills.jsonl has 0 valid duration_s values",
                "Record drill durations and keep the median at or below config.rto_s.",
            )
        )
        median_duration = None
    elif not rto_valid:
        checks.append(
            _check(
                "median_duration",
                "Median drill duration within RTO",
                False,
                "critical",
                f"config.rto_s={_fmt_num(rto)} is missing or not positive",
                "Set config.rto_s to the recovery-time budget in seconds.",
            )
        )
        median_duration = statistics.median(d["duration_s"] for d in drills)
    else:
        median_duration = statistics.median(d["duration_s"] for d in drills)
        lines = ",".join(str(d["line"]) for d in drills)
        passed = median_duration <= rto
        checks.append(
            _check(
                "median_duration",
                "Median drill duration within RTO",
                passed,
                "critical",
                f"config.rto_s={_fmt_num(rto)} median_duration_s={_fmt_num(median_duration)} from drills.jsonl:{lines}",
                "Shorten the failover path or raise the RTO only if the business can tolerate it.",
            )
        )

    # 4. Detection time against RTO.
    if detection is None:
        checks.append(
            _check(
                "detection_time",
                "Detection time within RTO",
                False,
                "critical",
                "config.health_check is missing or invalid, so detection time cannot be proven",
                "Define config.health_check.interval_s, timeout_s, and failure_threshold.",
            )
        )
    elif not rto_valid:
        checks.append(
            _check(
                "detection_time",
                "Detection time within RTO",
                False,
                "critical",
                f"config.rto_s={_fmt_num(rto)} is missing or not positive",
                "Set config.rto_s so detection time can be compared with the recovery budget.",
            )
        )
    else:
        passed = detection <= rto
        checks.append(
            _check(
                "detection_time",
                "Detection time within RTO",
                passed,
                "critical",
                (
                    f"config.health_check.interval_s={_fmt_num(health['interval_s'])} "
                    f"failure_threshold={health['failure_threshold']} timeout_s={_fmt_num(health['timeout_s'])} "
                    f"detection_time_s={_fmt_num(detection)} config.rto_s={_fmt_num(rto)}"
                ),
                "Lower the health-check interval or failure threshold until detection fits inside the RTO.",
            )
        )

    # 5. DNS TTL: exactly 300 seconds still passes.
    ttl = config.get("dns_ttl_s")
    if not _is_number(ttl) or ttl < 0:
        checks.append(
            _check(
                "dns_ttl",
                "DNS TTL at most 300 seconds",
                False,
                "high",
                f"config.dns_ttl_s={_fmt_num(ttl)} is missing or invalid",
                "Set config.dns_ttl_s to the production DNS TTL in seconds.",
            )
        )
    else:
        passed = ttl <= MAX_DNS_TTL_S
        checks.append(
            _check(
                "dns_ttl",
                "DNS TTL at most 300 seconds",
                passed,
                "high",
                f"config.dns_ttl_s={_fmt_num(ttl)}",
                "Lower the DNS TTL to 300 seconds or less before relying on DNS failover.",
            )
        )

    # 6. Standby topology.
    p_region, p_az, _ = _region_az(config, "primary")
    s_region, s_az, s_source = _region_az(config, "standby")
    if not isinstance(config.get("standby"), dict):
        checks.append(
            _check(
                "standby_topology",
                "Standby survives primary failure domain",
                False,
                "critical",
                "config.standby is missing or not an object",
                "Add a standby with config.standby.region and config.standby.az outside the primary failure domain.",
            )
        )
    elif not p_region or not p_az or not s_region or not s_az:
        checks.append(
            _check(
                "standby_topology",
                "Standby survives primary failure domain",
                False,
                "high",
                f"config.primary.region={_fmt_num(p_region)} config.primary.az={_fmt_num(p_az)} {s_source} region={_fmt_num(s_region)} az={_fmt_num(s_az)}",
                "Fill in region and az for both primary and standby so independence can be proven.",
            )
        )
    elif s_az == p_az:
        checks.append(
            _check(
                "standby_topology",
                "Standby survives primary failure domain",
                False,
                "critical",
                f"config.primary.az={p_az} config.standby.az={s_az}",
                "Move the standby to a different availability zone, preferably a different region.",
            )
        )
    elif s_region == p_region:
        checks.append(
            _check(
                "standby_topology",
                "Standby survives primary failure domain",
                False,
                "high",
                f"config.primary.region={p_region} config.standby.region={s_region} config.standby.az={s_az}",
                "Move the standby to another region if regional failure must be survived.",
                points_awarded=5,
            )
        )
    else:
        checks.append(
            _check(
                "standby_topology",
                "Standby survives primary failure domain",
                True,
                "critical",
                f"config.primary.region={p_region} config.standby.region={s_region} config.standby.az={s_az}",
                "Move the standby outside the primary failure domain.",
            )
        )

    # 7. Health check defined.
    if health is None:
        checks.append(
            _check(
                "health_check_defined",
                "Health check defined",
                False,
                "critical",
                "config.health_check is missing or lacks positive interval_s, timeout_s, or failure_threshold",
                "Define config.health_check with interval_s, timeout_s, and failure_threshold.",
            )
        )
    else:
        checks.append(
            _check(
                "health_check_defined",
                "Health check defined",
                True,
                "critical",
                f"config.health_check.interval_s={_fmt_num(health['interval_s'])} timeout_s={_fmt_num(health['timeout_s'])} failure_threshold={health['failure_threshold']}",
                "Define config.health_check with interval_s, timeout_s, and failure_threshold.",
            )
        )

    # 8. Peak-load coverage from drill notes.
    peak_drill = next(
        (d for d in drills if d["result"] == "pass" and "peak" in d["notes"].lower()),
        None,
    )
    if peak_drill is not None:
        checks.append(
            _check(
                "peak_coverage",
                "Peak-load drill recorded",
                True,
                "low",
                f"drills.jsonl:{peak_drill['line']} notes mention peak",
                "Run a passing drill under peak load and mention peak in the notes.",
            )
        )
    elif not drills:
        checks.append(
            _check(
                "peak_coverage",
                "Peak-load drill recorded",
                False,
                "low",
                "drills.jsonl has 0 valid drill records",
                "Run a passing drill under peak load and mention peak in the notes.",
            )
        )
    else:
        lines = ",".join(str(d["line"]) for d in drills)
        checks.append(
            _check(
                "peak_coverage",
                "Peak-load drill recorded",
                False,
                "low",
                f"drills.jsonl:{lines} contain no passing drill whose notes mention peak",
                "Run a passing drill under peak load and mention peak in the notes.",
            )
        )

    score = sum(c["points_awarded"] for c in checks)
    critical_gaps = [c["id"] for c in checks if c["status"] == "fail" and c["severity"] == "critical"]
    findings = [
        {
            "id": c["id"],
            "severity": c["severity"],
            "evidence": c["evidence"],
            "fix": c["fix"],
        }
        for c in checks
        if c["status"] == "fail"
    ]
    if input_errors:
        critical_gaps.append("drill_log_parse")
        for err in input_errors:
            findings.append(
                {
                    "id": "drill_log_parse",
                    "severity": "critical",
                    "evidence": f"drills.jsonl:{err['line']} {err['error']}",
                    "fix": "Repair the malformed JSONL line so the drill evidence is trustworthy.",
                }
            )

    ready = score >= READY_THRESHOLD and not critical_gaps
    return {
        "tool": "failover-drill-check",
        "readiness_score": score,
        "ready": ready,
        "exit_code": 0 if ready else 1,
        "ready_threshold": READY_THRESHOLD,
        "critical_gaps": critical_gaps,
        "checks": checks,
        "findings": findings,
        "input_errors": input_errors,
        "summary": {
            "today": today.isoformat(),
            "drill_count": len(drills),
            "latest_drill_date": latest["date"].isoformat() if latest else None,
            "latest_drill_age_days": latest_age,
            "median_duration_s": median_duration,
            "detection_time_s": detection,
            "rto_s": rto if rto_valid else None,
            "dns_ttl_s": ttl if _is_number(ttl) else None,
        },
    }


def format_text(report: dict[str, Any]) -> str:
    lines = [
        "failover-drill-check",
        f"Readiness: {report['readiness_score']}/100",
        f"Status: {'READY' if report['ready'] else 'NOT READY'} (exit {report['exit_code']})",
        "",
        "Checks:",
    ]
    for check in report["checks"]:
        status = check["status"].upper()
        points = f"{check['points_awarded']}/{check['points_possible']}"
        if check["status"] == "pass":
            lines.append(f"- PASS {check['id']} ({points}) evidence: {check['evidence']}")
        else:
            lines.append(
                f"- FAIL {check['id']} ({points}) severity={check['severity']} "
                f"evidence: {check['evidence']} fix: {check['fix']}"
            )
    lines.append("")
    lines.append("Findings:")
    if report["findings"]:
        for finding in report["findings"]:
            lines.append(
                f"- [{finding['severity']}] {finding['id']}: {finding['evidence']} Fix: {finding['fix']}"
            )
    else:
        lines.append("- none")
    lines.append("")
    if report["input_errors"]:
        lines.append("Input errors:")
        for err in report["input_errors"]:
            lines.append(f"- drills.jsonl:{err['line']} {err['error']}")
    else:
        lines.append("Input errors: none")
    return "\n".join(lines)


def _demo_paths() -> tuple[Path, Path]:
    base = Path(__file__).resolve().parent / "examples" / "stale"
    return base / "config.json", base / "drills.jsonl"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Score failover readiness from config + drill evidence.")
    parser.add_argument("config", nargs="?", help="Path to failover config JSON")
    parser.add_argument("drills", nargs="?", help="Path to drill log JSONL")
    parser.add_argument("--demo", action="store_true", help="Run the bundled examples/stale demo")
    parser.add_argument("--json", action="store_true", help="Print the report as JSON")
    parser.add_argument("--today", help="Audit date YYYY-MM-DD (defaults to today; useful for reproducible tests)")
    args = parser.parse_args(argv)

    if args.demo:
        if args.config or args.drills:
            parser.error("--demo cannot be combined with config/drills paths")
        config_path, drills_path = _demo_paths()
    else:
        if not args.config or not args.drills:
            parser.error("config and drills paths are required unless --demo is used")
        config_path, drills_path = Path(args.config), Path(args.drills)

    try:
        today = parse_date(args.today) if args.today else date.today()
        config = load_config(config_path)
        drills, input_errors = load_drills(drills_path)
    except FileNotFoundError as exc:
        print(f"error: file not found: {exc.filename}", file=sys.stderr)
        return 2
    except (ValueError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    report = audit(config, drills, today=today, input_errors=input_errors)
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print(format_text(report))
    return report["exit_code"]


if __name__ == "__main__":
    raise SystemExit(main())
