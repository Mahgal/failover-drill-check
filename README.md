![failover-drill-check demo](demo.png)

# failover-drill-check

Score whether your failover will actually work in 0.074 seconds, with evidence for every gap.

`failover-drill-check` is an offline auditor for teams that have a standby but have not proven it lately. It reads a failover config and a drill log, then reports a readiness score from 0 to 100, the exact evidence behind each check, and a CI-friendly exit code.

## Why now

A Hacker News front-page discussion on 2026-11-30, “If you want failover to work well, use it often,” made the operational point plain: failover that is not exercised should be treated as broken failover. This tool turns that idea into a repeatable audit. It does not run your failover for you; it checks whether your config and drill evidence justify trusting it.

## Quick start

Run the ready example:

```bash
python3 check.py examples/good/config.json examples/good/drills.jsonl
```

Run the stale example:

```bash
python3 check.py examples/stale/config.json examples/stale/drills.jsonl
```

Run the bundled demo, which uses `examples/stale`:

```bash
python3 check.py --demo
```

Print JSON for CI or dashboards:

```bash
python3 check.py --json examples/good/config.json examples/good/drills.jsonl
```

Exit codes: `0` means ready, `1` means readiness is below 70 or a critical gap exists, and `2` means the CLI input could not be read. For reproducible audits, add `--today YYYY-MM-DD`.

## Example output

```text
failover-drill-check
Readiness: 65/100
Status: NOT READY (exit 1)

Checks:
- FAIL drill_recency (0/25) severity=critical evidence: drills.jsonl:2 date=2026-09-20 age_days=71 > 30 fix: Run a failover drill now; unexercised failover is treated as broken failover.
- PASS last_drill_result (15/15) evidence: drills.jsonl:2 result=pass date=2026-09-20
- PASS median_duration (15/15) evidence: config.rto_s=120 median_duration_s=82.5 from drills.jsonl:1,2
- PASS detection_time (15/15) evidence: config.health_check.interval_s=10 failure_threshold=3 timeout_s=2 detection_time_s=32 config.rto_s=120
- FAIL dns_ttl (0/10) severity=high evidence: config.dns_ttl_s=3600 fix: Lower the DNS TTL to 300 seconds or less before relying on DNS failover.
- PASS standby_topology (10/10) evidence: config.primary.region=us-east-1 config.standby.region=us-west-2 config.standby.az=us-west-2a
- PASS health_check_defined (5/5) evidence: config.health_check.interval_s=10 timeout_s=2 failure_threshold=3
- PASS peak_coverage (5/5) evidence: drills.jsonl:2 notes mention peak

Findings:
- [critical] drill_recency: drills.jsonl:2 date=2026-09-20 age_days=71 > 30 Fix: Run a failover drill now; unexercised failover is treated as broken failover.
- [high] dns_ttl: config.dns_ttl_s=3600 Fix: Lower the DNS TTL to 300 seconds or less before relying on DNS failover.

Input errors: none
```

## Checks

| Check | Severity if failed | What it proves | Fix |
| --- | --- | --- | --- |
| Drill in last 30 days | critical | The latest valid drill is no more than 30 days old. | Run a failover drill and append a dated record. |
| Last drill passed | critical | The newest drill record has `result: "pass"`. | Fix the failure and rerun until the latest record passes. |
| Median drill duration within RTO | critical | The median `duration_s` is at or below `rto_s`. | Shorten the failover path or change the RTO only if the business can tolerate it. |
| Detection time within RTO | critical | `interval_s * failure_threshold + timeout_s` fits inside `rto_s`. | Lower the interval or failure threshold. |
| DNS TTL at most 300 seconds | high | `dns_ttl_s` is 300 or less. | Lower the DNS TTL before relying on DNS failover. |
| Standby survives primary failure domain | critical/high | The standby is not in the same AZ; same-region standby is partial credit. | Move the standby outside the primary failure domain. |
| Health check defined | critical | `health_check` has valid interval, timeout, and threshold values. | Define the health check explicitly. |
| Peak-load drill recorded | low | A passing drill notes mention peak load. | Run a passing drill under peak load and say so in `notes`. |

Every finding cites the config key or drill line that caused it, so the report can be checked instead of trusted.

## Config schema

```json
{
  "primary": {"name": "api-primary", "region": "us-east-1", "az": "us-east-1a"},
  "standby": {"name": "api-standby", "region": "us-west-2", "az": "us-west-2a"},
  "health_check": {"interval_s": 10, "timeout_s": 2, "failure_threshold": 3},
  "dns_ttl_s": 60,
  "rto_s": 120
}
```

| Field | Meaning |
| --- | --- |
| `primary.name` | Human-readable primary name. |
| `primary.region` / `primary.az` | Primary failure domain. |
| `standby.name` | Human-readable standby name. |
| `standby.region` / `standby.az` | Standby failure domain. |
| `health_check.interval_s` | Seconds between health checks. |
| `health_check.timeout_s` | Seconds before a health check times out. |
| `health_check.failure_threshold` | Consecutive failures required before failover detection. |
| `dns_ttl_s` | DNS time-to-live in seconds. |
| `rto_s` | Recovery-time objective budget in seconds. |

Drill history is not stored in the config. It comes from the JSONL drill log, one object per line:

```json
{"date": "2026-11-28", "result": "pass", "duration_s": 45, "notes": "peak traffic drill"}
```

| Drill field | Meaning |
| --- | --- |
| `date` | ISO date or datetime of the drill. |
| `result` | `pass` or `fail`. |
| `duration_s` | Measured failover duration in seconds. |
| `notes` | Free text; include `peak` when the drill ran under peak load. |

## Development

Run the tests:

```bash
python3 -m unittest discover -s tests
```

The implementation uses only the Python standard library and performs no network access.

## License

MIT. See [LICENSE](LICENSE).
