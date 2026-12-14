"""Resume un informe JSON de a360: detecciones por regla y archivos con más ruido."""

from __future__ import annotations

import json
import sys
from collections import Counter


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("uso: summarize_report.py <informe.json>", file=sys.stderr)
        return 2
    payload = json.loads(open(argv[1], encoding="utf-8").read())
    reports = payload if isinstance(payload, list) else [payload]
    for report in reports:
        rules: Counter[str] = Counter()
        files: Counter[str] = Counter()
        severities: Counter[str] = Counter()
        for result in report.get("results", []):
            for finding in result.get("findings", []):
                rules[finding["rule_id"]] += 1
                severities[finding["severity"]] += 1
                files[result["path"]] += 1
        print(f"\n{report['root']}")
        print(
            f"  archivos={report['files_scanned']}  omitidos={report['files_skipped']}"
            f"  detecciones={report['findings_count']}  duración={report['duration_seconds']}s"
        )
        print(f"  por severidad: {dict(severities)}")
        for rule, count in rules.most_common():
            print(f"  {count:6d}  {rule}")
        for path, count in files.most_common(10):
            print(f"  TOP {count:3d}  {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
