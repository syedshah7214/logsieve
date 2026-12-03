"""LogSieve command line.

    python -m logsieve analyze app.log --window 60
    python -m logsieve analyze app.log --format json > report.json
    cat app.log | python -m logsieve analyze - --fail-on-incident

Exit codes: 0 = clean (or incidents without --fail-on-incident), 1 = incident found, 2 = invalid input.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import UTC, datetime
from pathlib import Path

from .detect import analyze

MAX_BYTES = 50_000_000


def _t(ts: float, timed: bool) -> str:
    return datetime.fromtimestamp(ts, UTC).strftime("%H:%M") if timed else f"line {int(ts)}"


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="logsieve", description="Log template mining (Drain) and anomaly detection")
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("analyze", help="mine templates and detect incidents in a log file ('-' = stdin)")
    a.add_argument("file")
    a.add_argument("--window", type=int, default=60, help="window size in seconds (default 60)")
    a.add_argument("--baseline", type=float, default=0.4, help="share of the log used as baseline (default 0.4)")
    a.add_argument("--z", type=float, default=6.0, help="robust z-score for a spike (default 6)")
    a.add_argument("--format", choices=["text", "json"], default="text")
    a.add_argument("--fail-on-incident", action="store_true")
    args = p.parse_args(argv)
    try:
        if args.file == "-":
            text = sys.stdin.read(MAX_BYTES + 1)
        else:
            path = Path(args.file)
            if path.stat().st_size > MAX_BYTES:
                raise ValueError("file is larger than 50 MB")
            text = path.read_text(encoding="utf-8", errors="replace")
        if len(text) > MAX_BYTES:
            raise ValueError("input is larger than 50 MB")
        r = analyze(text, args.window, args.baseline, args.z)
    except (OSError, ValueError) as exc:
        print(f"logsieve: {exc}", file=sys.stderr)
        return 2
    if args.format == "json":
        print(json.dumps(r, indent=2))
    else:
        print(
            f"LogSieve: {r['lines']:,} lines → {r['templates']} templates ({r['compression']}× smaller) · {r['verdict']}"
        )
        byid = {c["id"]: c for c in r["clusters"]}
        for inc in r["incidents"]:
            print(
                f"\n  [{inc['severity'].upper()}] incident #{inc['id']}  {_t(inc['start'], r['time_based'])} → {_t(inc['end'], r['time_based'])}"
                f"  errors={inc['errors']} signals={inc['signals']}"
            )
            for cid in inc["top_templates"][:3]:
                c = byid.get(cid)
                if c:
                    print(f"     {'NEW ' if c['new'] else ''}{c['template'][:110]}")
        print("\n  Top templates:")
        for c in r["clusters"][:8]:
            print(f"   {c['size']:>7,}  {c['template'][:100]}")
    return 1 if (args.fail_on_incident and r["incidents"]) else 0
