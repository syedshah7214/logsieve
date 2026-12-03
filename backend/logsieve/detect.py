"""Turn template streams into incidents.

1. Parse a timestamp per line (ISO-8601, syslog, nginx/common log, or epoch); lines
   without one inherit the previous timestamp.
2. Count every template per time window.
3. Learn a baseline from the first part of the log (default 40 %).
4. Flag per window:
   - NEW templates that never appeared in the baseline,
   - SPIKES: robust z-score (median / MAD) of a template's count > threshold,
   - ERROR bursts: share of error-level lines far above the baseline share.
5. Merge consecutive anomalous windows into incidents with a severity and top templates.
"""

from __future__ import annotations

import math
import re
import statistics
from collections import Counter, defaultdict
from datetime import UTC, datetime

from .drain import Drain

MAX_LINES = 400_000
TS_PATTERNS = [
    (re.compile(r"(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})(?:[.,]\d+)?(Z|[+-]\d{2}:?\d{2})?"), "iso"),
    (re.compile(r"\[(\d{2}/\w{3}/\d{4}):(\d{2}:\d{2}:\d{2}) ([+-]\d{4})\]"), "clf"),
    (re.compile(r"^(\w{3}) +(\d{1,2}) (\d{2}:\d{2}:\d{2})"), "syslog"),
    (re.compile(r"^(\d{10})(?:\.\d+)?\b"), "epoch"),
]
LEVEL_RE = re.compile(
    r"\b(FATAL|CRITICAL|ERROR|ERR|SEVERE|PANIC|WARN|WARNING|Exception|Traceback|OOMKilled|out of memory)\b"
)
ERROR_LEVELS = {
    "FATAL",
    "CRITICAL",
    "ERROR",
    "ERR",
    "SEVERE",
    "PANIC",
    "Exception",
    "Traceback",
    "OOMKilled",
    "out of memory",
}


def parse_ts(line: str, year: int = 2026) -> float | None:
    for rx, kind in TS_PATTERNS:
        m = rx.search(line)
        if not m:
            continue
        try:
            if kind == "iso":
                tz = (m.group(3) or "Z").replace("Z", "+00:00")
                if len(tz) == 5:
                    tz = tz[:3] + ":" + tz[3:]
                return datetime.fromisoformat(f"{m.group(1)}T{m.group(2)}{tz}").timestamp()
            if kind == "clf":
                return datetime.strptime(f"{m.group(1)} {m.group(2)} {m.group(3)}", "%d/%b/%Y %H:%M:%S %z").timestamp()
            if kind == "syslog":
                d = datetime.strptime(f"{year} {m.group(1)} {m.group(2)} {m.group(3)}", "%Y %b %d %H:%M:%S")
                return d.replace(tzinfo=UTC).timestamp()
            return float(m.group(1))
        except ValueError:
            continue
    return None


def robust_z(value: float, history: list[float]) -> float:
    if not history:
        return 0.0
    med = statistics.median(history)
    mad = statistics.median([abs(x - med) for x in history]) * 1.4826
    scale = max(mad, math.sqrt(max(med, 1.0)))  # Poisson floor keeps rare templates from exploding
    return (value - med) / scale


def analyze(
    text: str,
    window_s: int = 60,
    baseline_frac: float = 0.4,
    z_threshold: float = 6.0,
    sim_threshold: float = 0.5,
) -> dict:
    if not 5 <= window_s <= 86_400:
        raise ValueError("window must be between 5 seconds and 1 day")
    if not 0.1 <= baseline_frac <= 0.8:
        raise ValueError("baseline_frac must be between 0.1 and 0.8")
    lines = [ln for ln in text.splitlines() if ln.strip()]
    if not lines:
        raise ValueError("log is empty")
    if len(lines) > MAX_LINES:
        raise ValueError(f"at most {MAX_LINES:,} lines")

    drain = Drain(sim_threshold=sim_threshold)
    stamps: list[float] = []
    assigned: list[int] = []
    levels: list[bool] = []
    last = None
    parsed = 0
    for i, ln in enumerate(lines):
        ts = parse_ts(ln)
        if ts is not None:
            parsed += 1
            last = ts
        stamps.append(last if last is not None else float(i))
        c = drain.add(ln)
        assigned.append(c.id if c else 0)
        m = LEVEL_RE.search(ln)
        levels.append(bool(m and m.group(1) in ERROR_LEVELS))
    timed = parsed >= len(lines) * 0.5
    if not timed:  # no timestamps: use 200-line windows
        stamps = [float(i) for i in range(len(lines))]
        window_s = 200

    t0 = min(stamps)
    nwin = int((max(stamps) - t0) // window_s) + 1
    if nwin > 5000:
        raise ValueError("too many windows — use a larger window size")
    counts: list[Counter] = [Counter() for _ in range(nwin)]
    errors = [0] * nwin
    totals = [0] * nwin
    for ts, cid, err in zip(stamps, assigned, levels, strict=True):
        w = int((ts - t0) // window_s)
        counts[w][cid] += 1
        totals[w] += 1
        errors[w] += err

    base_n = max(2, int(nwin * baseline_frac))
    baseline_ids = set().union(*(set(c) for c in counts[:base_n]))
    base_err = sum(errors[:base_n]) / max(1, sum(totals[:base_n]))
    hist: dict[int, list[float]] = defaultdict(list)
    for c in counts[:base_n]:
        for cid in range(1, len(drain.clusters) + 1):
            hist[cid].append(c.get(cid, 0))

    windows = []
    for w in range(nwin):
        flags = []
        if w >= base_n:
            for cid, n in counts[w].items():
                if cid and cid not in baseline_ids and n >= 2:
                    flags.append({"kind": "new", "template": cid, "count": n, "score": float(n)})
                elif cid:
                    z = robust_z(n, hist[cid])
                    if z >= z_threshold:
                        flags.append({"kind": "spike", "template": cid, "count": n, "score": round(z, 1)})
            share = errors[w] / max(1, totals[w])
            if errors[w] >= 5 and share > max(3 * base_err, base_err + 0.05):
                flags.append({"kind": "errors", "template": None, "count": errors[w], "score": round(share * 100, 1)})
        windows.append(
            {
                "start": t0 + w * window_s,
                "total": totals[w],
                "errors": errors[w],
                "anomalous": bool(flags),
                "flags": sorted(flags, key=lambda f: -f["score"])[:8],
            }
        )

    incidents = []
    cur = None
    for i, win in enumerate(windows):
        if win["anomalous"]:
            if cur and i - cur["end_idx"] <= 1:
                cur["end_idx"] = i
                cur["windows"].append(win)
            else:
                cur = {"start_idx": i, "end_idx": i, "windows": [win]}
                incidents.append(cur)
    out_inc = []
    for k, inc in enumerate(incidents, start=1):
        tmpl = Counter()
        kinds = Counter()
        for win in inc["windows"]:
            for f in win["flags"]:
                kinds[f["kind"]] += 1
                if f["template"]:
                    tmpl[f["template"]] += f["count"]
        errs = sum(w["errors"] for w in inc["windows"])
        sev = "critical" if errs >= 50 or kinds["errors"] >= 2 else "major" if kinds["new"] or errs >= 10 else "minor"
        out_inc.append(
            {
                "id": k,
                "start": windows[inc["start_idx"]]["start"],
                "end": windows[inc["end_idx"]]["start"] + window_s,
                "start_idx": inc["start_idx"],
                "end_idx": inc["end_idx"],
                "severity": sev,
                "errors": errs,
                "lines": sum(w["total"] for w in inc["windows"]),
                "signals": dict(kinds),
                "top_templates": [cid for cid, _ in tmpl.most_common(5)],
            }
        )

    clusters = sorted(drain.clusters, key=lambda c: -c.size)
    first_seen: dict[int, int] = {}
    for w, c in enumerate(counts):
        for cid in c:
            first_seen.setdefault(cid, w)
    return {
        "lines": len(lines),
        "templates": len(clusters),
        "compression": round(len(lines) / max(1, len(clusters)), 1),
        "timestamps_parsed": parsed,
        "time_based": timed,
        "window_s": window_s,
        "baseline_windows": base_n,
        "start": t0,
        "error_lines": sum(levels),
        "clusters": [
            {
                "id": c.id,
                "template": c.template,
                "size": c.size,
                "examples": c.examples,
                "new": c.id not in baseline_ids,
                "first_window": first_seen.get(c.id, 0),
                "series": [cnt.get(c.id, 0) for cnt in counts],
            }
            for c in clusters[:200]
        ],
        "windows": windows,
        "incidents": out_inc,
        "verdict": "INCIDENT" if out_inc else "CLEAN",
    }
