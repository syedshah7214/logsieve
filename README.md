<div align="center">

# ▼ LogSieve

**Log template mining + anomaly detection.** Turn 50,000 log lines into a handful of patterns and get told *when* something new or wrong started.

`Drain algorithm` · `robust z-score` · `new-pattern detection` · `incident grouping` · `CLI + API + dashboard`

![Dashboard](docs/screenshots/dashboard.png)

</div>

## The problem

During an incident, engineers grep through tens of thousands of lines that are 99 % identical except for IDs, IPs and
timings. The one line that matters — a pattern that never appeared before — is buried. LogSieve removes the noise:

1. **Mask variables** — timestamps, IPs, UUIDs, hex IDs, paths and numbers become `<TS>`, `<IP>`, `<UUID>`, `<HEX>`, `<PATH>`, `<NUM>`.
2. **Mine templates with Drain** (He et al., ICWS 2017) — a fixed-depth prefix tree routes each line to similar clusters; differing tokens become `<*>`.
3. **Count templates per window** (default 60 s; untimed logs use 200-line blocks).
4. **Learn a baseline** from the first 40 % of the log.
5. **Flag anomalies** per window:
   - **NEW** — a template that never appeared in the baseline,
   - **SPIKE** — robust z-score (median / MAD, with a Poisson floor) ≥ 6,
   - **ERRORS** — error-level share far above the baseline share.
6. **Group** consecutive anomalous windows into incidents with a severity and the top templates.

## Results on the bundled samples

| Sample (synthetic, seeded) | Lines | Templates | Verdict |
|---|---:|---:|---|
| `checkout-db-pool-exhaustion` | 6,396 | 7 | CRITICAL incident 10:24 → 10:36: NEW "Timeout acquiring connection from pool" + 503s |
| `k8s-node-memory-pressure` | 3,956 | 6 | CRITICAL incident: NEW OOMKilled / MemoryPressure eviction patterns |
| `quiet-day` | 6,307 | 5 | CLEAN — no false alarm on normal traffic |

Regenerate with `python scripts/make_samples.py`.

## Quick start

Python 3.12+. No Docker, no database, small RAM footprint.

```bash
cd backend
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
uvicorn logsieve.api:app --port 8401                  # dashboard: http://localhost:8401
```

### CLI

```bash
python -m logsieve analyze logsieve/samples/checkout-db-pool-exhaustion.log
python -m logsieve analyze app.log --window 300 --format json > report.json
kubectl logs deploy/api --since=2h | python -m logsieve analyze - --fail-on-incident
```

Exit codes: `0` clean (or incidents without `--fail-on-incident`), `1` incident found, `2` invalid input.
Timestamp formats: ISO-8601, syslog (`Nov 20 09:00:00`), nginx/Apache common log, epoch seconds.

### API

| Method | Path | |
|---|---|---|
| GET | `/health` | status |
| GET | `/api/samples`, `/api/samples/{name}/analysis?window_s=60` | bundled samples |
| POST | `/api/analyze` | `{text, window_s, baseline_frac, z_threshold}` (max 20 MB) |

Stateless: logs are analysed in memory and never stored. Security headers + a strict CSP on the dashboard.

## Quality

- pytest (masking, Drain clustering, timestamp parsing, robust z, every sample, CLI exit codes, API limits) — 94 % coverage, CI gate 85 %.
- ruff lint + format, `pip-audit`, Dependabot.

## Honest limits

- Drain routes lines by their first tokens; a variable in the first two tokens (e.g. a username) can split one pattern into several.
- The baseline must be "normal". If the incident is already happening in the first 40 % of the log, use `--baseline` to shorten it.
- Sample logs are synthetic and seeded; they reproduce real failure patterns but are not from a production system.

## Author

**Masum Ali** — Cloud & DevOps · [github.com/syedshah7214](https://github.com/syedshah7214) · MIT License
