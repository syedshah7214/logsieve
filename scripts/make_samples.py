"""Generate the synthetic sample logs in backend/logsieve/samples/ (seeded, reproducible)."""

import random
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / "backend" / "logsieve" / "samples"
START = datetime(2026, 11, 20, 9, 0, 0, tzinfo=UTC)


def ts(t: datetime) -> str:
    return t.strftime("%Y-%m-%dT%H:%M:%S.") + f"{t.microsecond // 1000:03d}Z"


def ip(r):
    return f"10.{r.randint(0, 3)}.{r.randint(0, 255)}.{r.randint(1, 254)}"


def web_app(r, minutes, incident=None):
    lines = []
    paths = ["/api/cart", "/api/checkout", "/api/products", "/api/users/me", "/healthz"]
    for m in range(minutes):
        rate = 40 + int(15 * r.random())
        bad = incident and incident[0] <= m < incident[1]
        for _ in range(rate):
            t = START + timedelta(minutes=m, seconds=r.random() * 60)
            rid = uuid.UUID(int=r.getrandbits(128))
            p = r.choice(paths)
            ms = int(r.lognormvariate(4.2, 0.35))
            roll = r.random()
            if bad and p in ("/api/checkout", "/api/cart") and roll < 0.55:
                lines.append((t, f"{ts(t)} ERROR [db] Timeout acquiring connection from pool after 30000 ms (active=50 idle=0 waiting={r.randint(20, 90)}) request_id={rid}"))
                lines.append((t, f"{ts(t)} WARN  [http] {p} responded 503 in {30000 + r.randint(0, 400)} ms request_id={rid} client={ip(r)}"))
                continue
            lines.append((t, f"{ts(t)} INFO  [http] GET {p} responded 200 in {ms} ms request_id={rid} client={ip(r)}"))
            if p == "/api/checkout" and roll < 0.5:
                lines.append((t, f"{ts(t)} INFO  [payments] charge authorised order={r.randint(100000, 999999)} amount={r.randint(5, 400)}.{r.randint(0, 99):02d} USD"))
            if roll < 0.02:
                lines.append((t, f"{ts(t)} WARN  [cache] redis latency {r.randint(20, 80)} ms above 15 ms budget key=session:{rid}"))
            if roll > 0.997:
                lines.append((t, f"{ts(t)} ERROR [payments] card declined order={r.randint(100000, 999999)} reason=insufficient_funds"))
        if m % 5 == 0:
            t = START + timedelta(minutes=m)
            lines.append((t, f"{ts(t)} INFO  [jobs] cleanup removed {r.randint(0, 40)} expired sessions in {r.randint(5, 90)} ms"))
    lines.sort(key=lambda x: x[0])
    return [ln for _, ln in lines]


def k8s(r, minutes, incident):
    lines = []
    pods = [f"api-{r.randrange(16**5):05x}-{r.randrange(16**5):05x}" for _ in range(6)]
    for m in range(minutes):
        for _ in range(25 + r.randint(0, 10)):
            t = START + timedelta(minutes=m, seconds=r.random() * 60)
            stamp = t.strftime("%b %d %H:%M:%S")
            pod = r.choice(pods)
            roll = r.random()
            if roll < 0.6:
                lines.append((t, f"{stamp} node-{r.randint(1, 4)} kubelet[{r.randint(900, 999)}]: Probe succeeded for pod default/{pod} container api"))
            elif roll < 0.9:
                lines.append((t, f"{stamp} node-{r.randint(1, 4)} kubelet[{r.randint(900, 999)}]: Pulled image ghcr.io/shop/api:1.{r.randint(40, 41)}.0 in {r.randint(200, 900)}ms"))
            else:
                lines.append((t, f"{stamp} node-{r.randint(1, 4)} containerd[{r.randint(400, 499)}]: shim reaped container {r.randrange(16**12):012x}"))
        if incident[0] <= m < incident[1]:
            for _ in range(r.randint(8, 20)):
                t = START + timedelta(minutes=m, seconds=r.random() * 60)
                stamp = t.strftime("%b %d %H:%M:%S")
                pod = r.choice(pods)
                lines.append((t, f"{stamp} node-3 kernel: Memory cgroup out of memory: Killed process {r.randint(1000, 9999)} (java) total-vm:{r.randint(4, 6)}000000kB"))
                lines.append((t, f"{stamp} node-3 kubelet[931]: Container api in pod default/{pod} was OOMKilled, restarting (back-off {r.choice([10, 20, 40, 80])}s)"))
                if r.random() < 0.3:
                    lines.append((t, f"{stamp} node-3 kubelet[931]: Evicting pod default/{pod} due to MemoryPressure"))
    lines.sort(key=lambda x: x[0])
    return [ln for _, ln in lines]


samples = {
    "checkout-db-pool-exhaustion.log": web_app(random.Random(1), 120, (84, 96)),
    "k8s-node-memory-pressure.log": k8s(random.Random(2), 120, (70, 82)),
    "quiet-day.log": web_app(random.Random(3), 120, None),
}
for name, lines in samples.items():
    (OUT / name).write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(name, len(lines))
