from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from logsieve.api import app
from logsieve.cli import main
from logsieve.detect import analyze, parse_ts, robust_z
from logsieve.drain import Drain, mask

SAMPLES = Path(__file__).resolve().parents[1] / "logsieve" / "samples"


def test_masking_variables():
    toks = mask(
        "2026-11-20T09:00:01Z GET /api/cart from 10.0.0.7:443 took 35ms id=0xdeadbeef uuid 123e4567-e89b-12d3-a456-426614174000"
    )
    assert toks[0] == "<TS>" and "<PATH>" in toks and "<IP>" in toks and "<NUM>" in toks
    assert "<HEX>" in toks and "<UUID>" in toks


def test_drain_groups_lines_into_templates():
    d = Drain()
    for user in ["alice", "bob", "carol"]:
        d.add(f"login failed for user {user} from 10.0.0.{len(user)}")
    d.add("disk /dev/sda1 is 91% full")
    d.add("disk /dev/sdb2 is 97% full")
    assert len(d.clusters) == 2
    login = d.clusters[0]
    assert login.size == 3 and login.template == "login failed for user <*> from <IP>"
    assert d.clusters[1].template == "disk <PATH> is <NUM> full"
    with pytest.raises(ValueError):
        Drain(depth=2)
    with pytest.raises(ValueError):
        Drain(sim_threshold=0)


def test_timestamp_formats():
    assert parse_ts("2026-11-20T09:00:00Z x") == parse_ts("2026-11-20 09:00:00+00:00 y") == 1795165200.0
    assert parse_ts('10.0.0.1 - - [20/Nov/2026:09:00:00 +0000] "GET /"') == 1795165200.0
    assert parse_ts("Nov 20 09:00:00 host sshd[1]: ok") == 1795165200.0
    assert parse_ts("1795165200 something") == 1795165200.0
    assert parse_ts("no time here") is None


def test_robust_z():
    assert robust_z(10, []) == 0
    assert robust_z(100, [10, 11, 9, 10, 12]) > 20
    assert abs(robust_z(10, [10, 11, 9, 10, 12])) < 1


@pytest.mark.parametrize(
    "name,verdict,new_hint",
    [
        ("checkout-db-pool-exhaustion", "INCIDENT", "Timeout acquiring connection"),
        ("k8s-node-memory-pressure", "INCIDENT", "OOMKilled"),
        ("quiet-day", "CLEAN", None),
    ],
)
def test_samples(name, verdict, new_hint):
    r = analyze((SAMPLES / f"{name}.log").read_text())
    assert r["verdict"] == verdict
    assert r["templates"] <= 10 and r["compression"] > 300
    if new_hint:
        inc = r["incidents"][0]
        tops = {c["id"]: c for c in r["clusters"]}
        assert any(new_hint in tops[t]["template"] for t in inc["top_templates"])
        assert inc["severity"] == "critical"


def test_incident_is_located_in_time():
    r = analyze((SAMPLES / "checkout-db-pool-exhaustion.log").read_text())
    assert len(r["incidents"]) == 1
    inc = r["incidents"][0]
    assert 83 <= inc["start_idx"] <= 85 and 94 <= inc["end_idx"] <= 96


def test_untimed_logs_and_validation():
    text = "\n".join(
        ["worker started job"] * 900 + ["worker crashed: segfault in module core"] * 40 + ["worker started job"] * 300
    )
    r = analyze(text)
    assert not r["time_based"] and r["window_s"] == 200
    assert r["verdict"] == "INCIDENT"
    for bad in ("", "   \n  "):
        with pytest.raises(ValueError):
            analyze(bad)
    with pytest.raises(ValueError):
        analyze("x", window_s=1)
    with pytest.raises(ValueError):
        analyze("x", baseline_frac=0.95)


def test_cli(tmp_path, capsys):
    assert main(["analyze", str(SAMPLES / "quiet-day.log")]) == 0
    assert "CLEAN" in capsys.readouterr().out
    assert main(["analyze", str(SAMPLES / "k8s-node-memory-pressure.log"), "--fail-on-incident"]) == 1
    assert main(["analyze", str(SAMPLES / "k8s-node-memory-pressure.log"), "--format", "json"]) == 0
    assert '"verdict": "INCIDENT"' in capsys.readouterr().out
    assert main(["analyze", str(tmp_path / "missing.log")]) == 2
    empty = tmp_path / "e.log"
    empty.write_text("")
    assert main(["analyze", str(empty)]) == 2


def test_api():
    c = TestClient(app)
    assert c.get("/health").json()["status"] == "ok"
    names = [s["name"] for s in c.get("/api/samples").json()]
    assert "quiet-day" in names
    r = c.get("/api/samples/checkout-db-pool-exhaustion/analysis")
    assert r.status_code == 200 and r.json()["result"]["verdict"] == "INCIDENT"
    assert r.headers["x-frame-options"] == "DENY"
    assert c.get("/api/samples/..%2Fsecrets/analysis").status_code == 404
    assert c.get("/api/samples/nope/analysis").status_code == 404
    up = c.post("/api/analyze", json={"text": "a b c\n" * 50, "window_s": 60})
    assert up.status_code == 200 and up.json()["result"]["templates"] == 1
    assert c.post("/api/analyze", json={"text": "", "window_s": 60}).status_code == 422
    assert (
        c.post("/api/analyze", content=b"x" * 21_000_000, headers={"content-type": "application/json"}).status_code
        == 413
    )
    home = c.get("/")
    assert (
        home.status_code == 200
        and "LogSieve" in home.text
        and "default-src 'self'" in home.headers["content-security-policy"]
    )
